// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Linux's watcher: one inotify instance for all the device's folders, one
//! watch for each directory the budget allows, the rest on a timer.
//!
//! **No gap.** The watcher never lists a directory: it learns of one from
//! the scan ([`Watcher::scanned`]), places its watch, and only then names it
//! to be scanned again. So the last scan of a watched directory always
//! begins after its watch was placed, and whatever is made in it before that
//! scan is found by it, and after it is reported. A directory new to a
//! listing is named with everything beneath it, whether made there or moved
//! in.
//!
//! **What is forgotten.** A directory renamed or removed loses its watch and
//! every watch beneath it, since a watch follows its directory and would go
//! on reporting it by its old path; its parent is named, and what is still in
//! the folder is learnt anew. Forgetting one too many costs a scan, never a
//! change.
//!
//! **Overflow.** When the kernel drops events, every folder is named whole,
//! and each watch is placed again when that scan comes back: a placed watch
//! is not disturbed by that, and one that ended unseen is replaced.
//!
//! **The budget** ([`super::budget`]) is asked before watches are placed, on
//! an estimate of the other programs' watches at most [`ESTIMATE_AGE`] old.
//! Watches free then go to the root, then to the shallowest directories
//! without one; none is taken from a directory for a shallower one that
//! comes later. When the kernel refuses one for a full pool,
//! [`super::give_back`] says how many to return, the last placed first; what
//! the refusal showed of the others' share is a floor under every estimate
//! for [`SHOWN_AGE`], and is then tried again.
//!
//! **What inotify does not report:** a write through a mapping of a file's
//! memory (until the file is closed), a write by another name of the file (a
//! hard link) in a directory not watched, or by one opened under a name since
//! removed, and a lazy unmount (`umount -l`). A scan of the whole folder from
//! time to time is the caller's.
//!
//! Nor does it report that what a scan could not read, or left alone as
//! another folder or a mounted disk, can be read now: that is on the timer. A
//! folder on a network or FUSE disk, where other machines' changes go
//! unreported, is on the timer whole.
//!
//! **Unmounting.** The root is held open, so the system refuses an ordinary
//! unmount until the folder is closed and its [`Root`] dropped; after a lazy
//! one the root goes on reading the disk it held, so nothing reads as
//! deleted. An unmount the kernel does report loses the folder
//! ([`Lost::Unmounted`]).
//!
//! A watch is placed only through the resolver, on the directory it opened
//! ([`Dir`]), so none is ever placed through a symbolic link, on another
//! file system, in another folder or on the hidden directory (TM-4). A name
//! in an event is used only to find a directory this watcher knows.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use super::hint::{Folder, Lost, Notice, Signal, Watcher};
use super::pending::{Pending, beneath, key, take_beneath};
use super::{
    Budget, Limits, Own, Problem, Setting, Sys, System, TIMED_SCAN, Usage, budget, give_back,
    limits, usage,
};
use crate::name::{HIDDEN_DIR, IndexPath};
use crate::resolver::inotify::{Event, Inotify, Kernel, Refusal, What};
use crate::resolver::{Dir, FileId, Kind, ResolveError, Root, Time};
use crate::scan::{Area, Depth, Found, Scan, Skip, parent_of};

/// How old the estimate of the other programs' watches may be: reading it
/// opens every descriptor's `fdinfo`.
pub const ESTIMATE_AGE: Duration = Duration::from_secs(60);

/// How long what a refused watch showed of the others' share is held to.
/// Then watches are asked for as the estimate allows; the refusal, if it
/// comes again, says the same for as long again.
pub const SHOWN_AGE: Duration = Duration::from_secs(60 * 60);

/// Why a directory is scanned on the timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    /// Not tried yet.
    New,
    /// The limit leaves no watch for it.
    Limit(Setting),
    /// The system refused it otherwise.
    Refused,
    /// The folder's disk does not report every change.
    Network,
}

#[derive(Debug)]
struct Timed {
    at: Option<IndexPath>,
    mtime: Time,
    why: Why,
}

/// What a scan did not read.
#[derive(Debug)]
struct Unread {
    at: Option<IndexPath>,
    /// The system refused: the person is told. Else it was left alone, as
    /// another folder or file system, or the scan was of an earlier root.
    refused: bool,
    /// When.
    noted: Duration,
}

/// An area named and not handed back yet.
#[derive(Debug)]
struct Out {
    area: Area,
    /// When it was first named: the scan handed back may have begun then.
    first: Duration,
    /// When it was last named, for a change seen until then.
    last: Duration,
}

#[derive(Debug)]
struct Watched {
    at: Option<IndexPath>,
    mtime: Time,
    wd: i32,
    id: FileId,
    /// The [`LinuxWatcher::epoch`] in which the watch was last known to be
    /// in place.
    epoch: u64,
    /// Its place in the order watches were placed.
    order: u64,
}

/// One folder. A directory is in `watched` or in `timed`, never in both,
/// under its [`key`].
#[derive(Debug)]
struct Tree {
    root: Arc<Root>,
    watched: BTreeMap<String, Watched>,
    timed: BTreeMap<String, Timed>,
    /// What a scan did not read, by its key: named whole on the timer, with
    /// the directory above it, until a scan of all beneath it reads it.
    unread: BTreeMap<String, Unread>,
    /// The listings and the trees named and not handed back yet, by their
    /// directory's key.
    listings_out: BTreeMap<String, Out>,
    trees_out: BTreeMap<String, Out>,
    pending: Pending,
    /// When `timed`, `unread` and what is out are due again.
    due: Option<Duration>,
}

/// What became of one watch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Placed {
    /// It is new.
    Fresh,
    /// It was in place already.
    Kept,
    /// The directory is gone: its name leads to none.
    Gone,
    /// It is no directory of this folder's: another folder's root, a mount
    /// point, or one the resolver leaves alone otherwise.
    Foreign,
    /// The root refuses until it is opened again.
    RootChanged,
    /// The kernel's pool is full.
    Full,
    /// The system refused.
    Refused,
}

/// The estimate the budget rests on.
#[derive(Clone, Copy, Debug)]
struct Estimate {
    at: Duration,
    limits: Option<Limits>,
    others: Usage,
}

/// What a refused watch showed.
#[derive(Clone, Copy, Debug)]
struct Shown {
    at: Duration,
    /// The fewest watches the other programs hold.
    others: u64,
    /// The limits, for when none can be read.
    limits: Limits,
}

/// Linux's [`Watcher`].
pub struct LinuxWatcher {
    kernel: Box<dyn Kernel + Send>,
    sys: Box<dyn Sys + Send>,
    folders: BTreeMap<Folder, Tree>,
    /// The folder and the key of each watch.
    names: HashMap<i32, (Folder, String)>,
    /// Raised by each overflow: a watch of an earlier epoch may have ended.
    epoch: u64,
    order: u64,
    estimate: Option<Estimate>,
    shown: Option<Shown>,
    /// Reading the kernel's events failed: nothing is watched until every
    /// folder was closed.
    broken: bool,
    /// The last read stopped early.
    more: bool,
    lost: Vec<Notice>,
}

impl std::fmt::Debug for LinuxWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxWatcher")
            .field("folders", &self.folders.len())
            .field("watches", &self.names.len())
            .finish_non_exhaustive()
    }
}

impl Default for LinuxWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxWatcher {
    /// A watcher with no folder. Its inotify instance opens with the first
    /// watch.
    #[must_use]
    pub fn new() -> Self {
        Self::on(Box::new(Inotify::default()), Box::new(System))
    }

    fn on(kernel: Box<dyn Kernel + Send>, sys: Box<dyn Sys + Send>) -> Self {
        Self {
            kernel,
            sys,
            folders: BTreeMap::new(),
            names: HashMap::new(),
            epoch: 0,
            order: 0,
            estimate: None,
            shown: None,
            broken: false,
            more: false,
            lost: Vec::new(),
        }
    }

    /// The watches this device holds, for [`super::budget`].
    #[must_use]
    pub fn own(&self) -> Own {
        Own {
            watches: u64::try_from(self.names.len()).unwrap_or(u64::MAX),
            watcher: self.kernel.is_open(),
        }
    }

    /// Names `area` of `folder`.
    fn name(&mut self, folder: Folder, area: Area, now: Duration) {
        if let Some(tree) = self.folders.get_mut(&folder) {
            tree.pending.add(area, now);
        }
    }

    /// Forgets the directory at `key` and every one beneath it.
    fn forget(&mut self, folder: Folder, key: &str) {
        let Some(tree) = self.folders.get_mut(&folder) else {
            return;
        };
        let mut ended = take_beneath(&mut tree.watched, key);
        ended.extend(tree.watched.remove(key));
        take_beneath(&mut tree.timed, key);
        tree.timed.remove(key);
        for w in &ended {
            self.end(w);
        }
    }

    /// Ends the watch `w`, which its folder no longer has.
    fn end(&mut self, w: &Watched) {
        self.names.remove(&w.wd);
        self.kernel.remove(w.wd);
    }

    /// The folder's root is lost.
    fn lose(&mut self, folder: Folder, how: Lost) {
        self.close(folder);
        self.lost.push(Notice::Lost { folder, how });
    }

    /// The directory at `at`, as the resolver opens it, and what a stat says
    /// of it.
    fn resolve(root: &Root, at: Option<&IndexPath>) -> Result<(Dir, FileId, Time), Placed> {
        let dir = match at {
            Some(path) => root.dir(path),
            None => root.top(),
        };
        match dir.and_then(|dir| dir.entry().map(|e| (dir, e))) {
            Ok((dir, entry)) => Ok((dir, entry.id, entry.mtime)),
            Err(ResolveError::RootChanged) => Err(Placed::RootChanged),
            Err(ResolveError::Io(_)) => Err(Placed::Refused),
            Err(
                ResolveError::NotFound
                | ResolveError::NotADirectory
                | ResolveError::Symlink
                | ResolveError::Special,
            ) => Err(Placed::Gone),
            Err(_) => Err(Placed::Foreign),
        }
    }

    /// Places a watch on the directory at `at`, or makes sure of the one it
    /// has.
    fn place(&mut self, folder: Folder, at: Option<&IndexPath>) -> Placed {
        let Some(tree) = self.folders.get(&folder) else {
            return Placed::Gone;
        };
        let (dir, id, mtime) = match Self::resolve(&tree.root, at) {
            Ok(opened) => opened,
            Err(why) => return why,
        };
        let wd = match self.kernel.add(&dir) {
            Ok(wd) => wd,
            Err(Refusal::Full) => return Placed::Full,
            Err(Refusal::Other) => return Placed::Refused,
        };
        let name = (folder, key(at).to_owned());
        let kept = match self.names.get(&wd) {
            Some(held) if *held == name => true,
            Some(held) => {
                // The kernel keeps one watch for each directory. Either it
                // was renamed and the event is still to come, or it is
                // reached by two paths at once (a bind mount, which the
                // resolver cannot tell before Linux 5.8): then the first
                // path keeps it, or the two would take it from each other
                // without end.
                let held = held.clone();
                if self.is_at(&held, id) {
                    return Placed::Refused;
                }
                self.unname(&held);
                false
            }
            None => false,
        };
        self.order += 1;
        let Some(tree) = self.folders.get_mut(&folder) else {
            return Placed::Gone;
        };
        let order = tree.watched.get(&name.1).map_or(self.order, |w| w.order);
        tree.timed.remove(&name.1);
        let before = tree.watched.insert(
            name.1.clone(),
            Watched {
                at: at.cloned(),
                mtime,
                wd,
                id,
                epoch: self.epoch,
                order,
            },
        );
        if let Some(old) = before.filter(|w| w.wd != wd) {
            self.end(&old);
        }
        self.names.insert(wd, name);
        if kept { Placed::Kept } else { Placed::Fresh }
    }

    /// Whether the directory `id` is still at the path the watch `held` has.
    fn is_at(&self, held: &(Folder, String), id: FileId) -> bool {
        let Some(tree) = self.folders.get(&held.0) else {
            return false;
        };
        tree.watched.get(&held.1).is_some_and(|w| {
            Self::resolve(&tree.root, w.at.as_ref()).is_ok_and(|(_, now, _)| now == id)
        })
    }

    /// Forgets the path `held`, whose watch goes to another path.
    fn unname(&mut self, held: &(Folder, String)) {
        if let Some(tree) = self.folders.get_mut(&held.0) {
            tree.watched.remove(&held.1);
        }
    }

    /// Moves the directory at `at` to the timer, for `why`.
    fn time(&mut self, folder: Folder, at: Option<&IndexPath>, mtime: Time, why: Why) {
        let Some(tree) = self.folders.get_mut(&folder) else {
            return;
        };
        let key = key(at);
        let timed = Timed {
            at: at.cloned(),
            mtime,
            why,
        };
        tree.timed.insert(key.to_owned(), timed);
        if let Some(w) = tree.watched.remove(key) {
            self.end(&w);
        }
    }

    /// The estimate, read again when it is older than [`ESTIMATE_AGE`]: the
    /// limits, and what the others hold, never less than refusals showed.
    fn estimate(&mut self, now: Duration) -> (Option<Limits>, Usage) {
        let fresh = self
            .estimate
            .filter(|e| now.saturating_sub(e.at) < ESTIMATE_AGE);
        let e = fresh.unwrap_or_else(|| Estimate {
            at: now,
            limits: limits(self.sys.as_ref()),
            others: usage(self.sys.as_ref()),
        });
        self.estimate = Some(e);
        self.shown = self.shown.filter(|s| now.saturating_sub(s.at) < SHOWN_AGE);
        let floor = self.shown.map_or(0, |s| s.others);
        let others = Usage {
            watches: e.others.watches.max(floor),
            ..e.others
        };
        (e.limits.or(self.shown.map(|s| s.limits)), others)
    }

    /// How many more watches may be placed, the inotify instance opened for
    /// them, and why no more.
    fn allowance(&mut self, now: Duration) -> (u64, Why) {
        if self.broken {
            return (0, Why::Refused);
        }
        let (limits, others) = self.estimate(now);
        let watches = match budget(limits, others, self.own()) {
            Budget::Unlimited => u64::MAX,
            Budget::NoWatcher { .. } => return (0, Why::Limit(Setting::MaxUserInstances)),
            Budget::Watches { watches, .. } => watches,
        };
        if watches > 0 && !self.kernel.is_open() {
            match self.kernel.open() {
                Ok(()) => {}
                Err(Refusal::Full) => return (0, Why::Limit(Setting::MaxUserInstances)),
                Err(Refusal::Other) => return (0, Why::Refused),
            }
        }
        (watches, Why::Limit(Setting::MaxUserWatches))
    }

    /// The kernel's pool is full: gives watches back until the headroom is
    /// free again, the last placed first, and keeps what that shows of the
    /// others' share.
    fn full(&mut self, now: Duration) {
        // The limit may have been changed since it was read.
        self.estimate = None;
        let own = self.own();
        let (limits, _) = self.estimate(now);
        let limits = limits.unwrap_or(Limits {
            watches: own.watches,
            instances: u64::MAX,
        });
        let others = limits.watches.saturating_sub(own.watches);
        self.shown = Some(Shown {
            at: now,
            others: self.shown.map_or(others, |s| s.others.max(others)),
            limits,
        });
        let (_, others) = self.estimate(now);
        let count = usize::try_from(give_back(limits, others, own)).unwrap_or(usize::MAX);
        let mut held: Vec<(u64, Folder, Option<IndexPath>, Time)> = self
            .folders
            .iter()
            .flat_map(|(&folder, tree)| {
                tree.watched
                    .values()
                    .map(move |w| (w.order, folder, w.at.clone(), w.mtime))
            })
            .collect();
        held.sort_unstable_by_key(|h| Reverse(h.0));
        for (_, folder, at, mtime) in held.into_iter().take(count) {
            let why = Why::Limit(Setting::MaxUserWatches);
            self.time(folder, at.as_ref(), mtime, why);
            // What it reported and was not read yet is lost with it.
            self.name(folder, Area::listing(at), now);
        }
    }

    /// Acts on what became of the watch at `at`; whether more may be placed
    /// in this folder.
    fn settle(
        &mut self,
        folder: Folder,
        at: Option<IndexPath>,
        mtime: Time,
        placed: Placed,
        now: Duration,
    ) -> bool {
        match placed {
            Placed::Kept => true,
            Placed::Fresh => {
                self.name(folder, Area::listing(at), now);
                true
            }
            Placed::Gone => {
                self.forget(folder, key(at.as_ref()));
                let parent = at.as_ref().and_then(parent_of);
                self.name(folder, Area::listing(parent), now);
                true
            }
            // Named, its parent would only show it again.
            Placed::Foreign => {
                self.forget(folder, key(at.as_ref()));
                self.unread(folder, at, false, now);
                true
            }
            Placed::RootChanged => {
                self.lose(folder, Lost::Removed);
                false
            }
            Placed::Refused => {
                self.time(folder, at.as_ref(), mtime, Why::Refused);
                true
            }
            Placed::Full => {
                let why = Why::Limit(Setting::MaxUserWatches);
                self.time(folder, at.as_ref(), mtime, why);
                self.full(now);
                false
            }
        }
    }

    /// After an overflow, makes sure of every watch in `folder`, whose whole
    /// tree was scanned since.
    fn renew(&mut self, folder: Folder, now: Duration) {
        let epoch = self.epoch;
        let old: Vec<(Option<IndexPath>, Time)> = self
            .folders
            .get(&folder)
            .into_iter()
            .flat_map(|tree| tree.watched.values())
            .filter(|w| w.epoch != epoch)
            .map(|w| (w.at.clone(), w.mtime))
            .collect();
        for (at, mtime) in old {
            // One before it may have taken or given back this watch.
            let watched = self
                .folders
                .get(&folder)
                .is_some_and(|t| t.watched.contains_key(key(at.as_ref())));
            if watched {
                let placed = self.place(folder, at.as_ref());
                self.settle(folder, at, mtime, placed, now);
            }
        }
    }

    /// Places watches on the folder's directories that have none, as far as
    /// the budget goes: the root first, then as [`rank`] orders
    /// them. One the system refused is tried again only after a scan of the
    /// `whole` folder.
    fn place_all(&mut self, folder: Folder, whole: bool, now: Duration) {
        let wanted = |t: &&Timed| whole || t.why != Why::Refused;
        let Some(tree) = self.folders.get(&folder) else {
            return;
        };
        if !tree.timed.values().any(|t| wanted(&t)) {
            return;
        }
        let (allowed, why) = match tree.root.top() {
            Ok(top) if self.kernel.reports(&top) => self.allowance(now),
            Ok(_) => (0, Why::Network),
            Err(ResolveError::RootChanged) => {
                self.lose(folder, Lost::Removed);
                return;
            }
            // What disk it is on is not known.
            Err(_) => (0, Why::Refused),
        };
        let Some(tree) = self.folders.get_mut(&folder) else {
            return;
        };
        if allowed > 0 {
            let allowed = usize::try_from(allowed).unwrap_or(usize::MAX);
            let timed = || tree.timed.values().filter(wanted);
            let root = timed().find(|t| t.at.is_none()).map(|t| (None, t.mtime));
            let dirs = timed().filter_map(|t| Some((t.at.clone()?, t.mtime)));
            let next: Vec<(Option<IndexPath>, Time)> = root
                .into_iter()
                .chain(rank(dirs).into_iter().map(|(p, m)| (Some(p), m)))
                .take(allowed)
                .collect();
            for (at, mtime) in next {
                let placed = self.place(folder, at.as_ref());
                if !self.settle(folder, at, mtime, placed, now) {
                    break;
                }
            }
        }
        for t in self
            .folders
            .get_mut(&folder)
            .into_iter()
            .flat_map(|tree| tree.timed.values_mut())
        {
            if t.why != Why::Refused {
                t.why = why;
            }
        }
    }

    /// Starts or stops the timer of each folder.
    fn arm(&mut self, now: Duration) {
        for tree in self.folders.values_mut() {
            let timed = tree.timed.values().any(|t| t.why != Why::New);
            let out = !tree.listings_out.is_empty() || !tree.trees_out.is_empty();
            if !timed && !out && tree.unread.is_empty() {
                tree.due = None;
            } else if tree.due.is_none() {
                tree.due = Some(now.saturating_add(TIMED_SCAN));
            }
        }
    }

    /// Takes in one event.
    fn event(&mut self, event: &Event, now: Duration) {
        if event.what == What::Overflow {
            self.epoch += 1;
            for tree in self.folders.values_mut() {
                tree.pending.add(Area::WHOLE, now);
            }
            return;
        }
        // A watch given back or ended can still have events waiting.
        let Some((folder, held)) = self.names.get(&event.wd).cloned() else {
            return;
        };
        let at = self
            .folders
            .get(&folder)
            .and_then(|tree| tree.watched.get(&held))
            .and_then(|w| w.at.clone());
        let is_root = held.is_empty();
        match event.what {
            What::Unmounted => self.lose(folder, Lost::Unmounted),
            What::Ended if is_root => self.lose(folder, Lost::Removed),
            What::Renamed if is_root => self.lose(folder, Lost::Renamed),
            What::Ended | What::Renamed => {
                self.forget(folder, &held);
                let parent = at.as_ref().and_then(parent_of);
                self.name(folder, Area::listing(parent), now);
            }
            _ if is_root && event.name == HIDDEN_DIR.as_bytes() => {
                if event.what == What::Left {
                    self.check(folder);
                }
            }
            // It may be another folder's root now, or no longer.
            _ if event.name == HIDDEN_DIR.as_bytes() => {
                self.forget(folder, &held);
                let parent = at.as_ref().and_then(parent_of);
                self.name(folder, Area::listing(parent), now);
            }
            What::Left | What::Changed | What::Overflow => {
                if event.dir
                    && event.what == What::Left
                    && let Ok(name) = std::str::from_utf8(&event.name)
                {
                    let child = if is_root {
                        name.to_owned()
                    } else {
                        format!("{held}/{name}")
                    };
                    self.forget(folder, &child);
                }
                self.name(folder, Area::listing(at), now);
            }
        }
    }

    /// The hidden directory's name was removed, or a scan says so: asks the
    /// root whether it still holds the one it opened.
    fn check(&mut self, folder: Folder) {
        let changed = self
            .folders
            .get(&folder)
            .is_some_and(|tree| matches!(tree.root.top(), Err(ResolveError::RootChanged)));
        if changed {
            self.lose(folder, Lost::Removed);
        }
    }

    /// The kernel's events cannot be read: every folder is on the timer from
    /// now on, and named whole once for what was missed.
    fn fail(&mut self, now: Duration) {
        self.broken = true;
        self.more = false;
        self.kernel.close();
        self.names.clear();
        for tree in self.folders.values_mut() {
            for (key, w) in std::mem::take(&mut tree.watched) {
                let timed = Timed {
                    at: w.at,
                    mtime: w.mtime,
                    why: Why::Refused,
                };
                tree.timed.insert(key, timed);
            }
            tree.pending.add(Area::WHOLE, now);
        }
        self.arm(now);
    }

    /// `at` was not read by a scan.
    fn unread(&mut self, folder: Folder, at: Option<IndexPath>, refused: bool, now: Duration) {
        if let Some(tree) = self.folders.get_mut(&folder) {
            let key = key(at.as_ref()).to_owned();
            let noted = now;
            tree.unread.insert(key, Unread { at, refused, noted });
        }
    }

    /// The scan of `area` was handed back, and `read` it. A tree stands for
    /// what lies beneath it, but only for what was named or noted before the
    /// tree was: its scan may have passed there before a later change. When
    /// a tree that was not named was scanned is not known, so it stands for
    /// nothing.
    fn handed_back(&mut self, folder: Folder, area: &Area, read: bool, now: Duration) {
        let Some(tree) = self.folders.get_mut(&folder) else {
            return;
        };
        tree.pending.scanned(area, read, now);
        let base = key(area.dir.as_ref());
        if area.depth == Depth::Listing {
            tree.listings_out.remove(base);
        } else if let Some(Out { first, .. }) = tree.trees_out.remove(base)
            && read
        {
            let here = |k: &str| {
                base.is_empty()
                    || k.strip_prefix(base)
                        .is_some_and(|k| k.is_empty() || k.starts_with('/'))
            };
            tree.listings_out.retain(|k, o| !here(k) || o.last > first);
            tree.trees_out.retain(|k, o| !here(k) || o.last > first);
            tree.unread.retain(|k, u| !here(k) || u.noted > first);
        }
    }

    /// Learns from a scan what was not read.
    fn learn_unread(&mut self, folder: Folder, scan: &Scan, now: Duration) {
        for s in scan.skipped().iter().filter(|s| s.why.hides()) {
            let refused = matches!(s.why, Skip::Unreadable(_));
            self.unread(folder, s.path.clone(), refused, now);
        }
    }

    /// Has the area's own directory learnt, if a scan of all beneath it read
    /// it and it is not known: it became readable since the directory above
    /// it was listed, and only that one's listing finds it.
    fn learn_base(&mut self, folder: Folder, area: &Area, scan: &Scan, now: Duration) {
        if let Some(tree) = self.folders.get_mut(&folder)
            && let Some(dir) = area.dir.as_ref().filter(|_| area.depth == Depth::Tree)
            && !tree.watched.contains_key(dir.as_str())
            && !tree.timed.contains_key(dir.as_str())
            && !scan.skipped().iter().any(|s| s.path.as_ref() == Some(dir))
        {
            tree.pending.add(Area::listing(parent_of(dir)), now);
        }
    }

    /// Learns from a scan which directories there are.
    fn learn(&mut self, folder: Folder, area: &Area, found: &[Found], now: Duration) {
        let Some(tree) = self.folders.get(&folder) else {
            return;
        };
        let dirs = || found.iter().filter(|f| f.entry.kind == Kind::Directory);
        // Another directory has the name now; the event may be still to come.
        let replaced: Vec<&str> = dirs()
            .filter(|f| {
                let held = tree.watched.get(f.path.as_str());
                held.is_some_and(|w| w.id != f.entry.id)
            })
            .map(|f| f.path.as_str())
            .collect();
        for key in replaced {
            self.forget(folder, key);
        }
        let Some(tree) = self.folders.get_mut(&folder) else {
            return;
        };
        for f in dirs() {
            let key = f.path.as_str();
            let mtime = f.entry.mtime;
            if tree.unread.contains_key(key) {
                // It can be read again.
                tree.pending.add(Area::tree(Some(f.path.clone())), now);
            }
            if let Some(w) = tree.watched.get_mut(key) {
                w.mtime = mtime;
            } else if let Some(t) = tree.timed.get_mut(key) {
                t.mtime = mtime;
            } else {
                let timed = Timed {
                    at: Some(f.path.clone()),
                    mtime,
                    why: Why::New,
                };
                tree.timed.insert(key.to_owned(), timed);
                if area.depth == Depth::Listing {
                    tree.pending.add(Area::tree(Some(f.path.clone())), now);
                }
            }
        }
        // No event tells that a directory on the timer is gone.
        let seen: HashSet<&str> = dirs().map(|f| f.path.as_str()).collect();
        let base = key(area.dir.as_ref());
        let gone: Vec<String> = tree
            .timed
            .range(beneath(base))
            .filter(|(k, _)| area.depth == Depth::Tree || above(k) == base)
            .filter(|(k, t)| {
                !seen.contains(k.as_str())
                    && matches!(
                        Self::resolve(&tree.root, t.at.as_ref()),
                        Err(Placed::Gone | Placed::Foreign)
                    )
            })
            .map(|(k, _)| k.clone())
            .collect();
        for key in &gone {
            self.forget(folder, key);
        }
    }
}

/// The key of the directory above the one at `key`.
fn above(key: &str) -> &str {
    key.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// Directories with their modification times, in the order watches go to
/// them: the shallowest first, then the most recently changed, then by path.
fn rank(dirs: impl Iterator<Item = (IndexPath, Time)>) -> Vec<(IndexPath, Time)> {
    let mut dirs: Vec<_> = dirs.collect();
    dirs.sort_by_cached_key(|(path, mtime)| {
        (
            path.names().count(),
            Reverse(*mtime),
            path.as_str().to_owned(),
        )
    });
    dirs
}

impl Watcher for LinuxWatcher {
    fn open(&mut self, folder: Folder, root: Arc<Root>, now: Duration) {
        self.close(folder);
        let mut tree = Tree {
            root,
            watched: BTreeMap::new(),
            timed: BTreeMap::new(),
            unread: BTreeMap::new(),
            listings_out: BTreeMap::new(),
            trees_out: BTreeMap::new(),
            pending: Pending::default(),
            due: None,
        };
        tree.timed.insert(
            String::new(),
            Timed {
                at: None,
                mtime: Time { secs: 0, nanos: 0 },
                why: Why::New,
            },
        );
        tree.pending.add(Area::WHOLE, now);
        self.folders.insert(folder, tree);
    }

    fn close(&mut self, folder: Folder) {
        self.forget(folder, "");
        self.folders.remove(&folder);
        self.lost
            .retain(|n| !matches!(n, Notice::Lost { folder: f, .. } if *f == folder));
        if self.folders.is_empty() {
            // The instance counts against the limit.
            self.kernel.close();
            self.broken = false;
            self.more = false;
        }
    }

    fn signal(&self) -> Option<Signal<'_>> {
        self.kernel.fd()
    }

    fn scanned(
        &mut self,
        folder: Folder,
        area: &Area,
        scan: Result<&Scan, &ResolveError>,
        now: Duration,
    ) {
        let whole = *area == Area::WHOLE;
        self.handed_back(folder, area, scan.is_ok(), now);
        match scan {
            Ok(scan) => {
                if whole {
                    self.renew(folder, now);
                }
                self.learn_unread(folder, scan, now);
                self.learn_base(folder, area, scan, now);
                self.learn(folder, area, scan.found(), now);
                self.place_all(folder, whole, now);
            }
            Err(ResolveError::RootChanged) => {
                // It may be a scan of the root the folder had before it was
                // opened again.
                self.check(folder);
                self.unread(folder, area.dir.clone(), false, now);
            }
            Err(_) => self.unread(folder, area.dir.clone(), true, now),
        }
        // A full pool may have moved other folders' directories to the timer.
        self.arm(now);
    }

    fn poll(&mut self, now: Duration) -> Vec<Notice> {
        let mut events = Vec::new();
        match self.kernel.read(&mut |e| events.push(e)) {
            Ok(more) => self.more = more,
            Err(_) => self.fail(now),
        }
        for event in &events {
            self.event(event, now);
        }
        let mut notices = std::mem::take(&mut self.lost);
        for (&folder, tree) in &mut self.folders {
            if tree.due.is_some_and(|due| due <= now) {
                tree.due = Some(now.saturating_add(TIMED_SCAN));
                for t in tree.timed.values() {
                    tree.pending.add(Area::listing(t.at.clone()), now);
                }
                for out in tree.listings_out.values().chain(tree.trees_out.values()) {
                    tree.pending.add(out.area.clone(), now);
                }
                for Unread { at, .. } in tree.unread.values() {
                    let parent = at.as_ref().and_then(parent_of);
                    tree.pending.add(Area::listing(parent), now);
                    tree.pending.add(Area::tree(at.clone()), now);
                }
            }
            let areas = tree.pending.take(now);
            for area in &areas {
                let out = match area.depth {
                    Depth::Listing => &mut tree.listings_out,
                    Depth::Tree => &mut tree.trees_out,
                };
                let out = out.entry(key(area.dir.as_ref()).to_owned());
                out.or_insert(Out {
                    area: area.clone(),
                    first: now,
                    last: now,
                })
                .last = now;
            }
            notices.extend(areas.into_iter().map(|area| Notice::Scan { folder, area }));
        }
        self.arm(now);
        notices
    }

    fn wake(&self) -> Option<Duration> {
        if self.more || !self.lost.is_empty() {
            return Some(Duration::ZERO);
        }
        self.folders
            .values()
            .flat_map(|tree| tree.pending.wake().into_iter().chain(tree.due))
            .min()
    }

    fn problems(&self, folder: Folder) -> Vec<Problem> {
        let count = |why| {
            let timed = self.folders.get(&folder).into_iter();
            let timed = timed.flat_map(|tree| tree.timed.values());
            u64::try_from(timed.filter(|t| t.why == why).count()).unwrap_or(u64::MAX)
        };
        let limit = |setting| Problem::WatchLimit {
            setting,
            unwatched: count(Why::Limit(setting)),
        };
        let unread = self.folders.get(&folder).into_iter();
        let unread = unread.flat_map(|tree| tree.unread.values());
        let refused = unread.filter(|u| u.refused).count();
        [
            limit(Setting::MaxUserWatches),
            limit(Setting::MaxUserInstances),
            Problem::WatchRefused {
                unwatched: count(Why::Refused),
            },
            Problem::Unreadable {
                unwatched: u64::try_from(refused).unwrap_or(u64::MAX),
            },
            Problem::NetworkDisk {
                unwatched: count(Why::Network),
            },
        ]
        .into_iter()
        .filter(|p| p.unwatched() > 0)
        .collect()
    }
}

// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
mod tests;
