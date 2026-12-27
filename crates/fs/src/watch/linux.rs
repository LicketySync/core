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
//! comes later. Of the watches that go to directories more than `HELD` deep,
//! those of one tree go together, each `HELD` levels a turn, so that the way
//! down is not walked again for each (`Descent`). When the kernel refuses one for a full pool,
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
//! file system, on another folder's root or on the hidden directory (TM-4).
//! While watches are placed beneath a directory that has just left the folder or
//! become another folder's root, some can still be (`Descent`); an event, or
//! the next scan on the timer, ends them. A name in an event is used only to
//! find a directory this watcher knows.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use dirs::Dirs;

use super::areas::Areas;
use super::hint::{Folder, Lost, Notice, Signal, Watcher};
use super::pending::key;
use super::{
    Budget, Limits, Own, Problem, Setting, Sys, System, TIMED_SCAN, Usage, budget, give_back,
    limits, usage,
};
use crate::name::{HIDDEN_DIR, IndexPath, NamePolicy};
use crate::paths::Id;
use crate::resolver::descent::{Descent, HELD};
use crate::resolver::inotify::{Event, Inotify, Kernel, Refusal, What};
use crate::resolver::{Dir, FileId, Kind, ResolveError, Root, Time};
use crate::scan::{Area, Depth, Scan, parent_of};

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

/// A watch.
#[derive(Clone, Copy, Debug)]
struct Watch {
    wd: i32,
    id: FileId,
    /// The [`LinuxWatcher::epoch`] in which it was last known to be in place.
    epoch: u64,
    /// Its place in the order watches were placed.
    order: u64,
}

/// How a directory's changes are found.
#[derive(Clone, Copy, Debug)]
enum How {
    Watched(Watch),
    /// It is scanned on the timer.
    Timed(Why),
}

/// A directory that is known.
#[derive(Clone, Copy, Debug)]
struct Known {
    mtime: Time,
    how: How,
}

impl Known {
    const fn watch(&self) -> Option<&Watch> {
        match &self.how {
            How::Watched(watch) => Some(watch),
            How::Timed(_) => None,
        }
    }

    const fn timed(&self) -> Option<Why> {
        match self.how {
            How::Watched(_) => None,
            How::Timed(why) => Some(why),
        }
    }
}

/// One folder.
#[derive(Debug)]
struct Tree {
    root: Arc<Root>,
    /// The directories, the root among them.
    dirs: Dirs,
    areas: Areas,
    /// When what is timed and what `areas` still owes are due again.
    due: Option<Duration>,
}

impl Tree {
    /// The directory `id`: `None` if it is known no more, `Some(None)` for the
    /// root.
    #[allow(clippy::option_option, reason = "the root is `None` everywhere")]
    fn at(&self, id: Id) -> Option<Option<IndexPath>> {
        self.dirs.at(id)?;
        let path = self.dirs.path(id)?;
        Some(self.named(path))
    }

    /// The directory at `path`, one of `dirs`.
    fn named(&self, path: String) -> Option<IndexPath> {
        directory(path, self.root.policy())
    }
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
    /// The folder and the directory of each watch.
    names: HashMap<i32, (Folder, Id)>,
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
            tree.areas.add(area, now);
        }
    }

    /// Forgets the directory at `key` and every one beneath it.
    fn forget(&mut self, folder: Folder, key: &str) {
        let Some(tree) = self.folders.get_mut(&folder) else {
            return;
        };
        for known in tree.dirs.take(key) {
            if let Some(watch) = known.watch() {
                self.end(watch.wd);
            }
        }
    }

    /// Ends the watch `wd`, which its folder no longer has.
    fn end(&mut self, wd: i32) {
        self.names.remove(&wd);
        self.kernel.remove(wd);
    }

    /// The folder's root is lost.
    fn lose(&mut self, folder: Folder, how: Lost) {
        self.close(folder);
        self.lost.push(Notice::Lost { folder, how });
    }

    /// The directory at `at`, as the resolver opens it, and what a stat says
    /// of it.
    fn resolve<'d>(
        descent: &'d mut Descent<'_>,
        at: Option<&IndexPath>,
    ) -> Result<(&'d Dir, FileId, Time), Placed> {
        match descent
            .dir(at)
            .and_then(|dir| dir.entry().map(|e| (dir, e)))
        {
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

    /// Places a watch on the directory `id`, which is at `at`, or makes sure of
    /// the one it has.
    fn place(
        &mut self,
        (folder, id): (Folder, Id),
        at: Option<&IndexPath>,
        descent: &mut Descent<'_>,
    ) -> Placed {
        let (dir, file, mtime) = match Self::resolve(descent, at) {
            Ok(opened) => opened,
            Err(why) => return why,
        };
        let wd = match self.kernel.add(dir) {
            Ok(wd) => wd,
            Err(Refusal::Full) => return Placed::Full,
            Err(Refusal::Other) => return Placed::Refused,
        };
        let name = (folder, id);
        let kept = match self.names.get(&wd).copied() {
            Some(held) if held == name => true,
            Some(held) => {
                // The kernel keeps one watch for each directory. Either it
                // was renamed and the event is still to come, or it is
                // reached by two paths at once (a bind mount, which the
                // resolver cannot tell before Linux 5.8): then the first
                // path keeps it, or the two would take it from each other
                // without end.
                if self.is_at(held, file) {
                    return Placed::Refused;
                }
                // Its watch goes to this path.
                if let Some(tree) = self.folders.get_mut(&held.0) {
                    tree.dirs.remove(held.1);
                }
                false
            }
            None => false,
        };
        self.order += 1;
        let known = self.folders.get_mut(&folder);
        let Some(tree) = known else {
            return Placed::Gone;
        };
        let before = tree.dirs.at(id).and_then(Known::watch).copied();
        let watch = Watch {
            wd,
            id: file,
            epoch: self.epoch,
            order: before.map_or(self.order, |watch| watch.order),
        };
        let how = How::Watched(watch);
        if tree.dirs.set(id, Known { mtime, how }).is_none() {
            return Placed::Gone;
        }
        if let Some(old) = before.filter(|watch| watch.wd != wd) {
            self.end(old.wd);
        }
        self.names.insert(wd, name);
        if kept { Placed::Kept } else { Placed::Fresh }
    }

    /// Whether the directory `file` is still at the path the watch `held` has.
    fn is_at(&self, held: (Folder, Id), file: FileId) -> bool {
        let tree = self.folders.get(&held.0);
        tree.and_then(|tree| Some((tree, tree.at(held.1)?)))
            .is_some_and(|(tree, at)| {
                let mut descent = Descent::new(&tree.root);
                Self::resolve(&mut descent, at.as_ref()).is_ok_and(|(_, now, _)| now == file)
            })
    }

    /// Moves the directory `id` to the timer, for `why`.
    fn time(&mut self, folder: Folder, id: Id, why: Why) {
        let Some(tree) = self.folders.get_mut(&folder) else {
            return;
        };
        let Some(mut known) = tree.dirs.at(id).copied() else {
            return;
        };
        known.how = How::Timed(why);
        let before = tree.dirs.set(id, known);
        if let Some(watch) = before.as_ref().and_then(Known::watch) {
            self.end(watch.wd);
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
        let mut held: Vec<(u64, Folder, Id)> = self
            .names
            .values()
            .filter_map(|&(folder, id)| {
                let known = self.folders.get(&folder)?.dirs.at(id)?;
                Some((known.watch()?.order, folder, id))
            })
            .collect();
        held.sort_unstable_by_key(|h| Reverse(h.0));
        for (_, folder, id) in held.into_iter().take(count) {
            self.time(folder, id, Why::Limit(Setting::MaxUserWatches));
            // What it reported and was not read yet is lost with it.
            if let Some(at) = self.folders.get(&folder).and_then(|tree| tree.at(id)) {
                self.name(folder, Area::listing(at), now);
            }
        }
    }

    /// Acts on what became of the watch on the directory `id`, which is at `at`;
    /// whether more may be placed in this folder.
    fn settle(
        &mut self,
        (folder, id): (Folder, Id),
        at: Option<IndexPath>,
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
                self.time(folder, id, Why::Refused);
                true
            }
            Placed::Full => {
                let why = Why::Limit(Setting::MaxUserWatches);
                self.time(folder, id, why);
                self.full(now);
                false
            }
        }
    }

    /// Places the watch of the directory `id`, or makes sure of the one it has;
    /// whether more may be placed in this folder.
    fn attend(
        &mut self,
        (folder, id): (Folder, Id),
        descent: &mut Descent<'_>,
        now: Duration,
    ) -> bool {
        // One before it may have shown that the directory is gone.
        let Some(at) = self.folders.get(&folder).and_then(|tree| tree.at(id)) else {
            return true;
        };
        let placed = self.place((folder, id), at.as_ref(), descent);
        self.settle((folder, id), at, placed, now)
    }

    /// After an overflow, makes sure of every watch in `folder`, whose whole
    /// tree was scanned since.
    fn renew(&mut self, folder: Folder, now: Duration) {
        let Some(tree) = self.folders.get(&folder) else {
            return;
        };
        let old = |known: &Known| known.watch().is_some_and(|w| w.epoch != self.epoch);
        let dirs = tree.dirs.iter();
        let old: Vec<Id> = dirs
            .filter(|(_, _, known)| old(known))
            .map(|(id, _, _)| id)
            .collect();
        let root = Arc::clone(&tree.root);
        let mut descent = Descent::new(&root);
        for id in old {
            // One before it may have taken or given back this watch.
            let known = self.folders.get(&folder).and_then(|tree| tree.dirs.at(id));
            if known.is_some_and(|known| known.watch().is_some()) {
                // Also when the pool is full: each may have ended.
                self.attend((folder, id), &mut descent, now);
            }
        }
    }

    /// Places watches on the folder's directories that have none, as far as
    /// the budget goes, in the order of [`rank`]. One the system refused is
    /// tried again only after a scan of the `whole` folder.
    fn place_all(&mut self, folder: Folder, whole: bool, now: Duration) {
        let wanted = |(_, why): &(Id, Why)| whole || *why != Why::Refused;
        let Some(tree) = self.folders.get(&folder) else {
            return;
        };
        if !tree.dirs.timed().any(|timed| wanted(&timed)) {
            return;
        }
        let root = Arc::clone(&tree.root);
        let (allowed, why) = match root.top() {
            Ok(top) if self.kernel.reports(&top) => self.allowance(now),
            Ok(_) => (0, Why::Network),
            Err(ResolveError::RootChanged) => {
                self.lose(folder, Lost::Removed);
                return;
            }
            // What disk it is on is not known.
            Err(_) => (0, Why::Refused),
        };
        if allowed > 0
            && let Some(tree) = self.folders.get(&folder)
        {
            let allowed = usize::try_from(allowed).unwrap_or(usize::MAX);
            let timed = tree.dirs.timed().filter(wanted).map(|(id, _)| id);
            let dirs = tree.dirs.in_order(timed).into_iter();
            let dirs = dirs.filter_map(|(id, level)| Some((id, level, tree.dirs.at(id)?.mtime)));
            let next = rank(dirs, allowed);
            let mut descent = Descent::new(&root);
            for id in next {
                if !self.attend((folder, id), &mut descent, now) {
                    break;
                }
            }
        }
        let tree = self.folders.get(&folder).into_iter();
        let left: Vec<Id> = tree
            .flat_map(|tree| tree.dirs.timed())
            .filter(|(_, old)| *old != Why::Refused && *old != why)
            .map(|(id, _)| id)
            .collect();
        for id in left {
            self.time(folder, id, why);
        }
    }

    /// Starts or stops the timer of each folder.
    fn arm(&mut self, now: Duration) {
        for tree in self.folders.values_mut() {
            let timed = tree.dirs.timed().any(|(_, why)| why != Why::New);
            if !timed && !tree.areas.is_owed() {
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
                tree.areas.add(Area::WHOLE, now);
            }
            return;
        }
        // A watch given back or ended can still have events waiting.
        let Some(&(folder, id)) = self.names.get(&event.wd) else {
            return;
        };
        let Some(at) = self.folders.get(&folder).and_then(|tree| tree.at(id)) else {
            return;
        };
        let held = key(at.as_ref()).to_owned();
        let is_root = at.is_none();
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
            tree.dirs.time_all(Why::Refused);
            tree.areas.add(Area::WHOLE, now);
        }
        self.arm(now);
    }

    /// `at` was not read by a scan.
    fn unread(&mut self, folder: Folder, at: Option<IndexPath>, refused: bool, now: Duration) {
        if let Some(tree) = self.folders.get_mut(&folder) {
            tree.areas.unread(at, refused, now);
        }
    }

    /// Has the area's own directory learnt, if a scan of all beneath it read
    /// it and it is not known: it became readable since the directory above
    /// it was listed, and only that one's listing finds it.
    fn learn_base(&mut self, folder: Folder, area: &Area, scan: &Scan, now: Duration) {
        if let Some(tree) = self.folders.get_mut(&folder)
            && let Some(dir) = area.dir.as_ref().filter(|_| area.depth == Depth::Tree)
            && tree.dirs.id(dir.as_str()).is_none()
            && !scan.skipped().iter().any(|s| s.path.as_ref() == Some(dir))
        {
            tree.areas.add(Area::listing(parent_of(dir)), now);
        }
    }

    /// Learns from a scan which directories there are.
    fn learn(&mut self, folder: Folder, area: &Area, scan: &Scan, now: Duration) {
        let Some(tree) = self.folders.get(&folder) else {
            return;
        };
        // Another directory has the name now; the event may be still to come.
        let replaced: Vec<IndexPath> = scan
            .directories()
            .filter(|f| {
                let held = tree.dirs.get(f.path.as_str()).and_then(Known::watch);
                held.is_some_and(|watch| watch.id != f.entry.id)
            })
            .map(|f| f.path)
            .collect();
        for path in replaced {
            self.forget(folder, path.as_str());
        }
        let Some(tree) = self.folders.get_mut(&folder) else {
            return;
        };
        for f in scan.directories() {
            let path = f.path.as_str();
            let mtime = f.entry.mtime;
            tree.areas.found(&f.path, now);
            if let Some(id) = tree.dirs.id(path) {
                let how = tree.dirs.at(id).map(|known| known.how);
                how.and_then(|how| tree.dirs.set(id, Known { mtime, how }));
            } else {
                let how = How::Timed(Why::New);
                tree.dirs.insert(path, Known { mtime, how });
                if area.depth == Depth::Listing {
                    tree.areas.add(Area::tree(Some(f.path)), now);
                }
            }
        }
        // No event tells that a directory on the timer is gone.
        let is_seen = |path: &str| {
            let entry = scan.entry(path);
            entry.is_some_and(|entry| entry.kind == Kind::Directory)
        };
        let base = key(area.dir.as_ref());
        if tree.dirs.timed().next().is_none() {
            return;
        }
        let scanned = match area.depth {
            Depth::Tree => tree.dirs.beneath(base),
            Depth::Listing => tree.dirs.inside(base),
        };
        let mut descent = Descent::new(&tree.root);
        let gone: Vec<String> = scanned
            .filter(|(_, path, known)| {
                known.timed().is_some()
                    && !is_seen(path)
                    && matches!(
                        Self::resolve(&mut descent, tree.named(path.clone()).as_ref()),
                        Err(Placed::Gone | Placed::Foreign)
                    )
            })
            .map(|(_, path, _)| path)
            .collect();
        for key in &gone {
            self.forget(folder, key);
        }
    }
}

/// The directory whose [`key`] is `path`.
fn directory(path: String, policy: NamePolicy) -> Option<IndexPath> {
    (!path.is_empty()).then(|| IndexPath::admitted(path, policy))
}

/// The `most` directories that watches go to, in the order they get them, from
/// their levels and modification times, given in the order of a tree: the
/// shallowest first, then the most recently changed, then by path. Those deeper
/// than [`HELD`] go by path in turns of so many levels.
fn rank(dirs: impl Iterator<Item = (Id, usize, Time)>, most: usize) -> Vec<Id> {
    let mut dirs: Vec<(usize, (Id, usize, Time))> = dirs.enumerate().collect();
    dirs.sort_by_key(|(_, (_, level, mtime))| (*level, Reverse(*mtime)));
    dirs.truncate(most);
    dirs.sort_by_key(|(place, (_, level, _))| {
        if *level <= HELD {
            (*level, 0)
        } else {
            (HELD + level.div_ceil(HELD), *place)
        }
    });
    dirs.into_iter().map(|(_, (id, _, _))| id).collect()
}

impl Watcher for LinuxWatcher {
    fn open(&mut self, folder: Folder, root: Arc<Root>, now: Duration) {
        self.close(folder);
        let mut tree = Tree {
            root,
            dirs: Dirs::default(),
            areas: Areas::default(),
            due: None,
        };
        tree.dirs.insert(
            "",
            Known {
                mtime: Time { secs: 0, nanos: 0 },
                how: How::Timed(Why::New),
            },
        );
        tree.areas.add(Area::WHOLE, now);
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
        if let Some(tree) = self.folders.get_mut(&folder) {
            tree.areas.handed_back(area, scan.is_ok(), now);
        }
        match scan {
            Ok(scan) => {
                if whole {
                    self.renew(folder, now);
                }
                if let Some(tree) = self.folders.get_mut(&folder) {
                    tree.areas.learn_unread(scan, now);
                }
                self.learn_base(folder, area, scan, now);
                self.learn(folder, area, scan, now);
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
                for (id, _) in tree.dirs.timed() {
                    if let Some(path) = tree.dirs.path(id) {
                        let at = directory(path, tree.root.policy());
                        tree.areas.add(Area::listing(at), now);
                    }
                }
                tree.areas.again(now);
            }
            let areas = tree.areas.take(now);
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
            .flat_map(|tree| tree.areas.wake().into_iter().chain(tree.due))
            .min()
    }

    fn problems(&self, folder: Folder) -> Vec<Problem> {
        let count = |why| {
            let timed = self.folders.get(&folder).into_iter();
            let timed = timed.flat_map(|tree| tree.dirs.timed());
            u64::try_from(timed.filter(|(_, of)| *of == why).count()).unwrap_or(u64::MAX)
        };
        let limit = |setting| Problem::WatchLimit {
            setting,
            unwatched: count(Why::Limit(setting)),
        };
        [
            limit(Setting::MaxUserWatches),
            limit(Setting::MaxUserInstances),
            Problem::WatchRefused {
                unwatched: count(Why::Refused),
            },
            Problem::Unreadable {
                unwatched: self.folders.get(&folder).map_or(0, |t| t.areas.refused()),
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

mod dirs;
// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
mod tests;
