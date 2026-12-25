// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Windows' watcher: one read of changes for each folder, which reports all
//! beneath its root (`ReadDirectoryChangesExW`), so there is no limit to keep
//! to and no directory to place a watch on.
//!
//! **No gap.** The first read is under way before the folder is first named,
//! and between two reads the system keeps what happens. So the last scan of
//! an area always begins after what was reported there. A directory that
//! arrives is named with everything beneath it, since of one moved in nothing
//! more is reported; but only once a listing has shown it there.
//!
//! **Overflow.** What does not fit in the buffer is dropped, and the system
//! says so: the whole folder is named.
//!
//! **Names.** A report gives a name as the program that made the change wrote
//! it, perhaps in another case or a short one (`PROGRA~1`), and it may lead
//! elsewhere by now. It is only a hint of where to look: each directory on the
//! way is looked up as its own directory lists it, and opened through the
//! resolver (TM-4). Where that ends early, the last directory reached is
//! named, and what is beneath the hidden directory or another folder's root is
//! left alone.
//!
//! **The root's own rename or removal** is not reported. The root is asked
//! after each report and on the timer whether it is still what and where it
//! was, so a rename is told with the next change in the folder, or within
//! [`TIMED_SCAN`].
//!
//! **What Windows does not tell:** a write, until the program closes the file
//! or the system writes out what it holds of it; one through a mapping of the
//! file's memory, likewise; a write by another name of the file (a hard link)
//! elsewhere; and that a junction became a directory in its place, which looks
//! like any other change to a directory. A scan of the
//! whole folder from time to time is the caller's. What a scan could not read,
//! or left alone as another folder, is on the timer. So is the whole folder on
//! a network disk or one of a file system other than NTFS and `ReFS`, which need
//! not report every change, and where the system refuses the read (its
//! documentation promises the call for NTFS alone).
//!
//! **Threads.** Windows ends a read when the thread that began it ends, and
//! the folder is then named whole. So one thread that lives as long as the
//! watcher should make all the calls that change it.
//!
//! **Removable drives.** The root is held open, so Windows refuses to eject the
//! drive until the folder is closed and its [`Root`] dropped. A drive pulled out
//! loses the folder ([`Lost::Unmounted`]).

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use super::areas::Areas;
use super::hint::{Folder, Lost, Notice, Signal, Watcher};
use super::{Problem, TIMED_SCAN};
use crate::name::{HIDDEN_DIR, IndexPath, is_hidden};
use crate::resolver::{Dir, Kind, ResolveError, Root};
use crate::scan::{Area, Scan, parent_of};

/// What a report says happened at its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum What {
    /// It was made, or renamed or moved to here.
    Arrived,
    /// It was removed, or renamed or moved away.
    Left,
    /// Anything else.
    Changed,
}

/// One change beneath a folder's root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) what: What,
    /// Whether it is about a directory, or a link to one.
    pub(crate) directory: bool,
    /// Whether it is about a link, or another reparse point.
    pub(crate) reparse: bool,
    /// Its path beneath the root, with `\` between names. What is not Unicode
    /// in it is replaced: no such name is one of a folder's.
    pub(crate) path: String,
}

/// What the system tells of a folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Told {
    Report(Report),
    /// Changes were dropped.
    Missed,
    /// It will report no more.
    Ended,
}

/// Why the system does not report a folder's changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Its disk need not report every change.
    Disk,
    /// It refused.
    Refused,
}

/// Whether the error `code` of a call on a root says that its disk is gone: not
/// ready, no such device or not on the network any more (two), the volume was
/// dismounted or changed beneath an open file, no medium or another one, not
/// connected, removed.
pub(crate) const fn is_disk_gone(code: i32) -> bool {
    matches!(code, 21 | 55 | 64 | 433 | 1006 | 1110 | 1112 | 1167 | 1617)
}

/// The system's side of the watcher, which its tests replace or wrap.
pub(crate) trait Reports {
    /// Starts to report what changes beneath `root`: from its return on,
    /// nothing is missed that [`Reports::read`] does not tell of.
    fn open(&mut self, folder: Folder, root: &Root) -> Result<(), Refusal>;
    fn close(&mut self, folder: Folder);
    /// Calls `each` with what was reported; whether more may be waiting.
    fn read(&mut self, each: &mut dyn FnMut(Folder, Told)) -> bool;
    /// The name, raw, that `dir` lists what `name` leads to under; `None` when
    /// it leads to nothing.
    fn listed_as(&self, dir: &Dir, name: &str) -> io::Result<Option<Vec<u8>>>;
    /// How `root`, opened as `folder`, was lost, if it was.
    fn lost(&self, folder: Folder, root: &Root) -> Option<Lost>;
    fn signal(&self) -> Option<Signal<'_>>;
}

/// Where a reported path leads now.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Place {
    /// To this directory of the folder's.
    Here(Option<IndexPath>),
    /// Nowhere, or to a file or a link; this is the last directory on the way.
    Gone(Option<IndexPath>),
    /// Into the hidden directory, another folder, or what no index path names.
    Foreign,
    /// To this directory or beneath it, which cannot be read.
    Refused(Option<IndexPath>),
}

impl Place {
    /// What a refusal of the resolver means, where `gone` is the last
    /// directory on the way and `at` the one refused.
    fn of(e: &ResolveError, gone: Option<IndexPath>, at: Option<IndexPath>) -> Self {
        match e {
            ResolveError::NotFound | ResolveError::NotADirectory | ResolveError::Symlink => {
                Self::Gone(gone)
            }
            ResolveError::NestedFolder
            | ResolveError::HiddenDirectory
            | ResolveError::Special
            | ResolveError::Unstorable(_)
            | ResolveError::OtherFileSystem => Self::Foreign,
            _ => Self::Refused(at),
        }
    }
}

/// The directory above the reported path `path`; `None` is the root.
fn above(path: &str) -> Option<&str> {
    path.rsplit_once('\\').map(|(above, _)| above)
}

/// How much the reports of one folder may cost to look up in one poll
/// ([`LookUps::opened`]), until the whole folder is named instead: looking up
/// names is not worth more than a scan.
const MAX_OPENED: usize = 8192;

/// The looking up of one folder's reported paths, in one poll.
struct LookUps<'a> {
    system: &'a dyn Reports,
    root: &'a Root,
    /// What was found, by path.
    places: HashMap<String, Place>,
    /// How many directories were opened, or paths asked for in `places` in vain.
    opened: usize,
}

impl LookUps<'_> {
    /// Where `path` leads. It is walked down once, each directory opened in the
    /// one above, so a deep path costs no more than its depth.
    fn place(&mut self, path: Option<&str>) -> Place {
        let mut known = path;
        let mut at = None;
        while let Some(part) = known {
            match self.places.get(part) {
                Some(Place::Here(here)) => {
                    at.clone_from(here);
                    break;
                }
                Some(ends) => return ends.clone(),
                None => {
                    self.opened = self.opened.saturating_add(1);
                    known = above(part);
                }
            }
        }
        let path = path.unwrap_or_default();
        let mut end = known.map_or(0, |known| known.len().saturating_add(1));
        let rest = path.get(end..).unwrap_or_default();
        if rest.is_empty() {
            return Place::Here(at);
        }
        let depth = at.as_ref().map_or(0, |at| at.names().count());
        self.opened = self.opened.saturating_add(depth);
        let dir = match &at {
            Some(at) => self.root.dir(at),
            None => self.root.top(),
        };
        let mut dir = match dir {
            Ok(dir) => dir,
            Err(e) => return Place::of(&e, at.as_ref().and_then(parent_of), at),
        };
        for name in rest.split('\\') {
            end = end.saturating_add(name.len());
            let found = self.step(&dir, at.as_ref(), name);
            let place = match &found {
                Ok((_, path)) => Place::Here(Some(path.clone())),
                Err(ends) => ends.clone(),
            };
            let part = path.get(..end).unwrap_or(path);
            self.places.insert(part.to_owned(), place);
            end = end.saturating_add(1);
            match found {
                Ok((next, path)) => {
                    dir = next;
                    at = Some(path);
                }
                Err(ends) => return ends,
            }
        }
        Place::Here(at)
    }

    /// The directory that `name` in `dir`, which is `at`, leads to; else how it
    /// ends there.
    fn step(
        &mut self,
        dir: &Dir,
        at: Option<&IndexPath>,
        name: &str,
    ) -> Result<(Dir, IndexPath), Place> {
        self.opened = self.opened.saturating_add(1);
        let raw = match self.system.listed_as(dir, name) {
            Ok(Some(raw)) => raw,
            Ok(None) => return Err(Place::Gone(at.cloned())),
            Err(_) => return Err(Place::Refused(at.cloned())),
        };
        let policy = self.root.policy();
        let named = policy.from_disk(&raw).and_then(|name| {
            let path = match at {
                Some(at) => at.join(&name)?,
                None => policy.index_path(name.as_str())?,
            };
            Ok((name, path))
        });
        let Ok((name, path)) = named else {
            return Err(Place::Foreign);
        };
        match self.root.enter(dir, &name) {
            Ok(dir) => Ok((dir, path)),
            Err(e) => Err(Place::of(&e, at.cloned(), Some(path))),
        }
    }
}

/// One folder.
#[derive(Debug)]
struct Tree {
    root: Arc<Root>,
    areas: Areas,
    /// Why the whole of it is on the timer.
    timed: Option<Refusal>,
    /// Its directories, the root among them, as the last scan of all of it
    /// found them.
    directories: u64,
    /// When the timer runs out.
    due: Duration,
}

/// Windows' [`Watcher`]. See the module for which thread is to call it.
pub struct WindowsWatcher {
    system: Box<dyn Reports + Send>,
    folders: BTreeMap<Folder, Tree>,
    /// The last read stopped early.
    more: bool,
    lost: Vec<Notice>,
}

impl std::fmt::Debug for WindowsWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsWatcher")
            .field("folders", &self.folders.len())
            .finish_non_exhaustive()
    }
}

#[cfg(windows)]
impl Default for WindowsWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsWatcher {
    /// A watcher with no folder.
    #[cfg(windows)]
    #[must_use]
    pub fn new() -> Self {
        Self::on(Box::new(crate::resolver::windows::changes::System::new()))
    }

    fn on(system: Box<dyn Reports + Send>) -> Self {
        Self {
            system,
            folders: BTreeMap::new(),
            more: false,
            lost: Vec::new(),
        }
    }

    /// Asks the root of `folder` whether it is still what and where it was;
    /// whether the folder is lost.
    fn check(&mut self, folder: Folder) -> bool {
        let Some(tree) = self.folders.get(&folder) else {
            return true;
        };
        let Some(how) = self.system.lost(folder, &tree.root) else {
            return false;
        };
        self.close(folder);
        self.lost.push(Notice::Lost { folder, how });
        true
    }

    /// Takes in the reports of one folder, all of them read before the first
    /// is looked up: what a path leads to now is what a scan would find.
    fn take_in(&mut self, folder: Folder, reports: &[Report], now: Duration) {
        let Some(tree) = self.folders.get_mut(&folder) else {
            return;
        };
        let mut look = LookUps {
            system: &*self.system,
            root: &tree.root,
            places: HashMap::new(),
            opened: 0,
        };
        for report in reports {
            if tree.areas.is_whole_since(now) {
                return;
            }
            if look.opened > MAX_OPENED {
                tree.areas.add(Area::WHOLE, now);
                return;
            }
            // Only that something in it changed, which has a report of its own.
            if report.what == What::Changed && report.directory && !report.reparse {
                continue;
            }
            let path = report.path.as_str();
            // This program's own, but for the hidden directory itself, which
            // the check of the root saw to. A short name may be another's, and
            // is looked up.
            let first = path.split('\\').next();
            if first.is_some_and(|name| name.eq_ignore_ascii_case(HIDDEN_DIR)) {
                continue;
            }
            let mut dir = above(path);
            // Another folder begins or ends here: its directory is another
            // one's, or this one's again. What happened there meanwhile was
            // left alone, so nothing but this names it.
            let marker = dir.is_some() && path.rsplit('\\').next().is_some_and(is_hidden);
            if marker {
                if let Place::Here(at) | Place::Refused(at) = look.place(dir) {
                    tree.areas.arrived(at, now);
                }
                dir = dir.and_then(above);
            }
            match look.place(dir) {
                Place::Here(at) | Place::Gone(at) => tree.areas.add(Area::listing(at), now),
                Place::Foreign => {}
                // The scan finds whether it still is, and keeps count of it.
                Place::Refused(at) => tree.areas.arrived(at, now),
            }
            if report.what == What::Arrived && report.directory && !marker {
                match look.place(Some(path)) {
                    Place::Here(at) | Place::Refused(at) => tree.areas.arrived(at, now),
                    Place::Gone(_) | Place::Foreign => {}
                }
            }
        }
    }

    /// The timer of `folder` ran out.
    fn timer(&mut self, folder: Folder, now: Duration) {
        if self.check(folder) {
            return;
        }
        let Some(tree) = self.folders.get_mut(&folder) else {
            return;
        };
        tree.due = now.saturating_add(TIMED_SCAN);
        if tree.timed == Some(Refusal::Refused) {
            tree.timed = self.system.open(folder, &tree.root).err();
            // Also when it reports again: what happened until now it missed.
            tree.areas.add(Area::WHOLE, now);
        } else if tree.timed.is_some() {
            tree.areas.add(Area::WHOLE, now);
        }
        tree.areas.again(now);
    }
}

impl Watcher for WindowsWatcher {
    fn open(&mut self, folder: Folder, root: Arc<Root>, now: Duration) {
        self.close(folder);
        // Before the folder is named, so that the scan finds what happened
        // until then, and what happens from then on is reported.
        let timed = self.system.open(folder, &root).err();
        let mut areas = Areas::default();
        areas.add(Area::WHOLE, now);
        let tree = Tree {
            root,
            areas,
            timed,
            directories: 1,
            due: now.saturating_add(TIMED_SCAN),
        };
        self.folders.insert(folder, tree);
    }

    fn close(&mut self, folder: Folder) {
        self.system.close(folder);
        self.folders.remove(&folder);
        self.lost
            .retain(|n| !matches!(n, Notice::Lost { folder: f, .. } if *f == folder));
        if self.folders.is_empty() {
            self.more = false;
        }
    }

    fn signal(&self) -> Option<Signal<'_>> {
        self.system.signal()
    }

    fn scanned(
        &mut self,
        folder: Folder,
        area: &Area,
        scan: Result<&Scan, &ResolveError>,
        now: Duration,
    ) {
        let Some(tree) = self.folders.get_mut(&folder) else {
            return;
        };
        tree.areas.handed_back(area, scan.is_ok(), now);
        match scan {
            Ok(scan) => {
                tree.areas.learn_unread(scan, now);
                let directories = || {
                    let found = scan.found().iter();
                    found.filter(|f| f.entry.kind == Kind::Directory)
                };
                for f in directories() {
                    tree.areas.found(&f.path, now);
                }
                if *area == Area::WHOLE {
                    let count = u64::try_from(directories().count()).unwrap_or(u64::MAX);
                    tree.directories = count.saturating_add(1);
                }
            }
            Err(e) => {
                let changed = matches!(e, ResolveError::RootChanged);
                tree.areas.unread(area.dir.clone(), !changed, now);
                // It may be a scan of the root the folder had before it was
                // opened again.
                if changed {
                    self.check(folder);
                }
            }
        }
    }

    fn poll(&mut self, now: Duration) -> Vec<Notice> {
        let mut told: BTreeMap<Folder, Vec<Told>> = BTreeMap::new();
        self.more = self
            .system
            .read(&mut |folder, what| told.entry(folder).or_default().push(what));
        for (folder, told) in told {
            if self.check(folder) {
                continue;
            }
            if let Some(tree) = self.folders.get_mut(&folder)
                && (told.contains(&Told::Missed) || told.contains(&Told::Ended))
            {
                if told.contains(&Told::Ended) {
                    tree.timed = Some(Refusal::Refused);
                }
                tree.areas.add(Area::WHOLE, now);
                continue;
            }
            let reports: Vec<Report> = told
                .into_iter()
                .filter_map(|told| match told {
                    Told::Report(report) => Some(report),
                    Told::Missed | Told::Ended => None,
                })
                .collect();
            self.take_in(folder, &reports, now);
        }
        let due: Vec<Folder> = self
            .folders
            .iter()
            .filter(|(_, tree)| tree.due <= now)
            .map(|(&folder, _)| folder)
            .collect();
        for folder in due {
            self.timer(folder, now);
        }
        let mut notices = std::mem::take(&mut self.lost);
        for (&folder, tree) in &mut self.folders {
            let areas = tree.areas.take(now).into_iter();
            notices.extend(areas.map(|area| Notice::Scan { folder, area }));
        }
        notices
    }

    fn wake(&self) -> Option<Duration> {
        if self.more || !self.lost.is_empty() {
            return Some(Duration::ZERO);
        }
        self.folders
            .values()
            .flat_map(|tree| tree.areas.wake().into_iter().chain([tree.due]))
            .min()
    }

    fn problems(&self, folder: Folder) -> Vec<Problem> {
        let Some(tree) = self.folders.get(&folder) else {
            return Vec::new();
        };
        let unwatched = tree.directories;
        let timed = tree.timed.map(|why| match why {
            Refusal::Disk => Problem::NetworkDisk { unwatched },
            Refusal::Refused => Problem::WatchRefused { unwatched },
        });
        let unwatched = tree.areas.refused();
        let unreadable = (unwatched > 0).then_some(Problem::Unreadable { unwatched });
        timed.into_iter().chain(unreadable).collect()
    }
}

// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
mod tests;
