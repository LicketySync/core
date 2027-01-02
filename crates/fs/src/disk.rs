// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One folder on a real disk, as the engine asks for it: the contract of
//! `licketysync_engine::disk` over the [`Writer`], the resolver and the
//! [scan](mod@crate::scan) (`threat-model.md` TM-4, TM-35).
//!
//! [`FolderDisk::ask`] queues a request, and [`FolderDisk::poll`] does the next
//! thing there is to do and returns what the engine is to hear. It blocks while
//! the disk works, so each folder's runs on a thread of its own, and one on a
//! drive that hangs keeps no other waiting. Requests and reports take turns.
//!
//! **Which folder.** [`FolderDisk::mark`] marks a directory as a folder's, once,
//! when the person chooses it; the [`Marker`] is the file `folder` in the hidden
//! directory and holds the folder's ID and values that only this device knows.
//! Without it nothing in the directory is changed, and the folder is
//! gone ([`Trouble::Gone`]), never empty: an empty mount point must not read as
//! every file deleted. Before each request and each scan, the path must
//! still lead to the root that is held open; before and after each scan, before
//! each change and report, and after each look and read, the marker must be
//! there, with the [`Tag`] last told or given: with another, the directory is a copy or
//! was put back from a backup, and the folder is gone, to be opened anew.
//!
//! **After a start** the engine hears that the folder is there, and the tag its
//! marker has, before anything in it is touched: nothing is put in order, told or
//! changed until a request to change that tag ([`Action::Mark`]) says that the
//! engine knows it. Only the hidden directory is closed to other users before. So
//! does a folder begin that comes back with a tag that is neither of the last two
//! so named.
//!
//! **Whose.** A folder in use by another process stays closed, and so does one
//! with an ignore file (`.syncignore`) anywhere in it, since nothing applies its
//! rules yet and what they leave out would be sent to the others. The engine
//! hears which it is, and [`FolderDisk::barred`] says at which path; each
//! [`FolderDisk::scan`] tries it again.
//!
//! **An empty folder.** [`FolderDisk::is_bare`] says whether the folder held
//! nothing at all when the disk last told of a path that is gone. Files that were
//! there before may then be missing for another reason than that a person deleted
//! them.
//!
//! **Reports.** The disk looks for changes when it is told to: whoever runs it
//! calls [`FolderDisk::scan`] for each area a watcher of [`FolderDisk::root`]
//! names, on a timer for the whole folder, and again soon for what
//! [`FolderDisk::doubts`] names. The first scan, as the folder opens, is the
//! disk's own.
//!
//! **A listing** ([`Action::List`]) is a scan of its own whose pages are kept in
//! memory until the last is asked for. It hides what a scan skips and every
//! path whose file is out of place, so that neither reads as gone. That is
//! about 30 MB for 100 000 files, besides the 15 MB for what was told of them. After
//! more events than are kept one by one, their paths are kept once more.
//!
//! **What was saved a moment ago** is answered [`Delay::Busy`]: a second save
//! within the grain of the file system's times would leave them as they are.
//! That grain is taken to be 0.1 seconds, and 2 seconds where the
//! times are whole seconds.
//!
//! What remains:
//! - a file moved into a directory whose own name no record can hold is not told
//!   of ([`Page::misfits`]) and reads as deleted; so does any renamed to such a
//!   name where the file system does not say when a file was made;
//! - after more events than are kept one by one ([`FolderDisk::event`]), and while
//!   there is a link or a closed directory in the folder, each new file is
//!   reported as named by an event, and so read once more, until this program
//!   starts again;
//! - a save after a change of the clock, or on a server whose clock differs,
//!   can still fall within that grain unseen; so can a write
//!   through memory that is shared, whose time the system may set later;
//! - an access control list or a group that a directory, or a file already
//!   reported, is given in the same tick of the clock as the last look goes
//!   unseen until it changes again, if its mode stays;
//! - each read of a file's last byte and each look that finds nothing or a
//!   directory flushes on its own, which is slow for the first scan of a large
//!   folder;
//! - a file whose flush failed is not read before it is saved again or this
//!   program starts again: the next flush may say that lost bytes are there.
//!   A directory whose flush failed is flushed again, which may say the same;
//! - a held file that cannot go back, since its directory is away, or may be
//!   another and the file has a second name or cannot be read
//!   ([`Why::NoDirectory`]) or since it is another user's
//!   ([`Why::OtherOwner`]), goes to the archive, and the engine, told that nobody
//!   deleted it, puts the path back. If the program ends before the engine has
//!   heard and saved that, the path reads as deleted at the next start;
//! - where it is not known which path such a file was at ([`Why::NoNote`]), what
//!   is gone from any path reads as [`Seen::Unseen`], until this program starts
//!   again;
//! - one refusal to move a file without replacing another
//!   ([`Trouble::NoSafeMove`]) stops incoming files until the folder opens
//!   again;
//! - where times are whole seconds, a file placed and then saved with the same
//!   size within the second of its own time reads as the one placed; so does one
//!   saved so in the same tick as it is placed, by a program that puts its time back;
//! - a folder whose marker is there but whose files are all gone reads as every
//!   file deleted, on the other devices too: the engine does not hear of
//!   [`FolderDisk::is_bare`];
//! - an ignore file is found by the scans and listings of the directories it is
//!   for and by what names it, not by each look and read: a file it leaves out may
//!   be told first if an event names that alone, or if an editor that saves the
//!   ignore file has removed the old one while a scan looks for it. In a
//!   directory whose permissions forbid it none is found, but nothing beneath one
//!   is told either;
//! - one directory in which the look for an ignore file fails, as on a failing
//!   disk, closes the whole folder ([`Barred::Unchecked`]);
//! - on FAT, a file placed at a name with a dot at the end gets the name without
//!   it, which then reads as a file of its own;
//! - some looks list the directory, the square of its size for all that is in a
//!   large one: at a missing name that is not ASCII; at a name with no ASCII
//!   letter or digit, with a `~`, with a dot at the end or of nearly 255 bytes;
//!   and at every name where the file system ignores case (macOS);
//! - a folder that cannot be written to is not read either if it has to be put
//!   in order first: what a crash left held would read as deleted.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io::ErrorKind;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use licketysync_engine::disk::{
    Action, Delay, Disk, DiskEvent, Displaced, MAX_READ, New, Old as Expected, Outcome, Page,
    Refusal, Request, Seen, Stamp, Tag, Ticket, Trouble, Walk,
};
use licketysync_keys::{FolderId, RecordHash};

use crate::name::{IndexPath, NamePolicy};
use crate::resolver::{
    Entry, Kind, Lock, Marker, OpenError, ResolveError, Root, Time, joined, lies_in_folder,
    read_at, sync_file,
};
use crate::scan::{Area, Depth, Scan, Skip, scan_area};
use crate::writer::{Attributes, NotPlaced, Old, Origin, Placed, Settled, Versioning, Why};
use crate::writer::{WriteError, Writer};

mod news;
mod rules;
mod sight;
mod temps;
// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
mod tests;

use news::{Marks, News, Told};
use rules::{is_rules, may_be_rules};
use sight::{Here, Sight, sight, stamp};
use temps::Temps;

/// How many levels a path may have for something to be placed there. A record
/// of 4 KB can name 2 048, and each directory on the way costs its own path's
/// memory (TM-22).
const MAX_LEVELS: usize = 128;

/// The most listings that [`FolderDisk::doubts`] asks for; else the whole folder.
const MAX_DOUBTS: usize = 256;

/// The grain of a file's times, in nanoseconds; and of those that are whole
/// seconds.
const GRAIN: i64 = 100_000_000;
const COARSE_GRAIN: i64 = 2_000_000_000;

/// The wall clock, by which the file system sets the times of files.
pub type Clock = Box<dyn Fn() -> Time + Send>;

/// The system's wall clock.
pub fn system_clock() -> Clock {
    Box::new(|| {
        let now = std::time::SystemTime::now();
        let since = now.duration_since(std::time::UNIX_EPOCH);
        since.map_or(Time { secs: 0, nanos: 0 }, |since| Time {
            secs: i64::try_from(since.as_secs()).unwrap_or(i64::MAX),
            nanos: since.subsec_nanos(),
        })
    })
}

/// What is not forgotten when the folder closes, before a restart.
#[derive(Debug, Default)]
struct Kept {
    /// The files whose flush failed, by inode, with the size and the time of
    /// change of their content.
    unflushed: BTreeMap<u128, (u64, Time)>,
    /// Any path may be empty though nobody deleted what was there.
    all_lost: bool,
    /// The paths whose file went to the archive since it could not go back
    /// ([`Why::NoDirectory`], [`Why::OtherOwner`]), of which the engine has yet
    /// to hear that nobody deleted it. It keeps that, so it hears it once, and
    /// then the truth: at a path that stays unseen it puts nothing.
    untold: BTreeSet<String>,
    /// The paths that events named, while the folder is closed.
    marks: Marks,
}

impl Kept {
    /// Whether nothing at `path` is no deletion.
    fn is_lost(&self, path: &str) -> bool {
        self.all_lost || self.untold.contains(path)
    }

    /// Something is at `path`.
    fn is_there(&mut self, path: &str) {
        self.untold.remove(path);
    }
}

/// What there is while the folder is open.
#[derive(Debug)]
struct Open {
    root: Arc<Root>,
    writer: Writer,
    temps: Temps,
    news: News,
    /// The paths whose file is still held, out of place.
    stuck: BTreeSet<String>,
    /// A file is held that may be any path's.
    all_stuck: bool,
    kept: Kept,
    /// The walk whose pages the engine asks for (`engine::disk`, item 13).
    walk: Option<Walk<Entry>>,
    /// No scan of the whole folder has ended since it opened.
    scan_due: bool,
    /// What the engine is told by the last look; `None` for an absence.
    saw: Option<Told>,
    /// What [`Open::refused`] found just after the refusal.
    evidence: Option<u64>,
    /// The marker's tag, and the one it is getting: it may have either.
    tag: Tag,
    next_tag: Option<Tag>,
    /// Kept while the folder is open; last, so that it goes after all else.
    _lock: Lock,
}

/// What the engine was told of the folder as a whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Said {
    Nothing,
    /// What is wrong with it; or its tag, while the engine has yet to name it.
    Stands(Option<Trouble>, Option<Tag>),
}

/// Why a folder that is there stays closed, for the person to put right.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Barred {
    /// Another process has it open.
    InUse,
    /// There is an ignore file at this path, whose rules nothing applies yet. Once
    /// it is gone, what it leaves out goes to everyone. Where its own path is too
    /// long, this is the directory it is in.
    IgnoreFile(IndexPath),
    /// Whether there is an ignore file at this path cannot be told: the disk may be
    /// failing.
    Unchecked(IndexPath),
}

impl Barred {
    /// What the engine hears of it.
    const fn trouble(&self) -> Trouble {
        match self {
            Self::InUse => Trouble::InUse,
            Self::IgnoreFile(_) => Trouble::IgnoreFile,
            Self::Unchecked(_) => Trouble::Unchecked,
        }
    }
}

/// Prints no path (TM-6).
impl fmt::Debug for Barred {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InUse => "InUse",
            Self::IgnoreFile(_) => "IgnoreFile(..)",
            Self::Unchecked(_) => "Unchecked(..)",
        })
    }
}

/// What [`Open::walk_of`] found, and whether that is nothing at all in the whole
/// folder; or the ignore file that bars it.
type Walked = Result<Result<(Walk<Entry>, bool), Barred>, ResolveError>;

/// One folder's files on this device's disk (module documentation).
pub struct FolderDisk {
    folder: FolderId,
    marker: Marker,
    path: PathBuf,
    policy: NamePolicy,
    clock: Clock,
    requests: VecDeque<(Ticket, Request)>,
    open: Option<Open>,
    /// Of when it was last open.
    kept: Kept,
    /// It was closed, and what the engine was told forgotten, since the engine
    /// last heard that it is gone.
    lapsed: bool,
    trouble: Option<Trouble>,
    /// The tags with which the folder is opened: those of the last
    /// [`Action::Mark`] that named the one there.
    accepted: Option<[Tag; 2]>,
    /// The tag the folder has, if it is closed only for not being one of those.
    offered: Option<Tag>,
    /// Why it is closed, if the person can end that.
    barred: Option<Barred>,
    /// Nothing was in the folder ([`FolderDisk::is_bare`]).
    bare: bool,
    /// How the folder stood when the engine was last told, if it was.
    said: Said,
    /// A report comes before the next request.
    report_first: bool,
}

/// Prints no path and no folder ID (TM-6).
impl fmt::Debug for FolderDisk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderDisk")
            .field("trouble", &self.trouble)
            .field("requests", &self.requests.len())
            .finish_non_exhaustive()
    }
}

impl Disk for FolderDisk {
    fn ask(&mut self, ticket: Ticket, request: Request) {
        self.requests.push_back((ticket, request));
    }
}

/// How a folder stands whose root cannot be opened.
fn trouble_of(e: &OpenError) -> Trouble {
    match e {
        OpenError::HiddenNotOwned | OpenError::HiddenWritable => Trouble::NotPrivate,
        OpenError::Io(e) if e.kind() == ErrorKind::ReadOnlyFilesystem => Trouble::ReadOnly,
        // The last three: only of a directory not marked yet.
        OpenError::Hidden
        | OpenError::Unmarked
        | OpenError::Io(_)
        | OpenError::InFolder
        | OpenError::HoldsFolder(_)
        | OpenError::HoldsIgnoreFile => Trouble::Gone,
    }
}

/// All of a scan of `area`: nothing is ignored.
fn scan_all(root: &Root, area: &Area) -> Result<Scan, ResolveError> {
    scan_area(root, area, &|_: &IndexPath, _| false)
}

/// Why a directory not marked yet, in which `scan` found this, cannot be marked.
fn unfit(scan: &Scan) -> Option<OpenError> {
    scan.skipped()
        .iter()
        .find_map(|skipped| match &skipped.why {
            Skip::NestedFolder => {
                let dir = skipped.dir.as_ref().map_or("", IndexPath::as_str);
                Some(OpenError::HoldsFolder(joined(dir, &skipped.raw)))
            }
            // It may be readable another time; the person can choose again.
            Skip::Unreadable(ResolveError::Io(e)) if e.kind() != ErrorKind::PermissionDenied => {
                Some(OpenError::Io(e.kind().into()))
            }
            _ => None,
        })
}

/// Whether `scan`, of `area`, says that nothing is in the folder.
fn is_empty(area: &Area, scan: &Scan) -> bool {
    area.dir.is_none() && scan.found().next().is_none() && scan.skipped().is_empty()
}

/// What is wrong with the whole folder, if that is why something failed.
const fn trouble_in(e: &WriteError) -> Option<Trouble> {
    match e {
        WriteError::Path(ResolveError::RootChanged) => Some(Trouble::Gone),
        WriteError::Path(ResolveError::HiddenNotPrivate) => Some(Trouble::NotPrivate),
        WriteError::ReadOnly => Some(Trouble::ReadOnly),
        WriteError::NoSafeMove => Some(Trouble::NoSafeMove),
        _ => None,
    }
}

/// The answer that a failure is; what the path holds is not in it.
fn refusal(e: &WriteError) -> Outcome {
    Outcome::Cannot(match e {
        WriteError::StageChanged => Refusal::Incomplete,
        WriteError::NoSpace => return Outcome::Later(Delay::Full),
        WriteError::TooLarge => Refusal::TooLarge,
        WriteError::ReadOnly => Refusal::ReadOnly,
        WriteError::Denied => Refusal::Denied,
        WriteError::NoSafeMove => Refusal::NoSafeMove,
        WriteError::Path(ResolveError::Unstorable(_)) => Refusal::Name,
        WriteError::NotEmpty
        | WriteError::OtherFileSystem
        | WriteError::Path(
            ResolveError::Symlink
            | ResolveError::NotADirectory
            | ResolveError::Special
            | ResolveError::NestedFolder
            | ResolveError::HiddenDirectory,
        ) => Refusal::Occupied,
        WriteError::Path(ResolveError::RootChanged) => return Outcome::Later(Delay::Gone),
        WriteError::Changed(_) => return Outcome::Later(Delay::Busy),
        _ => return Outcome::Later(Delay::Io),
    })
}

/// Whether a file with the times of `entry` can be saved again at `now`, or
/// was, without a change of them.
fn is_fresh(entry: &Entry, now: Time) -> bool {
    let coarse = entry.mtime.nanos == 0 && entry.ctime.nanos == 0;
    let grain = if coarse { COARSE_GRAIN } else { GRAIN };
    let age = sight::nanos(now).saturating_sub(sight::nanos(entry.ctime));
    age.unsigned_abs() < grain.unsigned_abs()
}

/// The path a request is about, and whether it changes it.
fn about(action: &Action) -> Option<(&str, bool)> {
    match action {
        Action::Look { path } | Action::Read { path, .. } => Some((path, false)),
        Action::Place { path, .. } | Action::Archive { path, .. } | Action::Remove { path, .. } => {
            Some((path, true))
        }
        Action::Fill { .. } | Action::Drop { .. } | Action::List { .. } | Action::Mark { .. } => {
            None
        }
    }
}

impl FolderDisk {
    /// The files beneath `path` of `marker`'s folder, a directory that was
    /// [marked](FolderDisk::mark) with it.
    /// Nothing is done before the first [`FolderDisk::poll`].
    ///
    /// Only one may have a folder open at a time ([`Writer`]): another finds it
    /// locked ([`Barred::InUse`]), but where [`Root::lock`] cannot lock.
    #[must_use]
    pub fn new(marker: Marker, path: PathBuf, policy: NamePolicy, clock: Clock) -> Self {
        Self {
            folder: marker.folder(),
            marker,
            path,
            policy,
            clock,
            requests: VecDeque::new(),
            open: None,
            kept: Kept::default(),
            lapsed: false,
            trouble: None,
            accepted: None,
            offered: None,
            barred: None,
            bare: false,
            said: Said::Nothing,
            report_first: false,
        }
    }

    /// Marks the directory `path` as its folder's, since the person chose it:
    /// not for a folder that was there before and has lost its marker, whose
    /// files would read as deleted. One already marked so stays as it is.
    /// All that is in the directory is looked at first, so this takes as long as
    /// a scan.
    ///
    /// # Errors
    /// [`OpenError::InFolder`] and [`OpenError::HoldsFolder`]: one directory would
    /// be in two folders. [`OpenError::HoldsIgnoreFile`]. Else as [`Root::mark`]'s.
    /// Nothing is changed by any of the three.
    pub fn mark(marker: &Marker, path: &Path, policy: NamePolicy) -> Result<(), OpenError> {
        let dir = Root::open_root(path)?;
        Self::may_mark(marker, &dir, policy)?;
        // The path may lead elsewhere since.
        let root = Root::unmarked(Root::reopen(&dir)?, policy, marker)?;
        if root.is_at(path) != Some(true) {
            return Err(OpenError::Io(ErrorKind::ResourceBusy.into()));
        }
        Self::mark_open(marker, &dir, policy)
    }

    /// The first half of [`FolderDisk::mark`], for a directory that is open
    /// already: looks at all that is in it, and changes nothing.
    ///
    /// # Errors
    /// As [`FolderDisk::mark`]'s, but for those of a `.licketysync` of its own.
    pub fn may_mark(marker: &Marker, dir: impl AsFd, policy: NamePolicy) -> Result<(), OpenError> {
        let root = Root::unmarked(Self::beneath_none(dir)?, policy, marker)?;
        let refused = |e| OpenError::Io(std::io::Error::other(e));
        let scan = scan_all(&root, &Area::WHOLE).map_err(refused)?;
        if let Some(why) = unfit(&scan) {
            return Err(why);
        }
        match rules::of_scan(&root, &Area::WHOLE, &scan) {
            None => Ok(()),
            Some(Barred::IgnoreFile(_)) => Err(OpenError::HoldsIgnoreFile),
            Some(_) => Err(OpenError::Io(ErrorKind::Other.into())),
        }
    }

    /// The second half: marks the directory `dir`, wherever its path leads by
    /// now. What is in it is not looked at again.
    ///
    /// # Errors
    /// [`OpenError::InFolder`], and as [`Root::mark`]'s.
    pub fn mark_open(marker: &Marker, dir: impl AsFd, policy: NamePolicy) -> Result<(), OpenError> {
        Root::mark_in(Self::beneath_none(dir)?, policy, marker).map(drop)
    }

    /// The directory `dir`, if it lies in no folder.
    fn beneath_none(dir: impl AsFd) -> Result<OwnedFd, OpenError> {
        let dir = Root::reopen(dir)?;
        if lies_in_folder(dir.as_fd()).map_err(OpenError::Io)? {
            return Err(OpenError::InFolder);
        }
        Ok(dir)
    }

    /// Why the folder stays closed, if it is there and the person can put that
    /// right; the engine hears why (`Trouble`).
    #[must_use]
    pub const fn barred(&self) -> Option<&Barred> {
        self.barred.as_ref()
    }

    /// Whether the folder held nothing but its hidden directory when this disk
    /// last looked: before each report and answer that a path is absent, and in
    /// each scan of the whole folder and each listing.
    #[must_use]
    pub const fn is_bare(&self) -> bool {
        self.bare
    }

    /// Does the next thing there is to do, and returns what the engine is to
    /// hear of it: how the folder stands, before all else and whenever it
    /// changes, the answer to the oldest request, or a report. `None` when
    /// there is nothing to do.
    pub fn poll(&mut self) -> Option<DiskEvent> {
        if self.said == Said::Nothing && self.open.is_none() {
            self.reopen();
        }
        loop {
            let now = self.stands();
            if let Said::Stands(trouble, offered) = now
                && now != self.said
            {
                self.said = now;
                let closed = trouble.is_some_and(Trouble::closes);
                self.lapsed &= !closed && self.open.is_none() && offered.is_none();
                let open = self.open.as_ref().filter(|_| !closed);
                return Some(DiskEvent::Folder {
                    folder: self.folder,
                    trouble,
                    tag: open.map(|o| o.tag).or(offered),
                });
            }
            if self.report_first || self.requests.is_empty() {
                self.report_first = false;
                if let Some(event) = self.report() {
                    return Some(event);
                }
                if self.stands() != self.said {
                    continue;
                }
            }
            let (ticket, request) = self.requests.pop_front()?;
            self.report_first = true;
            let outcome = self.answer(request);
            return Some(DiskEvent::Answer { ticket, outcome });
        }
    }

    /// How the folder stands, as the engine is to hear it. After any time closed
    /// it hears that the folder was gone, however short that was: then it looks
    /// at every path anew, and what went meanwhile is found.
    fn stands(&self) -> Said {
        let gone = Said::Stands(Some(Trouble::Gone), None);
        let heard = match self.said {
            Said::Nothing => true,
            Said::Stands(trouble, _) => trouble.is_some_and(Trouble::closes),
        };
        let is_there = self.open.is_some() || self.offered.is_some();
        if self.lapsed && is_there && !heard {
            gone
        } else {
            Said::Stands(self.trouble, self.offered)
        }
    }

    /// Looks for changes in `area`; what there is to report comes from
    /// [`FolderDisk::poll`]. A folder in trouble is tried again first. What was
    /// found is for the watcher of [`FolderDisk::root`].
    ///
    /// # Errors
    /// [`ResolveError::RootChanged`]: the folder is closed, or was opened just now
    /// and scanned whole. Any other: nothing can be said of `area`, and the
    /// folder stays open.
    pub fn scan(&mut self, area: &Area) -> Result<Scan, ResolveError> {
        if self.open.is_none() {
            self.reopen();
            return Err(ResolveError::RootChanged);
        }
        self.look_over(area)
    }

    /// [`FolderDisk::scan`] of an open folder.
    fn look_over(&mut self, area: &Area) -> Result<Scan, ResolveError> {
        if !self.is_present() {
            // It may only be that this cannot be told now.
            return Err(match self.open {
                Some(_) => ResolveError::Io(ErrorKind::Other.into()),
                None => ResolveError::RootChanged,
            });
        }
        if !self.is_own() {
            return Err(ResolveError::RootChanged);
        }
        if self.trouble.is_some() {
            self.probe();
        }
        let now = (self.clock)();
        let open = self.open.as_mut().ok_or(ResolveError::RootChanged)?;
        open.settle(now);
        let root = &open.root;
        let scanned = scan_all(root, area).map(|scan| (rules::of_scan(root, area, &scan), scan));
        let bare = scanned.as_ref().is_ok_and(|(_, scan)| is_empty(area, scan));
        self.count_after(bare);
        // The files may be another state's by now.
        if !self.is_own() {
            return Err(ResolveError::RootChanged);
        }
        let open = self.open.as_mut().ok_or(ResolveError::RootChanged)?;
        match scanned {
            Ok((Some(barred), _)) => {
                self.bar(barred);
                Err(ResolveError::RootChanged)
            }
            Ok((None, scan)) => {
                let whole = *area == Area::WHOLE;
                open.scan_due &= !whole;
                open.news.scanned(area, &scan);
                let root = &open.root;
                let evidence = |path: &str| {
                    let path = root.policy().index_path(path);
                    path.map_or(0, |path| sight::evidence(root, &path))
                };
                open.news.retry(area, now, evidence);
                Ok(scan)
            }
            Err(e) => {
                if matches!(e, ResolveError::RootChanged) {
                    self.close(Trouble::Gone);
                }
                Err(e)
            }
        }
    }

    /// The root of the folder while it is open, for a watcher: another each time
    /// it opens. Whoever holds it keeps its disk from being unmounted.
    #[must_use]
    pub fn root(&self) -> Option<&Arc<Root>> {
        self.open.as_ref().map(|open| &open.root)
    }

    /// Whether something is wrong with the folder that a [`FolderDisk::scan`] may
    /// find ended, and that no watcher tells of.
    #[must_use]
    pub const fn has_trouble(&self) -> bool {
        self.trouble.is_some()
    }

    /// An event named the file at `path`: it is reported even if it is as the
    /// engine was told. For systems that tell of changes which neither a file's
    /// size nor its times show (phones). This disk's own writes cause events
    /// too, so elsewhere a [`FolderDisk::scan`] of its directory is right.
    ///
    /// It waits while the folder is closed, but not over a restart.
    pub fn event(&mut self, path: &IndexPath) {
        match &mut self.open {
            Some(open) => open.news.named(path.as_str()),
            None => {
                self.kept.marks.add(path.as_str());
            }
        }
    }

    /// The areas to scan again soon; `None` while paths wait to be looked at, which
    /// [`FolderDisk::poll`] does. If it says that there is nothing to do and they
    /// still wait, that could not be told now, and it is to be called again soon.
    ///
    /// They are in doubt: one scan or a look found a path gone there, and another
    /// must follow before that is a deletion; or what is there could not be told;
    /// or more files were named by events than are kept one by one, which a scan
    /// of the whole folder sorts out. It may take a few rounds until there are
    /// none.
    #[must_use]
    pub fn doubts(&self) -> Option<Vec<Area>> {
        let Some(open) = &self.open else {
            return Some(Vec::new());
        };
        if open.news.has_next() {
            return None;
        }
        let listing = |dir: &str| {
            let dir = (!dir.is_empty()).then(|| self.policy.index_path(dir));
            dir.transpose().ok().map(Area::listing)
        };
        Some(open.news.doubts(MAX_DOUBTS).map_or_else(
            || vec![Area::WHOLE],
            |dirs| dirs.into_iter().filter_map(listing).collect(),
        ))
    }

    /// Opens the folder, puts right what a crash left, and has everything to
    /// report. Then it is scanned, before anything in it is told or changed for a
    /// request: with an ignore file in it, nothing may be.
    fn reopen(&mut self) {
        self.offered = None;
        self.trouble = self.try_open().err();
        if self.open.is_some() {
            // How it went shows in the folder itself.
            let _ = self.look_over(&Area::WHOLE);
        }
        if self.open.as_ref().is_some_and(|open| open.scan_due) {
            self.close(Trouble::Gone);
        }
    }

    /// Opens it, unless the engine has yet to name its tag, which is no trouble.
    fn try_open(&mut self) -> Result<(), Trouble> {
        let bar = self.barred.take();
        // An empty mount point stays empty.
        let root = Root::open(&self.path, self.policy, &self.marker);
        let root = Arc::new(root.map_err(|e| trouble_of(&e))?);
        // The ignore file that barred it, before a scan of all looks for others.
        if let Some(Barred::IgnoreFile(path) | Barred::Unchecked(path)) = bar
            && let Some(bar) = rules::at(&root, &path)
        {
            let trouble = bar.trouble();
            self.barred = Some(bar);
            return Err(trouble);
        }
        let lock = root.lock();
        let lock = lock.map_err(|e| trouble_in(&e.into()).unwrap_or(Trouble::Gone))?;
        let Some(lock) = lock else {
            self.barred = Some(Barred::InUse);
            return Err(Trouble::InUse);
        };
        let tag = match root.tag() {
            Ok(tag) => tag.ok_or(Trouble::Gone)?,
            Err(e) => return Err(trouble_in(&e.into()).unwrap_or(Trouble::Gone)),
        };
        if self.accepted.is_none_or(|tags| !tags.contains(&tag)) {
            self.offered = Some(tag);
            return Ok(());
        }
        let (writer, settled) = Writer::open(Arc::clone(&root), (self.clock)())
            .map_err(|e| trouble_in(&e).unwrap_or(Trouble::Gone))?;
        let mut kept = std::mem::take(&mut self.kept);
        let mut open = Open {
            root,
            writer,
            temps: Temps::default(),
            news: News::after(std::mem::take(&mut kept.marks)),
            stuck: BTreeSet::new(),
            all_stuck: false,
            kept,
            walk: None,
            scan_due: true,
            saw: None,
            evidence: None,
            tag,
            next_tag: None,
            _lock: lock,
        };
        open.settled(settled);
        self.open = Some(open);
        Ok(())
    }

    fn close(&mut self, trouble: Trouble) {
        if let Some(open) = self.open.take() {
            self.kept = open.kept;
            self.kept.marks = open.news.into_marks();
            self.lapsed = true;
        }
        self.bare = false;
        self.offered = None;
        self.trouble = Some(trouble);
    }

    /// Closes the folder, and says why.
    fn bar(&mut self, barred: Barred) {
        self.close(barred.trouble());
        self.barred = Some(barred);
    }

    /// Whether there is an ignore file at `path`, for which the folder is then
    /// closed. A directory of that name is like any other.
    fn is_barred_by(&mut self, path: &str) -> bool {
        let Some(open) = self.open.as_ref().filter(|_| is_rules(path)) else {
            return false;
        };
        let Ok(path) = open.root.policy().index_path(path) else {
            return false;
        };
        let Some(barred) = rules::at(&open.root, &path) else {
            return false;
        };
        self.bar(barred);
        true
    }

    /// Sees whether the folder holds anything, for [`FolderDisk::is_bare`]. A
    /// folder that cannot be listed may hold something.
    fn count_all(&mut self) {
        if let Some(open) = &self.open {
            self.bare = open.root.is_bare().unwrap_or(false);
        }
    }

    /// [`FolderDisk::count_all`] after a scan, which may have found nothing though
    /// there is something by now: what is told is what the scan found.
    fn count_after(&mut self, found_nothing: bool) {
        self.count_all();
        self.bare |= found_nothing && self.open.is_some();
    }

    /// Takes in, for [`FolderDisk::is_bare`], what the engine is about to be told
    /// of a path.
    fn count(&mut self, seen: &Seen) {
        match seen {
            Seen::Absent => self.count_all(),
            Seen::Here(_) => self.bare = false,
            Seen::Foreign | Seen::Unseen => {}
        }
    }

    /// Whether the folder's path still leads to the root held open: not once
    /// it is unmounted, moved or replaced; nor while that cannot be told.
    fn is_present(&mut self) -> bool {
        let Some(open) = &self.open else { return false };
        let present = open.root.is_at(&self.path);
        if present == Some(false) {
            self.close(Trouble::Gone);
        }
        present == Some(true)
    }

    /// Whether the folder still has its marker, with its tag.
    fn is_own(&mut self) -> bool {
        let Some(open) = &mut self.open else {
            return false;
        };
        let trouble = match open.root.tag() {
            Ok(Some(tag)) if tag == open.tag => return true,
            Ok(Some(tag)) if Some(tag) == open.next_tag => {
                open.tag = tag;
                open.next_tag = None;
                return true;
            }
            Ok(_) => None,
            Err(e) => trouble_in(&e.into()),
        };
        // One that cannot be read is none, as after a start.
        self.close(trouble.unwrap_or(Trouble::Gone));
        false
    }

    /// The answer to a request when the folder does not stand well, or is closed.
    const fn not_now(&self) -> Outcome {
        Outcome::Later(match self.trouble {
            Some(trouble) if trouble.closes() => Delay::Gone,
            // The engine has yet to name its tag.
            None if self.open.is_none() => Delay::Gone,
            _ => Delay::Io,
        })
    }

    /// Gives the marker the tag `to`, if it has `from` or that already. A folder
    /// closed only until the engine names its tag is opened first.
    fn change_tag(&mut self, from: Tag, to: Tag) -> Outcome {
        let named = [from, to];
        if self.offered.is_some_and(|tag| named.contains(&tag)) {
            self.accepted = Some(named);
            self.reopen();
            if self.open.is_some() && self.said != Said::Nothing {
                // It heard that the folder is there, and with which tag.
                self.said = Said::Stands(None, None);
            }
        }
        if !self.is_present() || !self.is_own() {
            return match self.trouble {
                Some(Trouble::ReadOnly) => Outcome::Cannot(Refusal::ReadOnly),
                _ => self.not_now(),
            };
        }
        let Some(open) = &mut self.open else {
            return self.not_now();
        };
        // Asked of the folder that was here before.
        if !named.contains(&open.tag) {
            return Outcome::Later(Delay::Gone);
        }
        self.accepted = Some(named);
        open.next_tag = Some(to);
        match open.root.change_tag(from, to) {
            Ok(true) => {
                open.tag = to;
                open.next_tag = None;
                self.accepted = Some([to; 2]);
                Outcome::Done(None)
            }
            Ok(false) => {
                self.close(Trouble::Gone);
                self.not_now()
            }
            Err(e) => {
                let e = WriteError::from(e);
                if let Some(trouble) = trouble_in(&e) {
                    self.troubled(trouble);
                }
                refusal(&e)
            }
        }
    }

    /// Whether the folder can be written to again.
    fn probe(&mut self) {
        let Some(open) = &mut self.open else { return };
        let staged = open.writer.stage();
        let written = staged.and_then(|staged| open.writer.discard(staged));
        // Nothing short of a change shows whether files can be moved.
        match written.as_ref().map_err(trouble_in) {
            Err(Some(trouble)) => self.troubled(trouble),
            Ok(()) if self.trouble != Some(Trouble::NoSafeMove) => self.well(),
            _ => {}
        }
    }

    fn troubled(&mut self, trouble: Trouble) {
        if trouble.closes() {
            self.close(trouble);
        } else {
            self.trouble = Some(trouble);
        }
    }

    /// The folder was written to: what was refused before may go now.
    fn well(&mut self) {
        if self.trouble.take().is_some()
            && let Some(open) = &mut self.open
        {
            open.news.retry_all();
        }
    }

    /// The next report, if there is one.
    fn report(&mut self) -> Option<DiskEvent> {
        if !self.open.as_ref()?.news.has_next() || !self.is_present() {
            return None;
        }
        loop {
            let (path, candidate) = self.open.as_mut()?.news.next()?;
            if self.is_barred_by(&path) {
                return None;
            }
            let open = self.open.as_mut()?;
            if open.is_stuck(&path) {
                open.news.unsure(path);
                continue;
            }
            let Ok(index_path) = open.root.policy().index_path(&path) else {
                continue;
            };
            // An error says nothing of the path.
            let Ok(sight) = sight(&open.root, &index_path) else {
                open.news.unsure(path);
                continue;
            };
            let seen = open.seen(&path, &sight);
            let told = open.saw.take();
            // Until something is seen there, the event's report is still due.
            let named = matches!(seen, Seen::Here(f) if open.news.was_named(&path)
                    && f.kind == licketysync_protocol::record::Kind::File);
            self.count(&seen);
            // It may be another state's by now, or gone with the marker.
            if !self.is_own() {
                return None;
            }
            let open = self.open.as_mut()?;
            if open.news.tell(&path, candidate, told) || named {
                open.kept.untold.remove(&path);
                return Some(DiskEvent::Report {
                    folder: self.folder,
                    path,
                    seen,
                    named,
                });
            }
        }
    }

    /// The next page of the walk there is; with no `after`, the first of a new
    /// one, of `dir`.
    fn list(&mut self, dir: Option<&str>, deep: bool, after: Option<&str>, max: u32) -> Outcome {
        if after.is_none()
            && let Err(outcome) = self.walk(dir, deep)
        {
            return outcome;
        }
        let page = self.open.as_mut().and_then(|open| open.page(after, max));
        page.map_or(Outcome::Cannot(Refusal::NoWalk), Outcome::Listed)
    }

    /// Walks `dir`, for [`Open::page`]; or the answer, if that cannot be.
    fn walk(&mut self, dir: Option<&str>, deep: bool) -> Result<(), Outcome> {
        if let Some(open) = &mut self.open {
            open.walk = None;
        }
        let Ok(dir) = dir.map(|dir| self.policy.index_path(dir)).transpose() else {
            return Err(Outcome::Cannot(Refusal::Name));
        };
        let depth = if deep { Depth::Tree } else { Depth::Listing };
        let now = (self.clock)();
        // The files may have gone with the marker, before or meanwhile.
        if !self.is_own() {
            return Err(self.not_now());
        }
        let walked = self.open.as_mut().map(|open| {
            open.settle(now);
            open.walk_of(&Area { dir, depth })
        });
        if let Some(Ok(Err(barred))) = walked {
            if self.is_own() {
                self.bar(barred);
            }
            return Err(self.not_now());
        }
        self.count_after(matches!(walked, Some(Ok(Ok((_, true))))));
        match walked {
            Some(Ok(Ok((walk, _)))) if self.is_present() && self.is_own() => {
                if let Some(open) = &mut self.open {
                    open.walk = Some(walk);
                }
                Ok(())
            }
            Some(Err(ResolveError::RootChanged)) => {
                self.close(Trouble::Gone);
                Err(self.not_now())
            }
            _ => Err(self.not_now()),
        }
    }

    fn answer(&mut self, request: Request) -> Outcome {
        if request.folder != self.folder {
            return Outcome::Later(Delay::Gone);
        }
        if let Action::Mark { old, new } = request.action {
            return self.change_tag(old, new);
        }
        if !self.is_present() {
            return self.not_now();
        }
        let action = match request.action {
            Action::List {
                dir,
                deep,
                after,
                max,
            } => return self.list(dir.as_deref(), deep, after.as_deref(), max),
            action => action,
        };
        let about = about(&action).map(|(path, changing)| (path.to_owned(), changing));
        if about.as_ref().is_some_and(|(_, changing)| *changing) && !self.is_own() {
            return self.not_now();
        }
        if let Some((path, false)) = &about
            && self.is_barred_by(path)
        {
            return self.not_now();
        }
        let now = (self.clock)();
        let Some(open) = &mut self.open else {
            return self.not_now();
        };
        if let Some((path, _)) = &about {
            open.news.asked(path);
            if open.is_stuck(path) {
                open.settle(now);
            }
            if open.is_stuck(path) {
                return Outcome::Later(Delay::Io);
            }
        }
        open.saw = None;
        // Nothing need be written for a directory that is there.
        let writes = match &action {
            Action::Place { old, new, .. } => {
                !matches!((old, new), (Expected::Is(_), New::Directory { .. }))
            }
            _ => false,
        };
        let done = open.carry_out(action, &self.clock);
        if let Ok(Outcome::Seen(seen) | Outcome::Changed(seen)) = &done {
            self.count(seen);
        }
        // The files may have gone with the marker, or be another state's.
        if let Ok(Outcome::Seen(_) | Outcome::Changed(_) | Outcome::Bytes(_)) = &done
            && !self.is_own()
        {
            return self.not_now();
        }
        let Some(open) = &mut self.open else {
            return self.not_now();
        };
        if let Some((path, changing)) = about {
            open.answered(&path, changing, done.as_ref(), now);
        }
        match done {
            Ok(outcome) => {
                if writes && matches!(outcome, Outcome::Done(Some(_))) {
                    self.well();
                }
                outcome
            }
            Err(e) => {
                if matches!(
                    e,
                    WriteError::Unsettled | WriteError::NotFlushed(_) | WriteError::Stranded(_)
                ) {
                    open.settle(now);
                }
                let outcome = refusal(&e);
                if let Some(trouble) = trouble_in(&e) {
                    self.troubled(trouble);
                }
                outcome
            }
        }
    }
}

/// An answer, or the failure that makes one ([`refusal`]).
type Done = Result<Outcome, WriteError>;

impl Open {
    fn is_stuck(&self, path: &str) -> bool {
        self.all_stuck || self.stuck.contains(path)
    }

    /// Puts files that an error left held where they belong, if there are
    /// any.
    fn settle(&mut self, now: Time) {
        match self.writer.settle(now) {
            Ok(settled) => self.settled(settled),
            // What is held is not known.
            Err(_) => self.all_stuck = true,
        }
    }

    fn settled(&mut self, settled: Settled) {
        for path in std::mem::take(&mut self.stuck) {
            self.news.forget(&path);
        }
        if std::mem::take(&mut self.all_stuck) {
            self.news.forget_all();
        }
        for path in &settled.put_back {
            self.news.forget(path.as_str());
        }
        for archived in settled.archived {
            match (archived.why, archived.path) {
                (Why::NoDirectory | Why::OtherOwner, Some(path)) => {
                    self.kept.untold.insert(path.as_str().to_owned());
                }
                (Why::NoNote, _) => self.kept.all_lost = true,
                (_, Some(path)) => self.news.forget(path.as_str()),
                (_, None) => {}
            }
        }
        for stuck in settled.stuck {
            match stuck.origin {
                Origin::Path(path) => {
                    self.stuck.insert(path.as_str().to_owned());
                }
                Origin::Unknown => self.all_stuck = true,
                Origin::None => {}
            }
        }
        // Reported soon, also those from before the folder was closed.
        for path in &self.kept.untold {
            self.news.look_for(path);
        }
    }

    /// Walks `area`. A name that leads to a directory of another name, as where
    /// case is ignored, is not that directory's. `Err` within: the ignore file
    /// there is.
    fn walk_of(&mut self, area: &Area) -> Walked {
        if let Some(dir) = &area.dir
            && !matches!(sight::sight(&self.root, dir)?, Sight::Here(here)
                if here.entry.kind == Kind::Directory)
        {
            let hidden = vec![dir.as_str().to_owned()];
            return Ok(Ok((Walk::new(Vec::new(), hidden, Vec::new()), false)));
        }
        let scan = scan_all(&self.root, area)?;
        if let Some(barred) = rules::of_scan(&self.root, area, &scan) {
            return Ok(Err(barred));
        }
        let found_nothing = is_empty(area, &scan);
        Ok(Ok((self.walked(scan, area.dir.as_ref()), found_nothing)))
    }

    /// What `scan` found, for the engine. A path whose file is out of place, or
    /// whose file nobody deleted, is hidden and not gone; so is `dir`, the
    /// directory scanned, if it went.
    fn walked(&mut self, scan: Scan, dir: Option<&IndexPath>) -> Walk<Entry> {
        let mut found: Vec<(String, Entry)> = Vec::new();
        for there in scan.found() {
            self.kept.is_there(there.path.as_str());
            found.push((there.path.as_str().to_owned(), there.entry));
        }
        let hidden = self.stuck.iter().chain(&self.kept.untold);
        let mut hidden: Vec<String> = hidden.cloned().collect();
        if self.all_stuck || self.kept.all_lost {
            hidden.push(String::new());
        }
        let mut misfits = Vec::new();
        for skipped in scan.into_skipped() {
            match &skipped.entry {
                Some(Ok(entry)) => misfits.push(sight::id(entry)),
                // A link, say, was never a file that a record has.
                Some(Err(e)) if !sight::is_foreign(e) => misfits.push(None),
                _ => {}
            }
            match skipped.path {
                // It went since the directory above it was listed.
                Some(path) if matches!(skipped.why, Skip::Vanished) && Some(&path) != dir => {}
                Some(path) => hidden.push(path.as_str().to_owned()),
                // The listing of the root itself was cut short.
                None if skipped.raw.is_empty() => hidden.push(String::new()),
                None => {}
            }
        }
        Walk::new(found, hidden, misfits)
    }

    /// The page after `after` of the walk there is, which ends with its last.
    fn page(&mut self, after: Option<&str>, max: u32) -> Option<Page> {
        let walk = self.walk.take()?;
        let page = walk.page(after, max, |path, entry| {
            self.news.listed(path, entry);
            sight::listed(entry)
        });
        if page.through.is_some() {
            self.walk = Some(walk);
        }
        Some(page)
    }

    /// What the engine is told of a look at `path`.
    fn seen(&mut self, path: &str, sight: &Sight) -> Seen {
        match sight {
            Sight::Absent if self.kept.is_lost(path) => {
                self.saw = Some(Told::Unseen);
                return Seen::Unseen;
            }
            Sight::Here(_) => self.kept.is_there(path),
            _ => {}
        }
        self.saw = Told::from(sight);
        sight.seen()
    }

    fn carry_out(&mut self, action: Action, clock: &Clock) -> Done {
        match action {
            Action::Look { path } => self.look(&path, clock),
            Action::Read {
                path,
                stamp,
                offset,
                len,
            } => self.read(&path, stamp, offset, len, clock),
            Action::Fill {
                temp,
                offset,
                bytes,
            } => {
                self.temps.fill(&mut self.writer, temp, offset, &bytes)?;
                Ok(Outcome::Done(None))
            }
            Action::Drop { temp } => {
                self.temps.discard(&mut self.writer, &temp)?;
                Ok(Outcome::Done(None))
            }
            Action::Place {
                path,
                old,
                new,
                displaced,
            } => {
                let versioning = match displaced {
                    Displaced::Archive => Versioning::TrashCan,
                    Displaced::Discard => Versioning::Off,
                };
                self.place(&path, old, new, versioning, clock())
            }
            Action::Archive { path, old } => self.remove(&path, old, Versioning::TrashCan, clock()),
            Action::Remove { path, old } => self.remove(&path, old, Versioning::Off, clock()),
            // Answered by `FolderDisk::list` and `FolderDisk::change_tag`, which
            // need the whole folder.
            Action::List { .. } | Action::Mark { .. } => Ok(Outcome::Cannot(Refusal::NoWalk)),
        }
    }

    /// Takes in what the engine was told of `path`.
    fn answered(
        &mut self,
        path: &str,
        changing: bool,
        done: Result<&Outcome, &WriteError>,
        now: Time,
    ) {
        let saw = self.saw.take();
        let evidence = self.evidence.take();
        let outcome = done.map_or_else(refusal, Clone::clone);
        match outcome {
            Outcome::Seen(seen) | Outcome::Changed(seen) => {
                let directory = matches!(seen, Seen::Here(f)
                    if f.kind == licketysync_protocol::record::Kind::Directory);
                self.news.answered(path, saw, directory);
                self.kept.untold.remove(path);
            }
            Outcome::Done(None) if changing => self.news.removed(path),
            Outcome::Done(_) | Outcome::Later(_) if changing => self.news.changed(path),
            _ => {}
        }
        match outcome {
            // The engine writes it anew.
            Outcome::Cannot(Refusal::Incomplete) | Outcome::Later(_) => {}
            Outcome::Cannot(_) => {
                let evidence = evidence.or_else(|| self.evidence(path));
                self.news.refuse(path, changing, evidence.unwrap_or(0), now);
            }
            _ => self.news.allowed(path, changing),
        }
    }

    fn evidence(&self, path: &str) -> Option<u64> {
        let path = self.root.policy().index_path(path).ok()?;
        Some(sight::evidence(&self.root, &path))
    }

    /// What is at `path`; or the answer, if this device cannot store it.
    fn sight(&self, path: &str) -> Result<(Option<IndexPath>, Sight), WriteError> {
        match self.root.policy().index_path(path) {
            Ok(path) => {
                let sight = sight(&self.root, &path)?;
                Ok((Some(path), sight))
            }
            Err(_) => Ok((None, Sight::Unseen(Refusal::Name))),
        }
    }

    /// The answer that `path` holds something else.
    fn changed(&mut self, path: &str) -> Done {
        let (_, sight) = self.sight(path)?;
        Ok(Outcome::Changed(self.seen(path, &sight)))
    }

    fn look(&mut self, path: &str, clock: &Clock) -> Done {
        let (index_path, sight) = self.sight(path)?;
        // What the engine writes down of this look is on the disk first.
        let settled = match &sight {
            Sight::Absent => true,
            Sight::Here(here) if here.entry.kind == Kind::Directory => true,
            Sight::Here(here) => {
                if is_fresh(&here.entry, clock()) {
                    return Ok(Outcome::Later(Delay::Busy));
                }
                if here.entry.size > 0 {
                    false
                } else {
                    let file = here.dir.open_file(&here.name, &here.entry)?;
                    self.flush(&file, &here.entry)?;
                    true
                }
            }
            Sight::Foreign | Sight::Unseen(_) => false,
        };
        if let Some(index_path) = index_path.filter(|_| settled) {
            self.writer.sync_names(&index_path)?;
        }
        Ok(Outcome::Seen(self.seen(path, &sight)))
    }

    /// Waits until `file`, in the state `entry`, is on the disk.
    fn flush(&mut self, file: &std::fs::File, entry: &Entry) -> Result<(), WriteError> {
        // Another name or mode brings no lost bytes back.
        let content = (entry.size, entry.mtime);
        let unflushed = &mut self.kept.unflushed;
        if unflushed.get(&entry.id.ino) == Some(&content) {
            return Err(WriteError::Io(ErrorKind::Other.into()));
        }
        unflushed.remove(&entry.id.ino);
        sync_file(file).map_err(|e| {
            unflushed.insert(entry.id.ino, content);
            e.into()
        })
    }

    fn read(&mut self, path: &str, version: Stamp, offset: u64, len: u32, clock: &Clock) -> Done {
        let (Some(index_path), Sight::Here(here)) = self.sight(path)? else {
            return self.changed(path);
        };
        let Here {
            dir, name, entry, ..
        } = *here;
        if entry.kind != Kind::File || stamp(&entry) != version {
            return self.changed(path);
        }
        if is_fresh(&entry, clock()) {
            return Ok(Outcome::Later(Delay::Busy));
        }
        let file = match dir.open_file(&name, &entry) {
            Err(ResolveError::Changed | ResolveError::NotFound) => return self.changed(path),
            file => file?,
        };
        let left = entry.size.saturating_sub(offset);
        let want = left.min(len.min(MAX_READ).into());
        let bytes = read_at(&file, offset, usize::try_from(want).unwrap_or(0))?;
        if want == left {
            self.flush(&file, &entry)?;
            self.writer.sync_names(&index_path)?;
        }
        // Whatever was written while this read, or flushed, shows now.
        let still = dir.stat(&name).is_ok_and(|now| now == Some(entry));
        if still && bytes.len() as u64 == want {
            Ok(Outcome::Bytes(bytes))
        } else {
            self.changed(path)
        }
    }

    /// What `path` holds, if that is `old`: `Ok(Err)` is the answer if not.
    fn expect(
        &mut self,
        path: &str,
        old: Expected,
    ) -> Result<Result<(IndexPath, Option<Entry>), Outcome>, WriteError> {
        let (index_path, sight) = self.sight(path)?;
        let refusal = match (&sight, old) {
            (Sight::Unseen(why), _) => *why,
            (Sight::Foreign, _) => Refusal::Occupied,
            (Sight::Absent, Expected::Absent) => {
                return Ok(index_path
                    .map(|p| (p, None))
                    .ok_or(Outcome::Cannot(Refusal::Name)));
            }
            (Sight::Here(here), Expected::Is(old)) if stamp(&here.entry) == old => {
                let there = index_path.map(|p| (p, Some(here.entry)));
                return Ok(there.ok_or(Outcome::Cannot(Refusal::Name)));
            }
            _ => return Ok(Err(Outcome::Changed(self.seen(path, &sight)))),
        };
        Ok(Err(Outcome::Cannot(refusal)))
    }

    fn place(
        &mut self,
        path: &str,
        old: Expected,
        new: New,
        versioning: Versioning,
        now: Time,
    ) -> Done {
        if let New::File { temp, size, .. } = &new
            && !self.temps.has(temp, *size)
        {
            return Ok(Outcome::Cannot(Refusal::Incomplete));
        }
        let (index_path, expect) = match self.expect(path, old)? {
            Ok(there) => there,
            Err(outcome) => return Ok(outcome),
        };
        // A peer's ignore file would close the folder.
        let rules = may_be_rules(path) && matches!(new, New::File { .. });
        if rules {
            return Ok(Outcome::Cannot(Refusal::Ignored));
        }
        if index_path.names().count() > MAX_LEVELS {
            return Ok(Outcome::Cannot(Refusal::Name));
        }
        let placed = match new {
            New::Directory { mode } => {
                let writer = &mut self.writer;
                writer.place_dir(&index_path, mode, expect.as_ref(), versioning, now)
            }
            New::File {
                temp,
                size,
                mtime_ns,
                mode,
            } => {
                let attributes = Attributes {
                    mode,
                    mtime: sight::time(mtime_ns),
                };
                self.place_file(
                    &index_path,
                    (temp, size),
                    attributes,
                    expect.as_ref(),
                    versioning,
                    now,
                )
            }
        };
        match placed {
            Ok(Placed { entry, old }) => {
                if matches!(old, Old::Held(_)) {
                    self.settle(now);
                }
                self.kept.is_there(path);
                Ok(Outcome::Done(Some(stamp(&entry))))
            }
            Err(WriteError::Changed(_)) => self.changed(path),
            Err(e) => self.refused(path, old, e),
        }
    }

    /// The answer to a change of `path` that failed: that it no longer holds
    /// `old`, if so. Nothing else would tell of a save made as `e` came.
    fn refused(&mut self, path: &str, old: Expected, e: WriteError) -> Done {
        // First: a save after this is told by it.
        self.evidence = self.evidence(path);
        match self.expect(path, old) {
            Ok(Err(Outcome::Changed(seen))) if matches!(refusal(&e), Outcome::Cannot(_)) => {
                match (&seen, old) {
                    // This disk put it back, which changes its change time.
                    (Seen::Here(now), Expected::Is(old)) if sight::is_moved(&now.stamp, &old) => {
                        Err(e)
                    }
                    _ => Ok(Outcome::Changed(seen)),
                }
            }
            _ => Err(e),
        }
    }

    fn place_file(
        &mut self,
        path: &IndexPath,
        (temp, size): (RecordHash, u64),
        attributes: Attributes,
        expect: Option<&Entry>,
        versioning: Versioning,
        now: Time,
    ) -> Result<Placed, WriteError> {
        let staged = self.temps.take(&temp);
        let staged = staged.ok_or(WriteError::StageChanged)?;
        let placed = (self.writer).place(path, staged, attributes, expect, versioning, now);
        placed.map_err(|refusal| {
            let NotPlaced { error, staged } = *refusal;
            if let Some(staged) = staged.filter(|_| !matches!(error, WriteError::StageChanged)) {
                self.temps.put_back(temp, size, staged);
            }
            error
        })
    }

    fn remove(&mut self, path: &str, old: Stamp, versioning: Versioning, now: Time) -> Done {
        let (index_path, expect) = match self.expect(path, Expected::Is(old))? {
            Ok((index_path, Some(expect))) => (index_path, expect),
            Ok((_, None)) => return self.changed(path),
            Err(outcome) => return Ok(outcome),
        };
        let removed = match (expect.kind, versioning) {
            (Kind::File, _) => self.writer.remove(&index_path, &expect, versioning, now),
            (Kind::Directory, Versioning::Off) => {
                self.writer.remove_dir(&index_path).map(|()| Old::Removed)
            }
            // A directory has no copy to keep.
            (Kind::Directory, Versioning::TrashCan) => Err(WriteError::NotEmpty),
        };
        match removed {
            Ok(old) => {
                if matches!(old, Old::Held(_)) {
                    self.settle(now);
                }
                Ok(Outcome::Done(None))
            }
            Err(WriteError::Changed(_)) => self.changed(path),
            Err(e) => self.refused(path, Expected::Is(old), e),
        }
    }
}
