// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Changes a person makes on the disk, read through [`crate::disk`] and
//! written as records (`protocol.md` 4.7 item 6).
//!
//! The disk reports a path ([`DiskEvent::Report`]). What is there is compared
//! with the path's base: a directory that is a directory there already, or a
//! path gone that has nothing on the disk, is no change. A file is read
//! ([`Action::Read`]) in pieces of at most [`MAX_READ`] bytes, every piece
//! from the one version the report named, and written if its content is not
//! the base's, which its hashes tell before anything is sealed or refused. A
//! deletion, a directory or an empty file, for which nothing is read, is
//! looked at ([`Action::Look`]) before it is written, since a report may be
//! older than what is there by now; so is any file reported where the engine
//! made a directory. What the disk calls foreign (a symlink, a
//! device) or cannot see (what is beneath one) is left alone, neither read nor
//! taken for a deletion.
//!
//! No mode is recorded yet, a new file's neither, and a change of time or mode
//! alone writes nothing.
//!
//! **One path at a time in a folder**, and at most [`MAX_ASKED`] on the
//! device, the folders taking turns. The paths reported meanwhile wait, by
//! name only, and each is looked at afresh when its turn comes, which goes
//! round them in order, so that one saved without end keeps no other waiting.
//! A folder keeps at most [`MAX_WAITING`] names; past that it forgets the last
//! ones, and walks the folder for them once it has done half of the rest
//! (`crate::walks`). A request not answered for [`OVERDUE`], on a drive
//! that hangs say, raises an issue ([`IssueKind::DiskStalled`]), gives up what
//! was read, and no longer counts towards the device's.
//!
//! A file is held whole while it is read, as [`Engine::write_file`] holds it,
//! so one past [`MAX_LOCAL_FILE`] is refused ([`WriteFailure::TooLarge`], with
//! an issue) before anything is read, and a read that brings more than the
//! size reported stops there (TM-22). It is sealed in one handler, which holds
//! the file and its sealed copy together and serves no connection meanwhile.
//! Cutting and sealing the pieces as they arrive, which lifts that limit to
//! what a record can name, is not here yet.
//!
//! **Nothing is lost.** A path whose file changed while it was read, or whose
//! disk said [`Outcome::Later`], is looked at again within [`LOCAL_RETRY`],
//! until it is written down or is no change. One whose write waits for
//! something else is looked at once that has passed, and nothing is asked
//! until then: the folder resumes after a store failure, is back on the disk
//! and no other (`crate::familiar`), or no longer has a version of this device's
//! own that is not on its disk ([`WriteFailure::OwnVersionNotOnDisk`]; TM-22, TM-40),
//! for which only the paths a commit touched, and the deleted directories
//! above them, are checked. At most [`MAX_BLOCKED`] of these are kept by name;
//! past that a path is looked at whenever a commit touches it, but no longer
//! when one touches what is beneath, and all of them once those kept are done.
//! A file the disk refuses ([`Outcome::Cannot`]) raises an issue and waits for
//! its next report, which the disk owes once it may be read. After a restart the
//! engine walks the folder, or a file deleted while the program was off would
//! stay on every other device; it does so too once a folder that was gone is
//! back. What is refused for good waits for that, or for the file's next change:
//! a file too large, a path no record can
//! hold, a folder whose key cannot write or that is not usable or has no
//! counter left, and a failure of the engine's own.
//!
//! **What need not be read again** is kept with the bases (`crate::entries`):
//! a file whose stamp says that it holds what its base says is not read, after
//! a restart either, unless an event named it, and one that is gone and was
//! hidden before, by a link in its place say, was not deleted: it is put back.
//! **No deletion is written** before the file is proven gone (`crate::walks`).
//!
//! Not here yet: the change brake, renames and ignored files, which come with
//! the scanner.

use core::fmt;
use core::ops::Bound;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use licketysync_keys::{FolderId, RecordHash};
use licketysync_protocol::limits::{MAX_CHUNK_PLAINTEXT, MAX_CHUNKS};
use licketysync_protocol::record::Kind;

use crate::disk::{
    Action, Delay, DiskEvent, Found, MAX_READ, Outcome, Request, Seen, Tag, Ticket, Trouble,
};
use crate::engine::Engine;
use crate::entries::Overtaken;
use crate::familiar::{Marker, Turn};
use crate::folder::Folder;
use crate::issues::{Issue, IssueKind, Subject, bump};
use crate::place::made::Made;
use crate::place::{Change, FULL_RETRY, Filling, Temp, Tidying, parent};
use crate::runtime::{Context, Instant};
use crate::timers::Purpose;
use crate::walks::{Listing, Walks};
use crate::work::Work;
use crate::write::{Edit, WriteFailure};

/// How long a path waits, at most, before it is looked at again.
pub(crate) const LOCAL_RETRY: Duration = Duration::from_secs(5);

/// How long a request may go unanswered before that is an issue.
pub(crate) const OVERDUE: Duration = Duration::from_secs(60);

/// The most requests outstanding on the device, but for those overdue: each
/// may hold a file of [`MAX_LOCAL_FILE`].
pub(crate) const MAX_ASKED: usize = 4;

/// The most paths of a folder that wait to be looked at; fewer in the unit
/// tests, which fill it.
pub(crate) const MAX_WAITING: usize = if cfg!(test) { 256 } else { 65_536 };

/// The most paths of a folder kept by name whose write waits for a version of
/// this device's own; fewer in the unit tests, which pass it.
pub(crate) const MAX_BLOCKED: usize = if cfg!(test) { 2 } else { 65_536 };

/// The most bytes of a file that is read beside others: of those longer, one
/// is held at a time on the device (TM-22).
pub(crate) const MAX_SHORT: u64 = 16 << 20;

/// The largest file read from the disk: 256 MiB, since it is held whole.
pub(crate) const MAX_LOCAL_FILE: u64 = 256 << 20;

const _: () = assert!(MAX_LOCAL_FILE <= MAX_CHUNKS as u64 * MAX_CHUNK_PLAINTEXT as u64);

/// A path of a folder.
pub(crate) type At = (FolderId, String);

/// The changes on the disk not yet written down (module documentation).
#[derive(Default)]
pub(crate) struct Local {
    /// The ticket of the last request.
    last: u64,
    /// The folder last asked for something.
    turn: Option<FolderId>,
    pub(crate) folders: BTreeMap<FolderId, Pending>,
}

/// One folder's.
#[derive(Default)]
pub(crate) struct Pending {
    asked: Option<Asked>,
    /// Paths to look at, each when its turn comes.
    waiting: BTreeSet<String>,
    /// Paths whose file may not hold what it is to (`crate::place`), or may
    /// have gone while the program was off, which no report says. Bounded by
    /// the paths held.
    pub(crate) due: BTreeSet<String>,
    /// The next turn is one of `due`'s, if both have a path.
    due_next: bool,
    /// The path of `due` last asked for: the turn goes to the one after it.
    last_due: String,
    /// The temporary file there is, not yet in place.
    pub(crate) temp: Option<Temp>,
    /// The path whose file is half written: it goes on before another starts.
    pub(crate) resume: Option<String>,
    /// When the disk last had no room, and the files that wait for some.
    pub(crate) full: Option<Instant>,
    pub(crate) for_room: BTreeSet<String>,
    /// The directories there only for what is beneath them: the engine made
    /// them, or could not remove them. Any other is a person's.
    pub(crate) made: Made,
    /// Directories the disk reported that were there before anything was placed
    /// beneath them, until they are written down: at most [`MAX_WAITING`],
    /// past which an empty one may be taken for the engine's.
    pub(crate) reported: BTreeSet<String>,
    /// Paths where a version cannot be put until something changes.
    pub(crate) stuck: BTreeSet<String>,
    /// Paths to look at once the retry timer fires.
    pub(crate) later: BTreeSet<String>,
    /// Paths to look at once no version of this device's own there refuses
    /// their change, and whether that is a deletion, which such a version
    /// refuses only while the tree delete would take one unseen.
    blocked: BTreeMap<String, bool>,
    /// The least path of those for which `blocked` had no room.
    blocked_from: Option<String>,
    /// The path last asked for: the turn goes to the one after it.
    last: String,
    /// What is looked for in listings of the folder.
    pub(crate) walks: Walks,
    /// The next turn is a listing's, if there is one to ask for.
    list_next: bool,
    /// Files that an event named, to be read again whatever their stamps say: at
    /// most [`MAX_WAITING`].
    pub(crate) named: BTreeSet<String>,
    /// What the disk says is wrong with the folder.
    pub(crate) trouble: Option<Trouble>,
    /// What is known of its marker.
    pub(crate) marker: Marker,
    /// What was found hidden while the request asked is out.
    overtaken: Option<Overtaken>,
}

/// The one request outstanding for a folder.
struct Asked {
    ticket: Ticket,
    since: Instant,
    /// Unanswered for [`OVERDUE`].
    overdue: bool,
    what: What,
}

pub(crate) enum What {
    /// What is at a path.
    Look(String),
    /// The file being read and its bytes so far.
    Read(String, Found, Vec<u8>),
    /// The file of a read that was given up.
    GivenUp(String),
    /// A page of a listing.
    List(Listing),
    /// The folder's marker has this tag.
    Mark(Tag),
    /// A chunk of a file to be put in place.
    Fill(Box<Filling>),
    /// A path changed.
    Change(Change),
    /// The temporary file dropped; then this path takes its turn again.
    Drop(Option<String>),
    /// A directory that may have nothing left in it.
    Tidy(Box<Tidying>),
}

impl What {
    /// The path its answer tells of, if that may show what is there.
    fn path(&self) -> Option<&str> {
        match self {
            Self::Look(path) | Self::Read(path, ..) | Self::GivenUp(path) => Some(path),
            Self::Change(change) => Some(change.path()),
            Self::Fill(_) | Self::Tidy(_) | Self::List(_) | Self::Mark(_) | Self::Drop(_) => None,
        }
    }
}

impl Pending {
    /// What there is of the file being written may have lost bytes.
    pub(crate) fn doubt_temp(&mut self) {
        if let Some(temp) = &mut self.temp {
            temp.doubt();
        }
        self.due.extend(self.resume.take());
    }

    /// Whether the directory at `path` is there only for what is beneath it.
    pub(crate) fn is_ours(&self, path: &str) -> bool {
        self.made.contains(path) && !self.reported.contains(path)
    }

    /// Something changed at `path`: what is stuck there, above or beneath it
    /// may go on.
    pub(crate) fn unstick(&mut self, path: &str) {
        if self.stuck.is_empty() {
            return;
        }
        let dir = format!("{path}/");
        let beneath = self.stuck.range::<String, _>(&dir..);
        let mut free: Vec<String> = beneath
            .take_while(|p| p.starts_with(&dir))
            .cloned()
            .collect();
        let above = path.match_indices('/').filter_map(|(i, _)| path.get(..i));
        free.extend(above.chain([path]).map(str::to_owned));
        for path in free {
            if self.stuck.remove(&path) {
                self.due.insert(path);
            }
        }
    }

    /// `path` is to be looked at when its turn comes.
    pub(crate) fn wait(&mut self, path: String) {
        self.waiting.insert(path);
        if self.names() > MAX_WAITING
            && let Some(last) = self.waiting.pop_last()
        {
            self.reported.remove(&last);
            self.owes_walk();
        }
    }

    /// The disk told that `seen` is at `path`.
    pub(crate) fn tells(&mut self, path: &str, seen: Seen) {
        let directory = matches!(seen, Seen::Here(f) if f.kind == Kind::Directory);
        let room = self.reported.len() < MAX_WAITING;
        if directory && room && !self.made.contains(path) {
            self.reported.insert(path.to_owned());
        } else {
            self.reported.remove(path);
        }
        self.unstick(path);
    }

    /// Whether `path` waits for a turn, or for something that is to give it one.
    pub(crate) fn seeks(&self, path: &str) -> bool {
        let waits = [
            &self.waiting,
            &self.due,
            &self.later,
            &self.for_room,
            &self.named,
        ];
        waits.iter().any(|paths| paths.contains(path))
            || self.resume.as_deref() == Some(path)
            || self.blocked.contains_key(path)
            || self.walks.doubts(path)
    }

    /// The names kept of paths to look at.
    fn names(&self) -> usize {
        self.waiting.len() + self.later.len()
    }

    /// `path` is to be looked at once a commit touched it or, for a
    /// `deletion`, what is beneath it.
    fn block(&mut self, path: String, deletion: bool) {
        self.blocked.insert(path, deletion);
        if self.blocked.len() > MAX_BLOCKED
            && let Some((last, _)) = self.blocked.pop_last()
        {
            least(&mut self.blocked_from, last);
        }
    }

    /// `path` was found hidden: the answer that is out may tell of what was so
    /// before.
    pub(crate) fn hides(&mut self, path: &str) {
        let asked = self.asked.as_ref().and_then(|a| a.what.path());
        if let Some(asked) = asked {
            let new = || Overtaken::new(asked);
            self.overtaken.get_or_insert_with(new).hides(path);
        }
    }

    /// Whether the change of `path` waits for a commit.
    pub(crate) fn is_blocked(&self, path: &str) -> bool {
        self.blocked.contains_key(path) || self.blocked_from.as_deref().is_some_and(|f| f <= path)
    }

    /// A commit touched `path`: whether its write may have been waiting for
    /// that. A deletion of `path` or of a directory above it is looked at when
    /// the retry timer fires, not at each such commit: whether it may be
    /// written takes a walk of all that is beneath.
    fn unblock(&mut self, path: &str) -> bool {
        if !self.blocked.is_empty() {
            let ends = path.match_indices('/').map(|(i, _)| i);
            for at in ends.chain([path.len()]).filter_map(|i| path.get(..i)) {
                if self.blocked.get(at) == Some(&true) {
                    self.blocked.remove(at);
                    self.later.insert(at.to_owned());
                }
            }
        }
        self.blocked.remove(path).is_some()
            || self.blocked_from.as_deref().is_some_and(|f| f <= path)
    }

    /// Once nothing kept by name is blocked, a walk finds what was not kept.
    fn unblocks_rest(&mut self) {
        if self.blocked.is_empty() && self.blocked_from.take().is_some() {
            self.owes_walk();
        }
    }

    /// The whole folder is to be walked, with a new tag in its marker first.
    pub(crate) fn owes_walk(&mut self) {
        if self.walks.owe() && self.marker.turn == Turn::No {
            self.marker.turn = Turn::Now;
        }
    }

    /// Whether there is a path to look at.
    fn has_next(&self) -> bool {
        !self.waiting.is_empty() || !self.due.is_empty() || self.resume.is_some()
    }

    /// The next path to look at: one reported and one due take turns.
    fn next(&mut self) -> Option<String> {
        let mut found = None;
        if self.due_next || self.waiting.is_empty() {
            self.due_next = false;
            found = self.resume.take();
            found = found.or_else(|| after(&mut self.due, &mut self.last_due));
            if let Some(path) = &found {
                self.waiting.remove(path);
                self.blocked.remove(path);
            }
        }
        if found.is_none() {
            self.due_next = true;
            found = self.next_waiting();
        }
        let path = found?;
        self.due.remove(&path);
        self.stuck.remove(&path);
        Some(path)
    }

    /// Whether a path that was reported waits for its turn.
    pub(crate) fn reports_wait(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// The next path in turn of those reported.
    fn next_waiting(&mut self) -> Option<String> {
        after(&mut self.waiting, &mut self.last)
    }

    /// Whether the temporary file is of no use: nothing is left to be done.
    fn spare_temp(&self) -> bool {
        self.temp.is_some()
            && self.resume.is_none()
            && self.due.is_empty()
            && self.waiting.is_empty()
            && self.later.is_empty()
    }

    /// What may be listed at `now`: the whole folder only while there is room for
    /// half of the names that may be kept.
    pub(crate) fn lists(&self, now: Instant) -> Option<Listing> {
        self.walks.next(now, self.names() <= MAX_WAITING / 2)
    }

    /// Whether something waits for the retry timer.
    fn retries(&self) -> bool {
        !self.for_room.is_empty()
            || !self.later.is_empty()
            || self.marker.retries()
            || self.on_time()
    }

    /// Whether a request is outstanding that is not overdue.
    fn on_time(&self) -> bool {
        self.asked.as_ref().is_some_and(|a| !a.overdue)
    }

    fn idle(&self) -> bool {
        self.asked.is_none()
            && self.waiting.is_empty()
            && self.due.is_empty()
            && self.later.is_empty()
            && self.for_room.is_empty()
            && self.resume.is_none()
            && self.blocked.is_empty()
            && self.blocked_from.is_none()
            && self.walks.idle()
    }
}

/// Takes the path of `paths` after `last`, or the first one if there is none.
fn after(paths: &mut BTreeSet<String>, last: &mut String) -> Option<String> {
    let rest = (Bound::Excluded(&*last), Bound::Unbounded);
    let next = paths.range::<String, _>(rest).next();
    let path = next.or_else(|| paths.first())?.clone();
    paths.remove(&path);
    last.clone_from(&path);
    Some(path)
}

/// Lowers `to` to `path`, if that is less.
fn least(to: &mut Option<String>, path: String) {
    if to.as_ref().is_none_or(|t| path < *t) {
        *to = Some(path);
    }
}

impl Local {
    pub(crate) fn pending(&mut self, folder: FolderId) -> &mut Pending {
        self.folders.entry(folder).or_default()
    }

    /// Whether another request may be made.
    pub(crate) fn has_room(&self) -> bool {
        self.folders.values().filter(|p| p.on_time()).count() < MAX_ASKED
    }

    /// Whether something is asked of `folder`'s disk.
    pub(crate) fn asks(&self, folder: &FolderId) -> bool {
        self.folders.get(folder).is_some_and(|p| p.asked.is_some())
    }

    /// Whether a long file is being read.
    fn holds_long(&self) -> bool {
        let asked = self.folders.values().filter_map(|p| p.asked.as_ref());
        let mut reads = asked.map(|a| &a.what);
        reads.any(|w| matches!(w, What::Read(_, found, _) if found.size > MAX_SHORT))
    }
}

/// What became of a change found on the disk ([`Engine::disk_event`]).
#[derive(Clone, PartialEq, Eq)]
pub struct LocalChange {
    /// The folder.
    pub folder: FolderId,
    /// The path.
    pub path: String,
    /// The record written, or why there is none.
    pub result: Result<RecordHash, WriteFailure>,
}

/// Prints no path (TM-6).
impl fmt::Debug for LocalChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalChange")
            .field("folder", &self.folder)
            .field("path", &"[path]")
            .field("result", &self.result)
            .finish()
    }
}

impl Engine {
    /// Takes what the disk says (module documentation), and returns the
    /// change it completed, if any: written, or refused.
    pub fn disk_event(&mut self, cx: &mut dyn Context, event: DiskEvent) -> Option<LocalChange> {
        let change = match event {
            DiskEvent::Report {
                folder,
                path,
                seen,
                named,
            } => self.reported(cx, (folder, path), seen, named),
            DiskEvent::Answer { ticket, outcome } => {
                let asked = self.local.folders.iter_mut().find_map(|(id, p)| {
                    let asked = p.asked.take_if(|a| a.ticket == ticket)?;
                    Some((*id, asked.what, p.overtaken.take()))
                });
                let Some((folder, what, overtaken)) = asked else {
                    // The disk answers each request once.
                    self.counters.bug();
                    return None;
                };
                if let Some(f) = self.folders.get_mut(&folder) {
                    f.disk.overtaken = overtaken;
                }
                let change = self.local_answer(cx, folder, what, outcome);
                if let Some(f) = self.folders.get_mut(&folder)
                    && let Some(again) = f.disk.overtaken.take().and_then(Overtaken::again)
                {
                    self.local.pending(folder).due.insert(again);
                }
                change
            }
            DiskEvent::Folder {
                folder,
                trouble,
                tag,
            } => {
                self.folder_stands(cx, folder, trouble, tag);
                None
            }
        };
        self.next_local(cx);
        self.save_entries(cx);
        change
    }

    /// Whether a change on the disk is still to be written down.
    #[must_use]
    pub fn local_changes_pending(&self) -> bool {
        self.local.folders.values().any(|p| !p.idle())
    }

    /// The disk found `seen` at `at`: taken up now, or once its turn comes.
    fn reported(
        &mut self,
        cx: &mut dyn Context,
        at: At,
        seen: Seen,
        named: bool,
    ) -> Option<LocalChange> {
        // What waits for its verification key takes in reports as a paused
        // folder does: the disk makes each only once (`crate::learn`).
        let waits = self.waiting.contains_key(&at.0);
        let held = self.folders.get(&at.0).map(Folder::held_paused);
        let Some(paused) = held.or(waits.then_some(true)) else {
            bump(&mut self.counters.writes_refused);
            return Some(self.local_refused(at, WriteFailure::UnknownFolder, false));
        };
        // At once: by its turn what hides it may be gone again.
        self.hidden_by(&at, seen);
        let room = self.local.has_room();
        self.local.pending(at.0).tells(&at.1, seen);
        if waits {
            // It has no index by which to judge it.
            self.local.pending(at.0).wait(at.1);
            return None;
        }
        let mut doubted = false;
        if let Seen::Here(found) = seen {
            doubted = self.appears(&at);
            if named && found.kind == Kind::File {
                self.named(cx, &at);
            } else if !doubted && self.is_as_known(cx, &at, found) {
                return None;
            }
        }
        let pending = self.local.pending(at.0);
        let marked = pending.marker.turn == Turn::No;
        if paused || !room || pending.gone() || !marked || pending.asked.is_some() {
            pending.wait(at.1);
            return None;
        }
        pending.last.clone_from(&at.1);
        pending.waiting.remove(&at.1);
        pending.due.remove(&at.1);
        let later = pending.later.remove(&at.1);
        let blocked = pending.blocked.remove(&at.1).is_some();
        if later || blocked || doubted {
            // An old report must not settle a change still to be written down.
            self.ask(cx, at.0, What::Look(at.1));
            return None;
        }
        self.seen_at(cx, at, seen, false)
    }

    /// An event named the file at `at`: it is read again when its turn comes,
    /// since a read that is under way may have been before the event.
    fn named(&mut self, cx: &mut dyn Context, at: &At) {
        let pending = self.local.pending(at.0);
        if pending.named.len() < MAX_WAITING {
            pending.named.insert(at.1.clone());
        } else {
            // More than are kept: every file is read again at its next turn,
            // and each of these waits for one.
            pending.named.clear();
            self.doubt_entries(cx, at.0);
        }
    }

    /// The retry timer fired: every path that waited for it is looked at, and
    /// what is overdue is given up.
    pub(crate) fn retry_local(&mut self, cx: &mut dyn Context) {
        self.note_tags(cx);
        let now = cx.now();
        let mut stalled = Vec::new();
        for (folder, p) in &mut self.local.folders {
            p.waiting.append(&mut p.later);
            if p.marker.turn == Turn::Later {
                p.marker.turn = Turn::Now;
            }
            if p.full
                .is_none_or(|t| now.saturating_duration_since(t) >= FULL_RETRY)
            {
                p.due.append(&mut p.for_room);
            }
            if let Some(a) = p.asked.as_mut().filter(|a| !a.overdue)
                && now.saturating_duration_since(a.since) >= OVERDUE
            {
                a.overdue = true;
                if let What::Read(path, ..) = &mut a.what {
                    a.what = What::GivenUp(core::mem::take(path));
                }
                stalled.push(*folder);
            }
        }
        for folder in stalled {
            self.raise_local(folder, IssueKind::DiskStalled);
        }
        self.next_local(cx);
    }

    /// After a commit: what waited for a folder to resume, or for a version to
    /// be on the disk at a path the commit touched, takes its turn again if
    /// that has passed.
    pub(crate) fn unblock_local(&mut self, cx: &mut dyn Context, work: &Work) {
        self.take_due();
        for (folder, paths) in &work.sync.touched {
            if let Some(pending) = self.local.folders.get_mut(folder) {
                let f = self.folders.get(folder);
                let current = |path: &str| f.and_then(|f| f.index.current(path));
                let gone = |path: &str| current(path).is_none_or(|b| b.deleted);
                let mut deleted = Vec::new();
                for path in paths {
                    pending.unstick(path);
                    if !gone(path) {
                        continue;
                    }
                    if pending.walks.doubts(path) {
                        deleted.push((path.clone(), pending.walks.is_gone(path)));
                    }
                    // Only what is beneath it keeps it from now on, and
                    // likewise the directory it was in.
                    if pending.made.contains(path) {
                        pending.due.insert(path.clone());
                    }
                    if let Some(dir) = parent(path)
                        && pending.is_ours(dir)
                        && gone(dir)
                    {
                        pending.due.insert(dir.to_owned());
                    }
                }
                for (path, proven) in deleted {
                    let at = (*folder, path);
                    if proven {
                        self.deleted(&at);
                    } else {
                        self.deleted_unproven(&at);
                    }
                }
            }
            if self.local.folders.get(folder).is_none_or(Pending::idle) {
                continue;
            }
            for path in paths {
                if self.local.pending(*folder).unblock(path) {
                    let refused = self.refused(*folder, path, false);
                    let p = self.local.pending(*folder);
                    if refused {
                        p.block(path.clone(), false);
                    } else {
                        p.wait(path.clone());
                    }
                }
            }
            self.local.pending(*folder).unblocks_rest();
        }
        self.next_local(cx);
    }

    /// Whether a version of this device's own refuses the change of `path`.
    fn refused(&self, folder: FolderId, path: &str, deletion: bool) -> bool {
        let edit = if deletion {
            Edit::Delete { path }
        } else {
            file(path, &[])
        };
        self.promotions(folder, &edit).is_err()
    }

    /// The files that may not hold what they are to wait for their turn.
    fn take_due(&mut self) {
        for (folder, f) in &mut self.folders {
            if !f.disk.due.is_empty() {
                self.local.pending(*folder).due.append(&mut f.disk.due);
            }
        }
    }

    /// Asks for the next path of each folder in turn, as many as may be, and
    /// arms the retry timer if anything waits for it.
    pub(crate) fn next_local(&mut self, cx: &mut dyn Context) {
        self.take_due();
        let now = cx.now();
        while self.local.has_room() {
            let ready = |(id, p): (&FolderId, &Pending)| {
                let free = p.asked.is_none() && !p.gone();
                let work = match p.marker.turn {
                    Turn::Now => true,
                    Turn::Later => false,
                    Turn::No => p.has_next() || p.lists(now).is_some() || p.spare_temp(),
                };
                let open = self.folders.get(id).is_some_and(|f| !f.held_paused());
                (free && work && open).then_some(*id)
            };
            let after = self.local.turn.map_or(Bound::Unbounded, Bound::Excluded);
            let mut rest = self.local.folders.range((after, Bound::Unbounded));
            let next = rest
                .find_map(ready)
                .or_else(|| self.local.folders.iter().find_map(ready));
            let Some(folder) = next else {
                break;
            };
            self.local.turn = Some(folder);
            let pending = self.local.pending(folder);
            if pending.marker.turn != Turn::No {
                self.mark(cx, folder);
                continue;
            }
            let listing = pending.lists(now);
            if let Some(listing) = listing.filter(|_| pending.list_next || !pending.has_next()) {
                pending.list_next = false;
                self.list(cx, folder, listing);
            } else if let Some(path) = pending.next() {
                pending.list_next = true;
                self.ask(cx, folder, What::Look(path));
            } else {
                self.drop_temp(cx, folder, None);
            }
        }
        let folders = self.local.folders.values();
        let wakes = folders.filter_map(|p| p.walks.wakes(now));
        if let Some(when) = wakes.min()
            && !self.timers.arm_once(cx, Purpose::Walks, when)
        {
            self.counters.bug();
        }
        if self.local.folders.values().any(Pending::retries) {
            let when = cx.now().saturating_add(LOCAL_RETRY);
            if !self.timers.arm_once(cx, Purpose::LocalRetry, when) {
                self.counters.bug();
            }
        }
    }

    /// Asks for `what`: of a file being read, the next piece.
    pub(crate) fn ask(&mut self, cx: &mut dyn Context, folder: FolderId, what: What) {
        let action = match &what {
            What::Look(path) | What::GivenUp(path) => Action::Look { path: path.clone() },
            What::Read(path, found, bytes) => {
                let offset = bytes.len() as u64;
                let left = found.size.saturating_sub(offset);
                Action::Read {
                    path: path.clone(),
                    stamp: found.stamp,
                    offset,
                    len: u32::try_from(left).map_or(MAX_READ, |n| n.min(MAX_READ)),
                }
            }
            // Asked for with their actions (`crate::place`, `crate::walks`,
            // `crate::familiar`).
            What::Fill(_)
            | What::Change(_)
            | What::Drop(_)
            | What::Tidy(_)
            | What::List(_)
            | What::Mark(_) => {
                self.counters.bug();
                return;
            }
        };
        self.request(cx, folder, what, action);
    }

    /// Asks for `action`, whose answer is for `what`.
    pub(crate) fn request(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        what: What,
        action: Action,
    ) {
        self.local.last += 1;
        let ticket = Ticket(self.local.last);
        let asked = Asked {
            ticket,
            since: cx.now(),
            overdue: false,
            what,
        };
        let pending = self.local.pending(folder);
        pending.marker.used = true;
        if pending.asked.replace(asked).is_some() {
            // One request at a time: the other's answer would find nothing.
            self.counters.bug();
        }
        cx.disk().ask(ticket, Request { folder, action });
    }

    /// Reads the file at `at`, or waits while another long one is held.
    pub(crate) fn read(&mut self, cx: &mut dyn Context, at: At, found: Found) {
        if found.size > MAX_SHORT && self.local.holds_long() {
            self.local.pending(at.0).later.insert(at.1);
            return;
        }
        self.ask(cx, at.0, What::Read(at.1, found, Vec::new()));
    }

    /// The answer to what was asked.
    fn local_answer(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        what: What,
        outcome: Outcome,
    ) -> Option<LocalChange> {
        let has_room = self.local.has_room();
        if let What::Mark(new) = what {
            self.marked(cx, folder, new, &outcome);
            return None;
        }
        if outcome == Outcome::Later(Delay::Gone) {
            // Whatever folder is there next, the disk is to be told its tag
            // before anything else is asked.
            self.local.pending(folder).marker.turn = Turn::Later;
        }
        if let What::Look(path) | What::Read(path, ..) | What::GivenUp(path) = &what
            && let Outcome::Seen(seen) | Outcome::Changed(seen) = &outcome
        {
            // Whatever becomes of the answer.
            self.hidden_by(&(folder, path.clone()), *seen);
        }
        if let What::Look(path) = &what
            && outcome != Outcome::Seen(Seen::Absent)
        {
            // A file being saved may have the look put off: it is not gone.
            self.appears(&(folder, path.clone()));
        }
        let path = match (what, outcome) {
            // It was overdue, and others have taken its place.
            (What::Look(path), _) if !has_room => {
                self.local.pending(folder).wait(path);
                return None;
            }
            (What::Fill(filling), outcome) => {
                self.filled(cx, folder, *filling, outcome);
                return None;
            }
            (What::Change(change), outcome) => {
                return self.change_answered(cx, folder, change, outcome);
            }
            (What::Tidy(tidying), outcome) => {
                self.tidied(cx, folder, *tidying, &outcome);
                return None;
            }
            (What::Drop(path), _) => {
                self.local.pending(folder).due.extend(path);
                return None;
            }
            (What::List(listing), outcome) => {
                self.listed(cx, folder, listing, outcome);
                return None;
            }
            // Taken above.
            (What::Mark(_), _) => return None,
            (What::GivenUp(path), _) => {
                self.local.pending(folder).wait(path);
                return None;
            }
            (What::Look(path), Outcome::Seen(seen)) => {
                return self.seen_at(cx, (folder, path), seen, true);
            }
            (What::Read(path, found, mut bytes), Outcome::Bytes(more)) => {
                let left = found.size.saturating_sub(bytes.len() as u64);
                let len = more.len() as u64;
                if len > 0 && len <= left.min(u64::from(MAX_READ)) {
                    bytes.extend_from_slice(&more);
                    if len < left {
                        self.ask(cx, folder, What::Read(path, found, bytes));
                        return None;
                    }
                    return self.read_whole(cx, (folder, path), found, &bytes);
                }
                // Its size is not what the disk said: it changed.
                path
            }
            (What::Look(path) | What::Read(path, ..), Outcome::Cannot(_)) => {
                self.local.pending(folder).reported.remove(&path);
                bump(&mut self.counters.disk_refusals);
                let at = (folder, path);
                if self.unsettled(&at) {
                    self.stick(at);
                } else {
                    self.raise_local(folder, IssueKind::DiskRefused);
                }
                return None;
            }
            (What::Read(path, ..), Outcome::Changed(_))
            | (What::Look(path) | What::Read(path, ..), Outcome::Later(_)) => path,
            (What::Look(path) | What::Read(path, ..), _) => {
                // An answer to another kind of request.
                self.counters.bug();
                path
            }
        };
        self.local.pending(folder).later.insert(path);
        None
    }

    /// What a write came to, a `deletion` or not; `None` when it was no change.
    pub(crate) fn local_written(
        &mut self,
        at: At,
        written: Result<Option<RecordHash>, WriteFailure>,
        deletion: bool,
    ) -> Option<LocalChange> {
        match written {
            Ok(None) => None,
            Ok(Some(record)) => Some(LocalChange {
                folder: at.0,
                path: at.1,
                result: Ok(record),
            }),
            Err(why) => Some(self.local_refused(at, why, deletion)),
        }
    }

    /// A change refused, kept to be looked at again if that can help.
    pub(crate) fn local_refused(
        &mut self,
        (folder, path): At,
        why: WriteFailure,
        deletion: bool,
    ) -> LocalChange {
        match why {
            WriteFailure::Paused | WriteFailure::Store(_) => {
                self.local.pending(folder).later.insert(path.clone());
            }
            WriteFailure::OwnVersionNotOnDisk => {
                // The same handler may have committed what it waits for.
                let refused = self.refused(folder, &path, deletion);
                if refused {
                    let at = (folder, path.clone());
                    // What is gone with a directory is deleted without it.
                    self.look_beneath(&at);
                    self.set_aside(&at);
                }
                let p = self.local.pending(folder);
                if refused {
                    p.block(path.clone(), deletion);
                } else {
                    p.later.insert(path.clone());
                }
            }
            WriteFailure::TooLarge => self.raise_local(folder, IssueKind::FileTooLarge),
            _ => {}
        }
        LocalChange {
            folder,
            path,
            result: Err(why),
        }
    }

    pub(crate) fn raise_local(&mut self, folder: FolderId, kind: IssueKind) {
        self.issues.raise(Issue {
            folder: Some(folder),
            kind,
            subject: Subject::None,
        });
    }
}

/// The write of a file found on the disk.
pub(crate) const fn file<'a>(path: &'a str, content: &'a [u8]) -> Edit<'a> {
    Edit::File {
        path,
        content,
        unless_same: true,
        stamp: None,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::assert_is_empty,
    reason = "test code"
)]
mod tests {
    use super::*;
    use crate::disk::{Delay, Page, Refusal, STAMP_LEN, Stamp, Walk};
    use crate::issues::StoreFailureCause;
    use crate::runtime::{Peer, Storage};
    use crate::testkit::{Net, config, folder_key, noise};
    use crate::tests::folder;
    use crate::walks::APART;

    #[test]
    fn a_path_is_sought_while_anything_is_to_give_it_a_turn() {
        assert!(!Pending::default().seeks("a"));
        let sought: [fn(&mut Pending, String); 8] = [
            |p, path| assert!(p.waiting.insert(path)),
            |p, path| assert!(p.due.insert(path)),
            |p, path| assert!(p.later.insert(path)),
            |p, path| assert!(p.for_room.insert(path)),
            |p, path| assert!(p.named.insert(path)),
            |p, path| p.resume = Some(path),
            |p, path| p.block(path, true),
            |p, path| assert!(!p.walks.misses(&path, None, Instant::ZERO)),
        ];
        for (n, seek) in sought.into_iter().enumerate() {
            let mut p = Pending::default();
            seek(&mut p, "a".into());
            assert!(p.seeks("a") && !p.seeks("b"), "{n}");
        }
    }

    #[test]
    fn a_refused_path_past_the_names_kept_is_known_by_the_least_of_them() {
        let mut p = Pending::default();
        p.block("b".into(), false);
        p.block("c/d".into(), true);
        assert_eq!((p.blocked.len(), &p.blocked_from), (MAX_BLOCKED, &None));
        p.block("a".into(), true);
        assert_eq!(p.blocked_from.as_deref(), Some("c/d"));
        // A deletion waits for the timer, at its path or above it; a write is
        // looked at now, and so is any path past those kept.
        for (path, blocked) in [
            ("a", true),
            ("a/x", false),
            ("b", true),
            ("c", false),
            ("c/d", true),
        ] {
            assert_eq!(p.is_blocked(path), blocked, "{path}");
        }
        assert!(p.is_blocked("z"), "past those kept");
        p.unblocks_rest();
        assert!(p.blocked_from.is_some() && p.lists(Instant::ZERO).is_none());
        assert!(!p.unblock("a/x") && p.later.contains("a"));
        assert!(p.unblock("b") && p.unblock("c/d") && p.unblock("z"));
        assert!(!p.unblock("b"));
        p.block("b".into(), true);
        assert!(!p.unblock("b") && p.later.contains("b"));
        assert!(p.blocked.is_empty());
        p.unblocks_rest();
        assert!(p.blocked_from.is_none() && p.lists(Instant::ZERO).is_some());
    }

    fn found(kind: Kind, size: usize, version: u8) -> Found {
        Found {
            kind,
            size: size as u64,
            mtime_ns: 1_000 + i64::from(version),
            mode: None,
            stamp: Stamp([version; STAMP_LEN]),
            id: None,
        }
    }

    fn file_of(bytes: &[u8], version: u8) -> Seen {
        Seen::Here(found(Kind::File, bytes.len(), version))
    }

    /// One node whose disk the test answers for.
    fn by_hand(keys: Vec<licketysync_keys::FolderKey>) -> Net {
        let mut net = Net::new(vec![config(0, keys)]);
        net.nodes[0].cx.files.by_hand = true;
        // The walks after the start find nothing.
        while let Some((ticket, request)) = net.nodes[0].cx.files.asked.pop_front() {
            assert!(matches!(request.action, Action::List { deep: true, .. }));
            let outcome = Outcome::Listed(Page::default());
            let event = DiskEvent::Answer { ticket, outcome };
            net.with(0, |e, cx| e.disk_event(cx, event));
        }
        net
    }

    fn one(tier: u8) -> Net {
        by_hand(vec![folder_key(1, tier)])
    }

    fn report(net: &mut Net, path: &str, seen: Seen) -> Option<LocalChange> {
        let event = DiskEvent::Report {
            folder: folder(),
            path: path.into(),
            seen,
            named: false,
        };
        net.with(0, |e, cx| e.disk_event(cx, event))
    }

    /// Reports `seen` at `path`, which a look then finds still there.
    fn there(net: &mut Net, path: &str, seen: Seen) -> Option<LocalChange> {
        assert_eq!(report(net, path, seen), None);
        assert_eq!(net.nodes[0].cx.files.asked[0].1.action, look(path));
        answer(net, Outcome::Seen(seen))
    }

    /// Answers a listing of the directory `path` is in, where nothing is.
    fn misses(net: &mut Net, path: &str) -> Option<LocalChange> {
        let Action::List { dir, .. } = &net.nodes[0].cx.files.asked[0].1.action else {
            panic!("not a listing");
        };
        assert_eq!(dir.as_deref(), parent(path));
        answer(net, Outcome::Listed(Page::default()))
    }

    /// Answers a page of a listing where only `is` is.
    fn lists(net: &mut Net, is: &[(&str, Seen)]) -> Option<LocalChange> {
        assert!(matches!(
            net.nodes[0].cx.files.asked[0].1.action,
            Action::List { .. }
        ));
        let found = is.iter().filter_map(|(path, seen)| match seen {
            Seen::Here(found) => Some(((*path).to_owned(), *found)),
            _ => None,
        });
        let page = Page {
            found: found.collect(),
            ..Page::default()
        };
        answer(net, Outcome::Listed(page))
    }

    /// `path`, which was reported or found gone, is missed by two listings.
    fn missed(net: &mut Net, path: &str) {
        assert_eq!(misses(net, path), None);
        assert!(net.nodes[0].cx.files.asked.is_empty(), "not at once");
        net.advance(APART);
        assert_eq!(misses(net, path), None);
    }

    /// Reports `path` gone, which two listings and a look then find so too.
    fn gone(net: &mut Net, path: &str) -> Option<LocalChange> {
        assert_eq!(report(net, path, Seen::Absent), None);
        // Later than any listing before.
        net.advance(APART);
        missed(net, path);
        assert_eq!(net.nodes[0].cx.files.asked[0].1.action, look(path));
        answer(net, Outcome::Seen(Seen::Absent))
    }

    /// The one request outstanding, taken.
    fn asked(net: &mut Net) -> (Ticket, Action) {
        let queue = &mut net.nodes[0].cx.files.asked;
        assert_eq!(queue.len(), 1, "one path at a time");
        let (ticket, request) = queue.pop_front().unwrap();
        assert_eq!(request.folder, folder());
        (ticket, request.action)
    }

    /// Answers the one request outstanding.
    fn answer(net: &mut Net, outcome: Outcome) -> Option<LocalChange> {
        let (ticket, _) = asked(net);
        net.with(0, |e, cx| {
            e.disk_event(cx, DiskEvent::Answer { ticket, outcome })
        })
    }

    fn idle(net: &Net) -> bool {
        net.nodes[0].cx.files.asked.is_empty() && !net.nodes[0].engine.local_changes_pending()
    }

    fn look(path: &str) -> Action {
        Action::Look { path: path.into() }
    }

    /// Reports `bytes` at `path` and hands them over.
    fn save(net: &mut Net, path: &str, bytes: &[u8], version: u8) -> Option<LocalChange> {
        assert_eq!(report(net, path, file_of(bytes, version)), None);
        answer(net, Outcome::Bytes(bytes.to_vec()))
    }

    fn content(net: &Net, path: &str) -> Option<Vec<u8>> {
        let n = &net.nodes[0];
        let files = n.engine.files(&folder());
        let hash = files.iter().find(|f| f.path == path)?.current?;
        Some(n.engine.read_file(&n.cx.storage, &folder(), &hash).unwrap())
    }

    fn bugs(net: &Net) -> u64 {
        net.nodes[0].engine.counters().internal_errors
    }

    #[test]
    fn a_file_a_scan_found_is_read_by_version_in_pieces_and_written() {
        let mut net = one(1);
        let bytes = noise(1, MAX_READ as usize + 10);
        net.nodes[0].cx.files.asked.clear();
        assert_eq!(report(&mut net, "a", file_of(&bytes, 3)), None);
        let split = MAX_READ as usize;
        for (offset, piece) in [(0, &bytes[..split]), (split, &bytes[split..])] {
            let (ticket, action) = asked(&mut net);
            assert_eq!(
                action,
                Action::Read {
                    path: "a".into(),
                    stamp: Stamp([3; STAMP_LEN]),
                    offset: offset as u64,
                    len: u32::try_from(piece.len()).unwrap(),
                }
            );
            let outcome = Outcome::Bytes(piece.to_vec());
            let change = net.with(0, |e, cx| {
                e.disk_event(cx, DiskEvent::Answer { ticket, outcome })
            });
            assert_eq!(change.is_some(), offset > 0);
        }
        assert_eq!(content(&net, "a"), Some(bytes));
        let files = net.nodes[0].engine.files(&folder());
        assert_eq!(files[0].heads[0].mtime_ns, 1_003, "the file's own time");
        assert!(idle(&net));
    }

    #[test]
    fn what_the_folder_holds_already_writes_no_record() {
        let mut net = one(1);
        assert!(save(&mut net, "a", b"one", 1).unwrap().result.is_ok());
        assert_eq!(save(&mut net, "a", b"one", 2), None, "the same content");
        let dir = Seen::Here(found(Kind::Directory, 0, 1));
        assert!(there(&mut net, "d", dir).unwrap().result.is_ok());
        assert_eq!(report(&mut net, "d", dir), None);
        assert_eq!(report(&mut net, "gone", Seen::Absent), None);
        for untold in [Seen::Foreign, Seen::Unseen] {
            for path in ["a", "d"] {
                assert_eq!(report(&mut net, path, untold), None, "{untold:?}");
            }
        }
        let view = net.nodes[0].engine.folder(&folder()).unwrap();
        assert_eq!(view.records.len(), 2);
        assert_eq!(net.nodes[0].engine.counters().writes_refused, 0);
        assert!(idle(&net));
        // Another content of the same length is a change, and so is the old
        // content once the path was deleted.
        assert_eq!(there(&mut net, "a", file_of(b"two", 3)), None);
        let two = answer(&mut net, Outcome::Bytes(b"two".to_vec()));
        assert!(two.unwrap().result.is_ok());
        assert!(gone(&mut net, "a").unwrap().result.is_ok());
        assert_eq!(content(&net, "a"), None);
        assert_eq!(report(&mut net, "a", Seen::Absent), None, "deleted once");
        assert!(save(&mut net, "a", b"two", 4).unwrap().result.is_ok());
        assert_eq!(content(&net, "a"), Some(b"two".to_vec()));
    }

    #[test]
    fn an_empty_file_is_written_unread_and_a_file_replaces_a_directory() {
        let mut net = one(1);
        let dir = Seen::Here(found(Kind::Directory, 0, 1));
        assert!(there(&mut net, "a", dir).unwrap().result.is_ok());
        assert!(
            there(&mut net, "a", file_of(b"", 2))
                .unwrap()
                .result
                .is_ok()
        );
        assert_eq!(content(&net, "a"), Some(Vec::new()));
        assert!(there(&mut net, "a", dir).unwrap().result.is_ok());
        let files = net.nodes[0].engine.files(&folder());
        assert_eq!(files[0].heads[0].kind, Kind::Directory);
        assert!(idle(&net));
    }

    #[test]
    fn an_old_report_writes_down_nothing_that_is_no_longer_there() {
        let dir = Seen::Here(found(Kind::Directory, 0, 1));
        for old in [Seen::Absent, dir, file_of(b"", 1)] {
            let mut net = one(1);
            let first = save(&mut net, "a", b"one", 2).unwrap().result;
            assert_eq!(report(&mut net, "a", old), None);
            if old == Seen::Absent {
                net.advance(APART);
                assert_eq!(lists(&mut net, &[("a", file_of(b"one", 2))]), None);
            }
            // A listing may be older than the report that came before it.
            assert_eq!(net.nodes[0].cx.files.asked[0].1.action, look("a"));
            // It is as it was written down, so it is not read again.
            assert_eq!(answer(&mut net, Outcome::Seen(file_of(b"one", 2))), None);
            let files = net.nodes[0].engine.files(&folder());
            assert_eq!(files[0].current, first.ok(), "{old:?}");
            assert!(idle(&net));
        }
    }

    #[test]
    fn an_old_report_does_not_settle_a_change_that_waits() {
        for old in [Seen::Absent, Seen::Foreign] {
            let mut net = one(1);
            assert_eq!(report(&mut net, "a", file_of(b"one", 1)), None);
            assert_eq!(answer(&mut net, Outcome::Later(Delay::Busy)), None);
            assert_eq!(report(&mut net, "a", old), None);
            assert_eq!(answer(&mut net, Outcome::Seen(file_of(b"one", 1))), None);
            assert!(answer(&mut net, Outcome::Bytes(b"one".to_vec())).is_some());
            assert_eq!(content(&net, "a"), Some(b"one".to_vec()));
            assert!(idle(&net));
        }
    }

    #[test]
    fn paths_reported_meanwhile_wait_and_are_looked_at_afresh() {
        let mut net = one(1);
        assert_eq!(report(&mut net, "a", file_of(b"one", 1)), None);
        assert_eq!(report(&mut net, "c", Seen::Absent), None);
        assert_eq!(report(&mut net, "b", file_of(b"old", 1)), None);
        assert_eq!(report(&mut net, "b", file_of(b"older", 2)), None);
        let first = answer(&mut net, Outcome::Bytes(b"one".to_vec())).unwrap();
        assert_eq!(first.path, "a");
        assert_eq!(net.nodes[0].cx.files.asked[0].1.action, look("b"));
        assert_eq!(answer(&mut net, Outcome::Seen(file_of(b"new", 3))), None);
        let second = answer(&mut net, Outcome::Bytes(b"new".to_vec())).unwrap();
        assert_eq!(
            (second.path.as_str(), content(&net, "b")),
            ("b", Some(b"new".to_vec()))
        );
        assert_eq!(answer(&mut net, Outcome::Seen(Seen::Absent)), None);
        assert!(idle(&net));
        assert_eq!(bugs(&net), 0);
    }

    #[test]
    fn a_file_that_changed_while_read_is_looked_at_again_later() {
        for outcome in [
            Outcome::Changed(Seen::Absent),
            Outcome::Later(Delay::Busy),
            // Its end came before its size, or after.
            Outcome::Bytes(Vec::new()),
            Outcome::Bytes(b"longer".to_vec()),
        ] {
            let mut net = one(1);
            assert_eq!(report(&mut net, "a", file_of(b"one", 1)), None);
            assert_eq!(answer(&mut net, outcome), None);
            assert!(net.nodes[0].cx.files.asked.is_empty(), "not at once");
            assert!(net.nodes[0].engine.local_changes_pending());
            net.advance(LOCAL_RETRY.checked_sub(Duration::from_nanos(1)).unwrap());
            assert!(net.nodes[0].cx.files.asked.is_empty());
            net.advance(Duration::from_nanos(1));
            assert_eq!(net.nodes[0].cx.files.asked[0].1.action, look("a"));
            assert_eq!(answer(&mut net, Outcome::Later(Delay::Io)), None);
            net.advance(LOCAL_RETRY);
            assert_eq!(answer(&mut net, Outcome::Seen(file_of(b"new", 2))), None);
            assert!(answer(&mut net, Outcome::Bytes(b"new".to_vec())).is_some());
            assert_eq!(content(&net, "a"), Some(b"new".to_vec()));
            assert!(idle(&net));
            assert_eq!(bugs(&net), 0);
        }
    }

    #[test]
    fn a_file_the_disk_refuses_raises_an_issue_and_waits_for_its_next_report() {
        let mut net = one(1);
        assert_eq!(report(&mut net, "a", file_of(b"one", 1)), None);
        assert_eq!(answer(&mut net, Outcome::Cannot(Refusal::Denied)), None);
        assert!(idle(&net));
        let engine = &net.nodes[0].engine;
        assert_eq!(engine.counters().disk_refusals, 1);
        assert_eq!(engine.issues().list()[0].kind, IssueKind::DiskRefused);
        assert!(save(&mut net, "a", b"one", 1).unwrap().result.is_ok());
    }

    #[test]
    fn a_file_past_the_limit_is_refused_with_an_issue_and_nothing_read() {
        let mut net = one(1);
        let of = |size| {
            let mut f = found(Kind::File, 0, 1);
            f.size = size;
            Seen::Here(f)
        };
        for size in [MAX_LOCAL_FILE + 1, u64::MAX] {
            let refused = report(&mut net, "a", of(size)).unwrap();
            assert_eq!(refused.result, Err(WriteFailure::TooLarge));
            assert!(idle(&net), "nothing asked, nothing to try again");
        }
        let engine = &net.nodes[0].engine;
        assert_eq!(engine.issues().list()[0].kind, IssueKind::FileTooLarge);
        assert_eq!(report(&mut net, "a", of(MAX_LOCAL_FILE)), None);
        assert!(matches!(asked(&mut net).1, Action::Read { offset: 0, .. }));
    }

    #[test]
    fn a_read_that_brings_more_than_the_size_reported_stops() {
        let mut net = one(1);
        let bytes = noise(2, MAX_READ as usize + 3);
        assert_eq!(report(&mut net, "a", file_of(&bytes, 1)), None);
        let (first, rest) = bytes.split_at(MAX_READ as usize);
        assert_eq!(answer(&mut net, Outcome::Bytes(first.to_vec())), None);
        let more = [rest, b"!"].concat();
        assert_eq!(answer(&mut net, Outcome::Bytes(more)), None);
        assert!(
            net.nodes[0].cx.files.asked.is_empty(),
            "it asks for no more"
        );
        assert_eq!(content(&net, "a"), None);
        assert!(
            net.nodes[0].engine.local_changes_pending(),
            "looked at again"
        );
    }

    #[test]
    fn a_change_found_while_the_store_fails_is_written_once_it_works() {
        let mut net = one(1);
        net.nodes[0].cx.storage.commit_fails = true;
        let failed = save(&mut net, "a", b"one", 1).unwrap().result;
        assert_eq!(failed, Err(WriteFailure::Store(StoreFailureCause::Io)));
        // Paused: nothing is asked, whatever is reported.
        for _ in 0..20 {
            net.advance(LOCAL_RETRY);
            assert_eq!(report(&mut net, "a", file_of(b"one", 1)), None);
            assert!(net.nodes[0].cx.files.asked.is_empty());
        }
        assert!(net.nodes[0].engine.local_changes_pending());
        net.nodes[0].cx.storage.commit_fails = false;
        for _ in 0..20 {
            if !net.nodes[0].cx.files.asked.is_empty() {
                break;
            }
            net.advance(LOCAL_RETRY);
        }
        assert_eq!(answer(&mut net, Outcome::Seen(file_of(b"one", 1))), None);
        assert!(answer(&mut net, Outcome::Bytes(b"one".to_vec())).is_some());
        assert_eq!(content(&net, "a"), Some(b"one".to_vec()));
        assert_eq!(lists(&mut net, &[("a", file_of(b"one", 1))]), None);
        assert!(idle(&net));
    }

    #[test]
    fn a_read_key_and_a_bad_path_are_refused_with_nothing_read() {
        let mut net = one(2);
        let refused = report(&mut net, "a", file_of(b"one", 1)).unwrap();
        assert_eq!(refused.result, Err(WriteFailure::NotWriteKey));
        assert_eq!(net.nodes[0].engine.counters().writes_refused, 1);
        assert!(idle(&net));
        let mut net = one(1);
        let refused = report(&mut net, "a/../secret", file_of(b"one", 1)).unwrap();
        assert!(matches!(refused.result, Err(WriteFailure::Path(_))));
        assert!(!format!("{refused:?}").contains("secret"));
        assert!(idle(&net));
        let event = DiskEvent::Report {
            folder: FolderId([9; 32]),
            path: "a".into(),
            seen: file_of(b"one", 1),
            named: false,
        };
        let refused = net.with(0, |e, cx| e.disk_event(cx, event)).unwrap();
        assert_eq!(refused.result, Err(WriteFailure::UnknownFolder));
    }

    #[test]
    fn an_answer_to_nothing_asked_or_of_another_kind_is_a_counted_bug() {
        let mut net = one(1);
        let stray = |ticket| DiskEvent::Answer {
            ticket,
            outcome: Outcome::Done(None),
        };
        net.with(0, |e, cx| e.on_disk(cx, stray(Ticket(9))));
        assert_eq!(bugs(&net), 1);
        assert_eq!(report(&mut net, "a", file_of(b"one", 1)), None);
        net.with(0, |e, cx| e.on_disk(cx, stray(Ticket(9))));
        assert_eq!(bugs(&net), 2);
        assert_eq!(
            net.nodes[0].cx.files.asked.len(),
            1,
            "what was asked stands"
        );
        assert_eq!(answer(&mut net, Outcome::Done(None)), None);
        assert_eq!(bugs(&net), 3);
        assert!(
            net.nodes[0].engine.local_changes_pending(),
            "looked at again"
        );
    }

    #[test]
    fn a_change_waiting_is_never_given_two_records() {
        // A path that waits for its retry is reported meanwhile: the report
        // is taken and the retry has nothing left to look at.
        let mut net = one(1);
        assert_eq!(report(&mut net, "a", file_of(b"one", 1)), None);
        assert_eq!(answer(&mut net, Outcome::Later(Delay::Busy)), None);
        // Whatever it says, since it may be older than what waits.
        assert_eq!(there(&mut net, "a", file_of(b"one", 1)), None);
        assert!(answer(&mut net, Outcome::Bytes(b"one".to_vec())).is_some());
        assert!(idle(&net));
        net.advance(LOCAL_RETRY);
        assert!(idle(&net));
        let staged = net.nodes[0].cx.storage.scan(b"e/r/").unwrap();
        assert_eq!(staged.len(), 1);
    }

    /// Five folders of one device, more than it asks for at once.
    fn five() -> (Net, Vec<FolderId>) {
        let keys: Vec<_> = (1..=5).map(|n| folder_key(n, 1)).collect();
        let net = by_hand(keys);
        let folders = net.nodes[0].engine.folder_ids().collect();
        (net, folders)
    }

    fn report_in(net: &mut Net, folder: FolderId, path: &str, seen: Seen) {
        let path = path.into();
        let event = DiskEvent::Report {
            folder,
            path,
            seen,
            named: false,
        };
        assert_eq!(net.with(0, |e, cx| e.disk_event(cx, event)), None);
    }

    fn asked_folders(net: &Net) -> Vec<FolderId> {
        net.nodes[0]
            .cx
            .files
            .asked
            .iter()
            .map(|(_, r)| r.folder)
            .collect()
    }

    fn stalled(net: &Net) -> usize {
        let issues = net.nodes[0].engine.issues().list();
        let kind = IssueKind::DiskStalled;
        issues.iter().filter(|i| i.kind == kind).count()
    }

    #[test]
    fn a_folder_whose_disk_does_not_answer_keeps_no_other_waiting() {
        let (mut net, ids) = five();
        for id in &ids {
            report_in(&mut net, *id, "a", file_of(b"one", 1));
        }
        assert_eq!(
            asked_folders(&net),
            &ids[..MAX_ASKED],
            "one each, up to four"
        );
        assert_eq!(report(&mut net, "b", file_of(b"two", 1)), None);
        net.advance(OVERDUE.checked_sub(LOCAL_RETRY).unwrap());
        assert_eq!((asked_folders(&net).len(), stalled(&net)), (MAX_ASKED, 0));
        net.advance(LOCAL_RETRY);
        assert_eq!(stalled(&net), MAX_ASKED);
        assert_eq!(
            asked_folders(&net).last(),
            ids.last(),
            "the last one's turn"
        );
        // An answer that comes after all is no bug: the file is read afresh.
        let (ticket, request) = net.nodes[0].cx.files.asked.pop_front().unwrap();
        let answer = DiskEvent::Answer {
            ticket,
            outcome: Outcome::Bytes(b"one".to_vec()),
        };
        assert_eq!(net.with(0, |e, cx| e.disk_event(cx, answer)), None);
        let last = net.nodes[0].cx.files.asked.back().unwrap();
        assert_eq!(last.1.folder, request.folder);
        assert!(matches!(last.1.action, Action::Look { .. }));
        assert_eq!(bugs(&net), 0);
    }

    #[test]
    fn one_long_file_is_held_in_memory_at_a_time() {
        let (mut net, ids) = five();
        let sized = |size| {
            let Seen::Here(found) = file_of(b"one", 1) else {
                panic!("a file");
            };
            Seen::Here(Found { size, ..found })
        };
        for (id, size) in ids.iter().zip([MAX_SHORT, MAX_SHORT + 1, MAX_SHORT + 1]) {
            report_in(&mut net, *id, "a", sized(size));
        }
        assert_eq!(asked_folders(&net), &ids[..2], "a short one and a long one");
        report_in(&mut net, ids[3], "a", sized(MAX_SHORT));
        assert_eq!(asked_folders(&net), [ids[0], ids[1], ids[3]]);
    }

    #[test]
    fn a_file_saved_without_end_keeps_no_other_waiting() {
        let mut net = one(1);
        assert_eq!(report(&mut net, "a", file_of(b"0", 0)), None);
        assert_eq!(report(&mut net, "b", file_of(b"b", 1)), None);
        let mut looked = Vec::new();
        for n in 1..5 {
            assert_eq!(report(&mut net, "a", file_of(b"x", n)), None);
            answer(&mut net, Outcome::Bytes(vec![b'0' + n - 1]));
            let Action::Look { path } = net.nodes[0].cx.files.asked[0].1.action.clone() else {
                panic!("not a look");
            };
            assert_eq!(answer(&mut net, Outcome::Seen(file_of(b"x", n))), None);
            looked.push(path);
        }
        assert_eq!(looked[..3], ["b", "a", "a"]);
    }

    #[test]
    fn a_file_deleted_or_changed_while_the_program_was_off_is_noticed() {
        // No report says what went: the disk keeps no list of what there was.
        let mut net = one(1);
        for (path, bytes) in [("a", b"one"), ("b", b"two"), ("c", b"ten")] {
            assert!(save(&mut net, path, bytes, 1).unwrap().result.is_ok());
        }
        net.restart(0, config(0, vec![folder_key(1, 1)]));
        assert!(net.nodes[0].engine.local_changes_pending());
        let is = [("b", file_of(b"two", 1)), ("c", file_of(b"new", 2))];
        assert_eq!(lists(&mut net, &is), None);
        // The unchanged one is not even looked at.
        assert_eq!(net.nodes[0].cx.files.asked[0].1.action, look("c"));
        assert_eq!(answer(&mut net, Outcome::Seen(file_of(b"new", 2))), None);
        assert!(answer(&mut net, Outcome::Bytes(b"new".to_vec())).is_some());
        assert!(net.nodes[0].cx.files.asked.is_empty(), "not at once");
        net.advance(APART);
        assert_eq!(misses(&mut net, "a"), None);
        assert_eq!(net.nodes[0].cx.files.asked[0].1.action, look("a"));
        let gone = answer(&mut net, Outcome::Seen(Seen::Absent)).unwrap();
        assert!(gone.path == "a" && gone.result.is_ok());
        assert!(idle(&net));
        assert_eq!(content(&net, "a"), None);
        assert_eq!(content(&net, "c"), Some(b"new".to_vec()));
        assert_eq!(bugs(&net), 0);
    }

    #[test]
    fn without_a_write_key_an_unchanged_file_is_no_refused_change() {
        let mut net = Net::new(vec![
            config(0, vec![folder_key(1, 2)]),
            config(1, vec![folder_key(1, 1)]),
        ]);
        let write = |e: &mut Engine, cx: &mut crate::testkit::FakeCx| {
            e.write_file(cx, folder(), "a", b"one", 1)
        };
        net.with(1, write).unwrap();
        net.connect(0, 1);
        assert_eq!(content(&net, "a"), Some(b"one".to_vec()));
        net.nodes[0].cx.files.by_hand = true;
        assert_eq!(save(&mut net, "a", b"one", 1), None);
        assert_eq!(net.nodes[0].engine.counters().writes_refused, 0);
        let refused = save(&mut net, "a", b"two", 2).unwrap();
        assert_eq!(refused.result, Err(WriteFailure::NotWriteKey));
        assert!(idle(&net));
    }

    #[test]
    fn paths_past_the_limit_are_walked_for_though_one_is_never_free() {
        // The bug: what was forgotten was asked for again only once nothing was
        // to be looked at, so one file always busy kept it forgotten.
        let mut net = one(1);
        let busy = file_of(b"one", 1);
        assert_eq!(report(&mut net, "busy", busy), None);
        let name = |n: usize| format!("c{n:06}");
        let all = 3 * MAX_WAITING;
        let dir = found(Kind::Directory, 0, 1);
        for n in (0..all).rev() {
            assert_eq!(report(&mut net, &name(n), Seen::Here(dir)), None);
            let p = &net.nodes[0].engine.local.folders[&folder()];
            assert!(p.names() <= MAX_WAITING);
        }
        let is = (0..all).map(|n| (name(n), dir)).collect();
        let walk = Walk::new(is, Vec::new(), Vec::new());
        let mut written = BTreeSet::new();
        let mut walks = 0;
        while let Some((ticket, request)) = net.nodes[0].cx.files.asked.pop_front() {
            let outcome = match request.action {
                Action::Look { path } if path == "busy" => Outcome::Later(Delay::Busy),
                Action::Read { .. } => Outcome::Later(Delay::Busy),
                Action::Look { .. } => Outcome::Seen(Seen::Here(dir)),
                Action::List { after, max, .. } => {
                    walks += u32::from(after.is_none());
                    let p = &net.nodes[0].engine.local.folders[&folder()];
                    assert!(p.names() <= MAX_WAITING / 2, "room for what is found");
                    Outcome::Listed(walk.page(after.as_deref(), max, |_, found| *found))
                }
                other => panic!("{other:?}"),
            };
            let event = DiskEvent::Answer { ticket, outcome };
            if let Some(change) = net.with(0, |e, cx| e.disk_event(cx, event)) {
                assert!(change.result.is_ok() && written.insert(change.path));
            }
        }
        assert_eq!((written.len(), walks), (all, 1));
        assert!(net.nodes[0].engine.local_changes_pending(), "the busy one");
        assert_eq!(bugs(&net), 0);
    }

    #[test]
    fn each_thing_that_waits_for_the_timer_keeps_it_going() {
        assert!(!Pending::default().retries());
        let path = || BTreeSet::from(["a".to_owned()]);
        for p in [
            Pending {
                for_room: path(),
                ..Pending::default()
            },
            Pending {
                later: path(),
                ..Pending::default()
            },
        ] {
            assert!(p.retries());
        }
    }

    /// A person's directories that no record can name are not kept without
    /// end.
    #[test]
    fn only_so_many_directories_reported_are_remembered() {
        let mut net = one(1);
        for n in 0..=MAX_WAITING {
            let seen = Seen::Here(found(Kind::Directory, 0, 1));
            assert_eq!(report(&mut net, &format!("{n:06}"), seen), None);
        }
        let kept = &net.nodes[0].engine.local.folders[&folder()].reported;
        assert_eq!(kept.len(), MAX_WAITING);
    }

    #[test]
    fn overdue_looks_answered_together_start_no_more_reads_than_may_be() {
        // The bug: each went on to its read, whatever was outstanding.
        let keys: Vec<_> = (1..=9).map(|n| folder_key(n, 1)).collect();
        let mut net = by_hand(keys);
        let ids: Vec<_> = net.nodes[0].engine.folder_ids().collect();
        for id in &ids {
            let empty = file_of(b"", 1);
            report_in(&mut net, *id, "a", empty);
        }
        // Two rounds stall, so that eight are overdue and one is not.
        net.advance(OVERDUE);
        net.advance(OVERDUE);
        assert_eq!(asked_folders(&net).len(), ids.len());
        let looks: Vec<_> = net.nodes[0].cx.files.asked.drain(..).collect();
        for (ticket, _) in looks {
            let outcome = Outcome::Seen(file_of(b"one", 1));
            net.with(0, |e, cx| {
                e.disk_event(cx, DiskEvent::Answer { ticket, outcome })
            });
            assert!(asked_folders(&net).len() <= MAX_ASKED);
        }
        assert_eq!(asked_folders(&net).len(), MAX_ASKED);
        assert_eq!(bugs(&net), 0);
    }

    #[test]
    fn a_folder_that_is_gone_is_asked_for_nothing_until_it_is_back() {
        let mut net = one(1);
        assert!(save(&mut net, "a", b"one", 1).unwrap().result.is_ok());
        let stands = |net: &mut Net, trouble| {
            net.stands(0, folder(), trouble);
        };
        assert_eq!(report(&mut net, "a", file_of(b"two", 2)), None);
        stands(&mut net, Some(Trouble::Gone));
        assert_eq!(answer(&mut net, Outcome::Later(Delay::Gone)), None);
        assert_eq!(report(&mut net, "a", Seen::Absent), None);
        net.advance(OVERDUE);
        assert!(net.nodes[0].cx.files.asked.is_empty());
        assert_eq!(content(&net, "a"), Some(b"one".to_vec()));
        let issues = net.nodes[0].engine.issues().list();
        assert_eq!(issues[0].kind, IssueKind::DiskTrouble(Trouble::Gone));
        stands(&mut net, None);
        assert_eq!(answer(&mut net, Outcome::Seen(file_of(b"two", 2))), None);
        assert!(answer(&mut net, Outcome::Bytes(b"two".to_vec())).is_some());
        assert_eq!(lists(&mut net, &[("a", file_of(b"two", 2))]), None);
        assert!(idle(&net));
        // What cannot be written can still be read.
        stands(&mut net, Some(Trouble::ReadOnly));
        assert!(save(&mut net, "a", b"three", 3).unwrap().result.is_ok());
        assert!(idle(&net));
    }

    #[test]
    fn a_read_key_never_asks_what_became_of_a_directory() {
        let mut net = one(2);
        let dir = Seen::Here(found(Kind::Directory, 0, 1));
        let refused = report(&mut net, "d", dir).unwrap();
        assert_eq!(refused.result, Err(WriteFailure::NotWriteKey));
        let mut net = one(1);
        let refused = report(&mut net, "d/../x", dir).unwrap();
        assert!(matches!(refused.result, Err(WriteFailure::Path(_))));
        assert!(idle(&net));
    }
}
