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
//! older than what is there by now. What the disk calls foreign (a symlink, a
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
//! ones, and once it has done half of the rest it asks for them again
//! ([`Action::Rescan`]). A request not answered for [`OVERDUE`], on a drive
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
//! ([`Trouble::Gone`]), or no longer has a version of this device's own that is
//! not on its disk ([`WriteFailure::OwnVersionNotOnDisk`]; TM-22, TM-40), for
//! which only the paths a commit touched are checked. At most [`MAX_BLOCKED`]
//! of these are kept by name; past that a path is looked at whenever a commit
//! touches it, and all of them once those kept are done. A
//! file the disk refuses ([`Outcome::Cannot`]) raises an issue and waits for
//! its next report, which the disk owes once it may be read. After a restart
//! the disk reports again what it finds. What is refused for good waits for
//! that, or for the file's next change: a file too large, a path no record can
//! hold, a folder whose key cannot write or that is not usable or has no
//! counter left, and a failure of the engine's own.
//!
//! Not here yet: the change brake, renames, ignored files and the stamps of
//! what was last recorded, which come with the scanner; without those stamps
//! every file is read once after each start.

use core::fmt;
use core::ops::Bound;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use licketysync_keys::{FolderId, RecordHash};
use licketysync_protocol::limits::{MAX_CHUNK_PLAINTEXT, MAX_CHUNKS};
use licketysync_protocol::record::Kind;

use crate::disk::{Action, DiskEvent, Found, MAX_READ, Outcome, Request, Seen, Ticket, Trouble};
use crate::engine::Engine;
use crate::issues::{Issue, IssueKind, Subject, bump};
use crate::runtime::{Context, Instant};
use crate::timers::Purpose;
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

/// The largest file read from the disk: 256 MiB, since it is held whole.
pub(crate) const MAX_LOCAL_FILE: u64 = 256 << 20;

const _: () = assert!(MAX_LOCAL_FILE <= MAX_CHUNKS as u64 * MAX_CHUNK_PLAINTEXT as u64);

/// A path of a folder.
type At = (FolderId, String);

/// The changes on the disk not yet written down (module documentation).
#[derive(Default)]
pub(crate) struct Local {
    /// The ticket of the last request.
    last: u64,
    /// The folder last asked for something.
    turn: Option<FolderId>,
    folders: BTreeMap<FolderId, Pending>,
}

/// One folder's.
#[derive(Default)]
struct Pending {
    asked: Option<Asked>,
    /// Paths to look at, each when its turn comes.
    waiting: BTreeSet<String>,
    /// Paths to look at once the retry timer fires.
    later: BTreeSet<String>,
    /// Paths to look at once no version of this device's own there is off its
    /// disk.
    blocked: BTreeSet<String>,
    /// The least path of those for which `blocked` had no room.
    blocked_from: Option<String>,
    /// The path last asked for: the turn goes to the one after it.
    last: String,
    /// The least path forgotten for want of room.
    forgotten: Option<String>,
    /// The disk could not rescan: ask again once the retry timer fires.
    rescan_later: bool,
    /// The disk says the folder is gone for now.
    gone: bool,
}

/// The one request outstanding for a folder.
struct Asked {
    ticket: Ticket,
    since: Instant,
    /// Unanswered for [`OVERDUE`].
    overdue: bool,
    what: What,
}

enum What {
    /// What is at a path.
    Look(String),
    /// The file being read and its bytes so far.
    Read(String, Found, Vec<u8>),
    /// The file of a read that was given up.
    GivenUp(String),
    /// Every path from this one on.
    Rescan(String),
}

impl Pending {
    /// `path` is to be looked at when its turn comes.
    fn wait(&mut self, path: String) {
        self.waiting.insert(path);
        if self.names() > MAX_WAITING
            && let Some(last) = self.waiting.pop_last()
        {
            least(&mut self.forgotten, last);
        }
    }

    /// The names kept of paths to look at.
    fn names(&self) -> usize {
        self.waiting.len() + self.later.len()
    }

    /// `path` is to be looked at once a commit touched it.
    fn block(&mut self, path: String) {
        self.blocked.insert(path);
        if self.blocked.len() > MAX_BLOCKED
            && let Some(last) = self.blocked.pop_last()
        {
            least(&mut self.blocked_from, last);
        }
    }

    /// A commit touched `path`: whether its write may have been waiting for
    /// that.
    fn unblock(&mut self, path: &str) -> bool {
        self.blocked.remove(path) || self.blocked_from.as_deref().is_some_and(|f| f <= path)
    }

    /// The next path in turn.
    fn next(&mut self) -> Option<String> {
        let after = (Bound::Excluded(&self.last), Bound::Unbounded);
        let next = self.waiting.range::<String, _>(after).next();
        let path = next.or_else(|| self.waiting.first())?.clone();
        self.waiting.remove(&path);
        self.last.clone_from(&path);
        Some(path)
    }

    /// Whether what was forgotten is to be asked for again now: there is room
    /// for half of what may be kept, so each time that many more are kept.
    fn rescans(&self) -> bool {
        self.forgotten.is_some() && !self.rescan_later && self.names() <= MAX_WAITING / 2
    }

    /// Whether something waits for the retry timer.
    fn retries(&self) -> bool {
        !self.later.is_empty() || self.rescan_later || self.on_time()
    }

    /// Whether a request is outstanding that is not overdue.
    fn on_time(&self) -> bool {
        self.asked.as_ref().is_some_and(|a| !a.overdue)
    }

    fn idle(&self) -> bool {
        self.asked.is_none()
            && self.waiting.is_empty()
            && self.later.is_empty()
            && self.blocked.is_empty()
            && self.blocked_from.is_none()
            && self.forgotten.is_none()
    }
}

/// Lowers `to` to `path`, if that is less.
fn least(to: &mut Option<String>, path: String) {
    if to.as_ref().is_none_or(|t| path < *t) {
        *to = Some(path);
    }
}

impl Local {
    fn pending(&mut self, folder: FolderId) -> &mut Pending {
        self.folders.entry(folder).or_default()
    }

    /// Whether another request may be made.
    fn has_room(&self) -> bool {
        self.folders.values().filter(|p| p.on_time()).count() < MAX_ASKED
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
            DiskEvent::Report { folder, path, seen } => self.reported(cx, (folder, path), seen),
            DiskEvent::Answer { ticket, outcome } => {
                let asked = self.local.folders.iter_mut().find_map(|(id, p)| {
                    let asked = p.asked.take_if(|a| a.ticket == ticket)?;
                    Some((*id, asked.what))
                });
                let Some((folder, what)) = asked else {
                    // The disk answers each request once.
                    self.counters.bug();
                    return None;
                };
                self.local_answer(cx, folder, what, outcome)
            }
            DiskEvent::Folder {
                folder, trouble, ..
            } => {
                if self.folders.contains_key(&folder) {
                    self.local.pending(folder).gone = trouble == Some(Trouble::Gone);
                    if let Some(trouble) = trouble {
                        self.raise_local(folder, IssueKind::DiskTrouble(trouble));
                    }
                }
                None
            }
            // Nothing takes up a kept temporary file yet.
            DiskEvent::Kept { .. } => None,
        };
        self.next_local(cx);
        change
    }

    /// Whether a change on the disk is still to be written down.
    #[must_use]
    pub fn local_changes_pending(&self) -> bool {
        self.local.folders.values().any(|p| !p.idle())
    }

    /// The disk found `seen` at `at`: taken up now, or once its turn comes.
    fn reported(&mut self, cx: &mut dyn Context, at: At, seen: Seen) -> Option<LocalChange> {
        let Some(f) = self.folders.get(&at.0) else {
            bump(&mut self.counters.writes_refused);
            return Some(self.local_refused(at, WriteFailure::UnknownFolder));
        };
        let paused = f.held_paused();
        let room = self.local.has_room();
        let pending = self.local.pending(at.0);
        if paused || !room || pending.gone || pending.asked.is_some() {
            pending.wait(at.1);
            return None;
        }
        pending.last.clone_from(&at.1);
        pending.waiting.remove(&at.1);
        if pending.later.remove(&at.1) | pending.blocked.remove(&at.1) {
            // An old report must not settle a change still to be written down.
            self.ask(cx, at.0, What::Look(at.1));
            return None;
        }
        self.local_seen(cx, at, seen, false)
    }

    /// The retry timer fired: every path that waited for it is looked at, and
    /// what is overdue is given up.
    pub(crate) fn retry_local(&mut self, cx: &mut dyn Context) {
        let now = cx.now();
        let mut stalled = Vec::new();
        for (folder, p) in &mut self.local.folders {
            p.waiting.append(&mut p.later);
            p.rescan_later = false;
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
        for (folder, paths) in &work.sync.touched {
            if self.local.folders.get(folder).is_none_or(Pending::idle) {
                continue;
            }
            for path in paths {
                if self.local.pending(*folder).unblock(path) {
                    let refused = self.promotions(*folder, &file(path, &[])).is_err();
                    let p = self.local.pending(*folder);
                    if refused {
                        p.block(path.clone());
                    } else {
                        p.wait(path.clone());
                    }
                }
            }
            let p = self.local.pending(*folder);
            if p.blocked.is_empty()
                && let Some(from) = p.blocked_from.take()
            {
                least(&mut p.forgotten, from);
            }
        }
        self.next_local(cx);
    }

    /// Asks for the next path of each folder in turn, as many as may be, and
    /// arms the retry timer if anything waits for it.
    fn next_local(&mut self, cx: &mut dyn Context) {
        while self.local.has_room() {
            let ready = |(id, p): (&FolderId, &Pending)| {
                let free = p.asked.is_none() && !p.gone;
                let work = !p.waiting.is_empty() || p.rescans();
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
            let from = pending.rescans().then(|| pending.forgotten.take());
            let what = match from.flatten() {
                Some(from) => What::Rescan(from),
                None => What::Look(pending.next().unwrap_or_default()),
            };
            self.ask(cx, folder, what);
        }
        if self.local.folders.values().any(Pending::retries) {
            let when = cx.now().saturating_add(LOCAL_RETRY);
            if !self.timers.arm_once(cx, Purpose::LocalRetry, when) {
                self.counters.bug();
            }
        }
    }

    /// Asks for `what`: of a file being read, the next piece.
    fn ask(&mut self, cx: &mut dyn Context, folder: FolderId, what: What) {
        let action = match &what {
            What::Look(path) | What::GivenUp(path) => Action::Look { path: path.clone() },
            What::Rescan(from) => Action::Rescan { from: from.clone() },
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
        };
        self.local.last += 1;
        let ticket = Ticket(self.local.last);
        self.local.pending(folder).asked = Some(Asked {
            ticket,
            since: cx.now(),
            overdue: false,
            what,
        });
        cx.disk().ask(ticket, Request { folder, action });
    }

    /// What is at a path: a change is written at once, or its file asked for.
    /// Without `looked`, a report says so, and a change with nothing to read
    /// is looked at first.
    fn local_seen(
        &mut self,
        cx: &mut dyn Context,
        at: At,
        seen: Seen,
        looked: bool,
    ) -> Option<LocalChange> {
        let base = self
            .folders
            .get(&at.0)
            .and_then(|f| f.index.current(&at.1))
            .filter(|b| !b.deleted)
            .map(|b| b.kind);
        let (edit, found) = match seen {
            Seen::Foreign | Seen::Unseen => return None,
            Seen::Absent => {
                base?;
                (Edit::Delete { path: &at.1 }, None)
            }
            Seen::Here(d) if d.kind == Kind::Directory => {
                if base == Some(Kind::Directory) {
                    return None;
                }
                (Edit::Mkdir { path: &at.1 }, Some(d))
            }
            Seen::Here(f) => (file(&at.1, &[]), Some(f)),
        };
        // Nothing is asked for a write that would be refused.
        let size = found.map_or(0, |f| f.size);
        let allowed = self.refuse_up_front(at.0, &edit).and_then(|()| {
            if size > MAX_LOCAL_FILE {
                return Err(WriteFailure::TooLarge);
            }
            Ok(())
        });
        if let Err(why) = allowed {
            bump(&mut self.counters.writes_refused);
            return Some(self.local_refused(at, why));
        }
        if let Some(found) = found.filter(|f| f.kind == Kind::File && f.size > 0) {
            self.ask(cx, at.0, What::Read(at.1, found, Vec::new()));
            return None;
        }
        if !looked {
            self.ask(cx, at.0, What::Look(at.1));
            return None;
        }
        let mtime_ns = found.map_or_else(
            || {
                i64::try_from(cx.wall_time_us())
                    .unwrap_or(i64::MAX)
                    .saturating_mul(1_000)
            },
            |f| f.mtime_ns,
        );
        let written = self.write_unless_same(cx, at.0, edit, mtime_ns);
        self.local_written(at, written)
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
        let path = match (what, outcome) {
            // It was overdue, and others have taken its place.
            (What::Look(path), _) if !has_room => {
                self.local.pending(folder).wait(path);
                return None;
            }
            (What::Rescan(_), Outcome::Done(_)) => return None,
            (What::Rescan(from), outcome) => {
                if !matches!(outcome, Outcome::Later(_)) {
                    self.counters.bug();
                }
                let pending = self.local.pending(folder);
                least(&mut pending.forgotten, from);
                pending.rescan_later = true;
                return None;
            }
            (What::GivenUp(path), _) => {
                self.local.pending(folder).wait(path);
                return None;
            }
            (What::Look(path), Outcome::Seen(seen)) => {
                return self.local_seen(cx, (folder, path), seen, true);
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
                    let edit = file(&path, &bytes);
                    let written = self.write_unless_same(cx, folder, edit, found.mtime_ns);
                    return self.local_written((folder, path), written);
                }
                // Its size is not what the disk said: it changed.
                path
            }
            (What::Look(_) | What::Read(..), Outcome::Cannot(_)) => {
                bump(&mut self.counters.disk_refusals);
                self.raise_local(folder, IssueKind::DiskRefused);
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

    /// What a write came to; `None` when it was no change.
    fn local_written(
        &mut self,
        at: At,
        written: Result<Option<RecordHash>, WriteFailure>,
    ) -> Option<LocalChange> {
        match written {
            Ok(None) => None,
            Ok(Some(record)) => Some(LocalChange {
                folder: at.0,
                path: at.1,
                result: Ok(record),
            }),
            Err(why) => Some(self.local_refused(at, why)),
        }
    }

    /// A change refused, kept to be looked at again if that can help.
    fn local_refused(&mut self, (folder, path): At, why: WriteFailure) -> LocalChange {
        match why {
            WriteFailure::Paused | WriteFailure::Store(_) => {
                self.local.pending(folder).later.insert(path.clone());
            }
            WriteFailure::OwnVersionNotOnDisk => {
                // The same handler may have committed what it waits for.
                let refused = self.promotions(folder, &file(&path, &[])).is_err();
                let p = self.local.pending(folder);
                if refused {
                    p.block(path.clone());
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

    fn raise_local(&mut self, folder: FolderId, kind: IssueKind) {
        self.issues.raise(Issue {
            folder: Some(folder),
            kind,
            subject: Subject::None,
        });
    }
}

/// The write of a file found on the disk.
const fn file<'a>(path: &'a str, content: &'a [u8]) -> Edit<'a> {
    Edit::File {
        path,
        content,
        unless_same: true,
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
    use crate::disk::{Delay, Refusal, STAMP_LEN, Stamp};
    use crate::issues::StoreFailureCause;
    use crate::runtime::{Peer, Storage};
    use crate::testkit::{Net, config, folder_key, noise};
    use crate::tests::folder;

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

    fn one(tier: u8) -> Net {
        Net::new(vec![config(0, vec![folder_key(1, tier)])])
    }

    fn report(net: &mut Net, path: &str, seen: Seen) -> Option<LocalChange> {
        let event = DiskEvent::Report {
            folder: folder(),
            path: path.into(),
            seen,
        };
        net.with(0, |e, cx| e.disk_event(cx, event))
    }

    /// Reports `seen` at `path`, which a look then finds still there.
    fn there(net: &mut Net, path: &str, seen: Seen) -> Option<LocalChange> {
        assert_eq!(report(net, path, seen), None);
        assert_eq!(net.nodes[0].cx.asked[0].1.action, look(path));
        answer(net, Outcome::Seen(seen))
    }

    /// The one request outstanding, taken.
    fn asked(net: &mut Net) -> (Ticket, Action) {
        let queue = &mut net.nodes[0].cx.asked;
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
        net.nodes[0].cx.asked.is_empty() && !net.nodes[0].engine.local_changes_pending()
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
        net.nodes[0].cx.asked.clear();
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
        assert!(save(&mut net, "a", b"two", 3).unwrap().result.is_ok());
        assert!(there(&mut net, "a", Seen::Absent).unwrap().result.is_ok());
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
            assert_eq!(net.nodes[0].cx.asked[0].1.action, look("a"));
            assert_eq!(answer(&mut net, Outcome::Seen(file_of(b"one", 2))), None);
            assert_eq!(answer(&mut net, Outcome::Bytes(b"one".to_vec())), None);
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
        assert_eq!(net.nodes[0].cx.asked[0].1.action, look("b"));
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
            assert!(net.nodes[0].cx.asked.is_empty(), "not at once");
            assert!(net.nodes[0].engine.local_changes_pending());
            net.advance(LOCAL_RETRY.checked_sub(Duration::from_nanos(1)).unwrap());
            assert!(net.nodes[0].cx.asked.is_empty());
            net.advance(Duration::from_nanos(1));
            assert_eq!(net.nodes[0].cx.asked[0].1.action, look("a"));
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
        assert!(net.nodes[0].cx.asked.is_empty(), "it asks for no more");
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
            assert!(net.nodes[0].cx.asked.is_empty());
        }
        assert!(net.nodes[0].engine.local_changes_pending());
        net.nodes[0].cx.storage.commit_fails = false;
        for _ in 0..20 {
            if !net.nodes[0].cx.asked.is_empty() {
                break;
            }
            net.advance(LOCAL_RETRY);
        }
        assert_eq!(answer(&mut net, Outcome::Seen(file_of(b"one", 1))), None);
        assert!(answer(&mut net, Outcome::Bytes(b"one".to_vec())).is_some());
        assert_eq!(content(&net, "a"), Some(b"one".to_vec()));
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
        assert_eq!(net.nodes[0].cx.asked.len(), 1, "what was asked stands");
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
        let net = Net::new(vec![config(0, keys)]);
        let folders = net.nodes[0].engine.folder_ids().collect();
        (net, folders)
    }

    fn report_in(net: &mut Net, folder: FolderId, path: &str, seen: Seen) {
        let path = path.into();
        let event = DiskEvent::Report { folder, path, seen };
        assert_eq!(net.with(0, |e, cx| e.disk_event(cx, event)), None);
    }

    fn asked_folders(net: &Net) -> Vec<FolderId> {
        net.nodes[0]
            .cx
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
        let (ticket, request) = net.nodes[0].cx.asked.pop_front().unwrap();
        let answer = DiskEvent::Answer {
            ticket,
            outcome: Outcome::Bytes(b"one".to_vec()),
        };
        assert_eq!(net.with(0, |e, cx| e.disk_event(cx, answer)), None);
        let last = net.nodes[0].cx.asked.back().unwrap();
        assert_eq!(last.1.folder, request.folder);
        assert!(matches!(last.1.action, Action::Look { .. }));
        assert_eq!(bugs(&net), 0);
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
            let Action::Look { path } = net.nodes[0].cx.asked[0].1.action.clone() else {
                panic!("not a look");
            };
            assert_eq!(answer(&mut net, Outcome::Seen(file_of(b"x", n))), None);
            looked.push(path);
        }
        assert_eq!(looked[..3], ["b", "a", "a"]);
    }

    /// Answers the outstanding requests of a disk where `busy` is always
    /// [`Outcome::Later`] and nothing else is there, until one is a rescan,
    /// whose first path it returns, or none is left.
    fn until_rescan(net: &mut Net, busy: &str, looked: &mut Vec<String>) -> Option<String> {
        while let Some((ticket, request)) = net.nodes[0].cx.asked.pop_front() {
            let outcome = match request.action {
                Action::Rescan { from } => {
                    let done = Outcome::Done(None);
                    let event = DiskEvent::Answer {
                        ticket,
                        outcome: done,
                    };
                    net.with(0, |e, cx| e.disk_event(cx, event));
                    return Some(from);
                }
                Action::Look { path } if path == busy => Outcome::Later(Delay::Busy),
                Action::Look { path } => {
                    looked.push(path);
                    Outcome::Seen(Seen::Absent)
                }
                other => panic!("{other:?}"),
            };
            net.with(0, |e, cx| {
                e.disk_event(cx, DiskEvent::Answer { ticket, outcome })
            });
        }
        None
    }

    #[test]
    fn paths_past_the_limit_are_asked_for_again_though_one_is_never_free() {
        // The bug: the rescan waited until nothing was to be looked at again,
        // so one file always busy kept what was forgotten forgotten.
        let mut net = one(1);
        assert_eq!(report(&mut net, "busy", file_of(b"one", 1)), None);
        let name = |n: usize| format!("c{n:06}");
        let all = 3 * MAX_WAITING;
        for n in (0..all).rev() {
            assert_eq!(report(&mut net, &name(n), Seen::Absent), None);
            let p = &net.nodes[0].engine.local.folders[&folder()];
            assert!(p.names() <= MAX_WAITING);
        }
        let (ticket, _) = asked(&mut net);
        let outcome = Outcome::Later(Delay::Busy);
        net.with(0, |e, cx| {
            e.disk_event(cx, DiskEvent::Answer { ticket, outcome })
        });
        let mut looked = Vec::new();
        let mut rescans = 0;
        while let Some(from) = until_rescan(&mut net, "busy", &mut looked) {
            rescans += 1;
            for n in (0..all).filter(|n| name(*n) >= from) {
                assert_eq!(report(&mut net, &name(n), Seen::Absent), None);
            }
        }
        looked.sort_unstable();
        looked.dedup();
        assert_eq!(looked.len(), all);
        assert!(rescans <= 6, "each brings on half the limit: {rescans}");
        assert!(net.nodes[0].engine.local_changes_pending(), "the busy one");
        assert_eq!(bugs(&net), 0);
    }

    #[test]
    fn a_rescan_the_disk_puts_off_is_asked_for_again_later() {
        let mut net = one(1);
        net.nodes[0].engine.local.pending(folder()).forgotten = Some("m".into());
        assert_eq!(report(&mut net, "a", Seen::Absent), None);
        let rescan = Action::Rescan { from: "m".into() };
        for answered in [Outcome::Later(Delay::Io), Outcome::Done(None)] {
            assert_eq!(net.nodes[0].cx.asked[0].1.action, rescan);
            assert!(net.nodes[0].engine.local_changes_pending());
            assert_eq!(answer(&mut net, answered), None);
            assert!(net.nodes[0].cx.asked.is_empty(), "not at once");
            net.advance(LOCAL_RETRY);
        }
        assert!(idle(&net));
        assert_eq!(bugs(&net), 0);
    }

    #[test]
    fn overdue_looks_answered_together_start_no_more_reads_than_may_be() {
        // The bug: each went on to its read, whatever was outstanding.
        let keys: Vec<_> = (1..=9).map(|n| folder_key(n, 1)).collect();
        let mut net = Net::new(vec![config(0, keys)]);
        let ids: Vec<_> = net.nodes[0].engine.folder_ids().collect();
        for id in &ids {
            let empty = file_of(b"", 1);
            report_in(&mut net, *id, "a", empty);
        }
        // Two rounds stall, so that eight are overdue and one is not.
        net.advance(OVERDUE);
        net.advance(OVERDUE);
        assert_eq!(asked_folders(&net).len(), ids.len());
        let looks: Vec<_> = net.nodes[0].cx.asked.drain(..).collect();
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
            let event = DiskEvent::Folder {
                folder: folder(),
                trouble,
                stamps_hold: true,
            };
            assert_eq!(net.with(0, |e, cx| e.disk_event(cx, event)), None);
        };
        assert_eq!(report(&mut net, "a", file_of(b"two", 2)), None);
        stands(&mut net, Some(Trouble::Gone));
        assert_eq!(answer(&mut net, Outcome::Later(Delay::Gone)), None);
        assert_eq!(report(&mut net, "a", Seen::Absent), None);
        net.advance(OVERDUE);
        assert!(net.nodes[0].cx.asked.is_empty());
        assert_eq!(content(&net, "a"), Some(b"one".to_vec()));
        let issues = net.nodes[0].engine.issues().list();
        assert_eq!(issues[0].kind, IssueKind::DiskTrouble(Trouble::Gone));
        stands(&mut net, None);
        assert_eq!(answer(&mut net, Outcome::Seen(file_of(b"two", 2))), None);
        assert!(answer(&mut net, Outcome::Bytes(b"two".to_vec())).is_some());
        assert!(idle(&net));
        // What cannot be written can still be read; a kept file is no path.
        stands(&mut net, Some(Trouble::ReadOnly));
        assert!(save(&mut net, "a", b"three", 3).unwrap().result.is_ok());
        let kept = DiskEvent::Kept {
            folder: folder(),
            temp: RecordHash([1; 32]),
            size: 1,
        };
        assert_eq!(net.with(0, |e, cx| e.disk_event(cx, kept)), None);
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
