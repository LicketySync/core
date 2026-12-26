// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Puts what the records say on the disk, through [`crate::disk`]
//! (`protocol.md` 4.4 "Bases", 4.7 items 1 and 6; TM-35).
//!
//! `crate::sync::disk` says which files may not hold what they are to
//! ([`OnDisk::due`](crate::sync::disk::OnDisk::due)), and each takes its turn
//! with the changes a person makes (`crate::local`): the path is looked at, and
//! what is there compared with its bases and with the version to be put there:
//!
//! - it holds that version already, as after a crash just before the commit:
//!   the bases follow;
//! - it holds a version the engine put there or knows: the new one replaces
//!   it. A file is written beside it chunk by chunk ([`Action::Fill`]), each
//!   chunk opened from the store as it goes, and then put in place
//!   ([`Action::Place`]); what it replaces, or a deletion takes away, goes to
//!   the archive ([`Action::Archive`]). A directory goes when it is empty
//!   ([`Action::Remove`]), as does one that no record names once the last
//!   thing the engine kept beneath it is gone;
//! - it holds anything else: a person changed it, and that is written down
//!   first, as any change is; then the two versions are a conflict, and both
//!   are kept. A device whose key cannot write puts the new version there, and
//!   the person's file is in the archive.
//!
//! Where there is nothing, a person deleted what was there once that is proven
//! (`crate::walks`), unless it was hidden before, by a link in its place or above
//! it, and not seen since: then it is put back (`crate::entries`).
//!
//! **The base moves only after [`Outcome::Done`]**, in a commit of its own,
//! and each request names the state the engine saw, so a change made at any
//! moment before is found by the disk ([`Outcome::Changed`]) and the path is
//! looked at afresh. A crash before the commit leaves the new file with the
//! old base, which the next look settles. A record may be replaced before the
//! base follows, and an answer lost ([`Outcome::Later`]): what the engine left
//! at the path is remembered until its base says so
//! ([`OnDisk::left`](crate::sync::disk::OnDisk::left)), so that it is not
//! taken for a person's. After a start or a failed commit no path is believed
//! to hold its base before it was looked at; whether its file is the one last
//! seen there, its stamp tells.
//!
//! A long file gives way to a person's changes after each chunk and goes on
//! where it was. After a full disk the folder writes no file for a minute, and
//! what was half written is dropped.
//!
//! A version that leaves its path to become a conflict copy is put at its copy
//! name first, so that one of the two always holds it; while that name cannot
//! be used it stays at its path. A conflict copy a person
//! deleted stays away, and one a person changed becomes a file of its own.
//!
//! A path the disk refuses ([`Outcome::Cannot`]) raises an issue and waits for
//! a report of it or of a path above or beneath it, for a change of one, or, if
//! nothing can be placed in the folder ([`Trouble`](crate::disk::Trouble)), for
//! that to pass. A refused [`Action::Fill`] names no path to report: it is asked
//! for again after [`LOCAL_RETRY`](crate::local).
//!
//! **Directories.** Placing a file makes those above it. One that no record
//! names is the engine's if it made it, or if after a start only other devices'
//! files are in it; it is no change of a person's, and goes with the last thing
//! kept beneath it. The base of one that is deleted moves once it is gone,
//! after what is beneath it, so that a crash leaves none behind. Any other is a
//! person's and gets a record. A file that is to be where a directory still
//! holds something waits too. A file that a person put where a directory was
//! deletes what was in it.
//!
//! Known limits:
//! - each file takes requests and a commit of its own, so a real disk can share
//!   no flush between files;
//! - an empty directory a person made goes with another device's file that was
//!   put in it, if the disk had not reported it by then;
//! - a directory the engine made goes as soon as its last file was deleted, so a
//!   program that deletes a file and then makes it again can find it gone;
//! - a file beneath a link that the disk told of late, by another file beneath
//!   it, is deleted if the link is gone again before the engine looked at it;
//! - a link told of by each file beneath it, and not itself, while the disk has
//!   not answered takes a commit for each: what is hidden is saved at once;
//! - a file put where a directory was that held something hidden or still to
//!   come takes one commit with a deletion for each file beneath: about 3.5 kB
//!   each in memory and, in a test build, 2.5 ms, in which the engine does
//!   nothing else;
//! - a file of more than [`MAX_LOCAL_FILE`](crate::local) bytes cannot be
//!   compared: one that is to be replaced stays, with an issue, once its stamp
//!   is not believed (`crate::entries`);
//! - what the engine left and which directories it made are kept by no store. If
//!   the program ends between a change and its commit, and a later record
//!   replaces that version before the file is looked at, the file is taken for
//!   a person's: it becomes a conflict copy, or, where the later record is a
//!   deletion, comes back. No content is lost.

use core::ops::Bound;
use core::time::Duration;
use std::collections::BTreeSet;

use licketysync_index::Place;
use licketysync_keys::chunk::{PlainHash, cipher_hash, open_chunk};
use licketysync_keys::{CipherHash, FolderId, RecordHash};
use licketysync_protocol::record::{Chunk, Kind};

use crate::disk::{Action, Delay, Displaced, Found, New, Old, Outcome, Refusal, Seen};
use crate::engine::Engine;
use crate::entries::Sight;
use crate::folder::Folder;
use crate::issues::{IssueKind, bump};
use crate::local::{At, LocalChange, MAX_LOCAL_FILE, What, file};
use crate::runtime::Context;
use crate::store::chunk_key;
use crate::sync::disk::{Left, Slot, State, Version, slots, state};
use crate::sync::{Op, Placed};
use crate::write::{Edit, WriteFailure};

pub(crate) mod made;

/// How long a folder writes no file after its disk was full.
pub(crate) const FULL_RETRY: Duration = Duration::from_secs(60);

/// The permission bits of a file that is put back, or of a copy of one of this
/// device's, whose own are not known.
const PRIVATE: u32 = 0o600;

/// As [`PRIVATE`], of a directory that is put back.
const PRIVATE_DIR: u32 = 0o700;

/// What the file at one path is to hold, by every base slot it is the file
/// of: the path's own, and that of a conflict copy with this name.
pub(crate) struct Target {
    slots: Vec<Slot>,
    /// The version it is to hold.
    now: Option<Version>,
    /// A version to come first at the path has not arrived whole, so what the
    /// engine put there stays until it has.
    arriving: bool,
    /// The engine left a file there that its base does not name
    /// ([`OnDisk::left`](crate::sync::disk::OnDisk::left)).
    left: bool,
}

impl Target {
    /// Whether every base is what it is to be.
    pub(crate) fn settled(&self) -> bool {
        self.slots.iter().all(Slot::settled)
    }

    /// The version it is to hold.
    pub(crate) fn record(&self) -> Option<RecordHash> {
        self.now.as_ref().map(|v| v.record)
    }

    /// The path's own base.
    pub(crate) fn own(&self) -> &State {
        let own = self.slots.iter().find(|s| s.place == Place::Path);
        state(own.and_then(|s| s.base.as_ref()))
    }

    /// Whether `is` is what some base says is there or is to be.
    fn knows(&self, is: &State) -> bool {
        let versions = self.slots.iter().flat_map(|s| [&s.base, &s.now]);
        versions.flatten().any(|v| v.state.is(is))
    }

    /// Whether a file of `size` bytes may be one of those.
    fn has_size(&self, size: u64) -> bool {
        let versions = self.slots.iter().flat_map(|s| [&s.base, &s.now]);
        let mut files = versions
            .flatten()
            .filter(|v| matches!(v.state, State::File(_)));
        self.left || files.any(|v| v.size == size)
    }

    /// The bases once its file holds what it is to. A conflict copy whose name
    /// another file has is not there.
    fn moves(self) -> Vec<Placed> {
        let holds = state(self.now.as_ref()).clone();
        let moved = self.slots.into_iter().filter(|s| !s.settled());
        moved
            .filter(|s| {
                let is = state(s.now.as_ref());
                matches!(is, State::Nothing) || is.is(&holds)
            })
            .map(|s| Placed {
                path: s.path,
                place: s.place,
                was: s.base.map(|v| v.record),
                now: s.now.map(|v| v.record),
            })
            .collect()
    }
}

/// A change of a path asked for, and what follows once it is made.
pub(crate) struct Change {
    path: String,
    /// The version placed; `None` for a removal.
    record: Option<RecordHash>,
    /// Nothing is there after it.
    removes: bool,
    /// It takes an empty directory away.
    tidies: bool,
    moves: Vec<Placed>,
    /// What [`OnDisk::left`](crate::sync::disk::OnDisk::left) said of the path
    /// before it was asked for.
    before: Option<Left>,
}

/// The one temporary file a folder has.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Temp {
    /// The version it is for.
    record: RecordHash,
    /// The chunks written, or 1 for a file without one, and their bytes.
    next: usize,
    offset: u64,
    /// It may have lost bytes: the disk was away or failed.
    doubtful: bool,
}

impl Temp {
    /// It is written from its first byte again.
    pub(crate) fn doubt(&mut self) {
        (self.next, self.offset, self.doubtful) = (0, 0, true);
    }
}

/// Why a stored chunk could not be opened.
enum Lost {
    /// Its blob is gone or changed.
    Changed,
    /// Its blob cannot be read.
    Unread,
    /// It was judged good, yet does not open.
    Bug,
}

/// A temporary file being written, for the version `record` at `path`.
pub(crate) struct Filling {
    path: String,
    old: Old,
    record: RecordHash,
    size: u64,
    mtime_ns: i64,
    chunks: Vec<Chunk>,
    hashes: Vec<PlainHash>,
    /// The chunks written, or asked for.
    next: usize,
    offset: u64,
}

/// The directory `dir` above `change`'s path: looked at, or being removed.
pub(crate) struct Tidying {
    dir: String,
    change: Change,
}

impl Change {
    pub(crate) fn path(&self) -> &str {
        &self.path
    }
}

/// The directory `path` is in, unless that is the root.
pub(crate) fn parent(path: &str) -> Option<&str> {
    path.rfind('/').and_then(|i| path.get(..i))
}

/// The directories `path` is in, from its own up.
pub(crate) fn above(path: &str) -> impl Iterator<Item = &str> {
    core::iter::successors(parent(path), |dir| parent(dir))
}

/// The first directory up from `path` that no live record names.
fn unnamed<'p>(f: &Folder, path: &'p str) -> Option<&'p str> {
    let mut dirs = above(path);
    dirs.find(|dir| f.index.current(dir).is_none_or(|b| b.deleted))
}

/// Whether one of `paths` is beneath `dir`.
fn beneath(paths: &BTreeSet<String>, dir: &str) -> bool {
    let dir = format!("{dir}/");
    let after = (Bound::Excluded(&dir), Bound::Unbounded);
    let next = paths.range::<String, _>(after).next();
    next.is_some_and(|p| p.starts_with(&dir))
}

impl Engine {
    /// What the file at `at` is to hold.
    pub(crate) fn target(&self, at: &At) -> Option<Target> {
        let f = self.folders.get(&at.0)?;
        let of = |path: &str| slots(&f.index, &f.book, &f.disk.aside, path).0;
        let mut all = of(&at.1);
        all.retain(|s| s.place == Place::Path);
        if let Some(path) = f.disk.copies.get(&at.1) {
            let copy = of(path).into_iter();
            all.extend(copy.filter(|s| s.place != Place::Path && s.file() == at.1));
        }
        let live = |s: &&Slot| !matches!(state(s.now.as_ref()), State::Nothing);
        let now = all.iter().find(live).and_then(|s| s.now.clone());
        let arriving = f.index.path(&at.1).is_some_and(|view| {
            let own = all.iter().find(|s| s.place == Place::Path);
            let shown = own.and_then(|s| s.now.as_ref()).map(|v| v.record);
            match view.heads.first() {
                Some(first) => shown != Some(first.hash),
                None => !view.opaque.is_empty(),
            }
        });
        Some(Target {
            slots: all,
            now,
            arriving,
            left: matches!(f.disk.left.get(&at.1), Some(l) if matches!(l.is, State::File(_))),
        })
    }

    /// Whether the file at `at` is still to change, by its bases.
    pub(crate) fn unsettled(&self, at: &At) -> bool {
        self.target(at).is_some_and(|t| !t.settled())
    }

    /// Every file of `folder` that does not hold what it is to, by its bases, is
    /// due a look. What any other holds is not believed before it was seen
    /// (`crate::walks`).
    pub(crate) fn look_at_unsettled(&mut self, folder: FolderId) {
        let Some(f) = self.folders.get_mut(&folder) else {
            return;
        };
        let based = f.index.bases_beneath("").map(|(path, ..)| path);
        let mut paths: Vec<String> = f.index.paths().chain(based).map(str::to_owned).collect();
        paths.sort_unstable();
        paths.dedup();
        for path in paths {
            let (slots, _) = slots(&f.index, &f.book, &f.disk.aside, &path);
            for slot in slots {
                let live = !matches!(state(slot.base.as_ref()), State::Nothing);
                if !slot.settled() {
                    f.disk.take_up(&slot);
                } else if !live {
                    continue;
                }
                f.disk.names_copy(&slot);
                f.disk.unsure.insert(slot.file().to_owned());
            }
        }
    }

    /// After a start, the directories that no record names and that hold files
    /// of other devices alone are taken for the engine's: what it made is kept
    /// by no store.
    pub(crate) fn made_before(&mut self, folder: FolderId) {
        let Some(f) = self.folders.get(&folder) else {
            return;
        };
        let own = f.index.own();
        let mut made: BTreeSet<&str> = BTreeSet::new();
        for (path, place) in f.index.live_bases_beneath("") {
            if parent(path).is_none_or(|dir| made.contains(dir)) {
                continue;
            }
            let base = f.index.bases(path).into_iter().find(|(p, _)| p == place);
            let dot = base.and_then(|(_, r)| f.index.record(&r)?.dot);
            if dot.is_none_or(|d| d.device != own) {
                made.extend(unnamed(f, path));
            }
        }
        let made: Vec<String> = made.into_iter().map(str::to_owned).collect();
        let pending = self.local.pending(folder);
        for dir in made {
            pending.made.insert(&dir);
        }
        // Reported while the folder waited for its key.
        let made = &pending.made;
        pending.reported.retain(|dir| !made.contains(dir));
    }

    /// Whatever is on the disk beneath `at` by its base is due a look; what
    /// was deleted there is not.
    pub(crate) fn look_beneath(&mut self, at: &At) {
        if let Some(f) = self.folders.get(&at.0) {
            let slots = f
                .index
                .live_bases_beneath(&at.1)
                .filter(|(p, _)| *p != at.1);
            let files = slots.map(|(path, place)| crate::sync::disk::file(path, place));
            let files: Vec<String> = files.map(str::to_owned).collect();
            self.local.pending(at.0).due.extend(files);
        }
    }

    /// Whether something the engine keeps, by its bases, is beneath `dir`,
    /// but for the file at `except`.
    fn keeps_beneath(&self, folder: FolderId, dir: &str, except: &str) -> bool {
        self.folders.get(&folder).is_some_and(|f| {
            let mut kept = f.index.live_bases_beneath(dir);
            kept.any(|(path, place)| path != dir && crate::sync::disk::file(path, place) != except)
        })
    }

    /// `seen` is at `at`. Without `looked`, a report says so: before a change
    /// with nothing to read is written, the path is looked at, and so is a file
    /// where the engine made a directory.
    pub(crate) fn seen_at(
        &mut self,
        cx: &mut dyn Context,
        at: At,
        seen: Seen,
        looked: bool,
    ) -> Option<LocalChange> {
        let target = self.target(&at)?;
        let f = self.folders.get_mut(&at.0)?;
        f.disk.used = true;
        if !matches!(seen, Seen::Here(f) if f.kind == Kind::File && f.size > 0) {
            self.local.pending(at.0).named.remove(&at.1);
        }
        if target.slots.iter().all(|s| s.place == Place::Path) {
            f.disk.forget_copy(&at.1);
        }
        let mut beneath = seen == Seen::Absent;
        if !beneath {
            f.disk.waits_above.remove(&at.1);
        }
        let hidden = matches!(seen, Seen::Foreign | Seen::Unseen);
        if !hidden && f.disk.is_unseen(&at.1) {
            // Only a look tells whether it is back or gone, not what was so
            // before it was hidden.
            if !looked {
                self.ask(cx, at.0, What::Look(at.1));
                return None;
            }
            if seen != Seen::Absent {
                f.disk.sees(&at.1);
            }
            beneath = true;
        }
        if beneath && self.hides_beneath(&at) {
            self.look_beneath(&at);
        }
        if !looked
            && matches!(seen, Seen::Here(f) if f.kind == Kind::File)
            && self.local.pending(at.0).made.contains(&at.1)
        {
            // Only a look tells whether a file took the place of a directory of
            // the engine's: the report may be from before that was made.
            self.ask(cx, at.0, What::Look(at.1));
            return None;
        }
        if looked && !matches!(seen, Seen::Here(f) if f.kind == Kind::Directory) {
            // No directory of the engine's is there any more.
            self.local.pending(at.0).made.gone(&at.1);
        }
        if looked && seen == Seen::Absent {
            self.local.pending(at.0).reported.remove(&at.1);
        }
        let is = match seen {
            Seen::Foreign | Seen::Unseen => {
                if !target.settled() {
                    self.stick(at);
                }
                return None;
            }
            Seen::Absent => State::Nothing,
            Seen::Here(f) if f.kind == Kind::Directory => State::Directory,
            Seen::Here(f) if f.size == 0 => State::File(Vec::new()),
            Seen::Here(found) => return self.file_at(cx, at, found, target),
        };
        self.compared(cx, at, seen, &is, target, None, looked)
    }

    /// A file that is not empty is at `at`: read, unless it is known.
    fn file_at(
        &mut self,
        cx: &mut dyn Context,
        at: At,
        found: Found,
        target: Target,
    ) -> Option<LocalChange> {
        if self.local.pending(at.0).named.remove(&at.1)
            && let Some(f) = self.folders.get_mut(&at.0)
        {
            f.forget_stamp(&at.1);
        }
        if let Some(record) = self.held_with(cx, at.0, &at.1, found.stamp) {
            let now = target.now.as_ref();
            if now.is_some_and(|v| v.record == record) {
                if target.settled() {
                    self.follows(&at);
                    return None;
                }
                return self.placed(cx, at.0, change(&at.1, Some(record), target));
            }
            // Read only if nothing else can tell whether it holds the version
            // it is to: a record replaced since is no longer held.
            let f = self.folders.get(&at.0);
            let held = f.and_then(|f| f.index.file(&record));
            let same_size =
                now.is_some_and(|v| matches!(v.state, State::File(_)) && v.size == found.size);
            if let Some(content) = held {
                let is = State::File(content.plain_hashes);
                return self.compared(cx, at, Seen::Here(found), &is, target, None, true);
            }
            if !same_size || found.size > MAX_LOCAL_FILE {
                self.replace_own(cx, at, Seen::Here(found), target);
                return None;
            }
            self.read(cx, at, found);
            return None;
        }
        let edit = file(&at.1, &[]);
        let mut allowed = self.refuse_up_front(at.0, &edit);
        if allowed == Err(WriteFailure::NotWriteKey) {
            if !target.has_size(found.size) && !target.settled() {
                self.replace(cx, at, Seen::Here(found), target);
                return None;
            }
            if target.has_size(found.size) {
                allowed = Ok(());
            }
        }
        if allowed.is_ok() && found.size > MAX_LOCAL_FILE {
            allowed = Err(WriteFailure::TooLarge);
        }
        if let Err(why) = allowed {
            bump(&mut self.counters.writes_refused);
            return Some(self.local_refused(at, why, false));
        }
        self.read(cx, at, found);
        None
    }

    /// The file at `at` holds what its bases say, or will once they moved.
    pub(crate) fn follows(&mut self, at: &At) {
        if let Some(f) = self.folders.get_mut(&at.0) {
            f.disk.left.remove(&at.1);
            f.disk.unsure.remove(&at.1);
        }
    }

    /// What is at `at` the engine left there, and no person has changed it: it
    /// is replaced, whatever its base says by now, or stays while the next
    /// one arrives.
    fn replace_own(&mut self, cx: &mut dyn Context, at: At, seen: Seen, target: Target) {
        if !(target.arriving && target.settled()) {
            self.replace(cx, at, seen, target);
        }
    }

    /// The bytes of the file at `at`, whole.
    pub(crate) fn read_whole(
        &mut self,
        cx: &mut dyn Context,
        at: At,
        found: Found,
        bytes: &[u8],
    ) -> Option<LocalChange> {
        let target = self.target(&at)?;
        // Nothing is hashed that can only differ: writing it hashes it.
        let hashes = if target.has_size(found.size) {
            match self.plain_hashes(at.0, bytes) {
                Ok(hashes) => Some(hashes),
                Err(why) => return Some(self.local_refused(at, why, false)),
            }
        } else {
            None
        };
        let seen = Seen::Here(found);
        match hashes {
            Some(h) => self.compared(cx, at, seen, &State::File(h), target, Some(bytes), true),
            None => self.changed_by_hand(cx, at, seen, target, Some(bytes), true),
        }
    }

    /// The path holds `is` (module documentation).
    #[allow(clippy::too_many_arguments, reason = "what was seen, and of what")]
    fn compared(
        &mut self,
        cx: &mut dyn Context,
        at: At,
        seen: Seen,
        is: &State,
        target: Target,
        bytes: Option<&[u8]>,
        looked: bool,
    ) -> Option<LocalChange> {
        let directory = matches!(is, State::Directory);
        let absent = matches!(is, State::Nothing);
        let held = match seen {
            Seen::Here(f) if !directory => self.held_with(cx, at.0, &at.1, f.stamp),
            _ => None,
        };
        let mut own = held.is_some();
        // A file that is there after the engine's own change was made is no
        // leftover of that change, though a base that has not followed yet names
        // its content: a person put it there.
        let mut put_back = false;
        if looked && let Some(f) = self.folders.get_mut(&at.0) {
            // Not before its content is known: a read may still be refused.
            f.disk.unsure.remove(&at.1);
            let left = &mut f.disk.left;
            let was = left.get(&at.1);
            own |= was.is_some_and(|l| l.is.is(is));
            put_back = !own && matches!(is, State::File(_)) && was.is_some_and(|l| l.done);
            let done = is.is(state(target.now.as_ref()));
            if done && !target.settled() {
                // Until its base has followed, a commit or more away.
                let is = is.clone();
                left.insert(at.1.clone(), Left { is, done });
            } else if done || !(own || put_back) {
                left.remove(&at.1);
            }
        }
        if is.is(state(target.now.as_ref())) {
            let record = target.now.as_ref().map(|v| v.record);
            if let (Seen::Here(found), Some(record), false) = (seen, record, directory)
                && held != Some(record)
                && let Some(f) = self.folders.get_mut(&at.0)
            {
                let stamp = Some(found.stamp);
                f.disk.holds(&at.1, Sight { record, stamp });
            }
            if directory {
                // A record names it now.
                self.local.pending(at.0).reported.remove(&at.1);
            }
            if target.settled() {
                return None;
            }
            if !looked {
                self.ask(cx, at.0, What::Look(at.1));
                return None;
            }
            return self.placed(cx, at.0, change(&at.1, record, target));
        }
        if own {
            self.replace_own(cx, at, seen, target);
            return None;
        }
        if absent && self.not_deleted(&at) {
            self.replace_own(cx, at, seen, target);
            return None;
        }
        if directory && !matches!(target.own(), State::Directory) {
            // It may be there only for what is still to be put in place or
            // taken away beneath it.
            let pending = self.local.pending(at.0);
            if beneath(&pending.due, &at.1) {
                pending.later.insert(at.1);
                return None;
            }
            if beneath(&pending.stuck, &at.1) {
                self.stick(at);
                return None;
            }
            // Where a file was last, a person made it, though the engine put
            // something in it since. Not while another version waits for the
            // path: the engine may have made it on the way there.
            let was_file = target.settled() && matches!(target.own(), State::File(_));
            if pending.is_ours(&at.1) && !was_file {
                let kept = self.keeps_beneath(at.0, &at.1, &at.1);
                match state(target.now.as_ref()) {
                    _ if !kept => self.replace(cx, at, seen, target),
                    _ if target.settled() => {}
                    State::Nothing => {
                        return self.placed(cx, at.0, change(&at.1, None, target));
                    }
                    _ => self.stick(at),
                }
                return None;
            }
        }
        // A conflict copy that is gone was deleted, which is no change of the
        // path it is beside.
        let copy_gone = absent && matches!(target.own(), State::Nothing);
        if target.settled() && copy_gone {
            return None;
        }
        if !target.settled() && (copy_gone || (target.knows(is) && !put_back)) {
            self.replace(cx, at, seen, target);
            return None;
        }
        self.changed_by_hand(cx, at, seen, target, bytes, looked)
    }

    /// A person changed `at`: written down before anything replaces it.
    fn changed_by_hand(
        &mut self,
        cx: &mut dyn Context,
        at: At,
        seen: Seen,
        target: Target,
        bytes: Option<&[u8]>,
        looked: bool,
    ) -> Option<LocalChange> {
        let (edit, found) = match seen {
            Seen::Here(d) if d.kind == Kind::Directory => (Edit::Mkdir { path: &at.1 }, Some(d)),
            Seen::Here(f) => {
                let edit = Edit::File {
                    path: &at.1,
                    content: bytes.unwrap_or_default(),
                    unless_same: !self.was_put_back(&at),
                    stamp: Some(f.stamp),
                };
                (edit, Some(f))
            }
            _ => (Edit::Delete { path: &at.1 }, None),
        };
        let deletion = matches!(edit, Edit::Delete { .. });
        match self.refuse_up_front(at.0, &edit) {
            Ok(()) => {}
            Err(WriteFailure::NotWriteKey) if !target.settled() => {
                self.replace(cx, at, seen, target);
                return None;
            }
            Err(why) => {
                bump(&mut self.counters.writes_refused);
                return Some(self.local_refused(at, why, false));
            }
        }
        if deletion && !self.local.pending(at.0).walks.is_gone(&at.1) {
            // Not on the word of one look or report (`crate::walks`).
            self.missing(at, None, cx.now());
            return None;
        }
        if !looked {
            self.ask(cx, at.0, What::Look(at.1));
            return None;
        }
        if found.is_some() && self.file_above_first(&at) {
            return None;
        }
        let now_ns =
            i64::try_from(cx.wall_time_us()).map_or(i64::MAX, |us| us.saturating_mul(1_000));
        let mtime_ns = found.map_or(now_ns, |f| f.mtime_ns);
        // Where a file is there is nothing beneath any more.
        let emptied = matches!(edit, Edit::File { .. }) && self.keeps_beneath(at.0, &at.1, &at.1);
        let f = self.folders.get(&at.0);
        if emptied && f.is_some_and(|f| f.disk.hidden_beneath_since()) {
            self.local.pending(at.0).due.insert(at.1);
            return None;
        }
        let whole = f.is_some_and(|f| !f.tree_delete_takes_unseen(&at.1));
        if emptied && whole && matches!(target.own(), State::Directory) {
            let gone = Edit::Delete { path: &at.1 };
            if let Err(why) = self.write_unless_same(cx, at.0, gone, now_ns) {
                return Some(self.local_refused(at, why, true));
            }
        }
        if emptied && self.keeps_beneath(at.0, &at.1, &at.1) {
            // It cannot be back beneath a file, whatever hid it before: its
            // deletion goes with the file's record, or a failure between the
            // two would leave one without the other. What is left is looked at.
            self.look_beneath(&at);
            if let Some(f) = self.folders.get_mut(&at.0) {
                f.disk.replaced = Some(at.1.clone());
            }
        }
        let written = self.write_unless_same(cx, at.0, edit, mtime_ns);
        if let Some(f) = self.folders.get_mut(&at.0) {
            f.disk.replaced = None;
        }
        if written.is_ok() {
            self.follows(&at);
            self.local.pending(at.0).reported.remove(&at.1);
            if deletion {
                self.deleted(&at);
            } else if emptied {
                self.sure_beneath(&at);
            }
        }
        self.local_written(at, written, deletion)
    }

    /// Whether the engine's own last change of `at` was made and its base has not
    /// followed: a file that a person has there now is a change, even if it holds
    /// what that base says.
    fn was_put_back(&self, at: &At) -> bool {
        let f = self.folders.get(&at.0);
        let left = f.and_then(|f| f.disk.left.get(&at.1));
        left.is_some_and(|l| l.done)
    }

    /// Whether a base says that a file is where `at`, which is there, needs a
    /// directory. That path is looked at first: a link that takes it before its
    /// change is written down would leave records of a file and of things in it,
    /// which no other device can have.
    fn file_above_first(&mut self, at: &At) -> bool {
        let f = self.folders.get(&at.0);
        let above = above(&at.1).find(|dir| {
            let base = f.and_then(|f| f.index.current(dir));
            base.is_some_and(|b| !b.deleted && b.kind == Kind::File)
        });
        above.is_some_and(|above| self.comes_first(at, above))
    }

    /// Whether what was above `at` was found gone: that is settled first, since
    /// the directory made for `at` would hide it.
    fn deletion_above_first(&mut self, at: &At) -> bool {
        let walks = &self.local.pending(at.0).walks;
        let above = above(&at.1).find(|dir| walks.doubts(dir));
        above.is_some_and(|above| self.comes_first(at, above))
    }

    /// Whether a directory above `at`, which is put back, has a base of its own
    /// and was not seen since `at` was found gone: it goes first, since the disk
    /// would make it for `at` with the system's default permissions.
    fn directories_first(&mut self, at: &At) -> bool {
        let Some(f) = self.folders.get_mut(&at.0) else {
            return false;
        };
        let dirs = || above(&at.1);
        if f.disk.waits_above.insert(at.1.clone()) {
            let there = |dir: &&str| f.index.base(dir, Place::Path).is_some_and(|b| !b.deleted);
            for dir in dirs().filter(there) {
                f.disk.unseen.insert(dir.to_owned());
                f.disk.unsaved.insert(dir.to_owned());
            }
        }
        let above = dirs().find(|dir| f.disk.is_unseen(dir));
        if above.is_some_and(|above| self.comes_first(at, above)) {
            return true;
        }
        if let Some(f) = self.folders.get_mut(&at.0) {
            f.disk.waits_above.remove(&at.1);
        }
        false
    }

    /// `at` waits until `above` had its turn, unless that is blocked.
    fn comes_first(&mut self, at: &At, above: &str) -> bool {
        let pending = self.local.pending(at.0);
        if pending.is_blocked(above) {
            return false;
        }
        if pending.stuck.contains(above) {
            // The two go on together (`Pending::unstick`).
            pending.stuck.insert(at.1.clone());
            return true;
        }
        // This one waits longer: what is due beneath a directory keeps it from
        // being written down.
        if !pending.later.contains(above) {
            pending.due.insert(above.to_owned());
        }
        pending.later.insert(at.1.clone());
        true
    }

    /// Asks for what makes `at`, which holds `seen`, hold what it is to.
    fn replace(&mut self, cx: &mut dyn Context, at: At, seen: Seen, target: Target) {
        let pending = self.local.pending(at.0);
        if pending.trouble.is_some() {
            pending.stuck.insert(at.1);
            return;
        }
        if self.leaves_first(&at, seen, &target) {
            return;
        }
        if seen == Seen::Absent && self.not_deleted(&at) && self.directories_first(&at) {
            return;
        }
        if target.now.is_some() && self.deletion_above_first(&at) {
            return;
        }
        let old = match seen {
            Seen::Here(f) => Old::Is(f.stamp),
            _ => Old::Absent,
        };
        let version = target.now.clone();
        // Only a file is known by its stamp.
        let mut made = change(&at.1, None, target);
        let action = match (&version, old) {
            (Some(v), _) if matches!(v.state, State::File(_)) => {
                if !self.mode_first(&at, v.record) {
                    self.fill(cx, at, old, v);
                }
                return;
            }
            (Some(_), _) => Action::Place {
                new: New::Directory {
                    mode: self.not_deleted(&at).then_some(PRIVATE_DIR),
                },
                path: at.1,
                old,
                displaced: Displaced::Archive,
            },
            (_, Old::Is(old)) if matches!(seen, Seen::Here(f) if f.kind == Kind::Directory) => {
                made.tidies = true;
                Action::Remove { path: at.1, old }
            }
            (_, Old::Is(old)) => Action::Archive { path: at.1, old },
            (_, Old::Absent) => return,
        };
        let is = version.map_or(State::Nothing, |v| v.state);
        self.request_change(cx, at.0, made, is, action);
    }

    /// Asks for `change`, which leaves `is` at its path.
    fn request_change(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        mut change: Change,
        is: State,
        action: Action,
    ) {
        if !change.removes {
            self.appears(&(folder, change.path.clone()));
        }
        if let Some(f) = self.folders.get_mut(&folder) {
            let done = false;
            change.before = f.disk.left.insert(change.path.clone(), Left { is, done });
        }
        self.request(cx, folder, What::Change(change), action);
    }

    /// Whether the version at `at` is still to be put at its copy name, which
    /// comes first; that name's turn brings this path's again. While the name
    /// cannot be used the version stays here, where the person sees it.
    fn leaves_first(&mut self, at: &At, seen: Seen, target: &Target) -> bool {
        let own = target.slots.iter().find(|s| s.place == Place::Path);
        let Some(base) = own.and_then(|s| s.base.as_ref()).map(|v| v.record) else {
            return false;
        };
        let Some(f) = self.folders.get_mut(&at.0) else {
            return false;
        };
        let (slots, _) = slots(&f.index, &f.book, &f.disk.aside, &at.1);
        let copy = slots.iter().find(|s| {
            s.place != Place::Path
                && !s.settled()
                && s.now.as_ref().is_some_and(|v| v.record == base)
        });
        let Some(copy) = copy else {
            return false;
        };
        f.disk.take_up(copy);
        if let Seen::Here(Found { mode: Some(m), .. }) = seen {
            f.disk.modes.insert(copy.file().to_owned(), (base, Some(m)));
        }
        let name = (at.0, copy.file().to_owned());
        let free = self.target(&name).and_then(|t| t.now);
        if free.is_some_and(|v| v.record != base) {
            // Another file has its name: both wait until it is gone.
            self.raise_local(at.0, IssueKind::DiskRefused);
        }
        true
    }

    /// Whether the path beside the conflict copy at `at`, of `record`, is still
    /// to be looked at for the permission bits of the file whose version it is
    /// ([`Self::leaves_first`]). A version of this device's own that is at
    /// neither gets [`PRIVATE`].
    fn mode_first(&mut self, at: &At, record: RecordHash) -> bool {
        let Some(f) = self.folders.get_mut(&at.0) else {
            return false;
        };
        let known = f.disk.modes.get(&at.1).is_some_and(|m| m.0 == record);
        let Some(beside) = f.disk.copies.get(&at.1).filter(|_| !known) else {
            return false;
        };
        let there = f.index.bases(beside).contains(&(Place::Path, record));
        let dot = f.index.record(&record).and_then(|r| r.dot);
        if there || dot.is_some_and(|d| d.device == f.index.own()) {
            f.disk.modes.insert(at.1.clone(), (record, None));
        }
        if there {
            let due = [beside.clone(), at.1.clone()];
            self.local.pending(at.0).due.extend(due);
        }
        there
    }

    /// Starts writing the file of `version` for `at`, or puts it in place if
    /// it is written already.
    fn fill(&mut self, cx: &mut dyn Context, at: At, old: Old, version: &Version) {
        let pending = self.local.pending(at.0);
        if let Some(since) = pending.full {
            if cx.now().saturating_duration_since(since) < FULL_RETRY {
                pending.for_room.insert(at.1);
                return;
            }
            pending.full = None;
        }
        let f = self.folders.get(&at.0);
        let Some((f, content)) = f.and_then(|f| Some((f, f.index.file(&version.record)?))) else {
            self.counters.bug();
            return;
        };
        if !content
            .chunks
            .iter()
            .all(|c| f.book.is_stored(&c.cipher_hash))
        {
            // One that is put back, with a chunk lost: nothing of it is written
            // until that is here again.
            pending.later.insert(at.1);
            return;
        }
        let mut filling = Filling {
            path: at.1,
            old,
            record: version.record,
            size: content.size,
            mtime_ns: version.mtime_ns,
            chunks: content.chunks,
            hashes: content.plain_hashes,
            next: 0,
            offset: 0,
        };
        match self.local.pending(at.0).temp {
            Some(temp) if temp.record != version.record => {
                // One at a time is kept; the path's turn comes again.
                self.drop_temp(cx, at.0, Some(filling.path));
                return;
            }
            Some(temp) => (filling.next, filling.offset) = (temp.next, temp.offset),
            None => {}
        }
        self.fill_next(cx, at.0, filling);
    }

    /// Drops the temporary file of `folder`; then `path` takes its turn again.
    pub(crate) fn drop_temp(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        path: Option<String>,
    ) {
        let pending = self.local.pending(folder);
        if let Some(temp) = pending.temp.take() {
            let temp = temp.record;
            self.request(cx, folder, What::Drop(path), Action::Drop { temp });
        } else {
            pending.due.extend(path);
        }
    }

    /// Asks for the next chunk to be written, or for the file to be put in
    /// place after the last one.
    fn fill_next(&mut self, cx: &mut dyn Context, folder: FolderId, mut filling: Filling) {
        let record = filling.record;
        if filling.next >= filling.chunks.len().max(1) {
            let at = (folder, filling.path);
            // What it is to hold may have changed meanwhile.
            let target = self.target(&at);
            let Some(target) =
                target.filter(|t| t.now.as_ref().is_some_and(|v| v.record == record))
            else {
                self.drop_temp(cx, folder, Some(at.1));
                return;
            };
            // Nobody knows which it had before it was hidden.
            let put_back = matches!(filling.old, Old::Absent) && self.not_deleted(&at);
            let made = change(&at.1, Some(record), target);
            let f = self.folders.get(&folder);
            let bits = f.and_then(|f| f.disk.modes.get(&at.1));
            let bits = bits
                .filter(|b| b.0 == record)
                .map(|b| b.1.filter(|_| !put_back).unwrap_or(PRIVATE));
            let bits = bits.or(put_back.then_some(PRIVATE));
            let action = Action::Place {
                path: at.1,
                old: filling.old,
                new: New::File {
                    temp: record,
                    size: filling.size,
                    mtime_ns: filling.mtime_ns,
                    mode: bits,
                },
                displaced: Displaced::Archive,
            };
            let is = State::File(filling.hashes);
            self.request_change(cx, folder, made, is, action);
            return;
        }
        let bytes = match (
            filling.chunks.get(filling.next),
            filling.hashes.get(filling.next),
        ) {
            (Some(chunk), Some(plain)) => {
                match self.plaintext(cx, folder, chunk, plain) {
                    Ok(bytes) => bytes,
                    Err(lost) => {
                        // It is ready again once the chunk is. Asked first, for
                        // the commit gives a folder that asks nothing its next
                        // turn.
                        let at = (folder, filling.path);
                        let again = if matches!(lost, Lost::Bug) || !self.unsettled(&at) {
                            // Not at once: nothing would change. A version put
                            // back is its path's whether or not it is ready.
                            self.local.pending(folder).later.insert(at.1);
                            None
                        } else {
                            Some(at.1)
                        };
                        self.drop_temp(cx, folder, again);
                        self.lost(cx, folder, chunk.cipher_hash, &lost);
                        return;
                    }
                }
            }
            _ => Vec::new(),
        };
        let action = Action::Fill {
            temp: record,
            offset: filling.offset,
            bytes,
        };
        self.local.pending(folder).temp = Some(Temp {
            record,
            next: filling.next,
            offset: filling.offset,
            doubtful: false,
        });
        if let Action::Fill { bytes, .. } = &action {
            filling.offset += bytes.len() as u64;
        }
        filling.next += 1;
        self.request(cx, folder, What::Fill(Box::new(filling)), action);
    }

    /// A stored chunk opened, checked again as it was when it came.
    fn plaintext(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        chunk: &Chunk,
        plain: &PlainHash,
    ) -> Result<Vec<u8>, Lost> {
        let hash = chunk.cipher_hash;
        let stored = cx.storage().get(&chunk_key(&folder, &hash));
        let f = self.folders.get(&folder);
        let keys = f.and_then(|f| f.chunk_keys.as_ref()).ok_or(Lost::Bug)?;
        match stored {
            Ok(Some(blob)) if cipher_hash(&blob) == hash => {
                let opened = open_chunk(keys, &blob, plain).map_err(|_| Lost::Bug)?;
                Ok(opened.to_vec())
            }
            Ok(_) => Err(Lost::Changed),
            Err(_) => Err(Lost::Unread),
        }
    }

    /// A stored chunk that changed at rest (TM-10) or cannot be read is
    /// forgotten, and fetched again.
    fn lost(&mut self, cx: &mut dyn Context, folder: FolderId, hash: CipherHash, why: &Lost) {
        match why {
            Lost::Changed => {
                self.run(cx, |e, _, w| e.changed_at_rest(w, folder, hash));
            }
            Lost::Unread => {
                bump(&mut self.counters.read_errors);
                self.run(cx, |e, _, w| e.blob_unread(w, folder, hash));
            }
            Lost::Bug => self.counters.bug(),
        }
    }

    /// The answer to a [`What::Fill`].
    pub(crate) fn filled(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        filling: Filling,
        outcome: Outcome,
    ) {
        match outcome {
            Outcome::Done(_) => {
                let has_room = self.local.has_room();
                let pending = self.local.pending(folder);
                let sure = pending.temp.as_mut().filter(|t| !t.doubtful);
                let Some(temp) = sure else {
                    pending.due.insert(filling.path);
                    return;
                };
                (temp.next, temp.offset) = (filling.next, filling.offset);
                // Due again: another version may be wanted by now.
                if pending.due.contains(&filling.path) {
                    return;
                }
                if has_room && !pending.reports_wait() && pending.lists(cx.now()).is_none() {
                    self.fill_next(cx, folder, filling);
                } else {
                    // It goes on after a person's change, or, if it was
                    // overdue, once there is room again.
                    pending.resume = Some(filling.path);
                }
            }
            Outcome::Cannot(why) if why != Refusal::TooLarge => {
                self.local.pending(folder).doubt_temp();
                // It named no path for the disk to report.
                bump(&mut self.counters.disk_refusals);
                self.raise_local(folder, IssueKind::DiskRefused);
                self.local.pending(folder).later.insert(filling.path);
            }
            other => {
                self.local.pending(folder).doubt_temp();
                self.not_placed(cx, (folder, filling.path), &other);
            }
        }
    }

    /// The answer to a [`What::Change`].
    pub(crate) fn change_answered(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        change: Change,
        outcome: Outcome,
    ) -> Option<LocalChange> {
        let pending = self.local.pending(folder);
        match outcome {
            Outcome::Done(stamp) => {
                if stamp.is_some() && change.record.is_some() {
                    pending.temp = None;
                }
                if let Some(f) = self.folders.get_mut(&folder) {
                    if let Some(left) = f.disk.left.get_mut(&change.path) {
                        left.done = true;
                    }
                    if let (Some(_), Some(record)) = (stamp, change.record) {
                        f.disk.holds(&change.path, Sight { record, stamp });
                    }
                    if !change.removes {
                        f.disk.sees(&change.path);
                    }
                }
                if change.removes {
                    let pending = self.local.pending(folder);
                    pending.made.gone(&change.path);
                    // A file may have waited for this, and no commit follows if
                    // the deletion was written down before.
                    pending.unstick(&change.path);
                } else {
                    self.made_above(folder, &change.path);
                }
                self.placed(cx, folder, change)
            }
            // A directory with something else in it stays, for that.
            Outcome::Cannot(Refusal::Occupied)
                if change.tidies && !beneath(&pending.due, &change.path) =>
            {
                pending.made.insert(&change.path);
                // It had a record, which is why it was to go.
                pending.reported.remove(&change.path);
                self.follows(&(folder, change.path.clone()));
                self.commit_placed(cx, folder, change);
                None
            }
            other => {
                if matches!(other, Outcome::Later(_)) {
                    // It may be made all the same.
                    self.made_above(folder, &change.path);
                } else if let Some(f) = self.folders.get_mut(&folder) {
                    f.disk.left.remove(&change.path);
                    let before = change.before.map(|is| (change.path.clone(), is));
                    f.disk.left.extend(before);
                }
                let pending = self.local.pending(folder);
                if matches!(other, Outcome::Cannot(Refusal::Incomplete)) {
                    // Its temporary file is gone: written afresh.
                    pending.temp = None;
                    pending.later.insert(change.path);
                    return None;
                }
                if matches!(other, Outcome::Cannot(Refusal::Occupied)) && change.tidies {
                    // What is due beneath it goes first. Its base stays until
                    // it is gone too, or a crash between the two would leave
                    // it to be taken for a person's.
                    pending.later.insert(change.path);
                    return None;
                }
                self.not_placed(cx, (folder, change.path), &other);
                None
            }
        }
    }

    /// The directories above `path` are there for it, but for those a record
    /// names or that the disk reported before.
    fn made_above(&mut self, folder: FolderId, path: &str) {
        let f = self.folders.get(&folder);
        if let Some(dir) = f.and_then(|f| unnamed(f, path)) {
            self.local.pending(folder).made.insert(dir);
        }
    }

    /// Nothing was changed at `at`, for the reason `outcome` gives.
    fn not_placed(&mut self, cx: &mut dyn Context, at: At, outcome: &Outcome) {
        match outcome {
            Outcome::Changed(seen) => self.hidden_by(&at, *seen),
            Outcome::Later(delay) => {
                if *delay == Delay::Full {
                    self.raise_local(at.0, IssueKind::DiskFull);
                    // What room there is belongs to the person's programs.
                    self.local.pending(at.0).full = Some(cx.now());
                    self.drop_temp(cx, at.0, None);
                }
            }
            Outcome::Cannot(_) => {
                bump(&mut self.counters.disk_refusals);
                self.stick(at);
                return;
            }
            _ => self.counters.bug(),
        }
        self.local.pending(at.0).later.insert(at.1);
    }

    /// `at` was found to be `seen`, which may hide it.
    pub(crate) fn hidden_by(&mut self, at: &At, seen: Seen) {
        if !matches!(seen, Seen::Foreign | Seen::Unseen) {
            return;
        }
        let new = self.hide(at.0, &at.1);
        let pending = self.local.pending(at.0);
        pending.hides(&at.1);
        if new && seen == Seen::Unseen {
            // By something above it, which hides more than this.
            let above = above(&at.1);
            pending.due.extend(above.map(str::to_owned));
        }
    }

    /// Whether nobody is known to have deleted what is gone from `at`:
    /// something hid it, or what is beneath it, and that was not seen since.
    /// It is put back, a directory for what goes back beneath it.
    fn not_deleted(&self, at: &At) -> bool {
        let f = self.folders.get(&at.0);
        f.is_some_and(|f| f.disk.is_unseen(&at.1)) || self.hides_beneath(at)
    }

    fn hides_beneath(&self, at: &At) -> bool {
        let f = self.folders.get(&at.0);
        f.is_some_and(|f| f.disk.hides_beneath(&at.1))
    }

    /// `at` waits for something to change (module documentation).
    pub(crate) fn stick(&mut self, at: At) {
        self.raise_local(at.0, IssueKind::DiskRefused);
        self.local.pending(at.0).stuck.insert(at.1);
    }

    /// The file of `change` holds what it is to: directories that nothing
    /// keeps any more go before its base says so, or a crash between the two
    /// would leave them to be taken for a person's.
    fn placed(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        change: Change,
    ) -> Option<LocalChange> {
        let above = parent(&change.path).map(str::to_owned);
        match above {
            Some(dir) if change.removes => self.tidy(cx, folder, dir, change),
            _ => self.commit_placed(cx, folder, change),
        }
        None
    }

    /// Looks at `dir` to remove it, if nothing keeps it.
    fn tidy(&mut self, cx: &mut dyn Context, folder: FolderId, dir: String, change: Change) {
        if !self.goes(folder, &dir, &change.path) {
            self.commit_placed(cx, folder, change);
            return;
        }
        let action = Action::Look { path: dir.clone() };
        let what = What::Tidy(Box::new(Tidying { dir, change }));
        self.request(cx, folder, what, action);
    }

    /// Whether the directory `dir` is to go at once, now that nothing is at
    /// `gone` in it. If only what is due beneath it keeps it, it is looked at
    /// after that.
    fn goes(&mut self, folder: FolderId, dir: &str, gone: &str) -> bool {
        let slots = self.target(&(folder, dir.to_owned())).map(|t| t.slots);
        let slots = slots.unwrap_or_default();
        let live = |v: &Option<Version>| !matches!(state(v.as_ref()), State::Nothing);
        // One that a file is to replace goes too: nothing would say after a
        // crash that the engine made it.
        if slots
            .iter()
            .any(|s| matches!(state(s.now.as_ref()), State::Directory))
        {
            return false;
        }
        let has_room = self.local.has_room();
        let pending = self.local.pending(folder);
        let more = beneath(&pending.due, dir);
        if slots.iter().any(|s| live(&s.base)) {
            if !more && pending.later.remove(dir) {
                // Its own deletion waited for this.
                pending.due.insert(dir.to_owned());
            }
            return false;
        }
        if !pending.is_ours(dir) {
            return false;
        }
        if more {
            pending.later.insert(dir.to_owned());
            return false;
        }
        has_room && !beneath(&pending.stuck, dir) && !self.keeps_beneath(folder, dir, gone)
    }

    /// The answer to a [`What::Tidy`].
    pub(crate) fn tidied(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        tidying: Tidying,
        outcome: &Outcome,
    ) {
        let Tidying { dir, change } = tidying;
        match outcome {
            Outcome::Seen(Seen::Here(f)) if f.kind == Kind::Directory => {
                let action = Action::Remove {
                    path: dir.clone(),
                    old: f.stamp,
                };
                let what = What::Tidy(Box::new(Tidying { dir, change }));
                self.request(cx, folder, what, action);
            }
            Outcome::Done(_) | Outcome::Seen(Seen::Absent) => {
                let pending = self.local.pending(folder);
                pending.made.gone(&dir);
                // A file that is to be there may have waited for this.
                pending.unstick(&dir);
                match parent(&dir) {
                    Some(above) => self.tidy(cx, folder, above.to_owned(), change),
                    None => self.commit_placed(cx, folder, change),
                }
            }
            // Something is in it, or it cannot go now.
            _ => {
                if matches!(outcome, Outcome::Later(_) | Outcome::Changed(_)) {
                    self.local.pending(folder).later.insert(dir);
                }
                self.commit_placed(cx, folder, change);
            }
        }
    }

    /// Commits the bases of a file in place.
    fn commit_placed(&mut self, cx: &mut dyn Context, folder: FolderId, change: Change) {
        if change.moves.is_empty() {
            self.follows(&(folder, change.path));
            return;
        }
        if self.folders.get(&folder).is_none_or(Folder::held_paused) {
            // Its resumption looks at every path.
            return;
        }
        self.run(cx, |_, _, w| {
            w.sync.queue(folder, Op::Placed(change.moves));
        });
    }

    /// A person's file at `at` is in the way of a version of this device's own
    /// that is ready, whose dot the person's version would let others cover
    /// unseen (4.4, "Coverage"): that one goes to its copy name first, and the
    /// person's version is then written over a conflict like any other.
    pub(crate) fn set_aside(&mut self, at: &At) {
        let Some(f) = self.folders.get_mut(&at.0) else {
            return;
        };
        let own = f.index.own();
        let mine = |v: &Version| {
            let dot = f.index.record(&v.record).and_then(|r| r.dot);
            !matches!(v.state, State::Nothing) && dot.is_some_and(|d| d.device == own)
        };
        let (now, _) = slots(&f.index, &f.book, &f.disk.aside, &at.1);
        let mut path = now.iter().filter(|s| s.place == Place::Path);
        if !path.any(|s| !s.settled() && s.now.as_ref().is_some_and(mine)) {
            return;
        }
        f.disk.aside.insert(at.1.clone());
        let (slots, _) = slots(&f.index, &f.book, &f.disk.aside, &at.1);
        for slot in slots.iter().filter(|s| s.place != Place::Path) {
            if !slot.settled() {
                f.disk.take_up(slot);
            }
        }
    }
}

/// What follows once the file at `path` holds what `target` says.
fn change(path: &str, record: Option<RecordHash>, target: Target) -> Change {
    let live = !matches!(state(target.now.as_ref()), State::Nothing);
    Change {
        path: path.to_owned(),
        record,
        removes: !live,
        tidies: false,
        moves: target.moves(),
        before: None,
    }
}

#[cfg(test)]
mod tests;
