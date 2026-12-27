// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a folder's files are to hold (`protocol.md` 4.4, "Bases"; 4.7 item
//! 6), by the records held; `crate::place` puts it there.
//!
//! What the disk of a read or write holder holds is, per path, the version
//! the engine names to the index as that path's base, and it names one only
//! once its file is in place ([`Op::Placed`](super::Op::Placed)), or if the
//! disk need not change for it: a deletion of what is not there, or a version
//! with the same content (its file keeps the modification time it has). A
//! version is **ready** once every chunk it names is stored and has verified
//! for it and its size checked (a directory, a tombstone and an empty file at
//! once), and only then is it put in place. One that is not is passed over
//! (4.4, "A version whose content is not here"; [`view`]):
//!
//! - the path's first head in display order that is here (its version, or the
//!   tombstone it was removed for) is the base of the path itself
//!   (`Place::Path`);
//! - a file whose version was replaced only by versions that are not here
//!   stays: at the path if nothing else is to be there, else as a conflict copy,
//!   for which the path's next version waits;
//! - each conflict copy is the base of a copy beside the path
//!   (`Place::Copy`), named by [`copy_name`], added once it is ready;
//!   a copy slot goes once it no longer holds the copy it is for. Of the
//!   copies that share one name (two of one path kept whole, whose record
//!   hashes share their first four bytes), the first in display order has
//!   the slot, on every device alike. A copy with no slot has no place on
//!   the disk, and one that no name fits or whose name another has is
//!   counted (`copies_unplaced`): a write leaves it a head, and one of its own
//!   writer goes under a new writer ID (4.4, "Writer IDs" 4), as it does while
//!   any version of its own there is not on its disk.
//!   A directory above the path that is deleted gets no tree delete that would
//!   cover the copy (`Index::tree_delete_takes_unseen`), which no device had on
//!   its disk (4.4, "Why it is safe" 8a);
//! - a path with no heads (a tree delete took its versions, or it is the
//!   tree delete's own directory) has one slot, its `Place::Path`: the
//!   greatest, by record hash, of the tree deletes held at its tag
//!   (`PathView::trees`), or none. It is a function of the records held, so
//!   every device that holds the same records keeps the same disk there,
//!   whatever order they came in; the files a tree delete removed go (phase
//!   1's archive), and every other path beneath it, a concurrent edit's say,
//!   keeps its disk. A path whose live records are all opaque is left as it
//!   is (4.4, "leaves the path on disk as it is": nothing this device cannot
//!   judge is removed). That is a stated residual: such a path keeps whatever
//!   the disk had when its last readable record went, so two devices that held
//!   the same records in another order can differ there. The simulator's
//!   oracle needs no carve-out for it: its check (b) refuses opaque records
//!   in every gate scenario. A future scenario that plants them must make
//!   its check (b′) skip each path with no heads and an opaque record.
//!
//! The paths applied are those whose heads a record changed, those of the
//! base slots a local write cleared (`Written::paths`) and those of the files
//! placed, never what else lies beneath a tree delete (TM-22). A record that
//! becomes ready later has its own files seen to, and no others
//! (`Engine::fresh`).
//!
//! Until a version is on the disk the old one stays a base, so the file
//! there stays as it was (4.7 item 1), and a local write is built from that
//! old base: the version still arriving and the write are then both heads,
//! a conflict, never one written over the other (4.4, "Why it is safe" 9).
//! Writes need none of this: the index makes each record it writes the base of
//! its path. A local write still applies the paths of the base slots it cleared
//! (`Written::paths`).

use core::fmt::Write as _;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use licketysync_index::{Head, Index, PathView, Place, Txn};
use licketysync_keys::RecordHash;
use licketysync_keys::chunk::PlainHash;
use licketysync_protocol::limits::{MAX_NAME_BYTES, MAX_PATH_BYTES};
use licketysync_protocol::record::Kind;

use crate::chunks::ChunkBook;
use crate::entries::{Moves, Overtaken, Sight, Trust};
use crate::issues::{Counters, bump};
use crate::write::same_hashes;

/// The bytes of the record hash a shortened copy name shows, as 32 hex
/// digits: copies of two records then share a shortened name only if their
/// hashes collide in 128 bits, about 2^64 hashes of work even for a key
/// holder grinding for it.
const SHORTENED_HASH_BYTES: usize = 16;

/// The name of the conflict copy of `record` beside `path` (4.4, "What
/// becomes of a conflict copy"): the path with ` (conflict `, the first four
/// bytes of the record hash in lowercase hex and `)` added. Where that would
/// pass `MAX_PATH_BYTES` in all or `MAX_NAME_BYTES` in its last component,
/// the name is **shortened**: the first [`SHORTENED_HASH_BYTES`] of the
/// hash go there instead, and the last component's stem (what comes before
/// its last `.`, or the whole component when it has none) is cut on a
/// character (Unicode scalar value) boundary until that component is at most
/// `MAX_NAME_BYTES` and shorter than the path's own, its extension kept, or
/// the whole component is cut when not one character of the stem fits beside
/// the extension.
///
/// It depends on the path and the record alone, so every device names a copy
/// alike. A copy's name is never its own path: kept whole it is longer,
/// shortened its last component is shorter. Each name ends in a suffix of
/// fixed length for its kind, 20 bytes kept whole or 44 shortened, whose
/// 20th byte from the end is a space in the first kind and a hex digit in
/// the second; so two equal names are of one kind and hold the same
/// directories, kept part and suffix. Kept whole, they are copies of one
/// path; shortened, their records share 16 bytes of hash. Records at two
/// paths are two records, so the copies of two paths share a name only if
/// two record hashes collide in 128 bits; two copies of one path kept whole
/// share one when their hashes share their first four bytes, and the first
/// in display order has its slot (`apply_path`). A `path` that
/// passes `check_path` gives a name that does, or `None` when not one
/// character of its last component fits: such a copy has no place on the
/// disk (module documentation). The name is the copy's base slot, and the
/// path its version gets when a write over the conflict turns it into an
/// ordinary file.
#[must_use]
pub(crate) fn copy_name(path: &str, record: &RecordHash) -> Option<String> {
    let hash = record.as_bytes();
    let short = suffix(hash, 4);
    let (dir, name) = path
        .rfind('/')
        .and_then(|i| path.split_at_checked(i + 1))
        .unwrap_or(("", path));
    let limit = MAX_NAME_BYTES.min(MAX_PATH_BYTES.checked_sub(dir.len())?);
    if name.len() + short.len() <= limit {
        return Some(format!("{path}{short}"));
    }
    let long = suffix(hash, SHORTENED_HASH_BYTES);
    let room = limit
        .min(name.len().saturating_sub(1))
        .checked_sub(long.len())?;
    let (stem, ext) = name
        .rfind('.')
        .and_then(|i| name.split_at_checked(i))
        .unwrap_or((name, ""));
    let (kept, ext) = match room.checked_sub(ext.len()).map(|r| prefix(stem, r)) {
        Some(cut) if !cut.is_empty() => (cut, ext),
        _ => (prefix(name, room), ""),
    };
    if kept.is_empty() {
        return None;
    }
    Some(format!("{dir}{kept}{ext}{long}"))
}

/// ` (conflict `, the first `bytes` bytes of `hash` in lowercase hex, `)`.
fn suffix(hash: &[u8; 32], bytes: usize) -> String {
    let mut out = String::from(" (conflict ");
    for byte in hash.iter().take(bytes) {
        // A write to a `String` cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out.push(')');
    out
}

/// The longest prefix of `s` of at most `max` bytes that ends on a character
/// boundary.
fn prefix(s: &str, max: usize) -> &str {
    let end = (0..=max.min(s.len()))
        .rev()
        .find(|&i| s.is_char_boundary(i))
        .unwrap_or(0);
    s.get(..end).unwrap_or_default()
}

/// What a file's place on the disk holds, as far as a record can say.
#[derive(Clone)]
pub(crate) enum State {
    /// Nothing.
    Nothing,
    /// A directory.
    Directory,
    /// A file with chunks of these plaintext hashes.
    File(Vec<PlainHash>),
}

impl State {
    fn of(deleted: bool, kind: Kind, hashes: Vec<PlainHash>) -> Self {
        match kind {
            _ if deleted => Self::Nothing,
            Kind::Directory => Self::Directory,
            Kind::File => Self::File(hashes),
        }
    }

    /// Whether the two are the same on a disk.
    pub(crate) fn is(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Nothing, Self::Nothing) | (Self::Directory, Self::Directory) => true,
            (Self::File(a), Self::File(b)) => same_hashes(a, b),
            _ => false,
        }
    }
}

/// A version as the disk is to hold it.
#[derive(Clone)]
pub(crate) struct Version {
    pub(crate) record: RecordHash,
    pub(crate) state: State,
    pub(crate) size: u64,
    pub(crate) mtime_ns: i64,
}

/// One base slot of a path: the version its file holds, and the one it is to
/// hold, the same while there is nothing to do or that one is still arriving.
pub(crate) struct Slot {
    pub(crate) path: String,
    pub(crate) place: Place,
    pub(crate) base: Option<Version>,
    pub(crate) now: Option<Version>,
}

/// The path of the file of the slot `place` of `path`.
pub(crate) fn file<'a>(path: &'a str, place: &'a Place) -> &'a str {
    match place {
        Place::Path => path,
        Place::Copy(name) => name,
    }
}

/// What a slot with `version` holds.
pub(crate) fn state(version: Option<&Version>) -> &State {
    version.map_or(&State::Nothing, |v| &v.state)
}

impl Slot {
    /// The path of its file.
    pub(crate) fn file(&self) -> &str {
        file(&self.path, &self.place)
    }

    /// Whether its base is the version it is to hold.
    pub(crate) fn settled(&self) -> bool {
        let record = |v: &Option<Version>| v.as_ref().map(|v| v.record);
        record(&self.base) == record(&self.now)
    }
}

/// What the engine left at a path.
#[derive(Clone)]
pub(crate) struct Left {
    pub(crate) is: State,
    /// It was there, by the disk's answer or a look: a file with other content
    /// that is there later was put there by a person.
    pub(crate) done: bool,
}

/// What the engine keeps of a folder's files beside their bases.
#[derive(Default)]
pub(crate) struct OnDisk {
    /// Files that may not hold what they are to, for `crate::place` to take.
    pub(crate) due: BTreeSet<String>,
    /// The path that each conflict copy on the disk, or to be put there, is
    /// beside, by the copy's name.
    pub(crate) copies: BTreeMap<String, String>,
    /// The permission bits of the file whose version is to be put at a copy
    /// name, by that name, and the version: the copy of a private file stays
    /// private. `None` until that file is seen. Bounded by `copies`.
    pub(crate) modes: BTreeMap<String, (RecordHash, Option<u32>)>,
    /// What the engine's last change of a path left there, or may have, while
    /// its base does not say so: its record may be replaced before the base
    /// follows. Bounded by the paths held.
    pub(crate) left: BTreeMap<String, Left>,
    /// Files not looked at since the program started or the folder resumed: the
    /// last change of one may have been made and its base not have followed. And
    /// those that a listing, a report or a look has missed since.
    /// Bounded by the paths held.
    pub(crate) unsure: BTreeSet<String>,
    /// Files whose bases say they are here and that nothing was seen of since
    /// something hid them, or ever (`crate::entries`). Bounded by the bases.
    pub(crate) unseen: BTreeSet<String>,
    /// Those that wait to be put back until the directories above them were
    /// looked at (`Engine::directories_first`).
    pub(crate) waits_above: BTreeSet<String>,
    /// What the answer being taken cannot show.
    pub(crate) overtaken: Option<Overtaken>,
    /// The directory that a file is being written down in place of.
    pub(crate) replaced: Option<String>,
    /// What was seen of files since their entries were saved, and what the
    /// engine put there while no base says so. Bounded by the paths held.
    pub(crate) sights: BTreeMap<String, Sight>,
    /// Files whose entries may have to be written. Bounded by the paths held.
    pub(crate) unsaved: BTreeSet<String>,
    /// Those of them that the store could not read.
    pub(crate) unread: BTreeSet<String>,
    /// The next commit writes them, and `trust` if it is not saved.
    pub(crate) save_now: bool,
    /// Which entries' stamps are believed.
    pub(crate) trust: Trust,
    pub(crate) trust_saved: bool,
    /// The disk has shown the folder since the start, or since it was gone.
    pub(crate) used: bool,
}

/// What the files of a path are to hold (module documentation).
pub(crate) struct Slots {
    /// Its slots, in the order of their places.
    pub(crate) all: Vec<Slot>,
    /// How many versions have no place on the disk.
    pub(crate) unplaced: u64,
    /// The path itself waits for a version: none is here, or the one that is has
    /// to wait for the file there to get a place of its own.
    pub(crate) waits: bool,
    /// The version that is here has no place on the disk until then.
    held_up: bool,
}

/// The view of `path` in which a version is passed over while its content is not
/// here (4.4): neither whole in the store, nor the file at the path. A conflict copy
/// on the disk with a chunk missing from the store could not be put there.
pub(crate) fn view(index: &Index, book: &ChunkBook, path: &str) -> Option<PathView> {
    let mut bases = index.bases(path).into_iter();
    let own = bases.find(|(place, _)| *place == Place::Path);
    view_over(index, book, path, own.map(|(_, record)| record))
}

/// [`view`], `own` being the path's own base.
fn view_over(
    index: &Index,
    book: &ChunkBook,
    path: &str,
    own: Option<RecordHash>,
) -> Option<PathView> {
    index.path_with(path, |h| own == Some(*h) || book.ready(h))
}

/// The slots of `path`.
pub(crate) fn slots(index: &Index, book: &ChunkBook, path: &str) -> Slots {
    let mut bases: BTreeMap<Place, Version> = BTreeMap::new();
    for (place, _) in index.bases(path) {
        if let Some(b) = index.base(path, place.clone()) {
            let version = Version {
                record: b.hash,
                state: State::of(b.deleted, b.kind, b.plain_hashes),
                size: b.size,
                mtime_ns: b.mtime_ns,
            };
            bases.insert(place, version);
        }
    }
    let (mut now, mut unplaced, mut waits) = (bases.clone(), 0, true);
    let mut held_up = false;
    let own = bases.get(&Place::Path).map(|v| v.record);
    if let Some(view) = view_over(index, book, path, own) {
        if !view.heads.is_empty() {
            (now, unplaced) = heads_now(index, &view, &bases);
            let own = now.get(&Place::Path).map(|v| v.record);
            waits = view.shown.is_none() || own != view.shown;
            let shown = view.heads.iter().find(|h| Some(h.hash) == view.shown);
            // A twin of it holds its bytes too.
            let shown = shown.map(|h| (h.hash, head_state(index, h)));
            held_up = shown.is_some_and(|(record, state)| {
                let has = |v: &Version| v.record == record || v.state.is(&state);
                !now.values().any(has)
            });
        } else if view.opaque.is_empty() {
            // Its one slot is the greatest tree delete held there, or none,
            // the same on every device that holds the same records.
            now = view.trees.last().map_or_else(BTreeMap::new, |tree| {
                let removed = Version {
                    record: *tree,
                    state: State::Nothing,
                    size: 0,
                    mtime_ns: 0,
                };
                BTreeMap::from([(Place::Path, removed)])
            });
            waits = false;
        }
    }
    let places: BTreeSet<Place> = bases.keys().chain(now.keys()).cloned().collect();
    let slots = places.into_iter().map(|place| Slot {
        path: path.to_owned(),
        base: bases.remove(&place),
        now: now.remove(&place),
        place,
    });
    Slots {
        all: slots.collect(),
        unplaced,
        waits,
        held_up,
    }
}

/// Whether the version shown at `path` waits, since the file there has to stay and
/// cannot be put beside the path: no name fits, or a chunk of it is missing.
pub(crate) fn held_up(index: &Index, book: &ChunkBook, path: &str) -> bool {
    let slots = slots(index, book, path);
    let made = |s: &Slot| s.base.is_none() && s.now.as_ref().is_some_and(|v| book.lacks(&v.record));
    slots.held_up || slots.all.iter().any(made)
}

/// Whether the file of the base `base`, no head any more, has to stay (4.4, "The
/// file it would replace stays"): something replaced it, and nothing of that is
/// here.
fn stays(index: &Index, view: &PathView, base: &Version) -> bool {
    let (by, tree) = index.replaced_by(&base.record);
    let here = |h: &RecordHash| !view.not_here.contains(h);
    // Where nothing at all is here the path keeps what it has.
    matches!(base.state, State::File(_))
        && !tree
        && !by.iter().any(here)
        && (view.shown.is_none() || !by.is_empty())
}

/// What the disk is to hold for `head`.
fn head_state(index: &Index, head: &Head) -> State {
    let file = index.file(&head.hash);
    let hashes = file.map(|c| c.plain_hashes).unwrap_or_default();
    State::of(head.tombstone, head.kind, hashes)
}

/// What the slots of a path with heads are to hold, `bases` being its bases, and
/// the number of versions with no place on the disk.
fn heads_now(
    index: &Index,
    view: &PathView,
    bases: &BTreeMap<Place, Version>,
) -> (BTreeMap<Place, Version>, u64) {
    let version = |head: &Head| Version {
        record: head.hash,
        state: head_state(index, head),
        size: head.size,
        mtime_ns: head.mtime_ns,
    };
    let shown = view.heads.iter().find(|h| Some(h.hash) == view.shown);
    let shown = shown.map(version);
    let is_head = |v: &Version| view.heads.iter().any(|h| h.hash == v.record);
    let keeps = |v: &Version| stays(index, view, v);
    let own = bases.get(&Place::Path);
    let copies = || bases.iter().filter(|(place, _)| **place != Place::Path);
    let beside = own.is_some_and(|o| copies().any(|(_, c)| c.record == o.record));
    let mut now = BTreeMap::new();
    let mut unplaced = 0;
    // The file at the path that has to stay, and the version shown, beside it as a
    // conflict copy already: both stay where they are. What replaces that file is
    // most often on its way, and a copy that went to the path until then could not
    // come back if a person had changed it, and would if they had deleted it.
    let old = own.filter(|v| keeps(v));
    let rests = shown.as_ref().zip(old).filter(|_| !beside);
    let rests = rests.and_then(|(new, old)| {
        let same = |c: &Version| is_head(c) && c.state.is(&new.state);
        let copy = copies().find(|(_, c)| same(c) && !c.state.is(&old.state));
        copy.map(|(place, c)| (place.clone(), c.clone()))
    });
    let at_rest = rests.is_some();
    now.extend(rests);
    // The copies on the disk that stay there: one that is a head though a chunk
    // of it is missing from the store (one forgotten after it verified comes
    // again), and one that only versions not here replaced.
    for (place, copy) in copies() {
        let same = shown.as_ref().is_some_and(|v| v.state.is(&copy.state));
        if view.not_here.contains(&copy.record) || (keeps(copy) && !same) {
            now.insert(place.clone(), copy.clone());
        }
    }
    // Each name's slot is for the first conflict copy in display order that
    // has the name. A copy that no name fits, or whose name another has, has no
    // place on the disk: no write covers it (`crate::write`), and it is counted.
    let mut place = |record: &RecordHash, copy: Version| {
        let name = copy_name(&view.path, record).map(Place::Copy);
        match name.map(|name| now.entry(name)) {
            Some(Entry::Vacant(slot)) => {
                slot.insert(copy);
                true
            }
            Some(Entry::Occupied(slot)) if slot.get().record == *record => true,
            _ => {
                bump(&mut unplaced);
                false
            }
        }
    };
    let heads = view.heads.iter();
    for head in heads.filter(|h| view.conflict_copies.contains(&h.hash)) {
        place(&head.hash, version(head));
    }
    // The file at the path makes room for a version that is here once it has a
    // copy beside it; with no place for one it stays, and that version waits. A
    // deletion moves no file aside, but it was on its way if there is a copy: the
    // version that it made room for may be at the path by now.
    let first = match (shown, old) {
        (Some(new), Some(old)) => {
            let nothing = matches!(new.state, State::Nothing);
            let makes_room = if nothing {
                beside
            } else {
                new.state.is(&old.state) || (!at_rest && place(&old.record, old.clone()))
            };
            Some(if makes_room { new } else { old.clone() })
        }
        (Some(new), None) => Some(new),
        // Nothing is here: what the path has stays, but for a file that a tree
        // delete took.
        (None, old) => old
            .or(own.filter(|v| !matches!(v.state, State::File(_))))
            .cloned(),
    };
    now.extend(first.map(|v| (Place::Path, v)));
    (now, unplaced)
}

/// Names `path`'s bases where the disk need not change for it, and has
/// `crate::place` see to every other file of it that is not what it is to be
/// (module documentation).
fn apply_path(
    txn: &mut Txn<'_>,
    book: &ChunkBook,
    disk: &mut OnDisk,
    path: &str,
    moves: &mut Moves,
    counters: &mut Counters,
) {
    #[cfg(test)]
    {
        counters.paths_applied += 1;
    }
    let slots = slots(txn.index(), book, path);
    counters.copies_unplaced = counters.copies_unplaced.saturating_add(slots.unplaced);
    if disk.copies.contains_key(path) {
        // The conflict copy of this name may have waited for it.
        disk.due.insert(path.to_owned());
    }
    for slot in slots.all {
        if slot.settled() {
            continue;
        }
        let same = state(slot.base.as_ref()).is(state(slot.now.as_ref()));
        let file = slot.file();
        if same && !disk.left.contains_key(file) && !disk.unsure.contains(file) {
            let was = slot.base.as_ref().map(|v| v.record);
            let record = slot.now.as_ref().map(|v| v.record);
            moves.same(file, was, record);
            if txn.set_base(path, slot.place, record).is_err() {
                counters.bug();
            }
        } else {
            disk.take_up(&slot);
        }
    }
}

impl OnDisk {
    /// The file of `slot` is to be seen to.
    pub(crate) fn take_up(&mut self, slot: &Slot) {
        self.names_copy(slot);
        self.due.insert(slot.file().to_owned());
    }

    /// The conflict copy of `slot`, if it is for one, is on the disk or is to be.
    pub(crate) fn names_copy(&mut self, slot: &Slot) {
        if let Place::Copy(name) = &slot.place {
            self.copies.insert(name.clone(), slot.path.clone());
        }
    }

    /// No conflict copy is at `name`, or is to be.
    pub(crate) fn forget_copy(&mut self, name: &str) {
        self.copies.remove(name);
        self.modes.remove(name);
    }
}

/// Applies, in one handler's transaction, every path whose heads changed
/// (each record's `Accepted::paths` or `Written::paths`: a tree delete's own
/// directory and the paths where it dropped records among them), the paths of
/// the base slots a local write cleared (its `Written::paths` too) and those
/// of the files placed; and those of the kept files that a tree delete covers.
/// Returns all of them. What it reads is those paths, never what else lies beneath
/// a tree delete (TM-22).
pub(crate) fn apply(
    txn: &mut Txn<'_>,
    book: &ChunkBook,
    disk: &mut OnDisk,
    mut paths: BTreeSet<String>,
    moves: &mut Moves,
    counters: &mut Counters,
) -> BTreeSet<String> {
    paths.append(&mut txn.kept_files_deleted());
    for path in &paths {
        apply_path(txn, book, disk, path, moves, counters);
    }
    paths
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
mod tests {
    use licketysync_protocol::record::check_path;
    use proptest::prelude::*;

    use super::*;

    const R: RecordHash = RecordHash([0xab; 32]);
    const TAG: &str = " (conflict abababab)";
    const LONG: &str = " (conflict abababababababababababababababab)";

    /// `copy_name` of `path` and [`R`].
    fn named(path: &str) -> Option<String> {
        copy_name(path, &R)
    }

    /// The record hash whose first bytes are `head`, the rest zero.
    fn hash(head: &[u8]) -> RecordHash {
        let mut h = [0u8; 32];
        h[..head.len()].copy_from_slice(head);
        RecordHash(h)
    }

    /// A directory of `n` bytes, its `/` included: one component of `d`s.
    fn dir(n: usize) -> String {
        if n == 0 {
            return String::new();
        }
        format!("{}/", "d".repeat(n - 1))
    }

    #[test]
    fn a_copy_is_named_after_its_path_and_record() {
        assert_eq!(
            named("docs/a.txt").as_deref(),
            Some("docs/a.txt (conflict abababab)")
        );
        let h = hash(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD]);
        assert_eq!(
            copy_name("a", &h).as_deref(),
            Some("a (conflict 01234567)"),
            "the first four bytes of the hash, in order, in lowercase"
        );
        assert_eq!(
            named(".bashrc").as_deref(),
            Some(".bashrc (conflict abababab)"),
            "a name that fits is kept whole, a leading dot too"
        );
        assert_eq!(
            copy_name(&format!("{}.txt", "n".repeat(300)), &h),
            Some(format!(
                "{}.txt (conflict 0123456789abcd000000000000000000)",
                "n".repeat(207)
            )),
            "a shortened name: the first 16 bytes of the hash, in lowercase"
        );
    }

    #[test]
    fn a_long_last_component_is_cut_to_255_bytes_keeping_its_extension() {
        let fits = format!("{}.txt", "n".repeat(231));
        assert_eq!(
            named(&format!("docs/{fits}")),
            Some(format!("docs/{fits}{TAG}")),
            "255 bytes with the tag: kept whole"
        );
        let over = format!("docs/{}.txt", "n".repeat(300));
        let want = format!("docs/{}.txt{LONG}", "n".repeat(207));
        assert_eq!(named(&over), Some(want.clone()));
        assert_eq!(want.len() - "docs/".len(), MAX_NAME_BYTES);
        assert_eq!(
            named(&format!("docs/{}.txt", "n".repeat(232))),
            Some(format!("docs/{}.txt{LONG}", "n".repeat(187))),
            "236 bytes: shortened to 235, one byte shorter than the name"
        );
        assert_eq!(
            named(&format!("docs/{}.tar.gz", "n".repeat(600))),
            Some(format!("docs/{}.gz{LONG}", "n".repeat(208))),
            "the extension is what follows the last dot"
        );
    }

    #[test]
    fn a_path_of_4077_bytes_or_more_gets_a_copy_name_shorter_than_itself() {
        let name = format!("{}.txt", "r".repeat(96));
        let at = |len: usize| format!("{}{name}", dir(len - name.len()));
        assert_eq!(
            named(&at(4_076)),
            Some(format!("{}{TAG}", at(4_076))),
            "4 096 bytes with the tag: kept whole"
        );
        for len in [4_077, 4_096] {
            let copy = named(&at(len)).unwrap();
            let want = format!("{}{}.txt{LONG}", dir(len - 100), "r".repeat(51));
            assert_eq!(copy, want, "{len}");
            assert_eq!(copy.len(), len - 1, "{len}");
        }
    }

    #[test]
    fn a_copy_name_is_never_its_own_path() {
        // Kept whole, the name is the path and 20 bytes more; shortened, its
        // last component is shorter than the path's, even for a name that
        // already ends as its own shortened copy name does.
        let tagged = format!("docs/{}.txt{LONG}", "n".repeat(207));
        for path in [
            "docs/a.txt".to_owned(),
            format!("docs/{}.txt", "n".repeat(232)),
            tagged,
        ] {
            let copy = named(&path).unwrap();
            assert_ne!(copy, path);
            let last = |p: &str| p.rsplit('/').next().unwrap().len();
            assert!(
                copy.len() > path.len() || last(&copy) < last(&path),
                "{copy}"
            );
        }
    }

    #[test]
    fn a_cut_falls_on_a_character_boundary() {
        // 208 bytes of stem fit beside `.md` and the suffix, 207 beside
        // `.txt`: é is 2 bytes, € 3 and 😀 4.
        for (c, ext, n) in [("é", ".txt", 103), ("€", ".md", 69), ("😀", ".txt", 51)] {
            let path = format!("{}{ext}", c.repeat(300));
            let want = format!("{}{ext}{LONG}", c.repeat(n));
            assert_eq!(named(&path), Some(want), "{c}");
        }
        assert_eq!(
            named(&format!("a{}.md", "😀".repeat(80))),
            Some(format!("a{}.md{LONG}", "😀".repeat(51))),
            "1 + 4 × 51 = 205 of the 208 bytes beside `.md`"
        );
        // A name of 50 bytes: its copy's last component is at most 49, five
        // bytes beside the suffix.
        let path = format!("{}{}.txt", dir(4_027), "é".repeat(23));
        assert_eq!(
            named(&path),
            Some(format!("{}éé{LONG}", dir(4_027))),
            "one byte is left for the stem beside `.txt`, half an é, so the whole name is cut, \
             to two é"
        );
    }

    #[test]
    fn an_extension_with_no_room_beside_it_is_cut_with_the_name() {
        assert_eq!(
            named(&format!("a.{}", "x".repeat(300))),
            Some(format!("a.{}{LONG}", "x".repeat(209)))
        );
        assert_eq!(
            named(&format!(".{}", "b".repeat(300))),
            Some(format!(".{}{LONG}", "b".repeat(210))),
            "a leading dot begins a stem of nothing"
        );
        assert_eq!(
            named(&"b".repeat(300)),
            Some(format!("{}{LONG}", "b".repeat(211))),
            "a name with no dot is all stem"
        );
    }

    #[test]
    fn no_copy_is_named_where_not_one_character_of_its_name_fits() {
        assert_eq!(
            named(&format!("{}f", dir(4_075))),
            Some(format!("{}f{TAG}", dir(4_075)))
        );
        assert_eq!(named(&format!("{}f", dir(4_076))), None, "no room");
        assert_eq!(named(&format!("{}fg", dir(4_077))), None, "less than none");
        assert_eq!(named(&format!("{}é", dir(4_074))).unwrap().len(), 4_096);
        assert_eq!(named(&format!("{}é", dir(4_075))), None, "half an é");
        let path = format!("{}{}", dir(4_051), "n".repeat(60));
        assert_eq!(
            named(&path),
            Some(format!("{}n{LONG}", dir(4_051))),
            "one character beside the suffix"
        );
        let path = format!("{}{}", dir(4_052), "n".repeat(60));
        assert_eq!(named(&path), None, "none beside the suffix");
        let path = format!("{}{}", dir(4_036), "n".repeat(46));
        assert_eq!(
            named(&path),
            Some(format!("{}n{LONG}", dir(4_036))),
            "46 bytes that do not fit whole: one character, 45 bytes"
        );
        let path = format!("{}{}", dir(4_036), "n".repeat(45));
        assert_eq!(
            named(&path),
            None,
            "45 bytes that do not fit whole: a shortened name would be no shorter"
        );
        assert_eq!(
            named(&format!("{}d", "d/".repeat(2_047))),
            None,
            "two bytes beside 2 047 directories"
        );
    }

    #[test]
    fn two_paths_never_share_a_copy_name() {
        // Two long names in one directory that keep the same part when
        // shortened, with records whose first four bytes match, differ in
        // the rest of the 16; and a shortened name differs from the whole
        // name of the path that is its kept part.
        let a = format!("docs/{}a.txt", "n".repeat(300));
        let b = format!("docs/{}b.txt", "n".repeat(300));
        let kept = format!("docs/{}.txt", "n".repeat(207));
        let (ra, rb) = (hash(&[1, 2, 3, 4, 5]), hash(&[1, 2, 3, 4, 6]));
        let (na, nb, nk) = (
            copy_name(&a, &ra).unwrap(),
            copy_name(&b, &rb).unwrap(),
            copy_name(&kept, &ra).unwrap(),
        );
        assert_ne!(na, nb);
        assert_ne!(na, nk);
        assert_ne!(nb, nk);
        assert!(na.starts_with(&kept) && nb.starts_with(&kept), "{na} {nb}");
        assert_eq!(nk, format!("{kept} (conflict 01020304)"), "kept whole");
    }

    proptest! {
        #![proptest_config(crate::testkit::proptest_config(1_024))]

        /// For every path in the grammar, the copy's name is in it too,
        /// beside the same directories, its last component within
        /// `MAX_NAME_BYTES`: the name and the record's short suffix when
        /// they fit, else a shortened name, shorter than the name, cut only
        /// as far as it must be, to a prefix of the name or of its stem
        /// before the name's extension, with 16 bytes of the record hash in
        /// its suffix. It is never the path. There is no name only when
        /// neither fits. A longer name in the same directory, whose record's
        /// hash shares its first four bytes, never gets the same copy name.
        #[test]
        fn every_copy_name_passes_check_path(
            dir_bytes in prop_oneof![0usize..=4_100, 4_000usize..=4_100],
            odd in any::<bool>(),
            name in prop_oneof!["[a.é€😀 ()_-]{1,300}", "[a.é€😀]{1,60}"],
            more in "[a.é]{1,4}",
            record in any::<[u8; 32]>(),
        ) {
            let k = dir_bytes.min(MAX_PATH_BYTES - name.len() - more.len()) / 2;
            let pad = if odd && k > 1 { "e" } else { "" };
            let dir = format!("{pad}{}", "d/".repeat(k.saturating_sub(pad.len())));
            let path = format!("{dir}{name}");
            prop_assume!(check_path(&path).is_ok());
            let mut neighbour = record;
            neighbour[31] ^= 1;
            neighbour[4] ^= 1;
            let (record, neighbour) = (RecordHash(record), RecordHash(neighbour));
            let short = suffix(record.as_bytes(), 4);
            let long = suffix(record.as_bytes(), 16);
            let limit = MAX_NAME_BYTES.min(MAX_PATH_BYTES - dir.len());
            let bound = limit.min(name.len() - 1);
            let first = name.chars().next().unwrap().len_utf8();
            let copy = copy_name(&path, &record);
            let other = format!("{path}{more}");
            if check_path(&other).is_ok()
                && let (Some(x), Some(y)) = (&copy, copy_name(&other, &neighbour))
            {
                prop_assert_ne!(x, &y);
            }
            match &copy {
                None => prop_assert!(
                    name.len() + short.len() > limit && bound < long.len() + first,
                    "{path:?}"
                ),
                Some(copy) => {
                    prop_assert_ne!(copy, &path);
                    prop_assert_eq!(check_path(copy), Ok(()));
                    let component = copy.strip_prefix(&dir).unwrap();
                    prop_assert!(!component.contains('/'));
                    prop_assert!(component.len() <= MAX_NAME_BYTES);
                    if name.len() + short.len() <= limit {
                        prop_assert_eq!(copy, &format!("{path}{short}"));
                    } else {
                        let kept = component.strip_suffix(&long).unwrap();
                        prop_assert!(component.len() < name.len());
                        let unused = bound - component.len();
                        prop_assert!(unused < 4, "{} unused", unused);
                        let (stem, ext) = name
                            .rfind('.')
                            .map_or((name.as_str(), ""), |i| name.split_at(i));
                        let in_stem = kept
                            .strip_suffix(ext)
                            .is_some_and(|s| !s.is_empty() && stem.starts_with(s));
                        prop_assert!(in_stem || name.starts_with(kept), "{kept:?}");
                    }
                }
            }
        }
    }
}
