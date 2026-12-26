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
//! once), and only then is it put in place:
//!
//! - the path's first head in display order (its version, or the tombstone
//!   it was removed for) is the base of the path itself (`Place::Path`);
//! - each conflict copy is the base of a copy beside the path
//!   (`Place::Copy`), named by [`copy_name`], added once it is ready;
//!   a copy slot goes once it no longer holds the copy it is for. Of the
//!   copies that share one name (two of one path kept whole, whose record
//!   hashes share their first four bytes), the first in display order has
//!   the slot, on every device alike. A copy with no slot has no place on
//!   the disk, and one that no name fits or whose name another has is
//!   counted (`copies_unplaced`): a write leaves it a head, and its own
//!   writer refuses to write the path (`WriteFailure::OwnVersionNotOnDisk`),
//!   as it does while any version of its own there is not on its disk.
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
//! Until a version is on the disk the old one stays the base, so the file
//! there stays as it was (4.7 item 1), and a local write is built from that
//! old base: the version still arriving and the write are then both heads,
//! a conflict, never one written over the other (4.4, "Why it is safe" 9).
//! Writes need none of this: the index makes each record it writes the base of
//! its path. A local write still applies the paths of the base slots it cleared
//! (`Written::paths`).

use core::fmt::Write as _;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use licketysync_index::{FileContent, Head, Index, PathView, Place, Txn};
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
    /// Paths where a file a person changed is in the way of a version of this
    /// device's own, which goes to its copy name for that
    /// (`Engine::set_aside`).
    pub(crate) aside: BTreeSet<String>,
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

/// The slots of `path` (module documentation), and the number of its conflict
/// copies that have no place on the disk.
pub(crate) fn slots(
    index: &Index,
    book: &ChunkBook,
    aside: &BTreeSet<String>,
    path: &str,
) -> (Vec<Slot>, u64) {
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
    let mut now = bases.clone();
    let mut unplaced = 0;
    if let Some(view) = index.path(path) {
        if view.heads.is_empty() && view.opaque.is_empty() {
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
        } else if !view.heads.is_empty() {
            unplaced = heads_now(index, book, &view, aside.contains(path), &mut now);
        }
    }
    let places: BTreeSet<Place> = bases.keys().chain(now.keys()).cloned().collect();
    let slots = places.into_iter().map(|place| Slot {
        path: path.to_owned(),
        base: bases.remove(&place),
        now: now.remove(&place),
        place,
    });
    (slots.collect(), unplaced)
}

/// Makes `now`, the bases of a path with heads, what its slots are to hold;
/// the number of its copies with no place on the disk.
fn heads_now(
    index: &Index,
    book: &ChunkBook,
    view: &PathView,
    aside: bool,
    now: &mut BTreeMap<Place, Version>,
) -> u64 {
    // `None` while its content is not all here: some chunk it names is not
    // stored or did not verify for it, or its size is wrong
    // (`ChunkBook::ready`).
    let arrived = |head: &Head| {
        let content = index.file(&head.hash);
        let here = |c: &FileContent| c.chunks.is_empty() || book.ready(&head.hash);
        content.as_ref().is_none_or(here).then(|| Version {
            record: head.hash,
            state: State::of(
                head.tombstone,
                head.kind,
                content.map(|c| c.plain_hashes).unwrap_or_default(),
            ),
            size: head.size,
            mtime_ns: head.mtime_ns,
        })
    };
    let first = view.heads.first();
    let shown = now.get(&Place::Path).map(|v| v.record);
    if let Some(version) = first.and_then(arrived) {
        now.insert(Place::Path, version);
    }
    // Each name's slot is for the first conflict copy in display order that
    // has the name, on every device alike. A copy that no name fits, or whose
    // name a copy before it has, has no place on the disk: no write covers
    // it (`crate::write`), and it is counted.
    let mut names: BTreeMap<String, &Head> = BTreeMap::new();
    let mut unplaced = 0;
    let copies = view.heads.iter();
    for c in copies.filter(|h| view.conflict_copies.contains(&h.hash)) {
        match copy_name(&view.path, &c.hash).map(|name| names.entry(name)) {
            Some(Entry::Vacant(slot)) => {
                slot.insert(c);
            }
            _ => bump(&mut unplaced),
        }
    }
    if aside
        && let Some(first) = first
        && shown != Some(first.hash)
        && let Some(name) = copy_name(&view.path, &first.hash)
    {
        names.entry(name).or_insert(first);
    }
    // A copy slot goes only once it no longer holds the copy it is for,
    // whether or not that copy's chunks are stored now (one forgotten after
    // it verified comes again); a new one is added only once its copy has
    // arrived.
    now.retain(|place, version| match place {
        Place::Copy(name) => names.get(name).is_some_and(|h| h.hash == version.record),
        Place::Path => true,
    });
    for (name, head) in names {
        if let Entry::Vacant(slot) = now.entry(Place::Copy(name))
            && let Some(version) = arrived(head)
        {
            slot.insert(version);
        }
    }
    unplaced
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
    let (slots, unplaced) = slots(txn.index(), book, &disk.aside, path);
    counters.copies_unplaced = counters.copies_unplaced.saturating_add(unplaced);
    if slots.iter().any(|s| s.place == Place::Path && s.settled()) {
        disk.aside.remove(path);
    }
    if disk.copies.contains_key(path) {
        // The conflict copy of this name may have waited for it.
        disk.due.insert(path.to_owned());
    }
    for slot in slots {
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
/// of the files placed. What it reads is those paths, never what else lies
/// beneath a tree delete (TM-22).
pub(crate) fn apply(
    txn: &mut Txn<'_>,
    book: &ChunkBook,
    disk: &mut OnDisk,
    paths: &BTreeSet<String>,
    moves: &mut Moves,
    counters: &mut Counters,
) {
    for path in paths {
        apply_path(txn, book, disk, path, moves, counters);
    }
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
