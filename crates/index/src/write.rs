// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A write holder's records (`protocol.md` 4.4, "The writer's rule", "The
//! vector and names of a new record", "Cleanup"; 4.7 item 6): a batch of
//! changes is one commit, its records taking consecutive counters from one
//! reading of the clock, versions, then tree deletes, then tombstones, then
//! cleanups, each kind by ascending path tag (cleanups in page order); the
//! cleanups a write holder issues at the end of a round for the stale copies
//! and forgotten records it noted; and its check for a watermark, which signs
//! one, in a cleanup with no group, when its candidate allows (4.4, "Expiry
//! by the watermark"). Every cleanup carries the greatest watermark held, or
//! the one it signs.
//!
//! Every vector is built from the content on this device's disk, never from
//! records held whose content has not reached it ("Why it is safe" 9): `S`
//! is the bases at the path and their twins, the live heads there of a
//! base's content that are concurrent with it, are never the first head in
//! display order at the path and, for the base at the path itself, come
//! after it in display order (never a tree delete, at most
//! `MAX_VECTOR_ENTRIES`: the bases first, then the twins, this device's own
//! records first within each, then display order), and the vector is the
//! join of their dots and vectors, pruned to `MAX_VECTOR_ENTRIES` with the
//! entries of `S`'s devices kept. The names are `S`'s fingerprints, then the
//! shared writer faults held at the path that no held cleanup names, then
//! the noted stale copies at the path that the new vector covers, up to
//! `MAX_REPLACES`. A tree delete's join takes the bases at or beneath its
//! directory and their twins alike; it names the first 32 of those at its
//! own path in `S`'s order, their devices mandatory in its prune, so that
//! it names only what its vector covers.

use std::collections::{BTreeMap, BTreeSet};

use core::cmp::Reverse;
use core::fmt;
use core::time::Duration;

use licketysync_keys::chunk::PlainHash;
use licketysync_keys::records::SignedRecord;
use licketysync_keys::{DeviceId, PathTag, RandomFill, RecordHash, WriterId};
use licketysync_protocol::limits::{MAX_COUNTER, MAX_REPLACES};
use licketysync_protocol::record::{
    Applied, Chunk, CleanupDraft, Dot, DraftError, Group, IndexDraft, Kind, Meta, PathError,
    Record, Vector, WriterFault, check_path,
};

use crate::index::{Accepted, Index, Seq, Txn, draw_writer_id};
use crate::state::{BaseRecord, Noted};
use crate::store::Place;
use crate::views::{display_rank, same_content};

/// A version or a tombstone at `path` (4.7 item 6, "The current version"):
/// what the engine found on its disk.
#[derive(Clone, Debug)]
pub struct Put {
    /// The path, NFC-normalised by the engine.
    pub path: String,
    /// File or directory; for a tombstone, the kind of the version deleted.
    pub kind: Kind,
    /// Bytes of content; 0 for a tombstone.
    pub size: u64,
    /// Modification time, nanoseconds since the Unix epoch.
    pub mtime_ns: i64,
    /// Unix permission bits; 0 when the device has none.
    pub mode: u32,
    /// The chunk references, in file order; none for a tombstone.
    pub chunks: Vec<Chunk>,
    /// The plaintext hash of each chunk.
    pub plain_hashes: Vec<PlainHash>,
    /// A tombstone.
    pub deleted: bool,
}

impl Put {
    /// A tombstone at `path` for a version of `kind`: no content, no mode,
    /// no chunks.
    #[must_use]
    pub fn tombstone(path: String, kind: Kind, mtime_ns: i64) -> Self {
        Self {
            path,
            kind,
            size: 0,
            mtime_ns,
            mode: 0,
            chunks: Vec::new(),
            plain_hashes: Vec::new(),
            deleted: true,
        }
    }

    /// A directory version at `path`: no content, no mode, no chunks.
    #[must_use]
    pub fn directory(path: String, mtime_ns: i64) -> Self {
        Self {
            deleted: false,
            ..Self::tombstone(path, Kind::Directory, mtime_ns)
        }
    }
}

/// One change of a batch (4.7 item 6).
#[derive(Clone, Debug)]
pub enum Change {
    /// An edit, a delete (a tombstone) or a write that resolves a conflict:
    /// one record at its path.
    Put(Put),
    /// A rename: a version at the new path (`to`), then a tombstone at
    /// `from`, two records in that order.
    Rename {
        /// The old path.
        from: String,
        /// The version at the new path.
        to: Put,
    },
    /// A tree delete of a directory gone from the disk with everything
    /// beneath it, with the tombstones its pruned vector leaves to write and
    /// the cleanup `because` it.
    TreeDelete {
        /// The directory.
        path: String,
        /// When it was found gone, nanoseconds since the Unix epoch.
        mtime_ns: i64,
    },
    /// A conflict copy on the disk written as a version at its own path, `S`
    /// empty, before a write over the conflict ("What becomes of a conflict
    /// copy"): it stops being a base of the original path's `copy` slot and
    /// becomes the base of its own path.
    Promote {
        /// The original path.
        from: String,
        /// The copy's name in the original path's base slots.
        copy: String,
        /// The version at the copy's own path.
        to: Put,
    },
}

/// Why a write was refused; nothing was staged.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WriteError {
    /// This device holds no write key for the folder: read and sealed holders
    /// write nothing (4.4).
    NotWriteKey,
    /// The next counter would pass `MAX_COUNTER`: the folder must be shared
    /// again (4.4, section 5).
    CounterExhausted,
    /// A path breaks the grammar.
    Path(PathError),
    /// One path twice in a batch.
    DuplicatePath(String),
    /// A record would break a reader's rule (its sealed part over the cap
    /// included).
    Draft(DraftError),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotWriteKey => f.write_str("this device holds no write key for the folder"),
            Self::CounterExhausted => {
                f.write_str("the folder's counter is exhausted: share it again")
            }
            Self::Path(e) => write!(f, "{e}"),
            Self::DuplicatePath(p) => write!(f, "the path {p} twice in one batch"),
            Self::Draft(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for WriteError {}

/// What a write (or a round's end) made: every record signed, in counter
/// order, with its local sequence number when it is held, and what the batch
/// dropped. Push the held ones to every connection where the folder is open.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Written {
    /// The records signed, in counter order, with their local sequence
    /// numbers.
    pub records: Vec<(RecordHash, Option<u64>)>,
    /// The records the batch dropped.
    pub dropped: Vec<RecordHash>,
    /// The paths whose heads changed, and those of the base slots the
    /// batch cleared (sorted, each once).
    pub paths: Vec<String>,
    /// Whether a cleanup was issued (at a round's end: the round owes
    /// another).
    pub cleanup: bool,
    /// The watermark a check signed, in a cleanup of its own (case (d)).
    pub watermark: Option<u64>,
}

impl Written {
    /// The records that holding these dropped, and the paths whose heads or
    /// base slots changed, sorted, each once.
    fn take_dropped(&mut self, out: Accepted) {
        self.dropped = out.dropped;
        self.paths = out.paths;
        self.paths.sort();
        self.paths.dedup();
    }
}

/// The order of kinds in a commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Order {
    Version,
    TreeDelete,
    Tombstone,
}

/// One index record of a batch, planned before counters are given.
#[derive(Clone, Debug)]
struct Plan {
    order: Order,
    tag: PathTag,
    put: Put,
    tree: bool,
    vector: Vector,
    replaces: Vec<RecordHash>,
    /// Shared writer faults that did not fit `replaces`: a cleanup group
    /// `because` this record names them.
    overflow: Vec<RecordHash>,
    /// The notes this record names.
    noted: Vec<RecordHash>,
    /// The base slots this record clears (a promoted copy's original slot;
    /// a tree delete's slots beneath it).
    clears: Vec<(PathTag, Place)>,
    /// A tree delete's cleanup: what it covers at or beneath its directory.
    covers: Vec<RecordHash>,
    /// A version live where it writes gives this device's writer ID a counter
    /// above every one that `S`, or a tree delete's join, gives it: something
    /// written after an earlier record of this device's that this one would
    /// leave out (4.4, "Writer IDs" 4).
    leaves_out: bool,
}

/// A batch signed whole, nothing of it staged yet.
struct SignedBatch {
    records: Vec<(Record, Plan)>,
    /// The cleanups that go with the records.
    cleanups: Vec<Record>,
}

/// The names a batch gives each offering peer's noted copies, counted against
/// that peer's `MAX_PEER_NAMES` window, as the round's cleanups are ("at most
/// `MAX_PEER_NAMES` in writes and cleanups together", 4.5).
struct Spent {
    clock_us: u64,
    by_peer: BTreeMap<DeviceId, u64>,
}

/// A base at a tag (4.4, "Bases"): the place it stands for (the path
/// itself, or one of its conflict copies), its record and its metadata.
type Base = (Place, RecordHash, Meta);

/// Whether the record `h` (`m`) held at a base's tag is a **twin** of that
/// base, `b` (`bm`) standing for `place` (4.4, "Bases"): it holds the base's
/// content ([`same_content`]: two tombstones, two directories, or two files
/// with the same plaintext hashes; never a tree delete); it is concurrent with
/// the base, its vector not covering the base's dot, so a later version of the
/// base, one that changed only its mode or time say, is never its twin; and,
/// for the base at the path itself, it comes after the base in display order.
/// Neither of the last two implies the other: a concurrent record with a later
/// `mtime_ns` comes first, and a later version with the same or an earlier one
/// can come after. A conflict copy's base is matched by the first two alone:
/// its place is beside the path, whatever the display order. (Two records'
/// display ranks are never equal, the record hash ending them, so "after" is a
/// strict order.) [`Index::twins_at`] adds the last condition, for every base: a
/// twin is never the first head in display order at its path, so it is never
/// the head the engine has yet to put at the path, its time and mode not on
/// the disk.
fn twin_of(place: &Place, b: &RecordHash, bm: &Meta, h: &RecordHash, m: &Meta) -> bool {
    same_content(bm, m)
        && !m.vector.covers(&bm.dot)
        && (*place != Place::Path || display_rank(b, bm).cmp(&display_rank(h, m)).is_lt())
}

/// The join of dots and vectors: for each device, the greatest counter any
/// gives it.
fn join<'a>(metas: impl IntoIterator<Item = &'a Meta>) -> BTreeMap<WriterId, u64> {
    let mut out: BTreeMap<WriterId, u64> = BTreeMap::new();
    for m in metas {
        for d in m.vector.entries().iter().chain(core::iter::once(&m.dot)) {
            let e = out.entry(d.writer).or_insert(0);
            *e = (*e).max(d.counter);
        }
    }
    out
}

/// The join of a tree delete whose directory has these bases at or beneath it,
/// with these twins (4.4, "A tree delete").
fn tree_join(
    bases: &[((PathTag, Place), RecordHash, Meta)],
    twins: &[(PathTag, RecordHash, Meta)],
) -> BTreeMap<WriterId, u64> {
    let bases = bases.iter().map(|(_, _, m)| m);
    join(bases.chain(twins.iter().map(|(_, _, m)| m)))
}

/// Tombstones for the bases beneath `dir` that the pruned `vector` misses:
/// one per path, whatever the bases there (the path itself and its conflict
/// copies, which may be of another kind), its kind the `Place::Path` base's
/// when it has one (two tombstones at one path would make the tree delete that
/// path twice); and for the twins it misses, at a path with
/// no such base, the kind of the twin. Each tombstone's `S` holds that path's
/// bases and twins.
fn tombstone_paths(
    beneath: &[((PathTag, Place), RecordHash, Meta)],
    twins: &[(PathTag, RecordHash, Meta)],
    vector: &Vector,
    dir: &str,
) -> BTreeMap<String, Kind> {
    let mut tomb_paths: BTreeMap<String, Kind> = BTreeMap::new();
    for ((_, place), _, m) in beneath {
        if m.path != dir && !m.deleted && !vector.covers(&m.dot) {
            let kind = tomb_paths.entry(m.path.clone()).or_insert(m.kind);
            if *place == Place::Path {
                *kind = m.kind;
            }
        }
    }
    for (_, _, m) in twins {
        if m.path != dir && !m.deleted && !vector.covers(&m.dot) {
            tomb_paths.entry(m.path.clone()).or_insert(m.kind);
        }
    }
    tomb_paths
}

/// Prunes a join to `cap` entries: the `mandatory` devices' entries are kept,
/// and the rest of the places go to the greatest counters, the smaller device
/// ID first between equal counters (4.4, "Pruning"). A join of applied
/// records' dots is ascending with counters of at least 1, so the vector is
/// always one; were it not, the write is refused, never signed with a vector
/// that covers less than its join, never silently replaced.
///
/// # Errors
/// [`WriteError::Draft`] with [`DraftError::VectorCounter`], unreachable.
pub(crate) fn prune(
    joined: &BTreeMap<WriterId, u64>,
    mandatory: &BTreeSet<WriterId>,
    cap: usize,
) -> Result<Vector, WriteError> {
    let mut keep: BTreeSet<WriterId> = mandatory
        .iter()
        .filter(|d| joined.contains_key(d))
        .copied()
        .collect();
    let mut others: Vec<(Reverse<u64>, WriterId)> = joined
        .iter()
        .filter(|(d, _)| !keep.contains(d))
        .map(|(d, c)| (Reverse(*c), *d))
        .collect();
    others.sort_unstable();
    for (_, d) in others {
        if keep.len() >= cap {
            break;
        }
        keep.insert(d);
    }
    let entries = joined
        .iter()
        .filter(|(d, _)| keep.contains(d))
        .map(|(d, c)| Dot {
            writer: *d,
            counter: *c,
        })
        .collect();
    Vector::from_sorted(entries).ok_or(WriteError::Draft(DraftError::VectorCounter))
}

impl Index {
    /// The **twins** at `tag` of `bases` (records at `tag`; 4.4, "Bases"):
    /// every other applied record held there that is a twin of one of them
    /// ([`twin_of`]) and is not the first head there in display order, in
    /// ascending record hash. At a read or write holder every such record is
    /// live, a head beside the base it matches, which the display order shows
    /// as one file with no conflict copy. The first head (never a tree delete)
    /// is the record the engine puts at the path, its time and mode not on the
    /// disk until it is a base; it is no twin even where [`twin_of`]'s display
    /// order does not keep it out: when the base at the path is no longer the
    /// first head (a later version still arriving replaced it), or when it
    /// matches a conflict copy's base.
    fn twins_at(&self, tag: &PathTag, bases: &[Base]) -> Vec<(RecordHash, Meta)> {
        let applied: Vec<(RecordHash, &Meta)> = self
            .s
            .at_tag
            .get(tag)
            .into_iter()
            .flatten()
            .filter_map(|h| Some((*h, self.s.held.get(h)?.meta()?)))
            .collect();
        let first = applied
            .iter()
            .filter(|(_, m)| !m.tree)
            .min_by_key(|(h, m)| display_rank(h, m))
            .map(|(h, _)| *h);
        applied
            .into_iter()
            .filter(|(h, _)| bases.iter().all(|(_, b, _)| b != h))
            .filter(|(h, _)| Some(*h) != first)
            .filter(|(h, m)| {
                bases
                    .iter()
                    .any(|(place, b, bm)| twin_of(place, b, bm, h, m))
            })
            .map(|(h, m)| (h, m.clone()))
            .collect()
    }

    /// Whether a tree delete of `dir` would take a version held whose content
    /// is not on this device's disk (`lacking_beneath`): the vector it
    /// would have covers one, through a later record of that version's device
    /// (4.4, "Why it is safe" 8a), or is over its bound, so that tombstones
    /// would be written with it at paths that may have one. The engine then
    /// writes no tree delete there.
    #[must_use]
    pub fn tree_delete_takes_unseen(&self, dir: &str) -> bool {
        let mut lacking = self.lacking_beneath(dir).peekable();
        if lacking.peek().is_none() {
            return false;
        }
        let bases = self.slots_beneath(dir);
        let joined = tree_join(&bases, &self.twins_beneath(&bases));
        let covers = |m: &Meta| {
            let last = joined.get(&m.dot.writer);
            last.is_some_and(|counter| *counter >= m.dot.counter)
        };
        joined.len() > self.bounds.vector || lacking.any(covers)
    }

    /// The versions held at `dir` and beneath it, in path order, whose content
    /// is not on this device's disk: each live record that is no base and no
    /// twin of one ([`Self::twins_at`]), its file still to arrive, say, or a
    /// conflict copy with no place. A sealed holder reads no path and has none.
    pub(crate) fn lacking_beneath(&self, dir: &str) -> impl Iterator<Item = &Meta> {
        let versions = self.s.versions_at_or_beneath(dir);
        let lacking = versions.flat_map(|(path, mut versions)| {
            versions.retain(|h| !self.s.slots_of.contains_key(*h));
            let keys = self.keys.as_ref().filter(|_| !versions.is_empty());
            let Some(tag) = keys.map(|k| k.path_tag(path)) else {
                return Vec::new();
            };
            let twins = self.twins_at(&tag, &self.version_bases(&tag));
            versions.retain(|h| twins.iter().all(|(twin, _)| twin != *h));
            versions
        });
        lacking.filter_map(|h| self.s.held.get(h)?.meta())
    }

    /// The base slots at `dir` and beneath it, each with its record.
    fn slots_beneath(&self, dir: &str) -> Vec<((PathTag, Place), RecordHash, Meta)> {
        let slots = self.s.base_slots_at_or_beneath(dir);
        slots
            .filter_map(|(_, slot, h)| Some((slot.clone(), *h, self.s.base_meta(h)?.clone())))
            .collect()
    }

    /// The bases at `tag` but for tree deletes, each with its place.
    fn version_bases(&self, tag: &PathTag) -> Vec<Base> {
        let bases = self.s.bases_at(tag).into_iter();
        bases
            .filter_map(|((_, place), h)| Some((place, h, self.s.base_meta(&h)?.clone())))
            .filter(|(_, _, m)| !m.tree)
            .collect()
    }

    /// The twins of the bases `beneath` a tree delete's directory, path by
    /// path ([`Index::twins_at`]), each with its tag.
    fn twins_beneath(
        &self,
        beneath: &[((PathTag, Place), RecordHash, Meta)],
    ) -> Vec<(PathTag, RecordHash, Meta)> {
        let mut by_tag: BTreeMap<PathTag, Vec<Base>> = BTreeMap::new();
        for ((t, place), h, m) in beneath {
            by_tag
                .entry(*t)
                .or_default()
                .push((place.clone(), *h, m.clone()));
        }
        by_tag
            .iter()
            .flat_map(|(t, bases)| {
                self.twins_at(t, bases)
                    .into_iter()
                    .map(move |(h, m)| (*t, h, m))
            })
            .collect()
    }
}

impl Txn<'_> {
    /// `S` at a tag (4.4, "The vector and names of a new record"): its
    /// bases, never a tree delete, and their twins ([`Index::twins_at`]), the
    /// first `MAX_VECTOR_ENTRIES` in `S`'s order ([`Self::first_in_s_order`]).
    /// A twin's content is a base's, so it is on the disk as much as that
    /// base is ("Why it is safe" 9); past the cap, the twins last in that
    /// order are left out and stay heads until the next write there.
    fn s_at(&self, tag: &PathTag) -> Vec<(RecordHash, Meta)> {
        let bases = self.ix.version_bases(tag);
        let twins = self.ix.twins_at(tag, &bases);
        self.first_in_s_order(bases, twins)
    }

    /// `bases` and `twins` (at one tag), each record once, in `S`'s order: the
    /// bases first, then the twins, this device's own records first within
    /// each, then display order; the first `MAX_VECTOR_ENTRIES` of them. So a
    /// twin never takes a place a base would have had, and records signed
    /// under this device's ID with a base's content (a cloned image, or a
    /// write holder writing under it, "Why it is safe" 8(b)) cannot push the
    /// base out.
    fn first_in_s_order(
        &self,
        bases: Vec<Base>,
        twins: Vec<(RecordHash, Meta)>,
    ) -> Vec<(RecordHash, Meta)> {
        let own = self.ix.s.meta.writer;
        let mut s: Vec<(bool, RecordHash, Meta)> = bases
            .into_iter()
            .map(|(_, h, m)| (false, h, m))
            .chain(twins.into_iter().map(|(h, m)| (true, h, m)))
            .collect();
        s.sort_by_key(|(twin, h, m)| (*twin, Some(m.dot.writer) != own, display_rank(h, m)));
        // One record in two slots (the path and a copy) is one member.
        s.dedup_by_key(|(_, h, _)| *h);
        s.truncate(self.ix.bounds.vector);
        s.into_iter().map(|(_, h, m)| (h, m)).collect()
    }

    /// The shared writer faults held at `tag` that no held cleanup names:
    /// records every release judges faults, which the next write there names
    /// (4.4, "Its names").
    fn shared_faults(&self, tag: &PathTag) -> Vec<RecordHash> {
        self.ix
            .s
            .at_tag
            .get(tag)
            .into_iter()
            .flatten()
            .filter(|h| {
                self.ix
                    .s
                    .held
                    .get(h)
                    .and_then(|r| r.verdict.as_ref())
                    .is_some_and(|v| v.as_ref().err().is_some_and(WriterFault::is_shared))
            })
            .filter(|h| !self.ix.s.named_by_any_group(h))
            .copied()
            .collect()
    }

    /// Names the shared writer faults at `tag` ([`Self::shared_faults`]) in
    /// `replaces` while it has room (`MAX_REPLACES`), and gives back those left
    /// over, for a cleanup `because` the record.
    fn name_faults(&self, tag: &PathTag, replaces: &mut Vec<RecordHash>) -> Vec<RecordHash> {
        let mut faults = self.shared_faults(tag);
        let room = MAX_REPLACES.saturating_sub(replaces.len());
        let overflow = faults.split_off(room.min(faults.len()));
        replaces.append(&mut faults);
        overflow
    }

    /// The vector and names of a version or tombstone at `tag` (`S` the
    /// bases there and their twins, or empty for a promoted copy), naming
    /// the noted copies the vector covers while their peers are within their
    /// windows.
    fn plan_put(
        &self,
        order: Order,
        tag: PathTag,
        put: Put,
        s_empty: bool,
        spent: &mut Spent,
    ) -> Result<Plan, WriteError> {
        let s = if s_empty { Vec::new() } else { self.s_at(&tag) };
        let joined = join(s.iter().map(|(_, m)| m));
        let mandatory: BTreeSet<WriterId> = s.iter().map(|(_, m)| m.dot.writer).collect();
        let vector = prune(&joined, &mandatory, self.ix.bounds.vector)?;
        let leaves_out = self.leaves_out(&joined, |own| self.ix.s.given_at(&tag, own));
        let mut replaces: Vec<RecordHash> = s.iter().map(|(h, _)| *h).collect();
        let overflow = self.name_faults(&tag, &mut replaces);
        let mut noted = Vec::new();
        for h in self.ix.s.notes_at.get(&tag).into_iter().flatten() {
            if replaces.len() >= MAX_REPLACES {
                break;
            }
            let Some(note) = self.ix.s.notes.get(h) else {
                continue;
            };
            if let Noted::Stale { dot, .. } = &note.noted
                && vector.covers(dot)
                && !replaces.contains(h)
            {
                let used = spent.by_peer.get(&note.peer).copied().unwrap_or(0);
                if self
                    .peer_names(&note.peer, spent.clock_us)
                    .saturating_add(used)
                    >= self.ix.bounds.peer_names
                {
                    continue;
                }
                spent.by_peer.insert(note.peer, used + 1);
                replaces.push(*h);
                noted.push(*h);
            }
        }
        Ok(Plan {
            order,
            tag,
            put,
            tree: false,
            vector,
            replaces,
            overflow,
            noted,
            clears: Vec::new(),
            covers: Vec::new(),
            leaves_out,
        })
    }

    /// Whether a record whose join, before it is pruned, is `joined` would
    /// leave out something written after an earlier record of this device's:
    /// `given` is the greatest counter that the versions live where it writes
    /// give the writer ID. One that `S` holds gives no more than the join.
    fn leaves_out(
        &self,
        joined: &BTreeMap<WriterId, u64>,
        given: impl Fn(&WriterId) -> u64,
    ) -> bool {
        self.ix
            .s
            .meta
            .writer
            .is_some_and(|own| given(&own) > joined.get(&own).copied().unwrap_or(0))
    }

    /// The writer ID to sign under now: the one kept, or, where `fresh`, a new
    /// one, which [`Self::set_writer_id`] keeps once everything is signed.
    fn signing_id(&self, fresh: bool, rng: &mut RandomFill<'_>) -> WriterId {
        let kept = self.ix.s.meta.writer.filter(|_| !fresh);
        kept.unwrap_or_else(|| draw_writer_id(rng))
    }

    /// Keeps `id`, which the records about to be held were signed under.
    fn signed_under(&mut self, id: WriterId) {
        if self.ix.s.meta.writer != Some(id) {
            self.set_writer_id(id);
        }
    }

    /// What a tree delete at `dir` with `vector` covers at or beneath it: the
    /// records held there, through the index by path (4.4 "Judging a tree
    /// delete without a walk"), and the bases there (`beneath`), which hold
    /// every record kept only as a base, since one is kept so only while it
    /// stands in a slot.
    fn covered_set(
        &self,
        dir: &str,
        vector: &Vector,
        beneath: &[((PathTag, Place), RecordHash, Meta)],
    ) -> Vec<RecordHash> {
        let mut covers: BTreeSet<RecordHash> =
            self.ix.s.covered_beneath(dir, vector).into_iter().collect();
        covers.extend(
            beneath
                .iter()
                .filter(|(_, _, m)| vector.covers(&m.dot))
                .map(|(_, h, _)| *h),
        );
        covers.into_iter().collect()
    }

    /// A tree delete of `dir`: its vector the join of every base at or
    /// beneath it and of their twins, pruned with the devices of the records
    /// it names at its own tag mandatory; those names the first
    /// `MAX_VECTOR_ENTRIES` of the bases at its own tag and their twins, in
    /// `S`'s order ([`Self::first_in_s_order`]), so that every record it
    /// names its vector covers (4.4, "Names"; "Why it is safe" 10), then the shared faults there; the tombstones
    /// for bases and twins beneath it that the pruned vector misses; and its cleanup's names, every record at or beneath it held
    /// or kept as a base that it covers. A record at its own tag past those
    /// names goes if the vector covers it, and otherwise stays a head until
    /// the next delete there (more than 32 writer IDs at the directory
    /// itself; a stated residual). The cap also keeps the names within
    /// `MAX_REPLACES` however many conflict copies sit at the directory's path
    /// (64 or more would make the directory undeletable from that device).
    /// With no base at or beneath `dir` its vector is empty: it covers
    /// nothing, and is written as asked, a record of the directory's deletion
    /// that any later version beneath it outlives (the engine writes one for a
    /// directory gone from its disk, which had a base; this one is documented
    /// rather than refused).
    fn plan_tree_delete(
        &self,
        dir: String,
        mtime_ns: i64,
        plans: &mut Vec<Plan>,
        spent: &mut Spent,
    ) -> Result<(), WriteError> {
        let tag = self.tag(&dir).ok_or(WriteError::NotWriteKey)?;
        let beneath = self.ix.slots_beneath(&dir);
        // The twins of those bases, on the disk as much as they are (4.4,
        // "The vector and names of a new record": without them, two identical
        // directories, one deleted, came back).
        let twins = self.ix.twins_beneath(&beneath);
        let joined = tree_join(&beneath, &twins);
        // The records it names at its own tag, each in the join: their
        // devices mandatory, the pruned vector covers every one.
        let named = self.first_in_s_order(
            beneath
                .iter()
                .filter(|((t, _), _, _)| *t == tag)
                .map(|((_, place), h, m)| (place.clone(), *h, m.clone()))
                .collect(),
            twins
                .iter()
                .filter(|(t, _, _)| *t == tag)
                .map(|(_, h, m)| (*h, m.clone()))
                .collect(),
        );
        let mandatory: BTreeSet<WriterId> = named.iter().map(|(_, m)| m.dot.writer).collect();
        let vector = prune(&joined, &mandatory, self.ix.bounds.vector)?;
        let given = |own: &WriterId| self.ix.s.given_at_or_beneath(&dir, own);
        let leaves_out = self.leaves_out(&joined, given);
        let mut replaces: Vec<RecordHash> = named.into_iter().map(|(h, _)| h).collect();
        let overflow = self.name_faults(&tag, &mut replaces);
        let tomb_paths = tombstone_paths(&beneath, &twins, &vector, &dir);
        let covers = self.covered_set(&dir, &vector, &beneath);
        let clears = beneath.iter().map(|(slot, _, _)| slot.clone()).collect();
        plans.push(Plan {
            order: Order::TreeDelete,
            tag,
            put: Put::tombstone(dir, Kind::Directory, mtime_ns),
            tree: true,
            vector,
            replaces,
            overflow,
            noted: Vec::new(),
            clears,
            covers,
            leaves_out,
        });
        for (path, kind) in tomb_paths {
            let t = self.tag(&path).ok_or(WriteError::NotWriteKey)?;
            plans.push(self.plan_put(
                Order::Tombstone,
                t,
                Put::tombstone(path, kind, mtime_ns),
                false,
                spent,
            )?);
        }
        Ok(())
    }

    /// Writes a batch of changes as one commit (4.7 item 6): plans every
    /// record's vector and names from the bases and their twins, gives them
    /// consecutive counters from one reading of `clock_us` in the order of the
    /// writer's rule, seals and signs them (`rng` draws the seals' nonces),
    /// holds them, writes the cleanups that go with them (a tree delete's,
    /// `because` it, and one for shared writer faults that did not fit a
    /// record's names), and makes each record the base of its path. An empty
    /// batch writes nothing: it signs no record, stages nothing and leaves the
    /// high-water mark as it was, the greatest counter of a record held or
    /// written (4.4, "The writer's rule"), even at the counter ceiling. A batch
    /// with a record that would leave out something written after an earlier
    /// record of this device's goes under a new writer ID, stored with it
    /// (4.4, "Writer IDs" 4).
    ///
    /// # Errors
    /// [`WriteError`]. Every record and cleanup of the batch is signed before
    /// anything is staged, so on an error, a failure to sign included, the
    /// transaction is as it was.
    pub fn write(
        &mut self,
        changes: &[Change],
        clock_us: u64,
        rng: &mut RandomFill<'_>,
    ) -> Result<Written, WriteError> {
        if !self.ix.writer() {
            return Err(WriteError::NotWriteKey);
        }
        if changes.is_empty() {
            return Ok(Written::default());
        }
        let mut plans = Vec::new();
        let mut paths = BTreeSet::new();
        let mut spent = Spent {
            clock_us,
            by_peer: BTreeMap::new(),
        };
        let put_plan = |txn: &Self,
                        order: Order,
                        put: &Put,
                        s_empty: bool,
                        spent: &mut Spent|
         -> Result<Plan, WriteError> {
            check_path(&put.path).map_err(WriteError::Path)?;
            let tag = txn.tag(&put.path).ok_or(WriteError::NotWriteKey)?;
            txn.plan_put(order, tag, put.clone(), s_empty, spent)
        };
        for change in changes {
            match change {
                Change::Put(p) => {
                    let order = if p.deleted {
                        Order::Tombstone
                    } else {
                        Order::Version
                    };
                    plans.push(put_plan(self, order, p, false, &mut spent)?);
                }
                Change::Rename { from, to } => {
                    plans.push(put_plan(self, Order::Version, to, false, &mut spent)?);
                    let tomb = Put::tombstone(from.clone(), to.kind, to.mtime_ns);
                    plans.push(put_plan(self, Order::Tombstone, &tomb, false, &mut spent)?);
                }
                Change::TreeDelete { path, mtime_ns } => {
                    check_path(path).map_err(WriteError::Path)?;
                    self.plan_tree_delete(path.clone(), *mtime_ns, &mut plans, &mut spent)?;
                }
                Change::Promote { from, copy, to } => {
                    let mut plan = put_plan(self, Order::Version, to, true, &mut spent)?;
                    let from_tag = self.tag(from).ok_or(WriteError::NotWriteKey)?;
                    plan.clears.push((from_tag, Place::Copy(copy.clone())));
                    plans.push(plan);
                }
            }
        }
        for p in &plans {
            if !paths.insert(p.put.path.clone()) {
                return Err(WriteError::DuplicatePath(p.put.path.clone()));
            }
        }
        plans.sort_by_key(|p| (p.order, p.tag));
        self.sign_and_hold(plans, clock_us, rng)
    }

    /// Gives the plans consecutive counters from one reading of `clock_us`,
    /// refusing a batch whose records and cleanups would pass `MAX_COUNTER`,
    /// and signs each under `own`, checked as a reader would: the records with their
    /// plans, and the cleanups that go with them, whose counters follow. It
    /// stages nothing.
    fn sign_plans(
        &self,
        own: WriterId,
        plans: Vec<Plan>,
        clock_us: u64,
        rng: &mut RandomFill<'_>,
    ) -> Result<SignedBatch, WriteError> {
        let (Some(key), Some(keys)) = (self.ix.key.write_key(), self.ix.keys.as_ref()) else {
            return Err(WriteError::NotWriteKey);
        };
        let first = self
            .ix
            .next_counter(clock_us)
            .ok_or(WriteError::CounterExhausted)?;
        // Cleanups, for the count: one page per MAX_CLEANUP_ENTRIES names.
        let per = self.ix.bounds.cleanup_entries;
        let cleanup_pages: u64 = plans
            .iter()
            .map(|p| pages(because_names(p).len(), per))
            .sum();
        let total = u64::try_from(plans.len())
            .unwrap_or(u64::MAX)
            .saturating_add(cleanup_pages);
        if first.saturating_add(total.saturating_sub(1)) > MAX_COUNTER {
            return Err(WriteError::CounterExhausted);
        }
        let mut counter = first;
        let mut signed: Vec<(Record, Plan)> = Vec::with_capacity(plans.len());
        let mut cleanups: Vec<CleanupDraft> = Vec::new();
        for plan in plans {
            let meta = Meta {
                path: plan.put.path.clone(),
                kind: plan.put.kind,
                size: plan.put.size,
                mtime_ns: plan.put.mtime_ns,
                mode: plan.put.mode,
                plain_hashes: plan.put.plain_hashes.clone(),
                written_at: clock_us,
                dot: Dot {
                    writer: own,
                    counter,
                },
                vector: plan.vector.clone(),
                deleted: plan.put.deleted,
                tree: plan.tree,
            };
            let draft = IndexDraft {
                meta,
                chunks: plan.put.chunks.clone(),
                replaces: plan.replaces.clone(),
            };
            let record = draft.sign(key, keys, rng).map_err(WriteError::Draft)?;
            let record = self.own_record(record)?;
            cleanups.extend(cleanups_because(own, record.hash(), &plan, per));
            signed.push((record, plan));
            counter += 1;
        }
        // Every cleanup carries the greatest watermark held, which holding
        // the records above, none a cleanup, leaves as it is.
        let watermark = self.ix.s.watermark();
        for c in &mut cleanups {
            c.forget_before = watermark;
        }
        let cleanups = self.sign_cleanups(cleanups, counter, rng)?;
        Ok(SignedBatch {
            records: signed,
            cleanups,
        })
    }

    /// Gives the plans their counters, signs them and the cleanups that go
    /// with them, then holds them all and sets the bases. Nothing after the
    /// signing fails.
    ///
    /// Every record this device signs is held, applied, which the `.ok()` on
    /// `Txn::store` in [`Self::hold_own`] relies on. Its signed record passed a reader's
    /// steps 1 and 7 before signing returned it, so it is not opaque.
    /// Nothing held covers it: an index record's counter is above `hw`,
    /// while step 7 keeps every vector entry of an applied held record below
    /// that record's own counter, which is at most `hw`, so no applied held
    /// record covers it at its tag or beneath a tree delete (an opaque one
    /// covers nothing); and a cleanup has no path tag or path, so nothing
    /// held covers it. Nothing held names it, since no record can name a
    /// hash that did not exist yet. So holding each raises the high-water
    /// mark to its counter, and the mark ends at the last counter the batch
    /// took (the test `every_record_this_device_signs_is_held`).
    fn sign_and_hold(
        &mut self,
        plans: Vec<Plan>,
        clock_us: u64,
        rng: &mut RandomFill<'_>,
    ) -> Result<Written, WriteError> {
        let own = self.signing_id(plans.iter().any(|p| p.leaves_out), rng);
        let batch = self.sign_plans(own, plans, clock_us, rng)?;
        self.signed_under(own);
        let mut written = Written::default();
        let mut out = Accepted::scratch();
        for (parsed, plan) in batch.records {
            let hash = parsed.hash();
            let applied = self.hold_own(parsed.clone(), clock_us, rng, &mut written, &mut out);
            for h in &plan.noted {
                self.named_note(h, clock_us);
            }
            // The bases: this record at its path; what it clears goes, and
            // each cleared slot's path is reported with the paths whose heads
            // changed, so that the engine names that path's disk again (a
            // tree delete whose pruned vector misses a tree delete beneath it
            // clears that one's slot and leaves it held).
            for slot in &plan.clears {
                let at = self
                    .ix
                    .s
                    .bases
                    .get(slot)
                    .and_then(|h| self.ix.s.base_meta(h))
                    .map(|m| m.path.clone());
                out.paths.extend(at);
                self.ix
                    .s
                    .set_base(slot.clone(), None, None, Some(&mut self.undo));
            }
            if let Some(meta) = applied.as_ref().and_then(|a| a.meta()) {
                let base = BaseRecord {
                    record: parsed,
                    meta: meta.clone(),
                };
                self.ix.s.set_base(
                    (plan.tag, Place::Path),
                    Some(hash),
                    Some(base),
                    Some(&mut self.undo),
                );
            }
        }
        written.cleanup = !batch.cleanups.is_empty();
        for record in batch.cleanups {
            self.hold_own_cleanup(record, clock_us, rng, &mut written, &mut out);
        }
        written.take_dropped(out);
        Ok(written)
    }

    /// Holds a record this device signed, and gives what its seal opened to.
    /// It is held, whatever its kind ([`Self::sign_and_hold`] and
    /// [`Self::end_round`] say why).
    fn hold_own(
        &mut self,
        parsed: Record,
        clock_us: u64,
        rng: &mut RandomFill<'_>,
        written: &mut Written,
        out: &mut Accepted,
    ) -> Option<Applied> {
        let hash = parsed.hash();
        let verdict = self.ix.verdict(&parsed);
        let applied = verdict.as_ref().and_then(|v| v.as_ref().ok()).cloned();
        let replaces = self.ix.s.replaced_by(&parsed, applied.as_ref());
        let seq = self
            .store(parsed, verdict, &replaces, Seq::Own(rng), clock_us, out)
            .ok();
        written.records.push((hash, seq));
        applied
    }

    /// Holds a cleanup this device signed.
    fn hold_own_cleanup(
        &mut self,
        parsed: Record,
        clock_us: u64,
        rng: &mut RandomFill<'_>,
        written: &mut Written,
        out: &mut Accepted,
    ) {
        self.hold_own(parsed, clock_us, rng, written, out);
        self.wrote_cleanup = true;
    }

    /// A record this device signed, as it holds it.
    fn own_record(&self, signed: SignedRecord) -> Result<Record, WriteError> {
        Record::parse(signed, &self.ix.verifier)
            .map_err(|e| WriteError::Draft(DraftError::Refused(e)))
    }

    /// Signs `drafts` with consecutive counters from `first`, and stages
    /// none.
    fn sign_cleanups(
        &self,
        drafts: Vec<CleanupDraft>,
        first: u64,
        rng: &mut RandomFill<'_>,
    ) -> Result<Vec<Record>, WriteError> {
        (first..)
            .zip(drafts)
            .map(|(counter, mut d)| {
                d.dot.counter = counter;
                self.sign_cleanup(&d, rng)
            })
            .collect()
    }

    /// Signs a cleanup with the folder's write key.
    fn sign_cleanup(
        &self,
        draft: &CleanupDraft,
        rng: &mut RandomFill<'_>,
    ) -> Result<Record, WriteError> {
        let (Some(key), Some(keys)) = (self.ix.key.write_key(), self.ix.keys.as_ref()) else {
            return Err(WriteError::NotWriteKey);
        };
        self.own_record(draft.sign(key, keys, rng).map_err(WriteError::Draft)?)
    }

    /// A noted record named: its note goes, and the name counts against its
    /// peer's `MAX_PEER_NAMES` window.
    fn named_note(&mut self, hash: &RecordHash, clock_us: u64) {
        if let Some(peer) = self.ix.s.notes.get(hash).map(|n| n.peer) {
            self.ix.s.remove_note(hash, Some(&mut self.undo));
            self.count_names(&peer, 1, clock_us);
        }
    }

    /// Removes these records' notes.
    fn remove_notes(&mut self, hashes: &[RecordHash]) {
        for h in hashes {
            self.ix.s.remove_note(h, Some(&mut self.undo));
        }
    }

    /// The cleanups of the end of a round with a peer (4.4, "Cleanup", cases
    /// (b) and (c)): each stale copy noted, from any peer, that no write
    /// has named yet, judged again now and named in a group `because` the
    /// held record that replaces it (a note that nothing held replaces any
    /// more is dropped, unnamed); each forgotten record noted, named with
    /// `because` empty when its counter is at most the watermark the cleanup
    /// carries, the greatest held now, and otherwise dropped, unnamed (a
    /// dishonest write holder's cleanup named away the watermark it was noted
    /// under); none that a held record names at its tag or a held
    /// cleanup names in any group; of the records one peer offered, at most
    /// `MAX_PEER_NAMES` in its current window, counted against the peer that
    /// offered each. Paged by `MAX_CLEANUP_GROUPS` and `MAX_CLEANUP_ENTRIES`.
    /// Read and sealed holders issue none. Every note is named at the first
    /// round's end, whichever peer's, so a note made from a peer that never
    /// ends a round still goes.
    ///
    /// Every cleanup this device signs is held, applied, which the `.ok()` on
    /// holding it relies on: its signed record passed a reader's steps 1 and
    /// 7 before signing returned it, so it is not opaque; a cleanup has no
    /// path tag or path, so nothing held covers it; and nothing held names
    /// it, since no record can name a hash that did not exist yet. So
    /// holding each raises the high-water mark to its counter, and the mark
    /// ends at the last counter the round's end took (the test
    /// `every_record_this_device_signs_is_held`).
    ///
    /// # Errors
    /// [`WriteError::CounterExhausted`] or [`WriteError::Draft`]. Every
    /// cleanup is signed before anything is staged, so on an error the
    /// transaction is as it was, every note kept for the next round's end.
    pub fn end_round(
        &mut self,
        clock_us: u64,
        rng: &mut RandomFill<'_>,
    ) -> Result<Written, WriteError> {
        if !self.ix.writer() {
            return Ok(Written::default());
        }
        let notes: Vec<(RecordHash, DeviceId, Noted)> = self
            .ix
            .s
            .notes
            .values()
            .map(|n| (n.hash, n.peer, n.noted.clone()))
            .collect();
        let mut groups: BTreeMap<Option<RecordHash>, Vec<RecordHash>> = BTreeMap::new();
        let mut spent: BTreeMap<DeviceId, u64> = BTreeMap::new();
        let mut named = Vec::new();
        let mut moot = Vec::new();
        let watermark = self.ix.s.watermark();
        for (h, from, noted) in notes {
            let already = self.ix.s.named_by_any_group(&h)
                || matches!(&noted, Noted::Stale { tag, .. } if self.ix.s.named_at(tag, &h));
            let because = match &noted {
                Noted::Stale {
                    tag,
                    path,
                    dot,
                    tree,
                } => {
                    let at = (!tree)
                        .then(|| self.ix.s.covering_at_tag(tag, dot))
                        .flatten();
                    at.or_else(|| self.ix.s.covering_tree_delete(path, dot, Some(&h)))
                        .map(Some)
                }
                Noted::Forgotten { counter } => (*counter <= watermark).then_some(None),
            };
            match because {
                Some(b) if !already => {
                    let used = spent.get(&from).copied().unwrap_or(0);
                    if self.peer_names(&from, clock_us).saturating_add(used)
                        >= self.ix.bounds.peer_names
                    {
                        continue;
                    }
                    spent.insert(from, used + 1);
                    groups.entry(b).or_default().push(h);
                    named.push(h);
                }
                _ => moot.push(h),
            }
        }
        if named.is_empty() {
            self.remove_notes(&moot);
            return Ok(Written::default());
        }
        let own = self.signing_id(false, rng);
        let drafts = page_groups(
            own,
            watermark,
            groups,
            self.ix.bounds.cleanup_entries,
            self.ix.bounds.cleanup_groups,
        );
        let first = self
            .ix
            .next_counter(clock_us)
            .ok_or(WriteError::CounterExhausted)?;
        let n = u64::try_from(drafts.len()).unwrap_or(u64::MAX);
        if first.saturating_add(n.saturating_sub(1)) > MAX_COUNTER {
            return Err(WriteError::CounterExhausted);
        }
        let cleanups = self.sign_cleanups(drafts, first, rng)?;
        self.signed_under(own);
        let mut written = Written::default();
        let mut out = Accepted::scratch();
        for record in cleanups {
            self.hold_own_cleanup(record, clock_us, rng, &mut written, &mut out);
        }
        self.remove_notes(&moot);
        self.remove_notes(&named);
        for (from, n) in spent {
            self.count_names(&from, n, clock_us);
        }
        written.cleanup = true;
        written.take_dropped(out);
        Ok(written)
    }

    /// A write holder's check for a watermark (4.4, "When a write holder
    /// signs one"), at wall-clock reading `clock_us`, with `since_signed` the
    /// monotonic time since it last signed one in this opening of the folder
    /// (`None` when it has not), and `interval` the least time between two
    /// watermarks (`WATERMARK_INTERVAL`, which the simulator may scale). It
    /// signs, in this transaction, a cleanup with no group that carries its
    /// candidate (case (d)), when (3) the interval has passed since the last
    /// it signed in the folder: within this opening by `since_signed`, before
    /// it by the wall-clock reading kept with the folder's metadata, a
    /// reading earlier than that one counting as passed, and with none
    /// signed, passed; and the candidate, the greatest counter of a
    /// tombstone, tree delete or cleanup held at least `TOMBSTONE_HORIZON`
    /// since it arrived that lies below every one held less ("Wait, never
    /// early"), is (1) above the greatest watermark held, and (2) passes a
    /// tombstone, tree delete or cleanup with a `because`. Holding the cleanup
    /// raises the greatest watermark held and expires what it passes, in the
    /// same transaction; the wall-clock reading is kept with the folder's
    /// metadata. A check that signs nothing changes nothing. Read and sealed
    /// holders sign none. A transaction that has signed a cleanup already
    /// ([`Txn::wrote_cleanup`]) signs no watermark: the check waits for a
    /// transaction of its own, since a watermark goes in a cleanup with no
    /// group only when no other cleanup goes in its commit (case (d)), and
    /// a check that signs must see the records its commit holds.
    ///
    /// # Errors
    /// [`WriteError::CounterExhausted`] or [`WriteError::Draft`], with
    /// nothing staged.
    pub fn check_watermark(
        &mut self,
        clock_us: u64,
        since_signed: Option<Duration>,
        interval: Duration,
        rng: &mut RandomFill<'_>,
    ) -> Result<Written, WriteError> {
        if !self.ix.writer() || self.wrote_cleanup {
            return Ok(Written::default());
        }
        let interval_us = u64::try_from(interval.as_micros()).unwrap_or(u64::MAX);
        let passed = match (since_signed, self.ix.s.meta.last_signed_us) {
            (Some(d), _) => d >= interval,
            (None, Some(t)) => clock_us < t || clock_us - t >= interval_us,
            (None, None) => true,
        };
        if !passed {
            return Ok(Written::default());
        }
        let Some((candidate, lets_sign)) = self.ix.s.candidate(clock_us, self.ix.bounds.horizon)
        else {
            return Ok(Written::default());
        };
        if candidate <= self.ix.s.watermark() || !lets_sign {
            return Ok(Written::default());
        }
        let counter = self
            .ix
            .next_counter(clock_us)
            .ok_or(WriteError::CounterExhausted)?;
        let own = self.signing_id(false, rng);
        let draft = CleanupDraft {
            dot: Dot {
                writer: own,
                counter,
            },
            forget_before: candidate,
            groups: Vec::new(),
        };
        let record = self.sign_cleanup(&draft, rng)?;
        self.signed_under(own);
        let mut written = Written::default();
        let mut out = Accepted::scratch();
        self.hold_own_cleanup(record, clock_us, rng, &mut written, &mut out);
        let meta = crate::store::StoredMeta {
            last_signed_us: Some(clock_us),
            ..self.ix.s.meta
        };
        self.ix.s.set_meta(meta, Some(&mut self.undo));
        written.watermark = Some(candidate);
        written.take_dropped(out);
        Ok(written)
    }
}

/// The cleanups of a round's end: the groups, in `because` order, paged into
/// records of at most `max_groups` groups and `per` names each, a group
/// split where its names pass a record's.
fn page_groups(
    own: WriterId,
    watermark: u64,
    groups: BTreeMap<Option<RecordHash>, Vec<RecordHash>>,
    per: usize,
    max_groups: usize,
) -> Vec<CleanupDraft> {
    let draft = |groups| CleanupDraft {
        dot: Dot {
            writer: own,
            counter: 0,
        },
        forget_before: watermark,
        groups,
    };
    let mut drafts: Vec<CleanupDraft> = Vec::new();
    let mut current: Vec<Group> = Vec::new();
    let mut entries = 0usize;
    for (because, list) in groups {
        for chunk in list.chunks(per.max(1)) {
            if current.len() >= max_groups || entries + chunk.len() > per {
                drafts.push(draft(core::mem::take(&mut current)));
                entries = 0;
            }
            entries += chunk.len();
            current.push(Group {
                because,
                forget: chunk.to_vec(),
            });
        }
    }
    if !current.is_empty() {
        drafts.push(draft(current));
    }
    drafts
}

/// The number of cleanup records `n` names take.
fn pages(n: usize, per: usize) -> u64 {
    u64::try_from(n.div_ceil(per.max(1))).unwrap_or(u64::MAX)
}

/// What a planned record's cleanup names `because` it: what its tree delete
/// covers and the shared writer faults its names had no room for, ascending.
fn because_names(plan: &Plan) -> BTreeSet<RecordHash> {
    plan.covers.iter().chain(&plan.overflow).copied().collect()
}

/// The cleanups `because` the record `hash` of `plan`, one per
/// `MAX_CLEANUP_ENTRIES` names, their counters still to be given.
fn cleanups_because(own: WriterId, hash: RecordHash, plan: &Plan, per: usize) -> Vec<CleanupDraft> {
    let names: Vec<RecordHash> = because_names(plan).into_iter().collect();
    page_names(&names, per)
        .into_iter()
        .map(|forget| CleanupDraft {
            dot: Dot {
                writer: own,
                counter: 0,
            },
            forget_before: 0,
            groups: vec![Group {
                because: Some(hash),
                forget,
            }],
        })
        .collect()
}

/// `names` in pages of at most `per` (`MAX_CLEANUP_ENTRIES`), in order.
pub(crate) fn page_names(names: &[RecordHash], per: usize) -> Vec<Vec<RecordHash>> {
    names
        .chunks(per.max(1))
        .map(<[RecordHash]>::to_vec)
        .collect()
}
