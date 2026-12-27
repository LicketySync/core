// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One folder's index state and the primitives every change goes through.
//!
//! The state holds the records a device holds for the folder (live records,
//! tree deletes, cleanups, opaque records), each with its local sequence
//! number and, at a read or write holder, step 7's verdict on its seal; the
//! records kept only as bases and the base slots; the folder's metadata; the
//! per-peer state; and a write holder's notes of stale copies. Everything
//! else here is derived from the records held and kept in step with them by
//! [`State::hold`] and [`State::unhold`]: the records by tag and by path, the
//! names (`replaces` at their tag) and the cleanup groups by what they forget
//! and by their `because`, the counters of the applied records, the applied
//! tombstones, tree deletes and cleanups by counter, and the watermarks the
//! applied cleanups carry (expiry by the watermark, 4.4), the chunk counts
//! and the set digests.
//!
//! Every primitive logs its inverse in an undo log ([`Undo`]) when it is
//! given one, so that a transaction that is dropped is undone exactly, with
//! nothing rebuilt ([`State::rollback`]), and so that the change set to
//! persist is read off the log ([`State::changes`]).

use std::collections::{BTreeMap, BTreeSet};

use licketysync_keys::{CipherHash, DeviceId, PathTag, RecordHash, WriterId};
use licketysync_protocol::exchange::Prefix;
use licketysync_protocol::record::{
    Applied, Dot, Kind, Meta, Newer, Record, Vector, Verdict, WriterFault,
};

use crate::bypath::ByPath;
use crate::crowds::Crowds;
use crate::dirs::Dirs;
use crate::store::{BaseSlot, ChangeSet, PeerState, StoredMeta};
use crate::trie::Trie;

/// A record the device holds.
#[derive(Clone, Debug)]
pub(crate) struct Held {
    pub(crate) record: Record,
    pub(crate) seq: u64,
    /// Step 7's verdict at a read or write holder; `None` at a sealed holder.
    pub(crate) verdict: Option<Verdict>,
    /// At a write holder, for an applied tombstone, tree delete or cleanup:
    /// its arrival, the wall clock's reading, in microseconds since the
    /// epoch, taken for the commit that first held it here (4.4, "Arrival").
    /// Local state, never sent; `None` otherwise.
    pub(crate) arrival: Option<u64>,
}

impl Held {
    pub(crate) fn applied(&self) -> Option<&Applied> {
        self.verdict.as_ref().and_then(|v| v.as_ref().ok())
    }

    pub(crate) fn meta(&self) -> Option<&Meta> {
        self.applied().and_then(Applied::meta)
    }

    /// What the record says of writer IDs.
    pub(crate) fn says(&self) -> Option<Says<'_>> {
        Says::of(self.verdict.as_ref()?)
    }

    /// The record as a version of a kind this release does not know, no
    /// deletion.
    fn newer(&self) -> Option<&Newer> {
        match self.verdict.as_ref()? {
            Err(WriterFault::Kind(newer)) if !newer.deleted => Some(newer),
            _ => None,
        }
    }

    fn counter(&self) -> Option<u64> {
        self.applied().map(|a| a.dot().counter)
    }

    /// The counter of an applied tombstone, tree delete or cleanup: what a
    /// watermark at or above it expires.
    fn expirable(&self) -> Option<u64> {
        self.applied()
            .filter(|a| a.expirable())
            .map(|a| a.dot().counter)
    }

    /// Whether a watermark that passes this record lets a write holder sign
    /// (4.4, "When a write holder signs one", condition (2)): a tombstone, a
    /// tree delete, or a cleanup with a `because`, one with a group whose
    /// `because` is not empty (cases (a) and (b)).
    pub(crate) fn lets_sign(&self) -> bool {
        match self.applied() {
            Some(Applied::Index(m)) => m.deleted,
            Some(Applied::Cleanup(_)) => self.record.groups().iter().any(|g| g.because.is_some()),
            None => false,
        }
    }
}

/// What a record says of writer IDs (4.4, "Writer IDs"): its dot and its
/// vector. An applied record says it, a cleanup, which has no vector, and a
/// record opaque only for its `kind`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Says<'a> {
    dot: &'a Dot,
    vector: Option<&'a Vector>,
}

impl<'a> Says<'a> {
    /// What the record of `verdict` says; `None` for a shared writer fault.
    pub(crate) fn of(verdict: &'a Verdict) -> Option<Self> {
        let (dot, vector) = match verdict {
            Ok(Applied::Index(m)) => (&m.dot, Some(&m.vector)),
            Ok(Applied::Cleanup(c)) => (&c.dot, None),
            Err(WriterFault::Kind(newer)) => (&newer.dot, Some(&newer.vector)),
            Err(_) => return None,
        };
        Some(Self { dot, vector })
    }

    /// Whether the record was written under `writer`.
    pub(crate) fn under(&self, writer: &WriterId) -> bool {
        self.dot.writer == *writer
    }

    /// The greatest counter the record gives `writer`, by its dot or in its
    /// vector; 0 for none.
    pub(crate) fn gives(&self, writer: &WriterId) -> u64 {
        let by_dot = if self.under(writer) {
            self.dot.counter
        } else {
            0
        };
        by_dot.max(self.vector.map_or(0, |v| v.get(writer)))
    }
}

/// A record kept only as a base: not held, not served, not counted in any
/// digest, not pushed (4.4, "Bases").
#[derive(Clone, Debug)]
pub(crate) struct BaseRecord {
    pub(crate) record: Record,
    pub(crate) meta: Meta,
}

/// What a stale-copy note remembers of the record it names (4.5, "Stale
/// copies").
#[derive(Clone, Debug)]
pub(crate) enum Noted {
    /// A record something held replaces: its tag, path and dot, to judge
    /// again what replaces it when it is named.
    Stale {
        tag: PathTag,
        path: String,
        dot: Dot,
        tree: bool,
    },
    /// A tombstone, tree delete or cleanup that the greatest watermark held
    /// had expired: its counter, judged again against the watermark of the
    /// cleanup that names it (4.4, "Cleanup", case (c)).
    Forgotten { counter: u64 },
}

/// One note of a write holder: a record a peer offered, verified, which the
/// write holder will name.
#[derive(Clone, Debug)]
pub(crate) struct Note {
    pub(crate) hash: RecordHash,
    pub(crate) peer: DeviceId,
    pub(crate) noted: Noted,
    /// The note's place in the order of notes, oldest first.
    pub(crate) nr: u64,
}

/// One entry of the undo log: what to restore.
#[derive(Clone, Debug)]
pub(crate) enum Undo {
    /// This record came to be held; undo: unhold it.
    Held(RecordHash),
    /// This record was held; undo: hold it again.
    Unheld(Box<Held>),
    /// This record came to be kept only as a base; undo: forget it.
    BaseOnlyPut(RecordHash),
    /// This record was kept only as a base; undo: keep it again.
    BaseOnlyRemoved(Box<BaseRecord>),
    /// A base slot held this before.
    Base(BaseSlot, Option<RecordHash>),
    /// The metadata was this before.
    Meta(StoredMeta),
    /// The record was one an open dropped; undo: it is one again.
    Failed(RecordHash),
    /// A peer's state was this before.
    Peer(DeviceId, Option<PeerState>),
    /// A note was added, the next note number being this before; undo:
    /// remove it and restore the number.
    NoteAdded(RecordHash, u64),
    /// A note was removed; undo: add it again.
    NoteRemoved(Box<Note>),
}

/// A count only tests read, left out of the state's `Debug`, so that a
/// rollback compares exactly.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct Meter(core::cell::Cell<usize>);

#[cfg(test)]
impl Meter {
    pub(crate) fn add(&self, n: usize) {
        self.0.set(self.0.get() + n);
    }

    pub(crate) fn take(&self) -> usize {
        self.0.replace(0)
    }
}

#[cfg(test)]
impl core::fmt::Debug for Meter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("-")
    }
}

/// The most records at a path tag that are read one by one for each record
/// that arrives there; past it, [`Crowds`] finds what it asks for.
pub(crate) const CROWD: usize = 32;

/// The state of one folder's index.
#[derive(Clone, Debug, Default)]
pub(crate) struct State {
    pub(crate) held: BTreeMap<RecordHash, Held>,
    pub(crate) by_seq: BTreeMap<u64, RecordHash>,
    /// Index records held, by path tag (tree deletes and opaque ones
    /// included).
    pub(crate) at_tag: BTreeMap<PathTag, BTreeSet<RecordHash>>,
    pub(crate) cleanups: BTreeSet<RecordHash>,
    /// `(tag, fingerprint)` named by held index records at that tag: how
    /// many.
    named_at: BTreeMap<(PathTag, RecordHash), u32>,
    /// The versions at each path tag with more than [`CROWD`] records, for
    /// what covers them and what they cover without reading each.
    crowds: Crowds,
    /// Fingerprint → the `(cleanup, group)` that forget it.
    forgets: BTreeMap<RecordHash, BTreeSet<(RecordHash, u32)>>,
    /// `because` → the `(cleanup, group)` it is the `because` of.
    by_because: BTreeMap<RecordHash, BTreeSet<(RecordHash, u32)>>,
    /// Applied index records held, by path.
    pub(crate) paths: BTreeMap<String, BTreeSet<RecordHash>>,
    /// Applied index records held, per device by path with least counters:
    /// what a tree delete covers, without a walk.
    pub(crate) by_path: ByPath,
    /// Applied tree deletes held, by directory: what a record lies beneath.
    pub(crate) tree_dirs: Dirs,
    /// The counters of applied records held, with how many.
    counters: BTreeMap<u64, u32>,
    /// Applied tombstones, tree deletes and cleanups held, by counter, then
    /// record hash: what a watermark expires, from the low end (4.4,
    /// "Finding what expires"). Every entry lies above the greatest
    /// watermark held.
    expirable: BTreeSet<(u64, RecordHash)>,
    /// The watermarks the applied cleanups held carry (0 for one that
    /// carries none), with how many carry each: the greatest is `H` (4.4,
    /// "The greatest watermark").
    watermarks: BTreeMap<u64, u32>,
    /// Chunk hash → held records naming it.
    pub(crate) chunks: BTreeMap<CipherHash, u32>,
    pub(crate) trie: Trie,
    /// Base slots.
    pub(crate) bases: BTreeMap<BaseSlot, RecordHash>,
    /// Base record → the slots it stands in.
    pub(crate) slots_of: BTreeMap<RecordHash, BTreeSet<BaseSlot>>,
    /// The file IDs with a base slot, by path: the slots at or beneath a
    /// directory are a range, never a walk of every slot.
    base_paths: BTreeMap<String, PathTag>,
    /// The places at each path whose base is no deletion, so that what is on
    /// the disk beneath a directory is found past no deletion.
    live_bases: BTreeMap<String, BTreeSet<crate::Place>>,
    /// How many versions of files are held at each path that has any.
    pub(crate) live_files: BTreeMap<PathTag, u32>,
    /// Each file ID with a base slot: its path and how many slots it has.
    base_tags: BTreeMap<PathTag, (String, usize)>,
    /// Records kept only as bases.
    pub(crate) base_only: BTreeMap<RecordHash, BaseRecord>,
    /// Base-only deletions by counter, for expiry.
    base_deletions: BTreeSet<(u64, RecordHash)>,
    /// Base-only versions of files, for a tree delete above them.
    pub(crate) base_files: ByPath,
    /// The open replays: every base is kept only as a base until its record comes,
    /// and `base_files` is filled at the end ([`Self::opened`]).
    pub(crate) opening: bool,
    pub(crate) meta: StoredMeta,
    pub(crate) peers: BTreeMap<DeviceId, PeerState>,
    pub(crate) notes: BTreeMap<RecordHash, Note>,
    pub(crate) note_order: BTreeMap<u64, RecordHash>,
    /// The held versions of a kind this release does not know, no deletion,
    /// by path.
    newer: BTreeMap<String, BTreeSet<RecordHash>>,
    /// The records that an open dropped and that no good copy has been held
    /// of since (4.4, "Writer IDs" 1).
    pub(crate) failed: BTreeSet<RecordHash>,
    /// The paths and base slots the ranges at or beneath a directory read,
    /// for the test of what holding a tree delete costs.
    #[cfg(test)]
    pub(crate) beneath_read: Meter,
    /// The records read one by one at a path tag, for the test of what one
    /// more record costs there.
    #[cfg(test)]
    pub(crate) tag_read: Meter,
    pub(crate) notes_at: BTreeMap<PathTag, BTreeSet<RecordHash>>,
    pub(crate) next_note: u64,
}

/// The entries of `map` at `dir` itself and beneath it, in path order: the
/// runs `[dir]` and `[dir/, dir0)`, `0` being the byte after `/`, as the
/// index by path brackets them (`at_or_beneath` of the protocol crate is
/// the same set, one path at a time). The root, `""`, is every entry: no
/// record lies at `""`, and none beneath it by that rule.
fn at_or_beneath<'a, V>(
    map: &'a BTreeMap<String, V>,
    dir: &str,
) -> impl Iterator<Item = (&'a String, &'a V)> + use<'a, V> {
    let every = dir.is_empty().then(|| map.iter());
    let runs = (!dir.is_empty()).then(|| {
        let first = format!("{dir}/");
        let past = format!("{dir}0");
        map.get_key_value(dir)
            .into_iter()
            .chain(map.range::<str, _>((
                core::ops::Bound::Included(first.as_str()),
                core::ops::Bound::Excluded(past.as_str()),
            )))
    });
    every
        .into_iter()
        .flatten()
        .chain(runs.into_iter().flatten())
}

/// Whether `m` is a version of a file.
#[must_use]
pub fn is_file(m: &Meta) -> bool {
    !m.deleted && m.kind == Kind::File
}

fn log(undo: Option<&mut Vec<Undo>>, entry: Undo) {
    if let Some(u) = undo {
        u.push(entry);
    }
}

/// Takes one off the count at `key` and drops the entry at zero.
fn dec_count<K: Ord>(map: &mut BTreeMap<K, u32>, key: &K) {
    if let Some(n) = map.get_mut(key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(key);
        }
    }
}

/// Removes `value` from the set at `key` and drops the set when it empties.
fn remove_from_set<K: Ord, V: Ord>(map: &mut BTreeMap<K, BTreeSet<V>>, key: &K, value: &V) {
    if let Some(set) = map.get_mut(key) {
        set.remove(value);
        if set.is_empty() {
            map.remove(key);
        }
    }
}

impl State {
    // Queries.

    pub(crate) fn is_held(&self, hash: &RecordHash) -> bool {
        self.held.contains_key(hash)
    }

    /// The greatest counter of an applied record held or kept as a base.
    pub(crate) fn greatest_counter(&self) -> u64 {
        let bases = self
            .base_only
            .values()
            .map(|b| b.meta.dot.counter)
            .max()
            .unwrap_or(0);
        let held = self.counters.keys().next_back().copied().unwrap_or(0);
        held.max(bases)
    }

    /// The greatest watermark held, `H`: the greatest `forget_before` of the
    /// applied cleanups held, 0 when none (4.4, "The greatest watermark").
    pub(crate) fn watermark(&self) -> u64 {
        self.watermarks.keys().next_back().copied().unwrap_or(0)
    }

    /// The applied tombstones, tree deletes and cleanups held at or below
    /// `h`, and the deletions kept only as bases at or below it: what a
    /// greatest watermark of `h` expires (4.4, "Expiry by the watermark").
    pub(crate) fn expired(&self, h: u64) -> Vec<RecordHash> {
        let past = (h.saturating_add(1), RecordHash([0; 32]));
        self.expirable
            .range(..past)
            .chain(self.base_deletions.range(..past))
            .map(|(_, r)| *r)
            .collect()
    }

    /// A write holder's candidate at wall-clock reading `now` (4.4, "When a
    /// write holder signs one"): walking the applied tombstones, tree deletes
    /// and cleanups held up from the lowest counter, every one above `H`,
    /// it stops at the first that is young, arrived less than `horizon`
    /// before `now` or later than `now`, or at the end; the candidate is the
    /// greatest counter, below the stopping record's, of the old records it
    /// passed, and whether those it passes up to the candidate hold a
    /// tombstone, tree delete or cleanup with a `because`. `None` when no
    /// old record lies below the first young one. A record with no arrival
    /// counts as young, a write holder's held records all having one.
    pub(crate) fn candidate(&self, now: u64, horizon: u64) -> Option<(u64, bool)> {
        // The greatest counter of the old records passed below the counter
        // being walked, and whether they let it sign; then the same for
        // those at that counter, which a young one there leaves unpassed.
        let (mut below, mut lets_below) = (None, false);
        let (mut at, mut lets_at) = (None, false);
        for (c, h) in &self.expirable {
            if at.is_some_and(|a| a < *c) {
                below = at;
                lets_below |= lets_at;
                lets_at = false;
            }
            let held = self.held.get(h);
            let old = held
                .and_then(|r| r.arrival)
                .is_some_and(|a| a <= now && now - a >= horizon);
            if !old {
                return below.map(|b| (b, lets_below));
            }
            at = Some(*c);
            lets_at |= held.is_some_and(Held::lets_sign);
        }
        at.map(|a| (a, lets_below || lets_at))
    }

    /// Whether a held record at `tag` names `hash`.
    pub(crate) fn named_at(&self, tag: &PathTag, hash: &RecordHash) -> bool {
        self.named_at.contains_key(&(*tag, *hash))
    }

    /// Whether a cleanup group applies: its `because` is empty or names a
    /// record held (4.4, "Cleanup"). No device remembers that a group once
    /// applied.
    pub(crate) fn group_applies(&self, cleanup: &RecordHash, group: u32) -> bool {
        self.held
            .get(cleanup)
            .and_then(|c| c.record.groups().get(usize::try_from(group).ok()?))
            .is_some_and(|g| g.because.as_ref().is_none_or(|b| self.is_held(b)))
    }

    /// Whether a held cleanup names `hash` in a group that applies.
    pub(crate) fn forgotten_by_group(&self, hash: &RecordHash) -> bool {
        self.forgets
            .get(hash)
            .is_some_and(|gs| gs.iter().any(|(c, g)| self.group_applies(c, *g)))
    }

    /// Whether a held cleanup names `hash` in any group, applying or not.
    pub(crate) fn named_by_any_group(&self, hash: &RecordHash) -> bool {
        self.forgets.get(hash).is_some_and(|gs| !gs.is_empty())
    }

    /// Whether a held record names `record` (at its tag) or a held cleanup
    /// names it in a group that applies: obsolete by a name, on every tier.
    pub(crate) fn named(&self, record: &Record) -> bool {
        let hash = record.hash();
        record.path_tag().is_some_and(|t| self.named_at(&t, &hash))
            || self.forgotten_by_group(&hash)
    }

    /// A held tree delete at or above `path` whose vector covers `dot`
    /// (4.4, "Tree deletes"), other than `except`: the deepest, found
    /// in one pass down the trie of tree deletes along the path, `O(L)` work
    /// for a path of `L` bytes and one search for each of its directories
    /// with a tree delete (4.4 step 3).
    pub(crate) fn covering_tree_delete(
        &self,
        path: &str,
        dot: &Dot,
        except: Option<&RecordHash>,
    ) -> Option<RecordHash> {
        self.tree_dirs.covering(path, dot, except)
    }

    /// The held applied records at or beneath `dir` that `vector` covers: per
    /// entry `(d, c)`, the records under writer ID `d` there with counters at most `c`,
    /// found through the index by path, never by a walk (4.4, "Judging a
    /// tree delete without a walk").
    pub(crate) fn covered_beneath(&self, dir: &str, vector: &Vector) -> Vec<RecordHash> {
        let mut out = Vec::new();
        for e in vector.entries() {
            self.by_path.at_most(&e.writer, dir, e.counter, &mut out);
        }
        out
    }

    /// Whether `vector` covers some held applied record at or beneath `dir`:
    /// at most two queries per entry.
    pub(crate) fn covers_beneath(&self, dir: &str, vector: &Vector) -> bool {
        vector
            .entries()
            .iter()
            .any(|e| self.by_path.any_at_most(&e.writer, dir, e.counter))
    }

    /// A held applied record at `tag`, not a tree delete, whose vector covers
    /// `dot`.
    pub(crate) fn covering_at_tag(&self, tag: &PathTag, dot: &Dot) -> Option<RecordHash> {
        if self.is_crowded(tag) {
            return self.crowds.covering(tag, dot);
        }
        self.versions_at(tag)
            .find(|(_, m)| m.vector.covers(dot))
            .map(|(h, _)| h)
    }

    /// The held applied records at `tag`, no tree delete, that `vector`
    /// covers.
    fn covered_at_tag(&self, tag: &PathTag, vector: &Vector) -> Vec<RecordHash> {
        if self.is_crowded(tag) {
            return self.crowds.covered(*tag, vector).collect();
        }
        self.versions_at(tag)
            .filter(|(_, m)| vector.covers(&m.dot))
            .map(|(h, _)| h)
            .collect()
    }

    /// The applied records held at `tag`, no tree delete, each read.
    fn versions_at(&self, tag: &PathTag) -> impl Iterator<Item = (RecordHash, &Meta)> {
        let at = self.at_tag.get(tag).into_iter().flatten();
        at.filter_map(|h| {
            #[cfg(test)]
            self.tag_read.add(1);
            let m = self.held.get(h)?.meta()?;
            (!m.tree).then_some((*h, m))
        })
    }

    /// Whether [`Crowds`] keeps the versions at `tag`.
    fn is_crowded(&self, tag: &PathTag) -> bool {
        self.at_tag.get(tag).is_some_and(|at| at.len() > CROWD)
    }

    /// What the groups whose `because` is `hash` name, held or not.
    pub(crate) fn groups_because(&self, hash: &RecordHash) -> Vec<RecordHash> {
        self.by_because
            .get(hash)
            .into_iter()
            .flatten()
            .filter_map(|(c, g)| {
                self.held
                    .get(c)?
                    .record
                    .groups()
                    .get(usize::try_from(*g).ok()?)
                    .map(|grp| grp.forget.clone())
            })
            .flatten()
            .collect()
    }

    /// What held replaces an applied index record by coverage (4.4, "Latest
    /// only"): a record at its tag (for a version or tombstone) or a tree
    /// delete at or above its path. A tree delete is covered only by a later
    /// tree delete.
    pub(crate) fn covered(
        &self,
        tag: &PathTag,
        meta: &Meta,
        except: Option<&RecordHash>,
    ) -> Option<RecordHash> {
        if !meta.tree
            && let Some(h) = self.covering_at_tag(tag, &meta.dot)
        {
            return Some(h);
        }
        self.covering_tree_delete(&meta.path, &meta.dot, except)
    }

    /// The held records `record` replaces (4.4 step 6): those at its tag it
    /// names; for a cleanup, those its applying groups name; at a read or
    /// write holder, for an applied record, those at its tag it covers, and,
    /// for a tree delete, those at or beneath it it covers.
    pub(crate) fn replaced_by(
        &self,
        record: &Record,
        applied: Option<&Applied>,
    ) -> BTreeSet<RecordHash> {
        let mut out = BTreeSet::new();
        if let Some(tag) = record.path_tag()
            && let Some(at) = self.at_tag.get(&tag)
        {
            out.extend(record.replaces().iter().filter(|h| at.contains(h)));
        }
        for g in record.groups() {
            if g.because.as_ref().is_none_or(|b| self.is_held(b)) {
                out.extend(g.forget.iter().filter(|h| self.is_held(h)));
            }
        }
        if let (Some(tag), Some(meta)) = (record.path_tag(), applied.and_then(Applied::meta)) {
            if meta.tree {
                out.extend(self.covered_beneath(&meta.path, &meta.vector));
            } else {
                out.extend(self.covered_at_tag(&tag, &meta.vector));
            }
        }
        out.remove(&record.hash());
        out
    }

    /// Whether `record` replaces anything held (4.4 step 3, "and that replaces
    /// nothing held"), the cheap way: its names at its tag, its applying
    /// groups, and, for an applied record, what it covers at its tag, or, for
    /// a tree delete, beneath it through the index by path.
    pub(crate) fn replaces_any(&self, record: &Record, applied: Option<&Applied>) -> bool {
        let hash = record.hash();
        if let Some(tag) = record.path_tag()
            && let Some(at) = self.at_tag.get(&tag)
            && record
                .replaces()
                .iter()
                .any(|h| *h != hash && at.contains(h))
        {
            return true;
        }
        if record.groups().iter().any(|g| {
            g.because.as_ref().is_none_or(|b| self.is_held(b))
                && g.forget.iter().any(|h| *h != hash && self.is_held(h))
        }) {
            return true;
        }
        match (record.path_tag(), applied.and_then(Applied::meta)) {
            (Some(_), Some(meta)) if meta.tree => self.covers_beneath(&meta.path, &meta.vector),
            // Stopping at the first: a forged record's signature is checked
            // only after this.
            (Some(tag), Some(meta)) if self.is_crowded(&tag) => {
                let mut covered = self.crowds.covered(tag, &meta.vector);
                covered.any(|h| h != hash)
            }
            (Some(tag), Some(meta)) => self
                .versions_at(&tag)
                .any(|(h, m)| h != hash && meta.vector.covers(&m.dot)),
            _ => false,
        }
    }

    /// What held replaces `record` (named, forgotten by an applying group,
    /// or, at a read or write holder, covered): the record that does, or the
    /// record itself for a name with no single replacer.
    pub(crate) fn replacer(&self, record: &Record, applied: Option<&Applied>) -> Option<Replacer> {
        if self.named(record) {
            return Some(Replacer::Name);
        }
        let (tag, meta) = (record.path_tag()?, applied?.meta()?);
        if !meta.tree
            && let Some(h) = self.covering_at_tag(&tag, &meta.dot)
        {
            return Some(Replacer::Covered(h));
        }
        self.covering_tree_delete(&meta.path, &meta.dot, Some(&record.hash()))
            .map(Replacer::Beneath)
    }

    /// Whether the tree delete `tree` covers a file kept only as a base.
    pub(crate) fn covers_base_files(&self, tree: &Meta) -> bool {
        let mut entries = tree.vector.entries().iter();
        entries.any(|e| {
            self.base_files
                .any_at_most(&e.writer, &tree.path, e.counter)
        })
    }

    /// The paths of the files kept only as bases that a tree delete covers.
    pub(crate) fn deleted_base_files(&self) -> BTreeSet<String> {
        let files = self.base_only.values().map(|b| &b.meta);
        let covered = files
            .filter(|m| is_file(m) && self.covering_tree_delete(&m.path, &m.dot, None).is_some());
        covered.map(|m| m.path.clone()).collect()
    }

    /// The open is over: the files kept only as bases are looked up from now on.
    pub(crate) fn opened(&mut self) {
        self.opening = false;
        for (hash, base) in &self.base_only {
            let m = &base.meta;
            if is_file(m) {
                let (writer, path) = (m.dot.writer, m.path.as_bytes());
                self.base_files.insert(writer, path, *hash, m.dot.counter);
            }
        }
    }

    /// The metadata of an applied record held or kept as a base.
    pub(crate) fn base_meta(&self, hash: &RecordHash) -> Option<&Meta> {
        self.held
            .get(hash)
            .and_then(Held::meta)
            .or_else(|| self.base_only.get(hash).map(|b| &b.meta))
    }

    /// The record held or kept as a base.
    pub(crate) fn base_record(&self, hash: &RecordHash) -> Option<&Record> {
        self.held
            .get(hash)
            .map(|h| &h.record)
            .or_else(|| self.base_only.get(hash).map(|b| &b.record))
    }

    /// The base slots at `tag`, with their records.
    pub(crate) fn bases_at(&self, tag: &PathTag) -> Vec<(BaseSlot, RecordHash)> {
        use crate::store::Place;
        let lo = (*tag, Place::Path);
        self.bases
            .range(lo..)
            .take_while(|((t, _), _)| t == tag)
            .map(|(s, h)| (s.clone(), *h))
            .collect()
    }

    // Primitives.

    /// Holds `held`, keeping every derived structure in step.
    pub(crate) fn hold(&mut self, held: Held, undo: Option<&mut Vec<Undo>>) {
        let hash = held.record.hash();
        if self.held.contains_key(&hash) {
            return;
        }
        let mut undo = undo;
        self.remove_base_only(&hash, undo.as_deref_mut());
        self.raw_hold(held);
        if self.failed.remove(&hash) {
            log(undo.as_deref_mut(), Undo::Failed(hash));
        }
        log(undo, Undo::Held(hash));
    }

    fn raw_hold(&mut self, held: Held) {
        let hash = held.record.hash();
        self.by_seq.insert(held.seq, hash);
        self.trie.insert(held.record.key());
        for c in held.record.chunks() {
            *self.chunks.entry(c.cipher_hash).or_insert(0) += 1;
        }
        if let Some(tag) = held.record.path_tag() {
            self.at_tag.entry(tag).or_default().insert(hash);
            if held.meta().is_some_and(is_file) {
                *self.live_files.entry(tag).or_insert(0) += 1;
            }
            for name in held.record.replaces() {
                *self.named_at.entry((tag, *name)).or_insert(0) += 1;
            }
        } else {
            self.cleanups.insert(hash);
        }
        for (i, g) in held.record.groups().iter().enumerate() {
            let gi = u32::try_from(i).unwrap_or(u32::MAX);
            for name in &g.forget {
                self.forgets.entry(*name).or_default().insert((hash, gi));
            }
            if let Some(b) = g.because {
                self.by_because.entry(b).or_default().insert((hash, gi));
            }
        }
        if let Some(c) = held.counter() {
            *self.counters.entry(c).or_insert(0) += 1;
            if held.expirable().is_some() {
                self.expirable.insert((c, hash));
            }
            if let Some(m) = held.meta() {
                self.paths.entry(m.path.clone()).or_default().insert(hash);
                self.by_path
                    .insert(m.dot.writer, m.path.as_bytes(), hash, m.dot.counter);
                if m.tree {
                    self.tree_dirs.insert(&m.path, hash, &m.vector);
                }
            } else {
                let w = held.applied().map_or(0, Applied::forget_before);
                *self.watermarks.entry(w).or_insert(0) += 1;
            }
        }
        if let Some(newer) = held.newer() {
            self.newer
                .entry(newer.path.clone())
                .or_default()
                .insert(hash);
        }
        let tag = held.record.path_tag();
        self.held.insert(hash, held);
        if let Some(tag) = tag {
            self.crowd_grew(&tag, &hash);
        }
    }

    /// `hash` came to be held at `tag`: the crowd there takes it in, or, when
    /// it makes one, every record there.
    fn crowd_grew(&mut self, tag: &PathTag, hash: &RecordHash) {
        for (h, m) in Self::crowd_change(&self.at_tag, &self.held, tag, hash) {
            #[cfg(test)]
            self.tag_read.add(1);
            self.crowds.insert(tag, &h, m);
        }
    }

    /// `hash` is held at `tag` and about to be dropped: the crowd there
    /// lets it go, or, when it is one no more, every record there.
    fn crowd_shrinks(&mut self, tag: &PathTag, hash: &RecordHash) {
        for (h, m) in Self::crowd_change(&self.at_tag, &self.held, tag, hash) {
            #[cfg(test)]
            self.tag_read.add(1);
            self.crowds.remove(tag, &h, m);
        }
    }

    /// The versions that join or leave the crowd at `tag` with `hash`, one of
    /// the records there: all, at the size that makes a crowd, and otherwise it
    /// alone, without a look at the others.
    fn crowd_change<'a>(
        at_tag: &'a BTreeMap<PathTag, BTreeSet<RecordHash>>,
        held: &'a BTreeMap<RecordHash, Held>,
        tag: &PathTag,
        hash: &'a RecordHash,
    ) -> impl Iterator<Item = (RecordHash, &'a Meta)> {
        let at = at_tag.get(tag);
        let all = at.filter(|at| at.len() == CROWD + 1);
        let one = at.filter(|at| at.len() > CROWD + 1).map(|_| hash);
        all.into_iter()
            .flatten()
            .chain(one)
            .filter_map(|h| Some((*h, held.get(h)?.meta()?)))
            .filter(|(_, m)| !m.tree)
    }

    /// Stops holding `hash`. A record that is a base stays, kept only as a
    /// base, while it is applied.
    pub(crate) fn unhold(
        &mut self,
        hash: &RecordHash,
        undo: Option<&mut Vec<Undo>>,
    ) -> Option<RecordHash> {
        let held = self.raw_unhold(hash)?;
        let mut undo = undo;
        let keep = self.slots_of.get(hash).is_some_and(|s| !s.is_empty());
        let base = keep
            .then(|| held.meta().cloned())
            .flatten()
            .map(|meta| BaseRecord {
                record: held.record.clone(),
                meta,
            });
        log(undo.as_deref_mut(), Undo::Unheld(Box::new(held)));
        if let Some(b) = base {
            self.put_base_only(b, undo);
        }
        Some(*hash)
    }

    fn raw_unhold(&mut self, hash: &RecordHash) -> Option<Held> {
        if let Some(tag) = self.held.get(hash)?.record.path_tag() {
            self.crowd_shrinks(&tag, hash);
        }
        let held = self.held.remove(hash)?;
        // Only its own entry: a number another record holds stays with that record.
        if self.by_seq.get(&held.seq) == Some(hash) {
            self.by_seq.remove(&held.seq);
        }
        self.trie.remove(held.record.key());
        for c in held.record.chunks() {
            dec_count(&mut self.chunks, &c.cipher_hash);
        }
        if let Some(tag) = held.record.path_tag() {
            remove_from_set(&mut self.at_tag, &tag, hash);
            if held.meta().is_some_and(is_file) {
                dec_count(&mut self.live_files, &tag);
            }
            for name in held.record.replaces() {
                dec_count(&mut self.named_at, &(tag, *name));
            }
        } else {
            self.cleanups.remove(hash);
        }
        for (i, g) in held.record.groups().iter().enumerate() {
            let gi = u32::try_from(i).unwrap_or(u32::MAX);
            for name in &g.forget {
                remove_from_set(&mut self.forgets, name, &(*hash, gi));
            }
            if let Some(b) = g.because {
                remove_from_set(&mut self.by_because, &b, &(*hash, gi));
            }
        }
        if let Some(c) = held.counter() {
            dec_count(&mut self.counters, &c);
            self.expirable.remove(&(c, *hash));
            if let Some(m) = held.meta() {
                self.by_path.remove(&m.dot.writer, m.path.as_bytes(), hash);
                if m.tree {
                    self.tree_dirs.remove(&m.path, hash, &m.vector);
                }
                remove_from_set(&mut self.paths, &m.path, hash);
            } else {
                let w = held.applied().map_or(0, Applied::forget_before);
                dec_count(&mut self.watermarks, &w);
            }
        }
        if let Some(newer) = held.newer() {
            remove_from_set(&mut self.newer, &newer.path, hash);
        }
        Some(held)
    }

    fn put_base_only(&mut self, base: BaseRecord, undo: Option<&mut Vec<Undo>>) {
        let hash = base.record.hash();
        if base.meta.deleted {
            self.base_deletions.insert((base.meta.dot.counter, hash));
        }
        if is_file(&base.meta) && !self.opening {
            let (dot, path) = (base.meta.dot, base.meta.path.as_bytes());
            self.base_files.insert(dot.writer, path, hash, dot.counter);
        }
        self.base_only.insert(hash, base);
        log(undo, Undo::BaseOnlyPut(hash));
    }

    fn remove_base_only(&mut self, hash: &RecordHash, undo: Option<&mut Vec<Undo>>) {
        if let Some(b) = self.base_only.remove(hash) {
            if b.meta.deleted {
                self.base_deletions.remove(&(b.meta.dot.counter, *hash));
            }
            let (writer, path) = (&b.meta.dot.writer, b.meta.path.as_bytes());
            self.base_files.remove(writer, path, hash);
            log(undo, Undo::BaseOnlyRemoved(Box::new(b)));
        }
    }

    /// Sets a base slot (or clears it, `None`). A record that stops being a
    /// base anywhere and is not held is forgotten; a record that becomes a
    /// base while it is kept nowhere is kept only as a base (`base`, which
    /// the caller gives when the record is not held).
    pub(crate) fn set_base(
        &mut self,
        slot: BaseSlot,
        hash: Option<RecordHash>,
        base: Option<BaseRecord>,
        undo: Option<&mut Vec<Undo>>,
    ) {
        let mut undo = undo;
        let old = match hash {
            Some(h) => self.bases.insert(slot.clone(), h),
            None => self.bases.remove(&slot),
        };
        if old == hash {
            return;
        }
        log(undo.as_deref_mut(), Undo::Base(slot.clone(), old));
        if hash.is_none() {
            self.base_lives(&slot, None);
            self.base_slot_removed(&slot.0);
        }
        if let Some(o) = old
            && let Some(set) = self.slots_of.get_mut(&o)
        {
            set.remove(&slot);
            if set.is_empty() {
                self.slots_of.remove(&o);
                self.remove_base_only(&o, undo.as_deref_mut());
            }
        }
        if let Some(h) = hash {
            let tag = slot.0;
            if !self.held.contains_key(&h)
                && !self.base_only.contains_key(&h)
                && let Some(b) = base
            {
                self.put_base_only(b, undo);
            }
            if old.is_none() {
                self.base_slot_added(tag, &h);
            }
            self.base_lives(&slot, Some(&h));
            self.slots_of.entry(h).or_default().insert(slot);
        }
    }

    /// Notes whether the base slot `slot`, now of `hash`, is no deletion's.
    fn base_lives(&mut self, slot: &BaseSlot, hash: Option<&RecordHash>) {
        let meta = hash.and_then(|h| self.base_meta(h));
        let live = meta.is_some_and(|m| !m.deleted);
        let Some((path, _)) = self.base_tags.get(&slot.0) else {
            return;
        };
        if live {
            let places = self.live_bases.entry(path.clone()).or_default();
            places.insert(slot.1.clone());
        } else {
            remove_from_set(&mut self.live_bases, path, &slot.1);
        }
    }

    /// The base slots at `dir` and beneath it whose base is no deletion.
    pub(crate) fn live_bases_at_or_beneath<'a>(
        &'a self,
        dir: &str,
    ) -> impl Iterator<Item = (&'a str, &'a crate::Place)> + use<'a> {
        let paths = at_or_beneath(&self.live_bases, dir);
        paths.flat_map(|(path, places)| places.iter().map(move |p| (path.as_str(), p)))
    }

    /// The applied records held at `dir` and beneath it that are versions, no
    /// deletion, path by path.
    pub(crate) fn versions_at_or_beneath<'a>(
        &'a self,
        dir: &str,
    ) -> impl Iterator<Item = (&'a str, Vec<&'a RecordHash>)> + use<'a> {
        at_or_beneath(&self.paths, dir).map(|(path, hashes)| {
            let live = |h: &&RecordHash| {
                let meta = self.held.get(*h).and_then(Held::meta);
                meta.is_some_and(|m| !m.deleted)
            };
            (path.as_str(), hashes.iter().filter(live).collect())
        })
    }

    /// The greatest counter that a version at `tag`, no deletion, gives
    /// `writer`, one of a kind this release does not know included; 0 for
    /// none.
    pub(crate) fn given_at(&self, tag: &PathTag, writer: &WriterId) -> u64 {
        let at = self.at_tag.get(tag).into_iter().flatten();
        at.filter_map(|h| self.held.get(h))
            .filter(|held| held.newer().is_some() || held.meta().is_some_and(|m| !m.deleted))
            .filter_map(Held::says)
            .map(|says| says.gives(writer))
            .max()
            .unwrap_or(0)
    }

    /// The greatest counter that a version at `dir` or beneath it gives
    /// `writer`, as [`Self::given_at`] counts.
    pub(crate) fn given_at_or_beneath(&self, dir: &str, writer: &WriterId) -> u64 {
        let newer = at_or_beneath(&self.newer, dir).flat_map(|(_, hashes)| hashes);
        self.versions_at_or_beneath(dir)
            .flat_map(|(_, hashes)| hashes)
            .chain(newer)
            .filter_map(|h| self.held.get(h)?.says())
            .map(|says| says.gives(writer))
            .max()
            .unwrap_or(0)
    }

    /// The greatest counter of a record under `writer` held or kept as a base;
    /// 0 for none.
    pub(crate) fn greatest_under(&self, writer: &WriterId) -> u64 {
        let held = self.held.values().filter_map(Held::says);
        let bases = self.base_only.values().map(|b| Says {
            dot: &b.meta.dot,
            vector: None,
        });
        held.chain(bases)
            .filter(|says| says.under(writer))
            .map(|says| says.dot.counter)
            .max()
            .unwrap_or(0)
    }

    /// Counts a new base slot at `tag`, whose record is `hash`: the first
    /// slot of a file ID enters the paths with a base slot, at the path of
    /// its record (a base slot's record lies at its file ID).
    fn base_slot_added(&mut self, tag: PathTag, hash: &RecordHash) {
        if let Some(entry) = self.base_tags.get_mut(&tag) {
            entry.1 += 1;
            return;
        }
        if let Some(path) = self.base_meta(hash).map(|m| m.path.clone()) {
            self.base_paths.insert(path.clone(), tag);
            self.base_tags.insert(tag, (path, 1));
        }
    }

    /// Counts a base slot gone from `tag`: the last one takes the file ID
    /// out of the paths with a base slot.
    fn base_slot_removed(&mut self, tag: &PathTag) {
        let last = self.base_tags.get_mut(tag).is_some_and(|entry| {
            entry.1 = entry.1.saturating_sub(1);
            entry.1 == 0
        });
        if last && let Some((path, _)) = self.base_tags.remove(tag) {
            self.base_paths.remove(&path);
        }
    }

    /// The base slots at or beneath `dir`, in path order, each with its
    /// path and its record: the file IDs with a base slot there, two ranges
    /// by path (`dir` itself, then `dir/` up to `dir0`; the root, `""`, is
    /// every one), and each one's slots, a range by file ID. What it reads
    /// is what lies beneath `dir`, whatever else is held.
    pub(crate) fn base_slots_at_or_beneath<'a>(
        &'a self,
        dir: &str,
    ) -> impl Iterator<Item = (&'a str, &'a BaseSlot, &'a RecordHash)> + use<'a> {
        at_or_beneath(&self.base_paths, dir).flat_map(move |(path, tag)| {
            self.read_beneath();
            self.bases
                .range((*tag, crate::Place::Path)..)
                .take_while(move |((t, _), _)| t == tag)
                .inspect(|_| self.read_beneath())
                .map(move |(slot, hash)| (path.as_str(), slot, hash))
        })
    }

    /// Counts one entry a range at or beneath a directory read, in the
    /// tests.
    #[cfg(test)]
    fn read_beneath(&self) {
        self.beneath_read.add(1);
    }

    /// Counts nothing outside the tests.
    #[cfg(not(test))]
    #[allow(clippy::unused_self, reason = "the tests' twin reads self")]
    const fn read_beneath(&self) {}

    pub(crate) fn set_meta(&mut self, meta: StoredMeta, undo: Option<&mut Vec<Undo>>) {
        if meta != self.meta {
            log(undo, Undo::Meta(self.meta));
            self.meta = meta;
        }
    }

    pub(crate) fn set_peer(
        &mut self,
        peer: DeviceId,
        state: Option<PeerState>,
        undo: Option<&mut Vec<Undo>>,
    ) {
        let old = match state {
            Some(s) => self.peers.insert(peer, s),
            None => self.peers.remove(&peer),
        };
        if old != state {
            log(undo, Undo::Peer(peer, old));
        }
    }

    pub(crate) fn add_note(&mut self, note: Note, undo: Option<&mut Vec<Undo>>) {
        let hash = note.hash;
        if self.notes.contains_key(&hash) {
            return;
        }
        if let Noted::Stale { tag, .. } = &note.noted {
            self.notes_at.entry(*tag).or_default().insert(hash);
        }
        self.note_order.insert(note.nr, hash);
        let before = self.next_note;
        self.next_note = self.next_note.max(note.nr.saturating_add(1));
        self.notes.insert(hash, note);
        log(undo, Undo::NoteAdded(hash, before));
    }

    pub(crate) fn remove_note(&mut self, hash: &RecordHash, undo: Option<&mut Vec<Undo>>) {
        let Some(note) = self.notes.remove(hash) else {
            return;
        };
        self.note_order.remove(&note.nr);
        if let Noted::Stale { tag, .. } = &note.noted {
            remove_from_set(&mut self.notes_at, tag, hash);
        }
        log(undo, Undo::NoteRemoved(Box::new(note)));
    }

    /// Undoes `undo`, newest first, restoring exactly what was before.
    pub(crate) fn rollback(&mut self, undo: Vec<Undo>) {
        for entry in undo.into_iter().rev() {
            match entry {
                Undo::Held(h) => {
                    self.raw_unhold(&h);
                }
                Undo::Unheld(held) => self.raw_hold(*held),
                Undo::BaseOnlyPut(h) => self.remove_base_only(&h, None),
                Undo::BaseOnlyRemoved(b) => self.put_base_only(*b, None),
                Undo::Base(slot, old) => {
                    let now = match old {
                        Some(h) => self.bases.insert(slot.clone(), h),
                        None => self.bases.remove(&slot),
                    };
                    // The undone change added the slot, or took it away:
                    // its record is held or kept as a base again by now,
                    // the later entries being undone first.
                    match (now, old) {
                        (Some(_), None) => {
                            self.base_lives(&slot, None);
                            self.base_slot_removed(&slot.0);
                        }
                        (None, Some(o)) => self.base_slot_added(slot.0, &o),
                        _ => {}
                    }
                    if let Some(o) = &old {
                        self.base_lives(&slot, Some(o));
                    }
                    if let Some(n) = now {
                        remove_from_set(&mut self.slots_of, &n, &slot);
                    }
                    if let Some(o) = old {
                        self.slots_of.entry(o).or_default().insert(slot);
                    }
                }
                Undo::Meta(m) => self.meta = m,
                Undo::Failed(h) => {
                    self.failed.insert(h);
                }
                Undo::Peer(p, s) => {
                    match s {
                        Some(s) => self.peers.insert(p, s),
                        None => self.peers.remove(&p),
                    };
                }
                Undo::NoteAdded(h, next) => {
                    self.remove_note(&h, None);
                    self.next_note = next;
                }
                Undo::NoteRemoved(n) => self.add_note(*n, None),
            }
        }
    }

    /// The change set an undo log stands for, against the state as it now is
    /// (4.7 item 1).
    pub(crate) fn changes(&self, undo: &[Undo]) -> ChangeSet {
        let mut before_held: BTreeMap<RecordHash, Option<u64>> = BTreeMap::new();
        let mut before_base: BTreeMap<RecordHash, bool> = BTreeMap::new();
        let mut before_slots: BTreeMap<BaseSlot, Option<RecordHash>> = BTreeMap::new();
        let mut before_meta = None;
        let mut failed = BTreeSet::new();
        let mut before_peers: BTreeMap<DeviceId, Option<PeerState>> = BTreeMap::new();
        let mut removed_chunks = BTreeSet::new();
        for entry in undo {
            match entry {
                Undo::Held(h) => {
                    before_held.entry(*h).or_insert(None);
                }
                Undo::Unheld(held) => {
                    before_held
                        .entry(held.record.hash())
                        .or_insert(Some(held.seq));
                    removed_chunks.extend(held.record.chunks().iter().map(|c| c.cipher_hash));
                }
                Undo::BaseOnlyPut(h) => {
                    before_base.entry(*h).or_insert(false);
                }
                Undo::BaseOnlyRemoved(b) => {
                    before_base.entry(b.record.hash()).or_insert(true);
                }
                Undo::Base(slot, old) => {
                    before_slots.entry(slot.clone()).or_insert(*old);
                }
                Undo::Meta(m) => {
                    before_meta.get_or_insert(*m);
                }
                Undo::Failed(h) => {
                    failed.insert(*h);
                }
                Undo::Peer(p, s) => {
                    before_peers.entry(*p).or_insert(*s);
                }
                Undo::NoteAdded(..) | Undo::NoteRemoved(_) => {}
            }
        }
        let mut out = ChangeSet::default();
        let mut puts: Vec<(u64, RecordHash)> = Vec::new();
        for (h, before) in &before_held {
            match (before, self.held.get(h)) {
                (Some(s), Some(now)) if *s == now.seq => {}
                (_, Some(now)) => puts.push((now.seq, *h)),
                (Some(_), None) => out.remove.push(*h),
                (None, None) => {}
            }
        }
        puts.sort_unstable();
        out.put = puts
            .iter()
            .filter_map(|(s, h)| Some((self.held.get(h)?.record.signed().clone(), *s)))
            .collect();
        out.arrivals = puts
            .iter()
            .filter_map(|(_, h)| Some((*h, self.held.get(h)?.arrival?)))
            .collect();
        for (h, before) in &before_base {
            match (before, self.base_only.get(h)) {
                (false, Some(b)) => out.base_only_put.push(b.record.signed().clone()),
                (true, None) => out.base_only_remove.push(*h),
                _ => {}
            }
        }
        for (slot, before) in before_slots {
            let now = self.bases.get(&slot).copied();
            if now != before {
                out.bases.push((slot, now));
            }
        }
        if before_meta.is_some_and(|m| m != self.meta) {
            out.meta = Some(self.meta);
        }
        out.failed = failed
            .into_iter()
            .filter(|h| !self.failed.contains(h))
            .map(|h| (h, false))
            .collect();
        for (p, before) in before_peers {
            let now = self.peers.get(&p).copied();
            if now != before {
                out.peers.push((p, now));
            }
        }
        out.freed = removed_chunks
            .into_iter()
            .filter(|c| !self.chunks.contains_key(c))
            .collect();
        out
    }

    /// The record hashes held in the subtree at `prefix`, in key order.
    pub(crate) fn subtree(&self, prefix: &Prefix) -> Vec<RecordHash> {
        self.trie.records(prefix)
    }
}

/// What replaces a record that arrives (4.4 steps 3, 6 and 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Replacer {
    /// A held record names it at its tag, or a held cleanup in a group that
    /// applies.
    Name,
    /// A held record at its tag covers it.
    Covered(RecordHash),
    /// A held tree delete at or above its path covers it.
    Beneath(RecordHash),
}
