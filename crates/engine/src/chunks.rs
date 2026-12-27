// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One folder's chunks (`protocol.md` 4.6, `keys.md` 3.2): which records it
//! wants chunks for, which hashes it stores, lacks or found corrupt for a
//! record, and how a chunk is judged per record that names it.
//!
//! # What a folder wants
//!
//! Which records a folder wants chunks for is the index's to say
//! (`Index::wanted`, 4.7 item 5: at a key holder every held record with
//! chunks, every head of a conflict and the opaque records included; at a
//! sealed holder those the sealed-peer rule keeps): each record with its
//! ordered chunks, each chunk's stored length and, for a key holder, its
//! plaintext hash and the file's size. This module keeps the rest, the same
//! whatever the index design.
//!
//! A hash **lacks** when it is not stored and some wanted record names it for
//! which it is not corrupt; `bytes_needed` sums the stored lengths of the
//! hashes lacking, but for those that only versions passed over name
//! ([`ChunkBook::pass_over`]). Everything here is recomputed from the index when it
//! changes ([`ChunkBook::refresh`]), so it is a function of the wanted
//! records and the chunks stored.
//!
//! # Judging a chunk, per record (TM-13)
//!
//! The connection has checked the ciphertext hash before the engine sees the
//! chunk, so every later failure is a writer fault of the record that names
//! it, judged for that record alone: the stored length the record names,
//! then, for a key holder, `chunk_contents` against the plaintext hash at that
//! position of the record's sealed metadata. A failure marks the pair (hash,
//! record) corrupt, so the hash is not fetched again for that record (else a
//! pass would ask for it forever), and raises an issue naming the record. The
//! blob is stored when at least one record is satisfied. When every position
//! of a file record has verified, the plaintext lengths must sum to the
//! record's size, or that too is a writer fault naming the record. A record
//! that comes to name a hash already stored is judged against the stored blob
//! then.
//!
//! # After a start
//!
//! What was verified is not stored, and reading every blob again takes as long
//! as the folder is large, so a start reads none for what is on the disk
//! already:
//!
//! - A version that a base names was put on the disk only once all of it had
//!   verified, or was written here, so it counts as verified
//!   ([`Verified::InPlace`]).
//! - The stored chunks of a version that waits to be put on the disk are read
//!   and judged first, once all of them are stored.
//! - Every other stored blob is read once after each start, slowly
//!   ([`ChunkBook::check_next`]), so that one changed at rest is found and
//!   fetched again while a peer still has it, though nothing uses it.
//!
//! None of this lets a changed blob through: a blob is checked against its
//! hash whenever it is served, put on the disk or found stored already when a
//! file is written here. One handler, whatever its folders, judges no more than
//! its [`Budget`] allows; the rest waits for a timer.
//!
//! # A stored blob changed at rest (TM-10)
//!
//! A stored blob is this device's own, so before it is judged for any record
//! its ciphertext hash is computed again: a blob that no longer hashes to its
//! name, or is gone, changed in this device's storage. No record is to blame
//! and no pair is marked corrupt: the hash is forgotten as stored, so it
//! lacks and is fetched again, and the engine raises `LocalChunkCorrupt` and
//! deletes the blob and its marker at the next commit ([`Finding::Changed`]).
//! A blob that cannot be read is only forgotten and counted
//! ([`Finding::Unread`]), and read again, hash-checked, on the free tick
//! ([`ChunkBook::reread`]): a device that is the only holder of a chunk can
//! serve it again once its storage reads again, without a restart.
//!
//! # On the disk
//!
//! A version is put on the disk only while every chunk it names is stored and
//! has verified for it, that is no pair of it is corrupt, and its size checked
//! ([`ChunkBook::ready`]): a chunk stored because another record it satisfies
//! names it puts nothing of this one in place, and with one forgotten after it
//! verified (changed at rest, unread, rolled back) the version is not ready
//! until it is stored again.
//!
//! # Bounds
//!
//! The corrupt pairs are kept while a held record names their hash, and the
//! size faults while their record is wanted; both are bounded by what the
//! index holds.

use std::collections::{BTreeMap, BTreeSet};

use licketysync_keys::chunk::{ChunkKeys, PlainHash, chunk_contents, cipher_hash};
use licketysync_keys::{CipherHash, FolderId, RecordHash};

use licketysync_protocol::limits::MAX_STORED_LEN;

use crate::runtime::Storage;
use crate::store::chunk_key;
use licketysync_index::Wanted as WantedRecord;

/// One chunk position of a wanted record.
#[derive(Clone, Copy, Debug)]
struct Position {
    hash: CipherHash,
    stored_len: u32,
    /// The plaintext hash at this position, for a key holder.
    plain: Option<PlainHash>,
    verified: Verified,
}

/// Whether a chunk is good for a position that names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verified {
    /// Not judged yet, or not good.
    No,
    /// The disk had the version when the folder opened (module documentation,
    /// "After a start"), or it was written here; not read since.
    InPlace,
    /// Judged good: the plaintext length (key holder) or the stored length
    /// (sealed holder).
    Len(u64),
}

/// The stored bytes after which one handler judges no further stored blob: some
/// 20 ms of one core.
const CHECK_BYTES: usize = MAX_STORED_LEN;
/// The most stored blobs that one handler judges.
const CHECK_CHUNKS: usize = 256;

/// What one handler may still read of the stored blobs to judge them, all its
/// folders together. The bytes read count, not the lengths that records name,
/// which may be false.
#[derive(Debug)]
pub(crate) struct Budget {
    bytes: usize,
    chunks: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            bytes: CHECK_BYTES,
            chunks: CHECK_CHUNKS,
        }
    }
}

impl Budget {
    /// Nothing may be read.
    pub(crate) const SPENT: Self = Self {
        bytes: 0,
        chunks: 0,
    };

    /// Whether another blob may be read.
    pub(crate) const fn left(&self) -> bool {
        self.bytes > 0 && self.chunks > 0
    }

    const fn take(&mut self, bytes: usize) {
        self.bytes = self.bytes.saturating_sub(bytes);
        self.chunks = self.chunks.saturating_sub(1);
    }
}

/// One wanted record's positions, and its size for the reassembly check.
#[derive(Clone, Debug)]
struct Wanted {
    positions: Vec<Position>,
    /// `Meta.size` of a file record, for a key holder.
    size: Option<u64>,
}

/// What judging found that the Issues list must name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Finding {
    /// The chunk failed for this record (4.6).
    Corrupt(RecordHash),
    /// The record's chunks verified but do not sum to its size.
    SizeMismatch(RecordHash),
    /// The stored blob of this hash is gone or no longer hashes to its name:
    /// changed in this device's storage (TM-10), the fault of no record.
    Changed(CipherHash),
    /// The stored blob of this hash could not be read: forgotten as stored
    /// and fetched again, which overwrites it; counted, nothing deleted, no
    /// issue.
    Unread(CipherHash),
}

/// One folder's chunk state.
#[derive(Debug)]
pub(crate) struct ChunkBook {
    /// Hashes whose blob is stored (committed, or staged by this handler).
    stored: BTreeSet<CipherHash>,
    /// The hashes this handler marked stored, each with whether it waited in
    /// `unread`: what a failed commit undoes ([`Self::undo_staged`]). Empty
    /// between handlers.
    staged: BTreeMap<CipherHash, bool>,
    /// Hashes some held record names: what this device may serve (4.6, "a
    /// device holds a chunk for the folder when it has the stored blob and
    /// holds a record of the folder that names its `cipher_hash`").
    named_by_held: BTreeSet<CipherHash>,
    wanted: BTreeMap<RecordHash, Wanted>,
    /// Hash to the wanted (record, position) pairs naming it.
    naming: BTreeMap<CipherHash, Vec<(RecordHash, usize)>>,
    corrupt: BTreeSet<(CipherHash, RecordHash)>,
    size_faults: BTreeSet<RecordHash>,
    /// Hashes whose stored blob could not be read, forgotten as stored and
    /// read again on the free tick. Bounded by the chunks stored.
    unread: BTreeSet<CipherHash>,
    /// Records some chunk of which was stored or judged since the last
    /// [`ChunkBook::take_ready`], and those counted as in place.
    advanced: BTreeSet<RecordHash>,
    lacking: BTreeSet<CipherHash>,
    bytes_needed: u64,
    /// How many hashes `bytes_needed` sums.
    chunks_needed: u64,
    /// The wanted records that another version is shown instead of, or a deletion:
    /// what they lack is asked for, and held up by nothing (4.4, "A version whose
    /// content is not here").
    passed_over: BTreeSet<RecordHash>,
    /// The records that a base named when the folder opened, or that were
    /// written here since the last refresh, for the next one.
    in_place: BTreeSet<RecordHash>,
    /// Stored hashes to be judged now: what names them waits for it.
    due: BTreeSet<CipherHash>,
    /// Hashes found stored at the start whose blobs were not read since.
    unchecked: BTreeSet<CipherHash>,
    /// Where the check of those begins: elsewhere at each start, so that starts
    /// too short to read all of them do not read the same ones each time.
    check_from: CipherHash,
    /// The index changed since the last refresh.
    pub(crate) dirty: bool,
    /// The refreshes made, for the test that a page of duplicates makes
    /// none.
    #[cfg(test)]
    pub(crate) refreshes: u64,
    /// The times a chunk was opened, for the test of what one costs.
    #[cfg(test)]
    opened: usize,
}

impl ChunkBook {
    /// A book over the chunks a start found stored; everything else is
    /// computed by the first refresh.
    pub(crate) fn new(stored: BTreeSet<CipherHash>) -> Self {
        Self {
            unchecked: stored.clone(),
            stored,
            staged: BTreeMap::new(),
            named_by_held: BTreeSet::new(),
            wanted: BTreeMap::new(),
            naming: BTreeMap::new(),
            corrupt: BTreeSet::new(),
            size_faults: BTreeSet::new(),
            unread: BTreeSet::new(),
            advanced: BTreeSet::new(),
            lacking: BTreeSet::new(),
            bytes_needed: 0,
            chunks_needed: 0,
            passed_over: BTreeSet::new(),
            in_place: BTreeSet::new(),
            due: BTreeSet::new(),
            check_from: CipherHash([0; 32]),
            dirty: true,
            #[cfg(test)]
            refreshes: 0,
            #[cfg(test)]
            opened: 0,
        }
    }

    /// The same, where bases name the records `in_place`, and the check of the
    /// blobs that nothing waits for begins at `check_from`.
    pub(crate) fn with_in_place(
        mut self,
        in_place: BTreeSet<RecordHash>,
        check_from: CipherHash,
    ) -> Self {
        self.in_place = in_place;
        self.check_from = check_from;
        self
    }

    /// `records` are being written here: their chunks were just sealed or
    /// compared, or are those of a version in place, so the refresh that finds
    /// them held counts them as verified. Were they judged first, the disk would
    /// not know for a while that a large file there is one of its versions.
    pub(crate) fn written(&mut self, records: impl IntoIterator<Item = RecordHash>) {
        self.in_place.extend(records);
    }

    /// Whether the blob of `hash` is stored.
    pub(crate) fn is_stored(&self, hash: &CipherHash) -> bool {
        self.stored.contains(hash)
    }

    /// Whether this device holds `hash` for the folder: stored and named by
    /// a held record.
    pub(crate) fn holds(&self, hash: &CipherHash) -> bool {
        self.stored.contains(hash) && self.named_by_held.contains(hash)
    }

    /// The largest stored length a wanted record names for `hash`: an upper
    /// bound on the blob, for pacing.
    pub(crate) fn stored_len(&self, hash: &CipherHash) -> Option<u32> {
        self.naming
            .get(hash)?
            .iter()
            .filter_map(|(r, i)| self.wanted.get(r)?.positions.get(*i))
            .map(|p| p.stored_len)
            .max()
    }

    /// Marks `hash` stored, its blob staged by this handler, until the commit
    /// ([`Self::keep_staged`]) or its failure ([`Self::undo_staged`]).
    pub(crate) fn mark_stored(&mut self, hash: CipherHash) {
        let was_unread = self.unread.remove(&hash);
        if self.stored.insert(hash) {
            self.staged.entry(hash).or_insert(was_unread);
        }
        self.advance(&hash);
        self.dirty = true;
    }

    /// `hash` is stored: the records that name it may be ready.
    fn advance(&mut self, hash: &CipherHash) {
        let naming = self.naming.get(hash).into_iter().flatten();
        self.advanced.extend(naming.map(|(record, _)| *record));
    }

    /// The handler's commit succeeded: what it marked stored is.
    pub(crate) fn keep_staged(&mut self) {
        self.staged.clear();
    }

    /// The handler's commit failed: what it marked stored is not, and waits to
    /// be read again if it did before. Nothing is read from the storage, which
    /// may be failing still.
    pub(crate) fn undo_staged(&mut self) {
        for (hash, was_unread) in core::mem::take(&mut self.staged) {
            self.stored.remove(&hash);
            if was_unread {
                self.unread.insert(hash);
            }
        }
        self.dirty = true;
    }

    /// The records that became [ready](ChunkBook::ready) since the last call.
    pub(crate) fn take_ready(&mut self) -> Vec<RecordHash> {
        let advanced = core::mem::take(&mut self.advanced);
        advanced.into_iter().filter(|r| self.ready(r)).collect()
    }

    /// Whether every chunk `record` names is stored and has verified for
    /// it, and its size checked: its content is whole (the module
    /// documentation, "On the disk"). A record this book does not know yet is
    /// not, nor one with a chunk forgotten since it verified (changed at
    /// rest, unreadable, or rolled back with a failed commit).
    pub(crate) fn ready(&self, record: &RecordHash) -> bool {
        self.wanted.get(record).is_some_and(|w| {
            w.positions
                .iter()
                .all(|p| p.verified != Verified::No && self.stored.contains(&p.hash))
        }) && !self.size_faults.contains(record)
    }

    /// Whether the folder wants `record` and has not all of it.
    pub(crate) fn lacks(&self, record: &RecordHash) -> bool {
        self.wanted.contains_key(record) && !self.ready(record)
    }

    /// The files of `records` were kept only as bases and are none any more: what
    /// they alone lacked is waited for no longer.
    pub(crate) fn kept_no_more(&mut self, records: &[RecordHash]) {
        self.dirty |= records.iter().any(|h| self.lacks(h));
    }

    /// Whether all the content of `record` may be here: every blob is stored, or
    /// waits to be read again, and none is known to be wrong for it. Unlike
    /// [`Self::ready`] it counts what no start has judged yet, so what is dropped
    /// then is kept as well (`crate::losses`); reading it judges it.
    pub(crate) fn may_be_here(&self, record: &RecordHash) -> bool {
        let here = |hash: &CipherHash| {
            (self.stored.contains(hash) || self.unread.contains(hash))
                && !self.corrupt.contains(&(*hash, *record))
        };
        !self.size_faults.contains(record)
            && self
                .wanted
                .get(record)
                .is_some_and(|w| w.positions.iter().all(|p| here(&p.hash)))
    }

    /// Forgets `hash` as stored because its blob could not be read, to read
    /// it again on the free tick ([`Self::reread`]).
    pub(crate) fn mark_unread(&mut self, hash: CipherHash) {
        self.forget(&hash);
        self.unread.insert(hash);
    }

    /// Whether a blob waits to be read again.
    pub(crate) fn has_unread(&self) -> bool {
        !self.unread.is_empty()
    }

    /// Reads again every blob that could not be read: one that reads and
    /// hashes to its name is stored again; one that is gone or no longer
    /// hashes to its name changed at rest (TM-10), to be handled as a blob
    /// found so at a refresh (`Finding::Changed`: it lacks and is fetched
    /// again, its blob and marker deleted); one that still cannot be read
    /// waits for the next tick. The hashes stored again, and those changed.
    pub(crate) fn reread(
        &mut self,
        folder: &FolderId,
        storage: &dyn Storage,
    ) -> (Vec<CipherHash>, Vec<CipherHash>) {
        let (mut again, mut changed) = (Vec::new(), Vec::new());
        for hash in core::mem::take(&mut self.unread) {
            match storage.get(&chunk_key(folder, &hash)) {
                Ok(Some(blob)) if cipher_hash(&blob) == hash => again.push(hash),
                Ok(_) => changed.push(hash),
                Err(_) => {
                    self.unread.insert(hash);
                }
            }
        }
        // Committed already, so no failed commit undoes them.
        self.stored.extend(&again);
        // Not judged when they could not be read.
        self.unchecked.extend(&again);
        for hash in &again {
            self.advance(hash);
        }
        self.dirty |= !again.is_empty();
        (again, changed)
    }

    /// Forgets `hash` as stored: its blob is gone or changed (TM-10), or
    /// this device freed it, so it is fetched again if wanted; and it is no
    /// longer one to read again (a blob this device deleted is no blob
    /// changed at rest).
    pub(crate) fn forget(&mut self, hash: &CipherHash) {
        self.stored.remove(hash);
        self.unread.remove(hash);
        self.unchecked.remove(hash);
        self.due.remove(hash);
        self.dirty = true;
    }

    /// The hashes lacking, ascending.
    pub(crate) fn lacking(&self) -> &BTreeSet<CipherHash> {
        &self.lacking
    }

    /// The stored lengths of the hashes lacking, summed.
    pub(crate) const fn bytes_needed(&self) -> u64 {
        self.bytes_needed
    }

    /// How many chunks the folder waits for: the hashes lacking, but for those
    /// that `bytes_needed` leaves out.
    pub(crate) const fn chunks_needed(&self) -> u64 {
        self.chunks_needed
    }

    /// The stored hashes, ascending.
    pub(crate) fn stored(&self) -> &BTreeSet<CipherHash> {
        &self.stored
    }

    /// The smallest hash lacking above `after` (from the smallest for `None`)
    /// that `free` accepts (not in flight on any connection): the next
    /// request of a pass (4.6, "Passes").
    pub(crate) fn next_lacking(
        &self,
        after: Option<CipherHash>,
        free: impl Fn(&CipherHash) -> bool,
    ) -> Option<CipherHash> {
        let mut range = match after {
            None => self.lacking.range(..),
            Some(a) => self
                .lacking
                .range((core::ops::Bound::Excluded(a), core::ops::Bound::Unbounded)),
        };
        range.find(|h| free(h)).copied()
    }

    /// Whether any hash lacks that `free` accepts.
    pub(crate) fn any_lacking(&self, free: impl Fn(&CipherHash) -> bool) -> bool {
        self.lacking.iter().any(free)
    }

    /// Recomputes what the folder wants and lacks from the records the index
    /// says it wants and the hashes its held records name, and judges stored
    /// blobs that a wanted position waits for, as many as `budget` allows
    /// ([`Self::has_due`] says whether more wait). Returns what the Issues list
    /// must name, and whether a hash newly lacks (a pass trigger).
    pub(crate) fn refresh(
        &mut self,
        folder: &FolderId,
        wanted: Vec<WantedRecord>,
        named: BTreeSet<CipherHash>,
        keys: Option<&ChunkKeys>,
        storage: &dyn Storage,
        budget: &mut Budget,
    ) -> (Vec<Finding>, bool) {
        self.dirty = false;
        #[cfg(test)]
        {
            self.refreshes += 1;
        }
        let mut wanted: BTreeMap<RecordHash, Wanted> = wanted
            .into_iter()
            .map(|w| {
                let positions = w
                    .chunks
                    .iter()
                    .map(|c| Position {
                        hash: c.hash,
                        stored_len: c.stored_len,
                        plain: c.plain,
                        verified: Verified::No,
                    })
                    .collect();
                (
                    w.record,
                    Wanted {
                        positions,
                        size: w.size,
                    },
                )
            })
            .collect();
        let in_place = core::mem::take(&mut self.in_place);
        for (hash, w) in &mut wanted {
            if in_place.contains(hash) {
                // A copy of it may still be to be put on the disk.
                self.advanced.insert(*hash);
                let there = |p: &&mut Position| self.stored.contains(&p.hash);
                for p in w.positions.iter_mut().filter(there) {
                    p.verified = Verified::InPlace;
                }
            }
            if let Some(old) = self.wanted.get(hash) {
                for (new, before) in w.positions.iter_mut().zip(&old.positions) {
                    new.verified = before.verified;
                }
            }
        }
        self.wanted = wanted;
        self.named_by_held = named;
        let held = &self.named_by_held;
        self.corrupt.retain(|(h, _)| held.contains(h));
        let wanted = &self.wanted;
        self.size_faults.retain(|r| wanted.contains_key(r));
        self.naming = BTreeMap::new();
        for (record, w) in &self.wanted {
            for (i, p) in w.positions.iter().enumerate() {
                self.naming.entry(p.hash).or_default().push((*record, i));
            }
        }
        self.unchecked
            .retain(|h| self.stored.contains(h) && self.naming.contains_key(h));
        self.due = self.awaited();
        let next = self.due.iter().take(budget.chunks).copied().collect();
        let findings = self.check(next, folder, keys, storage, budget);
        let grew = self.recompute_lacking();
        self.dirty = false;
        (findings, grew)
    }

    /// The stored hashes that some position waits for to be judged: each not
    /// judged yet for it, but for those that only the slow check is to read
    /// (module documentation, "After a start").
    fn awaited(&self) -> BTreeSet<CipherHash> {
        let waits = |p: &Position| p.verified == Verified::No;
        // Those that can be put on the disk once they verified: neither a
        // sealed holder's records nor an opaque one, which have no size.
        let whole = |w: &Wanted| {
            w.size.is_some()
                && w.positions.iter().any(waits)
                && w.positions.iter().all(|p| self.stored.contains(&p.hash))
        };
        let whole: BTreeSet<&RecordHash> = self
            .wanted
            .iter()
            .filter(|(_, w)| whole(w))
            .map(|(record, _)| record)
            .collect();
        self.naming
            .iter()
            .filter(|(h, _)| self.stored.contains(h))
            .filter(|(h, pairs)| {
                pairs.iter().any(|(r, i)| {
                    (whole.contains(r) || !self.unchecked.contains(h))
                        && !self.corrupt.contains(&(**h, *r))
                        && self.position(r, *i).is_some_and(waits)
                })
            })
            .map(|(h, _)| *h)
            .collect()
    }

    /// Where the check of the blobs that nothing waits for begins.
    pub(crate) const fn check_from(&self) -> CipherHash {
        self.check_from
    }

    /// Whether stored blobs wait to be judged.
    pub(crate) fn has_due(&self) -> bool {
        !self.due.is_empty()
    }

    /// Whether blobs found stored at the start were not read since.
    pub(crate) fn has_unchecked(&self) -> bool {
        !self.unchecked.is_empty()
    }

    /// Reads and judges the next stored blobs: those that something waits for,
    /// or else those not read since the start. Returns what the Issues list
    /// must name. A book that is dirty is refreshed first.
    pub(crate) fn check_next(
        &mut self,
        folder: &FolderId,
        keys: Option<&ChunkKeys>,
        storage: &dyn Storage,
        budget: &mut Budget,
    ) -> Vec<Finding> {
        let next = if self.has_due() {
            self.due.iter().take(budget.chunks).copied().collect()
        } else {
            let (before, after) = (..self.check_from, self.check_from..);
            let round = self.unchecked.range(after);
            let round = round.chain(self.unchecked.range(before));
            round.take(budget.chunks).copied().collect()
        };
        self.check(next, folder, keys, storage, budget)
    }

    /// Reads the stored blobs of `hashes`, while `budget` lasts, and judges each for
    /// every record that names it.
    fn check(
        &mut self,
        hashes: Vec<CipherHash>,
        folder: &FolderId,
        keys: Option<&ChunkKeys>,
        storage: &dyn Storage,
        budget: &mut Budget,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        for hash in hashes {
            if !budget.left() {
                break;
            }
            self.due.remove(&hash);
            self.unchecked.remove(&hash);
            let blob = storage.get(&chunk_key(folder, &hash));
            budget.take(match &blob {
                Ok(Some(blob)) => blob.len(),
                _ => 0,
            });
            match blob {
                Ok(Some(blob)) if cipher_hash(&blob) == hash => {
                    findings.extend(self.judge(hash, &blob, keys).1);
                }
                // Changed or gone at rest (module documentation): fetched
                // again, no record blamed.
                Ok(_) => {
                    self.forget(&hash);
                    findings.push(Finding::Changed(hash));
                }
                // The storage could not be read (`Finding::Unread`).
                Err(_) => {
                    self.mark_unread(hash);
                    findings.push(Finding::Unread(hash));
                }
            }
        }
        findings
    }

    fn position(&self, record: &RecordHash, i: usize) -> Option<&Position> {
        self.wanted.get(record)?.positions.get(i)
    }

    /// Recomputes the lacking set and `bytes_needed`; whether a hash was
    /// added.
    fn recompute_lacking(&mut self) -> bool {
        let lacking: BTreeSet<CipherHash> = self
            .naming
            .iter()
            .filter(|(h, pairs)| {
                !self.stored.contains(h)
                    && pairs
                        .iter()
                        .any(|(r, _)| !self.corrupt.contains(&(**h, *r)))
            })
            .map(|(h, _)| *h)
            .collect();
        let grew = lacking.iter().any(|h| !self.lacking.contains(h));
        self.lacking = lacking;
        self.add_up();
        grew
    }

    /// `records` are passed over, and no others.
    pub(crate) fn pass_over(&mut self, records: BTreeSet<RecordHash>) {
        if records != self.passed_over {
            self.passed_over = records;
            self.add_up();
        }
    }

    /// The wanted records whose content is not whole here.
    pub(crate) fn not_ready(&self) -> impl Iterator<Item = RecordHash> {
        let wanted = self.wanted.keys().copied();
        wanted.filter(|r| !self.ready(r))
    }

    fn add_up(&mut self) {
        let waited_for = |h: &&CipherHash| {
            let mut pairs = self.naming.get(h).into_iter().flatten();
            pairs.any(|(r, _)| !self.passed_over.contains(r) && !self.corrupt.contains(&(**h, *r)))
        };
        let needed: Vec<_> = self.lacking.iter().filter(waited_for).collect();
        let lengths = needed.iter().filter_map(|h| self.stored_len(h));
        self.bytes_needed = lengths.map(u64::from).sum();
        self.chunks_needed = needed.len() as u64;
    }

    /// Judges `blob`, whose ciphertext hash is `hash`, for every wanted record
    /// naming it (module documentation): each position by the stored length the
    /// record names, then, for a key holder, by the seal and the plaintext hash.
    /// The plaintext hashes of an opaque record are not to be trusted (4.7 item
    /// 5), so its chunks, as a sealed holder's, count with their stored length.
    /// Returns whether at least one record is satisfied, and the findings for
    /// the Issues list. The book's lacking set is brought up to date by the next
    /// refresh, which a corrupt pair asks for.
    ///
    /// One chunk can be named at every position of a file (zeros) and by every
    /// version of it, so it is opened once, its plaintext hash compared with
    /// each position's, and each record's size is added up once.
    pub(crate) fn judge(
        &mut self,
        hash: CipherHash,
        blob: &[u8],
        keys: Option<&ChunkKeys>,
    ) -> (bool, Vec<Finding>) {
        let pairs = self.naming.get(&hash).cloned().unwrap_or_default();
        // Opened for the first position that needs it.
        let mut contents: Option<Option<(PlainHash, u64)>> = None;
        let mut satisfied = BTreeSet::new();
        let mut newly = BTreeSet::new();
        let mut findings = Vec::new();
        for (record, i) in pairs {
            if self.corrupt.contains(&(hash, record)) {
                continue;
            }
            let Some(p) = self
                .wanted
                .get_mut(&record)
                .and_then(|w| w.positions.get_mut(i))
            else {
                continue;
            };
            let stored_len = u64::from(p.stored_len);
            let whole = usize::try_from(p.stored_len) == Ok(blob.len());
            let len = match (keys, p.plain) {
                _ if !whole => None,
                (Some(keys), Some(plain)) => {
                    let opened = contents.get_or_insert_with(|| {
                        #[cfg(test)]
                        {
                            self.opened += 1;
                        }
                        let (plain, len) = chunk_contents(keys, blob).ok()?;
                        Some((plain, u64::try_from(len).ok()?))
                    });
                    opened
                        .filter(|(real, _)| bool::from(real.ct_eq(&plain)))
                        .map(|(_, len)| len)
                }
                _ => Some(stored_len),
            };
            if let Some(len) = len {
                if p.verified == Verified::No {
                    newly.insert(record);
                }
                p.verified = Verified::Len(len);
                satisfied.insert(record);
            } else {
                p.verified = Verified::No;
                self.corrupt.insert((hash, record));
                self.dirty = true;
                findings.push(Finding::Corrupt(record));
            }
        }
        for record in &satisfied {
            findings.extend(self.check_size(record));
        }
        self.advanced.append(&mut newly);
        (!satisfied.is_empty(), findings)
    }

    /// The reassembly check of a file record whose every position verified.
    fn check_size(&mut self, record: &RecordHash) -> Option<Finding> {
        let w = self.wanted.get(record)?;
        let size = w.size?;
        let len = |p: &Position| match p.verified {
            Verified::Len(len) => Some(len),
            Verified::No | Verified::InPlace => None,
        };
        let total: Option<u64> = w.positions.iter().map(len).sum();
        let total = total?;
        if total != size && self.size_faults.insert(*record) {
            return Some(Finding::SizeMismatch(*record));
        }
        None
    }

    /// The pairs (hash, record) found corrupt, for tests.
    #[cfg(test)]
    #[allow(dead_code, reason = "read by the unit tests")]
    pub(crate) fn corrupt(&self) -> &BTreeSet<(CipherHash, RecordHash)> {
        &self.corrupt
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
mod after_start;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "test code"
)]
mod tests {
    use super::*;
    use crate::testkit::{FakeStorage, write_key};
    use licketysync_index::WantedChunk;
    use licketysync_keys::chunk::seal_chunk;

    fn want(record: u8, chunks: &[(CipherHash, u32, PlainHash)], size: u64) -> WantedRecord {
        WantedRecord {
            record: RecordHash([record; 32]),
            held: true,
            chunks: chunks
                .iter()
                .map(|(hash, stored_len, plain)| WantedChunk {
                    hash: *hash,
                    stored_len: *stored_len,
                    plain: Some(*plain),
                })
                .collect(),
            size: Some(size),
        }
    }

    #[test]
    fn a_chunk_named_by_two_records_is_judged_for_each_and_stored_for_the_one_it_satisfies() {
        let keys = write_key(1).chunk_keys();
        let s = seal_chunk(&keys, &[9u8; 700]).unwrap();
        let len = s.stored.len() as u32;
        let folder = FolderId([1; 32]);
        let mut book = ChunkBook::new(BTreeSet::new());
        let good = want(1, &[(s.cipher_hash, len, s.plain_hash)], 700);
        // The same hash named with another stored length: a writer fault of
        // that record alone (4.6, TM-13).
        let bad = want(2, &[(s.cipher_hash, len + 8, s.plain_hash)], 700);
        let named: BTreeSet<CipherHash> = [s.cipher_hash].into_iter().collect();
        let (findings, grew) = book.refresh(
            &folder,
            vec![good, bad],
            named.clone(),
            Some(&keys),
            &FakeStorage::default(),
            &mut Budget::default(),
        );
        assert!(findings.is_empty() && grew);
        assert_eq!(
            book.lacking().iter().copied().collect::<Vec<_>>(),
            vec![s.cipher_hash]
        );
        assert_eq!(
            book.bytes_needed(),
            u64::from(len + 8),
            "the largest stored length named"
        );
        let (satisfied, findings) = book.judge(s.cipher_hash, &s.stored, Some(&keys));
        assert!(satisfied);
        assert_eq!(findings, vec![Finding::Corrupt(RecordHash([2; 32]))]);
        assert!(
            book.corrupt()
                .contains(&(s.cipher_hash, RecordHash([2; 32])))
        );
        assert!(
            !book.holds(&s.cipher_hash),
            "not stored until the blob is staged"
        );
        assert_eq!(book.take_ready(), []);
        book.mark_stored(s.cipher_hash);
        assert!(book.holds(&s.cipher_hash));
        // Its file can be written at once; the other's never.
        assert_eq!(book.take_ready(), [RecordHash([1; 32])]);
        assert_eq!(book.take_ready(), []);
    }

    /// The bug: a chunk was opened once for each position naming it, so that
    /// one message with a chunk of zeros could cost 32 768 openings a version.
    #[test]
    fn a_chunk_named_at_many_positions_is_opened_once() {
        let keys = write_key(1).chunk_keys();
        let s = seal_chunk(&keys, &[0u8; 700]).unwrap();
        let len = s.stored.len() as u32;
        let wrong = PlainHash([7; 32]);
        let zeros = (s.cipher_hash, len, s.plain_hash);
        let mut wanted: Vec<_> = (1..=20)
            .map(|r| want(r, &vec![zeros; 300], 210_000))
            .collect();
        // Between them, records that are wrong at each or one of their
        // positions.
        wanted.insert(
            5,
            want(21, &vec![(s.cipher_hash, len, wrong); 300], 210_000),
        );
        let mut mixed = vec![zeros; 300];
        mixed[7].2 = wrong;
        wanted.insert(9, want(22, &mixed, 210_000));
        let mut book = ChunkBook::new(BTreeSet::new());
        let folder = FolderId([1; 32]);
        let storage = FakeStorage::default();
        book.refresh(
            &folder,
            wanted,
            BTreeSet::new(),
            Some(&keys),
            &storage,
            &mut Budget::default(),
        );
        let (satisfied, findings) = book.judge(s.cipher_hash, &s.stored, Some(&keys));
        assert!(satisfied);
        let corrupt = [21, 22].map(|r| Finding::Corrupt(RecordHash([r; 32])));
        assert_eq!(findings, corrupt);
        assert_eq!(book.opened, 1);
        book.mark_stored(s.cipher_hash);
        let ready: Vec<_> = (1..=20).map(|r| RecordHash([r; 32])).collect();
        assert_eq!(book.take_ready(), ready);
    }

    /// A record that names a chunk with a plaintext hash it does not have is
    /// corrupt alone, whether it is judged before the right one or after.
    #[test]
    fn a_false_plaintext_hash_blames_its_record_alone_in_either_order() {
        let keys = write_key(1).chunk_keys();
        let s = seal_chunk(&keys, &[9u8; 700]).unwrap();
        let len = s.stored.len() as u32;
        for (right, wrong) in [(1, 2), (2, 1)] {
            let name = |record, plain| want(record, &[(s.cipher_hash, len, plain)], 700);
            let wanted = vec![name(right, s.plain_hash), name(wrong, PlainHash([7; 32]))];
            let mut book = ChunkBook::new(BTreeSet::new());
            let folder = FolderId([1; 32]);
            let storage = FakeStorage::default();
            book.refresh(
                &folder,
                wanted,
                BTreeSet::new(),
                Some(&keys),
                &storage,
                &mut Budget::default(),
            );
            let (satisfied, findings) = book.judge(s.cipher_hash, &s.stored, Some(&keys));
            assert!(satisfied);
            assert_eq!(findings, [Finding::Corrupt(RecordHash([wrong; 32]))]);
            book.mark_stored(s.cipher_hash);
            assert_eq!(book.take_ready(), [RecordHash([right; 32])]);
        }
    }

    /// The bug: a key holder judged the chunk of an opaque record against
    /// a plaintext hash it was never given, found it corrupt and never kept
    /// it; 4.7 item 5 has it kept, checked by its ciphertext hash and stored
    /// length alone.
    #[test]
    fn a_key_holder_keeps_an_opaque_records_chunk_by_its_stored_length() {
        let keys = write_key(1).chunk_keys();
        let s = seal_chunk(&keys, &[4u8; 500]).unwrap();
        let len = s.stored.len() as u32;
        let opaque = WantedRecord {
            record: RecordHash([5; 32]),
            held: true,
            chunks: vec![WantedChunk {
                hash: s.cipher_hash,
                stored_len: len,
                plain: None,
            }],
            size: None,
        };
        let mut book = ChunkBook::new(BTreeSet::new());
        let named: BTreeSet<CipherHash> = [s.cipher_hash].into_iter().collect();
        book.refresh(
            &FolderId([1; 32]),
            vec![opaque],
            named,
            Some(&keys),
            &FakeStorage::default(),
            &mut Budget::default(),
        );
        assert!(book.lacking().contains(&s.cipher_hash));
        let (satisfied, findings) = book.judge(s.cipher_hash, &s.stored, Some(&keys));
        assert!(satisfied && findings.is_empty(), "{findings:?}");
        let (wrong, _) = book.judge(s.cipher_hash, &s.stored[1..], Some(&keys));
        assert!(!wrong, "another length is still refused");
    }

    /// A version is ready (on the disk) only while every chunk it names is
    /// stored as well as verified for it, so forgetting a chunk (changed at
    /// rest, unreadable, rolled back) takes it off the disk; and chunks that
    /// verify but do not add up to its size never make it ready.
    #[test]
    fn a_version_is_ready_only_while_its_verified_chunks_are_stored() {
        let keys = write_key(1).chunk_keys();
        let s = seal_chunk(&keys, &[6u8; 400]).unwrap();
        let len = s.stored.len() as u32;
        let folder = FolderId([1; 32]);
        let named: BTreeSet<CipherHash> = [s.cipher_hash].into_iter().collect();
        let record = RecordHash([7; 32]);
        let mut book = ChunkBook::new(BTreeSet::new());
        let w = want(7, &[(s.cipher_hash, len, s.plain_hash)], 400);
        book.refresh(
            &folder,
            vec![w],
            named.clone(),
            Some(&keys),
            &FakeStorage::default(),
            &mut Budget::default(),
        );
        assert!(!book.ready(&record), "nothing stored yet");
        assert!(book.judge(s.cipher_hash, &s.stored, Some(&keys)).0);
        assert!(!book.ready(&record), "verified, not stored yet");
        book.mark_stored(s.cipher_hash);
        assert!(book.ready(&record));
        book.forget(&s.cipher_hash);
        assert!(!book.ready(&record), "forgotten");
        book.mark_stored(s.cipher_hash);
        book.undo_staged();
        assert!(!book.ready(&record), "rolled back with a failed commit");
        book.mark_stored(s.cipher_hash);
        book.mark_unread(s.cipher_hash);
        assert!(!book.ready(&record), "unreadable");
        // The same chunk named for a size it does not add up to.
        let mut wrong = ChunkBook::new(BTreeSet::new());
        let w = want(8, &[(s.cipher_hash, len, s.plain_hash)], 999);
        wrong.refresh(
            &folder,
            vec![w],
            named,
            Some(&keys),
            &FakeStorage::default(),
            &mut Budget::default(),
        );
        let (satisfied, findings) = wrong.judge(s.cipher_hash, &s.stored, Some(&keys));
        assert!(satisfied);
        assert_eq!(findings, vec![Finding::SizeMismatch(RecordHash([8; 32]))]);
        wrong.mark_stored(s.cipher_hash);
        assert!(!wrong.ready(&RecordHash([8; 32])), "its size did not check");
    }

    /// Reading again a blob that could not be read checks its ciphertext hash:
    /// one that hashes to its name is stored again, one changed or gone is
    /// reported changed, one still unreadable waits.
    #[test]
    fn reading_a_blob_again_checks_its_hash() {
        let keys = write_key(1).chunk_keys();
        let folder = FolderId([1; 32]);
        let good = seal_chunk(&keys, &[1u8; 300]).unwrap();
        let bad = seal_chunk(&keys, &[2u8; 300]).unwrap();
        let gone = seal_chunk(&keys, &[3u8; 300]).unwrap();
        let mut storage = FakeStorage::default();
        storage
            .committed
            .insert(chunk_key(&folder, &good.cipher_hash), good.stored.clone());
        let mut changed = bad.stored.clone();
        changed[0] ^= 1;
        storage
            .committed
            .insert(chunk_key(&folder, &bad.cipher_hash), changed);
        let mut book = ChunkBook::new(BTreeSet::new());
        for h in [good.cipher_hash, bad.cipher_hash, gone.cipher_hash] {
            book.mark_unread(h);
        }
        let (again, changed) = book.reread(&folder, &storage);
        assert_eq!(again, vec![good.cipher_hash]);
        let mut want = vec![bad.cipher_hash, gone.cipher_hash];
        want.sort_unstable();
        let mut changed = changed;
        changed.sort_unstable();
        assert_eq!(changed, want);
        assert!(book.is_stored(&good.cipher_hash) && !book.is_stored(&bad.cipher_hash));
        assert!(!book.has_unread());
        book.mark_unread(good.cipher_hash);
        storage.get_fails = true;
        assert_eq!(book.reread(&folder, &storage), (vec![], vec![]));
        assert!(book.has_unread(), "still unreadable: it waits");
    }

    #[test]
    fn a_chunk_corrupt_for_every_record_is_not_lacking_and_never_asked_again() {
        let keys = write_key(1).chunk_keys();
        let other = write_key(2).chunk_keys();
        let s = seal_chunk(&other, &[1u8; 300]).unwrap();
        let folder = FolderId([1; 32]);
        let mut book = ChunkBook::new(BTreeSet::new());
        let named: BTreeSet<CipherHash> = [s.cipher_hash].into_iter().collect();
        let w = want(
            3,
            &[(s.cipher_hash, s.stored.len() as u32, s.plain_hash)],
            300,
        );
        book.refresh(
            &folder,
            vec![w.clone()],
            named.clone(),
            Some(&keys),
            &FakeStorage::default(),
            &mut Budget::default(),
        );
        let (satisfied, findings) = book.judge(s.cipher_hash, &s.stored, Some(&keys));
        assert!(
            !satisfied,
            "the seal does not open under this folder's keys"
        );
        assert_eq!(findings, vec![Finding::Corrupt(RecordHash([3; 32]))]);
        book.refresh(
            &folder,
            vec![w.clone()],
            named,
            Some(&keys),
            &FakeStorage::default(),
            &mut Budget::default(),
        );
        assert!(
            book.lacking().is_empty(),
            "corrupt for its one record: not fetched again"
        );
        assert_eq!(book.next_lacking(None, |_| true), None);
        // Once no held record names the hash, its pairs go (they are
        // bounded by what the index holds).
        book.refresh(
            &folder,
            vec![],
            BTreeSet::new(),
            Some(&keys),
            &FakeStorage::default(),
            &mut Budget::default(),
        );
        assert!(book.corrupt().is_empty());
    }

    #[test]
    fn chunks_that_open_but_miss_the_size_are_a_size_mismatch_once() {
        let keys = write_key(1).chunk_keys();
        let a = seal_chunk(&keys, &[5u8; 100]).unwrap();
        let b = seal_chunk(&keys, &[6u8; 50]).unwrap();
        let folder = FolderId([1; 32]);
        let mut book = ChunkBook::new(BTreeSet::new());
        let w = want(
            4,
            &[
                (a.cipher_hash, a.stored.len() as u32, a.plain_hash),
                (b.cipher_hash, b.stored.len() as u32, b.plain_hash),
            ],
            151,
        );
        book.refresh(
            &folder,
            vec![w],
            BTreeSet::new(),
            Some(&keys),
            &FakeStorage::default(),
            &mut Budget::default(),
        );
        assert_eq!(book.judge(a.cipher_hash, &a.stored, Some(&keys)).1, vec![]);
        assert_eq!(
            book.judge(b.cipher_hash, &b.stored, Some(&keys)).1,
            vec![Finding::SizeMismatch(RecordHash([4; 32]))]
        );
        assert_eq!(
            book.judge(b.cipher_hash, &b.stored, Some(&keys)).1,
            vec![],
            "named once"
        );
        // Once the record is no longer wanted, its fault goes (bounded by
        // what the index holds).
        book.refresh(
            &folder,
            vec![],
            BTreeSet::new(),
            Some(&keys),
            &FakeStorage::default(),
            &mut Budget::default(),
        );
        assert!(book.size_faults.is_empty());
    }

    #[test]
    fn a_stored_blob_changed_at_rest_is_forgotten_and_blames_no_record() {
        // TM-10: the blob is this device's own; its record did nothing.
        let keys = write_key(1).chunk_keys();
        let s = seal_chunk(&keys, &[2u8; 400]).unwrap();
        let folder = FolderId([1; 32]);
        let mut storage = FakeStorage::default();
        let mut changed = s.stored.clone();
        changed[0] ^= 1;
        crate::store::stage_chunk(&mut storage, &folder, &s.cipher_hash, &changed).unwrap();
        let mut book = ChunkBook::new([s.cipher_hash].into_iter().collect());
        let w = want(
            8,
            &[(s.cipher_hash, s.stored.len() as u32, s.plain_hash)],
            400,
        );
        let named: BTreeSet<CipherHash> = [s.cipher_hash].into_iter().collect();
        let (findings, grew) = book.refresh(
            &folder,
            vec![w],
            named,
            Some(&keys),
            &storage,
            &mut Budget::default(),
        );
        assert_eq!(findings, vec![Finding::Changed(s.cipher_hash)]);
        assert!(grew && book.lacking().contains(&s.cipher_hash));
        assert!(book.corrupt().is_empty(), "no pair marked corrupt");
        assert!(!book.is_stored(&s.cipher_hash));
    }

    #[test]
    fn a_record_that_names_a_stored_hash_is_judged_against_the_stored_blob() {
        let keys = write_key(1).chunk_keys();
        let s = seal_chunk(&keys, &[7u8; 400]).unwrap();
        let folder = FolderId([1; 32]);
        let mut storage = FakeStorage::default();
        crate::store::stage_chunk(&mut storage, &folder, &s.cipher_hash, &s.stored).unwrap();
        let mut book = ChunkBook::new([s.cipher_hash].into_iter().collect());
        let good = want(
            5,
            &[(s.cipher_hash, s.stored.len() as u32, s.plain_hash)],
            400,
        );
        let wrong = want(
            6,
            &[(s.cipher_hash, s.stored.len() as u32, PlainHash([0; 32]))],
            400,
        );
        let (findings, _) = book.refresh(
            &folder,
            vec![good, wrong],
            BTreeSet::new(),
            Some(&keys),
            &storage,
            &mut Budget::default(),
        );
        assert_eq!(findings, vec![Finding::Corrupt(RecordHash([6; 32]))]);
        assert!(book.lacking().is_empty());
        // A stored hash whose blob is gone is fetched again.
        let mut book = ChunkBook::new([s.cipher_hash].into_iter().collect());
        let w = want(
            5,
            &[(s.cipher_hash, s.stored.len() as u32, s.plain_hash)],
            400,
        );
        book.refresh(
            &folder,
            vec![w],
            BTreeSet::new(),
            Some(&keys),
            &FakeStorage::default(),
            &mut Budget::default(),
        );
        assert!(!book.is_stored(&s.cipher_hash));
        assert_eq!(book.lacking().len(), 1);
    }

    #[test]
    fn a_stored_chunk_is_judged_once_and_later_refreshes_leave_it_unread() {
        // `refresh` judges the stored positions not yet judged; one judged
        // good stays so while its record is wanted, so the next refresh (every
        // change of the index brings one) reads its blob no more. Here that
        // read would fail and forget the chunk.
        let keys = write_key(1).chunk_keys();
        let s = seal_chunk(&keys, &[8u8; 400]).unwrap();
        let folder = FolderId([1; 32]);
        let mut storage = FakeStorage::default();
        crate::store::stage_chunk(&mut storage, &folder, &s.cipher_hash, &s.stored).unwrap();
        let mut book = ChunkBook::new([s.cipher_hash].into_iter().collect());
        let w = want(
            9,
            &[(s.cipher_hash, s.stored.len() as u32, s.plain_hash)],
            400,
        );
        let named: BTreeSet<CipherHash> = [s.cipher_hash].into_iter().collect();
        let (findings, _) = book.refresh(
            &folder,
            vec![w.clone()],
            named.clone(),
            Some(&keys),
            &storage,
            &mut Budget::default(),
        );
        assert_eq!(findings, vec![]);
        assert!(book.ready(&RecordHash([9; 32])), "judged good at the open");
        storage.get_fails = true;
        let (findings, grew) = book.refresh(
            &folder,
            vec![w],
            named,
            Some(&keys),
            &storage,
            &mut Budget::default(),
        );
        assert_eq!(findings, vec![], "the blob was not read again");
        assert!(!grew && book.lacking().is_empty());
        assert!(book.is_stored(&s.cipher_hash) && book.ready(&RecordHash([9; 32])));
    }

    #[test]
    fn every_refresh_is_counted() {
        // The test `a_page_of_duplicates_commits_nothing` reads this
        // count to show a page of duplicates refreshes nothing: a count that
        // stood still would pass it whatever the engine did.
        let mut book = ChunkBook::new(BTreeSet::new());
        for n in 1..=3 {
            book.refresh(
                &FolderId([1; 32]),
                vec![],
                BTreeSet::new(),
                None,
                &FakeStorage::default(),
                &mut Budget::default(),
            );
            assert_eq!(book.refreshes, n);
        }
    }

    #[test]
    fn a_sealed_holder_judges_the_stored_length_only_and_passes_go_in_ascending_order() {
        let mut book = ChunkBook::new(BTreeSet::new());
        let hashes: Vec<CipherHash> = (1..=3u8).map(|i| CipherHash([i; 32])).collect();
        let w = WantedRecord {
            record: RecordHash([7; 32]),
            held: true,
            chunks: hashes
                .iter()
                .map(|h| WantedChunk {
                    hash: *h,
                    stored_len: 46,
                    plain: None,
                })
                .collect(),
            size: None,
        };
        book.refresh(
            &FolderId([1; 32]),
            vec![w],
            BTreeSet::new(),
            None,
            &FakeStorage::default(),
            &mut Budget::default(),
        );
        assert_eq!(book.next_lacking(None, |_| true), Some(hashes[0]));
        assert_eq!(
            book.next_lacking(Some(hashes[0]), |_| true),
            Some(hashes[1])
        );
        assert_eq!(
            book.next_lacking(None, |h| *h != hashes[0]),
            Some(hashes[1]),
            "in flight elsewhere: skipped"
        );
        assert_eq!(book.next_lacking(Some(hashes[2]), |_| true), None);
        assert!(book.any_lacking(|_| true));
        assert!(
            !book.any_lacking(|_| false),
            "every lacking hash in flight elsewhere: none free"
        );
        assert!(book.any_lacking(|h| *h == hashes[1]));
        assert_eq!(book.stored_len(&hashes[1]), Some(46));
        assert!(
            book.judge(hashes[0], &[0; 46], None).0,
            "a sealed holder checks the length"
        );
        assert_eq!(
            book.judge(hashes[1], &[0; 47], None).1,
            vec![Finding::Corrupt(RecordHash([7; 32]))]
        );
        book.mark_stored(hashes[0]);
        book.forget(&hashes[0]);
        assert!(!book.is_stored(&hashes[0]));
        assert_eq!(book.stored().len(), 0);
    }

    #[test]
    fn content_that_no_start_judged_or_that_does_not_read_now_may_be_here_and_wrong_content_is_not()
    {
        let [record, other] = [21, 22].map(|r| RecordHash([r; 32]));
        let [a, b] = [1, 2].map(|c| CipherHash([c; 32]));
        let position = |hash| Position {
            hash,
            stored_len: 46,
            plain: None,
            verified: Verified::No,
        };
        let mut book = ChunkBook::new([a, b].into_iter().collect());
        let positions = vec![position(a), position(b)];
        book.wanted.insert(
            record,
            Wanted {
                positions,
                size: None,
            },
        );
        assert!(book.may_be_here(&record) && !book.ready(&record));
        assert!(!book.may_be_here(&other), "it is not known");
        book.mark_unread(b);
        assert!(book.may_be_here(&record));
        book.corrupt.insert((b, other));
        assert!(book.may_be_here(&record), "it is wrong for another");
        book.size_faults.insert(record);
        assert!(!book.may_be_here(&record));
        book.size_faults.clear();
        book.corrupt.insert((b, record));
        assert!(!book.may_be_here(&record));
        book.corrupt.clear();
        book.unread.clear();
        assert!(!book.may_be_here(&record), "it is gone");
    }

    #[test]
    fn a_chunk_that_only_versions_passed_over_or_wrong_with_it_name_is_not_counted() {
        let [passed, wrong] = [21, 22].map(|r| RecordHash([r; 32]));
        let a = CipherHash([1; 32]);
        let mut book = ChunkBook::new(BTreeSet::new());
        for record in [passed, wrong] {
            let positions = vec![Position {
                hash: a,
                stored_len: 46,
                plain: None,
                verified: Verified::No,
            }];
            let size = None;
            book.wanted.insert(record, Wanted { positions, size });
            book.naming.entry(a).or_default().push((record, 0));
        }
        book.lacking.insert(a);
        book.passed_over.insert(passed);
        book.add_up();
        assert_eq!((book.chunks_needed, book.bytes_needed), (1, 46));
        book.corrupt.insert((a, wrong));
        book.add_up();
        assert_eq!((book.chunks_needed, book.bytes_needed), (0, 0));
    }

    #[test]
    fn a_failed_commit_undoes_what_its_handler_marked_stored_and_nothing_else() {
        let keys = write_key(1).chunk_keys();
        let folder = FolderId([1; 32]);
        let sealed: Vec<_> = (1..=4u8)
            .map(|i| seal_chunk(&keys, &[i; 300]).unwrap())
            .collect();
        let [old, new, unread, reread] = [0, 1, 2, 3].map(|i: usize| sealed[i].cipher_hash);
        let mut storage = FakeStorage::default();
        storage
            .committed
            .insert(chunk_key(&folder, &reread), sealed[3].stored.clone());
        let mut book = ChunkBook::new([old].into_iter().collect());
        book.mark_unread(reread);
        book.dirty = false;
        storage.get_fails = true;
        assert_eq!(book.reread(&folder, &storage).0, vec![]);
        assert!(!book.dirty, "nothing changed");
        storage.get_fails = false;
        assert_eq!(book.reread(&folder, &storage).0, vec![reread]);
        assert!(book.dirty, "computed again");
        book.mark_unread(unread);
        for h in [old, new, unread] {
            book.mark_stored(h);
        }
        book.forget(&unread);
        book.mark_stored(unread);
        assert!(!book.has_unread());
        book.dirty = false;
        book.undo_staged();
        assert!(book.dirty, "computed again");
        assert_eq!(*book.stored(), [old, reread].into_iter().collect());
        assert!(book.has_unread(), "its blob still waits to be read again");
        // What a commit kept, a later failure leaves.
        book.mark_stored(new);
        book.keep_staged();
        book.undo_staged();
        assert!(book.is_stored(&new));
    }
}
