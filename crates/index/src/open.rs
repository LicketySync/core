// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Opening a folder's index from its stored state (`protocol.md` 4.4,
//! "Opening a folder"; 4.7 item 8; TM-9).

use std::collections::{BTreeMap, BTreeSet};

use licketysync_keys::{RandomFill, RecordHash};
use licketysync_protocol::limits::{
    CLOCK_FLOOR_MAX, MARK_SLACK, MAX_COUNTER, MAX_LOCAL_SEQ, MAX_PEER_STATES, PEER_STATE_HORIZON,
};
use licketysync_protocol::record::Record;

use crate::index::{Accepted, Index, OpenReport, Seq, draw_epoch, draw_writer_id};
use crate::state::BaseRecord;
use crate::store::{BaseSlot, ChangeSet, Stored, StoredMeta};
use crate::verify;

/// What a stored envelope was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kept {
    /// A record held, with its local sequence number.
    Held(u64),
    /// A record kept only as a base.
    Base,
}

/// The open of [`Index::open`] (its documentation says what it does).
pub(crate) fn open(
    mut ix: Index,
    stored: Stored,
    clock_us: u64,
    rng: &mut RandomFill<'_>,
    threads: usize,
) -> (Index, OpenReport) {
    let mut report = OpenReport {
        undecodable: stored.undecodable + stored.unreadable.len(),
        ..OpenReport::default()
    };
    let stored_failed: BTreeSet<RecordHash> = stored.failed.into_iter().collect();
    let stored_meta = stored.meta;
    let stored_bases = stored.bases;
    let stored_peers = stored.peers;
    let stored_arrivals: BTreeMap<RecordHash, u64> = stored.arrivals.into_iter().collect();
    let mut items: Vec<(_, Kept)> = stored
        .records
        .into_iter()
        .map(|(r, seq)| (r, Kept::Held(seq)))
        .collect();
    items.extend(stored.base_only.into_iter().map(|r| (r, Kept::Base)));
    let (passing, failed) = verify::authentic(items, &ix.verifier, threads);
    // A failing copy beside a passing one of the same hash is dropped
    // without a report: the record itself is there.
    let passed: BTreeSet<RecordHash> = passing.iter().map(|(r, _)| r.hash()).collect();
    let mut dropped: Vec<RecordHash> = failed.into_iter().filter(|h| !passed.contains(h)).collect();
    dropped.sort_unstable();
    dropped.dedup();
    // Every record or base this open drops is noted until a good copy is held
    // again: only the first open to drop it draws a new writer ID.
    let unreadable = stored.unreadable.into_iter().chain(dropped.iter().copied());
    let gone: BTreeSet<RecordHash> = unreadable.filter(|h| !passed.contains(h)).collect();
    let newly_gone = !gone.is_subset(&stored_failed);
    ix.s.failed = stored_failed.difference(&passed).copied().collect();
    ix.s.failed.extend(gone);
    let mut held_stored: Vec<(u64, Record)> = Vec::new();
    let mut base_stored: BTreeMap<RecordHash, Record> = BTreeMap::new();
    for (r, kept) in passing {
        match kept {
            Kept::Held(seq) => held_stored.push((seq, r)),
            Kept::Base => {
                base_stored.insert(r.hash(), r);
            }
        }
    }
    held_stored.sort_by_key(|(seq, r)| (*seq, r.hash()));
    // Two stored copies of one record (a store not keyed by hash that kept
    // a row twice) are one record, at the first of their numbers, so that a
    // copy is not taken for a repeated number below.
    let mut copies = BTreeSet::new();
    held_stored.retain(|(_, r)| copies.insert(r.hash()));
    let stored_held: BTreeSet<RecordHash> = held_stored.iter().map(|(_, r)| r.hash()).collect();
    // Stored local sequence numbers are not signed: one of 0, one above
    // MAX_LOCAL_SEQ, one two records share, or a next number past
    // MAX_LOCAL_SEQ + 1, and every record held is numbered afresh from 1 in
    // stored order under a new epoch, the spec's rule for passing
    // MAX_LOCAL_SEQ (4.5).
    let mut numbers = BTreeSet::new();
    report.renumbered = stored_meta.is_some_and(|m| m.next_seq > MAX_LOCAL_SEQ + 1)
        || held_stored
            .iter()
            .any(|(seq, _)| *seq == 0 || *seq > MAX_LOCAL_SEQ || !numbers.insert(*seq));
    if report.renumbered {
        for (n, (seq, _)) in (1..).zip(held_stored.iter_mut()) {
            *seq = n;
        }
    }
    let greatest_seq = held_stored.iter().map(|(s, _)| *s).max().unwrap_or(0);
    ix.s.meta = StoredMeta {
        hw: 0,
        next_seq: if report.renumbered {
            greatest_seq.saturating_add(1)
        } else {
            stored_meta
                .map_or(1, |m| m.next_seq)
                .max(greatest_seq.saturating_add(1))
                .max(1)
        },
        epoch: stored_meta.map_or(0, |m| m.epoch),
        // Read back as stored: a check of this device's own store, which a
        // reading later than the clock passes (4.4, "When a write holder
        // signs one": a reading earlier than it counts as passed).
        last_signed_us: stored_meta.and_then(|m| m.last_signed_us),
        writer: None,
        wrote: 0,
    };
    let (silent, misplaced) = replay(
        &mut ix,
        &stored_bases,
        &base_stored,
        held_stored,
        &dropped,
        &|h| stored_arrivals.get(h).copied().unwrap_or(clock_us),
    );
    report.misplaced_bases = misplaced;
    report.hw_corrupt = high_water_at_open(&mut ix, stored_meta, clock_us);
    writer_at_open(&mut ix, stored_meta, newly_gone || report.hw_corrupt, rng);
    // The epoch: as stored, redrawn once when the open dropped anything (the
    // entries the store could not decode included) or numbered the records
    // afresh.
    if ix.s.meta.epoch == 0 {
        ix.s.meta.epoch = draw_epoch(rng);
    } else if silent || report.renumbered || !dropped.is_empty() || report.undecodable > 0 {
        ix.s.meta.epoch = draw_epoch(rng);
        report.epoch_redrawn = true;
    }
    let mut changes = ChangeSet::default();
    peers_at_open(&mut ix, stored_peers, clock_us, &mut changes);
    if report.renumbered {
        changes.put =
            ix.s.by_seq
                .iter()
                .filter_map(|(seq, h)| Some((ix.s.held.get(h)?.record.signed().clone(), *seq)))
                .collect();
    }
    stored_changes(
        &ix,
        &mut changes,
        &stored_held,
        &base_stored,
        &stored_bases,
        stored_meta,
    );
    let now = &ix.s.failed;
    let noted = now.difference(&stored_failed).map(|h| (*h, true));
    let held_again = stored_failed.difference(now).map(|h| (*h, false));
    changes.failed = noted.chain(held_again).collect();
    // A write holder's arrivals the store lacked took the open's reading,
    // and the store keeps them (a record put afresh carries its own).
    let put: BTreeSet<RecordHash> = changes.put.iter().map(|(r, _)| r.hash()).collect();
    changes.arrivals =
        ix.s.held
            .iter()
            .filter_map(|(h, held)| {
                let a = held.arrival?;
                (put.contains(h) || !stored_arrivals.contains_key(h)).then_some((*h, a))
            })
            .collect();
    report.dropped = dropped;
    report.changes = changes;
    (ix, report)
}

/// The high-water mark, which a read or write holder keeps; whether the stored
/// one is corrupt (4.4, "Opening a folder").
fn high_water_at_open(ix: &mut Index, stored: Option<StoredMeta>, clock_us: u64) -> bool {
    if !ix.key_holder() {
        return false;
    }
    let greatest = ix.s.greatest_counter();
    let justified = greatest.max(clock_us.min(CLOCK_FLOOR_MAX));
    let hw = stored.map_or(0, |m| m.hw);
    let corrupt = hw > MAX_COUNTER || hw > justified.saturating_add(MARK_SLACK);
    ix.s.meta.hw = if corrupt { justified } else { hw.max(greatest) };
    corrupt
}

/// A write holder's writer ID and the greatest counter written under it: the
/// stored ones, unless the store has none or is not as this device left it
/// (`damaged`), which draws an ID (4.4, "Writer IDs" 1).
fn writer_at_open(
    ix: &mut Index,
    stored: Option<StoredMeta>,
    damaged: bool,
    rng: &mut RandomFill<'_>,
) {
    if !ix.writer() {
        return;
    }
    let kept = stored.filter(|_| !damaged);
    // The mark was never below the greatest counter written.
    let kept = kept.filter(|m| m.wrote <= m.hw);
    let kept = kept.and_then(|m| Some((m.writer?, m.wrote)));
    // A store that cannot stage atomically may have kept a record and not the
    // greatest counter written.
    let kept = kept.map(|(id, wrote)| (id, wrote.max(ix.s.greatest_under(&id))));
    let (id, wrote) = kept.unwrap_or_else(|| (draw_writer_id(rng), 0));
    (ix.s.meta.writer, ix.s.meta.wrote) = (Some(id), wrote);
}

/// The stored per-peer state (4.5, "Per-peer state"): each entry's times are
/// clamped to the clock, so that a time ahead of it can neither keep an entry
/// for ever nor keep its names window from ending; an entry past
/// `PEER_STATE_HORIZON` without a round goes; and at most `MAX_PEER_STATES`
/// are kept, the ones longest without a round going first. What changed is
/// staged.
fn peers_at_open(
    ix: &mut Index,
    stored_peers: Vec<(licketysync_keys::DeviceId, crate::PeerState)>,
    clock_us: u64,
    changes: &mut ChangeSet,
) {
    let mut kept: Vec<(licketysync_keys::DeviceId, crate::PeerState)> = Vec::new();
    for (peer, stored) in stored_peers {
        let state = crate::PeerState {
            round_ended_us: stored.round_ended_us.min(clock_us),
            names_window_us: stored.names_window_us.min(clock_us),
            ..stored
        };
        if clock_us.saturating_sub(state.round_ended_us) > PEER_STATE_HORIZON {
            changes.peers.push((peer, None));
        } else {
            if state != stored {
                changes.peers.push((peer, Some(state)));
            }
            kept.push((peer, state));
        }
    }
    kept.sort_by_key(|(d, p)| (core::cmp::Reverse(p.round_ended_us), *d));
    for (i, (peer, state)) in kept.into_iter().enumerate() {
        if i < MAX_PEER_STATES {
            ix.s.peers.insert(peer, state);
        } else {
            changes.peers.retain(|(d, _)| *d != peer);
            changes.peers.push((peer, None));
        }
    }
}

/// The base slots, then the replay of the records held (each once) in stored
/// local-sequence order with their numbers, each tombstone, tree delete and
/// cleanup with the arrival `arrival` gives it at a write holder, then expiry
/// by the greatest watermark held once every record is in, so that what the
/// open expires depends on the records stored, not on their order. Returns
/// whether anything stored went silently (a base slot whose record is not
/// there, or a record a stored one replaces), for the epoch, and the base
/// slots dropped because their record lies at another file ID (`Txn::set_base`
/// refuses such a base).
fn replay(
    ix: &mut Index,
    stored_bases: &[(BaseSlot, RecordHash)],
    base_stored: &BTreeMap<RecordHash, Record>,
    held_stored: Vec<(u64, Record)>,
    dropped: &[RecordHash],
    arrival: &dyn Fn(&RecordHash) -> u64,
) -> (bool, Vec<BaseSlot>) {
    let mut misplaced = Vec::new();
    let by_hash: BTreeMap<RecordHash, &Record> =
        held_stored.iter().map(|(_, r)| (r.hash(), r)).collect();
    let mut silent = false;
    ix.s.opening = true;
    let mut txn = ix.begin();
    // The base slots first, so that a record replaced in the replay below
    // stays, kept only as a base, where it is one.
    if txn.index().key_holder() {
        for (slot, hash) in stored_bases {
            let record = base_stored.get(hash).or_else(|| by_hash.get(hash).copied());
            if record.is_some_and(|r| r.path_tag() != Some(slot.0)) {
                misplaced.push(slot.clone());
                continue;
            }
            let base = record.and_then(|r| {
                let meta = txn.index().verdict(r)?.ok()?.meta()?.clone();
                Some(BaseRecord {
                    record: r.clone(),
                    meta,
                })
            });
            match base {
                Some(b) => txn.ix.s.set_base(slot.clone(), Some(*hash), Some(b), None),
                None => {
                    if !dropped.contains(hash) {
                        silent = true;
                    }
                }
            }
        }
    }
    // The replay, in stored local-sequence order, with the stored numbers.
    let mut scratch = Accepted::scratch();
    for (seq, record) in held_stored {
        let verdict = txn.index().verdict(&record);
        let applied = verdict.as_ref().and_then(|v| v.as_ref().ok()).cloned();
        let replaces = txn.ix.s.replaced_by(&record, applied.as_ref());
        let arrival_us = arrival(&record.hash());
        if txn
            .store(
                record,
                verdict,
                &replaces,
                Seq::Stored(seq),
                arrival_us,
                &mut scratch,
            )
            .is_err()
        {
            silent = true;
        }
    }
    txn.expire(&mut scratch);
    txn.keep();
    ix.s.opened();
    (silent || !scratch.dropped.is_empty(), misplaced)
}

/// What the store is to keep of this open: the records it no longer holds,
/// the records kept only as bases that came or went, the base slots cleared,
/// and the metadata when it changed.
fn stored_changes(
    ix: &Index,
    changes: &mut ChangeSet,
    stored_held: &BTreeSet<RecordHash>,
    base_stored: &BTreeMap<RecordHash, Record>,
    stored_bases: &[(BaseSlot, RecordHash)],
    stored_meta: Option<StoredMeta>,
) {
    changes.remove = stored_held
        .iter()
        .filter(|h| !ix.s.is_held(h))
        .copied()
        .collect();
    changes.base_only_put =
        ix.s.base_only
            .iter()
            .filter(|(h, _)| !base_stored.contains_key(h))
            .map(|(_, b)| b.record.signed().clone())
            .collect();
    changes.base_only_remove = base_stored
        .keys()
        .filter(|h| !ix.s.base_only.contains_key(h))
        .copied()
        .collect();
    changes.bases = stored_bases
        .iter()
        .filter(|(slot, _)| !ix.s.bases.contains_key(slot))
        .map(|(slot, _)| (slot.clone(), None))
        .collect();
    if stored_meta != Some(ix.s.meta) {
        changes.meta = Some(ix.s.meta);
    }
}
