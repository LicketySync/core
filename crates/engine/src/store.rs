// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the engine keeps in the runtime's [`Storage`]: the key layout, the
//! index's stored state loaded for [`licketysync_index::Index::open`], each
//! handler's [`ChangeSet`] staged for its one commit, and the chunk blobs
//! with their markers and the pending-free list (`protocol.md` 4.7 item 1).
//!
//! # Key layout
//!
//! `<f>` is the folder's 32-byte ID, so a folder under a new write key, which
//! is a new folder ID, starts with a fresh store (`protocol.md` 4.4,
//! "Opening a folder"). Every number is big-endian.
//!
//! | Key | Value |
//! | --- | --- |
//! | `e/r/<f>/<record hash>` | a record held: its local sequence number (8 bytes), then its envelope exactly as received |
//! | `e/a/<f>/<record hash>` | at a write holder, the arrival of a tombstone, tree delete or cleanup held (8 bytes, microseconds since the Unix epoch), outside its envelope (`protocol.md` 4.4, "Arrival"); removed with its record |
//! | `e/b/<f>/<record hash>` | a record kept only as a base: its envelope |
//! | `e/s/<f>/<path tag><place>` | a base slot: the record hash there; `<place>` is `0` for the path itself, or `1` and the copy's name |
//! | `e/m/<f>` | the folder's metadata: high-water mark, next local sequence number, index epoch (8 bytes each), then, at a write holder, its writer ID (32 bytes) and the greatest counter written under it (8 bytes) (`protocol.md` 4.4, "Writer IDs"), then, once this device has signed a watermark in the folder, the wall clock's reading when it last did (8 bytes) |
//! | `e/n/<f>/<record hash>` | empty: a record or base that an open dropped, until a good copy is held again. For a row whose key ends in no hash, the first 32 bytes of what it ends in, filled up with zeros |
//! | `e/p/<f>/<device ID>` | the per-peer state: epoch, cursor, when the last round ended, the names window and its count (8 bytes each), caught up (1 byte) |
//! | `e/c/<f>/<cipher hash>` | a stored chunk blob (`nonce \|\| ciphertext`) |
//! | `e/h/<f>/<cipher hash>` | empty: marks a stored chunk, so a start scans these keys and not the blobs |
//! | `e/f/<f>/<cipher hash>` | empty: a chunk no held record named when its record went, freed at the end of the next round |
//! | `e/l/<f>/<path>` | the entry of a file on this device's disk, by its path there in plain: 1 (the format), a byte for whether it is unseen and whether it has a stamp, the record hash of the version it held; with a stamp, then the generation (8 bytes) and the stamp (48 bytes) (`crate::entries`) |
//! | `e/v/<f>` | which entries' stamps are believed: the generation (8 bytes), then a byte for stopped in order, running, or waited for its key (no entry is believed then) and, if running and where it can be told, the boot of the system it runs in (16 bytes) |
//! | `e/u/<f>` | the tag of the folder's marker (16 bytes), then, while the marker is being given another, that one (16 bytes) (`crate::familiar`) |
//! | `e/k/<f>` | at a read or sealed holder, the folder's verification key (1 952 bytes), checked against the folder ID when it is read (`crate::learn`) |
//! | `e/x/<f>/<record hash>` | a loss, at a read or write holder: the envelope of the version of a file that went (`crate::losses`) |
//! | `e/o/<f>/<record hash>` | when and how it went (`crate::losses`, `rows`) |
//! | `e/d/<f>/<record hash>` | a version of a file that came within the last hour, or whose chunks have not all come: when (the same) |
//! | `e/q/<f>/<number>` | a large change, by its number (8 bytes): 1 (the format), when it began, as `crate::losses` stores a time (20 bytes), and, once it is over, when it ended by the wall clock (8 bytes) |
//! | `e/y/<f>` | what those times are counted by: 1 (the format), how long the device ran with the folder open, in microseconds (8 bytes), the days counted (4 bytes), the date of the last (8 bytes) and how long it had run then (8 bytes), and the last large change's number (8 bytes) |
//! | `e/probe` | the resume probe's last write (empty) |
//! | `w/…` | the harness's, never the engine's |
//!
//! Each `e/o`, `e/d`, `e/q` and `e/y` row is stored twice over, one after the other, so
//! that a damaged one is known.
//!
//! No secret is stored (`keys.md` 8.2: phase 0 stores none): the device seed
//! and the folder keys come from the config at every start. The store is
//! trusted to keep what it is given, not for its authenticity: every record
//! and base it returns is checked again when the folder opens (TM-9), and an
//! entry that does not decode is counted, never a panic.
//!
//! # Durability comes at the handler's commit
//!
//! What a handler stages here becomes durable at its one commit, before it
//! sends anything that carries a record or a chunk (`protocol.md` 4.5,
//! "Durability before transmission"; the `work` module). The runtime's
//! storage stages atomically, so a failed commit leaves nothing of the
//! handler, and the index undoes its own changes ([`licketysync_index::Pending`]).

use std::collections::BTreeSet;

use licketysync_index::{ChangeSet, PeerState, Place, Stored, StoredMeta};
use licketysync_keys::records::SignedRecord;
use licketysync_keys::{CipherHash, DeviceId, FolderId, PathTag, RecordHash, WriterId};

use crate::runtime::{Storage, StorageError};

/// The prefix of every record held.
pub(crate) const RECORDS: &[u8] = b"e/r/";
/// The prefix of every arrival kept.
const ARRIVALS: &[u8] = b"e/a/";
/// The prefix of every record kept only as a base.
const BASE_ONLY: &[u8] = b"e/b/";
/// The prefix of every base slot.
const SLOTS: &[u8] = b"e/s/";
/// The prefix of every folder's metadata.
const META: &[u8] = b"e/m/";
/// The prefix of every record or base that an open dropped.
const DROPPED: &[u8] = b"e/n/";
/// The prefix of every per-peer state.
const PEERS: &[u8] = b"e/p/";
/// The prefix of every stored chunk blob.
const CHUNKS: &[u8] = b"e/c/";
/// The prefix of every stored-chunk marker.
const HELD: &[u8] = b"e/h/";
/// The prefix of every pending free.
const FREES: &[u8] = b"e/f/";
/// The prefix of every entry of a file on the disk.
const ENTRIES: &[u8] = b"e/l/";
/// The prefix of every folder's trust in its stamps.
const TRUST: &[u8] = b"e/v/";
/// The prefix of every folder's tags.
const TAGS: &[u8] = b"e/u/";
/// The prefix of every folder's verification key.
const VERIFYING: &[u8] = b"e/k/";
/// The prefix of every loss's envelope.
pub(crate) const LOST: &[u8] = b"e/x/";
/// The prefix of when and how each went.
pub(crate) const LOSSES: &[u8] = b"e/o/";
/// The prefix of every version that came lately.
pub(crate) const CAME: &[u8] = b"e/d/";
/// The prefix of every large change.
pub(crate) const LARGE: &[u8] = b"e/q/";
/// The prefix of every folder's time that ran.
const RAN: &[u8] = b"e/y/";
/// The resume probe's key.
pub(crate) const PROBE: &[u8] = b"e/probe";

pub(crate) fn prefix(kind: &[u8], folder: &FolderId) -> Vec<u8> {
    let mut key = Vec::with_capacity(kind.len() + 33 + 64);
    key.extend_from_slice(kind);
    key.extend_from_slice(folder.as_bytes());
    key.push(b'/');
    key
}

pub(crate) fn key_of(kind: &[u8], folder: &FolderId, id: &[u8]) -> Vec<u8> {
    let mut key = prefix(kind, folder);
    key.extend_from_slice(id);
    key
}

/// `e/r/<f>/<record hash>`.
pub(crate) fn record_key(folder: &FolderId, hash: &RecordHash) -> Vec<u8> {
    key_of(RECORDS, folder, hash.as_bytes())
}

/// `e/c/<f>/<cipher hash>`.
pub(crate) fn chunk_key(folder: &FolderId, hash: &CipherHash) -> Vec<u8> {
    key_of(CHUNKS, folder, hash.as_bytes())
}

/// `e/h/<f>/<cipher hash>`.
pub(crate) fn held_key(folder: &FolderId, hash: &CipherHash) -> Vec<u8> {
    key_of(HELD, folder, hash.as_bytes())
}

/// `e/f/<f>/<cipher hash>`.
pub(crate) fn free_key(folder: &FolderId, hash: &CipherHash) -> Vec<u8> {
    key_of(FREES, folder, hash.as_bytes())
}

fn slot_key(folder: &FolderId, tag: &PathTag, place: &Place) -> Vec<u8> {
    let mut id = tag.as_bytes().to_vec();
    match place {
        Place::Path => id.push(0),
        Place::Copy(name) => {
            id.push(1);
            id.extend_from_slice(name.as_bytes());
        }
    }
    key_of(SLOTS, folder, &id)
}

/// `e/m/<f>`.
pub(crate) fn meta_key(folder: &FolderId) -> Vec<u8> {
    let mut key = META.to_vec();
    key.extend_from_slice(folder.as_bytes());
    key
}

/// `e/l/<f>/<path>`.
pub(crate) fn entry_key(folder: &FolderId, path: &str) -> Vec<u8> {
    key_of(ENTRIES, folder, path.as_bytes())
}

/// `e/v/<f>`.
pub(crate) fn trust_key(folder: &FolderId) -> Vec<u8> {
    let mut key = TRUST.to_vec();
    key.extend_from_slice(folder.as_bytes());
    key
}

/// `e/u/<f>`.
pub(crate) fn tags_key(folder: &FolderId) -> Vec<u8> {
    let mut key = TAGS.to_vec();
    key.extend_from_slice(folder.as_bytes());
    key
}

/// `e/k/<f>`.
pub(crate) fn verifying_key(folder: &FolderId) -> Vec<u8> {
    let mut key = VERIFYING.to_vec();
    key.extend_from_slice(folder.as_bytes());
    key
}

/// `e/x/<f>/<record hash>`.
pub(crate) fn lost_key(folder: &FolderId, hash: &RecordHash) -> Vec<u8> {
    key_of(LOST, folder, hash.as_bytes())
}

/// `e/y/<f>`.
pub(crate) fn ran_key(folder: &FolderId) -> Vec<u8> {
    let mut key = RAN.to_vec();
    key.extend_from_slice(folder.as_bytes());
    key
}

/// Whether the store holds a record of the folder.
pub(crate) fn holds_records(
    storage: &dyn Storage,
    folder: &FolderId,
) -> Result<bool, StorageError> {
    let found = storage.scan_from(&prefix(RECORDS, folder), None, 1)?;
    Ok(!found.is_empty())
}

fn u64_at(bytes: &[u8], i: usize) -> Option<u64> {
    let raw: [u8; 8] = bytes.get(i * 8..i * 8 + 8)?.try_into().ok()?;
    Some(u64::from_be_bytes(raw))
}

fn encode_meta(m: &StoredMeta) -> Vec<u8> {
    let mut out = [m.hw, m.next_seq, m.epoch].map(u64::to_be_bytes).concat();
    if let Some(writer) = &m.writer {
        out.extend_from_slice(writer.as_bytes());
        out.extend_from_slice(&m.wrote.to_be_bytes());
    }
    out.extend(m.last_signed_us.into_iter().flat_map(u64::to_be_bytes));
    out
}

fn decode_meta(bytes: &[u8]) -> Option<StoredMeta> {
    // With no writer ID and with one, each with and without the last reading.
    let (writer, signed) = match bytes.len() {
        24 => (false, None),
        32 => (false, Some(3)),
        64 => (true, None),
        72 => (true, Some(8)),
        _ => return None,
    };
    let last_signed_us = signed.and_then(|i| u64_at(bytes, i));
    let wrote = writer.then(|| u64_at(bytes, 7)).flatten().unwrap_or(0);
    let writer = writer.then(|| bytes.get(24..56).and_then(WriterId::from_slice));
    Some(StoredMeta {
        writer: writer.flatten(),
        wrote,
        hw: u64_at(bytes, 0)?,
        next_seq: u64_at(bytes, 1)?,
        epoch: u64_at(bytes, 2)?,
        last_signed_us,
    })
}

fn encode_peer(p: &PeerState) -> Vec<u8> {
    let mut out: Vec<u8> = [
        p.epoch,
        p.cursor,
        p.round_ended_us,
        p.names_window_us,
        p.names,
    ]
    .iter()
    .flat_map(|n| n.to_be_bytes())
    .collect();
    out.push(u8::from(p.caught_up));
    out
}

fn decode_peer(bytes: &[u8]) -> Option<PeerState> {
    (bytes.len() == 41).then_some(())?;
    Some(PeerState {
        epoch: u64_at(bytes, 0)?,
        cursor: u64_at(bytes, 1)?,
        round_ended_us: u64_at(bytes, 2)?,
        names_window_us: u64_at(bytes, 3)?,
        names: u64_at(bytes, 4)?,
        caught_up: match bytes.get(40)? {
            0 => false,
            1 => true,
            _ => return None,
        },
    })
}

/// What a start reads of one folder: the index's stored state, the chunks
/// pending a free, and whether anything was stored at all.
#[derive(Debug, Default)]
pub(crate) struct Loaded {
    pub(crate) stored: Stored,
    pub(crate) pending_free: BTreeSet<CipherHash>,
    /// Some key of the folder's index was found: it was created before.
    pub(crate) existed: bool,
}

/// The suffix of `key` after `start`, if `key` has it.
pub(crate) fn suffix<'a>(key: &'a [u8], start: &[u8]) -> Option<&'a [u8]> {
    key.get(start.len()..)
}

/// The record hash that `key` ends in after `start`; of one that ends in none,
/// what stands for it, the same at every start.
fn hash_in(key: &[u8], start: &[u8]) -> RecordHash {
    let mut hash = [0; 32];
    let end = suffix(key, start).unwrap_or_default();
    hash.iter_mut().zip(end).for_each(|(to, from)| *to = *from);
    RecordHash(hash)
}

/// Everything committed (and staged) under the folder's prefixes, for
/// [`licketysync_index::Index::open`]. An entry that does not decode, a
/// record whose key is not its hash included, is left out and counted in
/// `Stored::undecodable`, or, a record or base, named in `Stored::unreadable`
/// (gap G6).
///
/// # Errors
/// The storage's own error when it cannot be read.
pub(crate) fn load(storage: &dyn Storage, folder: &FolderId) -> Result<Loaded, StorageError> {
    let mut out = Loaded::default();
    let mut bad = 0usize;
    let start = prefix(RECORDS, folder);
    for (key, value) in storage.scan(&start)? {
        out.existed = true;
        let record = value
            .get(8..)
            .and_then(|env| SignedRecord::from_bytes(env).ok())
            .filter(|r| suffix(&key, &start) == Some(r.hash().as_bytes().as_slice()));
        match (record, u64_at(&value, 0)) {
            (Some(r), Some(seq)) => out.stored.records.push((r, seq)),
            _ => out.stored.unreadable.push(hash_in(&key, &start)),
        }
    }
    let start = prefix(ARRIVALS, folder);
    for (key, value) in storage.scan(&start)? {
        out.existed = true;
        let hash = suffix(&key, &start).and_then(RecordHash::from_slice);
        match (
            hash,
            (value.len() == 8).then(|| u64_at(&value, 0)).flatten(),
        ) {
            (Some(h), Some(a)) => out.stored.arrivals.push((h, a)),
            _ => bad += 1,
        }
    }
    let start = prefix(BASE_ONLY, folder);
    for (key, value) in storage.scan(&start)? {
        out.existed = true;
        match SignedRecord::from_bytes(&value)
            .ok()
            .filter(|r| suffix(&key, &start) == Some(r.hash().as_bytes().as_slice()))
        {
            Some(r) => out.stored.base_only.push(r),
            None => out.stored.unreadable.push(hash_in(&key, &start)),
        }
    }
    let start = prefix(SLOTS, folder);
    for (key, value) in storage.scan(&start)? {
        out.existed = true;
        let slot = suffix(&key, &start).and_then(|id| {
            let tag = PathTag::from_slice(id.get(..32)?)?;
            let place = match id.get(32..)? {
                [0] => Place::Path,
                [1, name @ ..] => Place::Copy(String::from_utf8(name.to_vec()).ok()?),
                _ => return None,
            };
            Some((tag, place))
        });
        match (slot, RecordHash::from_slice(&value)) {
            (Some(slot), Some(h)) => out.stored.bases.push((slot, h)),
            _ => bad += 1,
        }
    }
    if let Some(bytes) = storage.get(&meta_key(folder))? {
        out.existed = true;
        match decode_meta(&bytes) {
            Some(m) => out.stored.meta = Some(m),
            None => bad += 1,
        }
    }
    let start = prefix(DROPPED, folder);
    for (key, _) in storage.scan(&start)? {
        out.existed = true;
        match suffix(&key, &start).and_then(RecordHash::from_slice) {
            Some(h) => out.stored.failed.push(h),
            None => bad += 1,
        }
    }
    let start = prefix(PEERS, folder);
    for (key, value) in storage.scan(&start)? {
        out.existed = true;
        let device = suffix(&key, &start).and_then(DeviceId::from_slice);
        match (device, decode_peer(&value)) {
            (Some(d), Some(p)) => out.stored.peers.push((d, p)),
            _ => bad += 1,
        }
    }
    let start = prefix(FREES, folder);
    for (key, _) in storage.scan(&start)? {
        match suffix(&key, &start).and_then(CipherHash::from_slice) {
            Some(h) => {
                out.pending_free.insert(h);
            }
            None => bad += 1,
        }
    }
    out.stored.undecodable = bad;
    Ok(out)
}

/// The cipher hashes of every chunk marked stored for the folder. A marker
/// key whose suffix is not 32 bytes is no chunk of this layout and is left
/// out (it counts as not stored, so the chunk is fetched again).
///
/// # Errors
/// The storage's own error when it cannot be read.
pub(crate) fn load_stored_chunks(
    storage: &dyn Storage,
    folder: &FolderId,
) -> Result<BTreeSet<CipherHash>, StorageError> {
    let start = prefix(HELD, folder);
    Ok(storage
        .scan(&start)?
        .into_iter()
        .filter_map(|(key, _)| CipherHash::from_slice(suffix(&key, &start)?))
        .collect())
}

/// Stages one transaction's change set, and the chunks it left unnamed onto
/// the pending-free list, in the store's order (the records, then the
/// metadata with the base slots and the per-peer state, then the removals),
/// although the runtime's store stages atomically and the order matters only
/// to one that does not (`protocol.md` 4.7 item 1).
///
/// # Errors
/// The storage's error: nothing more is staged then, and the handler rolls
/// back.
pub(crate) fn stage_changes(
    storage: &mut dyn Storage,
    folder: &FolderId,
    changes: &ChangeSet,
) -> Result<(), StorageError> {
    for (record, seq) in &changes.put {
        let mut value = seq.to_be_bytes().to_vec();
        value.extend_from_slice(&record.to_bytes());
        storage.put(&record_key(folder, &record.hash()), &value)?;
    }
    for (hash, arrival) in &changes.arrivals {
        storage.put(
            &key_of(ARRIVALS, folder, hash.as_bytes()),
            &arrival.to_be_bytes(),
        )?;
    }
    for record in &changes.base_only_put {
        storage.put(
            &key_of(BASE_ONLY, folder, record.hash().as_bytes()),
            &record.to_bytes(),
        )?;
    }
    if let Some(meta) = &changes.meta {
        storage.put(&meta_key(folder), &encode_meta(meta))?;
    }
    for (hash, noted) in &changes.failed {
        let key = key_of(DROPPED, folder, hash.as_bytes());
        if *noted {
            storage.put(&key, &[])?;
        } else {
            storage.delete(&key)?;
        }
    }
    for ((tag, place), record) in &changes.bases {
        let key = slot_key(folder, tag, place);
        match record {
            Some(h) => storage.put(&key, h.as_bytes())?,
            None => storage.delete(&key)?,
        }
    }
    for (device, state) in &changes.peers {
        let key = key_of(PEERS, folder, device.as_bytes());
        match state {
            Some(p) => storage.put(&key, &encode_peer(p))?,
            None => storage.delete(&key)?,
        }
    }
    for hash in &changes.freed {
        storage.put(&free_key(folder, hash), &[])?;
    }
    for hash in &changes.remove {
        storage.delete(&record_key(folder, hash))?;
        storage.delete(&key_of(ARRIVALS, folder, hash.as_bytes()))?;
    }
    for hash in &changes.base_only_remove {
        storage.delete(&key_of(BASE_ONLY, folder, hash.as_bytes()))?;
    }
    Ok(())
}

/// Stages one chunk blob and its marker.
///
/// # Errors
/// The storage's error: nothing more is staged then.
pub(crate) fn stage_chunk(
    storage: &mut dyn Storage,
    folder: &FolderId,
    hash: &CipherHash,
    blob: &[u8],
) -> Result<(), StorageError> {
    storage.put(&chunk_key(folder, hash), blob)?;
    storage.put(&held_key(folder, hash), &[])
}

/// Stages the deletion of one chunk blob and its marker.
///
/// # Errors
/// The storage's error.
pub(crate) fn stage_chunk_delete(
    storage: &mut dyn Storage,
    folder: &FolderId,
    hash: &CipherHash,
) -> Result<(), StorageError> {
    storage.delete(&chunk_key(folder, hash))?;
    storage.delete(&held_key(folder, hash))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    clippy::assert_is_empty,
    reason = "test code"
)]
mod tests {
    use super::*;
    use crate::testkit::{FakeStorage, signed_record};

    fn changes() -> ChangeSet {
        let r1 = signed_record(1);
        let r2 = signed_record(2);
        let tag = PathTag([4; 32]);
        ChangeSet {
            put: vec![(r1.clone(), 1), (r2.clone(), 2)],
            arrivals: vec![(r1.hash(), 11)],
            base_only_put: vec![signed_record(3)],
            bases: vec![
                ((tag, Place::Path), Some(r1.hash())),
                ((tag, Place::Copy("a (1)".into())), Some(r2.hash())),
            ],
            meta: Some(StoredMeta {
                hw: 7,
                next_seq: 3,
                epoch: 9,
                last_signed_us: Some(12),
                writer: Some(WriterId([8; 32])),
                wrote: 6,
            }),
            failed: vec![(RecordHash([2; 32]), true)],
            peers: vec![(
                DeviceId([5; 32]),
                Some(PeerState {
                    epoch: 1,
                    cursor: 2,
                    round_ended_us: 3,
                    caught_up: true,
                    names_window_us: 4,
                    names: 5,
                }),
            )],
            freed: vec![CipherHash([6; 32])],
            ..ChangeSet::default()
        }
    }

    #[test]
    fn a_change_set_loads_back_as_the_stored_state() {
        let f = FolderId([9; 32]);
        let mut s = FakeStorage::default();
        let c = changes();
        stage_changes(&mut s, &f, &c).unwrap();
        s.commit().unwrap();
        let loaded = load(&s, &f).unwrap();
        assert!(loaded.existed);
        let mut records = loaded.stored.records.clone();
        records.sort_by_key(|(_, seq)| *seq);
        assert_eq!(records, c.put);
        assert_eq!(loaded.stored.base_only, c.base_only_put);
        let mut bases = loaded.stored.bases.clone();
        bases.sort();
        let mut want: Vec<_> = c
            .bases
            .iter()
            .map(|(s, h)| (s.clone(), h.unwrap()))
            .collect();
        want.sort();
        assert_eq!(bases, want);
        assert_eq!(loaded.stored.meta, c.meta);
        assert_eq!(loaded.stored.arrivals, c.arrivals);
        assert_eq!(loaded.stored.failed, [RecordHash([2; 32])]);
        assert_eq!(
            loaded.stored.peers,
            vec![(c.peers[0].0, c.peers[0].1.unwrap())]
        );
        assert_eq!(loaded.pending_free.len(), 1);
        assert_eq!(loaded.stored.undecodable, 0);
        assert!(!load(&s, &FolderId([8; 32])).unwrap().existed);
    }

    #[test]
    fn removals_and_cleared_slots_go_and_bad_entries_are_counted() {
        let f = FolderId([9; 32]);
        let mut s = FakeStorage::default();
        let c = changes();
        stage_changes(&mut s, &f, &c).unwrap();
        let later = ChangeSet {
            remove: vec![c.put[0].0.hash()],
            base_only_remove: vec![c.base_only_put[0].hash()],
            bases: vec![(c.bases[1].0.clone(), None)],
            peers: vec![(c.peers[0].0, None)],
            failed: vec![(RecordHash([2; 32]), false)],
            ..ChangeSet::default()
        };
        stage_changes(&mut s, &f, &later).unwrap();
        // A record under another hash's key, a short value, garbage.
        let r = signed_record(4);
        let mut v = 1u64.to_be_bytes().to_vec();
        v.extend_from_slice(&r.to_bytes());
        s.put(&record_key(&f, &RecordHash([0; 32])), &v).unwrap();
        s.put(&record_key(&f, &RecordHash([1; 32])), b"x").unwrap();
        s.put(&meta_key(&FolderId([7; 32])), b"short").unwrap();
        s.commit().unwrap();
        let loaded = load(&s, &f).unwrap();
        assert_eq!(loaded.stored.records.len(), 1);
        assert!(loaded.stored.arrivals.is_empty(), "removed with its record");
        assert!(loaded.stored.base_only.is_empty());
        assert_eq!(loaded.stored.bases.len(), 1);
        assert!(loaded.stored.peers.is_empty());
        assert!(loaded.stored.failed.is_empty());
        let unreadable = [RecordHash([0; 32]), RecordHash([1; 32])];
        assert_eq!(loaded.stored.unreadable, unreadable);
        assert_eq!(loaded.stored.undecodable, 0);
        assert_eq!(load(&s, &FolderId([7; 32])).unwrap().stored.undecodable, 1);
    }

    #[test]
    fn a_peer_state_loads_back_whether_or_not_its_last_round_was_caught_up() {
        // The layout: the per-peer state ends with "caught up (1 byte)",
        // either value of which loads back as staged.
        let f = FolderId([9; 32]);
        for caught_up in [false, true] {
            let state = PeerState {
                epoch: 1,
                cursor: 2,
                round_ended_us: 3,
                caught_up,
                names_window_us: 4,
                names: 5,
            };
            let mut s = FakeStorage::default();
            let c = ChangeSet {
                peers: vec![(DeviceId([5; 32]), Some(state))],
                ..ChangeSet::default()
            };
            stage_changes(&mut s, &f, &c).unwrap();
            s.commit().unwrap();
            let loaded = load(&s, &f).unwrap();
            assert_eq!(
                loaded.stored.peers,
                vec![(DeviceId([5; 32]), state)],
                "caught up: {caught_up}"
            );
            assert_eq!(loaded.stored.undecodable, 0, "caught up: {caught_up}");
        }
    }

    #[test]
    fn every_kind_of_entry_that_does_not_decode_is_counted_once() {
        // Gap G6: an entry that does not decode is counted in
        // `Stored::undecodable`, or named in `Stored::unreadable`, and left out,
        // whatever its kind; one of each kind counts one each, alone or all
        // together.
        let f = FolderId([9; 32]);
        let mut slot = [4u8; 32].to_vec();
        slot.push(2); // a place that is neither the path (0) nor a copy (1)
        let mut peer = vec![0u8; 40];
        peer.push(2); // caught up neither 0 nor 1
        let bad: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (record_key(&f, &RecordHash([1; 32])), b"x".to_vec()),
            (key_of(BASE_ONLY, &f, &[2; 32]), signed_record(1).to_bytes()),
            (key_of(SLOTS, &f, &slot), [3; 32].to_vec()),
            (meta_key(&f), b"short".to_vec()),
            (key_of(ARRIVALS, &f, &[6; 32]), b"short".to_vec()),
            (key_of(ARRIVALS, &f, b"short"), [0u8; 8].to_vec()),
            (key_of(DROPPED, &f, b"short"), Vec::new()),
            (key_of(PEERS, &f, &[5; 32]), peer),
            (key_of(FREES, &f, b"short"), Vec::new()),
        ];
        let load_of = |entries: &[(Vec<u8>, Vec<u8>)]| {
            let mut s = FakeStorage::default();
            for (key, value) in entries {
                s.put(key, value).unwrap();
            }
            s.commit().unwrap();
            load(&s, &f).unwrap()
        };
        let counted = |l: &Loaded| l.stored.undecodable + l.stored.unreadable.len();
        for entry in &bad {
            let loaded = load_of(core::slice::from_ref(entry));
            assert_eq!(counted(&loaded), 1, "{:?}", entry.0);
            assert!(loaded.stored.failed.is_empty());
            assert!(loaded.stored.records.is_empty() && loaded.stored.base_only.is_empty());
            assert!(loaded.stored.bases.is_empty() && loaded.stored.peers.is_empty());
            assert!(loaded.stored.meta.is_none() && loaded.pending_free.is_empty());
        }
        let all = load_of(&bad);
        assert_eq!(counted(&all), bad.len());
        // A record whose key ends in no hash has one all the same.
        let odd = |end: &[u8]| {
            let row = (key_of(RECORDS, &f, end), b"x".to_vec());
            load_of(&[row]).stored.unreadable
        };
        let mut short = [0; 32];
        short[..5].copy_from_slice(b"short");
        assert_eq!(odd(b"short"), [RecordHash(short)]);
        assert_eq!(odd(&[7; 40]), [RecordHash([7; 32])]);
        // Metadata decodes with no writer ID and with one, each before and
        // after a watermark was signed; of any other length it does not.
        let whole = [24, 32, 64, 72];
        for (len, decodes) in (0..80).map(|n| (n, whole.contains(&n))) {
            let loaded = load_of(&[(meta_key(&f), vec![0u8; len])]);
            assert_eq!(loaded.stored.meta.is_some(), decodes, "{len}");
            assert_eq!(loaded.stored.undecodable, usize::from(!decodes), "{len}");
            let writer = loaded.stored.meta.and_then(|m| m.writer);
            assert_eq!(writer.is_some(), len == 64 || len == 72, "{len}");
        }
    }

    #[test]
    fn a_folder_holding_only_pending_frees_did_not_exist_and_any_other_row_means_it_did() {
        // The folder's index was created before when any key of it is found;
        // pending frees are chunks' business, not the index's, so they alone
        // say nothing: the folder is created afresh and its frees are kept.
        let f = FolderId([9; 32]);
        let load_of = |entries: &[(Vec<u8>, Vec<u8>)]| {
            let mut s = FakeStorage::default();
            for (key, value) in entries {
                s.put(key, value).unwrap();
            }
            s.commit().unwrap();
            load(&s, &f).unwrap()
        };
        let free = (free_key(&f, &CipherHash([6; 32])), Vec::new());
        let loaded = load_of(core::slice::from_ref(&free));
        assert!(!loaded.existed, "only frees");
        assert_eq!(loaded.pending_free, BTreeSet::from([CipherHash([6; 32])]));
        assert_eq!(loaded.stored.undecodable, 0);
        // A bad free row among them counts and still does not make it exist.
        let bad_free = (key_of(FREES, &f, b"short"), Vec::new());
        let loaded = load_of(&[free.clone(), bad_free]);
        assert!(!loaded.existed, "frees, one bad");
        assert_eq!(loaded.pending_free.len(), 1);
        assert_eq!(loaded.stored.undecodable, 1);
        // One bad row of each other kind makes it exist, frees kept.
        let mut slot = [4u8; 32].to_vec();
        slot.push(2);
        let others = vec![
            (
                "record",
                (record_key(&f, &RecordHash([1; 32])), b"x".to_vec()),
            ),
            (
                "base only",
                (key_of(BASE_ONLY, &f, &[2; 32]), b"x".to_vec()),
            ),
            ("slot", (key_of(SLOTS, &f, &slot), [3; 32].to_vec())),
            ("meta", (meta_key(&f), b"short".to_vec())),
            (
                "arrival",
                (key_of(ARRIVALS, &f, &[6; 32]), b"short".to_vec()),
            ),
            ("peer", (key_of(PEERS, &f, &[5; 32]), b"x".to_vec())),
        ];
        for (kind, row) in others {
            let loaded = load_of(&[free.clone(), row]);
            assert!(loaded.existed, "a bad {kind} row");
            let bad = loaded.stored.undecodable + loaded.stored.unreadable.len();
            assert_eq!(bad, 1, "a bad {kind} row");
            assert_eq!(loaded.pending_free.len(), 1, "a bad {kind} row");
        }
    }

    #[test]
    fn the_layout_keeps_folders_and_kinds_apart() {
        let (f, g) = (FolderId([1; 32]), FolderId([2; 32]));
        let c = CipherHash([3; 32]);
        assert_ne!(chunk_key(&f, &c), held_key(&f, &c));
        assert_ne!(chunk_key(&f, &c), chunk_key(&g, &c));
        assert_ne!(free_key(&f, &c), held_key(&f, &c));
        assert!(!PROBE.starts_with(b"w/"));
        let mut s = FakeStorage::default();
        stage_chunk(&mut s, &f, &c, b"blob").unwrap();
        s.put(b"e/h/short", &[]).unwrap();
        s.commit().unwrap();
        assert_eq!(load_stored_chunks(&s, &f).unwrap().len(), 1);
        stage_chunk_delete(&mut s, &f, &c).unwrap();
        s.commit().unwrap();
        assert!(load_stored_chunks(&s, &f).unwrap().is_empty());
    }
}
