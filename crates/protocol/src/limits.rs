// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Every size, count and interval of `protocol.md` section 5's table and of its
//! messages, in one place; the caps of LAN discovery's own tables (3.7) are
//! beside them in [`crate::lan`]. Every
//! peer-controlled length or count is checked against one of these before the
//! bytes behind it are allocated (TM-2), and every per-connection table is
//! bounded by one of them (`protocol.md` section 5, "Limits are per
//! connection"; TM-22). None grows with the number of writers in a folder.
//! The intervals are the spec's; the simulator may scale them,
//! both sides alike, through [`crate::connection::Timing`].
//!
//! Counters (`protocol.md` 4.4, "Dots and counters") are microseconds since the
//! Unix epoch, so every bound on them (the counter ceiling, the clock floor's
//! cap, the deletion horizon, the slack of a stored high-water mark) is given
//! here in microseconds. No bound here judges a record or a peer by a clock:
//! the deletion horizon decides only when a write holder signs a watermark
//! (4.4, "Expiry by the watermark").

use core::ops::RangeInclusive;
use core::time::Duration;

// Section 2: frames.

/// The limit on every frame received before the peer's `DeviceProof` has
/// verified (its Hello, its `DeviceProof` or a Close), and on anything sent
/// before the peer's Hello has arrived.
pub const PRE_HELLO_LIMIT: u32 = 65_536;
/// The smallest `max_message_size` a Hello may advertise; smaller is
/// `Close(LIMIT_TOO_SMALL)`.
pub const MIN_MESSAGE_SIZE: u32 = 8_388_608;
/// What a device advertises unless configured otherwise.
pub const DEFAULT_MESSAGE_SIZE: u32 = 16_777_216;
/// The largest value a Hello may advertise; larger is treated as this value.
pub const MAX_MESSAGE_SIZE: u32 = 67_108_864;
/// The largest Protocol Buffers field number any decoder accepts, 2^29 − 1:
/// a larger one is malformed, so that every implementation judges a signed
/// body alike (`protocol.md` section 2).
pub const MAX_FIELD_NUMBER: u32 = (1 << 29) - 1;
/// `MAX_INDEX_RECORD_BYTES`: the largest encoded `SignedRecord`; a larger one
/// is malformed at parse, before any duplicate check (the keys crate's bound).
pub const MAX_INDEX_RECORD_BYTES: usize = licketysync_keys::records::MAX_INDEX_RECORD_BYTES;

// Section 3: transport and handshake.

/// `MAX_SEND_QUEUE`: the unsent bytes a connection may hold. A side hands its
/// next frame (any but Close) to the transport only while the unsent bytes
/// plus that frame stay below it, a push that does not fit is dropped, and a
/// chunk request dispatched with half of it unsent is answered `CHUNK_BUSY`
/// (`protocol.md` 3.1, 4.6).
pub const MAX_SEND_QUEUE: usize = 128 << 20;
/// `MAX_PROOFS_PER_CONNECTION`: `FolderProof`s a verifier accepts on one
/// connection; one more is `Close(PROTOCOL_ERROR)` (3.5 step 1).
pub const MAX_PROOFS_PER_CONNECTION: usize = 256;
/// `MAX_OPEN_FOLDERS_PER_CONNECTION`: a proof that would open one more folder
/// on the connection is answered REJECTED (3.5 step 6).
pub const MAX_OPEN_FOLDERS_PER_CONNECTION: usize = 64;

// Section 4.2: Hello, Close, Unsupported.

/// `Hello.suites`: 1 to this many entries.
pub const MAX_SUITES: usize = 16;
/// `Hello.compressions` and `Hello.hashes`: at most this many entries each.
pub const MAX_LIST_ENTRIES: usize = 32;
/// A `compressions` or `hashes` entry: `[a-z0-9-]{1,20}`, so that
/// `compression:<c>` and `hash:<h>` fit the feature grammar.
pub const MAX_LIST_ENTRY_BYTES: usize = 20;
/// `Hello.features`: at most this many entries.
pub const MAX_FEATURES: usize = 32;
/// A feature name (section 5): `[a-z0-9:-]{1,32}`.
pub const MAX_FEATURE_NAME_BYTES: usize = 32;
/// `Hello.nonce`: exactly this many bytes.
pub const HELLO_NONCE_LEN: usize = 32;
/// `Hello.libp2p_identity`: exactly this many bytes, an Ed25519 public key.
pub const LIBP2P_IDENTITY_LEN: usize = 32;
/// `Close.detail`: at most this many bytes.
pub const MAX_CLOSE_DETAIL_BYTES: usize = 256;

// Section 4.3: proofs.

/// `DeviceProof.signature`: exactly this many bytes (ML-DSA-65).
pub const DEVICE_SIGNATURE_LEN: usize = licketysync_keys::suite::sizes::ML_DSA_65_SIG;
/// `FolderProof.hint` and `ProofResult.hint`: exactly this many bytes.
pub const HINT_LEN: usize = 32;
/// `FolderProof.nonce`: exactly this many bytes.
pub const PROOF_NONCE_LEN: usize = 24;
/// `FolderProof.sealed`: at least the AEAD tag.
pub const MIN_PROOF_SEALED: usize = 16;
/// `FolderProof.sealed`: at most this many bytes (a full payload seals to 20).
pub const MAX_PROOF_SEALED: usize = 1_024;

// Section 4.4: the index record and the cleanup.

/// The `record_type` of an index record.
pub const INDEX_RECORD_TYPE: u32 = licketysync_keys::records::INDEX_RECORD_TYPE;
/// The `record_type` of a cleanup record.
pub const CLEANUP_RECORD_TYPE: u32 = licketysync_keys::records::CLEANUP_RECORD_TYPE;
/// `IndexRecord.chunks` and `SealedMeta.plain_hashes`: at most this many.
pub const MAX_CHUNKS: usize = 32_768;
/// `MAX_SEALED_BYTES`: an index record's `sealed` at most, 40 + 2^21 =
/// 2 097 192 bytes (`keys.md` 3.4).
pub const MAX_SEALED_BYTES: usize = licketysync_keys::sealed_meta::MAX_INDEX_SEALED_BYTES;
/// A cleanup's `sealed` at most: 40 + 1 024 = 1 064 bytes (`keys.md` 3.4).
pub const MAX_CLEANUP_SEALED_BYTES: usize = licketysync_keys::sealed_meta::MAX_CLEANUP_SEALED_BYTES;
/// `MAX_VECTOR_ENTRIES`: entries in a record's vector, and records a write
/// covers at once (4.4).
pub const MAX_VECTOR_ENTRIES: usize = 32;
/// One day in counter units (microseconds).
pub const DAY_US: u64 = 86_400_000_000;
/// `MAX_COUNTER`, the counter ceiling: the largest counter, 10 000 years of
/// 365.2425 days in microseconds after 1970, a fixed bound that reads no
/// clock (4.4, "The counter ceiling"). Below 2^59, so that no arithmetic on
/// counters can overflow.
pub const MAX_COUNTER: u64 = 315_569_520_000_000_000;
/// `CLOCK_FLOOR_MAX`: the most the clock floor of a new counter may be, half
/// of `MAX_COUNTER`, 5 000 years after 1970 (4.4, "The writer's rule").
pub const CLOCK_FLOOR_MAX: u64 = MAX_COUNTER / 2;
/// `MARK_SLACK`: a stored high-water mark this far above what the records
/// held and the clock floor justify is corrupt (4.4, "Opening a folder"). One
/// day, in microseconds; a check of this device's own store, never of a
/// peer's record.
pub const MARK_SLACK: u64 = DAY_US;
/// `TOMBSTONE_HORIZON`, the deletion horizon: how long a write holder holds a
/// tombstone, tree delete or cleanup, by its wall clock since it arrived
/// there, before it signs a watermark that expires it (4.4, "When a write
/// holder signs one"); the same for every write holder. 365 days, in
/// microseconds.
pub const TOMBSTONE_HORIZON: u64 = 365 * DAY_US;
/// `PEER_NAMES_WINDOW`: the window of `MAX_PEER_NAMES`, by the write
/// holder's wall clock (4.4, 4.5). 30 days, in microseconds.
pub const PEER_NAMES_WINDOW: u64 = 30 * DAY_US;
/// `MAX_REPLACES`: names in an index record's `replaces` (4.4).
pub const MAX_REPLACES: usize = 64;
/// `MAX_CLEANUP_ENTRIES`: names in one cleanup record, across its groups
/// (4.4).
pub const MAX_CLEANUP_ENTRIES: usize = 16_384;
/// `MAX_CLEANUP_GROUPS`: groups in one cleanup record (4.4).
pub const MAX_CLEANUP_GROUPS: usize = 1_024;
/// `MAX_STALE_KNOWN`: stale copies and forgotten records a write holder notes
/// per folder, kept in memory across connections, the oldest dropped first
/// (4.5, "Stale copies").
pub const MAX_STALE_KNOWN: usize = 65_536;
/// The pushes of one folder whose judgements a connection awaits at most:
/// the engine judges every page it is handed, so only an engine that lags
/// this far behind reaches it, and then the counting stops rather than the
/// table grow (TM-22). An implementation's bound, not a constant of section
/// 5.
pub const MAX_PENDING_PUSHES: usize = 4_096;
/// `MAX_NOTE_VERIFICATIONS`: records a write holder verifies for notes per
/// connection per `INDEX_RESYNC_INTERVAL`, one budget shared by every folder
/// open on the connection (4.5, "Stale copies"): about 0.24 s of one core.
pub const MAX_NOTE_VERIFICATIONS: usize = 4_096;
/// `MAX_PEER_NAMES`: records of one peer's that a write holder names, in
/// writes and cleanups, per `PEER_NAMES_WINDOW` by its wall clock (4.4,
/// 4.5).
pub const MAX_PEER_NAMES: u64 = 1_048_576;
/// `SealedMeta.path`: at most this many bytes.
pub const MAX_PATH_BYTES: usize = 4_096;
/// `MAX_NAME_BYTES`: the last component of a conflict copy's name, at most
/// this many bytes (4.4, "What becomes of a conflict copy"): the least of the
/// common file systems' name limits (Linux's count bytes; Windows' and
/// Apple's count characters or UTF-16 units, of which 255 bytes of UTF-8
/// never hold more). One constant for every device, so that every device
/// names a copy alike.
pub const MAX_NAME_BYTES: usize = 255;
/// `MAX_CHUNK_PLAINTEXT`: the largest raw chunk, 4 MiB.
pub const MAX_CHUNK_PLAINTEXT: usize = licketysync_keys::chunk::MAX_CHUNK_PLAINTEXT;
/// `ChunkRef.stored_len` at least: one byte of payload, padded, plus nonce and tag.
pub const MIN_STORED_LEN: usize = licketysync_keys::chunk::MIN_STORED_LEN;
/// `ChunkRef.stored_len` and `ChunkReply.data` at most:
/// `padme(MAX_CHUNK_PLAINTEXT + 5) + 40` = 4 325 416.
pub const MAX_STORED_LEN: usize = licketysync_keys::chunk::MAX_STORED_LEN;

// Section 4.5: index exchange and Status.

/// `MAX_PAGE_RECORDS`: records per `IndexRecords` page or push. It caps
/// `max_records` (0 or above means this) and is the receiver's bound.
pub const MAX_PAGE_RECORDS: usize = 4_096;
/// The floor of a request's `max_records`: a smaller value is served as this.
pub const MIN_PAGE_RECORDS: usize = 64;
/// `MAX_LOCAL_SEQ`: the largest local sequence number, 2^62 (4.5).
pub const MAX_LOCAL_SEQ: u64 = 1 << 62;
/// `RECONCILE_LEAF_MAX`: the most records a subtree holds in leaf form (4.5).
pub const RECONCILE_LEAF_MAX: usize = 64;
/// The bytes of a record's key in the set digests (4.5, "Set digests"): an
/// index record's path tag then its record hash, a cleanup's record hash
/// twice.
pub const KEY_BYTES: usize = 64;
/// The nibbles of a full key: the deepest prefix of the set-digest trie,
/// whose subtree holds at most one record (4.5).
pub const MAX_PREFIX_NIBBLES: usize = 2 * KEY_BYTES;
/// The reconciliation's work list at most: 15 unvisited siblings at each of
/// 128 levels, and the one being visited (4.5, "Reconciling").
pub const MAX_WORK_LIST: usize = 15 * MAX_PREFIX_NIBBLES + 1;
/// `MAX_RECONCILE_PASSES`: reconcile passes in one round (4.5).
pub const MAX_RECONCILE_PASSES: usize = 4;
/// `MAX_PASS_REQUESTS`: `ReconcileRequest`s in one pass (4.5).
pub const MAX_PASS_REQUESTS: usize = 65_536;
/// `PEER_STATE_HORIZON`: per-peer state kept without a round that ended, by
/// the device's wall clock (4.5). 90 days, in microseconds.
pub const PEER_STATE_HORIZON: u64 = 90 * DAY_US;
/// `MAX_PEER_STATES`: per-peer states kept per folder (4.5).
pub const MAX_PEER_STATES: usize = 4_096;
/// `Status.folders`: at most this many.
pub const MAX_STATUS_FOLDERS: usize = 1_024;
/// `Status.device_name`: at most this many bytes.
pub const MAX_DEVICE_NAME_BYTES: usize = 64;

// Section 5: per-connection bounds and intervals.

/// Default `max_requests_in_flight`.
pub const DEFAULT_REQUESTS_IN_FLIGHT: u32 = 64;
/// `MAX_REQUESTS_IN_FLIGHT`: the largest `max_requests_in_flight` a Hello
/// may advertise; a larger one is treated as this (sections 2, 4.2), so a
/// requester never keeps more chunk requests outstanding on a connection
/// whatever the peer advertises, and no device advertises more.
pub const MAX_REQUESTS_IN_FLIGHT: u32 = 1_024;
/// Non-critical types: the set of types already answered with `Unsupported`
/// holds at most this many (every number below the critical bit, a 4 KiB set).
pub const MAX_UNSUPPORTED_TYPES: usize = 32_768;
/// `HELLO_TIMEOUT`: channel up to the peer's Hello and `DeviceProof`.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// `PROOF_TIMEOUT`: the `DeviceProof`s to the first open folder.
pub const PROOF_TIMEOUT: Duration = Duration::from_secs(30);
/// `IDLE_TIMEOUT`: no frame in either direction; also, while unsent bytes
/// remain, the longest a connection may go without delivering one (3.1).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// `STATUS_INTERVAL`.
pub const STATUS_INTERVAL: Duration = Duration::from_secs(30);
/// `REPLY_PAGE_TIMEOUT`: the longest a requester waits for the next part of
/// the reply to its outstanding request, an `IndexRequest` or a
/// `ReconcileRequest` (4.5).
pub const REPLY_PAGE_TIMEOUT: Duration = Duration::from_secs(600);
/// `INDEX_RESYNC_INTERVAL`: the least gap between the starts of owed rounds,
/// per folder per connection (4.5).
pub const INDEX_RESYNC_INTERVAL: Duration = Duration::from_secs(10);
/// `INDEX_REQUEST_MIN_INTERVAL`: a responder serves a folder's
/// `IndexRequest`s and root `ReconcileRequest`s on a connection at most this
/// often, delaying the rest (4.5).
pub const INDEX_REQUEST_MIN_INTERVAL: Duration = Duration::from_secs(1);
/// `CHUNK_BUSY_BACKOFF` at first: no chunk request on a connection for this
/// long after a `CHUNK_BUSY`; also the least wait before the next chunk pass
/// to a peer that answered `CHUNK_NOT_FOUND` (4.6).
pub const CHUNK_BUSY_BACKOFF: Duration = Duration::from_secs(1);
/// The longest `CHUNK_BUSY_BACKOFF` doubles to.
pub const MAX_CHUNK_BUSY_BACKOFF: Duration = Duration::from_secs(64);
/// A change in `chunks_stored` alone sends at most one Status this often per
/// folder per connection (4.5).
pub const STATUS_CHUNKS_INTERVAL: Duration = Duration::from_secs(1);
/// How long a side that sent Close waits before it asks the runtime to close
/// the transport (4.2).
pub const CLOSE_FLUSH: Duration = Duration::from_secs(1);
/// `WATERMARK_CHECK_INTERVAL`: the longest a write holder goes between two
/// checks for a watermark while a folder is open, by monotonic time; it also
/// checks when the folder opens and when the device resumes from sleep
/// (4.4, "When a write holder signs one").
pub const WATERMARK_CHECK_INTERVAL: Duration = Duration::from_secs(3_600);
/// `WATERMARK_INTERVAL`: the least time between two watermarks a write
/// holder signs in a folder, within one opening by a monotonic clock that
/// counts time asleep and across openings by its wall clock (4.4); also, by
/// monotonic time, the least time between two rounds that a change of the
/// greatest watermark owes toward a peer that reports the sealed tier (4.5,
/// "Round owed"). One day.
pub const WATERMARK_INTERVAL: Duration = Duration::from_secs(86_400);
/// `FIRST_WRITE_WAIT`: the longest a write holder waits, after a folder
/// opens, for a round that ends caught up before it writes, by monotonic time
/// (4.4, "The first write after a start").
pub const FIRST_WRITE_WAIT: Duration = Duration::from_secs(60);
/// How often a connection that waits on the transport's send queue (queued
/// frames waiting for room, or a request whose departure from the queue starts
/// its reply deadline) asks to be called again, since the transport drains
/// between handler calls and calls no handler when it has (the spec
/// leaves the poll to the implementation).
pub const SEND_POLL_INTERVAL: Duration = Duration::from_secs(1);

// Section 3.7: LAN discovery.

/// `SYNC_PORT`: the port a device listens on for sync, over QUIC and TCP,
/// unless it is taken. `1-SYNC` on a phone keypad.
pub const SYNC_PORT: u16 = 17_962;
/// `SPARE_SYNC_PORTS`: tried in turn when `SYNC_PORT` is taken, by another
/// account's LicketySync say, before one the system assigns: a firewall's rules
/// can name them.
pub const SPARE_SYNC_PORTS: RangeInclusive<u16> = 17_964..=17_967;
/// `BEACON_PORT`: the UDP port of LAN discovery's broadcast carrier.
pub const BEACON_PORT: u16 = 17_963;
/// `BEACON_INTERVAL`: the time between rounds of beacons on an interface,
/// ± 20 %.
pub const BEACON_INTERVAL: Duration = Duration::from_secs(30);

// The bounds nest as the spec sizes them, checked when the crate compiles.
const _: () = assert!(PRE_HELLO_LIMIT < MIN_MESSAGE_SIZE);
const _: () = assert!(MIN_MESSAGE_SIZE <= DEFAULT_MESSAGE_SIZE);
const _: () = assert!(DEFAULT_MESSAGE_SIZE <= MAX_MESSAGE_SIZE);
const _: () = assert!(MAX_MESSAGE_SIZE as usize <= MAX_SEND_QUEUE);
const _: () = assert!(MAX_PROOFS_PER_CONNECTION == 4 * MAX_OPEN_FOLDERS_PER_CONNECTION);
const _: () = assert!(MIN_PAGE_RECORDS <= MAX_PAGE_RECORDS);
// The largest record fits one page of the smallest limit (section 2).
const _: () = assert!(MAX_INDEX_RECORD_BYTES + 64 < MIN_MESSAGE_SIZE as usize);
// One ChunkReply with the largest chunk always fits (section 2).
const _: () = assert!(MAX_STORED_LEN + 128 < MIN_MESSAGE_SIZE as usize);
// The counter bounds (4.4): the floor's cap below the ceiling, the ceiling
// below 2^59, so that a counter plus any bound here never overflows.
const _: () = assert!(CLOCK_FLOOR_MAX < MAX_COUNTER);
const _: () = assert!(MAX_COUNTER < 1 << 59);
// 10 000 years of 365.2425 days: 3 652 425 days.
const _: () = assert!(MAX_COUNTER == 3_652_425 * DAY_US);
const _: () = assert!(WATERMARK_CHECK_INTERVAL.as_secs() < WATERMARK_INTERVAL.as_secs());
const _: () = assert!(WATERMARK_INTERVAL.as_secs() * 1_000_000 == DAY_US);
const _: () = assert!(MAX_REPLACES >= 2 * MAX_VECTOR_ENTRIES);
const _: () = assert!(MAX_WORK_LIST == 1_921);
const _: () = assert!(MAX_UNSUPPORTED_TYPES == 1 << 15);
const _: () = assert!(DEFAULT_REQUESTS_IN_FLIGHT <= MAX_REQUESTS_IN_FLIGHT);

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
mod tests {
    use super::*;

    #[test]
    fn the_constants_are_the_specs() {
        assert_eq!(PRE_HELLO_LIMIT, 65_536);
        assert_eq!(MIN_MESSAGE_SIZE, 8 << 20);
        assert_eq!(DEFAULT_MESSAGE_SIZE, 16 << 20);
        assert_eq!(MAX_MESSAGE_SIZE, 64 << 20);
        assert_eq!(MAX_INDEX_RECORD_BYTES, 4_000_000);
        assert_eq!(MAX_FIELD_NUMBER, 536_870_911);
        assert_eq!(MAX_SEND_QUEUE, 134_217_728);
        assert_eq!(MAX_SEALED_BYTES, 2_097_192);
        assert_eq!(MAX_NAME_BYTES, 255);
        assert_eq!(MAX_CLEANUP_SEALED_BYTES, 1_064);
        assert_eq!(MAX_STORED_LEN, 4_325_416);
        assert_eq!(MIN_STORED_LEN, 46);
        assert_eq!(MAX_CHUNK_PLAINTEXT, 4_194_304);
        assert_eq!(INDEX_RECORD_TYPE, 16);
        assert_eq!(CLEANUP_RECORD_TYPE, 17);
        assert_eq!(MAX_VECTOR_ENTRIES, 32);
        assert_eq!(MAX_COUNTER, 315_569_520_000_000_000);
        assert_eq!(CLOCK_FLOOR_MAX, 157_784_760_000_000_000);
        assert_eq!(MARK_SLACK, 86_400_000_000);
        assert_eq!(TOMBSTONE_HORIZON, 31_536_000_000_000);
        assert_eq!(PEER_NAMES_WINDOW, 2_592_000_000_000);
        assert_eq!(WATERMARK_CHECK_INTERVAL.as_secs(), 3_600);
        assert_eq!(WATERMARK_INTERVAL.as_secs(), 86_400);
        assert_eq!(FIRST_WRITE_WAIT.as_secs(), 60);
        assert_eq!(MAX_REPLACES, 64);
        assert_eq!(MAX_CLEANUP_ENTRIES, 16_384);
        assert_eq!(MAX_CLEANUP_GROUPS, 1_024);
        assert_eq!(MAX_STALE_KNOWN, 65_536);
        assert_eq!(MAX_NOTE_VERIFICATIONS, 4_096);
        assert_eq!(MAX_PEER_NAMES, 1_048_576);
        assert_eq!(MAX_LOCAL_SEQ, 1 << 62);
        assert_eq!(RECONCILE_LEAF_MAX, 64);
        assert_eq!(MAX_RECONCILE_PASSES, 4);
        assert_eq!(MAX_PASS_REQUESTS, 65_536);
        assert_eq!(PEER_STATE_HORIZON, 90 * 86_400_000_000);
        assert_eq!(MAX_PEER_STATES, 4_096);
        assert_eq!(MAX_WORK_LIST, 1_921);
        assert_eq!(MAX_PREFIX_NIBBLES, 128);
        assert_eq!(REPLY_PAGE_TIMEOUT.as_secs(), 600);
        assert_eq!(IDLE_TIMEOUT.as_secs(), 300);
        assert_eq!(MAX_CHUNK_BUSY_BACKOFF.as_secs(), 64);
        assert_eq!(DEFAULT_REQUESTS_IN_FLIGHT, 64);
        assert_eq!(MAX_REQUESTS_IN_FLIGHT, 1_024);
        assert_eq!(SYNC_PORT, 17_962);
        assert_eq!(SPARE_SYNC_PORTS, 17_964..=17_967);
        assert_eq!(BEACON_PORT, 17_963);
        assert_eq!(BEACON_INTERVAL.as_secs(), 30);
    }
}
