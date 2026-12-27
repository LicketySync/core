// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Unit-test fixtures: a fake storage and context, fixed keys, records, and
//! [`Net`], a few engines connected through fake contexts, every byte
//! delivered at once and every timer fired in deadline order. The simulator's
//! types are not used here: this build holds a second copy of the engine's
//! types, which the simulator's would not match.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::cast_possible_truncation,
    clippy::struct_excessive_bools,
    reason = "test code"
)]

use core::cell::Cell;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use licketysync_index::{Change, Index, Put};
use licketysync_keys::records::SignedRecord;
use licketysync_keys::secret::{DeviceSeed, WriteSecret};
use licketysync_keys::suite::sizes::ML_DSA_65_SIG;
use licketysync_keys::{CipherHash, FolderId, FolderKey, Signing, Suite, WriteKey};
use licketysync_protocol::Parse;
use licketysync_protocol::frame::{Frame, FrameDecoder, FrameKind, MessageType};
use licketysync_protocol::limits::MAX_MESSAGE_SIZE;
use licketysync_protocol::messages::{ChunkReply, ChunkRequest};

use crate::config::EngineConfig;
use crate::disk::{Action, Disk, DiskEvent, Request, Ticket, Trouble};
use crate::engine::Engine;
use crate::runtime::{
    BOOT_LEN, BootId, Clock, Context, Entry, Instant, Peer, PeerChannel, PeerId, Randomness,
    SendError, Storage, StorageError, TimerId, Timers, Transport,
};

mod files;

pub(crate) use files::{Content, Files, Upset};

/// The fixed seed every property test of this crate runs from in the gate,
/// so that the gate is deterministic; the keys, protocol and index crates'
/// tests run from the same one.
pub(crate) const PROPTEST_SEED: u64 = 0x6c69_636b_6574_7379;

/// The proptest configuration of every property test of this crate: `cases`
/// cases, or `PROPTEST_CASES` when it is set, from the fixed
/// [`PROPTEST_SEED`], or from the seed `LICKETYSYNC_PROPTEST_SEED` names:
/// `random` for a random one (a long run outside the gate), or a number.
pub(crate) fn proptest_config(cases: u32) -> proptest::test_runner::Config {
    use proptest::test_runner::{Config, RngSeed};
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(cases);
    let rng_seed = match std::env::var("LICKETYSYNC_PROPTEST_SEED") {
        Ok(v) if v == "random" => RngSeed::Random,
        Ok(v) => RngSeed::Fixed(
            v.parse()
                .unwrap_or_else(|_| panic!("LICKETYSYNC_PROPTEST_SEED={v}: random or a u64")),
        ),
        Err(_) => RngSeed::Fixed(PROPTEST_SEED),
    };
    Config {
        cases,
        rng_seed,
        ..Config::default()
    }
}

/// The write key of `seed`.
pub(crate) fn write_key(seed: u8) -> WriteKey {
    WriteKey::from_secret(Suite::FOLDER, WriteSecret::from_bytes([seed; 32]))
        .unwrap()
        .with_signing(Signing::Deterministic)
        .unwrap()
}

/// `seed`'s folder at `tier` (1 write, 2 read, 3 sealed).
pub(crate) fn folder_key(seed: u8, tier: u8) -> FolderKey {
    let w = write_key(seed);
    match tier {
        1 => FolderKey::from(w),
        2 => FolderKey::from(w.read_key()),
        _ => FolderKey::from(w.sealed_key()),
    }
}

/// `len` bytes from `seed` (xorshift) whose 64-byte windows almost surely
/// do not repeat, so that the keyed chunker cuts them where its keys say.
pub(crate) fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

/// A config for device `n` holding `folders`, cutting 1 KiB chunks so that
/// a test's files have many, and writing as soon as it starts
/// (`crate::first_write` has the wait's own tests).
pub(crate) fn config(n: u8, folders: Vec<FolderKey>) -> EngineConfig {
    let mut c = EngineConfig::new(DeviceSeed::from_bytes([0x40 + n; 32]), folders);
    c.fixed_chunks = Some(1024);
    c.signing = Signing::Deterministic;
    c.timing.first_write = Duration::ZERO;
    c
}

/// `n` records of `folder_key(seed, 1)`'s folder, each a directory at its
/// own path, written under the writer ID `[writer; 32]` through a real index: what a
/// store of that folder holds.
pub(crate) fn records_of(seed: u8, writer: u8, n: usize) -> Vec<SignedRecord> {
    let directories = (0..n).map(|i| Put::directory(format!("w{writer}/{i}"), 0));
    records_with(seed, writer, directories)
}

/// The records of `puts` as [`records_of`] writes them.
pub(crate) fn records_with(
    seed: u8,
    writer: u8,
    puts: impl Iterator<Item = Put>,
) -> Vec<SignedRecord> {
    let (mut index, _) =
        Index::create(folder_key(seed, 1), &mut |b: &mut [u8]| b.fill(writer)).unwrap();
    let mut rng = |b: &mut [u8]| b.fill(7);
    let mut txn = index.begin();
    let changes: Vec<Change> = puts.map(Change::Put).collect();
    let written = txn
        .write(&changes, 1_767_225_600_000_000, &mut rng)
        .unwrap();
    let hashes: Vec<_> = written.records.iter().map(|(h, _)| *h).collect();
    let out = hashes
        .iter()
        .map(|h| txn.index().signed(h).unwrap().clone())
        .collect();
    txn.abort();
    out
}

/// One valid record of folder 1, the `n`th of writer `[n; 32]`.
pub(crate) fn signed_record(n: u8) -> SignedRecord {
    records_of(1, n, 1).remove(0)
}

/// `r` with another signature: what a store changed at rest holds.
pub(crate) fn with_signature(r: &SignedRecord, signature: &[u8; ML_DSA_65_SIG]) -> SignedRecord {
    let mut out = Vec::new();
    for (tag, field) in [(0x0a, r.body()), (0x12, &signature[..])] {
        out.push(tag);
        let mut n = field.len();
        while n > 0x7f {
            out.push((n & 0x7f) as u8 | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
        out.extend_from_slice(field);
    }
    SignedRecord::from_bytes(&out).unwrap()
}

/// A storage with the trait's transaction semantics and failure switches.
#[derive(Clone, Debug, Default)]
pub(crate) struct FakeStorage {
    pub(crate) committed: BTreeMap<Vec<u8>, Vec<u8>>,
    /// If some: `committed` after each commit.
    pub(crate) history: Option<Vec<BTreeMap<Vec<u8>, Vec<u8>>>>,
    pub(crate) staged: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// Every put and commit fails with `Full`.
    pub(crate) full: bool,
    /// Puts under this prefix fail with `Full`, this many times more
    /// (`u64::MAX`: always); every other put and every commit succeed.
    pub(crate) fail_prefix: Option<(Vec<u8>, u64)>,
    /// Every put succeeds and every commit fails.
    pub(crate) commit_fails: bool,
    /// The commit of this number from now on fails, the first being 1.
    pub(crate) nth_fails: Option<u32>,
    /// Every scan fails.
    pub(crate) scan_fails: bool,
    /// Every get fails.
    pub(crate) get_fails: bool,
    /// Gets under this prefix fail.
    pub(crate) get_fail_prefix: Option<Vec<u8>>,
    /// Gets of these keys fail until they are written over.
    pub(crate) bad: BTreeSet<Vec<u8>>,
    /// After a read that failed every put and commit fails until a rollback,
    /// as the trait allows.
    pub(crate) reads_spoil: bool,
    pub(crate) spoiled: Cell<bool>,
    pub(crate) commits: u64,
    /// The keys each commit carried, in order.
    pub(crate) commit_log: Vec<BTreeSet<Vec<u8>>>,
}

impl FakeStorage {
    /// Flips one byte of the committed value at `key`, as a disk would.
    pub(crate) fn flip(&mut self, key: &[u8]) {
        let value = self.committed.get_mut(key).expect("a committed value");
        value[0] ^= 1;
    }
}

impl Storage for FakeStorage {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        if self.get_fails
            || self.bad.contains(key)
            || self
                .get_fail_prefix
                .as_ref()
                .is_some_and(|p| key.starts_with(p))
        {
            self.spoiled.set(self.reads_spoil);
            return Err(StorageError::Io("get".into()));
        }
        Ok(match self.staged.get(key) {
            Some(v) => v.clone(),
            None => self.committed.get(key).cloned(),
        })
    }
    fn scan_from(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        max: usize,
    ) -> Result<Vec<Entry>, StorageError> {
        if self.scan_fails {
            self.spoiled.set(self.reads_spoil);
            return Err(StorageError::Io("scan".into()));
        }
        let mut all = self.committed.clone();
        for (k, v) in &self.staged {
            match v {
                Some(v) => all.insert(k.clone(), v.clone()),
                None => all.remove(k),
            };
        }
        Ok(all
            .into_iter()
            .filter(|(k, _)| k.starts_with(prefix) && after.is_none_or(|a| k.as_slice() > a))
            .take(max)
            .collect())
    }
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        if self.spoiled.get() {
            return Err(StorageError::Io("spoiled".into()));
        }
        if self.full {
            return Err(StorageError::Full);
        }
        if let Some((prefix, left)) = &mut self.fail_prefix
            && key.starts_with(prefix)
            && *left > 0
        {
            *left = left.saturating_sub(1);
            return Err(StorageError::Full);
        }
        self.staged.insert(key.to_vec(), Some(value.to_vec()));
        Ok(())
    }
    fn delete(&mut self, key: &[u8]) -> Result<(), StorageError> {
        self.staged.insert(key.to_vec(), None);
        Ok(())
    }
    fn commit(&mut self) -> Result<(), StorageError> {
        if self.spoiled.get() {
            return Err(StorageError::Io("spoiled".into()));
        }
        if self.full {
            return Err(StorageError::Full);
        }
        if self.commit_fails {
            return Err(StorageError::Io("commit".into()));
        }
        if let Some(left) = &mut self.nth_fails {
            *left = left.saturating_sub(1);
            if *left == 0 {
                self.nth_fails = None;
                return Err(StorageError::Io("commit".into()));
            }
        }
        self.commit_log.push(self.staged.keys().cloned().collect());
        for (k, v) in std::mem::take(&mut self.staged) {
            self.bad.remove(&k);
            match v {
                Some(v) => self.committed.insert(k, v),
                None => self.committed.remove(&k),
            };
        }
        self.commits += 1;
        if let Some(history) = &mut self.history {
            history.push(self.committed.clone());
        }
        Ok(())
    }
    fn rollback(&mut self) {
        self.staged.clear();
        self.spoiled.set(false);
    }
}

/// The most clock reads one context answers at one instant of its clock:
/// at least 25 times what the busiest unit test reads at one instant (under
/// 4 000 in every unit test). Past it the engine is taken to spin while it
/// reads the clock, in a handler that loops or on timers that fire again and
/// again with no time passing (a livelock), and the test fails at once
/// instead of hanging until a harness's time limit, which the weekly
/// mutation test counts as a timeout, not as a mutant caught. A spin that
/// never reads the clock is not caught.
pub(crate) const MAX_READS_AT_ONE_INSTANT: u64 = 100_000;

/// One engine's view of the world for one call.
#[derive(Debug, Default)]
pub(crate) struct FakeCx {
    pub(crate) id: u64,
    pub(crate) now: u64,
    pub(crate) wall: u64,
    /// The boot of its system; `None` when it cannot tell.
    pub(crate) boot: Option<u8>,
    pub(crate) storage: FakeStorage,
    pub(crate) connected: BTreeSet<PeerId>,
    /// Bytes sent this call and not yet taken by the net, per peer.
    pub(crate) outbox: BTreeMap<PeerId, Vec<u8>>,
    /// Unsent bytes the transport reports on top of the outbox.
    pub(crate) extra_unsent: BTreeMap<PeerId, usize>,
    /// After each send to a peer here, its `extra_unsent` becomes this: a
    /// link that stopped draining.
    pub(crate) fill_on_send: BTreeMap<PeerId, usize>,
    pub(crate) timers: BTreeMap<TimerId, Instant>,
    pub(crate) closed: Vec<PeerId>,
    /// The transport reports no channel for any connection.
    pub(crate) no_channel: bool,
    /// What the transport reports instead of the simulator's channel.
    pub(crate) channel: Option<PeerChannel>,
    pub(crate) refused: u64,
    pub(crate) rng: u64,
    /// The instant of the last clock read, and the reads made at it
    /// ([`MAX_READS_AT_ONE_INSTANT`]).
    pub(crate) reads: Cell<(u64, u64)>,
    /// Its files, which hold what was asked of them and not yet answered.
    pub(crate) files: Files,
}

impl Clock for FakeCx {
    fn now(&self) -> Instant {
        let (at, n) = self.reads.get();
        let n = if at == self.now { n + 1 } else { 1 };
        assert!(
            n <= MAX_READS_AT_ONE_INSTANT,
            "node {}: {n} clock reads at {} ns with no time passing: the engine spins in a \
             handler, or a timer fires again and again at one instant (a livelock), or an \
             honest test does this much work at one instant: advance the clock or raise \
             MAX_READS_AT_ONE_INSTANT",
            self.id,
            self.now
        );
        self.reads.set((self.now, n));
        Instant::from_nanos(self.now)
    }
    fn wall_time(&self) -> u64 {
        self.wall + self.now / 1_000_000_000
    }
    fn boot(&self) -> Option<BootId> {
        self.boot.map(|n| BootId([n; BOOT_LEN]))
    }
}

impl Timers for FakeCx {
    fn set_timer(&mut self, id: TimerId, at: Instant) {
        self.timers.insert(id, at);
    }
    fn cancel_timer(&mut self, id: TimerId) {
        self.timers.remove(&id);
    }
}

impl Transport for FakeCx {
    fn local_id(&self) -> PeerId {
        PeerId::new(self.id)
    }
    fn send(&mut self, to: PeerId, bytes: Vec<u8>) -> Result<(), SendError> {
        if !self.connected.contains(&to) {
            self.refused += 1;
            return Err(SendError::NotConnected);
        }
        self.outbox.entry(to).or_default().extend_from_slice(&bytes);
        if let Some(&n) = self.fill_on_send.get(&to) {
            self.extra_unsent.insert(to, n);
        }
        Ok(())
    }
    fn unsent(&self, to: PeerId) -> usize {
        if !self.connected.contains(&to) {
            return 0;
        }
        self.outbox.get(&to).map_or(0, Vec::len) + self.extra_unsent.get(&to).copied().unwrap_or(0)
    }
    fn channel(&self, peer: PeerId) -> Option<PeerChannel> {
        (self.connected.contains(&peer) && !self.no_channel)
            .then(|| self.channel.unwrap_or(PeerChannel::SIMULATOR))
    }
    fn close(&mut self, to: PeerId) {
        self.connected.remove(&to);
        self.outbox.remove(&to);
        self.closed.push(to);
    }
}

impl Randomness for FakeCx {
    fn fill_random(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.rng = self
                .rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407 + self.id);
            *b = (self.rng >> 56) as u8;
        }
    }
}

impl Disk for FakeCx {
    fn ask(&mut self, ticket: Ticket, request: Request) {
        let queue = match request.action {
            Action::Mark { .. } => &mut self.files.marks,
            _ => &mut self.files.asked,
        };
        queue.push_back((ticket, request));
    }
}

impl Context for FakeCx {
    fn storage(&mut self) -> &mut dyn Storage {
        &mut self.storage
    }
    fn disk(&mut self) -> &mut dyn Disk {
        self
    }
}

/// One engine and its context.
#[derive(Debug)]
pub(crate) struct Node {
    pub(crate) engine: Engine,
    pub(crate) cx: FakeCx,
}

impl Node {
    /// Its files answer all they are asked; whether they were asked.
    fn use_files(&mut self) -> bool {
        let mut any = false;
        while let Some((ticket, outcome)) = self.cx.files.mark().or_else(|| self.cx.files.answer())
        {
            any = true;
            let answer = DiskEvent::Answer { ticket, outcome };
            self.engine.on_disk(&mut self.cx, answer);
        }
        any
    }

    /// The engine starts, and its disk says that every folder is there, each
    /// with its tag ([`Files::quiet`]).
    pub(crate) fn start(&mut self) {
        self.engine.on_start(&mut self.cx);
        if self.cx.files.quiet {
            return;
        }
        let folders = self.engine.folders.keys().chain(self.engine.waiting.keys());
        for folder in folders.copied().collect::<Vec<_>>() {
            self.tells(folder, None);
        }
    }

    /// The disk says how `folder` stands.
    pub(crate) fn tells(&mut self, folder: FolderId, trouble: Option<Trouble>) {
        let tag = self.cx.files.tags.get(&folder).copied().unwrap_or_default();
        let stands = DiskEvent::Folder {
            folder,
            trouble,
            tag: (!trouble.is_some_and(Trouble::closes)).then_some(tag),
        };
        self.engine.on_disk(&mut self.cx, stands);
        while let Some((ticket, outcome)) = self.cx.files.mark() {
            let answer = DiskEvent::Answer { ticket, outcome };
            self.engine.on_disk(&mut self.cx, answer);
        }
    }
}

/// The bytes one stream holds back, from the first that carries a frame of
/// one type until [`Net::release`].
#[derive(Debug)]
pub(crate) struct Hold {
    pub(crate) from: usize,
    pub(crate) to: usize,
    pub(crate) from_frame: licketysync_protocol::frame::MessageType,
    started: bool,
    bytes: Vec<u8>,
}

impl Hold {
    /// Holds `from`'s bytes to `to` from its first frame of `from_frame`.
    pub(crate) fn new(
        from: usize,
        to: usize,
        from_frame: licketysync_protocol::frame::MessageType,
    ) -> Self {
        Self {
            from,
            to,
            from_frame,
            started: false,
            bytes: Vec::new(),
        }
    }

    /// Whether it takes `bytes` (from, to) instead of their delivery.
    fn takes(&mut self, from: usize, to: usize, bytes: &[u8]) -> bool {
        if (from, to) != (self.from, self.to) {
            return false;
        }
        if !self.started {
            let mut decoder = FrameDecoder::new(MAX_MESSAGE_SIZE);
            let mut input = bytes;
            while let Ok(Some(frame)) = decoder.next_frame(&mut input) {
                if frame.kind() == FrameKind::Known(self.from_frame) {
                    self.started = true;
                }
            }
        }
        if self.started {
            self.bytes.extend_from_slice(bytes);
        }
        self.started
    }
}

/// Frames held back on chosen streams until a test delivers them, one
/// handler a delivery ([`Net::deliver`]): a peer that answers late, or never.
/// What it holds between two nodes goes when their connection ends (a
/// disconnect, a hang-up or a restart).
#[derive(Debug, Default)]
pub(crate) struct Gate {
    /// What is held: the frames of a kind on a stream (from, to), and of a
    /// chunk request or reply only those for the hash, when one is named.
    pub(crate) rules: Vec<(usize, usize, MessageType, Option<CipherHash>)>,
    pub(crate) held: BTreeMap<(usize, usize), Vec<Frame>>,
}

impl Gate {
    /// The connection between `a` and `b` ended: what was held between them
    /// goes with it.
    fn forget(&mut self, a: usize, b: usize) {
        self.held.remove(&(a, b));
        self.held.remove(&(b, a));
    }

    /// What of `bytes` (from, to) is delivered now: the frames no rule holds.
    fn pass(&mut self, from: usize, to: usize, bytes: Vec<u8>) -> Vec<u8> {
        if !self.rules.iter().any(|r| (r.0, r.1) == (from, to)) {
            return bytes;
        }
        let mut decoder = FrameDecoder::new(MAX_MESSAGE_SIZE);
        let mut input = bytes.as_slice();
        let mut out = Vec::new();
        while let Ok(Some(frame)) = decoder.next_frame(&mut input) {
            let held = self.rules.iter().any(|&(f, t, kind, hash)| {
                (f, t) == (from, to)
                    && frame.kind() == FrameKind::Known(kind)
                    && hash.is_none_or(|h| chunk_hash(&frame) == Some(h))
            });
            if held {
                self.held.entry((from, to)).or_default().push(frame);
            } else {
                out.extend(frame.encode());
            }
        }
        assert!(input.is_empty(), "whole frames only");
        out
    }
}

/// The hash a chunk request or reply names.
pub(crate) fn chunk_hash(frame: &Frame) -> Option<CipherHash> {
    let hash = match frame.kind() {
        FrameKind::Known(MessageType::ChunkRequest) => {
            ChunkRequest::parse(frame.body()).ok()?.cipher_hash
        }
        FrameKind::Known(MessageType::ChunkReply) => {
            ChunkReply::parse(frame.body()).ok()?.cipher_hash
        }
        _ => return None,
    };
    Some(CipherHash(hash.try_into().ok()?))
}

/// A few engines, ids `0..n`, every byte delivered at once.
#[derive(Debug)]
pub(crate) struct Net {
    pub(crate) nodes: Vec<Node>,
    pub(crate) now: u64,
    /// Every byte delivered, by stream (from, to), in order.
    pub(crate) streams: BTreeMap<(usize, usize), Vec<u8>>,
    /// A stream held back, if any.
    pub(crate) hold: Option<Hold>,
    /// Frames held back by kind.
    pub(crate) gate: Gate,
}

impl Net {
    /// Starts one engine per config.
    pub(crate) fn new(configs: Vec<EngineConfig>) -> Self {
        let mut nodes = Vec::new();
        for (i, c) in configs.into_iter().enumerate() {
            let mut node = Node {
                engine: Engine::new(c).unwrap(),
                cx: FakeCx {
                    id: i as u64,
                    wall: 1_767_225_600,
                    boot: Some(0),
                    rng: i as u64,
                    ..FakeCx::default()
                },
            };
            node.start();
            nodes.push(node);
        }
        Self {
            nodes,
            now: 0,
            streams: BTreeMap::new(),
            hold: None,
            gate: Gate::default(),
        }
    }

    /// Delivers the frames the gate holds on (from, to) that `pick` takes,
    /// in order, in one message (one handler), then settles. Returns how
    /// many it delivered.
    pub(crate) fn deliver(
        &mut self,
        from: usize,
        to: usize,
        pick: impl Fn(&Frame) -> bool,
    ) -> usize {
        let held = self.gate.held.remove(&(from, to)).unwrap_or_default();
        let (take, keep): (Vec<Frame>, Vec<Frame>) = held.into_iter().partition(|f| pick(f));
        self.gate.held.insert((from, to), keep);
        let bytes: Vec<u8> = take.iter().flat_map(Frame::encode).collect();
        assert!(bytes.len() <= crate::runtime::MAX_CHUNK, "one handler");
        if !bytes.is_empty() {
            self.streams
                .entry((from, to))
                .or_default()
                .extend_from_slice(&bytes);
            let n = &mut self.nodes[to];
            n.engine
                .on_message(&mut n.cx, PeerId::new(from as u64), &bytes);
        }
        self.settle();
        take.len()
    }

    /// Delivers what the hold kept back, in order, and settles.
    pub(crate) fn release(&mut self) {
        self.release_unsettled();
        self.settle();
    }

    /// Delivers what the hold kept back, in order, without settling: the
    /// receiver's handlers run, and what they send waits for the next
    /// [`Net::settle`], so a test reads the receiver's state in between.
    pub(crate) fn release_unsettled(&mut self) {
        let Some(hold) = self.hold.take() else {
            return;
        };
        let from = PeerId::new(hold.from as u64);
        // The gate's rules hold what they name of it, as of any other bytes.
        let bytes = self.gate.pass(hold.from, hold.to, hold.bytes);
        self.streams
            .entry((hold.from, hold.to))
            .or_default()
            .extend_from_slice(&bytes);
        for piece in bytes.chunks(crate::runtime::MAX_CHUNK) {
            let n = &mut self.nodes[hold.to];
            n.engine.on_message(&mut n.cx, from, piece);
        }
    }

    /// Restarts node `i` over its committed storage, as after a crash.
    pub(crate) fn restart(&mut self, i: usize, config: EngineConfig) {
        let n = &mut self.nodes[i];
        for p in core::mem::take(&mut n.cx.connected) {
            let j = p.as_u64() as usize;
            self.gate.forget(i, j);
            let other = &mut self.nodes[j];
            other.cx.connected.remove(&PeerId::new(i as u64));
            let me = PeerId::new(i as u64);
            other.engine.on_disconnected(&mut other.cx, me);
        }
        let n = &mut self.nodes[i];
        n.cx.storage.staged.clear();
        n.cx.timers.clear();
        n.cx.outbox.clear();
        n.cx.files.asked.clear();
        n.cx.files.marks.clear();
        n.cx.files.temps.clear();
        n.engine = Engine::new(config).unwrap();
        n.start();
    }

    /// Connects `a` and `b`, both hearing `on_connected`.
    pub(crate) fn connect(&mut self, a: usize, b: usize) {
        let (pa, pb) = (PeerId::new(a as u64), PeerId::new(b as u64));
        self.nodes[a].cx.connected.insert(pb);
        self.nodes[b].cx.connected.insert(pa);
        let n = &mut self.nodes[a];
        n.engine.on_connected(&mut n.cx, pb);
        let n = &mut self.nodes[b];
        n.engine.on_connected(&mut n.cx, pa);
        self.settle();
    }

    /// Disconnects `a` and `b`, both hearing `on_disconnected`; what the
    /// gate held between them goes with the connection.
    pub(crate) fn disconnect(&mut self, a: usize, b: usize) {
        self.gate.forget(a, b);
        let (pa, pb) = (PeerId::new(a as u64), PeerId::new(b as u64));
        self.nodes[a].cx.connected.remove(&pb);
        self.nodes[b].cx.connected.remove(&pa);
        let n = &mut self.nodes[a];
        n.engine.on_disconnected(&mut n.cx, pb);
        let n = &mut self.nodes[b];
        n.engine.on_disconnected(&mut n.cx, pa);
        self.settle();
    }

    /// Delivers what every engine sent until nobody sends.
    pub(crate) fn settle(&mut self) {
        for _ in 0..100_000 {
            let mut moved = false;
            for i in 0..self.nodes.len() {
                let outbox = core::mem::take(&mut self.nodes[i].cx.outbox);
                for (to, bytes) in outbox {
                    let j = to.as_u64() as usize;
                    let from = PeerId::new(i as u64);
                    if !self.nodes[j].cx.connected.contains(&from) {
                        continue;
                    }
                    if self.hold.as_mut().is_some_and(|h| h.takes(i, j, &bytes)) {
                        continue;
                    }
                    let bytes = self.gate.pass(i, j, bytes);
                    if bytes.is_empty() {
                        continue;
                    }
                    moved = true;
                    self.streams
                        .entry((i, j))
                        .or_default()
                        .extend_from_slice(&bytes);
                    for piece in bytes.chunks(crate::runtime::MAX_CHUNK) {
                        let n = &mut self.nodes[j];
                        n.engine.on_message(&mut n.cx, from, piece);
                    }
                }
                self.hang_ups(i);
                moved |= self.nodes[i].use_files();
            }
            if !moved {
                for n in &self.nodes {
                    crate::entries::check(&n.engine, &n.cx.storage);
                }
                return;
            }
        }
        panic!("the net did not settle");
    }

    /// The hang-ups node `i` asked for reach both sides.
    fn hang_ups(&mut self, i: usize) {
        for p in core::mem::take(&mut self.nodes[i].cx.closed) {
            let me = PeerId::new(i as u64);
            let n = &mut self.nodes[i];
            n.engine.on_disconnected(&mut n.cx, p);
            let j = p.as_u64() as usize;
            self.gate.forget(i, j);
            if self.nodes[j].cx.connected.remove(&me) {
                let n = &mut self.nodes[j];
                n.engine.on_disconnected(&mut n.cx, me);
            }
        }
    }

    /// Fires every timer due by `now + d`, in deadline order, settling after
    /// each.
    pub(crate) fn advance(&mut self, d: Duration) {
        let end = self.now + d.as_nanos() as u64;
        loop {
            let next = self
                .nodes
                .iter()
                .enumerate()
                .flat_map(|(i, n)| {
                    n.cx.timers
                        .iter()
                        .map(move |(id, at)| (at.as_nanos(), i, *id))
                })
                .filter(|(at, _, _)| *at <= end)
                .min();
            let Some((at, i, id)) = next else {
                break;
            };
            self.now = self.now.max(at);
            for n in &mut self.nodes {
                n.cx.now = self.now;
            }
            let n = &mut self.nodes[i];
            n.cx.timers.remove(&id);
            n.engine.on_timer(&mut n.cx, id);
            self.settle();
        }
        self.now = end;
        for n in &mut self.nodes {
            n.cx.now = end;
        }
        self.settle();
    }

    /// The Status messages `from` sent `to`, in order.
    pub(crate) fn statuses(
        &self,
        from: usize,
        to: usize,
    ) -> Vec<licketysync_protocol::messages::Status> {
        let bytes = self.streams.get(&(from, to)).cloned().unwrap_or_default();
        let mut decoder = FrameDecoder::new(MAX_MESSAGE_SIZE);
        let mut input = bytes.as_slice();
        let mut out = Vec::new();
        while let Ok(Some(frame)) = decoder.next_frame(&mut input) {
            if frame.kind() == FrameKind::Known(MessageType::Status) {
                out.push(licketysync_protocol::messages::Status::parse(frame.body()).unwrap());
            }
        }
        out
    }

    /// Node `i`'s disk says how `folder` stands, then settles.
    pub(crate) fn stands(&mut self, i: usize, folder: FolderId, trouble: Option<Trouble>) {
        self.nodes[i].tells(folder, trouble);
        self.with(i, |_, _| ());
    }

    /// Runs `f` as a call of node `i` (a write, say), then settles.
    pub(crate) fn with<R>(&mut self, i: usize, f: impl FnOnce(&mut Engine, &mut FakeCx) -> R) -> R {
        let n = &mut self.nodes[i];
        let r = f(&mut n.engine, &mut n.cx);
        n.cx.files.follow(&n.engine, &n.cx.storage);
        self.settle();
        r
    }
}

#[test]
#[should_panic(expected = "(a livelock)")]
fn a_context_read_again_and_again_at_one_instant_fails_the_test() {
    // `MAX_READS_AT_ONE_INSTANT`: what a spinning handler or a timer that
    // fires again and again at one instant does to the clock.
    let cx = FakeCx::default();
    for _ in 0..=MAX_READS_AT_ONE_INSTANT {
        let _ = cx.now();
    }
}

#[test]
fn the_reads_at_one_instant_count_afresh_once_time_passes() {
    let mut cx = FakeCx::default();
    for t in 0..3 {
        cx.now = t;
        for _ in 0..MAX_READS_AT_ONE_INSTANT {
            assert_eq!(cx.now(), Instant::from_nanos(t));
        }
    }
}

#[test]
fn the_gate_holds_what_a_release_brings_and_forgets_what_a_connection_ended_with() {
    let mut net = crate::tests::pair();
    let before = net.statuses(0, 1).len();
    // A hold takes node 0's Status bytes before the gate sees them; its
    // release passes them through the gate, which keeps them.
    net.hold = Some(Hold::new(0, 1, MessageType::Status));
    net.gate.rules.push((0, 1, MessageType::Status, None));
    net.advance(Duration::from_secs(31));
    net.release();
    assert_eq!(net.statuses(0, 1).len(), before, "the gate held them");
    assert!(net.deliver(0, 1, |_| true) > 0);
    assert!(net.statuses(0, 1).len() > before);
    // What the gate holds goes with the connection, at a restart as at a
    // disconnect or a hang-up.
    let delivered = net.statuses(0, 1).len();
    net.advance(Duration::from_secs(31));
    assert_eq!(net.statuses(0, 1).len(), delivered, "the next one held");
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    net.gate.rules.clear();
    assert_eq!(net.deliver(0, 1, |_| true), 0, "forgotten");
}
