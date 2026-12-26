// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What opening a folder costs on this machine: a measurement that states
//! times and memory and checks none. An open reads every stored record and
//! verifies its ML-DSA-65 signature again (`protocol.md` 4.4, "Opening a
//! folder"). `make` fills a new store in an empty directory with a folder of
//! small made-up files, and `open` starts an engine on it:
//!
//! ```text
//! cargo build --release -p licketysync-daemon --example folder_open
//! target/release/examples/folder_open make DIR FILES [BYTES]
//! target/release/examples/folder_open open DIR FILES
//! ```
//!
//! Each file is one chunk of BYTES bytes, or of the few its number takes.
//! `open` prints one line per part. The whole open is timed as the program
//! runs it, and the store's reads within it. The signature checks are then
//! timed by themselves over the same records, on as many threads as the open
//! uses and on one, so "everything else" is a difference between two runs of
//! the clock, not a timing of its own. Memory is read before the checks are
//! repeated, and on Linux alone. `taskset -c 0` shows the open on one core.
//!
//! The folder key and the device seed are public test keys, and no file is
//! read or written but the store's.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    unused_crate_dependencies,
    reason = "the measurement prints what it measured; an example links every dev-dependency"
)]

use std::cell::Cell;
use std::error::Error;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use licketysync_daemon::store::SqliteStorage;
use licketysync_engine::disk::{Disk, Request, STAMP_LEN, Ticket};
use licketysync_engine::runtime::{
    Clock, Context, Entry, Instant as EngineInstant, Peer as _, PeerChannel, PeerId, Randomness,
    SendError, Storage, StorageError, TimerId, Timers, Transport,
};
use licketysync_engine::{Engine, EngineConfig};
use licketysync_index::{Change, Index, Put};
use licketysync_keys::chunk::{SealedChunk, seal_chunk};
use licketysync_keys::device::DeviceKey;
use licketysync_keys::records::SignedRecord;
use licketysync_keys::secret::DeviceSeed;
use licketysync_keys::{
    FolderId, FolderKey, FolderVerifier, RecordHash, Signing, Suite, WriteKey, WriteSecret,
};
use licketysync_protocol::record::{Chunk, Kind};

/// The store's file name in the directory given.
const STORE: &str = "store.db";
/// How many files `make` writes in one commit of the store.
const FILES_A_COMMIT: usize = 1_000;
/// How many files share a directory.
const FILES_A_DIRECTORY: usize = 100;
/// How many records the check on one thread takes: enough to time, and few
/// enough that a large folder does not take minutes.
const ON_ONE_THREAD: usize = 2_000;
/// Where the record starts in a stored value: after its local sequence number.
const RECORD_AT: usize = 8;

/// The generation of the stamps in the entries of the files on the disk.
const GENERATION: [u8; 8] = [1; 8];

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// The store, with the time its reads take: the scans, which bring the
/// records and all else about its files, and the single reads, which bring its chunks.
struct Measured {
    store: SqliteStorage,
    scans: Cell<Duration>,
    gets: Cell<Duration>,
    /// The writes staged.
    writes: usize,
}

/// Runs `read` and adds the time it takes to `total`.
fn timed<T>(total: &Cell<Duration>, read: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = read();
    total.set(total.get() + start.elapsed());
    out
}

impl Storage for Measured {
    fn get(&self, key: &[u8]) -> std::result::Result<Option<Vec<u8>>, StorageError> {
        timed(&self.gets, || self.store.get(key))
    }

    fn scan_from(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        max: usize,
    ) -> std::result::Result<Vec<Entry>, StorageError> {
        timed(&self.scans, || self.store.scan_from(prefix, after, max))
    }

    fn put(&mut self, key: &[u8], value: &[u8]) -> std::result::Result<(), StorageError> {
        self.writes += 1;
        self.store.put(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> std::result::Result<(), StorageError> {
        self.writes += 1;
        self.store.delete(key)
    }

    fn commit(&mut self) -> std::result::Result<(), StorageError> {
        self.store.commit()
    }

    fn rollback(&mut self) {
        self.store.rollback();
    }
}

/// A device alone: a store and a clock, no peer, no timer that fires, and a
/// disk that is never answered, only counted.
struct Alone {
    storage: Measured,
    started: Instant,
    asked_of_the_disk: usize,
}

impl Alone {
    fn open(dir: &Path) -> Result<Self> {
        Ok(Self {
            storage: Measured {
                store: SqliteStorage::open(&dir.join(STORE))?,
                scans: Cell::new(Duration::ZERO),
                gets: Cell::new(Duration::ZERO),
                writes: 0,
            },
            started: Instant::now(),
            asked_of_the_disk: 0,
        })
    }
}

impl Clock for Alone {
    fn now(&self) -> EngineInstant {
        let nanos = self.started.elapsed().as_nanos();
        EngineInstant::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }

    fn wall_time(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

impl Timers for Alone {
    fn set_timer(&mut self, _: TimerId, _: EngineInstant) {}
    fn cancel_timer(&mut self, _: TimerId) {}
}

impl Transport for Alone {
    fn local_id(&self) -> PeerId {
        PeerId::new(1)
    }

    fn send(&mut self, _: PeerId, _: Vec<u8>) -> std::result::Result<(), SendError> {
        Err(SendError::NotConnected)
    }

    fn unsent(&self, _: PeerId) -> usize {
        0
    }

    fn channel(&self, _: PeerId) -> Option<PeerChannel> {
        None
    }

    fn close(&mut self, _: PeerId) {}
}

impl Randomness for Alone {
    fn fill_random(&mut self, buf: &mut [u8]) {
        fill(buf);
    }
}

impl Disk for Alone {
    fn ask(&mut self, _: Ticket, _: Request) {
        self.asked_of_the_disk += 1;
    }
}

impl Context for Alone {
    fn storage(&mut self) -> &mut dyn Storage {
        &mut self.storage
    }

    fn disk(&mut self) -> &mut dyn Disk {
        self
    }
}

/// The test vectors' folder, write secret `10 11 .. 2f`: a public test key.
fn folder() -> Result<WriteKey> {
    let secret = core::array::from_fn(|i| 0x10 + u8::try_from(i).unwrap_or(0));
    Ok(WriteKey::from_secret(
        Suite::FOLDER,
        WriteSecret::from_bytes(secret),
    )?)
}

/// A public test seed.
fn device_seed() -> DeviceSeed {
    DeviceSeed::from_bytes([0x40; 32])
}

fn fill(buf: &mut [u8]) {
    if let Err(e) = getrandom::fill(buf) {
        eprintln!("no random bytes: {e}");
        std::process::exit(1);
    }
}

fn engine() -> Result<(Engine, FolderId)> {
    let key = FolderKey::from(folder()?);
    let id = key.folder_id();
    let config = EngineConfig::new(device_seed(), vec![key]);
    Ok((Engine::new(config)?, id))
}

/// The `i`th made-up file, of `bytes` bytes or the few its number takes, with
/// its one sealed chunk.
fn made_up(key: &WriteKey, i: usize, bytes: usize) -> Result<(Put, SealedChunk)> {
    let mut content = format!("{i} is the number of this file. ").into_bytes();
    content.resize(content.len().max(bytes), b'.');
    let chunk = seal_chunk(&key.chunk_keys(), &content)?;
    let put = Put {
        path: format!(
            "Pictures/Album {:04}/holiday photo {i:06}.jpg",
            i / FILES_A_DIRECTORY
        ),
        kind: Kind::File,
        size: u64::try_from(content.len())?,
        mtime_ns: 0,
        mode: 0,
        chunks: vec![Chunk {
            cipher_hash: chunk.cipher_hash,
            stored_len: u32::try_from(chunk.stored.len())?,
        }],
        plain_hashes: vec![chunk.plain_hash],
        deleted: false,
    };
    Ok((put, chunk))
}

/// The engine's entry of a file it saw on the disk: the format, that the file
/// was seen and has a stamp, the version, the generation and a made-up stamp.
fn entry(record: &RecordHash) -> Vec<u8> {
    let said = [&[1, 0x33][..], record.as_bytes(), &GENERATION];
    [said.concat(), vec![7; STAMP_LEN]].concat()
}

/// A new store in `dir` with a folder of `files` files, each its own text,
/// written by the index many files at a time. The engine's own writes go over
/// the whole folder once per file, too slow for a large one, so this knows the
/// engine's layout (its `store` and `entries` modules), and [`open`] checks
/// that the engine finds nothing wrong or missing in it.
fn make(dir: &Path, files: usize, bytes: usize) -> Result<()> {
    let start = Instant::now();
    let path = dir.join(STORE);
    if path.exists() {
        return Err("the directory holds a store already".into());
    }
    let mut store = SqliteStorage::open(&path)?;
    let key = folder()?;
    let id = FolderKey::from(folder()?).folder_id();
    let device = DeviceKey::from_device_seed(&device_seed(), Signing::default())?;
    let rng = &mut fill;
    let (mut index, _) = Index::create(folder()?.into(), device.device_id(), rng)?;
    let under = |kind: &str, rest: &[u8]| [kind.as_bytes(), id.as_bytes(), b"/", rest].concat();
    for first in (0..files).step_by(FILES_A_COMMIT) {
        let batch = first..files.min(first + FILES_A_COMMIT);
        let mut changes = Vec::with_capacity(batch.len());
        for i in batch {
            let (put, chunk) = made_up(&key, i, bytes)?;
            changes.push(Change::Put(put));
            let hash = chunk.cipher_hash;
            store.put(&under("e/c/", hash.as_bytes()), &chunk.stored)?;
            store.put(&under("e/h/", hash.as_bytes()), &[])?;
        }
        let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_micros())?;
        let mut txn = index.begin();
        txn.write(&changes, now, rng)?;
        let (staged, pending) = txn.finish();
        for (record, seq) in &staged.put {
            let value = [&seq.to_be_bytes()[..], &record.to_bytes()].concat();
            store.put(&under("e/r/", record.hash().as_bytes()), &value)?;
        }
        for ((tag, _), record) in &staged.bases {
            let record = record.ok_or("a new file has a base")?;
            let slot = [&tag.as_bytes()[..], &[0]].concat();
            store.put(&under("e/s/", &slot), record.as_bytes())?;
        }
        let meta = staged.meta.ok_or("a write changes the metadata")?;
        let meta = [meta.hw, meta.next_seq, meta.epoch].map(u64::to_be_bytes);
        store.put(&[b"e/m/", &id.as_bytes()[..]].concat(), &meta.concat())?;
        store.commit()?;
        pending.commit();
        for (record, _) in &staged.put {
            let path = index.path_of(&record.hash()).ok_or("a file has a path")?;
            store.put(&under("e/l/", path.as_bytes()), &entry(&record.hash()))?;
        }
        store.commit()?;
    }
    // The engine that wrote it stopped in order.
    let trust = [&GENERATION[..], &[0x0f]].concat();
    store.put(&[b"e/v/", &id.as_bytes()[..]].concat(), &trust)?;
    store.commit()?;
    println!(
        "made {files} files in {:.1} s",
        start.elapsed().as_secs_f64()
    );
    Ok(())
}

/// What Linux says of this process's memory, in MiB: the most it held at any
/// moment, and what it holds now.
fn memory() -> Option<(u64, u64)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let field = |name: &str| -> Option<u64> {
        let line = status.lines().find_map(|l| l.strip_prefix(name))?;
        let kib: u64 = line.split_whitespace().next()?.parse().ok()?;
        Some(kib / 1024)
    };
    Some((field("VmHWM:")?, field("VmRSS:")?))
}

/// How long the signature checks of `records` take on `threads` threads, cut
/// into one run of records a thread as the index cuts them.
fn check(records: &[SignedRecord], verifier: &FolderVerifier, threads: usize) -> Result<Duration> {
    let start = Instant::now();
    let good = std::thread::scope(|scope| {
        let workers: Vec<_> = records
            .chunks(records.len().div_ceil(threads).max(1))
            .map(|run| scope.spawn(move || run.iter().all(|r| verifier.verify_record(r).is_ok())))
            .collect();
        workers.into_iter().all(|w| w.join().unwrap_or(false))
    });
    let took = start.elapsed();
    if good {
        Ok(took)
    } else {
        Err("a signature did not verify".into())
    }
}

fn ms(d: Duration) -> String {
    format!("{:.1} ms", d.as_secs_f64() * 1e3)
}

/// Opens the folder of `files` files in `dir` and prints what it took.
fn open(dir: &Path, files: usize) -> Result<()> {
    if !dir.join(STORE).exists() {
        return Err("the directory holds no store".into());
    }
    let start = Instant::now();
    let mut cx = Alone::open(dir)?;
    let store = start.elapsed();
    let (mut engine, id) = engine()?;
    let before = memory();

    let start = Instant::now();
    engine.on_start(&mut cx);
    let whole = start.elapsed();
    let after = memory();
    // An open writes that the engine runs, and nothing else unless it mends
    // something: then it is no ordinary open.
    let writes = cx.storage.writes;
    if writes != 1 {
        return Err(format!("the open wrote {writes} entries, not 1: make the store again").into());
    }

    let view = engine.folder(&id).ok_or("the folder did not open")?;
    let found = (view.records.len(), view.stored_chunks.len());
    let (lacking, issues) = (view.lacking.len(), engine.issues().list().len());
    if found != (files, files) || lacking != 0 || issues != 0 {
        let found = format!("{found:?} records and chunks, {lacking} lacking, {issues} issues");
        return Err(format!("the folder opened with {found}").into());
    }
    drop(view);
    let asked = cx.asked_of_the_disk;
    // In order, so that the next run opens the same store.
    engine.on_stop(&mut cx);
    drop(engine);

    let records: Vec<SignedRecord> = cx
        .storage
        .store
        .scan(b"e/r/")?
        .iter()
        .filter_map(|(_, value)| SignedRecord::from_bytes(value.get(RECORD_AT..)?).ok())
        .collect();
    if records.len() != files {
        return Err(format!("{} records found in the store, not {files}", records.len()).into());
    }
    let bytes: usize = records.iter().map(|r| r.to_bytes().len()).sum();
    let key = folder()?;
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let checks = check(&records, key.verifier(), threads)?;
    let few = records.get(..ON_ONE_THREAD).unwrap_or(&records);
    let alone = check(few, key.verifier(), 1)?;

    println!("files                      {files}");
    println!("a stored record, mean      {} bytes", bytes / files);
    println!("opening the store's file   {}", ms(store));
    println!("opening the folder         {}", ms(whole));
    println!("  of it, scanning store    {}", ms(cx.storage.scans.get()));
    println!("  of it, reading chunks    {}", ms(cx.storage.gets.get()));
    println!(
        "signature checks alone     {} on {threads} threads",
        ms(checks)
    );
    println!(
        "  as part of the open      {:.0} %",
        100.0 * checks.as_secs_f64() / whole.as_secs_f64()
    );
    println!(
        "everything else            {}",
        ms(whole.saturating_sub(checks))
    );
    println!(
        "one check on one thread    {:.1} us",
        alone.as_secs_f64() * 1e6 / f64::from(u32::try_from(few.len())?)
    );
    println!("requests to the disk       {asked}");
    if let (Some((_, before)), Some((peak, after))) = (before, after) {
        println!("memory before, peak, after {before}, {peak}, {after} MiB");
    }
    Ok(())
}

fn main() -> ExitCode {
    // Semgrep's community rule flags every std::env::args(): argv[0] is not
    // trustworthy. Only the arguments after it are read, by the person who
    // runs the measurement, and they decide nothing about security.
    // nosemgrep: rust.lang.security.args.args
    let args: Vec<String> = std::env::args().skip(1).collect();
    let number = |i: usize| args.get(i).map(|a| a.parse::<usize>().ok());
    let done = match (args.first().map(String::as_str), args.get(1), number(2)) {
        (Some("make"), Some(dir), Some(Some(files @ 1..))) if args.len() < 5 => {
            match number(3).unwrap_or(Some(0)) {
                Some(bytes) => make(Path::new(dir), files, bytes),
                None => Err("BYTES is a number".into()),
            }
        }
        (Some("open"), Some(dir), Some(Some(files @ 1..))) if args.len() == 3 => {
            open(Path::new(dir), files)
        }
        _ => Err("usage: folder_open make DIR FILES [BYTES], or open DIR FILES".into()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("folder_open: {e}");
            ExitCode::FAILURE
        }
    }
}
