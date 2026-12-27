// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The engine's store, one of each kind of key: what a device had on its disk
//! at the end of a simulated run, in SQLite. What the engine made of it then
//! is kept beside it.

use std::fs;
use std::path::Path;

use licketysync_engine::disk::{Disk, Request, Ticket};
use licketysync_engine::runtime::{
    Clock, Context, Instant, Peer as _, PeerChannel, PeerId, Randomness, SendError, Storage,
    TimerId, Timers, Transport,
};
use licketysync_engine::{Engine, EngineConfig};
use licketysync_keys::chunk::cipher_hash;
use licketysync_keys::secret::DeviceSeed;
use licketysync_keys::{FolderId, FolderKey, Tier};
use licketysync_sim::scenarios::engine::{Run, build};
use licketysync_sim::world::MAIN;
use serde_json::{Value, json};

use super::{file, hex, unhex, value};
use crate::store::SqliteStorage;
use crate::store::tests::scratch;

/// A device alone: a store, no peer, no timer that fires, and a disk that is
/// never answered.
struct Alone {
    store: SqliteStorage,
    unix_seconds: u64,
}

impl Clock for Alone {
    fn now(&self) -> Instant {
        Instant::ZERO
    }

    fn wall_time(&self) -> u64 {
        self.unix_seconds
    }
}

impl Timers for Alone {
    fn set_timer(&mut self, _: TimerId, _: Instant) {}
    fn cancel_timer(&mut self, _: TimerId) {}
}

impl Transport for Alone {
    fn local_id(&self) -> PeerId {
        PeerId::new(1)
    }

    fn send(&mut self, _: PeerId, _: Vec<u8>) -> Result<(), SendError> {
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
    fn fill_random(&mut self, out: &mut [u8]) {
        out.fill(0x99);
    }
}

impl Disk for Alone {
    fn ask(&mut self, _: Ticket, _: Request) {}
}

impl Context for Alone {
    fn storage(&mut self) -> &mut dyn Storage {
        &mut self.store
    }

    fn disk(&mut self) -> &mut dyn Disk {
        self
    }
}

/// What the engine says of its folder: all that a device would show or send
/// of it.
fn seen(engine: &Engine, storage: &dyn Storage, folder: &FolderId) -> Value {
    let view = engine.folder(folder).unwrap();
    let mut records: Vec<_> = view.records.iter().map(|r| r.hash.to_string()).collect();
    records.sort();
    let files = engine.files(folder).into_iter().map(|file| {
        let heads = file.heads.iter().map(|head| {
            let content = head
                .is_file()
                .then(|| engine.read_file(storage, folder, &head.hash).unwrap());
            json!({
                "record": head.hash.to_string(),
                "deleted": head.tombstone,
                "size": head.size,
                "mtime_ns": head.mtime_ns,
                "content": content.map(|bytes| cipher_hash(&bytes).to_string()),
            })
        });
        let bases = file.bases.iter();
        json!({
            "path": file.path,
            "heads": heads.collect::<Vec<_>>(),
            "bases": bases.map(|(place, record)| json!([format!("{place:?}"), record.to_string()])).collect::<Vec<_>>(),
        })
    });
    // A start frees those that wait for it.
    let chunks = view.stored_chunks.iter();
    let chunks = chunks
        .filter(|chunk| !view.pending_free.contains(chunk) || view.kept_chunks.contains(chunk));
    let chunks = chunks.map(ToString::to_string);
    let losses = view.losses.iter().map(|loss| {
        let content = engine.read_kept(storage, folder, &loss.record).unwrap();
        json!({
            "record": loss.record.to_string(),
            "view": format!("{loss:?}"),
            "content": cipher_hash(&content).to_string(),
        })
    });
    let large = view.large_changes.iter();
    json!({
        "tier": format!("{:?}", view.tier),
        "records": records,
        "losses": losses.collect::<Vec<_>>(),
        "large_changes": large.map(|change| format!("{change:?}")).collect::<Vec<_>>(),
        "extra_versions": view.extra_versions,
        "high_water": view.hw,
        "watermark": view.watermark,
        "last_signed_us": view.last_signed_us,
        "chunks": chunks.collect::<Vec<_>>(),
        "lacking": view.lacking.len(),
        "files": files.collect::<Vec<_>>(),
    })
}

/// The kinds of the keys in a store, each as its one letter.
fn kinds(rows: &[(Vec<u8>, Vec<u8>)]) -> Vec<String> {
    let kinds = rows.iter().map(|(key, _)| key[2..3].to_vec());
    let mut kinds: Vec<_> = kinds.map(|kind| String::from_utf8(kind).unwrap()).collect();
    kinds.dedup();
    kinds
}

/// The rows of the engine's in the store of `device`, at the end of `run`.
fn rows(run: &Run, device: PeerId) -> Vec<(Vec<u8>, Vec<u8>)> {
    let rows = run.sim.storage(device).unwrap().committed().iter();
    // The simulator's own rows are under another prefix, and the probe is
    // there only while the engine tries whether it can write.
    let rows = rows.filter(|(key, _)| key.starts_with(b"e/") && key.as_slice() != b"e/probe");
    rows.map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// The bytes of a store in SQLite that holds `rows`.
fn database(dir: &Path, rows: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let path = dir.join("written.db");
    let mut store = SqliteStorage::open(&path).unwrap();
    for (key, value) in rows {
        store.put(key, value).unwrap();
    }
    store.commit().unwrap();
    // The last connection takes the log into the file as it closes.
    drop(store);
    fs::read(path).unwrap()
}

/// Opens the kept store of `device` in the simulated run `scenario` with `seed`,
/// which has the folder at `tier`, and checks that it holds these `kinds` of keys and
/// that the engine finds in it what it found when it was written.
fn opens(name: &str, (scenario, seed, device): (&str, u64, u64), tier: Tier, held: &str) {
    let dir = scratch(&format!("sample-{name}"));
    let device = PeerId::new(device);
    let run = std::cell::OnceCell::new();
    // Run only to write a sample.
    let ran = || {
        run.get_or_init(|| {
            let mut run = build(scenario, seed).unwrap();
            assert!(run.check().ok());
            run
        })
    };
    let bytes = file(&format!("engine-{name}.db"), || {
        database(&dir, &rows(ran(), device))
    });
    let what = format!("What a device finds in engine-{name}.db, at the time that it starts");
    let sample = value(&format!("engine-{name}.json"), &what, || {
        let run = ran();
        let engine = run.sim.peer(device).unwrap().engine().unwrap();
        // As a person has it: without the folder's verification key, which the
        // store must have where it is needed.
        let key = run.world.key(MAIN, tier).unwrap().to_key_string();
        // A seed gives nobody its bytes; a simulated device's are all the same.
        let seed = run.world.device_seed(device);
        let is_all = |byte: &u8| bool::from(DeviceSeed::from_bytes([*byte; 32]).ct_eq(&seed));
        let byte = (0..=u8::MAX).find(is_all).unwrap();
        json!({
            "unix_seconds": run.sim.wall_time(device).unwrap(),
            "device_seed": hex(&[byte; 32]),
            "opened_with": hex(key.as_bytes()),
            "finds": seen(engine, run.sim.storage(device).unwrap(), &run.folder()),
        })
    });

    let path = dir.join("kept.db");
    fs::write(&path, bytes).unwrap();
    let store = SqliteStorage::open(&path).unwrap();
    let before = store.scan(b"e/").unwrap();
    assert_eq!(kinds(&before).concat(), held);
    let bases = sample["finds"]["files"].as_array().unwrap().iter();
    let mut bases = bases.flat_map(|file| file["bases"].as_array().unwrap());
    let copy = bases.any(|base| base[0].as_str().unwrap().starts_with("Copy"));
    assert_eq!(copy, name == "write", "a conflict copy is on one's disk");

    let seed = unhex(&sample["device_seed"]).try_into().unwrap();
    let key = String::from_utf8(unhex(&sample["opened_with"])).unwrap();
    let key = FolderKey::from_key_string(&key).unwrap();
    assert_eq!(key.tier(), tier);
    let folder = key.folder_id();
    let config = EngineConfig::new(DeviceSeed::from_bytes(seed), vec![key]);
    let mut engine = Engine::new(config).unwrap();
    let mut alone = Alone {
        store,
        // Not today's: by its clock a device forgets.
        unix_seconds: sample["unix_seconds"].as_u64().unwrap(),
    };
    engine.on_start(&mut alone);
    assert_eq!(engine.issues().list(), []);
    assert_eq!(seen(&engine, &alone.store, &folder), sample["finds"]);
    engine.on_stop(&mut alone);

    // Nothing in it was given up or written anew, but for three things: the
    // chunks that waited to be freed are, the trust in the file entries changes
    // with every start, and the time that ran is counted at the stop, which ends
    // the hour of a version that came and a large change.
    let freed = before.iter().filter(|(key, _)| key.starts_with(b"e/f/"));
    let freed: Vec<_> = freed
        .map(|(key, _)| key[key.len() - 32..].to_vec())
        .collect();
    let kept = |rows: Vec<(Vec<u8>, Vec<u8>)>| {
        let rows = rows.into_iter();
        rows.filter(|(key, _)| {
            let changes = [b"e/v/", b"e/d/", b"e/q/", b"e/y/"];
            !changes.iter().any(|kind| key.starts_with(*kind))
                && !freed.iter().any(|hash| key.ends_with(hash))
        })
        .collect::<Vec<_>>()
    };
    let after = alone.store.scan(b"e/").unwrap();
    assert!(!after.iter().any(|(key, _)| key.starts_with(b"e/f/")));
    let (before, after) = (kept(before), kept(after));
    let only = |rows: &[(Vec<u8>, Vec<u8>)], others: &[(Vec<u8>, Vec<u8>)]| {
        let rows = rows.iter().filter(|row| !others.contains(row));
        rows.map(|(key, value)| format!("{} {}", hex(key), hex(value)))
            .collect::<Vec<_>>()
    };
    let (gone, new) = (only(&before, &after), only(&after, &before));
    assert!(
        gone.is_empty() && new.is_empty(),
        "the open changed the store:\n{gone:#?}\n{new:#?}"
    );
    drop(alone);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_kept_store_with_a_write_key_opens_as_it_was() {
    opens(
        "write",
        ("engine-person", 33, 1),
        Tier::Write,
        "abcdfhlmoprsuvxy",
    );
}

#[test]
fn a_kept_store_with_a_read_key_opens_as_it_was() {
    opens(
        "read",
        ("engine-sealed-cleanup", 0, 1),
        Tier::Read,
        "cdhklmoprsuvxy",
    );
}

#[test]
fn a_kept_store_with_a_sealed_key_opens_as_it_was() {
    opens("sealed", ("engine-person", 23, 2), Tier::Sealed, "cfhkmpru");
}

/// This device signed a cleanup, and its store says when it last signed.
#[test]
fn a_kept_store_of_a_device_that_signed_a_cleanup_opens_as_it_was() {
    opens(
        "signed",
        ("engine-watermark-late", 0, 0),
        Tier::Write,
        "achmopqruvxy",
    );
}
