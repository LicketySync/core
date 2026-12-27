// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Two whole engines that sync two real directories. Only the network, the
//! clock and the store are the test's.

use std::time::Duration;

use licketysync_engine::runtime::{
    Clock as EngineClock, Context, Instant, Peer, PeerChannel, PeerId, Randomness, SendError,
    Storage, TimerId, Timers, Transport,
};
use licketysync_engine::{Engine, EngineConfig};
use licketysync_keys::Suite;
use licketysync_keys::folder::{FolderKey, WriteKey};
use licketysync_keys::secret::{DeviceSeed, WriteSecret};
use licketysync_sim::SimStorage;

use super::*;

/// What an engine's handlers reach.
struct Host {
    id: PeerId,
    now: Instant,
    connected: bool,
    store: SimStorage,
    disk: FolderDisk,
    timers: BTreeMap<TimerId, Instant>,
    sent: VecDeque<Vec<u8>>,
    drawn: u64,
}

impl EngineClock for Host {
    fn now(&self) -> Instant {
        self.now
    }

    fn wall_time(&self) -> u64 {
        1_800_000_000 + self.now.as_secs()
    }
}

impl Timers for Host {
    fn set_timer(&mut self, id: TimerId, at: Instant) {
        self.timers.insert(id, at);
    }

    fn cancel_timer(&mut self, id: TimerId) {
        self.timers.remove(&id);
    }
}

impl Transport for Host {
    fn local_id(&self) -> PeerId {
        self.id
    }

    fn send(&mut self, _: PeerId, bytes: Vec<u8>) -> Result<(), SendError> {
        self.sent.push_back(bytes);
        Ok(())
    }

    fn unsent(&self, _: PeerId) -> usize {
        self.sent.iter().map(Vec::len).sum()
    }

    fn channel(&self, _: PeerId) -> Option<PeerChannel> {
        self.connected.then_some(PeerChannel::SIMULATOR)
    }

    fn close(&mut self, _: PeerId) {
        panic!("an engine hung up");
    }
}

impl Randomness for Host {
    fn fill_random(&mut self, buf: &mut [u8]) {
        for byte in buf {
            // Knuth's generator: the test needs numbers that differ.
            self.drawn = self.drawn.wrapping_mul(6_364_136_223_846_793_005);
            self.drawn = self.drawn.wrapping_add(1_442_695_040_888_963_407);
            *byte = self.drawn.to_be_bytes()[0];
        }
    }
}

impl Context for Host {
    fn storage(&mut self) -> &mut dyn Storage {
        &mut self.store
    }

    fn disk(&mut self) -> &mut dyn Disk {
        &mut self.disk
    }
}

struct Device {
    scratch: Scratch,
    engine: Engine,
    host: Host,
}

fn write_key() -> WriteKey {
    WriteKey::from_secret(Suite::FOLDER, WriteSecret::from_bytes([1; 32])).unwrap()
}

fn engine(n: u8, key: FolderKey) -> Engine {
    Engine::new(EngineConfig::new(
        DeviceSeed::from_bytes([n; 32]),
        vec![key],
    ))
    .unwrap()
}

fn disk_of(scratch: &Scratch) -> FolderDisk {
    disk_for(FolderKey::from(write_key()).folder_id(), scratch.root())
}

impl Device {
    fn new(n: u8, key: FolderKey) -> Self {
        let scratch = Scratch::new();
        let id = FolderKey::from(write_key()).folder_id();
        FolderDisk::mark(&marker_of(id), &scratch.root(), POLICY).unwrap();
        let host = Host {
            id: PeerId::new(n.into()),
            now: Instant::ZERO,
            connected: false,
            store: SimStorage::new(),
            disk: disk_of(&scratch),
            timers: BTreeMap::new(),
            sent: VecDeque::new(),
            drawn: n.into(),
        };
        let mut device = Self {
            scratch,
            engine: engine(n, key),
            host,
        };
        device.engine.on_start(&mut device.host);
        device
    }

    /// The process ends and starts again.
    fn restart(&mut self, n: u8, key: FolderKey) {
        self.host.store.crash();
        self.host.timers.clear();
        self.host.sent.clear();
        self.host.disk = disk_of(&self.scratch);
        self.engine = engine(n, key);
        self.engine.on_start(&mut self.host);
    }

    fn other(&self) -> PeerId {
        PeerId::new(3 - self.host.id.as_u64())
    }

    /// All the disk has to do; whether there was anything.
    fn work(&mut self) -> bool {
        let mut any = false;
        while let Some(event) = self.host.disk.poll() {
            self.engine.on_disk(&mut self.host, event);
            any = true;
        }
        any
    }

    /// Every path but the hidden directory's, with what is there.
    fn tree(&self) -> BTreeMap<String, Option<Vec<u8>>> {
        let all = self.scratch.snapshot().into_iter();
        let theirs = |path: &str| !path.is_empty() && !path.starts_with(".licketysync");
        let all = all.filter(|(path, ..)| theirs(path));
        all.map(|(path, _, file)| (path, file.map(|f| f.0)))
            .collect()
    }

    fn save(&self, path: &str, content: &[u8]) {
        Scratch::save(&self.scratch.at(path), content);
    }
}

struct Pair([Device; 2]);

impl Pair {
    fn new() -> Self {
        Self([1, 2].map(|n| Device::new(n, write_key().into())))
    }

    fn connect(&mut self, connected: bool) {
        for device in &mut self.0 {
            if device.host.connected == connected {
                continue;
            }
            device.host.connected = connected;
            let other = device.other();
            if connected {
                device.engine.on_connected(&mut device.host, other);
            } else {
                device.host.sent.clear();
                device.engine.on_disconnected(&mut device.host, other);
            }
        }
    }

    /// Delivers and does what there is to do now.
    fn settle(&mut self) {
        loop {
            let mut any = false;
            for i in 0..2 {
                while let Some(bytes) = self.0[i].host.sent.pop_front() {
                    let to = &mut self.0[1 - i];
                    let from = to.other();
                    to.engine.on_message(&mut to.host, from, &bytes);
                    any = true;
                }
                any |= self.0[i].work();
            }
            if !any {
                return;
            }
        }
    }

    /// Two minutes go by, with a scan of both folders every ten seconds.
    fn run(&mut self) {
        for _ in 0..12 {
            for device in &mut self.0 {
                let _ = device.host.disk.scan(&Area::WHOLE);
            }
            self.settle();
            for _ in 0..10 {
                for device in &mut self.0 {
                    let host = &mut device.host;
                    host.now = host.now.saturating_add(Duration::from_secs(1));
                    let due = host.timers.iter().filter(|(_, at)| **at <= host.now);
                    let due: Vec<_> = due.map(|(id, _)| *id).collect();
                    for id in due {
                        host.timers.remove(&id);
                        device.engine.on_timer(host, id);
                    }
                }
                self.settle();
            }
        }
    }

    /// Runs, and both directories hold the same, which is returned.
    fn synced(&mut self) -> BTreeMap<String, Option<Vec<u8>>> {
        self.run();
        let [one, two] = &self.0;
        let (one, two) = (one.tree(), two.tree());
        assert!(one == two, "{:?}, {:?}", one.keys(), two.keys());
        for device in &self.0 {
            assert!(!device.engine.local_changes_pending());
            assert_eq!(device.engine.counters().internal_errors, 0);
            let temps = device.scratch.files_beneath(".licketysync/tmp");
            assert_eq!(temps, [""; 0]);
        }
        one
    }
}

fn long() -> Vec<u8> {
    let words = (0_u32..700_000).map(|n| n.wrapping_mul(0x9e37_79b1).rotate_left(9));
    words.flat_map(u32::to_le_bytes).collect()
}

#[test]
fn two_directories_come_to_hold_the_same() {
    let mut pair = Pair::new();
    pair.0[0].save("a", b"one");
    pair.0[0].save("d/long", &long());
    pair.0[0].save("d/e/empty", b"");
    pair.0[1].save("b", b"two");
    pair.connect(true);
    let tree = pair.synced();
    let content = |path: &str| tree[path].as_deref();
    assert_eq!(content("a"), Some(&b"one"[..]));
    assert_eq!(content("b"), Some(&b"two"[..]));
    assert_eq!(content("d/e/empty"), Some(&b""[..]));
    let is_long = |file: Option<&[u8]>| file == Some(&long());
    assert!(is_long(content("d/long")));
    assert_eq!(tree.len(), 6);

    // Changed, deleted and moved on either side.
    pair.0[1].save("a", b"three");
    Scratch::clear(&pair.0[1].scratch.at("d/e"));
    pair.0[0].scratch.rename("d/long", "moved");
    let tree = pair.synced();
    assert_eq!(tree["a"].as_deref(), Some(&b"three"[..]));
    assert!(is_long(tree["moved"].as_deref()));
    let left: Vec<_> = tree.keys().map(String::as_str).collect();
    assert_eq!(left, ["a", "b", "d", "moved"]);
    // What another device replaced or deleted is in the archive.
    let archive = |i: usize| {
        let scratch = &pair.0[i].scratch;
        let kept = scratch.files_beneath(".licketysync/archive");
        kept.iter()
            .map(|p| scratch.read(p).unwrap())
            .collect::<Vec<_>>()
    };
    assert!(archive(0).contains(&b"one".to_vec()));
    assert!(archive(0).contains(&Vec::new()));
    assert!(archive(1).contains(&long()));
}

#[test]
fn files_changed_on_both_sides_are_both_kept_on_both() {
    let mut pair = Pair::new();
    pair.0[0].save("a.txt", b"base");
    pair.connect(true);
    pair.synced();
    pair.connect(false);
    pair.0[0].save("a.txt", b"mine");
    pair.0[1].save("a.txt", b"theirs");
    pair.run();
    pair.connect(true);
    let tree = pair.synced();
    let mut kept: Vec<_> = tree.into_values().flatten().collect();
    kept.sort();
    assert_eq!(kept, [b"mine".to_vec(), b"theirs".to_vec()]);
}

#[test]
fn what_changed_while_a_device_was_off_is_synced_once_it_is_back() {
    let mut pair = Pair::new();
    pair.0[0].save("a", b"one");
    pair.0[0].save("b", b"two");
    pair.connect(true);
    pair.synced();
    pair.connect(false);
    Scratch::clear(&pair.0[1].scratch.at("a"));
    pair.0[1].save("c", b"three");
    pair.0[0].save("b", b"four");
    pair.0[1].restart(2, write_key().into());
    pair.connect(true);
    let tree = pair.synced();
    let expected = [("b", b"four".to_vec()), ("c", b"three".to_vec())];
    let expected = expected.map(|(path, bytes)| (path.to_owned(), Some(bytes)));
    assert_eq!(tree, BTreeMap::from(expected));
}

/// The change that every device would follow: a drive that is not there.
#[test]
fn a_directory_that_goes_away_deletes_nothing_elsewhere() {
    let mut pair = Pair::new();
    pair.0[0].save("a", b"one");
    pair.connect(true);
    let tree = pair.synced();
    let (root, away) = {
        let scratch = &pair.0[1].scratch;
        (scratch.root(), scratch.outside().join("away"))
    };
    Scratch::rename_paths(&root, &away);
    Scratch::make_dir_at(&root);
    pair.run();
    assert_eq!(pair.0[0].tree(), tree);
    assert!(Scratch::is_empty_at(&root));
    pair.0[0].save("b", b"two");
    pair.run();
    Scratch::clear(&root);
    Scratch::rename_paths(&away, &root);
    assert_eq!(pair.synced().len(), 2);
}

#[test]
fn a_deletion_made_while_a_folder_was_away_for_a_moment_is_synced() {
    let mut pair = Pair::new();
    pair.0[0].save("a", b"one");
    pair.0[0].save("b", b"two");
    pair.connect(true);
    pair.synced();
    let scratch = &pair.0[1].scratch;
    let (root, away) = (scratch.root(), scratch.outside().join("away"));
    Scratch::rename_paths(&root, &away);
    let _ = pair.0[1].host.disk.scan(&Area::WHOLE);
    Scratch::clear(&away.join("a"));
    Scratch::rename_paths(&away, &root);
    let _ = pair.0[1].host.disk.scan(&Area::WHOLE);
    assert_eq!(pair.synced().len(), 1);
}

/// What becomes of the directory `d` while the program is stopped.
type Change = fn(&Scratch);

/// Two devices with the same files, of which the second stopped while it held
/// `d/f`, and then `change` was made to its directory.
fn stopped_while_holding(change: Change) -> Pair {
    let mut pair = Pair::new();
    for path in ["a", "d/f", "d/g"] {
        pair.0[0].save(path, b"one");
    }
    pair.connect(true);
    assert_eq!(pair.synced().len(), 4);
    pair.connect(false);
    let scratch = &pair.0[1].scratch;
    scratch.chmod("d/f", 0o644);
    scratch.rename("d/f", ".licketysync/held/h9");
    scratch.file(".licketysync/held/h9.note", &scratch.note("d/f"));
    change(scratch);
    pair
}

fn start_again(pair: &mut Pair) {
    pair.connect(false);
    pair.0[1].restart(2, write_key().into());
}

fn linked(scratch: &Scratch) {
    take_away(scratch);
    scratch.link("d", &scratch.outside().join("d"));
}

fn replaced(scratch: &Scratch) {
    take_away(scratch);
    scratch.file("d", b"a file");
}

fn renewed(scratch: &Scratch) {
    take_away(scratch);
    scratch.dir("d");
}

/// The file system does not say when a directory was made.
fn untold(scratch: &Scratch) {
    scratch.file(".licketysync/held/h9.note", b"d/f");
}

/// Regression: the file went to the archive, and a second end of the program
/// before the engine had saved that deleted it on every device.
#[test]
fn a_held_file_in_what_may_be_another_directory_outlives_a_second_crash() {
    for (change, heard) in [renewed, untold]
        .into_iter()
        .flat_map(|change: Change| (0..16).map(move |n| (change, n)))
    {
        let mut pair = stopped_while_holding(change);
        start_again(&mut pair);
        let device = &mut pair.0[1];
        for _ in 0..heard {
            if let Some(event) = device.host.disk.poll() {
                device.engine.on_disk(&mut device.host, event);
            }
        }
        start_again(&mut pair);
        pair.connect(true);
        let tree = pair.synced();
        assert_eq!(tree["d/f"].as_deref(), Some(&b"one"[..]), "{heard}");
        let scratch = &pair.0[1].scratch;
        let archive = scratch.files_beneath(".licketysync/archive");
        assert_eq!(archive, Vec::<String>::new(), "{heard}");
        #[cfg(unix)]
        assert_eq!(scratch.mode("d/f"), 0o600, "{heard}");
    }
}

/// Regression: the file went to the archive, and once its directory was back its
/// path read as deleted, on every device.
#[test]
fn a_held_file_whose_directory_was_away_at_the_start_is_not_deleted() {
    let mut archived = 0;
    for change in [take_away, linked] {
        // How much the engine hears before the directory is back, and whether
        // the program ends then.
        for (heard, again) in (0..16).flat_map(|n| [(n, false), (n, true)]) {
            let mut pair = stopped_while_holding(change);
            start_again(&mut pair);
            let device = &mut pair.0[1];
            let mut told = false;
            for _ in 0..heard {
                if let Some(event) = device.host.disk.poll() {
                    told |= match &event {
                        DiskEvent::Report { path, seen, .. } => {
                            path == "d/f" && *seen == Seen::Unseen
                        }
                        DiskEvent::Answer { outcome, .. } => {
                            matches!(outcome, Outcome::Listed(page) if page.hides("d/f"))
                        }
                        DiskEvent::Folder { .. } => false,
                    };
                    device.engine.on_disk(&mut device.host, event);
                }
            }
            let scratch = &device.scratch;
            if Scratch::is_dir_at(&scratch.at("d")) {
                // The engine made it again, so the person puts back what is not
                // there.
                Scratch::rename_paths(&scratch.outside().join("d/g"), &scratch.at("d/g"));
            } else {
                bring_back(scratch);
            }
            if again {
                let archive = scratch.files_beneath(".licketysync/archive");
                if !told && !archive.is_empty() {
                    // What remains (module documentation of `disk`).
                    continue;
                }
                start_again(&mut pair);
            }
            pair.connect(true);
            let tree = pair.synced();
            assert_eq!(tree.len(), 4, "{heard}, {again}: {:?}", tree.keys());
            let scratch = &pair.0[1].scratch;
            if !scratch.files_beneath(".licketysync/archive").is_empty() {
                archived += 1;
                // Another account may be able to write to that directory.
                assert_eq!(scratch.mode("d/f") & 0o777, 0o600, "{heard}, {again}");
            }
        }
    }
    // Without a second end there are 32 cases: some with one count too.
    assert!(archived > 32, "{archived}");
}

/// An empty directory that was held is on both devices again, whatever became of
/// the one it was in.
#[test]
fn a_held_empty_directory_is_not_deleted() {
    let same: Change = |_| {};
    for (n, change) in [same, take_away, linked, renewed].into_iter().enumerate() {
        let mut pair = Pair::new();
        for path in ["a", "d/e/f", "d/g"] {
            pair.0[0].save(path, b"one");
        }
        pair.connect(true);
        pair.synced();
        Scratch::clear(&pair.0[0].scratch.at("d/e/f"));
        assert!(pair.synced().contains_key("d/e"));
        pair.connect(false);
        let scratch = &pair.0[1].scratch;
        scratch.rename("d/e", ".licketysync/held/h9");
        scratch.file(".licketysync/held/h9.note", &scratch.note("d/e"));
        change(scratch);
        start_again(&mut pair);
        pair.connect(true);
        pair.run();
        let scratch = &pair.0[1].scratch;
        if !Scratch::is_dir_at(&scratch.at("d")) {
            scratch.remove("d");
        }
        assert!(pair.synced().contains_key("d/e"), "{n}");
    }
}

/// The path follows the other device again, whatever became of the directory.
#[test]
fn a_held_file_whose_directory_never_comes_back_is_replaced_as_any_other() {
    let changes: [(Change, bool); 4] = [
        (take_away, false),
        (linked, false),
        (renewed, false),
        (replaced, true),
    ];
    for (change, deletes) in changes {
        let mut pair = stopped_while_holding(change);
        start_again(&mut pair);
        pair.connect(true);
        pair.run();
        let scratch = &pair.0[1].scratch;
        if !Scratch::is_dir_at(&scratch.at("d")) {
            scratch.remove("d");
        }
        pair.run();
        // A file in the place of a directory deletes what was in that.
        assert_eq!(!pair.synced().contains_key("d/f"), deletes);
        for path in ["d/f", "d/h"] {
            pair.0[0].save(path, b"two");
        }
        let tree = pair.synced();
        for path in ["d/f", "d/h"] {
            assert_eq!(tree[path].as_deref(), Some(&b"two"[..]), "{path}");
        }
        for device in &mut pair.0 {
            Scratch::clear(&device.scratch.at("d"));
        }
        let tree = pair.synced();
        assert_eq!(tree.into_keys().collect::<Vec<_>>(), ["a"]);
    }
}

/// While a link stays there, nothing is tried again and again.
#[test]
fn a_held_file_whose_directory_is_a_link_for_good_costs_no_retries() {
    let mut pair = stopped_while_holding(linked);
    start_again(&mut pair);
    pair.connect(true);
    pair.run();
    pair.0[0].save("d/f", b"two");
    pair.run();
    let device = &mut pair.0[1];
    assert!(!device.engine.local_changes_pending());
    let there = device.scratch.outside().join("d/f");
    assert!(!Scratch::present(&there), "written through the link");
}

/// Regression: until the program started again, the path took no new version.
#[test]
#[cfg(unix)]
fn a_path_left_empty_by_another_users_file_is_replaced_as_any_other() {
    let mut pair = stopped_while_holding(|_| {});
    let held = Scratch::inode(&pair.0[1].scratch.at(".licketysync/held/h9"));
    start_again(&mut pair);
    let device = &mut pair.0[1];
    // As `a_file_the_archive_took_from_its_path_is_not_deleted`.
    fault::make_foreign(Some(held));
    fault::refuse_flags(true);
    let no_link = |op| match op {
        fault::Op::Link => Err(Errno::PERM),
        _ => Ok(()),
    };
    fault::with(no_link, || {
        while device
            .scratch
            .files_beneath(".licketysync/archive")
            .is_empty()
        {
            let event = device.host.disk.poll().unwrap();
            device.engine.on_disk(&mut device.host, event);
        }
    });
    fault::refuse_flags(false);
    fault::make_foreign(None);
    pair.connect(true);
    assert_eq!(pair.synced()["d/f"].as_deref(), Some(&b"one"[..]));
    pair.0[0].save("d/f", b"two");
    assert_eq!(pair.synced()["d/f"].as_deref(), Some(&b"two"[..]));
}
