// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Making, joining, raising and unlinking folders, with the key store on a
//! made-up platform and every directory temporary.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::needless_pass_by_value,
    reason = "test code"
)]

use std::collections::hash_map::RandomState;
use std::os::unix::fs::DirBuilderExt;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};

use licketysync_api::Secret;
use licketysync_api::folders::{ConsequenceKind, DirectoryRefusal};
use licketysync_api::limits::PROMPT_PAUSE;
use licketysync_api::peers::Connection;
use licketysync_api::route::Listener;
use licketysync_api::service::SignInState;
use licketysync_api::settings::{SettingChange, SettingLevel, SettingState};
use licketysync_engine::runtime::Entry;
use licketysync_keys::{Suite, Tier as KeyTier, WriteSecret};

use super::*;
use crate::api::tests::{TestDir, registry};
use crate::autostart::FakeAutostart;
use crate::clock::testing::{CountingRandom, ManualClock};
use crate::keystore::tests::FakePlatform;
use crate::keystore::{NoPlatformKeys, PlatformKeys};
use crate::prompt::Outcome;
use crate::prompt::testing::FakePrompt;
use crate::syncing::{Problem, SeenDevice, SharedFolder, UpdateNeeded};

/// What a sync part was told last: each folder's number, its key's tier,
/// whether it has its verification key, whether it is paused, and its
/// addresses.
type Told = Arc<Mutex<Option<Vec<(FolderRef, KeyTier, bool, bool, Vec<String>)>>>>;

/// This device's name and each folder's two switches, LAN discovery first, as
/// a sync part was told them last.
type Switches = Arc<Mutex<(String, Vec<(bool, bool)>)>>;

#[derive(Clone, Default)]
struct Recorder {
    told: Told,
    switches: Switches,
    /// What it answers when asked for the devices.
    seen: Arc<Mutex<Vec<SeenDevice>>>,
    /// The same for the updates needed.
    updates: Arc<Mutex<Vec<UpdateNeeded>>>,
    /// The same for what is wrong, which is over once it was tried again.
    problems: Arc<Mutex<Vec<Problem>>>,
    /// What keeps a look from being over, once one was asked for.
    looking: Arc<Mutex<Option<Sender<()>>>>,
    looks_long: Arc<AtomicBool>,
}

impl Syncing for Recorder {
    fn seen(&self) -> Vec<SeenDevice> {
        self.seen.lock().unwrap().clone()
    }

    fn updates_needed(&self) -> Vec<UpdateNeeded> {
        self.updates.lock().unwrap().clone()
    }

    fn dismiss_update(&self, number: u64) -> bool {
        let mut updates = self.updates.lock().unwrap();
        let before = updates.len();
        updates.retain(|update| update.number != number);
        updates.len() < before
    }

    fn problems(&self) -> Vec<Problem> {
        self.problems.lock().unwrap().clone()
    }

    /// Answers a little later, from another thread.
    fn look_again(&self) -> Receiver<()> {
        let (told, hears) = channel();
        if self.looks_long.load(Ordering::SeqCst) {
            *self.looking.lock().unwrap() = Some(told);
            return hears;
        }
        let problems = self.problems.clone();
        std::thread::spawn(move || {
            std::thread::yield_now();
            problems.lock().unwrap().clear();
            drop(told);
        });
        hears
    }

    fn open(&self, open: OpenFolders) {
        let switches = open.folders.iter().map(|f| (f.lan, f.direct)).collect();
        *self.switches.lock().unwrap() = (open.name, switches);
        let folders = open.folders.into_iter().map(|folder| {
            assert!(folder.path.is_absolute());
            let verifies = folder.key.verifier().is_some();
            let tier = folder.key.tier();
            (
                folder.number,
                tier,
                verifies,
                folder.paused,
                folder.addresses,
            )
        });
        *self.told.lock().unwrap() = Some(folders.collect());
    }
}

pub(crate) struct Rig {
    pub(crate) dir: TestDir,
    pub(crate) platform: FakePlatform,
    random: Arc<CountingRandom>,
    sync: Recorder,
    prompt: FakePrompt,
    clock: ManualClock,
    pub(crate) autostart: FakeAutostart,
    state: RandomState,
}

impl Rig {
    pub(crate) fn new() -> Self {
        let dir = TestDir::new();
        for name in ["data", "home/Photos", "home/Music"] {
            std::fs::create_dir_all(dir.0.join(name)).unwrap();
        }
        let own = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(dir.0.join("data"), own).unwrap();
        Self {
            dir,
            platform: FakePlatform::default(),
            random: Arc::default(),
            sync: Recorder::default(),
            prompt: FakePrompt::new(Some(Outcome::NoPrompt)),
            clock: ManualClock::new(),
            autostart: FakeAutostart::default(),
            state: RandomState::new(),
        }
    }

    /// The registry as at a start, with the setup answered.
    pub(crate) fn open(&self) -> Registry {
        self.open_with(self.platform.clone())
    }

    fn open_with(&self, platform: impl PlatformKeys) -> Registry {
        let registry = self.open_unanswered(platform);
        let settings = registry.settings().unwrap();
        if !settings.setup.answered {
            let all = HAS.connectivity.iter().map(|id| SettingChange {
                id: *id,
                state: SettingState::Default,
            });
            let change = ChangeSettings {
                revision: settings.revision,
                connectivity: Some(all.collect()),
                device_name: None,
                archive_days: None,
                advanced: None,
            };
            registry.apply_settings(&change).unwrap();
        }
        registry
    }

    fn open_unanswered(&self, platform: impl PlatformKeys) -> Registry {
        let data = self.dir.0.join("data");
        let random = self.random.clone();
        let keys = KeyStore::open(&data, Box::new(platform), random.clone()).unwrap();
        let home = Some(self.dir.0.join("home"));
        let parts = Parts {
            clock: Arc::new(self.clock.clone()),
            changes: Changes::new(),
            computer: "tower".to_owned(),
            places: Places::new(data.clone(), home, None),
            settings_file: self.settings_file(),
            autostart: Box::new(self.autostart.clone()),
            keys,
            random,
            syncing: Box::new(self.sync.clone()),
            guard: Guard::new(Box::new(self.prompt.clone()), Arc::new(self.clock.clone())),
        };
        Registry::open(&data, parts).unwrap()
    }

    fn path(&self, name: &str) -> String {
        self.dir.0.join("home").join(name).display().to_string()
    }

    pub(crate) fn settings_file(&self) -> PathBuf {
        self.dir.0.join("config/settings.ini")
    }

    pub(crate) fn ask(&self, name: &str, key: Option<&str>) -> AddFolder {
        AddFolder {
            path: self.path(name),
            name: None,
            create: None,
            key: key.map(|key| Secret::new(key.to_owned())),
            switches: None,
            confirm: None,
        }
    }

    fn confirming(&self, given: Option<String>) -> Confirming {
        Confirming::new(&self.state, "POST", "/test", b"", given)
    }

    pub(crate) fn add(&self, registry: &Registry, request: &AddFolder) -> Answer<FolderRef> {
        let caller = Caller::new(Listener::Private, None);
        let added = registry.add_folder(request, &caller, &self.confirming(None))?;
        Ok(added.r#ref)
    }

    fn unlink(&self, registry: &Registry, folder: FolderRef) -> Answer<Done> {
        let asked = registry.unlink(folder, &self.confirming(None)).unwrap_err();
        assert_eq!(asked.code, ErrorCode::ConfirmNeeded);
        registry.unlink(folder, &self.confirming(asked.details.confirm))
    }

    fn told(&self) -> Vec<(FolderRef, KeyTier, bool, bool, Vec<String>)> {
        self.sync.told.lock().unwrap().clone().unwrap()
    }
}

/// A folder's key as a string.
pub(crate) fn key(byte: u8, tier: KeyTier) -> String {
    let secret = WriteSecret::from_bytes([byte; 32]);
    let key = FolderKey::from(WriteKey::from_secret(Suite::FOLDER, secret).unwrap());
    key.lowered(tier).unwrap().to_key_string().to_string()
}

fn input(key: &str) -> KeyInput {
    KeyInput {
        key: Secret::new(key.to_owned()),
    }
}

fn code<T>(answer: Answer<T>) -> Option<ErrorCode> {
    answer.err().map(|error| error.code)
}

#[test]
fn the_page_shows_the_number_in_the_protocols_name() {
    assert_eq!(protocol_version(), "0.1");
}

#[test]
fn a_folder_that_is_made_has_a_key_of_its_own_and_outlives_the_service() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let music = rig.add(&registry, &rig.ask("Music", None)).unwrap();
    assert_ne!(photos, music);
    let detail = registry.folder(photos).unwrap();
    assert_eq!(detail.folder.name, "Photos");
    assert_eq!(detail.folder.tier, Tier::Write);
    assert_eq!(detail.folder.state, FolderState::WaitingForPeers);
    assert_eq!(detail.path, rig.path("Photos"));
    assert_ne!(detail.folder_id, registry.folder(music).unwrap().folder_id);
    assert_eq!(rig.told().len(), 2);
    drop(registry);

    *rig.sync.told.lock().unwrap() = None;
    let registry = rig.open();
    let again = registry.folder(photos).unwrap();
    assert_eq!(again.folder_id, detail.folder_id);
    assert_eq!(again.folder.state, FolderState::WaitingForPeers);
    // What syncs hears of both from the start.
    let told = rig.told();
    assert_eq!(told.len(), 2);
    assert!(
        told.iter()
            .all(|(_, tier, verifies, ..)| *tier == KeyTier::Write && *verifies)
    );
    // Only the hidden directory was put into the person's.
    assert_eq!(names(&rig.path("Photos")), [".licketysync"]);
}

#[test]
fn a_key_that_still_lacks_its_verification_key_is_kept_waiting() {
    let rig = Rig::new();
    let registry = rig.open();
    let link = format!(
        "https://licketysync.app/join#k={}&a=/ip4/192.0.2.7/udp/1/quic-v1",
        key(1, KeyTier::Read)
    );
    let photos = rig.add(&registry, &rig.ask("Photos", Some(&link))).unwrap();
    let folder = registry.folder(photos).unwrap().folder;
    assert_eq!(folder.tier, Tier::Read);
    assert_eq!(folder.state, FolderState::WaitingForPeers);
    let address = vec!["/ip4/192.0.2.7/udp/1/quic-v1".to_owned()];
    let expected = (photos, KeyTier::Read, false, false, address);
    assert_eq!(rig.told(), std::slice::from_ref(&expected));
    drop(registry);
    drop(rig.open());
    assert_eq!(rig.told(), [expected]);
}

#[test]
fn a_folder_that_is_here_is_not_joined_twice() {
    let rig = Rig::new();
    let registry = rig.open();
    let sealed = key(1, KeyTier::Sealed);
    let photos = rig.add(&registry, &rig.ask("Photos", Some(&sealed)));
    let photos = photos.unwrap();
    // By any of its keys.
    for tier in KeyTier::ALL {
        let again = rig.add(&registry, &rig.ask("Music", Some(&key(1, tier))));
        let error = again.unwrap_err();
        assert_eq!(error.code, ErrorCode::FolderExists);
        assert_eq!(error.details.r#ref, Some(photos));
    }
    let same_place = rig.add(&registry, &rig.ask("Photos", Some(&key(2, KeyTier::Read))));
    assert_eq!(code(same_place), Some(ErrorCode::PathInUse));
    assert_eq!(registry.folders(None).unwrap().items.len(), 1);
}

#[test]
fn files_already_there_are_confirmed_first_and_left_as_they_are() {
    let rig = Rig::new();
    let registry = rig.open();
    std::fs::create_dir(rig.path("Photos/2026")).unwrap();
    for name in ["Photos/a", "Photos/2026/b"] {
        std::fs::write(rig.path(name), name).unwrap();
    }
    let caller = Caller::new(Listener::Browser, None);
    let write = key(1, KeyTier::Write);
    let sealed = key(1, KeyTier::Sealed);
    for (key, kind) in [
        (None, ConsequenceKind::FilesShared),
        (Some(write.as_str()), ConsequenceKind::FilesMerged),
        (Some(sealed.as_str()), ConsequenceKind::FilesIgnored),
    ] {
        let request = rig.ask("Photos", key);
        let error = rig.add(&registry, &request).unwrap_err();
        assert_eq!(error.code, ErrorCode::ConfirmNeeded);
        let consequences = error.details.consequences.unwrap();
        assert_eq!(consequences.len(), 1);
        assert_eq!(
            (consequences[0].kind, consequences[0].files),
            (kind, Some(2))
        );
        assert_eq!(registry.folders(None).unwrap().items, []);
        let confirming = rig.confirming(error.details.confirm);
        let added = registry.add_folder(&request, &caller, &confirming).unwrap();
        for name in ["Photos/a", "Photos/2026/b"] {
            assert_eq!(std::fs::read_to_string(rig.path(name)).unwrap(), name);
        }
        rig.unlink(&registry, added.r#ref).unwrap();
    }
}

#[test]
fn a_missing_directory_is_made_only_when_asked_and_goes_if_the_rest_fails() {
    let rig = Rig::new();
    let registry = rig.open();
    let mut request = rig.ask("New", None);
    assert_eq!(code(rig.add(&registry, &request)), Some(ErrorCode::BadPath));
    assert!(!Path::new(&request.path).exists());
    request.create = Some(true);
    // The key store's new file cannot be written.
    let blocked = rig.dir.0.join("data/keys.new");
    std::fs::create_dir(&blocked).unwrap();
    assert_eq!(
        code(rig.add(&registry, &request)),
        Some(ErrorCode::StoreFailed)
    );
    assert!(!Path::new(&request.path).exists());
    assert_eq!(registry.folders(None).unwrap().items, []);
    std::fs::remove_dir(&blocked).unwrap();
    rig.add(&registry, &request).unwrap();
    assert!(Path::new(&request.path).is_dir());
}

/// What was checked is what is used, whatever the path leads to by then.
#[test]
fn a_directory_that_is_swapped_after_the_check_is_refused() {
    let rig = Rig::new();
    let home = rig.dir.0.join("home");
    let places = Places::new(rig.dir.0.join("data"), Some(home.clone()), None);
    let check = |name: &str| places.check(&home.join(name), true, false, []).unwrap();
    let swap = |name: &str, aside: &str| {
        std::fs::rename(home.join(name), home.join(aside)).unwrap();
        std::fs::create_dir(home.join(name)).unwrap();
    };
    let mut photos = check("Photos");
    assert!(photos.open().unwrap().is_some());
    photos.make().unwrap();
    swap("Photos", "Old");
    assert_eq!(code(photos.open()), Some(ErrorCode::BadPath));
    assert_eq!(code(photos.make()), Some(ErrorCode::BadPath));

    // The directory a new one is made in.
    let mut new = check("Music/New");
    assert!(new.open().unwrap().is_none());
    swap("Music", "Aside");
    assert_eq!(code(new.make()), Some(ErrorCode::BadPath));
    assert!(!home.join("Music/New").exists());
    assert!(!home.join("Aside/New").exists());

    // Something that came in the new one's place stays.
    let mut new = check("Music/New");
    std::fs::create_dir(home.join("Music/New")).unwrap();
    assert_eq!(code(new.make()), Some(ErrorCode::BadPath));
    new.unmake();
    assert!(home.join("Music/New").exists());
}

#[test]
fn tm_29_what_starts_at_sign_in_is_in_no_folder() {
    let mut rig = Rig::new();
    let state = rig.dir.0.join("home/Photos/state");
    rig.autostart.dir = state.clone();
    let registry = rig.open();
    let turn = |on| registry.set_sign_in_start(&SetSignInStart { on });
    assert_eq!(turn(true).unwrap().state, SignInState::On);
    assert_eq!(turn(false).unwrap().state, SignInState::Off);
    rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    assert!(registry.shares(&state) && !registry.shares(&rig.dir.0.join("home/Music")));
    assert_eq!(code(turn(true)), Some(ErrorCode::CannotStartAtSignIn));
    assert_eq!(registry.sign_in_start().unwrap().state, SignInState::Off);
}

/// Regression: a change that failed halfway was not told to the pages, which
/// went on showing how the start was before it.
#[test]
fn a_failed_change_of_the_start_is_told_too() {
    let mut rig = Rig::new();
    rig.autostart.dir = rig.dir.0.join("home/state");
    rig.autostart.fails = true;
    let registry = rig.open();
    let changed = registry.parts.changes.during(|| {
        let set = registry.set_sign_in_start(&SetSignInStart { on: true });
        assert_eq!(code(set), Some(ErrorCode::CannotStartAtSignIn));
    });
    assert_eq!(registry.sign_in_start().unwrap().state, SignInState::On);
    assert!(changed.contains(&(Changed::Service, None)));
}

/// The start is turned on between the check of a folder and its adding.
#[cfg(target_os = "linux")]
#[test]
fn tm_29_a_folder_is_judged_again_when_it_is_added() {
    let rig = Rig::new();
    let mut registry = rig.open();
    let home = rig.dir.0.join("home");
    let files = crate::autostart::Files::at(home.clone());
    registry.parts.places.set_start(files);
    let pause = Arc::new(Barrier::new(2));
    registry.parts.places.pause = Some(pause.clone());
    let entry = home.join(".config/autostart/app.licketysync.desktop");
    std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
    let program = home.join("Photos/licketysync");
    let text = format!("Exec=\"{}\" serve --by-system\n", program.display());
    std::thread::scope(|scope| {
        let adding = scope.spawn(|| rig.add(&registry, &rig.ask("Photos", None)));
        pause.wait();
        pause.wait();
        pause.wait();
        std::fs::write(entry, text).unwrap();
        pause.wait();
        assert_eq!(code(adding.join().unwrap()), Some(ErrorCode::BadPath));
    });
}

#[test]
fn tm_21_directories_are_listed_for_whoever_asks() {
    let rig = Rig::new();
    let registry = rig.open();
    std::fs::create_dir(rig.path(".ssh")).unwrap();
    rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let list = |path: Option<String>, listener| {
        let caller = Caller::new(listener, None);
        registry.directories(&ListDirectories { path }, &caller)
    };
    let hidden = |listener| code(list(Some(rig.path(".ssh")), listener));
    assert_eq!(hidden(Listener::Browser), Some(ErrorCode::NeedsCommandLine));
    assert_eq!(hidden(Listener::Private), None);
    // It holds a folder.
    let above = list(Some(rig.dir.0.display().to_string()), Listener::Private).unwrap();
    let mut entries = above.entries.iter();
    let home = entries.find(|entry| entry.name == "home").unwrap();
    assert_eq!(home.refused, Some(DirectoryRefusal::InUse));
    for listener in [Listener::Browser, Listener::Private] {
        let home = list(Some(rig.path("")), listener).unwrap();
        let refused = |name: &str| {
            let mut entries = home.entries.iter();
            entries.find(|entry| entry.name == name).unwrap().refused
        };
        assert_eq!(refused("Photos"), Some(DirectoryRefusal::InUse));
        assert_eq!(refused("Music"), None);
        // Without a path, where to start.
        let start = list(None, listener).unwrap();
        assert_eq!(start.path, None);
        assert_eq!(start.entries.last().unwrap().path, "/");
        let home = rig.dir.0.join("home");
        assert_eq!(Some(start.entries[0].path.as_str()), home.to_str());
    }
}

/// Two requests passed their checks before either was done.
#[test]
fn of_two_requests_for_one_place_or_folder_the_first_counts() {
    let rig = Rig::new();
    let registry = rig.open();
    let home = rig.dir.0.join("home");
    let choose = |name: &str| {
        let places = &registry.parts.places;
        places.check(&home.join(name), false, false, []).unwrap()
    };
    let (mut first, mut second, mut music) = (choose("Photos"), choose("Photos"), choose("Music"));
    let insert = |chosen: &mut Chosen, byte| {
        let key = FolderKey::from_key_string(&key(byte, KeyTier::Write)).unwrap();
        let book = FolderBook::new(Some("Photos"), None, &HAS).unwrap();
        registry.insert_chosen(chosen, key, Vec::new(), book)
    };
    let photos = insert(&mut first, 1).unwrap();
    assert_eq!(code(insert(&mut second, 2)), Some(ErrorCode::PathInUse));
    assert_eq!(code(insert(&mut music, 1)), Some(ErrorCode::FolderExists));
    let folder = registry.folder(photos).unwrap().folder;
    assert_eq!(folder.state, FolderState::WaitingForPeers);
    assert_eq!(rig.told().len(), 1);
}

/// The second of two requests that make the same directory.
#[test]
fn a_request_that_comes_too_late_leaves_the_first_ones_directory() {
    let rig = Rig::new();
    let registry = rig.open();
    let path = PathBuf::from(rig.path("New"));
    let check = || registry.parts.places.check(&path, true, false, []).unwrap();
    let (mut first, mut second) = (check(), check());
    for (chosen, expected) in [
        (&mut first, None),
        (&mut second, Some(ErrorCode::PathInUse)),
    ] {
        let key = registry.make_key().unwrap();
        let book = FolderBook::new(Some("New"), None, &HAS).unwrap();
        let inserted = registry.insert_chosen(chosen, key, Vec::new(), book);
        assert_eq!(code(inserted), expected);
        assert!(path.is_dir());
    }
}

/// The folder's own ID with another folder's data key, which anybody who
/// knows the ID can write down.
#[test]
fn a_higher_key_that_does_not_hold_the_one_here_is_refused() {
    let rig = Rig::new();
    let registry = rig.open();
    let ask = rig.ask("Photos", Some(&key(1, KeyTier::Sealed)));
    let photos = rig.add(&registry, &ask).unwrap();
    let read = |byte| FolderKey::from_key_string(&key(byte, KeyTier::Read)).unwrap();
    let (one, two) = (read(1).payload(), read(2).payload());
    let mut mixed = one.to_vec();
    let at = mixed.len() - 32;
    mixed[at..].copy_from_slice(&two[at..]);
    let mixed = FolderKey::from_payload(KeyTier::Read, &mixed).unwrap();
    let raised = registry.raise(photos, &input(&mixed.to_key_string()));
    assert_eq!(code(raised), Some(ErrorCode::BadKey));
    assert_eq!(rig.told()[0].1, KeyTier::Sealed);
    registry
        .raise(photos, &input(&key(1, KeyTier::Read)))
        .unwrap();
}

/// Whoever comes first after the keyring was unlocked opens the key store.
#[test]
fn a_key_store_that_a_request_opens_is_told_to_everybody() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let music = rig.add(&registry, &rig.ask("Music", None)).unwrap();
    drop(registry);
    let caller = Caller::new(Listener::Private, None);
    let read = show(Tier::Read, KeyForm::String);
    for unlinks in [false, true] {
        *rig.sync.told.lock().unwrap() = None;
        rig.platform.set(|items| items.locked = true);
        let registry = rig.open();
        // From here on the keyring is left alone for a while.
        registry.folders(None).unwrap();
        assert!(rig.sync.told.lock().unwrap().is_none());
        rig.platform.set(|items| items.locked = false);
        let changed = registry.parts.changes.during(|| {
            if unlinks {
                rig.unlink(&registry, photos).unwrap();
            } else {
                registry.show_key(photos, &read, &caller).unwrap();
            }
        });
        assert_eq!(rig.told().len(), if unlinks { 1 } else { 2 });
        assert!(changed.contains(&(Changed::Service, None)));
        assert!(changed.contains(&(Changed::Folder, Some(music))));
    }
}

/// Each step that fails takes back the ones before it.
#[test]
fn a_full_disk_leaves_every_folder_and_key_as_they_were() {
    let rig = Rig::new();
    let mut registry = rig.open();
    let ask = rig.ask("Photos", Some(&key(1, KeyTier::Sealed)));
    let photos = rig.add(&registry, &ask).unwrap();
    let full = Arc::new(AtomicUsize::new(0));
    let other = SqliteStorage::open(&rig.dir.0.join("data/other.db")).unwrap();
    registry.state.get_mut().unwrap().store = Box::new(Failing(other, full.clone()));
    let failed = Some(ErrorCode::StoreFailed);

    full.store(1, Ordering::Relaxed);
    let raised = registry.raise(photos, &input(&key(1, KeyTier::Write)));
    assert_eq!(code(raised), failed);
    let folder = registry.folder(photos).unwrap().folder;
    assert_eq!(folder.state, FolderState::WaitingForPeers);
    assert_eq!(folder.tier, Tier::Sealed);

    full.store(1, Ordering::Relaxed);
    let mut new = rig.ask("New", Some(&key(2, KeyTier::Write)));
    new.create = Some(true);
    assert_eq!(code(rig.add(&registry, &new)), failed);
    assert!(!Path::new(&new.path).exists());
    let id = FolderKey::from_key_string(&key(2, KeyTier::Write)).unwrap();
    let kept = registry.parts.keys.with_key(&id.folder_id(), |_| ());
    assert_eq!(kept.unwrap(), None);

    // Its key is gone by then, which the folder says.
    full.store(1, Ordering::Relaxed);
    assert_eq!(code(rig.unlink(&registry, photos)), failed);
    let folder = registry.folder(photos).unwrap().folder;
    assert_eq!(folder.state, FolderState::Problem);
    rig.unlink(&registry, photos).unwrap();
}

/// A key that the disk may lose again: a change that is taken back does not
/// say that it was made, and an unlinked folder's says that the key may stay.
#[test]
fn tm_6_a_key_file_that_may_not_last_is_never_called_done() {
    let rig = Rig::new();
    let registry = rig.open();
    let ask = rig.ask("Photos", Some(&key(1, KeyTier::Sealed)));
    let photos = rig.add(&registry, &ask).unwrap();
    let held = |byte| {
        let id = FolderKey::from_key_string(&key(byte, KeyTier::Write)).unwrap();
        let held = registry
            .parts
            .keys
            .with_key(&id.folder_id(), FolderKey::tier);
        held.unwrap()
    };
    registry.parts.keys.lose_writes();
    let taken_back = |error: ApiError| {
        assert_eq!(error.code, ErrorCode::StoreFailed);
        assert!(!error.message.contains("is made"), "{error}");
    };

    taken_back(
        rig.add(&registry, &rig.ask("Music", Some(&key(2, KeyTier::Write))))
            .unwrap_err(),
    );
    assert_eq!(held(2), None);
    assert_eq!(registry.folders(None).unwrap().items.len(), 1);

    let raised = registry.raise(photos, &input(&key(1, KeyTier::Write)));
    taken_back(raised.unwrap_err());
    assert_eq!(held(1), Some(KeyTier::Sealed));
    assert_eq!(registry.folder(photos).unwrap().folder.tier, Tier::Sealed);

    let error = rig.unlink(&registry, photos).unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreFailed);
    assert!(error.message.contains("is made"), "{error}");
    assert_eq!(held(1), None);
    assert_eq!(registry.folders(None).unwrap().items, []);
}

/// What a raised folder keeps, gets and tells.
#[test]
fn a_raised_folder_has_the_new_links_addresses_and_tier() {
    let rig = Rig::new();
    let registry = rig.open();
    let ask = rig.ask("Photos", Some(&key(1, KeyTier::Sealed)));
    let photos = rig.add(&registry, &ask).unwrap();
    let address = "/ip4/192.0.2.7/udp/1/quic-v1";
    let link = format!(
        "https://licketysync.app/join#k={}&a={address}",
        key(1, KeyTier::Read)
    );
    let changed = registry.parts.changes.during(|| {
        registry.raise(photos, &input(&link)).unwrap();
    });
    assert!(changed.contains(&(Changed::Folder, Some(photos))));
    assert_eq!(rig.told()[0].4, [address]);
    // A key without addresses leaves those there are.
    let write = input(&key(1, KeyTier::Write));
    registry.raise(photos, &write).unwrap();
    assert_eq!(rig.told()[0].4, [address]);
    drop(registry);
    // While the key store is locked, the folder's own record tells the tier.
    rig.platform.set(|items| items.locked = true);
    let folder = rig.open().folder(photos).unwrap().folder;
    assert_eq!(
        (folder.state, folder.tier),
        (FolderState::Locked, Tier::Write)
    );
}

#[test]
fn an_added_folder_is_told_and_none_lies_in_another() {
    let rig = Rig::new();
    let registry = rig.open();
    std::fs::create_dir(rig.path("Photos/2026")).unwrap();
    let changed = registry.parts.changes.during(|| {
        rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    });
    assert!(changed.contains(&(Changed::Folders, None)));
    let photos = rig.told()[0].0;
    let refused = |name: &str, create| {
        let mut ask = rig.ask(name, None);
        ask.create = Some(create);
        let error = rig.add(&registry, &ask).unwrap_err();
        assert_eq!(error.code, ErrorCode::PathInUse, "{name}");
        assert_eq!(error.details.r#ref, Some(photos), "{name}");
        error.message
    };
    let inside = refused("Photos/2026", false);
    assert_eq!(refused("", false), inside);
    assert_eq!(refused("Photos/New", true), inside);
    assert!(!Path::new(&rig.path("Photos/New")).exists());
    assert_ne!(refused("Photos", false), inside);
    // Nor while its disk is away, and its place empty or gone.
    std::fs::rename(rig.path("Photos"), rig.path("away")).unwrap();
    assert_eq!(refused("", false), inside);
    std::fs::create_dir(rig.path("Photos")).unwrap();
    assert_eq!(refused("Photos/New", true), inside);
    assert_eq!(rig.told().len(), 1);
}

#[test]
fn a_directory_that_holds_what_cannot_be_counted_is_confirmed_too() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let rig = Rig::new();
    let registry = rig.open();
    let closed = PathBuf::from(rig.path("Photos/closed"));
    std::fs::create_dir(&closed).unwrap();
    let mode = |mode| {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
        std::fs::set_permissions(&closed, mode).unwrap();
    };
    mode(0);
    let added = rig.add(&registry, &rig.ask("Photos", None));
    mode(0o700);
    assert_eq!(code(added), Some(ErrorCode::ConfirmNeeded));
}

#[test]
fn a_locked_keyring_asks_the_person_who_adds_a_folder() {
    let rig = Rig::new();
    rig.platform.set(|items| {
        items.locked = true;
        items.yields = true;
    });
    let registry = rig.open();
    registry.folders(None).unwrap();
    assert_eq!(rig.platform.asked(), 0);
    rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    assert_eq!(rig.platform.asked(), 1);
}

#[test]
fn a_higher_key_raises_a_folder_and_no_other_does() {
    let rig = Rig::new();
    let registry = rig.open();
    let ask = rig.ask("Photos", Some(&key(1, KeyTier::Sealed)));
    let photos = rig.add(&registry, &ask).unwrap();
    for wrong in [key(1, KeyTier::Sealed), key(2, KeyTier::Write)] {
        let raised = registry.raise(photos, &input(&wrong));
        assert_eq!(code(raised), Some(ErrorCode::KeyNotHigher));
    }
    let raised = registry.raise(photos, &input("nonsense"));
    assert_eq!(code(raised), Some(ErrorCode::BadKey));
    for (tier, shown) in [(KeyTier::Read, Tier::Read), (KeyTier::Write, Tier::Write)] {
        registry.raise(photos, &input(&key(1, tier))).unwrap();
        assert_eq!(registry.folder(photos).unwrap().folder.tier, shown);
        assert_eq!(rig.told()[0].1, tier);
    }
    let lower = registry.raise(photos, &input(&key(1, KeyTier::Read)));
    assert_eq!(code(lower), Some(ErrorCode::KeyNotHigher));
    drop(registry);
    assert_eq!(rig.open().folder(photos).unwrap().folder.tier, Tier::Write);
}

#[test]
fn a_raised_key_keeps_the_verification_key_it_has_learned() {
    let rig = Rig::new();
    let registry = rig.open();
    let ask = rig.ask("Photos", Some(&key(1, KeyTier::Sealed)));
    let photos = rig.add(&registry, &ask).unwrap();
    let write = FolderKey::from_key_string(&key(1, KeyTier::Write)).unwrap();
    let mut learned = FolderKey::from_key_string(&key(1, KeyTier::Sealed)).unwrap();
    let vk = write.verifier().unwrap().verifying_key();
    learned.learn_verifying_key(vk).unwrap();
    registry.parts.keys.keep(learned).unwrap();
    registry
        .raise(photos, &input(&key(1, KeyTier::Read)))
        .unwrap();
    let (_, tier, verifies, ..) = rig.told()[0].clone();
    assert_eq!((tier, verifies), (KeyTier::Read, true));
}

#[test]
fn an_unlinked_folder_leaves_its_files_and_no_key() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    std::fs::write(rig.path("Photos/a"), "a").unwrap();
    let id = read_folder_id(&registry.folder(photos).unwrap().folder_id).unwrap();
    rig.unlink(&registry, photos).unwrap();
    assert_eq!(registry.parts.keys.with_key(&id, |_| ()).unwrap(), None);
    assert_eq!(code(registry.folder(photos)), Some(ErrorCode::NotFound));
    assert_eq!(rig.told(), []);
    assert!(Path::new(&rig.path("Photos/a")).exists());
}

/// A crash between the key's end and the folder's, or a key store put back
/// from an older copy.
#[test]
fn a_folder_whose_key_is_gone_says_so_and_takes_its_key_again() {
    let rig = Rig::new();
    let registry = rig.open();
    let ask = rig.ask("Photos", Some(&key(1, KeyTier::Write)));
    let photos = rig.add(&registry, &ask).unwrap();
    let id = read_folder_id(&registry.folder(photos).unwrap().folder_id).unwrap();
    registry.parts.keys.erase(&id).unwrap();
    let state = |registry: &Registry| registry.folder(photos).unwrap().folder.state;
    assert_eq!(state(&registry), FolderState::Problem);
    registry
        .raise(photos, &input(&key(1, KeyTier::Read)))
        .unwrap();
    assert_eq!(state(&registry), FolderState::WaitingForPeers);
    registry.parts.keys.erase(&id).unwrap();
    rig.unlink(&registry, photos).unwrap();
}

#[test]
fn a_locked_key_store_locks_every_folder_until_it_is_unlocked() {
    let rig = Rig::new();
    let registry = rig.open_with(NoPlatformKeys);
    let ask = rig.ask("Photos", Some(&key(1, KeyTier::Read)));
    let missing = Some(ErrorCode::KeyStoreMissing);
    assert_eq!(code(rig.add(&registry, &ask)), missing);
    let passphrase = || Secret::new("mine".to_owned());
    let set = SetPassphrase {
        old: None,
        new: passphrase(),
    };
    registry.change_passphrase(&set).unwrap();
    let photos = rig.add(&registry, &ask).unwrap();
    registry.pause(photos).unwrap();
    assert!(rig.told()[0].3);
    drop(registry);

    *rig.sync.told.lock().unwrap() = None;
    let registry = rig.open_with(NoPlatformKeys);
    let folder = registry.folder(photos).unwrap().folder;
    assert_eq!((folder.state, folder.by), (FolderState::Locked, None));
    assert_eq!(folder.tier, Tier::Read);
    let locked = Some(ErrorCode::KeyStoreLocked);
    assert_eq!(code(rig.add(&registry, &rig.ask("Music", None))), locked);
    assert_eq!(
        code(registry.raise(photos, &input(&key(1, KeyTier::Write)))),
        locked
    );
    assert_eq!(code(rig.unlink(&registry, photos)), locked);
    assert!(rig.sync.told.lock().unwrap().is_none());
    // What a key is needs no key store.
    let held = registry
        .inspect_key(&input(&key(1, KeyTier::Write)))
        .unwrap();
    assert_eq!((held.r#ref, held.held), (Some(photos), Some(Tier::Read)));

    let unlock = UnlockKeyStore {
        passphrase: Some(passphrase()),
    };
    registry.unlock_keys(&unlock).unwrap();
    let folder = registry.folder(photos).unwrap().folder;
    assert_eq!(folder.state, FolderState::Paused);
    assert_eq!(rig.told().len(), 1);
}

#[test]
fn an_inspected_key_is_not_kept() {
    let rig = Rig::new();
    let registry = rig.open();
    let link = format!(
        "https://licketysync.app/join#k={}&a=/ip4/192.0.2.7/udp/1/quic-v1",
        key(1, KeyTier::Read)
    );
    let inspected = registry.inspect_key(&input(&link)).unwrap();
    assert_eq!((inspected.tier, inspected.addresses), (Tier::Read, true));
    assert_eq!((inspected.r#ref, inspected.held), (None, None));
    let id = FolderKey::from_key_string(&key(1, KeyTier::Read))
        .unwrap()
        .folder_id();
    assert_eq!(registry.parts.keys.with_key(&id, |_| ()).unwrap(), None);
}

fn show(tier: Tier, form: KeyForm) -> ShowKey {
    ShowKey {
        tier,
        form,
        addresses: None,
        passphrase: None,
    }
}

fn with_passphrase(text: &str) -> ShowKey {
    ShowKey {
        passphrase: Some(Secret::new(text.to_owned())),
        ..show(Tier::Write, KeyForm::String)
    }
}

#[test]
fn a_key_is_shown_in_every_form_and_tier_it_has() {
    let rig = Rig::new();
    rig.prompt.set(Some(Outcome::Passed));
    let registry = rig.open();
    let ask = rig.ask("Photos", Some(&key(1, KeyTier::Write)));
    let photos = rig.add(&registry, &ask).unwrap();
    let caller = Caller::new(Listener::Private, None);
    for (tier, of) in [
        (Tier::Write, KeyTier::Write),
        (Tier::Read, KeyTier::Read),
        (Tier::Sealed, KeyTier::Sealed),
    ] {
        for form in [KeyForm::String, KeyForm::Words, KeyForm::Link] {
            let shown = registry.show_key(photos, &show(tier, form), &caller);
            if form == KeyForm::Words {
                assert_eq!(code(shown), Some(ErrorCode::BadRequest));
                continue;
            }
            // Whoever is given it gets that folder and no more than the tier.
            let shown = read_key(&shown.unwrap().key).unwrap().key;
            assert_eq!(shown.to_key_string().as_str(), key(1, of));
        }
    }
    // Only the write key asks the person, and words, which are not offered,
    // ask nobody.
    assert_eq!(rig.prompt.asked(), 2);
    for (tier, form) in [(Tier::Other, KeyForm::String), (Tier::Read, KeyForm::Other)] {
        let shown = registry.show_key(photos, &show(tier, form), &caller);
        assert_eq!(code(shown), Some(ErrorCode::BadRequest));
    }
    let mut link = show(Tier::Read, KeyForm::Link);
    link.addresses = Some(true);
    let shown = registry.show_key(photos, &link, &caller);
    assert_eq!(code(shown), Some(ErrorCode::NotSupported));
}

#[test]
fn a_key_this_device_lacks_is_not_shown_and_asks_nobody() {
    let rig = Rig::new();
    rig.prompt.set(Some(Outcome::Passed));
    let registry = rig.open();
    let ask = rig.ask("Photos", Some(&key(1, KeyTier::Sealed)));
    let photos = rig.add(&registry, &ask).unwrap();
    let caller = Caller::new(Listener::Private, None);
    for tier in [Tier::Write, Tier::Read] {
        let shown = registry.show_key(photos, &show(tier, KeyForm::String), &caller);
        assert_eq!(code(shown), Some(ErrorCode::KeyNotHeld));
    }
    let shown = registry.show_key(photos, &show(Tier::Sealed, KeyForm::String), &caller);
    assert_eq!(shown.unwrap().key.expose(), key(1, KeyTier::Sealed));
    assert_eq!(rig.prompt.asked(), 0);
}

#[test]
fn tm_39_write_key_needs_the_prompt() {
    let rig = Rig::new();
    rig.prompt.set(Some(Outcome::Refused));
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let caller = Caller::new(Listener::Private, None);
    let ask = show(Tier::Write, KeyForm::String);
    let try_it = || code(registry.show_key(photos, &ask, &caller));
    assert!(registry.service().unwrap().prompt);

    // Refused, or not answered in time. The next must wait, also when it
    // would be answered.
    assert_eq!(try_it(), Some(ErrorCode::PromptRefused));
    rig.prompt.set(Some(Outcome::Passed));
    assert_eq!(try_it(), Some(ErrorCode::TooMany));
    assert_eq!(rig.prompt.asked(), 1);
    let last = Duration::from_millis(1);
    rig.clock.advance(PROMPT_PAUSE.checked_sub(last).unwrap());
    assert_eq!(try_it(), Some(ErrorCode::TooMany));
    rig.clock.advance(last);
    assert_eq!(try_it(), None);
    assert_eq!(rig.prompt.asked(), 2);

    // A success serves one request.
    rig.prompt.set(Some(Outcome::Refused));
    assert_eq!(try_it(), Some(ErrorCode::PromptRefused));
    assert_eq!(rig.prompt.asked(), 3);
    rig.clock.advance(PROMPT_PAUSE);

    // Whoever asked has gone.
    rig.prompt.set(Some(Outcome::Passed));
    let gone = Caller::new(Listener::Private, None);
    gone.leave();
    let shown = registry.show_key(photos, &ask, &gone);
    assert_eq!(code(shown), Some(ErrorCode::PromptRefused));

    // A system that would let it pass without asking has no prompt.
    rig.prompt.set(Some(Outcome::NoPrompt));
    assert_eq!(try_it(), Some(ErrorCode::NeedsProtection));
    assert!(!registry.service().unwrap().prompt);
    // Without the package, installing it is the better way.
    rig.prompt.set(Some(Outcome::NotInstalled));
    let error = registry.show_key(photos, &ask, &caller).unwrap_err();
    assert_eq!(error, ApiError::needs_package());
}

#[test]
fn tm_39_there_is_one_prompt_at_a_time() {
    let rig = Rig::new();
    rig.prompt.set(None);
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let first = Caller::new(Listener::Private, None);
    let ask = show(Tier::Write, KeyForm::String);
    std::thread::scope(|scope| {
        let waits = scope.spawn(|| code(registry.show_key(photos, &ask, &first)));
        while rig.prompt.asked() == 0 {
            std::thread::yield_now();
        }
        let second = Caller::new(Listener::Private, None);
        let shown = registry.show_key(photos, &ask, &second);
        assert_eq!(code(shown), Some(ErrorCode::PromptOpen));
        // Everything else goes on meanwhile.
        registry.folder(photos).unwrap();
        first.leave();
        assert_eq!(waits.join().unwrap(), Some(ErrorCode::PromptRefused));
    });
}

/// Signing out counts while the person is asked, and after they agreed.
#[test]
fn tm_39_a_prompt_ends_with_its_session() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let ask = show(Tier::Write, KeyForm::String);
    let signed_out = Arc::new(AtomicBool::new(false));
    let page = Caller::new(Listener::Browser, Some(signed_out.clone()));
    // This one ends only when nobody waits.
    rig.prompt.set(None);
    std::thread::scope(|scope| {
        let waits = scope.spawn(|| code(registry.show_key(photos, &ask, &page)));
        while rig.prompt.asked() == 0 {
            std::thread::yield_now();
        }
        signed_out.store(true, Ordering::SeqCst);
        assert_eq!(waits.join().unwrap(), Some(ErrorCode::PromptRefused));
    });
    rig.clock.advance(PROMPT_PAUSE);
    // The person agreed, for somebody who is signed out by then.
    rig.prompt.set(Some(Outcome::Passed));
    let shown = registry.show_key(photos, &ask, &page);
    assert_eq!(rig.prompt.asked(), 2);
    assert_eq!(code(shown), Some(ErrorCode::PromptRefused));
}

/// A folder with a write key, on a device with the passphrase "mine".
fn with_a_passphrase() -> (Rig, Registry, FolderRef) {
    let rig = Rig::new();
    let registry = rig.open_with(NoPlatformKeys);
    let set = SetPassphrase {
        old: None,
        new: Secret::new("mine".to_owned()),
    };
    registry.change_passphrase(&set).unwrap();
    let ask = rig.ask("Photos", Some(&key(1, KeyTier::Write)));
    let photos = rig.add(&registry, &ask).unwrap();
    (rig, registry, photos)
}

#[test]
fn tm_39_a_passphrase_stands_in_where_there_is_no_prompt() {
    let (rig, registry, photos) = with_a_passphrase();
    let caller = Caller::new(Listener::Private, None);
    for none in [Outcome::NoPrompt, Outcome::NotInstalled] {
        rig.prompt.set(Some(none));
        let shown = registry.show_key(photos, &with_passphrase("mine"), &caller);
        assert_eq!(shown.unwrap().key.expose(), key(1, KeyTier::Write));
        for wrong in [with_passphrase("yours"), show(Tier::Write, KeyForm::Link)] {
            let shown = registry.show_key(photos, &wrong, &caller);
            assert_eq!(code(shown), Some(ErrorCode::WrongPassphrase));
        }
        // A browser has none to give, and is sent to the command line.
        let page = Caller::new(Listener::Browser, None);
        let error = registry
            .show_key(photos, &show(Tier::Write, KeyForm::Link), &page)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::NeedsCommandLine);
        assert_eq!(
            error.details.command.as_deref(),
            Some("licketysync key show")
        );
    }
}

/// The passphrase, right or wrong, changes nothing where the person can be
/// asked.
#[test]
fn tm_39_a_passphrase_never_replaces_a_prompt_that_is_there() {
    let (rig, registry, photos) = with_a_passphrase();
    let caller = Caller::new(Listener::Private, None);
    let try_it = |given: &str| code(registry.show_key(photos, &with_passphrase(given), &caller));
    for (nth, given) in ["mine", "yours"].into_iter().enumerate() {
        rig.prompt.set(Some(Outcome::Refused));
        assert_eq!(try_it(given), Some(ErrorCode::PromptRefused));
        // Nor does it get round the pause after a refusal, whatever became of
        // the prompt since.
        rig.prompt.set(Some(Outcome::NoPrompt));
        assert_eq!(try_it(given), Some(ErrorCode::TooMany));
        rig.clock.advance(PROMPT_PAUSE);
        rig.prompt.set(Some(Outcome::Passed));
        assert_eq!(try_it(given), None);
        assert_eq!(rig.prompt.asked(), 2 * (nth + 1));
    }
}

/// polkit says that it would ask, but no program is there to ask with, as
/// over SSH: the passphrase was refused as if there were a prompt.
#[test]
fn a_prompt_with_nobody_to_show_it_lets_the_passphrase_stand_in() {
    let (rig, registry, photos) = with_a_passphrase();
    rig.prompt.seems_there();
    rig.prompt.set(Some(Outcome::NoPrompt));
    assert!(registry.service().unwrap().prompt);
    let caller = Caller::new(Listener::Private, None);
    let shown = registry.show_key(photos, &show(Tier::Write, KeyForm::String), &caller);
    assert_eq!(code(shown), Some(ErrorCode::WrongPassphrase));
    let shown = registry.show_key(photos, &with_passphrase("yours"), &caller);
    assert_eq!(code(shown), Some(ErrorCode::WrongPassphrase));
    let shown = registry.show_key(photos, &with_passphrase("mine"), &caller);
    assert_eq!(shown.unwrap().key.expose(), key(1, KeyTier::Write));
    // The question is tried each time, since a program may be there by now.
    assert_eq!(rig.prompt.asked(), 3);
    let page = Caller::new(Listener::Browser, None);
    let shown = registry.show_key(photos, &show(Tier::Write, KeyForm::String), &page);
    assert_eq!(code(shown), Some(ErrorCode::NeedsCommandLine));
}

fn number(n: u64) -> FolderRef {
    FolderRef::new(n).unwrap()
}

fn record(name: &str) -> Record {
    Record {
        path: PathBuf::from("/nowhere").join(name),
        folder_id: "id".to_owned(),
        tier: Tier::Read,
        addresses: Vec::new(),
        full_control_seen: None,
        book: FolderBook::new(Some(name), None, &HAS).unwrap(),
        own: None,
    }
}

/// A store one of whose next commits fails: which, from 1, or 0 for none.
struct Failing(SqliteStorage, Arc<AtomicUsize>);

impl Storage for Failing {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.0.get(key)
    }

    fn scan_from(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        max: usize,
    ) -> Result<Vec<Entry>, StorageError> {
        self.0.scan_from(prefix, after, max)
    }

    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.0.put(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StorageError> {
        self.0.delete(key)
    }

    fn commit(&mut self) -> Result<(), StorageError> {
        let left = self.1.load(Ordering::Relaxed);
        self.1.store(left.saturating_sub(1), Ordering::Relaxed);
        if left == 1 {
            return Err(StorageError::Full);
        }
        self.0.commit()
    }

    fn rollback(&mut self) {
        self.0.rollback();
    }
}

#[test]
fn a_change_that_cannot_be_kept_changes_nothing() {
    let dir = TestDir::new();
    drop(registry(&dir.0, &Changes::new()));
    let open = || SqliteStorage::open(&dir.0.join("data").join(STORE)).unwrap();
    let full = Arc::new(AtomicUsize::new(0));
    let mut state = State::load(Box::new(Failing(open(), full.clone()))).unwrap();
    let one = |n, record| BTreeMap::from([(number(n), record)]);
    // Nor with the next change that can be.
    let settings = state.store.get(SETTINGS).unwrap();
    full.store(1, Ordering::Relaxed);
    let other = Kept::default().at(&dir.0, dir.0.join("other.ini"));
    assert!(state.note(&other).is_err());
    state.keep(one(1, Some(record("One")))).unwrap();
    assert_eq!(state.store.get(SETTINGS).unwrap(), settings);

    for change in [one(1, None), one(2, Some(record("Two")))] {
        full.store(1, Ordering::Relaxed);
        let error = state.keep(change).unwrap_err();
        assert_eq!(error.code, ErrorCode::StoreFailed);
        assert_eq!(state.folders, BTreeMap::from([(number(1), record("One"))]));
    }
    // The next commit takes nothing along that failed before.
    state.keep(one(3, Some(record("Three")))).unwrap();
    drop(state);
    let state = State::load(Box::new(open())).unwrap();
    let kept: Vec<_> = state.folders.keys().map(|n| n.get()).collect();
    assert_eq!(kept, [1, 3]);
}

/// What this release writes, and the least an older one could have.
#[test]
fn a_store_of_an_older_release_still_reads() {
    let dir = TestDir::new();
    drop(registry(&dir.0, &Changes::new()));
    let path = dir.0.join("data").join(STORE);
    let mut store = SqliteStorage::open(&path).unwrap();
    let book =
        br#"{"book":{"revision":4,"answered":true,"connectivity":{"lan-discovery":"default"},
        "defaults":{"lan-discovery":"on"},"device_name":"Attic","archive_days":7,"advanced":true},
        "file":{"data_dir":"/d","path":"/s","text":"advanced = on","before":{"text":null}}}"#;
    store.put(SETTINGS, book).unwrap();
    let folder = br#"{"path":"/a","folder_id":"id","tier":"write","book":{"name":"A",
        "paused":true,"revision":2,"switches":{"lan-discovery":"off"},
        "brake":{"on":false,"percent":10,"files":20},"tell_large_changes":false,
        "archive_days":3}}"#;
    store.put(&folder_key(number(1)), folder).unwrap();
    let least = br#"{"path":"/b","folder_id":"id","tier":"read","book":{"name":"B"}}"#;
    store.put(&folder_key(number(2)), least).unwrap();
    store.commit().unwrap();

    let state = State::load(Box::new(store)).unwrap();
    // Kept, though this release does not show it.
    let all = Has {
        archive: true,
        large_changes: true,
        ..HAS
    };
    let view = state.book().view(&all, "tower");
    assert!(view.setup.answered && view.advanced.value);
    assert_eq!(view.archive_days.unwrap().value, 7);
    assert_eq!(view.device_name.value, "Attic");
    let first = &state.folders.get(&number(1)).unwrap().book;
    assert_eq!((first.name.as_deref(), first.paused), (Some("A"), true));
    assert!(!first.tells());
    let second = &state.folders.get(&number(2)).unwrap().book;
    assert_eq!(*second, FolderBook::new(Some("B"), None, &HAS).unwrap());

    let mut store = state.store;
    store
        .put(SETTINGS, br#"{"book":{"answered":true}}"#)
        .unwrap();
    store.commit().unwrap();
    let state = State::load(store).unwrap();
    assert!(state.book().is_answered());
    let default = Book::default().view(&all, "tower");
    let view = state.book().view(&all, "tower");
    assert_eq!(view.connectivity, default.connectivity);
    assert_eq!(view.archive_days, default.archive_days);

    // What cannot be read is no reason to start afresh.
    let mut store = state.store;
    store.put(SETTINGS, b"7").unwrap();
    assert!(matches!(State::load(store), Err(RegistryError::Unreadable)));
}

/// A folder on a disk that no longer answers.
#[test]
fn a_dead_disk_does_not_stop_other_requests() {
    let dir = TestDir::new();
    std::fs::create_dir(dir.0.join("home")).unwrap();
    let mut registry = registry(&dir.0, &Changes::new());
    let pause = Arc::new(Barrier::new(2));
    registry.parts.places.pause = Some(pause.clone());
    let connectivity: Vec<_> = HAS
        .connectivity
        .iter()
        .map(|id| serde_json::json!({ "id": id, "state": "default" }))
        .collect();
    let change = serde_json::json!({ "revision": 1, "connectivity": connectivity });
    let change = serde_json::from_str(&change.to_string()).unwrap();
    registry.apply_settings(&change).unwrap();
    let add = serde_json::json!({ "path": dir.0.join("home/New"), "create": true });
    let add: AddFolder = serde_json::from_str(&add.to_string()).unwrap();
    let caller = Caller::new(Listener::Private, None);
    let confirming = Confirming::new(&RandomState::new(), "POST", "", b"", None);
    std::thread::scope(|scope| {
        let adding = scope.spawn(|| registry.add_folder(&add, &caller, &confirming));
        pause.wait();
        // The disk is being asked now.
        let is_free = registry.state.try_lock().is_ok();
        pause.wait();
        assert!(is_free);
        assert!(adding.join().unwrap().is_err());

        let ask = ListDirectories { path: None };
        let (registry, caller) = (&registry, &caller);
        let listing = scope.spawn(move || registry.directories(&ask, caller));
        pause.wait();
        let is_free = registry.state.try_lock().is_ok();
        pause.wait();
        assert!(is_free);
        listing.join().unwrap().unwrap();
    });
}

impl Rig {
    /// Another device with a write key has the folder open.
    pub(crate) fn sees_full_control(&self, folder: FolderRef) {
        let mut device = seen(1, &[(folder, Some(Connection::Lan))]);
        device.folders[0].tier = KeyTier::Write;
        *self.sync.seen.lock().unwrap() = vec![device];
    }
}

/// When another device with full control was last there.
pub(crate) fn noted(registry: &Registry, folder: FolderRef) -> Option<u64> {
    registry.state().folders[&folder].full_control_seen
}

/// What `forget-this-computer` says of each folder rests on it.
#[test]
fn when_another_device_had_full_control_outlives_a_restart() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let music = rig.add(&registry, &rig.ask("Music", None)).unwrap();
    let lan = Some(Connection::Lan);
    // One device, connected to these folders so; when it says it was last
    // seen is not asked.
    let look = |registry: &Registry, folders: &[(FolderRef, Option<Connection>)], tier| {
        let mut device = seen(1, folders);
        device.last_seen = u64::MAX;
        for shared in &mut device.folders {
            shared.tier = tier;
        }
        *rig.sync.seen.lock().unwrap() = vec![device];
        registry.note_devices();
    };
    let start = rig.clock.wall();
    let both = [(photos, lan), (music, lan)];
    look(&registry, &both, KeyTier::Read);
    look(&registry, &both, KeyTier::Sealed);
    assert_eq!(noted(&registry, photos), None, "neither gives full control");

    // Regression: a device that had left Photos and was still connected for
    // Music counted for both.
    look(&registry, &[(photos, None), (music, lan)], KeyTier::Write);
    assert_eq!(noted(&registry, photos), None);
    assert_eq!(noted(&registry, music), Some(start));

    look(&registry, &both, KeyTier::Write);
    assert_eq!(noted(&registry, photos), Some(start));
    // Not at each look, or the disk would never rest.
    rig.clock.advance(Duration::from_millis(NOTED_EVERY - 1));
    look(&registry, &both, KeyTier::Write);
    assert_eq!(noted(&registry, photos), Some(start));
    rig.clock.advance(Duration::from_millis(1));
    look(&registry, &both, KeyTier::Write);
    assert_eq!(noted(&registry, photos), Some(start + NOTED_EVERY));

    // A time from a clock that was ahead gives way.
    let ahead = Record {
        full_control_seen: Some(start + 9 * NOTED_EVERY),
        ..registry.state().folders[&photos].clone()
    };
    let ahead = BTreeMap::from([(photos, Some(ahead))]);
    registry.state().keep(ahead).unwrap();
    look(&registry, &both, KeyTier::Write);
    assert_eq!(noted(&registry, photos), Some(start + NOTED_EVERY));

    drop(registry);
    let known = known(&rig.dir.0.join("data"), rig.settings_file()).unwrap();
    let times = known.folders.iter().map(|folder| folder.other_seen);
    assert_eq!(times.collect::<Vec<_>>(), [Some(start + NOTED_EVERY); 2]);
}

/// A device seen in these folders, each with how it is connected there.
fn seen(number: u64, folders: &[(FolderRef, Option<Connection>)]) -> SeenDevice {
    let folders = folders.iter().map(|(folder, via)| SharedFolder {
        folder: *folder,
        tier: KeyTier::Read,
        via: *via,
    });
    SeenDevice {
        number,
        device: format!("device {number}"),
        name: Some("laptop".to_owned()),
        last_seen: 7,
        folders: folders.collect(),
    }
}

#[test]
fn a_folder_shows_the_devices_connected_for_it() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let music = rig.add(&registry, &rig.ask("Music", None)).unwrap();
    assert_eq!(registry.peers(None).unwrap().items.len(), 0);
    let lan = Some(Connection::Lan);
    *rig.sync.seen.lock().unwrap() = vec![
        seen(1, &[(photos, lan), (music, None)]),
        seen(2, &[(photos, None)]),
    ];

    let shown = |folder| {
        let shown = registry.folder(folder).unwrap().folder;
        (shown.state, shown.peers_connected)
    };
    assert_eq!(shown(photos), (FolderState::Connected, 1));
    assert_eq!(shown(music), (FolderState::WaitingForPeers, 0));
    let listed = registry.folders(None).unwrap().items;
    let listed: BTreeMap<_, _> = listed
        .into_iter()
        .map(|folder| (folder.r#ref, folder.peers_connected))
        .collect();
    assert_eq!(listed, BTreeMap::from([(photos, 1), (music, 0)]));

    let peers = registry.peers(None).unwrap().items;
    assert_eq!(peers.len(), 2);
    assert_eq!(peers[0].device, "device 1");
    assert_eq!(peers[0].name.as_deref(), Some("laptop"));
    assert_eq!((peers[0].connected, peers[0].via), (true, lan));
    assert_eq!(peers[0].folders, [photos, music]);
    assert_eq!((peers[1].connected, peers[1].via), (false, None));
    assert_eq!(peers[1].last_seen, Some(7));
    assert_eq!(registry.peers(Some(1)).unwrap().items.len(), 1);

    let peers = registry.folder_peers(music, None).unwrap().items;
    assert_eq!(peers.len(), 1);
    assert_eq!((peers[0].connected, peers[0].via), (false, None));
    assert_eq!(peers[0].tier, Some(Tier::Read));
    let peers = registry.folder_peers(photos, None).unwrap().items;
    assert_eq!(peers.len(), 2);
    assert_eq!((peers[0].connected, peers[0].via), (true, lan));

    // A paused folder is not shown as connected.
    registry.pause(photos).unwrap();
    assert_eq!(shown(photos).0, FolderState::Paused);
}

#[test]
fn a_device_that_needs_an_update_is_an_issue_until_it_is_dismissed() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let needed = |number, device| UpdateNeeded {
        number,
        device,
        folder: photos,
        count: 3,
        last_seen: 7,
    };
    let laptop = Some(("device 1".to_owned(), Some("laptop".to_owned())));
    *rig.sync.updates.lock().unwrap() = vec![needed(1, laptop), needed(2, None)];

    assert_eq!(registry.folder(photos).unwrap().folder.issues, 2);
    assert_eq!(registry.folders(None).unwrap().items[0].issues, 2);
    let issues = || registry.issues(&Query::default()).unwrap().items;
    let [known, nearby] = issues().try_into().unwrap();
    assert_eq!(known.code, IssueCode::UpdateNeeded);
    assert_eq!(
        known.message,
        "This device and \"laptop\" run versions of LicketySync that cannot talk to each other."
    );
    assert_eq!(
        known.fix,
        "Update LicketySync on both, the way you installed it."
    );
    assert_eq!(known.peer.unwrap().device, "device 1");
    assert_eq!((known.r#ref, known.count), (Some(photos), 3));
    assert_eq!(
        nearby.message,
        "This device and a device nearby run versions of LicketySync that cannot talk to each \
         other."
    );
    assert_eq!(nearby.peer, None);

    let run = |id, action| {
        registry.run_action(
            IssueId(id),
            action,
            &RunAction::default(),
            &rig.confirming(None),
        )
    };
    assert_eq!(
        run(3, Action::Dismiss).unwrap_err().code,
        ErrorCode::NotFound
    );
    assert_eq!(
        run(1, Action::Retry).unwrap_err().code,
        ErrorCode::NotOffered
    );
    let told = registry.parts.changes.during(|| {
        run(1, Action::Dismiss).unwrap();
    });
    let folder = (Changed::Folder, Some(photos));
    assert_eq!(told, [folder, (Changed::Issues, None)]);
    assert_eq!(issues().len(), 1);
}

#[test]
fn what_is_wrong_with_the_network_is_an_issue_that_can_be_tried_again() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let issues = || registry.issues(&Query::default()).unwrap().items;
    let failed = Problem {
        number: 4,
        code: IssueCode::NetworkFailed,
        count: 2,
        last_seen: 9,
    };
    let fails = || *rig.sync.problems.lock().unwrap() = vec![failed.clone()];
    fails();
    let [issue] = issues().try_into().unwrap();
    assert_eq!(
        (issue.id, issue.code),
        (IssueId(4), IssueCode::NetworkFailed)
    );
    assert_eq!((issue.count, issue.last_seen), (2, 9));
    assert_eq!(issue.message, IssueCode::NetworkFailed.message());
    assert_eq!(issue.fix, IssueCode::NetworkFailed.fix());
    assert_eq!(
        (issue.page, issue.r#ref),
        ("network-failed".to_owned(), None)
    );
    assert_eq!(issue.actions, [Action::Retry]);
    // It is no folder's.
    assert_eq!(registry.folder(photos).unwrap().folder.issues, 0);

    let run = |action| {
        let confirming = rig.confirming(None);
        registry.run_action(IssueId(4), action, &RunAction::default(), &confirming)
    };
    assert_eq!(code(run(Action::Dismiss)), Some(ErrorCode::NotOffered));
    assert_eq!(issues().len(), 1);
    // Both answer once it was tried.
    run(Action::Retry).unwrap();
    assert_eq!(issues(), []);
    fails();
    registry.run_checks().unwrap();
    assert_eq!(issues(), []);
    assert_eq!(code(run(Action::Retry)), Some(ErrorCode::NotFound));
}

/// Else each change of a setting would wait for it.
#[test]
fn a_look_for_problems_holds_up_no_change_of_the_settings() {
    assert_eq!(LOOKING, Duration::from_secs(10), "local-api.md §9");
    let rig = Rig::new();
    let registry = rig.open();
    rig.sync.looks_long.store(true, Ordering::SeqCst);
    std::thread::scope(|scope| {
        let check = scope.spawn(|| registry.run_checks());
        while rig.sync.looking.lock().unwrap().is_none() {
            assert!(!check.is_finished());
            std::thread::yield_now();
        }
        let is_free = registry.settling.try_lock().is_ok();
        *rig.sync.looking.lock().unwrap() = None;
        check.join().unwrap().unwrap();
        assert!(is_free);
    });
}

#[test]
fn what_syncs_hears_of_every_change_to_the_name_and_the_switches() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let told = || rig.sync.switches.lock().unwrap().clone();
    assert_eq!(told(), ("tower".to_owned(), vec![(true, true)]));
    let off = |id| {
        Some(vec![SettingChange {
            id,
            state: SettingState::At(SettingLevel::Off),
        }])
    };

    // The folder follows the device's settings, and then its own.
    let change = ChangeSettings {
        revision: registry.settings().unwrap().revision,
        connectivity: off(SettingId::LanDiscovery),
        device_name: Some("desk".to_owned()),
        archive_days: None,
        advanced: None,
    };
    registry.apply_settings(&change).unwrap();
    assert_eq!(told(), ("desk".to_owned(), vec![(false, true)]));
    let change = ChangeFolder {
        revision: registry.folder(photos).unwrap().revision,
        name: None,
        switches: off(SettingId::DirectConnections),
        tell_large_changes: None,
        archive_days: None,
    };
    registry.change_folder(photos, &change).unwrap();
    assert_eq!(told().1, [(false, false)]);

    let direct = SettingId::DirectConnections;
    let asked = registry.apply_to_folders(direct, &rig.confirming(None));
    let confirmed = rig.confirming(asked.unwrap_err().details.confirm);
    registry.apply_to_folders(direct, &confirmed).unwrap();
    assert_eq!(told().1, [(false, true)]);
}

/// A name from a directory would hide the one that syncs with the folder.
#[test]
fn a_folders_name_is_kept_only_when_the_person_typed_it() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let typed = AddFolder {
        name: Some("Songs".to_owned()),
        ..rig.ask("Music", None)
    };
    let music = rig.add(&registry, &typed).unwrap();
    let kept = |folder| registry.state().folders[&folder].book.name.clone();
    assert_eq!(kept(photos), None);
    assert_eq!(kept(music).as_deref(), Some("Songs"));
    let shown = |folder| registry.folder(folder).unwrap().folder.name;
    assert_eq!(
        (shown(photos), shown(music)),
        ("Photos".into(), "Songs".into())
    );
    let asked = registry.unlink(photos, &rig.confirming(None)).unwrap_err();
    let what = asked.details.consequences.unwrap();
    assert!(what[0].message.starts_with("\"Photos\" stops"));
    let change = ChangeFolder {
        revision: 1,
        name: Some("Pictures".to_owned()),
        switches: None,
        tell_large_changes: None,
        archive_days: None,
    };
    registry.change_folder(photos, &change).unwrap();
    assert_eq!(kept(photos).as_deref(), Some("Pictures"));
}

fn name_device(registry: &Registry, name: &str) -> Answer<Settings> {
    registry.apply_settings(&ChangeSettings {
        revision: registry.settings().unwrap().revision,
        connectivity: None,
        device_name: Some(name.to_owned()),
        archive_days: None,
        advanced: None,
    })
}

#[test]
fn the_settings_are_in_their_file_and_an_edit_there_goes_first() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let file = rig.settings_file();
    name_device(&registry, "desk").unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("\ndevice-name = desk\n"), "{text}");

    // Edited while the service runs: taken in at the next change, which is
    // refused, and what syncs hears of it.
    let edit = text.replace("lan-discovery = default", "lan-discovery = off");
    std::fs::write(&file, &edit).unwrap();
    let refused = code(name_device(&registry, "attic"));
    assert_eq!(refused, Some(ErrorCode::ChangedElsewhere));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), edit);
    let told = || rig.sync.switches.lock().unwrap().clone();
    assert_eq!(told(), ("desk".to_owned(), vec![(false, true)]));
    name_device(&registry, "attic").unwrap();

    // A comment stops nobody.
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, format!("# mine\n{text}")).unwrap();
    name_device(&registry, "den").unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.starts_with("# mine\n"));
    drop(registry);

    // Edited while it does not run.
    let edit = text.replace("direct-connections = default", "direct-connections = off");
    std::fs::write(&file, &edit).unwrap();
    let registry = rig.open();
    assert_eq!(told(), ("den".to_owned(), vec![(false, false)]));
    assert_eq!(registry.settings_trouble(), None);
    assert_eq!(registry.folder(photos).unwrap().folder.name, "Photos");
}

#[test]
fn a_wrong_settings_file_stops_changes_until_it_is_mended() {
    let rig = Rig::new();
    let registry = rig.open();
    rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let file = rig.settings_file();
    let text = std::fs::read_to_string(&file).unwrap();
    let wrong = text.replace("lan-discovery = default", "lan-discovery = no");
    std::fs::write(&file, &wrong).unwrap();
    for _ in 0..2 {
        let refused = name_device(&registry, "attic").unwrap_err();
        assert_eq!(refused.code, ErrorCode::SettingsFile);
        assert!(refused.message.starts_with("Line "), "{}", refused.message);
        assert!(refused.message.contains(&file.display().to_string()));
        // What the folders would follow is not known either.
        let lan = SettingId::LanDiscovery;
        let refused = registry.apply_to_folders(lan, &rig.confirming(None));
        assert_eq!(code(refused), Some(ErrorCode::SettingsFile));
    }
    let told = || rig.sync.switches.lock().unwrap().1.clone();
    assert_eq!(told(), [(false, true)]);
    drop(registry);
    let registry = rig.open();
    let trouble = registry.settings_trouble().unwrap();
    // The log takes it, so it names no path.
    assert!(
        trouble.starts_with("Line ")
            && !trouble.contains('/')
            && trouble.ends_with("until the file is right these are off: lan-discovery."),
        "{trouble}"
    );
    assert_eq!(told(), [(false, true)]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), wrong);
    std::fs::write(&file, &text).unwrap();
    assert_eq!(
        code(name_device(&registry, "den")),
        Some(ErrorCode::ChangedElsewhere)
    );
    name_device(&registry, "den").unwrap();
    assert_eq!(told(), [(true, true)]);
    std::fs::remove_file(&file).unwrap();
    drop(registry);
    assert_eq!(
        rig.open().settings_trouble().unwrap(),
        "settings.ini is gone. The last good settings stay in force."
    );
}

/// Before the setup an edit answers nothing, so nothing but the number says
/// that a client shows what the file no longer says.
#[test]
fn tm_25_a_confirmation_of_what_the_file_said_before_an_edit_is_refused() {
    let rig = Rig::new();
    let file = rig.settings_file();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(file.parent().unwrap())
        .unwrap();
    let write = |text: &str| {
        std::fs::write(&file, text).unwrap();
        let own = std::os::unix::fs::PermissionsExt::from_mode(0o600);
        std::fs::set_permissions(&file, own).unwrap();
    };
    write("lan-discovery = on\ndirect-connections = on\n");
    let registry = rig.open_unanswered(rig.platform.clone());
    let confirm = |shown: &Settings| {
        let all = shown.connectivity.iter().map(|setting| SettingChange {
            id: setting.id,
            state: setting.in_file.unwrap(),
        });
        registry.apply_settings(&ChangeSettings {
            revision: shown.revision,
            connectivity: Some(all.collect()),
            device_name: None,
            archive_days: None,
            advanced: None,
        })
    };
    let shown = registry.settings().unwrap();
    let edit = "lan-discovery = off\ndirect-connections = on\n";
    write(edit);
    // Also when another client had the file read again.
    for _ in 0..2 {
        assert_eq!(code(confirm(&shown)), Some(ErrorCode::ChangedElsewhere));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), edit);
        assert!(!registry.settings().unwrap().setup.answered);
    }
    let shown = registry.settings().unwrap();
    // A comment is no reason to ask again.
    write(&format!("# mine\n{edit}"));
    let now = confirm(&shown).unwrap();
    assert!(now.setup.answered);
    let on: Vec<_> = now.connectivity.iter().map(|s| s.effective).collect();
    assert_eq!(on, [SettingLevel::Off, SettingLevel::On]);
}

/// What a client that listens is told of the settings.
fn is_told(registry: &Registry, act: impl FnOnce()) -> bool {
    let marked = registry.parts.changes.during(act);
    marked.contains(&(Changed::Settings, None))
}

fn put_back(registry: &Registry, defaults: bool) -> Answer<Settings> {
    registry.put_settings_back(&PutBackSettings {
        defaults: Some(defaults),
    })
}

#[test]
fn a_reload_takes_an_edit_in_and_tells_of_it_until_it_was_seen() {
    let rig = Rig::new();
    let registry = rig.open();
    rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let file = rig.settings_file();
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(!is_told(&registry, || {
        registry.reload_settings().unwrap();
    }));
    let edit = text.replace("lan-discovery = default", "lan-discovery = off");
    std::fs::write(&file, &edit).unwrap();
    let old = registry.settings().unwrap();
    // A look for problems leaves an edit that is right for the reload.
    registry.run_checks().unwrap();
    assert_eq!(registry.settings().unwrap(), old);
    assert!(is_told(&registry, || {
        registry.reload_settings().unwrap();
    }));
    let told = || rig.sync.switches.lock().unwrap().1.clone();
    assert_eq!(told(), [(false, true)]);
    let now = registry.settings().unwrap();
    let changed = now.file.unwrap().changed;
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].name, "lan-discovery");

    // Only what was on the screen has been seen.
    let seen = |revision| registry.saw_settings(&SeenSettings { revision });
    let refused = code(seen(old.revision));
    assert_eq!(refused, Some(ErrorCode::ChangedElsewhere));
    assert!(is_told(&registry, || {
        let left = seen(now.revision).unwrap().file.unwrap().changed;
        assert_eq!(left, []);
    }));
    drop(registry);
    let shown = rig.open().settings().unwrap();
    assert_eq!(shown.file.unwrap().changed, []);
}

#[test]
fn a_wrong_settings_file_shows_and_the_last_good_one_can_come_back() {
    let rig = Rig::new();
    let registry = rig.open();
    rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let file = rig.settings_file();
    let text = std::fs::read_to_string(&file).unwrap();
    let wrong = text.replace("lan-discovery = default", "lan-discovery = no");
    let problem = || registry.settings().unwrap().file.unwrap().problem;
    let told = || rig.sync.switches.lock().unwrap().1.clone();
    std::fs::write(&file, &wrong).unwrap();
    assert_eq!(problem(), None);
    assert!(is_told(&registry, || {
        let _ = registry.run_checks();
    }));
    assert_eq!(problem().unwrap().off, [SettingId::LanDiscovery]);
    assert_eq!(told(), [(false, true)]);
    // A problem that is another one is news too, though it changes nothing.
    std::fs::write(&file, format!("{wrong}bogus\n")).unwrap();
    let first = problem();
    std::fs::write(&file, wrong.replace("discovery = no", "discovery = maybe")).unwrap();
    assert!(is_told(&registry, || {
        registry.reload_settings().unwrap();
    }));
    assert_ne!(problem(), first);
    // One that is gone is not told of again, though nobody asked to reload.
    std::fs::write(&file, &text).unwrap();
    let _ = registry.run_checks();
    assert_eq!(problem(), None);
    std::fs::write(&file, wrong.replace("discovery = no", "discovery = maybe")).unwrap();
    registry.reload_settings().unwrap();

    assert!(is_told(&registry, || {
        put_back(&registry, false).unwrap();
    }));
    assert_eq!(problem(), None);
    assert_eq!(told(), [(true, true)]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    let aside = file.with_file_name("settings.ini.wrong");
    assert!(std::fs::read_to_string(&aside).unwrap().contains("maybe"));
    // With nothing wrong there is nothing to put back.
    put_back(&registry, false).unwrap();
    assert!(!file.with_file_name("settings.ini.wrong.2").exists());
    name_device(&registry, "den").unwrap();
    assert_eq!(registry.settings_trouble(), None);

    // The recommended ones, whether the file is right or not.
    let off = text.replace("= default", "= off");
    for bad in ["", "bogus\n"] {
        std::fs::write(&file, format!("{off}{bad}")).unwrap();
        put_back(&registry, true).unwrap();
        assert_eq!(told(), [(true, true)]);
        assert_eq!(problem(), None);
    }

    // A page that shows what was there before changes nothing.
    let old = registry.settings().unwrap().revision;
    put_back(&registry, true).unwrap();
    let late = registry.apply_settings(&ChangeSettings {
        revision: old,
        connectivity: None,
        device_name: Some("late".to_owned()),
        archive_days: None,
        advanced: None,
    });
    assert_eq!(code(late), Some(ErrorCode::ChangedElsewhere));
}

#[test]
fn a_file_mended_meanwhile_is_not_set_aside() {
    let rig = Rig::new();
    let registry = rig.open();
    let file = rig.settings_file();
    std::fs::write(&file, "bogus\n").unwrap();
    registry.reload_settings().unwrap();
    let mended = "lan-discovery = off\ndirect-connections = on\n";
    std::fs::write(&file, mended).unwrap();
    let now = put_back(&registry, false).unwrap();
    assert_eq!(now.file.unwrap().problem, None);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), mended);
    assert!(!file.with_file_name("settings.ini.wrong").exists());
}

#[test]
fn a_put_back_that_fails_changes_nothing() {
    let rig = Rig::new();
    let registry = rig.open();
    let file = rig.settings_file();
    std::fs::write(&file, "bogus\n").unwrap();
    // Nothing can be written where the next file would be.
    let next = file.with_file_name("settings.ini.new");
    std::fs::create_dir_all(next.join("full")).unwrap();
    for defaults in [false, true] {
        let refused = code(put_back(&registry, defaults));
        assert_eq!(refused, Some(ErrorCode::StoreFailed));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "bogus\n");
        let now = registry.settings().unwrap();
        assert!(now.file.unwrap().problem.is_some());
    }
    // A wrong file that is a link is another program's.
    std::fs::rename(&file, file.with_file_name("other.ini")).unwrap();
    std::os::unix::fs::symlink(file.with_file_name("other.ini"), &file).unwrap();
    for defaults in [false, true] {
        let refused = code(put_back(&registry, defaults));
        assert_eq!(refused, Some(ErrorCode::SettingsFile));
    }
    let shown = registry.settings().unwrap().file.unwrap();
    assert!(shown.managed && shown.problem.unwrap().put_back.is_none());
}

#[test]
fn a_settings_file_that_is_a_link_is_read_and_left() {
    let rig = Rig::new();
    drop(rig.open());
    let (file, dots) = (rig.settings_file(), rig.dir.0.join("dots"));
    std::fs::create_dir(&dots).unwrap();
    std::fs::set_permissions(&dots, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::rename(&file, dots.join("ls.ini")).unwrap();
    // By way of a link in a third directory.
    let links = rig.dir.0.join("links");
    std::fs::create_dir(&links).unwrap();
    std::fs::set_permissions(&links, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(dots.join("ls.ini"), links.join("ls.ini")).unwrap();
    std::os::unix::fs::symlink(links.join("ls.ini"), &file).unwrap();
    let registry = rig.open();
    let refused = name_device(&registry, "attic").unwrap_err();
    assert_eq!(refused.code, ErrorCode::SettingsManaged);
    assert!(refused.message.contains(&file.display().to_string()));
    assert!(registry.settings().unwrap().file.unwrap().managed);
    // What the file says already can be confirmed.
    let same = ChangeSettings {
        revision: registry.settings().unwrap().revision,
        connectivity: Some(vec![SettingChange {
            id: SettingId::LanDiscovery,
            state: SettingState::Default,
        }]),
        device_name: None,
        archive_days: None,
        advanced: None,
    };
    registry.apply_settings(&same).unwrap();

    // None of the directories can be a folder.
    let data = rig.dir.0.join("data");
    std::fs::create_dir(data.join("sub")).unwrap();
    let own = [
        rig.dir.0.join("config"),
        links,
        dots.clone(),
        data.join("sub"),
        data,
        rig.dir.0.clone(),
    ];
    for dir in own {
        let ask = AddFolder {
            path: dir.display().to_string(),
            ..rig.ask("", None)
        };
        assert_eq!(code(rig.add(&registry, &ask)), Some(ErrorCode::BadPath));
    }

    // One beneath the file cannot change it.
    let beneath = dots.join("pictures");
    std::fs::create_dir(&beneath).unwrap();
    let ask = AddFolder {
        path: beneath.display().to_string(),
        ..rig.ask("", None)
    };
    rig.add(&registry, &ask).unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, format!("{text}device-name = desk\n")).unwrap();
    let refused = code(name_device(&registry, "attic"));
    assert_eq!(refused, Some(ErrorCode::ChangedElsewhere));

    // One that is a folder by then is no place to take settings from.
    let photos = rig.dir.0.join("home/Photos");
    rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    std::fs::write(photos.join("ls.ini"), "lan-discovery = off\n").unwrap();
    for (path, mode) in [(photos.clone(), 0o700), (photos.join("ls.ini"), 0o600)] {
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    }
    std::fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(photos.join("ls.ini"), &file).unwrap();
    let refused = name_device(&registry, "attic").unwrap_err();
    assert!(
        refused.message.contains("synced folder"),
        "{}",
        refused.message
    );
    assert_eq!(rig.sync.switches.lock().unwrap().1, [(true, true); 2]);
}

/// A full disk under the store, or under the file.
#[test]
fn settings_that_cannot_be_saved_stay_as_they_were() {
    let rig = Rig::new();
    drop(rig.open());
    let registry = rig.open();
    let before = registry.settings().unwrap();
    let text = std::fs::read(rig.settings_file()).unwrap();
    let fails = Arc::new(AtomicUsize::new(1));
    {
        let mut state = registry.state();
        let store = SqliteStorage::open(&rig.dir.0.join("other.db")).unwrap();
        state.store = Box::new(Failing(store, fails.clone()));
    }
    let failed = code(name_device(&registry, "attic"));
    assert_eq!(failed, Some(ErrorCode::StoreFailed));
    assert_eq!(registry.settings().unwrap(), before);
    assert_eq!(std::fs::read(rig.settings_file()).unwrap(), text);

    // The store may say something else then, until a look can note it.
    fails.store(0, Ordering::SeqCst);
    assert!(!registry.state().noted);
    registry.settle(registry.look_at_settings());
    assert!(registry.state().noted);
    let kept = registry.state().store.get(SETTINGS).unwrap().unwrap();
    let kept: Kept = body::read(&kept).unwrap();
    assert_eq!(kept, registry.state().settings);
    // A directory where the next file is to be made.
    let new = rig.dir.0.join("config/settings.ini.new");
    std::fs::create_dir(&new).unwrap();
    let failed = code(name_device(&registry, "attic"));
    assert_eq!(failed, Some(ErrorCode::StoreFailed));
    assert_eq!(registry.settings().unwrap(), before);
    let kept = registry.state().store.get(SETTINGS).unwrap().unwrap();
    let kept: Kept = body::read(&kept).unwrap();
    assert_eq!(kept, registry.state().settings);
    std::fs::remove_dir(&new).unwrap();
    name_device(&registry, "attic").unwrap();
}

/// Nothing is archived or held back while no file syncs, so a person is not
/// asked to trust that it is.
#[test]
fn a_setting_that_does_nothing_yet_is_neither_shown_nor_taken() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let settings = registry.settings().unwrap();
    assert_eq!(settings.archive_days, None);
    let folder = registry.folder(photos).unwrap();
    assert_eq!(folder.tell_large_changes, None);
    assert_eq!(folder.archive_days, None);

    let change = ChangeSettings {
        revision: settings.revision,
        connectivity: None,
        device_name: Some("desk".to_owned()),
        archive_days: Some(7),
        advanced: None,
    };
    let refused = registry.apply_settings(&change).unwrap_err();
    assert_eq!(refused.code, ErrorCode::BadSetting);
    assert_eq!(registry.settings().unwrap(), settings);
    let none = ChangeFolder {
        revision: folder.revision,
        name: Some("Pictures".to_owned()),
        switches: None,
        tell_large_changes: None,
        archive_days: None,
    };
    let punch = Some(vec![SettingChange {
        id: SettingId::HolePunching,
        state: SettingState::At(SettingLevel::On),
    }]);
    let mut add = rig.ask("Music", None);
    add.switches.clone_from(&punch);
    let refused = rig.add(&registry, &add).unwrap_err();
    assert_eq!(refused.code, ErrorCode::BadSetting);
    assert_eq!(refused.details.setting, Some(SettingId::HolePunching));
    for change in [
        ChangeFolder {
            tell_large_changes: Some(true),
            ..none.clone()
        },
        ChangeFolder {
            archive_days: Some(7),
            ..none.clone()
        },
        ChangeFolder {
            switches: punch.clone(),
            ..none
        },
    ] {
        let refused = registry.change_folder(photos, &change).unwrap_err();
        assert_eq!(refused.code, ErrorCode::BadSetting);
    }
    assert_eq!(registry.folder(photos).unwrap(), folder);
}

/// What is in a directory, by name.
fn names(path: &str) -> Vec<String> {
    let entries = std::fs::read_dir(path).unwrap();
    let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    let mut names: Vec<_> = names.collect();
    names.sort();
    names
}

/// The folder's ID and the two values in the marker of a directory.
fn marker(path: &str) -> [String; 3] {
    let text = std::fs::read_to_string(format!("{path}/.licketysync/folder")).unwrap();
    let parts: Vec<_> = text.split(' ').map(str::to_owned).collect();
    assert_eq!(
        (parts[0].as_str(), parts[4].as_str()),
        ("1", &*format!("{:032}\n", 0))
    );
    [parts[1].clone(), parts[2].clone(), parts[3].clone()]
}

#[test]
fn tm_35_an_added_folder_has_a_marker_that_the_store_knows() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    drop(registry);
    let registry = rig.open();
    let mut ask = rig.ask("New", None);
    ask.create = Some(true);
    let new = rig.add(&registry, &ask).unwrap();
    let [first, second] = ["Photos", "New"].map(|name| marker(&rig.path(name)));
    let state = registry.state();
    for (number, [id, device, own]) in [(photos, &first), (new, &second)] {
        let record = &state.folders[&number];
        assert_eq!(*id, record.folder_id);
        assert_eq!(*device, String::from(state.mark.unwrap()));
        assert_eq!(*own, String::from(record.own.unwrap()));
    }
    assert_eq!(first[1], second[1]);
    assert_ne!(first[2], second[2]);
    assert_ne!(first[1], first[2]);
}

#[test]
fn an_unlinked_folders_directory_can_be_added_again() {
    let rig = Rig::new();
    let registry = rig.open();
    std::fs::write(rig.path("Photos/a"), "a").unwrap();
    for _ in 0..2 {
        let ask = rig.ask("Photos", Some(&key(1, KeyTier::Sealed)));
        let photos = rig.add_anyway(&registry, &ask).unwrap();
        assert_eq!(names(&rig.path("Photos")), [".licketysync", "a"]);
        rig.unlink(&registry, photos).unwrap();
        assert_eq!(names(&rig.path("Photos")), ["a"]);
    }
}

impl Rig {
    /// Adds a folder, whatever there is to confirm.
    fn add_anyway(&self, registry: &Registry, request: &AddFolder) -> Answer<FolderRef> {
        self.add(registry, request).or_else(|asked| {
            if asked.code != ErrorCode::ConfirmNeeded {
                return Err(asked);
            }
            let caller = Caller::new(Listener::Private, None);
            let confirming = self.confirming(asked.details.confirm);
            let added = registry.add_folder(request, &caller, &confirming)?;
            Ok(added.r#ref)
        })
    }

    fn is_marked(&self, name: &str) -> bool {
        Path::new(&self.path(name)).join(".licketysync").exists()
    }
}

/// Regression: where a drive is mounted, an empty directory stays when it is
/// away, and the marker on it was then forgotten.
#[test]
fn a_folder_unlinked_while_its_disk_was_away_keeps_no_other_out() {
    let places = [
        ("Photos", "Photos", "Photos"),
        ("Photos", "Photos", "Photos/2026"),
        ("Photos/2026", "Photos", "Photos"),
        // Under another name by then.
        ("Photos", "Pictures", "Pictures"),
    ];
    for (there, back, added) in places {
        for stays in [false, true] {
            let rig = Rig::new();
            let registry = rig.open();
            std::fs::create_dir(rig.path("Photos/2026")).unwrap();
            let first = rig.add(&registry, &rig.ask(there, None)).unwrap();
            std::fs::rename(rig.path("Photos"), rig.path("away")).unwrap();
            if stays {
                std::fs::create_dir(rig.path("Photos")).unwrap();
            }
            rig.unlink(&registry, first).unwrap();
            if stays {
                std::fs::remove_dir(rig.path("Photos")).unwrap();
            }
            std::fs::rename(rig.path("away"), rig.path(back)).unwrap();
            drop(registry);
            let registry = rig.open();
            let again = rig.add_anyway(&registry, &rig.ask(added, None)).unwrap();
            let id = registry.folder(again).unwrap().folder_id;
            assert_eq!(marker(&rig.path(added))[0], id);
            let first = there.replace("Photos", back);
            assert_eq!(rig.is_marked(&first), first == added);
        }
    }
}

/// Regression: its mark was taken for that of the folder in the list, and the
/// answer said to unlink that one.
#[test]
fn a_mark_left_of_a_folder_that_was_joined_again_elsewhere_gives_way() {
    let rig = Rig::new();
    let registry = rig.open();
    let write_key = key(1, KeyTier::Write);
    let first = rig.add(&registry, &rig.ask("Photos", Some(&write_key)));
    std::fs::rename(rig.path("Photos"), rig.path("away")).unwrap();
    rig.unlink(&registry, first.unwrap()).unwrap();
    rig.add(&registry, &rig.ask("Music", Some(&write_key)))
        .unwrap();
    std::fs::rename(rig.path("away"), rig.path("Photos")).unwrap();
    let before = marker(&rig.path("Music"));
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let id = registry.folder(photos).unwrap().folder_id;
    assert_eq!(marker(&rig.path("Photos"))[0], id);
    assert_eq!(marker(&rig.path("Music")), before);
}

/// Moved or copied by the person, while the folder is still in the list.
#[test]
fn tm_35_the_marker_of_a_folder_in_the_list_is_never_taken_off() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    std::fs::create_dir_all(rig.path("Pictures/old")).unwrap();
    std::fs::rename(rig.path("Photos"), rig.path("Pictures/old/Photos")).unwrap();
    std::fs::create_dir(rig.path("Pictures/old/Photos/2026")).unwrap();
    let mut messages = BTreeSet::new();
    for name in [
        "Pictures/old/Photos",
        "Pictures",
        "Pictures/old/Photos/2026",
    ] {
        let error = rig.add_anyway(&registry, &rig.ask(name, None)).unwrap_err();
        assert_eq!(error.code, ErrorCode::PathInUse, "{name}");
        assert_eq!(error.details.r#ref, Some(photos), "{name}");
        messages.insert(error.message);
        assert!(rig.is_marked("Pictures/old/Photos"), "{name}");
    }
    assert_eq!(messages.len(), 2);
    // Unlinking is no way out without the key.
    let moved = rig.ask("Pictures/old/Photos", None);
    let fix = rig.add_anyway(&registry, &moved).unwrap_err().fix;
    assert!(fix.contains("save its key"), "{fix}");
}

/// A directory that is made is not looked through, and the other folder is none
/// of this device's.
#[test]
fn no_directory_is_made_in_another_programs_folder() {
    let rig = Rig::new();
    let registry = rig.open();
    std::fs::create_dir(rig.path(".licketysync")).unwrap();
    std::fs::write(rig.path(".licketysync/a"), "a").unwrap();
    let mut ask = rig.ask("New", None);
    ask.create = Some(true);
    let refused = rig.add(&registry, &ask).unwrap_err();
    assert_eq!(refused.code, ErrorCode::PathInUse);
    assert!(!Path::new(&ask.path).exists());
}

/// It may take long. It hangs here if it is not so.
#[test]
fn a_directory_is_looked_through_outside_the_turn() {
    let rig = Rig::new();
    let registry = rig.open();
    let (chosen, mark) = choose(&rig, &registry, "Photos", false);
    let _turn = registry.turn();
    registry.look_through(&mark, &chosen).unwrap();
}

/// Older versions of the person's files, in time.
#[test]
fn what_else_a_hidden_directory_holds_stays_after_an_unlink() {
    let rig = Rig::new();
    let registry = rig.open();
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let older = rig.path("Photos/.licketysync/older");
    std::fs::write(&older, "a").unwrap();
    rig.unlink(&registry, photos).unwrap();
    assert!(Path::new(&older).exists());
    let refused = rig.add(&registry, &rig.ask("Photos", None)).unwrap_err();
    assert_eq!(refused.code, ErrorCode::PathInUse);
    assert!(refused.fix.contains(".licketysync"), "{}", refused.fix);
    assert!(Path::new(&older).exists());
    std::fs::remove_file(&older).unwrap();
    rig.add(&registry, &rig.ask("Photos", None)).unwrap();
}

#[test]
fn a_directory_that_cannot_be_marked_is_refused_in_words_and_left_as_it_was() {
    let in_use = ErrorCode::PathInUse;
    // What is there, and the code.
    let table = [
        (Some("Photos/.licketysync/a"), in_use),
        (Some("Photos/2026/.licketysync/a"), in_use),
        (Some(".licketysync/a"), in_use),
        (Some("Photos/.licketysync"), ErrorCode::BadPath),
        (Some("Photos/2026/.syncignore"), ErrorCode::BadPath),
        // Closed to this user.
        (None, ErrorCode::BadPath),
    ];
    let mut messages = BTreeSet::new();
    for (there, expected) in table {
        let rig = Rig::new();
        let registry = rig.open();
        let photos = PathBuf::from(rig.path("Photos"));
        if let Some(there) = there {
            let there = PathBuf::from(rig.path(there));
            std::fs::create_dir_all(there.parent().unwrap()).unwrap();
            std::fs::write(there, "a").unwrap();
        } else if rustix::process::geteuid().is_root() {
            // Nothing is closed to root.
            continue;
        } else {
            let closed = std::os::unix::fs::PermissionsExt::from_mode(0o500);
            std::fs::set_permissions(&photos, closed).unwrap();
        }
        let before = names(&rig.path("Photos"));
        let ask = rig.ask("Photos", Some(&key(1, KeyTier::Sealed)));
        let error = rig.add_anyway(&registry, &ask).unwrap_err();
        assert_eq!(error.code, expected, "{there:?}");
        assert!(messages.insert(error.message), "{there:?}");
        assert_eq!(names(&rig.path("Photos")), before, "{there:?}");
        assert_eq!(rig.told(), []);
        assert!(registry.state().folders.is_empty(), "{there:?}");
        let id = FolderKey::from_key_string(&key(1, KeyTier::Sealed)).unwrap();
        let kept = registry.parts.keys.with_key(&id.folder_id(), |_| ());
        assert_eq!(kept.unwrap(), None);
    }
}

/// Whichever step of adding or unlinking cannot be kept.
#[test]
fn a_full_disk_leaves_no_marker_without_a_folder() {
    for (name, create) in [("Photos", None), ("New", Some(true))] {
        let mut failures = 0;
        for failing in 1.. {
            let rig = Rig::new();
            let mut registry = rig.open();
            let full = Arc::new(AtomicUsize::new(failing));
            let other = SqliteStorage::open(&rig.dir.0.join("data/other.db")).unwrap();
            registry.state.get_mut().unwrap().store = Box::new(Failing(other, full.clone()));
            let mut ask = rig.ask(name, None);
            ask.create = create;
            let added = rig.add(&registry, &ask);
            if added.is_ok() {
                break;
            }
            failures += 1;
            assert_eq!(code(added), Some(ErrorCode::StoreFailed));
            assert_eq!(Path::new(&ask.path).exists(), create.is_none());
            assert!(!rig.is_marked(name));
            let photos = rig.add(&registry, &ask).unwrap();
            full.store(1, Ordering::Relaxed);
            let unlinked = rig.unlink(&registry, photos);
            assert_eq!(code(unlinked), Some(ErrorCode::StoreFailed));
            // It is still in the list, and its directory marked.
            assert!(rig.is_marked(name));
            rig.unlink(&registry, photos).unwrap();
            assert!(!rig.is_marked(name));
        }
        // The device's value, and the folder.
        assert_eq!(failures, 2);
    }
}

/// A place for a folder as it is checked, and the values for its marker.
fn choose(rig: &Rig, registry: &Registry, name: &str, create: bool) -> (Chosen, Mark) {
    let places = &registry.parts.places;
    let path = PathBuf::from(rig.path(name));
    let chosen = places.check(&path, create, false, []).unwrap();
    let mark = registry.new_mark(&registry.make_key().unwrap()).unwrap();
    (chosen, mark)
}

/// The service ended between the marker and the folder.
#[test]
fn a_marker_from_an_adding_cut_short_keeps_no_folder_out() {
    let rig = Rig::new();
    let registry = rig.open();
    let (chosen, mark) = choose(&rig, &registry, "Photos", false);
    registry.put_on(&mark, &chosen).unwrap();
    assert!(rig.is_marked("Photos"));
    drop(registry);
    let registry = rig.open();
    assert_eq!(registry.folders(None).unwrap().items.len(), 0);
    let photos = rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let id = registry.folder(photos).unwrap().folder_id;
    assert_eq!(marker(&rig.path("Photos"))[0], id);
}

/// Another user of the computer, who may write in the directory above, puts a
/// link in the place of the directory that was checked or made.
#[test]
fn tm_35_no_marker_gets_where_a_path_leads_later() {
    for name in ["Photos", "New"] {
        for again in [false, true] {
            let rig = Rig::new();
            let registry = rig.open();
            let (mut chosen, mark) = choose(&rig, &registry, name, name == "New");
            chosen.make().unwrap();
            let path = rig.path(name);
            std::fs::rename(&path, rig.path("aside")).unwrap();
            std::os::unix::fs::symlink(rig.path("Music"), &path).unwrap();
            if again {
                mark.put_on(chosen.directory()).unwrap();
                assert!(rig.is_marked("aside"));
                mark.take_off(chosen.directory());
            } else {
                let refused = registry.put_on(&mark, &chosen);
                assert_eq!(code(refused), Some(ErrorCode::BadPath));
                mark.take_off(chosen.directory());
            }
            assert_eq!(names(&rig.path("Music")), [""; 0], "{name}");
            assert_eq!(names(&rig.path("aside")), [""; 0], "{name}");
        }
    }
}

/// As before there were markers.
#[test]
fn a_folder_without_a_marker_is_unlinked_and_its_directory_left_as_it_is() {
    let rig = Rig::new();
    let registry = rig.open();
    let path = PathBuf::from(rig.path("Photos"));
    let record = Record {
        path: path.clone(),
        ..record("Photos")
    };
    registry.insert(number(1), record).unwrap();
    std::fs::create_dir(path.join(".licketysync")).unwrap();
    rig.unlink(&registry, number(1)).unwrap();
    assert!(path.join(".licketysync").exists());
}

#[test]
fn a_markers_value_is_read_only_as_it_is_written_and_never_printed() {
    let text = "00ff".repeat(8);
    let value = MarkValue::try_from(text.clone()).unwrap();
    assert_eq!(String::from(value), text);
    assert_eq!(format!("{value:?}"), "MarkValue { .. }");
    let bad = [
        text[1..].to_owned(),
        text.replace('f', "F"),
        format!("+{}", &text[1..]),
        String::new(),
        format!("0{text}"),
    ];
    for bad in bad {
        assert!(MarkValue::try_from(bad.clone()).is_err(), "{bad}");
    }
}
