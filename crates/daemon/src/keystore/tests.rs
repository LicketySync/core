// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The key store on a made-up platform and temporary directories.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use licketysync_api::Secret;
use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::service::{KeyStoreLock, KeyStoreState};
use licketysync_engine::config::MAX_FOLDERS;
use licketysync_keys::key_store::{Cost, StoreKey, checksum};
use licketysync_keys::{FolderKey, Suite, Tier, WriteKey, WriteSecret};
use proptest::prelude::*;
use zeroize::Zeroizing;

use super::files::{Files, NAME, NEW};
use super::format::{self, Contents, HEAD, MAGIC, MAX_FILE, Sealed, Source};
use super::{Asking, KeyStore, KeyStoreError, NoPlatformKeys, PlatformKeys, StoreId, Unavailable};
use crate::api::tests::TestDir;
use crate::clock::testing::CountingRandom;
use crate::clock::{NoRandomness, Random};

#[derive(Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is one thing that a test sets"
)]
pub(crate) struct Items {
    pub(crate) keys: BTreeMap<StoreId, [u8; 32]>,
    pub(crate) locked: bool,
    /// Whether the person unlocks it when asked.
    pub(crate) yields: bool,
    /// Whether what is put does not stay.
    forgets: bool,
    /// Whether what is put comes back as something else.
    garbles: bool,
    pub(crate) asked: usize,
}

impl Items {
    fn enter(&mut self, asking: Asking) -> Result<(), Unavailable> {
        if self.locked && asking == Asking::Allowed {
            self.asked += 1;
            self.locked = !self.yields;
        }
        if self.locked {
            Err(Unavailable::Locked)
        } else {
            Ok(())
        }
    }
}

/// A platform's keystore in memory.
#[derive(Clone, Default)]
pub(crate) struct FakePlatform(Arc<Mutex<Items>>);

impl FakePlatform {
    pub(crate) fn set(&self, change: impl FnOnce(&mut Items)) {
        change(&mut self.0.lock().unwrap());
    }

    pub(crate) fn len(&self) -> usize {
        self.0.lock().unwrap().keys.len()
    }

    pub(crate) fn asked(&self) -> usize {
        self.0.lock().unwrap().asked
    }
}

impl PlatformKeys for FakePlatform {
    fn get(&self, id: &StoreId, asking: Asking) -> Result<Option<StoreKey>, Unavailable> {
        let mut items = self.0.lock().unwrap();
        items.enter(asking)?;
        let key = items.keys.get(id);
        Ok(key.map(|key| StoreKey::from_bytes(Zeroizing::new(*key))))
    }

    fn put(&self, id: &StoreId, key: &StoreKey, asking: Asking) -> Result<(), Unavailable> {
        let mut items = self.0.lock().unwrap();
        items.enter(asking)?;
        let mut key = *key.expose();
        key[0] ^= u8::from(items.garbles);
        if !items.forgets {
            items.keys.insert(*id, key);
        }
        Ok(())
    }

    fn remove(&self, id: &StoreId, asking: Asking) -> Result<(), Unavailable> {
        let mut items = self.0.lock().unwrap();
        items.enter(asking)?;
        items.keys.remove(id);
        Ok(())
    }
}

/// A generator that has run dry.
struct Dry;

impl Random for Dry {
    fn fill(&self, _: &mut [u8]) -> Result<(), NoRandomness> {
        Err(NoRandomness)
    }
}

fn open_with(dir: &Path, platform: impl PlatformKeys) -> Result<KeyStore, KeyStoreError> {
    // Another start draws other bytes.
    let random = CountingRandom::default();
    let len = std::fs::metadata(dir.join(NAME)).map_or(0, |meta| meta.len());
    for _ in 0..len {
        random.fill(&mut [0; 8]).unwrap();
    }
    KeyStore::open(dir, Box::new(platform), Arc::new(random))
}

fn open(dir: &TestDir, platform: impl PlatformKeys) -> KeyStore {
    open_with(&dir.0, platform).unwrap()
}

fn secret(text: &str) -> Secret {
    Secret::new(text.to_owned())
}

fn write_key(byte: u8) -> FolderKey {
    let secret = WriteSecret::from_bytes([byte; 32]);
    WriteKey::from_secret(Suite::FOLDER, secret).unwrap().into()
}

/// A lower key as another device gave it: without the verification key.
fn received(byte: u8, tier: Tier) -> FolderKey {
    let text = write_key(byte).lowered(tier).unwrap().to_key_string();
    FolderKey::from_key_string(&text).unwrap()
}

fn bytes(dir: &TestDir) -> Vec<u8> {
    std::fs::read(dir.0.join(NAME)).unwrap()
}

fn holds(store: &KeyStore, key: &FolderKey) -> bool {
    let same = |held: &FolderKey| held.to_stored() == key.to_stored();
    store.with_key(&key.folder_id(), same).unwrap() == Some(true)
}

fn code(error: KeyStoreError) -> ErrorCode {
    ApiError::from(error).code
}

#[test]
fn a_new_device_keeps_its_seed_and_keys_with_the_platforms_help() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    let store = open(&dir, platform.clone());
    assert_eq!(store.state(), KeyStoreState::Open);
    assert!(!store.has_passphrase());
    assert_eq!(platform.len(), 1);
    let device = store.device_id().unwrap();
    let keys = [
        write_key(1),
        received(2, Tier::Read),
        received(3, Tier::Sealed),
    ];
    for key in &keys {
        store.keep(key.lowered(key.tier()).unwrap()).unwrap();
    }
    drop(store);

    let store = open(&dir, platform.clone());
    assert_eq!(store.device_id(), Some(device));
    assert!(keys.iter().all(|key| holds(&store, key)));
    assert_eq!(platform.len(), 1);

    let random = CountingRandom::default();
    random.fill(&mut [0; 1]).unwrap();
    let other = TestDir::new();
    let other = KeyStore::open(&other.0, Box::new(platform), Arc::new(random)).unwrap();
    assert_ne!(other.device_id(), Some(device));
}

#[test]
fn nothing_in_the_file_is_in_the_clear() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    let store = open(&dir, platform.clone());
    store.keep(write_key(0x77)).unwrap();
    let file = bytes(&dir);
    let kept = *platform.0.lock().unwrap().keys.values().next().unwrap();
    for hidden in [[0x77; 32], kept, write_key(0x77).folder_id().0] {
        assert!(!file.windows(32).any(|part| part == hidden));
    }
    let mode = std::fs::metadata(dir.0.join(NAME)).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o600);
}

#[test]
fn a_locked_platform_locks_the_store_and_asks_the_person_only_when_they_act() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    drop(open(&dir, platform.clone()));
    let before = bytes(&dir);
    platform.set(|items| items.locked = true);
    let store = open(&dir, platform.clone());
    store.look_again();
    assert_eq!(store.state(), KeyStoreState::Locked);
    assert_eq!(store.lock(), Some(KeyStoreLock::Keyring));
    assert_eq!(store.device_id(), None);
    let error = store.ready(Asking::Not).unwrap_err();
    assert!(matches!(error, KeyStoreError::PlatformLocked));
    assert_eq!(platform.asked(), 0);

    let error = store.keep(write_key(1)).unwrap_err();
    assert_eq!(code(error), ErrorCode::KeyStoreLocked);
    assert_eq!(platform.asked(), 1);
    assert!(store.unlock(None).is_err());
    assert_eq!(platform.asked(), 2);
    platform.set(|items| items.yields = true);
    store.unlock(None).unwrap();
    assert_eq!(store.state(), KeyStoreState::Open);
    assert_eq!(bytes(&dir), before);
}

/// What unlocking the keyring does not help with is not said to be locked.
#[test]
fn a_platform_that_lost_the_key_is_told_from_a_locked_one() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    drop(open(&dir, platform.clone()));
    let before = bytes(&dir);
    let garble = |items: &mut Items| items.keys.values_mut().for_each(|key| key[0] ^= 1);
    let lose = |items: &mut Items| items.keys.clear();
    for change in [&garble as &dyn Fn(&mut Items), &lose] {
        platform.set(|items| change(items));
        let store = open(&dir, platform.clone());
        assert_eq!(store.state(), KeyStoreState::Locked);
        let error = store.unlock(None).unwrap_err();
        assert!(matches!(error, KeyStoreError::PlatformLost));
        assert_eq!(ApiError::from(error), ApiError::platform_keys_lost());
        assert!(store.keep(write_key(1)).is_err());
        assert_eq!(bytes(&dir), before);
    }
}

#[test]
fn a_platform_that_is_ready_later_serves_without_a_restart() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    platform.set(|items| items.locked = true);
    let store = open(&dir, platform.clone());
    // It is there, so no passphrase is needed.
    assert_eq!(store.state(), KeyStoreState::Locked);
    assert_eq!(store.lock(), Some(KeyStoreLock::Keyring));
    assert_eq!(
        code(store.ready(Asking::Not).unwrap_err()),
        ErrorCode::KeyStoreLocked
    );
    store.look_again();
    assert_eq!(store.state(), KeyStoreState::Locked);
    platform.set(|items| items.locked = false);
    store.look_again();
    assert_eq!(store.state(), KeyStoreState::Open);
    assert_eq!(platform.asked(), 0);

    // Or the person unlocks it when asked to.
    for act in [
        |store: &KeyStore| store.unlock(None),
        |store: &KeyStore| store.keep(write_key(1)),
    ] {
        let dir = TestDir::new();
        let platform = FakePlatform::default();
        platform.set(|items| {
            items.locked = true;
            items.yields = true;
        });
        let store = open(&dir, platform.clone());
        assert_eq!(platform.asked(), 0);
        act(&store).unwrap();
        assert_eq!(platform.asked(), 1);
        assert_eq!(open(&dir, platform).state(), KeyStoreState::Open);
    }
}

#[test]
fn a_platform_that_does_not_keep_the_key_gets_no_store_and_keeps_nothing() {
    let forgets = |items: &mut Items| items.forgets = true;
    let garbles = |items: &mut Items| items.garbles = true;
    for change in [&forgets as &dyn Fn(&mut Items), &garbles] {
        let dir = TestDir::new();
        let platform = FakePlatform::default();
        platform.set(|items| change(items));
        let store = open(&dir, platform.clone());
        assert_eq!(store.state(), KeyStoreState::Missing);
        assert_eq!(store.lock(), None);
        assert_eq!(platform.len(), 0);
        assert!(!dir.0.join(NAME).exists());
    }
}

/// A key that no file needs is not left behind.
#[test]
fn a_store_that_cannot_be_written_leaves_no_key_with_the_platform() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    std::fs::create_dir(dir.0.join(NEW)).unwrap();
    let random = Arc::new(CountingRandom::default());
    let made = KeyStore::open(&dir.0, Box::new(platform.clone()), random);
    assert!(matches!(made, Err(KeyStoreError::Io(_))));
    assert_eq!(platform.len(), 0);
    // Nothing else is wrong.
    std::fs::remove_dir(dir.0.join(NEW)).unwrap();
    assert_eq!(open(&dir, platform.clone()).state(), KeyStoreState::Open);
    assert_eq!(platform.len(), 1);
}

/// The disk fails to confirm the new file's name, which is there all the same.
#[test]
fn a_change_that_may_not_last_counts_and_is_reported() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    let start = |unsure| {
        let files = Files::new(&dir.0);
        files.unsure.store(unsure, Ordering::SeqCst);
        let random = CountingRandom::default();
        KeyStore::open_at(files, Box::new(platform.clone()), Arc::new(random))
    };
    // The service starts all the same, and the file needs its key.
    let store = start(true).unwrap();
    assert_eq!(store.state(), KeyStoreState::Open);
    assert_eq!(platform.len(), 1);
    drop(store);
    let store = start(false).unwrap();
    assert_eq!(store.state(), KeyStoreState::Open);

    let unsure = |on| store.files.unsure.store(on, Ordering::SeqCst);
    let not_lasting = |done: Result<(), KeyStoreError>| {
        let error = done.unwrap_err();
        assert!(matches!(error, KeyStoreError::NotLasting(_)), "{error}");
        assert!(ApiError::from(error).message.contains("is made"));
    };
    unsure(true);
    not_lasting(store.keep(write_key(1)));
    assert!(holds(&store, &write_key(1)));
    not_lasting(store.keep(write_key(2)));
    not_lasting(store.erase(&write_key(2).folder_id()));
    assert!(!holds(&store, &write_key(2)));
    // The old file may come back, so its key stays too.
    let error = store.set_passphrase(None, &secret("mine")).unwrap_err();
    assert!(matches!(error, KeyStoreError::PassphraseNotLasting(_)));
    let error = ApiError::from(error);
    assert!(error.message.contains("passphrase is set"), "{error}");
    assert!(error.message.contains("keyring"), "{error}");
    assert_eq!(platform.len(), 1);
    // Nor does an unlock remove it before a file lasts.
    store.unlock(Some(&secret("mine"))).unwrap();
    assert_eq!(platform.len(), 1);
    assert_eq!(store.lock(), Some(KeyStoreLock::Passphrase));
    store.check_passphrase(&secret("mine")).unwrap();
    unsure(false);
    let mine = secret("mine");
    store.set_passphrase(Some(&mine), &mine).unwrap();
    assert_eq!(platform.len(), 0);

    let store = open(&dir, platform.clone());
    store.unlock(Some(&mine)).unwrap();
    assert!(holds(&store, &write_key(1)));
    assert!(!holds(&store, &write_key(2)));
}

/// The keyring locked itself after the start.
#[test]
fn a_passphrase_set_while_the_keyring_is_locked_does_not_hide_the_key_left_there() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    let store = open(&dir, platform.clone());
    platform.set(|items| items.locked = true);
    let error = store.set_passphrase(None, &secret("mine")).unwrap_err();
    assert!(matches!(error, KeyStoreError::OldKeyLeft));
    assert_eq!(code(error), ErrorCode::KeyringEntryLeft);
    assert_eq!((platform.asked(), platform.len()), (1, 1));
    // The passphrase stands.
    let mine = secret("mine");
    store.check_passphrase(&mine).unwrap();
    // Setting one again tries again, and may ask.
    platform.set(|items| items.yields = true);
    store.set_passphrase(Some(&mine), &mine).unwrap();
    assert_eq!((platform.asked(), platform.len()), (2, 0));
}

#[test]
fn a_key_left_in_the_keyring_is_removed_after_a_restart() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    let store = open(&dir, platform.clone());
    platform.set(|items| items.locked = true);
    let mine = secret("mine");
    assert!(store.set_passphrase(None, &mine).is_err());
    // A change of a key and another passphrase do not forget it.
    store.keep(write_key(1)).unwrap();
    let other = secret("other");
    assert!(store.set_passphrase(Some(&mine), &other).is_err());
    let asked = platform.asked();
    drop(store);

    let store = open(&dir, platform.clone());
    store.unlock(Some(&other)).unwrap();
    assert_eq!(platform.len(), 1);
    platform.set(|items| items.locked = false);
    let store = open(&dir, platform.clone());
    assert_eq!(platform.len(), 1);
    store.unlock(Some(&other)).unwrap();
    assert_eq!(platform.len(), 0);
    assert_eq!(platform.asked(), asked);
    assert!(holds(&store, &write_key(1)));

    // The file no longer names it.
    let store = open(&dir, platform);
    let before = bytes(&dir);
    store.unlock(Some(&other)).unwrap();
    assert_eq!(bytes(&dir), before);
}

#[test]
fn a_passphrase_is_the_same_however_its_letters_are_written() {
    let dir = TestDir::new();
    let store = open(&dir, NoPlatformKeys);
    let composed = secret("\u{e9} \u{ac00}");
    let decomposed = secret("e\u{301} \u{1100}\u{1161}");
    store.set_passphrase(None, &decomposed).unwrap();
    store.check_passphrase(&composed).unwrap();
    let store = open(&dir, NoPlatformKeys);
    store.unlock(Some(&composed)).unwrap();
    store.set_passphrase(Some(&decomposed), &composed).unwrap();
    let store = open(&dir, NoPlatformKeys);
    assert!(store.unlock(Some(&secret("e \u{ac00}"))).is_err());
    store.unlock(Some(&decomposed)).unwrap();
}

#[test]
fn a_key_is_lowered_only_on_purpose() {
    let dir = TestDir::new();
    let store = open(&dir, FakePlatform::default());
    store.keep(write_key(1)).unwrap();
    let error = store.keep(received(1, Tier::Read)).unwrap_err();
    assert!(matches!(error, KeyStoreError::Lower));
    assert!(holds(&store, &write_key(1)));
    store.lower(received(1, Tier::Read)).unwrap();
    assert!(holds(&store, &received(1, Tier::Read)));
}

/// A file that cannot be used says why, also when only unlocking shows it.
#[test]
fn each_problem_with_the_file_has_its_own_words() {
    for (error, word) in [
        (KeyStoreError::Damaged, "damaged"),
        (KeyStoreError::Newer, "newer"),
        (KeyStoreError::TestVersion, "test version"),
        (KeyStoreError::Unsafe, "link"),
        (KeyStoreError::Appeared, "while"),
    ] {
        let error = ApiError::from(error);
        assert_eq!(error.code, ErrorCode::StoreFailed);
        assert!(error.message.contains(word), "{error}");
        assert_ne!(error.fix, ApiError::new(ErrorCode::StoreFailed).fix);
    }
    let memory = ApiError::from(KeyStoreError::Memory);
    assert!(memory.message.contains("memory"), "{memory}");
    let empty = ApiError::from(KeyStoreError::EmptyPassphrase);
    assert!(empty.message.contains("empty"), "{empty}");
}

#[test]
fn a_passphrase_opens_the_store_after_each_start() {
    let dir = TestDir::new();
    let store = open(&dir, NoPlatformKeys);
    assert_eq!(store.state(), KeyStoreState::Missing);
    let error = store.unlock(Some(&secret("first"))).unwrap_err();
    assert_eq!(code(error), ErrorCode::KeyStoreMissing);
    let error = store.set_passphrase(None, &secret("")).unwrap_err();
    assert_eq!(code(error), ErrorCode::BadRequest);
    store.set_passphrase(None, &secret("first")).unwrap();
    assert_eq!(store.state(), KeyStoreState::Open);
    let device = store.device_id();
    store.keep(write_key(1)).unwrap();
    drop(store);

    let store = open(&dir, NoPlatformKeys);
    assert_eq!(store.state(), KeyStoreState::Locked);
    assert!(store.has_passphrase());
    let error = store.keep(write_key(2)).unwrap_err();
    assert_eq!(code(error), ErrorCode::KeyStoreLocked);
    let before = bytes(&dir);
    let error = store.unlock(Some(&secret("First"))).unwrap_err();
    assert_eq!(code(error), ErrorCode::WrongPassphrase);
    assert_eq!(store.state(), KeyStoreState::Locked);
    store.unlock(Some(&secret("first"))).unwrap();
    assert_eq!(store.device_id(), device);
    assert!(holds(&store, &write_key(1)));
    assert_eq!(bytes(&dir), before);
    // An open store still tells a wrong one.
    assert!(store.unlock(Some(&secret("wrong"))).is_err());
    assert!(store.check_passphrase(&secret("wrong")).is_err());
    store.check_passphrase(&secret("first")).unwrap();
}

#[test]
fn a_new_passphrase_needs_the_old_one() {
    let dir = TestDir::new();
    let store = open(&dir, NoPlatformKeys);
    store.set_passphrase(None, &secret("first")).unwrap();
    let before = bytes(&dir);
    for old in [None, Some(secret("wrong"))] {
        let error = store.set_passphrase(old.as_ref(), &secret("second"));
        assert_eq!(code(error.unwrap_err()), ErrorCode::WrongPassphrase);
    }
    assert_eq!(bytes(&dir), before);

    // From a locked store too.
    let store = open(&dir, NoPlatformKeys);
    store
        .set_passphrase(Some(&secret("first")), &secret("second"))
        .unwrap();
    assert_eq!(store.state(), KeyStoreState::Open);
    let store = open(&dir, NoPlatformKeys);
    assert!(store.unlock(Some(&secret("first"))).is_err());
    store.unlock(Some(&secret("second"))).unwrap();
}

#[test]
fn a_passphrase_takes_the_platforms_place() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    let store = open(&dir, platform.clone());
    let device = store.device_id();
    let error = store.check_passphrase(&secret("any")).unwrap_err();
    assert_eq!(code(error), ErrorCode::WrongPassphrase);
    store.set_passphrase(None, &secret("mine")).unwrap();
    assert_eq!(platform.len(), 0);
    let store = open(&dir, platform.clone());
    assert_eq!(store.state(), KeyStoreState::Locked);
    store.unlock(Some(&secret("mine"))).unwrap();
    assert_eq!(store.device_id(), device);
    assert_eq!(platform.len(), 0);
}

#[test]
fn a_change_that_cannot_be_written_changes_nothing() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    let store = open(&dir, platform.clone());
    store.keep(write_key(1)).unwrap();
    let before = bytes(&dir);
    // Nothing can take this name's place.
    std::fs::create_dir(dir.0.join(NEW)).unwrap();
    let folder = write_key(1).folder_id();
    assert_eq!(
        code(store.erase(&folder).unwrap_err()),
        ErrorCode::StoreFailed
    );
    assert!(store.keep(write_key(2)).is_err());
    assert!(store.set_passphrase(None, &secret("mine")).is_err());
    assert!(holds(&store, &write_key(1)));
    assert!(!holds(&store, &write_key(2)));
    assert_eq!(platform.len(), 1);
    assert_eq!(bytes(&dir), before);
}

#[test]
fn an_erased_key_is_gone_and_a_kept_one_replaces_the_last() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    let store = open(&dir, platform.clone());
    store.keep(received(1, Tier::Sealed)).unwrap();
    store.keep(write_key(1)).unwrap();
    store.keep(write_key(2)).unwrap();
    store.erase(&write_key(2).folder_id()).unwrap();
    store.erase(&write_key(3).folder_id()).unwrap();
    let store = open(&dir, platform);
    assert!(holds(&store, &write_key(1)));
    assert!(!holds(&store, &write_key(2)));
}

#[test]
fn a_learned_verification_key_is_kept_and_one_not_learned_waits() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    let store = open(&dir, platform.clone());
    let write = write_key(1);
    let mut learned = received(1, Tier::Read);
    let folder = learned.folder_id();
    store.keep(received(1, Tier::Read)).unwrap();
    let knows = |key: &FolderKey| key.verifier().is_some();
    let store = open(&dir, platform.clone());
    assert_eq!(store.with_key(&folder, knows).unwrap(), Some(false));
    let vk = write.verifier().unwrap().verifying_key();
    learned.learn_verifying_key(vk).unwrap();
    store.keep(learned).unwrap();
    let store = open(&dir, platform);
    assert_eq!(store.with_key(&folder, knows).unwrap(), Some(true));
}

#[test]
fn a_damaged_file_is_refused_and_left_alone() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    drop(open(&dir, platform.clone()));
    let good = bytes(&dir);
    let refuses = |file: &[u8], what: &str| {
        std::fs::write(dir.0.join(NAME), file).unwrap();
        let error = open_with(&dir.0, platform.clone()).err().expect(what);
        assert_ne!(error.to_string(), "");
        assert_eq!(bytes(&dir), file, "{what}");
        assert_eq!(platform.len(), 1, "{what}");
        error
    };
    for len in 0..good.len() {
        let error = refuses(&good[..len], "cut short");
        assert!(matches!(error, KeyStoreError::Damaged), "{len}");
    }
    for at in 0..good.len() {
        let mut bad = good.clone();
        bad[at] ^= 0x10;
        let error = refuses(&bad, "changed");
        // The version's two bytes follow the magic: the first says whether a
        // test version made the file.
        let newer = at == 16;
        let test = at == 17;
        assert_eq!(matches!(error, KeyStoreError::TestVersion), test, "{at}");
        assert_eq!(matches!(error, KeyStoreError::Newer), newer, "byte {at}");
        assert_eq!(
            matches!(error, KeyStoreError::Damaged),
            !newer && !test,
            "byte {at}"
        );
    }
    let long = [good.as_slice(), &vec![0; MAX_FILE]].concat();
    assert!(matches!(refuses(&long, "too long"), KeyStoreError::Damaged));
    let error = refuses(&[], "empty");
    assert_eq!(code(error), ErrorCode::StoreFailed);
}

#[test]
fn a_file_whose_checksum_was_made_to_fit_does_not_open() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    drop(open(&dir, platform.clone()));
    let good = bytes(&dir);
    let end = good.len() - 32;
    for at in HEAD..end {
        let mut bad = good[..end].to_vec();
        bad[at] ^= 1;
        bad.extend_from_slice(&checksum(&bad));
        std::fs::write(dir.0.join(NAME), &bad).unwrap();
        let store = open(&dir, platform.clone());
        assert_eq!(store.state(), KeyStoreState::Locked, "byte {at}");
    }
}

/// A file with this source, sealed under a key of ones.
fn file_with(source: Source) -> Vec<u8> {
    let key = StoreKey::from_bytes(Zeroizing::new([1; 32]));
    let contents = format::contents(&[2; 32], [].iter(), None).unwrap();
    format::file(&contents, &key, source, &mut |out| out.fill(3)).unwrap()
}

#[test]
fn a_file_that_asks_for_a_weak_or_endless_passphrase_is_damaged() {
    let cost = Cost::CURRENT;
    for (memory, passes, fits) in [
        (cost.memory, cost.passes, true),
        (1024, cost.passes, false),
        (u32::MAX, cost.passes, false),
        (cost.memory, 1, false),
        (cost.memory, u32::MAX, false),
    ] {
        let cost = Cost {
            memory,
            passes,
            lanes: 1,
        };
        let read = Sealed::read(&file_with(Source::Passphrase([4; 16], cost)));
        assert_eq!(read.is_ok(), fits, "{cost:?}");
    }
}

#[test]
fn the_file_is_laid_out_as_the_specification_says() {
    let file = file_with(Source::Passphrase([4; 16], Cost::CURRENT));
    assert_eq!(&file[..16], MAGIC);
    let [high, low] = Suite::FOLDER.be16();
    assert_eq!(file[16..19], [high, low, 2]);
    assert_eq!(file[19..35], [4; 16]);
    assert_eq!(file[35..47], [0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 4]);
    // The nonce, the seed, the number of folders, no key left with the
    // platform, the tag, the checksum.
    assert_eq!(file[47..71], [3; 24]);
    assert_eq!(file.len(), 71 + 32 + 4 + 1 + 16 + 32);
    let key = StoreKey::from_bytes(Zeroizing::new([1; 32]));
    let opened = key.open(&file[..47], &file[47..file.len() - 32]).unwrap();
    assert_eq!(opened[..], [[2; 32].as_slice(), &[0; 5]].concat());
}

#[test]
fn an_unlock_raises_a_cost_that_is_outdated() {
    let dir = TestDir::new();
    let cost = Cost {
        memory: 19_456,
        passes: 2,
        lanes: 1,
    };
    let salt = [5; 16];
    let key = StoreKey::from_passphrase(b"mine", &salt, cost).unwrap();
    let contents = format::contents(&[2; 32], [write_key(1)].iter(), None).unwrap();
    let source = Source::Passphrase(salt, cost);
    let file = format::file(&contents, &key, source, &mut |out| out.fill(3)).unwrap();
    std::fs::write(dir.0.join(NAME), &file).unwrap();

    let store = open(&dir, NoPlatformKeys);
    assert!(store.unlock(Some(&secret("wrong"))).is_err());
    assert_eq!(bytes(&dir), file);
    // One that cannot be written opens all the same.
    std::fs::create_dir(dir.0.join(NEW)).unwrap();
    store.unlock(Some(&secret("mine"))).unwrap();
    assert_eq!(bytes(&dir), file);
    std::fs::remove_dir(dir.0.join(NEW)).unwrap();
    let store = open(&dir, NoPlatformKeys);
    store.unlock(Some(&secret("mine"))).unwrap();
    let Source::Passphrase(new_salt, new_cost) = Sealed::read(&bytes(&dir)).unwrap().source else {
        unreachable!("it has a passphrase");
    };
    assert_eq!(new_cost, Cost::CURRENT);
    assert_ne!(new_salt, salt);
    let store = open(&dir, NoPlatformKeys);
    store.unlock(Some(&secret("mine"))).unwrap();
    assert!(holds(&store, &write_key(1)));
}

#[test]
fn links_and_directories_open_to_others_are_refused() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    drop(open(&dir, platform.clone()));
    let path = dir.0.join(NAME);
    let mode = |path: &PathBuf, mode| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    };
    // A file others can read is closed to them.
    mode(&path, 0o644);
    drop(open(&dir, platform.clone()));
    let now = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(now & 0o777, 0o600);

    mode(&dir.0, 0o770);
    let refused = open_with(&dir.0, platform.clone()).err();
    assert!(matches!(refused, Some(KeyStoreError::Unsafe)));
    mode(&dir.0, 0o700);

    std::fs::rename(&path, dir.0.join("elsewhere")).unwrap();
    symlink("elsewhere", &path).unwrap();
    let refused = open_with(&dir.0, platform.clone()).err();
    assert!(matches!(refused, Some(KeyStoreError::Unsafe)));
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let refused = open_with(&dir.0, platform).err();
    assert!(matches!(refused, Some(KeyStoreError::Unsafe)));
}

#[test]
fn a_file_a_crash_left_unfinished_is_not_read_and_goes() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    drop(open(&dir, platform.clone()));
    std::fs::write(dir.0.join(NEW), b"half").unwrap();
    let store = open(&dir, platform);
    store.keep(write_key(1)).unwrap();
    assert!(!dir.0.join(NEW).exists());
}

#[test]
fn a_file_that_came_meanwhile_is_not_replaced() {
    let dir = TestDir::new();
    let store = open(&dir, NoPlatformKeys);
    std::fs::write(dir.0.join(NAME), b"theirs").unwrap();
    let error = store.set_passphrase(None, &secret("mine")).unwrap_err();
    assert!(matches!(error, KeyStoreError::Appeared));
    assert_eq!(bytes(&dir), b"theirs");
}

#[test]
fn without_random_bytes_nothing_is_made() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    let made = KeyStore::open(&dir.0, Box::new(platform.clone()), Arc::new(Dry));
    assert!(matches!(made.err(), Some(KeyStoreError::Random)));
    assert_eq!(platform.len(), 0);
    assert!(!dir.0.join(NAME).exists());
    // Nor is an existing store sealed under a nonce that is not random.
    drop(open(&dir, platform.clone()));
    let before = bytes(&dir);
    let store = KeyStore::open(&dir.0, Box::new(platform), Arc::new(Dry)).unwrap();
    assert!(store.keep(write_key(1)).is_err());
    assert_eq!(bytes(&dir), before);
}

#[test]
fn as_many_folders_as_there_can_be_fit() {
    let mut key = received(1, Tier::Read);
    let vk = *write_key(1).verifier().unwrap().verifying_key();
    key.learn_verifying_key(&vk).unwrap();
    let many = |count| {
        let contents = format::contents(&[0; 32], std::iter::repeat_n(&key, count), Some([1; 16]))?;
        let store_key = StoreKey::from_bytes(Zeroizing::new([1; 32]));
        let source = Source::Platform([0; 16]);
        Ok(format::file(&contents, &store_key, source, &mut |out| out.fill(3)).unwrap())
    };
    assert_eq!(many(MAX_FOLDERS).unwrap().len(), MAX_FILE);
    let error = many(MAX_FOLDERS + 1).unwrap_err();
    assert!(matches!(error, KeyStoreError::TooMany));
    assert_eq!(code(error), ErrorCode::TooMany);
}

/// Contents with one read key, which has its verification key.
fn sample() -> Vec<u8> {
    let key = write_key(1).lowered(Tier::Read).unwrap();
    format::contents(&[9; 32], [key].iter(), None)
        .unwrap()
        .to_vec()
}

#[test]
fn contents_that_are_not_whole_are_damaged() {
    let good = sample();
    let read = |bytes: &[u8]| Contents::read(bytes).map(|contents| contents.keys.len());
    assert_eq!(read(&good).unwrap(), 1);
    for len in 0..good.len() {
        assert!(matches!(read(&good[..len]), Err(KeyStoreError::Damaged)));
    }
    assert!(read(&[good.as_slice(), &[0]].concat()).is_err());
    // The same folder twice.
    let mut twice = [&good[..good.len() - 1], &good[36..]].concat();
    twice[35] = 2;
    assert!(matches!(read(&twice), Err(KeyStoreError::Damaged)));
    // A key left with the platform, with and without its name.
    let named = [&good[..good.len() - 1], &[1], &[7; 16]].concat();
    assert_eq!(Contents::read(&named).unwrap().left, Some([7; 16]));
    for bad in [
        &named[..named.len() - 1],
        &[&good[..good.len() - 1], &[2]].concat(),
    ] {
        assert!(matches!(read(bad), Err(KeyStoreError::Damaged)));
    }
    // A tier there is not, and a suite there is not yet.
    let mut bad = good.clone();
    bad[38] = 9;
    assert!(matches!(read(&bad), Err(KeyStoreError::Damaged)));
    let mut test = good.clone();
    test[40] = 0xff;
    assert!(matches!(read(&test), Err(KeyStoreError::TestVersion)));
    let mut newer = good.clone();
    newer[39..41].copy_from_slice(&[0, 2]);
    assert!(matches!(read(&newer), Err(KeyStoreError::Newer)));
    // A verification key of another folder is asked for again.
    let mut other = good;
    let end = other.len() - 2;
    other[end] ^= 1;
    let contents = Contents::read(&other).unwrap();
    assert!(contents.keys.values().all(|key| key.verifier().is_none()));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn no_bytes_break_the_readers(
        noise in proptest::collection::vec(any::<u8>(), 0..300),
        at in 0..2048_usize,
        byte: u8,
    ) {
        let _ = Contents::read(&noise);
        let _ = Sealed::read(&noise);
        let mut file = [MAGIC.as_slice(), &Suite::FOLDER.be16(), &noise].concat();
        file.extend_from_slice(&checksum(&file));
        let _ = Sealed::read(&file);
        let mut near = sample();
        let at = at % near.len();
        near[at] = byte;
        let _ = Contents::read(&near);
    }
}
