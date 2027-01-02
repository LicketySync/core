// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the service keeps on the disk: the folders' keys, its own store, the
//! settings file, the record of the data directory, and in every folder the
//! marker, the archive and the ignore files.
//!
//! The local API is left out: a page and a command line come with the service
//! that they talk to.

use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};

use licketysync_api::body;
use licketysync_api::secret::Secret;
use licketysync_api::settings::{ChangeSettings, SettingId, SettingLevel, SettingState};
use licketysync_engine::disk::{Action, Disk as _, DiskEvent, Request, Tag, Ticket};
use licketysync_engine::ignore::{IgnoreRules, Rules};
use licketysync_engine::runtime::Storage as _;
use licketysync_fs::{FolderDisk, Marker, NamePolicy, archived_at, system_clock};
use licketysync_keys::key_store::StoreKey;
use licketysync_keys::secret::WriteSecret;
use licketysync_keys::{FolderKey, Suite, Tier, WriteKey};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{folder, hex, rising, text, unhex, value};
use crate::api::Changes;
use crate::api::tests::{self, TestDir};
use crate::autostart::record::{Account, Record};
use crate::clock::testing::CountingRandom;
use crate::keystore::{Asking, KeyStore, KeyStoreError, PlatformKeys, StoreId, Unavailable};
use crate::registry;
use crate::registry::marks::MarkValue;
use crate::service::Backend as _;
use crate::settings::kept::Kept;
use crate::store::SqliteStorage;

/// Makes a directory that is the person's alone.
fn make_dir(path: &Path) {
    let mut dirs = std::fs::DirBuilder::new();
    let dirs = dirs.recursive(true).mode(0o700);
    dirs.create(path).unwrap();
}

/// Writes a file and the directory it is in, both the person's alone.
fn write(path: &Path, bytes: &[u8]) {
    make_dir(path.parent().unwrap());
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, PermissionsExt::from_mode(0o600)).unwrap();
}

/// A platform's keyring with one key, which it never forgets.
#[derive(Clone, Default)]
struct Keyring(Arc<Mutex<Option<Held>>>);

/// A store key, and the ID that it is kept under.
type Held = (StoreId, [u8; 32]);

impl PlatformKeys for Keyring {
    fn get(&self, id: &StoreId, _: Asking) -> Result<Option<StoreKey>, Unavailable> {
        let held = self.0.lock().unwrap().filter(|(held, _)| held == id);
        Ok(held.map(|(_, key)| StoreKey::from_bytes(Zeroizing::new(key))))
    }

    fn put(&self, id: &StoreId, key: &StoreKey, _: Asking) -> Result<(), Unavailable> {
        *self.0.lock().unwrap() = Some((*id, *key.expose()));
        Ok(())
    }

    fn remove(&self, _: &StoreId, _: Asking) -> Result<(), Unavailable> {
        Err(Unavailable::Locked)
    }
}

fn key_store(dir: &Path, platform: impl PlatformKeys) -> KeyStore {
    let random = Arc::new(CountingRandom::default());
    KeyStore::open(dir, Box::new(platform), random).unwrap()
}

/// One key of each tier, each another folder's: the last as another device gave
/// it, without the folder's verification key.
fn keys() -> [FolderKey; 3] {
    let key = |byte| {
        let secret = WriteSecret::from_bytes([byte; 32]);
        FolderKey::from(WriteKey::from_secret(Suite::FOLDER, secret).unwrap())
    };
    let sealed = key(3).lowered(Tier::Sealed).unwrap().to_key_string();
    [
        folder().into(),
        key(2).lowered(Tier::Read).unwrap(),
        FolderKey::from_key_string(&sealed).unwrap(),
    ]
}

/// The file of a new store with [`keys`], and the device it made.
fn new_store(platform: &Keyring, passphrase: Option<&str>) -> Value {
    let dir = TestDir::new();
    let store = key_store(&dir.0, platform.clone());
    for key in keys() {
        store.keep(key).unwrap();
    }
    if let Some(new) = passphrase {
        let set = store.set_passphrase(None, &Secret::new(new.to_owned()));
        assert!(matches!(set, Err(KeyStoreError::OldKeyLeft)));
    }
    let device = store.device_id().unwrap();
    drop(store);
    json!({
        "device": hex(device.as_bytes()),
        "file": hex(&std::fs::read(dir.0.join("keys")).unwrap()),
    })
}

/// Opens the kept file of a key store and finds the device and every key.
fn opens(sample: &Value, platform: Keyring, passphrase: Option<&str>) {
    let dir = TestDir::new();
    write(&dir.0.join("keys"), &unhex(&sample["file"]));
    let store = key_store(&dir.0, platform);
    if let Some(passphrase) = passphrase {
        let passphrase = Secret::new(passphrase.to_owned());
        store.unlock(Some(&passphrase)).unwrap();
    }
    let device = store.device_id().unwrap();
    assert_eq!(hex(device.as_bytes()), sample["device"]);
    for key in keys() {
        let same = |held: &FolderKey| {
            (held.to_stored(), held.verifier().is_some())
                == (key.to_stored(), key.verifier().is_some())
        };
        assert_eq!(store.with_key(&key.folder_id(), same).unwrap(), Some(true));
    }
}

#[test]
fn a_kept_key_store_opens_with_the_platforms_key() {
    let what = "The key store's file (keys), its key kept by the platform under the ID store_id";
    let sample = value("key-store-platform.json", what, || {
        let platform = Keyring::default();
        let mut sample = new_store(&platform, None);
        let (id, key) = platform.0.lock().unwrap().unwrap();
        sample["store_id"] = hex(&id).into();
        sample["store_key"] = hex(&key).into();
        sample
    });
    let array = |name: &str| unhex(&sample[name]);
    let id = array("store_id").try_into().unwrap();
    let key = array("store_key").try_into().unwrap();
    opens(
        &sample,
        Keyring(Arc::new(Mutex::new(Some((id, key))))),
        None,
    );
}

/// The platform did not forget its key when the passphrase came, so the file
/// names that too.
#[test]
fn a_kept_key_store_opens_with_its_passphrase() {
    let what = "The key store's file (keys), sealed with a passphrase";
    let sample = value("key-store-passphrase.json", what, || {
        let passphrase = "correct horse battery staple";
        let mut sample = new_store(&Keyring::default(), Some(passphrase));
        sample["passphrase"] = passphrase.into();
        sample
    });
    let passphrase = sample["passphrase"].as_str();
    opens(&sample, Keyring::default(), passphrase);
}

/// What `old` says and `new` does not, by name. `new` may say more: what a
/// later release adds.
fn lost(new: &Value, old: &Value, at: &str) -> Vec<String> {
    match (new, old) {
        (Value::Object(new), Value::Object(old)) => {
            let fields = old.iter();
            let fields = fields.flat_map(|(name, old)| {
                let new = new.get(name).unwrap_or(&Value::Null);
                lost(new, old, &format!("{at}/{name}"))
            });
            fields.collect()
        }
        _ if new == old => Vec::new(),
        _ => vec![format!("{at}: {old} is now {new}")],
    }
}

/// The kept JSON of a `T` in the service's store: read, and nothing in it lost
/// when it is written again.
fn row<T: Serialize + DeserializeOwned>(name: &str, what: &str, make: Value) -> Vec<u8> {
    let sample = value(name, what, || {
        // As the program writes it, every field of it given.
        let read: T = serde_json::from_value(make).unwrap();
        serde_json::to_value(read).unwrap()
    });
    let bytes = serde_json::to_vec(&sample).unwrap();
    let read: T = body::read(&bytes).unwrap();
    let again = serde_json::from_slice(&body::write(&read).unwrap()).unwrap();
    assert_eq!(lost(&again, &sample, name), [""; 0]);
    bytes
}

#[test]
fn the_kept_rows_of_the_services_store_are_read() {
    let what = "The settings in the service's store (service.db), under the key settings";
    let settings = row::<Kept>(
        "service-settings.json",
        what,
        json!({
            "book": {
                "revision": 7,
                "answered": true,
                "connectivity": {
                    "lan-discovery": "on",
                    "direct-connections": "default",
                    "hole-punching": "off",
                },
                "defaults": { "direct-connections": "on" },
                "device_name": "Kitchen laptop",
                "archive_days": 45,
                "advanced": true,
                "closed": ["port-mapping"],
            },
            "file": {
                "data_dir": "/home/robin/.local/share/licketysync",
                "path": "/home/robin/.config/licketysync/settings.ini",
                "text": "lan-discovery = on\n",
                "before": { "text": "lan-discovery = off\n" },
                "doubted": true,
            },
            "edits": { "advanced": { "before": "off", "after": "on" } },
        }),
    );
    let folder_id = FolderKey::from(folder()).folder_id();
    let what = "A folder in the service's store, under folder/ and its number in 16 hex digits";
    let folder = row::<registry::Record>(
        "service-folder.json",
        what,
        json!({
            "path": "/home/robin/Photos",
            "folder_id": folder_id.to_string(),
            "tier": "read",
            "addresses": ["/ip4/192.0.2.1/udp/17962/quic-v1"],
            "book": {
                "name": "Our photos",
                "paused": true,
                "revision": 3,
                "switches": { "lan-discovery": "off" },
                "tell_large_changes": false,
                "archive_days": 10,
            },
            "own": hex(&rising::<16>(0x70)),
        }),
    );
    let what = "The value of this device's markers in the service's store, under the key mark";
    let mark = row::<MarkValue>("service-mark.json", what, hex(&rising::<16>(0x60)).into());

    // The service starts with them.
    let dir = TestDir::new();
    make_dir(&dir.0.join("data"));
    let mut store = SqliteStorage::open(&dir.0.join("data/service.db")).unwrap();
    store.put(b"settings", &settings).unwrap();
    store.put(b"folder/000000000000002a", &folder).unwrap();
    store.put(b"mark", &mark).unwrap();
    store.commit().unwrap();
    drop(store);
    let service = tests::registry(&dir.0, &Changes::default());
    let settings = service.settings().unwrap();
    assert_eq!(settings.device_name.value, "Kitchen laptop");
    let folders = service.folders(None).unwrap().items;
    let folders: Vec<_> = folders
        .iter()
        .map(|folder| (folder.r#ref.get(), folder.name.as_str(), folder.tier))
        .collect();
    assert_eq!(
        folders,
        [(0x2a, "Our photos", licketysync_api::folders::Tier::Read)]
    );
}

#[test]
fn a_kept_settings_file_is_read() {
    let what = "The settings file (settings.ini)";
    let text = text("settings-file.json", what, || {
        let dir = TestDir::new();
        let service = tests::registry(&dir.0, &Changes::default());
        let change = json!({
            "revision": service.settings().unwrap().revision,
            "connectivity": [
                { "id": "lan-discovery", "state": "on" },
                { "id": "direct-connections", "state": "off" },
            ],
            "device_name": "Kitchen laptop",
            "advanced": true,
        });
        let change: ChangeSettings = serde_json::from_value(change).unwrap();
        service.apply_settings(&change).unwrap();
        std::fs::read_to_string(dir.0.join("data/settings.ini")).unwrap()
    });
    let dir = TestDir::new();
    write(&dir.0.join("data/settings.ini"), text.as_bytes());
    let service = tests::registry(&dir.0, &Changes::default());
    let settings = service.reload_settings().unwrap();
    assert_eq!(service.settings_trouble(), None);
    assert_eq!(settings.device_name.value, "Kitchen laptop");
    assert!(settings.advanced.value);
    let connectivity = settings.connectivity.iter();
    let connectivity: Vec<_> = connectivity.map(|one| (one.id, one.in_file)).collect();
    // What it says waits for the setup's question.
    let at = |level| Some(SettingState::At(level));
    assert_eq!(
        connectivity,
        [
            (SettingId::LanDiscovery, at(SettingLevel::On)),
            (SettingId::DirectConnections, at(SettingLevel::Off)),
        ]
    );
}

/// Where the data directory is, for a start by the system.
#[test]
fn a_kept_record_of_the_data_directory_is_read() {
    for (name, on) in [("data-dir-on.json", true), ("data-dir-off.json", false)] {
        let what = format!("The record of the data directory (data-dir), its start on: {on}");
        let record = Record {
            data_dir: "/srv/licketysync data".into(),
            on,
        };
        let sample = text(name, &what, || {
            let dir = TestDir::new();
            let account = Account::at(dir.0.clone());
            account.write(Some(&record)).unwrap();
            std::fs::read_to_string(account.record()).unwrap()
        });
        let dir = TestDir::new();
        let account = Account::at(dir.0.clone());
        write(&account.record(), sample.as_bytes());
        assert_eq!(account.read().unwrap(), Some(record));
    }
}

#[test]
fn a_kept_marker_is_the_folders_own() {
    let id = FolderKey::from(folder()).folder_id();
    let marker = || Marker::new(id, rising(0x60), rising(0x70));
    let policy = NamePolicy::native();
    let what = "The marker of a folder (.licketysync/folder)";
    let sample = text("folder-marker.json", what, || {
        let dir = TestDir::new();
        FolderDisk::mark(&marker(), &dir.0, policy).unwrap();
        // The first tag is all zeros.
        let mut disk = FolderDisk::new(marker(), dir.0.clone(), policy, system_clock());
        let (old, new) = (Tag::default(), Tag(rising(0x80)));
        let action = Action::Mark { old, new };
        disk.ask(Ticket(1), Request { folder: id, action });
        while disk.poll().is_some() {}
        std::fs::read_to_string(dir.0.join(".licketysync/folder")).unwrap()
    });
    let dir = TestDir::new();
    FolderDisk::mark(&marker(), &dir.0, policy).unwrap();
    std::fs::write(dir.0.join(".licketysync/folder"), sample).unwrap();
    let mut disk = FolderDisk::new(marker(), dir.0.clone(), policy, system_clock());
    assert_eq!(
        disk.poll(),
        Some(DiskEvent::Folder {
            folder: id,
            trouble: None,
            tag: Some(Tag(rising(0x80))),
        })
    );
}

/// A program that ended while it replaced a file left that in
/// `.licketysync/held`, with a note of its path and, after a NUL, of its directory's
/// inode and when that was made, which are of this run here. The next puts it back
/// once the marker's tag is named.
#[test]
fn a_kept_held_file_goes_back_where_it_was() {
    let what = "A held file and its note in .licketysync/held, by their names there";
    let sample = value(
        "held-file.json",
        what,
        || json!({ "h0": "What the person wrote.", "h0.note": "Fotos/Ärger im Büro.txt\0INODE SECONDS NANOSECONDS" }),
    );
    let id = FolderKey::from(folder()).folder_id();
    let marker = Marker::new(id, rising(0x60), rising(0x70));
    let policy = NamePolicy::native();
    let dir = TestDir::new();
    FolderDisk::mark(&marker, &dir.0, policy).unwrap();
    std::fs::create_dir(dir.0.join("Fotos")).unwrap();
    let within = std::fs::metadata(dir.0.join("Fotos")).unwrap();
    let born = within.created().unwrap();
    let born = born.duration_since(std::time::UNIX_EPOCH).unwrap();
    for (name, text) in sample.as_object().unwrap() {
        let at = dir.0.join(".licketysync/held").join(name);
        let text = text.as_str().unwrap();
        let text = text.replace("INODE", &within.ino().to_string());
        let text = text.replace("NANOSECONDS", &born.subsec_nanos().to_string());
        let text = text.replace("SECONDS", &born.as_secs().to_string());
        write(&at, text.as_bytes());
    }
    let mut disk = FolderDisk::new(marker, dir.0.clone(), policy, system_clock());
    let (old, new) = (Tag::default(), Tag::default());
    let action = Action::Mark { old, new };
    disk.ask(Ticket(1), Request { folder: id, action });
    while disk.poll().is_some() {}
    let (path, _) = sample["h0.note"]
        .as_str()
        .unwrap()
        .split_once('\0')
        .unwrap();
    let back = dir.0.join(path);
    let text = std::fs::read_to_string(back).unwrap();
    assert_eq!(text, sample["h0"].as_str().unwrap());
}

/// The names in the archive (`.licketysync/archive`), and when each came there.
#[test]
fn a_kept_archive_name_says_when_the_file_came() {
    for (name, at) in [
        ("notes~20261224-153012.txt", Some(1_798_126_212)),
        ("notes~20261224-153012-2.txt", Some(1_798_126_212)),
        ("notes.txt", None),
    ] {
        assert_eq!(archived_at(name), at, "{name}");
    }
}

#[test]
fn a_kept_ignore_file_ignores_the_same_paths() {
    let what = "An ignore file (.syncignore) in the folder's root, and what it ignores";
    let sample = value("ignore-file.json", what, || {
        json!({
            "file": "# Built, not written.\n*.tmp\n!keep.tmp\n/build/\ndocs/**/draft-?.txt\n\\#1\n",
            "ignored": ["a.tmp", "d/b.tmp", "build/", "build/x", "docs/a/draft-1.txt", "#1"],
            "not_ignored": ["keep.tmp", "build", "d/build/", "docs/draft-10.txt", "a.txt"],
        })
    });
    let (rules, bad) = Rules::parse(sample["file"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(bad, []);
    let mut all = IgnoreRules::default();
    all.add("", rules).unwrap();
    for (list, ignored) in [("ignored", true), ("not_ignored", false)] {
        for path in sample[list].as_array().unwrap() {
            let path = path.as_str().unwrap();
            let (bare, is_dir) = path
                .strip_suffix('/')
                .map_or((path, false), |path| (path, true));
            // A path is ignored with any directory that it is in.
            let above = bare.match_indices('/').map(|(at, _)| (&bare[..at], true));
            let mut paths = above.chain([(bare, is_dir)]);
            assert_eq!(
                paths.any(|(path, is_dir)| all.ignores(path, is_dir)),
                ignored,
                "{path}"
            );
        }
    }
}
