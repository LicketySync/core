// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Erasing what a service made in a test's own directories, with a made-up
//! keyring and start at sign-in: nothing here reaches the person's.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use licketysync_keys::Tier as KeyTier;
use licketysync_keys::key_store::checksum;

use super::unix::Around;
use super::{Entry, Erased, Forgetting, Found, FoundSettings, KEYRING_ENTRY, Stays, cut};
use crate::api::tests::TestDir;
use crate::keystore::{self, Asking, NoPlatformKeys, PlatformKeys, Stored};
use crate::registry::tests::{Rig, key};
use crate::run::{RunDir, socket_path, token_path};
use crate::serve::ServeError;
use crate::service::Backend as _;

/// Everything below a directory: a file with what is in it, a link with what
/// changes when it is made anew.
fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let kind = fs::symlink_metadata(&path).unwrap();
        if kind.is_dir() {
            found.extend(tree(&path));
            found.insert(path, b"directory".to_vec());
        } else if kind.is_symlink() {
            let same = (kind.ino(), kind.mtime(), kind.mtime_nsec());
            found.insert(path, format!("link {same:?}").into_bytes());
        } else {
            found.insert(path.clone(), fs::read(&path).unwrap_or_default());
        }
    }
    found
}

/// The files in a directory itself.
fn files(dir: &Path) -> BTreeMap<OsString, Vec<u8>> {
    let entries = fs::read_dir(dir).unwrap().map(Result::unwrap);
    let files = entries.filter(|entry| entry.file_type().unwrap().is_file());
    files
        .map(|file| (file.file_name(), fs::read(file.path()).unwrap()))
        .collect()
}

fn data(rig: &Rig) -> PathBuf {
    rig.dir.0.join("data")
}

fn find(rig: &Rig) -> Result<Option<Forgetting>, ServeError> {
    find_with(rig, Box::new(rig.platform.clone()))
}

fn find_with(rig: &Rig, platform: Box<dyn PlatformKeys>) -> Result<Option<Forgetting>, ServeError> {
    let around = Around {
        platform,
        ..around(rig)
    };
    Forgetting::find(&data(rig), around)
}

/// The rest of the test's computer, whose usual data directory is this one.
fn around(rig: &Rig) -> Around {
    Around {
        place: rig.settings_file(),
        platform: Box::new(rig.platform.clone()),
        autostart: Box::new(rig.autostart.clone()),
        usual: vec![data(rig)],
    }
}

fn found(rig: &Rig) -> Found {
    find(rig).unwrap().unwrap().found().clone()
}

/// What a used LicketySync leaves: two folders with files and old versions in
/// them, settings, wrong settings set aside, files that a crash left half
/// made, and a start at sign-in.
fn used() -> Rig {
    let rig = Rig::new();
    let registry = rig.open();
    rig.add(&registry, &rig.ask("Photos", None)).unwrap();
    let read = key(3, KeyTier::Read);
    rig.add(&registry, &rig.ask("Music", Some(&read))).unwrap();
    drop(registry);
    for name in ["Photos", "Music"] {
        let folder = rig.dir.0.join("home").join(name);
        fs::create_dir_all(folder.join(".licketysync/archive")).unwrap();
        fs::write(folder.join(".licketysync/archive/old"), "an old version").unwrap();
        // Files of the person's that are called like LicketySync's.
        for name in ["keys", "service.db", "settings.ini", "a file"] {
            fs::write(folder.join(name), "the person's").unwrap();
        }
    }
    let settings = rig.settings_file();
    for name in [
        "settings.ini.new",
        "settings.ini.wrong",
        "settings.ini.wrong.2",
    ] {
        fs::write(settings.with_file_name(name), "old").unwrap();
    }
    let data = data(&rig);
    for name in ["keys.new", ".service.db.new", ".service.db.lock"] {
        fs::write(data.join(name), "half").unwrap();
    }
    fs::create_dir(data.join("run")).unwrap();
    fs::set_permissions(data.join("run"), PermissionsExt::from_mode(0o700)).unwrap();
    for name in ["lock", "token", "token.new", "api.sock"] {
        fs::write(data.join("run").join(name), "").unwrap();
    }
    rig.autostart.on.store(true, Ordering::SeqCst);
    rig
}

/// Whether nothing of LicketySync's is left outside the synced folders.
fn is_forgotten(rig: &Rig) -> bool {
    !data(rig).exists()
        && tree(&rig.dir.0.join("config")).is_empty()
        && rig.platform.len() == 0
        && !rig.autostart.on.load(Ordering::SeqCst)
}

#[test]
fn everything_of_licketysyncs_goes_and_no_synced_file_does() {
    let rig = used();
    let home = tree(&rig.dir.0.join("home"));
    assert_eq!(rig.platform.len(), 1);
    assert!(rig.settings_file().exists());

    let erased = find(&rig).unwrap().unwrap().erase();
    assert_eq!(erased, Erased::default());
    assert!(is_forgotten(&rig));
    assert_eq!(tree(&rig.dir.0.join("home")), home);

    // Again, there is nothing, and nothing is made.
    assert!(find(&rig).unwrap().is_none());
    assert!(!data(&rig).exists());
}

/// An erasure that ends at any of its steps leaves what the next one needs to
/// find all the rest, and never keys without the list of their folders.
#[test]
fn an_erasure_cut_short_anywhere_is_finished_by_the_next() {
    // One computer, put back as it was each time: making one is slow.
    let rig = used();
    let home = tree(&rig.dir.0.join("home"));
    let made = ["data", "data/run", "config"].map(|dir| (dir, files(&rig.dir.0.join(dir))));
    let mut keyring = BTreeMap::new();
    rig.platform.set(|items| keyring.clone_from(&items.keys));
    for steps in 0.. {
        if steps > 0 {
            for (dir, files) in &made {
                let dir = rig.dir.0.join(dir);
                let _ = fs::create_dir(&dir);
                fs::set_permissions(&dir, PermissionsExt::from_mode(0o700)).unwrap();
                for (name, bytes) in files {
                    fs::write(dir.join(name), bytes).unwrap();
                }
            }
            rig.platform.set(|items| items.keys.clone_from(&keyring));
            rig.autostart.on.store(true, Ordering::SeqCst);
        }
        let there = find(&rig).unwrap().unwrap();
        for name in ["service.db-wal", "service.db-journal"] {
            fs::write(data(&rig).join(name), "half").unwrap();
        }
        let run = data(&rig).join("run");
        cut::look(move || {
            // The lock outlives the rest, or a service could start among it.
            let left = if run.exists() {
                files(&run)
            } else {
                BTreeMap::new()
            };
            assert!(left.is_empty() || left.contains_key(OsStr::new("lock")));
        });
        cut::after(steps);
        let erased = there.erase();
        let was_cut = cut::clear();
        assert_eq!(erased.failed.is_empty(), !was_cut, "{steps}");
        // Nothing goes before what would be lost without it.
        let is_there = |name: &str| data(&rig).join(name).exists();
        assert!(rig.platform.len() == 0 || is_there("keys"), "{steps}");
        assert!(!rig.autostart.on.load(Ordering::SeqCst) || rig.platform.len() == 1);
        for log in ["service.db-wal", "service.db-journal"] {
            assert!(!is_there(log) || is_there("service.db"), "{steps}");
        }
        if is_there("keys") {
            assert_eq!(found(&rig).folders.unwrap().len(), 2, "{steps}");
        }
        if let Some(there) = find(&rig).unwrap() {
            assert_eq!(there.erase(), Erased::default(), "{steps}");
        }
        // One that was cut before the last step may leave an empty directory.
        if data(&rig).exists() {
            fs::remove_dir(data(&rig)).unwrap();
        }
        assert!(is_forgotten(&rig), "{steps}");
        assert_eq!(tree(&rig.dir.0.join("home")), home);
        if !was_cut {
            assert!(steps >= 19, "each file is a step");
            return;
        }
    }
}

#[test]
fn it_says_what_is_there() {
    let rig = used();
    let settings = rig.settings_file();
    let now = found(&rig);
    assert_eq!(now.data_dir, data(&rig));
    assert!(now.data && now.keys && now.start);
    assert_eq!(now.keyring, [Entry::Goes]);
    let folders = now.folders.unwrap();
    let mut shown: Vec<_> = folders
        .iter()
        .map(|folder| (folder.name.as_str(), folder.full_control, folder.other_seen))
        .collect();
    shown.sort_unstable();
    assert_eq!(shown, [("Music", false, None), ("Photos", true, None)]);
    assert!(folders[0].path.starts_with(rig.dir.0.join("home")));
    let path = settings.clone();
    assert_eq!(now.settings, Some(FoundSettings { path, stays: None }));

    // Nothing was erased, and the service starts as before.
    assert_eq!(rig.open().folders(None).unwrap().items.len(), 2);

    // Without its list nobody knows which folder holds the settings.
    fs::write(data(&rig).join("service.db"), store_of_another_format()).unwrap();
    let now = found(&rig);
    assert_eq!(now.folders, None);
    assert_eq!(now.settings.unwrap().stays, Some(Stays::MaybeSynced));
    // Nor can it open the store, which would clear these away.
    for name in ["service.db-wal", "service.db-journal"] {
        fs::write(data(&rig).join(name), "names of folders").unwrap();
    }
    let erased = find(&rig).unwrap().unwrap().erase();
    assert_eq!(erased, Erased::default());
    assert!(!data(&rig).exists());
    assert!(settings.exists());
}

/// The header of a store that a later version might make.
fn store_of_another_format() -> Vec<u8> {
    let mut header = vec![0; 100];
    header[..16].copy_from_slice(b"SQLite format 3\0");
    header[60..64].copy_from_slice(&u32::MAX.to_be_bytes());
    header[68..72].copy_from_slice(b"LkSy");
    header
}

#[test]
fn settings_that_another_program_keeps_or_that_sync_stay() {
    // A link stays, and so does what it leads to.
    let rig = used();
    let settings = rig.settings_file();
    let real = rig.dir.0.join("home/dotfile");
    fs::rename(&settings, &real).unwrap();
    symlink(&real, &settings).unwrap();
    assert_eq!(found(&rig).settings.unwrap().stays, Some(Stays::Managed));
    assert_eq!(find(&rig).unwrap().unwrap().erase(), Erased::default());
    assert!(settings.is_symlink() && real.exists());
    assert!(!data(&rig).exists());

    // One that others get as well would go on their devices too.
    let rig = used();
    let folder = rig.dir.0.join("home/Photos");
    let config = rig.dir.0.join("config");
    fs::rename(&config, folder.join("config")).unwrap();
    symlink(folder.join("config"), &config).unwrap();
    let before = tree(&folder);
    assert_eq!(found(&rig).settings.unwrap().stays, Some(Stays::Synced));
    assert_eq!(find(&rig).unwrap().unwrap().erase(), Erased::default());
    assert_eq!(tree(&folder), before);
}

#[test]
fn what_licketysync_did_not_make_stops_it_or_stays() {
    // Under the names of its own files: another program's directory.
    let secret = b"somebody's own keys".to_vec();
    for name in ["keys", "service.db"] {
        let rig = Rig::new();
        fs::write(data(&rig).join(name), &secret).unwrap();
        let before = tree(&rig.dir.0);
        assert!(matches!(find(&rig), Err(ServeError::Foreign(at)) if at.ends_with(name)));
        assert_eq!(tree(&rig.dir.0), before);

        // A link to a right one is not followed.
        let rig = used();
        let elsewhere = rig.dir.0.join("home/elsewhere");
        fs::rename(data(&rig).join(name), &elsewhere).unwrap();
        symlink(&elsewhere, data(&rig).join(name)).unwrap();
        let before = tree(&rig.dir.0);
        assert!(matches!(find(&rig), Err(ServeError::Foreign(_))));
        assert_eq!(tree(&rig.dir.0), before);
    }

    // Under the lesser names, it stops the rest.
    for name in ["data/keys.new", "config/settings.ini.wrong"] {
        let rig = used();
        let (at, to) = (rig.dir.0.join(name), rig.dir.0.join("home/Photos/keys"));
        fs::remove_file(&at).unwrap();
        symlink(&to, &at).unwrap();
        let erased = find(&rig).unwrap().unwrap().erase();
        assert!(erased.remains && at.is_symlink() && to.exists());
        assert!(data(&rig).join("service.db").exists());
        let dir = at.parent().unwrap().display().to_string();
        assert!(erased.failed[0].contains(&dir), "it says where");
    }

    // Beside them, it stays, and so does the directory.
    let rig = used();
    fs::write(data(&rig).join("diary"), "mine").unwrap();
    fs::create_dir(data(&rig).join("more")).unwrap();
    let erased = find(&rig).unwrap().unwrap().erase();
    assert_eq!(erased.failed, Vec::<String>::new());
    assert_eq!(erased.kept, Some(data(&rig)));
    let left: Vec<_> = tree(&data(&rig)).into_keys().collect();
    assert_eq!(left, [data(&rig).join("diary"), data(&rig).join("more")]);
    assert!(find(&rig).unwrap().is_none());
}

#[test]
fn a_directory_without_licketysyncs_data_is_left_as_it_is() {
    let rig = Rig::new();
    let data = data(&rig);
    // Only what a service leaves in `run/` counts.
    let run = data.join("run");
    let write = |name: &str, text: &str| fs::write(run.join(name), text).unwrap();
    assert!(find(&rig).unwrap().is_none());
    fs::create_dir(&run).unwrap();
    fs::set_permissions(&run, PermissionsExt::from_mode(0o700)).unwrap();
    write("token", "");
    assert!(find(&rig).unwrap().is_none(), "ours has a lock too");
    write("lock", "1234");
    assert!(find(&rig).unwrap().is_none(), "another program's lock");
    write("lock", "");
    write("other", "");
    assert!(find(&rig).unwrap().is_none(), "another program's file");
    assert_eq!(tree(&data).len(), 4);
    // Nor is one that a link leads to.
    fs::rename(&run, rig.dir.0.join("run")).unwrap();
    fs::remove_file(rig.dir.0.join("run/other")).unwrap();
    fs::write(rig.dir.0.join("run/lock"), "").unwrap();
    symlink(rig.dir.0.join("run"), &run).unwrap();
    assert!(find(&rig).unwrap().is_none());
    fs::remove_file(&run).unwrap();
    // An empty one, only alone.
    fs::create_dir(&run).unwrap();
    fs::set_permissions(&run, PermissionsExt::from_mode(0o700)).unwrap();
    fs::write(data.join("other"), "").unwrap();
    assert!(find(&rig).unwrap().is_none());
    fs::remove_file(data.join("other")).unwrap();
    assert_eq!(find(&rig).unwrap().unwrap().erase(), Erased::default());
    assert!(!data.exists());

    let missing = rig.dir.0.join("missing");
    assert!(Forgetting::find(&missing, around(&rig)).unwrap().is_none());
    assert!(!missing.exists());
}

#[test]
fn it_waits_for_no_service_and_keeps_the_next_one_out() {
    let rig = used();
    let running = RunDir::open(&data(&rig)).unwrap();
    let before = tree(&data(&rig));
    assert!(matches!(find(&rig), Err(ServeError::AlreadyRunning)));
    assert_eq!(tree(&data(&rig)), before);
    drop(running);

    let there = find(&rig).unwrap().unwrap();
    let next = RunDir::open(&data(&rig));
    assert!(matches!(next, Err(ServeError::AlreadyRunning)));
    drop(there);
    assert!(data(&rig).join("keys").exists());
}

#[test]
fn what_cannot_be_done_is_said_and_the_rest_is_done() {
    let rig = used();
    rig.platform.set(|items| items.locked = true);
    let erased = find(&rig).unwrap().unwrap().erase();
    assert_eq!(erased.failed.len(), 1);
    assert!(erased.failed[0].contains(KEYRING_ENTRY));
    assert_eq!(rig.platform.asked(), 1, "the person is there to unlock it");
    assert!(!data(&rig).exists());

    let mut rig = used();
    rig.autostart.fails = true;
    let erased = find(&rig).unwrap().unwrap().erase();
    assert_eq!((erased.failed.len(), erased.remains), (1, false));
    assert!(!data(&rig).exists());

    // A file that cannot go stops it while the folders are still listed.
    let rig = used();
    fs::remove_file(data(&rig).join("keys.new")).unwrap();
    fs::create_dir(data(&rig).join("keys.new")).unwrap();
    let erased = find(&rig).unwrap().unwrap().erase();
    assert!(erased.remains && erased.failed[0].contains("keys.new"));
    assert_eq!(erased.kept, Some(data(&rig)));
    fs::remove_dir(data(&rig).join("keys.new")).unwrap();
    assert_eq!(found(&rig).folders.unwrap().len(), 2);
    assert_eq!(find(&rig).unwrap().unwrap().erase(), Erased::default());
}

#[test]
fn a_passphrase_leaves_no_entry_to_remove() {
    let rig = Rig::new();
    drop(rig.open());
    let mut bytes = fs::read(data(&rig).join("keys")).unwrap();
    // Not whole, yet still LicketySync's.
    bytes.truncate(40);
    fs::write(data(&rig).join("keys"), bytes).unwrap();
    let now = found(&rig);
    assert!(now.keys);
    assert_eq!(now.keyring, []);
    let there = find_with(&rig, Box::new(NoPlatformKeys)).unwrap().unwrap();
    assert_eq!(there.erase(), Erased::default());
    assert!(!data(&rig).exists());
}

/// Regression: a service that had opened the lock just before it was erased
/// took the lock of a file that no other service can see.
#[test]
fn a_lock_that_was_erased_keeps_nobody_out() {
    let dir = TestDir::new();
    let data = dir.0.join("data");
    let old = RunDir::open(&data).unwrap();
    // Somebody else's directory by the time the first one ends.
    let lock = data.join("run/lock");
    cut::before_lock(move || {
        fs::remove_file(lock).unwrap();
        drop(old);
    });
    assert!(matches!(
        RunDir::open(&data),
        Err(ServeError::AlreadyRunning)
    ));

    // And what the next service has made is left alone, also in the same
    // directory, which stays for a file that is not LicketySync's.
    fs::write(data.join("run/theirs"), "").unwrap();
    let mut old = RunDir::open(&data).unwrap();
    old.erase().unwrap();
    assert_eq!(files(&data.join("run")).len(), 1);
    let next = RunDir::open(&data).unwrap();
    let _socket = next.listen().unwrap();
    fs::write(token_path(&data), "the next one's").unwrap();
    drop(old);
    assert!(socket_path(&data).exists() && token_path(&data).exists());
}

/// Regression: a program that another thread was starting held a copy of the
/// lock's file for a moment, and the next one found LicketySync running.
#[test]
fn the_lock_ends_though_a_copy_of_its_file_is_open() {
    let dir = TestDir::new();
    let data = dir.0.join("data");
    let run = RunDir::open(&data).unwrap();
    let copy = run.lock_file().try_clone().unwrap();
    drop(run);
    assert!(RunDir::open(&data).is_ok());
    drop(copy);
}

/// The keyring's entry is asked for by its name alone, never by its label.
#[test]
fn an_entry_of_another_data_directory_stays() {
    let rig = used();
    let other = [7; 16];
    let key = licketysync_keys::key_store::StoreKey::from_bytes([1; 32].into());
    rig.platform.put(&other, &key, Asking::Not).unwrap();
    assert_eq!(find(&rig).unwrap().unwrap().erase(), Erased::default());
    assert!(rig.platform.get(&other, Asking::Not).unwrap().is_some());

    // One that the usual data directory needs is no reason to keep this one.
    let (rig, usual) = (used(), used());
    let keys = data(&usual).join("keys");
    let mut bytes = fs::read(&keys).unwrap();
    let mut id = [0; 16];
    rig.platform
        .set(|items| id = *items.keys.first_key_value().unwrap().0);
    let at = bytes.windows(16).position(|there| there == id).unwrap();
    bytes[at] ^= 1;
    id[0] ^= 1;
    bytes.truncate(bytes.len() - 32);
    bytes.extend(checksum(&bytes));
    fs::write(&keys, bytes).unwrap();
    let theirs = keystore::recognise(&data(&usual), keystore::NAME).unwrap();
    assert!(matches!(theirs, Some(Stored::Platform(theirs)) if theirs == id));
    let around = Around {
        usual: vec![data(&usual)],
        ..around(&rig)
    };
    let there = Forgetting::find(&data(&rig), around).unwrap().unwrap();
    assert_eq!(there.found().keyring, [Entry::Goes]);
}

/// Regression: with the data gone, a start that could not be turned off was
/// never looked at again, and the next sign-in started a new LicketySync.
#[test]
fn a_start_that_stayed_is_found_by_the_next_try() {
    let mut rig = used();
    rig.autostart.fails = true;
    assert_eq!(find(&rig).unwrap().unwrap().erase().failed.len(), 1);
    assert!(!data(&rig).exists());

    rig.autostart.fails = false;
    let there = find(&rig).unwrap().unwrap();
    assert!(!there.found().data && !there.found().keys);
    assert_eq!(there.erase(), Erased::default());
    assert!(is_forgotten(&rig) && find(&rig).unwrap().is_none());
}

/// Regression: the path was opened again after the question, and led to a
/// synced folder by then; the keys stayed and were said to be gone.
#[test]
fn tm_4_a_data_directory_swapped_during_the_question_erases_nothing() {
    let rig = used();
    let there = find(&rig).unwrap().unwrap();
    let moved = rig.dir.0.join("moved");
    fs::rename(data(&rig), &moved).unwrap();
    symlink(rig.dir.0.join("home/Photos"), data(&rig)).unwrap();
    let before = tree(&rig.dir.0);
    let erased = there.erase();
    assert!(erased.remains && erased.failed[0].contains("moved or replaced"));
    // But for what the end of any service takes away.
    let mut after = tree(&rig.dir.0);
    for name in ["api.sock", "token.new", "token"] {
        after.insert(moved.join("run").join(name), Vec::new());
    }
    assert_eq!(after, before);
    assert_eq!(rig.platform.len(), 1);
    assert!(rig.autostart.on.load(Ordering::SeqCst));
}

/// Regression: the settings' directory was opened again too.
#[test]
fn settings_swapped_during_the_question_go_from_where_they_were() {
    let rig = used();
    let there = find(&rig).unwrap().unwrap();
    let (config, moved) = (rig.dir.0.join("config"), rig.dir.0.join("moved"));
    fs::rename(&config, &moved).unwrap();
    symlink(rig.dir.0.join("home/Photos"), &config).unwrap();
    let home = tree(&rig.dir.0.join("home"));
    assert_eq!(there.erase(), Erased::default());
    assert_eq!(tree(&rig.dir.0.join("home")), home);
    assert!(tree(&moved).is_empty());
}

/// Regression: a copy of a data directory names the same entry in the
/// keyring, without which the original could never be opened again.
#[test]
fn a_copy_leaves_the_entry_that_the_original_needs() {
    let rig = used();
    let copy = rig.dir.0.join("copy");
    fs::create_dir(&copy).unwrap();
    fs::set_permissions(&copy, PermissionsExt::from_mode(0o700)).unwrap();
    for name in ["keys", "service.db"] {
        fs::copy(data(&rig).join(name), copy.join(name)).unwrap();
    }
    let there = Forgetting::find(&copy, around(&rig)).unwrap().unwrap();
    assert_eq!(there.found().keyring, [Entry::Shared(data(&rig))]);
    let _ = there.erase();
    assert!(!copy.exists());
    assert_eq!(rig.platform.len(), 1);
    assert_eq!(rig.open().folders(None).unwrap().items.len(), 2);
}

/// Regression: this was called a failure, to be put right and tried again.
#[test]
fn an_empty_directory_that_must_stay_is_no_failure() {
    let rig = used();
    let there = find(&rig).unwrap().unwrap();
    let mode = |mode| fs::set_permissions(&rig.dir.0, PermissionsExt::from_mode(mode)).unwrap();
    mode(0o500);
    let erased = there.erase();
    mode(0o700);
    assert_eq!((erased.remains, erased.failed), (false, Vec::new()));
    assert_eq!(erased.kept, Some(data(&rig)));
    assert!(tree(&data(&rig)).is_empty());
}

/// Regression: a cut after the store had gone was not seen beside a file of
/// somebody else's, nor was a log that a power cut brought back, nor what a
/// first start that was cut short leaves.
#[test]
fn what_is_left_without_keys_or_store_is_found() {
    for name in ["diary", "service.db-wal", "keys.new"] {
        let rig = used();
        let ids = fs::read(data(&rig).join("keys")).unwrap();
        for gone in ["keys", "keys.new", "service.db"] {
            fs::remove_file(data(&rig).join(gone)).unwrap();
        }
        fs::write(data(&rig).join(name), ids).unwrap();
        let erased = find(&rig).unwrap().unwrap().erase();
        assert_eq!((erased.remains, erased.failed), (false, Vec::new()));
        assert_eq!(data(&rig).exists(), name == "diary");
        assert!(!data(&rig).join("run").exists());
        // The entry that only the next key store named.
        assert_eq!(rig.platform.len(), usize::from(name != "keys.new"));
    }
}

/// Regression: only the file itself was looked at, so the one in a directory
/// that a dotfiles program had put a link to was removed.
#[test]
fn settings_in_a_linked_directory_stay() {
    let rig = used();
    let (config, dotfiles) = (rig.dir.0.join("config"), rig.dir.0.join("home/dotfiles"));
    fs::rename(&config, &dotfiles).unwrap();
    symlink(&dotfiles, &config).unwrap();
    let before = tree(&dotfiles);
    let settings = found(&rig).settings.unwrap();
    assert_eq!(settings.stays, Some(Stays::Managed));
    assert_eq!(settings.path, dotfiles.join("settings.ini"));
    assert_eq!(find(&rig).unwrap().unwrap().erase(), Erased::default());
    assert_eq!(tree(&dotfiles), before);
    assert!(config.is_symlink());
}

/// A service that ran until the lock was taken may have made keys.
#[test]
fn what_is_there_is_looked_at_again_once_no_service_can_change_it() {
    let rig = used();
    let (keys, aside) = (data(&rig).join("keys"), rig.dir.0.join("aside"));
    fs::rename(&keys, &aside).unwrap();
    cut::before_lock(move || fs::rename(aside, keys).unwrap());
    assert!(found(&rig).keys);
}

/// Regression: an empty `run/lock` made the settings and next key store of
/// another program LicketySync's.
#[test]
fn without_keys_or_a_store_only_what_shows_itself_as_ours_goes() {
    let rig = Rig::new();
    let run = data(&rig).join("run");
    fs::create_dir(&run).unwrap();
    fs::set_permissions(&run, PermissionsExt::from_mode(0o700)).unwrap();
    fs::write(run.join("lock"), "").unwrap();
    let theirs = ["settings.ini", "settings.ini.new", "keys.new"].map(|name| data(&rig).join(name));
    for file in &theirs {
        fs::write(file, "another program's").unwrap();
    }
    let around = Around {
        place: theirs[0].clone(),
        ..around(&rig)
    };
    let there = Forgetting::find(&data(&rig), around).unwrap().unwrap();
    assert_eq!(there.found().settings, None);
    assert_eq!(there.erase().failed, Vec::<String>::new());
    assert!(theirs.iter().all(|file| file.exists()) && !run.exists());

    // Those in their usual place stay as well, and are named.
    fs::create_dir(&run).unwrap();
    fs::set_permissions(&run, PermissionsExt::from_mode(0o700)).unwrap();
    fs::write(run.join("lock"), "").unwrap();
    let config = rig.dir.0.join("config");
    fs::create_dir_all(&config).unwrap();
    fs::write(rig.settings_file(), "").unwrap();
    for (path, mode) in [(config, 0o700), (rig.settings_file(), 0o600)] {
        fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    }
    let there = find(&rig).unwrap().unwrap();
    let settings = there.found().settings.clone().unwrap();
    assert_eq!(settings.stays, Some(Stays::MaybeSynced));
    assert_eq!(there.erase().failed, Vec::<String>::new());
    assert!(rig.settings_file().exists());

    // An empty one is what a crash leaves of ours.
    fs::create_dir(&run).unwrap();
    fs::set_permissions(&run, PermissionsExt::from_mode(0o700)).unwrap();
    fs::write(run.join("lock"), "").unwrap();
    fs::write(&theirs[2], "").unwrap();
    let again = find(&rig).unwrap().unwrap().erase();
    assert_eq!(again.failed, Vec::<String>::new());
    assert!(!theirs[2].exists() && theirs[0].exists());
}
