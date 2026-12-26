// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The file on a real disk, each test in a directory of its own.

#![allow(clippy::unwrap_used, reason = "test code")]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;
use crate::api::tests::TestDir;

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
}

/// A directory with the file in it, which is this person's alone.
fn file(dir: &TestDir) -> SettingsFile {
    let path = dir.0.join("config").join(NAME);
    fs::create_dir(dir.0.join("config")).unwrap();
    mode(&dir.0.join("config"), 0o700);
    fs::write(&path, "advanced = on").unwrap();
    mode(&path, 0o600);
    SettingsFile::at(path)
}

fn exposed(file: &SettingsFile) -> bool {
    matches!(file.read(), Err(Unusable::Exposed))
}

#[test]
fn the_file_is_in_the_systems_place_only_for_the_usual_data() {
    let dir = TestDir::new();
    let base = real(&dir.0);
    for name in ["usual", "other"] {
        fs::create_dir(base.join(name)).unwrap();
    }
    symlink(base.join("usual"), base.join("link")).unwrap();
    let place = |data: &str, config: Option<&str>, home: Option<&str>| {
        let path = |path: &str| PathBuf::from(path);
        let usual = base.join("usual");
        place_of(
            &base.join(data),
            Some(&usual),
            config.map(path),
            home.map(path),
        )
    };
    let home = Some("/home/me");
    let usual = Path::new("/home/me/.config/licketysync/settings.ini");
    assert_eq!(place("usual", None, home), usual);
    assert_eq!(place("link", Some("relative"), home), usual);
    let config = Path::new("/etc/me/licketysync/settings.ini");
    assert_eq!(place("usual", Some("/etc/me"), home), config);
    // A copy of the data has a file of its own.
    let other = base.join("other/settings.ini");
    assert_eq!(place("other", Some("/etc/me"), home), other);
    let usual = base.join("usual/settings.ini");
    assert_eq!(place("usual", None, None), usual);
    assert_eq!(place("usual", None, Some("")), usual);
}

#[test]
fn a_file_or_directory_that_is_missing_is_no_file() {
    let dir = TestDir::new();
    let missing = SettingsFile::at(dir.0.join("no/config").join(NAME));
    assert_eq!(missing.read().unwrap(), None);
    let file = file(&dir);
    let found = file.read().unwrap().unwrap();
    assert_eq!(
        (found.text.as_slice(), found.managed),
        (&b"advanced = on"[..], false)
    );
    fs::remove_file(&file.path).unwrap();
    assert_eq!(file.read().unwrap(), None);
}

#[test]
fn a_file_others_can_change_is_not_read() {
    let dir = TestDir::new();
    let file = file(&dir);
    let config = dir.0.join("config");
    for bits in [0o620, 0o602] {
        mode(&file.path, bits);
        assert!(exposed(&file), "{bits:o}");
    }
    // To read it is no harm.
    mode(&file.path, 0o644);
    assert!(file.read().is_ok());
    for bits in [0o720, 0o702] {
        mode(&config, bits);
        assert!(exposed(&file), "{bits:o}");
    }
    // As `/tmp` is: nobody else can replace this person's file.
    mode(&config, 0o1777);
    assert!(file.read().is_ok());
}

#[test]
fn a_link_is_followed_and_never_replaced() {
    let dir = TestDir::new();
    let file = file(&dir);
    let dots = dir.0.join("dotfiles");
    fs::create_dir(&dots).unwrap();
    mode(&dots, 0o755);
    let target = dots.join("ls.ini");
    fs::rename(&file.path, &target).unwrap();
    symlink(&target, &file.path).unwrap();
    let found = file.read().unwrap().unwrap();
    assert_eq!(
        (found.text.as_slice(), found.managed),
        (&b"advanced = on"[..], true)
    );
    let written = file.write(Some(b"advanced = on"), "advanced = off");
    assert!(matches!(written, Err(NotWritten::Changed)));
    assert!(fs::symlink_metadata(&file.path).unwrap().is_symlink());
    assert_eq!(fs::read(&target).unwrap(), b"advanced = on");
    // Both ends must be closed to others.
    mode(&dots, 0o777);
    assert!(exposed(&file));
    mode(&dots, 0o755);
    mode(&dir.0.join("config"), 0o777);
    assert!(exposed(&file));
    mode(&dir.0.join("config"), 0o700);
    fs::remove_file(&target).unwrap();
    assert!(matches!(file.read(), Err(Unusable::Io(_))));
}

#[test]
fn each_link_of_a_chain_is_checked() {
    let dir = TestDir::new();
    let file = file(&dir);
    for name in ["middle", "end"] {
        fs::create_dir(dir.0.join(name)).unwrap();
        mode(&dir.0.join(name), 0o700);
    }
    let end = dir.0.join("end/ls.ini");
    fs::rename(&file.path, &end).unwrap();
    let middle = dir.0.join("middle/link");
    symlink("../end/ls.ini", &middle).unwrap();
    symlink(&middle, &file.path).unwrap();
    assert!(file.read().unwrap().unwrap().managed);
    assert_eq!(steps(&file.path).len(), 3);
    mode(&dir.0.join("middle"), 0o770);
    assert!(exposed(&file));
    mode(&dir.0.join("middle"), 0o700);
    // As many as are followed, and one more.
    for link in 3..=MAX_LINKS + 1 {
        assert!(file.read().is_ok(), "{link}");
        let next = dir.0.join(format!("config/{link}"));
        fs::rename(&file.path, &next).unwrap();
        symlink(&next, &file.path).unwrap();
    }
    assert!(matches!(file.read(), Err(Unusable::Io(_))));
    // One that leads back to itself ends.
    fs::remove_file(&file.path).unwrap();
    symlink(NAME, &file.path).unwrap();
    assert!(matches!(file.read(), Err(Unusable::Io(_))));
    assert_eq!(steps(&file.path).len(), MAX_LINKS + 1);
}

#[test]
fn a_directory_is_not_made_where_others_can_change_it() {
    let dir = TestDir::new();
    let open = dir.0.join("open");
    fs::create_dir(&open).unwrap();
    mode(&open, 0o775);
    let file = SettingsFile::at(open.join("licketysync").join(NAME));
    let refused = file.write(None, "").unwrap_err();
    assert!(matches!(&refused, NotWritten::Unusable(Unusable::NoDirectory(at)) if *at == open));
    let named = Unusable::NoDirectory(open.clone()).to_string();
    assert!(named.contains(&open.display().to_string()), "{named}");
    assert!(!open.join("licketysync").exists());
}

#[test]
fn a_file_the_person_cannot_write_is_managed() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let dir = TestDir::new();
    let file = file(&dir);
    let managed = || file.read().unwrap().unwrap().managed;
    // Root's is as good as the person's.
    let roots = SettingsFile::at("/etc/passwd".into());
    assert!(roots.read().unwrap().unwrap().managed);
    mode(&file.path, 0o400);
    assert!(managed());
    mode(&file.path, 0o600);
    assert!(!managed());
    mode(&dir.0.join("config"), 0o500);
    assert!(managed());
    mode(&dir.0.join("config"), 0o700);
}

#[test]
fn what_is_no_ordinary_file_of_ordinary_size_is_refused() {
    let dir = TestDir::new();
    let file = file(&dir);
    fs::write(&file.path, vec![b'\n'; MAX_TEXT]).unwrap();
    assert_eq!(file.read().unwrap().unwrap().text.len(), MAX_TEXT);
    fs::write(&file.path, vec![b'\n'; MAX_TEXT + 1]).unwrap();
    assert!(matches!(file.read(), Err(Unusable::TooLarge)));
    fs::remove_file(&file.path).unwrap();
    fs::create_dir(&file.path).unwrap();
    assert!(matches!(file.read(), Err(Unusable::NotAFile)));
    fs::remove_dir(&file.path).unwrap();
    // To open it would wait for a writer.
    let fifo = FileType::Fifo;
    rustix::fs::mknodat(rustix::fs::CWD, &file.path, fifo, Mode::RUSR, 0).unwrap();
    assert!(matches!(file.read(), Err(Unusable::NotAFile)));
}

#[test]
fn a_file_is_replaced_whole_and_is_the_persons_alone() {
    let dir = TestDir::new();
    let file = file(&dir);
    mode(&file.path, 0o644);
    // One that a crash left.
    fs::write(dir.0.join("config").join(NEW), "half").unwrap();
    let _ = file
        .write(Some(b"advanced = on"), "advanced = off")
        .unwrap();
    assert_eq!(fs::read(&file.path).unwrap(), b"advanced = off");
    let bits = fs::metadata(&file.path).unwrap().permissions().mode();
    assert_eq!(bits & 0o777, 0o600);
    assert_eq!(fs::read_dir(dir.0.join("config")).unwrap().count(), 1);

    let new = SettingsFile::at(dir.0.join("new/licketysync").join(NAME));
    let _ = new.write(None, "advanced = on").unwrap();
    assert_eq!(new.read().unwrap().unwrap().text, b"advanced = on");
    let made = fs::metadata(dir.0.join("new/licketysync")).unwrap();
    assert_eq!(made.permissions().mode() & 0o777, 0o700);
}

#[test]
fn a_file_that_changed_since_it_was_read_is_left_alone() {
    let dir = TestDir::new();
    let file = file(&dir);
    for old in [Some(&b"advanced = off"[..]), None] {
        let written = file.write(old, "advanced = off");
        assert!(matches!(written, Err(NotWritten::Changed)));
    }
    assert_eq!(fs::read(&file.path).unwrap(), b"advanced = on");
    assert_eq!(fs::read_dir(dir.0.join("config")).unwrap().count(), 1);
    // One that is gone by then is not made again.
    fs::remove_file(&file.path).unwrap();
    let written = file.write(Some(b"advanced = on"), "advanced = off");
    assert!(matches!(written, Err(NotWritten::Changed)));
    assert_eq!(fs::read_dir(dir.0.join("config")).unwrap().count(), 0);
    mode(&dir.0.join("config"), 0o770);
    let written = file.write(Some(b"advanced = on"), "advanced = off");
    assert!(matches!(
        written,
        Err(NotWritten::Unusable(Unusable::Exposed))
    ));
}

fn names(file: &SettingsFile) -> Vec<String> {
    let entries = fs::read_dir(file.path.parent().unwrap()).unwrap();
    let mut names: Vec<_> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn a_file_that_is_set_aside_is_never_lost() {
    let dir = TestDir::new();
    let file = file(&dir);
    let config = dir.0.join("config");
    assert!(file.is_replaceable());
    for (round, wrong) in ["one", "two", "three"].into_iter().enumerate() {
        fs::write(&file.path, wrong).unwrap();
        assert!(matches!(
            file.put_back(Some("good")).unwrap(),
            Placed::Lasting
        ));
        assert_eq!(fs::read_to_string(&file.path).unwrap(), "good");
        assert_eq!(names(&file).len(), round + 2);
    }
    let aside = [("", "one"), (".2", "two"), (".3", "three")];
    for (end, wrong) in aside {
        let name = config.join(format!("settings.ini.wrong{end}"));
        assert_eq!(fs::read_to_string(name).unwrap(), wrong);
    }
    // With nothing to put in its place, and with nothing to set aside.
    let start = |text| file.put_back(text).map(drop).unwrap();
    start(None);
    assert!(!file.path.exists());
    assert_eq!(names(&file).len(), 4);
    start(None);
    start(Some("new"));
    assert_eq!(fs::read_to_string(&file.path).unwrap(), "new");
    assert_eq!(names(&file).len(), 5);
}

#[test]
fn what_cannot_be_written_puts_the_wrong_file_back() {
    let dir = TestDir::new();
    let file = file(&dir);
    // Nothing can be written where the next file would be.
    fs::create_dir_all(dir.0.join("config").join(NEW).join("full")).unwrap();
    // It is this one that comes back, not an older one.
    let aside = file.path.with_file_name(ASIDE);
    fs::write(&aside, "older").unwrap();
    assert!(file.put_back(Some("good")).is_err());
    assert_eq!(fs::read_to_string(&file.path).unwrap(), "advanced = on");
    assert_eq!(fs::read_to_string(&aside).unwrap(), "older");
    assert_eq!(names(&file), [NAME, NEW, ASIDE]);
}

#[test]
fn only_the_persons_own_file_is_set_aside() {
    let refused = |file: &SettingsFile| {
        let before = names(file);
        assert!(!file.is_replaceable());
        let refused = file.put_back(Some("good")).unwrap_err();
        assert_eq!(names(file), before);
        refused
    };
    let dir = TestDir::new();
    let file = file(&dir);
    let config = dir.0.join("config");
    // The directory, not the file, says who can put something there.
    mode(&file.path, 0o666);
    assert!(file.is_replaceable());
    for bits in [0o770, 0o1777] {
        mode(&config, bits);
        assert!(matches!(
            refused(&file),
            NotWritten::Unusable(Unusable::Exposed)
        ));
    }
    mode(&config, 0o700);
    // Root can write everything.
    if !rustix::process::geteuid().is_root() {
        mode(&file.path, 0o400);
        assert!(matches!(refused(&file), NotWritten::Managed));
        mode(&file.path, 0o600);
        mode(&config, 0o500);
        assert!(matches!(refused(&file), NotWritten::Managed));
        mode(&config, 0o700);
    }
    let other = config.join("other.ini");
    fs::rename(&file.path, &other).unwrap();
    symlink(&other, &file.path).unwrap();
    assert!(matches!(refused(&file), NotWritten::Managed));
    fs::remove_file(&file.path).unwrap();
    fs::create_dir(&file.path).unwrap();
    assert!(matches!(
        refused(&file),
        NotWritten::Unusable(Unusable::NotAFile)
    ));
}

#[test]
fn a_file_that_comes_in_the_last_instant_is_not_replaced() {
    let dir = TestDir::new();
    let held = open_dir(&dir.0).unwrap();
    let theirs = dir.0.join(NAME);
    let come = || fs::write(&theirs, "theirs").map_err(NotWritten::from);
    let written = replace(&held, NAME, NEW, b"ours", false, come);
    assert!(matches!(written, Err(NotWritten::Changed)));
    assert_eq!(fs::read_to_string(&theirs).unwrap(), "theirs");
    assert!(!dir.0.join(NEW).exists());
}

#[test]
fn an_erased_file_leaves_only_what_is_somebody_elses() {
    let dir = TestDir::new();
    let folder = dir.0.join("licketysync");
    let file = SettingsFile::at(folder.join(NAME));
    assert!(file.hold().unwrap().is_none());
    let erase = |file: &SettingsFile| {
        let held = file.hold().unwrap().unwrap();
        file.erase(&held).unwrap();
        assert!(!SettingsFile::has_any(&held));
    };

    let put_all = || {
        std::fs::create_dir(&folder).unwrap();
        mode(&folder, 0o700);
        for name in [
            NAME,
            NEW,
            ASIDE,
            "settings.ini.wrong.2",
            "settings.ini.wrong.999",
        ] {
            std::fs::write(folder.join(name), "x").unwrap();
        }
    };
    put_all();
    erase(&file);
    assert!(!folder.exists());

    // One that a cut left empty.
    std::fs::create_dir(&folder).unwrap();
    erase(&file);
    assert!(!folder.exists());

    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join(ASIDE), "x").unwrap();
    assert!(SettingsFile::has_any(&file.hold().unwrap().unwrap()));
    erase(&file);

    put_all();
    std::fs::write(folder.join("settings.ini.mine"), "x").unwrap();
    assert!(SettingsFile::has_any(&file.hold().unwrap().unwrap()));
    erase(&file);
    assert_eq!(names(&file), ["settings.ini.mine"]);

    // A directory that other programs share stays, empty or not.
    let common = dir.0.join("config");
    std::fs::create_dir(&common).unwrap();
    erase(&SettingsFile::at(common.join(NAME)));
    assert!(common.exists());
}
