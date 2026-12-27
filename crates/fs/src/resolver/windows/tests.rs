// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The resolver, and a scan through it, on real directories on Windows. Each
//! test makes a scratch directory holding `root`, the folder, and `outside`,
//! where nothing may ever land. The tests of symbolic links need the right to
//! make one (an administrator, or developer mode); those of junctions need
//! none.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Read as _};
use std::os::windows::ffi::OsStringExt as _;
use std::os::windows::fs::{MetadataExt as _, symlink_dir, symlink_file};
use std::os::windows::process::CommandExt as _;
use std::process::Command;

use licketysync_fs_windows::{create_dir, security::is_closed};

use super::*;
use crate::name::IndexPath;
use crate::resolver::scratch::{self, Scratch, open_itself};
use crate::scan::{Skip, scan};

const POLICY: NamePolicy = NamePolicy::native();

impl Scratch {
    fn open(&self) -> Root {
        scratch::open(&self.root(), POLICY).unwrap()
    }
}

fn ip(s: &str) -> IndexPath {
    POLICY.index_path(s).unwrap()
}

fn name(s: &str) -> Name {
    POLICY.name(s).unwrap()
}

/// Makes a junction, which needs no right, at `at` to `target`.
fn junction(at: &Path, target: &Path) {
    run("cmd", &["/d", "/c", "mklink", "/J"], &[at, target]);
}

/// Runs one of Windows' own programs on scratch paths.
fn run(program: &str, first: &[&str], paths: &[&Path]) {
    let done = Command::new(program)
        .args(first)
        .args(paths)
        .output()
        .unwrap();
    assert!(
        done.status.success(),
        "{}{}",
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    );
}

/// Lets everyone do anything with `at`, by the group's identifier, since its
/// name differs by language; for a directory, passed on to what it holds.
pub(crate) fn let_everyone_in(at: &Path) {
    // icacls ignores a grant to be passed on when `at` is a file.
    let passed_on = if at.is_dir() { "(OI)(CI)" } else { "" };
    icacls(at, &["/grant", &format!("*S-1-1-0:{passed_on}F")]);
}

/// Lets only its owner and the administrators use the directory `at`, and what is
/// made in it from now on. Whom a new one lets in depends on where the temporary
/// directory is.
pub(crate) fn let_only_the_owner_in(at: &Path) {
    // The owner's entry stops counting when a file is given away.
    let who = ["*S-1-3-4:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"];
    icacls(at, &["/inheritance:r", "/grant:r", who[0], who[1]]);
}

/// Makes the machine's users, a group, the owner of `at`, which needs an
/// administrator.
pub(crate) fn give_away(at: &Path) {
    icacls(at, &["/setowner", "*S-1-5-32-545"]);
}

pub(crate) fn icacls(at: &Path, args: &[&str]) {
    let done = Command::new("icacls").arg(at).args(args).output().unwrap();
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
}

/// The short name the volume gave `name` in `dir`. A volume need not give any,
/// but for CI's, where the tests of them would otherwise go unnoticed.
pub(crate) fn short_name(dir: &Path, name: &str) -> Option<String> {
    let ask = format!("@for %I in (\"{name}\") do @echo %~snxI");
    let mut cmd = Command::new("cmd");
    let done = cmd
        .args(["/d", "/c"])
        .raw_arg(ask)
        .current_dir(dir)
        .output();
    let short = String::from_utf8(done.unwrap().stdout).unwrap();
    let short = short.trim();
    let given = short != name;
    assert!(given || std::env::var_os("CI").is_none(), "no short names");
    given.then(|| short.to_owned())
}

/// What another program may do with a file that is open: read, write, and move
/// or remove it.
pub(crate) const READ: u32 = 1;
pub(crate) const WRITE: u32 = 2;
pub(crate) const MOVE: u32 = 4;

/// Opens the file `at` as another program would, which `shares` that much of
/// it, to read or else to `write` it.
pub(crate) fn hold(at: &Path, write: bool, shares: u32) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(write).share_mode(shares).open(at)
}

/// As [`hold`], for the directory `at`.
pub(crate) fn hold_dir(at: &Path, shares: u32) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true).share_mode(shares);
    // `FILE_FLAG_BACKUP_SEMANTICS`.
    options.custom_flags(0x0200_0000).open(at)
}

/// The attributes of the file `at`.
pub(crate) fn attributes(at: &Path) -> u32 {
    fs::metadata(at).unwrap().file_attributes()
}

/// Sets attributes of `at`, each as `+r`.
pub(crate) fn set_attributes(at: &Path, set: &str) {
    let set: Vec<&str> = set.split(' ').collect();
    run("attrib", &set, &[at]);
}

/// The descriptor of `at` itself, not of what it links to.
pub(crate) fn who_may(at: &Path) -> Vec<u8> {
    let who = descriptor(open_itself(at).as_handle()).unwrap();
    who.as_bytes().to_vec()
}

/// The access control list of `at`, and what is said of it: without the owner,
/// which for a file another program makes with an administrator's rights is the
/// administrators.
pub(crate) fn list_of(at: &Path) -> Vec<u8> {
    let who = who_may(at);
    let list = usize::from(who[16]) + 256 * usize::from(who[17]);
    let length = usize::from(who[list + 2]) + 256 * usize::from(who[list + 3]);
    [&who[2..4], &who[list..list + length]].concat()
}

/// Whether the list of `at` names everyone, by its own entry or one passed on
/// from above.
pub(crate) fn names_everyone(at: &Path) -> bool {
    /// `S-1-1-0`.
    const EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    who_may(at).windows(12).any(|sid| sid == EVERYONE)
}

/// Whether the directory `at` lets in no one else, nor does what is made in it.
pub(crate) fn is_mine_alone(at: &Path) -> bool {
    is_private(&who_may(at), &user().unwrap())
}

/// Whether the file `at` lets in no one else.
pub(crate) fn is_file_mine_alone(at: &Path) -> bool {
    is_closed(&who_may(at), &user().unwrap())
}

/// A peer's symbolic link, then a directory of that name, then a file beneath
/// it: the link is refused at every place a path can hold it.
#[test]
fn tm_4_symlink_then_directory() {
    let s = Scratch::new();
    fs::write(s.outside().join("f"), b"outside").unwrap();
    let root = s.open();
    symlink_dir(s.outside(), s.at("link")).unwrap();
    symlink_file(s.outside().join("f"), s.at("file-link")).unwrap();
    symlink_dir(s.base.join("nowhere"), s.at("dangling")).unwrap();
    symlink_dir("..\\outside", s.at("relative")).unwrap();
    junction(&s.at("junction"), &s.outside());
    let top = root.top().unwrap();
    for link in ["link", "file-link", "dangling", "relative", "junction"] {
        for create in [Create::No, Create::Directories] {
            let beneath = root.parent(&ip(&format!("{link}/new/f")), create);
            assert!(
                matches!(beneath, Err(ResolveError::Symlink)),
                "{link}: {beneath:?}"
            );
        }
        let itself = root.dir(&ip(link));
        assert!(
            matches!(itself, Err(ResolveError::Symlink)),
            "{link}: {itself:?}"
        );
        let found = top.stat(&name(link));
        assert!(
            matches!(found, Err(ResolveError::Symlink)),
            "{link}: {found:?}"
        );
    }
    let expect = Entry {
        kind: Kind::File,
        id: FileId { dev: 0, ino: 0 },
        size: 7,
        mtime: Time { secs: 0, nanos: 0 },
        ctime: Time { secs: 0, nanos: 0 },
        mode: 0,
        nlink: 1,
        born: None,
    };
    let read = top.open_file(&name("file-link"), &expect);
    assert!(matches!(read, Err(ResolveError::Symlink)), "{read:?}");
    assert!(!s.outside().join("new").exists());
}

/// A scan lists links and leaves them alone, and nothing they lead to is
/// found or read as gone.
#[test]
fn tm_4_a_scan_never_follows_a_link_or_a_junction() {
    let s = Scratch::new();
    fs::write(s.outside().join("f"), b"outside").unwrap();
    s.dir("d");
    s.file("d/in", b"in");
    symlink_dir(s.outside(), s.at("d/link")).unwrap();
    junction(&s.at("junction"), &s.outside());
    let found = scan(&s.open(), &|_: &IndexPath, _| false).unwrap();
    let mut paths: Vec<String> = found.found().map(|f| f.path.as_str().to_owned()).collect();
    paths.sort_unstable();
    assert_eq!(paths, ["d", "d/in"]);
    assert_eq!(found.skipped().len(), 2);
    for skipped in found.skipped() {
        assert!(matches!(skipped.why, Skip::Symlink), "{skipped:?}");
    }
    assert!(!found.absent(&ip("junction/f")));
    assert!(!found.absent(&ip("d/link/f")));
    assert!(found.absent(&ip("d/gone")));
}

/// A name swapped between a directory and a junction while it is resolved:
/// whatever is reached is the directory, never what the junction leads to.
#[test]
fn tm_4_a_directory_swapped_for_a_junction_is_never_followed() {
    let s = Scratch::new();
    s.dir("d/new");
    junction(&s.at("j"), &s.outside());
    let root = s.open();
    let outside = open_root(&s.outside()).unwrap();
    let outside = id_of(&stat(outside.as_handle()).unwrap());
    let (mut entered, mut links, mut escaped) = (0, 0, 0);
    // In rounds, each from the same start, until both were met often enough.
    for round in 0..20_000 {
        if entered >= 100 && links >= 100 {
            break;
        }
        // One that makes what is missing often takes the free name before the
        // junction does.
        let create = if round % 4 == 0 {
            Create::Directories
        } else {
            Create::No
        };
        std::thread::scope(|scope| {
            let renames = scope.spawn(|| {
                // A rename fails while the resolver has the name open; the
                // rest is then left to the end of the round.
                let _ = fs::rename(s.at("d"), s.at("aside"))
                    .and_then(|()| fs::rename(s.at("j"), s.at("d")))
                    .and_then(|()| fs::rename(s.at("d"), s.at("j")))
                    .and_then(|()| fs::rename(s.at("aside"), s.at("d")));
            });
            while !renames.is_finished() {
                match root.parent(&ip("d/new/f"), create) {
                    Ok(_) => entered += 1,
                    Err(ResolveError::Symlink) => links += 1,
                    Err(_) => {}
                }
                let found = root.dir(&ip("d")).and_then(|dir| dir.entry());
                escaped += usize::from(found.is_ok_and(|entry| entry.id == outside));
            }
        });
        if fs::symlink_metadata(s.at("j")).is_err() {
            fs::rename(s.at("d"), s.at("j")).unwrap();
        }
        if s.at("aside").exists() {
            // The resolver may have made a directory where none was.
            let _ = fs::remove_dir_all(s.at("d"));
            fs::rename(s.at("aside"), s.at("d")).unwrap();
        }
    }
    assert_eq!(escaped, 0);
    assert!(s.outside_is_empty(), "{entered} entered");
    assert!(
        entered >= 100 && links >= 100,
        "{entered} entered, {links} links"
    );
}

#[test]
fn a_file_is_examined_and_opened_as_it_was_found() {
    let s = Scratch::new();
    s.dir("d");
    s.file("d/é😀", b"hello");
    let root = s.open();
    let (dir, f) = root.parent(&ip("d/é😀"), Create::No).unwrap();
    let entry = dir.stat(&f).unwrap().unwrap();
    let meta = fs::metadata(s.at("d/é😀")).unwrap();
    assert_eq!((entry.kind, entry.size, entry.nlink), (Kind::File, 5, 1));
    assert_eq!(entry.mode, 0);
    let written = i64::try_from(meta.last_write_time()).unwrap();
    assert_eq!(entry.mtime, time(written));
    let since = meta
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    assert_eq!(
        (entry.mtime.secs.unsigned_abs(), entry.mtime.nanos),
        (since.as_secs(), since.subsec_nanos())
    );
    let mut read = String::new();
    dir.open_file(&f, &entry)
        .unwrap()
        .read_to_string(&mut read)
        .unwrap();
    assert_eq!(read, "hello");
    // Reading it changed nothing a scan looks at.
    assert_eq!(dir.stat(&f).unwrap(), Some(entry));
    assert_eq!(dir.stat(&name("none")).unwrap(), None);
    let gone = dir.open_file(&name("none"), &entry);
    assert!(matches!(gone, Err(ResolveError::NotFound)));
}

#[test]
fn a_file_replaced_or_changed_since_it_was_examined_is_not_opened() {
    let s = Scratch::new();
    s.file("f", b"one");
    s.file("g", b"one");
    s.dir("d");
    let top = s.open().top().unwrap();
    let f = name("f");
    let entry = top.stat(&f).unwrap().unwrap();
    s.file("f", b"longer");
    assert!(matches!(
        top.open_file(&f, &entry),
        Err(ResolveError::Changed)
    ));
    let entry = top.stat(&f).unwrap().unwrap();
    fs::rename(s.at("g"), s.at("f")).unwrap();
    let now = top.stat(&f).unwrap().unwrap();
    assert_ne!(entry.id, now.id);
    assert!(matches!(
        top.open_file(&f, &entry),
        Err(ResolveError::Changed)
    ));
    let dir = top.stat(&name("d")).unwrap().unwrap();
    assert_eq!(dir.kind, Kind::Directory);
    assert!(matches!(
        top.open_file(&name("d"), &dir),
        Err(ResolveError::Changed)
    ));
    // The same size and the same time of writing, but written since.
    let entry = top.stat(&f).unwrap().unwrap();
    let written = fs::metadata(s.at("f")).unwrap().modified().unwrap();
    let mut now = entry;
    // Windows' clock for files stands still for some milliseconds.
    for _ in 0..100_000 {
        s.file("f", b"two");
        let file = OpenOptions::new().write(true).open(s.at("f")).unwrap();
        file.set_modified(written).unwrap();
        drop(file);
        now = top.stat(&f).unwrap().unwrap();
        if now.ctime != entry.ctime {
            break;
        }
    }
    assert_eq!((now.size, now.mtime), (entry.size, entry.mtime));
    assert!(matches!(
        top.open_file(&f, &entry),
        Err(ResolveError::Changed)
    ));
    // A hard link is another name of the same file.
    fs::hard_link(s.at("f"), s.at("h")).unwrap();
    let linked = top.stat(&name("h")).unwrap().unwrap();
    assert_eq!((linked.id, linked.nlink), (now.id, 2));
}

/// A program that keeps a file to itself is waited out by the caller: the
/// file is still seen, and its name never reads as gone.
#[test]
fn a_file_another_program_holds_is_seen_but_not_opened() {
    let s = Scratch::new();
    s.file("f", b"held");
    let top = s.open().top().unwrap();
    let held = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(s.at("f"))
        .unwrap();
    let entry = top.stat(&name("f")).unwrap().unwrap();
    let refused = top.open_file(&name("f"), &entry);
    assert!(matches!(refused, Err(ResolveError::Io(_))), "{refused:?}");
    drop(held);
    assert!(top.open_file(&name("f"), &entry).is_ok());
}

#[test]
fn missing_directories_are_made_only_when_asked() {
    let s = Scratch::new();
    let root = s.open();
    let missing = root.parent(&ip("a/b/f"), Create::No);
    assert!(matches!(missing, Err(ResolveError::NotFound)));
    assert!(!s.at("a").exists());
    let (dir, last) = root.parent(&ip("a/b/f"), Create::Directories).unwrap();
    assert_eq!(last.as_str(), "f");
    assert!(s.at("a/b").is_dir());
    assert_eq!(
        dir.entry().unwrap().id,
        root.dir(&ip("a/b")).unwrap().entry().unwrap().id
    );
    s.file("plain", b"");
    for create in [Create::No, Create::Directories] {
        let through = root.parent(&ip("plain/f"), create);
        assert!(matches!(through, Err(ResolveError::NotADirectory)));
    }
}

/// Far beyond 260 characters, the limit of a path given to most programs.
#[test]
fn very_deep_paths_resolve() {
    let s = Scratch::new();
    let root = s.open();
    let deep = vec!["d".repeat(200); 15].join("/");
    root.parent(&ip(&format!("{deep}/f")), Create::Directories)
        .unwrap();
    let found = scan(&root, &|_: &IndexPath, _| false).unwrap();
    assert_eq!(found.found().count(), 15);
    assert!(found.skipped().is_empty());
}

#[test]
fn another_folders_root_is_never_entered() {
    let s = Scratch::new();
    s.dir("other/.licketysync");
    s.dir("other/d");
    s.dir("file-marker");
    s.file("file-marker/.licketysync", b"");
    let root = s.open();
    for path in ["other/f", "other/d/f"] {
        let inside = root.parent(&ip(path), Create::Directories);
        assert!(matches!(inside, Err(ResolveError::NestedFolder)));
    }
    assert!(root.parent(&ip("file-marker/f"), Create::No).is_ok());
}

/// The hidden directory by its short name, wherever the volume makes short
/// names, and by any name its own policy would not know: by its file ID.
#[test]
fn the_hidden_directory_is_known_by_its_identity() {
    let s = Scratch::new();
    let root = s.open();
    let hidden = root.bounds.hidden.unwrap();
    assert_eq!(root.hidden_dir().unwrap().bounds.hidden, Some(hidden));
    for alias in [".LICKETYSYNC", "LICKET~1"] {
        let dir = match open(root.handle.as_handle(), alias, Access::Enter) {
            Ok(dir) => dir,
            // A volume need not make short names.
            Err(e) if is_missing(&e) && alias.contains('~') => continue,
            Err(e) => panic!("{alias}: {e}"),
        };
        let found = root.bounds.entry(&stat(dir.as_handle()).unwrap());
        assert!(
            matches!(found, Err(ResolveError::HiddenDirectory)),
            "{alias}"
        );
    }
    assert!(POLICY.index_path("LICKET~1/f").is_err());
}

#[test]
fn a_root_makes_its_hidden_directory_for_this_user_alone() {
    let s = Scratch::new();
    let_everyone_in(&s.root());
    let root = s.open();
    assert!(is_mine_alone(&s.at(HIDDEN_DIR)));
    assert!(!is_mine_alone(&s.root()));
    // What is made in it is too.
    s.dir(".licketysync/tmp");
    s.file(".licketysync/tmp/f", b"");
    assert!(!names_everyone(&s.at(".licketysync/tmp")));
    assert!(!names_everyone(&s.at(".licketysync/tmp/f")));
    let id = root.bounds.hidden;
    drop(root);
    assert_eq!(s.open().bounds.hidden, id);
}

/// On Windows a file's own list decides who reads it, whatever the
/// directories above it say.
#[test]
fn a_hidden_directory_open_to_others_is_narrowed_with_all_it_holds() {
    let s = Scratch::new();
    s.dir(".licketysync/a/b");
    s.file(".licketysync/a/b/f", b"");
    fs::write(s.outside().join("f"), b"").unwrap();
    junction(&s.at(HIDDEN_DIR).join("j"), &s.outside());
    let_everyone_in(&s.root());
    let_everyone_in(&s.outside());
    let hidden = s.at(HIDDEN_DIR);
    assert!(!is_mine_alone(&hidden));
    assert!(names_everyone(&hidden.join("a/b/f")));
    s.open();
    for held in ["", "a", "a/b"] {
        assert!(is_mine_alone(&hidden.join(held)), "{held}");
    }
    for held in ["a/b/f", "j"] {
        assert!(!names_everyone(&hidden.join(held)), "{held}");
    }
    assert!(!is_mine_alone(&s.outside()), "narrowed through a junction");
}

/// It is on its way out, and cannot be opened to be narrowed.
#[test]
fn a_file_being_removed_does_not_keep_a_hidden_directory_from_being_narrowed() {
    /// `DELETE`, and `FILE_FLAG_DELETE_ON_CLOSE`.
    const REMOVE: (u32, u32) = (0x0001_0000, 0x0400_0000);
    let s = Scratch::new();
    s.dir(HIDDEN_DIR);
    let_everyone_in(&s.at(HIDDEN_DIR));
    let f = s.at(HIDDEN_DIR).join("f");
    fs::write(&f, b"").unwrap();
    // Removed when the second closes, but not gone while the first is open.
    let held = fs::File::open(&f).unwrap();
    let remove = OpenOptions::new()
        .access_mode(REMOVE.0)
        .custom_flags(REMOVE.1)
        .open(&f)
        .unwrap();
    drop(remove);
    let root = open_root(&s.root()).unwrap();
    let hidden = open(root.as_handle(), HIDDEN_DIR, Access::Enter).unwrap();
    let going = open(hidden.as_handle(), "f", Access::Restrict).unwrap_err();
    assert_eq!(going.raw_os_error(), Some(GOING));
    s.open();
    assert!(is_mine_alone(&s.at(HIDDEN_DIR)));
    drop(held);
}

/// The file has one list for both its names, and the other is not the
/// folder's.
#[test]
fn a_file_with_a_name_outside_keeps_its_access_list() {
    let s = Scratch::new();
    s.dir(HIDDEN_DIR);
    let shared = s.outside().join("shared");
    fs::write(&shared, b"").unwrap();
    let_everyone_in(&s.at(HIDDEN_DIR));
    icacls(&shared, &["/grant", "*S-1-1-0:F"]);
    fs::hard_link(&shared, s.at(HIDDEN_DIR).join("f")).unwrap();
    s.open();
    assert!(is_mine_alone(&s.at(HIDDEN_DIR)));
    assert!(names_everyone(&shared));
}

/// Its owner could open it to others again, so another user's hidden
/// directory is refused, and so is one that must be narrowed and holds
/// something of another user's.
#[test]
fn a_hidden_directory_of_another_user_is_refused() {
    let s = Scratch::new();
    s.dir(HIDDEN_DIR);
    give_away(&s.at(HIDDEN_DIR));
    let refused = scratch::open(&s.root(), POLICY);
    assert!(matches!(refused, Err(OpenError::HiddenNotOwned)));

    let s = Scratch::new();
    s.dir(".licketysync/a");
    s.file(".licketysync/a/f", b"");
    let_everyone_in(&s.at(HIDDEN_DIR));
    give_away(&s.at(".licketysync/a/f"));
    for _ in 0..2 {
        let refused = scratch::open(&s.root(), POLICY);
        assert!(matches!(refused, Err(OpenError::HiddenNotOwned)));
        // It was closed before what it holds was looked at.
        assert!(!names_everyone(&s.at(HIDDEN_DIR)));
    }
}

/// A narrowing cut short leaves the hidden directory in a form that is
/// narrowed again.
#[test]
fn a_narrowing_cut_short_is_done_again() {
    let s = Scratch::new();
    s.dir(".licketysync/a");
    let_everyone_in(&s.at(HIDDEN_DIR));
    let me = user().unwrap();
    let root = open_root(&s.root()).unwrap();
    let hidden = open(root.as_handle(), HIDDEN_DIR, Access::Restrict).unwrap();
    restrict(hidden.as_handle(), &private(&me, false)).unwrap();
    assert!(!is_mine_alone(&s.at(".licketysync/a")));
    s.open();
    assert!(is_mine_alone(&s.at(HIDDEN_DIR)));
    assert!(is_mine_alone(&s.at(".licketysync/a")));
}

#[test]
fn a_root_opens_only_with_a_hidden_directory_of_its_own() {
    let s = Scratch::new();
    for make in 0..3 {
        match make {
            0 => s.file(HIDDEN_DIR, b""),
            1 => junction(&s.at(HIDDEN_DIR), &s.outside()),
            _ => symlink_file(s.outside().join("f"), s.at(HIDDEN_DIR)).unwrap(),
        }
        let refused = scratch::open(&s.root(), POLICY);
        assert!(matches!(refused, Err(OpenError::Hidden)), "{refused:?}");
        let removed = fs::remove_file(s.at(HIDDEN_DIR));
        removed
            .or_else(|_| fs::remove_dir(s.at(HIDDEN_DIR)))
            .unwrap();
    }
    assert!(s.outside_is_empty());
    s.file("plain", b"");
    let file = scratch::open(&s.at("plain"), POLICY);
    assert!(matches!(file, Err(OpenError::Io(_))));
    let none = scratch::open(&s.at("none"), POLICY);
    assert!(matches!(none, Err(OpenError::Io(_))));
    // The root itself is the person's choice, a link included.
    junction(&s.base.join("way-in"), &s.root());
    assert!(scratch::open(&s.base.join("way-in"), POLICY).is_ok());
    assert!(s.at(HIDDEN_DIR).is_dir());
}

#[test]
fn a_hidden_directory_removed_or_replaced_makes_the_root_refuse() {
    for replace in [false, true] {
        let s = Scratch::new();
        s.dir("d");
        let root = s.open();
        let before = root.dir(&ip("d")).unwrap();
        fs::remove_dir_all(s.at(HIDDEN_DIR)).unwrap();
        if replace {
            s.dir(HIDDEN_DIR);
        }
        for _ in 0..2 {
            let top = root.top();
            assert!(matches!(top, Err(ResolveError::RootChanged)));
            let scanned = scan(&root, &|_: &IndexPath, _| false);
            assert!(matches!(scanned, Err(ResolveError::RootChanged)));
            s.dir(HIDDEN_DIR);
        }
        assert!(before.entry().is_ok());
        assert!(s.open().top().is_ok());
    }
    // Once its name led elsewhere, not even the same one is it again.
    for other in 0..3 {
        let s = Scratch::new();
        let root = s.open();
        fs::rename(s.at(HIDDEN_DIR), s.at("aside")).unwrap();
        match other {
            0 => {}
            1 => s.file(HIDDEN_DIR, b""),
            _ => junction(&s.at(HIDDEN_DIR), &s.at("aside")),
        }
        assert!(matches!(root.top(), Err(ResolveError::RootChanged)));
        let _ = fs::remove_file(s.at(HIDDEN_DIR));
        let _ = fs::remove_dir(s.at(HIDDEN_DIR));
        fs::rename(s.at("aside"), s.at(HIDDEN_DIR)).unwrap();
        assert!(matches!(root.top(), Err(ResolveError::RootChanged)));
        assert!(s.open().top().is_ok());
    }
}

/// A folder kept open does not stop the person from renaming it, and what
/// is resolved after that is still in it.
#[test]
fn an_open_root_can_be_renamed() {
    let s = Scratch::new();
    s.dir("d");
    let root = s.open();
    fs::rename(s.root(), s.base.join("moved")).unwrap();
    root.parent(&ip("d/new/f"), Create::Directories).unwrap();
    assert!(s.base.join("moved/d/new").is_dir());
}

#[test]
fn a_directory_lists_every_name_and_each_listing_is_its_own() {
    let s = Scratch::new();
    // Enough for more than one buffer.
    let long = "n".repeat(180);
    for n in 0..500 {
        s.file(&format!("{n:03}{long}"), b"");
    }
    let half = OsString::from_wide(&[0x61, 0xd800, 0x62]);
    fs::write(s.root().join(half), b"").unwrap();
    let root = s.open();
    let top = root.top().unwrap();
    let mut first = top.entries().unwrap();
    first.next().unwrap().unwrap();
    let all: Vec<Vec<u8>> = top.entries().unwrap().map(Result::unwrap).collect();
    assert_eq!(all.len(), 502);
    assert_eq!(first.count(), 501);
    let scanned = scan(&root, &|_: &IndexPath, _| false).unwrap();
    assert_eq!(scanned.found().count(), 500);
    let skipped = scanned.skipped();
    assert_eq!(skipped.len(), 1);
    assert!(matches!(
        skipped[0].why,
        Skip::Unstorable(NameError::NotUtf8)
    ));
    s.dir("empty");
    let empty = root.dir(&ip("empty")).unwrap();
    assert_eq!(empty.entries().unwrap().count(), 0);
}

/// Another policy admits names Windows cannot hold, or takes for something
/// else: a stream, a device.
#[test]
fn a_path_or_a_name_from_another_policy_is_judged_by_the_roots() {
    let s = Scratch::new();
    s.file("f", b"");
    let root = s.open();
    let top = root.top().unwrap();
    for bad in ["f:stream", "f::$DATA", "nul", "a?", "dot."] {
        let path = NamePolicy::Linux.index_path(bad).unwrap();
        let refused = root.parent(&path, Create::Directories);
        assert!(matches!(refused, Err(ResolveError::Unstorable(_))), "{bad}");
        let refused = top.stat(&NamePolicy::Linux.name(bad).unwrap());
        assert!(matches!(refused, Err(ResolveError::Unstorable(_))), "{bad}");
    }
}

/// As the scan and the sync read, the person's programs go on.
#[test]
fn what_is_open_here_can_be_written_renamed_and_removed_by_others() {
    let s = Scratch::new();
    s.file("f", b"one");
    let top = s.open().top().unwrap();
    let entry = top.stat(&name("f")).unwrap().unwrap();
    let held = top.open_file(&name("f"), &entry).unwrap();
    fs::write(s.at("f"), b"two").unwrap();
    fs::rename(s.at("f"), s.at("g")).unwrap();
    fs::remove_file(s.at("g")).unwrap();
    assert_eq!(top.stat(&name("f")).unwrap(), None);
    drop(held);
}

/// A directory made for this user is so from the start, whatever the one it
/// is made in passes on.
#[test]
fn a_directory_made_for_this_user_alone_is_never_open_to_others() {
    let s = Scratch::new();
    let_everyone_in(&s.root());
    let me = user().unwrap();
    let root = open_root(&s.root()).unwrap();
    let made = create_dir(root.as_handle(), "d", Some(&private(&me, true))).unwrap();
    let is_private =
        |file: &OwnedHandle| is_private(owned(file.as_handle(), &me).unwrap().as_bytes(), &me);
    assert!(is_private(&made));
    let plain = create_dir(root.as_handle(), "e", None).unwrap();
    assert!(!is_private(&plain));
}

/// A person's directory on its way to the archive: a file in it that is not
/// this user's to close, or has another name, stays as it is, and all else is
/// closed.
#[test]
fn a_directory_is_closed_but_for_what_is_another_users() {
    let s = Scratch::new();
    s.dir("d/a");
    for file in ["d/a/f", "d/b", "d/linked", "d/z"] {
        s.file(file, b"");
    }
    s.hard_link("d/linked", "elsewhere");
    let_everyone_in(&s.at("d"));
    give_away(&s.at("d/b"));
    let top = s.open().top().unwrap();
    top.close(&name("d")).unwrap();
    for (rel, closed) in [
        ("d", true),
        ("d/a", true),
        ("d/a/f", true),
        ("d/b", false),
        ("d/linked", false),
        ("d/z", true),
    ] {
        assert_eq!(!names_everyone(&s.at(rel)), closed, "{rel}");
    }
}

/// The bytes of an archived file are flushed by a handle that only reads; one
/// that cannot be opened to write is left to the system.
#[test]
fn a_file_is_flushed_whatever_may_be_done_with_it() {
    let s = Scratch::new();
    let top = s.open().top().unwrap();
    for how in 0..3 {
        let file = format!("f{how}");
        s.file(&file, b"new");
        let held = match how {
            0 => None,
            1 => {
                set_attributes(&s.at(&file), "+r");
                None
            }
            _ => Some(hold(&s.at(&file), false, READ | MOVE).unwrap()),
        };
        let entry = top.stat(&name(&file)).unwrap().unwrap();
        let read = top.open_file(&name(&file), &entry).unwrap();
        write::sync_file(&read).unwrap();
        drop(held);
    }
}

/// A list that cannot be understood does not make a note this user's, nor stop
/// what reads it.
#[test]
fn what_cannot_be_understood_shows_nothing_closed() {
    let me = user().unwrap();
    let closed = write::shows_closed(Ok(private(&me, false)), &me);
    assert!(closed.unwrap());
    let strange = write::shows_closed(Err(io::ErrorKind::InvalidData.into()), &me);
    assert!(!strange.unwrap());
    // Any other error may pass, and says nothing.
    assert!(write::shows_closed(Err(io::ErrorKind::TimedOut.into()), &me).is_err());
}

/// The calls refuse what is not one name themselves, whatever the policy let
/// through.
#[test]
fn the_calls_take_one_name_and_never_a_path() {
    let s = Scratch::new();
    s.dir("a/b");
    s.file("f", b"");
    let root = open_root(&s.root()).unwrap();
    for bad in ["", ".", "..", "a\\b", "a/b", "f:s", "f\0"] {
        let opened = open(root.as_handle(), bad, Access::Look);
        assert_eq!(opened.unwrap_err().kind(), ErrorKind::InvalidInput);
        let made = create_dir(root.as_handle(), bad, None);
        assert_eq!(made.unwrap_err().kind(), ErrorKind::InvalidInput);
    }
}

/// A share or a drive that went away is no file removed, though std calls
/// each of these `NotFound`.
#[test]
fn only_a_missing_name_reads_as_missing() {
    for (code, missing) in [
        (2, true),
        (3, true),
        (15, false),
        (53, false),
        (67, false),
        (GOING, false),
    ] {
        let e = io::Error::from_raw_os_error(code);
        assert_eq!(is_missing(&e), missing, "{code}");
        let said = matches!(classify(e), ResolveError::NotFound);
        assert_eq!(said, missing, "{code}");
    }
    let through = io::Error::from_raw_os_error(THROUGH_A_LINK);
    assert!(matches!(classify(through), ResolveError::Symlink));
}

#[test]
fn a_component_is_checked_for_its_volume_its_kind_and_the_hidden_directory() {
    let found = Stat {
        kind: layout::Kind::Directory,
        volume: 1,
        attributes: 0,
        id: 8,
        size: 0,
        created: 0,
        written: 0,
        changed: 0,
        links: 1,
        removed: false,
    };
    let bounds = Bounds {
        dev: 1,
        mount: None,
        hidden: Some(FileId { dev: 1, ino: 7 }),
    };
    assert_eq!(bounds.entry(&found).unwrap().kind, Kind::Directory);
    let elsewhere = bounds.entry(&Stat { volume: 2, ..found });
    assert!(matches!(elsewhere, Err(ResolveError::OtherFileSystem)));
    let link = Stat {
        kind: layout::Kind::Link,
        ..found
    };
    assert!(matches!(bounds.entry(&link), Err(ResolveError::Symlink)));
    let other = Stat {
        kind: layout::Kind::Other,
        ..found
    };
    assert!(matches!(bounds.entry(&other), Err(ResolveError::Special)));
    let hidden = Stat { id: 7, ..found };
    assert!(matches!(
        bounds.entry(&hidden),
        Err(ResolveError::HiddenDirectory)
    ));
    // Turned into a junction in place, it keeps its identity.
    assert!(bounds.is_still_hidden(&hidden));
    let no_more = [
        found,
        Stat { id: 7, ..link },
        Stat {
            removed: true,
            ..hidden
        },
    ];
    assert!(no_more.iter().all(|now| !bounds.is_still_hidden(now)));
}
