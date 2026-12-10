// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The scan on real directories, built with the resolver tests' scratch
//! directory, on every way a root resolves (on Linux by `openat2` and by
//! the walk); and [`change`] on stats.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "test code"
)]

use std::cell::Cell;
use std::collections::BTreeMap;

use super::*;
use crate::resolver::tests::{Scratch, as_root, roots, unmarked_roots};
use crate::resolver::{Create, FileId, Time};

const POLICY: NamePolicy = NamePolicy::native();

fn ip(s: &str) -> IndexPath {
    POLICY.index_path(s).unwrap()
}

/// Ignores nothing.
fn nothing(_: &IndexPath, _: Kind) -> bool {
    false
}

/// What a scan found, by path.
fn found(scan: &Scan) -> BTreeMap<String, Entry> {
    scan.found()
        .iter()
        .map(|f| (f.path.as_str().to_owned(), f.entry))
        .collect()
}

/// What a scan skipped, as (path or raw name, reason).
fn skipped(scan: &Scan) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = scan
        .skipped()
        .iter()
        .map(|s| {
            let at = s.path.as_ref().map_or_else(
                || String::from_utf8_lossy(&s.raw).into_owned(),
                |p| p.as_str().to_owned(),
            );
            (at, s.why.to_string())
        })
        .collect();
    out.sort();
    out
}

#[test]
fn a_tree_is_found_with_what_a_stat_says() {
    let s = Scratch::new();
    s.dir("a/b/c");
    s.file("top", b"12345");
    s.file("a/one", b"1");
    s.file("a/b/c/deep", b"");
    s.chmod("a/one", 0o640);
    for root in roots(&s.root()) {
        let scan = scan(&root, &nothing).unwrap();
        let got = found(&scan);
        assert_eq!(
            got.keys().map(String::as_str).collect::<Vec<_>>(),
            ["a", "a/b", "a/b/c", "a/b/c/deep", "a/one", "top"]
        );
        assert!(scan.skipped().is_empty(), "{:?}", skipped(&scan));
        let top = got["top"];
        assert_eq!((top.kind, top.size, top.nlink), (Kind::File, 5, 1));
        assert_eq!(got["a/one"].mode, 0o640);
        assert_eq!(got["a/b"].kind, Kind::Directory);
        // The same as the resolver's own stat.
        let (dir, name) = root.parent(&ip("a/one"), Create::No).unwrap();
        assert_eq!(dir.stat(&name).unwrap(), Some(got["a/one"]));
        // Each directory before what it holds.
        let order: Vec<&str> = scan.found().iter().map(|f| f.path.as_str()).collect();
        let at = |p: &str| order.iter().position(|o| *o == p).unwrap();
        assert!(at("a") < at("a/one") && at("a/b") < at("a/b/c") && at("a/b/c") < at("a/b/c/deep"));
    }
}

#[test]
fn an_empty_folder_holds_nothing_and_its_hidden_directory_is_not_listed() {
    let s = Scratch::new();
    for root in roots(&s.root()) {
        let scan = scan(&root, &nothing).unwrap();
        assert_eq!(scan.found(), []);
        assert!(scan.skipped().is_empty());
        assert!(scan.absent(&ip("x")));
    }
}

/// TM-4: a link is never followed, whether it leads outside the root or to
/// a directory inside it, and what it leads to is never listed through it.
#[test]
fn tm_4_a_scan_never_follows_a_symbolic_link() {
    let s = Scratch::new();
    s.dir("inside");
    s.file("inside/x", b"");
    s.link("out", &s.outside());
    s.link("in", &s.at("inside"));
    s.link("dangling", &s.at("nowhere"));
    for root in roots(&s.root()) {
        let scan = scan(&root, &nothing).unwrap();
        assert_eq!(
            found(&scan).keys().map(String::as_str).collect::<Vec<_>>(),
            ["inside", "inside/x"]
        );
        let symlink = Skip::Symlink.to_string();
        assert_eq!(
            skipped(&scan),
            [
                ("dangling".to_owned(), symlink.clone()),
                ("in".to_owned(), symlink.clone()),
                ("out".to_owned(), symlink),
            ]
        );
        for p in ["out", "in", "dangling", "in/x", "out/anything"] {
            assert!(!scan.absent(&ip(p)), "{p}");
        }
    }
}

#[test]
fn special_files_and_nested_folders_are_skipped_never_absent() {
    let s = Scratch::new();
    let _held = s.special("pipe");
    s.dir("other/deep");
    s.nested_folder("other");
    s.file("other/deep/x", b"");
    for root in roots(&s.root()) {
        let scan = scan(&root, &nothing).unwrap();
        assert!(scan.found().is_empty(), "{:?}", found(&scan));
        assert_eq!(
            skipped(&scan),
            [
                ("other".to_owned(), Skip::NestedFolder.to_string()),
                ("pipe".to_owned(), Skip::Special.to_string()),
            ]
        );
        assert!(!scan.absent(&ip("pipe")));
        assert!(!scan.absent(&ip("other/deep/x")));
        assert!(scan.absent(&ip("others")));
    }
}

#[test]
fn ignored_paths_are_left_alone_and_never_absent() {
    let s = Scratch::new();
    s.dir("build/out");
    s.file("build/out/x", b"");
    s.file("keep", b"");
    s.file("skip.tmp", b"");
    let ignore = |p: &IndexPath, kind: Kind| {
        (p.as_str() == "build" && kind == Kind::Directory) || p.as_str() == "skip.tmp"
    };
    for root in roots(&s.root()) {
        let scan = scan(&root, &ignore).unwrap();
        assert_eq!(
            found(&scan).keys().map(String::as_str).collect::<Vec<_>>(),
            ["keep"]
        );
        assert_eq!(
            skipped(&scan),
            [
                ("build".to_owned(), "ignored".to_owned()),
                ("skip.tmp".to_owned(), "ignored".to_owned()),
            ]
        );
        assert!(!scan.absent(&ip("build/out/x")));
        assert!(!scan.absent(&ip("skip.tmp")));
        assert!(!scan.absent(&ip("keep")));
        assert!(scan.absent(&ip("gone")));
    }
}

/// Names the policy refuses are kept on the disk, skipped, and never read
/// as deleted: on Linux a name that is not UTF-8, or not in NFC, and
/// everywhere an alias of the hidden directory.
#[test]
fn unstorable_names_are_skipped() {
    let s = Scratch::new();
    s.dir("d");
    s.raw_file("d", b".LICKETYSYNC");
    #[allow(unused_mut, reason = "Linux adds to it")]
    let mut want = vec![(".LICKETYSYNC".to_owned(), NameError::Hidden)];
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        s.raw_file("d", b"\xff");
        s.raw_file("d", "e\u{301}".as_bytes());
        want.push((
            String::from_utf8_lossy(b"\xff").into_owned(),
            NameError::NotUtf8,
        ));
        want.push(("e\u{301}".to_owned(), NameError::NotNfc));
    }
    for root in roots(&s.root()) {
        let scan = scan(&root, &nothing).unwrap();
        assert_eq!(
            found(&scan).keys().map(String::as_str).collect::<Vec<_>>(),
            ["d"]
        );
        let mut got: Vec<(String, NameError)> = scan
            .skipped()
            .iter()
            .map(|k| match &k.why {
                Skip::Unstorable(e) => {
                    assert_eq!(k.dir, Some(ip("d")));
                    // Only a name refused for its form has the path of
                    // its NFC form.
                    let alias = (*e == NameError::NotNfc).then(|| ip("d/\u{e9}"));
                    assert_eq!(k.path, alias);
                    (String::from_utf8_lossy(&k.raw).into_owned(), *e)
                }
                other => panic!("{other}"),
            })
            .collect();
        got.sort_by(|a, b| a.0.cmp(&b.0));
        let mut want = want.clone();
        want.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(got, want);
    }
}

/// The scan holds no more than one listing open: a tree deeper than a
/// process may hold descriptors would otherwise fail.
#[test]
fn a_deep_tree_is_walked() {
    let s = Scratch::new();
    let deep: Vec<String> = (0..200).map(|i| format!("{}", i % 10)).collect();
    let deep = deep.join("/");
    s.dir(&deep);
    s.file(&format!("{deep}/leaf"), b"");
    for root in roots(&s.root()) {
        let scan = scan(&root, &nothing).unwrap();
        assert_eq!(scan.found().len(), 201);
        assert!(found(&scan).contains_key(&format!("{deep}/leaf")));
    }
}

/// Restores the mode of `locked` however a test ends, so that the scratch
/// directory can be removed.
struct Unlock<'a>(&'a Scratch);

impl Drop for Unlock<'_> {
    fn drop(&mut self) {
        self.0.chmod("locked", 0o755);
    }
}

#[test]
fn a_directory_that_cannot_be_listed_is_unreadable_never_absent() {
    let s = Scratch::new();
    s.dir("locked/inner");
    s.file("locked/inner/x", b"");
    s.chmod("locked", 0o000);
    let _unlock = Unlock(&s);
    if as_root() {
        // root lists it anyway.
        return;
    }
    for root in roots(&s.root()) {
        let scan = scan(&root, &nothing).unwrap();
        assert!(scan.found().is_empty(), "{:?}", found(&scan));
        let [skip] = scan.skipped() else {
            panic!("{:?}", skipped(&scan));
        };
        assert_eq!(skip.path, Some(ip("locked")));
        assert_eq!(skip.dir, None);
        assert_eq!(skip.raw, b"locked");
        assert!(
            matches!(skip.why, Skip::Unreadable(ResolveError::Io(_))),
            "{}",
            skip.why
        );
        assert!(!scan.absent(&ip("locked/inner/x")));
    }
}

/// What `absent` says: a path found is not, a path beneath a skipped name
/// is not, a sibling whose name only starts like a skipped one is.
#[test]
fn absent_is_only_what_a_complete_listing_lacks() {
    let mut scan = Scan::default();
    let entry = file_entry();
    scan.find(ip("a/f"), entry);
    scan.skip(
        Some(&ip("a")),
        b"l".to_vec(),
        Some(ip("a/l")),
        Skip::Symlink,
    );
    scan.skip(
        Some(&ip("a")),
        b"\xff".to_vec(),
        None,
        Skip::Unstorable(NameError::NotUtf8),
    );
    assert!(!scan.absent(&ip("a/f")));
    assert!(!scan.absent(&ip("a/l")));
    assert!(!scan.absent(&ip("a/l/x/y")));
    assert!(scan.absent(&ip("a/lx")));
    assert!(scan.absent(&ip("a/g")));
    assert!(scan.absent(&ip("b")));
    scan.unread(Some(&ip("b")), ResolveError::NotFound);
    assert!(!scan.absent(&ip("b")));
    assert!(!scan.absent(&ip("b/c")));
    assert!(scan.absent(&ip("bc")));
    assert_eq!(scan.skipped()[2].raw, b"");
    scan.unread(None, ResolveError::NotFound);
    assert!(!scan.absent(&ip("anything")));
}

#[test]
fn a_hidden_directory_removed_during_a_scan_stops_it() {
    let s = Scratch::new();
    s.dir("a");
    for root in roots(&s.root()) {
        s.rename(crate::HIDDEN_DIR, "moved");
        assert!(matches!(
            scan(&root, &nothing),
            Err(ResolveError::RootChanged)
        ));
        s.rename("moved", crate::HIDDEN_DIR);
    }
}

/// macOS's policy reads two Unicode forms of a name as one; a file system
/// that keeps both lists two files for it. Neither is read, so that neither
/// stands for the other, and neither is absent.
#[test]
fn two_names_that_read_as_one_are_both_a_collision() {
    let raws = vec![
        "\u{e9}".as_bytes().to_vec(),
        "e\u{301}".as_bytes().to_vec(),
        b"other".to_vec(),
        crate::HIDDEN_DIR.as_bytes().to_vec(),
    ];
    let read = names(NamePolicy::Macos, false, raws.clone());
    let marks: Vec<(String, bool)> = read
        .iter()
        .map(|(_, r)| {
            let (name, collides) = r.as_ref().map_err(|_| ()).map_or_else(
                |()| ("refused".to_owned(), false),
                |(n, c)| (n.as_str().to_owned(), *c),
            );
            (name, collides)
        })
        .collect();
    assert_eq!(
        marks,
        [
            ("\u{e9}".to_owned(), true),
            ("\u{e9}".to_owned(), true),
            ("other".to_owned(), false),
            ("refused".to_owned(), false),
        ]
    );
    // At the root the hidden directory is not listed at all; elsewhere its
    // name is refused.
    assert_eq!(names(NamePolicy::Macos, true, raws).len(), 3);
    assert!(matches!(read[3].1, Err(NameError::Hidden)));
    // Linux keeps the forms apart: the decomposed one is refused instead.
    let linux = names(
        NamePolicy::Linux,
        false,
        vec!["\u{e9}".as_bytes().to_vec(), "e\u{301}".as_bytes().to_vec()],
    );
    assert!(matches!(linux[0].1, Ok((_, false))));
    assert!(matches!(linux[1].1, Err(NameError::NotNfc)));
}

#[test]
fn every_skip_says_why() {
    let skips = [
        Skip::Ignored,
        Skip::Symlink,
        Skip::Special,
        Skip::OtherFileSystem,
        Skip::NestedFolder,
        Skip::HiddenDirectory,
        Skip::Unstorable(NameError::TooLong),
        Skip::Collision,
        Skip::OtherForm,
        Skip::Vanished,
        Skip::Unreadable(ResolveError::NotFound),
    ];
    let said: std::collections::HashSet<String> = skips.iter().map(ToString::to_string).collect();
    assert_eq!(said.len(), skips.len());
    assert!(said.iter().all(|s| !s.is_empty()));
    // A refusal of the resolver is the skip of the same name.
    let pairs = [
        (ResolveError::Symlink, Skip::Symlink),
        (ResolveError::Special, Skip::Special),
        (ResolveError::OtherFileSystem, Skip::OtherFileSystem),
        (ResolveError::NestedFolder, Skip::NestedFolder),
        (ResolveError::HiddenDirectory, Skip::HiddenDirectory),
        (
            ResolveError::Unstorable(NameError::TooLong),
            Skip::Unstorable(NameError::TooLong),
        ),
        (
            ResolveError::Changed,
            Skip::Unreadable(ResolveError::Changed),
        ),
    ];
    for (e, want) in pairs {
        assert_eq!(Skip::of(e).to_string(), want.to_string());
    }
}

#[test]
fn the_parent_of_a_path() {
    assert_eq!(parent_of(&ip("a")), None);
    assert_eq!(parent_of(&ip("a/b")), Some(ip("a")));
    assert_eq!(parent_of(&ip("a/b/c")), Some(ip("a/b")));
}

fn file_entry() -> Entry {
    Entry {
        kind: Kind::File,
        id: FileId { dev: 1, ino: 2 },
        size: 3,
        mtime: Time { secs: 4, nanos: 5 },
        ctime: Time { secs: 6, nanos: 7 },
        mode: 0o644,
        nlink: 1,
    }
}

/// Every field of a stat, changed one at a time, and what it means.
#[test]
fn what_each_difference_in_a_stat_means() {
    let file = file_entry();
    let dir = Entry {
        kind: Kind::Directory,
        mode: 0o755,
        ..file
    };
    let later = Time { secs: 9, nanos: 0 };
    let other = FileId { dev: 1, ino: 3 };
    let cases: [(Entry, Entry, Change, Change); 9] = [
        // (before, now) for a file, then the same change for a directory.
        (file, file, Change::Unchanged, Change::Unchanged),
        (
            file,
            Entry { id: other, ..file },
            Change::Changed,
            Change::Changed,
        ),
        (
            file,
            Entry {
                id: FileId { dev: 9, ..file.id },
                ..file
            },
            Change::Changed,
            Change::Changed,
        ),
        (
            file,
            Entry { size: 4, ..file },
            Change::Changed,
            Change::StatOnly,
        ),
        (
            file,
            Entry {
                mtime: later,
                ..file
            },
            Change::Changed,
            Change::StatOnly,
        ),
        (
            file,
            Entry {
                mtime: Time {
                    nanos: 6,
                    ..file.mtime
                },
                ..file
            },
            Change::Changed,
            Change::StatOnly,
        ),
        (
            file,
            Entry {
                mode: 0o600,
                ..file
            },
            Change::Changed,
            Change::Changed,
        ),
        (
            file,
            Entry {
                ctime: later,
                ..file
            },
            Change::StatOnly,
            Change::StatOnly,
        ),
        (
            file,
            Entry { nlink: 2, ..file },
            Change::StatOnly,
            Change::StatOnly,
        ),
    ];
    for (before, now, as_file, as_dir) in cases {
        assert_eq!(change(&before, &now), as_file, "{before:?} {now:?}");
        let before = Entry {
            kind: dir.kind,
            mode: before.mode,
            ..before
        };
        let now = Entry {
            kind: dir.kind,
            mode: now.mode,
            ..now
        };
        assert_eq!(change(&before, &now), as_dir, "{before:?} {now:?}");
    }
    // A file that became a directory, and the other way.
    assert_eq!(
        change(
            &file,
            &Entry {
                kind: Kind::Directory,
                ..file
            }
        ),
        Change::Changed
    );
    assert_eq!(
        change(
            &Entry {
                kind: Kind::Directory,
                ..file
            },
            &file
        ),
        Change::Changed
    );
}

/// The same on a real disk: an edit, a replacement by rename (as editors
/// save), a new mode, and a new change time alone.
#[test]
fn changes_on_a_disk_are_seen_by_their_stats() {
    let s = Scratch::new();
    s.file("f", b"one");
    s.set_mtime("f", 1_000_000);
    let roots = roots(&s.root());
    let root = &roots[0];
    let stat = || found(&scan(root, &nothing).unwrap())["f"];
    let first = stat();
    assert_eq!(change(&first, &stat()), Change::Unchanged);

    // Mode set to what it was: only the change time moves.
    s.chmod("f", first.mode);
    let touched = stat();
    assert_eq!(
        change(&first, &touched),
        if touched.ctime == first.ctime {
            Change::Unchanged
        } else {
            Change::StatOnly
        }
    );

    s.chmod("f", 0o600);
    let moded = stat();
    assert_eq!(change(&touched, &moded), Change::Changed);

    // Same size, another modification time.
    s.file("f", b"two");
    s.chmod("f", 0o600);
    let edited = stat();
    assert_eq!(edited.size, moded.size);
    assert_eq!(change(&moded, &edited), Change::Changed);

    // Replaced by a rename, with the same size and modification time.
    s.file("g", b"333");
    s.chmod("g", 0o600);
    s.set_mtime("f", 2_000_000);
    s.set_mtime("g", 2_000_000);
    let before = stat();
    s.remove("f");
    s.rename("g", "f");
    let replaced = stat();
    assert_eq!((replaced.size, replaced.mtime), (before.size, before.mtime));
    assert_ne!(replaced.id, before.id);
    assert_eq!(change(&before, &replaced), Change::Changed);
}

/// A Macos-policy root on a file system that keeps Unicode forms apart (as
/// Linux's do, and exFAT, SMB and NFS on macOS): a lone decomposed name
/// cannot be reached by its NFC name, so it is skipped, never absent, and
/// neither is what a directory of such a name holds.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_name_in_another_unicode_form_is_skipped_never_absent() {
    let s = Scratch::new();
    s.raw_file("", "e\u{301}".as_bytes());
    s.dir("a\u{301}");
    s.file("a\u{301}/x", b"");
    s.file("plain", b"");
    let root = Root::open(&s.root(), NamePolicy::Macos).unwrap();
    let scan = scan(&root, &nothing).unwrap();
    let ip = |p: &str| NamePolicy::Macos.index_path(p).unwrap();
    assert_eq!(
        found(&scan).keys().map(String::as_str).collect::<Vec<_>>(),
        ["plain"]
    );
    let mut raws: Vec<Vec<u8>> = scan
        .skipped()
        .iter()
        .map(|k| {
            assert!(matches!(k.why, Skip::OtherForm), "{}", k.why);
            k.raw.clone()
        })
        .collect();
    raws.sort();
    assert_eq!(
        raws,
        [
            "a\u{301}".as_bytes().to_vec(),
            "e\u{301}".as_bytes().to_vec()
        ]
    );
    for p in ["\u{e9}", "\u{e1}", "\u{e1}/x"] {
        assert!(!scan.absent(&ip(p)), "{p}");
    }
}

/// Two forms of one name, both on the disk: a Macos-policy root reads both
/// as one name, so neither is read, and neither is absent.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn two_forms_of_one_name_on_the_disk_are_a_collision() {
    let s = Scratch::new();
    s.raw_file("", "e\u{301}".as_bytes());
    s.raw_file("", "\u{e9}".as_bytes());
    let root = Root::open(&s.root(), NamePolicy::Macos).unwrap();
    let scan = scan(&root, &nothing).unwrap();
    assert_eq!(scan.found(), []);
    assert_eq!(scan.skipped().len(), 2);
    for k in scan.skipped() {
        assert!(matches!(k.why, Skip::Collision), "{}", k.why);
        assert_eq!(
            k.path,
            Some(NamePolicy::Macos.index_path("\u{e9}").unwrap())
        );
    }
    assert!(!scan.absent(&NamePolicy::Macos.index_path("\u{e9}").unwrap()));
}

/// A file listed and then removed before it is examined, as a rename or an
/// editor's save does, is not read as deleted. The ignore rules are asked
/// after each name is examined, so the first one asked removes the other.
#[test]
fn a_file_gone_while_its_directory_is_scanned_is_vanished_never_absent() {
    let s = Scratch::new();
    s.dir("d");
    s.file("d/x", b"");
    s.file("d/y", b"");
    for root in roots(&s.root()) {
        let removed: Cell<Option<&str>> = Cell::new(None);
        let race = |p: &IndexPath, _: Kind| {
            if removed.get().is_none() {
                let other = match p.as_str() {
                    "d/x" => Some("d/y"),
                    "d/y" => Some("d/x"),
                    _ => None,
                };
                if let Some(other) = other {
                    s.remove(other);
                    removed.set(Some(other));
                }
            }
            false
        };
        let scan = scan(&root, &race).unwrap();
        let gone = removed.get().unwrap();
        let [k] = scan.skipped() else {
            panic!("{:?}", skipped(&scan));
        };
        assert!(matches!(k.why, Skip::Vanished), "{}", k.why);
        assert_eq!(k.path, Some(ip(gone)));
        assert_eq!(k.dir, Some(ip("d")));
        assert_eq!(k.raw, gone.as_bytes()[2..]);
        assert!(!scan.absent(&ip(gone)));
        s.file(gone, b"");
    }
}

/// A directory listed and then renamed before it is listed in turn: neither
/// it nor what it held is read as deleted.
#[test]
fn a_directory_gone_before_it_is_listed_is_vanished_never_absent() {
    let s = Scratch::new();
    s.dir("d/inner");
    s.file("d/inner/x", b"");
    for root in roots(&s.root()) {
        let race = |p: &IndexPath, _: Kind| {
            if p.as_str() == "d" {
                s.rename("d", "moved");
            }
            false
        };
        let scan = scan(&root, &race).unwrap();
        assert_eq!(scan.found(), []);
        let [k] = scan.skipped() else {
            panic!("{:?}", skipped(&scan));
        };
        assert!(matches!(k.why, Skip::Vanished), "{}", k.why);
        assert_eq!((k.dir.clone(), k.raw.as_slice()), (None, &b"d"[..]));
        assert!(!scan.absent(&ip("d")));
        assert!(!scan.absent(&ip("d/inner/x")));
        s.rename("moved", "d");
    }
}

/// A directory replaced by another between its listing and its own: the
/// found entry is the directory listed, not the one the name first led to.
#[test]
fn a_directory_replaced_before_it_is_listed_is_found_as_it_is() {
    let s = Scratch::new();
    s.dir("d");
    s.dir("other");
    s.file("other/x", b"");
    let roots = roots(&s.root());
    let first = found(&scan(&roots[0], &nothing).unwrap());
    let race = |p: &IndexPath, _: Kind| {
        if p.as_str() == "d" {
            s.rename("d", "old");
            s.rename("other", "d");
        }
        false
    };
    let scan = scan(&roots[0], &race).unwrap();
    let now = found(&scan);
    assert_eq!(now["d"].id, first["other"].id);
    assert!(now.contains_key("d/x"));
}

/// The hidden directory removed after the scan began stops it.
#[test]
fn a_hidden_directory_removed_during_the_walk_stops_it() {
    let s = Scratch::new();
    s.dir("a");
    for root in roots(&s.root()) {
        let race = |p: &IndexPath, _: Kind| {
            if p.as_str() == "a" {
                s.rename(crate::HIDDEN_DIR, "moved");
            }
            false
        };
        assert!(matches!(scan(&root, &race), Err(ResolveError::RootChanged)));
        s.rename("moved", crate::HIDDEN_DIR);
    }
}

/// Mount points beneath a root are skipped, never entered and never absent:
/// on Linux `/dev` holds `/dev/pts`, `/dev/shm` and kin, file systems of
/// their own.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_mount_point_in_a_scan_is_another_file_system_never_absent() {
    // The ones that are mounts here, by the resolver's own look (a container
    // may have a flat /dev).
    let roots = unmarked_roots(std::path::Path::new("/dev"));
    let mounts: Vec<&str> = ["pts", "shm", "mqueue", "hugepages"]
        .into_iter()
        .filter(|m| {
            let (dir, name) = roots[0].parent(&ip(m), Create::No).unwrap();
            matches!(dir.stat(&name), Err(ResolveError::OtherFileSystem))
        })
        .collect();
    if mounts.is_empty() {
        eprintln!("skipped: no mount point beneath /dev here");
        return;
    }
    for root in roots {
        let scan = scan(&root, &nothing).unwrap();
        let other: Vec<&str> = scan
            .skipped()
            .iter()
            .filter(|k| matches!(k.why, Skip::OtherFileSystem))
            .filter_map(|k| k.path.as_ref().map(IndexPath::as_str))
            .collect();
        assert!(
            mounts.iter().all(|m| other.contains(m)),
            "{other:?} {mounts:?}"
        );
        for m in &other {
            assert!(!scan.absent(&ip(m)));
            assert!(!scan.absent(&ip(&format!("{m}/x"))));
        }
    }
}

/// On Linux a decomposed name is refused, since its NFC form names another
/// file; but the index may hold this very file at the NFC form, renamed
/// since to the decomposed one, so the NFC path, and what a directory of
/// that name holds, is never absent.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_decomposed_name_on_linux_keeps_its_nfc_path_from_reading_as_absent() {
    let s = Scratch::new();
    s.raw_file("", "e\u{301}.txt".as_bytes());
    s.dir("a\u{301}");
    s.file("a\u{301}/x", b"");
    s.dir("d");
    s.raw_file("d", "o\u{308}".as_bytes());
    for root in roots(&s.root()) {
        let scan = scan(&root, &nothing).unwrap();
        assert_eq!(
            found(&scan).keys().map(String::as_str).collect::<Vec<_>>(),
            ["d"]
        );
        for k in scan.skipped() {
            assert!(
                matches!(k.why, Skip::Unstorable(NameError::NotNfc)),
                "{}",
                k.why
            );
        }
        let mut paths: Vec<&str> = scan
            .skipped()
            .iter()
            .map(|k| k.path.as_ref().unwrap().as_str())
            .collect();
        paths.sort_unstable();
        assert_eq!(paths, ["d/\u{f6}", "\u{e1}", "\u{e9}.txt"]);
        for p in ["\u{e9}.txt", "\u{e1}", "\u{e1}/x", "d/\u{f6}"] {
            assert!(!scan.absent(&ip(p)), "{p}");
        }
        assert!(scan.absent(&ip("e.txt")));
    }
}

/// A name refused for something other than its form has no alias, and a
/// decomposed name whose NFC form is refused too has none either.
#[test]
fn only_a_name_refused_for_its_form_has_an_nfc_alias() {
    let p = NamePolicy::Linux;
    assert_eq!(
        nfc_alias(p, None, "e\u{301}".as_bytes()),
        Some(p.index_path("\u{e9}").unwrap())
    );
    let d = p.index_path("d").unwrap();
    assert_eq!(
        nfc_alias(p, Some(&d), "e\u{301}".as_bytes()),
        Some(p.index_path("d/\u{e9}").unwrap())
    );
    assert_eq!(nfc_alias(p, None, b"\xff"), None);
    // A name already in NFC that is refused stays refused.
    assert_eq!(nfc_alias(p, None, ".LICKETYSYNC".as_bytes()), None);
}

/// The hidden directory removed after the last directory was opened, while
/// its names were examined, still stops the scan.
#[test]
fn a_hidden_directory_removed_during_the_last_listing_stops_the_scan() {
    let s = Scratch::new();
    s.file("f", b"");
    for root in roots(&s.root()) {
        let race = |p: &IndexPath, _: Kind| {
            if p.as_str() == "f" {
                s.rename(crate::HIDDEN_DIR, "moved");
            }
            false
        };
        assert!(matches!(scan(&root, &race), Err(ResolveError::RootChanged)));
        s.rename("moved", crate::HIDDEN_DIR);
    }
}

/// TM-4: a directory swapped for a symbolic link between its listing and
/// its own is refused, never listed through, and not absent.
#[test]
fn tm_4_a_directory_swapped_for_a_link_mid_scan_is_never_followed() {
    let s = Scratch::new();
    s.dir("d");
    s.file("d/x", b"");
    s.file(&format!("../outside/{}", "secret"), b"");
    for root in roots(&s.root()) {
        let race = |p: &IndexPath, _: Kind| {
            if p.as_str() == "d" {
                s.rename("d", "old");
                s.link("d", &s.outside());
            }
            false
        };
        let scan = scan(&root, &race).unwrap();
        assert_eq!(scan.found(), []);
        let [k] = scan.skipped() else {
            panic!("{:?}", skipped(&scan));
        };
        assert!(matches!(k.why, Skip::Symlink), "{}", k.why);
        assert_eq!(k.path, Some(ip("d")));
        assert!(!scan.absent(&ip("d/x")));
        assert!(!scan.absent(&ip("d/secret")));
        s.remove("d");
        s.rename("old", "d");
    }
}
