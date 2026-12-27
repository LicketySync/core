// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The scan on real directories, built with the resolver tests' scratch
//! directory, on every way a root resolves (on Linux by `openat2` and by
//! the walk).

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
use crate::resolver::Create;
use crate::resolver::fault::steps;
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::resolver::scratch;
use crate::resolver::scratch::Scratch;
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::resolver::tests::unmarked_roots;
use crate::resolver::tests::{as_root, roots};

/// Ignores nothing.
fn nothing(_: &IndexPath, _: Kind) -> bool {
    false
}

/// What a scan found, by path.
fn found(scan: &Scan) -> BTreeMap<String, Entry> {
    scan.found()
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
        let order: Vec<String> = scan.found().map(|f| f.path.as_str().to_owned()).collect();
        let at = |p: &str| order.iter().position(|o| *o == p).unwrap();
        assert!(at("a") < at("a/one") && at("a/b") < at("a/b/c") && at("a/b/c") < at("a/b/c/deep"));
    }
}

/// One directory's names, or one subtree: what is in it is found and what
/// is not there is absent; of the rest, and of what a listing did not enter,
/// the scan says nothing.
#[test]
fn an_area_is_scanned_alone() {
    let s = Scratch::new();
    s.dir("a/b/c");
    s.file("a/f", b"1");
    s.file("a/b/g", b"2");
    s.file("ab", b"3");
    for root in roots(&s.root()) {
        let scan = |area: Area| scan_area(&root, &area, &nothing).unwrap();
        let all = found(&scan(Area::WHOLE));
        let paths = |scan: &Scan| {
            for (path, entry) in found(scan) {
                assert_eq!(all[&path], entry);
            }
            found(scan).into_keys().collect::<Vec<_>>()
        };

        let list = scan(Area::listing(Some(ip("a"))));
        assert_eq!(paths(&list), ["a/b", "a/f"]);
        assert!(list.absent(&ip("a/x")));
        assert!(list.absent(&ip("a/x/y")));
        for unknown in ["a", "a/f", "a/b", "a/b/x", "ab", "ac", "x"] {
            assert!(!list.absent(&ip(unknown)), "{unknown}");
        }

        let tree = scan(Area::tree(Some(ip("a"))));
        assert_eq!(paths(&tree), ["a/b", "a/b/c", "a/b/g", "a/f"]);
        assert!(tree.absent(&ip("a/b/x")));
        assert!(!tree.absent(&ip("x")));

        let top = scan(Area::listing(None));
        assert_eq!(paths(&top), ["a", "ab"]);
        assert!(top.absent(&ip("x/y")));
        assert!(!top.absent(&ip("a/x")));
    }
}

/// TM-4: an area whose directory is gone, a link, a file, another folder or
/// ignored is skipped, and nothing in it is absent.
#[test]
fn tm_4_an_area_that_cannot_be_entered_is_skipped_never_absent() {
    let s = Scratch::new();
    s.dir("i/in");
    s.file("f", b"1");
    s.link("l", &s.outside());
    s.nested_folder("n");
    let ignore = |p: &IndexPath, _: Kind| p.as_str() == "i";
    for root in roots(&s.root()) {
        for (dir, why) in [
            ("gone", Skip::Vanished),
            ("l", Skip::Symlink),
            ("n", Skip::NestedFolder),
            ("i", Skip::Ignored),
            ("i/in", Skip::Ignored),
            ("f", Skip::Unreadable(ResolveError::NotADirectory)),
        ] {
            let scan = scan_area(&root, &Area::tree(Some(ip(dir))), &ignore).unwrap();
            assert_eq!(skipped(&scan), [(dir.to_owned(), why.to_string())]);
            assert_eq!(scan.found().count(), 0);
            assert!(!scan.absent(&ip(dir)));
            assert!(!scan.absent(&ip(&format!("{dir}/x"))));
        }
    }
    let [root, _] = roots(&s.root());
    s.rename(HIDDEN_DIR, "moved");
    for area in [Area::listing(None), Area::tree(Some(ip("i")))] {
        let refused = scan_area(&root, &area, &nothing);
        assert!(matches!(refused, Err(ResolveError::RootChanged)));
    }
}

#[test]
fn an_empty_folder_holds_nothing_and_its_hidden_directory_is_not_listed() {
    let s = Scratch::new();
    for root in roots(&s.root()) {
        let scan = scan(&root, &nothing).unwrap();
        assert_eq!(scan.found().count(), 0);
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
        assert!(found(&scan).is_empty(), "{:?}", found(&scan));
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
        assert_eq!(scan.found().count(), 201);
        assert!(found(&scan).contains_key(&format!("{deep}/leaf")));
    }
}

/// TM-22: a deep path costs a scan about one step for each directory, not one
/// for each level of each, and each name is kept once.
#[test]
fn tm_22_a_deep_tree_costs_a_scan_no_more_than_a_wide_one() {
    let levels = 400;
    let s = Scratch::new();
    s.dir(&vec!["d"; levels].join("/"));
    let root = &roots(&s.root())[0];
    let before = steps();
    let scan = scan(root, &nothing).unwrap();
    assert_eq!(steps() - before, levels);
    assert_eq!(scan.found().count(), levels);
    assert_eq!(scan.found.names(), levels);
}

/// TM-4: what became another folder's root, or was moved away, while the scan was
/// beneath it is found once more by names and stats alone: nothing opens it, and
/// the next scan does not find it.
#[test]
#[cfg(unix)]
fn tm_4_what_is_beneath_a_directory_that_left_the_folder_cannot_be_opened() {
    for nested in [true, false] {
        let s = Scratch::new();
        s.dir("a/b/c");
        s.file("a/b/c/f", b"x");
        for root in roots(&s.root()) {
            let change = |path: &IndexPath, _: Kind| {
                if path.as_str() == "a/b/c" && s.is_dir("a") {
                    if nested {
                        s.nested_folder("a");
                    } else {
                        Scratch::rename_paths(&s.at("a"), &s.outside().join("a"));
                    }
                }
                false
            };
            let during = scan(&root, &change).unwrap();
            assert!(!during.absent(&ip("a/b/c/f")));
            assert!(root.parent(&ip("a/b/c/f"), Create::No).is_err());
            let after = scan(&root, &nothing).unwrap();
            assert!(after.found().all(|f| !f.path.as_str().starts_with("a/b")));
            if nested {
                Scratch::clear(&s.at("a").join(HIDDEN_DIR));
            } else {
                Scratch::rename_paths(&s.outside().join("a"), &s.at("a"));
            }
        }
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
        assert!(found(&scan).is_empty(), "{:?}", found(&scan));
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
    let root = scratch::open(&s.root(), NamePolicy::Macos).unwrap();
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
    let root = scratch::open(&s.root(), NamePolicy::Macos).unwrap();
    let scan = scan(&root, &nothing).unwrap();
    assert_eq!(scan.found().count(), 0);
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
        assert_eq!(scan.found().count(), 0);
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
        assert_eq!(scan.found().count(), 0);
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

/// The rename of a file to a name that no record can hold is told from its
/// deletion by the file met there.
#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn a_file_skipped_for_its_name_is_still_known_as_itself() {
    let (composed, decomposed) = ("\u{e9}".as_bytes(), "e\u{301}".as_bytes());
    let other = "u\u{308}".as_bytes();
    let s = Scratch::new();
    for raw in [b"\xff", composed, decomposed, other] {
        s.raw_file("", raw);
    }
    s.link("l", std::path::Path::new("/nowhere"));
    let root = scratch::open(&s.root(), NamePolicy::Macos).unwrap();
    let scan = scan(&root, &|_: &IndexPath, _| false).unwrap();
    assert_eq!(scan.found().count(), 0);
    let mut whys = Vec::new();
    for skipped in scan.skipped() {
        let ino = Scratch::inode(&s.raw_at("", &skipped.raw));
        match (&skipped.why, &skipped.entry) {
            (Skip::Symlink, None) => {}
            (why, Some(Ok(entry))) => {
                assert_eq!(entry.id.ino, u128::from(ino), "{why}");
                whys.push(why.to_string());
            }
            other => panic!("{other:?}"),
        }
    }
    whys.sort();
    whys.dedup();
    assert_eq!(whys.len(), 3, "{whys:?}");
}
