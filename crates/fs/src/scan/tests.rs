// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! [`change`] on stats, and what a scan records, on every platform; the
//! scan on real directories is in `disk`, on Unix, and in the resolver's tests
//! on Windows.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "test code"
)]

use super::*;
use crate::resolver::{FileId, Time};

// The resolver tests' scratch directory, which the disk tests use, is Unix
// only.
#[cfg(unix)]
mod disk;

const POLICY: NamePolicy = NamePolicy::native();

fn ip(s: &str) -> IndexPath {
    POLICY.index_path(s).unwrap()
}

impl Scan {
    /// Takes in what is at `path`.
    fn find(&mut self, path: &IndexPath, entry: Entry) {
        if entry.kind == Kind::Directory {
            return self.enter(path, entry);
        }
        let (dir, name) = path
            .as_str()
            .rsplit_once('/')
            .unwrap_or(("", path.as_str()));
        let mut files = self.found.get(dir).cloned().unwrap_or_default().files;
        files.push((name.into(), entry));
        self.hold(parent_of(path).as_ref(), files);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Scan {
    /// A scan that found `found`, for the watcher's tests.
    pub(crate) fn of(found: Vec<Found>) -> Self {
        let mut scan = Self::new(NamePolicy::native(), None);
        for f in found {
            scan.find(&f.path, f.entry);
        }
        scan
    }

    /// A scan that the system refused `path` with `e`.
    pub(crate) fn refused_at(path: IndexPath, e: ResolveError) -> Self {
        let mut scan = Self::new(path.policy(), None);
        let dir = parent_of(&path);
        scan.skip(dir.as_ref(), Vec::new(), Some(path), Skip::of(e));
        scan
    }
}

#[test]
fn a_skip_hides_what_no_event_uncovers() {
    let io = || ResolveError::Io(std::io::ErrorKind::PermissionDenied.into());
    for (skip, hides) in [
        (Skip::NestedFolder, true),
        (Skip::OtherFileSystem, true),
        (Skip::Unreadable(io()), true),
        (Skip::Unreadable(ResolveError::NotADirectory), false),
        (Skip::Vanished, false),
        (Skip::Symlink, false),
    ] {
        assert_eq!(skip.hides(), hides, "{skip}");
    }
}

/// What `absent` says: a path found is not, a path beneath a skipped name
/// is not, a sibling whose name only starts like a skipped one is.
#[test]
fn absent_is_only_what_a_complete_listing_lacks() {
    let mut scan = Scan::new(NamePolicy::native(), None);
    let entry = file_entry();
    scan.find(&ip("a/f"), entry);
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
        born: None,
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

/// In whatever order a directory lists them: the look for one is a search.
#[test]
fn every_file_of_a_directory_is_found_however_it_was_listed() {
    let entry = file_entry();
    let mut scan = Scan::new(POLICY, None);
    scan.enter(
        &ip("d"),
        Entry {
            kind: Kind::Directory,
            ..entry
        },
    );
    let listed = ["c", "é", "a", "z", "a-b", "b"];
    scan.hold(
        Some(&ip("d")),
        listed.map(|name| (name.into(), entry)).into(),
    );
    for name in listed {
        let path = ip(&format!("d/{name}"));
        assert!(scan.entry(path.as_str()).is_some(), "{name}");
        assert!(!scan.absent(&path), "{name}");
    }
    assert!(scan.absent(&ip("d/ab")) && scan.absent(&ip("a")));
    let found: Vec<String> = scan.found().map(|f| f.path.as_str().to_owned()).collect();
    assert_eq!(found, ["d", "d/a", "d/a-b", "d/b", "d/c", "d/z", "d/é"]);
}
