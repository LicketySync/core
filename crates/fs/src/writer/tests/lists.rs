// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Access control lists: a new file has the one of the file it replaces, or
//! the one its directory passes on, never one that it inherited out of sight. The bits of a file's group are
//! its list's mask: without the list they would give the group what only
//! another user had.

use super::*;
use crate::resolver::tests::{ACCESS, DEFAULT};

const SHARED: Attributes = Attributes {
    mode: Some(0o660),
    ..ATTRIBUTES
};

/// Places a new file at `path`, over what is there, and returns its mode.
fn place(scratch: &Scratch, path: &str, attributes: Attributes) -> Result<u32, WriteError> {
    let root = root(scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let old = entry(&root, path);
    let mut new = staged(&mut writer, b"new").unwrap();
    let off = Versioning::Off;
    writer.put(&ip(path), &mut new, attributes, old.as_ref(), off, NOW)?;
    Ok(scratch.mode(path))
}

/// A folder with the file `old`, which one more user may write and its group
/// may not; `None` where the file system keeps no lists.
fn listed() -> Option<Scratch> {
    let scratch = Scratch::new();
    scratch.file("old", b"old");
    let kept = scratch.give_list("old", ACCESS);
    kept.then(|| {
        assert_eq!(scratch.mode("old"), 0o660);
        scratch
    })
}

fn refuse(refused: fault::Op) -> impl FnMut(fault::Op) -> Result<(), Errno> {
    move |op| {
        if op == refused {
            Err(Errno::PERM)
        } else {
            Ok(())
        }
    }
}

/// Any answer but "none" and "not supported" counts as a list.
#[test]
fn a_group_gets_nothing_from_a_list_that_cannot_be_read() {
    for (answer, mode) in [
        (Errno::NODATA, 0o664),
        (Errno::OPNOTSUPP, 0o664),
        (Errno::IO, 0o604),
        (Errno::ACCESS, 0o604),
    ] {
        for given in [None, Some(0o664)] {
            let scratch = Scratch::new();
            scratch.file("old", b"old");
            scratch.chmod("old", 0o664);
            let attributes = Attributes {
                mode: given,
                ..ATTRIBUTES
            };
            fault::answer_list(Some(answer));
            let got = place(&scratch, "old", attributes);
            fault::answer_list(None);
            assert_eq!(got.unwrap(), mode, "{answer:?}");
        }
    }
}

/// A file that this user cannot open cannot be asked.
#[test]
fn a_group_gets_nothing_from_a_file_that_cannot_be_opened() {
    if as_root() {
        return;
    }
    let scratch = Scratch::new();
    scratch.file("old", b"old");
    scratch.chmod("old", 0o260);
    assert_eq!(place(&scratch, "old", NO_MODE).unwrap(), 0o200);
}

/// A shared folder stays shared, however often its files are replaced.
#[test]
fn a_new_file_gets_the_list_of_the_one_it_replaces() {
    let Some(scratch) = listed() else { return };
    let list = scratch.list("old", ACCESS);
    assert!(list.is_some());
    for attributes in [NO_MODE, SHARED, NO_MODE] {
        assert_eq!(place(&scratch, "old", attributes).unwrap(), 0o660);
        assert_eq!(scratch.list("old", ACCESS), list);
    }
}

#[test]
fn a_group_gets_nothing_from_a_list_that_cannot_be_given() {
    let Some(scratch) = listed() else { return };
    let got = fault::with(refuse(fault::Op::List), || place(&scratch, "old", SHARED));
    assert_eq!(got.unwrap(), 0o600);
    assert_eq!(scratch.list("old", ACCESS), None);
}

/// The list speaks of the old file's group, not of the one the new file has.
/// Its mask, here to read, is not what the group had, which was nothing: as
/// everyone else now, its members get nothing either.
#[test]
fn a_list_is_not_given_without_its_group() {
    let Some(scratch) = listed() else { return };
    let Some(board) = scratch.other_group() else {
        return;
    };
    scratch.chgrp("old", board);
    scratch.chmod("old", 0o644);
    let got = fault::with(refuse(fault::Op::Group), || place(&scratch, "old", NO_MODE));
    assert_eq!(got.unwrap(), 0o600);
    assert_eq!(scratch.list("old", ACCESS), None);
}

/// The mode and lists of what is at `path`.
fn rights(scratch: &Scratch, path: &str) -> (u32, Option<Vec<u8>>, Option<Vec<u8>>) {
    let list = |which| scratch.list(path, which);
    (scratch.mode(path), list(ACCESS), list(DEFAULT))
}

/// What is new has what the system gives what is made in the same directory:
/// the root passes one list on, `strict` another, that keeps everyone else
/// out, and `plain` none. So it is when `tmp` gets a list in the instant before
/// something is made in it.
#[test]
fn what_is_new_gets_what_its_own_directory_passes_on() {
    for late in [false, true] {
        let scratch = Scratch::new();
        scratch.file("old", b"old");
        scratch.chmod("old", 0o640);
        scratch.dir("plain");
        scratch.dir("strict");
        let mut open = Scratch::a_list();
        if !scratch.give_list("strict", DEFAULT) {
            return;
        }
        // The owner may enter the directories made.
        open[6] = 7;
        Scratch::set_list(&scratch.at("strict"), DEFAULT, &open).unwrap();
        // The group may read, and everyone else.
        (open[22], open[38]) = (4, 4);
        Scratch::set_list(&scratch.root(), DEFAULT, &open).unwrap();
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let tmp = scratch.at(".licketysync/tmp");
        let hook = move |op| {
            if late && matches!(op, fault::Op::Create | fault::Op::MakeDir) {
                Scratch::set_list(&tmp, DEFAULT, &open).unwrap();
            }
            Ok(())
        };
        let put = |writer: &mut Writer, path, expect| {
            let mut new = staged(writer, b"new").unwrap();
            let off = Versioning::Off;
            writer
                .put(&ip(path), &mut new, NO_MODE, expect, off, NOW)
                .unwrap();
        };
        let old = entry(&root, "old");
        fault::with(hook, || {
            put(&mut writer, "old", old.as_ref());
            for path in ["new", "strict/new", "plain/new"] {
                put(&mut writer, path, None);
            }
            for path in ["made", "strict/made", "plain/made"] {
                writer.make_dir(&ip(path), None).unwrap();
            }
            writer.make_dir(&ip("strict/given"), Some(0o750)).unwrap();
        });
        assert_eq!(rights(&scratch, "old"), (0o640, None, None));
        for at in ["", "strict/", "plain/"] {
            let [file, dir, new, made] = ["f", "d", "new", "made"].map(|n| format!("{at}{n}"));
            scratch.file(&file, b"");
            scratch.dir(&dir);
            if late && at == "plain/" {
                // The system's default is not known then.
                scratch.chmod(&file, 0o600);
                scratch.chmod(&dir, 0o700);
            }
            assert_eq!(rights(&scratch, &new), rights(&scratch, &file), "{new}");
            assert_eq!(rights(&scratch, &made), rights(&scratch, &dir), "{made}");
        }
        // Nobody else, whatever the umask.
        assert_eq!(scratch.mode("strict/new"), 0o660);
        assert_eq!(scratch.mode("strict/given"), 0o750);
        assert!(scratch.list("strict/given", ACCESS).is_some());
    }
}

/// Where a directory's list cannot be read or given, what is new is its
/// owner's alone.
#[test]
fn what_cannot_get_the_list_passed_on_is_its_owners_alone() {
    for unread in [false, true] {
        let scratch = Scratch::new();
        scratch.dir("d");
        if !scratch.give_list("d", DEFAULT) {
            return;
        }
        let (mut writer, _) = Writer::open(root(&scratch), NOW).unwrap();
        let mut new = staged(&mut writer, b"new").unwrap();
        let mut other = staged(&mut writer, b"new").unwrap();
        let off = Versioning::Off;
        fault::answer_list(unread.then_some(Errno::IO));
        let hook = move |op| match op {
            fault::Op::List if !unread => Err(Errno::PERM),
            _ => Ok(()),
        };
        fault::with(hook, || {
            for (path, new, with) in [("d/f", &mut new, NO_MODE), ("d/g", &mut other, SHARED)] {
                writer.put(&ip(path), new, with, None, off, NOW).unwrap();
            }
            writer.make_dir(&ip("d/made"), None).unwrap();
        });
        fault::answer_list(None);
        for (path, mode) in [("d/f", 0o600), ("d/g", 0o600), ("d/made", 0o700)] {
            assert_eq!(rights(&scratch, path), (mode, None, None), "{path}");
        }
    }
}

#[test]
fn what_keeps_an_inherited_list_is_not_placed() {
    let scratch = Scratch::new();
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(root, NOW).unwrap();
    let (tmp, list) = (scratch.at(".licketysync/tmp"), Scratch::a_list());
    if !scratch.give_list(".licketysync/tmp", DEFAULT) {
        return;
    }
    let hook = move |op| match op {
        fault::Op::Create | fault::Op::MakeDir => Scratch::set_list(&tmp, DEFAULT, &list),
        fault::Op::List => Err(Errno::PERM),
        _ => Ok(()),
    };
    let (file, dir) = fault::with(hook, || {
        let mut new = staged(&mut writer, b"new").unwrap();
        let off = Versioning::Off;
        let file = writer.put(&ip("f"), &mut new, SHARED, None, off, NOW);
        (file.map(drop), writer.make_dir(&ip("d"), None).map(drop))
    });
    for (got, path) in [(file, "f"), (dir, "d")] {
        assert!(matches!(got, Err(WriteError::Denied)), "{path}: {got:?}");
        assert!(!Scratch::present(&scratch.at(path)));
    }
}

/// A staged file that comes back has the list of the file it was not to
/// replace after all.
#[test]
fn a_file_placed_elsewhere_loses_the_list_it_was_given() {
    let Some(scratch) = listed() else { return };
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let old = entry(&root, "old");
    let mut new = staged(&mut writer, b"new").unwrap();
    let off = Versioning::Off;
    let mut put = |path, expect| writer.put(&ip(path), &mut new, NO_MODE, expect, off, NOW);
    // The note's file is refused, before anything moves.
    let got = fault::with(refuse(fault::Op::Create), || put("old", old.as_ref()));
    assert!(got.is_err());
    assert!(scratch.list(".licketysync/tmp/t0", ACCESS).is_some());
    put("new", None).unwrap();
    assert_eq!(scratch.list("new", ACCESS), None);
}

/// A list or a group given to the old file while the new one is flushed, with
/// its mode and size as they were, is seen.
#[test]
fn a_file_shared_anew_during_the_flush_is_not_replaced() {
    for group in [false, true] {
        let Some(scratch) = listed() else { return };
        let Some(board) = scratch.other_group() else {
            return;
        };
        let (at, mut list) = (scratch.at("old"), Scratch::a_list());
        // The other user may only read now; the mask, and so the mode, stay.
        list[14] = 4;
        let hook = move |op| {
            if op == fault::Op::SyncFile {
                if group {
                    Scratch::chgrp_path(&at, board);
                } else {
                    Scratch::set_list(&at, ACCESS, &list).unwrap();
                }
            }
            Ok(())
        };
        let got = fault::with(hook, || place(&scratch, "old", NO_MODE));
        assert!(matches!(got, Err(WriteError::Changed(_))), "{got:?}");
        assert_eq!(scratch.read("old").as_deref(), Some(&b"old"[..]));
        assert_eq!(scratch.group("old") == board, group);
    }
}
