// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Access control lists: a new file has the one of the file it replaces, or
//! the one its directory passes on, never one that it inherited out of sight. The bits of a file's group are
//! its list's mask: without the list they would give the group what only
//! another user had.

use super::*;
use crate::resolver::scratch::{ACCESS, DEFAULT};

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

/// Fails the `nth` list given or taken off, from 0, with `error`.
fn fail_list(nth: usize, error: Errno) -> impl FnMut(fault::Op) -> Result<(), Errno> {
    let mut seen = 0;
    move |op| {
        seen += usize::from(op == fault::Op::List);
        if op == fault::Op::List && seen == nth + 1 {
            Err(error)
        } else {
            Ok(())
        }
    }
}

/// Whether `got` is the refusal that a caller sees for `error`.
fn is<T>(got: &Result<T, WriteError>, error: Errno) -> bool {
    match got {
        Err(WriteError::NoSpace) => error != Errno::IO,
        Err(WriteError::Io(e)) => e.raw_os_error() == Some(error.raw_os_error()),
        _ => false,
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
    for refusal in [
        Errno::PERM,
        Errno::ACCESS,
        Errno::OPNOTSUPP,
        Errno::INVAL,
        Errno::NOSYS,
    ] {
        let Some(scratch) = listed() else { return };
        let hook = fail_list(0, refusal);
        let got = fault::with(hook, || place(&scratch, "old", SHARED));
        assert_eq!(got.unwrap(), 0o600, "{refusal:?}");
        assert_eq!(scratch.list("old", ACCESS), None);
    }
}

/// A full disk or a read error may pass: the list is given at the next try,
/// and until then the old file stays.
#[test]
fn an_error_while_a_list_is_set_does_not_lose_it() {
    for error in [Errno::IO, Errno::NOSPC, Errno::DQUOT] {
        let Some(scratch) = listed() else { return };
        let list = scratch.list("old", ACCESS);
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let old = entry(&root, "old");
        let mut new = staged(&mut writer, b"new").unwrap();
        let mut put = || {
            let off = Versioning::Off;
            writer.put(&ip("old"), &mut new, NO_MODE, old.as_ref(), off, NOW)
        };
        let got = fault::with(fail_list(0, error), &mut put);
        assert!(is(&got, error), "{error:?}: {got:?}");
        assert_eq!(scratch.read("old").as_deref(), Some(&b"old"[..]));
        assert_eq!(scratch.list("old", ACCESS), list);
        put().unwrap();
        assert_eq!(scratch.read("old").as_deref(), Some(&b"new"[..]));
        assert_eq!(rights(&scratch, "old"), (0o660, list, None));
    }
}

/// The same for what a directory passes on: to a file its own list, to a
/// directory that and the one it passes on in turn.
#[test]
fn an_error_while_a_new_list_is_set_does_not_lose_it() {
    for error in [Errno::IO, Errno::NOSPC, Errno::DQUOT] {
        for nth in 0..2 {
            let scratch = Scratch::new();
            scratch.dir("d");
            if !scratch.give_list("d", DEFAULT) {
                return;
            }
            let (mut writer, _) = Writer::open(root(&scratch), NOW).unwrap();
            let mut make = || writer.make_dir(&ip("d/made"), None);
            let got = fault::with(fail_list(nth, error), &mut make);
            assert!(is(&got, error), "{nth}, {error:?}: {got:?}");
            assert!(!Scratch::present(&scratch.at("d/made")));
            assert_no_leftovers(&scratch, "a directory refused");
            make().unwrap();
            assert!(scratch.list("d/made", ACCESS).is_some());
            assert!(scratch.list("d/made", DEFAULT).is_some());
            if nth == 0 {
                let mut new = staged(&mut writer, b"new").unwrap();
                let off = Versioning::Off;
                let mut put = || writer.put(&ip("d/f"), &mut new, NO_MODE, None, off, NOW);
                let got = fault::with(fail_list(0, error), &mut put);
                assert!(is(&got, error), "{error:?}: {got:?}");
                assert!(!Scratch::present(&scratch.at("d/f")));
                put().unwrap();
                assert!(scratch.list("d/f", ACCESS).is_some());
            }
        }
    }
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

/// Another user's file, whose owner takes this user off its list while its note
/// is flushed, stays: where files move by hard links it could not go back.
#[test]
fn another_users_file_shared_anew_before_it_moves_stays() {
    let Some(scratch) = listed() else { return };
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let old = entry(&root, "old");
    let mut new = staged(&mut writer, b"new").unwrap();
    let (at, mut less) = (scratch.at("old"), Scratch::a_list());
    less[14] = 0;
    let theirs = Scratch::inode(&at);
    let dir = Arc::clone(&root);
    let (mut noted, mut raced) = (false, false);
    let hook = move |op| {
        // The first name flushed after the note's is moved to `held`.
        noted |= op == fault::Op::Link;
        if op == fault::Op::SyncDir && noted && !raced {
            raced = true;
            // Until the clock of change times has moved on. ext4 skips a list
            // that is there already.
            while entry(&dir, "old").unwrap().ctime == old.unwrap().ctime {
                Scratch::set_list(&at, ACCESS, &Scratch::a_list()).unwrap();
                Scratch::set_list(&at, ACCESS, &less).unwrap();
            }
            fault::make_foreign(Some(theirs));
        }
        if raced && op == fault::Op::Link {
            return Err(Errno::PERM);
        }
        Ok(())
    };
    fault::refuse_flags(true);
    let off = Versioning::Off;
    let got = fault::with(hook, || {
        writer.put(&ip("old"), &mut new, NO_MODE, old.as_ref(), off, NOW)
    });
    fault::refuse_flags(false);
    fault::make_foreign(None);
    assert!(matches!(got, Err(WriteError::Changed(_))), "{got:?}");
    assert_eq!(scratch.read("old").as_deref(), Some(&b"old"[..]));
    assert_no_held(&scratch);
}

fn assert_no_held(scratch: &Scratch) {
    let held = scratch.files_beneath(&hidden(HELD));
    assert!(held.is_empty(), "{held:?}");
}

/// Someone taken off the old file's list, or its group changed, at any call
/// until the new file is there, its note's flush among them, stays so: a file
/// already replaced has other rights, and everything before that is seen.
#[test]
fn a_file_shared_anew_at_any_step_keeps_that() {
    both_ways(|| {
        for versioning in [Versioning::TrashCan, Versioning::Off] {
            for regroup in [false, true] {
                let (mut n, mut late) = (0, 0);
                loop {
                    let Some(scratch) = listed() else { return };
                    let board = scratch.other_group();
                    if regroup && board.is_none() {
                        break;
                    }
                    let root = root(&scratch);
                    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
                    let old = entry(&root, "old");
                    let mut new = staged(&mut writer, b"new").unwrap();
                    let (at, mut less) = (scratch.at("old"), Scratch::a_list());
                    // The other user gets nothing; the mask, and so the mode, stay.
                    less[14] = 0;
                    let given = less.clone();
                    let state = Rc::new(Cell::new(None));
                    let seen = Rc::clone(&state);
                    let race = move || {
                        let there = Scratch::holds(&at, b"old");
                        seen.set(Some(there));
                        if there && regroup {
                            Scratch::chgrp_path(&at, board.unwrap());
                        } else if there {
                            Scratch::set_list(&at, ACCESS, &less).unwrap();
                        }
                    };
                    let mut put =
                        || writer.put(&ip("old"), &mut new, NO_MODE, old.as_ref(), versioning, NOW);
                    let got = race_at(n, race, &mut put);
                    match state.get() {
                        None => break,
                        Some(false) => {
                            got.unwrap();
                        }
                        Some(true) => {
                            if let Err(e) = &got {
                                assert!(
                                    matches!(e, WriteError::Changed(Now::Here(_))),
                                    "{n}: {e:?}"
                                );
                                assert_eq!(scratch.read("old").as_deref(), Some(&b"old"[..]));
                                assert_no_held(&scratch);
                                late += 1;
                            }
                            if regroup {
                                assert_eq!(Some(scratch.group("old")), board, "{n}: {got:?}");
                            } else {
                                assert_eq!(
                                    scratch.list("old", ACCESS),
                                    Some(given),
                                    "{n}: {got:?}"
                                );
                            }
                        }
                    }
                    n += 1;
                }
                // The flushes of the new file and of the note at least.
                assert!(late >= 2 || (regroup && n == 0), "{late}");
            }
        }
    });
}

/// The same through an open descriptor, which reaches the old file when it is
/// held too; its mode alone also counts.
#[test]
fn rights_taken_through_a_descriptor_at_any_step_stay_taken() {
    both_ways(|| {
        for by_mode in [false, true] {
            let mut refused = 0;
            for n in 0.. {
                let Some(scratch) = listed() else { return };
                if by_mode {
                    scratch.take_list("old", ACCESS);
                    scratch.chmod("old", 0o644);
                }
                let root = root(&scratch);
                let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
                let old = entry(&root, "old");
                let mut new = staged(&mut writer, b"new").unwrap();
                let (at, mut less) = (scratch.at("old"), Scratch::a_list());
                less[14] = 0;
                let given = less.clone();
                let open = Scratch::open_at(&at);
                let reached = Rc::new(Cell::new(false));
                let seen = Rc::clone(&reached);
                let mut left: i32 = n;
                let hook = move |op| {
                    // The instant of the move itself is not covered.
                    if matches!(op, fault::Op::Rename | fault::Op::Link) {
                        return Ok(());
                    }
                    if left == 0 && !Scratch::holds(&at, b"new") {
                        seen.set(true);
                        if by_mode {
                            Scratch::chmod_open(&open, 0o400);
                        } else {
                            Scratch::set_list_open(&open, &less);
                        }
                    }
                    left -= 1;
                    Ok(())
                };
                let off = Versioning::Off;
                let got = fault::with(hook, || {
                    writer.put(&ip("old"), &mut new, NO_MODE, old.as_ref(), off, NOW)
                });
                if !reached.get() {
                    got.unwrap();
                    break;
                }
                assert!(matches!(got, Err(WriteError::Changed(_))), "{n}: {got:?}");
                assert_eq!(scratch.read("old").as_deref(), Some(&b"old"[..]));
                if by_mode {
                    assert_eq!(scratch.mode("old"), 0o400);
                } else {
                    assert_eq!(scratch.list("old", ACCESS), Some(given));
                }
                assert_no_held(&scratch);
                refused += 1;
            }
            // The flushes of the new file, of the note, and of both moves' names.
            assert!(refused >= 4, "{refused}");
        }
    });
}

/// What is new, in place of nothing or of something of the other kind, has what
/// its directory passes on as it appears, whenever that changed before.
#[test]
fn what_is_new_has_the_list_its_directory_passes_on_by_then() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum New {
        Made,
        Dir,
        File,
        DirForFile,
        FileForDir,
    }
    for act in [
        New::Made,
        New::Dir,
        New::File,
        New::DirForFile,
        New::FileForDir,
    ] {
        let (mut n, mut refused) = (0, 0);
        loop {
            let scratch = Scratch::new();
            scratch.dir("d");
            match act {
                New::DirForFile => scratch.file("d/x", b"old"),
                New::FileForDir => scratch.dir("d/x"),
                _ => {}
            }
            // The owner may enter the directories made.
            let mut list = Scratch::a_list();
            list[6] = 7;
            if !scratch.give_list("d", DEFAULT) {
                return;
            }
            Scratch::set_list(&scratch.at("d"), DEFAULT, &list).unwrap();
            let root = root(&scratch);
            let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
            let old = entry(&root, "d/x");
            let is_file = matches!(act, New::File | New::FileForDir);
            let mut new = is_file.then(|| staged(&mut writer, b"new").unwrap().unwrap());
            // The other user gets nothing.
            list[14] = 0;
            let (dir, path) = (scratch.at("d"), scratch.at("d/x"));
            let raced = Rc::new(Cell::new(false));
            let seen = Rc::clone(&raced);
            let mut left: i32 = n;
            let hook = move |op| {
                // The instant of the move itself is not covered.
                if matches!(op, fault::Op::Rename | fault::Op::Link) {
                    return Ok(());
                }
                if left == 0 {
                    let there = Scratch::is_dir_at(&path) != is_file && Scratch::present(&path);
                    if !there {
                        Scratch::set_list(&dir, DEFAULT, &list).unwrap();
                    }
                    seen.set(true);
                }
                left -= 1;
                Ok(())
            };
            let (at, off) = (ip("d/x"), Versioning::Off);
            let got = fault::with(hook, || match act {
                New::Made => writer.make_dir(&at, None).map(drop),
                New::Dir | New::DirForFile => writer
                    .place_dir(&at, None, old.as_ref(), off, NOW)
                    .map(drop),
                New::File | New::FileForDir => writer
                    .put(&at, &mut new, NO_MODE, old.as_ref(), off, NOW)
                    .map(drop),
            });
            if !raced.get() {
                break;
            }
            if got.is_ok() {
                if is_file {
                    scratch.file("d/system", b"");
                } else {
                    scratch.dir("d/system");
                }
                assert_eq!(
                    rights(&scratch, "d/x"),
                    rights(&scratch, "d/system"),
                    "{act:?}, {n}"
                );
            } else {
                assert!(
                    matches!(got, Err(WriteError::Changed(_))),
                    "{act:?}, {n}: {got:?}"
                );
                assert_eq!(entry(&root, "d/x").map(|e| e.id), old.map(|e| e.id));
                assert_no_held(&scratch);
                refused += 1;
            }
            n += 1;
        }
        assert!(refused > 0, "{act:?}");
    }
}

/// The list of a file that goes back to what may be another directory gives
/// nobody anything more, and a directory passes none on.
#[test]
fn a_list_gives_nothing_in_another_directory() {
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.file(&hidden("held/h0"), b"old");
    scratch.dir(&hidden("held/h1"));
    if !scratch.give_list(&hidden("held/h0"), ACCESS) {
        return;
    }
    for which in [ACCESS, DEFAULT] {
        scratch.give_list(&hidden("held/h1"), which);
    }
    // The list says what its owner may do, too.
    scratch.chmod(&hidden("held/h1"), 0o770);
    scratch.file(&hidden("held/h0.note"), b"f");
    scratch.file(&hidden("held/h1.note"), b"d");
    assert_eq!(recover(&scratch).put_back.len(), 2);
    // The group's bits are the most that a list gives.
    assert_eq!(scratch.mode("f"), 0o600);
    assert_eq!(scratch.mode("d"), 0o700);
    assert_eq!(scratch.list("d", DEFAULT), None);
}
