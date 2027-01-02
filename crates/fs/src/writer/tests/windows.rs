// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What only Windows has: access control lists and attributes, which a file
//! gets from the one it replaces or from its directory, never from the hidden
//! one it was written in; files another program holds open; and short names.

use std::os::windows::io::AsHandle as _;

use licketysync_fs_windows::security::private;
use licketysync_fs_windows::{create_dir, user};

use super::*;
use crate::resolver::scratch::open_itself;
use crate::resolver::windows::tests::{
    MOVE, READ, WRITE, attributes, give_away, hold, hold_dir, icacls, is_file_mine_alone,
    is_mine_alone, let_everyone_in, list_of, names_everyone, set_attributes, short_name,
};

const TRASH: Versioning = Versioning::TrashCan;

/// Read-only, hidden and system: what a file keeps of its attributes.
const KEPT: u32 = 0x7;
/// What tells a backup program that a file is new.
const TO_BACK_UP: u32 = 0x20;

fn writer(scratch: &Scratch) -> Writer {
    Writer::open(root(scratch), NOW).unwrap().0
}

/// Places `new` at `path` over what is there.
fn place(writer: &mut Writer, path: &str) -> Placed {
    let expect = entry(&writer.root, path);
    let mut new = staged(writer, b"new").unwrap();
    let placed = writer.put(&ip(path), &mut new, ATTRIBUTES, expect.as_ref(), TRASH, NOW);
    placed.unwrap()
}

/// As [`place`], from a record with no mode.
fn place_as_it_was(writer: &mut Writer, path: &str) {
    let expect = entry(&writer.root, path);
    let mut new = staged(writer, b"newer").unwrap();
    let placed = writer.put(&ip(path), &mut new, NO_MODE, expect.as_ref(), TRASH, NOW);
    placed.unwrap();
}

/// Each move there takes long, and none may be given up for that.
#[test]
fn a_file_at_the_deepest_path_is_replaced_and_deleted() {
    let scratch = Scratch::new();
    let mut writer = writer(&scratch);
    let path = "a/".repeat(2047) + "b";
    let mut new = staged(&mut writer, b"old").unwrap();
    let placed = writer.put(&ip(&path), &mut new, ATTRIBUTES, None, TRASH, NOW);
    placed.unwrap();
    assert!(matches!(place(&mut writer, &path).old, Old::Archived(_)));
    let expect = entry(&writer.root, &path).unwrap();
    writer.remove(&ip(&path), &expect, TRASH, NOW).unwrap();
    assert!(entry(&writer.root, &path).is_none());
}

/// As if another program had made it there: with a list that is passed on,
/// marked so only where the directory's own list is marked, and the directory's
/// own entries for those it makes files for.
#[test]
fn a_new_file_or_directory_gets_what_its_directory_passes_on() {
    let scratch = Scratch::new();
    scratch.dir("shared");
    let_everyone_in(&scratch.at("shared"));
    // CREATOR OWNER, whose entry becomes this user's in what is made.
    icacls(&scratch.at("shared"), &["/grant", "*S-1-3-0:(OI)(CI)(IO)F"]);
    // A list given as the directory was made, which marks nothing.
    let within = open_itself(&scratch.at(""));
    let list = private(&user().unwrap(), true);
    create_dir(within.as_handle(), "unmarked", Some(&list)).unwrap();
    let mut writer = writer(&scratch);
    for dir in ["", "shared/", "unmarked/"] {
        let (file, sub) = (format!("{dir}f"), format!("{dir}d"));
        place(&mut writer, &file);
        writer.make_dir(&ip(&sub), None).unwrap();
        scratch.file(&format!("{dir}f2"), b"");
        scratch.dir(&format!("{dir}d2"));
        let theirs = list_of(&scratch.at(&format!("{dir}f2")));
        assert_eq!(list_of(&scratch.at(&file)), theirs, "{file}");
        let theirs = list_of(&scratch.at(&format!("{dir}d2")));
        assert_eq!(list_of(&scratch.at(&sub)), theirs, "{sub}");
        assert_eq!(attributes(&scratch.at(&file)) & KEPT, 0);
    }
    assert!(names_everyone(&scratch.at("shared/f")));
    // `SE_DACL_AUTO_INHERITED`: both kinds were tried.
    assert_ne!(list_of(&scratch.at("shared/f2"))[1] & 0x4, 0);
    assert_eq!(list_of(&scratch.at("unmarked/f2"))[1] & 0x4, 0);
}

/// What is put back since a link had hidden it (`protocol.md` 4.7 item 6): the
/// directory lets everyone in, and a file or directory with a mode for its owner
/// alone is this user's alone from the moment it is there. So is what is made in
/// that directory later, and what replaces that file. Another mode counts for
/// nothing.
#[test]
fn tm_35_what_is_put_back_is_this_users_alone() {
    let scratch = Scratch::new();
    scratch.dir("shared");
    let_everyone_in(&scratch.at("shared"));
    let mut writer = writer(&scratch);
    let put = |writer: &mut Writer, path: &str, mode| {
        let attributes = Attributes {
            mode: Some(mode),
            ..ATTRIBUTES
        };
        let mut new = staged(writer, b"new").unwrap();
        let placed = writer.put(&ip(path), &mut new, attributes, None, TRASH, NOW);
        placed.unwrap();
    };
    // Whom each lets in as it is about to get its name, and once it has it.
    let staged_seen = Rc::new(Cell::new(0));
    let (count, shared) = (Rc::clone(&staged_seen), scratch.at("shared"));
    let tmp = scratch.at(&hidden(TMP));
    let hook = move |op| {
        let staged = (0..4).map(|n| tmp.join(format!("t{n}")));
        for at in staged.filter(|at| op == fault::Op::Rename && Scratch::present(at)) {
            count.set(count.get() + 1);
            assert!(!names_everyone(&at), "{at:?}");
        }
        let there = ["f", "made", "placed"].map(|name| shared.join(name));
        for at in there.iter().filter(|at| Scratch::present(at)) {
            assert!(!names_everyone(at), "{at:?} at {op:?}");
        }
        Ok(())
    };
    fault::with(hook, || {
        put(&mut writer, "shared/f", 0o600);
        writer.make_dir(&ip("shared/made"), Some(0o700)).unwrap();
        let placed = writer.place_dir(&ip("shared/placed"), Some(0o700), None, TRASH, NOW);
        placed.unwrap();
    });
    assert_eq!(staged_seen.get(), 3);
    assert!(is_file_mine_alone(&scratch.at("shared/f")));
    place_as_it_was(&mut writer, "shared/f");
    assert!(is_file_mine_alone(&scratch.at("shared/f")));
    for dir in ["shared/made", "shared/placed"] {
        assert!(is_mine_alone(&scratch.at(dir)), "{dir}");
        let (file, sub) = (format!("{dir}/f"), format!("{dir}/d"));
        place_as_it_was(&mut writer, &file);
        writer.make_dir(&ip(&sub), None).unwrap();
        assert!(is_file_mine_alone(&scratch.at(&file)), "{file}");
        assert!(!names_everyone(&scratch.at(&sub)), "{sub}");
    }
    for (n, mode) in [0o640, 0o620, 0o610, 0o604, 0o602, 0o601]
        .into_iter()
        .enumerate()
    {
        put(&mut writer, &format!("shared/f{n}"), mode);
        assert!(names_everyone(&scratch.at(&format!("shared/f{n}"))));
        let dir = format!("shared/d{n}");
        writer.make_dir(&ip(&dir), Some(mode | 0o100)).unwrap();
        assert!(names_everyone(&scratch.at(&dir)), "{mode:o}");
    }
}

/// What is in it has lists of its own, so closing it would close less than it
/// seems, and a person's list cannot be brought back.
#[test]
fn a_directory_already_there_keeps_its_list_whatever_the_mode() {
    let scratch = Scratch::new();
    scratch.dir("d");
    let_everyone_in(&scratch.at("d"));
    let before = list_of(&scratch.at("d"));
    let mut writer = writer(&scratch);
    let there = entry(&writer.root, "d").unwrap();
    let alone = Some(0o700);
    writer
        .place_dir(&ip("d"), alone, Some(&there), TRASH, NOW)
        .unwrap();
    writer.set_dir_mode(&ip("d"), &there, 0o700).unwrap();
    writer.make_dir(&ip("d"), alone).unwrap();
    assert_eq!(list_of(&scratch.at("d")), before);
}

/// A file with a mode for its owner alone that takes the place of one that lets
/// everyone in, as a conflict copy can, does not get that one's list, but its
/// marks.
#[test]
fn tm_35_a_mode_for_the_owner_alone_outweighs_the_old_files_list() {
    let scratch = Scratch::new();
    scratch.file("f", b"old");
    icacls(&scratch.at("f"), &["/grant", "*S-1-1-0:F"]);
    set_attributes(&scratch.at("f"), "+h");
    let mut writer = writer(&scratch);
    let expect = entry(&writer.root, "f");
    let mut new = staged(&mut writer, b"new").unwrap();
    let alone = Attributes {
        mode: Some(0o600),
        ..ATTRIBUTES
    };
    let placed = writer.put(&ip("f"), &mut new, alone, expect.as_ref(), TRASH, NOW);
    placed.unwrap();
    assert_eq!(scratch.read("f").unwrap(), b"new");
    assert!(is_file_mine_alone(&scratch.at("f")));
    assert_eq!(attributes(&scratch.at("f")) & KEPT, 2);
}

/// Whether its list is its own, passed on or both, and closed to what is
/// above or not; and whether the record has a mode or, as most do, none.
#[test]
fn a_replaced_file_gives_its_list_to_the_new_one() {
    let scratch = Scratch::new();
    scratch.dir("shared");
    let_everyone_in(&scratch.at("shared"));
    let mut writer = writer(&scratch);
    for (rel, args) in [
        ("shared/passed-on", None),
        ("shared/closed", Some(["/inheritance:d", "/q"])),
        ("own", Some(["/grant", "*S-1-1-0:R"])),
    ] {
        scratch.file(rel, b"old");
        if let Some(args) = args {
            icacls(&scratch.at(rel), &args);
        }
        let before = list_of(&scratch.at(rel));
        let placed = place(&mut writer, rel);
        assert_eq!(scratch.read(rel).unwrap(), b"new");
        assert_eq!(list_of(&scratch.at(rel)), before, "{rel}");
        place_as_it_was(&mut writer, rel);
        assert_eq!(scratch.read(rel).unwrap(), b"newer");
        assert_eq!(list_of(&scratch.at(rel)), before, "{rel}, no mode");
        let Old::Archived(to) = placed.old else {
            panic!("{:?}", placed.old)
        };
        // A file's own list decides here, not its directory's.
        let to = scratch.at(&hidden(&format!("{ARCHIVE}/{to}")));
        assert!(Scratch::holds(&to, b"old"));
        assert!(is_file_mine_alone(&to), "{rel}");
    }
}

/// Such a file is replaced, archived and removed all the same.
#[test]
fn a_read_only_or_hidden_file_is_replaced_and_stays_so() {
    let scratch = Scratch::new();
    let mut writer = writer(&scratch);
    for (rel, set, bits) in [("ro", "+r", 1), ("hid", "+h", 2), ("all", "+r +h +s", 7)] {
        scratch.file(rel, b"old");
        set_attributes(&scratch.at(rel), set);
        let placed = place(&mut writer, rel);
        assert_eq!(scratch.read(rel).unwrap(), b"new");
        assert_eq!(attributes(&scratch.at(rel)) & KEPT, bits, "{rel}");
        assert_ne!(attributes(&scratch.at(rel)) & TO_BACK_UP, 0, "{rel}");
        assert_eq!(entry(&writer.root, rel), Some(placed.entry), "{rel}");
        for versioning in [Versioning::Off, TRASH] {
            let now = entry(&writer.root, rel).unwrap();
            writer.remove(&ip(rel), &now, versioning, NOW).unwrap();
            assert!(!Scratch::present(&scratch.at(rel)), "{rel}");
            scratch.file(rel, b"old");
            set_attributes(&scratch.at(rel), set);
        }
    }
    assert_no_leftovers(&scratch, "read-only");
}

/// The modification time is the one asked for, and what the writer says of
/// the file is what a scan finds, once its handles are closed too.
#[test]
fn what_is_placed_is_what_a_later_look_finds() {
    let scratch = Scratch::new();
    let mut writer = writer(&scratch);
    for _ in 0..2 {
        let placed = place(&mut writer, "f").entry;
        assert_eq!(placed.mtime, ATTRIBUTES.mtime);
        assert_eq!((placed.mode, placed.nlink), (0, 1));
        assert_eq!(entry(&writer.root, "f"), Some(placed));
    }
}

/// The hidden directory, or one within it, that someone opened to others while
/// the folder is open is closed again at its next use.
#[test]
fn what_the_hidden_directory_holds_is_closed_again() {
    let scratch = Scratch::new();
    let mut writer = writer(&scratch);
    for rel in [TMP, HELD, ARCHIVE] {
        scratch.dir(&hidden(rel));
        let_everyone_in(&scratch.at(&hidden(rel)));
        assert!(names_everyone(&scratch.at(&hidden(rel))));
    }
    scratch.file("f", b"old");
    place(&mut writer, "f");
    for rel in [TMP, HELD, ARCHIVE] {
        assert!(is_mine_alone(&scratch.at(&hidden(rel))), "{rel}");
    }
    let top = scratch.at(".licketysync");
    let_everyone_in(&top);
    drop(writer.stage().unwrap());
    assert!(is_mine_alone(&top));
}

/// What others could have written there is not believed: another user's note,
/// one that others may write or could until `held` was closed again, however
/// often that is done, and one with another name outside.
#[test]
fn a_note_that_others_could_have_written_is_none() {
    for how in 0..5 {
        let scratch = Scratch::new();
        recover(&scratch);
        let (held, note) = (hidden(HELD), hidden("held/h9.note"));
        scratch.file(&hidden("held/h9"), b"theirs");
        scratch.file(&note, b"f");
        let note = scratch.at(&note);
        match how {
            0 => give_away(&note),
            1 => icacls(&note, &["/grant", "*S-1-1-0:F"]),
            2 => scratch.hard_link(&hidden("held/h9.note"), "elsewhere"),
            _ => let_everyone_in(&scratch.at(&held)),
        }
        if how == 4 {
            scratch::open(&scratch.root(), POLICY).unwrap();
            let_everyone_in(&scratch.at(&held));
            let root = root(&scratch);
            let held = POLICY.name(HELD).unwrap();
            let held = root.hidden_dir().unwrap().child(&held, Create::No);
            held.unwrap();
            assert!(!names_everyone(&note));
        }
        let settled = recover(&scratch);
        assert!(settled.put_back.is_empty(), "{how}: {settled:?}");
        assert!(!Scratch::present(&scratch.at("f")), "{how}");
        assert!(archived(&scratch, b"theirs"), "{how}");
    }
    // Without that, the note is believed.
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.file(&hidden("held/h9"), b"ours");
    scratch.file(&hidden("held/h9.note"), &scratch.note("f"));
    recover(&scratch);
    assert_eq!(scratch.read("f").unwrap(), b"ours");
}

/// A held file keeps its list in the directory it was in; in what may be another
/// it is this user's alone, or, if it has another name, goes to the archive.
#[test]
fn a_held_file_goes_to_another_directory_for_this_user_alone() {
    for (own, linked) in [(true, false), (false, false), (true, true), (false, true)] {
        let scratch = Scratch::new();
        recover(&scratch);
        let held = hidden("held/h9");
        scratch.file(&held, b"old");
        if linked {
            scratch.hard_link(&held, "elsewhere");
        }
        icacls(&scratch.at(&held), &["/grant", "*S-1-1-0:R"]);
        let note = if own { scratch.note("f") } else { b"f".into() };
        scratch.file(&hidden("held/h9.note"), &note);
        let settled = recover(&scratch);
        let back = own || !linked;
        assert_eq!(Scratch::present(&scratch.at("f")), back, "{settled:?}");
        if back {
            assert_eq!(names_everyone(&scratch.at("f")), own);
            assert_eq!(is_file_mine_alone(&scratch.at("f")), !own);
        } else {
            assert_eq!(settled.archived[0].why, Why::NoDirectory);
            assert!(names_everyone(&scratch.at("elsewhere")));
        }
    }
}

/// Another program has the file open and lets no one move it: nothing
/// changes, and the write works once it is closed.
#[test]
fn a_file_another_program_holds_is_left_and_can_be_replaced_later() {
    let scratch = Scratch::new();
    scratch.file("f", b"old");
    let mut writer = writer(&scratch);
    let expect = entry(&writer.root, "f").unwrap();
    let held = hold(&scratch.at("f"), false, READ | WRITE).unwrap();
    let mut new = staged(&mut writer, b"new").unwrap();
    let got = writer.put(&ip("f"), &mut new, ATTRIBUTES, Some(&expect), TRASH, NOW);
    assert!(matches!(got, Err(WriteError::Io(_))), "{got:?}");
    let removed = writer.remove(&ip("f"), &expect, TRASH, NOW);
    assert!(matches!(removed, Err(WriteError::Io(_))), "{removed:?}");
    assert_eq!(scratch.read("f").unwrap(), b"old");
    drop(held);
    let expect = entry(&writer.root, "f").unwrap();
    let got = writer.put(&ip("f"), &mut new, ATTRIBUTES, Some(&expect), TRASH, NOW);
    assert!(matches!(got.unwrap().old, Old::Archived(_)));
    assert_eq!(scratch.read("f").unwrap(), b"new");
    assert_no_leftovers(&scratch, "held open");
}

/// The short name of a directory leads into it, and that of a file to it, but
/// it is not their name: nothing is written through one.
#[test]
fn tm_4_nothing_is_written_through_a_short_name() {
    let scratch = Scratch::new();
    scratch.dir("a long directory name");
    scratch.file("a long file name.txt", b"old");
    let mut writer = writer(&scratch);
    let before = scratch.snapshot();
    for (long, beneath) in [
        ("a long directory name", "/new"),
        ("a long file name.txt", ""),
    ] {
        // A volume need not make short names.
        let Some(short) = short_name(&scratch.root(), long) else {
            continue;
        };
        let path = ip(&format!("{short}{beneath}"));
        let mut new = staged(&mut writer, b"new").unwrap();
        let got = writer.put(&path, &mut new, ATTRIBUTES, None, TRASH, NOW);
        assert!(got.is_err(), "{path:?}: {got:?}");
        writer.discard(new.unwrap()).unwrap();
        assert!(writer.make_dir(&path, None).is_err());
    }
    let own = |rel: &str| rel.starts_with(".licketysync");
    let beside = |all: Vec<(String, u64, _)>| -> Vec<_> {
        all.into_iter().filter(|(rel, ..)| !own(rel)).collect()
    };
    assert_eq!(beside(scratch.snapshot()), beside(before));
}

/// A deletion or a replacement that fails at any step, once or from then on,
/// leaves the file with the list it had.
#[test]
fn a_failed_deletion_or_replacement_closes_the_file_to_no_one() {
    let mut back = 0;
    for act in [Act::Remove(TRASH), Act::Replace(TRASH)] {
        for (step, once) in (0..steps_of(act)).flat_map(|step| [(step, true), (step, false)]) {
            let scratch = act.scratch();
            let there = scratch.at("d/f.txt");
            icacls(&there, &["/grant", "*S-1-1-0:R"]);
            let before = list_of(&there);
            let mut now = 0;
            let hook = move |_| {
                let fails = if once { now == step } else { now >= step };
                now += 1;
                if fails { Err(Errno::NOSPC) } else { Ok(()) }
            };
            let _ = fault::with(hook, || run(act, &scratch));
            recover(&scratch);
            if scratch.read("d/f.txt").as_deref() == Some(b"old") {
                back += 1;
                assert_eq!(list_of(&there), before, "{act:?}, {step}, {once}");
            }
        }
    }
    assert!(back > 0);
}

/// What a program wrote does not show while it has the file open: with
/// versioning off, such a file is archived all the same.
#[test]
fn a_write_by_a_program_that_has_the_file_open_is_not_lost() {
    for act in [Act::Remove(Versioning::Off), Act::Replace(Versioning::Off)] {
        let scratch = act.scratch();
        let mut open = hold(&scratch.at("d/f.txt"), true, READ | WRITE | MOVE).unwrap();
        let write = move || {
            std::io::Write::write_all(&mut open, b"own")
                .map(|()| open)
                .unwrap()
        };
        // Kept open until the end.
        let open = Rc::new(RefCell::new(None));
        let kept = Rc::clone(&open);
        race_at(
            0,
            move || *kept.borrow_mut() = Some(write()),
            || {
                let _ = run(act, &scratch);
            },
        );
        let there = scratch.read("d/f.txt").as_deref() == Some(b"own");
        assert!(there || archived(&scratch, b"own"), "{act:?}");
    }
}

/// A file that a program has open and lets no one write can be replaced and
/// deleted.
#[test]
fn a_file_that_others_may_not_write_is_replaced_and_deleted() {
    let scratch = Scratch::new();
    let mut writer = writer(&scratch);
    scratch.file("f", b"old");
    let held = hold(&scratch.at("f"), false, READ | MOVE).unwrap();
    assert!(matches!(place(&mut writer, "f").old, Old::Archived(_)));
    let second = hold(&scratch.at("f"), false, READ | MOVE).unwrap();
    let now = entry(&writer.root, "f").unwrap();
    let removed = writer.remove(&ip("f"), &now, TRASH, NOW);
    assert!(matches!(removed, Ok(Old::Archived(_))), "{removed:?}");
    drop((held, second));
    assert_no_leftovers(&scratch, "shared less");
}

/// Whom its list lets in cannot write to a file before it is at its path.
#[test]
fn no_one_else_writes_to_a_staged_file() {
    let scratch = Scratch::new();
    let mut writer = writer(&scratch);
    let new = writer.stage().unwrap();
    let at = scratch.at(&hidden("tmp/t0"));
    assert!(hold(&at, true, READ | WRITE | MOVE).is_err());
    assert!(hold(&at, false, READ | WRITE | MOVE).is_ok());
    drop(new);
    assert!(hold(&at, true, READ | WRITE | MOVE).is_ok());
}

/// The one list of a file with two names is not this folder's to change.
#[test]
fn an_archived_file_with_another_name_keeps_its_list() {
    let scratch = Scratch::new();
    let mut writer = writer(&scratch);
    scratch.file("f", b"old");
    scratch.hard_link("f", "elsewhere");
    icacls(&scratch.at("f"), &["/grant", "*S-1-1-0:R"]);
    place(&mut writer, "f");
    assert_eq!(scratch.read("elsewhere").unwrap(), b"old");
    assert!(names_everyone(&scratch.at("elsewhere")));
}

/// Where the old file's list cannot be read, no one but this user gets
/// anything.
#[test]
fn a_list_that_cannot_be_read_becomes_this_users_alone() {
    let scratch = Scratch::new();
    scratch.file("f", b"old");
    // Not even its owner may read or change the list.
    icacls(
        &scratch.at("f"),
        &["/inheritance:r", "/grant", "*S-1-3-4:(RD,RA,S)"],
    );
    let mut writer = writer(&scratch);
    place(&mut writer, "f");
    assert!(is_file_mine_alone(&scratch.at("f")));
}

/// A person's own name that looks like a short one is as good as any.
#[test]
fn a_name_that_only_looks_short_is_a_name() {
    let scratch = Scratch::new();
    let mut writer = writer(&scratch);
    place(&mut writer, "NOTES~1.txt");
    writer.make_dir(&ip("DIR~1/sub"), None).unwrap();
    place(&mut writer, "DIR~1/f");
    let there = entry(&writer.root, "NOTES~1.txt").unwrap();
    // The same in another case.
    assert_eq!(entry(&writer.root, "notes~1.TXT"), Some(there));
    let old = writer.remove(&ip("NOTES~1.txt"), &there, TRASH, NOW);
    assert!(matches!(old, Ok(Old::Archived(_))), "{old:?}");
}

/// A directory of the archive has a short name that is another directory's real
/// one: what was in that is not archived beneath the wrong path.
#[test]
fn tm_4_the_archive_is_not_entered_by_a_short_name() {
    let scratch = Scratch::new();
    let mut writer = writer(&scratch);
    let archive = scratch.at(&hidden(ARCHIVE));
    scratch.dir(&hidden("archive/a long directory name"));
    let Some(short) = short_name(&archive, "a long directory name") else {
        return;
    };
    scratch.dir(&short);
    let path = format!("{short}/f");
    scratch.file(&path, b"old");
    let Old::Archived(to) = place(&mut writer, &path).old else {
        panic!("not archived")
    };
    assert_eq!(to, "f~20261224-153012");
    assert_eq!(
        scratch.read(&hidden(&format!("archive/{to}"))).unwrap(),
        b"old"
    );
}

/// While a program lets no one read the note of a held file, the file waits.
#[test]
fn a_file_whose_note_is_held_elsewhere_waits() {
    let scratch = Scratch::new();
    writer(&scratch);
    scratch.file(&hidden("held/h0"), b"old");
    scratch.file(&hidden("held/h0.note"), &scratch.note("f"));
    let held = hold(&scratch.at(&hidden("held/h0.note")), false, 0).unwrap();
    let mut writer = writer(&scratch);
    let settled = writer.settle(NOW).unwrap();
    assert_eq!(settled.stuck.len(), 1, "{settled:?}");
    assert!(settled.archived.is_empty(), "{settled:?}");
    drop(held);
    assert_eq!(writer.settle(NOW).unwrap().put_back, [ip("f")]);
    assert_eq!(scratch.read("f").unwrap(), b"old");
}

/// Who may open the file to be could otherwise keep it from its place, its
/// removal and the folder from opening again.
#[test]
fn tm_35_no_program_holds_a_staged_file_in_its_place() {
    let scratch = Scratch::new();
    scratch.dir("shared");
    let_everyone_in(&scratch.at("shared"));
    let mut writer = writer(&scratch);
    let mut new = staged(&mut writer, b"new").unwrap();
    let at = scratch.at(&hidden("tmp/t0"));
    let caught = Rc::new(RefCell::new(Vec::new()));
    let kept = Rc::clone(&caught);
    let attempts = Rc::new(Cell::new(0));
    let count = Rc::clone(&attempts);
    let hook = move |_| {
        if Scratch::present(&at) {
            count.set(count.get() + 1);
            kept.borrow_mut().extend(hold(&at, false, READ | WRITE));
        }
        Ok(())
    };
    fault::with(hook, || {
        writer.put(&ip("shared/f"), &mut new, ATTRIBUTES, None, TRASH, NOW)
    })
    .unwrap();
    assert!(attempts.get() > 0 && caught.borrow().is_empty());
    assert_eq!(scratch.read("shared/f").unwrap(), b"new");
}

/// A crash leaves the staged file without the handle that keeps others off.
#[test]
fn tm_35_a_leftover_that_a_program_holds_does_not_keep_the_folder_shut() {
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.file(&hidden("tmp/t0"), b"left");
    scratch.dir(&hidden("tmp/t1"));
    let held = [
        hold(&scratch.at(&hidden("tmp/t0")), false, READ | WRITE).unwrap(),
        hold_dir(&scratch.at(&hidden("tmp/t1")), READ | WRITE).unwrap(),
    ];
    let (mut writer, settled) = Writer::open(root(&scratch), NOW).unwrap();
    assert_eq!(settled.left, 2);
    place(&mut writer, "f");
    drop(held);
    assert_eq!(writer.settle(NOW).unwrap().left, 0);
    assert!(Scratch::is_empty_at(&scratch.at(&hidden("tmp"))));
}

/// Who may only read a directory could otherwise keep all from being put in it,
/// and have each file that was to be replaced vanish from it.
#[test]
fn tm_35_a_held_directory_loses_no_file() {
    let scratch = Scratch::new();
    scratch.dir("d");
    scratch.file("d/f", b"old");
    let mut writer = writer(&scratch);
    let expect = entry(&writer.root, "d/f").unwrap();
    let mut new = staged(&mut writer, b"new").unwrap();
    let mut put = |writer: &mut Writer| {
        let placed = writer.put(&ip("d/f"), &mut new, ATTRIBUTES, Some(&expect), TRASH, NOW);
        placed.map(drop)
    };
    for shares in [READ, READ | MOVE] {
        let _held = hold_dir(&scratch.at("d"), shares).unwrap();
        let refused = put(&mut writer);
        assert!(matches!(refused, Err(WriteError::Io(_))), "{refused:?}");
        let refused = writer.remove(&ip("d/f"), &expect, TRASH, NOW);
        assert!(matches!(refused, Err(WriteError::Io(_))), "{refused:?}");
        let refused = writer.place_dir(&ip("d/f"), None, Some(&expect), TRASH, NOW);
        assert!(matches!(refused, Err(WriteError::Io(_))), "{refused:?}");
        assert_eq!(scratch.read("d/f").unwrap(), b"old");
    }
    // Nor once the change has begun.
    let at = scratch.at("d");
    let hook = move |op| {
        assert!(op != fault::Op::Rename || hold_dir(&at, READ).is_err());
        Ok(())
    };
    fault::with(hook, || put(&mut writer)).unwrap();
    assert_eq!(scratch.read("d/f").unwrap(), b"new");
}

/// As for a staged file.
#[test]
fn tm_35_no_program_holds_a_staged_directory_in_its_place() {
    let scratch = Scratch::new();
    scratch.dir("shared");
    let_everyone_in(&scratch.at("shared"));
    scratch.file("shared/f", b"old");
    let mut writer = writer(&scratch);
    let tmp = scratch.at(&hidden("tmp"));
    let caught = Rc::new(RefCell::new(Vec::new()));
    let kept = Rc::clone(&caught);
    let attempts = Rc::new(Cell::new(0));
    let count = Rc::clone(&attempts);
    let hook = move |op| {
        let staged = (0..3).map(|n| tmp.join(format!("t{n}")));
        for at in staged.filter(|at| op == fault::Op::Rename && Scratch::is_dir_at(at)) {
            count.set(count.get() + 1);
            kept.borrow_mut().extend(hold_dir(&at, READ | WRITE));
        }
        Ok(())
    };
    let expect = entry(&writer.root, "shared/f").unwrap();
    fault::with(hook, || {
        writer.make_dir(&ip("shared/d"), None).unwrap();
        let placed = writer.place_dir(&ip("shared/f"), None, Some(&expect), TRASH, NOW);
        placed.unwrap();
    });
    assert!(attempts.get() > 1 && caught.borrow().is_empty());
    assert!(scratch.is_dir("shared/d") && scratch.is_dir("shared/f"));
    assert!(Scratch::is_empty_at(&scratch.at(&hidden("tmp"))));
}

/// A deletion puts nothing in the directory, so it needs no right to; nor does a
/// new directory need the right to add files.
#[test]
fn a_file_is_deleted_where_none_may_be_added() {
    let scratch = Scratch::new();
    scratch.dir("d");
    scratch.file("d/f", b"old");
    let mut writer = writer(&scratch);
    icacls(&scratch.at("d"), &["/deny", "*S-1-1-0:(WD)"]);
    let expect = entry(&writer.root, "d/f").unwrap();
    let refused = writer.place_dir(&ip("d/f"), None, Some(&expect), TRASH, NOW);
    assert!(matches!(refused, Err(WriteError::Denied)), "{refused:?}");
    assert_eq!(scratch.read("d/f").unwrap(), b"old");
    writer.remove(&ip("d/f"), &expect, TRASH, NOW).unwrap();
    assert!(!Scratch::present(&scratch.at("d/f")));
    writer
        .place_dir(&ip("d/sub"), None, None, TRASH, NOW)
        .unwrap();
}
