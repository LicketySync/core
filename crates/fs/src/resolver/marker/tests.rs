// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What someone who can write in the folder, or knows its ID, can have taken for
//! its hidden directory, and what is made of the real one under another name.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::rc::Rc;

#[cfg(unix)]
use rustix::io::Errno;

use super::*;
use crate::name::{HIDDEN_DIR, IndexPath, NamePolicy};
use crate::resolver::fault;
#[cfg(windows)]
use crate::resolver::fault::Errno;
use crate::resolver::scratch::{DEVICE, MARK, OWN, Scratch, mark, marker, rewriting};
#[cfg(windows)]
use crate::resolver::windows::tests::{
    give_away, hold, icacls, is_file_mine_alone, let_everyone_in, let_only_the_owner_in,
};
use crate::scan::{Scan, Skip, scan};

const POLICY: NamePolicy = NamePolicy::native();

/// A marker's length.
const WHOLE: usize = 166;

fn open(s: &Scratch) -> Result<Root, OpenError> {
    Root::open(&s.root(), POLICY, &marker())
}

fn make(s: &Scratch) -> Result<Root, OpenError> {
    Root::mark(&s.root(), POLICY, &marker())
}

fn ip(path: &str) -> IndexPath {
    POLICY.index_path(path).unwrap()
}

fn scanned(s: &Scratch) -> Scan {
    scan(&open(s).unwrap(), &|_: &IndexPath, _| false).unwrap()
}

fn is_found(scan: &Scan, path: &str) -> bool {
    scan.found().any(|f| f.path.as_str() == path)
}

#[test]
fn a_root_is_bare_with_nothing_but_the_hidden_directory() {
    let s = Scratch::new();
    let root = make(&s).unwrap();
    assert!(root.is_bare().unwrap());
    // What is in the hidden directory counts for nothing.
    s.file(".licketysync/a", b"x");
    assert!(root.is_bare().unwrap());
    // Nor does one that a file system could take for it.
    #[cfg(unix)]
    {
        s.dir(".licketysync.");
        assert!(root.is_bare().unwrap());
        s.rename(".licketysync.", "../outside/other");
    }
    for name in ["a", ".a", ".licketysync2"] {
        s.file(name, b"");
        assert!(!root.is_bare().unwrap(), "{name}");
        s.remove(name);
        s.dir(name);
        assert!(!root.is_bare().unwrap(), "{name}/");
        s.rename(name, &format!("../outside/{name}"));
        assert!(root.is_bare().unwrap());
    }
}

/// A directory of the person's that someone gave the name, whose content and
/// modes must stay as they are.
#[test]
fn tm_35_a_planted_directory_is_left_as_it_is() {
    let id = "d1".repeat(32);
    let markers = [
        None,
        Some(String::new()),
        // What another folder's or another device's would hold, and what one who
        // knows the folder's ID can write.
        Some(mark().replace("d1", "09")),
        Some(mark().replace("b2", "09")),
        Some(mark().replace("c3", "09")),
        Some(mark().replace("b2", "00")),
        // Not as one is written here.
        Some(mark().replace("00\n", "0G\n")),
        Some(mark().replace("00\n", "0A\n")),
        Some(mark().replace(" 0", " +")),
        Some(mark().replace('\n', " ")),
        Some(format!("{}x", mark())),
        Some(id),
    ];
    for planted in markers {
        let s = Scratch::new();
        s.dir("docs/held");
        s.file("docs/held/h0", b"planted");
        s.file("docs/held/h0.note", b"planted.txt");
        if let Some(planted) = &planted {
            s.file("docs/folder", planted.as_bytes());
        }
        s.chmod("docs", 0o755);
        s.chmod("docs/held", 0o755);
        s.rename("docs", HIDDEN_DIR);
        let before = s.snapshot();
        for refused in [open(&s), make(&s)] {
            assert!(matches!(refused, Err(OpenError::Unmarked)), "{planted:?}");
        }
        assert_eq!(s.snapshot(), before, "{planted:?}");
        for dir in [HIDDEN_DIR, ".licketysync/held"] {
            assert!(cfg!(windows) || s.mode(dir) == 0o755, "{planted:?}");
        }
    }
}

#[test]
fn tm_35_opening_makes_nothing() {
    let s = Scratch::new();
    let refused = open(&s);
    assert!(matches!(&refused, Err(OpenError::Io(e)) if e.kind() == ErrorKind::NotFound));
    assert!(Scratch::is_empty_at(&s.root()));
    s.dir(HIDDEN_DIR);
    assert!(matches!(open(&s), Err(OpenError::Unmarked)));
    assert!(Scratch::is_empty_at(&s.at(HIDDEN_DIR)));
}

/// Who read the marker while the hidden directory was open to others could put
/// it in another directory of the person's.
#[test]
fn tm_35_a_marker_that_another_user_wrote_marks_nothing() {
    let s = Scratch::new();
    let root = make(&s).unwrap();
    s.dir(".licketysync/held");
    fault::make_foreign(Some(Scratch::inode(&s.at(MARK))));
    assert_eq!(root.tag().unwrap(), None);
    for refused in [open(&s), make(&s)] {
        assert!(matches!(refused, Err(OpenError::Unmarked)), "{refused:?}");
    }
    fault::make_foreign(None);
    open(&s).unwrap();
}

/// Others may put something in an empty one until it is this user's alone.
#[test]
fn tm_35_what_was_put_in_a_directory_as_it_was_marked_is_found() {
    let s = Scratch::new();
    s.dir(HIDDEN_DIR);
    let root = s.root();
    let hook = move |op| {
        if op == fault::Op::Narrow {
            Scratch::write_into_dirs(&root, "note", b"theirs");
        }
        Ok(())
    };
    let refused = fault::with(hook, || make(&s));
    assert!(matches!(refused, Err(OpenError::Unmarked)), "{refused:?}");
    assert!(!Scratch::present(&s.at(MARK)));
}

#[test]
fn a_marking_cut_short_is_done_again() {
    let whole = mark().into_bytes();
    let mut half = whole.clone();
    half[40..].fill(0);
    for left in [
        None,
        Some(vec![]),
        Some(whole[..40].to_vec()),
        Some(half),
        Some(vec![0; WHOLE]),
    ] {
        let s = Scratch::new();
        s.dir(HIDDEN_DIR);
        if let Some(left) = &left {
            s.file(".licketysync/folder.new", left);
        }
        assert!(matches!(open(&s), Err(OpenError::Unmarked)), "{left:?}");
        make(&s).unwrap();
        assert_eq!(s.read(MARK).unwrap(), whole, "{left:?}");
        assert!(!Scratch::present(&s.at(".licketysync/folder.new")));
        open(&s).unwrap();
    }
}

/// A marker not yet on the disk under its own name would be believed by the next
/// call, and a power cut then empty it for good.
#[test]
fn a_marker_has_its_name_only_once_it_is_on_the_disk() {
    use fault::{Change, Op};
    for refused in [Op::Create, Op::Write, Op::SyncFile, Op::Rename] {
        let s = Scratch::new();
        s.dir(HIDDEN_DIR);
        let refuse = move |op| {
            if op == refused {
                Err(Errno::IO)
            } else {
                Ok(())
            }
        };
        let failed = fault::with(refuse, || make(&s));
        assert!(matches!(failed, Err(OpenError::Io(_))), "{refused:?}");
        assert!(!Scratch::present(&s.at(MARK)), "{refused:?}");
        let changes = fault::recorded(|| drop(make(&s).unwrap()));
        let at = |found: &dyn Fn(&Change) -> bool| changes.iter().position(found).unwrap();
        let written = at(&|change| matches!(change, Change::Write { .. }));
        let flushed = at(&|change| matches!(change, Change::SyncFile { .. }));
        let named =
            at(&|change| matches!(change, Change::Move { to_name, .. } if to_name == "folder"));
        assert!(written < flushed && flushed < named, "{changes:?}");
        assert!(
            matches!(changes.last(), Some(Change::SyncDir { .. })),
            "{changes:?}"
        );
        assert_eq!(s.read(MARK).unwrap(), mark().as_bytes());
    }
}

/// The two tags, and what the file of the marker holds with each.
const TAGS: [Tag; 2] = [Tag([0; 16]), Tag([0xa7; 16])];

/// One that was never given.
const OTHER: Tag = Tag([9; 16]);

fn marked(tag: Tag) -> Vec<u8> {
    marker().with(tag).into_bytes()
}

#[test]
fn a_tag_is_changed_from_one_that_was_expected() {
    let s = Scratch::new();
    let root = make(&s).unwrap();
    let [old, new] = TAGS;
    assert_eq!(root.tag().unwrap(), Some(old));
    // Another's is evidence, and stays.
    assert!(!root.change_tag(OTHER, new).unwrap());
    assert!(!Scratch::present(&s.at(".licketysync/folder.new")));
    assert_eq!(s.read(MARK).unwrap(), marked(old));
    assert!(root.change_tag(old, new).unwrap());
    assert_eq!(s.read(MARK).unwrap(), marked(new));
    assert_eq!(root.tag().unwrap(), Some(new));
    // Asked again, as after an answer that was lost.
    assert!(root.change_tag(old, new).unwrap());
    // Whoever opens it, or marks it again, finds it as it is.
    for root in [open(&s), make(&s)] {
        assert_eq!(root.unwrap().tag().unwrap(), Some(new));
    }
    s.remove(MARK);
    assert_eq!(root.tag().unwrap(), None);
    assert!(!root.change_tag(new, old).unwrap());
    assert!(!Scratch::present(&s.at(MARK)));
}

/// Someone who could write there may have left it, or a power cut.
#[test]
fn a_tag_not_changed_to_the_end_is_changed_over_what_is_left() {
    let [old, new] = TAGS;
    for left in [
        None,
        Some(&b""[..]),
        Some(&[0; WHOLE]),
        Some(&marked(OTHER)),
    ] {
        let s = Scratch::new();
        make(&s).unwrap();
        match left {
            Some(left) => s.file(".licketysync/folder.new", left),
            None => s.dir(".licketysync/folder.new"),
        }
        let root = open(&s).unwrap();
        assert_eq!(root.tag().unwrap(), Some(old));
        assert!(root.change_tag(old, new).unwrap());
        assert_eq!(s.read(MARK).unwrap(), marked(new));
        assert!(!Scratch::present(&s.at(".licketysync/folder.new")));
    }
}

/// Else no tag could be changed for as long as it is there.
#[cfg(unix)]
#[test]
fn a_link_in_the_new_markers_place_is_removed_and_not_followed() {
    let s = Scratch::new();
    let root = make(&s).unwrap();
    let [old, new] = TAGS;
    s.file("a", b"mine");
    std::os::unix::fs::symlink(s.at("a"), s.at(".licketysync/folder.new")).unwrap();
    assert!(root.change_tag(old, new).unwrap());
    assert_eq!(s.read(MARK).unwrap(), marked(new));
    assert_eq!(s.read("a").unwrap(), b"mine");
}

/// Whichever call fails, and wherever the program is killed: the folder would
/// not be known again without a marker.
#[test]
fn a_change_of_tag_leaves_the_old_one_or_the_new_at_every_step() {
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    let [old, new] = TAGS;
    for killed in [false, true] {
        let mut step = 0;
        loop {
            let s = Scratch::new();
            let root = make(&s).unwrap();
            // What an earlier change left is removed on the way.
            s.file(".licketysync/folder.new", b"");
            let mut left = step;
            let hook = move |_| {
                if left > 0 {
                    left -= 1;
                    return Ok(());
                }
                if killed {
                    resume_unwind(Box::new("killed"));
                }
                Err(Errno::IO)
            };
            let done = catch_unwind(AssertUnwindSafe(|| {
                fault::with(hook, || root.change_tag(old, new))
            }));
            let found = s.read(MARK).unwrap();
            assert!(found == marked(old) || found == marked(new), "{step}");
            if matches!(done, Ok(Ok(true))) {
                assert_eq!(found, marked(new));
                assert!(step >= 5, "{step}");
                break;
            }
            assert_eq!(done.is_err(), killed, "{step}: {done:?}");
            assert!(root.change_tag(old, new).unwrap(), "{step}");
            assert_eq!(open(&s).unwrap().tag().unwrap(), Some(new), "{step}");
            step += 1;
        }
    }
}

/// Else a power cut could leave an empty file under the marker's name, or bring
/// the old tag back after the new one was believed to be there.
#[test]
fn a_new_tag_is_on_the_disk_before_its_name_and_the_name_before_the_answer() {
    use fault::Change;
    let s = Scratch::new();
    let root = make(&s).unwrap();
    let [old, new] = TAGS;
    let changes = fault::recorded(|| assert!(root.change_tag(old, new).unwrap()));
    let what: Vec<&str> = (changes.iter())
        .map(|change| match change {
            Change::Make { name, .. } if name == "folder.new" => "make",
            Change::Write {
                offset: 0, bytes, ..
            } if *bytes == marked(new) => "write",
            Change::SyncFile { .. } => "flush",
            Change::Move { name, to_name, .. } if name == "folder.new" && to_name == "folder" => {
                "move"
            }
            Change::SyncDir { .. } => "flush names",
            _ => "other",
        })
        .collect();
    assert_eq!(what, ["make", "write", "flush", "move", "flush names"]);
    // Asked again, it waits for the name once more: it may not be there yet.
    let changes = fault::recorded(|| assert!(root.change_tag(old, new).unwrap()));
    assert!(
        matches!(changes[..], [Change::SyncDir { .. }]),
        "{changes:?}"
    );
}

#[test]
fn a_tag_put_there_while_the_new_one_is_flushed_stays() {
    let s = Scratch::new();
    let root = make(&s).unwrap();
    let [old, new] = TAGS;
    let at = s.at(MARK);
    let hook = move |op| {
        if op == fault::Op::SyncFile {
            std::fs::write(&at, marked(OTHER)).unwrap();
        }
        Ok(())
    };
    assert!(!fault::with(hook, || root.change_tag(old, new)).unwrap());
    assert_eq!(s.read(MARK).unwrap(), marked(OTHER));
}

/// As a network or failing disk can answer.
#[test]
fn a_tag_changed_with_an_error_is_changed() {
    let s = Scratch::new();
    let root = make(&s).unwrap();
    let [old, new] = TAGS;
    for (blind, from, to) in [(false, old, new), (true, new, old)] {
        let late = fault::Late {
            nth: 0,
            errno: Errno::IO,
            blind,
        };
        let (done, was_late) = fault::answered_late(late, || root.change_tag(from, to));
        assert!(was_late);
        assert_eq!(done.is_err(), blind);
        assert_eq!(root.tag().unwrap(), Some(to));
        assert!(root.change_tag(from, to).unwrap());
    }
}

/// Its archive holds what the person deleted, which is not the folder's to
/// send.
#[test]
fn tm_35_an_earlier_hidden_directory_is_not_synced() {
    let s = Scratch::new();
    make(&s).unwrap();
    s.dir(".licketysync/archive");
    s.file(".licketysync/archive/secret", b"deleted");
    s.dir("d");
    s.rename(HIDDEN_DIR, "d/x");
    let root = make(&s).unwrap();
    for path in ["d/x/archive", "d/x"] {
        let refused = root.dir(&ip(path));
        assert!(
            matches!(refused, Err(ResolveError::HiddenDirectory)),
            "{path}"
        );
    }
    for way in [Create::No, Create::Directories] {
        let refused = root.parent(&ip("d/x/new"), way);
        assert!(matches!(refused, Err(ResolveError::HiddenDirectory)));
    }
    // Nor is it changed as the last name of a path.
    let (d, x) = root.parent(&ip("d/x"), Create::No).unwrap();
    let there = d.stat(&x).unwrap().unwrap();
    let refused = d.change_dir_mode(&x, &there, 0o777, root.marker());
    assert!(matches!(refused, Err(ResolveError::HiddenDirectory)));
    let refused = d.refuse_nested(&x, root.marker());
    assert!(matches!(refused, Err(ResolveError::HiddenDirectory)));
    assert!(cfg!(windows) || s.mode("d/x") == 0o700);
    let scan = scanned(&s);
    assert!(!scan.found().any(|f| f.path.as_str().starts_with("d/x/")));
    let [skipped] = scan.skipped() else {
        panic!("{:?}", scan.skipped());
    };
    assert!(matches!(skipped.why, Skip::HiddenDirectory), "{skipped:?}");
    // Nor is what is in it taken for deleted.
    assert!(!scan.absent(&ip("d/x/archive")));
}

/// Windows lets anyone who can write in both folders move it from one to the
/// other.
#[test]
fn tm_35_another_folders_hidden_directory_is_not_synced() {
    let (s, other) = (Scratch::new(), Scratch::new());
    let theirs = Marker::new(FolderId([9; 32]), DEVICE, [9; 16]);
    Root::mark(&other.root(), POLICY, &theirs).unwrap();
    make(&s).unwrap();
    Scratch::rename_paths(&other.at(HIDDEN_DIR), &s.at("x"));
    let refused = open(&s).unwrap().dir(&ip("x"));
    assert!(matches!(refused, Err(ResolveError::HiddenDirectory)));
    // It is none of this folder's all the same.
    Scratch::rename_paths(&s.at(HIDDEN_DIR), &other.at("y"));
    s.rename("x", HIDDEN_DIR);
    assert!(matches!(open(&s), Err(OpenError::Unmarked)));
}

/// Or a peer, or anyone who may write there, could keep a directory from being
/// synced.
#[test]
fn a_file_of_the_markers_name_hides_no_directory() {
    let s = Scratch::new();
    make(&s).unwrap();
    let files = [
        ("a", "d1".repeat(32)),
        ("b", mark().replace("c3", "00")),
        ("c", mark()[..WHOLE - 1].to_owned()),
        ("d", format!("{}\n", mark())),
        ("e", mark().replacen('1', "2", 1)),
    ];
    for (dir, content) in &files {
        s.dir(dir);
        s.file(&format!("{dir}/folder"), content.as_bytes());
    }
    // A directory of that name, and one that this user may not read.
    s.dir("g/folder");
    s.dir("f");
    s.file("f/folder", mark().as_bytes());
    s.chmod("f/folder", 0);
    // Nor is what is no file at all.
    #[cfg(unix)]
    let _special = {
        s.dir("h");
        s.special("h/folder")
    };
    #[cfg(unix)]
    open(&s).unwrap().dir(&ip("h")).unwrap();
    let scan = scanned(&s);
    let unread = cfg!(unix) && std::fs::File::open(s.at("f/folder")).is_err();
    for dir in ["a", "b", "c", "d", "e", "g"]
        .into_iter()
        .chain(unread.then_some("f"))
    {
        assert!(is_found(&scan, &format!("{dir}/folder")), "{dir}");
    }
}

/// What may pass is not taken for another's directory, nor for one that is to
/// be synced.
#[test]
fn a_marker_that_cannot_be_read_now_is_an_error() {
    let busy = || ResolveError::Io(ErrorKind::ResourceBusy.into());
    assert!(matches!(unread(busy()), OpenError::Io(_)));
    assert!(matches!(unread(ResolveError::Symlink), OpenError::Unmarked));
    #[cfg(windows)]
    {
        let s = Scratch::new();
        make(&s).unwrap();
        s.rename(HIDDEN_DIR, "x");
        let root = make(&s).unwrap();
        let held = [hold(&s.at(MARK), true, 0), hold(&s.at("x/folder"), true, 0)];
        assert!(held.iter().all(Result::is_ok));
        assert!(matches!(open(&s), Err(OpenError::Io(_))));
        assert!(matches!(root.dir(&ip("x")), Err(ResolveError::Io(_))));
        // Unless anyone could have made it, as a peer's file.
        s.dir("shared");
        let_everyone_in(&s.at("shared"));
        s.file("shared/folder", &[b'x'; WHOLE]);
        let _held = hold(&s.at("shared/folder"), true, 0).unwrap();
        root.dir(&ip("shared")).unwrap();
    }
}

#[test]
fn tm_6_a_marker_prints_neither_the_folder_nor_the_value() {
    assert_eq!(format!("{:?}", marker()), "Marker { .. }");
}

#[test]
fn a_marker_holds_the_folder_and_the_values() {
    let device = std::array::from_fn(|i| u8::try_from(i).unwrap());
    let made = Marker::new(FolderId([0xd1; 32]), device, OWN);
    let (folder, own) = ("d1".repeat(32), "b2".repeat(16));
    let device = "000102030405060708090a0b0c0d0e0f";
    let tag = "0f".repeat(16);
    let whole = made.with(Tag([0x0f; 16]));
    assert_eq!(whole, format!("1 {folder} {device} {own} {tag}\n"));
    assert_eq!(whole.len() as u64, LENGTH);
    assert_eq!(made.text[FORMAT], *"1 ");
    assert_eq!(made.text[DEVICE_AT], *format!(" {device} "));
    assert_eq!(marker().with(Tag::default()), mark());
}

/// Whoever may write a file of the marker's name and size could change it all the
/// time, and keep the directory from being used. This user's own is waited for: it
/// may be the marker of a renamed hidden directory.
#[test]
fn tm_35_a_file_that_keeps_changing_closes_no_directory() {
    let s = Scratch::new();
    let root = make(&s).unwrap();
    for dir in ["shared", "mine", "foreign"] {
        s.dir(dir);
        #[cfg(windows)]
        if dir == "shared" {
            let_everyone_in(&s.at(dir));
        } else {
            let_only_the_owner_in(&s.at(dir));
        }
        let path = format!("{dir}/folder");
        s.file(&path, &[b'x'; WHOLE]);
        s.chmod(&path, if dir == "shared" { 0o664 } else { 0o644 });
        #[cfg(unix)]
        if dir == "foreign" {
            let meta = std::fs::metadata(s.at(&path)).unwrap();
            fault::make_foreign(Some(std::os::unix::fs::MetadataExt::ino(&meta)));
        }
        #[cfg(windows)]
        if dir == "foreign" {
            give_away(&s.at(&path));
        }
        let entered = fault::while_read(rewriting(&s.at(&path)), || root.dir(&ip(dir)));
        if dir == "mine" {
            assert!(matches!(entered, Err(ResolveError::Io(_))), "{entered:?}");
        } else {
            entered.unwrap();
        }
    }
    #[cfg(unix)]
    fault::make_foreign(None);
}

/// Else the directory it was in would read as gone, and all in it as deleted.
#[test]
fn a_marker_gone_since_is_none() {
    let s = Scratch::new();
    let root = make(&s).unwrap();
    s.dir("d");
    #[cfg(windows)]
    let_only_the_owner_in(&s.at("d"));
    let dir = root.dir(&ip("d")).unwrap();
    let name = Marker::name(&dir).unwrap();
    assert!(dir.is_open_to_others(&name).unwrap());
    s.file("d/folder", &[b'x'; WHOLE]);
    let s = Rc::new(s);
    let there = Rc::clone(&s);
    let hook = move || there.remove("d/folder");
    fault::while_read(hook, || root.dir(&ip("d"))).unwrap();
    s.file("d/folder", b"x");
    s.chmod("d/folder", 0o644);
    assert!(!dir.is_open_to_others(&name).unwrap());
    for mode in [0o620, 0o602] {
        s.chmod("d/folder", mode);
        #[cfg(windows)]
        let_everyone_in(&s.at("d/folder"));
        assert!(dir.is_open_to_others(&name).unwrap());
    }
    let hidden = root.hidden_dir().unwrap();
    assert!(!hidden.is_open_to_others(&name).unwrap());
    std::fs::hard_link(s.at(MARK), s.at("backup")).unwrap();
    assert!(!hidden.is_open_to_others(&name).unwrap());
}

/// What narrows it leaves it as one that others could have written, and such a
/// one that cannot be read is no marker.
#[test]
#[cfg(windows)]
fn a_marker_once_open_to_others_still_marks_when_renamed() {
    let s = Scratch::new();
    make(&s).unwrap();
    let_everyone_in(&s.at(HIDDEN_DIR));
    open(&s).unwrap();
    s.rename(HIDDEN_DIR, "x");
    let root = make(&s).unwrap();
    // Nor when it is narrowed later.
    let_everyone_in(&s.at(HIDDEN_DIR));
    root.hidden_dir().unwrap();
    s.rename(HIDDEN_DIR, "y");
    let root = make(&s).unwrap();
    for dir in ["x", "y"] {
        let _held = hold(&s.at(&format!("{dir}/folder")), false, 0).unwrap();
        assert!(matches!(root.dir(&ip(dir)), Err(ResolveError::Io(_))));
    }
}

/// It can be a link to another of the person's files.
#[test]
#[cfg(windows)]
fn only_a_marker_is_closed_to_others() {
    let s = Scratch::new();
    let root = make(&s).unwrap();
    let hidden = root.hidden_dir().unwrap();
    s.file("shared", &[b'x'; WHOLE]);
    let_everyone_in(&s.at("shared"));
    assert!(!is_file_mine_alone(&s.at("shared")));
    std::fs::remove_file(s.at(MARK)).unwrap();
    std::fs::hard_link(s.at("shared"), s.at(MARK)).unwrap();
    marker().close(&hidden);
    assert!(!is_file_mine_alone(&s.at("shared")));
    // Nor is another file that has this one name.
    std::fs::remove_file(s.at(MARK)).unwrap();
    s.file(MARK, &[b'x'; WHOLE]);
    let_everyone_in(&s.at(MARK));
    marker().close(&hidden);
    assert!(!is_file_mine_alone(&s.at(MARK)));
}

/// Others can bring both about, and neither may close the directory.
#[test]
#[cfg(windows)]
fn a_file_that_does_not_tell_who_may_write_it_counts_as_open_to_others() {
    use std::os::windows::fs::OpenOptionsExt as _;
    let s = Scratch::new();
    let root = make(&s).unwrap();
    for dir in ["denied", "going"] {
        s.dir(dir);
        s.file(&format!("{dir}/folder"), &[b'x'; WHOLE]);
    }
    // The owner's right to read the list, which no other entry takes away.
    let denied = s.at("denied").join("folder");
    icacls(&denied, &["/deny", "*S-1-3-4:(RC)"]);
    let going = s.at("going").join("folder");
    let _held = std::fs::File::open(&going).unwrap();
    // `DELETE`, and `FILE_FLAG_DELETE_ON_CLOSE`.
    let remove = std::fs::OpenOptions::new()
        .access_mode(0x0001_0000)
        .custom_flags(0x0400_0000)
        .open(&going)
        .unwrap();
    drop(remove);
    for dir in ["denied", "going"] {
        let dir = root.dir(&ip(dir)).unwrap();
        let name = Marker::name(&dir).unwrap();
        assert!(dir.is_open_to_others(&name).unwrap());
    }
}

#[cfg(unix)]
fn unmark(s: &Scratch) -> Result<bool, OpenError> {
    let dir = Root::open_root(&s.root()).unwrap();
    Root::unmark(&dir, POLICY, &marker())
}

#[cfg(unix)]
#[test]
fn a_directory_that_is_unmarked_is_as_it_was() {
    let s = Scratch::new();
    s.file("a", b"mine");
    s.dir("d");
    let before = s.snapshot();
    // None there yet.
    assert!(unmark(&s).unwrap());
    let root = make(&s).unwrap();
    // With any tag.
    assert!(root.change_tag(TAGS[0], TAGS[1]).unwrap());
    for _ in 0..2 {
        assert!(unmark(&s).unwrap());
        assert_eq!(s.snapshot(), before);
    }
    make(&s).unwrap();
}

/// An archive is the person's.
#[cfg(unix)]
#[test]
fn a_hidden_directory_that_holds_more_is_not_removed() {
    for more in ["held/a", "a", "folder2"] {
        let s = Scratch::new();
        make(&s).unwrap();
        if more.contains('/') {
            s.dir(".licketysync/held");
        }
        s.file(&format!(".licketysync/{more}"), b"older");
        s.file(".licketysync/folder.new", b"");
        let before = s.snapshot();
        assert!(!unmark(&s).unwrap(), "{more}");
        assert_eq!(s.snapshot(), before, "{more}");
    }
}

#[cfg(unix)]
#[test]
fn tm_35_only_this_folders_own_marker_is_removed() {
    let others = [
        ("folder", mark().replace("d1", "09")),
        ("folder", mark().replace("b2", "09")),
        ("folder", mark().replace("c3", "09")),
        ("folder", String::new()),
        // No marker, whole or cut short.
        ("folder.new", "theirs".to_owned()),
        ("folder.new", "1 theirs".to_owned()),
        ("folder.new", mark().replace("d1", "D1")),
        ("folder.new", mark().replacen('1', "2", 1)),
        ("folder.new", format!("{}x", mark())),
        ("note", "theirs".to_owned()),
    ];
    for (name, text) in others {
        let s = Scratch::new();
        s.dir(HIDDEN_DIR);
        s.file(&format!(".licketysync/{name}"), text.as_bytes());
        let before = s.snapshot();
        assert!(!unmark(&s).unwrap(), "{name} {text}");
        assert!(matches!(make(&s), Err(OpenError::Unmarked)));
        assert_eq!(s.snapshot(), before, "{name} {text}");
    }
    let s = Scratch::new();
    make(&s).unwrap();
    fault::make_foreign(Some(Scratch::inode(&s.at(MARK))));
    assert!(!unmark(&s).unwrap());
    fault::make_foreign(None);
    assert!(Scratch::present(&s.at(MARK)));
    // Nor is anything reached through a link.
    let s = Scratch::new();
    s.dir("real");
    s.file("real/folder", mark().as_bytes());
    s.link(HIDDEN_DIR, &s.at("real"));
    assert!(matches!(unmark(&s), Err(OpenError::Hidden)));
    assert!(Scratch::present(&s.at("real/folder")));
}

/// Else an older marker's end could take a new one along.
#[cfg(unix)]
#[test]
fn a_folder_in_use_is_neither_marked_nor_unmarked() {
    let busy = |e: &OpenError| matches!(e, OpenError::Io(e) if e.kind() == ErrorKind::ResourceBusy);
    let s = Scratch::new();
    let root = make(&s).unwrap();
    let lock = root.lock().unwrap().unwrap();
    assert!(unmark(&s).is_err_and(|e| busy(&e)));
    // One that has its marker is opened all the same.
    make(&s).unwrap();
    assert_eq!(s.read(MARK).unwrap(), mark().as_bytes());
    s.remove(MARK);
    assert!(make(&s).is_err_and(|e| busy(&e)));
    assert!(!Scratch::present(&s.at(MARK)));
    drop(lock);
    make(&s).unwrap();
    assert!(unmark(&s).unwrap());
}

/// By a power cut too, which can leave any part of it as zeros. The next folder
/// there may be another, and its marker goes in.
#[cfg(unix)]
#[test]
fn what_a_marking_cut_short_left_is_removed_or_marked() {
    let other = Marker::new(FolderId([0xa9; 32]), [0xf0; 16], [7; 16]);
    let whole = other.with(OTHER);
    let mut holes = whole.clone().into_bytes();
    holes[30..90].fill(0);
    let parts = [0, 1, 40, WHOLE].map(|length| whole.as_bytes()[..length].to_vec());
    for left in parts.into_iter().chain([holes]).map(Some).chain([None]) {
        for goes in [true, false] {
            let s = Scratch::new();
            s.dir(HIDDEN_DIR);
            if let Some(left) = &left {
                s.file(".licketysync/folder.new", left);
            }
            if goes {
                assert!(unmark(&s).unwrap(), "{left:?}");
                assert!(Scratch::is_empty_at(&s.root()), "{left:?}");
            } else {
                make(&s).unwrap();
                assert_eq!(s.read(MARK).unwrap(), mark().as_bytes(), "{left:?}");
            }
        }
    }
}

/// At every step, by an error or a crash.
#[cfg(unix)]
#[test]
fn an_unmarking_cut_short_is_done_again() {
    // The unfinished marker, the marker, the directory, a flush.
    for step in 0..4 {
        let s = Scratch::new();
        make(&s).unwrap();
        s.file(".licketysync/folder.new", &marked(OTHER));
        let mut left = step;
        let refuse = move |_| {
            left -= 1;
            if left < 0 { Err(Errno::IO) } else { Ok(()) }
        };
        assert!(fault::with(refuse, || unmark(&s)).is_err(), "{step}");
        assert!(unmark(&s).unwrap(), "{step}");
        assert!(Scratch::is_empty_at(&s.root()), "{step}");
    }
}

#[cfg(unix)]
#[test]
fn this_devices_marker_is_known_whatever_its_folder() {
    let s = Scratch::new();
    let known = |device| {
        let dir = Root::open_root(&s.root()).unwrap();
        Root::marked(&dir, POLICY, device).unwrap()
    };
    assert_eq!(known(DEVICE), None);
    s.dir(HIDDEN_DIR);
    assert_eq!(known(DEVICE), None);
    let other = Marker::new(FolderId(rising()), DEVICE, rising());
    let root = Root::mark(&s.root(), POLICY, &other).unwrap();
    assert!(root.change_tag(TAGS[0], TAGS[1]).unwrap());
    assert_eq!(known(DEVICE), Some(other.clone()));
    assert_eq!(known(DEVICE).unwrap().folder(), FolderId(rising()));
    assert_eq!(known([9; 16]), None);
    fault::make_foreign(Some(Scratch::inode(&s.at(MARK))));
    assert_eq!(known(DEVICE), None);
    fault::make_foreign(None);
    // Not as it is written.
    let whole = String::from_utf8(s.read(MARK).unwrap()).unwrap();
    for (from, to) in [("1 ", "2 "), (" ", "+"), ("0a0b", "0A0B"), ("0a", "\u{e9}")] {
        s.remove(MARK);
        s.file(MARK, whole.replace(from, to).as_bytes());
        assert_eq!(known(DEVICE), None, "{from}");
    }
}

/// Bytes that are all different.
#[cfg(unix)]
fn rising<const N: usize>() -> [u8; N] {
    std::array::from_fn(|at| u8::try_from(at).unwrap())
}
