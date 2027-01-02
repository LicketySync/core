// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What keeps a folder closed though it is there, what a directory must not be
//! to become one, and the folder in which nothing is left.

use std::io::{BufRead as _, BufReader, Write as _};

use super::*;
use crate::resolver::tests::start_again;

fn ip(path: &str) -> IndexPath {
    POLICY.index_path(path).unwrap()
}

fn file(path: &str) -> Barred {
    Barred::IgnoreFile(ip(path))
}

/// Puts a file at `path` in the directories it needs.
fn put(scratch: &Scratch, path: &str, content: &[u8]) {
    Scratch::save(&scratch.at(path), content);
}

/// All that `disk` says now.
fn heard(disk: &mut FolderDisk) -> Vec<DiskEvent> {
    std::iter::from_fn(|| disk.poll()).collect()
}

fn stands_as(event: &DiskEvent, trouble: Option<Trouble>) -> bool {
    matches!(event, DiskEvent::Folder { trouble: t, .. } if *t == trouble)
}

fn list(dir: Option<&str>, deep: bool) -> Action {
    Action::List {
        dir: dir.map(Into::into),
        deep,
        after: None,
        max: 9,
    }
}

#[test]
fn a_folder_in_use_is_left_alone_until_it_is_free() {
    let mut files = holding(&["a"]);
    let mut second = disk_at(files.scratch.root());
    // It would put that back beneath the first.
    hold(&files, "b");
    for _ in 0..2 {
        let said = heard(&mut second);
        assert!(said.iter().all(|e| stands_as(e, Some(Trouble::InUse))));
        assert_eq!(second.barred(), Some(&Barred::InUse));
        assert!(second.open.is_none());
        let _ = second.scan(&Area::WHOLE);
    }
    assert_eq!(files.scratch.read("b"), None);
    assert!(matches!(files.look("a"), Outcome::Seen(Seen::Here(_))));

    let Files { scratch, disk, .. } = files;
    drop(disk);
    let _ = second.scan(&Area::WHOLE);
    let said = heard(&mut second);
    assert!(stands_as(&said[0], None), "{said:?}");
    assert_eq!(second.barred(), None);
    assert_eq!(scratch.read("b").unwrap(), b"held");
}

#[test]
fn a_folder_gone_while_in_use_says_so() {
    let files = holding(&["a"]);
    let mut second = disk_at(files.scratch.root());
    heard(&mut second);
    files.scratch.remove(MARK);
    let _ = second.scan(&Area::WHOLE);
    assert_eq!(second.barred(), None);
    assert_eq!(second.trouble, Some(Trouble::Gone));
}

const HOLDS: &str = "LICKETYSYNC_FS_TEST_HOLDS";

#[test]
fn a_folder_is_free_once_the_process_that_used_it_was_killed() {
    const OPEN: &str = "it has the folder open";
    if let Some(path) = std::env::var_os(HOLDS) {
        let mut disk = disk_at(path.into());
        let _ = disk.scan(&Area::WHOLE);
        assert!(disk.open.is_some());
        writeln!(std::io::stderr(), "\n{OPEN}").unwrap();
        // Until it is killed, or the test that started it ends.
        std::io::stdin().read_line(&mut String::new()).unwrap();
        return;
    }
    let files = Files::new();
    let Files {
        scratch, mut disk, ..
    } = files;
    let name = "disk::tests::closed::a_folder_is_free_once_the_process_that_used_it_was_killed";
    let mut child = start_again(name, HOLDS, &scratch.root());
    let said = BufReader::new(child.stderr.take().unwrap());
    let mut said = said.lines().map(Result::unwrap);
    assert!(said.any(|line| line == OPEN));
    let _ = disk.scan(&Area::WHOLE);
    assert_eq!(disk.barred(), Some(&Barred::InUse));
    child.kill().unwrap();
    child.wait().unwrap();
    let _ = disk.scan(&Area::WHOLE);
    assert_eq!((disk.barred(), disk.trouble), (None, None));
}

#[test]
fn a_folder_with_an_ignore_file_stays_closed_until_that_is_gone() {
    for path in [".syncignore", "d/e/.syncignore"] {
        let mut files = Files::new();
        put(&files.scratch, "a", b"one");
        put(&files.scratch, path, b"secret");
        Scratch::make_dir_at(&files.scratch.at(".licketysync/held"));
        hold(&files, "b");
        // Requests that came first do not get in before the scan.
        let look = Request {
            folder: FOLDER,
            action: Action::Look { path: "a".into() },
        };
        files.disk.ask(Ticket(1), look);
        let said = heard(&mut files.disk);
        assert!(stands_as(&said[0], Some(Trouble::IgnoreFile)), "{said:?}");
        let ticket = Ticket(1);
        let outcome = LATER_GONE;
        assert_eq!(said[1..], [DiskEvent::Answer { ticket, outcome }]);
        assert_eq!(files.disk.barred(), Some(&file(path)));
        assert_eq!(files.news(), []);

        files.scratch.remove(path);
        let told = files.reports();
        assert!(is_here(told.get("a")) && is_here(told.get("b")));
        assert!(!told.contains_key(path));
        assert_eq!(files.disk.barred(), None);
    }
}

/// Else each look for it would put things right and scan the whole folder.
#[test]
fn a_closed_folder_is_scanned_only_once_its_ignore_file_is_gone() {
    let mut files = Files::new();
    put(&files.scratch, "d/e/a", b"one");
    put(&files.scratch, ".syncignore", b"");
    files.news();
    let before = fault::steps();
    files.news();
    assert_eq!(fault::steps(), before);
}

#[test]
fn an_ignore_file_closes_an_open_folder_however_it_is_found() {
    const PATH: &str = "d/.syncignore";
    type Find = fn(&mut Files);
    let ways: [Find; 7] = [
        |files| {
            let _ = files.disk.scan(&Area::WHOLE);
        },
        |files| {
            let scan = files.disk.scan(&Area::listing(Some(ip("d"))));
            assert!(matches!(scan, Err(ResolveError::RootChanged)), "{scan:?}");
        },
        |files| assert_eq!(files.get(list(None, true)), LATER_GONE),
        |files| assert_eq!(files.get(list(Some("d"), false)), LATER_GONE),
        |files| assert_eq!(files.look(PATH), LATER_GONE),
        |files| assert_eq!(files.read(PATH, Stamp([0; 48])), LATER_GONE),
        // An event that names it, before any scan.
        |files| {
            files.disk.event(&ip(PATH));
            assert_eq!(files.answer(), None);
        },
    ];
    for (n, find) in ways.into_iter().enumerate() {
        let mut files = holding(&["d/a", "b"]);
        files.heard.clear();
        put(&files.scratch, PATH, b"*.key");
        put(&files.scratch, "c", b"new");
        find(&mut files);
        assert_eq!(files.disk.barred(), Some(&file(PATH)), "{n}");
        files.heard.extend(heard(&mut files.disk));
        let [event] = &files.heard[..] else {
            panic!("{n}: {:?}", files.heard);
        };
        assert!(stands_as(event, Some(Trouble::IgnoreFile)), "{n}");
        assert_eq!(files.look("b"), LATER_GONE);
        files.heard.clear();
        // Then everything is told anew.
        files.scratch.remove(PATH);
        let told = files.reports();
        assert_eq!(
            told.values().filter(|&s| is_here(Some(s))).count(),
            4,
            "{n}"
        );
    }
}

#[test]
fn what_is_no_ignore_file_closes_nothing() {
    let mut files = Files::new();
    put(&files.scratch, ".syncignore/a", b"in a directory");
    put(&files.scratch, "d.syncignore", b"");
    put(&files.scratch, ".syncignore2", b"");
    // One that cannot be listed.
    Scratch::make_dir_at(&files.scratch.at("e/.syncignore"));
    files.scratch.chmod("e/.syncignore", 0);
    // Another folder's own.
    Scratch::make_dir_at(&files.scratch.at("other/.licketysync"));
    put(&files.scratch, "other/.syncignore", b"");
    let told = files.reports();
    for path in [".syncignore", ".syncignore/a", "d.syncignore"] {
        assert!(is_here(told.get(path)), "{path}");
    }
    // Nor is another folder's root of that name.
    Scratch::make_dir_at(&files.scratch.at("d/.syncignore/.licketysync"));
    let _ = files.disk.scan(&Area::WHOLE);
    let _ = files.disk.scan(&Area::listing(Some(ip("d"))));
    assert_eq!(files.disk.barred(), None);
    assert!(is_here(Some(&Seen::Here(
        match files.look(".syncignore") {
            Outcome::Seen(Seen::Here(found)) => found,
            other => panic!("{other:?}"),
        }
    ))));
    assert_eq!(files.disk.barred(), None);
}

/// Its own event may come after that of a file it leaves out.
#[test]
fn an_ignore_file_above_what_is_scanned_closes_the_folder() {
    for path in [".syncignore", "d/.syncignore"] {
        for listed in [false, true] {
            let mut files = holding(&["d/e/a"]);
            put(&files.scratch, path, b"*.key");
            put(&files.scratch, "d/e/b.key", b"secret");
            files.heard.clear();
            if listed {
                assert_eq!(files.get(list(Some("d/e"), false)), LATER_GONE);
            } else {
                let _ = files.disk.scan(&Area::listing(Some(ip("d/e"))));
            }
            assert_eq!(files.disk.barred(), Some(&file(path)));
            files.heard.extend(heard(&mut files.disk));
            assert!(
                files
                    .heard
                    .iter()
                    .all(|e| stands_as(e, Some(Trouble::IgnoreFile)))
            );
        }
    }
}

/// It is made after its directory was listed, and the file after it.
#[test]
fn an_ignore_file_made_during_a_scan_closes_the_folder() {
    for path in [".syncignore", "d/.syncignore", "d/e/.syncignore"] {
        let files = holding(&["d/e/a"]);
        let root = &files.disk.open.as_ref().unwrap().root;
        let made = std::cell::Cell::new(false);
        let during = |at: &IndexPath, _| {
            if at.as_str() == "d/e/a" && !made.replace(true) {
                put(&files.scratch, path, b"*.key");
                put(&files.scratch, "d/e/f/b.key", b"secret");
            }
            false
        };
        let whole = scan_area(root, &Area::WHOLE, &during).unwrap();
        assert!(whole.entry(path).is_none());
        assert_eq!(rules::of_scan(root, &Area::WHOLE, &whole), Some(file(path)));
    }
}

/// Files may be back by the time the engine hears what was found.
#[test]
fn a_folder_was_bare_if_a_scan_or_a_listing_found_nothing() {
    for listed in [false, true] {
        let mut files = holding(&["a"]);
        files.scratch.remove("a");
        let back = files.scratch.at("a");
        // At the look for an ignore file, which follows the scan.
        let hook = move || {
            Scratch::save(&back, b"back");
            false
        };
        fault::at_rules(hook, || {
            if listed {
                let got = files.get(list(None, true));
                assert!(matches!(&got, Outcome::Listed(page) if page.found.is_empty()));
            } else {
                let _ = files.disk.scan(&Area::WHOLE);
            }
        });
        assert!(files.disk.is_bare(), "{listed}");
        files.stamp("a");
        assert!(!files.disk.is_bare());
    }
}

fn unchecked(path: &str) -> Barred {
    Barred::Unchecked(ip(path))
}

/// Runs `body` with every look for an ignore file failing after the first `good`.
fn looks_fail<T>(mut good: usize, body: impl FnOnce() -> T) -> T {
    let fails = move || {
        let fails = good == 0;
        good = good.saturating_sub(1);
        fails
    };
    fault::at_rules(fails, body)
}

/// Nothing says then that there is none; the person sees where.
#[test]
fn a_folder_is_closed_while_a_look_for_an_ignore_file_fails() {
    let mut files = holding(&["d/a"]);
    put(&files.scratch, "d/b", b"");
    let below = Area::listing(Some(ip("d")));
    // At the root, on the way, or in a directory listed.
    let table = [
        (0, &below, ".syncignore"),
        (1, &below, "d/.syncignore"),
        (1, &Area::WHOLE, "d/.syncignore"),
    ];
    for (good, area, path) in table {
        looks_fail(good, || {
            let _ = files.disk.scan(area);
            assert_eq!(files.disk.barred(), Some(&unchecked(path)));
        });
        let _ = looks_fail(0, || files.disk.scan(&Area::WHOLE));
        assert_eq!(files.disk.barred(), Some(&unchecked(path)));
        assert!(files.disk.open.is_none());
        assert_eq!(files.trouble(), [Some(Trouble::Unchecked), None]);
    }
    // One that is gone meanwhile is that, and no more.
    for listed in [false, true] {
        let (hidden, away) = (
            files.scratch.at(HIDDEN_DIR),
            files.scratch.outside().join("away"),
        );
        let (from, to) = (hidden.clone(), away.clone());
        let hook = move || {
            Scratch::rename_paths(&from, &to);
            true
        };
        fault::at_rules(hook, || {
            if listed {
                assert_eq!(files.get(list(None, true)), LATER_GONE);
            } else {
                let _ = files.disk.scan(&Area::WHOLE);
            }
        });
        assert_eq!(files.disk.barred(), None, "{listed}");
        Scratch::rename_paths(&away, &hidden);
        assert_eq!(files.trouble(), [Some(Trouble::Gone), None]);
    }
    // Where an event names one.
    files.disk.event(&ip("d/.syncignore"));
    looks_fail(0, || assert_eq!(files.answer(), None));
    assert_eq!(files.disk.barred(), Some(&unchecked("d/.syncignore")));
    let _ = files.disk.scan(&Area::WHOLE);
    assert_eq!(files.disk.barred(), None);

    let other = Scratch::new();
    let refused = looks_fail(0, || FolderDisk::mark(&marker(), &other.root(), POLICY));
    assert!(matches!(refused, Err(OpenError::Io(_))), "{refused:?}");
}

#[test]
fn an_ignore_file_may_be_above_where_the_way_down_ends() {
    let files = holding(&["d/a"]);
    let root = &files.disk.open.as_ref().unwrap().root;
    // Too long a path for one there.
    let long = vec!["d"; 2045].join("/");
    assert!(POLICY.index_path(&long).is_ok());
    assert_eq!(rules::over(root, &long), None);
    put(&files.scratch, "d/.syncignore", b"");
    assert_eq!(rules::over(root, &long), Some(file("d/.syncignore")));
    files.scratch.remove("d/.syncignore");
    // The hidden directory goes once the root was looked at: a way down that
    // fails.
    let (from, to) = (
        files.scratch.at(HIDDEN_DIR),
        files.scratch.outside().join("hidden"),
    );
    let mut moved = false;
    let hook = move || {
        if !std::mem::replace(&mut moved, true) {
            Scratch::rename_paths(&from, &to);
        }
        false
    };
    let over = fault::at_rules(hook, || rules::over(root, "d"));
    assert_eq!(over, Some(unchecked("d/.syncignore")));
    assert_eq!(rules::over(root, "d"), Some(unchecked(".syncignore")));
    assert_eq!(
        rules::at(root, &ip("d/.syncignore")),
        Some(unchecked("d/.syncignore"))
    );
}

/// Where case is ignored, `.SyncIgnore` is there by this name too.
#[test]
fn a_file_of_another_name_is_no_ignore_file() {
    let files = holding(&["a"]);
    let root = &files.disk.open.as_ref().unwrap().root;
    put(&files.scratch, ".syncignore", b"");
    fault::make_alias(Some(".syncignore"));
    let there = rules::at(root, &ip(".syncignore"));
    fault::make_alias(None);
    assert_eq!(there, None);
    assert_eq!(rules::at(root, &ip("a")), None);
}

/// Nothing beneath one is told either.
#[test]
fn a_directory_whose_permissions_forbid_a_look_does_not_close_the_folder() {
    if as_root() {
        // Root looks anyway.
        return;
    }
    for mode in [0, 0o300, 0o600] {
        let mut files = holding(&["d/a", "b"]);
        put(&files.scratch, "c", b"");
        files.scratch.chmod("d", mode);
        let _ = files.disk.scan(&Area::listing(Some(ip("d"))));
        let listed = files.disk.barred().cloned();
        let _ = files.disk.scan(&Area::WHOLE);
        let whole = files.disk.barred().cloned();
        let told = files.reports();
        files.scratch.chmod("d", 0o700);
        assert_eq!((listed, whole), (None, None), "{mode:o}");
        assert!(is_here(told.get("c")), "{mode:o}");
    }
}

/// A peer's change could be made before anything was looked at.
#[test]
fn a_folder_whose_first_scan_fails_stays_closed() {
    let files = Files::new();
    let mut disk = files.disk;
    fault::run_out(true);
    let _ = disk.scan(&Area::WHOLE);
    fault::run_out(false);
    assert!(disk.open.is_none());
    let _ = disk.scan(&Area::WHOLE);
    assert!(disk.open.is_some());
}

#[test]
fn what_could_not_be_read_keeps_a_directory_from_being_marked() {
    let files = holding(&["d/a"]);
    let root = &files.disk.open.as_ref().unwrap().root;
    let mut scan = scan_all(root, &Area::WHOLE).unwrap();
    let skip = |scan: &mut Scan, kind: ErrorKind| {
        let why = Skip::Unreadable(ResolveError::Io(kind.into()));
        scan.skip(None, b"d".to_vec(), Some(ip("d")), why);
    };
    skip(&mut scan, ErrorKind::PermissionDenied);
    assert!(unfit(&scan).is_none());
    skip(&mut scan, ErrorKind::OutOfMemory);
    let why = unfit(&scan);
    assert!(matches!(&why, Some(OpenError::Io(e)) if e.kind() == ErrorKind::OutOfMemory));
}

#[test]
fn the_ignore_files_above_are_looked_for_on_one_walk() {
    let scratch = Scratch::new();
    let dir = vec!["d"; 100].join("/");
    put(&scratch, &format!("{dir}/a"), b"");
    let root = Root::mark(&scratch.root(), POLICY, &marker()).unwrap();
    let before = fault::steps();
    assert_eq!(rules::over(&root, &dir), None);
    assert!(fault::steps() - before <= 101);
    // The first, whichever else there is.
    for path in [format!("{dir}/.syncignore"), "d/.syncignore".into()] {
        put(&scratch, &path, b"");
        assert_eq!(rules::over(&root, &dir), Some(file(&path)));
    }
    // What is gone, or no directory, has none in it.
    for gone in ["e", "e/f", "f/g"] {
        put(&scratch, "f", b"");
        assert_eq!(rules::over(&root, gone), None);
    }
}

/// TM-22: an ignore file is looked for once more in each directory listed.
#[test]
fn tm_22_the_ignore_files_of_a_deep_tree_are_looked_for_on_one_walk() {
    let scratch = Scratch::new();
    let dir = vec!["d"; 128].join("/");
    put(&scratch, &format!("{dir}/a"), b"");
    let root = Root::mark(&scratch.root(), POLICY, &marker()).unwrap();
    let scan = scan_all(&root, &Area::WHOLE).unwrap();
    let before = fault::steps();
    assert_eq!(rules::of_scan(&root, &Area::WHOLE, &scan), None);
    assert!(fault::steps() - before <= 128);
    // One made since the scan is found, however deep.
    let path = format!("{dir}/.syncignore");
    put(&scratch, &path, b"");
    assert_eq!(
        rules::of_scan(&root, &Area::WHOLE, &scan),
        Some(file(&path))
    );
}

#[test]
fn a_directory_that_was_replaced_while_it_was_looked_at_is_not_marked() {
    let scratch = Scratch::new();
    Scratch::make_dir_at(&scratch.at("d"));
    let (d, old) = (scratch.at("d"), scratch.at("old"));
    let mut swapped = false;
    let swap = move || {
        if !std::mem::replace(&mut swapped, true) {
            Scratch::rename_paths(&d, &old);
            Scratch::make_dir_at(&d);
        }
        false
    };
    let refused = fault::at_rules(swap, || {
        FolderDisk::mark(&marker(), &scratch.at("d"), POLICY)
    });
    assert!(matches!(refused, Err(OpenError::Io(_))), "{refused:?}");
    for dir in ["d", "old"] {
        assert!(!Scratch::present(&scratch.at(dir).join(HIDDEN_DIR)));
    }
}

#[test]
fn an_ignore_file_whose_path_is_too_long_closes_the_folder() {
    let files = holding(&["d/a"]);
    let root = &files.disk.open.as_ref().unwrap().root;
    let mut scan = scan_all(root, &Area::WHOLE).unwrap();
    let why = || Skip::Unstorable(crate::name::NameError::TooLong);
    scan.skip(Some(&ip("d")), b"other".to_vec(), None, why());
    assert_eq!(rules::of_scan(root, &Area::WHOLE, &scan), None);
    scan.skip(Some(&ip("d")), b".syncignore".to_vec(), None, why());
    assert_eq!(rules::of_scan(root, &Area::WHOLE, &scan), Some(file("d")));
}

#[test]
fn a_folder_closed_for_its_ignore_file_is_free_for_another() {
    let mut files = holding(&["a"]);
    put(&files.scratch, ".syncignore", b"");
    let _ = files.disk.scan(&Area::WHOLE);
    files.scratch.remove(".syncignore");
    let mut second = disk_at(files.scratch.root());
    let _ = second.scan(&Area::WHOLE);
    assert!(second.open.is_some());
    let _ = files.disk.scan(&Area::WHOLE);
    assert_eq!(files.disk.barred(), Some(&Barred::InUse));
}

/// Whoever made it wants files left out, though it is never followed.
#[test]
fn a_link_in_the_place_of_an_ignore_file_closes_the_folder() {
    let mut files = holding(&["d/a"]);
    files.scratch.link("d/.syncignore", Path::new("/nowhere"));
    assert_eq!(files.trouble(), [Some(Trouble::IgnoreFile)]);
    assert_eq!(files.disk.barred(), Some(&file("d/.syncignore")));
    // A directory in its place is one like any other.
    files.scratch.remove("d/.syncignore");
    files.scratch.dir("d/.syncignore");
    assert_eq!(files.trouble(), [None]);
}

#[test]
fn a_peers_ignore_file_is_not_placed_and_stops_nothing() {
    let mut files = holding(&["d/a"]);
    // None that some file system would take for one. First, while nothing has
    // the name: where case is ignored, `.SyncIgnore` would find it.
    for path in [".SyncIgnore", "d/.syncignore.", "d/.sync\u{200b}ignore. ."] {
        files.fill(0, b"*");
        let placed = files.place(path, Expected::Absent, 1);
        assert_eq!(placed, cannot(Refusal::Ignored), "{path}");
    }
    for path in [".syncignore", "d/.syncignore"] {
        files.fill(0, b"*");
        assert_eq!(
            files.place(path, Expected::Absent, 1),
            cannot(Refusal::Ignored)
        );
        assert!(!Scratch::present(&files.scratch.at(path)));
        // Nor over a directory of the name.
        files.scratch.dir(path);
        let old = Expected::Is(files.stamp(path));
        assert_eq!(files.place(path, old, 1), cannot(Refusal::Ignored));
        assert!(files.scratch.is_dir(path));
    }
    // A directory of the name is one like any other.
    let placed = files.get(Action::Place {
        path: "e/.syncignore".into(),
        old: Expected::Absent,
        new: New::Directory { mode: None },
        displaced: Displaced::Archive,
    });
    assert!(matches!(placed, Outcome::Done(Some(_))), "{placed:?}");
    let placed = files.place("d/.syncignore/a", Expected::Absent, 1);
    assert!(matches!(placed, Outcome::Done(Some(_))), "{placed:?}");
    assert_eq!(files.disk.barred(), None);
}

#[test]
fn tm_35_a_directory_in_two_folders_is_not_marked() {
    type Is = fn(&OpenError) -> bool;
    let inside: Is = |e| matches!(e, OpenError::InFolder);
    let holds: Is =
        |e| matches!(e, OpenError::HoldsFolder(at) if ["b", "b/c"].map(Path::new).contains(&&**at));
    let rules: Is = |e| matches!(e, OpenError::HoldsIgnoreFile);
    // What there is, and the directory chosen.
    let table = [
        (".licketysync/x", "a", inside),
        (".licketysync/x", "a/b/c", inside),
        // The archive of a folder.
        (".licketysync/x", ".licketysync", inside),
        ("a/b/.licketysync/x", "a", holds),
        ("a/b/c/.licketysync/x", "a", holds),
        ("a/.syncignore", "a", rules),
        ("a/b/c/.syncignore", "a", rules),
    ];
    for (there, chosen, why) in table {
        let scratch = Scratch::new();
        Scratch::make_dir_at(&scratch.at(chosen));
        put(&scratch, there, b"x");
        let before = scratch.files_beneath("");
        // As the person's path leads, through a link too.
        scratch.link("../outside/link", &scratch.at(chosen));
        for path in [scratch.at(chosen), scratch.outside().join("link")] {
            let refused = FolderDisk::mark(&marker(), &path, POLICY).unwrap_err();
            assert!(why(&refused), "{there} {chosen}: {refused}");
        }
        assert_eq!(scratch.files_beneath(""), before);
        assert!(
            there.starts_with(&format!("{chosen}/.licketysync"))
                || !Scratch::present(&scratch.at(chosen).join(HIDDEN_DIR))
        );
    }
}

#[test]
fn what_only_looks_like_another_folder_does_not_keep_a_directory_from_being_marked() {
    let scratch = Scratch::new();
    // Files of the name, above and beneath, and a folder beside.
    put(&scratch, ".licketysync", b"");
    put(&scratch, "a/b/.licketysync", b"");
    put(&scratch, "c/.licketysync/x", b"");
    scratch.link("a/c", &scratch.at("c"));
    let path = scratch.at("a");
    FolderDisk::mark(&marker(), &path, POLICY).unwrap();
    // Once more: its own hidden directory is no other folder's.
    FolderDisk::mark(&marker(), &path, POLICY).unwrap();
}

#[test]
fn a_folder_says_that_nothing_is_left_in_it_before_it_says_what_is_gone() {
    let mut files = holding(&["a", "b", "d/c"]);
    assert!(!files.disk.is_bare());
    files.scratch.remove("a");
    assert_eq!(files.look("a"), Outcome::Seen(Seen::Absent));
    assert!(!files.disk.is_bare());
    files.scratch.remove("b");
    files.scratch.remove("d/c");
    // An empty directory is something.
    assert_eq!(files.look("b"), Outcome::Seen(Seen::Absent));
    assert!(!files.disk.is_bare());
    Scratch::clear(&files.scratch.at("d"));

    let mut absent = 0;
    for _ in 0..2 {
        while let Some(event) = files.disk.poll() {
            if let DiskEvent::Report { seen, .. } = event {
                assert_eq!((seen, files.disk.is_bare()), (Seen::Absent, true));
                absent += 1;
            }
        }
        let _ = files.disk.scan(&Area::WHOLE);
    }
    absent += heard(&mut files.disk).len();
    // `a` and `b` were told by the looks.
    assert_eq!(absent, 2);

    put(&files.scratch, "e", b"back");
    assert!(is_here(files.reports().get("e")));
    assert!(!files.disk.is_bare());
}

#[test]
fn each_way_to_an_absence_sees_first_whether_anything_is_left() {
    type Ask = fn(&mut Files, Stamp);
    let ways: [Ask; 5] = [
        |files, _| assert_eq!(files.look("a"), Outcome::Seen(Seen::Absent)),
        |files, old| assert_eq!(files.read("a", old), Outcome::Changed(Seen::Absent)),
        |files, _| assert!(matches!(files.get(list(None, true)), Outcome::Listed(_))),
        |files, _| assert!(matches!(files.get(list(None, false)), Outcome::Listed(_))),
        |files, _| {
            let _ = files.disk.scan(&Area::WHOLE);
        },
    ];
    for (n, ask) in ways.into_iter().enumerate() {
        let mut files = holding(&["a"]);
        let old = files.stamp("a");
        files.scratch.remove("a");
        ask(&mut files, old);
        assert!(files.disk.is_bare(), "{n}");
        // One that is there again ends it.
        put(&files.scratch, "a", b"two");
        files.stamp("a");
        assert!(!files.disk.is_bare(), "{n}");
    }
    // The last may go between a scan and its report.
    let mut files = holding(&["a", "b"]);
    files.scratch.remove("b");
    let _ = files.disk.scan(&Area::WHOLE);
    let _ = files.disk.scan(&Area::WHOLE);
    assert!(!files.disk.is_bare());
    files.scratch.remove("a");
    assert!(matches!(files.disk.poll(), Some(DiskEvent::Report { .. })));
    assert!(files.disk.is_bare());
    // Neither an empty directory in it, nor what a scan skips, says so.
    let mut files = holding(&["a"]);
    files.scratch.remove("a");
    files.scratch.dir("d");
    assert!(matches!(
        files.get(list(Some("d"), true)),
        Outcome::Listed(_)
    ));
    assert!(!files.disk.is_bare());
    let mut files = holding(&["a"]);
    files.scratch.remove("a");
    files.scratch.link("a", Path::new("/nowhere"));
    let _ = files.disk.scan(&Area::WHOLE);
    assert!(!files.disk.is_bare());
    // Of a folder that is gone nothing is known.
    let mut files = Files::new();
    files.news();
    assert!(files.disk.is_bare());
    files.scratch.remove(MARK);
    files.news();
    assert!(!files.disk.is_bare());
}

#[test]
fn tm_6_what_bars_a_folder_prints_no_path() {
    let path = "secret/.syncignore";
    let text = format!("{:?} {:?} {:?}", file(path), unchecked(path), Barred::InUse);
    assert_eq!(text, "IgnoreFile(..) Unchecked(..) InUse");
}
