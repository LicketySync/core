// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What only the real system can show.

use licketysync_fs_windows::layout::{Action, Change};

use super::*;
use crate::resolver::Kind;
use crate::resolver::windows::changes::{System, report};
use crate::resolver::windows::tests::{hold, short_name};

/// The system beneath the watcher.
pub(super) struct Beneath(System);

impl Beneath {
    pub(super) fn new(_: &Scratch) -> Self {
        Self(System::new())
    }

    pub(super) fn open(&mut self, folder: Folder, root: &Root) -> Result<(), Refusal> {
        self.0.open(folder, root)
    }

    pub(super) fn close(&mut self, folder: Folder) {
        self.0.close(folder);
    }

    #[allow(clippy::unused_self, reason = "the system reports by itself")]
    pub(super) fn changed(&mut self, _: &Scratch) {}

    pub(super) fn read(&mut self, each: &mut dyn FnMut(Folder, Told)) -> bool {
        self.0.read(each)
    }

    pub(super) fn listed_as(&self, dir: &Dir, name: &str) -> io::Result<Option<Vec<u8>>> {
        self.0.listed_as(dir, name)
    }

    pub(super) fn lost(&self, folder: Folder, root: &Root) -> Option<Lost> {
        self.0.lost(folder, root)
    }
}

/// The watcher as it is used, on the folder in `s`, whose reads hold `bytes`
/// bytes; the first poll once the whole folder is due.
fn watched(s: &Scratch, bytes: usize) -> (WindowsWatcher, Arc<Root>) {
    let mut w = WindowsWatcher::on(Box::new(System::with_room(bytes)));
    assert!(w.signal().is_none());
    let root = Arc::new(scratch::open(&s.root(), NamePolicy::native()).unwrap());
    w.open(FOLDER, Arc::clone(&root), Duration::ZERO);
    assert!(w.signal().is_some());
    assert_eq!(w.poll(QUIET), [named(Area::WHOLE)]);
    (w, root)
}

fn named(area: Area) -> Notice {
    Notice::Scan {
        folder: FOLDER,
        area,
    }
}

/// A buffer that holds a few changes at most.
const SMALL: usize = 1024;

#[test]
fn a_burst_past_the_buffer_names_the_whole_folder() {
    let s = Scratch::new();
    s.dir("a");
    let (mut w, root) = watched(&s, SMALL);
    let scan = crate::scan::scan(&root, &|_: &IndexPath, _: Kind| false);
    w.scanned(FOLDER, &Area::WHOLE, scan.as_ref(), QUIET);
    for n in 0..200 {
        s.file(&format!("a/f{n}"), b"x");
    }
    let later = QUIET + LONGEST;
    w.poll(later);
    assert_eq!(w.poll(later + LONGEST), [named(Area::WHOLE)]);
    // And it goes on reporting.
    s.file("a/last", b"x");
    w.poll(later + 2 * LONGEST);
    assert_eq!(w.poll(later + 3 * LONGEST), [named(listing("a"))]);
}

#[test]
fn a_renamed_root_is_lost_at_the_next_change_in_it() {
    let s = Scratch::new();
    let (mut w, _root) = watched(&s, SMALL);
    s.rename_root();
    s.outside_file("moved/f");
    let lost = Notice::Lost {
        folder: FOLDER,
        how: Lost::Renamed,
    };
    assert_eq!(w.poll(QUIET), [lost]);
    assert!(w.signal().is_none());
}

#[test]
fn a_renamed_root_is_lost_by_the_timer() {
    let s = Scratch::new();
    let (mut w, _root) = watched(&s, SMALL);
    s.rename_root();
    assert_eq!(w.poll(QUIET), []);
    let lost = Notice::Lost {
        folder: FOLDER,
        how: Lost::Renamed,
    };
    assert_eq!(w.poll(TIMED_SCAN), [lost]);
}

/// Else the daemon would never rest, or would miss what came just then.
#[test]
fn the_signal_is_ready_only_while_something_may_wait() {
    let s = Scratch::new();
    let root = scratch::open(&s.root(), NamePolicy::native()).unwrap();
    let mut system = System::new();
    assert!(!system.is_ready());
    system.open(FOLDER, &root).unwrap();
    let read = |system: &mut System| {
        let mut told = 0;
        assert!(!system.read(&mut |_, _| told += 1));
        told
    };
    assert_eq!(read(&mut system), 0);
    assert!(!system.is_ready());
    s.file("f", b"x");
    assert!(system.is_ready());
    assert_ne!(read(&mut system), 0);
    assert!(!system.is_ready());
}

#[test]
fn a_change_is_told_as_the_system_told_it() {
    for (action, what) in [
        (Action::Added, What::Arrived),
        (Action::RenamedTo, What::Arrived),
        (Action::Removed, What::Left),
        (Action::RenamedFrom, What::Left),
        (Action::Modified, What::Changed),
    ] {
        for (directory, reparse) in [(false, true), (true, false)] {
            let path = "a\\é".encode_utf16().collect();
            let told = report(&Change {
                action,
                directory,
                reparse,
                path,
            });
            let expect = Report {
                what,
                directory,
                reparse,
                path: "a\\é".to_owned(),
            };
            assert_eq!(told, expect);
        }
    }
}

/// The old name still leads to it, though no listing shows that.
#[test]
fn a_directory_renamed_in_case_alone_is_known_by_its_new_name() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.file("a/f", b"x");
    rig.poll();
    rig.s.rename("a", "A");
    rig.knows_the_disk();
    assert!(rig.view.contains_key("A/f"));
}

/// As on a disk that need not report: the timer asks, and asking the system for
/// reports again does not take the new place for the first.
#[test]
fn a_renamed_root_is_lost_though_nothing_is_reported() {
    let s = Scratch::new();
    let root = scratch::open(&s.root(), NamePolicy::native()).unwrap();
    let mut system = System::new();
    system.open(FOLDER, &root).unwrap();
    system.end(FOLDER);
    assert_eq!(system.lost(FOLDER, &root), None);
    s.rename_root();
    assert_eq!(system.lost(FOLDER, &root), Some(Lost::Renamed));
    system.open(FOLDER, &root).unwrap();
    assert_eq!(system.lost(FOLDER, &root), Some(Lost::Renamed));
    system.close(FOLDER);
    system.open(FOLDER, &root).unwrap();
    assert_eq!(system.lost(FOLDER, &root), None);
}

/// Its path still leads to it.
#[test]
fn a_root_renamed_only_in_case_is_not_lost() {
    let s = Scratch::new();
    let (mut w, _root) = watched(&s, SMALL);
    s.capitalize_root();
    s.file("f", b"x");
    w.poll(LONGEST);
    assert_eq!(w.poll(2 * LONGEST), [named(listing(""))]);
}

#[test]
fn a_removed_root_is_lost() {
    let s = Scratch::new();
    s.dir("a");
    let (mut w, _root) = watched(&s, SMALL);
    s.remove_root();
    let lost = Notice::Lost {
        folder: FOLDER,
        how: Lost::Removed,
    };
    assert_eq!(w.poll(QUIET), [lost]);
}

/// Its read is under way, and ends with it.
#[test]
fn a_closed_folder_is_let_go() {
    let s = Scratch::new();
    let (mut w, root) = watched(&s, SMALL);
    w.close(FOLDER);
    assert!(w.signal().is_none());
    drop(root);
    // Refused while anything in it is open, and a directory once removed
    // could not be made again while it is open itself.
    s.remove_root();
    s.dir("");
    assert_eq!(w.poll(LONGEST), []);
}

/// Windows need not say so before.
#[test]
fn a_write_is_reported_once_the_file_is_closed() {
    use std::io::Write as _;
    let mut rig = Rig::ready(&["a"]);
    rig.s.file("a/f", b"x");
    rig.knows_the_disk();
    let mut file = hold(&rig.s.at("a/f"), true, 7).unwrap();
    file.write_all(b"longer").unwrap();
    drop(file);
    rig.knows_the_disk();
    // The same length: only its time tells.
    rig.s.file("a/f", b"LONGER");
    rig.knows_the_disk();
}

/// TM-4: as the program that made the change wrote them.
#[test]
fn a_change_by_a_short_name_or_another_case_is_found() {
    let mut rig = Rig::ready(&["A long name/Beneath it"]);
    let mut ways = vec!["a LONG name".to_owned()];
    ways.extend(short_name(&rig.s.root(), "A long name"));
    for (n, way) in ways.iter().enumerate() {
        rig.s.file(&format!("{way}/beneath IT/{n}"), b"x");
        rig.knows_the_disk();
        rig.s.dir(&format!("{way}/d{n}"));
        rig.knows_the_disk();
    }
    let path = "A long name/Beneath it";
    assert!(rig.view.contains_key(path));
    assert_eq!(rig.view.len(), 2 + 2 * ways.len());
}

/// TM-4: what a junction leads to is not the folder's, and what happens there
/// is not reported.
#[test]
fn a_junction_that_takes_the_place_of_a_directory_is_looked_at() {
    let mut rig = Rig::ready(&["a"]);
    let outside = rig.s.outside();
    rig.s.try_remove("a");
    rig.s.link("a", &outside);
    rig.knows_the_disk();
    assert!(rig.view.is_empty());
    rig.s.outside_file("f");
    assert_eq!(rig.named(), []);
}
