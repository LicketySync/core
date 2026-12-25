// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Windows' watcher on real directories. On Windows it runs on the system's
//! own reports, which are there before the call that caused them returns, so
//! nothing here waits. Elsewhere the reports are made from what changed on the
//! disk: no more of them than Windows gives, so that of a tree moved in only
//! its top is reported. On both, a test can add reports, drop them or refuse.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::sync::Mutex;

use proptest::prelude::*;

use super::*;
use crate::name::NamePolicy;
use crate::resolver::fault::steps;
use crate::resolver::scratch::{self, Scratch};
use crate::watch::pending::{LONGEST, MAX_AREAS, QUIET};
use crate::watch::rig::{
    Change, FOLDER, Step, Tested, World, a_late_step, a_step, at, failed, run, run_late,
};

#[cfg(windows)]
mod real;
#[cfg(not(windows))]
mod simulated;

#[cfg(windows)]
use real::Beneath;
#[cfg(not(windows))]
use simulated::Beneath;

/// What the tests change of what the system says.
#[derive(Default)]
struct State {
    /// The next reports are lost.
    overflow: bool,
    /// The next read drops the system's own reports.
    dropped: bool,
    /// Told by the next read, after the system's own.
    inject: Vec<Told>,
    /// The next read stops early.
    more: bool,
    /// Refuses to report.
    refuse: Option<Refusal>,
    /// How the root is said to be lost.
    lost: Option<Lost>,
    /// Refuses to look up this name.
    locked: Option<String>,
    /// How many names were looked up.
    looked_up: usize,
    /// How often reports were begun.
    begun: usize,
}

#[derive(Clone)]
struct Shared {
    state: Arc<Mutex<State>>,
    system: Arc<Mutex<Beneath>>,
}

impl Shared {
    fn set(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.state.lock().unwrap());
    }

    /// Has the next read tell of `path`.
    fn report(&self, what: What, directory: bool, path: &str) {
        self.set(|w| {
            w.inject.push(Told::Report(Report {
                what,
                directory,
                reparse: false,
                path: path.to_owned(),
            }));
        });
    }

    fn looked_up(&self) -> usize {
        std::mem::take(&mut self.state.lock().unwrap().looked_up)
    }
}

impl World for Shared {
    fn overflow(&self) {
        self.set(|w| w.overflow = true);
    }

    fn changed(&self, s: &Scratch) {
        self.system.lock().unwrap().changed(s);
    }
}

/// The watcher's side of [`Shared`].
struct Faulty(Shared);

impl Reports for Faulty {
    fn open(&mut self, folder: Folder, root: &Root) -> Result<(), Refusal> {
        let mut state = self.0.state.lock().unwrap();
        if let Some(why) = state.refuse {
            return Err(why);
        }
        state.begun += 1;
        self.0.system.lock().unwrap().open(folder, root)
    }

    fn close(&mut self, folder: Folder) {
        self.0.system.lock().unwrap().close(folder);
    }

    fn read(&mut self, each: &mut dyn FnMut(Folder, Told)) -> bool {
        let mut told = Vec::new();
        let more = self
            .0
            .system
            .lock()
            .unwrap()
            .read(&mut |folder, what| told.push((folder, what)));
        let mut state = self.0.state.lock().unwrap();
        if std::mem::take(&mut state.overflow) {
            told = vec![(FOLDER, Told::Missed)];
        }
        if std::mem::take(&mut state.dropped) {
            told.clear();
        }
        told.extend(state.inject.drain(..).map(|what| (FOLDER, what)));
        for (folder, what) in told {
            each(folder, what);
        }
        std::mem::take(&mut state.more) || more
    }

    fn listed_as(&self, dir: &Dir, name: &str) -> io::Result<Option<Vec<u8>>> {
        let mut state = self.0.state.lock().unwrap();
        state.looked_up += 1;
        if state.locked.as_deref() == Some(name) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.0.system.lock().unwrap().listed_as(dir, name)
    }

    fn lost(&self, folder: Folder, root: &Root) -> Option<Lost> {
        let state = self.0.state.lock().unwrap();
        let system = self.0.system.lock().unwrap();
        state.lost.or_else(|| system.lost(folder, root))
    }

    fn signal(&self) -> Option<Signal<'_>> {
        None
    }
}

impl Tested for WindowsWatcher {
    fn waiting(&self, folder: Folder) -> Option<Duration> {
        self.folders.get(&folder).and_then(|t| t.areas.wake())
    }
}

type Rig = crate::watch::rig::Rig<WindowsWatcher, Shared>;

impl Rig {
    /// The folder of `dirs`, not scanned yet, where the system does what
    /// `state` says.
    fn new(dirs: &[&str], state: State) -> Self {
        let s = Scratch::new();
        for d in dirs {
            s.dir(d);
        }
        let shared = Shared {
            state: Arc::new(Mutex::new(state)),
            system: Arc::new(Mutex::new(Beneath::new(&s))),
        };
        let w = WindowsWatcher::on(Box::new(Faulty(shared.clone())));
        Self::over(s, w, shared, ())
    }

    /// As [`Rig::new`] with nothing amiss, scanned until nothing is due.
    fn ready(dirs: &[&str]) -> Self {
        let mut rig = Self::new(dirs, State::default());
        rig.settle();
        assert_eq!(rig.view, rig.disk());
        rig.world.looked_up();
        rig
    }

    /// Settles, and then what the engine knows is what is on the disk, though
    /// the timer did not run out.
    fn knows_the_disk(&mut self) {
        let until = self.w.folders[&FOLDER].due;
        self.settle();
        assert!(self.now < until, "the timer ran out");
        assert_eq!(self.view, self.disk());
    }
}

fn listing(dir: &str) -> Area {
    Area::listing(at(dir))
}

fn tree(dir: &str) -> Area {
    Area::tree(at(dir))
}

#[test]
fn a_new_folder_is_named_whole_once_it_is_reported_on() {
    let mut rig = Rig::new(&["a/b", "c"], State::default());
    assert_eq!(rig.world.state.lock().unwrap().begun, 1);
    assert_eq!(rig.w.wake(), Some(QUIET));
    // Before its first scan, and between that and the watcher's hearing of it.
    rig.now += QUIET / 2;
    rig.s.file("a/before", b"x");
    let areas = rig.named();
    assert_eq!(areas, [listing("a"), Area::WHOLE]);
    rig.answer(&areas[0], |_| {});
    rig.answer(&areas[1], |s| s.file("a/b/during", b"x"));
    assert_eq!(rig.answered(), [listing("a/b")]);
    assert_eq!(rig.view, rig.disk());
    // Scanning reports nothing, and only the timer is left.
    assert_eq!(rig.named(), []);
    assert_eq!(rig.w.wake(), Some(TIMED_SCAN));
    assert_eq!(rig.unwatched(), []);
    assert!(format!("{:?}", rig.w).contains("folders: 1"));
}

#[test]
fn a_burst_of_writes_is_one_notice_for_the_directory() {
    let mut rig = Rig::ready(&["a/b"]);
    for n in 0..50 {
        rig.s.file(&format!("a/b/f{n}"), b"x");
        rig.s.file("a/b/same", format!("{n}").as_bytes());
        assert_eq!(rig.poll(), []);
    }
    assert!(rig.w.wake() > Some(rig.now));
    // Not `a`, though `a/b` changed too, as its own time says.
    assert_eq!(rig.answered(), [listing("a/b")]);
    assert_eq!(rig.view, rig.disk());
}

#[test]
fn a_save_a_rename_and_a_removal_each_name_their_directory() {
    type Step = (fn(&Scratch), &'static [&'static str]);
    let mut rig = Rig::ready(&["a", "b"]);
    let steps: [Step; 5] = [
        (|s| s.file("a/f", b"x"), &["a"]),
        (|s| s.file("a/f", b"longer"), &["a"]),
        (|s| s.rename("a/f", "a/g"), &["a"]),
        (|s| s.rename("a/g", "b/g"), &["a", "b"]),
        (|s| s.try_remove("b/g"), &["b"]),
    ];
    for (step, dirs) in steps {
        step(&rig.s);
        let expect: Vec<Area> = dirs.iter().map(|d| listing(d)).collect();
        assert_eq!(rig.answered(), expect);
        assert_eq!(rig.view, rig.disk());
        rig.now += TIMED_SCAN / 20;
    }
}

/// Of what is beneath it, the system says nothing.
#[test]
fn a_directory_moved_in_is_named_with_all_beneath_it() {
    let mut rig = Rig::ready(&["a/b/c"]);
    rig.s.file("a/b/c/f", b"x");
    rig.knows_the_disk();
    rig.s.move_out("a/b", "gone");
    assert_eq!(rig.answered(), [listing("a")]);
    assert_eq!(rig.view, rig.disk());
    rig.now += TIMED_SCAN / 4;
    rig.s.move_in("gone", "new");
    assert_eq!(rig.answered(), [listing("")]);
    assert_eq!(rig.answered(), [tree("new")]);
    assert!(rig.view.contains_key("new/c/f"));
    assert_eq!(rig.view, rig.disk());
    // Renamed where it is, it is as new, and by its new name.
    rig.now += TIMED_SCAN / 4;
    rig.s.file("new/c/g", b"x");
    rig.s.rename("new", "newer");
    assert_eq!(rig.answered(), [listing("")]);
    assert_eq!(rig.answered(), [tree("newer")]);
    assert_eq!(rig.view, rig.disk());
}

#[test]
fn a_directory_that_takes_the_place_of_another_is_named_with_all_beneath_it() {
    let mut rig = Rig::ready(&["a/x", "b/y"]);
    rig.s.move_out("a", "gone");
    rig.s.rename("b", "a");
    rig.answered();
    assert_eq!(rig.answered(), [tree("a")]);
    assert_eq!(rig.view, rig.disk());
}

/// Else a listing that comes later, since those rest after a slow one, would show
/// a directory where a file was, and what was read of it would not count.
#[test]
fn an_arrived_directory_is_read_after_the_listing_that_shows_it() {
    let mut rig = Rig::ready(&["a/b"]);
    rig.s.file("c", b"");
    assert_eq!(rig.named(), [listing("")]);
    let scan = rig.read(&listing(""));
    rig.now += LONGEST;
    rig.hand_back(&listing(""), &scan);
    rig.s.try_remove("c");
    rig.s.rename("a", "c");
    assert_eq!(rig.answered(), []);
    rig.knows_the_disk();
    assert!(rig.view.contains_key("c/b"));
}

/// An answer older than what arrived does not settle it, though the listing was
/// named again since.
#[test]
fn a_late_answer_to_an_older_scan_does_not_stand_for_what_arrived_since() {
    let area = listing("");
    let mut rig = Rig::ready(&["a"]);
    rig.s.outside_dir("in/deep");
    rig.s.file("f", b"x");
    assert_eq!(rig.named(), std::slice::from_ref(&area));
    let first = rig.read(&area);
    rig.now += TIMED_SCAN;
    assert_eq!(rig.named(), std::slice::from_ref(&area));
    let second = rig.read(&area);
    rig.hand_back(&area, &first);
    rig.now += LONGEST;
    rig.s.move_in("in", "x");
    assert_eq!(rig.named(), std::slice::from_ref(&area));
    let third = rig.read(&area);
    rig.hand_back(&area, &second);
    rig.hand_back(&area, &third);
    rig.settle();
    assert!(rig.view.contains_key("x/deep"));
    assert_eq!(rig.view, rig.disk());
}

/// Whether the directory arrived a moment later or in the same one, a listing
/// named before that does not settle it.
#[test]
fn an_answer_to_a_scan_named_before_does_not_stand_for_what_arrived() {
    for later in [Duration::ZERO, Duration::from_millis(1)] {
        let mut rig = Rig::ready(&["a"]);
        rig.s.outside_dir("in/deep");
        rig.s.file("f", b"x");
        assert_eq!(rig.named(), [listing("")]);
        let scan = rig.read(&listing(""));
        rig.s.move_in("in", "x");
        rig.now += later;
        rig.poll();
        rig.hand_back(&listing(""), &scan);
        rig.knows_the_disk();
        assert!(rig.view.contains_key("x/deep"), "{later:?}");
    }
}

#[test]
fn a_listing_settles_only_what_arrived_in_its_own_directory() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.outside_dir("in/deep");
    rig.s.move_in("in", "a/x");
    rig.s.file("f", b"x");
    // The root's is handed back first.
    assert_eq!(rig.answered(), [listing(""), listing("a")]);
    assert_eq!(rig.answered(), [tree("a/x")]);
    assert_eq!(rig.view, rig.disk());
}

#[test]
fn what_arrived_is_named_though_the_listing_that_would_show_it_failed() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.outside_dir("in/deep");
    rig.s.move_in("in", "a/x");
    assert_eq!(rig.named(), [listing("a")]);
    rig.hand_back(&listing("a"), &failed());
    rig.now += TIMED_SCAN;
    assert_eq!(rig.answered(), [listing(""), tree("a")]);
    rig.settle();
    assert_eq!(rig.view, rig.disk());
}

/// What was read with all of the folder is not named once more.
#[test]
fn a_scan_of_the_whole_folder_settles_what_arrived_before() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.outside_dir("in/deep");
    // Settled by its listing, and then by nothing but the whole folder's scan.
    for (settled, name) in [(true, "a/x"), (false, "a/y")] {
        rig.s.outside_dir("in/deep");
        rig.s.move_in("in", name);
        rig.poll();
        if settled {
            rig.settle();
        }
        rig.now += TIMED_SCAN / 20;
        rig.world.overflow();
        rig.poll();
        rig.now += LONGEST;
        let areas = rig.poll();
        assert!(areas.contains(&Area::WHOLE));
        rig.answer(&Area::WHOLE, |_| {});
        for area in areas.iter().filter(|area| **area != Area::WHOLE) {
            rig.answer(area, |_| {});
        }
        assert_eq!(rig.view, rig.disk());
        rig.now += LONGEST;
        assert_eq!(rig.poll(), [], "{name}");
    }
}

/// It was named before a rename and scanned after it, and is gone again before
/// a listing shows the one above it.
#[test]
fn what_is_known_beneath_a_directory_never_seen_goes_with_it() {
    let rename = |p: &str, q: &str| Change::Rename(p.to_owned(), q.to_owned());
    let mut rig = Rig::ready(&["a/a", "c/a"]);
    rig.s.file("c/a/c", b"x");
    rig.knows_the_disk();
    rig.now += TIMED_SCAN / 20;
    let steps = [
        Step::Change(Change::File("a/a/x".to_owned(), 3)),
        Step::Poll(10),
        Step::Change(Change::Out("a".to_owned(), 0)),
        Step::Poll(10),
        Step::Answer(Some(rename("c", "a"))),
        Step::Change(rename("a", "d")),
    ];
    run(&mut rig, &steps);
    rig.knows_the_disk();
}

/// Else a large folder that is copied in would sync only once all of it is
/// there. Nor does one that cannot be looked up all the way wait for quiet.
#[test]
fn a_directory_written_to_without_pause_since_it_arrived_is_still_named() {
    for locked in [false, true] {
        let mut rig = Rig::ready(&["c"]);
        rig.s.outside_dir("in/b");
        rig.s.move_in("in", "a");
        rig.world.set(|w| w.locked = locked.then(|| "b".to_owned()));
        let until = rig.now + 3 * LONGEST;
        let mut trees = 0;
        while rig.now < until {
            rig.s.file("a/b/f", b"x");
            rig.now += QUIET / 2;
            for area in rig.poll() {
                trees += usize::from(area == tree("a"));
                rig.answer(&area, |_| {});
            }
        }
        assert!(trees > 0);
        // It is known by then, so a change names its own directory alone.
        assert!(locked || trees <= 2, "{trees}");
    }
}

#[test]
fn what_is_read_of_a_directory_that_left_and_came_back_goes_with_it() {
    let rename = |p: &str, q: &str| Change::Rename(p.to_owned(), q.to_owned());
    let mut rig = Rig::ready(&["a"]);
    let steps = [
        Step::Change(Change::File("a/f".to_owned(), 3)),
        Step::Poll(10),
        Step::Change(rename("a", "c")),
        Step::Answer(Some(rename("c", "a"))),
        Step::Change(rename("a", "c")),
    ];
    run(&mut rig, &steps);
    rig.knows_the_disk();
}

/// The timer names what was not read before, though it is of another directory
/// now.
#[test]
fn what_the_timer_names_beneath_an_arrived_directory_goes_with_it() {
    let mut rig = Rig::ready(&["a/x"]);
    rig.s.file("a/x/f", b"x");
    let areas = rig.named();
    rig.hand_back(&areas[0], &failed());
    rig.s.rename("a", "c");
    rig.settle();
    let due = rig.w.folders[&FOLDER].due;
    rig.now = due.saturating_sub(QUIET);
    rig.s.rename("c", "a");
    for _ in 0..3 {
        rig.s.file("a/w", b"x");
        for area in rig.poll() {
            rig.answer(&area, |_| {});
        }
        rig.now += QUIET / 2;
    }
    rig.now += QUIET;
    rig.s.rename("a", "c");
    rig.knows_the_disk();
}

/// What was read of it may be from before.
#[test]
fn a_change_beneath_an_arrived_directory_outlives_an_older_scan_of_all() {
    let mut rig = Rig::ready(&["a"]);
    rig.world.report(What::Arrived, true, "a");
    rig.poll();
    rig.world.overflow();
    rig.now += Duration::from_millis(1);
    rig.poll();
    rig.now += LONGEST;
    let areas = rig.poll();
    assert_eq!(areas, [listing(""), Area::WHOLE]);
    let scans: Vec<_> = areas.iter().map(|area| rig.read(area)).collect();
    rig.s.file("a/f", b"x");
    rig.now += Duration::from_millis(1);
    rig.poll();
    for (area, scan) in areas.iter().zip(&scans) {
        rig.hand_back(area, scan);
    }
    rig.knows_the_disk();
    assert!(rig.view.contains_key("a/f"));
}

#[test]
fn only_what_says_that_a_disk_is_gone_loses_it() {
    for code in [21, 55, 64, 433, 1006, 1110, 1112, 1167, 1617] {
        assert!(is_disk_gone(code), "{code}");
    }
    // Not found, access denied, in use, a bad network path.
    for code in [0, 2, 3, 5, 32, 53, 1005] {
        assert!(!is_disk_gone(code), "{code}");
    }
}

/// Of so many, that they arrived is not kept one by one.
#[test]
fn very_many_directories_that_arrive_name_the_whole_folder() {
    let mut rig = Rig::ready(&[]);
    for n in 0..=MAX_AREAS {
        rig.s.dir(&format!("d{n}/in"));
    }
    assert!(rig.answered().contains(&Area::WHOLE));
    assert_eq!(rig.view, rig.disk());
    assert_eq!(rig.w.wake(), Some(rig.w.folders[&FOLDER].due));
}

#[test]
fn dropped_reports_name_the_whole_folder() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.file("a/f", b"x");
    rig.world.overflow();
    // What came with it needs no look: the whole folder is read anyway.
    rig.world.report(What::Changed, false, "a\\f");
    assert_eq!(rig.answered(), [Area::WHOLE]);
    assert_eq!(rig.world.looked_up(), 0);
    assert_eq!(rig.view, rig.disk());
}

/// Past what may wait, the whole folder is named, and no more is looked up.
#[test]
fn reports_from_very_many_directories_name_the_whole_folder() {
    let dirs: Vec<String> = (0..600).map(|n| format!("d{n}")).collect();
    let dirs: Vec<&str> = dirs.iter().map(String::as_str).collect();
    let mut rig = Rig::ready(&dirs);
    for d in &dirs {
        rig.world.report(What::Changed, false, &format!("{d}\\f"));
    }
    assert_eq!(rig.named(), [Area::WHOLE]);
    let looked_up = rig.world.looked_up();
    assert!((250..300).contains(&looked_up), "{looked_up}");
}

/// Each directory is looked up once for all the reports read together.
#[test]
fn many_reports_from_one_directory_look_it_up_once() {
    let mut rig = Rig::ready(&["a/b"]);
    for n in 0..100 {
        let path = format!("a\\b\\f{n}");
        rig.world.report(What::Arrived, false, &path);
    }
    assert_eq!(rig.named(), [listing("a/b")]);
    assert_eq!(rig.world.looked_up(), 2);
}

/// TM-4: a reported name leads to an area only by the names the folder lists.
#[test]
fn a_name_in_another_case_leads_to_the_directory_as_it_is_listed() {
    let mut rig = Rig::ready(&["Docs/Old"]);
    rig.world.report(What::Changed, false, "DOCS\\old\\f");
    assert_eq!(rig.answered(), [listing("Docs/Old")]);
    rig.world.report(What::Arrived, true, "docs\\OLD");
    assert_eq!(rig.answered(), [listing("Docs")]);
    assert_eq!(rig.answered(), [tree("Docs/Old")]);
}

/// The nearest directory that is there is named: what a path led to may have
/// gone by the time it is looked up.
#[test]
fn a_path_that_leads_nowhere_names_the_last_directory_on_the_way() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.file("a/file", b"x");
    rig.knows_the_disk();
    for (path, dir) in [
        ("a\\gone\\too\\f", "a"),
        ("a\\file\\f", "a"),
        ("gone\\f", ""),
        ("f", ""),
        ("", ""),
        ("a\\\\f", "a"),
        ("a\\..\\f", "a"),
        ("a\\\u{fffd}\\f", "a"),
    ] {
        rig.now += TIMED_SCAN / 100;
        rig.world.report(What::Changed, false, path);
        assert_eq!(rig.answered(), [listing(dir)], "{path}");
    }
    // Nor is a directory named that came and went.
    rig.now += TIMED_SCAN / 100;
    rig.world.report(What::Arrived, true, "a\\gone");
    assert_eq!(rig.answered(), [listing("a")]);
}

/// Else every write of this program's own would start a scan.
#[test]
fn what_happens_in_the_hidden_directory_names_nothing() {
    let mut rig = Rig::ready(&[]);
    rig.s.dir(".licketysync/tmp");
    rig.s.file(".licketysync/tmp/f", b"x");
    rig.world.report(What::Left, true, ".LicketySync\\tmp");
    rig.world.report(What::Arrived, true, ".licketysync");
    assert_eq!(rig.named(), []);
    assert_eq!(rig.world.looked_up(), 0);
    assert_eq!(rig.lost, []);
}

#[test]
fn a_directory_that_becomes_another_folder_and_back_is_noticed() {
    let mut rig = Rig::ready(&["a/b"]);
    rig.s.file("a/b/f", b"x");
    rig.knows_the_disk();
    rig.s.nested_folder("a/b");
    assert_eq!(rig.answered(), [listing("a")]);
    assert!(!rig.view.contains_key("a/b/f"));
    // Its changes are its own watcher's.
    rig.now += TIMED_SCAN / 20;
    rig.s.file("a/b/f", b"changed");
    rig.s.dir("a/b/.licketysync/tmp");
    assert_eq!(rig.named(), []);
    rig.s.try_remove("a/b/.licketysync/tmp");
    rig.s.try_remove("a/b/.licketysync");
    // What went before the marker went may be reported too.
    assert!(rig.answered().contains(&listing("a")));
    assert_eq!(rig.answered(), [tree("a/b")]);
    assert_eq!(rig.view, rig.disk());
}

/// What changed while the directory was another folder's was left alone, and no
/// scan saw that it was: only the marker's going names it.
#[test]
fn a_marker_gone_unseen_names_what_changed_meanwhile() {
    for (locked, marker) in [
        (None, ".licketysync"),
        (Some("b"), ".licketysync"),
        (None, "LICKET~1"),
    ] {
        let mut rig = Rig::ready(&["a/b/c"]);
        rig.s.nested_folder("a/b");
        rig.world.changed(&rig.s);
        rig.poll();
        rig.s.file("a/b/c/f", b"x");
        rig.poll();
        rig.s.try_remove("a/b/.licketysync");
        // Told as the case has it, not as the system did.
        rig.world.set(|w| {
            w.locked = locked.map(str::to_owned);
            w.dropped = true;
        });
        let path = format!("a\\b\\{marker}");
        rig.world.report(What::Left, true, &path);
        rig.poll();
        rig.world.set(|w| w.locked = None);
        rig.settle();
        assert_eq!(rig.view, rig.disk(), "{locked:?} {marker}");
    }
}

/// The hidden directory's short name may be another's, as here.
#[test]
fn a_short_name_that_may_be_the_hidden_directory_is_looked_up() {
    let mut rig = Rig::ready(&["LICKET~3x"]);
    rig.world.report(What::Changed, false, "LICKET~3\\f");
    rig.answered();
    assert_eq!(rig.world.looked_up(), 1);
    // Nor does one in the root itself name the whole folder.
    rig.now += TIMED_SCAN / 20;
    rig.world.report(What::Changed, false, "LICKET~3");
    assert_eq!(rig.answered(), [listing("")]);
}

#[test]
fn a_report_from_an_unreadable_directory_leaves_the_warning() {
    let mut rig = Rig::ready(&["a"]);
    rig.hand_back(&listing("a"), &failed());
    rig.world.set(|w| w.locked = Some("a".to_owned()));
    rig.world.report(What::Changed, false, "a\\f");
    rig.poll();
    assert_eq!(rig.unwatched(), [("unreadable", 1)]);
}

#[test]
fn a_directory_that_cannot_be_looked_up_is_named_with_all_beneath_it() {
    let mut rig = Rig::ready(&["a/b"]);
    rig.world.set(|w| w.locked = Some("b".to_owned()));
    rig.world.report(What::Changed, false, "a\\b\\f");
    rig.world.report(What::Arrived, true, "a\\b");
    assert_eq!(rig.answered(), [listing(""), listing("a")]);
    assert_eq!(rig.answered(), [tree("a")]);
    // The scan read it, so nothing is left for the timer.
    assert_eq!(rig.unwatched(), []);
    rig.now += TIMED_SCAN;
    assert_eq!(rig.named(), []);
}

/// One with a tree that is not named yet, or that alone arrived.
#[test]
fn either_report_from_beneath_what_cannot_be_looked_up_names_it() {
    for (what, directory, path) in [
        (What::Changed, false, "a\\b\\f"),
        (What::Arrived, true, "a\\b"),
    ] {
        let mut rig = Rig::ready(&["a/b"]);
        rig.world.set(|w| w.locked = Some("b".to_owned()));
        rig.world.report(what, directory, path);
        assert!(rig.answered().contains(&listing("")));
        assert_eq!(rig.answered(), [tree("a")], "{path}");
    }
}

/// A directory that became a junction, or was one, changed for the one above.
#[test]
fn a_changed_link_to_a_directory_names_the_one_above() {
    let mut rig = Rig::ready(&["a/b"]);
    for (reparse, expect) in [(false, vec![]), (true, vec![listing("a")])] {
        rig.world.set(|w| {
            w.inject.push(Told::Report(Report {
                what: What::Changed,
                directory: true,
                reparse,
                path: "a\\b".to_owned(),
            }));
        });
        assert_eq!(rig.answered(), expect);
    }
}

/// What it leads to is not the folder's, and neither is what no index path
/// names.
#[test]
fn a_path_through_a_link_names_where_it_is_and_one_through_a_refused_name_nothing() {
    let mut rig = Rig::ready(&["a/LICKET~1"]);
    let outside = rig.s.outside();
    rig.s.link("a/link", &outside);
    rig.answered();
    rig.world.report(What::Changed, false, "a\\link\\f");
    rig.now += TIMED_SCAN / 20;
    assert_eq!(rig.answered(), [listing("a")]);
    rig.world.report(What::Changed, false, "a\\LICKET~1\\f");
    assert_eq!(rig.named(), []);
}

/// It was there when it was looked up for an earlier report.
#[test]
fn a_directory_that_goes_between_two_look_ups_names_the_one_above() {
    let rig = Rig::ready(&["a/b"]);
    let system = Faulty(rig.world.clone());
    let mut look = LookUps {
        system: &system,
        root: &rig.root,
        places: HashMap::new(),
        opened: 0,
    };
    assert_eq!(look.place(Some("a\\b")), Place::Here(at("a/b")));
    rig.s.try_remove("a/b");
    assert_eq!(look.place(Some("a\\b\\c")), Place::Gone(at("a")));
}

/// Else a peer that has a very deep file written over and over would hold up
/// every folder.
#[test]
fn a_deep_path_is_walked_down_once() {
    const DEPTH: usize = 60;
    let deep = vec!["d"; DEPTH].join("/");
    let mut rig = Rig::ready(&[&deep]);
    let path = format!("{}\\f", deep.replace('/', "\\"));
    let before = steps();
    rig.world.report(What::Changed, false, &path);
    rig.world.report(What::Changed, false, &path);
    rig.w.poll(rig.now);
    assert_eq!(steps() - before, DEPTH);
    // A sibling costs the way back to where it leaves the path.
    let sibling = format!("{}\\other\\f", vec!["d"; DEPTH - 1].join("\\"));
    rig.world.report(What::Changed, false, &path);
    rig.world.report(What::Changed, false, &sibling);
    let before = steps();
    rig.w.poll(rig.now);
    assert_eq!(steps() - before, 2 * DEPTH - 1);
    assert_eq!(rig.answered().len(), 2);
}

/// Going back down to a directory found before costs as much as finding it.
#[test]
fn reports_from_beneath_a_deep_directory_cost_its_depth_each() {
    const DEPTH: usize = 90;
    let deep = vec!["d"; DEPTH].join("/");
    let mut rig = Rig::ready(&[&deep]);
    for n in 0..=MAX_OPENED / DEPTH {
        let path = format!("{}\\{n}\\f", deep.replace('/', "\\"));
        rig.world.report(What::Changed, false, &path);
    }
    assert!(rig.answered().contains(&Area::WHOLE));
}

#[test]
fn reports_that_cost_too_much_to_look_up_name_the_whole_folder() {
    let mut rig = Rig::ready(&["a/b"]);
    for n in 0..=MAX_OPENED {
        // Nowhere to be found, so that no area is added for it but `a/b`'s.
        rig.world
            .report(What::Changed, false, &format!("a\\b\\{n}\\f"));
    }
    assert!(rig.answered().contains(&Area::WHOLE));
    assert!(rig.world.looked_up() <= MAX_OPENED + 2);
}

#[test]
fn a_folder_the_system_refuses_is_on_the_timer_until_it_reports() {
    let refuse = Some(Refusal::Refused);
    let state = State {
        refuse,
        ..State::default()
    };
    let mut rig = Rig::new(&["a"], state);
    assert_eq!(rig.unwatched(), [("watch-refused", 1)]);
    rig.settle();
    assert_eq!(rig.unwatched(), [("watch-refused", 2)]);
    rig.now += TIMED_SCAN;
    assert_eq!(rig.answered(), [Area::WHOLE]);
    rig.world.set(|w| w.refuse = None);
    rig.now += TIMED_SCAN;
    // Once more, for what it did not report.
    assert_eq!(rig.answered(), [Area::WHOLE]);
    assert_eq!(rig.world.state.lock().unwrap().begun, 1);
    assert_eq!(rig.unwatched(), []);
    rig.now += TIMED_SCAN;
    assert_eq!(rig.answered(), []);
    assert_eq!(rig.world.state.lock().unwrap().begun, 1);
}

#[test]
fn a_folder_on_a_disk_that_need_not_report_is_on_the_timer() {
    let refuse = Some(Refusal::Disk);
    let state = State {
        refuse,
        ..State::default()
    };
    let mut rig = Rig::new(&["a", "b"], state);
    rig.settle();
    assert_eq!(rig.unwatched(), [("network-disk", 3)]);
    // It is not asked again.
    rig.world.set(|w| w.refuse = None);
    for _ in 0..2 {
        rig.now += TIMED_SCAN;
        assert_eq!(rig.answered(), [Area::WHOLE]);
    }
    assert_eq!(rig.world.state.lock().unwrap().begun, 0);
    assert_eq!(rig.unwatched(), [("network-disk", 3)]);
}

#[test]
fn a_folder_whose_reports_end_is_named_whole_and_asked_for_again() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.file("a/f", b"x");
    rig.world.set(|w| w.inject.push(Told::Ended));
    assert_eq!(rig.answered(), [Area::WHOLE]);
    assert_eq!(rig.view, rig.disk());
    assert_eq!(rig.unwatched(), [("watch-refused", 2)]);
    rig.now += TIMED_SCAN;
    assert_eq!(rig.answered(), [Area::WHOLE]);
    assert_eq!(rig.world.state.lock().unwrap().begun, 2);
    assert_eq!(rig.unwatched(), []);
}

#[test]
fn a_lost_root_is_told_once_and_never_scanned() {
    for how in [Lost::Removed, Lost::Renamed, Lost::Unmounted] {
        // By the next report, or else by the timer.
        for report in [true, false] {
            let mut rig = Rig::ready(&["a"]);
            rig.world.set(|w| w.lost = Some(how));
            if report {
                rig.s.file("f", b"x");
            } else {
                rig.now += TIMED_SCAN;
            }
            assert_eq!(rig.poll(), []);
            assert_eq!(rig.lost, [how]);
            rig.now += TIMED_SCAN;
            assert_eq!(rig.poll(), []);
            assert_eq!(rig.lost, [how]);
            assert_eq!(rig.w.wake(), None);
            assert_eq!(rig.unwatched(), []);
        }
    }
}

#[test]
fn a_removed_hidden_directory_loses_the_folder() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.try_remove(HIDDEN_DIR);
    assert_eq!(rig.named(), []);
    assert_eq!(rig.lost, [Lost::Removed]);
}

/// The scan may find it before a report is read.
#[test]
fn a_scan_that_finds_the_root_changed_loses_the_folder() {
    let mut rig = Rig::new(&["a"], State::default());
    assert_eq!(rig.named(), [Area::WHOLE]);
    rig.s.try_remove(HIDDEN_DIR);
    rig.answer(&Area::WHOLE, |_| {});
    assert_eq!(rig.w.wake(), Some(Duration::ZERO));
    assert_eq!(rig.poll(), []);
    assert_eq!(rig.lost, [Lost::Removed]);
}

#[test]
fn a_late_scan_of_the_old_root_does_not_lose_the_folder_opened_again() {
    let mut rig = Rig::ready(&["a"]);
    rig.w.open(FOLDER, Arc::clone(&rig.root), rig.now);
    rig.hand_back(&Area::WHOLE, &Err(ResolveError::RootChanged));
    // Nor is the person told that it cannot be read.
    assert_eq!(rig.unwatched(), []);
    rig.settle();
    assert_eq!(rig.lost, []);
    assert_eq!(rig.unwatched(), []);
}

#[test]
fn a_folder_closed_or_opened_again_is_not_called_lost() {
    for again in [false, true] {
        let mut rig = Rig::ready(&["a"]);
        rig.world.set(|w| w.lost = Some(Lost::Renamed));
        rig.hand_back(&Area::WHOLE, &Err(ResolveError::RootChanged));
        rig.world.set(|w| w.lost = None);
        if again {
            rig.w.open(FOLDER, Arc::clone(&rig.root), rig.now);
        } else {
            rig.w.close(FOLDER);
        }
        rig.s.file("a/f", b"x");
        let areas = rig.named();
        assert_eq!(rig.lost, []);
        assert_eq!(areas.contains(&Area::WHOLE), again);
        assert_eq!(rig.w.wake().is_some(), again);
    }
}

#[test]
fn a_scan_that_failed_is_named_again_on_the_timer() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.file("a/f", b"x");
    let area = listing("a");
    assert_eq!(rig.named(), std::slice::from_ref(&area));
    rig.hand_back(&area, &failed());
    assert_eq!(rig.unwatched(), [("unreadable", 1)]);
    rig.settle();
    assert!(!rig.view.contains_key("a/f"));
    rig.wait(1);
    assert_eq!(rig.view, rig.disk());
    assert_eq!(rig.unwatched(), []);
}

/// One that a scan could not read, and that a later one lists.
#[test]
fn a_directory_that_can_be_read_again_is_named_with_all_beneath_it() {
    let mut rig = Rig::ready(&["a/b"]);
    rig.hand_back(&listing("a"), &failed());
    assert_eq!(rig.w.folders[&FOLDER].areas.owed()[2], ["a"]);
    rig.answer(&listing(""), |_| {});
    assert_eq!(rig.named(), [tree("a")]);
    rig.answer(&tree("a"), |_| {});
    assert_eq!(rig.w.folders[&FOLDER].areas.owed()[2], [""; 0]);
}

#[test]
fn a_read_that_stopped_early_is_gone_on_with_at_once() {
    let mut rig = Rig::ready(&["a"]);
    rig.world.set(|w| w.more = true);
    rig.poll();
    assert_eq!(rig.w.wake(), Some(Duration::ZERO));
    rig.poll();
    assert!(rig.w.wake() > Some(rig.now));
    rig.world.set(|w| w.more = true);
    rig.poll();
    rig.w.close(FOLDER);
    assert_eq!(rig.w.wake(), None);
}

#[test]
fn folders_are_reported_on_apart() {
    let mut rig = Rig::ready(&["a"]);
    let other = Scratch::new();
    other.dir("b");
    let root = scratch::open(&other.root(), NamePolicy::native()).unwrap();
    rig.world.set(|w| w.refuse = Some(Refusal::Disk));
    rig.w.open(Folder(8), Arc::new(root), rig.now);
    assert_eq!(rig.unwatched(), []);
    assert_eq!(rig.w.problems(Folder(8)).len(), 1);
    rig.now += LONGEST;
    let scan = |folder, area| Notice::Scan { folder, area };
    assert_eq!(rig.w.poll(rig.now), [scan(Folder(8), Area::WHOLE)]);
    rig.w.close(Folder(8));
    rig.s.file("a/f", b"x");
    rig.knows_the_disk();
}

proptest! {
    /// Whatever the order of changes, reads and scans, an engine that scans
    /// only what it is told to ends up knowing the disk, without the timer.
    #[test]
    fn an_engine_that_scans_only_what_is_named_knows_the_disk(
        steps in prop::collection::vec(a_step(), 1..40),
    ) {
        let mut rig = Rig::new(&["a/b"], State::default());
        run(&mut rig, &steps);
        rig.settle();
        prop_assert_eq!(&rig.view, &rig.disk());
        prop_assert_eq!(rig.unwatched(), []);
        prop_assert!(rig.now < TIMED_SCAN);
    }

    /// The same when scans come back late, in any order, or failed: the
    /// timer finds what failed.
    #[test]
    fn scans_handed_back_late_in_any_order_or_failed_lose_nothing(
        steps in prop::collection::vec(a_late_step(), 1..50),
    ) {
        let mut rig = Rig::new(&["a/b"], State::default());
        run_late(&mut rig, &steps);
        rig.settle();
        rig.wait(3);
        prop_assert_eq!(&rig.view, &rig.disk());
        prop_assert_eq!(rig.unwatched(), []);
    }
}
