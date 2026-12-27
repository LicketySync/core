// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Linux's watcher on real directories and the real kernel, wrapped so that
//! it can drop events, fill up or fail. The kernel queues an event before
//! the call that caused it returns, so nothing here waits; time is a number.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::{self, Read};
use std::os::fd::BorrowedFd;
use std::sync::Mutex;

use proptest::prelude::*;

use super::*;
use crate::name::NamePolicy;
use crate::paths::Paths;
use crate::paths::tests::looks;
use crate::resolver::Create;
use crate::resolver::fault::steps;
use crate::resolver::scratch::{self, Scratch};
use crate::resolver::tests::{as_root, no_fork};
use crate::scan::{Found, scan, scan_area};
use crate::watch::pending::{LONGEST, LONGEST_REST, QUIET};
use crate::watch::rig::{FOLDER, Tested, World, a_late_step, a_step, at, failed, run, run_late};

/// What the tests change of the kernel and of `/proc`.
#[derive(Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is one fault, switched on its own"
)]
struct State {
    /// The events of the next read are lost.
    overflow: bool,
    /// Reported by the next read.
    inject: Vec<Event>,
    /// Reading fails.
    broken: bool,
    /// How many watches there is really room for.
    room: Option<usize>,
    /// Done when a watch is refused for that.
    at_full: Option<Box<dyn FnOnce() + Send>>,
    /// Refuses every watch.
    refuse: bool,
    /// The disk is a network's.
    network: bool,
    /// Refuses an instance.
    no_instance: Option<Refusal>,
    /// The watches held.
    live: HashSet<i32>,
    /// What `/proc` says: the limits, and the others' watches and watchers.
    limits: Option<Limits>,
    others: (usize, usize),
}

#[derive(Clone, Default)]
struct Shared(Arc<Mutex<State>>);

impl Shared {
    fn set(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.0.lock().unwrap());
    }
}

struct Faulty {
    real: Inotify,
    world: Shared,
}

impl Kernel for Faulty {
    fn is_open(&self) -> bool {
        self.real.is_open()
    }

    fn open(&mut self) -> Result<(), Refusal> {
        match self.world.0.lock().unwrap().no_instance {
            Some(why) => Err(why),
            None => self.real.open(),
        }
    }

    fn close(&mut self) {
        self.real.close();
    }

    fn reports(&self, dir: &Dir) -> bool {
        !self.world.0.lock().unwrap().network && self.real.reports(dir)
    }

    fn add(&mut self, dir: &Dir) -> Result<i32, Refusal> {
        let mut world = self.world.0.lock().unwrap();
        if world.refuse {
            return Err(Refusal::Other);
        }
        let wd = self.real.add(dir)?;
        if !world.live.contains(&wd) && world.room.is_some_and(|n| world.live.len() >= n) {
            self.real.remove(wd);
            if let Some(act) = world.at_full.take() {
                act();
            }
            return Err(Refusal::Full);
        }
        world.live.insert(wd);
        Ok(wd)
    }

    fn remove(&mut self, wd: i32) {
        self.world.0.lock().unwrap().live.remove(&wd);
        self.real.remove(wd);
    }

    fn read(&mut self, each: &mut dyn FnMut(Event)) -> io::Result<bool> {
        let mut world = self.world.0.lock().unwrap();
        if world.broken {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut events = Vec::new();
        let more = self.real.read(&mut |e| events.push(e))?;
        for e in &events {
            if e.what == What::Ended {
                world.live.remove(&e.wd);
            }
        }
        if std::mem::take(&mut world.overflow) {
            events = vec![Event {
                wd: -1,
                what: What::Overflow,
                dir: false,
                name: Vec::new(),
            }];
        }
        events.append(&mut world.inject);
        events.into_iter().for_each(each);
        Ok(more)
    }

    fn fd(&self) -> Option<BorrowedFd<'_>> {
        self.real.fd()
    }
}

impl Sys for Shared {
    fn limit(&self, setting: Setting) -> Option<Vec<u8>> {
        let limits = self.0.lock().unwrap().limits?;
        let limit = match setting {
            Setting::MaxUserWatches => limits.watches,
            Setting::MaxUserInstances => limits.instances,
        };
        Some(limit.to_string().into_bytes())
    }

    fn processes(&self) -> io::Result<Vec<u32>> {
        Ok(vec![1])
    }

    fn fdinfo(&self, _: u32, each: &mut dyn FnMut(io::Result<&mut dyn Read>)) -> io::Result<()> {
        let (watches, instances) = self.0.lock().unwrap().others;
        for n in 0..instances {
            let mut text = String::new();
            for wd in 0..if n == 0 { watches } else { 1 } {
                writeln!(text, "inotify wd:{wd:x}").unwrap();
            }
            each(Ok(&mut text.as_bytes()));
        }
        Ok(())
    }
}

type Rig = crate::watch::rig::Rig<LinuxWatcher, Shared>;

impl Tested for LinuxWatcher {
    fn waiting(&self, folder: Folder) -> Option<Duration> {
        self.folders.get(&folder).and_then(|t| t.areas.wake())
    }
}

impl World for Shared {
    fn overflow(&self) {
        self.set(|w| w.overflow = true);
    }
}

impl Rig {
    /// The folder of `dirs`, not scanned yet, where `/proc` says `limits`.
    fn new(dirs: &[&str], limits: Option<Limits>) -> Self {
        // No test starts a process meanwhile.
        let no_fork = no_fork();
        let s = Scratch::new();
        for d in dirs {
            s.dir(d);
        }
        let world = Shared::default();
        world.set(|w| w.limits = limits);
        let kernel = Faulty {
            real: Inotify::default(),
            world: world.clone(),
        };
        let w = LinuxWatcher::on(Box::new(kernel), Box::new(world.clone()));
        Self::over(s, w, world, no_fork)
    }

    /// As [`Rig::new`] with ample limits, scanned until nothing is due.
    fn ready(dirs: &[&str]) -> Self {
        let mut rig = Self::new(dirs, AMPLE);
        rig.settle();
        assert_eq!(rig.view, rig.disk());
        rig
    }

    fn watches(&self) -> u64 {
        self.w.own().watches
    }

    /// The directories that have a watch: those not on the timer.
    fn watched(&self) -> Vec<String> {
        for tree in self.w.folders.values() {
            let timed: Vec<Id> = tree.dirs.kept().iter().copied().collect();
            let dirs = tree.dirs.iter();
            let all = dirs.filter(|(_, _, known)| known.timed().is_some());
            let mut all: Vec<Id> = all.map(|(id, _, _)| id).collect();
            all.sort_unstable();
            assert_eq!(timed, all);
        }
        let dirs = self.w.folders[&FOLDER].dirs.iter();
        dirs.filter(|(_, _, known)| known.watch().is_some())
            .map(|(_, path, _)| path)
            .collect()
    }

    /// The watch of the directory at `path`.
    fn wd(&self, path: &str) -> i32 {
        let known = self.w.folders[&FOLDER].dirs.get(path);
        known.and_then(Known::watch).unwrap().wd
    }
}

const AMPLE: Option<Limits> = Some(Limits {
    watches: 100_000,
    instances: 128,
});

/// Limits of which this device gets half of `watches`.
fn tight(watches: u64) -> Limits {
    Limits {
        watches,
        instances: 128,
    }
}

#[test]
fn a_new_folder_is_named_whole_and_again_once_its_watches_are_placed() {
    let mut rig = Rig::new(&["a/b", "c"], AMPLE);
    assert_eq!(rig.w.wake(), Some(QUIET));
    assert!(rig.w.signal().is_none());
    assert_eq!(rig.named(), [Area::WHOLE]);
    rig.answer(&Area::WHOLE, |_| {});
    assert!(rig.w.signal().is_some());
    assert_eq!(rig.watches(), 4);
    let expect = ["", "a", "a/b", "c"].map(|d| Area::listing(at(d)));
    assert_eq!(rig.named(), expect);
    for area in &expect {
        rig.answer(area, |_| {});
    }
    // Scanning wakes no watch.
    assert_eq!(rig.named(), []);
    assert_eq!(rig.w.wake(), None);
    assert_eq!(rig.unwatched(), []);
    assert!(format!("{:?}", rig.w).contains("watches: 4"));
}

#[test]
fn a_burst_of_writes_is_one_notice_for_the_directory() {
    let mut rig = Rig::ready(&["a"]);
    for n in 0..50 {
        rig.s.file(&format!("a/f{n}"), b"x");
        rig.s.file("a/same", format!("{n}").as_bytes());
        assert_eq!(rig.poll(), []);
    }
    assert_eq!(rig.named(), [Area::listing(at("a"))]);
    assert_eq!(rig.named(), []);
}

/// A tree made while its parent is watched, and more made in it after the
/// scan read it but before its watch: nothing is missed.
#[test]
fn a_directory_made_while_watched_leaves_no_gap_before_its_watch() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.dir("a/new/deep");
    rig.s.file("a/new/deep/1", b"1");
    let areas = rig.named();
    assert_eq!(areas, [Area::listing(at("a"))]);
    rig.answer(&areas[0], |s| {
        s.dir("a/new/later");
        s.file("a/new/later/2", b"2");
    });
    let areas = rig.named();
    let new = [Area::listing(at("a/new")), Area::tree(at("a/new"))];
    assert_eq!(areas, new);
    rig.answer(&areas[0], |_| {});
    rig.answer(&areas[1], |s| s.file("a/new/deep/3", b"3"));
    rig.settle();
    assert_eq!(rig.view, rig.disk());
    assert!(rig.view.contains_key("a/new/deep/3"));
    assert_eq!(rig.watches(), 5);
}

#[test]
fn a_tree_moved_out_is_watched_no_more_and_one_moved_in_is_scanned_whole() {
    let mut rig = Rig::ready(&["a/b/c", "d"]);
    assert_eq!(rig.watches(), 5);
    rig.s.move_out("a", "gone");
    assert_eq!(rig.named(), [Area::listing(None)]);
    assert_eq!(rig.watches(), 2);
    rig.answer(&Area::listing(None), |_| {});
    rig.s.outside_file("gone/b/c/f");
    assert_eq!(rig.named(), []);
    rig.s.move_in("gone", "d/back");
    assert_eq!(rig.named(), [Area::listing(at("d"))]);
    rig.answer(&Area::listing(at("d")), |_| {});
    let back = [Area::listing(at("d/back")), Area::tree(at("d/back"))];
    assert_eq!(rig.answered(), back);
    rig.settle();
    assert!(rig.view.contains_key("d/back/b/c/f"));
    assert_eq!(rig.watches(), 5);
}

/// A watch follows its directory: after a rename within the folder, changes
/// are named by the new path, also when the scan saw the new name first.
#[test]
fn a_renamed_directory_is_named_by_its_new_path() {
    for scan_first in [false, true] {
        let mut rig = Rig::ready(&["a/b"]);
        rig.s.rename("a", "z");
        if scan_first {
            rig.answer(&Area::WHOLE, |_| {});
        }
        rig.settle();
        assert_eq!(rig.view, rig.disk());
        assert_eq!(rig.watches(), 3);
        rig.s.file("z/b/f", b"x");
        assert_eq!(rig.named(), [Area::listing(at("z/b"))], "{scan_first}");
    }
}

/// Another directory takes a watched one's name before the watcher hears.
#[test]
fn a_replaced_directory_is_watched_in_place_of_the_old_one() {
    let mut rig = Rig::ready(&["a", "b/x"]);
    rig.s.rename("a", "old");
    rig.s.rename("b", "a");
    rig.answer(&Area::listing(None), |_| {});
    rig.settle();
    assert_eq!(rig.view, rig.disk());
    rig.s.file("a/x/f", b"x");
    assert_eq!(rig.answered(), [Area::listing(at("a/x"))]);
    rig.s.file("old/f", b"x");
    assert_eq!(rig.named(), [Area::listing(at("old"))]);
}

/// The kernel dropped events, among them the end of a watch and a move out:
/// everything is named, the watches that still stand are kept, and the
/// others are replaced or dropped.
#[test]
fn an_overflow_names_the_whole_folder_and_makes_sure_of_every_watch() {
    let mut rig = Rig::ready(&["a/b", "c", "d"]);
    rig.s.try_remove("c");
    rig.s.dir("c");
    rig.s.move_out("d", "gone");
    rig.world.set(|w| w.overflow = true);
    assert_eq!(rig.named(), [Area::WHOLE]);
    rig.answer(&Area::WHOLE, |_| {});
    let areas = rig.answered();
    assert!(!areas.contains(&Area::WHOLE), "{areas:?}");
    assert!(!areas.contains(&Area::listing(at("a/b"))), "{areas:?}");
    rig.settle();
    assert_eq!(rig.view, rig.disk());
    assert_eq!(rig.watches(), 4);
    rig.s.file("c/f", b"x");
    assert_eq!(rig.answered(), [Area::listing(at("c"))]);
    rig.s.outside_file("gone/f");
    assert_eq!(rig.named(), []);
}

/// Answers a flood, `change` before each look, for 100 seconds, each scan
/// taking `cost` for what it names, and returns what share of the time the
/// scans took.
fn busy(rig: &mut Rig, cost: impl Fn(&Area) -> Duration, change: impl Fn(&mut Rig)) -> f64 {
    let start = rig.now;
    let mut busy = Duration::ZERO;
    while rig.now < start + Duration::from_secs(100) {
        change(rig);
        for area in rig.poll() {
            busy += cost(&area);
            rig.now += cost(&area);
            rig.answer(&area, |_| {});
        }
        rig.now += Duration::from_secs(1);
    }
    busy.as_secs_f64() / (rig.now.checked_sub(start).unwrap()).as_secs_f64()
}

#[test]
fn a_flood_of_dropped_events_does_not_keep_the_disk_busy() {
    let mut rig = Rig::ready(&["a"]);
    let share = busy(
        &mut rig,
        |_| Duration::from_secs(1),
        |rig| rig.world.set(|w| w.overflow = true),
    );
    // A fifth, and the batch at the end that has not rested yet.
    assert!((0.1..0.22).contains(&share), "{share}");
    rig.settle();
    assert_eq!(rig.view, rig.disk());
}

#[test]
fn a_flood_of_moved_directories_does_not_keep_the_disk_busy() {
    let mut rig = Rig::ready(&["a/b", "c"]);
    let share = busy(
        &mut rig,
        |area| match area.depth {
            Depth::Tree => Duration::from_secs(1),
            Depth::Listing => Duration::ZERO,
        },
        |rig| {
            rig.s.try_rename("a", "x");
            rig.s.try_rename("c", "a");
            rig.s.try_rename("x", "c");
        },
    );
    assert!((0.1..0.22).contains(&share), "{share}");
    rig.settle();
    assert_eq!(rig.view, rig.disk());
}

/// As many directories as are still named one by one.
#[test]
fn a_flood_over_many_directories_does_not_keep_the_disk_busy() {
    let dirs: Vec<String> = (0..250).map(|n| format!("d{n}")).collect();
    let mut rig = Rig::ready(&dirs.iter().map(String::as_str).collect::<Vec<_>>());
    let share = busy(
        &mut rig,
        |area| {
            assert_eq!(area.depth, Depth::Listing);
            Duration::from_millis(8)
        },
        |rig| {
            for d in &dirs {
                rig.s
                    .file(&format!("{d}/f"), format!("{:?}", rig.now).as_bytes());
            }
        },
    );
    assert!((0.1..0.22).contains(&share), "{share}");
    rig.settle();
    assert_eq!(rig.view, rig.disk());
}

/// Saves `path` now, `rig` having nothing else to name soon, and expects it
/// to be named once it is quiet.
fn saved_and_named_soon(rig: &mut Rig, path: &str) {
    rig.s.file(path, format!("{:?}", rig.now).as_bytes());
    let dir = parent_of(&at(path).unwrap());
    assert!(!rig.poll().contains(&Area::listing(dir.clone())));
    rig.now += QUIET;
    let areas = rig.poll();
    assert!(areas.contains(&Area::listing(dir)), "{path}: {areas:?}");
    for area in &areas {
        rig.answer(area, |_| {});
    }
}

/// More directories than are named one by one: the first scan's watches make
/// a second scan of the whole folder wanted. It finds at once what was saved
/// while the first ran, and does not hold up what is saved since.
#[test]
fn a_file_saved_as_a_big_folder_is_opened_is_named_soon() {
    let dirs: Vec<String> = (0..300).map(|n| format!("d{n}")).collect();
    let dirs: Vec<&str> = dirs.iter().map(String::as_str).collect();
    for took in [1, 15, 60, 150, 10_000].map(Duration::from_secs) {
        let mut rig = Rig::new(&dirs, AMPLE);
        assert_eq!(rig.named(), [Area::WHOLE]);
        rig.now += took;
        rig.answer(&Area::WHOLE, |s| s.file("d1/f", b"x"));
        rig.now += LONGEST;
        assert_eq!(rig.poll(), [Area::WHOLE], "{took:?}");
        // While that scan runs, and while the folder rests after it.
        saved_and_named_soon(&mut rig, "d0/f");
        rig.now += took;
        rig.answer(&Area::WHOLE, |_| {});
        assert_eq!(rig.view, rig.disk());
        rig.world.set(|w| w.overflow = true);
        rig.poll();
        // Four times both scans, and the moments until each was looked for.
        let end = rig.now + ((took + LONGEST) * 8).min(LONGEST_REST);
        rig.now += LONGEST;
        saved_and_named_soon(&mut rig, "d0/f");
        assert!(rig.w.wake().unwrap() <= end, "{took:?}");
        rig.settle();
        assert_eq!(rig.view, rig.disk());
    }
}

/// Neither its scan nor the rest after it holds up a listing, also of what
/// is new beneath a directory that must wait.
#[test]
fn a_file_saved_after_a_big_directory_is_moved_in_is_named_soon() {
    for took in [15, 60, 150, 3 * 3600].map(Duration::from_secs) {
        let mut rig = Rig::ready(&["docs"]);
        rig.s.dir("big/sub");
        rig.s.move_out("big", "big");
        rig.settle();
        rig.s.move_in("big", "big");
        assert_eq!(rig.answered(), [Area::listing(None)]);
        let big = Area::tree(at("big"));
        // Its own watch is placed, so it is listed beside the tree.
        assert_eq!(rig.named(), [Area::listing(at("big")), big.clone()]);
        rig.answer(&Area::listing(at("big")), |_| {});
        saved_and_named_soon(&mut rig, "docs/f");
        rig.now += took;
        rig.answer(&big, |_| {});
        rig.now += LONGEST;
        for area in rig.poll() {
            assert_eq!(area.depth, Depth::Listing);
            rig.answer(&area, |_| {});
        }
        saved_and_named_soon(&mut rig, "docs/f");
        // A new directory's tree must rest now; what is saved in it is
        // named by its listing.
        rig.s.dir("new/deep");
        assert_eq!(rig.answered(), [Area::listing(None)]);
        assert_eq!(rig.answered(), [Area::listing(at("new"))]);
        assert_eq!(rig.answered(), [Area::listing(at("new/deep"))]);
        saved_and_named_soon(&mut rig, "new/deep/f");
        assert_eq!(rig.view, rig.disk());
        assert!(rig.w.wake().unwrap() <= rig.now + LONGEST_REST);
    }
}

/// A scan of the whole folder that read a directory before it changed says
/// nothing of a listing that failed since.
#[test]
fn an_older_larger_scan_does_not_stand_for_a_newer_smaller_one() {
    let mut rig = Rig::ready(&["a"]);
    rig.world.set(|w| w.overflow = true);
    assert_eq!(rig.named(), [Area::WHOLE]);
    let listing = Area::listing(at("a"));
    for fail in [true, false] {
        let old = scan(&rig.root, &|_: &IndexPath, _: Kind| false).unwrap();
        rig.s.file("a/f", format!("{fail}").as_bytes());
        assert_eq!(rig.named(), std::slice::from_ref(&listing));
        if fail {
            let e = ResolveError::Io(io::ErrorKind::Other.into());
            rig.w.scanned(FOLDER, &listing, Err(&e), rig.now);
        }
        rig.w.scanned(FOLDER, &Area::WHOLE, Ok(&old), rig.now);
        rig.wait(1);
        assert_eq!(rig.view, rig.disk(), "{fail}");
        assert_eq!(rig.w.wake(), None);
        rig.world.set(|w| w.overflow = true);
        assert_eq!(rig.named(), [Area::WHOLE]);
    }
}

/// TM-4: another folder's root in this one is left alone. A listing that
/// takes it for a plain directory does not make its parent be named again.
#[test]
fn a_nested_folder_is_not_watched_and_the_watcher_comes_to_rest() {
    let mut rig = Rig::ready(&["p"]);
    rig.s.nested_folder("p/other");
    let listing = Area::listing(at("p"));
    assert_eq!(rig.named(), std::slice::from_ref(&listing));
    let path = at("p/other").unwrap();
    let (dir, name) = rig.root.parent(&path, Create::No).unwrap();
    let entry = dir.stat(&name).unwrap().unwrap();
    let found = Scan::of(vec![Found { path, entry }]);
    rig.w.scanned(FOLDER, &listing, Ok(&found), rig.now);
    let tree = Area::tree(at("p/other"));
    assert_eq!(rig.named(), std::slice::from_ref(&tree));
    rig.answer(&tree, |_| {});
    assert_eq!(rig.named(), []);
    assert_eq!(rig.watches(), 2);
    assert_eq!(rig.unwatched(), []);
}

/// A watched directory becomes another folder's root: its watches end, and
/// its parent is named once.
#[test]
fn a_directory_that_becomes_another_folder_is_watched_no_more() {
    let mut rig = Rig::ready(&["a/b"]);
    rig.s.dir(&format!("a/{HIDDEN_DIR}"));
    assert_eq!(rig.named(), [Area::listing(None)]);
    assert_eq!(rig.watches(), 1);
    rig.answer(&Area::listing(None), |_| {});
    rig.s.file("a/b/f", b"x");
    assert_eq!(rig.named(), []);
}

/// Over the budget: the shallowest directories are watched, the rest named
/// every ten minutes, and the person told; more room, and they are watched.
#[test]
fn what_the_limit_leaves_unwatched_is_named_on_the_timer() {
    let mut rig = Rig::new(&["a/b/c", "d"], Some(tight(6)));
    rig.settle();
    assert_eq!(rig.view, rig.disk());
    assert_eq!(rig.watches(), 3);
    assert_eq!(rig.unwatched(), [("watch-limit", 2)]);
    // Seen again, it is nothing new; not seen but there, it is not gone.
    rig.answer(&Area::listing(at("a")), |_| {});
    assert_eq!(rig.named(), []);
    rig.w.scanned(
        FOLDER,
        &Area::listing(at("a")),
        Ok(&Scan::of(vec![])),
        rig.now,
    );
    assert_eq!(rig.unwatched(), [("watch-limit", 2)]);
    rig.s.file("a/b/f", b"x");
    assert_eq!(rig.named(), []);
    let due = rig.w.wake().unwrap();
    rig.now = due.checked_sub(Duration::from_millis(1)).unwrap();
    assert_eq!(rig.poll(), []);
    rig.now = due;
    let timed = ["a/b", "a/b/c"].map(|d| Area::listing(at(d)));
    assert_eq!(rig.named(), timed);
    // A directory that is gone leaves the timer.
    rig.s.try_remove("a/b/c");
    rig.answer(&timed[0], |_| {});
    rig.settle();
    assert_eq!(rig.unwatched(), [("watch-limit", 1)]);
    rig.world.set(|w| w.limits = AMPLE);
    rig.wait(1);
    assert_eq!(rig.unwatched(), []);
    assert_eq!(rig.watches(), 4);
    assert_eq!(rig.w.wake(), None);
    assert_eq!(rig.view, rig.disk());
}

/// A directory too deep to be watched is gone, with no event to say so.
#[test]
fn a_whole_scan_takes_a_vanished_directory_off_the_timer() {
    let mut rig = Rig::new(&["a/b/c", "d"], Some(tight(6)));
    rig.settle();
    assert_eq!(rig.unwatched(), [("watch-limit", 2)]);
    rig.s.try_remove("a/b/c");
    rig.answer(&Area::WHOLE, |_| {});
    assert_eq!(rig.unwatched(), [("watch-limit", 1)]);
}

/// A watch that comes free goes to the directory that changed last by the
/// newest scan, not by the first that saw it.
#[test]
fn a_directory_on_the_timer_is_ranked_by_its_latest_scan() {
    let mut rig = Rig::new(&["a", "b"], Some(tight(2)));
    let scan = scan(&rig.root, &|_: &IndexPath, _: Kind| false).unwrap();
    let found = |a, b| {
        let mut found: Vec<Found> = scan.found().collect();
        for f in &mut found {
            let secs = if f.path.as_str() == "a" { a } else { b };
            f.entry.mtime = Time { secs, nanos: 0 };
        }
        Scan::of(found)
    };
    rig.w
        .scanned(FOLDER, &Area::WHOLE, Ok(&found(5, 1)), rig.now);
    assert_eq!(rig.unwatched(), [("watch-limit", 2)]);
    rig.world.set(|w| w.limits = Some(tight(4)));
    rig.now += ESTIMATE_AGE;
    rig.w
        .scanned(FOLDER, &Area::WHOLE, Ok(&found(5, 9)), rig.now);
    assert_eq!(rig.watched(), ["", "b"]);
}

#[test]
fn watches_go_to_the_shallowest_then_the_most_recently_changed() {
    let dirs = [
        ("a", 5),
        ("a/deep", 100),
        ("b", 9),
        ("a/deep/deeper", 300),
        ("c", 9),
        ("a/new", 50),
    ];
    let time = |secs| Time { secs, nanos: 0 };
    let mut paths = Paths::default();
    for (path, secs) in dirs {
        paths.insert(path, time(secs));
    }
    let order = |most| {
        let dirs = paths
            .in_order(paths.iter().map(|(id, _, _)| id))
            .into_iter();
        let ranked = rank(
            dirs.map(|(id, level)| (id, level, *paths.at(id).unwrap())),
            most,
        );
        let order = ranked.into_iter().map(|id| paths.path(id).unwrap());
        order.collect::<Vec<_>>()
    };
    assert_eq!(
        order(9),
        ["b", "c", "a", "a/deep", "a/new", "a/deep/deeper"]
    );
    assert_eq!(order(4), ["b", "c", "a", "a/deep"]);
}

/// Beyond the levels that are held open, watches go down one tree after another,
/// so many levels a turn.
#[test]
fn watches_of_deep_directories_go_tree_by_tree() {
    let mut paths = Paths::default();
    for top in ["a", "b"] {
        for n in 0..3 * HELD {
            paths.insert(
                &format!("{top}{}", "/d".repeat(n)),
                Time { secs: 0, nanos: 0 },
            );
        }
    }
    let dirs = paths
        .in_order(paths.iter().map(|(id, _, _)| id))
        .into_iter();
    let ranked = rank(
        dirs.map(|(id, level)| (id, level, *paths.at(id).unwrap())),
        6 * HELD,
    );
    let level = |path: &str| path.split('/').count();
    let paths = ranked.into_iter().map(|id| paths.path(id).unwrap());
    let order: Vec<(String, usize)> = paths
        .map(|path| (path[..1].to_owned(), level(&path)))
        .collect();
    let mut expected = Vec::new();
    for level in 1..=HELD {
        expected.extend(["a", "b"].map(|top| (top.to_owned(), level)));
    }
    for turn in 1..3 {
        for top in ["a", "b"] {
            let levels = turn * HELD + 1..=(turn + 1) * HELD;
            expected.extend(levels.map(|level| (top.to_owned(), level)));
        }
    }
    assert_eq!(order, expected);
}

#[test]
fn a_full_pool_after_an_overflow_leaves_no_ended_watch_taken_for_one() {
    let dirs = ["a", "b", "c", "d", "e", "f", "g", "h"];
    // The second time, watches that are in place are given back too, and stay so.
    for (room, left) in [(1, 0), (5, 4)] {
        let mut rig = Rig::new(&dirs, None);
        rig.settle();
        assert_eq!(rig.watches(), 9);
        // As if each was removed and made again, with its old inode number
        // (ext4), and the events were dropped: the kernel ended the watches.
        for dir in dirs {
            let wd = rig.wd(dir);
            rig.w.kernel.remove(wd);
        }
        rig.world.set(|world| {
            world.overflow = true;
            // Another program took the pool meanwhile.
            world.room = Some(room);
        });
        rig.settle();
        assert_eq!(rig.watches(), left);
        rig.world.set(|world| world.room = None);
        for dir in dirs {
            rig.s.file(&format!("{dir}/f"), b"x");
        }
        rig.settle();
        rig.wait(6);
        assert_eq!(rig.view, rig.disk());
    }
}

#[test]
fn a_directory_forgotten_is_on_no_timer() {
    let mtime = Time { secs: 0, nanos: 0 };
    let how = How::Timed(Why::New);
    let mut dirs = Dirs::default();
    dirs.insert("a", Known { mtime, how });
    dirs.insert("a/b", Known { mtime, how });
    dirs.remove(dirs.id("a").unwrap());
    let left: Vec<Id> = dirs.timed().map(|(id, _)| id).collect();
    assert_eq!(left, [dirs.id("a/b").unwrap()]);
    assert!(dirs.kept().iter().eq(&left));
}

/// TM-22: what a scan of one directory costs does not grow with how many others
/// there are, all watched.
#[test]
fn tm_22_a_small_listing_looks_at_no_directory_elsewhere() {
    let dirs: Vec<String> = (0..300).map(|n| format!("d/e{n}")).collect();
    let mut dirs: Vec<&str> = dirs.iter().map(String::as_str).collect();
    dirs.push("leaf/f");
    let mut rig = Rig::ready(&dirs);
    assert_eq!(rig.watches(), 304);
    let cost = |rig: &mut Rig| {
        let area = Area::listing(at("leaf"));
        let scan = scan_area(&rig.root, &area, &|_: &IndexPath, _: Kind| false).unwrap();
        let before = looks();
        rig.w.scanned(FOLDER, &area, Ok(&scan), rig.now);
        rig.w.poll(rig.now);
        looks() - before
    };
    // The scan's own two rounds.
    assert!(cost(&mut rig) <= 10);
    // With one on the timer too, and once that has its watch again.
    let known = rig.w.folders[&FOLDER].dirs.id("leaf/f").unwrap();
    rig.w.time(FOLDER, known, Why::Refused);
    assert!(cost(&mut rig) <= 10);
    rig.w.time(FOLDER, known, Why::New);
    assert!(cost(&mut rig) <= 10);
    assert_eq!(rig.watches(), 304);
}

/// TM-22: watching a deep path takes a few steps for each directory, not one for
/// each level of each, and each name is kept once.
#[test]
fn tm_22_a_deep_tree_costs_the_watcher_no_more_than_a_wide_one() {
    let levels = 128;
    let deep = ["a", "b", "c"].map(|top| format!("{top}{}", "/d".repeat(levels - 1)));
    let mut rig = Rig::new(&deep.each_ref().map(String::as_str), AMPLE);
    let scan = scan(&rig.root, &|_: &IndexPath, _: Kind| false).unwrap();
    let before = steps();
    rig.w.scanned(FOLDER, &Area::WHOLE, Ok(&scan), rig.now);
    let took = steps() - before;
    let dirs = 3 * levels;
    assert_eq!(rig.watched().len(), dirs + 1);
    assert_eq!(rig.w.folders[&FOLDER].dirs.names(), dirs);
    // From the root each, it would be 24 768.
    assert!(took <= dirs * levels / HELD, "{took}");
    // And to make sure of each after an overflow.
    rig.w.epoch += 1;
    let before = steps();
    rig.w.scanned(FOLDER, &Area::WHOLE, Ok(&scan), rig.now);
    let took = steps() - before;
    assert!(took <= dirs * 2, "{took}");
}

/// TM-22: a directory on the timer is looked for only when a scan of where it is
/// did not see it, and all of them on one walk.
#[test]
fn tm_22_only_what_a_scan_did_not_see_is_looked_for() {
    let levels = 128;
    let deep = ["a", "b"].map(|top| format!("{top}{}", "/d".repeat(levels - 1)));
    let mut rig = Rig::new(&deep.each_ref().map(String::as_str), AMPLE);
    rig.world.set(|world| world.refuse = true);
    rig.settle();
    assert_eq!(rig.unwatched(), [("watch-refused", 257)]);
    let cost = |rig: &mut Rig, area: &Area, scan: &Scan| {
        let before = steps();
        rig.w.scanned(FOLDER, area, Ok(scan), rig.now);
        steps() - before
    };
    let a = Area::tree(at("a"));
    let seen = scan_area(&rig.root, &a, &|_: &IndexPath, _: Kind| false).unwrap();
    assert_eq!(cost(&mut rig, &a, &seen), 0);
    let unseen = Scan::new(NamePolicy::native(), a.dir.as_ref());
    assert!(cost(&mut rig, &a, &unseen) <= levels);
    // A listing says nothing of what lies deeper.
    let unseen = Scan::new(NamePolicy::native(), None);
    assert!(cost(&mut rig, &Area::listing(None), &unseen) <= 2);
    // A file with its name is not it.
    rig.s.rename("b", "c");
    rig.s.file("b", b"x");
    let root = Area::listing(None);
    let scan = scan_area(&rig.root, &root, &|_: &IndexPath, _: Kind| false).unwrap();
    cost(&mut rig, &root, &scan);
    let dirs = &rig.w.folders[&FOLDER].dirs;
    assert!(dirs.id("b").is_none() && dirs.id("c").is_some());
}

/// What a refusal showed may have been one burst of another program's.
#[test]
fn watches_are_tried_again_an_hour_after_a_refusal() {
    let mut rig = Rig::new(&["a", "b", "c", "d", "e", "f"], Some(tight(40)));
    rig.world.set(|w| w.room = Some(5));
    rig.settle();
    assert_eq!(rig.watches(), 0);
    rig.world.set(|w| w.room = None);
    rig.wait(5);
    assert_eq!(rig.watches(), 0);
    rig.wait(2);
    assert_eq!(rig.watches(), 7);
    assert_eq!(rig.unwatched(), []);
}

/// One folder's scan finds the pool full, which takes the other's watches,
/// and then its own root gone: the other is on the timer all the same.
#[test]
fn a_folder_lost_during_a_scan_leaves_the_others_on_their_timer() {
    let mut rig = Rig::new(&["b1", "b2"], None);
    rig.settle();
    let other = Folder(8);
    let s = Scratch::new();
    s.dir("x");
    let root = Arc::new(scratch::open(&s.root(), NamePolicy::native()).unwrap());
    rig.w.open(other, Arc::clone(&root), rig.now);
    let found = scan(&root, &|_: &IndexPath, _: Kind| false).unwrap();
    rig.w.scanned(other, &Area::WHOLE, Ok(&found), rig.now);
    assert_eq!(rig.watches(), 5);
    // As after an overflow that hid the end of the first root's watch.
    rig.w.epoch += 1;
    let wd = rig.wd("");
    let act = rig.s.remover(HIDDEN_DIR);
    rig.world.set(|w| {
        w.live.remove(&wd);
        w.room = Some(4);
        w.at_full = Some(Box::new(act));
    });
    rig.answer(&Area::WHOLE, |_| {});
    assert!(!rig.w.folders.contains_key(&FOLDER));
    let unwatched = 2;
    let setting = Setting::MaxUserWatches;
    assert_eq!(
        rig.w.problems(other),
        [Problem::WatchLimit { setting, unwatched }]
    );
    assert_eq!(rig.w.folders[&other].due, Some(rig.now + TIMED_SCAN));
}

/// No watch is allowed: no instance is opened for none.
#[test]
fn a_limit_that_allows_no_watch_opens_no_instance() {
    let mut rig = Rig::new(&["a"], Some(tight(1)));
    rig.settle();
    assert!(rig.w.signal().is_none());
    assert_eq!(rig.unwatched(), [("watch-limit", 2)]);
}

/// Making sure of the watches after an overflow does not change which were
/// placed last: the deepest go back first.
#[test]
fn a_full_pool_after_an_overflow_still_takes_the_deepest_watches() {
    let mut rig = Rig::new(&["a/1", "a/2", "b"], None);
    rig.settle();
    rig.world.set(|w| w.overflow = true);
    rig.settle();
    rig.world.set(|w| w.room = Some(5));
    rig.s.dir("c");
    rig.settle();
    assert_eq!(rig.watched(), ["", "a", "b"]);
}

/// The estimate is low and the pool full: watches are given back, and what
/// the refusal showed is not forgotten when the estimate is read again.
#[test]
fn a_full_pool_gives_watches_back_and_they_are_not_taken_again() {
    let dirs = ["a", "b", "c", "d", "e", "f", "g", "h"];
    let mut rig = Rig::new(&dirs, Some(tight(40)));
    rig.world.set(|w| w.room = Some(5));
    rig.settle();
    assert_eq!(rig.view, rig.disk());
    // The others hold 35 of 40: nothing is left once 20 are to stay free.
    assert_eq!(rig.watches(), 0);
    assert_eq!(rig.unwatched(), [("watch-limit", 9)]);
    rig.wait(3);
    assert_eq!(rig.watches(), 0);
    // The person raises the limit, as they were told.
    rig.world.set(|w| {
        w.limits = Some(tight(400));
        w.room = None;
    });
    rig.wait(1);
    assert_eq!(rig.watches(), 9);
    assert_eq!(rig.unwatched(), []);
}

/// No limit can be read, and the pool is full: the last placed go back, half
/// of what was held here, and no more are taken.
#[test]
fn a_full_pool_of_unknown_size_gives_the_last_watches_back() {
    let mut rig = Rig::new(&["a", "b", "c", "a/1", "a/2", "a/3"], None);
    rig.world.set(|w| w.room = Some(6));
    rig.settle();
    assert_eq!(rig.watches(), 3);
    assert_eq!(rig.unwatched(), [("watch-limit", 4)]);
    rig.wait(2);
    assert_eq!(rig.watches(), 3);
    assert_eq!(rig.view, rig.disk());
    rig.s.file("f", b"x");
    assert_eq!(rig.named(), [Area::listing(None)]);
}

/// What a directory reported before its watch was given back, and was not
/// read yet, is lost with the watch: it is named at once.
#[test]
fn a_directory_whose_watch_is_given_back_is_named() {
    let mut rig = Rig::new(&["a", "b"], None);
    rig.settle();
    rig.world.set(|w| w.room = Some(3));
    rig.s.dir("c");
    // Which of the two was placed last depends on their times.
    rig.s.file("a/f", b"x");
    rig.s.file("b/f", b"x");
    rig.answer(&Area::listing(None), |_| {});
    assert_eq!(rig.watches(), 2);
    rig.settle();
    assert_eq!(rig.view, rig.disk());
}

/// No instance is opened when that would leave too few, nor when the system
/// refuses one: the folder is on the timer, and the person is told.
#[test]
fn without_an_instance_the_whole_folder_is_on_the_timer() {
    let limit = Problem::WatchLimit {
        setting: Setting::MaxUserInstances,
        unwatched: 2,
    };
    let refused = Problem::WatchRefused { unwatched: 2 };
    for (others, no_instance, problem) in [
        ((1, 120), None, limit),
        ((0, 0), Some(Refusal::Full), limit),
        ((0, 0), Some(Refusal::Other), refused),
    ] {
        let mut rig = Rig::new(&["a"], AMPLE);
        rig.world.set(|w| {
            w.others = others;
            w.no_instance = no_instance;
        });
        rig.settle();
        assert_eq!(rig.w.problems(FOLDER), [problem]);
        assert!(rig.w.signal().is_none());
        rig.s.file("a/f", b"x");
        rig.wait(1);
        assert_eq!(rig.view, rig.disk());
        // Once there is room, a scan of the whole folder tries again.
        rig.world.set(|w| {
            w.others = (0, 0);
            w.no_instance = None;
        });
        rig.now += ESTIMATE_AGE;
        rig.answer(&Area::WHOLE, |_| {});
        assert_eq!(rig.watches(), 2);
        assert_eq!(rig.w.problems(FOLDER), []);
    }
}

#[test]
fn a_watch_the_system_refuses_is_on_the_timer_and_not_asked_for_at_every_scan() {
    let mut rig = Rig::new(&["a"], AMPLE);
    rig.world.set(|w| w.refuse = true);
    rig.settle();
    assert_eq!(rig.unwatched(), [("watch-refused", 2)]);
    assert_eq!(
        rig.w.problems(FOLDER)[0].to_string(),
        "The system refuses to watch directories: 2 directories of this folder are checked \
         every 10 minutes instead of at once"
    );
    rig.world.set(|w| w.refuse = false);
    rig.answer(&Area::listing(at("a")), |_| {});
    assert_eq!(rig.watches(), 0);
    rig.answer(&Area::WHOLE, |_| {});
    assert_eq!(rig.watches(), 2);
}

#[test]
fn events_that_cannot_be_read_put_every_folder_on_the_timer() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.file("a/f", b"x");
    rig.world.set(|w| w.broken = true);
    assert_eq!(rig.named(), [Area::WHOLE]);
    rig.world.set(|w| w.broken = false);
    rig.answer(&Area::WHOLE, |_| {});
    assert_eq!(rig.view, rig.disk());
    assert_eq!(rig.unwatched(), [("watch-refused", 2)]);
    assert!(rig.w.signal().is_none());
    rig.s.file("a/g", b"x");
    rig.wait(1);
    assert_eq!(rig.view, rig.disk());
}

/// The root's marker removed or the root renamed: the folder is lost, told
/// once, and watched no more; nothing is named, so nothing reads as deleted.
#[test]
fn a_lost_root_is_told_once_and_never_scanned() {
    let removed: fn(&Scratch) = |s| s.try_remove("");
    let marker: fn(&Scratch) = |s| s.try_remove(HIDDEN_DIR);
    let renamed: fn(&Scratch) = Scratch::rename_root;
    for (change, how) in [
        (removed, Lost::Removed),
        (marker, Lost::Removed),
        (renamed, Lost::Renamed),
    ] {
        let mut rig = Rig::ready(&["a/b"]);
        change(&rig.s);
        assert_eq!(rig.named(), []);
        assert_eq!(rig.lost, [how]);
        assert_eq!(rig.watches(), 0);
        assert_eq!(rig.w.wake(), None);
        rig.wait(1);
        assert_eq!(rig.lost, [how]);
    }
}

#[test]
fn an_unmounted_root_is_lost() {
    let mut rig = Rig::ready(&["a"]);
    let wd = *rig.w.names.keys().next().unwrap();
    let event = |wd| Event {
        wd,
        what: What::Unmounted,
        dir: false,
        name: Vec::new(),
    };
    // One for a watch that is not known is nothing.
    rig.world.set(|w| w.inject = vec![event(-5)]);
    assert_eq!(rig.named(), []);
    assert_eq!(rig.lost, []);
    rig.world.set(|w| w.inject = vec![event(wd)]);
    assert_eq!(rig.named(), []);
    assert_eq!(rig.lost, [Lost::Unmounted]);
}

/// The kernel ends the root's watch.
#[test]
fn a_root_whose_watch_ends_is_lost() {
    let mut rig = Rig::ready(&["a"]);
    let ended = Event {
        wd: rig.wd(""),
        what: What::Ended,
        dir: false,
        name: Vec::new(),
    };
    rig.world.set(|w| w.inject = vec![ended]);
    assert_eq!(rig.named(), []);
    assert_eq!(rig.lost, [Lost::Removed]);
}

/// The root's marker is found changed only when watches are placed.
#[test]
fn a_root_that_refuses_when_its_watch_is_placed_is_lost() {
    let mut rig = Rig::new(&["a"], AMPLE);
    rig.answer(&Area::WHOLE, |s| s.try_remove(HIDDEN_DIR));
    assert_eq!(rig.w.wake(), Some(Duration::ZERO));
    assert_eq!(rig.named(), []);
    assert_eq!(rig.lost, [Lost::Removed]);
}

/// The caller's own scan found the root gone, and it closes the folder or
/// opens it again before it hears so from the watcher.
#[test]
fn a_folder_closed_or_opened_again_is_not_called_lost() {
    for open in [false, true] {
        let mut rig = Rig::new(&["a"], AMPLE);
        rig.answer(&Area::WHOLE, |s| s.try_remove(HIDDEN_DIR));
        if open {
            let root = scratch::open(&rig.s.root(), NamePolicy::native()).unwrap();
            rig.w.open(FOLDER, Arc::new(root), rig.now);
        } else {
            rig.w.close(FOLDER);
        }
        rig.named();
        assert_eq!(rig.lost, [], "{open}");
    }
}

/// The folder's number is the caller's, and stays when it is opened again.
#[test]
fn a_late_scan_of_the_old_root_does_not_lose_the_folder_opened_again() {
    let mut rig = Rig::new(&["a"], AMPLE);
    assert_eq!(rig.named(), [Area::WHOLE]);
    let old = Arc::clone(&rig.root);
    rig.s.try_remove(HIDDEN_DIR);
    let e = old.top().err().unwrap();
    assert!(matches!(e, ResolveError::RootChanged));
    rig.w.scanned(FOLDER, &Area::WHOLE, Err(&e), rig.now);
    assert_eq!(rig.named(), []);
    assert_eq!(std::mem::take(&mut rig.lost), [Lost::Removed]);
    rig.root = Arc::new(scratch::open(&rig.s.root(), NamePolicy::native()).unwrap());
    rig.w.open(FOLDER, Arc::clone(&rig.root), rig.now);
    rig.w
        .scanned(FOLDER, &Area::listing(at("a")), Err(&e), rig.now);
    rig.settle();
    assert_eq!(rig.lost, []);
    assert_eq!(rig.unwatched(), []);
    assert_eq!(rig.view, rig.disk());
    assert_eq!(rig.watches(), 2);
    // What it did not read is looked at once more.
    rig.wait(1);
    assert_eq!(rig.w.wake(), None);
}

/// A scan that failed is named again on the timer; one that found the root
/// changed loses the folder.
#[test]
fn a_scan_that_failed_is_named_again() {
    let mut rig = Rig::new(&["a"], AMPLE);
    assert_eq!(rig.named(), [Area::WHOLE]);
    let e = ResolveError::Io(io::ErrorKind::Other.into());
    rig.w.scanned(FOLDER, &Area::WHOLE, Err(&e), rig.now);
    assert_eq!(rig.named(), []);
    let problem = Problem::Unreadable { unwatched: 1 };
    assert_eq!(rig.w.problems(FOLDER), [problem]);
    assert_eq!(problem.code(), "unreadable");
    assert_eq!(
        problem.to_string(),
        "The system refuses to read directories: 1 directory of this folder is checked every 10 \
         minutes instead of at once"
    );
    rig.wait(1);
    assert_eq!(rig.unwatched(), []);
    assert_eq!(rig.view, rig.disk());
    assert_eq!(rig.watches(), 2);
    assert_eq!(rig.w.wake(), None);
    rig.s.try_remove(HIDDEN_DIR);
    let e = ResolveError::RootChanged;
    rig.w.scanned(FOLDER, &Area::WHOLE, Err(&e), rig.now);
    // Told once, though the scan of another area found it too.
    rig.w.scanned(FOLDER, &Area::WHOLE, Err(&e), rig.now);
    assert_eq!(rig.named(), []);
    assert_eq!(rig.lost, [Lost::Removed]);
}

/// Scans that are never handed back: their areas are named at each turn of
/// the timer, until one is.
#[test]
fn an_area_whose_scan_never_comes_back_is_named_again() {
    let mut rig = Rig::new(&["a"], AMPLE);
    for _ in 0..3 {
        assert!(rig.named().contains(&Area::WHOLE));
        assert_eq!(rig.named(), []);
        rig.now += TIMED_SCAN;
    }
    rig.settle();
    rig.s.file("a/f", b"x");
    let listing = Area::listing(at("a"));
    assert_eq!(rig.named(), std::slice::from_ref(&listing));
    rig.now += TIMED_SCAN;
    assert_eq!(rig.named(), std::slice::from_ref(&listing));
    rig.answer(&listing, |_| {});
    assert_eq!(rig.w.wake(), None);
    assert_eq!(rig.view, rig.disk());
}

/// One scan could not open a directory that is there; the events that told
/// of it are spent.
#[test]
fn a_directory_one_scan_could_not_read_is_named_on_the_timer() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.dir("a/x");
    let listing = Area::listing(at("a"));
    assert_eq!(rig.named(), std::slice::from_ref(&listing));
    let e = ResolveError::Io(io::ErrorKind::Other.into());
    let scan = Scan::refused_at(at("a/x").unwrap(), e);
    rig.w.scanned(FOLDER, &listing, Ok(&scan), rig.now);
    rig.s.file("a/x/f", b"x");
    assert_eq!(rig.unwatched(), [("unreadable", 1)]);
    rig.wait(1);
    assert_eq!(rig.unwatched(), []);
    assert_eq!(rig.view, rig.disk());
    assert_eq!(rig.watches(), 3);
}

/// The marker of another folder in this one is removed: no event says so,
/// since nothing in it is watched.
#[test]
fn a_nested_folder_that_is_one_no_more_is_found_on_the_timer() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.nested_folder("a/new");
    rig.settle();
    rig.s.try_remove(&format!("a/new/{HIDDEN_DIR}"));
    rig.s.file("a/new/f", b"x");
    rig.wait(1);
    assert_eq!(rig.view, rig.disk());
    assert!(rig.view.contains_key("a/new/f"));
    assert_eq!(rig.watches(), 3);
    assert_eq!(rig.w.wake(), None);
}

/// The timer names a nested folder and the directory above it together; the
/// marker goes between the two scans.
#[test]
fn a_directory_readable_only_in_the_second_scan_of_a_turn_is_watched() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.nested_folder("a/new");
    rig.settle();
    rig.now += TIMED_SCAN;
    let areas = rig.named();
    assert_eq!(areas, [Area::listing(at("a")), Area::tree(at("a/new"))]);
    rig.answer(&areas[0], |_| {});
    rig.s.try_remove(&format!("a/new/{HIDDEN_DIR}"));
    rig.answer(&areas[1], |_| {});
    rig.settle();
    assert_eq!(rig.watches(), 3);
    assert_eq!(rig.w.wake(), None);
    rig.s.file("a/new/f", b"x");
    rig.settle();
    assert_eq!(rig.view, rig.disk());
}

/// Of what was named with it or before; not of a neighbour whose name begins
/// with its own.
#[test]
fn a_tree_handed_back_stands_for_the_areas_beneath_it() {
    let out = |rig: &Rig| {
        let [listings, trees, _] = rig.w.folders[&FOLDER].areas.owed();
        [listings, trees].map(|out| out.into_iter().map(str::to_owned).collect::<Vec<_>>())
    };
    let mut rig = Rig::ready(&[]);
    rig.s.dir("a");
    rig.s.dir("ab");
    assert_eq!(rig.answered(), [Area::listing(None)]);
    let kinds = [Area::listing, Area::tree];
    let both = kinds.map(|k| ["a", "ab"].map(|d| k(at(d))));
    assert_eq!(rig.named(), both.concat());
    rig.answer(&Area::tree(at("a")), |_| {});
    assert_eq!(out(&rig), [["ab"], ["ab"]]);
    rig.world.set(|w| w.overflow = true);
    assert_eq!(rig.named(), [Area::WHOLE]);
    rig.answer(&Area::WHOLE, |_| {});
    assert_eq!(out(&rig), [const { Vec::<String>::new() }; 2]);
}

/// A tree named, and never handed back, after the whole folder was scanned
/// but before that is handed back, is named again.
#[test]
fn an_older_scan_of_the_whole_folder_does_not_stand_for_a_newer_tree() {
    let mut rig = Rig::ready(&["a"]);
    rig.world.set(|w| w.overflow = true);
    assert_eq!(rig.named(), [Area::WHOLE]);
    let old = rig.read(&Area::WHOLE);
    rig.s.dir("a/new");
    assert_eq!(rig.answered(), [Area::listing(at("a"))]);
    let tree = Area::tree(at("a/new"));
    assert!(rig.named().contains(&tree));
    rig.hand_back(&Area::WHOLE, &old);
    rig.now += TIMED_SCAN;
    assert!(rig.named().contains(&tree));
}

/// The caller scans the whole folder now and then without being told to. The
/// watcher does not know when: it read `a` before the change whose listing
/// failed, or is still out.
#[test]
fn a_scan_that_was_not_named_stands_for_no_other() {
    for fail in [true, false] {
        let mut rig = Rig::ready(&["a"]);
        let own = rig.read(&Area::WHOLE);
        rig.s.file("a/f", b"x");
        let listing = Area::listing(at("a"));
        assert_eq!(rig.named(), std::slice::from_ref(&listing));
        if fail {
            rig.hand_back(&listing, &failed());
        }
        rig.now += LONGEST;
        rig.hand_back(&Area::WHOLE, &own);
        rig.wait(1);
        assert_eq!(rig.view, rig.disk(), "{fail}");
    }
}

/// A scan of the whole folder takes so long that a second is started beside
/// it. `a/f` was saved behind the first, whose events were lost; the second
/// fails, and then the first comes back.
#[test]
fn an_old_scan_handed_back_after_the_newer_one_failed_hides_nothing() {
    let mut rig = Rig::ready(&["a"]);
    rig.world.set(|w| w.overflow = true);
    assert_eq!(rig.named(), [Area::WHOLE]);
    let old = rig.read(&Area::WHOLE);
    rig.s.file("a/f", b"x");
    rig.world.set(|w| w.overflow = true);
    assert_eq!(rig.poll(), []);
    rig.now += TIMED_SCAN;
    assert_eq!(rig.poll(), [Area::WHOLE]);
    rig.hand_back(&Area::WHOLE, &failed());
    rig.now += LONGEST;
    rig.hand_back(&Area::WHOLE, &old);
    rig.settle();
    rig.wait(1);
    assert_eq!(rig.view, rig.disk());
}

/// Named twice, the whole folder counts from the first time: a listing that
/// failed between is not hidden by the first scan.
#[test]
fn a_scan_named_twice_stands_only_for_what_came_before_the_first() {
    let mut rig = Rig::ready(&["a"]);
    rig.world.set(|w| w.overflow = true);
    assert_eq!(rig.named(), [Area::WHOLE]);
    let old = rig.read(&Area::WHOLE);
    rig.s.file("a/f", b"x");
    let listing = Area::listing(at("a"));
    assert_eq!(rig.named(), std::slice::from_ref(&listing));
    rig.hand_back(&listing, &failed());
    rig.now += TIMED_SCAN;
    assert!(rig.named().contains(&Area::WHOLE));
    rig.hand_back(&Area::WHOLE, &old);
    assert_eq!(rig.w.folders[&FOLDER].areas.owed()[2], ["a"]);
}

/// A listing named twice counts from the last time: a scan of the whole
/// folder that began between the two does not stand for it.
#[test]
fn a_listing_named_again_is_newer_than_a_scan_begun_before_that() {
    let mut rig = Rig::ready(&["a"]);
    let listing = Area::listing(at("a"));
    rig.s.file("a/f", b"x");
    assert_eq!(rig.named(), std::slice::from_ref(&listing));
    rig.now += TIMED_SCAN / 2;
    rig.world.set(|w| w.overflow = true);
    assert_eq!(rig.named(), [Area::WHOLE]);
    let old = rig.read(&Area::WHOLE);
    rig.s.file("a/g", b"new");
    rig.now += TIMED_SCAN / 2;
    assert_eq!(rig.named(), std::slice::from_ref(&listing));
    rig.hand_back(&Area::WHOLE, &old);
    assert_eq!(rig.w.folders[&FOLDER].areas.owed()[0], ["a"]);
    rig.settle();
    rig.wait(1);
    assert_eq!(rig.view, rig.disk());
}

/// What disk a folder is on is asked when watches are placed, and none is
/// placed while that cannot be told.
#[test]
fn a_root_that_cannot_be_read_gets_no_watches() {
    if as_root() {
        return;
    }
    let mut rig = Rig::new(&["a"], AMPLE);
    assert_eq!(rig.named(), [Area::WHOLE]);
    rig.answer(&Area::WHOLE, |s| s.chmod("", 0));
    rig.s.chmod("", 0o700);
    assert_eq!(rig.watches(), 0);
    assert_eq!(rig.unwatched(), [("watch-refused", 2)]);
    rig.answer(&Area::WHOLE, |_| {});
    rig.settle();
    assert_eq!(rig.watches(), 2);
    assert_eq!(rig.view, rig.disk());
}

/// A program writes beneath a directory that no scan can enter just then:
/// the change is named again once it can.
#[test]
fn a_change_beneath_an_unreadable_directory_is_named_once_it_is_readable() {
    if as_root() {
        return;
    }
    let mut rig = Rig::ready(&["a/b"]);
    rig.s.file("a/b/f", b"x");
    rig.settle();
    let mut write = rig.s.appender("a/b/f");
    rig.s.chmod("a", 0);
    write();
    rig.settle();
    rig.wait(1);
    rig.s.chmod("a", 0o700);
    rig.settle();
    assert_eq!(rig.view, rig.disk());
    assert_eq!(rig.view["a/b/f"].2.unwrap().0, 2);
    assert_eq!(rig.unwatched(), []);
    rig.wait(1);
    assert_eq!(rig.w.wake(), None);
}

/// Other machines' changes on a network disk are not reported.
#[test]
fn a_folder_on_a_network_disk_is_on_the_timer() {
    let mut rig = Rig::new(&["a"], AMPLE);
    // Also when it could not be told at first.
    rig.world.set(|w| w.network = true);
    rig.settle();
    assert_eq!(rig.watches(), 0);
    let problem = Problem::NetworkDisk { unwatched: 2 };
    assert_eq!(rig.w.problems(FOLDER), [problem]);
    assert_eq!(problem.code(), "network-disk");
    assert_eq!(
        problem.to_string(),
        "This folder's disk does not report every change: 2 directories of this folder are \
         checked every 10 minutes instead of at once"
    );
    rig.s.file("a/f", b"x");
    rig.wait(1);
    assert_eq!(rig.view, rig.disk());
}

#[test]
fn the_hidden_directory_is_neither_watched_nor_named() {
    let mut rig = Rig::ready(&["a"]);
    assert_eq!(rig.watches(), 2);
    rig.s.dir(&format!("{HIDDEN_DIR}/tmp"));
    rig.s.file(&format!("{HIDDEN_DIR}/tmp/f"), b"x");
    rig.s.chmod(HIDDEN_DIR, 0o700);
    assert_eq!(rig.named(), []);
    // What is placed from it is a change where it lands.
    rig.s.rename(&format!("{HIDDEN_DIR}/tmp/f"), "a/f");
    assert_eq!(rig.named(), [Area::listing(at("a"))]);
}

/// TM-4: a link in the folder is never followed, not even one that took a
/// directory's place after the scan saw it.
#[test]
fn tm_4_no_watch_goes_through_a_symbolic_link() {
    let mut rig = Rig::new(&["a"], AMPLE);
    let outside = rig.s.outside();
    rig.s.link("l", &outside);
    rig.answer(&Area::WHOLE, |s| {
        s.rename("a", "b");
        s.link("a", &s.outside());
    });
    rig.settle();
    assert_eq!(rig.watches(), 2, "the root and b");
    rig.s.outside_file("secret");
    assert_eq!(rig.named(), []);
    assert_eq!(rig.view, rig.disk());
}

/// One directory by two paths, here two folders at one root: the first keeps
/// the watch, the other is on the timer, and neither takes it from the other
/// without end.
#[test]
fn a_directory_reached_by_two_paths_keeps_its_first_watch() {
    let mut rig = Rig::ready(&["a"]);
    let other = Folder(8);
    let root = Arc::new(scratch::open(&rig.s.root(), NamePolicy::native()).unwrap());
    rig.w.open(other, root, rig.now);
    let scan = scan(&rig.root, &|_: &IndexPath, _: Kind| false).unwrap();
    rig.w.scanned(other, &Area::WHOLE, Ok(&scan), rig.now);
    assert_eq!(rig.watches(), 2);
    assert_eq!(rig.unwatched(), []);
    assert_eq!(
        rig.w.problems(other),
        [Problem::WatchRefused { unwatched: 2 }]
    );
    rig.w.close(other);
    assert_eq!(rig.w.problems(other), []);
    rig.s.file("a/f", b"x");
    assert_eq!(rig.named(), [Area::listing(at("a"))]);
    assert!(rig.w.signal().is_some());
    rig.w.close(FOLDER);
    assert_eq!(rig.watches(), 0);
    // The instance counts against the limit: it goes with the last folder.
    assert!(rig.w.signal().is_none());
}

/// A directory takes another's place between the scan after an overflow and
/// the watcher's hearing of it: what each held is named by the new path.
#[test]
fn a_directory_that_takes_another_ones_place_during_a_scan_is_named() {
    let mut rig = Rig::ready(&["a/b/old", "b"]);
    rig.s.file("b/f", b"x");
    rig.world.set(|w| w.overflow = true);
    assert_eq!(rig.named(), [Area::WHOLE]);
    rig.answer(&Area::WHOLE, |s| {
        s.move_out("a/b", "gone");
        s.rename("b", "a/b");
    });
    rig.settle();
    assert_eq!(rig.view, rig.disk());
    assert!(rig.view.contains_key("a/b/f"));
}

/// A directory watched beneath one that is not: its own events are the only
/// sign that it is renamed or removed.
#[test]
fn a_directory_whose_parent_has_no_watch_reports_its_own_end() {
    for remove in [true, false] {
        let mut rig = Rig::ready(&["a/b"]);
        let parent = rig.wd("a");
        rig.w.kernel.remove(parent);
        rig.w.names.remove(&parent);
        if remove {
            rig.s.try_remove("a/b");
        } else {
            rig.s.move_out("a/b", "gone");
        }
        assert_eq!(rig.named(), [Area::listing(at("a"))], "{remove}");
        assert!(!rig.watched().contains(&"a/b".to_owned()));
    }
}

/// A removed directory that a program holds open reports its end only once
/// that program lets go: its parent's event is enough. A change to a
/// directory's mode leaves its watch.
#[test]
fn a_removed_directory_still_held_open_is_forgotten_at_once() {
    let mut rig = Rig::ready(&["a"]);
    let wd = rig.wd("a");
    rig.s.chmod("a", 0o700);
    assert_eq!(rig.answered(), ["", "a"].map(|d| Area::listing(at(d))));
    assert_eq!(rig.wd("a"), wd);
    let _held = rig.root.dir(&at("a").unwrap()).unwrap();
    rig.s.try_remove("a");
    assert_eq!(rig.named(), [Area::listing(None)]);
    assert_eq!(rig.watches(), 1);
}

/// The same with no watch on the parent: the scan alone shows that another
/// directory has the name.
#[test]
fn a_directory_replaced_unseen_is_watched_once_a_scan_finds_it() {
    let mut rig = Rig::ready(&["a/b"]);
    let parent = rig.wd("a");
    rig.w.kernel.remove(parent);
    rig.w.names.remove(&parent);
    let _held = rig.root.dir(&at("a/b").unwrap()).unwrap();
    rig.s.try_remove("a/b");
    rig.s.dir("a/b");
    assert_eq!(rig.named(), []);
    rig.answer(&Area::listing(at("a")), |_| {});
    let b = [Area::listing(at("a/b")), Area::tree(at("a/b"))];
    assert_eq!(rig.answered(), b);
    rig.s.file("a/b/f", b"x");
    assert_eq!(rig.named(), [Area::listing(at("a/b"))]);
}

/// A name that is no path of the index still names its directory.
#[test]
fn a_name_that_is_not_text_names_its_directory() {
    let mut rig = Rig::ready(&["a"]);
    rig.s.raw_file("a", b"\xff");
    assert_eq!(rig.answered(), [Area::listing(at("a"))]);
    let wd = rig.wd("a");
    let left = Event {
        wd,
        what: What::Left,
        dir: true,
        name: b"\xff".to_vec(),
    };
    rig.world.set(|w| w.inject = vec![left]);
    assert_eq!(rig.named(), [Area::listing(at("a"))]);
    assert_eq!(rig.watches(), 2);
}

proptest! {
    /// The same when scans come back late, in any order, or failed: the
    /// timer finds what failed.
    #[test]
    fn scans_handed_back_late_in_any_order_or_failed_lose_nothing(
        steps in prop::collection::vec(a_late_step(), 1..50),
    ) {
        let mut rig = Rig::new(&["a/b"], AMPLE);
        run_late(&mut rig, &steps);
        rig.settle();
        rig.wait(3);
        prop_assert_eq!(&rig.view, &rig.disk());
        prop_assert_eq!(rig.unwatched(), []);
    }

    /// Whatever the order of changes, reads and scans, an engine that scans
    /// only what it is told to ends up knowing the disk, without the timer.
    #[test]
    fn an_engine_that_scans_only_what_is_named_knows_the_disk(
        steps in prop::collection::vec(a_step(), 1..40),
    ) {
        let mut rig = Rig::new(&["a/b"], AMPLE);
        run(&mut rig, &steps);
        rig.settle();
        prop_assert_eq!(&rig.view, &rig.disk());
        prop_assert_eq!(rig.unwatched(), []);
        let dirs = rig.view.values().filter(|k| k.0 == Kind::Directory).count();
        prop_assert_eq!(rig.watches(), u64::try_from(dirs).unwrap() + 1);
        prop_assert_eq!(rig.watched().len(), dirs + 1);
    }

    /// The same under a limit that leaves few watches, and in a pool that is
    /// fuller than it looks, once the timer has run out as often as the tree
    /// is deep.
    #[test]
    fn with_too_few_watches_the_timer_finds_the_rest(
        steps in prop::collection::vec(a_step(), 1..40),
        limit in 0..24_u64,
        room in prop::option::of(0..8_usize),
    ) {
        let mut rig = Rig::new(&["a/b"], Some(tight(limit)));
        rig.world.set(|w| w.room = room);
        run(&mut rig, &steps);
        rig.settle();
        rig.wait(5);
        prop_assert_eq!(&rig.view, &rig.disk());
        prop_assert!(rig.watches() <= limit / 2);
        let dirs = rig.view.values().filter(|k| k.0 == Kind::Directory).count();
        let timed: u64 = rig.unwatched().iter().map(|p| p.1).sum();
        prop_assert_eq!(rig.watches() + timed, u64::try_from(dirs).unwrap() + 1);
        prop_assert_eq!(u64::try_from(rig.watched().len()).unwrap(), rig.watches());
    }
}
