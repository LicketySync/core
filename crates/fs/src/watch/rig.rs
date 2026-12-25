// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the tests of every system's watcher share: an engine that scans only
//! what it is told to, and random changes to a small tree. Time is a number.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use proptest::prelude::*;

use super::TIMED_SCAN;
use super::hint::{Folder, Lost, Notice, Watcher};
use super::pending::{LONGEST, QUIET, beneath, key};
use crate::name::{IndexPath, NamePolicy};
use crate::resolver::scratch::{self, Scratch};
use crate::resolver::{Entry, FileId, Kind, ResolveError, Root, Time};
use crate::scan::{Area, Depth, Scan, parent_of, scan, scan_area};

pub(super) const FOLDER: Folder = Folder(7);

pub(super) fn at(path: &str) -> Option<IndexPath> {
    (!path.is_empty()).then(|| NamePolicy::native().index_path(path).unwrap())
}

/// What a test knows of a path: files by all a scan compares, directories
/// only by identity, since their times change with what they hold.
pub(super) type Known = (Kind, FileId, Option<(u64, Time)>);

pub(super) fn known(e: &Entry) -> Known {
    let content = (e.kind == Kind::File).then_some((e.size, e.mtime));
    (e.kind, e.id, content)
}

fn inside(area: &Area, path: &IndexPath) -> bool {
    match area.depth {
        Depth::Listing => parent_of(path) == area.dir,
        Depth::Tree => area
            .dir
            .as_ref()
            .is_none_or(|d| path.as_str().starts_with(&format!("{}/", d.as_str()))),
    }
}

/// A watcher under test.
pub(super) trait Tested: Watcher {
    /// When the next area of `folder` is due, the timer left out.
    fn waiting(&self, folder: Folder) -> Option<Duration>;
}

/// The system beneath a watcher under test.
pub(super) trait World {
    /// What it reports next is lost, and it says so.
    fn overflow(&self);
    /// The disk beneath `s` changed: a system that only acts one reports it.
    fn changed(&self, _: &Scratch) {}
}

/// A folder, its watcher, and what an engine that scans only what it is told
/// to knows of the disk.
pub(super) struct Rig<W, S> {
    pub(super) w: W,
    pub(super) root: Arc<Root>,
    pub(super) world: S,
    // After what holds it open: Windows removes nothing beneath an open file.
    pub(super) s: Scratch,
    pub(super) now: Duration,
    pub(super) view: BTreeMap<String, Known>,
    pub(super) lost: Vec<Lost>,
    /// Held while the test runs.
    _guard: Box<dyn std::any::Any>,
}

impl<W: Tested, S: World> Rig<W, S> {
    /// The folder in `s`, opened and not scanned yet.
    pub(super) fn over(s: Scratch, mut w: W, world: S, guard: impl std::any::Any) -> Self {
        let root = Arc::new(scratch::open(&s.root(), NamePolicy::native()).unwrap());
        w.open(FOLDER, Arc::clone(&root), Duration::ZERO);
        Self {
            s,
            root,
            world,
            w,
            now: Duration::ZERO,
            view: BTreeMap::new(),
            lost: Vec::new(),
            _guard: Box::new(guard),
        }
    }

    pub(super) fn disk(&self) -> BTreeMap<String, Known> {
        let scan = scan(&self.root, &|_: &IndexPath, _: Kind| false).unwrap();
        let found = scan.found().iter();
        found
            .map(|f| (f.path.as_str().to_owned(), known(&f.entry)))
            .collect()
    }

    pub(super) fn drop_beneath(&mut self, key: &str) {
        let keys: Vec<String> = self
            .view
            .range(beneath(key))
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            self.view.remove(&k);
        }
    }

    /// Scans `area` as the engine would, and does not tell the watcher yet.
    pub(super) fn read(&mut self, area: &Area) -> Result<Scan, ResolveError> {
        let scan = scan_area(&self.root, area, &|_: &IndexPath, _: Kind| false)?;
        let found = scan.found();
        let mut now: BTreeMap<String, Known> = found
            .iter()
            .map(|f| (f.path.as_str().to_owned(), known(&f.entry)))
            .collect();
        // As [`Watcher`] asks: beneath a directory that is not known, each path
        // is looked up once more.
        let dir = key(area.dir.as_ref());
        if !dir.is_empty() && self.view.get(dir).map(|known| known.0) != Some(Kind::Directory) {
            let disk = self.disk();
            now.retain(|path, _| disk.contains_key(path));
        }
        match area.depth {
            Depth::Tree => self.drop_beneath(key(area.dir.as_ref())),
            Depth::Listing => {
                let children: Vec<String> = self
                    .view
                    .range(beneath(key(area.dir.as_ref())))
                    .filter(|(k, _)| inside(area, &at(k).unwrap()))
                    // Of a directory that took another's place, a listing
                    // says nothing of what it holds: that must be named.
                    .filter(|(k, v)| now.get(*k).map(|n| n.0) != Some(v.0))
                    .map(|(k, _)| k.clone())
                    .collect();
                for c in children {
                    self.view.remove(&c);
                    self.drop_beneath(&c);
                }
                // What is known beneath a child that is not.
                let from = if dir.is_empty() { 0 } else { dir.len() + 1 };
                let above = |k: &str| {
                    let child = from + k.get(from..)?.find('/')?;
                    k.get(..child).map(str::to_owned)
                };
                let beneath = self.view.range(beneath(dir));
                let orphans: BTreeSet<String> = beneath
                    .filter_map(|(k, _)| above(k))
                    .filter(|c| now.get(c).map(|n| n.0) != Some(Kind::Directory))
                    .collect();
                for c in orphans {
                    self.drop_beneath(&c);
                }
            }
        }
        self.view.extend(now);
        Ok(scan)
    }

    pub(super) fn hand_back(&mut self, area: &Area, scan: &Result<Scan, ResolveError>) {
        self.w.scanned(FOLDER, area, scan.as_ref(), self.now);
    }

    /// Scans `area` and hands it back; `between` happens after the scan and
    /// before the watcher hears of it.
    pub(super) fn answer(&mut self, area: &Area, between: impl FnOnce(&Scratch)) {
        let scan = self.read(area);
        between(&self.s);
        self.world.changed(&self.s);
        self.hand_back(area, &scan);
    }

    /// The areas due now.
    pub(super) fn poll(&mut self) -> Vec<Area> {
        let mut areas = Vec::new();
        for notice in self.w.poll(self.now) {
            match notice {
                Notice::Scan { folder, area } => {
                    assert_eq!(folder, FOLDER);
                    areas.push(area);
                }
                Notice::Lost { how, .. } => self.lost.push(how),
            }
        }
        areas
    }

    /// Takes in what happened, then the areas due once all is quiet.
    pub(super) fn named(&mut self) -> Vec<Area> {
        let mut areas = self.poll();
        self.now += LONGEST;
        areas.extend(self.poll());
        areas
    }

    /// As [`Rig::named`], each area scanned and handed back.
    pub(super) fn answered(&mut self) -> Vec<Area> {
        let areas = self.named();
        for area in &areas {
            self.answer(area, |_| {});
        }
        areas
    }

    /// Scans what is named until nothing but the timer is left.
    pub(super) fn settle(&mut self) {
        for _ in 0..200 {
            let areas = self.poll();
            for area in &areas {
                self.answer(area, |_| {});
            }
            let waiting = self.w.waiting(FOLDER);
            match waiting {
                Some(t) => self.now = self.now.max(t),
                None if areas.is_empty() => return,
                None => {}
            }
        }
        panic!("the watcher never comes to rest");
    }

    /// Lets the timer run out `times` times.
    pub(super) fn wait(&mut self, times: usize) {
        for _ in 0..times {
            self.now += TIMED_SCAN;
            self.settle();
        }
    }

    pub(super) fn unwatched(&self) -> Vec<(&'static str, u64)> {
        let problems = self.w.problems(FOLDER);
        problems.iter().map(|p| (p.code(), p.unwatched())).collect()
    }
}

/// A scan that failed.
pub(super) fn failed() -> Result<Scan, ResolveError> {
    Err(ResolveError::Io(io::ErrorKind::Other.into()))
}

/// A change to the disk, at paths of a small tree.
#[derive(Clone, Debug)]
pub(super) enum Change {
    Dir(String),
    File(String, usize),
    Rename(String, String),
    Remove(String),
    Out(String, u8),
    In(u8, String),
}

impl Change {
    pub(super) fn make(&self, s: &Scratch) {
        match self {
            Self::Dir(p) => s.try_dir(p),
            Self::File(p, n) => s.try_file(p, &vec![b'x'; *n]),
            Self::Rename(p, q) => s.try_rename(p, q),
            Self::Remove(p) => s.try_remove(p),
            Self::Out(p, n) => s.move_out(p, &n.to_string()),
            Self::In(n, p) => s.move_in(&n.to_string(), p),
        }
    }
}

#[derive(Clone, Debug)]
pub(super) enum Step {
    Change(Change),
    /// The engine scans what is due, the change between the first scan and
    /// the watcher's hearing of it.
    Answer(Option<Change>),
    /// The watcher takes in what happened, and time passes.
    Poll(u64),
    Overflow,
}

pub(super) fn path() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(vec!["a", "b", "c"]), 1..4)
        .prop_map(|names| names.join("/"))
}

pub(super) fn a_change() -> impl Strategy<Value = Change> {
    prop_oneof![
        4 => path().prop_map(Change::Dir),
        3 => (path(), 0..50_usize).prop_map(|(p, n)| Change::File(p, n)),
        3 => (path(), path()).prop_map(|(p, q)| Change::Rename(p, q)),
        1 => path().prop_map(Change::Remove),
        1 => (path(), 0..2_u8).prop_map(|(p, n)| Change::Out(p, n)),
        1 => (0..2_u8, path()).prop_map(|(n, p)| Change::In(n, p)),
    ]
}

pub(super) fn a_step() -> impl Strategy<Value = Step> {
    prop_oneof![
        8 => a_change().prop_map(Step::Change),
        4 => prop::option::of(a_change()).prop_map(Step::Answer),
        3 => (0..3000_u64).prop_map(Step::Poll),
        1 => Just(Step::Overflow),
    ]
}

pub(super) fn run<W: Tested, S: World>(rig: &mut Rig<W, S>, steps: &[Step]) {
    for step in steps {
        match step {
            Step::Change(c) => {
                c.make(&rig.s);
                rig.world.changed(&rig.s);
            }
            Step::Answer(between) => {
                rig.now += QUIET;
                let mut between = between.as_ref();
                for area in rig.poll() {
                    rig.answer(&area, |s| {
                        if let Some(c) = between.take() {
                            c.make(s);
                        }
                    });
                }
            }
            Step::Poll(ms) => {
                rig.now += Duration::from_millis(*ms);
                for area in rig.poll() {
                    rig.answer(&area, |_| {});
                }
            }
            Step::Overflow => rig.world.overflow(),
        }
    }
}

#[derive(Clone, Debug)]
pub(super) enum Late {
    Change(Change),
    /// Time passes, and what is due is read, or fails: one bit for each.
    Read(u64, u8),
    /// One of those is handed back.
    HandBack(prop::sample::Index),
    Overflow,
    /// The caller scans the whole folder without being told to.
    Own,
}

pub(super) fn a_late_step() -> impl Strategy<Value = Late> {
    prop_oneof![
        8 => a_change().prop_map(Late::Change),
        5 => (0..3000_u64, prop_oneof![Just(0), any::<u8>()]).prop_map(|(t, f)| Late::Read(t, f)),
        5 => any::<prop::sample::Index>().prop_map(Late::HandBack),
        1 => Just(Late::Overflow),
        1 => Just(Late::Own),
    ]
}

pub(super) fn run_late<W: Tested, S: World>(rig: &mut Rig<W, S>, steps: &[Late]) {
    let mut held = Vec::new();
    for step in steps {
        rig.now += Duration::from_millis(1);
        match step {
            Late::Change(c) => {
                c.make(&rig.s);
                rig.world.changed(&rig.s);
            }
            Late::Read(ms, fail) => {
                rig.now += Duration::from_millis(*ms);
                for (n, area) in rig.poll().into_iter().enumerate() {
                    let fails = fail >> (n % 8) & 1 == 1;
                    let scan = if fails { failed() } else { rig.read(&area) };
                    held.push((area, scan));
                }
            }
            Late::HandBack(which) => {
                if !held.is_empty() {
                    let (area, scan) = held.swap_remove(which.index(held.len()));
                    rig.hand_back(&area, &scan);
                }
            }
            Late::Overflow => rig.world.overflow(),
            Late::Own => {
                let scan = rig.read(&Area::WHOLE);
                held.push((Area::WHOLE, scan));
            }
        }
    }
    for (area, scan) in held {
        rig.now += Duration::from_millis(1);
        rig.hand_back(&area, &scan);
    }
}
