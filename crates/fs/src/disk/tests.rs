// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The disk on real directories, each made for its test.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};

use licketysync_sim::disk::Edit;
use licketysync_sim::disk::conformance::{self, FOLDER, Subject};

use super::*;
use rustix::io::Errno;

use crate::resolver::FileId;
use crate::resolver::fault;
use crate::resolver::scratch::{DEVICE, MARK, OWN, Scratch, mark, marker, marker_of};
use crate::resolver::tests::as_root;

const POLICY: NamePolicy = NamePolicy::native();

/// How far the disk's clock is ahead of the files' times.
const AHEAD: i64 = 3_600;

mod sync;

/// A disk on a directory of its own, and what it said that no test asked for
/// yet.
struct Files {
    scratch: Scratch,
    disk: FolderDisk,
    heard: Vec<DiskEvent>,
}

fn disk_at(path: PathBuf) -> FolderDisk {
    disk_for(FOLDER, path)
}

fn disk_for(folder: FolderId, path: PathBuf) -> FolderDisk {
    let system = system_clock();
    let clock: Clock = Box::new(move || {
        let now = system();
        Time {
            secs: now.secs + AHEAD,
            ..now
        }
    });
    FolderDisk::new(marker_of(folder), path, POLICY, clock)
}

impl Files {
    fn new() -> Self {
        let scratch = Scratch::new();
        FolderDisk::mark(&marker(), &scratch.root(), POLICY).unwrap();
        Self::on(scratch)
    }

    fn on(scratch: Scratch) -> Self {
        Self {
            disk: disk_at(scratch.root()),
            scratch,
            heard: Vec::new(),
        }
    }

    /// Ends the process and starts it again.
    fn again(self) -> Self {
        let Self { scratch, disk, .. } = self;
        drop(disk);
        Self::on(scratch)
    }

    /// The next answer, if one is outstanding.
    fn answer(&mut self) -> Option<(Ticket, Outcome)> {
        while let Some(event) = self.disk.poll() {
            match event {
                DiskEvent::Answer { ticket, outcome } => return Some((ticket, outcome)),
                event => self.heard.push(event),
            }
        }
        None
    }

    /// All the disk has to say, after two scans.
    fn news(&mut self) -> Vec<DiskEvent> {
        for _ in 0..2 {
            // The disk's own first, if one is due.
            self.heard.extend(std::iter::from_fn(|| self.disk.poll()));
            self.disk.scan(&Area::WHOLE);
            self.heard.extend(std::iter::from_fn(|| self.disk.poll()));
        }
        std::mem::take(&mut self.heard)
    }

    /// What it reports, by path.
    fn reports(&mut self) -> BTreeMap<String, Seen> {
        let news = self.news().into_iter();
        news.filter_map(|event| match event {
            DiskEvent::Report { path, seen, .. } => Some((path, seen)),
            _ => None,
        })
        .collect()
    }

    fn get(&mut self, action: Action) -> Outcome {
        static LAST: AtomicU64 = AtomicU64::new(0);
        let ticket = Ticket(LAST.fetch_add(1, Ordering::Relaxed));
        let request = Request {
            folder: FOLDER,
            action,
        };
        self.disk.ask(ticket, request);
        let (answered, outcome) = self.answer().unwrap();
        assert_eq!(answered, ticket);
        outcome
    }

    fn look(&mut self, path: &str) -> Outcome {
        self.get(Action::Look { path: path.into() })
    }

    fn stamp(&mut self, path: &str) -> Stamp {
        match self.look(path) {
            Outcome::Seen(Seen::Here(found)) => found.stamp,
            other => panic!("{path}: {other:?}"),
        }
    }

    fn read(&mut self, path: &str, stamp: Stamp) -> Outcome {
        self.get(Action::Read {
            path: path.into(),
            stamp,
            offset: 0,
            len: MAX_READ,
        })
    }

    fn fill(&mut self, offset: u64, bytes: &[u8]) -> Outcome {
        self.get(Action::Fill {
            temp: TEMP,
            offset,
            bytes: bytes.to_vec(),
        })
    }

    fn place(&mut self, path: &str, old: Expected, size: u64) -> Outcome {
        self.get(Action::Place {
            path: path.into(),
            old,
            new: New::File {
                temp: TEMP,
                size,
                mtime_ns: 1_600_000_000_000_000_007,
                mode: None,
            },
            displaced: Displaced::Archive,
        })
    }

    fn trouble(&mut self) -> Vec<Option<Trouble>> {
        let news = self.news().into_iter();
        news.filter_map(|event| match event {
            DiskEvent::Folder { trouble, .. } => Some(trouble),
            _ => None,
        })
        .collect()
    }
}

const TEMP: RecordHash = RecordHash([7; 32]);

/// A person's `edit` of the folder in `scratch`.
fn make(scratch: &Scratch, edit: Edit) {
    let root = scratch.root();
    match edit {
        Edit::Write { path, content } => Scratch::save(&root.join(path), &content),
        Edit::Mkdir { path } => Scratch::make_dir_at(&root.join(path)),
        Edit::Delete { path } => Scratch::clear(&root.join(path)),
        Edit::Rename { from, to } => {
            Scratch::clear(&root.join(&to));
            Scratch::rename_paths(&root.join(from), &root.join(to));
        }
        Edit::Link { path } => {
            Scratch::clear(&root.join(&path));
            scratch.link(&path, Path::new("/nowhere"));
        }
        Edit::Sync => {}
    }
}

impl Disk for Files {
    fn ask(&mut self, ticket: Ticket, request: Request) {
        self.disk.ask(ticket, request);
    }
}

/// This crate's disk under the suite.
struct Real;

impl Subject for Real {
    type Files = Files;

    fn fresh(&mut self) -> Files {
        Files::new()
    }

    fn answer(&mut self, files: &mut Files) -> Option<(Ticket, Outcome)> {
        files.answer()
    }

    fn news(&mut self, files: &mut Files) -> Vec<DiskEvent> {
        files.news()
    }

    fn deny(&mut self, files: &mut Files, path: &str, denied: bool) -> bool {
        // Root is refused nothing.
        if as_root() {
            return false;
        }
        let (file, dir) = if denied { (0, 0o500) } else { (0o644, 0o755) };
        files.scratch.chmod(path, file);
        files.scratch.chmod("", dir);
        true
    }

    fn alias(&mut self, files: &Files, path: &str) -> Option<String> {
        let alias = path.to_uppercase();
        Scratch::present(&files.scratch.at(&alias)).then_some(alias)
    }

    fn restart(&mut self, files: Files, meanwhile: Vec<Edit>) -> Files {
        for edit in meanwhile {
            make(&files.scratch, edit);
        }
        files.again()
    }

    fn edit(&mut self, files: &mut Files, edit: Edit) {
        make(&files.scratch, edit);
    }

    fn content(&mut self, files: &Files, path: &str) -> Option<Vec<u8>> {
        files.scratch.read(path)
    }

    fn archived(&mut self, files: &Files, path: &str) -> Vec<Vec<u8>> {
        let kept = files.scratch.files_beneath(".licketysync/archive");
        let of = format!(".licketysync/archive/{path}~");
        let kept = kept.iter().filter(|name| name.starts_with(&of));
        kept.map(|name| files.scratch.read(name).unwrap()).collect()
    }
}

#[test]
fn a_real_disk_does_what_every_disk_must() {
    assert_eq!(conformance::run(&mut Real), Ok(()));
}

const LATER_IO: Outcome = Outcome::Later(Delay::Io);
const LATER_GONE: Outcome = Outcome::Later(Delay::Gone);

fn cannot(why: Refusal) -> Outcome {
    Outcome::Cannot(why)
}

fn is_here(seen: Option<&Seen>) -> bool {
    matches!(seen, Some(Seen::Here(_)))
}

/// A folder that holds the files `paths`, all reported.
fn holding(paths: &[&str]) -> Files {
    let mut files = Files::new();
    for path in paths {
        Scratch::save(&files.scratch.at(path), b"one");
    }
    let told = files.reports();
    assert!(paths.iter().all(|path| is_here(told.get(*path))));
    files
}

/// A file that a crash left held for `path`, as [`Writer`] holds one.
fn hold(files: &Files, path: &str) {
    files.scratch.file(".licketysync/held/h9", b"held");
    let note = ".licketysync/held/h9.note";
    files.scratch.file(note, path.as_bytes());
}

#[test]
fn a_folder_without_its_marker_is_gone_never_empty() {
    let taken: [fn(&Scratch); 5] = [
        |s| s.remove(MARK),
        // Another folder's, and one from another device or that someone wrote
        // who knows the folder's ID.
        |s| s.file(MARK, mark().replace("d1", "09").as_bytes()),
        |s| s.file(MARK, mark().replace("b2", "09").as_bytes()),
        |s| s.file(MARK, "d1".repeat(32).as_bytes()),
        |s| s.file(MARK, b"short"),
    ];
    for take in taken {
        let mut files = holding(&["a"]);
        take(&files.scratch);
        files.scratch.remove("a");
        let news = files.news();
        let gone = DiskEvent::Folder {
            folder: FOLDER,
            trouble: Some(Trouble::Gone),
        };
        assert_eq!(news, [gone]);
        assert_eq!(files.look("a"), LATER_GONE);
        // Nor after a start.
        let mut files = files.again();
        assert_eq!(files.trouble(), [Some(Trouble::Gone)]);
        assert_eq!(files.look("a"), LATER_GONE);

        files.scratch.file(MARK, mark().as_bytes());
        Scratch::save(&files.scratch.at("a"), b"one");
        assert_eq!(files.trouble(), [None]);
        assert!(is_here(files.again().reports().get("a")));
    }
}

#[test]
fn an_empty_mount_point_is_a_folder_gone_and_stays_empty() {
    let mut files = holding(&["a"]);
    let (root, away) = (files.scratch.root(), files.scratch.outside().join("away"));
    Scratch::rename_paths(&root, &away);
    // The path leads nowhere, and then to an empty directory.
    assert_eq!(files.look("a"), LATER_GONE);
    Scratch::make_dir_at(&root);
    assert_eq!(files.trouble(), [Some(Trouble::Gone)]);
    assert_eq!(files.look("a"), LATER_GONE);
    assert!(Scratch::is_empty_at(&root));

    Scratch::clear(&root);
    Scratch::rename_paths(&away, &root);
    let news = files.news();
    assert!(matches!(news[0], DiskEvent::Folder { trouble: None, .. }));
    assert!(matches!(&news[1], DiskEvent::Report { path, .. } if path == "a"));
}

#[test]
fn a_folder_replaced_while_open_gets_nothing_of_the_old_one() {
    let mut files = holding(&["a"]);
    let old = files.stamp("a");
    let (root, away) = (files.scratch.root(), files.scratch.outside().join("away"));
    Scratch::rename_paths(&root, &away);
    Scratch::make_dir_at(&root);
    let remove = Action::Remove {
        path: "a".into(),
        old,
    };
    assert_eq!(files.get(remove), LATER_GONE);
    assert!(Scratch::holds(&away.join("a"), b"one"));
}

#[test]
fn a_directory_is_marked_for_one_folder_alone() {
    let scratch = Scratch::new();
    let marked = |byte, own| {
        let marker = Marker::new(FolderId([byte; 32]), DEVICE, own);
        FolderDisk::mark(&marker, &scratch.root(), POLICY)
    };
    marked(0xd1, OWN).unwrap();
    marked(0xd1, OWN).unwrap();
    assert_eq!(scratch.read(MARK).unwrap(), mark().as_bytes());
    for refused in [marked(0xd2, OWN), marked(0xd1, [9; 16])] {
        assert!(matches!(refused, Err(OpenError::Unmarked)), "{refused:?}");
        assert_eq!(scratch.read(MARK).unwrap(), mark().as_bytes());
    }
    let nowhere = scratch.at("nowhere");
    let refused = FolderDisk::mark(&marker(), &nowhere, POLICY).unwrap_err();
    assert!(matches!(refused, OpenError::Io(_)), "{refused}");
}

#[test]
fn a_request_for_another_folder_touches_nothing() {
    let mut files = holding(&["a"]);
    let request = Request {
        folder: FolderId([9; 32]),
        action: Action::Look { path: "a".into() },
    };
    files.disk.ask(Ticket(1), request);
    assert_eq!(files.answer(), Some((Ticket(1), LATER_GONE)));
}

#[test]
fn a_file_held_for_an_unknown_path_stops_every_path() {
    if as_root() {
        return;
    }
    let files = holding(&["a"]);
    hold(&files, "f");
    let note = ".licketysync/held/h9.note";
    files.scratch.chmod(note, 0);
    let mut files = files.again();
    assert_eq!(files.reports(), BTreeMap::new());
    assert_eq!(files.look("a"), LATER_IO);
    assert_eq!(files.look("f"), LATER_IO);

    files.scratch.chmod(note, 0o600);
    let told = files.reports();
    assert!(is_here(told.get("a")) && is_here(told.get("f")), "{told:?}");
    assert_eq!(files.scratch.read("f").unwrap(), b"held");
}

#[test]
fn a_file_that_cannot_be_put_back_stops_its_path_alone() {
    let files = holding(&["a"]);
    hold(&files, "f");
    let mut files = files.again();
    let stuck = |op| match op {
        fault::Op::Rename | fault::Op::Link => Err(Errno::IO),
        _ => Ok(()),
    };
    fault::with(stuck, || {
        assert_eq!(files.look("f"), LATER_IO);
        let told = files.reports();
        assert!(
            is_here(told.get("a")) && !told.contains_key("f"),
            "{told:?}"
        );
        assert!(matches!(files.look("a"), Outcome::Seen(Seen::Here(_))));
        assert_eq!(files.look("f"), LATER_IO);
    });
    assert!(is_here(files.reports().get("f")));
}

/// What the archive took though nobody deleted it is no deletion.
#[test]
fn a_file_the_archive_took_from_its_path_is_not_deleted() {
    let files = holding(&["a"]);
    hold(&files, "f");
    let held = Scratch::inode(&files.scratch.at(".licketysync/held/h9"));
    fault::make_foreign(Some(held));
    // Without a rename that replaces nothing, another user's file cannot go
    // back to its path.
    fault::refuse_flags(true);
    let mut files = files.again();
    let no_link = |op| match op {
        fault::Op::Link => Err(Errno::PERM),
        _ => Ok(()),
    };
    let (f, g) = fault::with(no_link, || (files.look("f"), files.look("g")));
    fault::refuse_flags(false);
    fault::make_foreign(None);
    assert_eq!(f, Outcome::Seen(Seen::Unseen));
    assert_eq!(g, Outcome::Seen(Seen::Absent));
    // Once a file is there again, its deletion is one.
    Scratch::save(&files.scratch.at("f"), b"new");
    assert!(is_here(files.reports().get("f")));
    files.scratch.remove("f");
    assert_eq!(files.reports().get("f"), Some(&Seen::Absent));
}

#[test]
fn a_file_the_archive_took_from_an_unknown_path_leaves_no_absence_certain() {
    let files = holding(&["a"]);
    files.scratch.file(".licketysync/held/h9", b"held");
    let mut files = files.again();
    assert_eq!(files.look("g"), Outcome::Seen(Seen::Unseen));
    assert!(matches!(files.look("a"), Outcome::Seen(Seen::Here(_))));
}

/// Linux forgets a failed flush: the next one succeeds, and proves nothing.
#[test]
fn a_file_whose_flush_failed_is_not_trusted_before_it_changes() {
    let mut files = holding(&["a"]);
    let old = files.stamp("a");
    let fail = |op| match op {
        fault::Op::SyncFile => Err(Errno::IO),
        _ => Ok(()),
    };
    assert_eq!(fault::with(fail, || files.read("a", old)), LATER_IO);
    assert_eq!(files.read("a", old), LATER_IO);
    Scratch::save(&files.scratch.at("a"), b"two");
    let new = files.stamp("a");
    assert_eq!(files.read("a", new), Outcome::Bytes(b"two".to_vec()));
}

/// The changes `body` makes or waits for, of files and of directories.
fn flushes(body: impl FnOnce()) -> (usize, usize) {
    let made = fault::recorded(body);
    let count = |is: fn(&fault::Change) -> bool| made.iter().filter(|c| is(c)).count();
    (
        count(|c| matches!(c, fault::Change::SyncFile { .. })),
        count(|c| matches!(c, fault::Change::SyncDir { .. })),
    )
}

#[test]
fn what_the_engine_writes_down_is_on_the_disk_first() {
    let mut files = holding(&["d/a"]);
    Scratch::save(&files.scratch.at("d/empty"), b"");
    let old = files.stamp("d/a");
    let part = |len| Action::Read {
        path: "d/a".into(),
        stamp: old,
        offset: 0,
        len,
    };
    let (file, dirs) = flushes(|| drop(files.get(part(2))));
    assert_eq!((file, dirs), (0, 0));
    let (file, dirs) = flushes(|| drop(files.get(part(3))));
    assert!(file == 1 && dirs >= 1);
    let (file, dirs) = flushes(|| drop(files.look("d/empty")));
    assert!(file == 1 && dirs >= 1);
    let (file, dirs) = flushes(|| drop(files.look("d/none")));
    assert!(file == 0 && dirs >= 1);
    // A look at a file with content is written down once it was read.
    assert_eq!(flushes(|| drop(files.look("d/a"))), (0, 0));
}

#[test]
fn a_save_during_a_read_is_never_mixed_into_it() {
    let mut files = holding(&["a"]);
    let old = files.stamp("a");
    let path = files.scratch.at("a");
    let edit = move |op| {
        if op == fault::Op::SyncFile {
            Scratch::save(&path, b"two");
        }
        Ok(())
    };
    let got = fault::with(edit, || files.read("a", old));
    assert!(matches!(got, Outcome::Changed(Seen::Here(_))), "{got:?}");
}

#[test]
fn a_file_saved_a_moment_ago_waits() {
    let mut files = holding(&["a"]);
    let old = files.stamp("a");
    files.scratch.file("a", b"two");
    let (secs, nanos) = files.scratch.ctime("a");
    // The clock stands at the time of the save.
    let at = Time { secs, nanos };
    files.disk.clock = Box::new(move || at);
    let busy = Outcome::Later(Delay::Busy);
    assert_eq!(files.look("a"), busy);
    // It holds something else than `old`, whatever its age.
    assert!(matches!(
        files.read("a", old),
        Outcome::Changed(Seen::Here(_))
    ));
    let new = files.news().into_iter().find_map(|event| match event {
        DiskEvent::Report { seen, .. } => Some(seen),
        _ => None,
    });
    let Some(Seen::Here(new)) = new else {
        panic!("not reported");
    };
    assert_eq!(files.read("a", new.stamp), busy);
    files.disk.clock = Box::new(move || Time {
        secs: at.secs + 1,
        ..at
    });
    assert_eq!(files.read("a", new.stamp), Outcome::Bytes(b"two".to_vec()));
}

fn entry(secs: i64, nanos: u32) -> Entry {
    let time = Time { secs, nanos };
    Entry {
        kind: Kind::File,
        size: 3,
        mtime: time,
        ctime: time,
        born: None,
        mode: 0o644,
        nlink: 1,
        id: FileId { dev: 1, ino: 2 },
    }
}

#[test]
fn a_file_is_fresh_within_the_grain_of_its_times() {
    let fresh = |entry: &Entry, millis: i64| {
        let now = sight::nanos(entry.ctime) + millis * 1_000_000;
        is_fresh(entry, sight::time(now))
    };
    let (fine, coarse) = (entry(100, 7), entry(100, 0));
    for (entry, grain) in [(fine, 100), (coarse, 2_000)] {
        assert!(fresh(&entry, 0) && fresh(&entry, grain - 1) && fresh(&entry, 1 - grain));
        assert!(!fresh(&entry, grain) && !fresh(&entry, -grain));
    }
    // One part of a second is enough to tell.
    let half = Entry {
        mtime: fine.mtime,
        ..coarse
    };
    assert!(!fresh(&half, 100));
}

#[test]
fn bytes_a_failed_write_may_have_spoilt_are_not_placed() {
    let mut files = Files::new();
    let fail = |op| match op {
        fault::Op::Write => Err(Errno::IO),
        _ => Ok(()),
    };
    let done = Outcome::Done(None);
    // Beside what was written: it stays, and the rest comes again.
    assert_eq!(files.fill(0, b"one"), done);
    assert_eq!(fault::with(fail, || files.fill(3, b"two")), LATER_IO);
    let whole = files.place("a", Expected::Absent, 6);
    assert_eq!(whole, cannot(Refusal::Incomplete));
    assert_eq!(files.fill(3, b"two"), done);
    // Over it: nothing does.
    assert_eq!(fault::with(fail, || files.fill(2, b"e")), LATER_IO);
    let whole = files.place("a", Expected::Absent, 6);
    assert_eq!(whole, cannot(Refusal::Incomplete));
    assert_eq!(files.scratch.files_beneath(".licketysync/tmp"), [""; 0]);
    assert_eq!(files.fill(0, b"onetwo"), done);
    let placed = files.place("a", Expected::Absent, 6);
    assert!(matches!(placed, Outcome::Done(Some(_))), "{placed:?}");
    assert_eq!(files.scratch.read("a").unwrap(), b"onetwo");
}

#[test]
fn a_file_not_placed_can_be_placed_later() {
    let mut files = holding(&["a"]);
    assert_eq!(files.fill(0, b"two"), Outcome::Done(None));
    let refused = files.place("a", Expected::Absent, 3);
    assert!(matches!(refused, Outcome::Changed(Seen::Here(_))));
    let full = |op| match op {
        fault::Op::Rename | fault::Op::Link => Err(Errno::NOSPC),
        _ => Ok(()),
    };
    let refused = fault::with(full, || files.place("b", Expected::Absent, 3));
    assert_eq!(refused, Outcome::Later(Delay::Full));
    let placed = files.place("b", Expected::Absent, 3);
    assert!(matches!(placed, Outcome::Done(Some(_))), "{placed:?}");
    assert_eq!(files.scratch.read("a").unwrap(), b"one");
    assert_eq!(files.scratch.read("b").unwrap(), b"two");
}

#[test]
fn one_scan_alone_finds_no_deletion() {
    let mut files = holding(&["a", "d/b"]);
    for path in ["a", "d/b"] {
        let area = |path: &str| {
            let dir = path
                .rsplit_once('/')
                .map(|(dir, _)| POLICY.index_path(dir).unwrap());
            Area { dir, ..Area::WHOLE }
        };
        let aside = files.scratch.outside().join("aside");
        Scratch::rename_paths(&files.scratch.at(path), &aside);
        files.disk.scan(&area(path));
        assert!(files.disk.has_suspects());
        assert_eq!(files.disk.poll(), None);
        // Back, as after a save by way of another name.
        Scratch::rename_paths(&aside, &files.scratch.at(path));
        files.disk.scan(&area(path));
        assert!(!files.disk.has_suspects());
        files.reports();
        files.scratch.remove(path);
        files.disk.scan(&area(path));
        assert_eq!(files.disk.poll(), None);
        files.disk.scan(&area(path));
        let report = DiskEvent::Report {
            folder: FOLDER,
            path: path.into(),
            seen: Seen::Absent,
        };
        assert_eq!(files.disk.poll(), Some(report));
    }
}

#[test]
fn the_new_mode_of_a_directory_is_reported() {
    let mut files = holding(&["d/a"]);
    files.scratch.chmod("d", 0o700);
    let told = files.reports();
    let Some(Seen::Here(found)) = told.get("d") else {
        panic!("{told:?}");
    };
    assert_eq!((found.mode, told.len()), (Some(0o700), 1));
}

/// A name in another Unicode form than the index's cannot be reached, and is
/// there.
#[test]
fn a_name_in_another_unicode_form_is_never_absent() {
    let mut files = Files::new();
    let decomposed = "e\u{301}";
    files.scratch.raw_file("", decomposed.as_bytes());
    if Scratch::present(&files.scratch.at("\u{e9}")) {
        return;
    }
    assert_eq!(files.look("\u{e9}"), Outcome::Seen(Seen::Unseen));
    assert_eq!(files.look("\u{e9}/x"), Outcome::Seen(Seen::Unseen));
    assert_eq!(files.look("\u{e8}"), Outcome::Seen(Seen::Absent));
    files.fill(0, b"new");
    let placed = files.place("\u{e9}", Expected::Absent, 3);
    assert_eq!(placed, cannot(Refusal::Name));
}

/// Its group bits are the list's mask, which may be more than the group has.
#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn tm_35_the_group_bits_of_a_file_with_an_access_list_are_withheld() {
    use crate::resolver::scratch::ACCESS;
    let mut files = holding(&["d/a"]);
    for path in ["d/a", "d"] {
        if !files.scratch.give_list(path, ACCESS) {
            return;
        }
        // The list's mask with it, and the directory can still be entered.
        files.scratch.chmod(path, 0o760);
        let Outcome::Seen(Seen::Here(found)) = files.look(path) else {
            panic!("{path}");
        };
        assert_eq!(files.scratch.mode(path) & 0o070, 0o060);
        assert_eq!(found.mode.unwrap() & 0o070, 0);
    }
}

#[test]
fn a_folder_that_can_be_written_to_again_says_so() {
    let mut files = holding(&["a"]);
    let read_only = |op| match op {
        fault::Op::Create | fault::Op::Rename => Err(Errno::ROFS),
        _ => Ok(()),
    };
    let old = files.stamp("a");
    fault::with(read_only, || {
        let archive = Action::Archive {
            path: "a".into(),
            old,
        };
        assert_eq!(files.get(archive), cannot(Refusal::ReadOnly));
        let news = files.news();
        let trouble = DiskEvent::Folder {
            folder: FOLDER,
            trouble: Some(Trouble::ReadOnly),
        };
        assert_eq!(news, [trouble]);
        // Reading goes on.
        assert_eq!(files.read("a", old), Outcome::Bytes(b"one".to_vec()));
        assert_eq!(files.trouble(), []);
    });
    let news = files.news();
    assert_eq!(news.len(), 2, "{news:?}");
    assert!(matches!(news[0], DiskEvent::Folder { trouble: None, .. }));
    assert!(matches!(&news[1], DiskEvent::Report { path, .. } if path == "a"));
}

#[test]
fn tm_35_a_hidden_directory_open_to_others_stops_the_folder() {
    let mut files = holding(&["a"]);
    files.scratch.chmod(".licketysync", 0o777);
    assert_eq!(files.trouble(), []);
    assert_eq!(files.scratch.mode(".licketysync") & 0o022, 0);
    // Another user's cannot be mended.
    let hidden = Scratch::inode(&files.scratch.at(".licketysync"));
    fault::make_foreign(Some(hidden));
    let mut files = files.again();
    assert_eq!(files.trouble(), [Some(Trouble::NotPrivate)]);
    assert_eq!(files.look("a"), LATER_IO);
    fault::make_foreign(None);
    assert_eq!(files.trouble(), [None]);
}

#[test]
fn a_directory_that_holds_something_stays() {
    let mut files = holding(&["d/a"]);
    let old = files.stamp("d");
    let path = || "d".to_owned();
    for action in [
        Action::Remove { path: path(), old },
        Action::Archive { path: path(), old },
    ] {
        assert_eq!(files.get(action), cannot(Refusal::Occupied));
    }
    assert_eq!(files.scratch.read("d/a").unwrap(), b"one");
}

#[test]
fn requests_and_reports_take_turns() {
    let mut files = Files::new();
    for path in ["a", "b", "c"] {
        Scratch::save(&files.scratch.at(path), b"one");
    }
    for n in 0..3 {
        let request = Request {
            folder: FOLDER,
            action: Action::Look { path: "z".into() },
        };
        files.disk.ask(Ticket(n), request);
    }
    let said = std::iter::from_fn(|| files.disk.poll()).map(|event| match event {
        DiskEvent::Folder { .. } => 'f',
        DiskEvent::Answer { .. } => 'a',
        DiskEvent::Report { .. } => 'r',
    });
    assert_eq!(said.collect::<String>(), "fararar");
}

#[test]
fn each_failure_has_its_answer() {
    use ResolveError as R;
    use WriteError as W;
    let io = || std::io::Error::from(ErrorKind::Other);
    let table = [
        (W::StageChanged, cannot(Refusal::Incomplete), None),
        (W::NoSpace, Outcome::Later(Delay::Full), None),
        (W::TooLarge, cannot(Refusal::TooLarge), None),
        (
            W::ReadOnly,
            cannot(Refusal::ReadOnly),
            Some(Trouble::ReadOnly),
        ),
        (W::Denied, cannot(Refusal::Denied), None),
        (
            W::NoSafeMove,
            cannot(Refusal::NoSafeMove),
            Some(Trouble::NoSafeMove),
        ),
        (W::NotEmpty, cannot(Refusal::Occupied), None),
        (W::OtherFileSystem, cannot(Refusal::Occupied), None),
        (W::Path(R::NestedFolder), cannot(Refusal::Occupied), None),
        (W::Path(R::RootChanged), LATER_GONE, Some(Trouble::Gone)),
        (
            W::Path(R::HiddenNotPrivate),
            LATER_IO,
            Some(Trouble::NotPrivate),
        ),
        (W::Io(io()), LATER_IO, None),
        (W::Unsettled, LATER_IO, None),
    ];
    for (error, answer, trouble) in table {
        assert_eq!(refusal(&error), answer, "{error:?}");
        assert_eq!(trouble_in(&error), trouble, "{error:?}");
    }
    let read_only = OpenError::Io(ErrorKind::ReadOnlyFilesystem.into());
    let table = [
        (OpenError::HiddenNotOwned, Trouble::NotPrivate),
        (OpenError::HiddenWritable, Trouble::NotPrivate),
        (OpenError::Hidden, Trouble::Gone),
        (read_only, Trouble::ReadOnly),
        (OpenError::Io(io()), Trouble::Gone),
    ];
    for (error, trouble) in table {
        assert_eq!(trouble_of(&error), trouble, "{error:?}");
    }
}

#[test]
fn tm_6_no_debug_output_prints_a_path() {
    const fn sent<T: Send>(_: &T) {}
    let mut files = holding(&["secret-name"]);
    let look = Action::Look {
        path: "secret-name".into(),
    };
    let request = Request {
        folder: FOLDER,
        action: look,
    };
    files.disk.ask(Ticket(1), request);
    let text = format!("{:?}", files.disk);
    assert!(
        !text.contains("secret") && !text.contains("licketysync-fs"),
        "{text}"
    );
    // Each runs on a thread of its own.
    sent(&files.disk);
}

/// Everything in the folder's directory was deleted, the marker too, since
/// the last scan.
#[test]
fn files_gone_with_the_marker_are_not_deleted() {
    let mut files = holding(&["a", "b"]);
    let old = files.stamp("a");
    let mut clear_out = |answer: &mut dyn FnMut(&mut Files) -> Outcome| {
        files.scratch.remove(MARK);
        files.scratch.remove("a");
        assert_eq!(answer(&mut files), LATER_GONE);
        files.scratch.file(MARK, mark().as_bytes());
        Scratch::save(&files.scratch.at("a"), b"one");
        files.news();
    };
    clear_out(&mut |files| files.look("a"));
    clear_out(&mut |files| files.read("a", old));
    clear_out(&mut |files| {
        let path = "b".into();
        files.get(Action::Remove { path, old })
    });
    // Two scans found it gone, and then the marker went.
    files.scratch.remove("a");
    files.disk.scan(&Area::WHOLE);
    files.disk.scan(&Area::WHOLE);
    files.scratch.remove(MARK);
    let gone = DiskEvent::Folder {
        folder: FOLDER,
        trouble: Some(Trouble::Gone),
    };
    assert_eq!(files.disk.poll(), Some(gone));
    assert_eq!(files.disk.poll(), None);
}

/// Moves the folder away, has it noticed as `notice` does, removes `gone` from
/// it and puts it back.
fn away_and_back(files: &mut Files, gone: &str, notice: impl FnOnce(&mut Files)) {
    let (root, away) = (files.scratch.root(), files.scratch.outside().join("away"));
    Scratch::rename_paths(&root, &away);
    notice(files);
    Scratch::clear(&away.join(gone));
    Scratch::rename_paths(&away, &root);
}

const fn stands(trouble: Option<Trouble>) -> DiskEvent {
    DiskEvent::Folder {
        folder: FOLDER,
        trouble,
    }
}

/// The engine looks at every path only after it heard that the folder was
/// gone, and the disk no longer knows what there was.
#[test]
fn a_folder_that_comes_back_before_it_was_said_gone_is_said_so_all_the_same() {
    let notices: [fn(&mut Files); 3] = [
        |files| files.disk.scan(&Area::WHOLE),
        |files| assert_eq!(files.look("b"), LATER_GONE),
        // Closed for another reason, and said to be.
        |files| {
            files.disk.close(Trouble::NotPrivate);
            let said = files.disk.poll();
            assert_eq!(said, Some(stands(Some(Trouble::NotPrivate))));
        },
    ];
    for notice in notices {
        let mut files = holding(&["a", "b"]);
        away_and_back(&mut files, "a", notice);
        files.disk.scan(&Area::WHOLE);
        assert_eq!(files.disk.poll(), Some(stands(Some(Trouble::Gone))));
        assert_eq!(files.disk.poll(), Some(stands(None)));
        assert!(!matches!(files.disk.poll(), Some(DiskEvent::Folder { .. })));
    }
}

#[test]
fn a_folder_said_gone_that_comes_and_goes_unheard_is_said_back_once() {
    let mut files = holding(&["a"]);
    let (root, away) = (files.scratch.root(), files.scratch.outside().join("away"));
    Scratch::rename_paths(&root, &away);
    files.disk.scan(&Area::WHOLE);
    assert_eq!(files.disk.poll(), Some(stands(Some(Trouble::Gone))));
    Scratch::rename_paths(&away, &root);
    files.disk.scan(&Area::WHOLE);
    away_and_back(&mut files, "none", |files| files.disk.scan(&Area::WHOLE));
    files.disk.scan(&Area::WHOLE);
    assert_eq!(files.trouble(), [None]);
    assert_eq!(files.trouble(), []);
}

#[test]
fn a_folder_that_cannot_be_looked_for_stays_open_and_answers_nothing() {
    let mut files = holding(&["a"]);
    fault::run_out(true);
    files.disk.scan(&Area::WHOLE);
    let look = files.look("a");
    fault::run_out(false);
    assert_eq!(look, LATER_IO);
    assert_eq!(files.news(), []);
}

/// What says that an absence is no deletion outlives a drive's short absence.
#[test]
fn a_path_the_archive_emptied_is_not_deleted_once_the_folder_is_back() {
    let files = holding(&["a"]);
    hold(&files, "f");
    fault::make_foreign(Some(Scratch::inode(
        &files.scratch.at(".licketysync/held/h9"),
    )));
    fault::refuse_flags(true);
    let mut files = files.again();
    let no_link = |op| match op {
        fault::Op::Link => Err(Errno::PERM),
        _ => Ok(()),
    };
    let f = fault::with(no_link, || files.look("f"));
    fault::refuse_flags(false);
    fault::make_foreign(None);
    assert_eq!(f, Outcome::Seen(Seen::Unseen));
    away_and_back(&mut files, "none", |files| {
        assert_eq!(files.look("a"), LATER_GONE);
    });
    files.news();
    assert_eq!(files.look("f"), Outcome::Seen(Seen::Unseen));
}

#[test]
fn a_path_answered_absent_is_suspected_no_longer() {
    let mut files = holding(&["a"]);
    files.scratch.remove("a");
    files.disk.scan(&Area::WHOLE);
    assert!(files.disk.has_suspects());
    assert_eq!(files.look("a"), Outcome::Seen(Seen::Absent));
    assert!(!files.disk.has_suspects());
    // Nor does that scan count for a file placed since.
    assert_eq!(files.fill(0, b"new"), Outcome::Done(None));
    let placed = files.place("a", Expected::Absent, 3);
    assert!(matches!(placed, Outcome::Done(Some(_))), "{placed:?}");
    files.scratch.remove("a");
    files.disk.scan(&Area::WHOLE);
    assert_eq!(files.disk.poll(), None);
    files.disk.scan(&Area::WHOLE);
    let told = files.disk.poll();
    assert!(matches!(
        told,
        Some(DiskEvent::Report {
            seen: Seen::Absent,
            ..
        })
    ));
}

#[test]
fn a_listing_leaves_what_is_suspected_beneath_it() {
    let mut files = holding(&["d/a", "b"]);
    files.scratch.remove("d/a");
    files.disk.scan(&Area::WHOLE);
    files.disk.scan(&Area::listing(None));
    assert!(files.disk.has_suspects());
    files.disk.scan(&Area::WHOLE);
    let mut told = std::iter::from_fn(|| files.disk.poll());
    assert!(told.any(
        |event| matches!(event, DiskEvent::Report { path, seen: Seen::Absent, .. } if path == "d/a")
    ));
}

/// The bytes that were lost are as lost under another mode or name.
#[test]
fn a_failed_flush_is_remembered_over_a_change_of_mode_or_name() {
    let mut files = holding(&["a"]);
    let old = files.stamp("a");
    let fail = |op| match op {
        fault::Op::SyncFile => Err(Errno::IO),
        _ => Ok(()),
    };
    assert_eq!(fault::with(fail, || files.read("a", old)), LATER_IO);
    files.scratch.chmod("a", 0o600);
    let chmodded = files.stamp("a");
    assert_eq!(files.read("a", chmodded), LATER_IO);
    files.scratch.rename("a", "b");
    let renamed = files.stamp("b");
    assert_eq!(files.read("b", renamed), LATER_IO);
    away_and_back(&mut files, "none", |files| {
        assert_eq!(files.look("b"), LATER_GONE);
    });
    files.news();
    assert_eq!(files.read("b", renamed), LATER_IO);
}

#[test]
fn a_directory_left_as_it_is_does_not_end_the_trouble() {
    let mut files = holding(&["a", "d/x"]);
    let (old, dir) = (files.stamp("a"), files.stamp("d"));
    let read_only = |op| match op {
        fault::Op::Create | fault::Op::Rename => Err(Errno::ROFS),
        _ => Ok(()),
    };
    fault::with(read_only, || {
        let path = "a".into();
        let archived = files.get(Action::Archive { path, old });
        assert_eq!(archived, cannot(Refusal::ReadOnly));
        let placed = files.get(Action::Place {
            path: "d".into(),
            old: Expected::Is(dir),
            new: New::Directory { mode: None },
            displaced: Displaced::Archive,
        });
        assert_eq!(placed, Outcome::Done(Some(dir)));
        assert_eq!(files.disk.trouble, Some(Trouble::ReadOnly));
    });
}

/// They would be taken for a person's.
#[test]
fn a_placement_refused_leaves_no_directories_made_for_it() {
    let mut files = holding(&["d/x"]);
    files.fill(0, b"new");
    fault::refuse_flags(true);
    let no_link = |op| match op {
        fault::Op::Link => Err(Errno::OPNOTSUPP),
        _ => Ok(()),
    };
    let placed = fault::with(no_link, || files.place("d/e/f/a", Expected::Absent, 3));
    fault::refuse_flags(false);
    assert_eq!(placed, cannot(Refusal::NoSafeMove));
    assert!(Scratch::present(&files.scratch.at("d/x")));
    assert!(!Scratch::present(&files.scratch.at("d/e")));
}

/// Nothing else would tell of it before the refusal is tried again.
#[test]
fn a_save_as_a_change_is_refused_is_answered() {
    let mut files = holding(&["a"]);
    let old = files.stamp("a");
    files.fill(0, b"new");
    let path = files.scratch.at("a");
    let saved = Cell::new(false);
    let edit = move |op| {
        if op == fault::Op::Rename && !saved.replace(true) {
            Scratch::save(&path, b"mine");
        }
        match op {
            fault::Op::Rename => Err(Errno::ACCESS),
            _ => Ok(()),
        }
    };
    let placed = fault::with(edit, || files.place("a", Expected::Is(old), 3));
    let Outcome::Changed(Seen::Here(found)) = placed else {
        panic!("{placed:?}");
    };
    assert_eq!(found.size, 4);
    assert_eq!(files.scratch.read("a").unwrap(), b"mine");
}

#[test]
fn a_change_refused_after_the_old_file_moved_is_refused() {
    let mut files = holding(&["a"]);
    let old = files.stamp("a");
    files.fill(0, b"new");
    let a = files.scratch.at("a");
    let refused = Cell::new(false);
    // The first move to the path, empty by then; what puts the old one back
    // goes.
    let hook = move |op| match op {
        fault::Op::Rename if !Scratch::present(&a) && !refused.replace(true) => Err(Errno::ACCESS),
        _ => Ok(()),
    };
    let placed = fault::with(hook, || files.place("a", Expected::Is(old), 3));
    assert_eq!(placed, cannot(Refusal::Denied));
    assert_eq!(files.scratch.read("a").unwrap(), b"one");
}

/// Only where the tests' directory folds names, as one of ext4 with `+F`.
#[test]
fn a_name_that_reaches_another_file_is_never_its_own() {
    for (there, asked) in [
        ("ss", "\u{df}"),
        ("12", "12\u{ad}"),
        ("12\u{ad}", "12"),
        ("fi", "\u{fb01}"),
        ("a1", "A1"),
    ] {
        let mut files = holding(&[there]);
        if Scratch::present(&files.scratch.at(asked)) {
            assert_eq!(files.look(asked), Outcome::Seen(Seen::Unseen), "{asked}");
            files.fill(0, b"new");
            let placed = files.place(asked, Expected::Absent, 3);
            assert_eq!(placed, cannot(Refusal::Occupied), "{asked}");
        }
        assert!(is_here(Some(&match files.look(there) {
            Outcome::Seen(seen) => seen,
            other => panic!("{other:?}"),
        })));
    }
}

#[test]
fn tm_35_a_marker_that_cannot_be_trusted_is_none() {
    let spoilt: [fn(&Scratch); 3] = [
        |s| {
            s.remove(MARK);
            s.link(MARK, Path::new("/nowhere"));
        },
        |s| s.chmod(MARK, 0),
        // Another user left it while the hidden directory was open to them.
        |s| fault::make_foreign(Some(Scratch::inode(&s.at(MARK)))),
    ];
    for (i, spoil) in spoilt.into_iter().enumerate() {
        if i == 1 && as_root() {
            continue;
        }
        let mut files = holding(&["a"]);
        spoil(&files.scratch);
        files.scratch.remove("a");
        assert_eq!(files.look("a"), LATER_GONE);
        assert_eq!(files.news(), [stands(Some(Trouble::Gone))]);
        fault::make_foreign(None);
    }
}

/// A conflict copy gets the mode a look tells, and the group of its directory.
#[test]
fn tm_35_the_bits_of_another_group_are_not_told() {
    let mut files = holding(&["a"]);
    let Some(other) = files.scratch.other_group() else {
        return;
    };
    let mode = |files: &mut Files| match files.look("a") {
        Outcome::Seen(Seen::Here(found)) => found.mode,
        other => panic!("{other:?}"),
    };
    files.scratch.chmod("a", 0o640);
    assert_eq!(mode(&mut files), Some(0o640));
    files.scratch.chgrp("a", other);
    assert_eq!(mode(&mut files), Some(0o600));
    // Its group was kept from what everyone else may do.
    files.scratch.chmod("a", 0o604);
    assert_eq!(mode(&mut files), Some(0o600));
    files.scratch.chmod("a", 0o654);
    assert_eq!(mode(&mut files), Some(0o644));
}

/// The list's mask keeps the mode as it was, though the group has nothing.
#[cfg(target_os = "linux")]
#[test]
fn tm_35_a_list_given_to_a_directory_is_reported() {
    let mut files = Files::new();
    files.scratch.dir("d");
    files.scratch.chmod("d", 0o770);
    files.reports();
    let mut list = 2_u32.to_le_bytes().to_vec();
    for (tag, bits, id) in [
        (0x01_u16, 7_u16, u32::MAX),
        (0x02, 7, 12_345),
        (0x04, 0, u32::MAX),
        // Another mode, which a scan sees within a tick of the clock too.
        (0x10, 5, u32::MAX),
        (0x20, 0, u32::MAX),
    ] {
        list.extend(tag.to_le_bytes());
        list.extend(bits.to_le_bytes());
        list.extend(id.to_le_bytes());
    }
    let at = files.scratch.at("d");
    if Scratch::set_list(&at, crate::resolver::scratch::ACCESS, &list) == Err(Errno::OPNOTSUPP) {
        return;
    }
    let told = files.reports();
    let Some(Seen::Here(found)) = told.get("d") else {
        panic!("{told:?}");
    };
    assert_eq!(found.mode, Some(0o700));
    // What happens in it is no news of the directory.
    files.scratch.file("d/a", b"one");
    assert!(!files.reports().contains_key("d"));
}

#[test]
fn tm_22_nothing_is_placed_deeper_than_scans_can_bear() {
    let mut files = Files::new();
    let path = |levels: usize| vec!["d"; levels].join("/");
    files.fill(0, b"new");
    let placed = files.place(&path(MAX_LEVELS + 1), Expected::Absent, 3);
    assert_eq!(placed, cannot(Refusal::Name));
    assert!(!Scratch::present(&files.scratch.at("d")));
    let placed = files.place(&path(MAX_LEVELS), Expected::Absent, 3);
    assert!(matches!(placed, Outcome::Done(Some(_))), "{placed:?}");
}

#[test]
fn a_deletion_told_leaves_no_suspect() {
    let mut files = holding(&["a"]);
    files.scratch.remove("a");
    for _ in 0..3 {
        files.disk.scan(&Area::WHOLE);
    }
    assert!(matches!(
        files.disk.poll(),
        Some(DiskEvent::Report {
            seen: Seen::Absent,
            ..
        })
    ));
    assert!(!files.disk.has_suspects());
}

#[test]
fn a_change_that_fails_leaves_the_directories_of_an_earlier_one() {
    let mut files = Files::new();
    files.fill(0, b"new");
    let placed = files.place("d/a", Expected::Absent, 3);
    assert!(matches!(placed, Outcome::Done(Some(_))), "{placed:?}");
    // A person's by now, and empty.
    files.scratch.remove("d/a");
    files.fill(0, b"two");
    for temp in files.scratch.files_beneath(".licketysync/tmp") {
        files.scratch.remove(&temp);
    }
    let placed = files.place("b", Expected::Absent, 3);
    assert_eq!(placed, cannot(Refusal::Incomplete));
    assert!(Scratch::present(&files.scratch.at("d")));
}

fn drain(files: &mut Files) -> Vec<DiskEvent> {
    std::iter::from_fn(|| files.disk.poll()).collect()
}
fn told(news: &[DiskEvent]) -> Vec<String> {
    news.iter()
        .filter_map(|e| match e {
            DiskEvent::Report { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_scan_alone_finds_the_marker_gone() {
    let mut files = holding(&["a"]);
    files.scratch.remove(MARK);
    files.disk.scan(&Area::WHOLE);
    assert_eq!(files.disk.poll(), Some(stands(Some(Trouble::Gone))));
}

#[test]
fn a_scan_alone_finds_the_root_moved() {
    let mut files = holding(&["a"]);
    let (root, away) = (files.scratch.root(), files.scratch.outside().join("away"));
    Scratch::rename_paths(&root, &away);
    files.disk.scan(&Area::WHOLE);
    assert_eq!(files.disk.poll(), Some(stands(Some(Trouble::Gone))));
}

#[test]
fn a_scan_of_a_part_is_not_the_first_scan_of_all() {
    let mut files = Files::new();
    Scratch::save(&files.scratch.at("a"), b"one");
    Scratch::save(&files.scratch.at("d/b"), b"one");
    assert_eq!(files.disk.poll(), Some(stands(None)));
    let dir = Some(POLICY.index_path("d").unwrap());
    files.disk.scan(&Area { dir, ..Area::WHOLE });
    let news = drain(&mut files);
    assert_eq!(told(&news), ["a", "d", "d/b"]);
}

#[test]
fn no_safe_move_stands_until_a_file_is_placed() {
    let mut files = holding(&["a"]);
    assert_eq!(files.fill(0, b"two"), Outcome::Done(None));
    let no_link = |op| match op {
        fault::Op::Link => Err(Errno::PERM),
        _ => Ok(()),
    };
    fault::refuse_flags(true);
    let (placed, trouble) = fault::with(no_link, || {
        let placed = files.place("b", Expected::Absent, 3);
        (placed, files.trouble())
    });
    fault::refuse_flags(false);
    assert_eq!(placed, cannot(Refusal::NoSafeMove));
    assert_eq!(trouble, [Some(Trouble::NoSafeMove)]);
    assert_eq!(files.trouble(), []);
    let placed = files.place("b", Expected::Absent, 3);
    assert!(matches!(placed, Outcome::Done(Some(_))), "{placed:?}");
    assert_eq!(files.trouble(), [None]);
}

#[test]
fn a_file_stranded_by_a_failed_change_is_not_absent() {
    let mut files = holding(&["a"]);
    let old = files.stamp("a");
    assert_eq!(files.fill(0, b"two"), Outcome::Done(None));
    let a = files.scratch.at("a");
    let hook = move |op| match op {
        fault::Op::Rename | fault::Op::Link if !Scratch::present(&a) => Err(Errno::IO),
        _ => Ok(()),
    };
    fault::with(hook, || {
        assert_eq!(files.place("a", Expected::Is(old), 3), LATER_IO);
        assert!(
            !Scratch::present(&files.scratch.at("a")),
            "the test's premise"
        );
        assert_eq!(files.look("a"), LATER_IO);
        assert_eq!(files.reports(), BTreeMap::new());
    });
    assert!(matches!(files.look("a"), Outcome::Seen(Seen::Here(_))));
    assert_eq!(files.scratch.read("a").unwrap(), b"one");
}

#[test]
fn held_files_that_cannot_be_listed_stop_every_path() {
    if as_root() {
        return;
    }
    let mut files = holding(&["a"]);
    files.scratch.chmod(".licketysync/held", 0);
    files.disk.scan(&Area::WHOLE);
    assert_eq!(files.look("g"), LATER_IO);
    files.scratch.chmod(".licketysync/held", 0o700);
    assert_eq!(files.look("g"), Outcome::Seen(Seen::Absent));
}

#[test]
fn a_rescan_needs_no_scan_from_outside() {
    let mut files = holding(&["a"]);
    drain(&mut files);
    let from = String::new();
    assert_eq!(files.get(Action::Rescan { from }), Outcome::Done(None));
    assert_eq!(told(&drain(&mut files)), ["a"]);
}

#[test]
fn a_look_at_a_directory_is_flushed() {
    let mut files = holding(&["d/a"]);
    assert!(flushes(|| drop(files.look("d"))).1 >= 1);
}

#[test]
fn a_save_during_a_change_is_answered_changed_and_stays() {
    for place in [true, false] {
        let mut files = holding(&["a"]);
        let old = files.stamp("a");
        assert_eq!(files.fill(0, b"two"), Outcome::Done(None));
        let path = files.scratch.at("a");
        let once = Cell::new(true);
        let hook = move |op| {
            if op == fault::Op::Rename && once.take() {
                Scratch::save(&path, b"mine");
            }
            Ok(())
        };
        let got = fault::with(hook, || {
            if place {
                files.place("a", Expected::Is(old), 3)
            } else {
                files.get(Action::Archive {
                    path: "a".into(),
                    old,
                })
            }
        });
        assert!(
            matches!(got, Outcome::Changed(Seen::Here(_))),
            "{place} {got:?}"
        );
        assert_eq!(files.scratch.read("a").unwrap(), b"mine");
    }
}

#[test]
fn nested_folders_and_special_files_are_foreign() {
    let mut files = Files::new();
    files.scratch.nested_folder("n");
    let _s = files.scratch.special("s");
    assert_eq!(files.look("s"), Outcome::Seen(Seen::Foreign));
    assert_eq!(files.look("n"), Outcome::Seen(Seen::Foreign));
    assert_eq!(files.look("n/x"), Outcome::Seen(Seen::Unseen));
}

#[test]
fn an_empty_directory_is_not_archived() {
    let mut files = Files::new();
    Scratch::make_dir_at(&files.scratch.at("d"));
    let old = files.stamp("d");
    let got = files.get(Action::Archive {
        path: "d".into(),
        old,
    });
    assert_eq!(got, cannot(Refusal::Occupied));
}

#[test]
fn only_the_nine_permission_bits_are_told() {
    let mut files = holding(&["a"]);
    files.scratch.chmod("a", 0o4755);
    let Outcome::Seen(Seen::Here(found)) = files.look("a") else {
        panic!();
    };
    assert_eq!(found.mode, Some(0o755));
}

#[test]
fn what_a_closed_directory_holds_is_unseen() {
    if as_root() {
        return;
    }
    let mut files = holding(&["d/a"]);
    files.scratch.chmod("d", 0);
    let (seen, told) = (files.look("d/a"), files.reports());
    files.scratch.chmod("d", 0o755);
    assert_eq!(seen, Outcome::Seen(Seen::Unseen));
    assert_ne!(told.get("d/a"), Some(&Seen::Absent));
}

#[test]
fn a_new_file_refused_by_its_directory_is_reported_once_it_is_open() {
    if as_root() {
        return;
    }
    for (dir, path) in [("d", "d/x"), ("", "x")] {
        let mut files = holding(&["d/a"]);
        files.fill(0, b"two");
        files.scratch.chmod(dir, 0o500);
        let got = files.place(path, Expected::Absent, 3);
        files.reports();
        files.scratch.chmod(dir, 0o755);
        let mut told = files.reports();
        told.extend(files.reports());
        assert_eq!(got, cannot(Refusal::Denied), "{path}");
        assert_eq!(told.get(path), Some(&Seen::Absent), "{path}");
    }
}

#[test]
fn a_dropped_file_leaves_the_disk() {
    let mut files = holding(&["a"]);
    files.fill(0, b"two");
    assert_eq!(files.get(Action::Drop { temp: TEMP }), Outcome::Done(None));
    assert_eq!(files.scratch.files_beneath(".licketysync/tmp"), [""; 0]);
}

#[test]
fn bytes_past_what_a_file_can_hold_are_too_large() {
    let mut files = holding(&["a"]);
    let far = i64::MAX.cast_unsigned();
    assert_eq!(files.fill(far, b"x"), cannot(Refusal::TooLarge));
    assert_eq!(files.fill(u64::MAX, b"x"), cannot(Refusal::TooLarge));
}

#[test]
fn the_marker_is_on_the_disk_before_the_folder_counts_as_marked() {
    let scratch = Scratch::new();
    let made = fault::recorded(|| {
        FolderDisk::mark(&marker(), &scratch.root(), POLICY).unwrap();
    });
    let marker = Scratch::inode(&scratch.at(MARK));
    let hidden = Scratch::inode(&scratch.at(".licketysync"));
    let root = Scratch::inode(&scratch.root());
    let at = |is: &dyn Fn(&fault::Change) -> bool| made.iter().rposition(is);
    let file = at(&|c| matches!(c, fault::Change::SyncFile { node } if *node == marker));
    let dir = at(&|c| matches!(c, fault::Change::SyncDir { dir } if *dir == hidden));
    let named = at(&|c| matches!(c, fault::Change::SyncDir { dir } if *dir == root));
    assert!(file.is_some() && file < dir, "{file:?} {dir:?}");
    assert!(named.is_some(), "{made:?}");
}

#[test]
fn the_names_of_the_directories_on_the_way_are_flushed() {
    let mut files = Files::new();
    Scratch::save(&files.scratch.at("d/e/a"), b"one");
    let stamp = files.stamp("d/e/a");
    let made = fault::recorded(|| drop(files.read("d/e/a", stamp)));
    for dir in ["", "d", "d/e"] {
        let ino = Scratch::inode(&files.scratch.at(dir));
        let synced = |c: &fault::Change| matches!(c, fault::Change::SyncDir { dir } if *dir == ino);
        assert!(made.iter().any(synced), "{dir:?}");
    }
}

#[test]
fn a_lost_file_replaced_can_be_deleted() {
    let mut files = holding(&["a"]);
    let open = files.disk.open.as_mut().unwrap();
    open.kept.lost.insert("f".into());
    files.fill(0, b"two");
    let placed = files.place("f", Expected::Absent, 3);
    assert!(matches!(placed, Outcome::Done(Some(_))), "{placed:?}");
    files.scratch.remove("f");
    assert_eq!(files.look("f"), Outcome::Seen(Seen::Absent));
}
