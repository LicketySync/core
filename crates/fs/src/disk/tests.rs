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

use crate::name::HIDDEN_DIR;
use crate::resolver::FileId;
use crate::resolver::fault;
use crate::resolver::scratch::{DEVICE, MARK, OWN, Scratch, mark, marker, marker_of};
use crate::resolver::tests::as_root;

const POLICY: NamePolicy = NamePolicy::native();

/// How far the disk's clock is ahead of the files' times.
const AHEAD: i64 = 3_600;

mod closed;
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
    // As after a request that named the tag there by now.
    let marker = marker_of(folder);
    let root = Root::open(&path, POLICY, &marker).ok();
    let tag = root.and_then(|root| root.tag().ok().flatten());
    let mut disk = FolderDisk::new(marker, path, POLICY, clock);
    disk.accepted = Some([tag.unwrap_or_default(); 2]);
    disk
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

    /// Whether [`FolderDisk::doubts`] names anything, with nothing left to look at.
    fn is_in_doubt(&self) -> bool {
        !self.disk.doubts().unwrap().is_empty()
    }

    /// All the disk has to say, after two scans.
    fn news(&mut self) -> Vec<DiskEvent> {
        for _ in 0..2 {
            // The disk's own first, if one is due.
            self.heard.extend(std::iter::from_fn(|| self.disk.poll()));
            let _ = self.disk.scan(&Area::WHOLE);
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

/// The marker with `tag`.
fn mark_with(tag: Tag) -> String {
    let tag = format!("{:032x}\n", u128::from_be_bytes(tag.0));
    mark().replace(&format!("{}\n", "0".repeat(32)), &tag)
}

/// Writes the marker with `tag`, as a backup program puts a file back.
fn put_tag(scratch: &Scratch, tag: Tag) {
    scratch.file(MARK, mark_with(tag).as_bytes());
}

/// This crate's disk under the suite.
struct Real;

impl Subject for Real {
    type Files = Files;

    fn fresh(&mut self) -> Files {
        let mut files = Files::new();
        files.disk.accepted = None;
        files
    }

    fn answer(&mut self, files: &mut Files) -> Option<(Ticket, Outcome)> {
        files.answer()
    }

    fn news(&mut self, files: &mut Files) -> Vec<DiskEvent> {
        files.news()
    }

    fn event(&mut self, files: &mut Files, path: &str) {
        files.disk.event(&POLICY.index_path(path).unwrap());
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
        let mut files = files.again();
        files.disk.accepted = None;
        files
    }

    fn replace_tag(&mut self, files: &mut Files, tag: Tag) {
        put_tag(&files.scratch, tag);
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
    files.scratch.file(note, &files.scratch.note(path));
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
            tag: None,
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

/// What the archive took though nobody deleted it is no deletion, which the
/// engine hears once, and remembers.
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
    assert_eq!(files.look("f"), Outcome::Seen(Seen::Absent));
    // Once a file is there again, its deletion is one.
    Scratch::save(&files.scratch.at("f"), b"new");
    assert!(is_here(files.reports().get("f")));
    files.scratch.remove("f");
    assert_eq!(files.reports().get("f"), Some(&Seen::Absent));
}

/// Takes the directory `d` out of the folder.
fn take_away(scratch: &Scratch) {
    Scratch::rename_paths(&scratch.at("d"), &scratch.outside().join("d"));
}

/// Puts it back, in the place of whatever `d` is now.
fn bring_back(scratch: &Scratch) {
    Scratch::clear(&scratch.at("d"));
    Scratch::rename_paths(&scratch.outside().join("d"), &scratch.at("d"));
}

/// The engine hears once that nobody deleted it, and remembers; then the truth,
/// or the path would never be written again.
#[test]
fn a_held_file_whose_directory_is_away_is_told_as_unseen_once() {
    let instead: [fn(&Scratch); 2] = [|_| {}, |s| s.file("d", b"a file")];
    for put in instead {
        let ways: [fn(&mut Files); 2] = [
            |files| assert_eq!(files.look("d/f"), Outcome::Seen(Seen::Unseen)),
            |files| {
                assert!(walked(files).hides("d/f"));
                let news = files.news().into_iter();
                let of_it = news.filter_map(|event| match event {
                    DiskEvent::Report { path, seen, .. } if path == "d/f" => Some(seen),
                    _ => None,
                });
                assert_eq!(of_it.collect::<Vec<_>>(), [Seen::Unseen, Seen::Absent]);
            },
        ];
        for told in ways {
            let files = holding(&["a", "d/g"]);
            hold(&files, "d/f");
            take_away(&files.scratch);
            put(&files.scratch);
            let mut files = files.again();
            told(&mut files);
            assert!(!walked(&mut files).hides("d/f"));
            assert_eq!(files.look("d/f"), Outcome::Seen(Seen::Absent));
        }
    }
}

/// Nor does it wait for a listing: that may be of a walk the engine gave up.
#[test]
fn a_held_file_whose_directory_is_away_is_told_after_the_folder_was_closed() {
    let files = holding(&["a", "d/g"]);
    hold(&files, "d/f");
    take_away(&files.scratch);
    let mut files = files.again();
    // The folder opens, and closes before that is told.
    assert!(matches!(files.disk.poll(), Some(DiskEvent::Folder { .. })));
    let (root, away) = (files.scratch.root(), files.scratch.outside().join("root"));
    Scratch::rename_paths(&root, &away);
    let _ = files.disk.scan(&Area::WHOLE);
    assert!(files.disk.open.is_none());
    Scratch::rename_paths(&away, &root);
    let _ = files.disk.scan(&Area::WHOLE);
    let mut events = std::iter::from_fn(|| files.disk.poll());
    assert!(events.any(|event| matches!(event,
        DiskEvent::Report { path, seen: Seen::Unseen, .. } if path == "d/f")));
}

/// One that is there again before the engine heard of it can be deleted.
#[test]
fn a_held_file_whose_directory_is_away_can_be_deleted_once_it_was_there_again() {
    let files = holding(&["a", "d/g"]);
    hold(&files, "d/f");
    take_away(&files.scratch);
    let mut files = files.again();
    // The folder opens.
    assert!(matches!(files.disk.poll(), Some(DiskEvent::Folder { .. })));
    assert!(
        files
            .disk
            .open
            .as_ref()
            .unwrap()
            .kept
            .untold
            .contains("d/f")
    );
    bring_back(&files.scratch);
    Scratch::save(&files.scratch.at("d/f"), b"new");
    assert!(!walked(&mut files).hides("d/f"));
    files.scratch.remove("d/f");
    assert_eq!(files.look("d/f"), Outcome::Seen(Seen::Absent));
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
        let _ = files.disk.scan(&area(path));
        assert!(files.is_in_doubt());
        assert_eq!(files.disk.poll(), None);
        // Back, as after a save by way of another name.
        Scratch::rename_paths(&aside, &files.scratch.at(path));
        let _ = files.disk.scan(&area(path));
        files.reports();
        assert!(!files.is_in_doubt());
        files.scratch.remove(path);
        let _ = files.disk.scan(&area(path));
        assert_eq!(files.disk.poll(), None);
        let _ = files.disk.scan(&area(path));
        let report = DiskEvent::Report {
            folder: FOLDER,
            path: path.into(),
            seen: Seen::Absent,
            named: false,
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
            tag: Some(Tag::default()),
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
    let _ = files.disk.scan(&Area::WHOLE);
    let _ = files.disk.scan(&Area::WHOLE);
    files.scratch.remove(MARK);
    let gone = DiskEvent::Folder {
        folder: FOLDER,
        trouble: Some(Trouble::Gone),
        tag: None,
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

fn stands(trouble: Option<Trouble>) -> DiskEvent {
    said(trouble, trouble.is_none().then(Tag::default))
}

/// The engine looks at every path only after it heard that the folder was
/// gone, and the disk no longer knows what there was.
#[test]
fn a_folder_that_comes_back_before_it_was_said_gone_is_said_so_all_the_same() {
    let notices: [fn(&mut Files); 3] = [
        |files| {
            let _ = files.disk.scan(&Area::WHOLE);
        },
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
        let _ = files.disk.scan(&Area::WHOLE);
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
    let _ = files.disk.scan(&Area::WHOLE);
    assert_eq!(files.disk.poll(), Some(stands(Some(Trouble::Gone))));
    Scratch::rename_paths(&away, &root);
    let _ = files.disk.scan(&Area::WHOLE);
    away_and_back(&mut files, "none", |files| {
        let _ = files.disk.scan(&Area::WHOLE);
    });
    let _ = files.disk.scan(&Area::WHOLE);
    assert_eq!(files.trouble(), [None]);
    assert_eq!(files.trouble(), []);
}

#[test]
fn a_folder_that_cannot_be_looked_for_stays_open_and_answers_nothing() {
    let mut files = holding(&["a"]);
    fault::run_out(true);
    let scan = files.disk.scan(&Area::WHOLE);
    let look = files.look("a");
    fault::run_out(false);
    // Not that the root is another: it is to be scanned again soon.
    assert!(matches!(scan, Err(ResolveError::Io(_))), "{scan:?}");
    assert_eq!(look, LATER_IO);
    assert_eq!(files.news(), []);
}

/// What says that an absence is no deletion outlives a drive's short absence.
#[test]
fn a_path_the_archive_emptied_is_not_deleted_once_the_folder_is_back() {
    let files = holding(&["a"]);
    // No note says which path it was at.
    files.scratch.file(".licketysync/held/h9", b"held");
    let mut files = files.again();
    assert_eq!(files.look("f"), Outcome::Seen(Seen::Unseen));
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
    let _ = files.disk.scan(&Area::WHOLE);
    assert!(files.is_in_doubt());
    assert_eq!(files.look("a"), Outcome::Seen(Seen::Absent));
    assert!(!files.is_in_doubt());
    // Nor does that scan count for a file placed since.
    assert_eq!(files.fill(0, b"new"), Outcome::Done(None));
    let placed = files.place("a", Expected::Absent, 3);
    assert!(matches!(placed, Outcome::Done(Some(_))), "{placed:?}");
    files.scratch.remove("a");
    let _ = files.disk.scan(&Area::WHOLE);
    assert_eq!(files.disk.poll(), None);
    let _ = files.disk.scan(&Area::WHOLE);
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
    let _ = files.disk.scan(&Area::WHOLE);
    let _ = files.disk.scan(&Area::listing(None));
    drain(&mut files);
    assert!(files.is_in_doubt());
    let _ = files.disk.scan(&Area::WHOLE);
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
        assert!(files.disk.root().is_some() && files.disk.has_trouble());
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
        let _ = files.disk.scan(&Area::WHOLE);
    }
    assert!(matches!(
        files.disk.poll(),
        Some(DiskEvent::Report {
            seen: Seen::Absent,
            ..
        })
    ));
    assert!(!files.is_in_doubt());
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
    let _ = files.disk.scan(&Area::WHOLE);
    assert_eq!(files.disk.poll(), Some(stands(Some(Trouble::Gone))));
}

#[test]
fn a_scan_alone_finds_the_root_moved() {
    let mut files = holding(&["a"]);
    let (root, away) = (files.scratch.root(), files.scratch.outside().join("away"));
    Scratch::rename_paths(&root, &away);
    let _ = files.disk.scan(&Area::WHOLE);
    assert_eq!(files.disk.poll(), Some(stands(Some(Trouble::Gone))));
}

#[test]
fn a_scan_of_a_part_is_not_the_first_scan_of_all() {
    let mut files = Files::new();
    Scratch::save(&files.scratch.at("a"), b"one");
    Scratch::save(&files.scratch.at("d/b"), b"one");
    assert_eq!(files.disk.poll(), Some(stands(None)));
    let dir = Some(POLICY.index_path("d").unwrap());
    let _ = files.disk.scan(&Area { dir, ..Area::WHOLE });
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
    let _ = files.disk.scan(&Area::WHOLE);
    assert_eq!(files.look("g"), LATER_IO);
    files.scratch.chmod(".licketysync/held", 0o700);
    assert_eq!(files.look("g"), Outcome::Seen(Seen::Absent));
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
    open.kept.untold.insert("f".into());
    files.fill(0, b"two");
    let placed = files.place("f", Expected::Absent, 3);
    assert!(matches!(placed, Outcome::Done(Some(_))), "{placed:?}");
    files.scratch.remove("f");
    assert_eq!(files.look("f"), Outcome::Seen(Seen::Absent));
}

/// A page of a walk of the whole folder that has room for all there is.
fn walked(files: &mut Files) -> Page {
    match files.get(whole(None)) {
        Outcome::Listed(page) => page,
        other => panic!("{other:?}"),
    }
}

fn whole(after: Option<&str>) -> Action {
    Action::List {
        dir: None,
        deep: true,
        after: after.map(str::to_owned),
        max: 1_024,
    }
}

fn paths_of(page: &Page) -> Vec<&str> {
    page.found.iter().map(|(path, _)| path.as_str()).collect()
}

/// Else the engine would take a file that is held for one deleted.
#[test]
fn a_listing_hides_a_path_whose_file_is_out_of_place() {
    if as_root() {
        return;
    }
    let mut files = holding(&["a"]);
    files.scratch.dir("d");
    hold(&files, "d/f");
    files.scratch.chmod("d", 0o500);
    let page = walked(&mut files);
    files.scratch.chmod("d", 0o755);
    assert_eq!(paths_of(&page), ["a", "d"]);
    assert!(page.hides("d/f") && !page.hides("d/g"), "{:?}", page.hidden);
    // Now it can go back, and a walk puts it there first.
    let page = walked(&mut files);
    assert_eq!(paths_of(&page), ["a", "d", "d/f"]);
    assert_eq!(page.hidden, [""; 0]);
}

#[test]
fn a_listing_hides_every_path_while_a_file_is_held_for_an_unknown_one() {
    let files = holding(&["a"]);
    files.scratch.file(".licketysync/held/h9", b"held");
    let mut files = files.again();
    let page = walked(&mut files);
    assert_eq!(paths_of(&page), ["a"]);
    assert!(page.hides("g") && page.hides("d/g"));
}

#[test]
fn a_listing_hides_a_path_that_the_archive_emptied_until_a_file_is_there() {
    let files = holding(&["a"]);
    hold(&files, "f");
    let held = Scratch::inode(&files.scratch.at(".licketysync/held/h9"));
    fault::make_foreign(Some(held));
    fault::refuse_flags(true);
    let mut files = files.again();
    let no_link = |op| match op {
        fault::Op::Link => Err(Errno::PERM),
        _ => Ok(()),
    };
    let page = fault::with(no_link, || walked(&mut files));
    fault::refuse_flags(false);
    fault::make_foreign(None);
    assert!(page.hides("f") && !page.hides("g"));
    // So that no report waits which would find it before the listing does.
    drain(&mut files);
    Scratch::save(&files.scratch.at("f"), b"new");
    assert!(!walked(&mut files).hides("f"));
    files.scratch.remove("f");
    assert!(!walked(&mut files).hides("f"));
}

#[test]
fn a_listing_hides_what_a_closed_directory_holds() {
    if as_root() {
        return;
    }
    let mut files = holding(&["d/a", "e"]);
    files.scratch.chmod("d", 0o300);
    let page = walked(&mut files);
    files.scratch.chmod("d", 0o755);
    assert!(page.hides("d/a") && !page.hides("e"));
    assert_eq!(page.hidden, ["d"]);
    files.scratch.chmod("", 0o300);
    let listed = files.get(whole(None));
    files.scratch.chmod("", 0o755);
    assert_eq!(listed, LATER_GONE);
}

/// An unmounted or emptied directory lists nothing, which is no deletion.
#[test]
fn a_listing_of_a_folder_without_its_marker_is_none() {
    let mut files = holding(&["a", "b"]);
    let first = Action::List {
        dir: None,
        deep: true,
        after: None,
        max: 1,
    };
    assert!(matches!(files.get(first), Outcome::Listed(_)));
    let (mark, aside) = (files.scratch.at(MARK), files.scratch.outside().join("mark"));
    Scratch::rename_paths(&mark, &aside);
    assert_eq!(files.get(whole(None)), LATER_GONE);
    Scratch::rename_paths(&aside, &mark);
    files.news();
    // The walk begun before ended with the folder.
    assert_eq!(files.get(whole(Some("a"))), cannot(Refusal::NoWalk));
    assert_eq!(paths_of(&walked(&mut files)), ["a", "b"]);
}

const MINE: Tag = Tag([0xa7; 16]);
const OTHER: Tag = Tag([9; 16]);

/// A folder in use, with [`MINE`] as its tag.
fn tagged() -> Files {
    let mut files = holding(&["a"]);
    assert_eq!(
        files.get(Action::Mark {
            old: Tag::default(),
            new: MINE
        }),
        Outcome::Done(None)
    );
    files
}

fn said(trouble: Option<Trouble>, tag: Option<Tag>) -> DiskEvent {
    DiskEvent::Folder {
        folder: FOLDER,
        trouble,
        tag,
    }
}

/// A backup was put back over the folder while it was in use. Whatever is asked
/// then finds it out, nothing is changed, and the tag that shows it stays.
#[test]
fn tm_35_a_folder_with_another_tag_is_neither_changed_nor_read_as_deleted() {
    let old = tagged().stamp("a");
    let asked = [
        Action::Look {
            path: "gone".into(),
        },
        Action::Look { path: "a".into() },
        Action::Read {
            path: "a".into(),
            stamp: old,
            offset: 0,
            len: 3,
        },
        Action::Remove {
            path: "a".into(),
            old,
        },
        whole(None),
        Action::Mark {
            old: MINE,
            new: Tag([5; 16]),
        },
    ];
    for action in asked {
        let mut files = tagged();
        put_tag(&files.scratch, OTHER);
        assert_eq!(files.get(action.clone()), LATER_GONE, "{action:?}");
        assert_eq!(files.disk.poll(), Some(said(Some(Trouble::Gone), None)));
        assert!(Scratch::holds(&files.scratch.at("a"), b"one"));
        let _ = files.disk.scan(&Area::WHOLE);
        assert_eq!(files.disk.poll(), Some(said(None, Some(OTHER))));
        assert_eq!(files.reports(), BTreeMap::new());
        // Nor is anything there put in order before the engine knows it.
        files.scratch.file(".licketysync/tmp/t9", b"new");
        assert_eq!(files.get(action), LATER_GONE);
        let _ = files.disk.scan(&Area::WHOLE);
        assert!(files.scratch.read(".licketysync/tmp/t9").is_some());
        let mark = Action::Mark {
            old: OTHER,
            new: MINE,
        };
        assert_eq!(files.get(mark), Outcome::Done(None));
        assert!(is_here(files.reports().get("a")));
        assert!(files.scratch.read(".licketysync/tmp/t9").is_none());
        assert_eq!(files.trouble(), []);
    }
}

/// A backup made before the last change of the tag, put back while the disk runs.
#[test]
fn tm_35_a_folder_with_the_tag_before_the_last_is_not_put_in_order() {
    let mut files = tagged();
    files.news();
    put_tag(&files.scratch, Tag::default());
    let _ = files.disk.scan(&Area::WHOLE);
    files.scratch.file(".licketysync/tmp/t9", b"new");
    let _ = files.disk.scan(&Area::WHOLE);
    while files.disk.poll().is_some() {}
    let _ = files.disk.scan(&Area::WHOLE);
    assert!(files.scratch.read(".licketysync/tmp/t9").is_some());
}

#[test]
fn a_new_tag_for_a_folder_that_cannot_have_it_is_answered_with_the_reason() {
    let mark = || Action::Mark {
        old: MINE,
        new: Tag([0x77; 16]),
    };
    let mut files = tagged();
    away_and_back(&mut files, "none", |files| {
        assert_eq!(files.get(mark()), LATER_GONE);
    });
    let mut files = tagged();
    files.disk.close(Trouble::ReadOnly);
    assert_eq!(files.get(mark()), cannot(Refusal::ReadOnly));
}

/// Else what the backup holds would be reported as a person's changes to the
/// folder that the engine knows.
#[test]
fn tm_35_a_scan_during_which_the_tag_changes_reports_nothing() {
    let mut files = tagged();
    Scratch::save(&files.scratch.at("a"), b"older");
    let root = files.scratch.root();
    let mut looks = 0;
    let hook = move || {
        looks += 1;
        // The marker is looked at before the walk, and again after it.
        if looks == 2 {
            Scratch::save(&root.join(MARK), mark_with(OTHER).as_bytes());
        }
    };
    let scan = fault::while_read(hook, || files.disk.scan(&Area::WHOLE));
    assert!(matches!(scan, Err(ResolveError::RootChanged)), "{scan:?}");
    assert_eq!(files.disk.poll(), Some(said(Some(Trouble::Gone), None)));
    assert_eq!(files.disk.poll(), None);
}

/// It would be walked, and its tag changed, once more than need be.
#[test]
fn a_folder_opened_once_its_tag_was_named_is_not_said_to_be_gone_again() {
    let mut files = tagged();
    put_tag(&files.scratch, OTHER);
    let scan = files.disk.scan(&Area::WHOLE);
    assert!(matches!(scan, Err(ResolveError::RootChanged)), "{scan:?}");
    assert_eq!(files.disk.poll(), Some(said(Some(Trouble::Gone), None)));
    // The right one is there for a moment.
    put_tag(&files.scratch, MINE);
    let _ = files.disk.scan(&Area::WHOLE);
    put_tag(&files.scratch, OTHER);
    let _ = files.disk.scan(&Area::WHOLE);
    let _ = files.disk.scan(&Area::WHOLE);
    assert_eq!(files.disk.poll(), Some(said(None, Some(OTHER))));
    let mark = Action::Mark {
        old: OTHER,
        new: Tag([5; 16]),
    };
    assert_eq!(files.get(mark), Outcome::Done(None));
    assert_eq!(files.trouble(), []);
}

/// Asked for before the backup was found, and answered after: it was not meant
/// for this folder. The scans are those of two directories a watcher named.
#[test]
fn tm_35_a_change_of_tag_that_waited_leaves_the_tag_of_a_backup() {
    for told_between in [false, true] {
        let mut files = tagged();
        put_tag(&files.scratch, OTHER);
        let request = Request {
            folder: FOLDER,
            action: Action::Mark {
                old: MINE,
                new: Tag([5; 16]),
            },
        };
        files.disk.ask(Ticket(77), request);
        let _ = files.disk.scan(&Area::WHOLE);
        let mut told = Vec::new();
        if told_between {
            told.extend(files.disk.poll());
        }
        let _ = files.disk.scan(&Area::WHOLE);
        told.extend(std::iter::from_fn(|| files.disk.poll()));
        assert_eq!(told[0], said(Some(Trouble::Gone), None));
        assert_eq!(told[1], said(None, Some(OTHER)));
        let answered = DiskEvent::Answer {
            ticket: Ticket(77),
            outcome: LATER_GONE,
        };
        assert!(told.contains(&answered), "{told:?}");
        // The folder that is here now stands as it was told.
        let _ = files.disk.scan(&Area::WHOLE);
        told.extend(std::iter::from_fn(|| files.disk.poll()));
        let folder = told
            .iter()
            .filter(|e| matches!(e, DiskEvent::Folder { .. }));
        assert_eq!(folder.count(), 2, "{told:?}");
        let mut files = files.again();
        assert_eq!(files.disk.poll(), Some(said(None, Some(OTHER))));
    }
}

/// The reports of a first scan can wait for long.
#[test]
fn tm_35_a_report_that_waited_tells_nothing_of_a_backups_files() {
    let mut files = tagged();
    for path in ["b", "c"] {
        files.scratch.file(path, b"mine");
    }
    let _ = files.disk.scan(&Area::WHOLE);
    assert!(matches!(files.disk.poll(), Some(DiskEvent::Report { .. })));
    Scratch::save(&files.scratch.at("c"), b"older");
    put_tag(&files.scratch, OTHER);
    assert_eq!(files.disk.poll(), Some(said(Some(Trouble::Gone), None)));
}

/// Else what a backup put there between the two would be a person's change.
#[test]
fn tm_35_the_tag_is_looked_at_after_the_file_it_vouches_for() {
    let mut files = tagged();
    Scratch::save(&files.scratch.at("a"), b"changed!");
    let _ = files.disk.scan(&Area::WHOLE);
    let at = files.scratch.at("a");
    let mut save = Some(move || Scratch::save(&at, b"a later one"));
    let hook = move || save.take().into_iter().for_each(|save| save());
    let event = fault::while_read(hook, || files.disk.poll());
    assert!(
        matches!(&event, Some(DiskEvent::Report { seen: Seen::Here(f), .. }) if f.size == 8),
        "{event:?}"
    );
}

/// The change of tag was made, though its answer was an error.
#[test]
fn tm_35_the_old_tag_is_another_once_the_new_one_was_seen() {
    let mut files = tagged();
    let refuse = |op| match op {
        fault::Op::SyncDir => Err(Errno::IO),
        _ => Ok(()),
    };
    let mark = Action::Mark {
        old: MINE,
        new: OTHER,
    };
    assert_eq!(fault::with(refuse, || files.get(mark)), LATER_IO);
    assert_eq!(files.look("none"), Outcome::Seen(Seen::Absent));
    put_tag(&files.scratch, MINE);
    assert_eq!(files.look("none"), LATER_GONE);
}

/// The answer says nothing of the marker then: it is right with either tag.
#[test]
fn a_tag_whose_change_failed_is_right_with_the_old_one_and_the_new() {
    use fault::Op;
    for (refused, errno, answer, found) in [
        (Op::Write, Errno::NOSPC, Outcome::Later(Delay::Full), MINE),
        (Op::SyncFile, Errno::IO, LATER_IO, MINE),
        (Op::Rename, Errno::IO, LATER_IO, MINE),
        (Op::SyncDir, Errno::IO, LATER_IO, OTHER),
    ] {
        let mut files = tagged();
        let refuse = move |op| if op == refused { Err(errno) } else { Ok(()) };
        let mark = || Action::Mark {
            old: MINE,
            new: OTHER,
        };
        assert_eq!(fault::with(refuse, || files.get(mark())), answer);
        assert!(matches!(files.look("a"), Outcome::Seen(Seen::Here(_))));
        assert_eq!(files.look("none"), Outcome::Seen(Seen::Absent));
        assert_eq!(files.trouble(), [], "{refused:?}");
        assert_eq!(files.get(mark()), Outcome::Done(None));
        assert_eq!(files.look("none"), Outcome::Seen(Seen::Absent));
        // Or the program starts again first.
        let mut files = tagged();
        fault::with(refuse, || files.get(mark()));
        let mut files = files.again();
        assert_eq!(files.disk.poll(), Some(said(None, Some(found))));
    }
}

#[test]
fn a_tag_cannot_be_changed_on_a_read_only_disk() {
    let mut files = tagged();
    let refuse = |_| Err(Errno::ROFS);
    let mark = Action::Mark {
        old: MINE,
        new: OTHER,
    };
    let refused = fault::with(refuse, || files.get(mark));
    assert_eq!(refused, cannot(Refusal::ReadOnly));
    let trouble = Some(Trouble::ReadOnly);
    assert_eq!(files.disk.poll(), Some(said(trouble, Some(MINE))));
    assert!(matches!(files.look("a"), Outcome::Seen(Seen::Here(_))));
}

/// What a directory lists once its folder has gone from it is no answer.
#[test]
fn a_listing_of_a_folder_that_goes_meanwhile_is_none() {
    // After the marker was looked at before the walk, or while it is after.
    for (what, look) in [(HIDDEN_DIR, 1), ("", 1), (MARK, 2)] {
        let mut files = holding(&["a"]);
        let from = files.scratch.at(what);
        let to = files.scratch.outside().join("aside");
        let mut looks = 0;
        let hook = move || {
            looks += 1;
            if looks == look {
                Scratch::rename_paths(&from, &to);
            }
        };
        let listed = fault::while_read(hook, || files.get(whole(None)));
        assert_eq!(listed, LATER_GONE, "{what:?}");
    }
}

/// If the folder itself could not be read for a moment, nothing in it is gone.
#[test]
fn a_listing_of_a_folder_read_in_part_hides_all() {
    if as_root() {
        return;
    }
    let mut files = holding(&["a"]);
    let open = files.disk.open.as_mut().unwrap();
    files.scratch.chmod("", 0o300);
    let scan = scan_area(&open.root, &Area::WHOLE, &|_: &IndexPath, _| false);
    files.scratch.chmod("", 0o755);
    let walk = open.walked(scan.unwrap(), None);
    let page = walk.page(None, 9, |_, entry| sight::listed(entry));
    assert!(page.found.is_empty() && page.hides("a"));
}

/// Else the engine would put back what a person deleted while it listed.
#[test]
fn a_listing_hides_nothing_that_went_while_it_was_made() {
    let mut files = holding(&["d/a", "e"]);
    let open = files.disk.open.as_mut().unwrap();
    let race = |path: &IndexPath, _| {
        if path.as_str() == "d" {
            files.scratch.rename("d", "moved");
        }
        false
    };
    let scan = scan_area(&open.root, &Area::WHOLE, &race);
    let walk = open.walked(scan.unwrap(), None);
    let page = walk.page(None, 9, |_, entry| sight::listed(entry));
    assert_eq!(paths_of(&page), ["e"]);
    assert_eq!(page.hidden, [""; 0]);
    // The directory asked for tells that it is not there.
    let list = Action::List {
        dir: Some("d".into()),
        deep: false,
        after: None,
        max: 9,
    };
    let Outcome::Listed(page) = files.get(list) else {
        panic!("not listed");
    };
    assert!(page.found.is_empty() && page.hides("d/a"));
}

/// A file renamed to a name that no record can hold has not been deleted.
#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn a_listing_tells_the_files_whose_names_kept_them_out() {
    let mut files = Files::new();
    let decomposed = "e\u{301}".as_bytes();
    files.scratch.raw_file("", decomposed);
    files.scratch.raw_file("", b"\xff");
    files.scratch.link("l", Path::new("/nowhere"));
    files.scratch.raw_link(b"\xfe");
    let page = walked(&mut files);
    let root = files.disk.open.as_ref().unwrap().root.top().unwrap();
    let mut want: Vec<_> = [decomposed, b"\xff"]
        .iter()
        .filter_map(|raw| sight::id(&root.stat_raw(raw).unwrap()))
        .collect();
    let mut misfits = page.misfits;
    want.sort_unstable();
    misfits.sort_unstable();
    assert_eq!(misfits, want);
    // A link is no file that left a path.
    assert!(!page.misfits_left_out);
    // One of them can be the file of a path that a record has.
    assert_eq!(page.hidden, ["l", "\u{e9}"]);
}

#[test]
fn a_directory_no_record_can_name_is_not_listed() {
    let mut files = holding(&["a"]);
    let list = Action::List {
        dir: Some(".licketysync".into()),
        deep: true,
        after: None,
        max: 9,
    };
    assert_eq!(files.get(list), cannot(Refusal::Name));
}

/// An event of a file that cannot be looked at now is not forgotten: nothing
/// else would say that it changed.
#[test]
fn an_event_waits_until_its_file_can_be_seen() {
    if as_root() {
        return;
    }
    let mut files = holding(&["d/a"]);
    hold(&files, "d/a");
    files.scratch.chmod("d", 0o500);
    files.scratch.chmod(".licketysync/archive", 0o500);
    let _ = files.disk.scan(&Area::WHOLE);
    files.disk.event(&POLICY.index_path("d/a").unwrap());
    let stuck = files.disk.open.as_ref().unwrap().is_stuck("d/a");
    assert!(stuck, "the test's premise");
    // The directory's own mode is news.
    assert_eq!(told(&drain(&mut files)), ["d"]);
    files.scratch.chmod(".licketysync/archive", 0o700);
    files.scratch.chmod("d", 0o755);
    let named = files.news().into_iter().filter(
        |event| matches!(event, DiskEvent::Report { path, named: true, .. } if path == "d/a"),
    );
    assert_eq!(named.count(), 1);
}

/// The event may be what ends the refusal, which nothing else tells of.
#[test]
fn an_event_of_a_refused_file_is_reported() {
    if as_root() {
        return;
    }
    let mut files = holding(&["a"]);
    let stamp = files.stamp("a");
    // Until the clock of change times has moved on.
    while files.stamp("a") == stamp {
        files.scratch.chmod("a", 0);
    }
    let now = files.stamp("a");
    assert_eq!(files.read("a", now), cannot(Refusal::Denied));
    files.news();
    files.disk.event(&POLICY.index_path("a").unwrap());
    let told = told(&drain(&mut files));
    files.scratch.chmod("a", 0o644);
    assert_eq!(told, ["a"]);
}

/// Whether each report of `path` says that an event named it.
fn named_of(events: &[DiskEvent], want: &str) -> Vec<bool> {
    let reports = events.iter().filter_map(|event| match event {
        DiskEvent::Report { path, named, .. } if path == want => Some(*named),
        _ => None,
    });
    reports.collect()
}

/// A page shows a directory's stamp, which its mode is no part of.
#[test]
fn a_mode_changed_before_a_listing_is_still_reported() {
    let mut files = holding(&["d/a"]);
    let before = files.stamp("d");
    files.scratch.chmod("d", 0o700);
    let page = walked(&mut files);
    let d = page.found.iter().find(|(p, _)| p == "d").unwrap();
    assert_eq!(d.1.stamp, before, "premise: the page shows no change");
    assert_eq!(d.1.mode, None);
    assert!(is_here(files.reports().get("d")));
    // Nor is it lost in the first request after a start.
    let mut files = files.again();
    let page = walked(&mut files);
    assert_eq!(paths_of(&page), ["d", "d/a"]);
    let events: Vec<_> = std::iter::from_fn(|| files.disk.poll()).collect();
    assert!(told(&events).iter().any(|path| path == "d"), "{events:?}");
}

#[test]
fn an_event_of_a_file_out_of_sight_is_reported_once_it_is_back() {
    if as_root() {
        return;
    }
    let mut files = holding(&["d/a"]);
    files.disk.event(&POLICY.index_path("d/a").unwrap());
    files.scratch.chmod("d", 0);
    let first: Vec<_> = std::iter::from_fn(|| files.disk.poll()).collect();
    files.scratch.chmod("d", 0o755);
    let then = files.news();
    assert_eq!(named_of(&first, "d/a"), [false]);
    assert_eq!(named_of(&then, "d/a"), [true]);
    // Moved away for a moment, it is not reported at all meanwhile.
    files.disk.event(&POLICY.index_path("d/a").unwrap());
    files.scratch.rename("d", "e");
    assert_eq!(files.disk.poll(), None);
    files.scratch.rename("e", "d");
    assert_eq!(named_of(&files.news(), "d/a"), [true]);
}

#[test]
fn an_event_of_a_folder_that_is_gone_waits_for_it() {
    let mut files = holding(&["a"]);
    let (mark, aside) = (files.scratch.at(MARK), files.scratch.outside().join("mark"));
    let a = POLICY.index_path("a").unwrap();
    for before in [true, false] {
        Scratch::rename_paths(&mark, &aside);
        if before {
            files.disk.event(&a);
        }
        // This finds the folder gone.
        let _ = files.disk.scan(&Area::WHOLE);
        assert!(files.disk.open.is_none(), "the test's premise");
        if !before {
            files.disk.event(&a);
        }
        drain(&mut files);
        Scratch::rename_paths(&aside, &mark);
        assert_eq!(named_of(&files.news(), "a"), [true], "{before}");
    }
}

/// Another file that comes there later is not the one the event named.
#[test]
fn an_event_ends_with_its_file() {
    let mut files = holding(&["a"]);
    for path in ["a", "never"] {
        files.disk.event(&POLICY.index_path(path).unwrap());
    }
    files.scratch.remove("a");
    assert_eq!(files.reports().get("a"), Some(&Seen::Absent));
    for path in ["a", "never"] {
        files.scratch.file(path, b"new");
    }
    let news = files.news();
    for path in ["a", "never"] {
        assert_eq!(named_of(&news, path), [false], "{path}");
    }
}

/// Where case is ignored, `D/a` is no path of what is at `d/a`.
#[test]
fn a_directory_asked_for_by_another_name_is_hidden() {
    let mut files = holding(&["d/a"]);
    let list = Action::List {
        dir: Some("d".into()),
        deep: true,
        after: None,
        max: 9,
    };
    fault::make_alias(Some("d"));
    let listed = files.get(list);
    fault::make_alias(None);
    let Outcome::Listed(page) = listed else {
        panic!("{listed:?}");
    };
    assert_eq!(paths_of(&page), [""; 0]);
    assert!(page.hides("d/a"));
}

/// The pages of the walk before are not taken for those of one that failed.
#[test]
fn a_walk_that_fails_ends_the_one_before() {
    let mut files = holding(&["a", "b"]);
    let list = |dir: Option<&str>, after: Option<&str>| Action::List {
        dir: dir.map(str::to_owned),
        deep: true,
        after: after.map(str::to_owned),
        max: 1,
    };
    assert!(matches!(files.get(list(None, None)), Outcome::Listed(_)));
    let failed = files.get(list(Some(HIDDEN_DIR), None));
    assert_eq!(failed, cannot(Refusal::Name));
    assert_eq!(files.get(list(None, Some("a"))), cannot(Refusal::NoWalk));
}

#[test]
fn a_file_listed_between_two_scans_that_miss_it_is_not_deleted() {
    let mut files = holding(&["f"]);
    files.scratch.remove("f");
    let _ = files.disk.scan(&Area::WHOLE);
    assert_eq!(drain(&mut files), []);
    Scratch::save(&files.scratch.at("f"), b"two");
    assert_eq!(paths_of(&walked(&mut files)), ["f"]);
    files.scratch.remove("f");
    let _ = files.disk.scan(&Area::WHOLE);
    let got = drain(&mut files);
    assert_eq!(told(&got), [""; 0], "one scan since it was seen");
}

#[test]
fn an_event_is_reported_though_the_file_is_refused_meanwhile() {
    if as_root() {
        return;
    }
    let mut files = holding(&["a"]);
    files.scratch.chmod("a", 0);
    let now = files.stamp("a");
    files.news();
    files.disk.event(&POLICY.index_path("a").unwrap());
    let refused = files.read("a", now);
    let got: Vec<_> = std::mem::take(&mut files.heard)
        .into_iter()
        .chain(std::iter::from_fn(|| files.disk.poll()))
        .collect();
    files.scratch.chmod("a", 0o644);
    assert_eq!(refused, cannot(Refusal::Denied));
    assert_eq!(named_of(&got, "a"), [true]);
}

/// What a look says of each path, the pages say too, of any size.
#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn a_listing_says_of_each_path_what_a_look_does() {
    if as_root() {
        return;
    }
    let mut files = holding(&[
        "a/x/y",
        "a-b",
        "a.b",
        "a0",
        "closed/in",
        "nolist/in",
        "zero",
        "nest/in",
        "e/f",
    ]);
    files.scratch.link("link", Path::new("/nowhere"));
    files.scratch.dir("nest/.licketysync");
    files.scratch.raw_file("", "e\u{301}".as_bytes());
    files.scratch.raw_file("e", "u\u{308}".as_bytes());
    files.scratch.raw_file("a", b"\xff");
    files.scratch.chmod("zero", 0);
    files.scratch.chmod("closed", 0);
    files.scratch.chmod("nolist", 0o300);
    let paths = "a a/x a/x/y a/x/z a-b a.b a0 a-b/q closed closed/in closed/no nolist nolist/in \
        nolist/no zero nest nest/in link link/x link- \u{e9} \u{e9}/in e e/\u{fc} e/f gone \
        gone/x A a:b CON";
    for max in [1, 2, 3, 1_024] {
        let mut pages: Vec<Page> = Vec::new();
        loop {
            let after = pages.last().and_then(|page| page.through.clone());
            let is_last = after.is_none() && !pages.is_empty();
            if is_last {
                break;
            }
            let list = Action::List {
                dir: None,
                deep: true,
                after,
                max,
            };
            match files.get(list) {
                Outcome::Listed(page) => pages.push(page),
                other => panic!("{other:?}"),
            }
        }
        for path in paths.split(' ') {
            let ends = |page: &&Page| page.through.as_deref().is_none_or(|end| path <= end);
            let page = pages.iter().find(ends).unwrap();
            let is_found = page.found.iter().any(|(found, _)| found == path);
            let said = (is_found, page.hides(path));
            // A look may still reach what a listing cannot.
            let dark = path.starts_with("closed") || path.starts_with("nolist");
            let look = files.look(path);
            let want = match look {
                Outcome::Seen(Seen::Here(_)) if !dark => (true, false),
                Outcome::Seen(Seen::Absent) if !dark => (false, false),
                _ => (false, true),
            };
            assert_eq!(said, want, "{max} {path}: {look:?}");
        }
    }
    for dir in ["closed", "nolist"] {
        files.scratch.chmod(dir, 0o755);
    }
}

/// TM-22: events alone fill no memory, and one too many loses none.
#[test]
fn tm_22_events_past_the_limit_mark_every_file() {
    for closed in [false, true] {
        let mut files = holding(&["a", "d/b"]);
        let (mark, aside) = (files.scratch.at(MARK), files.scratch.outside().join("mark"));
        if closed {
            Scratch::rename_paths(&mark, &aside);
            let _ = files.disk.scan(&Area::WHOLE);
        }
        too_many_events(&mut files);
        files.disk.event(&POLICY.index_path("d/b").unwrap());
        if closed {
            Scratch::rename_paths(&aside, &mark);
        }
        // One scan for all of them, which whoever runs the disk times.
        if !closed {
            assert_eq!(drain(&mut files), []);
            assert_eq!(files.disk.doubts(), Some(vec![Area::WHOLE]));
        }
        let news = files.news();
        for path in ["a", "d/b"] {
            assert_eq!(named_of(&news, path), [true], "{path}, {closed}");
        }
        let news = files.news();
        assert_eq!(told(&news), [""; 0], "{closed}");
        assert_eq!(files.disk.open.as_ref().unwrap().news.marked(), 0);
    }
}

/// More events than are kept.
fn too_many_events(files: &mut Files) {
    for n in 0..=news::MAX_MARKS {
        let path = POLICY.index_path(&format!("never-{n}")).unwrap();
        files.disk.event(&path);
    }
}

/// The bug it guards against: each further event had the whole folder marked
/// again, and the reports began again at its first name.
#[test]
fn events_while_a_whole_folder_is_marked_do_not_begin_it_again() {
    let names: Vec<String> = (0..200).map(|n| format!("f{n:03}")).collect();
    let mut files = holding(&names.iter().map(String::as_str).collect::<Vec<_>>());
    too_many_events(&mut files);
    drain(&mut files);
    assert!(files.is_in_doubt());
    let _ = files.disk.scan(&Area::WHOLE);
    let first = POLICY.index_path("f000").unwrap();
    let mut reports = 0;
    while let Some(event) = files.disk.poll() {
        let DiskEvent::Report { path, named, .. } = event else {
            continue;
        };
        assert!(named, "{path}");
        if path == "f199" {
            return;
        }
        reports += 1;
        assert!(reports < 1_000, "the last file's turn never comes");
        if reports % 50 == 0 {
            files.disk.event(&first);
        }
    }
    panic!("the last file was not reported");
}

#[test]
fn a_marked_folder_marks_what_was_hidden_then() {
    if as_root() {
        return;
    }
    let mut files = holding(&["d/b"]);
    let (mark, aside) = (files.scratch.at(MARK), files.scratch.outside().join("mark"));
    Scratch::rename_paths(&mark, &aside);
    let _ = files.disk.scan(&Area::WHOLE);
    too_many_events(&mut files);
    files.scratch.chmod("d", 0);
    Scratch::rename_paths(&aside, &mark);
    files.news();
    // Not shown by a scan of what is above it alone.
    let _ = files.disk.scan(&Area {
        dir: None,
        depth: Depth::Listing,
    });
    files.scratch.chmod("d", 0o755);
    assert_eq!(named_of(&files.news(), "d/b"), [true]);
    files.disk.event(&POLICY.index_path("d/b").unwrap());
    assert_eq!(named_of(&files.news(), "d/b"), [true]);
    // One seen since, and hidden and back, is not marked for that.
    files.scratch.link("l", Path::new("/nowhere"));
    too_many_events(&mut files);
    files.news();
    files.scratch.chmod("d", 0);
    files.news();
    files.scratch.chmod("d", 0o755);
    assert_eq!(named_of(&files.news(), "d/b"), [false]);
    files.scratch.remove("l");
    // Once the link is known to be gone, all that is there was seen: that is over.
    files.news();
    let _ = files.disk.scan(&Area::WHOLE);
    files.scratch.file("d/c", b"new");
    assert_eq!(named_of(&files.news(), "d/c"), [false]);
}

/// Else a deletion waits for the next scan by the clock.
#[test]
fn a_look_that_finds_nothing_asks_for_a_scan() {
    let mut files = holding(&["a", "f"]);
    let one = |after: Option<&str>| Action::List {
        dir: None,
        deep: true,
        after: after.map(str::to_owned),
        max: 1,
    };
    files.get(one(None));
    files.scratch.remove("f");
    for _ in 0..2 {
        let _ = files.disk.scan(&Area::WHOLE);
    }
    // The page of a walk before, after the report or in its place.
    files.get(one(Some("a")));
    drain(&mut files);
    assert!(files.is_in_doubt());
    assert_eq!(files.reports().get("f"), Some(&Seen::Absent));
    assert!(!files.is_in_doubt());
}

/// The bug it guards against: names that went while the folder was closed were
/// kept, more each time.
#[test]
fn tm_22_files_renamed_while_a_marked_folder_is_closed_are_forgotten() {
    let mut files = holding(&["f0"]);
    files.scratch.link("l", Path::new("/nowhere"));
    too_many_events(&mut files);
    let (mark, aside) = (files.scratch.at(MARK), files.scratch.outside().join("mark"));
    for n in 0..5 {
        files.news();
        let shown = files.disk.open.as_ref().unwrap().news.shown();
        assert_eq!(shown, Some(1), "after {n}");
        Scratch::rename_paths(&mark, &aside);
        let _ = files.disk.scan(&Area::WHOLE);
        let (from, to) = (format!("f{n}"), format!("f{}", n + 1));
        files.scratch.rename(&from, &to);
        Scratch::rename_paths(&aside, &mark);
    }
}

#[test]
fn a_file_away_for_one_look_asks_for_scans_until_one_finds_it() {
    let mut files = holding(&["a"]);
    files.disk.event(&POLICY.index_path("a").unwrap());
    files.scratch.rename("a", "b");
    assert_eq!(files.disk.poll(), None);
    files.scratch.rename("b", "a");
    assert!(files.is_in_doubt());
    let _ = files.disk.scan(&Area::WHOLE);
    drain(&mut files);
    assert!(!files.is_in_doubt());
}

#[test]
fn a_directory_that_goes_just_before_its_own_listing_hides_itself() {
    let mut files = holding(&["d/a", "e"]);
    let open = files.disk.open.as_mut().unwrap();
    files.scratch.rename("d", "moved");
    let area = Area::listing(Some(POLICY.index_path("d").unwrap()));
    let scan = scan_area(&open.root, &area, &|_: &IndexPath, _| false).unwrap();
    let walk = open.walked(scan, area.dir.as_ref());
    assert!(
        walk.page(None, 9, |_, entry| sight::listed(entry))
            .hides("d/a")
    );
}

/// Scans what the disk asks for, until it asks for nothing more; how often.
fn settle_doubts(files: &mut Files) -> usize {
    for round in 0..10 {
        files.heard.extend(std::iter::from_fn(|| files.disk.poll()));
        let doubts = files.disk.doubts().unwrap();
        if doubts.is_empty() {
            return round;
        }
        for area in doubts {
            let _ = files.disk.scan(&area);
        }
    }
    panic!("it asks for ever: {:?}", files.disk.doubts());
}

fn listings(dirs: &[&str]) -> Vec<Area> {
    let dir = |dir: &&str| (!dir.is_empty()).then(|| POLICY.index_path(dir).unwrap());
    dirs.iter().map(dir).map(Area::listing).collect()
}

/// A watcher may name an area only once: the disk itself knows what to scan again.
#[cfg(unix)]
#[test]
fn what_is_gone_is_told_after_the_scans_the_disk_asks_for() {
    // What is removed, what is scanned, and what the disk then asks for.
    let whole = Area::WHOLE;
    let cases: [(&str, Area, &[&str]); 6] = [
        ("a", whole.clone(), &[""]),
        ("d/b", whole.clone(), &["d"]),
        ("d/e/c", whole.clone(), &["d/e"]),
        // One listing shows all that went with a directory.
        ("d", whole, &[""]),
        ("d/e", listings(&["d"]).remove(0), &["d"]),
        // The directory that was named is itself gone, which its own listing
        // cannot say.
        ("d", listings(&["d"]).remove(0), &[""]),
    ];
    for (gone, scanned, asked) in cases {
        let all = ["a", "d/b", "d/e/c", "f"];
        let mut files = holding(&all);
        Scratch::clear(&files.scratch.at(gone));
        let _ = files.disk.scan(&scanned);
        files.heard.extend(std::iter::from_fn(|| files.disk.poll()));
        assert_eq!(files.disk.doubts().unwrap(), listings(asked), "{gone}");
        settle_doubts(&mut files);
        let told = files.heard.iter().filter_map(|event| match event {
            DiskEvent::Report { path, seen, .. } if *seen == Seen::Absent => Some(path.as_str()),
            _ => None,
        });
        let told: BTreeSet<&str> = told.collect();
        for path in all {
            let went = path == gone || path.starts_with(&format!("{gone}/"));
            assert_eq!(told.contains(path), went, "{gone}: {path}");
        }
    }
}

#[test]
fn many_doubts_are_one_scan_of_the_whole_folder() {
    for (dirs, whole) in [(MAX_DOUBTS, false), (MAX_DOUBTS + 1, true)] {
        let names: Vec<String> = (0..dirs).map(|n| format!("d{n:03}/f")).collect();
        let mut files = holding(&names.iter().map(String::as_str).collect::<Vec<_>>());
        for name in &names {
            files.scratch.remove(name);
        }
        let _ = files.disk.scan(&Area::WHOLE);
        drain(&mut files);
        let doubts = files.disk.doubts().unwrap();
        assert_eq!(doubts == [Area::WHOLE], whole, "{}", doubts.len());
        assert!(whole || doubts.len() == dirs);
    }
}

/// The bug it guards against: a look that failed was forgotten, and with a
/// watcher there may be no scan that finds the file again for an hour.
#[cfg(unix)]
#[test]
fn a_look_that_fails_is_made_again_after_the_scan_it_asks_for() {
    let is_new = |event: &DiskEvent| matches!(event, DiskEvent::Report { path, seen: Seen::Here(_), .. } if path == "d/new");
    for stuck in [false, true] {
        let mut files = holding(&["d/a"]);
        files.scratch.file("d/new", b"new");
        let scan = files.disk.scan(&listings(&["d"]).remove(0));
        assert!(scan.unwrap().entry("d/new").is_some());
        // The folder is there, and then no descriptor is left for the file; or
        // it may not be told of yet.
        if stuck {
            files.disk.open.as_mut().unwrap().all_stuck = true;
        } else {
            fault::run_out_once_after(1);
        }
        assert_eq!(files.disk.poll(), None);
        assert_eq!(files.disk.doubts(), Some(listings(&["d"])));
        settle_doubts(&mut files);
        assert!(files.heard.iter().any(is_new));
    }
}

/// The bug it guards against: a file that took the place of a directory was asked
/// for as if it were one, for ever.
#[cfg(unix)]
#[test]
fn what_was_in_a_directory_that_a_file_replaced_is_told_gone() {
    let mut files = holding(&["d/b", "d/e/c"]);
    Scratch::clear(&files.scratch.at("d"));
    files.scratch.file("d", b"file");
    let _ = files.disk.scan(&listings(&[""]).remove(0));
    settle_doubts(&mut files);
    let told = told(&files.heard);
    for path in ["d/b", "d/e", "d/e/c"] {
        assert!(told.iter().any(|t| t == path), "{path}: {told:?}");
    }
}

/// The bug it guards against: nothing was to be scanned again, though a report
/// waited.
#[cfg(unix)]
#[test]
fn a_report_that_waits_for_the_folder_to_be_there_is_no_silence() {
    let mut files = holding(&["a"]);
    files.scratch.file("new", b"new");
    let _ = files.disk.scan(&Area::WHOLE);
    fault::run_out_once_after(0);
    assert_eq!((files.disk.poll(), files.disk.doubts()), (None, None));
    assert_eq!(told(&drain(&mut files)), ["new"]);
    assert_eq!(files.disk.doubts(), Some(vec![]));
}

/// The bug it guards against: the root's listing was asked for again and again,
/// which says nothing of a file further down.
#[cfg(unix)]
#[test]
fn a_new_file_that_no_look_reached_is_no_doubt_once_its_directory_is_gone() {
    let mut files = holding(&["a"]);
    files.scratch.dir("x");
    files.scratch.file("x/y", b"new");
    files.disk.open.as_mut().unwrap().news.unsure("x/y".into());
    assert_eq!(files.disk.doubts(), Some(listings(&[""])));
    Scratch::clear(&files.scratch.at("x"));
    assert_eq!(settle_doubts(&mut files), 1);
}

#[test]
fn a_scan_says_what_it_found_and_which_root_it_is_of() {
    let mut files = holding(&["a"]);
    let first = files.disk.root().cloned().unwrap();
    assert!(files.disk.scan(&Area::WHOLE).unwrap().entry("a").is_some());
    let (mark, aside) = (files.scratch.at(MARK), files.scratch.outside().join("mark"));
    Scratch::rename_paths(&mark, &aside);
    for _ in 0..2 {
        let scan = files.disk.scan(&Area::WHOLE);
        assert!(matches!(scan, Err(ResolveError::RootChanged)));
        assert!(files.disk.root().is_none() && files.disk.has_trouble());
        assert_eq!(files.disk.doubts(), Some(vec![]));
    }
    Scratch::rename_paths(&aside, &mark);
    // It opens, which another scan need not tell of.
    assert!(files.disk.scan(&Area::WHOLE).is_err());
    assert!(!files.disk.has_trouble());
    assert!(!Arc::ptr_eq(&first, files.disk.root().unwrap()));
    assert!(files.disk.scan(&Area::WHOLE).is_ok());
}
