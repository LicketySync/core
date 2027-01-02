// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What another program can do to an open that takes calls std has none of.
//! The rest is tested through the resolver, in `licketysync-fs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code"
)]

use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::ERROR_IO_PENDING;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, GetOverlappedResult, OVERLAPPED};

use super::changes::{Changes, Signal, Taken};
use super::*;
use crate::layout::{Action, Change};
use crate::security::private;

const FSCTL_REQUEST_BATCH_OPLOCK: u32 = 0x0009_0008;
const FSCTL_REQUEST_OPLOCK: u32 = 0x0009_0240;
const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00a4;
const MOUNT_POINT: u32 = 0xa000_0003;

/// A fresh directory in the system's temporary directory; removed when
/// dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        // The name is used only once this test made it.
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let tmp = std::env::temp_dir();
        let made = tmp.join(format!(
            "licketysync-fs-windows-{}-{test}",
            std::process::id()
        ));
        fs::create_dir(&made).unwrap();
        Self(made)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn directory(at: &Path, write: bool) -> File {
    OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(at)
        .unwrap()
}

/// Makes the empty directory `at` a junction to `target`, in place: it stays
/// the same file, and handles to it stay open.
fn turn_into_a_junction(at: &Path, target: &Path) {
    let wide = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let name = wide(&format!(r"\??\{}", target.display()));
    let length = u16::try_from(name.len()).unwrap();
    let mut data = Vec::new();
    // Where the target is and how long; then the name to show, left empty.
    for field in [0, length, length + 2, 0] {
        data.extend(field.to_le_bytes());
    }
    data.extend(name);
    data.extend([0; 4]);
    let mut buffer = MOUNT_POINT.to_le_bytes().to_vec();
    buffer.extend(u16::try_from(data.len()).unwrap().to_le_bytes());
    buffer.extend([0, 0]);
    buffer.extend(data);
    let dir = directory(at, true);
    let mut returned = 0;
    // SAFETY: `dir` is open, and `buffer` and `returned` are live for the
    // call, which is synchronous.
    let done = unsafe {
        DeviceIoControl(
            dir.as_raw_handle(),
            FSCTL_SET_REPARSE_POINT,
            buffer.as_ptr().cast(),
            u32::try_from(buffer.len()).unwrap(),
            ptr::null_mut(),
            0,
            &raw mut returned,
            ptr::null_mut(),
        )
    };
    done_or_error(done).unwrap();
}

/// A directory passed its check, then became a junction while it was held:
/// nothing opened or made in it lands where the junction leads (TM-4).
#[test]
fn tm_4_a_held_directory_turned_into_a_junction_leads_nowhere() {
    let s = Scratch::new("junction");
    let (d, outside) = (s.0.join("d"), s.0.join("outside"));
    fs::create_dir(&d).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("f"), b"").unwrap();
    let top = directory(&s.0, false);
    let held = open(top.as_handle(), "d", Access::Enter).unwrap();
    let before = stat(held.as_handle()).unwrap();
    assert_eq!(before.kind, Kind::Directory);
    turn_into_a_junction(&d, &outside);
    assert!(d.join("f").exists(), "it is no junction to outside");
    // More than once: what Windows answers without the flag varies.
    for _ in 0..100 {
        for access in [Access::Look, Access::Read, Access::Restrict] {
            assert!(open(held.as_handle(), "f", access).is_err());
        }
        assert!(create_dir(held.as_handle(), "new", None).is_err());
    }
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    // The same file by its number, and no directory.
    let after = open(top.as_handle(), "d", Access::Enter).unwrap();
    let after = stat(after.as_handle()).unwrap();
    assert_eq!((after.id, after.kind), (before.id, Kind::Link));
}

/// Another program may be promised a word before anyone else opens a file,
/// and never answer: the open is refused, not waited for.
#[test]
fn an_open_never_waits_for_an_oplock_to_be_given_up() {
    let s = Scratch::new("oplock");
    fs::write(s.0.join("f"), b"").unwrap();
    let holder = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .open(s.0.join("f"))
        .unwrap();
    // The system writes to it whenever the request ends, so it is never freed.
    let pending: &'static mut OVERLAPPED = Box::leak(Box::default());
    // SAFETY: `holder` is open, and `pending` lives for good.
    let done = unsafe {
        DeviceIoControl(
            holder.as_raw_handle(),
            FSCTL_REQUEST_BATCH_OPLOCK,
            ptr::null(),
            0,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            pending,
        )
    };
    let granted = done_or_error(done).unwrap_err();
    assert_eq!(granted.raw_os_error(), Some(ERROR_IO_PENDING.cast_signed()));
    let top = directory(&s.0, false);
    let (tell, told) = mpsc::channel();
    std::thread::spawn(move || {
        // Looking at it asks nothing of the holder.
        let looked = open(top.as_handle(), "f", Access::Look).is_ok();
        let read = open(top.as_handle(), "f", Access::Read);
        let _ = tell.send((looked, read.map_err(|e| e.raw_os_error())));
    });
    let (looked, read) = told
        .recv_timeout(Duration::from_secs(30))
        .expect("the open waits for the holder");
    assert!(looked);
    assert_eq!(
        read.err(),
        Some(Some(ERROR_SHARING_VIOLATION.cast_signed()))
    );
}

/// As above, for a move: what is moved, a file or a directory, stays where it
/// is, however often it is tried.
#[test]
fn tm_4_nothing_moves_into_a_held_directory_turned_into_a_junction() {
    let s = Scratch::new("move-junction");
    let (d, outside) = (s.0.join("d"), s.0.join("outside"));
    fs::create_dir(&d).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::create_dir(s.0.join("sub")).unwrap();
    let top = directory(&s.0, false);
    let held = open(top.as_handle(), "d", Access::Enter).unwrap();
    turn_into_a_junction(&d, &outside);
    for n in 0..200 {
        let file = format!("f{n}");
        fs::write(s.0.join(&file), b"").unwrap();
        for name in [&file[..], "sub"] {
            let from = open(top.as_handle(), name, Access::Change).unwrap();
            let moved = rename(from.as_handle(), held.as_handle(), name);
            assert!(moved.is_err(), "{n}: {name}");
            assert!(s.0.join(name).exists(), "{n}: {name}");
        }
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0, "{n}");
    }
}

type MoveOver = fn(BorrowedHandle<'_>, BorrowedHandle<'_>, &str) -> io::Result<()>;

/// In the newer way and in the one that every file system knows.
#[test]
fn a_move_over_a_file_replaces_it_and_nothing_else() {
    let s = Scratch::new("rename-over");
    let top = directory(&s.0, false);
    let at = |name: &str| s.0.join(name);
    for (n, over) in [rename_over as MoveOver, rename_over_closed]
        .into_iter()
        .enumerate()
    {
        fs::write(at("g"), b"old").unwrap();
        fs::write(at("f"), b"new").unwrap();
        fs::create_dir_all(at("d")).unwrap();
        let file = open(top.as_handle(), "f", Access::Change).unwrap();
        assert!(over(file.as_handle(), top.as_handle(), "d").is_err(), "{n}");
        assert!(at("f").exists() && at("d").is_dir(), "{n}");
        assert!(rename(file.as_handle(), top.as_handle(), "g").is_err());
        assert_eq!(fs::read(at("g")).unwrap(), b"old", "{n}");
        over(file.as_handle(), top.as_handle(), "g").unwrap();
        drop(file);
        assert_eq!(fs::read(at("g")).unwrap(), b"new", "{n}");
        assert!(!at("f").exists(), "{n}");
        // Nor need there be one.
        let file = open(top.as_handle(), "g", Access::Change).unwrap();
        over(file.as_handle(), top.as_handle(), "h").unwrap();
        drop(file);
        assert!(at("h").exists() && !at("g").exists(), "{n}");
        fs::remove_file(at("h")).unwrap();
    }
}

/// A virus scanner reads every new file.
#[test]
fn a_file_that_a_program_reads_is_replaced_all_the_same() {
    let s = Scratch::new("rename-over-read");
    fs::write(s.0.join("g"), b"old").unwrap();
    fs::write(s.0.join("f"), b"new").unwrap();
    let mut reader = File::open(s.0.join("g")).unwrap();
    let top = directory(&s.0, false);
    let file = open(top.as_handle(), "f", Access::Change).unwrap();
    rename_over(file.as_handle(), top.as_handle(), "g").unwrap();
    drop(file);
    assert_eq!(fs::read(s.0.join("g")).unwrap(), b"new");
    let mut old = String::new();
    std::io::Read::read_to_string(&mut reader, &mut old).unwrap();
    assert_eq!(old, "old");
}

/// Where the newer way to remove is not known: a read-only file is removed
/// too, and its other names stay read-only.
#[test]
fn a_read_only_file_is_removed_the_old_way_too() {
    let s = Scratch::new("remove");
    for linked in [false, true] {
        let (path, other) = (s.0.join("f"), s.0.join("other"));
        fs::write(&path, b"").unwrap();
        if linked {
            fs::hard_link(&path, &other).unwrap();
        }
        let mut only_read = fs::metadata(&path).unwrap().permissions();
        only_read.set_readonly(true);
        fs::set_permissions(&path, only_read).unwrap();
        let top = directory(&s.0, false);
        let file = open(top.as_handle(), "f", Access::Change).unwrap();
        remove_once_closed(file.as_handle()).unwrap();
        drop(file);
        assert!(!path.exists());
        if linked {
            assert!(fs::metadata(&other).unwrap().permissions().readonly());
        }
    }
}

/// A backup program that goes by the mark finds a file whatever else it is.
#[test]
fn a_described_file_is_new_to_a_backup() {
    let s = Scratch::new("describe");
    fs::write(s.0.join("f"), b"").unwrap();
    let top = directory(&s.0, false);
    let file = open(top.as_handle(), "f", Access::Mark).unwrap();
    for kept in [0, READ_ONLY] {
        describe(file.as_handle(), None, kept).unwrap();
        let now = fs::metadata(s.0.join("f")).unwrap().file_attributes();
        assert_eq!(now, kept | TO_BACK_UP);
    }
    describe(file.as_handle(), None, 0).unwrap();
}

/// How long a test waits for what must come.
const LONG: Duration = Duration::from_secs(30);

/// The changes taken, each as its action, whether it is of a directory, and its
/// path.
fn taken(changes: &mut Changes) -> Vec<(Action, bool, String)> {
    let mut all = Vec::new();
    loop {
        match changes.take().unwrap() {
            Taken::Nothing => return all,
            Taken::Changes(some) => all.extend(some.into_iter().map(|change| {
                let path = String::from_utf16(&change.path).unwrap();
                (change.action, change.directory, path)
            })),
            Taken::Missed => panic!("changes were missed"),
        }
    }
}

#[test]
fn each_change_beneath_a_directory_is_told_as_what_it_was() {
    let s = Scratch::new("changes");
    let at = |path: &str| s.0.join(path);
    fs::create_dir_all(at("d/sub")).unwrap();
    fs::write(at("d/sub/f"), b"x").unwrap();
    let signal = Signal::new().unwrap();
    let mut changes =
        Changes::beneath(directory(&s.0, false).as_handle(), 64 * 1024, &signal).unwrap();
    signal.clear().unwrap();
    assert!(!signal.is_ready(Duration::ZERO));
    assert_eq!(changes.take().unwrap(), Taken::Nothing);
    let told = |path: &str| path.replace('/', "\\");
    let mut expect = |act: &dyn Fn(), what: Action, directory: bool, path: &str| {
        act();
        assert!(signal.is_ready(LONG));
        signal.clear().unwrap();
        let all = taken(&mut changes);
        let one = (what, directory, told(path));
        assert!(all.contains(&one), "{one:?}: {all:?}");
        assert!(!signal.is_ready(Duration::ZERO));
        all
    };
    let f = "d/sub/f";
    let g = "d/sub/g";
    expect(
        &|| fs::write(at(f), b"more").unwrap(),
        Action::Modified,
        false,
        f,
    );
    expect(
        &|| fs::rename(at(f), at(g)).unwrap(),
        Action::RenamedTo,
        false,
        g,
    );
    // The directory above changed too, and is known for one.
    let all = expect(
        &|| fs::write(at("d/new"), b"").unwrap(),
        Action::Added,
        false,
        "d/new",
    );
    assert!(all.iter().all(|one| one.1 == (one.2 == "d")), "{all:?}");
    expect(
        &|| fs::create_dir(at("e")).unwrap(),
        Action::Added,
        true,
        "e",
    );
    expect(
        &|| fs::rename(at("e"), at("d/e")).unwrap(),
        Action::Added,
        true,
        "d/e",
    );
    expect(
        &|| fs::rename(at("d/e"), at("d/E2")).unwrap(),
        Action::RenamedFrom,
        true,
        "d/e",
    );
    expect(
        &|| fs::remove_file(at(g)).unwrap(),
        Action::Removed,
        false,
        g,
    );
}

#[test]
fn what_happens_between_two_reads_is_kept_and_past_the_buffer_is_missed() {
    let s = Scratch::new("missed");
    let signal = Signal::new().unwrap();
    let top = directory(&s.0, false);
    let mut changes = Changes::beneath(top.as_handle(), 1024, &signal).unwrap();
    fs::write(s.0.join("first"), b"").unwrap();
    // The first ended the read; the second is kept for the next.
    fs::write(s.0.join("second"), b"").unwrap();
    let all = taken(&mut changes);
    for name in ["first", "second"] {
        assert!(
            all.contains(&(Action::Added, false, name.to_owned())),
            "{all:?}"
        );
    }
    for n in 0..100 {
        fs::write(s.0.join(format!("f{n}")), b"").unwrap();
    }
    let mut missed = false;
    loop {
        match changes.take().unwrap() {
            Taken::Nothing => break,
            Taken::Missed => missed = true,
            Taken::Changes(_) => {}
        }
    }
    assert!(missed);
    fs::write(s.0.join("last"), b"").unwrap();
    assert!(taken(&mut changes).contains(&(Action::Added, false, "last".to_owned())));
}

/// Unlike one that became a junction by another taking its place.
#[test]
fn a_directory_turned_into_a_junction_in_place_is_told_as_a_changed_link() {
    let s = Scratch::new("turned");
    let (at, target) = (s.0.join("a"), s.0.join("target"));
    fs::create_dir(&at).unwrap();
    fs::create_dir(&target).unwrap();
    let signal = Signal::new().unwrap();
    let top = directory(&s.0, false);
    let mut changes = Changes::beneath(top.as_handle(), 4096, &signal).unwrap();
    turn_into_a_junction(&at, &target);
    let Taken::Changes(told) = changes.take().unwrap() else {
        panic!("nothing was told");
    };
    let a: Vec<u16> = "a".encode_utf16().collect();
    let turned = Change {
        action: Action::Modified,
        directory: true,
        reparse: true,
        path: a,
    };
    assert!(told.contains(&turned), "{told:?}");
}

/// The other's change is not lost with the clearing for the first.
#[test]
fn two_directories_share_a_signal() {
    let (a, b) = (Scratch::new("share-a"), Scratch::new("share-b"));
    let signal = Signal::new().unwrap();
    let begin =
        |s: &Scratch| Changes::beneath(directory(&s.0, false).as_handle(), 4096, &signal).unwrap();
    let (mut of_a, mut of_b) = (begin(&a), begin(&b));
    fs::write(a.0.join("f"), b"").unwrap();
    signal.clear().unwrap();
    assert_ne!(taken(&mut of_a), []);
    assert!(!signal.is_ready(Duration::ZERO));
    fs::write(b.0.join("f"), b"").unwrap();
    assert!(signal.is_ready(LONG));
    // Nor with a third's first read, which makes the signal not ready.
    let c = Scratch::new("share-c");
    let _of_c = begin(&c);
    assert!(signal.is_ready(Duration::ZERO));
    assert_ne!(taken(&mut of_b), []);
}

/// The system ends its read with it; it is told, and reading goes on.
#[test]
fn a_read_outlives_the_thread_that_began_it() {
    let s = Scratch::new("thread");
    let signal = Signal::new().unwrap();
    let top = directory(&s.0, false);
    let mut changes = std::thread::scope(|scope| {
        let begun = scope.spawn(|| Changes::beneath(top.as_handle(), 4096, &signal).unwrap());
        begun.join().unwrap()
    });
    assert!(signal.is_ready(LONG));
    assert_eq!(changes.take().unwrap(), Taken::Missed);
    fs::write(s.0.join("f"), b"").unwrap();
    assert!(taken(&mut changes).contains(&(Action::Added, false, "f".to_owned())));
}

/// Its memory is the system's until the read has ended.
#[test]
fn a_read_under_way_ends_when_its_directory_is_let_go() {
    let s = Scratch::new("let-go");
    let signal = Signal::new().unwrap();
    let top = directory(&s.0, false);
    for n in 0..200 {
        let changes = Changes::beneath(top.as_handle(), 4096, &signal).unwrap();
        if n % 2 == 0 {
            fs::write(s.0.join(n.to_string()), b"").unwrap();
        }
        drop(changes);
    }
    // Begun here, dropped in another thread.
    let changes = Changes::beneath(top.as_handle(), 4096, &signal).unwrap();
    std::thread::spawn(move || drop(changes)).join().unwrap();
    drop(top);
    fs::remove_dir_all(&s.0).unwrap();
    fs::create_dir(&s.0).unwrap();
}

#[test]
fn a_local_disk_reports_its_changes_and_says_where_a_directory_is() {
    let s = Scratch::new("where");
    let top = directory(&s.0, false);
    assert!(reports_changes(top.as_handle()).unwrap());
    fs::create_dir(s.0.join("d")).unwrap();
    let d = directory(&s.0.join("d"), false);
    let path = |file: &File| String::from_utf16(&whereabouts(file.as_handle()).unwrap()).unwrap();
    assert_eq!(path(&d), path(&top) + "\\d");
    // Longer than the first try has room for; its name stays the handle's.
    let long = "n".repeat(200);
    let deep = s.0.join(&long).join(&long).join(&long);
    fs::create_dir_all(&deep).unwrap();
    fs::rename(s.0.join("d"), deep.join("e")).unwrap();
    assert_eq!(
        path(&d),
        format!("{}\\{long}\\{long}\\{long}\\e", path(&top))
    );
}

#[test]
fn a_name_is_found_as_its_directory_lists_it() {
    let s = Scratch::new("listed");
    fs::create_dir(s.0.join("Some Directory")).unwrap();
    let top = directory(&s.0, false);
    let listed = |name: &str| {
        let raw = listed_as(top.as_handle(), name).unwrap();
        raw.map(|raw| String::from_utf8(raw).unwrap())
    };
    assert_eq!(listed("SOME directory").as_deref(), Some("Some Directory"));
    assert_eq!(listed("Some"), None);
    let short = listed("SOMEDI~1");
    assert!(short.is_none() || short.as_deref() == Some("Some Directory"));
    assert!(listed_as(top.as_handle(), "a\\b").is_err());
}

/// A program that asked to be told before the file at `at` is moved or removed,
/// or who may use it is changed. It needs no more than a look at the file.
struct Holder {
    file: File,
    told: &'static mut OVERLAPPED,
}

// SAFETY: nothing here is bound to the thread that made it: the handle is the
// process's, and only the system uses the request's event, which is none.
unsafe impl Send for Holder {}

impl Holder {
    fn of(at: &Path) -> Self {
        /// `FILE_READ_ATTRIBUTES` and `SYNCHRONIZE`.
        const LOOK: u32 = 0x0010_0080;
        // Version 1, 12 bytes long; to keep what was read, and the names of the
        // file open; a request.
        static ASKED: [u32; 3] = [1 | (12 << 16), 1 | 2, 1];
        let file = OpenOptions::new()
            .access_mode(LOOK)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(at)
            .unwrap();
        // The system writes to both whenever the request ends, so they are never
        // freed.
        let told: &'static mut OVERLAPPED = Box::leak(Box::default());
        let answer: &'static mut [u32; 6] = Box::leak(Box::default());
        // SAFETY: `file` is open, and the buffers live for good.
        let done = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_REQUEST_OPLOCK,
                ASKED.as_ptr().cast(),
                12,
                answer.as_mut_ptr().cast(),
                24,
                ptr::null_mut(),
                &raw mut *told,
            )
        };
        let granted = done_or_error(done).unwrap_err();
        assert_eq!(granted.raw_os_error(), Some(ERROR_IO_PENDING.cast_signed()));
        Self { file, told }
    }

    /// Waits until it is told, and gets out of the way.
    fn answer(self) {
        let mut length = 0;
        // SAFETY: `file` is open, and `told` is of its request.
        let done = unsafe {
            GetOverlappedResult(
                self.file.as_raw_handle(),
                &raw const *self.told,
                &raw mut length,
                1,
            )
        };
        done_or_error(done).unwrap();
    }
}

type Ask = fn(&Path) -> io::Result<()>;

/// What asks a [`Holder`] first, on the file `f` in a directory.
const ASKING: [(&str, Ask); 4] = [
    ("restrict", |dir| {
        let file = open(directory(dir, false).as_handle(), "f", Access::Restrict)?;
        restrict(file.as_handle(), &private(&user()?, false))
    }),
    ("rename", |dir| {
        let dir = directory(dir, false);
        let file = open(dir.as_handle(), "f", Access::Change)?;
        rename(file.as_handle(), dir.as_handle(), "g")
    }),
    ("rename-over", |dir| {
        let dir = directory(dir, false);
        let file = open(dir.as_handle(), "f", Access::Change)?;
        rename_over(file.as_handle(), dir.as_handle(), "g")
    }),
    ("remove", |dir| {
        let file = open(directory(dir, false).as_handle(), "f", Access::Change)?;
        remove(file.as_handle())
    }),
];

/// Any account that may look at a file could otherwise stop the folder's one
/// writer for good.
#[test]
fn a_program_that_never_answers_keeps_no_change_waiting() {
    for (what, ask) in ASKING {
        let s = Scratch::new(&format!("no-answer-{what}"));
        fs::write(s.0.join("f"), b"as it was").unwrap();
        let holder = Holder::of(&s.0.join("f"));
        let (tell, told) = mpsc::channel();
        let dir = s.0.clone();
        std::thread::spawn(move || {
            let _ = tell.send(ask(&dir).map_err(|e| e.raw_os_error()));
        });
        let refused = told.recv_timeout(Duration::from_secs(30));
        let refused = refused.unwrap_or_else(|_| panic!("{what} waits for the holder"));
        let busy = Some(ERROR_SHARING_VIOLATION.cast_signed());
        assert_eq!(refused, Err(busy), "{what}");
        assert_eq!(fs::read(s.0.join("f")).unwrap(), b"as it was", "{what}");
        drop(holder);
        ask(&s.0).unwrap();
        assert_eq!(s.0.join("f").exists(), what == "restrict", "{what}");
    }
}

/// Regression: every move had one second, and one to 2,047 directories down can
/// take longer, so what went there stayed held for good.
#[test]
fn a_change_deep_down_gets_more_time() {
    const LEVELS: u16 = 200;
    let s = Scratch::new("deep");
    let top = patience(&[directory(&s.0, false).as_handle()]);
    assert!(top > PATIENCE, "{top:?}");
    let deep = s.0.join("a\\".repeat(LEVELS.into()));
    fs::create_dir_all(&deep).unwrap();
    let more = PATIENCE_A_LEVEL * u32::from(LEVELS);
    let down = directory(&deep, false);
    assert_eq!(patience(&[down.as_handle()]), top + more);
    let both = patience(&[down.as_handle(), down.as_handle()]);
    assert_eq!(both + PATIENCE, (top + more) * 2);
    // "Within seconds", also at the deepest path of a record (`threat-model.md` 3.7).
    assert!(PATIENCE + PATIENCE_A_LEVEL * 2_047 < Duration::from_secs(6));
    let waits = |what: &str, at: &Path, ask: &dyn Fn() -> io::Result<()>| {
        fs::write(at.join("f"), b"").unwrap();
        let holder = Holder::of(&at.join("f"));
        let began = Instant::now();
        ask().unwrap_err();
        let waited = began.elapsed();
        assert!(waited >= PATIENCE + more, "{what}: {waited:?}");
        assert!(waited < Duration::from_secs(30), "{what}: {waited:?}");
        drop(holder);
    };
    // From `held/` to the archive or back: only one end is deep.
    for (what, from, to) in [("down", &s.0, &deep), ("up", &deep, &s.0)] {
        waits(what, from, &|| {
            let file = open(directory(from, false).as_handle(), "f", Access::Change)?;
            rename(file.as_handle(), directory(to, false).as_handle(), "g")
        });
    }
    for (what, ask) in ASKING {
        waits(what, &deep, &|| ask(&deep));
    }
}

/// One that gets out of the way when it is told stops nothing.
#[test]
fn a_program_that_answers_is_waited_for() {
    let s = Scratch::new("answer");
    fs::write(s.0.join("f"), b"").unwrap();
    let holder = Holder::of(&s.0.join("f"));
    let other = std::thread::spawn(move || holder.answer());
    let top = directory(&s.0, false);
    let file = open(top.as_handle(), "f", Access::Change).unwrap();
    let gone = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    in_time(Duration::from_secs(30), move || {
        set(file.as_handle(), &gone)
    })
    .unwrap();
    other.join().unwrap();
    assert!(!s.0.join("f").exists());
}

/// Or it could keep a new file from its place, and the folder from opening
/// again (`threat-model.md` TM-35).
#[test]
fn a_file_being_written_opens_only_to_who_lets_it_be_removed() {
    let s = Scratch::new("being-written");
    let mine = private(&user().unwrap(), false);
    let new = create_file(directory(&s.0, false).as_handle(), "f", &mine).unwrap();
    let share = |shares| {
        OpenOptions::new()
            .read(true)
            .share_mode(shares)
            .open(s.0.join("f"))
    };
    // To read and to write; and to remove too.
    let refused = share(1 | 2).unwrap_err().raw_os_error();
    assert_eq!(refused, Some(ERROR_SHARING_VIOLATION.cast_signed()));
    share(1 | 2 | 4).unwrap();
    drop(new);
    share(1 | 2).unwrap();
}

/// A name that a directory has counts as taken, so that the next is tried.
#[test]
fn a_file_is_not_made_where_a_directory_is() {
    let s = Scratch::new("made-at-a-directory");
    fs::create_dir(s.0.join("d")).unwrap();
    let mine = private(&user().unwrap(), false);
    let refused = create_file(directory(&s.0, false).as_handle(), "d", &mine).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
}
