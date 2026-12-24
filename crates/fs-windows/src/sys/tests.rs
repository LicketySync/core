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
use std::time::Duration;

use windows_sys::Win32::Foundation::ERROR_IO_PENDING;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, OVERLAPPED};

use super::*;

const FSCTL_REQUEST_BATCH_OPLOCK: u32 = 0x0009_0008;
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
