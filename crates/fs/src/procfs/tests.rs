// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `/proc` reader on made-up trees, and on the real one: the limits,
//! this user's processes, and a real watcher's watches in its `fdinfo`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::fs;
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use super::*;
use crate::resolver::scratch::Scratch;
use crate::watch::count_watches;

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// This process's ID.
pub(crate) fn this_process() -> u32 {
    std::process::id()
}

/// This process's parent, when this user owns its `/proc` directory.
pub(crate) fn parent_if_ours() -> Option<u32> {
    let parent = rustix::process::getppid()?.as_raw_pid().cast_unsigned();
    let meta = fs::symlink_metadata(format!("/proc/{parent}")).ok()?;
    (meta.uid() == me()).then_some(parent)
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// The texts `fdinfo` hands over, sorted.
fn texts(proc: &Proc, pid: u32) -> io::Result<Vec<String>> {
    let mut texts = Vec::new();
    proc.fdinfo(pid, &mut |info| {
        let mut text = String::new();
        info.unwrap().read_to_string(&mut text).unwrap();
        texts.push(text);
    })?;
    texts.sort();
    Ok(texts)
}

#[test]
fn limits_are_read_whole_up_to_32_bytes() {
    let s = Scratch::new();
    let inotify = s.root().join("sys/fs/inotify");
    write(&inotify.join("max_user_watches"), "524288\n");
    write(&inotify.join("exact"), &"1".repeat(32));
    write(&inotify.join("long"), &"1".repeat(33));
    let proc = Proc::at(s.root(), me(), 0);
    assert_eq!(proc.limit("max_user_watches").unwrap(), b"524288\n");
    assert_eq!(proc.limit("exact").unwrap().len(), 32);
    assert_eq!(proc.limit("long"), None);
    assert_eq!(proc.limit("missing"), None);
}

#[test]
fn only_this_users_other_processes_are_listed() {
    let s = Scratch::new();
    let root = s.root();
    for dir in ["10", "11", "12", "x13", "+14", "99999999999", "015"] {
        fs::create_dir(root.join(dir)).unwrap();
    }
    write(&root.join("16"), "a file");
    symlink("10", root.join("17")).unwrap();
    let mut listed = Proc::at(root.clone(), me(), 11).processes().unwrap();
    listed.sort_unstable();
    // 015 is a number; 11 is this process; the rest are not directories
    // named by a number.
    assert_eq!(listed, [10, 12, 15]);
    assert_eq!(
        Proc::at(root.clone(), me().wrapping_add(1), 0)
            .processes()
            .unwrap(),
        [0_u32; 0]
    );
    let gone = Proc::at(root.join("none"), me(), 0).processes();
    assert_eq!(gone.unwrap_err().kind(), ErrorKind::NotFound);
}

#[test]
fn each_numbered_descriptor_is_read() {
    let s = Scratch::new();
    let fdinfo = s.root().join("10/fdinfo");
    write(&fdinfo.join("0"), "pos:\t0\n");
    write(&fdinfo.join("7"), "pos:\t7\n");
    write(&fdinfo.join("x"), "not a descriptor\n");
    write(&fdinfo.join("+8"), "not a descriptor\n");
    fs::create_dir(s.root().join("11")).unwrap();
    let proc = Proc::at(s.root(), me(), 0);
    assert_eq!(texts(&proc, 10).unwrap(), ["pos:\t0\n", "pos:\t7\n"]);
    assert_eq!(texts(&proc, 11).unwrap_err().kind(), ErrorKind::NotFound);
    assert_eq!(texts(&proc, 12).unwrap_err().kind(), ErrorKind::NotFound);
}

#[test]
fn a_descriptor_that_cannot_be_opened_is_handed_over_as_its_error() {
    if me() == 0 {
        // Root opens what its mode forbids.
        return;
    }
    let s = Scratch::new();
    let shut = s.root().join("10/fdinfo/3");
    write(&shut, "pos:\t0\n");
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o000)).unwrap();
    let mut errors = Vec::new();
    Proc::at(s.root(), me(), 0)
        .fdinfo(10, &mut |info| errors.push(info.err().map(|e| e.kind())))
        .unwrap();
    assert_eq!(errors, [Some(ErrorKind::PermissionDenied)]);
}

#[test]
fn the_real_proc_holds_the_limits_and_this_users_processes() {
    let proc = Proc::system();
    for name in ["max_user_watches", "max_user_instances"] {
        let text = proc.limit(name).unwrap();
        assert!(text.iter().any(u8::is_ascii_digit), "{name}: {text:?}");
    }
    let listed = proc.processes().unwrap();
    assert!(!listed.contains(&std::process::id()));
    if let Some(parent) = parent_if_ours() {
        assert!(listed.contains(&parent), "{parent} in {listed:?}");
    }
    if me() != 0 && fs::symlink_metadata("/proc/1").unwrap().uid() != me() {
        assert!(!listed.contains(&1));
    }
}

#[test]
fn a_real_watcher_s_watches_are_counted_in_its_fdinfo() {
    use rustix::fs::inotify;
    let s = Scratch::new();
    let watcher = inotify::init(inotify::CreateFlags::CLOEXEC).unwrap();
    for dir in [s.root(), s.outside()] {
        inotify::add_watch(&watcher, &dir, inotify::WatchFlags::MODIFY).unwrap();
    }
    let me = std::process::id();
    let mut info = fs::File::open(format!("/proc/{me}/fdinfo/{}", watcher.as_raw_fd())).unwrap();
    assert_eq!(count_watches(&mut info).unwrap(), 2);
    // The same through the reader, among this process's other descriptors.
    let mut most = 0;
    Proc::system()
        .fdinfo(me, &mut |info| {
            // Another test's descriptor may close meanwhile.
            if let Ok(n) = info.and_then(count_watches) {
                most = most.max(n);
            }
        })
        .unwrap();
    assert!(most >= 2);
}
