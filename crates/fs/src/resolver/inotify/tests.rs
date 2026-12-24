// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The inotify calls on the real kernel, whose events are queued before the
//! call that caused them returns; and what the watcher's tests need of the
//! disk beyond [`Scratch`].

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::Command;

use super::super::scratch::Scratch;
use super::super::tests::{Mount, in_child, in_namespace, no_fork, roots};
use super::*;
use crate::name::{HIDDEN_DIR, IndexPath, NamePolicy};

/// Changes to a tree that a test makes at random: each fails quietly where
/// it does not fit what is there.
impl Scratch {
    pub(crate) fn try_dir(&self, rel: &str) {
        let _ = fs::create_dir(self.at(rel));
    }

    pub(crate) fn try_file(&self, rel: &str, content: &[u8]) {
        let _ = fs::write(self.at(rel), content);
    }

    pub(crate) fn try_rename(&self, from: &str, to: &str) {
        let _ = fs::rename(self.at(from), self.at(to));
    }

    pub(crate) fn try_remove(&self, rel: &str) {
        let _ = fs::remove_file(self.at(rel));
        let _ = fs::remove_dir_all(self.at(rel));
    }

    /// Removes the directory `rel` when called.
    pub(crate) fn remover(&self, rel: &str) -> impl FnOnce() + Send + use<> {
        let at = self.at(rel);
        move || fs::remove_dir_all(at).unwrap()
    }

    /// Opens the file `rel`, and writes one more byte to it at each call.
    pub(crate) fn appender(&self, rel: &str) -> impl FnMut() + use<> {
        let mut options = fs::OpenOptions::new();
        let mut file = options.append(true).open(self.at(rel)).unwrap();
        move || file.write_all(b"x").unwrap()
    }

    /// Moves `rel` out of the folder, to `name`.
    pub(crate) fn move_out(&self, rel: &str, name: &str) {
        let _ = fs::rename(self.at(rel), self.outside().join(name));
    }

    /// Moves `name` back in, to `rel`.
    pub(crate) fn move_in(&self, name: &str, rel: &str) {
        let _ = fs::rename(self.outside().join(name), self.at(rel));
    }

    /// Writes the file `name` outside the folder.
    pub(crate) fn outside_file(&self, name: &str) {
        fs::write(self.outside().join(name), b"x").unwrap();
    }

    /// Renames the root itself.
    pub(crate) fn rename_root(&self) {
        fs::rename(self.root(), self.outside().join("moved")).unwrap();
    }
}

fn ip(s: &str) -> IndexPath {
    NamePolicy::native().index_path(s).unwrap()
}

fn events(kernel: &mut Inotify) -> Vec<(What, bool, String)> {
    let mut out = Vec::new();
    let more = kernel.read(&mut |e| {
        out.push((e.what, e.dir, String::from_utf8(e.name).unwrap()));
    });
    assert!(!more.unwrap());
    out
}

#[test]
fn each_flag_is_read_as_what_happened() {
    for (flags, expect) in [
        (ReadFlags::QUEUE_OVERFLOW, What::Overflow),
        (ReadFlags::UNMOUNT, What::Unmounted),
        (ReadFlags::IGNORED, What::Ended),
        (ReadFlags::DELETE_SELF, What::Ended),
        (ReadFlags::MOVE_SELF, What::Renamed),
        (ReadFlags::DELETE, What::Left),
        (ReadFlags::MOVED_FROM | ReadFlags::ISDIR, What::Left),
        (ReadFlags::MOVED_TO | ReadFlags::ISDIR, What::Changed),
        (ReadFlags::CREATE, What::Changed),
        (ReadFlags::MODIFY, What::Changed),
        (ReadFlags::CLOSE_WRITE, What::Changed),
        (ReadFlags::ATTRIB, What::Changed),
    ] {
        assert_eq!(what(flags), expect, "{flags:?}");
    }
}

#[test]
fn a_local_disk_reports_its_changes() {
    let s = Scratch::new();
    let [root, _] = roots(&s.root());
    assert!(Inotify::default().reports(&root.top().unwrap()));
}

/// None can be mounted without a server, so only their numbers are checked,
/// against rustix's or the letters they spell in `linux/magic.h`.
#[test]
fn network_disks_are_known_by_their_numbers() {
    let nfs: i64 = number(rustix::fs::NFS_SUPER_MAGIC).unwrap();
    assert!(UNREPORTED.contains(&nfs));
    assert!(UNREPORTED.contains(&i64::from(u32::from_be_bytes(*b"esUF"))));
    for first in [0xfe, 0xff] {
        let magic = u32::from_be_bytes([first, b'S', b'M', b'B']);
        assert!(UNREPORTED.contains(&i64::from(magic)));
    }
}

#[test]
fn only_a_limit_reached_is_a_full_pool() {
    assert_eq!(refusal(Errno::MFILE), Refusal::Full);
    assert_eq!(refusal(Errno::NOSPC), Refusal::Full);
    assert_eq!(refusal(Errno::ACCESS), Refusal::Other);
}

/// The watch goes to the directory the resolver opened, not to what its
/// name leads to by then: here a link to a directory outside the root.
#[test]
fn tm_4_a_watch_goes_to_the_directory_held_not_to_a_link_put_in_its_place() {
    let s = Scratch::new();
    s.dir("a");
    for root in roots(&s.root()) {
        let held = root.dir(&ip("a")).unwrap();
        s.rename("a", "b");
        s.link("a", &s.outside());
        let mut kernel = Inotify::default();
        kernel.open().unwrap();
        kernel.add(&held).unwrap();
        s.outside_file("secret");
        assert_eq!(events(&mut kernel), []);
        s.dir("b/new");
        assert_eq!(
            events(&mut kernel),
            [(What::Changed, true, "new".to_owned())]
        );
        s.remove("a");
        s.try_remove("b");
        s.dir("a");
    }
}

#[test]
fn a_directory_has_one_watch_until_it_is_removed_and_reading_reports_nothing() {
    let _no_fork = no_fork();
    let s = Scratch::new();
    s.dir("a");
    s.file("a/f", b"1");
    let [root, _] = roots(&s.root());
    let mut kernel = Inotify::default();
    assert!(!kernel.is_open());
    assert_eq!(kernel.fd().map(|fd| fd.as_raw_fd()), None);
    assert_eq!(events(&mut kernel), []);
    let dir = root.dir(&ip("a")).unwrap();
    assert_eq!(kernel.add(&dir), Err(Refusal::Other));
    kernel.open().unwrap();
    assert!(kernel.is_open());
    assert!(kernel.fd().is_some());
    let wd = kernel.add(&dir).unwrap();
    assert_eq!(kernel.add(&dir), Ok(wd));
    assert_eq!(dir.entries().unwrap().count(), 1);
    fs::read(s.at("a/f")).unwrap();
    assert_eq!(events(&mut kernel), []);
    kernel.remove(wd);
    assert_eq!(events(&mut kernel), [(What::Ended, false, String::new())]);
    s.file("a/f", b"2");
    assert_eq!(events(&mut kernel), []);
    assert_ne!(kernel.add(&dir), Ok(wd));
    kernel.close();
    assert!(!kernel.is_open());
}

/// One read takes no more than it says, and says that more may wait.
#[test]
fn a_read_stops_after_its_share_and_loses_nothing() {
    let s = Scratch::new();
    let [root, _] = roots(&s.root());
    let mut kernel = Inotify::default();
    kernel.open().unwrap();
    kernel.add(&root.top().unwrap()).unwrap();
    // Made and removed: two events each, of two names in turn, so that the
    // kernel joins none. The queue holds 16 384 by default.
    let limit: usize = fs::read_to_string("/proc/sys/fs/inotify/max_queued_events")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let made = (limit / 2).min(MAX_EVENTS);
    for _ in 0..made {
        fs::create_dir(s.at("d")).unwrap();
        fs::remove_dir(s.at("d")).unwrap();
    }
    let mut count = 0;
    let mut reads = 0;
    while kernel.read(&mut |_| count += 1).unwrap() {
        reads += 1;
        assert!(count >= MAX_EVENTS);
        assert!(reads < 100);
    }
    assert!(count >= made * 2, "{count} of {made} twice");
    assert_eq!(reads > 0, made * 2 >= MAX_EVENTS);
}

/// The kernel says so when a watched file system is unmounted. In a
/// namespace (`unshare -Urm`), skipped where none can be made.
#[test]
fn an_unmounted_file_system_is_reported() {
    if !in_child() {
        in_namespace("resolver::inotify::tests::an_unmounted_file_system_is_reported");
        return;
    }
    let s = Scratch::new();
    let args = ["-t", "tmpfs", "tmpfs"].map(OsStr::new);
    let mount = Mount::new(&args, &s.root()).unwrap();
    let mut kernel = Inotify::default();
    kernel.open().unwrap();
    for root in roots(&s.root()) {
        kernel.add(&root.top().unwrap()).unwrap();
    }
    assert_eq!(events(&mut kernel), []);
    drop(mount);
    let got = events(&mut kernel);
    assert_eq!(got[0].0, What::Unmounted, "{got:?}");
    let marker: PathBuf = s.at(HIDDEN_DIR);
    assert!(!marker.exists());
}

/// The root is held open, so the system refuses to unmount a watched
/// folder's disk until the folder is closed; a lazy unmount goes unreported,
/// and what the root holds still reads the same: nothing there is deleted.
#[test]
fn a_watched_disk_is_busy_until_its_root_is_dropped() {
    if !in_child() {
        in_namespace("resolver::inotify::tests::a_watched_disk_is_busy_until_its_root_is_dropped");
        return;
    }
    let s = Scratch::new();
    let args = ["-t", "tmpfs", "tmpfs"].map(OsStr::new);
    let unmount = |lazy: bool| {
        let mut umount = Command::new("umount");
        umount.args(lazy.then_some("-l")).arg(s.root());
        umount.output().unwrap().status.success()
    };
    let _mount = Mount::new(&args, &s.root()).unwrap();
    s.dir("a");
    let mut kernel = Inotify::default();
    kernel.open().unwrap();
    let watched = roots(&s.root());
    kernel.add(&watched[0].top().unwrap()).unwrap();
    assert!(!unmount(false));
    assert!(unmount(true));
    assert!(!s.at("a").exists());
    assert_eq!(events(&mut kernel), []);
    for root in &watched {
        assert!(root.dir(&ip("a")).is_ok());
    }
    drop(watched);
    assert_eq!(events(&mut kernel)[0].0, What::Unmounted);
    let _mount = Mount::new(&args, &s.root()).unwrap();
    drop(roots(&s.root()));
    assert!(unmount(false));
}
