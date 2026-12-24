// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The resolver's inotify calls: a watch is placed on a [`Dir`] the
//! resolver opened, never on a path (TM-4).
//!
//! `inotify_add_watch` takes only a path, so [`Inotify::add`] gives it
//! `/proc/self/fd/<n>`, the held directory's own descriptor: fixed text and a
//! decimal number, which the kernel leads straight to the directory held,
//! whatever its name leads to since. No name a peer or the disk supplies is
//! part of it. Without `/proc` no watch can be placed, and the caller scans
//! on a timer instead.

use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::fs::inotify::{self, CreateFlags, ReadFlags, Reader, WatchFlags};
use rustix::io::Errno;

use super::Dir;
use super::unix::number;

/// What the kernel reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Event {
    /// The watch.
    pub(crate) wd: i32,
    pub(crate) what: What,
    /// Whether it is about a directory.
    pub(crate) dir: bool,
    /// The name in the watched directory, raw; empty for the directory
    /// itself.
    pub(crate) name: Vec<u8>,
}

/// What an event says happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum What {
    /// Events were dropped.
    Overflow,
    /// The watched directory's file system was unmounted.
    Unmounted,
    /// The watched directory was removed, or its watch ended.
    Ended,
    /// The watched directory was renamed.
    Renamed,
    /// The name was removed or renamed away.
    Left,
    /// Anything else at the name, or of the directory itself.
    Changed,
}

/// Why the kernel refused a watch or an instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The limit is reached.
    Full,
    /// Anything else.
    Other,
}

/// The kernel's side of the watcher: [`Inotify`], which the watcher's tests
/// wrap to make it fail.
pub(crate) trait Kernel {
    fn is_open(&self) -> bool;
    fn open(&mut self) -> Result<(), Refusal>;
    fn close(&mut self);
    /// Whether changes on `dir`'s file system are all reported.
    fn reports(&self, dir: &Dir) -> bool;
    /// Places a watch on `dir`; a directory that has one keeps it, and its
    /// number is returned.
    fn add(&mut self, dir: &Dir) -> Result<i32, Refusal>;
    fn remove(&mut self, wd: i32);
    /// Calls `each` with what was reported; whether more may be waiting.
    fn read(&mut self, each: &mut dyn FnMut(Event)) -> io::Result<bool>;
    fn fd(&self) -> Option<BorrowedFd<'_>>;
}

/// What a watch reports: a name made, removed or renamed in the directory, a
/// file in it written or its stat changed, and the directory itself removed
/// or renamed. Reading reports nothing, so a scan wakes no watch, nor does a
/// file already removed (`EXCL_UNLINK`).
const WATCHED: WatchFlags = WatchFlags::CREATE
    .union(WatchFlags::DELETE)
    .union(WatchFlags::MOVED_FROM)
    .union(WatchFlags::MOVED_TO)
    .union(WatchFlags::MODIFY)
    .union(WatchFlags::CLOSE_WRITE)
    .union(WatchFlags::ATTRIB)
    .union(WatchFlags::DELETE_SELF)
    .union(WatchFlags::MOVE_SELF)
    .union(WatchFlags::ONLYDIR)
    .union(WatchFlags::EXCL_UNLINK);

/// The bytes read from the kernel at once: some thousand events, and always
/// more than the longest one.
const READ_BYTES: usize = 64 * 1024;

/// The file systems (`statfs`'s `f_type`) where another machine or program
/// makes changes the kernel does not see: NFS, SMB, SMB 2, CIFS, FUSE and
/// 9P.
const UNREPORTED: [i64; 6] = [
    0x6969,
    0x517b,
    0xfe53_4d42,
    0xff53_4d42,
    0x6573_5546,
    0x0102_1997,
];

/// How many events one [`Kernel::read`] takes before it stops at the end of
/// what it read, so that a program that never stops writing cannot hold it.
const MAX_EVENTS: usize = 16 * 1024;

/// The device's one inotify instance, once open.
#[derive(Debug, Default)]
pub(crate) struct Inotify {
    fd: Option<OwnedFd>,
}

impl Kernel for Inotify {
    fn is_open(&self) -> bool {
        self.fd.is_some()
    }

    fn open(&mut self) -> Result<(), Refusal> {
        let fd =
            inotify::init(CreateFlags::CLOEXEC.union(CreateFlags::NONBLOCK)).map_err(refusal)?;
        self.fd = Some(fd);
        Ok(())
    }

    fn close(&mut self) {
        self.fd = None;
    }

    fn reports(&self, dir: &Dir) -> bool {
        rustix::fs::fstatfs(dir.held()).is_ok_and(|fs| {
            // A 32-bit system's word is signed: the magic is its low half.
            let word: Result<i64, Errno> = number(fs.f_type);
            word.is_ok_and(|w| !UNREPORTED.contains(&(w & 0xffff_ffff)))
        })
    }

    fn add(&mut self, dir: &Dir) -> Result<i32, Refusal> {
        let fd = self.fd.as_ref().ok_or(Refusal::Other)?;
        let held = format!("/proc/self/fd/{}", dir.held().as_raw_fd());
        inotify::add_watch(fd, held, WATCHED).map_err(refusal)
    }

    fn remove(&mut self, wd: i32) {
        if let Some(fd) = &self.fd {
            // It fails only for a watch the kernel ended itself.
            let _ = inotify::remove_watch(fd, wd);
        }
    }

    fn read(&mut self, each: &mut dyn FnMut(Event)) -> io::Result<bool> {
        let Some(fd) = &self.fd else {
            return Ok(false);
        };
        let mut buf = vec![MaybeUninit::<u8>::uninit(); READ_BYTES];
        let mut reader = Reader::new(fd, &mut buf);
        let mut count = 0_usize;
        while count < MAX_EVENTS || !reader.is_buffer_empty() {
            match reader.next() {
                Ok(event) => {
                    count += 1;
                    let flags = event.events();
                    each(Event {
                        wd: event.wd(),
                        what: what(flags),
                        dir: flags.contains(ReadFlags::ISDIR),
                        name: event
                            .file_name()
                            .map(|n| n.to_bytes().to_vec())
                            .unwrap_or_default(),
                    });
                }
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return Ok(false),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(true)
    }

    fn fd(&self) -> Option<BorrowedFd<'_>> {
        self.fd.as_ref().map(AsFd::as_fd)
    }
}

/// Whether a limit was the reason: of instances or descriptors (`EMFILE`),
/// or of watches (`ENOSPC`).
fn refusal(e: Errno) -> Refusal {
    match e {
        Errno::MFILE | Errno::NOSPC => Refusal::Full,
        _ => Refusal::Other,
    }
}

/// What an event's flags say.
fn what(flags: ReadFlags) -> What {
    if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
        What::Overflow
    } else if flags.contains(ReadFlags::UNMOUNT) {
        What::Unmounted
    } else if flags.intersects(ReadFlags::IGNORED | ReadFlags::DELETE_SELF) {
        What::Ended
    } else if flags.contains(ReadFlags::MOVE_SELF) {
        What::Renamed
    } else if flags.intersects(ReadFlags::DELETE | ReadFlags::MOVED_FROM) {
        What::Left
    } else {
        What::Changed
    }
}

// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
pub(crate) mod tests;
