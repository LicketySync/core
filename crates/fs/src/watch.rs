// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Watching a folder's directories: how many this device may watch, which,
//! and what a [`Watcher`](hint::Watcher) tells the engine. Its Linux half is in
//! `watch/linux.rs`, its Windows half, which has no such limits, in
//! `watch/windows.rs`.
//!
//! # The budget
//!
//! Linux limits the inotify watches all of one user's programs hold
//! together (`fs.inotify.max_user_watches`) and the watchers they open
//! (`fs.inotify.max_user_instances`); editors, IDEs and other sync programs
//! draw on the same pool. Before a folder opens, [`usage`] estimates what
//! this user's other processes hold, from the `inotify wd:` lines of their
//! `/proc/<pid>/fdinfo`, and [`budget`] leaves room for them: this device,
//! all its folders together ([`Own`]), takes at most half the watches the
//! others leave free, and leaves at least [`headroom`] free, so that a
//! folder with very many directories, even one a writer filled on purpose,
//! does not starve the person's other programs while the estimate holds.
//! It opens its watcher only while [`WATCHER_HEADROOM`] more stay free
//! beside it.
//!
//! The estimate can miss watches and watchers: a watcher that holds no
//! watch has no such line; a process that may not be dumped (its `/proc`
//! directory is root's) or runs in another PID namespace is not seen; a
//! process or descriptor that cannot be read is counted only in
//! [`Usage::unknown`]. It can also count too many: a watcher whose
//! descriptor is shared (duplicated, or inherited across a fork) is counted
//! once per descriptor. When the estimate was low and the kernel refuses a
//! watch for a full pool (`ENOSPC`) while this device is still inside its
//! budget, the watcher gives back [`give_back`] of its watches, the last
//! placed first, so that the headroom is free again, and those directories
//! are scanned every [`TIMED_SCAN`] instead. The watcher carries what the
//! refusal showed, that the others hold at least the limit less what this
//! device held, into the budgets of the next hour as a floor under
//! [`Usage::watches`]; else the next budget would grant the same watches
//! again.
//!
//! The budget is the device's: the folder that asks first gets its watches
//! first. It is asked only when a watch is wanted: programs that grow after
//! this device's watches were placed find only the headroom, and get none
//! back from it.
//!
//! A directory left without a watch is scanned every [`TIMED_SCAN`]
//! instead, and the person is told by one [`Problem`], with the setting to
//! raise. Nothing here raises a limit or changes a setting.
//!
//! Everything reads the system through [`Sys`]: [`System`] on Linux reads
//! `/proc`, where an unreadable or malformed entry is skipped and counted
//! as unknown, never a panic; elsewhere it knows no limit. Only counts are
//! kept: no process ID, inode or path read there is stored or shown.

use std::fmt;
use std::io::{self, Read};
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "android", windows, test))]
mod areas;
pub mod hint;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod linux;
#[cfg(any(target_os = "linux", target_os = "android", windows, test))]
mod pending;
// On every system in tests: what only Windows does is behind a trait.
#[cfg(any(windows, test))]
pub mod windows;

/// How often a directory with no watch is scanned.
pub const TIMED_SCAN: Duration = Duration::from_secs(10 * 60);

/// The fewest watches left free for the person's other programs, unless
/// that is more than half the limit: then half of it is.
pub const MIN_HEADROOM: u64 = 8192;

/// The fewest watchers (inotify instances) left free for the person's other
/// programs when this device opens its own.
pub const WATCHER_HEADROOM: u64 = 8;

/// One of the two inotify limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Setting {
    /// The watches one user's programs may hold together.
    MaxUserWatches,
    /// The watchers (inotify instances) one user's programs may open.
    MaxUserInstances,
}

impl Setting {
    /// Its name under `/proc/sys/fs/inotify/`.
    #[must_use]
    pub const fn file(self) -> &'static str {
        match self {
            Self::MaxUserWatches => "max_user_watches",
            Self::MaxUserInstances => "max_user_instances",
        }
    }

    /// Its name for `sysctl`, the setting a notice tells the person to
    /// raise.
    #[must_use]
    pub const fn sysctl(self) -> &'static str {
        match self {
            Self::MaxUserWatches => "fs.inotify.max_user_watches",
            Self::MaxUserInstances => "fs.inotify.max_user_instances",
        }
    }
}

/// The system, as the budget reads it.
pub trait Sys {
    /// The start of the text of `setting`'s file, or `None` when it cannot
    /// be read (or there is no such limit).
    fn limit(&self, setting: Setting) -> Option<Vec<u8>>;

    /// This user's processes, but this one.
    ///
    /// # Errors
    ///
    /// When they cannot be listed.
    fn processes(&self) -> io::Result<Vec<u32>>;

    /// Calls `each` with a reader of each open descriptor's `fdinfo` of
    /// `pid`, or the error opening it met (`NotFound`: closed meanwhile).
    ///
    /// # Errors
    ///
    /// When `pid`'s descriptors cannot be listed (`NotFound`: it exited).
    fn fdinfo(&self, pid: u32, each: &mut dyn FnMut(io::Result<&mut dyn Read>)) -> io::Result<()>;
}

/// The running system: `/proc` on Linux; elsewhere no limit is known.
#[derive(Clone, Copy, Debug, Default)]
pub struct System;

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Sys for System {
    fn limit(&self, setting: Setting) -> Option<Vec<u8>> {
        crate::procfs::Proc::system().limit(setting.file())
    }

    fn processes(&self) -> io::Result<Vec<u32>> {
        crate::procfs::Proc::system().processes()
    }

    fn fdinfo(&self, pid: u32, each: &mut dyn FnMut(io::Result<&mut dyn Read>)) -> io::Result<()> {
        crate::procfs::Proc::system().fdinfo(pid, each)
    }
}

// Elsewhere no limit is known.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod other;

/// The two limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// `max_user_watches`.
    pub watches: u64,
    /// `max_user_instances`.
    pub instances: u64,
}

/// Both limits, or `None` when either cannot be read or is not a decimal
/// number: then no limit is known.
#[must_use]
pub fn limits(sys: &dyn Sys) -> Option<Limits> {
    Some(Limits {
        watches: parse_limit(&sys.limit(Setting::MaxUserWatches)?)?,
        instances: parse_limit(&sys.limit(Setting::MaxUserInstances)?)?,
    })
}

/// A limit's text: ASCII digits, with white space around them.
fn parse_limit(text: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(text).ok()?.trim_ascii();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// What this user's other processes hold, as far as `/proc` tells.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Their watches.
    pub watches: u64,
    /// Their watchers that hold a watch.
    pub instances: u64,
    /// What could not be read: each process whose descriptors could not be
    /// listed and each descriptor that could not be read, or one when the
    /// processes could not be listed at all. A process or descriptor gone
    /// meanwhile is not counted. Not zero: the estimate is incomplete,
    /// which the [`Budget`] carries for the person to be told.
    pub unknown: u64,
}

/// What this process already holds, for all its folders: the budget is the
/// device's, not one folder's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Own {
    /// The watches it holds.
    pub watches: u64,
    /// Whether it holds its watcher (one for all its folders).
    pub watcher: bool,
}

/// Whether `e` says that what was being read is gone: a descriptor closed
/// (`ENOENT`), or its process exited while its `fdinfo` was read (`ESRCH`,
/// 3 on Linux).
fn gone(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(3)
}

/// What this user's other processes hold.
#[must_use]
pub fn usage(sys: &dyn Sys) -> Usage {
    let mut usage = Usage::default();
    let Ok(pids) = sys.processes() else {
        usage.unknown = 1;
        return usage;
    };
    for pid in pids {
        let listed = sys.fdinfo(pid, &mut |info| match info.and_then(count_watches) {
            Ok(0) => {}
            Ok(n) => {
                usage.watches = usage.watches.saturating_add(n);
                usage.instances = usage.instances.saturating_add(1);
            }
            Err(e) if gone(&e) => {}
            Err(_) => usage.unknown = usage.unknown.saturating_add(1),
        });
        if listed.is_err_and(|e| !gone(&e)) {
            usage.unknown = usage.unknown.saturating_add(1);
        }
    }
    usage
}

/// The lines of an `fdinfo` that start with `inotify wd:`, one per watch,
/// counted as the bytes pass: nothing is held, however long the text.
pub(crate) fn count_watches(info: &mut dyn Read) -> io::Result<u64> {
    const TAG: &[u8] = b"inotify wd:";
    let mut buf = [0_u8; 4096];
    let mut count = 0_u64;
    // How much of TAG the current line matched so far; None: it cannot.
    let mut matched = Some(0_usize);
    loop {
        let n = match info.read(&mut buf) {
            Ok(0) => return Ok(count),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        for &b in buf.get(..n).unwrap_or_default() {
            if b == b'\n' {
                matched = Some(0);
            } else if let Some(at) = matched {
                matched = if TAG.get(at) == Some(&b) {
                    if at + 1 == TAG.len() {
                        count = count.saturating_add(1);
                        None
                    } else {
                        Some(at + 1)
                    }
                } else {
                    None
                };
            }
        }
    }
}

/// The watches left free for the person's other programs under a limit of
/// `limit`: a tenth of it, and at least [`MIN_HEADROOM`] or, under a
/// smaller limit than twice that, half of it, so that a limit of 8 192 (the
/// default before Linux 5.11) still leaves this device some watches.
#[must_use]
pub fn headroom(limit: u64) -> u64 {
    (limit / 10).max(MIN_HEADROOM.min(limit / 2))
}

/// How many more watches this device may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Budget {
    /// No limit is known (not Linux, or `/proc/sys` could not be read):
    /// every directory is watched, and the watcher is opened whatever
    /// watchers are left. On Linux that leaves no headroom of watches until
    /// the watcher falls back to timed scans on a watch the system refuses,
    /// and none of watchers.
    Unlimited,
    /// This process holds no watcher, and opening one would leave fewer
    /// than [`WATCHER_HEADROOM`] free beside what the other processes
    /// hold: it opens none, and the whole folder is scanned on a timer.
    NoWatcher {
        /// `max_user_instances`.
        limit: u64,
        /// The watchers the other processes hold.
        in_use: u64,
        /// [`Usage::unknown`].
        unknown: u64,
    },
    /// At most `watches` more.
    Watches {
        /// How many more this device may hold.
        watches: u64,
        /// `max_user_watches`.
        limit: u64,
        /// The watches the other processes hold.
        in_use: u64,
        /// The watches this process holds already.
        held: u64,
        /// The watches left free beside all of them, [`headroom`] of the
        /// limit.
        headroom: u64,
        /// [`Usage::unknown`].
        unknown: u64,
    },
}

/// The watches this device may hold beyond what it holds already, given
/// the `limits` (`None`: none known), what the other processes hold and
/// what it holds itself (`own`): all of them together at most half of what
/// the others leave free, and never so many that fewer than [`headroom`]
/// stay free. So a second folder gets only what the first left of that
/// share. Without a watcher yet, it gets none unless opening one leaves
/// [`WATCHER_HEADROOM`] free.
#[must_use]
pub fn budget(limits: Option<Limits>, others: Usage, own: Own) -> Budget {
    let Some(limits) = limits else {
        return Budget::Unlimited;
    };
    // Opening one takes one of those left free: WATCHER_HEADROOM must stay.
    let left = limits.instances.saturating_sub(others.instances);
    if !own.watcher && left <= WATCHER_HEADROOM {
        return Budget::NoWatcher {
            limit: limits.instances,
            in_use: others.instances,
            unknown: others.unknown,
        };
    }
    let free = limits.watches.saturating_sub(others.watches);
    let headroom = headroom(limits.watches);
    let share = free.saturating_sub(headroom).min(free / 2);
    Budget::Watches {
        watches: share.saturating_sub(own.watches),
        limit: limits.watches,
        in_use: others.watches,
        held: own.watches,
        headroom,
        unknown: others.unknown,
    }
}

/// How many of the watches this process holds (`own`) to give back when the
/// kernel refused one for a full pool (`ENOSPC`): enough that [`headroom`]
/// of the limit is free again, or all of them. The pool being full, the
/// other processes hold at least what this one does not, whatever their
/// `usage` (`others`, read again) says; when that says more, that too is
/// given back. The watcher moves the directories whose watches it gives back
/// to timed scans, and keeps the others' floor for a while.
#[must_use]
pub fn give_back(limits: Limits, others: Usage, own: Own) -> u64 {
    let theirs = others
        .watches
        .max(limits.watches.saturating_sub(own.watches));
    let keep = limits
        .watches
        .saturating_sub(headroom(limits.watches))
        .saturating_sub(theirs);
    own.watches.saturating_sub(keep)
}

/// A problem with the device that the person is told about once, with the
/// setting that fixes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Problem {
    /// Not every directory of the folder can be watched: the ones left are
    /// scanned every [`TIMED_SCAN`], so their changes sync more slowly.
    WatchLimit {
        /// The limit that is too low.
        setting: Setting,
        /// The directories, the root among them, that have no watch.
        unwatched: u64,
    },
    /// The system refused to watch directories of the folder for a reason
    /// other than its limits: they are scanned every [`TIMED_SCAN`].
    WatchRefused {
        /// The directories, the root among them, that have no watch.
        unwatched: u64,
    },
    /// Directories could not be read, by a scan that failed or was refused
    /// there: they are scanned again every [`TIMED_SCAN`].
    Unreadable {
        /// The directories, the root among them.
        unwatched: u64,
    },
    /// The folder is on a network disk or one that a program provides (FUSE;
    /// on Windows anything but NTFS and `ReFS`), where not every change is
    /// reported: its directories are scanned every [`TIMED_SCAN`].
    NetworkDisk {
        /// The directories, the root among them.
        unwatched: u64,
    },
}

impl Problem {
    /// Its stable short code, which names its Troubleshooting page
    /// (`licketysync.com/troubleshooting/<code>`).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::WatchLimit { .. } => "watch-limit",
            Self::WatchRefused { .. } => "watch-refused",
            Self::Unreadable { .. } => "unreadable",
            Self::NetworkDisk { .. } => "network-disk",
        }
    }

    /// The directories, the root among them, that are scanned on the timer
    /// for it.
    #[must_use]
    pub const fn unwatched(&self) -> u64 {
        match self {
            Self::WatchLimit { unwatched, .. }
            | Self::WatchRefused { unwatched }
            | Self::Unreadable { unwatched }
            | Self::NetworkDisk { unwatched } => *unwatched,
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WatchLimit { setting, .. } => {
                let what = match setting {
                    Setting::MaxUserWatches => "inotify watches",
                    Setting::MaxUserInstances => "inotify watchers",
                };
                write!(
                    f,
                    "Linux's limit {} leaves too few {what}",
                    setting.sysctl()
                )?;
            }
            Self::WatchRefused { .. } => f.write_str("The system refuses to watch directories")?,
            Self::Unreadable { .. } => f.write_str("The system refuses to read directories")?,
            Self::NetworkDisk { .. } => {
                f.write_str("This folder's disk does not report every change")?;
            }
        }
        let unwatched = self.unwatched();
        let (dirs, are) = if unwatched == 1 {
            ("directory", "is")
        } else {
            ("directories", "are")
        };
        write!(
            f,
            ": {unwatched} {dirs} of this folder {are} checked every {} minutes instead of at \
             once",
            TIMED_SCAN.as_secs() / 60,
        )
    }
}

// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
mod rig;
#[cfg(test)]
mod tests;
