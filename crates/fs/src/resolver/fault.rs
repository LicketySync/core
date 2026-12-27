// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Faults for the writer's tests: a hook that runs before every call that
//! changes the disk, on the thread that set it. It can change the disk
//! itself (a race), refuse the call (an error) or unwind (a crash: nothing
//! after it runs, and nothing is cleaned up). Compiled only in this crate's
//! own test build.

use std::cell::{Cell, RefCell};

#[cfg(unix)]
use rustix::io::Errno;

/// Windows' codes for what the tests of every system answer with, by the names
/// they have on Unix.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Errno(i32);

#[cfg(windows)]
impl Errno {
    /// `ERROR_ACCESS_DENIED`.
    pub(crate) const ACCESS: Self = Self(5);
    /// The same: Windows does not tell them apart.
    pub(crate) const PERM: Self = Self(5);
    /// `ERROR_IO_DEVICE`.
    pub(crate) const IO: Self = Self(1117);
    /// `ERROR_ALREADY_EXISTS`.
    pub(crate) const EXIST: Self = Self(183);
    /// `ERROR_DIR_NOT_EMPTY`.
    pub(crate) const NOTEMPTY: Self = Self(145);
    /// `ERROR_FILE_NOT_FOUND`.
    pub(crate) const NOENT: Self = Self(2);
    /// Windows' code 206: a name or a path that is too long.
    pub(crate) const NAMETOOLONG: Self = Self(206);
    /// `ERROR_FILE_TOO_LARGE`.
    pub(crate) const FBIG: Self = Self(223);
    /// `ERROR_DISK_QUOTA_EXCEEDED`.
    pub(crate) const DQUOT: Self = Self(1295);
    /// `ERROR_WRITE_PROTECT`.
    pub(crate) const ROFS: Self = Self(19);
    /// `ERROR_NOT_SAME_DEVICE`.
    pub(crate) const XDEV: Self = Self(17);
    /// `ERROR_DISK_FULL`.
    pub(crate) const NOSPC: Self = Self(112);
}

#[cfg(windows)]
impl From<Errno> for std::io::Error {
    fn from(e: Errno) -> Self {
        Self::from_raw_os_error(e.0)
    }
}

/// A call that changes the disk, or waits for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Create,
    Write,
    Describe,
    SyncFile,
    SyncDir,
    MakeDir,
    Rename,
    /// The hard link where a no-replace rename is refused: never on Windows.
    Link,
    /// A change of group, asked for only when the file has another.
    #[cfg(unix)]
    Group,
    /// An access control list given or taken off.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    List,
    Remove,
    /// The hidden directory is about to be made this user's alone.
    Narrow,
}

/// A change made to the disk, or a wait for changes to be on it, by inode
/// numbers: what a power cut can undo, and what it cannot.
#[derive(Clone, Debug)]
pub(crate) enum Change {
    Make {
        dir: u64,
        name: String,
        node: u64,
        directory: bool,
    },
    Write {
        node: u64,
        offset: u64,
        bytes: Vec<u8>,
    },
    Mode {
        node: u64,
        mode: u32,
    },
    Move {
        node: u64,
        from: u64,
        name: String,
        to: u64,
        to_name: String,
    },
    /// As [`Op::Link`].
    #[cfg_attr(windows, expect(dead_code, reason = "Unix's alone"))]
    Link {
        node: u64,
        to: u64,
        to_name: String,
    },
    Remove {
        dir: u64,
        name: String,
        node: u64,
    },
    SyncFile {
        node: u64,
    },
    /// A flush that failed: what was written before may be lost for good,
    /// though a second flush succeeds, as on Linux.
    SyncFailed {
        node: u64,
    },
    SyncDir {
        dir: u64,
    },
}

/// A change of a name that is made, and answered with an error.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Late {
    /// Which one, from 0.
    pub(crate) nth: usize,
    pub(crate) errno: Errno,
    /// Whether the look that follows says nothing either.
    pub(crate) blind: bool,
}

type Hook = Box<dyn FnMut(Op) -> Result<(), Errno>>;

thread_local! {
    static RECORD: RefCell<Option<Vec<Change>>> = const { RefCell::new(None) };
    static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    #[cfg(unix)]
    static REFUSE_FLAGS: Cell<bool> = const { Cell::new(false) };
    #[cfg(unix)]
    static RUN_OUT: Cell<usize> = const { Cell::new(0) };
    #[cfg(unix)]
    static RUN_OUT_AFTER: Cell<usize> = const { Cell::new(0) };
    static LOOKED: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
    #[cfg(unix)]
    static RULES: RefCell<Option<Box<dyn FnMut() -> bool>>> = const { RefCell::new(None) };
    static LATE: Cell<Option<Late>> = const { Cell::new(None) };
    static BLIND: Cell<bool> = const { Cell::new(false) };
    #[cfg(unix)]
    static ALIAS: Cell<Option<&'static str>> = const { Cell::new(None) };
    static FOREIGN: Cell<Option<u64>> = const { Cell::new(None) };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    static LIST: Cell<Option<Errno>> = const { Cell::new(None) };
    static UNBORN: Cell<bool> = const { Cell::new(false) };
    static STEPS: Cell<usize> = const { Cell::new(0) };
    static FLUSHES: Cell<u32> = const { Cell::new(0) };
}

/// Whether this flush waits for the disk: the first few of a test do. A test
/// that tries every step flushes thousands of times, which takes a slow disk
/// minutes; what it proves is by the record, not by the disk.
pub(crate) fn waits() -> bool {
    let flushes = FLUSHES.get();
    FLUSHES.set(flushes.saturating_add(1));
    flushes < 4
}

/// Runs the hook, if one is set. It is out of its place while it runs, so
/// one that unwinds is gone.
pub(crate) fn before(op: Op) -> Result<(), Errno> {
    let Some(mut hook) = HOOK.take() else {
        return Ok(());
    };
    let answer = hook(op);
    HOOK.set(Some(hook));
    answer
}

/// Runs `body` with `hook` set.
pub(crate) fn with<T>(
    hook: impl FnMut(Op) -> Result<(), Errno> + 'static,
    body: impl FnOnce() -> T,
) -> T {
    HOOK.set(Some(Box::new(hook)));
    let done = body();
    HOOK.set(None);
    done
}

/// Runs `body` with `hook` called each time after a file that may be a marker is
/// looked at, and before it is opened.
pub(crate) fn while_read<T>(hook: impl FnMut() + 'static, body: impl FnOnce() -> T) -> T {
    LOOKED.set(Some(Box::new(hook)));
    let done = body();
    LOOKED.set(None);
    done
}

/// Runs `body` with `hook` called before each look for an ignore file, which
/// fails if the hook says so.
#[cfg(unix)]
pub(crate) fn at_rules<T>(hook: impl FnMut() -> bool + 'static, body: impl FnOnce() -> T) -> T {
    RULES.set(Some(Box::new(hook)));
    let done = body();
    RULES.set(None);
    done
}

/// An ignore file is looked for; whether that fails.
#[cfg(unix)]
pub(crate) fn hides_rules() -> bool {
    RULES.with_borrow_mut(|hook| hook.as_mut().is_some_and(|hook| hook()))
}

/// Such a file was looked at.
pub(crate) fn looked() {
    LOOKED.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook();
        }
    });
}

/// Runs `body` with one change of a name made but answered with an error, as a
/// network or failing disk can; and whether there was that one.
pub(crate) fn answered_late<T>(late: Late, body: impl FnOnce() -> T) -> (T, bool) {
    LATE.set(Some(late));
    let done = body();
    BLIND.set(false);
    (done, LATE.take().is_none())
}

/// The answer to a change of a name that was made.
pub(crate) fn after() -> Result<(), Errno> {
    match LATE.get() {
        Some(late) if late.nth == 0 => {
            LATE.set(None);
            BLIND.set(late.blind);
            Err(late.errno)
        }
        Some(late) => {
            let nth = late.nth - 1;
            LATE.set(Some(Late { nth, ..late }));
            Ok(())
        }
        None => Ok(()),
    }
}

/// Whether the look after an error says nothing; once.
pub(crate) fn blind() -> bool {
    BLIND.take()
}

/// Whether every no-replace rename is refused, as ZFS before 2.2 does.
#[cfg(unix)]
pub(crate) fn refuses_flags() -> bool {
    REFUSE_FLAGS.get()
}

/// Refuses every no-replace rename on this thread, or no longer.
#[cfg(unix)]
pub(crate) fn refuse_flags(refuse: bool) {
    REFUSE_FLAGS.set(refuse);
}

/// Whether no descriptor is left to look at a root's path with.
#[cfg(unix)]
pub(crate) fn has_run_out() -> bool {
    if let Some(more) = RUN_OUT_AFTER.get().checked_sub(1) {
        RUN_OUT_AFTER.set(more);
        return false;
    }
    let left = RUN_OUT.get();
    if left != usize::MAX {
        RUN_OUT.set(left.saturating_sub(1));
    }
    left > 0
}

/// Leaves none for one look, after as many that find some.
#[cfg(unix)]
pub(crate) fn run_out_once_after(looks: usize) {
    RUN_OUT_AFTER.set(looks);
    run_out_for(1);
}

/// Leaves none on this thread, or some again.
#[cfg(unix)]
pub(crate) fn run_out(none_left: bool) {
    run_out_for(if none_left { usize::MAX } else { 0 });
}

/// Leaves none for the next `times`.
#[cfg(unix)]
pub(crate) fn run_out_for(times: usize) {
    RUN_OUT.set(times);
}

/// Whether what has this inode number counts as another user's.
pub(crate) fn is_foreign(inode: u128) -> bool {
    FOREIGN.get().map(u128::from) == Some(inode)
}

/// Makes what has this inode number count as another user's on this thread, or
/// nothing.
pub(crate) fn make_foreign(inode: Option<u64>) {
    FOREIGN.set(inode);
}

/// Makes `name` read on this thread as another name of what it leads to, as
/// where case is ignored, or no name.
#[cfg(unix)]
pub(crate) fn make_alias(name: Option<&'static str>) {
    ALIAS.set(name);
}

#[cfg(unix)]
pub(crate) fn is_alias(name: &str) -> bool {
    ALIAS.get() == Some(name)
}

/// The answer to every question for an access control list, if one is set.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn list() -> Option<Errno> {
    LIST.get()
}

/// Sets that answer on this thread, or none.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn answer_list(answer: Option<Errno>) {
    LIST.set(answer);
}

/// Whether the system does not say when a directory was made.
pub(crate) fn is_unborn() -> bool {
    UNBORN.get()
}

/// Makes the system not say so on this thread, or say it again.
pub(crate) fn hide_births(hide: bool) {
    UNBORN.set(hide);
}

/// Counts a directory on the way opened, or looked for.
pub(crate) fn count_step() {
    STEPS.set(STEPS.get() + 1);
}

/// How many were, on this thread.
pub(crate) fn steps() -> usize {
    STEPS.get()
}

/// Records a change that was made, if a record is kept.
pub(crate) fn record(change: impl FnOnce() -> Change) {
    if RECORD.with_borrow(Option::is_some) {
        let change = change();
        RECORD.with_borrow_mut(|record| record.as_mut().map(|record| record.push(change)));
    }
}

/// Keeps a record of every change on this thread while `body` runs, a crash
/// in it included if `body` catches that.
pub(crate) fn recorded(body: impl FnOnce()) -> Vec<Change> {
    RECORD.set(Some(Vec::new()));
    body();
    RECORD.take().unwrap_or_default()
}

/// How many changes were recorded so far.
pub(crate) fn changes() -> usize {
    RECORD.with_borrow(|record| record.as_ref().map_or(0, Vec::len))
}
