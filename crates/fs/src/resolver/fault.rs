// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Faults for the writer's tests: a hook that runs before every call that
//! changes the disk, on the thread that set it. It can change the disk
//! itself (a race), refuse the call (an error) or unwind (a crash: nothing
//! after it runs, and nothing is cleaned up). Compiled only in this crate's
//! own test build.

use std::cell::{Cell, RefCell};

use rustix::io::Errno;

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
    /// The hard link where a no-replace rename is refused.
    Link,
    /// A change of group, asked for only when the file has another.
    Group,
    /// An access control list given or taken off.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    List,
    Remove,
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
    static REFUSE_FLAGS: Cell<bool> = const { Cell::new(false) };
    static LATE: Cell<Option<Late>> = const { Cell::new(None) };
    static BLIND: Cell<bool> = const { Cell::new(false) };
    static FOREIGN: Cell<Option<u64>> = const { Cell::new(None) };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    static LIST: Cell<Option<Errno>> = const { Cell::new(None) };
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
pub(crate) fn refuses_flags() -> bool {
    REFUSE_FLAGS.get()
}

/// Refuses every no-replace rename on this thread, or no longer.
pub(crate) fn refuse_flags(refuse: bool) {
    REFUSE_FLAGS.set(refuse);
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
