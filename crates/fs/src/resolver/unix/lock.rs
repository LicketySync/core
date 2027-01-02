// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One folder, one user of it: a lock that the system gives up with the process
//! that holds it (`threat-model.md` TM-35).

use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::FlockOperation;
use rustix::io::Errno;

use super::{Dir, Root, io_error, walk_open};
use crate::resolver::ResolveError;

/// A folder's lock, held until this is dropped or the process ends.
#[derive(Debug)]
pub struct Lock {
    /// The hidden directory, opened for the lock alone: a lock is one open
    /// directory's and its copies'.
    held: OwnedFd,
}

impl Drop for Lock {
    /// Unlocks, since closing does not while a child process that was just
    /// started has a copy.
    fn drop(&mut self) {
        let _ = rustix::fs::flock(&self.held, FlockOperation::Unlock);
    }
}

impl Root {
    /// Locks the folder, so that no other process on this computer uses it at
    /// the same time, nor this one twice; `None` when one does. It is the hidden
    /// directory that is locked: a file in it could be removed and made again
    /// while it is locked, and could not be made on a full disk.
    ///
    /// Where the file system keeps no locks, there is none, and this succeeds. A
    /// lock need not reach other computers that have the folder on a network
    /// disk.
    ///
    /// # Errors
    /// As [`Root::hidden_dir`]'s, and the system's refusal to open or lock it.
    pub fn lock(&self) -> Result<Option<Lock>, ResolveError> {
        take(&self.hidden_dir()?)
    }
}

/// Locks the folder whose hidden directory `hidden` is; `None` when it is
/// locked.
pub(super) fn take(hidden: &Dir) -> Result<Option<Lock>, ResolveError> {
    let held = walk_open(hidden.fd.as_fd(), ".").map_err(io_error)?;
    match rustix::fs::flock(&held, FlockOperation::NonBlockingLockExclusive) {
        Err(Errno::WOULDBLOCK) => Ok(None),
        // These say nothing of the file system.
        Err(e @ (Errno::INTR | Errno::NOMEM | Errno::IO)) => Err(io_error(e)),
        _ => Ok(Some(Lock { held })),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;
    use crate::name::NamePolicy;
    use crate::resolver::scratch::{self, Scratch};

    #[test]
    fn a_lock_given_up_is_free_though_a_child_process_has_a_copy() {
        let scratch = Scratch::new();
        let policy = NamePolicy::Linux;
        let root = Root::mark(&scratch.root(), policy, &scratch::marker()).unwrap();
        let lock = root.lock().unwrap().unwrap();
        let _copy = lock.held.try_clone().unwrap();
        assert!(root.lock().unwrap().is_none());
        drop(lock);
        assert!(root.lock().unwrap().is_some());
    }
}
