// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Linux's `/proc`, read for the inotify watch budget
//! ([`System`](crate::watch::System)): the two inotify limits, this user's
//! processes and each one's `fdinfo`. Not a folder's disk, so not the
//! resolver's: this file reads by a path, and Semgrep exempts it from
//! `disk_by_path-only-in-resolver` for that, while
//! `procfs-reads-only-under-proc` holds every absolute path in it to `/proc`
//! (TM-4). Every path beneath the root is built here from fixed text and
//! decimal numbers; nothing a peer or the disk supplies is part of one.
//! What `/proc` holds is read as untrusted text and parsed by
//! [`crate::watch`]: a limit is read up to 32 bytes, and an `fdinfo` is
//! handed over as a reader, never held whole.

use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

/// The most bytes of a limit's file that are read: a `u64` in decimal and
/// a newline take 21. A longer file is not a limit.
const LIMIT_BYTES: u64 = 32;

/// A `/proc`, as one user and one process see it.
pub(crate) struct Proc {
    /// Where it is mounted.
    root: PathBuf,
    /// The effective user whose processes are listed.
    user: u32,
    /// The process left out of the list.
    me: u32,
}

impl Proc {
    /// `/proc`, for this process and its effective user.
    pub(crate) fn system() -> Self {
        Self {
            root: PathBuf::from("/proc"),
            user: rustix::process::geteuid().as_raw(),
            me: std::process::id(),
        }
    }

    /// A made-up `/proc` at `root`, for `user`, leaving out `me`.
    #[cfg(test)]
    pub(crate) fn at(root: PathBuf, user: u32, me: u32) -> Self {
        Self { root, user, me }
    }

    /// The text of `sys/fs/inotify/<name>`; `None` when it cannot be read
    /// or is longer than [`LIMIT_BYTES`].
    pub(crate) fn limit(&self, name: &str) -> Option<Vec<u8>> {
        let file = File::open(self.root.join("sys/fs/inotify").join(name)).ok()?;
        let mut text = Vec::new();
        file.take(LIMIT_BYTES + 1).read_to_end(&mut text).ok()?;
        u64::try_from(text.len())
            .is_ok_and(|n| n <= LIMIT_BYTES)
            .then_some(text)
    }

    /// The IDs of the processes whose directory the user owns (the owner is
    /// the process's effective user, or root for one that may not be
    /// dumped, which is then not seen), but `me`.
    pub(crate) fn processes(&self) -> io::Result<Vec<u32>> {
        let mut ids = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            // A process that exits while the directory is listed is no
            // longer counted.
            let Ok(entry) = entry else { continue };
            let Some(id) = entry
                .file_name()
                .to_str()
                .filter(|n| digits(n))
                .and_then(|n| n.parse::<u32>().ok())
            else {
                continue;
            };
            // DirEntry's metadata does not follow a link (self is one, and
            // is not digits anyway).
            if id != self.me
                && entry
                    .metadata()
                    .is_ok_and(|m| m.is_dir() && m.uid() == self.user)
            {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    /// Calls `each` with a reader of each `<pid>/fdinfo/<fd>`, or the error
    /// that opening it met; an `Err` when the directory cannot be listed. A
    /// descriptor closed while the directory is listed meets `NotFound`.
    pub(crate) fn fdinfo(
        &self,
        pid: u32,
        each: &mut dyn FnMut(io::Result<&mut dyn Read>),
    ) -> io::Result<()> {
        for entry in std::fs::read_dir(self.root.join(pid.to_string()).join("fdinfo"))? {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    each(Err(e));
                    continue;
                }
            };
            if !entry.file_name().to_str().is_some_and(digits) {
                continue;
            }
            match File::open(entry.path()) {
                Ok(mut file) => each(Ok(&mut file)),
                Err(e) => each(Err(e)),
            }
        }
        Ok(())
    }
}

/// Whether `name` is a decimal number: ASCII digits, at least one.
fn digits(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit())
}

// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
pub(crate) mod tests;
