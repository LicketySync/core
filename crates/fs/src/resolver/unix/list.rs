// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! POSIX access control lists, which Linux keeps in extended attributes: what
//! a file made in the hidden directory gets of the one it replaces, or of the
//! directory it goes to. The group
//! bits of a file with a list are the list's mask, not what its group has.

use std::os::fd::BorrowedFd;

use rustix::fs::XattrFlags;
use rustix::io::Errno;

#[cfg(test)]
use super::super::fault::{self, Op};
use super::write::refuses_flag;

/// The list of a file or a directory itself.
const ACCESS: &str = "system.posix_acl_access";

/// The list of a directory that what is made in it inherits.
const DEFAULT: &str = "system.posix_acl_default";

/// The access control list of a file, as far as it can be told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum List {
    None,
    /// As the system gives it.
    Is(Vec<u8>),
    /// It may have one.
    Unknown,
}

fn length(fd: BorrowedFd<'_>, name: &str) -> Result<usize, Errno> {
    #[cfg(test)]
    if let Some(answer) = fault::list() {
        return Err(answer);
    }
    rustix::fs::fgetxattr_query(fd, name)
}

/// Whether an answer says that there is no list.
fn none<T>(answer: &Result<T, Errno>) -> bool {
    matches!(answer, Err(Errno::NODATA | Errno::OPNOTSUPP))
}

/// Takes the list `name` off `fd`.
fn clear(fd: BorrowedFd<'_>, name: &str) -> Result<(), Errno> {
    if none(&length(fd, name)) {
        return Ok(());
    }
    #[cfg(test)]
    fault::before(Op::List)?;
    let removed = rustix::fs::fremovexattr(fd, name);
    if none(&removed) { Ok(()) } else { removed }
}

fn read(fd: BorrowedFd<'_>, name: &str) -> List {
    let found = length(fd, name).and_then(|length| {
        let mut list = vec![0; length];
        let read = rustix::fs::fgetxattr(fd, name, list.as_mut_slice())?;
        list.truncate(read);
        Ok(list)
    });
    match found {
        found if none(&found) => List::None,
        Ok(list) if !list.is_empty() => List::Is(list),
        _ => List::Unknown,
    }
}

impl List {
    /// That of a file that cannot be asked.
    pub(super) const UNTOLD: Self = Self::Unknown;

    /// The list of the file or directory `fd` itself.
    pub(super) fn of(fd: BorrowedFd<'_>) -> Self {
        read(fd, ACCESS)
    }

    /// The list that what is made in the directory `fd` inherits.
    pub(super) fn passed_on(fd: BorrowedFd<'_>) -> Self {
        read(fd, DEFAULT)
    }

    /// Gives `fd` this list, which a `directory` passes on too, and no
    /// other: one it inherited, or got for another path, goes. With
    /// `group` false, `fd` could not be given the group that the list
    /// speaks of, and gets none; nor where the system does not let it have
    /// one. Returns whether it has the list, `None` when there is none to
    /// give.
    ///
    /// # Errors
    /// Any other failure to set the list, such as a full disk, which may pass;
    /// the refusal to take one off.
    pub(super) fn give(
        &self,
        fd: BorrowedFd<'_>,
        group: bool,
        directory: bool,
    ) -> Result<Option<bool>, Errno> {
        if let Self::Is(list) = self
            && group
            && allowed(set(fd, ACCESS, list))?
            && (!directory || allowed(set(fd, DEFAULT, list))?)
        {
            return Ok(Some(true));
        }
        clear(fd, ACCESS)?;
        if directory {
            clear(fd, DEFAULT)?;
        }
        Ok((*self != Self::None).then_some(false))
    }
}

/// Whether a list was set, or refused for good: by a file system that keeps
/// none, or for want of the right to.
fn allowed(set: Result<(), Errno>) -> Result<bool, Errno> {
    match set {
        Ok(()) => Ok(true),
        Err(e) if e == Errno::ACCESS || refuses_flag(e) => Ok(false),
        Err(e) => Err(e),
    }
}

fn set(fd: BorrowedFd<'_>, name: &str, list: &[u8]) -> Result<(), Errno> {
    #[cfg(test)]
    fault::before(Op::List)?;
    rustix::fs::fsetxattr(fd, name, list, XattrFlags::empty())
}

/// Takes the list that what is made in the directory `fd` inherits off it.
pub(super) fn pass_none_on(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    clear(fd, DEFAULT)
}
