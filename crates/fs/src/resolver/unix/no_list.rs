// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Access control lists where none is told: macOS keeps a list beside the group
//! bits, which stay the group's.

use std::os::fd::BorrowedFd;

use rustix::io::Errno;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum List {
    None,
}

impl List {
    pub(super) const UNTOLD: Self = Self::None;

    pub(super) const fn of(_: BorrowedFd<'_>) -> Self {
        Self::None
    }

    pub(super) const fn passed_on(_: BorrowedFd<'_>) -> Self {
        Self::None
    }

    #[expect(clippy::unnecessary_wraps, clippy::unused_self, reason = "as on Linux")]
    pub(super) const fn give(
        &self,
        _: BorrowedFd<'_>,
        _: bool,
        _: bool,
    ) -> Result<Option<bool>, Errno> {
        Ok(None)
    }
}

#[expect(clippy::unnecessary_wraps, reason = "as on Linux")]
pub(super) const fn pass_none_on(_: BorrowedFd<'_>) -> Result<(), Errno> {
    Ok(())
}
