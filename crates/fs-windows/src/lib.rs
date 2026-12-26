// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The Windows calls beneath `licketysync-fs`'s resolver (TM-4, TM-7).
//!
//! The resolver's rules are in `licketysync-fs`; here is only what std has no
//! safe form of, each a function that is safe to call with any argument, and
//! none that takes a path:
//! - `open`, `create_dir` and `reopen` open one name in a directory held
//!   open, never following it, never as a path of several names; `create_file`
//!   makes one so;
//! - `rename` and `remove` move and remove the file a handle holds, whatever
//!   its name leads to by then, and never over another; `rename_over` moves it
//!   over another; `describe` sets its time and attributes;
//! - `stat`, `names` and `lists` say what a handle's file is, and what a
//!   directory holds;
//! - `listed_as` says which of a directory's files a name opens, and
//!   `Changes` what changes beneath a directory, `Signal` when;
//!   `reports_changes` and `whereabouts` say whether its disk tells, and where
//!   it is;
//! - `user`, `descriptor`, `passed_on` and `restrict` read and write who may
//!   use a file, whose bytes [`security`] reads and writes.
//!
//! Only `sys` calls Windows, and it only passes buffers: what a buffer holds
//! is read by [`layout`] and [`security`], which are plain functions on bytes,
//! tested on every platform.

pub mod layout;
pub mod security;

#[cfg(windows)]
mod sys;

#[cfg(windows)]
pub use sys::changes::{Changes, Signal, Taken};
#[cfg(windows)]
pub use sys::{
    Access, create_dir, create_file, describe, descriptor, is_unsupported, listed_as, lists, names,
    open, passed_on, remove, rename, rename_over, reopen, reports_changes, restrict, stat, user,
    whereabouts,
};
