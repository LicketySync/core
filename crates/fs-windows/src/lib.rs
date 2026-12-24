// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The Windows calls beneath `licketysync-fs`'s resolver (TM-4, TM-7).
//!
//! The resolver's rules are in `licketysync-fs`; here is only what std has no
//! safe form of, each a function that is safe to call with any argument, and
//! none that takes a path:
//! - `open`, `create_dir` and `reopen` open one name in a directory held
//!   open, never following it, never as a path of several names;
//! - `stat` and `names` say what a handle's file is, and what a directory
//!   holds;
//! - `user`, `descriptor` and `restrict` read and write who may use a
//!   file, whose bytes [`security`] reads and writes.
//!
//! Only `sys` calls Windows, and it only passes buffers: what a buffer holds
//! is read by [`layout`] and [`security`], which are plain functions on bytes,
//! tested on every platform.

pub mod layout;
pub mod security;

#[cfg(windows)]
mod sys;

#[cfg(windows)]
pub use sys::{Access, create_dir, descriptor, names, open, reopen, restrict, stat, user};
