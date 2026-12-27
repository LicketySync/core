// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A folder's disk (`threat-model.md` TM-4).
//!
//! - [`disk`]: one folder's files as the engine asks for them, over the parts
//!   below (Unix so far).
//! - [`name`]: which names a folder's disk may hold, and how a name read from
//!   the disk becomes part of an index path, for Linux, macOS and Windows
//!   alike ([`NamePolicy`]). Pure functions, tested on every platform. A name
//!   the policy refuses is one this device cannot store: it is kept on the
//!   disk and never read as deleted.
//! - [`resolver`]: the one way into a folder's disk. A [`Root`] holds the
//!   folder's root open, and its hidden directory, which it knows by a
//!   [`Marker`]; [`Root::parent`] reaches the [`Dir`] that holds a path's
//!   last component one directory at a time, never through a symbolic link,
//!   into another folder or into the hidden directory, nor across a mount
//!   point (by mount ID on Linux 5.8 and later, by device elsewhere).
//! - [`scan`](mod@scan): a walk of the folder beneath its root, or of one
//!   [`Area`] of it, through the resolver, which reads only stats, and
//!   [`change`], whether a file must be read again since its last stat.
//! - [`watch`](mod@watch): how many of a folder's directories this device
//!   may watch under Linux's inotify limits, leaving room for the person's
//!   other programs; the rest are scanned on a timer, and the
//!   person is told once ([`Problem`]). A [`Watcher`] names the parts of a
//!   folder to scan again ([`Notice`]); `LinuxWatcher` is Linux's,
//!   `WindowsWatcher` Windows'.
//! - [`writer`]: placing, replacing and deleting files so that each is whole
//!   or absent, nothing unexpected is replaced, and what is replaced or
//!   deleted goes to the archive; and recovery after a crash
//!   (`threat-model.md` TM-35).
//!
//! Every name is untrusted, whether a peer's record or the disk supplied it:
//! nothing here panics on one, and what the policy admits is fuzzed against
//! `check_path` (`fuzz/fuzz_targets/disk_names.rs`, TM-3).

#[cfg(unix)]
pub mod disk;
#[cfg(unix)]
pub mod listing;
pub mod name;
mod paths;
// Linux's /proc, for the watch budget; procfs.rs says why it is apart.
#[cfg(any(target_os = "linux", target_os = "android"))]
mod procfs;
pub mod resolver;
pub mod scan;
pub mod watch;
pub mod writer;

#[cfg(unix)]
pub use disk::{Barred, Clock, FolderDisk, system_clock};
pub use name::{HIDDEN_DIR, IndexPath, Name, NameError, NamePolicy};
#[cfg(unix)]
pub use resolver::Lock;
pub use resolver::{
    CROSSES_MOUNTS, Create, Dir, Entries, Entry, FileId, Kind, Marker, OpenError, ResolveError,
    Root, Time,
};
pub use scan::{Area, Change, Depth, Found, Ignore, Scan, Skip, Skipped, change, scan, scan_area};
pub use watch::hint::{Folder, Lost, Notice, Signal, Watcher};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use watch::linux::LinuxWatcher;
#[cfg(windows)]
pub use watch::windows::WindowsWatcher;
pub use watch::{Budget, Limits, Own, Problem, Setting, Sys, System, Usage, budget, give_back};
pub use writer::{
    Archived, Attributes, NotPlaced, Now, Old, Origin, Placed, Settled, Staged, Stuck, Versioning,
    Why, WriteError, Writer, archived_at,
};
