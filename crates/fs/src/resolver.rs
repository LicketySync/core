// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The one way into a folder's disk (TM-4).
//!
//! A [`Root`] holds the folder's root directory open, and its hidden
//! directory `.licketysync`, which [`Root::mark`] makes (mode `0o700`) when the
//! person chooses the folder, with this device's [`Marker`] in it.
//! [`Root::open`] changes nothing in a directory without that marker
//! ([`OpenError::Unmarked`]): it may be another of the person's, which someone
//! else gave the name. One that has it is narrowed to `0o700` when it has a
//! looser mode. The hidden directory must be this user's
//! ([`OpenError::HiddenNotOwned`]; this fails closed where a file system
//! invents or remaps owners, such as an NFS export's `nobody`, or CIFS or FUSE
//! mounted without `uid=`), and no one else may write it
//! ([`OpenError::HiddenWritable`]); the root itself has no owner rule, since a
//! folder a group shares is a person's choice. A root this user cannot write
//! does not open ([`OpenError::Io`]). Every path beneath the root is an
//! [`IndexPath`](crate::IndexPath), which the root's
//! [`NamePolicy`](crate::NamePolicy) admitted, so no component is empty,
//! `.`, `..`, absolute or a name a file system could take for the hidden
//! directory. [`Root::parent`] first checks that the hidden directory is the
//! one the root opened (one removed or replaced since makes the root refuse
//! until it is opened again, [`ResolveError::RootChanged`]; a [`Dir`] handed
//! out before keeps working), then opens the
//! directory that holds a path's last component, one component at a time,
//! each relative to the descriptor of the one before, and refuses, at every
//! component:
//! - a symbolic link, which is never followed ([`ResolveError::Symlink`]);
//! - a mount point: the walk stays on the root's mount
//!   ([`CROSSES_MOUNTS`], [`ResolveError::OtherFileSystem`]). On Linux 5.8
//!   and later it compares mount IDs (`statx`, `STATX_MNT_ID`), which tells a
//!   bind mount of the root's own file system apart; on macOS, and on Linux
//!   before 5.8, it compares devices only, so such a mount is not seen;
//! - a directory that holds `.licketysync`, another folder's root
//!   ([`ResolveError::NestedFolder`]);
//! - the folder's own hidden directory under another name, by its file ID
//!   ([`ResolveError::HiddenDirectory`]): a file system can give it one the
//!   name policy does not know;
//! - a directory that holds a marker of this device's, which is an earlier hidden
//!   directory that someone gave another name, or another folder's that someone
//!   moved here (the same refusal): the archive in it is not the folder's to
//!   sync. A folder's ID alone does not make one, or a peer's file could keep a
//!   directory from being synced.
//!
//! The last component is reached only through the parent's descriptor, by
//! [`Dir::stat`], which never follows it, and [`Dir::open_file`], which
//! never follows it either and must find what `stat` found, on the same
//! mount. A FIFO, a socket or a device is [`ResolveError::Special`], never
//! read. A [`Name`](crate::Name) admitted by another policy is judged again
//! by the root's, as a path is.
//!
//! On Linux each component is opened by `openat2` with `RESOLVE_BENEATH`,
//! `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS` and `RESOLVE_NO_XDEV`, so
//! that the kernel refuses a link or a mount in the same call that opens the
//! directory. [`Root::open`] decides the way once, by one `openat2` of the
//! root itself: where the kernel lacks it (`ENOSYS`, before 5.6) or a seccomp
//! filter refuses it (`EPERM`), the root walks with `openat` and
//! `O_NOFOLLOW`, checking each directory's mount itself; a component that
//! meets `EAGAIN` three times is walked too. macOS always walks. One
//! component at a time on both, so that each directory on the way is
//! checked for a nested folder and for the hidden directory's file ID. A
//! directory missing on the way is made with `mkdirat` when the caller asks.
//!
//! What remains:
//! - a directory that a local process moves out of the root while its
//!   descriptor is held takes the next call on it along, and a walk of the
//!   folder (`descent`) all that it still does beneath it: names, stats and
//!   watches, never content. So does one that becomes another folder's root
//!   meanwhile;
//! - between [`Dir::stat`] and [`Dir::open_file`], any local user who can
//!   write in that directory can swap in a FIFO, which is opened (without
//!   blocking or taking a terminal) before its `fstat` refuses it; a device
//!   needs `CAP_MKNOD` to make;
//! - a hard link to a file outside the root, made by a user who can write
//!   in the folder, is read like any file (its [`Entry::nlink`] says so;
//!   what the scanner does with it is the scanner's);
//! - naming an automount trigger beneath the root starts its mount before
//!   the resolver refuses it as another file system.
//!
//! On Windows each component is opened by `NtCreateFile` in the handle of the
//! one before, one name at a time and never as a path, with
//! `FILE_OPEN_REPARSE_POINT`, so that a link is opened itself and then
//! refused by what it is; `licketysync-fs-windows` holds the calls. There:
//! - a junction and a volume's mount point are [`ResolveError::Symlink`]
//!   (one kind of reparse point is both), and any other reparse point is
//!   [`ResolveError::Special`]. Files a cloud provider keeps are
//!   ordinary files where Windows hides its mark on them, and special where
//!   it shows it, whether or not their content is on this disk;
//! - a file has no mode ([`Entry::mode`] is 0), and access control lists take
//!   its place: the hidden directory is made for this user, the system and
//!   the administrators, and one that lets in anyone else is narrowed with
//!   what it holds, since a list on a directory does not close what is in it.
//!   A file system without them or without 128-bit file IDs (FAT, exFAT)
//!   does not open;
//! - the root's hidden directory is not held open, only known by its ID, so
//!   that the person can rename the root;
//! - other programs may open, rename and remove whatever is open here. One
//!   that opened a file for itself alone makes [`Dir::open_file`] fail with
//!   [`ResolveError::Io`];
//! - a short name (`PROGRA~1`) that the directory lists under another is
//!   refused ([`ResolveError::Unstorable`]): it is not the file's name;
//! - a directory held open that becomes a junction in place leads nowhere:
//!   every call on a name in it is refused.
//!
//! What remains there, on a computer that others use too:
//! - a hidden directory that is this user's and private is taken as it is,
//!   without looking at what it holds. Someone who had every right to it
//!   before could have left something in it that is still open to them, and a
//!   handle opened before a narrowing keeps its rights. So each directory in it
//!   is checked when it is entered, and a file found in it is read as this
//!   program's own only if no one else could ever have written it;
//! - a narrowing leaves three things as they are: a file that also has a name
//!   elsewhere, since both names have one list (whoever has that name could
//!   close the list and remove the name later, and so pass the file off as this
//!   program's own); a file whose name is not one
//!   Windows could give; and a file being removed, which whoever holds it could
//!   still keep.
//!
//! There is no lock against a second process there yet: a file held open in the
//! hidden directory would keep the person from renaming the root.
//!
//! Windows 10 before version 1607 lacks a flag every open needs: no folder opens.

use std::fmt;
use std::io;

use crate::name::NameError;

mod common;
pub(crate) mod descent;
mod marker;
// `cfg(test)` alone, as below.
#[cfg(test)]
pub(crate) mod fault;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) mod inotify;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
mod walk;
// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
pub(crate) mod scratch;
#[cfg(test)]
#[cfg(unix)]
pub(crate) mod tests;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
pub(crate) mod windows;

pub use marker::Marker;
#[cfg(unix)]
pub use unix::lock::Lock;
#[cfg(unix)]
pub(crate) use unix::write::{Group, Kept, describe, read_at, sync_file, without_group, write_at};
#[cfg(unix)]
pub use unix::{Dir, Entries, Root};
#[cfg(unix)]
pub(crate) use unix::{joined, lies_in_folder};
#[cfg(windows)]
pub(crate) use windows::write::{Group, Kept, describe, sync_file, write_at};
#[cfg(windows)]
pub use windows::{Dir, Entries, Root};

/// Whether resolution crosses a mount point beneath the root. It does not:
/// a place, a rename and a delete need one mount to be atomic, and a disk
/// that is unmounted must not read as everything beneath it deleted. A mount
/// point beneath the root is [`ResolveError::OtherFileSystem`], found by
/// mount ID where Linux reports one and by device elsewhere. The one switch
/// for that choice.
pub const CROSSES_MOUNTS: bool = false;

/// A file's identity on its device: the device and the inode (on Windows the
/// volume's serial number and the file ID), which a rename keeps and a
/// replacement changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileId {
    /// The device (`st_dev`), as std's `MetadataExt::dev` reports it.
    pub dev: u64,
    /// The inode (`st_ino`), or Windows' file ID, of 128 bits on `ReFS`.
    pub ino: u128,
}

/// A directory's identity, which no later one has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Identity {
    pub(crate) id: FileId,
    pub(crate) born: Time,
}

/// A time as the file system keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Time {
    /// Seconds since 1970-01-01 UTC.
    pub secs: i64,
    /// Nanoseconds within the second.
    pub nanos: u32,
}

/// What a name beneath the root is, of the kinds a folder holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
}

/// What [`Dir::stat`] found at a name, without following it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Entry {
    /// A file or a directory.
    pub kind: Kind,
    /// Its identity.
    pub id: FileId,
    /// Its size in bytes.
    pub size: u64,
    /// When its content last changed.
    pub mtime: Time,
    /// When its content or its metadata last changed.
    pub ctime: Time,
    /// Its permission bits, `0o7777` at most; 0 on Windows, which has none, and
    /// where that is never to be passed on as a mode: it would say that no one
    /// else may use the file. The group's are the mask of the file's access
    /// control list where it has one (Linux), which can be more than the group
    /// has: a record made from a scan must have what the group has, or no group
    /// bits.
    pub mode: u32,
    /// Its hard links: more than one for a file means it has other names,
    /// perhaps outside the root.
    pub nlink: u64,
    /// When it was made, where the system says so: a later file or directory
    /// can get the same identity, but not this time too.
    pub born: Option<Time>,
}

impl Entry {
    /// Whether `now`, found where this was, is the same file unchanged, or
    /// the same directory with the same mode, whatever changed inside it.
    #[must_use]
    pub fn still(&self, now: &Self) -> bool {
        match self.kind {
            Kind::File => self == now,
            Kind::Directory => (self.kind, self.id, self.mode) == (now.kind, now.id, now.mode),
        }
    }

    /// Its permission bits, for what replaces it; `None` on Windows, where 0
    /// says that there are none, not that it is closed to all.
    pub(crate) fn permissions(&self) -> Option<u32> {
        cfg!(unix).then_some(self.mode)
    }
}

/// Whether [`Root::parent`] makes the directories missing on the way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Create {
    /// No: a missing directory is [`ResolveError::NotFound`].
    No,
    /// Yes, each on the disk before anything is put in it, with the
    /// system's default mode (`0o777` less the umask on Unix).
    Directories,
}

/// Whose directory a move ends in, which says how it may be made where the
/// file system has no no-replace rename (threat-model.md TM-35).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Onto {
    /// The folder's: any program can put a file there at any moment.
    Shared,
    /// The hidden directory's: only this program puts anything there.
    Hidden,
}

/// A file just made, open to write, its owner's alone.
#[derive(Debug)]
pub(crate) struct NewFile {
    pub(crate) file: std::fs::File,
    pub(crate) id: FileId,
    /// The permission bits the system gives a new file.
    pub(crate) mode: u32,
}

/// Why a path beneath the root cannot be used.
#[derive(Debug)]
#[non_exhaustive]
pub enum ResolveError {
    /// The name cannot be stored here: the root's policy refuses it, or the
    /// file system finds it too long.
    Unstorable(NameError),
    /// A directory on the way, or the file to open, is missing.
    NotFound,
    /// A component is a symbolic link, which is never followed.
    Symlink,
    /// A component on the way is a file.
    NotADirectory,
    /// A component is on another file system: a mount point.
    OtherFileSystem,
    /// A component is a FIFO, a socket or a device.
    Special,
    /// A directory on the way is another folder's root: it holds
    /// `.licketysync`.
    NestedFolder,
    /// A component is the folder's own hidden directory by another name, or an
    /// earlier one or another folder's: it holds a [`Marker`] of this device's.
    HiddenDirectory,
    /// [`Dir::open_file`] found something other than the file its caller
    /// expected: it was replaced or changed since it was examined.
    Changed,
    /// The hidden directory the root opened was removed or replaced: the
    /// root refuses until it is opened again.
    RootChanged,
    /// A directory within the hidden one belongs to another user, or others
    /// can write it and it could not be narrowed: they could keep or replace
    /// this folder's temporary and archived files.
    HiddenNotPrivate,
    /// The file belongs to another user, and this file system can move it
    /// only by a hard link, which the system refuses for such a file.
    OtherOwner,
    /// The system refused for another reason.
    Io(io::Error),
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unstorable(e) => write!(f, "cannot be stored here: {e}"),
            Self::NotFound => f.write_str("missing: a directory on the way, or the file"),
            Self::Symlink => f.write_str("a symbolic link, which is never followed"),
            Self::NotADirectory => f.write_str("a file where a directory was expected"),
            Self::OtherFileSystem => f.write_str("on another file system (a mount point)"),
            Self::Special => f.write_str("a FIFO, socket or device"),
            Self::NestedFolder => f.write_str("inside another folder"),
            Self::HiddenDirectory => f.write_str("the folder's hidden directory"),
            Self::Changed => f.write_str("changed since it was examined"),
            Self::RootChanged => f.write_str(
                "the folder's hidden directory was removed or replaced; open the folder again",
            ),
            Self::HiddenNotPrivate => f.write_str(
                "a directory within the folder's .licketysync is another user's, or others can write it",
            ),
            Self::OtherOwner => f.write_str("another user's file, which cannot be moved safely here"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ResolveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unstorable(e) => Some(e),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ResolveError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Why a folder's root cannot be opened.
#[derive(Debug)]
#[non_exhaustive]
pub enum OpenError {
    /// The root's `.licketysync` is not a directory on the root's mount: a
    /// symbolic link, a file, or a mount point.
    Hidden,
    /// The root's `.licketysync` belongs to another user, who could keep
    /// this folder's temporary and archived files there.
    HiddenNotOwned,
    /// Group or others can write the root's `.licketysync`, and it could not
    /// be narrowed (a file system whose modes come from its mount, such as
    /// vfat or exFAT, refuses).
    HiddenWritable,
    /// The root's `.licketysync` does not hold this device's [`Marker`]. It is
    /// left as it is.
    Unmarked,
    /// The directory lies in another folder: one above it holds `.licketysync`.
    InFolder,
    /// Another folder lies in the directory: where, from there.
    HoldsFolder(std::path::PathBuf),
    /// The directory holds a `.syncignore`, whose rules nothing here applies yet:
    /// what they leave out would be sent to the others.
    HoldsIgnoreFile,
    /// The root could not be opened or examined.
    Io(io::Error),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hidden => f.write_str("the folder's .licketysync is not a directory of its own"),
            Self::HiddenNotOwned => {
                f.write_str("the folder's .licketysync belongs to another user")
            }
            Self::HiddenWritable => {
                f.write_str("others can write the folder's .licketysync, and it cannot be narrowed")
            }
            Self::Unmarked => {
                f.write_str("the folder's .licketysync is not the one this device made for it")
            }
            Self::InFolder => f.write_str("the directory is inside another folder"),
            Self::HoldsFolder(_) => f.write_str("another folder is inside the directory"),
            Self::HoldsIgnoreFile => f.write_str(
                "the directory holds a .syncignore file, which this version cannot follow yet",
            ),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for OpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}
