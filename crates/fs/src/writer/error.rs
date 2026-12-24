// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Why a change was not made, or is not known to be on the disk.

use std::fmt;
use std::io::{self, ErrorKind};

use super::Staged;
use crate::name::{Name, NameError};
use crate::resolver::{Dir, Entry, ResolveError};

/// Why [`Writer::place`](super::Writer::place) did not place a file, or could not say that it is on
/// the disk.
#[derive(Debug)]
pub struct NotPlaced {
    /// Why.
    pub error: WriteError,
    /// The staged file, to place again or discard. `None` when it is gone;
    /// when it can be at its path, where nobody may write to it (what is left
    /// in `tmp` goes at the next [`Writer::open`](super::Writer::open)); or when it could not be
    /// flushed: its content must then be written to a new one, since a second
    /// flush may say that lost bytes are there.
    pub staged: Option<Staged>,
}

impl From<Box<NotPlaced>> for WriteError {
    fn from(refusal: Box<NotPlaced>) -> Self {
        refusal.error
    }
}

/// What is at a path that did not hold what the caller expected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Now {
    /// It could not be examined.
    Unknown,
    /// Nothing.
    Nothing,
    /// This file or directory.
    Here(Entry),
    /// Something a folder does not hold, such as a symbolic link.
    Other,
}

/// Why a file or directory was not changed. Unless a variant says otherwise,
/// the path holds what it held.
#[derive(Debug)]
#[non_exhaustive]
pub enum WriteError {
    /// The path does not hold what the caller expected, but this; or it does,
    /// and the group or access control list that the new file or directory
    /// was to get changed meanwhile. Nothing there was replaced or removed.
    Changed(Now),
    /// The staged file was removed or replaced.
    StageChanged,
    /// The path cannot be used.
    Path(ResolveError),
    /// The directory to remove is not empty.
    NotEmpty,
    /// The disk, or the person's quota, is full.
    NoSpace,
    /// The file is larger than its file system can hold.
    TooLarge,
    /// The file system is read-only.
    ReadOnly,
    /// The system does not permit it.
    Denied,
    /// The path and the hidden directory are on different file systems.
    OtherFileSystem,
    /// The file system cannot move a file without the risk of replacing one.
    NoSafeMove,
    /// The path was changed as asked, but the system could not say that this
    /// is on the disk, so a crash may undo it. A file that was replaced stays
    /// held, whatever the versioning, until [`Writer::settle`](super::Writer::settle); the path
    /// takes no other change before that ([`WriteError::Unsettled`]).
    NotFlushed(io::Error),
    /// The path is empty: its old file is held, and could not be put back
    /// because of this. The path must not be read as deleted before
    /// [`Writer::settle`](super::Writer::settle) succeeds.
    Stranded(Box<WriteError>),
    /// An older file of this path is still held after an error, and could go
    /// back over a newer one: [`Writer::settle`](super::Writer::settle) must succeed for it first.
    /// Nothing was changed.
    Unsettled,
    /// The system refused for another reason.
    Io(io::Error),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Changed(_) => f.write_str("changed since it was examined"),
            Self::StageChanged => f.write_str("the temporary file was changed or removed"),
            Self::Path(e) => write!(f, "{e}"),
            Self::NotEmpty => f.write_str("the directory is not empty"),
            Self::NoSpace => f.write_str("the disk is full"),
            Self::TooLarge => f.write_str("the file is too large for this disk"),
            Self::ReadOnly => f.write_str("the disk is read-only"),
            Self::Denied => f.write_str("permission denied"),
            Self::OtherFileSystem => f.write_str("on another file system than its folder"),
            Self::NoSafeMove => {
                f.write_str("this file system cannot move a file without risking another")
            }
            Self::NotFlushed(e) => write!(f, "written, but perhaps not to the disk: {e}"),
            Self::Unsettled => f.write_str("an older version of this file has yet to be settled"),
            Self::Stranded(e) => write!(f, "the old file could not be put back yet: {e}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for WriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Path(e) => Some(e),
            Self::Stranded(e) => Some(e),
            Self::NotFlushed(e) | Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ResolveError> for WriteError {
    fn from(e: ResolveError) -> Self {
        match e {
            ResolveError::OtherFileSystem => Self::OtherFileSystem,
            ResolveError::Changed => Self::Changed(Now::Unknown),
            ResolveError::OtherOwner => Self::Denied,
            ResolveError::Io(e) => match e.kind() {
                ErrorKind::StorageFull | ErrorKind::QuotaExceeded => Self::NoSpace,
                ErrorKind::FileTooLarge => Self::TooLarge,
                ErrorKind::ReadOnlyFilesystem => Self::ReadOnly,
                ErrorKind::PermissionDenied => Self::Denied,
                ErrorKind::CrossesDevices => Self::OtherFileSystem,
                ErrorKind::DirectoryNotEmpty => Self::NotEmpty,
                ErrorKind::Unsupported => Self::NoSafeMove,
                _ => Self::Io(e),
            },
            e => Self::Path(e),
        }
    }
}

impl From<NameError> for WriteError {
    fn from(e: NameError) -> Self {
        Self::Path(ResolveError::Unstorable(e))
    }
}

/// The change is made, but a flush after it failed.
pub(super) fn not_flushed(e: ResolveError) -> WriteError {
    match e {
        ResolveError::Io(e) => WriteError::NotFlushed(e),
        e => e.into(),
    }
}

/// Whether a call failed because the name is taken.
pub(super) fn taken(e: &ResolveError) -> bool {
    matches!(e, ResolveError::Io(e) if e.kind() == ErrorKind::AlreadyExists)
}

/// Every name tried was taken.
pub(super) fn no_free_name() -> WriteError {
    WriteError::Io(ErrorKind::AlreadyExists.into())
}

/// The path `name` in `dir` does not hold what was expected.
pub(super) fn changed(dir: &Dir, name: &Name) -> WriteError {
    WriteError::Changed(match dir.stat(name) {
        Ok(None) => Now::Nothing,
        Ok(Some(found)) => Now::Here(found),
        Err(ResolveError::Io(_)) => Now::Unknown,
        Err(_) => Now::Other,
    })
}
