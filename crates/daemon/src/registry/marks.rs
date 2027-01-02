// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the service keeps of the markers in the folders' directories
//! (`threat-model.md` TM-35), and what it does with one. A marker with this
//! device's value that is of no folder in the list is left from a folder that was
//! unlinked while its disk was away, or from an adding that a crash cut short.
//! Where it is need not be kept: it is known by what it says.

use std::fmt;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::folders::FolderRef;
use licketysync_fs::{FolderDisk, Marker, NamePolicy, OpenError, Root};
use licketysync_keys::FolderId;
use serde::{Deserialize, Serialize};

use crate::clock::{NoRandomness, Random};
use crate::places::open_directory;

/// A random value of a marker. Only this device knows it.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct MarkValue([u8; 16]);

/// Prints nothing of it (TM-6).
impl fmt::Debug for MarkValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MarkValue").finish_non_exhaustive()
    }
}

impl From<MarkValue> for String {
    fn from(value: MarkValue) -> Self {
        format!("{:032x}", u128::from_be_bytes(value.0))
    }
}

impl TryFrom<String> for MarkValue {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let value = u128::from_str_radix(&text, 16).map(|value| Self(value.to_be_bytes()));
        // Only as it is written: no sign, and all its digits.
        let value = value.ok().filter(|value| String::from(*value) == text);
        value.ok_or("not a marker's value")
    }
}

impl MarkValue {
    pub(super) fn new(random: &dyn Random) -> Result<Self, NoRandomness> {
        let mut bytes = [0; 16];
        random.fill(&mut bytes)?;
        Ok(Self(bytes))
    }
}

/// The values of a folder's marker.
#[derive(Clone, Copy, Debug)]
pub(super) struct Mark {
    pub(super) folder: FolderId,
    pub(super) device: MarkValue,
    pub(super) own: MarkValue,
}

impl Mark {
    fn marker(&self) -> Marker {
        Marker::new(self.folder, self.device.0, self.own.0)
    }

    /// Looks at all that is in a directory, which may take long, for what keeps
    /// it from being marked.
    pub(super) fn may_go_on(&self, dir: impl AsFd) -> Result<(), OpenError> {
        FolderDisk::may_mark(&self.marker(), dir, NamePolicy::native())
    }

    /// Marks a directory as the folder's.
    pub(super) fn put_on(&self, dir: impl AsFd) -> Result<(), OpenError> {
        FolderDisk::mark_open(&self.marker(), dir, NamePolicy::native())
    }

    /// Takes the marker off a directory, if it is there and can be. Else it
    /// stays, and is [known](found_at) when a folder is added there.
    pub(super) fn take_off(&self, dir: impl AsFd) {
        let _ = Root::unmark(dir, NamePolicy::native(), &self.marker());
    }
}

/// The marker of this device's at a path, if there is one.
pub(super) fn found_at(path: &Path, device: MarkValue) -> Option<Found> {
    let dir = open_directory(path).ok()?;
    let marker = Root::marked(&dir, NamePolicy::native(), device.0).ok()??;
    Some(Found { dir, marker })
}

/// A marker of this device's, and the directory it is in.
pub(super) struct Found {
    dir: OwnedFd,
    marker: Marker,
}

impl Found {
    pub(super) const fn folder(&self) -> FolderId {
        self.marker.folder()
    }

    /// Whether it says this, its own value too.
    pub(super) fn is(&self, mark: &Mark) -> bool {
        self.marker == mark.marker()
    }

    /// Takes it off; whether it is gone.
    pub(super) fn take_off(&self) -> bool {
        matches!(
            Root::unmark(&self.dir, NamePolicy::native(), &self.marker),
            Ok(true)
        )
    }
}

/// Whether one of these paths without links is the other, or lies in it.
pub(super) fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// The answer for a directory with the marker of folder `number`, which is in the
/// list with another one.
pub(super) fn moved(number: FolderRef) -> ApiError {
    let mut error = ApiError::in_words(
        ErrorCode::PathInUse,
        "This place has the hidden folder \".licketysync\" of another folder in your list: it was \
         moved or copied from there.",
        "If you moved that folder, move it back to its old place. Or save its key, unlink it, and \
         add this place with that key: this device forgets the key when you unlink. If this is a \
         copy, delete \".licketysync\" in it and try again.",
    );
    error.details.r#ref = Some(number);
    error
}

/// Why a directory cannot be marked, in words.
pub(super) fn refused(e: &OpenError) -> ApiError {
    const OLDER: &str = "Choose another place. If no LicketySync uses that one any more, delete \
         the hidden folder \".licketysync\" there: it may hold older versions of your files.";
    let (code, message, fix) = match e {
        OpenError::InFolder => (
            ErrorCode::PathInUse,
            "This place is inside another folder: one of the places it is in has a hidden folder \
             named \".licketysync\".",
            OLDER,
        ),
        OpenError::HoldsFolder(_) => (
            ErrorCode::PathInUse,
            "There is another folder inside this place: it has a hidden folder named \
             \".licketysync\".",
            OLDER,
        ),
        OpenError::Unmarked => (
            ErrorCode::PathInUse,
            "This place already belongs to another folder, or did before: it has a hidden folder \
             named \".licketysync\".",
            OLDER,
        ),
        OpenError::HoldsIgnoreFile => (
            ErrorCode::BadPath,
            "There is a file named \".syncignore\" in this place, and this version of LicketySync \
             cannot follow its rules yet.",
            "Choose another place, or delete that file if everything here may be shared.",
        ),
        OpenError::HiddenWritable => (
            ErrorCode::BadPath,
            "Other users of this computer could change what LicketySync keeps in this place, and its \
             disk has no way to stop them.",
            "Choose another place.",
        ),
        OpenError::Hidden | OpenError::HiddenNotOwned => (
            ErrorCode::BadPath,
            "LicketySync cannot use \".licketysync\" in this place: it is no folder, or belongs to \
             another user of this computer.",
            "Choose another place.",
        ),
        _ => (
            ErrorCode::BadPath,
            "LicketySync could not read this place or write in it.",
            "Check that its disk is not full and that you may save files there, or choose another \
             place.",
        ),
    };
    ApiError::in_words(code, message, fix)
}
