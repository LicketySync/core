// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What tells a folder's own hidden directory from any other directory of its
//! name (`threat-model.md` TM-35). Someone who can write in the folder can put
//! another there, and a disk that is not mounted leaves none.

use std::fmt;
use std::io::{self, ErrorKind, Read as _};
use std::ops::{Range, RangeInclusive};

use licketysync_keys::FolderId;

use super::{Create, Dir, Kind, NewFile, Onto, OpenError, ResolveError, Root, sync_file, write_at};
use crate::name::Name;

/// The marker's name in the hidden directory.
const FILE: &str = "folder";

/// Its name until it is on the disk: a marker under its own name is a whole one,
/// also after a crash.
const UNFINISHED: &str = "folder.new";

/// A marker's length: its format, the folder's ID, the device's value and the
/// folder's own, the last three in hexadecimal, spaces between them and a line
/// end.
const LENGTH: u64 = 1 + 1 + 64 + 1 + 32 + 1 + 32 + 1;

/// Where in it the format is.
const FORMAT: Range<usize> = 0..2;

/// Where the device's value is, with the spaces around it.
const DEVICE_AT: Range<usize> = 66..100;

/// What the file `folder` in the hidden directory holds: the folder's ID, which
/// others can know, and two values that only this device does.
#[derive(Clone, PartialEq, Eq)]
pub struct Marker {
    folder: FolderId,
    text: String,
}

/// Prints neither the folder's ID nor the values (TM-6).
impl fmt::Debug for Marker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Marker").finish_non_exhaustive()
    }
}

/// Why a hidden directory cannot be opened whose marker cannot be read.
fn unread(e: ResolveError) -> OpenError {
    match e {
        ResolveError::Io(e) => OpenError::Io(e),
        _ => OpenError::Unmarked,
    }
}

impl Marker {
    /// The marker of `folder` on this device. Both values are random, kept in
    /// the device's store before the directory is [marked](Root::mark), and shown
    /// to no one. `device` is the same for all its folders: by it a
    /// [scan](mod@crate::scan) knows a hidden directory that someone gave another
    /// name, or moved into another folder. `own` is this folder's alone, so that
    /// who saw one folder's marker can make none for another.
    #[must_use]
    pub fn new(folder: FolderId, device: [u8; 16], own: [u8; 16]) -> Self {
        let [device, own] = [device, own].map(u128::from_be_bytes);
        let text = format!("1 {folder} {device:032x} {own:032x}\n");
        Self { folder, text }
    }

    /// Whose marker this is.
    #[cfg(unix)]
    pub(crate) const fn folder(&self) -> FolderId {
        self.folder
    }

    fn name(dir: &Dir) -> Result<Name, ResolveError> {
        dir.policy.name(FILE).map_err(ResolveError::Unstorable)
    }

    fn unfinished(dir: &Dir) -> Result<Name, ResolveError> {
        dir.policy
            .name(UNFINISHED)
            .map_err(ResolveError::Unstorable)
    }

    /// What the file `name` in `dir` holds, if it is a regular one of such a
    /// `size`. One that changes meanwhile is an I/O error:
    /// [`ResolveError::Changed`] would say that of `dir`.
    fn read(
        dir: &Dir,
        name: &Name,
        size: &RangeInclusive<u64>,
    ) -> Result<Option<Vec<u8>>, ResolveError> {
        let entry = match dir.stat(name)? {
            Some(entry) if entry.kind == Kind::File && size.contains(&entry.size) => entry,
            _ => return Ok(None),
        };
        #[cfg(test)]
        super::fault::looked();
        let file = dir.open_file(name, &entry).map_err(|e| match e {
            ResolveError::Changed => ResolveError::Io(ErrorKind::ResourceBusy.into()),
            e => e,
        })?;
        let mut bytes = Vec::new();
        file.take(LENGTH).read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }

    /// The whole marker in `dir`, of whatever folder and device. Only what may
    /// pass is an error: what this user may not read is not this device's.
    fn whole(dir: &Dir) -> Result<Option<Vec<u8>>, ResolveError> {
        match Self::read(dir, &Self::name(dir)?, &(LENGTH..=LENGTH)) {
            Err(ResolveError::Io(e)) if e.kind() == ErrorKind::PermissionDenied => Ok(None),
            Err(ResolveError::Io(e)) => Err(e.into()),
            Err(_) => Ok(None),
            found => found,
        }
    }

    /// Refuses `dir` when it is a hidden directory that this device made, for
    /// this folder or another: it holds a marker with the device's value. A file
    /// of the marker's size that cannot be read now, as while a program writes it
    /// or has it open for itself, counts as one if no one else could have written
    /// it: else whoever may could keep a directory from being used. That such a
    /// file is gone never reads as the directory being gone.
    pub(super) fn refuse_hidden(&self, dir: &Dir) -> Result<(), ResolveError> {
        let found = match Self::whole(dir) {
            Err(_) if dir.is_open_to_others(&Self::name(dir)?)? => return Ok(()),
            found => found?,
        };
        let own = self.text.as_bytes();
        let same = |found: &[u8], part: Range<usize>| found.get(part.clone()) == own.get(part);
        if found.is_some_and(|found| same(&found, FORMAT) && same(&found, DEVICE_AT)) {
            return Err(ResolveError::HiddenDirectory);
        }
        Ok(())
    }

    /// Whether `dir` holds nothing, or only this marker as a crash left it:
    /// cut short, or with zeros that were never written over.
    fn may_go_in(&self, dir: &Dir) -> Result<bool, ResolveError> {
        let mut names = dir.entries()?;
        let Some(first) = names.next().transpose()? else {
            return Ok(true);
        };
        if first != UNFINISHED.as_bytes() || names.next().is_some() {
            return Ok(false);
        }
        let found = Self::read(dir, &Self::unfinished(dir)?, &(0..=LENGTH))?;
        Ok(found.is_some_and(|found| {
            let mut both = found.iter().zip(self.text.as_bytes());
            both.all(|(found, own)| found == own || *found == 0)
        }))
    }

    /// Whether the hidden directory `dir` holds this marker, in a file of this
    /// user's. It proves nothing to someone who read this one while the hidden
    /// directory was open to others and may write a file of this user's: only the
    /// values keep others from making one. That the file has one name alone is
    /// not asked: a backup made of hard links would stop the folder.
    pub(super) fn marks(&self, dir: &Dir) -> Result<bool, ResolveError> {
        let found = Self::whole(dir)?;
        Ok(found.is_some_and(|found| found == self.text.as_bytes())
            && dir.owns(&Self::name(dir)?)?)
    }

    /// Closes the marker in the hidden directory `dir` for good: a narrowing
    /// leaves each file as one that others could have written, but what this one
    /// says is compared. Nothing else is changed: another file put there could be
    /// a link to one of the person's. Where that fails, the next opening tries
    /// again.
    #[cfg(windows)]
    pub(super) fn close(&self, dir: &Dir) {
        if let Ok(name) = Self::name(dir)
            && matches!(dir.is_open_to_others(&name), Ok(true))
            && matches!(self.marks(dir), Ok(true))
        {
            let _ = dir.close(&name);
        }
    }

    /// Refuses the hidden directory `dir` unless this marker
    /// [marks](Marker::marks) it; with [`Create::Directories`], one that the
    /// marker may go in passes too: `true` when the marker is still to be written.
    /// Nothing is changed.
    pub(super) fn admits(&self, dir: &Dir, create: Create) -> Result<bool, OpenError> {
        if self.marks(dir).map_err(unread)? {
            return Ok(false);
        }
        if create == Create::Directories && self.may_go_in(dir).map_err(unread)? {
            return Ok(true);
        }
        Err(OpenError::Unmarked)
    }

    /// Writes the marker in the hidden directory `dir`, which
    /// [admits](Marker::admits) it and is this user's alone by now. It is on the
    /// disk once this returns.
    pub(super) fn write(&self, dir: &Dir) -> Result<(), OpenError> {
        let write = || {
            let unfinished = Self::unfinished(dir)?;
            if dir.stat(&unfinished)?.is_some() {
                dir.remove_file(&unfinished)?;
            }
            let NewFile { file, .. } = dir.create_file(&unfinished)?;
            write_at(&file, self.text.as_bytes(), 0)?;
            sync_file(&file)?;
            // Some file systems on Windows move no file that is open.
            drop(file);
            dir.move_new(&unfinished, dir, &Self::name(dir)?, Onto::Hidden)?;
            dir.sync()
        };
        write().map_err(|e| match e {
            ResolveError::Io(e) => OpenError::Io(e),
            e => OpenError::Io(io::Error::other(e)),
        })
    }
}

impl Root {
    /// The marker by which a hidden directory is known.
    pub(crate) const fn marker(&self) -> &Marker {
        &self.marker
    }

    /// Whether the hidden directory still holds this device's marker.
    #[cfg(unix)]
    pub(crate) fn is_marked(&self) -> Result<bool, ResolveError> {
        self.marker.marks(&self.hidden_dir()?)
    }
}

// `cfg(test)` alone, as in resolver.rs.
#[cfg(test)]
mod tests;
