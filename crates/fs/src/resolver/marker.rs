// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What tells a folder's own hidden directory from any other directory of its
//! name (`threat-model.md` TM-35). Someone who can write in the folder can put
//! another there, and a disk that is not mounted leaves none.

use std::fmt;
use std::io::{self, ErrorKind, Read as _};
use std::ops::{Range, RangeInclusive};

use licketysync_engine::disk::Tag;
use licketysync_keys::FolderId;

use super::{Create, Dir, Kind, NewFile, Onto, OpenError, ResolveError, Root, sync_file, write_at};
use crate::name::Name;

/// The marker's name in the hidden directory.
const FILE: &str = "folder";

/// Its name until it is on the disk: a marker under its own name is a whole one,
/// also after a crash.
const UNFINISHED: &str = "folder.new";

/// A marker's length: its format, the folder's ID, the device's value, the
/// folder's own and the tag, the last four in hexadecimal, spaces between them
/// and a line end.
const LENGTH: u64 = 1 + 1 + 64 + 1 + 32 + 1 + 32 + 1 + 32 + 1;

/// Where in it the format is.
const FORMAT: Range<usize> = 0..2;

/// Where the device's value is, with the spaces around it.
const DEVICE_AT: Range<usize> = 66..100;

/// Where the folder's ID and its own value start.
#[cfg(unix)]
const FOLDER_AT: usize = 2;
#[cfg(unix)]
const OWN_AT: usize = 100;

/// What the file `folder` in the hidden directory holds but for its [`Tag`]: the
/// folder's ID, which others can know, and two values that only this device does.
#[derive(Clone, PartialEq, Eq)]
pub struct Marker {
    folder: FolderId,
    /// All that comes before the tag.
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
    /// the device's store, and shown to no one. `device` is there before any
    /// directory is [marked](Root::mark), and the same for all its folders: by it
    /// a marker whose folder was never stored is [known](Root::marked), and a
    /// [scan](mod@crate::scan) knows a hidden directory that someone gave another
    /// name, or moved into another folder. `own` is this folder's alone, so that
    /// who saw one folder's marker can make none for another.
    #[must_use]
    pub fn new(folder: FolderId, device: [u8; 16], own: [u8; 16]) -> Self {
        let [device, own] = [device, own].map(u128::from_be_bytes);
        let text = format!("1 {folder} {device:032x} {own:032x} ");
        Self { folder, text }
    }

    /// The whole marker with `tag`.
    fn with(&self, tag: Tag) -> String {
        format!("{}{:032x}\n", self.text, u128::from_be_bytes(tag.0))
    }

    /// The tag of the whole marker `found`, if it is this one's.
    fn tag_of(&self, found: &[u8]) -> Option<Tag> {
        let tag = found.strip_prefix(self.text.as_bytes())?;
        let tag = std::str::from_utf8(tag.strip_suffix(b"\n")?).ok()?;
        let tag = Tag(u128::from_str_radix(tag, 16).ok()?.to_be_bytes());
        // Only as it is written here: no capitals, no sign.
        (self.with(tag).as_bytes() == found).then_some(tag)
    }

    /// The marker in the hidden directory `dir`, if it has `device`'s value and is
    /// in a file of this user's.
    #[cfg(unix)]
    pub(super) fn of(dir: &Dir, device: [u8; 16]) -> Result<Option<Self>, ResolveError> {
        let Some(found) = Self::whole(dir)? else {
            return Ok(None);
        };
        let read = || {
            let text = |part: Range<usize>| std::str::from_utf8(found.get(part)?).ok();
            let mut folder = [0; 32];
            for (at, half) in [(FOLDER_AT, 0), (FOLDER_AT + 32, 16)] {
                let digits = u128::from_str_radix(text(at..at + 32)?, 16).ok()?;
                folder
                    .get_mut(half..half + 16)?
                    .copy_from_slice(&digits.to_be_bytes());
            }
            let own = u128::from_str_radix(text(OWN_AT..OWN_AT + 32)?, 16).ok()?;
            Some(Self::new(FolderId(folder), device, own.to_be_bytes()))
        };
        let Some(marker) = read() else {
            return Ok(None);
        };
        // Compares it as it is written, the device's value too.
        Ok(marker.tag(dir)?.map(|_| marker))
    }

    /// Whose marker this is.
    #[cfg(unix)]
    #[must_use]
    pub const fn folder(&self) -> FolderId {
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

    /// Whether `dir` holds nothing, or only a marker as a crash left it while it
    /// was made, of whatever folder: cut short, or with zeros that were never
    /// written over.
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
            let made = self.with(Tag::default());
            let mut both = found.iter().zip(made.as_bytes()).enumerate();
            both.all(|(at, (found, own))| {
                let is_digit = matches!(found, b'0'..=b'9' | b'a'..=b'f');
                let any_digit = !FORMAT.contains(&at) && own.is_ascii_hexdigit();
                found == own || *found == 0 || any_digit && is_digit
            })
        }))
    }

    /// The tag, if the hidden directory `dir` holds this marker, in a file of this
    /// user's. It proves nothing to someone who read this one while the hidden
    /// directory was open to others and may write a file of this user's: only the
    /// values keep others from making one. That the file has one name alone is
    /// not asked: a backup made of hard links would stop the folder.
    pub(super) fn tag(&self, dir: &Dir) -> Result<Option<Tag>, ResolveError> {
        match Self::whole(dir)?.and_then(|found| self.tag_of(&found)) {
            Some(tag) if dir.owns(&Self::name(dir)?)? => Ok(Some(tag)),
            _ => Ok(None),
        }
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
            && matches!(self.tag(dir), Ok(Some(_)))
        {
            let _ = dir.close(&name);
        }
    }

    /// Refuses the hidden directory `dir` unless this marker
    /// is [there](Marker::tag); with [`Create::Directories`], one that the
    /// marker may go in passes too: `true` when the marker is still to be written.
    /// Nothing is changed.
    pub(super) fn admits(&self, dir: &Dir, create: Create) -> Result<bool, OpenError> {
        if self.tag(dir).map_err(unread)?.is_some() {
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
            let unfinished = self.prepare(dir, Tag::default())?;
            dir.move_new(&unfinished, dir, &Self::name(dir)?, Onto::Hidden)?;
            dir.sync()
        };
        write().map_err(|e| match e {
            ResolveError::Io(e) => OpenError::Io(e),
            e => OpenError::Io(io::Error::other(e)),
        })
    }

    /// Removes what has the unfinished marker's name in `dir`, if anything has.
    fn clear(dir: &Dir, unfinished: &Name) -> Result<(), ResolveError> {
        // It is a file, if no one else could ever write here.
        match dir.stat(unfinished) {
            Ok(None) => Ok(()),
            Ok(Some(entry)) if entry.kind == Kind::Directory => dir.remove_dir(unfinished),
            Ok(Some(_)) | Err(ResolveError::Symlink | ResolveError::Special) => {
                dir.remove_file(unfinished)
            }
            Err(e) => Err(e),
        }
    }

    /// Removes the marker, whole or not, from the hidden directory `dir`, which
    /// must [admit](Marker::admits) it; `false`, with nothing changed, when `dir`
    /// holds anything else.
    #[cfg(unix)]
    pub(super) fn remove(dir: &Dir) -> Result<bool, ResolveError> {
        for name in dir.entries()? {
            let name = name?;
            if name != FILE.as_bytes() && name != UNFINISHED.as_bytes() {
                return Ok(false);
            }
        }
        Self::clear(dir, &Self::unfinished(dir)?)?;
        dir.remove_file(&Self::name(dir)?)?;
        Ok(true)
    }

    /// Puts the whole marker with `tag` in `dir`, on the disk under the name
    /// returned.
    fn prepare(&self, dir: &Dir, tag: Tag) -> Result<Name, ResolveError> {
        let unfinished = Self::unfinished(dir)?;
        Self::clear(dir, &unfinished)?;
        let NewFile { file, .. } = dir.create_file(&unfinished)?;
        write_at(&file, self.with(tag).as_bytes(), 0)?;
        sync_file(&file)?;
        // Some file systems on Windows move no file that is open.
        drop(file);
        Ok(unfinished)
    }

    /// Gives this marker in the hidden directory `dir` the tag `to`, if it has
    /// `from` or that already; whether it had. It is on the disk once this
    /// returns. After an error or a crash the marker has the old tag or the new,
    /// and this can be called again.
    fn change(&self, dir: &Dir, from: Tag, to: Tag) -> Result<bool, ResolveError> {
        match self.tag(dir)? {
            Some(tag) if tag == to => {}
            Some(tag) if tag == from => {
                let unfinished = self.prepare(dir, to)?;
                // A flush can take seconds. One put there between this look and
                // the move is lost.
                if self.tag(dir)? != Some(from) {
                    return Ok(false);
                }
                dir.move_over(&unfinished, &Self::name(dir)?)?;
            }
            _ => return Ok(false),
        }
        dir.sync()?;
        Ok(true)
    }
}

impl Root {
    /// The marker by which a hidden directory is known.
    pub(crate) const fn marker(&self) -> &Marker {
        &self.marker
    }

    /// The tag of this device's marker, if the hidden directory still holds it.
    ///
    /// # Errors
    /// As [`Root::hidden_dir`]'s, and the system's refusal.
    pub fn tag(&self) -> Result<Option<Tag>, ResolveError> {
        self.marker.tag(&self.hidden_dir()?)
    }

    /// Gives the marker the tag `to`, if it has `from`, or `to` already;
    /// with another, or gone, it is left as it is, and the answer is `false`. The
    /// change is on the disk once this returns. After an error or a crash the
    /// marker has the old tag or the new one, and the same call can be made
    /// again: so whoever keeps the tag writes `to` down beside the old one first.
    ///
    /// # Errors
    /// As [`Root::hidden_dir`]'s, and the system's refusal.
    pub fn change_tag(&self, from: Tag, to: Tag) -> Result<bool, ResolveError> {
        self.marker.change(&self.hidden_dir()?, from, to)
    }
}

// `cfg(test)` alone, as in resolver.rs.
#[cfg(test)]
mod tests;
