// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Files held: moved out of the way of a change, with a note of their path,
//! until the change is on the disk.

use std::io::{self, ErrorKind};

use licketysync_protocol::limits::MAX_PATH_BYTES;

use super::archive::{ArchiveDir, Filed};
use super::{
    DONE, HELD, NOTE, Now, Old, Staged, TMP, Versioning, WriteError, Writer, changed, check, same,
    taken,
};
use crate::name::{IndexPath, Name, NamePolicy};
use crate::resolver::{Dir, Entry, Identity, Kind, Onto, ResolveError, Time, sync_file, write_at};

/// A file moved out of the way.
#[derive(Debug)]
pub(super) struct Held {
    pub(super) dir: Dir,
    pub(super) file: Name,
    pub(super) note: Name,
    /// The note's name once the file is marked.
    pub(super) done: Name,
    /// The path it was at; for one whose note cannot be read, its held name.
    pub(super) origin: String,
    /// The time it goes to the archive under.
    pub(super) at: i64,
    /// Where in the archive it goes, once that is known.
    pub(super) to: Option<ArchiveDir>,
    /// What it was as it moved here.
    pub(super) was: Option<Entry>,
}

/// What a held file's note says: the path it was at, and [which
/// directory](which) that was in. A path holds no NUL, which parts the two.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Noted {
    pub(super) path: IndexPath,
    /// `None` where the system did not say.
    within: Option<String>,
}

/// The most bytes a note has besides its path: the NUL, and the numbers of
/// [`which`] at their longest.
const MAX_WITHIN: usize = 1 + 39 + 1 + 20 + 1 + 10;

/// The most bytes a note has.
pub(super) const MAX_NOTE: usize = MAX_PATH_BYTES + MAX_WITHIN;

/// Which directory `dir` is, for a note: its number and when it was made. No
/// device number, which can differ after a reboot; one on another device is
/// refused on the way to it.
fn which(dir: &Dir) -> Result<Option<String>, ResolveError> {
    let identity = dir.identity()?;
    Ok(identity.map(|Identity { id, born }| format!("{} {} {}", id.ino, born.secs, born.nanos)))
}

impl Noted {
    /// What the bytes of a note say, if they name a path that `policy` admits.
    pub(super) fn read(bytes: &[u8], policy: NamePolicy) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?;
        let (path, within) = match text.split_once('\0') {
            Some((path, within)) => (path, Some(within.to_owned())),
            None => (text, None),
        };
        let path = policy.index_path(path).ok()?;
        Some(Self { path, within })
    }

    /// The bytes of the note for `path`, whose last component is in `dir`.
    pub(super) fn write(path: &IndexPath, dir: &Dir) -> Result<Vec<u8>, ResolveError> {
        let mut text = path.as_str().to_owned();
        if let Some(within) = which(dir)? {
            text.push('\0');
            text.push_str(&within);
        }
        Ok(text.into_bytes())
    }

    /// Whether `dir` is the directory that the file was in, as far as the
    /// [system tells](Dir::identity): not when that is not known. On Windows,
    /// where someone could set the time to deceive this, a file's own list
    /// decides who may use it, whatever directory it is in.
    pub(super) fn was_in(&self, dir: &Dir) -> Result<bool, ResolveError> {
        Ok(self.within.is_some() && self.within == which(dir)?)
    }
}

/// What became of a held file, and whether that is on the disk.
pub(super) type Disposed = (Old, Result<(), ResolveError>);

impl Held {
    /// Removes the note, marked or not, once the file is elsewhere and only
    /// there: a move by a hard link can leave its old name, which the next
    /// recovery removes by the note. A note that stays without its file says
    /// nothing, and the next recovery removes it.
    pub(super) fn forget(&self) {
        if matches!(self.dir.stat(&self.file), Ok(None)) {
            let _ = self.dir.remove_file(&self.done);
            let _ = self.dir.remove_file(&self.note);
        }
    }

    /// Flushes the file's bytes, before the archive has it: nobody else may
    /// have, if a program saved it a moment ago. One that this user cannot
    /// read is archived as it is.
    pub(super) fn flush(&self) -> Result<(), WriteError> {
        if let Ok(Some(found)) = self.dir.stat(&self.file)
            && found.kind == Kind::File
            && let Ok(file) = self.dir.open_file(&self.file, &found)
        {
            sync_file(&file)?;
        }
        Ok(())
    }

    /// Flushes the move here; a directory must still be empty.
    fn arrived(&self, kind: Kind) -> Result<(), WriteError> {
        if kind == Kind::Directory && !self.dir.is_empty(&self.file)? {
            return Err(WriteError::NotEmpty);
        }
        Ok(self.dir.sync()?)
    }

    /// Whether this is a directory.
    fn holds_dir(&self) -> bool {
        matches!(self.dir.stat(&self.file), Ok(Some(e)) if e.kind == Kind::Directory)
    }

    /// Whether nothing was written to it here, as far as its size and time
    /// say, nor can be by a program that has it open, where that hides the time.
    fn untouched(&self) -> bool {
        if !self.dir.is_still(&self.file) {
            return false;
        }
        let now = self.dir.stat(&self.file);
        matches!((&self.was, now), (Some(was), Ok(Some(now))) if same(was, &now))
    }

    /// Marks the file as never to go back to its path, on the disk: the
    /// change it made way for is there. Else one replaced, or deleted for
    /// good, would come back when recovery finds the path empty. Where the
    /// note's new name is refused (a full disk), the note is removed, which
    /// says the same but for the path.
    pub(super) fn mark(&self) -> Result<(), WriteError> {
        let (dir, note) = (&self.dir, &self.note);
        if dir.move_new(note, dir, &self.done, Onto::Hidden).is_err() {
            dir.remove_file(note)?;
        }
        Ok(dir.sync()?)
    }

    /// Removes the marked file. Not flushed: a crash that undoes it leaves a
    /// file that goes to the archive.
    fn discard(&self) -> Result<(), WriteError> {
        self.dir.remove_file(&self.file)?;
        self.forget();
        Ok(())
    }
}

impl Writer {
    /// The names of the held file `number`, of its note and of its mark.
    pub(super) fn held_names(&self, number: u64) -> Result<(Name, Name, Name), ResolveError> {
        Ok((
            self.name(&format!("h{number}"))?,
            self.name(&format!("h{number}{NOTE}"))?,
            self.name(&format!("h{number}{DONE}"))?,
        ))
    }

    /// Refuses a change of `path` while an older file of it is held: were
    /// there two, a crash could bring the older one back. One whose note
    /// cannot be read may be this path's.
    pub(super) fn refuse_unsettled(&self, path: &IndexPath) -> Result<(), WriteError> {
        let dir = self.own(HELD)?;
        for number in self.held_numbers(&dir)?.0 {
            let (file, note, done) = self.held_names(number)?;
            if matches!(dir.stat(&file), Ok(None)) {
                continue;
            }
            match self.read_notes(&dir, &note, &done) {
                Ok((_, noted)) if noted.as_ref().map(|noted| &noted.path) != Some(path) => {}
                _ => return Err(WriteError::Unsettled),
            }
        }
        Ok(())
    }

    /// Moves `expect`, a file or an empty directory, at `name` in `dir` out of
    /// the way. Before anything moves, its note is on the disk, and the
    /// directory it will be archived in is made, so that a full disk is met
    /// here.
    pub(super) fn hold(
        &mut self,
        path: &IndexPath,
        (dir, name): (&Dir, &Name),
        expect: &Entry,
        versioning: Versioning,
        now: Time,
    ) -> Result<Held, WriteError> {
        self.refuse_unsettled(path)?;
        let to = match (expect.kind, versioning) {
            (Kind::File, Versioning::TrashCan) => Some(self.archive_dir(path.as_str())?),
            (Kind::File, Versioning::Off) => None,
            (Kind::Directory, _) if dir.is_empty(name)? => None,
            (Kind::Directory, _) => return Err(WriteError::NotEmpty),
        };
        let held = Held {
            to,
            was: Some(*expect),
            ..self.note(path, dir, now)?
        };
        let noted = held.dir.sync().map_err(WriteError::from);
        // Flushes leave time for a change. Seen here, by the change time, which
        // one of the group or list moves too, the file need not go back.
        let unchanged = noted.and_then(|()| check(dir, name, Some(expect)));
        if let Err(why) = unchanged {
            held.forget();
            return Err(why);
        }
        if let Err(e) = dir.move_new(name, &held.dir, &held.file, Onto::Hidden) {
            let why = match e {
                ResolveError::NotFound => changed(dir, name),
                e => e.into(),
            };
            // The move may have been made all the same.
            if matches!(held.dir.stat(&held.file), Ok(None)) {
                held.forget();
                return Err(why);
            }
            return Err(self.put_back(&held, dir, name, why));
        }
        // Whatever was at the name was moved; only what was expected stays.
        let why = match held.dir.stat(&held.file) {
            Ok(Some(found)) if same(&found, expect) => match held.arrived(found.kind) {
                Ok(()) => return Ok(held),
                Err(e) => e,
            },
            _ => WriteError::Changed(Now::Unknown),
        };
        Err(self.put_back(&held, dir, name, why))
    }

    /// Notes that the file at `path`, in `within`, is about to be held,
    /// under a number not in use. The note is written out of sight and moved
    /// into place as a file is put back: where the file system cannot do that,
    /// it is found here, before the file moves.
    pub(super) fn note(
        &mut self,
        path: &IndexPath,
        within: &Dir,
        now: Time,
    ) -> Result<Held, WriteError> {
        let text = Noted::write(path, within)?;
        let dir = self.own(HELD)?;
        let stage = self.stage()?;
        let written = write_at(&stage.file, &text, 0)
            .and_then(|()| sync_file(&stage.file))
            .map_err(WriteError::from)
            .and_then(|()| self.name_note(&stage, &dir));
        match written {
            Ok((file, note, done)) => Ok(Held {
                dir,
                file,
                note,
                done,
                origin: path.as_str().to_owned(),
                at: now.secs,
                to: None,
                was: None,
            }),
            Err(e) => {
                let _ = self.discard(stage);
                Err(e)
            }
        }
    }

    /// Moves a written note into `held`, and returns the names of its file,
    /// its own and its mark's.
    fn name_note(&mut self, stage: &Staged, held: &Dir) -> Result<(Name, Name, Name), WriteError> {
        let tmp = self.own(TMP)?;
        self.with_free_number(|writer, number| {
            let (file, note, done) = writer.held_names(number)?;
            for name in [&file, &done] {
                match held.stat(name) {
                    Ok(None) => {}
                    // It would be the same for every name.
                    Err(ResolveError::Io(e)) => return Err(ResolveError::Io(e)),
                    _ => return Err(io::Error::from(ErrorKind::AlreadyExists).into()),
                }
            }
            tmp.move_new(&stage.name, held, &note, Onto::Shared)?;
            Ok((file, note, done))
        })
    }

    /// Puts a held file back after `why`, which it returns. When another
    /// file has taken its place, it is archived, whatever the versioning:
    /// it may be a save the caller never saw.
    pub(super) fn put_back(
        &mut self,
        held: &Held,
        dir: &Dir,
        name: &Name,
        why: WriteError,
    ) -> WriteError {
        match held.dir.move_new(&held.file, dir, name, Onto::Shared) {
            Ok(()) => {
                if dir.sync().is_ok() {
                    held.forget();
                }
                match why {
                    WriteError::Changed(_) => changed(dir, name),
                    why => why,
                }
            }
            Err(e) if taken(&e) => {
                // Until what took the path is on the disk, a crash could
                // empty it. Then it is never to go back, not even once the
                // person deletes what took it. Still held if any of it fails,
                // and settled later.
                if dir.sync().is_ok() && held.mark().is_ok() {
                    let _ = self.give_up(held);
                }
                changed(dir, name)
            }
            Err(e) => WriteError::Stranded(Box::new(e.into())),
        }
    }

    /// Archives or removes a held file, as `versioning` says, once the
    /// change at its path is on the disk.
    pub(super) fn dispose(
        &mut self,
        held: &Held,
        versioning: Versioning,
    ) -> Result<Disposed, WriteError> {
        held.mark()?;
        if versioning == Versioning::Off && !held.holds_dir() && held.untouched() {
            return held.discard().map(|()| (Old::Removed, Ok(())));
        }
        Ok(match self.give_up(held)? {
            Some((to, flushed)) => (Old::Archived(to), flushed),
            None => (Old::Removed, Ok(())),
        })
    }

    /// Archives a held file, and says where; or removes a held directory. One
    /// that a program put something in since is archived whole.
    pub(super) fn give_up(&mut self, held: &Held) -> Result<Option<Filed>, WriteError> {
        if held.holds_dir() {
            match held.dir.remove_dir(&held.file) {
                Ok(()) => {
                    held.forget();
                    return Ok(None);
                }
                Err(ResolveError::Io(e)) if e.kind() == ErrorKind::DirectoryNotEmpty => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.archive(held).map(Some)
    }
}
