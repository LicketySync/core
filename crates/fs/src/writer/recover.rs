// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a crash or an error leaves, and how it is cleared ([`Writer::open`],
//! [`Writer::settle`]). Whatever is found is untrusted.

use std::collections::BTreeSet;
use std::io::{ErrorKind, Read as _};

use licketysync_protocol::limits::MAX_PATH_BYTES;

use super::{
    ARCHIVE, Archived, DONE, HELD, Held, NOTE, Origin, Settled, Stuck, TMP, Why, WriteError,
    Writer, taken,
};
use crate::name::{IndexPath, Name};
use crate::resolver::{Create, Dir, Kind, Onto, ResolveError, Time};

/// The path that a readable note says, if there is one.
fn origin_of(path: Option<IndexPath>) -> Origin {
    path.map_or(Origin::None, Origin::Path)
}

impl Writer {
    /// The number and the name `raw` is, if this module made it: `letter`
    /// and a decimal number, written the one way.
    fn numbered(&self, raw: &[u8], letter: char) -> Option<(u64, Name)> {
        let text = std::str::from_utf8(raw).ok()?;
        let number = text.strip_prefix(letter)?.parse().ok()?;
        (format!("{letter}{number}") == text).then_some(())?;
        Some((number, self.name(text).ok()?))
    }

    /// Removes the staged files, and the staged directories, which are empty;
    /// how many names there this module did not make.
    pub(super) fn clear_staged(&self) -> Result<usize, WriteError> {
        let tmp = self.own(TMP)?;
        let mut unknown = 0;
        for raw in tmp.entries()? {
            let raw = raw?;
            let name = self.numbered(&raw, 't').map(|(_, name)| name);
            let kind = name.as_ref().map(|name| tmp.stat(name));
            match (name, kind) {
                (Some(name), Some(Ok(Some(e)))) if e.kind == Kind::File => {
                    tmp.remove_file(&name)?;
                }
                (Some(name), Some(Ok(Some(_)))) => match tmp.remove_dir(&name) {
                    Ok(()) => {}
                    Err(ResolveError::Io(e)) if e.kind() == ErrorKind::DirectoryNotEmpty => {
                        unknown += 1;
                    }
                    Err(e) => return Err(e.into()),
                },
                _ => unknown += 1,
            }
        }
        Ok(unknown)
    }

    /// Settles every held file, which only a crash or an error leaves: back
    /// to its path if nothing is there, its directory is, and it was not
    /// marked as replaced or deleted; else to the archive, under the time
    /// `now`: its retention starts when the person can first find it there.
    ///
    /// # Errors
    /// The refusal to open or list the directory of held files; one file's
    /// failure is in [`Settled::stuck`].
    pub fn settle(&mut self, now: Time) -> Result<Settled, WriteError> {
        let dir = self.own(HELD)?;
        let (numbers, unknown) = self.held_numbers(&dir)?;
        let mut settled = Settled {
            unknown,
            ..Settled::default()
        };
        // A later one has a higher number, in a later run too.
        if let Some(last) = numbers.last() {
            self.next = self.next.max(last.saturating_add(1));
        }
        // The newest first: it is the one to go back, if two have one path.
        for number in numbers.into_iter().rev() {
            let (file, note, done) = self.held_names(number)?;
            let mut stuck = |origin, error| {
                let held = file.as_str().to_owned();
                settled.stuck.push(Stuck {
                    held,
                    origin,
                    error,
                });
            };
            let (back, path) = match self.read_notes(&dir, &note, &done) {
                Ok(read) => read,
                // No file waits for it.
                Err(_) if matches!(dir.stat(&file), Ok(None)) => (false, None),
                Err(e) => {
                    stuck(Origin::Unknown, e);
                    continue;
                }
            };
            // Not `?`: what was settled so far must be told.
            let dir = match self.own(HELD) {
                Ok(dir) => dir,
                Err(e) => {
                    stuck(origin_of(path), e);
                    continue;
                }
            };
            let origin = path.as_ref().map_or(file.as_str(), IndexPath::as_str);
            let held = Held {
                dir,
                origin: origin.to_owned(),
                at: now.secs,
                file,
                note,
                done,
                to: None,
                was: None,
            };
            if let Err(e) = self.settle_one(&held, path.as_ref(), back, &mut settled) {
                settled.stuck.push(Stuck {
                    held: held.file.as_str().to_owned(),
                    origin: origin_of(path),
                    error: e,
                });
            }
        }
        Ok(settled)
    }

    /// The numbers in use in `held`, and how many names there this module did
    /// not make.
    pub(super) fn held_numbers(&self, dir: &Dir) -> Result<(BTreeSet<u64>, usize), WriteError> {
        let (mut numbers, mut unknown) = (BTreeSet::new(), 0);
        for raw in dir.entries()? {
            let raw = raw?;
            let stem = [NOTE, DONE]
                .iter()
                .find_map(|end| raw.strip_suffix(end.as_bytes()))
                .unwrap_or(&raw);
            match self.numbered(stem, 'h') {
                Some((number, _)) => {
                    numbers.insert(number);
                }
                None => unknown += 1,
            }
        }
        Ok((numbers, unknown))
    }

    /// Whether a held file may go back, and its path, by the first of its
    /// mark and its note that can be understood.
    pub(super) fn read_notes(
        &self,
        dir: &Dir,
        note: &Name,
        done: &Name,
    ) -> Result<(bool, Option<IndexPath>), WriteError> {
        let marked = self.read_note(dir, done)?;
        let noted = self.read_note(dir, note)?;
        Ok((marked.is_none(), marked.or(noted)))
    }

    /// Flushes the archive's directory for `origin`, as far as there is one.
    fn flush_archived(&self, origin: &str) -> Result<(), WriteError> {
        let Ok(mut dir) = self.own(ARCHIVE) else {
            return Ok(());
        };
        dir.sync()?;
        for component in origin.split('/') {
            match dir.child(&self.name(component)?, Create::No) {
                Ok(beneath) => dir = beneath,
                Err(_) => break,
            }
            dir.sync()?;
        }
        Ok(())
    }

    fn settle_one(
        &mut self,
        held: &Held,
        path: Option<&IndexPath>,
        back: bool,
        settled: &mut Settled,
    ) -> Result<(), WriteError> {
        let id = match held.dir.stat(&held.file) {
            // A note whose file went where it should, or never left. If a run
            // that crashed moved it, that may not be on the disk, at the
            // path, in the archive or here.
            Ok(None) => {
                if let Some(path) = path {
                    match self.root.parent(path, Create::No) {
                        Ok((dir, _)) => dir.sync()?,
                        Err(e @ (ResolveError::Io(_) | ResolveError::RootChanged)) => {
                            return Err(e.into());
                        }
                        Err(_) => {}
                    }
                }
                self.flush_archived(&held.origin)?;
                held.dir.sync()?;
                held.forget();
                return Ok(());
            }
            Ok(Some(found)) => Some(found.id),
            Err(ResolveError::Io(e)) => return Err(ResolveError::Io(e).into()),
            // A link or a special file that was at the path in the instant of
            // the move: it goes back like a file.
            Err(_) => None,
        };
        // What a file that did not go back is told apart by.
        let instead = |why| if back { why } else { Why::Finished };
        let mut why = Why::NoNote;
        if let Some(path) = path {
            // Until what took the path is on the disk, a crash could still
            // empty it, and the held file must be able to go back.
            let taken_there = |dir: &Dir| -> Result<Why, WriteError> {
                dir.sync()?;
                if back {
                    held.mark()?;
                }
                Ok(instead(Why::Taken))
            };
            why = match self.root.parent(path, Create::No) {
                Ok((dir, name)) => match dir.stat(&name) {
                    Ok(None) if back => {
                        // A newer one of this path, or of one that is not
                        // known, has yet to go back.
                        let this = Origin::Path(path.clone());
                        let newer = |s: &Stuck| s.origin == this || s.origin == Origin::Unknown;
                        if settled.stuck.iter().any(newer) {
                            return Err(WriteError::Unsettled);
                        }
                        match held.dir.move_new(&held.file, &dir, &name, Onto::Shared) {
                            Ok(()) => {
                                dir.sync()?;
                                held.forget();
                                settled.put_back.push(path.clone());
                                return Ok(());
                            }
                            // Another user's file, which would be stuck for good
                            // where only this user can reach it.
                            Err(ResolveError::OtherOwner) => Why::OtherOwner,
                            Err(e) if taken(&e) => taken_there(&dir)?,
                            Err(e) => return Err(e.into()),
                        }
                    }
                    // Marked, and its path is empty since.
                    Ok(None) => Why::Finished,
                    // One file under both names: a move cut short. The note
                    // goes last, so that a crash finds the same again.
                    Ok(Some(found)) if Some(found.id) == id => {
                        dir.sync()?;
                        held.dir.remove_file(&held.file)?;
                        held.dir.sync()?;
                        held.forget();
                        return Ok(());
                    }
                    Err(ResolveError::Io(e)) => return Err(ResolveError::Io(e).into()),
                    _ => taken_there(&dir)?,
                },
                // What is mounted there, or another folder, may be so for a
                // while only.
                Err(
                    e @ (ResolveError::Io(_)
                    | ResolveError::RootChanged
                    | ResolveError::OtherFileSystem
                    | ResolveError::NestedFolder),
                ) => return Err(e.into()),
                // The path leads nowhere now: its directory is gone, or it
                // goes through a link, say.
                Err(_) => instead(Why::NoDirectory),
            };
        }
        if let Some((to, _)) = self.give_up(held)? {
            settled.archived.push(Archived {
                path: path.cloned(),
                to,
                why,
            });
        }
        Ok(())
    }

    /// The path in the note `name`, if it is one of this user's: another's is
    /// not this module's, and would stop every change for good if only they
    /// can read it. An error means that it could not be read now, not that
    /// there is none.
    fn read_note(&self, dir: &Dir, name: &Name) -> Result<Option<IndexPath>, WriteError> {
        let longest = u64::try_from(MAX_PATH_BYTES).unwrap_or(u64::MAX);
        let entry = match dir.stat(name) {
            Ok(Some(entry)) if entry.kind == Kind::File && entry.size <= longest => entry,
            Err(ResolveError::Io(e)) => return Err(ResolveError::Io(e).into()),
            // Nothing, or nothing this module makes.
            _ => return Ok(None),
        };
        if !dir.is_ours(name)? {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        dir.open_file(name, &entry)?
            .take(longest)
            .read_to_end(&mut bytes)
            .map_err(ResolveError::Io)?;
        let path = std::str::from_utf8(&bytes).ok();
        Ok(path.and_then(|path| self.root.policy().index_path(path).ok()))
    }
}
