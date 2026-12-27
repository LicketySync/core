// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a crash or an error leaves, and how it is cleared ([`Writer::open`],
//! [`Writer::settle`]). Whatever is found is untrusted.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::ops::Bound;

use super::held::{MAX_NOTE, Noted};
use super::{
    ARCHIVE, Archived, DONE, HELD, Held, NOTE, Origin, Settled, Stuck, TMP, Why, WriteError,
    Writer, taken,
};
use crate::name::Name;
use crate::resolver::{Create, Dir, Kind, Onto, ResolveError, Time};

/// A held file: its names, and what its notes say of its return and its place.
#[derive(Clone)]
struct Found {
    file: Name,
    note: Name,
    done: Name,
    back: bool,
    noted: Option<Noted>,
}

/// The held files not settled, by number: what is known of each, if its notes
/// could be read, and how it is reported.
type Waiting = BTreeMap<u64, (Option<Found>, Stuck)>;

/// What became of one.
#[derive(PartialEq, Eq)]
enum Tried {
    Settled,
    /// Its note cannot be read, or a newer one of its path has to go first.
    Waits,
    Refused,
}

/// The path that a readable note says, if there is one.
fn origin_of(noted: Option<&Noted>) -> Origin {
    noted.map_or(Origin::None, |noted| Origin::Path(noted.path.clone()))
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

    /// Finds the staged files, and the staged directories, which are empty, for
    /// [`Writer::clear_left`]; how many names there this module did not make.
    pub(super) fn find_staged(&mut self) -> Result<usize, WriteError> {
        let tmp = self.own(TMP)?;
        let mut unknown = 0;
        for raw in tmp.entries()? {
            let raw = raw?;
            let name = self.numbered(&raw, 't').map(|(_, name)| name);
            let found = name.and_then(|name| Some((tmp.stat(&name).ok()??, name)));
            match found {
                Some((e, name)) if e.kind == Kind::File || tmp.is_empty(&name).unwrap_or(true) => {
                    self.left.push_back((name, Some(e.id)));
                }
                _ => unknown += 1,
            }
        }
        Ok(unknown)
    }

    /// Removes what [`Writer::find_staged`] found. The first that cannot be
    /// removed ends it, and is tried last the next time: each could wait for
    /// another program.
    fn clear_left(&mut self) {
        let Ok(tmp) = self.own(TMP) else { return };
        for _ in 0..self.left.len() {
            let Some((name, id)) = self.left.pop_front() else {
                return;
            };
            let removed = match tmp.stat(&name) {
                Ok(Some(e)) if id.is_some_and(|id| e.id != id) => Ok(()),
                Ok(Some(e)) if e.kind == Kind::File => tmp.remove_file(&name),
                Ok(Some(_)) => tmp.remove_dir(&name),
                Ok(None) => Ok(()),
                Err(e) => Err(e),
            };
            if removed.is_err() {
                self.left.push_back((name, id));
                return;
            }
        }
    }

    /// Settles every held file, which only a crash or an error leaves: back
    /// to its path if nothing is there, its directory is, and it was not marked
    /// as replaced or deleted; else to the archive, under the time `now`: its
    /// retention starts when the person can first find it there. Unless that is
    /// for certain the directory it was in, it goes back for this user alone, or
    /// to the archive if that cannot be.
    ///
    /// # Errors
    /// The refusal to open or list the directory of held files; one file's
    /// failure is in [`Settled::stuck`], and what an earlier run left staged and
    /// cannot be removed is counted in [`Settled::left`].
    pub fn settle(&mut self, now: Time) -> Result<Settled, WriteError> {
        self.clear_left();
        let dir = self.own(HELD)?;
        let (numbers, unknown) = self.held_numbers(&dir)?;
        // A later one has a higher number, in a later run too.
        if let Some(last) = numbers.last() {
            self.next = self.next.max(last.saturating_add(1));
        }
        let mut settled = Settled {
            unknown,
            left: self.left.len(),
            ..Settled::default()
        };
        let mut waiting = self.find_held(&dir, numbers)?;
        let mut before = std::mem::take(&mut self.refused);
        let known: BTreeSet<u64> = before.iter().copied().collect();
        // The newest first: it is the one to go back, if two have one path.
        let fresh = waiting
            .keys()
            .rev()
            .filter(|number| !known.contains(number));
        let fresh: Vec<u64> = fresh.copied().collect();
        let mut refused = Vec::new();
        for number in fresh {
            if self.try_one(number, &mut waiting, now, &mut settled) != Tried::Settled {
                refused.push(number);
            }
        }
        // Each refusal can cost a wait for another program: of the files refused
        // before, one more ends the tries.
        let (mut waits, mut ended) = (Vec::new(), false);
        while !ended && let Some(number) = before.pop_front() {
            match self.try_one(number, &mut waiting, now, &mut settled) {
                Tried::Settled => {}
                Tried::Waits => waits.push(number),
                Tried::Refused => {
                    refused.push(number);
                    ended = true;
                }
            }
        }
        // What they waited for may be settled by now.
        waits.sort_unstable_by(|a, b| b.cmp(a));
        waits.retain(|&number| {
            if ended {
                return true;
            }
            let tried = self.try_one(number, &mut waiting, now, &mut settled);
            ended = tried == Tried::Refused;
            tried != Tried::Settled
        });
        before.extend(waits);
        before.extend(refused);
        self.refused = before;
        settled.stuck = waiting
            .into_values()
            .rev()
            .map(|(_, stuck)| stuck)
            .collect();
        Ok(settled)
    }

    /// The held files `numbers`, each with what its notes say, and how it is
    /// reported if it stays.
    fn find_held(&self, dir: &Dir, numbers: BTreeSet<u64>) -> Result<Waiting, WriteError> {
        let mut waiting = Waiting::new();
        for number in numbers {
            let (file, note, done) = self.held_names(number)?;
            let read = match self.read_notes(dir, &note, &done) {
                // No file waits for it.
                Err(_) if matches!(dir.stat(&file), Ok(None)) => Ok((false, None)),
                read => read,
            };
            let held = file.as_str().to_owned();
            let (found, origin, error) = match read {
                Ok((back, noted)) => {
                    let origin = origin_of(noted.as_ref());
                    let found = Found {
                        file,
                        note,
                        done,
                        back,
                        noted,
                    };
                    (Some(found), origin, WriteError::Unsettled)
                }
                Err(e) => (None, Origin::Unknown, e),
            };
            let stuck = Stuck {
                held,
                origin,
                error,
            };
            waiting.insert(number, (found, stuck));
        }
        Ok(waiting)
    }

    /// Settles the held file `number` of those `waiting`, and takes it from them,
    /// or notes why not.
    fn try_one(
        &mut self,
        number: u64,
        waiting: &mut Waiting,
        now: Time,
        settled: &mut Settled,
    ) -> Tried {
        let Found {
            file,
            note,
            done,
            back,
            noted,
        } = match waiting.get(&number) {
            None => return Tried::Settled,
            Some((None, _)) => return Tried::Waits,
            Some((Some(found), _)) => found.clone(),
        };
        // Not `?`: what was settled so far must be told.
        let done = self.own(HELD).and_then(|dir| {
            let origin = noted.as_ref().map_or(file.as_str(), |n| n.path.as_str());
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
            let after = (Bound::Excluded(number), Bound::Unbounded);
            let newer = waiting.range(after).map(|(_, (_, stuck))| &stuck.origin);
            self.settle_one(&held, noted.as_ref(), back, newer, settled)
        });
        let Err(error) = done else {
            waiting.remove(&number);
            return Tried::Settled;
        };
        let tried = match error {
            WriteError::Unsettled => Tried::Waits,
            _ => Tried::Refused,
        };
        if let Some((_, stuck)) = waiting.get_mut(&number) {
            stuck.error = error;
        }
        tried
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

    /// Whether a held file may go back, and where it was, by the first of its
    /// mark and its note that can be understood.
    pub(super) fn read_notes(
        &self,
        dir: &Dir,
        note: &Name,
        done: &Name,
    ) -> Result<(bool, Option<Noted>), WriteError> {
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

    fn settle_one<'a>(
        &mut self,
        held: &Held,
        noted: Option<&Noted>,
        back: bool,
        mut newer: impl Iterator<Item = &'a Origin>,
        settled: &mut Settled,
    ) -> Result<(), WriteError> {
        let path = noted.map(|noted| &noted.path);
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
        if let Some(noted) = noted {
            let path = &noted.path;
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
                        if newer.any(|origin| *origin == this || *origin == Origin::Unknown) {
                            return Err(WriteError::Unsettled);
                        }
                        // None that waits for a newer one can be among them.
                        let could_not = |a: &&Archived| {
                            a.path.as_ref() == Some(path)
                                && matches!(a.why, Why::NoDirectory | Why::OtherOwner)
                        };
                        if let Some(newer) = settled.archived.iter().find(could_not) {
                            // It could not go back, and this one is older.
                            newer.why
                        } else if !noted.was_in(&dir)? && !held.dir.withdraw(&held.file)? {
                            // Whoever may use another directory of that name is
                            // not known to be who could use the file.
                            Why::NoDirectory
                        } else {
                            match held.dir.move_new(&held.file, &dir, &name, Onto::Shared) {
                                Ok(()) => {
                                    dir.sync()?;
                                    held.forget();
                                    settled.put_back.push(path.clone());
                                    return Ok(());
                                }
                                // Another user's file, which would be stuck for
                                // good where only this user can reach it.
                                Err(ResolveError::OtherOwner) => Why::OtherOwner,
                                Err(e) if taken(&e) => taken_there(&dir)?,
                                Err(e) => return Err(e.into()),
                            }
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
        let to = self.give_up(held)?.map(|(to, _)| to);
        // Of an empty directory, removed, only this has to be told: that nobody
        // deleted it.
        if to.is_some() || !matches!(why, Why::Finished | Why::Taken) {
            settled.archived.push(Archived {
                path: path.cloned(),
                to,
                why,
            });
        }
        Ok(())
    }

    /// What the note `name` says, if it is one of this user's: another's is
    /// not this module's, and would stop every change for good if only they
    /// can read it. An error means that it could not be read now, not that
    /// there is none.
    fn read_note(&self, dir: &Dir, name: &Name) -> Result<Option<Noted>, WriteError> {
        let longest = u64::try_from(MAX_NOTE).unwrap_or(u64::MAX);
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
        Ok(Noted::read(&bytes, self.root.policy()))
    }
}
