// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Changing a folder's files safely (`threat-model.md` TM-4, TM-35): a file
//! appears whole or not at all, nothing the caller did not expect is ever
//! replaced or removed, and what is replaced or deleted goes to the archive.
//!
//! A new file is written beneath the hidden directory ([`Writer::stage`]).
//! [`Writer::place`] then:
//! 1. checks that the path holds what the caller expects;
//! 2. gives the new file its mode, group and modification time, and flushes
//!    it;
//! 3. notes the path, looks at the old file again, its group and access
//!    control list too, and moves it, whatever it is by then, into the hidden
//!    directory (**held**), and looks once more: a file saved or shared anew
//!    in between stays or goes back, and the answer is [`WriteError::Changed`];
//! 4. checks, for what replaces no file, that its directory still passes on
//!    the same group and list, and moves the new file to the path, never over
//!    anything there;
//! 5. marks the old one as never to go back, and flushes its bytes and moves
//!    it to the archive ([`Versioning::TrashCan`]) or removes it
//!    ([`Versioning::Off`]).
//!
//! [`Writer::remove`] is steps 1, 3 and 5. Every step is flushed before one
//! that relies on it; a rename is taken to reach the disk whole, its old
//! name gone with its new one there. A directory gets its mode out of sight
//! too, and is then moved to its path.
//!
//! A file and an empty directory take each other's place in the same steps
//! ([`Writer::place`] and [`Writer::place_dir`]): the old one is held until
//! the new one is there. A directory that is not empty stays
//! ([`WriteError::NotEmpty`]), or goes back if something was put in it as it
//! was moved; an empty one is removed, never archived.
//!
//! **After a crash** the path holds the old file, the new one, or, between
//! steps 3 and 4, nothing, with the old file held. [`Writer::open`] recovers:
//! a held file goes back to its path if nothing is there, and to the archive
//! if something is, the file is marked or its directory is gone, so it is never
//! deleted (an empty directory is); a staged file is removed. A file that goes
//! back to another directory than it was in, or to one that cannot be told from
//! another, is this user's alone from then on. Only names this module makes are
//! touched. **Recovery must run before the folder is scanned or anything in
//! it reported**: a scan would read a path that is empty in between as a
//! deletion. A path has one held file at most: while an error leaves one,
//! the path takes no change ([`WriteError::Unsettled`]) until
//! [`Writer::settle`] succeeds, so that no older version comes back over a
//! newer one. A caller that crashes after a call returned `Ok`, before it
//! recorded that, finds the new state on the disk, and a deleted file never
//! back at its path.
//!
//! **While it is open**, a caller must call [`Writer::settle`] after
//! [`WriteError::Unsettled`], [`WriteError::NotFlushed`],
//! [`WriteError::Stranded`] and [`Old::Held`], and again after a while as long
//! as [`Settled::stuck`] names a file or [`Settled::left`] counts one: what
//! held it up may have passed.
//!
//! The hidden directory holds, for this module, in directories that are this
//! user's alone:
//! - `tmp/t<n>`: staged files, and directories not yet at their paths;
//! - `held/h<n>` and `held/h<n>.note`: a held file, and its path and which
//!   directory that was in; the note is `held/h<n>.old` once the file is marked;
//! - `archive/`: archived files in the directories they were in, under
//!   [names that carry the time](archived_at). One whose directory there
//!   cannot be made, since something else has the name, is at the archive's
//!   top.
//!
//! What remains:
//! - a program that has the old file open goes on writing to it in the
//!   archive, or to nothing once it is removed; so does one that writes to
//!   it by another hard link;
//! - a write into the old file as it moves or is held is noticed by its size
//!   and modification time, and the file kept; one that leaves both as they
//!   were, or comes in the instant before the removal, is lost with
//!   versioning off;
//! - rights taken from the old file through a descriptor or another hard link,
//!   or a change of what a directory passes on, in the instant between the last
//!   look and the new one's move do not reach the new one;
//! - where files move by hard links, another user's file may not go back
//!   ([`WriteError::Stranded`]) if something changes as it moves or is held, and
//!   is then archived ([`Why::OtherOwner`]);
//! - where the file system does not say when a directory was made, any file held
//!   at a crash is its owner's alone once it is back;
//! - on a file system with neither a no-replace rename nor hard links, no
//!   file can be placed ([`WriteError::NoSafeMove`]), rather than one be
//!   overwritten;
//! - a file system can refuse a mode, or keep none: [`Placed::entry`] has
//!   the mode the file got. Extended attributes are not carried over, but
//!   for a POSIX access control list (Linux). Where that cannot be, someone
//!   to whom the list gave less than to everyone else gets what they do;
//! - a file replaced in the instant before a crash, before its mark, comes
//!   back if the person deletes the new one before the next start, or if the
//!   system refuses the mark both ways ([`Old::Held`]);
//! - a deletion needs room for its note, so a disk with none left refuses
//!   it, with versioning off too;
//! - each file is flushed on its own: a new one takes 2 flushes, a replaced
//!   one 8, a deleted one 7 (with versioning off two less each), more where
//!   a directory is made or first used. Many at once could share them (hold
//!   all, flush `held/` once and each directory once, then archive all).
//!
//! On Windows an access control list takes the place of mode and group: a new
//! file gets the replaced one's, with its read-only, hidden and system marks,
//! or else what its directory passes on. A mode that gives nothing to the group
//! and to everyone else stands for a list there: a new file or directory with
//! one is this user's alone, and what is made in such a directory too. A rename
//! there never replaces anything, and is written through to the disk, as a
//! removal is: Windows does not say what a flushed directory promises. What
//! remains there:
//! - a file that another program holds open without letting others remove it
//!   can be neither replaced nor deleted until it is closed
//!   ([`WriteError::Io`]); one it does not let others write is archived without
//!   waiting until its last bytes are on the disk;
//! - nor can one whose program asked to be told before it is moved, and does not
//!   answer. Whoever may look at a file can do that. Each attempt then ends after
//!   about a second, more for a deep path (about 5 s for the deepest), with the
//!   same error, and the folder's other changes wait that long.
//!   When it is a new file, in the instant before it is placed, or an old one
//!   just as it moves out of the way, nothing is at the path until the program lets
//!   go ([`WriteError::Stranded`]);
//! - while a program has a directory open and lets others put nothing in it, as
//!   whoever may list it can, nothing is placed there, nor replaced or deleted.
//!   What was held already goes back once that program closes it. One that lets
//!   no one even list it keeps all beneath it from being reached, or the folder
//!   from opening when it is the root;
//! - a hidden directory that was open to others opens again only once no program
//!   keeps a file in it from getting its own list back;
//! - Windows need not show the time of a write until the program that made it
//!   closes the file. With versioning off, a file that a program has open to
//!   write, or that this user may not read, is therefore archived all the same;
//!   one written through memory that a program shares with it, after closing
//!   it, can still be lost;
//! - a program that runs may be moved but not removed: with versioning off, its
//!   deletion can fail until it ends;
//! - a file's list decides alone who may use it, whatever the directories above
//!   it say. So a file loses its own in the archive, but for one that has
//!   another name too, that is another user's, or whose list this user may not
//!   change; a crash or an error between the move there and that leaves it its
//!   list. One held while the hidden directory was open to others comes back as
//!   this user's alone;
//! - a file whose list has an entry of a kind that Windows does not document can
//!   be neither replaced nor deleted, and nothing is placed in a directory with
//!   such a list;
//! - the owner of a new file is this user, also where the old one's was
//!   another, or the administrators;
//! - other streams of the old file, its other marks, its compression, its
//!   encryption, its integrity label and what is audited of it are not carried
//!   over, nor does a new one get the compression or encryption of its
//!   directory;
//! - a short name that is not made as Windows makes them (`PROGRA~1`) is not
//!   known for one: one given by hand, or by a network's server.
//!
//! One writer at a time may be open on a folder: a second would settle and
//! remove what the first is working on. Who opens one holds the folder's lock
//! ([`Root::lock`]) on Unix; nothing here enforces it.

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::sync::Arc;

use crate::name::{IndexPath, Name};
use crate::resolver::{
    Create, Dir, Entry, FileId, Group, Identity, Kept, Kind, NewFile, Onto, ResolveError, Root,
    Time, describe, sync_file, write_at,
};

mod archive;
mod error;
mod held;
mod recover;
#[cfg(test)]
mod tests;

pub use archive::archived_at;
pub use error::{NotPlaced, Now, WriteError};
use error::{changed, no_free_name, not_flushed, taken};
use held::Held;

const TMP: &str = "tmp";
const HELD: &str = "held";
const ARCHIVE: &str = "archive";

/// What a note's name adds to its held file's.
const NOTE: &str = ".note";

/// The note's ending once its file must not go back to its path.
const DONE: &str = ".old";

/// Names tried before giving up on a free one: the files of one name that
/// the archive takes in one second, and the numbers one call passes over.
const MAX_TRIES: u32 = 10_000;

/// What becomes of a file that is replaced or deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Versioning {
    /// It goes to the archive.
    TrashCan,
    /// It is removed. One that a crash or an error left held is still put
    /// back or archived, and so is one that a program wrote to meanwhile.
    Off,
}

/// What a new file is given beside its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attributes {
    /// The record's permission bits; only `0o777` of them are used. `None`
    /// when it has none: those of the file it replaces, which may be its
    /// owner's alone, or the default of its directory's access control list or
    /// the system where nothing was. **`None` too
    /// when the record's mode is the one last placed here**: where the old
    /// file's group or list could not be kept, its group bits were withheld,
    /// and the same mode again would give them. Windows has no modes: one that
    /// gives nothing to the group and to everyone else makes the file this
    /// user's alone there, and any other changes nothing.
    pub mode: Option<u32>,
    /// The record's modification time.
    pub mtime: Time,
}

/// A file being written, out of sight. Dropped without [`Writer::place`] or
/// [`Writer::discard`], it stays until the folder's next [`Writer::open`].
#[derive(Debug)]
#[must_use]
pub struct Staged {
    name: Name,
    file: std::fs::File,
    id: FileId,
    /// The mode the system gives a new file.
    default: u32,
    /// Its flush failed: what was written may be lost although another flush
    /// succeeds, so it is never placed.
    spoiled: bool,
}

impl Staged {
    /// Writes `bytes` at `offset`; what is never written reads as zeros.
    ///
    /// # Errors
    /// [`WriteError::NoSpace`] and the system's other refusals. `bytes` must
    /// then be written again before the file is placed, or it be discarded.
    pub fn write_at(&self, bytes: &[u8], offset: u64) -> Result<(), WriteError> {
        Ok(write_at(&self.file, bytes, offset)?)
    }

    /// The file as it is in `tmp`, if it is still there.
    fn entry(&self, tmp: &Dir) -> Result<Entry, WriteError> {
        let found = tmp.stat(&self.name)?;
        found
            .filter(|e| e.kind == Kind::File && e.id == self.id && !self.spoiled)
            .ok_or(WriteError::StageChanged)
    }
}

/// Where the file that was at a path is now.
#[derive(Debug)]
pub enum Old {
    /// Nothing was there.
    None,
    /// In the archive, at this path beneath it.
    Archived(String),
    /// Removed: a file with versioning off, or an empty directory.
    Removed,
    /// Still held, because of this: safe, and [`Writer::settle`] archives it.
    Held(WriteError),
}

/// A file placed.
#[derive(Debug)]
pub struct Placed {
    /// The file at the path. When another program changed it at once, the
    /// file as it was placed, so that a scan sees the change.
    pub entry: Entry,
    /// What became of the file it replaced.
    pub old: Old,
}

/// Why [`Writer::settle`] archived a file rather than put it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// It was replaced or deleted, as asked: only its archiving was left.
    Finished,
    /// Something else has its path.
    Taken,
    /// The directory it was in is gone, or not to be used now; or it may be
    /// another, and the file could not be made this user's alone. Its path is
    /// empty, and that is **no deletion** by the person, unless a file has the
    /// directory's place.
    NoDirectory,
    /// It is another user's, which this file system does not let go back. Its
    /// path is empty, and that is **no deletion** by the person.
    OtherOwner,
    /// There is no note that says where it was, or others could have written
    /// it. A path may be empty for it, and that is **no deletion** by the
    /// person.
    NoNote,
}

/// A file that [`Writer::settle`] archived, or an empty directory that it
/// removed though nobody deleted it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Archived {
    /// The path it was at, when its note could be read.
    pub path: Option<IndexPath>,
    /// Where it is beneath the archive; `None` for an empty directory, which is
    /// removed instead.
    pub to: Option<String>,
    /// Why it did not go back.
    pub why: Why,
}

/// The path a file that is still held was at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// This one.
    Path(IndexPath),
    /// Its note cannot be read now, so it may be any. Until the note is
    /// repaired or removed, no path takes a change
    /// ([`WriteError::Unsettled`]).
    Unknown,
    /// Nothing notes it, and it is not to go back: no path is in doubt. A note
    /// that says no path, or that is another user's, is none.
    None,
}

/// A file that [`Writer::settle`] left held.
#[derive(Debug)]
pub struct Stuck {
    /// Its name in `.licketysync/held/`, for the person to find it; its note
    /// has the same name and `.note`, or `.old`.
    pub held: String,
    /// The path it was at.
    pub origin: Origin,
    /// Why it is still held.
    pub error: WriteError,
}

/// What [`Writer::settle`] did with the files it found held.
#[derive(Debug, Default)]
pub struct Settled {
    /// Put back at their paths, which were empty.
    pub put_back: Vec<IndexPath>,
    /// Archived.
    pub archived: Vec<Archived>,
    /// Still held. A path here must not be read as deleted, nor, while one is
    /// [`Origin::Unknown`], any path.
    pub stuck: Vec<Stuck>,
    /// Names in this module's directories that it did not make, left alone.
    pub unknown: usize,
    /// Staged files and directories that nothing will place and that could not be
    /// removed yet, as while another program has one open. They are out of the
    /// way of everything.
    pub left: usize,
}

/// Whether two looks saw one file or directory, unchanged, whatever its name:
/// a rename changes the change time, and a hard link the number of links. Nor
/// does the time it was made count, which a system may tell once and not again.
fn same(a: &Entry, b: &Entry) -> bool {
    let renamed = Entry {
        ctime: a.ctime,
        nlink: a.nlink,
        born: a.born,
        ..*b
    };
    a.still(&renamed)
}

/// Whether `name` in `dir` is what the caller expects, `expect` or nothing;
/// and the group and list for a file there: those the file there has, or a new
/// one's.
fn check(dir: &Dir, name: &Name, expect: Option<&Entry>) -> Result<Group, WriteError> {
    match (dir.look(name)?, expect) {
        (None, None) => Ok(dir.group_for_new()?),
        (Some((found, group)), Some(expect)) if expect.still(&found) => match found.kind {
            Kind::File => Ok(group),
            Kind::Directory => Ok(dir.group_for_new()?),
        },
        (Some((found, _)), _) => Err(WriteError::Changed(Now::Here(found))),
        (None, _) => Err(WriteError::Changed(Now::Nothing)),
    }
}

/// Refuses to place what was given `group` at `name` in `dir` once that is out
/// of date: `old`, the file it replaces and where that is now, changed or has
/// another group or list; or, with no `old`, `dir` now passes on others.
fn still_given(
    group: &Group,
    (dir, name): (&Dir, &Name),
    old: Option<(&Entry, &Dir, &Name)>,
) -> Result<(), WriteError> {
    let now = match old {
        Some((was, dir, name)) => (dir.look(name)?)
            .filter(|(now, _)| same(was, now))
            .map(|(_, group)| group),
        None => Some(dir.group_for_new()?),
    };
    if now.as_ref() == Some(group) {
        Ok(())
    } else {
        Err(changed(dir, name))
    }
}

/// Changes a folder's files. One at a time may be open on a folder.
#[derive(Debug)]
pub struct Writer {
    root: Arc<Root>,
    /// The next number to name a staged or held file by.
    next: u64,
    /// The archived names of the second `numbered_at` that more than one file
    /// got, and the last number of each: many thousands would each search from
    /// 1 otherwise.
    numbered: HashMap<String, u32>,
    numbered_at: i64,
    flushed: Flushed,
    /// The directories that this change made on the way to its path, the
    /// outermost first. Those of an earlier one may be a person's by now.
    made: Vec<IndexPath>,
    /// What an earlier run or a failed change left staged and is still to be
    /// removed. No name here is given out while its file is there.
    left: VecDeque<(Name, Option<FileId>)>,
    /// The numbers of the held files that [`Writer::settle`] could not settle,
    /// the next to try first.
    refused: VecDeque<u64>,
}

/// The directories known to be on the disk at their names, those of the
/// archive among them, by the directory each is in and its name. One that a
/// killed run or another program made may not be, so each is flushed at its
/// first use; and again if another directory has the name, or if the system
/// does not tell two apart.
#[derive(Debug, Default)]
struct Flushed(HashMap<(FileId, String), Identity>);

impl Flushed {
    /// How many are remembered: past that all are forgotten, which costs
    /// flushes only. A peer's records choose the paths.
    const MOST: usize = 1024;

    /// Flushes `above`, which holds `there` at `name`, unless that is known to
    /// be on the disk, as one just made is.
    fn first_use(
        &mut self,
        above: &Dir,
        name: &str,
        there: &Dir,
        made: bool,
    ) -> Result<(), ResolveError> {
        let (Some(above_is), Some(is)) = (above.identity()?, there.identity()?) else {
            return if made { Ok(()) } else { above.sync() };
        };
        let at = (above_is.id, name.to_owned());
        if self.0.get(&at) == Some(&is) {
            return Ok(());
        }
        if !made {
            above.sync()?;
        }
        if self.0.len() >= Self::MOST {
            self.0.clear();
        }
        self.0.insert(at, is);
        Ok(())
    }
}

/// [`Dir::keep`], but nothing where this user may put no file in `dir`, if the
/// change is `possible` all the same.
fn keep(dir: &Dir, possible: bool) -> Result<Option<Kept>, ResolveError> {
    match dir.keep() {
        Err(ResolveError::Io(e)) if possible && e.kind() == ErrorKind::PermissionDenied => Ok(None),
        kept => kept.map(Some),
    }
}

impl Writer {
    /// The writer of the folder at `root`, after recovering from a crash:
    /// staged files are removed, and held ones settled as
    /// [`Writer::settle`] does under the time `now`.
    ///
    /// # Errors
    /// The refusal to open, flush or list the hidden directory's own
    /// directories. A staged file that cannot be removed is none
    /// ([`Settled::left`]): any program that has it open could keep the folder
    /// shut.
    pub fn open(root: Arc<Root>, now: Time) -> Result<(Self, Settled), WriteError> {
        let mut writer = Self {
            root,
            next: 0,
            numbered: HashMap::new(),
            numbered_at: 0,
            flushed: Flushed::default(),
            made: Vec::new(),
            left: VecDeque::new(),
            refused: VecDeque::new(),
        };
        writer.flush_own()?;
        // First: its refusal must not hide what was settled.
        let unknown = writer.find_staged()?;
        let mut settled = writer.settle(now)?;
        settled.unknown += unknown;
        Ok((writer, settled))
    }

    /// The folder's root.
    #[must_use]
    pub fn root(&self) -> &Root {
        &self.root
    }

    /// One of this module's directories in the hidden directory, made when
    /// missing.
    fn own(&self, name: &str) -> Result<Dir, WriteError> {
        let name = self.name(name)?;
        Ok(self.root.hidden_dir()?.child(&name, Create::Directories)?)
    }

    /// Flushes the hidden directory and its own, which may be a killed run's
    /// that never was: a held file would be lost with its directory.
    fn flush_own(&self) -> Result<(), WriteError> {
        self.own(TMP)?;
        self.own(HELD)?;
        // Not needed where nothing is archived; else its use says why.
        let _ = self.own(ARCHIVE);
        self.root.hidden_dir()?.sync()?;
        Ok(self.root.top()?.sync()?)
    }

    /// The next number, for a staged or held file. After the last one there
    /// is, which only a planted name can lead to, those free from 0.
    fn number(&mut self) -> u64 {
        let number = self.next;
        self.next = number.checked_add(1).unwrap_or(0);
        number
    }

    fn name(&self, name: &str) -> Result<Name, ResolveError> {
        let name = self.root.policy().name(name);
        name.map_err(ResolveError::Unstorable)
    }

    /// What `make` makes under the first number whose name is free.
    fn with_free_number<T>(
        &mut self,
        make: impl Fn(&Self, u64) -> Result<T, ResolveError>,
    ) -> Result<T, WriteError> {
        for _ in 0..MAX_TRIES {
            let number = self.number();
            match make(self, number) {
                Err(e) if taken(&e) => {}
                found => return Ok(found?),
            }
        }
        Err(no_free_name())
    }

    /// Starts a file, out of sight.
    ///
    /// # Errors
    /// The system's refusal to make it.
    pub fn stage(&mut self) -> Result<Staged, WriteError> {
        let dir = self.own(TMP)?;
        self.with_free_number(|writer, number| {
            let name = writer.name(&format!("t{number}"))?;
            let NewFile { file, id, mode } = dir.create_file(&name)?;
            Ok(Staged {
                name,
                file,
                id,
                default: mode,
                spoiled: false,
            })
        })
    }

    /// Removes a staged file that will not be placed.
    ///
    /// # Errors
    /// The system's refusal; [`Writer::settle`] tries again then.
    pub fn discard(&mut self, staged: Staged) -> Result<(), WriteError> {
        let Staged { name, file, id, .. } = staged;
        // Some file systems on Windows remove no file that is open.
        drop(file);
        let removed = self.own(TMP).and_then(|tmp| Ok(tmp.remove_file(&name)?));
        removed.inspect_err(|_| self.left.push_back((name, Some(id))))
    }

    /// Removes a staged directory, if it was not placed.
    fn discard_dir(&mut self, tmp: &Dir, (name, kept): (Name, Kept)) {
        #[cfg_attr(unix, expect(clippy::drop_non_drop, reason = "holds nothing there"))]
        drop(kept);
        let there = tmp.stat(&name);
        if !matches!(there, Ok(None)) && tmp.remove_dir(&name).is_err() {
            let id = there.ok().flatten().map(|there| there.id);
            self.left.push_back((name, id));
        }
    }

    /// Puts the staged file at `path` with `attributes`, if the path holds
    /// `expect`, a file or an empty directory, or nothing when that is
    /// `None`; only then are the directories on the way made, with the
    /// system's default mode (one that has a mode of its own must be made by
    /// [`Writer::make_dir`] first, or it is open to others until then). The
    /// old file goes where `versioning` says, under the time `now`.
    ///
    /// The new file gets the old one's group, or the one the system gives a
    /// file made there; where it cannot, that group and everyone else get
    /// only the permission bits that both had, since each now has members of
    /// the other. On Linux it gets the old one's access control list, or the
    /// one that the directory passes on to a file made there; the mode's group
    /// bits then are the list's mask, as `chmod` makes them. Where the old
    /// one's cannot be read or given, the group gets nothing; where the
    /// directory's cannot, or the list's group, only its owner gets anything.
    /// An error that may pass, such as a full disk, is returned instead.
    ///
    /// # Errors
    /// See [`WriteError`]; the staged file comes back with it, to place again,
    /// unless [`NotPlaced::staged`] says otherwise.
    pub fn place(
        &mut self,
        path: &IndexPath,
        staged: Staged,
        attributes: Attributes,
        expect: Option<&Entry>,
        versioning: Versioning,
        now: Time,
    ) -> Result<Placed, Box<NotPlaced>> {
        let mut staged = staged;
        self.made.clear();
        self.try_place(path, &mut staged, attributes, expect, versioning, now)
            .map_err(|error| {
                self.unmake();
                let free =
                    !matches!(error, WriteError::NotFlushed(_)) && self.unplaced(path, &staged);
                let staged = free.then_some(staged);
                Box::new(NotPlaced { error, staged })
            })
    }

    /// Whether a staged file is certainly not at `path`, nor anywhere but in
    /// `tmp`: a move that failed halfway can have given it both names, and what
    /// is written to it then changes the file that the person sees.
    fn unplaced(&self, path: &IndexPath, staged: &Staged) -> bool {
        let there = self.own(TMP).and_then(|tmp| staged.entry(&tmp));
        let at_path = self.root.parent(path, Create::No);
        // Some file systems count no links, and say 0.
        there.is_ok_and(|e| e.nlink <= 1)
            && match at_path.and_then(|(dir, name)| dir.stat(&name)) {
                Ok(found) => found.is_none_or(|e| e.id != staged.id),
                Err(ResolveError::Io(_)) => false,
                // Nothing that this module could have placed.
                Err(_) => true,
            }
    }

    fn try_place(
        &mut self,
        path: &IndexPath,
        staged: &mut Staged,
        attributes: Attributes,
        expect: Option<&Entry>,
        versioning: Versioning,
        now: Time,
    ) -> Result<Placed, WriteError> {
        let tmp = self.own(TMP)?;
        staged.entry(&tmp)?;
        // With a file expected, its directory is there or the person removed
        // it, which must stay seen.
        let create = match expect {
            Some(_) => Create::No,
            None => Create::Directories,
        };
        let (dir, name) = self.parent(path, create)?;
        let group = check(&dir, &name, expect)?;
        let old_file = expect.filter(|old| old.kind == Kind::File);
        let mode = attributes.mode.or(old_file.and_then(Entry::permissions));
        describe(&staged.file, mode, staged.default, &group, attributes.mtime)?;
        if let Err(e) = sync_file(&staged.file) {
            staged.spoiled = true;
            if tmp.remove_file(&staged.name).is_err() {
                self.left.push_back((staged.name.clone(), Some(staged.id)));
            }
            return Err(e.into());
        }
        let whole = staged.entry(&tmp)?;
        let new = (&tmp, &staged.name, whole, &group);
        self.exchange(new, path, (&dir, &name), expect, versioning, now)
    }

    /// Puts a new directory at `path` with the permission bits `mode`, as
    /// [`Writer::make_dir`] does, if the path holds the file `expect`, which
    /// goes where `versioning` says, or nothing when that is `None`. Where
    /// `expect` is a directory, that one stays and gets `mode`, if it is
    /// given; on Windows it keeps its list.
    ///
    /// # Errors
    /// See [`WriteError`].
    pub fn place_dir(
        &mut self,
        path: &IndexPath,
        mode: Option<u32>,
        expect: Option<&Entry>,
        versioning: Versioning,
        now: Time,
    ) -> Result<Placed, WriteError> {
        self.made.clear();
        let placed = self.try_place_dir(path, mode, expect, versioning, now);
        if placed.is_err() {
            self.unmake();
        }
        placed
    }

    fn try_place_dir(
        &mut self,
        path: &IndexPath,
        mode: Option<u32>,
        expect: Option<&Entry>,
        versioning: Versioning,
        now: Time,
    ) -> Result<Placed, WriteError> {
        let create = match expect {
            Some(_) => Create::No,
            None => Create::Directories,
        };
        let (dir, name) = self.parent(path, create)?;
        check(&dir, &name, expect)?;
        if let Some(there) = expect.filter(|old| old.kind == Kind::Directory) {
            dir.refuse_nested(&name, self.root.marker())?;
            let entry = match mode {
                Some(mode) => self.set_dir_mode(path, there, mode)?,
                None => *there,
            };
            // An earlier call that made it may have failed here.
            dir.sync().map_err(not_flushed)?;
            let old = Old::None;
            return Ok(Placed { entry, old });
        }
        let tmp = self.own(TMP)?;
        let group = dir.group_for_new()?;
        let staged = self.stage_dir(&tmp, mode, &group)?;
        let placed = match tmp.stat(&staged.0) {
            Ok(Some(whole)) => {
                let new = (&tmp, &staged.0, whole, &group);
                self.exchange(new, path, (&dir, &name), expect, versioning, now)
            }
            Ok(None) => Err(WriteError::StageChanged),
            Err(e) => Err(e.into()),
        };
        if placed.is_err() {
            // Gone if it was placed.
            self.discard_dir(&tmp, staged);
        }
        placed
    }

    /// Steps 3 to 5 of the module's documentation: the staged `new`, whole,
    /// flushed and given the group and list with it, takes the place of
    /// `expect` at `name` in `dir`.
    fn exchange(
        &mut self,
        (tmp, staged, whole, group): (&Dir, &Name, Entry, &Group),
        path: &IndexPath,
        (dir, name): (&Dir, &Name),
        expect: Option<&Entry>,
        versioning: Versioning,
        now: Time,
    ) -> Result<Placed, WriteError> {
        if expect.is_none() {
            self.refuse_unsettled(path)?;
        }
        // Found here, before the old one moves: else neither the new one nor the
        // old one could be put at the path.
        let _kept = keep(dir, expect.is_none())?;
        // Only a file that takes a file's place has its group and list.
        let both_files = |old: &&Entry| old.kind == Kind::File && whole.kind == Kind::File;
        let old = expect.filter(both_files);
        let still =
            |at: &Dir, file: &Name| still_given(group, (dir, name), old.map(|old| (old, at, file)));
        let held = expect
            .map(|expect| self.hold(path, (dir, name), expect, versioning, now))
            .transpose()?;
        let again = match &held {
            Some(held) => still(&held.dir, &held.file),
            None => still(dir, name),
        };
        let there = || matches!(dir.stat(name), Ok(Some(found)) if found.id == whole.id);
        let moved = again.and_then(|()| match tmp.move_new(staged, dir, name, Onto::Shared) {
            Err(_) if there() => Ok(()),
            Err(e) if taken(&e) => Err(changed(dir, name)),
            moved => Ok(moved?),
        });
        if let Err(e) = moved {
            return Err(match held {
                Some(held) => self.put_back(&held, dir, name, e),
                None => e,
            });
        }
        let entry = match dir.stat(name) {
            Ok(Some(found)) if same(&found, &whole) => found,
            _ => whole,
        };
        // A crash could still undo the move: until it is on the disk, the
        // old one stays held, to go back if the path is empty then.
        dir.sync().map_err(not_flushed)?;
        let old = match held {
            // Not on the disk, it is held after a crash, and settled then.
            Some(held) => self
                .dispose(&held, versioning)
                .map_or_else(Old::Held, |(old, _)| old),
            None => Old::None,
        };
        Ok(Placed { entry, old })
    }

    /// The directory that holds `path`'s last component, and that component;
    /// [`WriteError::Changed`] when a directory on the way is gone. What is
    /// made in a directory is lost with it, so where some may be made, all on
    /// the way are on the disk.
    fn parent(&mut self, path: &IndexPath, create: Create) -> Result<(Dir, Name), WriteError> {
        self.made.clear();
        let found = match create {
            Create::No => self.root.parent(path, create),
            Create::Directories => {
                let mut way = String::new();
                self.root.walk(path, create, |above, name, there, made| {
                    way.push_str(name);
                    if made {
                        self.made.extend(self.root.policy().index_path(&way));
                    }
                    way.push('/');
                    self.flushed.first_use(above, name, there, made)
                })
            }
        };
        found.map_err(|e| match e {
            ResolveError::NotFound => WriteError::Changed(Now::Nothing),
            e => e.into(),
        })
    }

    /// Takes away the directories made on the way of a change that failed, so
    /// that they are not taken for a person's. One with something in it stays.
    fn unmake(&mut self) {
        for path in std::mem::take(&mut self.made).iter().rev() {
            if self.remove_dir(path).is_err() {
                break;
            }
        }
    }

    /// Waits until what is at `path`, or that nothing is, is so on the disk
    /// too: the names in the directory that holds it, or would, and those of
    /// the directories on the way.
    ///
    /// # Errors
    /// The first refusal on the way, or of a flush.
    #[cfg(unix)]
    pub(crate) fn sync_names(&mut self, path: &IndexPath) -> Result<(), ResolveError> {
        let mut at = path.clone();
        loop {
            let mut reached = 0;
            let found = self.root.walk(&at, Create::No, |above, name, there, made| {
                reached += 1;
                self.flushed.first_use(above, name, there, made)
            });
            match found {
                Ok((dir, _)) => return dir.sync(),
                // The one that is missing, or a file, is a name in the last
                // directory there is.
                Err(ResolveError::NotFound | ResolveError::NotADirectory) => {
                    let there: Vec<&str> = at.names().take(reached + 1).collect();
                    let there = self.root.policy().index_path(&there.join("/"));
                    at = there.map_err(ResolveError::Unstorable)?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Removes the file `expect` from `path`: it goes where `versioning`
    /// says, under the time `now`.
    ///
    /// # Errors
    /// See [`WriteError`].
    pub fn remove(
        &mut self,
        path: &IndexPath,
        expect: &Entry,
        versioning: Versioning,
        now: Time,
    ) -> Result<Old, WriteError> {
        let (dir, name) = self.parent(path, Create::No)?;
        check(&dir, &name, Some(expect))?;
        if expect.kind != Kind::File {
            return Err(changed(&dir, &name));
        }
        // The file could not go back if the change failed. Where this user may
        // only remove files, it could not either way.
        let _kept = keep(&dir, true)?;
        let held = self.hold(path, (&dir, &name), expect, versioning, now)?;
        let disposed = dir
            .sync()
            .map_err(WriteError::from)
            .and_then(|()| self.dispose(&held, versioning));
        match disposed {
            Ok((old, flushed)) => flushed.map(|()| old).map_err(not_flushed),
            Err(e) => Err(self.put_back(&held, &dir, &name, e)),
        }
    }

    /// Makes the directory `path`, and those on the way, with the permission
    /// bits `mode` (its owner's are always set, so that it can be filled) and
    /// the group and access control list the system gives one made there. It appears at its path
    /// with them; on Windows a `mode` that gives nothing to the group and to
    /// everyone else makes it, and what is made in it, this user's alone. A
    /// directory already there stays as it is
    /// ([`Writer::set_dir_mode`] changes it).
    ///
    /// # Errors
    /// [`WriteError::Changed`] when a file is there; see [`WriteError`].
    pub fn make_dir(&mut self, path: &IndexPath, mode: Option<u32>) -> Result<Entry, WriteError> {
        let (dir, name) = self.parent(path, Create::Directories)?;
        if dir.stat(&name)?.is_none() {
            self.refuse_unsettled(path)?;
            let tmp = self.own(TMP)?;
            let group = dir.group_for_new()?;
            let staged = self.stage_dir(&tmp, mode, &group)?;
            let moved = still_given(&group, (&dir, &name), None)
                .and_then(|()| Ok(tmp.move_new(&staged.0, &dir, &name, Onto::Shared)?));
            if let Err(e) = moved {
                self.discard_dir(&tmp, staged);
                if dir.stat(&name)?.is_none() {
                    return Err(e);
                }
            }
        }
        // One already there too: an earlier call may have failed here.
        dir.sync().map_err(not_flushed)?;
        match dir.stat(&name)? {
            Some(found) if found.kind == Kind::Directory => {
                dir.refuse_nested(&name, self.root.marker())?;
                Ok(found)
            }
            _ => Err(changed(&dir, &name)),
        }
    }

    /// Makes a directory out of sight, and returns its name in `tmp`, and what
    /// keeps others from holding it there.
    fn stage_dir(
        &mut self,
        tmp: &Dir,
        mode: Option<u32>,
        group: &Group,
    ) -> Result<(Name, Kept), WriteError> {
        let unfinished = Cell::new(None);
        let staged = self.with_free_number(|writer, number| {
            let name = writer.name(&format!("t{number}"))?;
            match tmp.make_dir(&name, mode, group) {
                Ok(kept) => Ok((name, kept)),
                Err(e) => {
                    unfinished.set((!taken(&e)).then_some(name));
                    Err(e)
                }
            }
        });
        // It could be neither finished nor removed.
        if let Some(name) = unfinished.take()
            && let Ok(Some(there)) = tmp.stat(&name)
        {
            self.left.push_back((name, Some(there.id)));
        }
        staged
    }

    /// Gives the directory `path`, if it is still the one `expect` describes,
    /// the permission bits `mode`, its owner's always among them. The entry
    /// returned has the mode it got. On Windows its list stays as it is: what
    /// is in it has lists of its own, which would let in whom they did.
    ///
    /// # Errors
    /// [`WriteError::Changed`] when it is not; the system's refusal for one
    /// that this user cannot read, which may be another folder's root; see [`WriteError`].
    pub fn set_dir_mode(
        &mut self,
        path: &IndexPath,
        expect: &Entry,
        mode: u32,
    ) -> Result<Entry, WriteError> {
        let (dir, name) = self.parent(path, Create::No)?;
        check(&dir, &name, Some(expect))?;
        if expect.kind != Kind::Directory {
            return Err(changed(&dir, &name));
        }
        let changed = dir.change_dir_mode(&name, expect, mode, self.root.marker())?;
        changed.sync().map_err(not_flushed)?;
        dir.stat(&name)?.ok_or(WriteError::Changed(Now::Nothing))
    }

    /// Removes the directory `path` if it is empty. One already gone is no
    /// error.
    ///
    /// # Errors
    /// [`WriteError::NotEmpty`], [`WriteError::Changed`] when a file is
    /// there; see [`WriteError`].
    pub fn remove_dir(&mut self, path: &IndexPath) -> Result<(), WriteError> {
        let (dir, name) = match self.root.parent(path, Create::No) {
            Err(ResolveError::NotFound) => return Ok(()),
            found => found?,
        };
        match dir.stat(&name)? {
            Some(found) if found.kind == Kind::File => {
                return Err(WriteError::Changed(Now::Here(found)));
            }
            found => {
                // The file that the directory replaced, if still held, would
                // come back to the path this empties.
                self.refuse_unsettled(path)?;
                if found.is_some() {
                    match dir.remove_dir(&name) {
                        Ok(()) | Err(ResolveError::NotFound) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        }
        // One already gone too: an earlier call may have failed here.
        dir.sync().map_err(not_flushed)
    }
}
