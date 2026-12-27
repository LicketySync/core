// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Changing the disk, one call at a time, for the [writer](crate::writer), as
//! `unix/write.rs` does. A name is opened in its directory, never followed,
//! and what was opened is moved or removed, whatever the name leads to by
//! then. The tests stop or fail each call (`resolver::fault`).

use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::windows::fs::FileExt as _;
use std::os::windows::io::{AsHandle as _, BorrowedHandle, OwnedHandle};

use licketysync_fs_windows::layout::{self, since_1601};
use licketysync_fs_windows::security::{Descriptor, Sid, is_closed, private};
use licketysync_fs_windows::{
    Access, create_dir, create_file, descriptor, is_unsupported, open, passed_on, remove, rename,
    rename_over, reopen, restrict, stat, user,
};

use super::super::common::unusable;
use super::super::{Create, Entry, FileId, Marker, NewFile, Onto, OpenError, ResolveError, Time};
use super::{
    Dir, GOING, Refused, classify, close, id_of, is_missing, is_refusal, narrow, on_the_way, owned,
    refuse_root, refuse_short,
};
use crate::name::Name;

#[cfg(test)]
use super::super::fault::{self, Change, Op};

/// `ERROR_ACCESS_DENIED`.
const DENIED: i32 = 5;

/// `ERROR_SHARING_VIOLATION`: another program has it open and does not share
/// that.
const SHARED_LESS: i32 = 32;

/// Whether a descriptor, as the system gave it, shows a file closed to all but
/// `me`. One that cannot be understood shows nothing: were that an error, a
/// file that someone else left could stop every change.
pub(super) fn shows_closed(who: io::Result<Descriptor>, me: &Sid) -> io::Result<bool> {
    match who {
        Err(e) if e.kind() == ErrorKind::InvalidData => Ok(false),
        who => Ok(is_closed(who?.as_bytes(), me)),
    }
}

fn is_denied(e: &io::Error) -> bool {
    e.raw_os_error() == Some(DENIED)
}

/// A refusal by a file system that keeps no such thing, which leaves the file
/// as it is.
fn tolerated(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if is_unsupported(&e) => Ok(()),
        result => result,
    }
}

/// Writes `bytes` at `offset` in `file`.
pub(crate) fn write_at(file: &File, bytes: &[u8], offset: u64) -> Result<(), ResolveError> {
    #[cfg(test)]
    fault::before(Op::Write).map_err(io::Error::from)?;
    let (mut left, mut at) = (bytes, offset);
    while !left.is_empty() {
        let written = file.seek_write(left, at)?;
        left = match left.get(written..) {
            Some(rest) if written > 0 => rest,
            _ => return Err(ResolveError::Io(ErrorKind::WriteZero.into())),
        };
        at = at.saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
    }
    #[cfg(test)]
    fault::record(|| Change::Write {
        node: node(file.as_handle()),
        offset,
        bytes: bytes.to_vec(),
    });
    Ok(())
}

/// The number of what `file` holds, for the tests' record of changes.
#[cfg(test)]
fn node(file: BorrowedHandle<'_>) -> u64 {
    stat(file).map_or(0, |found| u64::try_from(found.id).unwrap_or(0))
}

/// Records that `name` in `at` is `made`.
#[cfg(test)]
fn record_made(at: BorrowedHandle<'_>, name: &str, made: BorrowedHandle<'_>, directory: bool) {
    fault::record(|| Change::Make {
        dir: node(at),
        name: name.to_owned(),
        node: node(made),
        directory,
    });
}

/// What a file gets from the one it replaces, or from the directory it is made
/// in. Windows has access control lists where Unix has a group and a mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Group {
    /// The old file's list, `None` where this user may not read it, and its
    /// attributes: read-only, hidden, system.
    Of(Option<Descriptor>, u32),
    /// What this directory passes on.
    From(Descriptor),
}

/// The permission bits of the group and of everyone else.
const OTHERS: u32 = 0o077;

/// Whether what gets the permission bits `mode` is its owner's alone: they give
/// nothing to the group and to everyone else.
const fn is_owners_alone(mode: Option<u32>) -> bool {
    matches!(mode, Some(mode) if mode & OTHERS == 0)
}

/// Gives the file or `directory` `made` the list of `group`; where that is not
/// known, or the permission `bits` are for its owner alone, one for this user alone.
fn give(
    made: BorrowedHandle<'_>,
    bits: Option<u32>,
    group: &Group,
    directory: bool,
) -> io::Result<()> {
    let list = match group {
        Group::Of(Some(list), _) if !is_owners_alone(bits) => list.clone(),
        Group::From(above) if !is_owners_alone(bits) => passed_on(above, directory)?,
        _ => private(&user()?, directory),
    };
    tolerated(restrict(made, &list))
}

/// Gives `file` the list and the attributes of `group`, and the modification
/// time `mtime`, as far as its file system keeps them. Of `mode` only counts
/// whether it is for the owner alone.
pub(crate) fn describe(
    file: &File,
    mode: Option<u32>,
    _default: u32,
    group: &Group,
    mtime: Time,
) -> Result<(), ResolveError> {
    #[cfg(test)]
    fault::before(Op::Describe).map_err(io::Error::from)?;
    give(file.as_handle(), mode, group, false)?;
    let attributes = match group {
        Group::Of(_, attributes) => *attributes,
        Group::From(_) => 0,
    };
    let written = since_1601(mtime.secs, mtime.nanos);
    tolerated(licketysync_fs_windows::describe(
        file.as_handle(),
        written,
        attributes,
    ))?;
    #[cfg(test)]
    fault::record(|| Change::Mode {
        node: node(file.as_handle()),
        mode: 0,
    });
    Ok(())
}

/// Whether a flush waits for the disk: always, but in the tests, where only a
/// few do.
#[cfg(not(test))]
const fn waits() -> bool {
    true
}
#[cfg(test)]
use fault::waits;

/// Waits until what was written to the file or directory `file` is on the
/// disk. That takes the right to write it, which `file` need not have been
/// opened with; where this user has none, as for a file marked read-only, or
/// another program has it open and shares no writing, nothing waits, since the
/// system writes it on its own.
fn flush(file: BorrowedHandle<'_>) -> io::Result<()> {
    match reopen(file, Access::Flush).and_then(|file| File::from(file).sync_all()) {
        Err(e) if is_denied(&e) || e.raw_os_error() == Some(SHARED_LESS) => Ok(()),
        flushed => tolerated(flushed),
    }
}

/// Waits until `file`'s content and metadata are on the disk.
pub(crate) fn sync_file(file: &File) -> Result<(), ResolveError> {
    #[cfg(test)]
    fault::before(Op::SyncFile)
        .inspect_err(|_| {
            fault::record(|| Change::SyncFailed {
                node: node(file.as_handle()),
            });
        })
        .map_err(io::Error::from)?;
    if waits() {
        match file.sync_all() {
            // Not opened to write.
            Err(e) if is_denied(&e) => flush(file.as_handle())?,
            flushed => flushed?,
        }
    }
    #[cfg(test)]
    fault::record(|| Change::SyncFile {
        node: node(file.as_handle()),
    });
    Ok(())
}

/// Waits until the names in the directory `dir` are on the disk. Each move and
/// removal made here waits for that itself ([`Access::Change`]); this is for a
/// directory made here, and for the names that others changed.
fn sync_dir(dir: BorrowedHandle<'_>) -> io::Result<()> {
    #[cfg(test)]
    fault::before(Op::SyncDir)?;
    if waits() {
        flush(dir)?;
    }
    #[cfg(test)]
    fault::record(|| Change::SyncDir { dir: node(dir) });
    Ok(())
}

/// The directory `name` in `at`; when it is missing it is made, for whom
/// `security` lets in or as `at` passes on, and its name is on the disk before
/// this returns: a file flushed in a directory that a crash takes away is lost
/// with it. One made here whose name could not be flushed is removed, so that
/// the next attempt flushes it.
pub(super) fn open_or_make(
    at: BorrowedHandle<'_>,
    name: &str,
    security: Option<&Descriptor>,
) -> io::Result<OwnedHandle> {
    let enter = || open(at, name, Access::Enter);
    match enter() {
        Err(e) if is_missing(&e) => {}
        opened => return opened,
    }
    #[cfg(test)]
    fault::before(Op::MakeDir)?;
    match create_dir(at, name, security) {
        Ok(made) => {
            #[cfg(test)]
            record_made(at, name, made.as_handle(), true);
            sync_dir(at).inspect_err(|_| {
                // It is empty, or someone's who filled it at once, and stays.
                let _ = remove_at(at, name, true);
            })?;
            Ok(made)
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            sync_dir(at)?;
            enter()
        }
        Err(e) => Err(e),
    }
}

/// Removes the file, link or empty `directory` `name` in `at`; one already
/// gone is no error, nor is an error after which it is gone, as a network or
/// failing disk can answer.
fn remove_at(at: BorrowedHandle<'_>, name: &str, directory: bool) -> io::Result<()> {
    let removed = open(at, name, Access::Change).and_then(|file| {
        // A junction is no directory here, and is never removed as one.
        let found = stat(file.as_handle())?;
        if directory != (found.kind == layout::Kind::Directory) {
            return Err(if directory {
                ErrorKind::NotADirectory.into()
            } else {
                ErrorKind::IsADirectory.into()
            });
        }
        remove(file.as_handle())?;
        drop(file);
        #[cfg(test)]
        {
            fault::record(|| Change::Remove {
                dir: node(at),
                name: name.to_owned(),
                node: u64::try_from(found.id).unwrap_or(0),
            });
            fault::after()?;
        }
        Ok(())
    });
    match removed {
        Err(_) if is_gone(at, name) => Ok(()),
        removed => removed,
    }
}

/// What [`Dir::keep`] and [`Dir::make_dir`] keep other programs from while it
/// lives: opening it so that nothing can be put in it, or that it cannot be
/// moved.
pub(crate) struct Kept(#[expect(dead_code, reason = "held open")] OwnedHandle);

/// Whether nothing is at `name` in `at`, for certain.
fn is_gone(at: BorrowedHandle<'_>, name: &str) -> bool {
    open(at, name, Access::Look).is_err_and(|e| is_missing(&e))
}

impl Dir {
    /// What is at `name`, as [`Dir::stat`] says, and what a file that replaces
    /// it gets from it.
    pub(crate) fn look(&self, name: &Name) -> Result<Option<(Entry, Group)>, ResolveError> {
        self.admit(name)?;
        let (at, name) = (self.handle.as_handle(), name.as_str());
        let (file, told) = match open(at, name, Access::Ask) {
            Err(e) if is_denied(&e) => (open(at, name, Access::Look), false),
            opened => (opened, true),
        };
        let file = match file {
            Err(e) if is_missing(&e) => return Ok(None),
            opened => opened.map_err(classify)?,
        };
        refuse_short(at, name)?;
        let list = told.then(|| descriptor(file.as_handle())).transpose()?;
        let found = stat(file.as_handle())?;
        let group = Group::Of(list, found.attributes);
        Ok(Some((self.bounds.entry(&found)?, group)))
    }

    /// Keeps other programs from opening this directory so that nothing can be put
    /// in it, for as long as the returned handle lives; refused while one has.
    pub(crate) fn keep(&self) -> Result<Kept, ResolveError> {
        let kept = reopen(self.handle.as_handle(), Access::Flush);
        Ok(Kept(kept.map_err(classify)?))
    }

    /// Refuses the directory `name` when it is another folder's root, or a hidden
    /// directory that `marker` knows: their place is not this folder's to change.
    /// One that this user cannot list passes: only for a caller that then changes
    /// nothing in it or of it.
    pub(crate) fn refuse_nested(&self, name: &Name, marker: &Marker) -> Result<(), ResolveError> {
        self.admit(name)?;
        let (at, name) = (self.handle.as_handle(), name.as_str());
        match open(at, name, Access::Enter) {
            Ok(dir) => {
                refuse_root(dir.as_handle())?;
                marker.refuse_hidden(&self.beside(dir))
            }
            Err(e) if is_denied(&e) => Ok(()),
            Err(e) => Err(on_the_way(at, name, e)),
        }
    }

    /// What the system gives what is made in this directory.
    pub(crate) fn group_for_new(&self) -> Result<Group, ResolveError> {
        Ok(Group::From(descriptor(self.handle.as_handle())?))
    }

    /// Makes the file `name`, for this user alone and open to write;
    /// `AlreadyExists` when anything has the name.
    pub(crate) fn create_file(&self, name: &Name) -> Result<NewFile, ResolveError> {
        self.admit(name)?;
        #[cfg(test)]
        fault::before(Op::Create).map_err(|e| classify(e.into()))?;
        let at = self.handle.as_handle();
        let made = create_file(at, name.as_str(), &private(&user()?, false)).map_err(classify)?;
        #[cfg(test)]
        record_made(at, name.as_str(), made.as_handle(), false);
        let id = id_of(&stat(made.as_handle())?);
        Ok(NewFile {
            file: File::from(made),
            id,
            mode: 0,
        })
    }

    /// The directory `name`, never a link or a junction; with
    /// [`Create::Directories`], made when missing. For the hidden directory's
    /// own, which are this user's alone, and are narrowed with what they hold
    /// where they are not.
    pub(crate) fn child(&self, name: &Name, create: Create) -> Result<Self, ResolveError> {
        self.admit(name)?;
        let (at, name) = (self.handle.as_handle(), name.as_str());
        let me = user()?;
        let dir = match create {
            Create::No => open(at, name, Access::Enter),
            Create::Directories => open_or_make(at, name, Some(&private(&me, true))),
        }
        .map_err(|e| on_the_way(at, name, e))?;
        self.bounds.entry(&stat(dir.as_handle())?)?;
        refuse_short(at, name)?;
        close(dir.as_handle(), &me).map_err(unusable)?;
        Ok(self.beside(dir))
    }

    const fn beside(&self, handle: OwnedHandle) -> Self {
        Self {
            handle,
            bounds: self.bounds,
            policy: self.policy,
        }
    }

    /// Makes the directory `name` out of sight in this one, which must be
    /// within the hidden directory: `AlreadyExists` when anything has the
    /// name. It gets the list of `group`, or with permission `bits` for its owner
    /// alone one for this user alone, and is on the disk. Until the returned
    /// handle is dropped, no one that list lets in can open the directory so that
    /// it cannot be moved.
    pub(crate) fn make_dir(
        &self,
        name: &Name,
        bits: Option<u32>,
        group: &Group,
    ) -> Result<Kept, ResolveError> {
        self.admit(name)?;
        #[cfg(test)]
        fault::before(Op::MakeDir).map_err(|e| classify(e.into()))?;
        let at = self.handle.as_handle();
        let made = create_dir(at, name.as_str(), Some(&private(&user()?, true)));
        let made = made.map_err(classify)?;
        #[cfg(test)]
        record_made(at, name.as_str(), made.as_handle(), true);
        let kept = reopen(made.as_handle(), Access::Change).and_then(|kept| {
            describe_dir(made.as_handle(), bits, group)?;
            Ok(Kept(kept))
        });
        drop(made);
        Ok(kept.inspect_err(|_| {
            // The next recovery removes it if this cannot.
            let _ = self.remove_dir(name);
        })?)
    }

    /// The directory `name`, if it is still the one `expect` describes, for
    /// the caller to flush: there is no mode to give it.
    pub(crate) fn change_dir_mode(
        &self,
        name: &Name,
        expect: &Entry,
        _mode: u32,
        marker: &Marker,
    ) -> Result<Self, ResolveError> {
        self.admit(name)?;
        let dir = self.inside(name)?;
        if !expect.still(&dir.entry()?) {
            return Err(ResolveError::Changed);
        }
        refuse_root(dir.handle.as_handle())?;
        marker.refuse_hidden(&dir)?;
        #[cfg(test)]
        fault::before(Op::Describe).map_err(io::Error::from)?;
        Ok(dir)
    }

    /// The ID of what is at `name`, `None` when that is not known.
    pub(in super::super) fn id_at(&self, name: &Name) -> Option<FileId> {
        let file = open(self.handle.as_handle(), name.as_str(), Access::Look).ok()?;
        stat(file.as_handle()).ok().map(|found| id_of(&found))
    }

    /// Whether nothing is at `name`, for certain.
    pub(in super::super) fn is_gone(&self, name: &Name) -> bool {
        is_gone(self.handle.as_handle(), name.as_str())
    }

    /// [`Dir::move_new`]'s move, which never replaces anything on any file
    /// system here.
    pub(in super::super) fn try_move(
        &self,
        name: &Name,
        to: &Self,
        to_name: &Name,
        _onto: Onto,
    ) -> Result<(), ResolveError> {
        #[cfg(test)]
        fault::before(Op::Rename).map_err(|e| classify(e.into()))?;
        let file = open(self.handle.as_handle(), name.as_str(), Access::Change);
        let file = file.map_err(classify)?;
        let (at, onto) = (self.handle.as_handle(), to.handle.as_handle());
        rename(file.as_handle(), onto, to_name.as_str()).map_err(classify)?;
        // Windows refuses a move into a directory that became a junction since
        // it was opened, but nowhere says so. If one was made, it is undone.
        if stat(onto)?.kind != layout::Kind::Directory {
            rename(file.as_handle(), at, name.as_str()).map_err(classify)?;
            return Err(ResolveError::Symlink);
        }
        #[cfg(test)]
        self.record_moved(&file, name, to, to_name)?;
        Ok(())
    }

    /// [`Dir::move_over`]'s move.
    pub(in super::super) fn try_move_over(
        &self,
        name: &Name,
        to_name: &Name,
    ) -> Result<(), ResolveError> {
        #[cfg(test)]
        fault::before(Op::Rename).map_err(|e| classify(e.into()))?;
        let at = self.handle.as_handle();
        let file = open(at, name.as_str(), Access::Change).map_err(classify)?;
        rename_over(file.as_handle(), at, to_name.as_str()).map_err(classify)?;
        #[cfg(test)]
        self.record_moved(&file, name, self, to_name)?;
        Ok(())
    }

    /// Records that `file`, which was `name` here, is now `to_name` in `to`.
    #[cfg(test)]
    fn record_moved(
        &self,
        file: &OwnedHandle,
        name: &Name,
        to: &Self,
        to_name: &Name,
    ) -> io::Result<()> {
        fault::record(|| Change::Move {
            node: node(file.as_handle()),
            from: node(self.handle.as_handle()),
            name: name.as_str().to_owned(),
            to: node(to.handle.as_handle()),
            to_name: to_name.as_str().to_owned(),
        });
        Ok(fault::after()?)
    }

    /// Whether the file `name` is this user's (or the machine's), and no one
    /// else could have written it: neither its list nor another name lets
    /// anyone in.
    pub(crate) fn is_ours(&self, name: &Name) -> Result<bool, ResolveError> {
        let file = match open(self.handle.as_handle(), name.as_str(), Access::Ask) {
            // Its owner may always ask.
            Err(e) if is_denied(&e) => return Ok(false),
            opened => opened.map_err(classify)?,
        };
        let found = stat(file.as_handle())?;
        #[cfg(test)]
        if fault::is_foreign(found.id) {
            return Ok(false);
        }
        let closed = shows_closed(descriptor(file.as_handle()), &user()?)?;
        Ok(found.links == 1 && closed)
    }

    /// Whether someone else may have written the file `name`, as far as its owner
    /// and its list say, or it is gone. That it has one name is not asked, as a
    /// backup may have given it another.
    pub(crate) fn is_open_to_others(&self, name: &Name) -> Result<bool, ResolveError> {
        match open(self.handle.as_handle(), name.as_str(), Access::Ask) {
            Err(e) if is_denied(&e) || is_missing(&e) => Ok(true),
            Err(e) if e.raw_os_error() == Some(GOING) => Ok(true),
            opened => {
                let file = opened.map_err(classify)?;
                Ok(!shows_closed(descriptor(file.as_handle()), &user()?)?)
            }
        }
    }

    /// Whether `name` is this user's or the machine's, whoever else may write it.
    pub(crate) fn owns(&self, name: &Name) -> Result<bool, ResolveError> {
        let file = open(self.handle.as_handle(), name.as_str(), Access::Ask).map_err(classify)?;
        match owned(file.as_handle(), &user()?) {
            Ok(_) => Ok(true),
            Err(OpenError::Io(e)) => Err(e.into()),
            Err(_) => Ok(false),
        }
    }

    /// Whether no program has the file `name` open to write. While one has,
    /// Windows need not show the time of its last write.
    pub(crate) fn is_still(&self, name: &Name) -> bool {
        open(self.handle.as_handle(), name.as_str(), Access::ReadStill).is_ok()
    }

    /// Removes the name `name`, which must not be a directory's.
    pub(crate) fn remove_file(&self, name: &Name) -> Result<(), ResolveError> {
        self.remove(name, false)
    }

    /// The directory `name`, to see what is in it.
    pub(in super::super) fn inside(&self, name: &Name) -> Result<Self, ResolveError> {
        let (at, name) = (self.handle.as_handle(), name.as_str());
        let dir = open(at, name, Access::Enter).map_err(|e| on_the_way(at, name, e))?;
        // Not a link or a junction, which opens as itself.
        self.bounds.entry(&stat(dir.as_handle())?)?;
        Ok(self.beside(dir))
    }

    /// Lets no one but this user use what is at `name`, in the archive: on
    /// Windows a file's own list decides, whoever may enter the directories
    /// above it. A file that has another name keeps its list, which is that
    /// name's too, and so does one whose list this user may not change.
    pub(crate) fn close(&self, name: &Name) -> Result<(), ResolveError> {
        self.withdraw(name).map(drop)
    }

    /// Lets no one but this user use what is at `name`, in the hidden directory,
    /// wherever it goes; whether it could, as far as its file system keeps
    /// lists: not where [`Dir::close`] leaves a file its own.
    pub(crate) fn withdraw(&self, name: &Name) -> Result<bool, ResolveError> {
        let file = match open(self.handle.as_handle(), name.as_str(), Access::Restrict) {
            Err(e) if is_denied(&e) => return Ok(false),
            opened => opened.map_err(classify)?,
        };
        let found = stat(file.as_handle())?;
        let me = user()?;
        let directory = found.kind == layout::Kind::Directory;
        let closed = match owned(file.as_handle(), &me) {
            Ok(_) if directory => narrow(file.as_handle(), &me, Refused::Stays),
            Ok(_) if found.links > 1 => return Ok(false),
            Ok(_) => {
                tolerated(restrict(file.as_handle(), &private(&me, false))).map_err(OpenError::Io)
            }
            Err(e) => Err(e),
        };
        match closed {
            Err(e) if !is_refusal(&e) => Err(unusable(e)),
            closed => Ok(closed.is_ok()),
        }
    }

    /// Removes the directory `name` if it is empty; never a link or a file.
    pub(crate) fn remove_dir(&self, name: &Name) -> Result<(), ResolveError> {
        self.remove(name, true)
    }

    fn remove(&self, name: &Name, directory: bool) -> Result<(), ResolveError> {
        self.admit(name)?;
        #[cfg(test)]
        fault::before(Op::Remove).map_err(|e| classify(e.into()))?;
        remove_at(self.handle.as_handle(), name.as_str(), directory).map_err(classify)
    }

    /// Waits until the names in this directory are on the disk, where its
    /// file system can say so.
    pub(crate) fn sync(&self) -> Result<(), ResolveError> {
        Ok(sync_dir(self.handle.as_handle())?)
    }
}

/// Gives the directory `made` its list ([`give`]), and flushes it.
fn describe_dir(made: BorrowedHandle<'_>, bits: Option<u32>, group: &Group) -> io::Result<()> {
    #[cfg(test)]
    fault::before(Op::Describe)?;
    let dir = reopen(made, Access::Restrict)?;
    give(dir.as_handle(), bits, group, true)?;
    sync_dir(made)
}
