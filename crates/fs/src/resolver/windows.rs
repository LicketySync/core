// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The resolver on Windows: handles, and opens relative to one.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, BorrowedHandle, OwnedHandle};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use licketysync_fs_windows::layout::{self, Stat, is_one_name, may_be_short, since_1970};
use licketysync_fs_windows::security::{Descriptor, Sid, is_private, owned_by, private};
use licketysync_fs_windows::{
    Access, descriptor, lists, names, open, reopen, restrict, stat, user,
};

use super::common::{Bounds, unusable};
use super::{Create, Entry, FileId, Identity, Kind, Marker, OpenError, ResolveError, Time};
use crate::name::{HIDDEN_DIR, Name, NameError, NamePolicy};

/// `FILE_FLAG_BACKUP_SEMANTICS`: without it std's open refuses a directory.
const DIRECTORIES_TOO: u32 = 0x0200_0000;

/// `ERROR_DIRECTORY`: something other than a directory, where one was asked
/// for.
const NOT_A_DIRECTORY: i32 = 267;
/// `ERROR_INVALID_NAME`.
const NOT_A_NAME: i32 = 123;
/// Windows' code for a name over its limit.
const NAME_TOO_LONG: i32 = 206;

/// `ERROR_FILE_NOT_FOUND` and `ERROR_PATH_NOT_FOUND`.
const MISSING: [i32; 2] = [2, 3];
/// `ERROR_DELETE_PENDING`: removed, and gone once its last handle closes.
const GOING: i32 = 303;
/// `ERROR_REPARSE_POINT_ENCOUNTERED`: the directory an open is relative to
/// became a junction since it was opened.
const THROUGH_A_LINK: i32 = 4395;

/// Whether a name leads to nothing. std's `NotFound` is wider: it also says
/// that a network share or a drive is gone, which must never read as a file
/// removed.
fn is_missing(e: &io::Error) -> bool {
    e.raw_os_error().is_some_and(|code| MISSING.contains(&code))
}

fn id_of(found: &Stat) -> FileId {
    FileId {
        dev: found.volume,
        ino: found.id,
    }
}

fn time(steps: i64) -> Time {
    let (secs, nanos) = since_1970(steps);
    Time { secs, nanos }
}

/// The kind of what was found, if it is one a folder holds.
fn kind_of(found: &Stat) -> Result<Kind, ResolveError> {
    match found.kind {
        layout::Kind::File => Ok(Kind::File),
        layout::Kind::Directory => Ok(Kind::Directory),
        layout::Kind::Link => Err(ResolveError::Symlink),
        layout::Kind::Other => Err(ResolveError::Special),
    }
}

impl Bounds {
    /// Whether what the hidden directory's name leads to is still the one
    /// noted: it keeps its identity where it becomes a junction in place.
    fn is_still_hidden(&self, found: &Stat) -> bool {
        self.hidden == Some(id_of(found)) && found.kind == layout::Kind::Directory && !found.removed
    }

    /// What an open file is, if it is a file or a directory on the root's
    /// volume and not the hidden directory.
    fn entry(&self, found: &Stat) -> Result<Entry, ResolveError> {
        let kind = kind_of(found)?;
        let id = id_of(found);
        self.within(id, None)?;
        Ok(Entry {
            kind,
            id,
            size: found.size,
            mtime: time(found.written),
            ctime: time(found.changed),
            mode: 0,
            nlink: found.links.into(),
            // Anyone can set it, and a new file can get that of an earlier one.
            born: None,
        })
    }
}

/// What a failed call on a name means.
fn classify(e: io::Error) -> ResolveError {
    match e.raw_os_error() {
        _ if is_missing(&e) => ResolveError::NotFound,
        Some(NAME_TOO_LONG) => ResolveError::Unstorable(NameError::TooLong),
        Some(NOT_A_NAME) => ResolveError::Unstorable(NameError::FileSystem),
        Some(THROUGH_A_LINK) => ResolveError::Symlink,
        _ => ResolveError::Io(e),
    }
}

/// What a failed open of the directory `name` on the way means: where
/// something else has the name, what it is.
fn on_the_way(at: BorrowedHandle<'_>, name: &str, e: io::Error) -> ResolveError {
    if e.raw_os_error() != Some(NOT_A_DIRECTORY) {
        return classify(e);
    }
    let found = open(at, name, Access::Look).and_then(|file| stat(file.as_handle()));
    match found.as_ref().map(kind_of) {
        Ok(Err(refusal)) => refusal,
        Ok(Ok(_)) | Err(_) => ResolveError::NotADirectory,
    }
}

/// Refuses a `name` in `at` that something has, but only as its short name:
/// the directory lists that under another, so it is not the file or directory
/// this name is for.
fn refuse_short(at: BorrowedHandle<'_>, name: &str) -> Result<(), ResolveError> {
    if may_be_short(name) && !lists(at, name)? {
        return Err(ResolveError::Unstorable(NameError::FileSystem));
    }
    Ok(())
}

/// Refuses the directory `dir` when it is another folder's root.
fn refuse_root(dir: BorrowedHandle<'_>) -> Result<(), ResolveError> {
    match open(dir, HIDDEN_DIR, Access::Look) {
        Ok(marker) => match stat(marker.as_handle())?.kind {
            layout::Kind::Directory => Err(ResolveError::NestedFolder),
            _ => Ok(()),
        },
        Err(e) if is_missing(&e) => Ok(()),
        Err(e) => Err(ResolveError::Io(e)),
    }
}

/// A folder's root, held open, the identity of its hidden directory, and the
/// policy its paths are judged by. The hidden directory itself is not held
/// open: Windows refuses to rename a directory while anything in it is open,
/// and the root is the person's to rename. Its identity is enough on NTFS and
/// `ReFS`, which do not give a removed directory's to a new one; a network
/// server may.
#[derive(Debug)]
pub struct Root {
    handle: OwnedHandle,
    bounds: Bounds,
    /// The hidden directory was found removed or replaced.
    changed: AtomicBool,
    pub(super) policy: NamePolicy,
    pub(super) marker: Marker,
}

impl Root {
    /// Opens the folder's root at `path`, which may lead through symbolic
    /// links and junctions: it is the person's choice of folder. Nothing
    /// beneath it is ever reached so. Its `.licketysync` must be this user's,
    /// the administrators' or the system's, and hold `marker`, or nothing is
    /// changed: a narrowing cannot be undone. It is then noted by its file ID,
    /// so that no other name reaches it. One that lets in anyone else is narrowed
    /// to this user, with what is in it (the module's "What remains" has the
    /// exceptions), and one that still does after that is refused.
    ///
    /// # Errors
    /// [`OpenError::Io`] when the root cannot be opened as a directory or
    /// examined, or has no hidden directory;
    /// [`OpenError::Hidden`] when its `.licketysync` is a symbolic link, a
    /// junction or a file; [`OpenError::HiddenNotOwned`] when another user
    /// owns it or, where it must be narrowed, something in it;
    /// [`OpenError::Unmarked`] when it does not hold `marker`;
    /// [`OpenError::HiddenWritable`] when others can still use it after it
    /// was narrowed.
    pub fn open(path: &Path, policy: NamePolicy, marker: &Marker) -> Result<Self, OpenError> {
        Self::open_with(path, policy, marker, Create::No)
    }

    /// Marks the directory `path` as the folder's, since the person chose it,
    /// and opens it as [`Root::open`] does: its `.licketysync` is made for this
    /// user alone when it is missing, and given `marker` when it is empty. One
    /// that has the marker stays as it is.
    ///
    /// # Errors
    /// As [`Root::open`]'s; [`OpenError::Unmarked`] when its `.licketysync` is
    /// another folder's or holds anything else; [`OpenError::Io`] too when it or
    /// the marker cannot be written.
    pub fn mark(path: &Path, policy: NamePolicy, marker: &Marker) -> Result<Self, OpenError> {
        Self::open_with(path, policy, marker, Create::Directories)
    }

    fn open_with(
        path: &Path,
        policy: NamePolicy,
        marker: &Marker,
        create: Create,
    ) -> Result<Self, OpenError> {
        let handle = open_root(path).map_err(OpenError::Io)?;
        let volume = stat(handle.as_handle()).map_err(OpenError::Io)?.volume;
        let me = user().map_err(OpenError::Io)?;
        let at = handle.as_handle();
        let hidden = match create {
            Create::No => open(at, HIDDEN_DIR, Access::Enter),
            Create::Directories => write::open_or_make(at, HIDDEN_DIR, Some(&private(&me, true))),
        };
        let hidden = hidden.map_err(|e| match e.raw_os_error() {
            Some(NOT_A_DIRECTORY) => OpenError::Hidden,
            _ => OpenError::Io(e),
        })?;
        let bounds = Bounds {
            dev: volume,
            mount: None,
            hidden: None,
        };
        let entry = bounds.entry(&stat(hidden.as_handle()).map_err(OpenError::Io)?);
        let id = entry.map_err(|_| OpenError::Hidden)?.id;
        owned(hidden.as_handle(), &me)?;
        let hidden = Dir {
            handle: hidden,
            bounds,
            policy,
        };
        // Before the list of anything in it is changed.
        let unwritten = marker.admits(&hidden, create)?;
        #[cfg(test)]
        if unwritten {
            super::fault::before(super::fault::Op::Narrow).map_err(|e| OpenError::Io(e.into()))?;
        }
        close(hidden.handle.as_handle(), &me)?;
        marker.close(&hidden);
        if unwritten {
            // Until then others could have put something in it.
            marker.admits(&hidden, create)?;
            marker.write(&hidden)?;
        }
        Ok(Self {
            handle,
            bounds: Bounds {
                hidden: Some(id),
                ..bounds
            },
            changed: AtomicBool::new(false),
            policy,
            marker: marker.clone(),
        })
    }

    /// The hidden directory, if it is still the one this root opened: its
    /// name leads to a directory of the identity noted. Once it does not, the
    /// root refuses for good: it must be opened again. A [`Dir`] handed out
    /// before keeps working; it was checked when it was resolved.
    fn verify(&self) -> Result<OwnedHandle, ResolveError> {
        if self.changed.load(Ordering::Relaxed) {
            return Err(ResolveError::RootChanged);
        }
        let named = match open(self.handle.as_handle(), HIDDEN_DIR, Access::Enter) {
            Ok(named) => Some(named),
            Err(e) if is_missing(&e) || e.raw_os_error() == Some(NOT_A_DIRECTORY) => None,
            Err(e) => return Err(ResolveError::Io(e)),
        };
        if let Some(named) = named {
            let found = stat(named.as_handle())?;
            if self.bounds.is_still_hidden(&found) {
                return Ok(named);
            }
        }
        self.changed.store(true, Ordering::Relaxed);
        Err(ResolveError::RootChanged)
    }

    /// The hidden directory, narrowed again if it was opened to others since.
    ///
    /// # Errors
    /// [`ResolveError::RootChanged`] when it was removed or replaced,
    /// [`ResolveError::HiddenNotPrivate`] when it is another user's or cannot
    /// be narrowed, or the system's refusal.
    pub fn hidden_dir(&self) -> Result<Dir, ResolveError> {
        let hidden = self.verify()?;
        let narrowed = close(hidden.as_handle(), &user()?).map_err(unusable)?;
        let hidden = self.wrap(hidden);
        if narrowed {
            self.marker.close(&hidden);
        }
        Ok(hidden)
    }

    const fn wrap(&self, handle: OwnedHandle) -> Dir {
        Dir {
            handle,
            bounds: self.bounds,
            policy: self.policy,
        }
    }

    /// The root directory itself, to list it.
    ///
    /// # Errors
    /// [`ResolveError::RootChanged`] when the hidden directory was removed
    /// or replaced, or the system's refusal.
    pub fn top(&self) -> Result<Dir, ResolveError> {
        self.verify()?;
        Ok(self.wrap(self.handle.try_clone()?))
    }

    /// One directory on the way: opened (made first when missing and asked
    /// for), then checked.
    pub(super) fn step(
        &self,
        above: &Dir,
        name: &str,
        create: Create,
    ) -> Result<Dir, ResolveError> {
        #[cfg(test)]
        super::fault::count_step();
        let at = above.handle.as_handle();
        let dir = match create {
            Create::No => open(at, name, Access::Enter),
            Create::Directories => write::open_or_make(at, name, None),
        }
        .map_err(|e| on_the_way(at, name, e))?;
        self.bounds.entry(&stat(dir.as_handle())?)?;
        refuse_short(at, name)?;
        refuse_root(dir.as_handle())?;
        let dir = self.wrap(dir);
        self.marker.refuse_hidden(&dir)?;
        Ok(dir)
    }
}

/// Opens the root itself as the person's path leads, links and all, but only
/// if it is a directory. Other programs may do with it what they like, as on
/// Unix; none can make this wait, since std's open only looks.
fn open_root(path: &Path) -> io::Result<OwnedHandle> {
    let root = OpenOptions::new()
        .access_mode(Access::Look.rights())
        .custom_flags(DIRECTORIES_TOO)
        .open(path)?;
    if root.metadata()?.is_dir() {
        reopen(root.as_handle(), Access::Enter)
    } else {
        Err(io::ErrorKind::NotADirectory.into())
    }
}

/// The descriptor of `file`, which is refused when it is neither `me`'s nor the
/// machine's.
fn owned(file: BorrowedHandle<'_>, me: &Sid) -> Result<Descriptor, OpenError> {
    #[cfg(test)]
    if super::fault::is_foreign(stat(file).map_err(OpenError::Io)?.id) {
        return Err(OpenError::HiddenNotOwned);
    }
    let who = descriptor(file).map_err(OpenError::Io)?;
    if owned_by(who.as_bytes(), me) {
        Ok(who)
    } else {
        Err(OpenError::HiddenNotOwned)
    }
}

/// Refuses the directory `hidden`, the hidden one or one within it, when it is
/// not `me`'s or the machine's, and narrows one that others can use; whether it
/// did.
fn close(hidden: BorrowedHandle<'_>, me: &Sid) -> Result<bool, OpenError> {
    let private = || owned(hidden, me).map(|who| is_private(who.as_bytes(), me));
    if private()? {
        return Ok(false);
    }
    narrow(hidden, me, Refused::Stops)?;
    // Until then others could have had the right to take it over.
    if !private()? {
        return Err(OpenError::HiddenWritable);
    }
    Ok(true)
}

/// What another user's file, or one this user may not close, does to a
/// [`narrow`]ing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Refused {
    /// Ends it: the hidden directory holds what it must not.
    Stops,
    /// Is left as it is, and all else is closed: in a person's directory on its
    /// way to the archive.
    Stays,
}

/// Lets only `me` (and the system and administrators) use the hidden
/// directory `hidden` and what is in it. On Windows a file's own list decides,
/// whatever the directories above it say, so each is narrowed, but for a file
/// with another name and a name that is not one here. The hidden directory is
/// closed to others first, but in a form that [`is_private`] does not take for
/// finished, and given its last form at the end: a narrowing cut short is done
/// again when the root next opens. Every file it closes is marked as one that
/// others could have written ([`Dir::is_ours`]), whatever its own list says:
/// whoever changed it could have set that too. A program that has a file in it
/// open already keeps what it was given.
fn narrow(hidden: BorrowedHandle<'_>, me: &Sid, refused: Refused) -> Result<(), OpenError> {
    let top = reopen(hidden, Access::Restrict).map_err(OpenError::Io)?;
    restrict(top.as_handle(), &private(me, false)).map_err(OpenError::Io)?;
    let mut pending = vec![reopen(hidden, Access::Enter).map_err(OpenError::Io)?];
    while let Some(dir) = pending.pop() {
        let entries = Entries::of(dir.as_handle()).map_err(OpenError::Io)?;
        for raw in entries {
            let raw = raw.map_err(|e| OpenError::Io(io::Error::other(e)))?;
            // A name that is not Unicode, or that Linux wrote and Windows
            // takes for a path or a stream, is none this program gave: it is
            // left as it is, and nothing here reads it.
            let name = String::from_utf8(raw).ok();
            let Some(name) = name.filter(|name| is_one_name(name)) else {
                continue;
            };
            match narrow_one(dir.as_handle(), &name, me) {
                Ok(beneath) => pending.extend(beneath),
                Err(e) if refused == Refused::Stays && is_refusal(&e) => {}
                Err(e) => return Err(e),
            }
        }
    }
    restrict(top.as_handle(), &private(me, true)).map_err(OpenError::Io)
}

/// Whether another user's file, or a list not to be changed, is the cause.
fn is_refusal(e: &OpenError) -> bool {
    match e {
        OpenError::Io(e) => e.kind() == io::ErrorKind::PermissionDenied,
        e => matches!(e, OpenError::HiddenNotOwned),
    }
}

/// Closes `name` in `dir`, for [`narrow`]; a directory is returned, for what is
/// in it.
fn narrow_one(
    dir: BorrowedHandle<'_>,
    name: &str,
    me: &Sid,
) -> Result<Option<OwnedHandle>, OpenError> {
    let file = match open(dir, name, Access::Restrict) {
        Err(e) if is_missing(&e) || e.raw_os_error() == Some(GOING) => return Ok(None),
        opened => opened.map_err(OpenError::Io)?,
    };
    // A link or a junction is closed itself; where it leads is not looked at.
    let found = stat(file.as_handle()).map_err(OpenError::Io)?;
    let directory = found.kind == layout::Kind::Directory;
    owned(file.as_handle(), me)?;
    // A file with another name, perhaps outside the folder, has the one list
    // for both: whom that name lets in is not for a folder to change. So no
    // file found here may be written to or taken for this user's alone.
    if !directory && found.links > 1 {
        return Ok(None);
    }
    // To be passed on, which on a file is the mark of having been closed late.
    restrict(file.as_handle(), &private(me, true)).map_err(OpenError::Io)?;
    // Asked again now that no one else can take it over; its owner could open
    // it to others again.
    owned(file.as_handle(), me)?;
    if !directory {
        return Ok(None);
    }
    let beneath = reopen(file.as_handle(), Access::Enter).map_err(OpenError::Io)?;
    Ok(Some(beneath))
}

/// A directory beneath (or at) a folder's root, held open; every name in it
/// is reached through it.
#[derive(Debug)]
pub struct Dir {
    handle: OwnedHandle,
    bounds: Bounds,
    pub(super) policy: NamePolicy,
}

impl Dir {
    /// What is at `name`, without following it: `None` when nothing is.
    ///
    /// # Errors
    /// [`ResolveError::Unstorable`] for a name this directory's policy
    /// refuses or that is only the short name of something listed under
    /// another, [`ResolveError::Symlink`] (a junction and a volume's mount
    /// point too), [`ResolveError::Special`],
    /// [`ResolveError::HiddenDirectory`], or the system's refusal.
    pub fn stat(&self, name: &Name) -> Result<Option<Entry>, ResolveError> {
        self.admit(name)?;
        match open(self.handle.as_handle(), name.as_str(), Access::Look) {
            Ok(file) => {
                refuse_short(self.handle.as_handle(), name.as_str())?;
                self.bounds.entry(&stat(file.as_handle())?).map(Some)
            }
            Err(e) if is_missing(&e) => Ok(None),
            Err(e) => Err(classify(e)),
        }
    }

    /// What is at `raw`, a name that no [`Name`] can be: not told on Windows,
    /// where nothing uses the answer yet.
    #[expect(clippy::unused_self, reason = "as on Unix")]
    pub(crate) fn stat_raw(&self, _raw: &[u8]) -> Result<Entry, ResolveError> {
        Err(ResolveError::Io(io::ErrorKind::Unsupported.into()))
    }

    /// Opens the file at `name` to read it, never following it, and only if
    /// it is still the regular file `expect` describes: the same identity,
    /// size, times and links.
    ///
    /// # Errors
    /// [`ResolveError::Changed`] when it is not, [`ResolveError::Symlink`]
    /// and [`ResolveError::Special`] for what is never read,
    /// [`ResolveError::NotFound`] when it is gone,
    /// [`ResolveError::Unstorable`] for a name this directory's policy
    /// refuses, or the system's refusal, such as another program's hold on
    /// it.
    pub fn open_file(&self, name: &Name, expect: &Entry) -> Result<File, ResolveError> {
        self.admit(name)?;
        let file = open(self.handle.as_handle(), name.as_str(), Access::Read).map_err(classify)?;
        let found = self.bounds.entry(&stat(file.as_handle())?)?;
        if found.kind != Kind::File || found != *expect {
            return Err(ResolveError::Changed);
        }
        Ok(File::from(file))
    }

    /// Which directory this is: a later one could get its file ID from a
    /// network server, but would have another creation time, unless someone set
    /// it. So this is no proof against another user. `None` where the file
    /// system does not say when it was made.
    pub(crate) fn identity(&self) -> Result<Option<Identity>, ResolveError> {
        #[cfg(test)]
        if super::fault::is_unborn() {
            return Ok(None);
        }
        let found = stat(self.handle.as_handle())?;
        Ok((found.created != 0).then(|| Identity {
            id: id_of(&found),
            born: time(found.created),
        }))
    }

    /// What this directory is now, as [`Dir::stat`] says of a name: the
    /// directory held, whatever its name leads to since.
    ///
    /// # Errors
    /// The system's refusal.
    pub fn entry(&self) -> Result<Entry, ResolveError> {
        self.bounds.entry(&stat(self.handle.as_handle())?)
    }

    /// The names in this directory, raw, as the file system lists them (in
    /// UTF-8, but for a name that is not Unicode), without `.` and `..`;
    /// [`NamePolicy::from_disk`] reads them. An `Err` item means the listing
    /// could not go on, so it is incomplete: it never means that the names
    /// not listed were removed.
    ///
    /// # Errors
    /// The system's refusal to read the directory.
    pub fn entries(&self) -> Result<Entries, ResolveError> {
        Ok(Entries::of(self.handle.as_handle())?)
    }
}

/// The names in a directory ([`Dir::entries`]).
#[derive(Debug)]
pub struct Entries {
    /// A handle of this listing's own; `None` once it ended.
    dir: Option<OwnedHandle>,
    first: bool,
    listed: std::vec::IntoIter<Vec<u8>>,
}

impl Entries {
    fn of(dir: BorrowedHandle<'_>) -> io::Result<Self> {
        Ok(Self {
            dir: Some(reopen(dir, Access::Enter)?),
            first: true,
            listed: Vec::new().into_iter(),
        })
    }
}

impl Iterator for Entries {
    type Item = Result<Vec<u8>, ResolveError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(name) = self.listed.next() {
                return Some(Ok(name));
            }
            let more = names(self.dir.as_ref()?.as_handle(), self.first);
            self.first = false;
            match more {
                Ok(Some(more)) => self.listed = more.into_iter(),
                Ok(None) => self.dir = None,
                Err(e) => {
                    self.dir = None;
                    return Some(Err(ResolveError::Io(e)));
                }
            }
        }
    }
}

pub(crate) mod changes;
pub(super) mod write;

// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
pub(crate) mod tests;
