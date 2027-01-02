// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The resolver on Linux and macOS: descriptors and `*at` calls.

use std::fs::File;
use std::io::ErrorKind;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use super::common::{Bounds, unusable};
use super::{Create, Entry, FileId, Identity, Kind, Marker, OpenError, ResolveError, Time};
use crate::name::{HIDDEN_DIR, Name, NameError, NamePolicy};

#[cfg(any(target_os = "linux", target_os = "android"))]
use super::linux::{Opener, meta_at, meta_of};
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use super::walk::{Opener, meta_at, meta_of};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod list;
pub(super) mod lock;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod no_list;
pub(super) mod write;

#[cfg(any(target_os = "linux", target_os = "android"))]
use list::{List, pass_none_on};
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use no_list::{List, pass_none_on};

/// How a directory on the way is opened: read-only, never through a
/// symbolic link (`O_NOFOLLOW` makes one fail), never inherited by a child
/// process, and only if it is a directory.
pub(super) const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// How a file is opened for its content: as [`DIRECTORY`], but a file, and
/// without waiting (`O_NONBLOCK`: a FIFO swapped in is refused, not waited
/// on) or taking a terminal (`O_NOCTTY`).
const FILE: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);

/// How the root itself is opened: as the person's path leads, links and all
/// (it is their choice of folder), but only if it is a directory.
const ROOT: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// Whether the directory `chosen` lies in a folder: a directory above it holds
/// `.licketysync`, whoever's that is. One reached through a bind mount of a
/// folder's directory, or beneath a directory mounted on its own child, does not
/// show it.
///
/// # Errors
/// The system's refusal to say.
pub(crate) fn lies_in_folder(chosen: BorrowedFd<'_>) -> std::io::Result<bool> {
    let look = |at: &str| rustix::fs::statat(chosen, at, AtFlags::SYMLINK_NOFOLLOW);
    // Where it really is, whatever links lead to it: `..` is no link. The topmost
    // directory is its own `..`.
    let (mut at, mut above) = (String::from("."), String::from(".."));
    loop {
        let (this, next) = (look(&at)?, look(&above)?);
        if (this.st_dev, this.st_ino) == (next.st_dev, next.st_ino) {
            return Ok(false);
        }
        match look(&format!("{above}/{HIDDEN_DIR}")) {
            Ok(found) if FileType::from_raw_mode(found.st_mode).is_dir() => return Ok(true),
            Ok(_) | Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        at.clone_from(&above);
        above.push_str("/..");
    }
}

/// The mode of a directory made on the way: `0o777`, less the umask.
const DIRECTORY_MODE: Mode = Mode::RWXU.union(Mode::RWXG).union(Mode::RWXO);

/// The mode of the hidden directory: its owner's alone.
const HIDDEN_MODE: Mode = Mode::RWXU;

/// The walk's way to open one directory on the way: `openat`.
pub(super) fn walk_open(at: BorrowedFd<'_>, name: &str) -> Result<OwnedFd, Errno> {
    rustix::fs::openat(at, name, DIRECTORY, Mode::empty())
}

/// What a no-follow look at a name, or at a descriptor, found.
pub(super) struct Meta {
    pub(super) file_type: FileType,
    pub(super) id: FileId,
    /// The mount's ID, where the system reports one (Linux 5.8 and later).
    pub(super) mount: Option<u64>,
    pub(super) size: u64,
    pub(super) mtime: Time,
    pub(super) ctime: Time,
    /// When it was made, where the system reports it.
    pub(super) born: Option<Time>,
    /// The permission bits, `0o7777` at most.
    pub(super) mode: u32,
    pub(super) nlink: u64,
    /// The owner's user ID.
    pub(super) uid: u32,
    /// The group's ID.
    pub(super) gid: u32,
}

/// When what `st` describes was made: macOS alone reports it.
#[cfg(target_vendor = "apple")]
fn born(st: &Stat) -> Result<Option<Time>, Errno> {
    Ok(told(Time {
        secs: number(st.st_birthtime)?,
        nanos: number(st.st_birthtime_nsec)?,
    }))
}

/// `born` as macOS gives it, which is zero, or nothing sensible, where the file
/// system does not keep it.
#[cfg(any(target_vendor = "apple", test))]
pub(super) fn told(born: Time) -> Option<Time> {
    (born.secs > 0).then_some(born)
}

#[cfg(not(target_vendor = "apple"))]
#[expect(clippy::unnecessary_wraps, reason = "as on macOS")]
const fn born(_: &Stat) -> Result<Option<Time>, Errno> {
    Ok(None)
}

/// A `stat`'s fields as [`Meta`], with no mount ID.
pub(super) fn meta_from_stat(st: &Stat) -> Result<Meta, Errno> {
    let mode: u32 = number(st.st_mode)?;
    Ok(Meta {
        file_type: FileType::from_raw_mode(st.st_mode),
        id: FileId {
            dev: st.st_dev.widened(),
            ino: number(st.st_ino)?,
        },
        mount: None,
        size: number(st.st_size)?,
        mtime: Time {
            secs: number(st.st_mtime)?,
            nanos: number(st.st_mtime_nsec)?,
        },
        ctime: Time {
            secs: number(st.st_ctime)?,
            nanos: number(st.st_ctime_nsec)?,
        },
        born: born(st)?,
        mode: mode & 0o7777,
        nlink: number(st.st_nlink)?,
        uid: number(st.st_uid)?,
        gid: number(st.st_gid)?,
    })
}

/// A `stat` field as this crate keeps it. Generic, because the fields' types
/// differ by platform and architecture.
pub(super) fn number<T: TryInto<U>, U>(value: T) -> Result<U, Errno> {
    value.try_into().map_err(|_| Errno::OVERFLOW)
}

/// A `stat`'s device number (`dev_t`) as std's `MetadataExt::dev` reports
/// it. Linux's is a `u64`; macOS's is an `i32`, and devfs's is negative as
/// often as not (its `devfs_getattr` gives a 32-bit hash of a kernel
/// address), so it is sign-extended, as std's `as u64` does, never refused
/// as out of range.
pub(super) trait DeviceNumber {
    /// The device number as a `u64`.
    fn widened(self) -> u64;
}

impl DeviceNumber for u64 {
    fn widened(self) -> u64 {
        self
    }
}

impl DeviceNumber for i32 {
    fn widened(self) -> u64 {
        i64::from(self).cast_unsigned()
    }
}

impl Bounds {
    /// Whether `meta` is on the root's mount, and is not the hidden
    /// directory.
    pub(super) fn check(&self, meta: &Meta) -> Result<(), ResolveError> {
        self.within(meta.id, meta.mount)
    }

    /// What a no-follow look found, if it is a file or a directory that
    /// passes [`Bounds::check`].
    fn entry(&self, meta: &Meta) -> Result<Entry, ResolveError> {
        let kind = match meta.file_type {
            FileType::RegularFile => Kind::File,
            FileType::Directory => Kind::Directory,
            FileType::Symlink => return Err(ResolveError::Symlink),
            _ => return Err(ResolveError::Special),
        };
        self.check(meta)?;
        Ok(Entry {
            kind,
            id: meta.id,
            size: meta.size,
            mtime: meta.mtime,
            ctime: meta.ctime,
            mode: meta.mode,
            nlink: meta.nlink,
            born: meta.born,
        })
    }
}

/// The path of `name`, as the directory `dir` lists it.
pub(crate) fn joined(dir: &str, name: &[u8]) -> PathBuf {
    Path::new(dir).join(std::ffi::OsStr::from_bytes(name))
}

/// What a refusal within the hidden directory means for the whole of it.
fn unopened(e: ResolveError) -> OpenError {
    OpenError::Io(match e {
        ResolveError::Io(e) => e,
        e => std::io::Error::other(e),
    })
}

/// Something has the folder locked.
fn in_use() -> OpenError {
    OpenError::Io(ErrorKind::ResourceBusy.into())
}

fn io_error(e: Errno) -> ResolveError {
    ResolveError::Io(e.into())
}

/// What a failed call on a last component, or the last refusal of a
/// directory on the way, means.
pub(super) fn classify(e: Errno) -> ResolveError {
    match e {
        Errno::LOOP => ResolveError::Symlink,
        Errno::NOENT => ResolveError::NotFound,
        Errno::XDEV => ResolveError::OtherFileSystem,
        Errno::NAMETOOLONG => ResolveError::Unstorable(NameError::TooLong),
        // vfat, exFAT and ntfs3; ZFS with `utf8only`.
        Errno::INVAL | Errno::ILSEQ => ResolveError::Unstorable(NameError::FileSystem),
        e => io_error(e),
    }
}

/// What a failed open of the directory `name` on the way means. `ENOTDIR`
/// covers a file, a special file and, on Linux, a symbolic link
/// (`O_DIRECTORY` is judged before `O_NOFOLLOW`), so the name is examined,
/// without following it, to say which.
fn on_the_way(at: BorrowedFd<'_>, name: &str, e: Errno) -> ResolveError {
    if e != Errno::NOTDIR {
        return classify(e);
    }
    match meta_at(at, name) {
        Ok(meta) => match meta.file_type {
            FileType::Symlink => ResolveError::Symlink,
            FileType::RegularFile | FileType::Directory => ResolveError::NotADirectory,
            _ => ResolveError::Special,
        },
        // Not a file for certain: what lies beneath one is gone.
        Err(e) => classify(e),
    }
}

/// Refuses the directory `fd` when it is another folder's root.
fn refuse_root(fd: BorrowedFd<'_>) -> Result<(), ResolveError> {
    match meta_at(fd, HIDDEN_DIR) {
        Ok(meta) if meta.file_type == FileType::Directory => Err(ResolveError::NestedFolder),
        Ok(_) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(io_error(e)),
    }
}

/// Whether the user `euid` owns the hidden directory `meta` describes: one of
/// another user's is refused, since they could keep this folder's temporary
/// and archived files there. Where a file system invents or remaps owners (an
/// NFS export's `nobody`, CIFS or FUSE mounted without `uid=`), this fails
/// closed. The root itself has no owner rule: a folder shared by a group is
/// one a person may choose.
pub(super) fn owned_by(meta: &Meta, euid: u32) -> Result<(), OpenError> {
    if meta.uid == euid {
        Ok(())
    } else {
        Err(OpenError::HiddenNotOwned)
    }
}

/// Whether only its owner can write the hidden directory `meta` describes.
pub(super) fn private(meta: &Meta) -> Result<(), OpenError> {
    if meta.mode & 0o022 == 0 {
        Ok(())
    } else {
        Err(OpenError::HiddenWritable)
    }
}

/// What the hidden directory `fd`, or one within it, is, if it is this user's
/// and within `bounds`.
fn owned(fd: BorrowedFd<'_>, bounds: &Bounds) -> Result<Meta, OpenError> {
    let meta = meta_of(fd).map_err(|e| OpenError::Io(e.into()))?;
    owned_by(&meta, rustix::process::geteuid().as_raw())?;
    #[cfg(test)]
    if super::fault::is_foreign(meta.id.ino) {
        return Err(OpenError::HiddenNotOwned);
    }
    if bounds.check(&meta).is_err() {
        return Err(OpenError::Hidden);
    }
    Ok(meta)
}

/// Makes the hidden directory `fd`, or one within it, its owner's alone when
/// it has a looser mode, if it is [this user's](owned); what it is then. What
/// is made in it inherits no access control list.
fn make_private(fd: BorrowedFd<'_>, bounds: &Bounds) -> Result<Meta, OpenError> {
    let meta = owned(fd, bounds)?;
    // What is made in it would inherit the list, and is relieved of it if this
    // fails.
    let _ = pass_none_on(fd);
    narrowed(fd, meta)
}

/// Takes from others what the mode in `meta` gives them of the directory
/// `fd`, and refuses one that they can still write.
fn narrowed(fd: BorrowedFd<'_>, mut meta: Meta) -> Result<Meta, OpenError> {
    if meta.mode & 0o077 != 0 {
        match rustix::fs::fchmod(fd, HIDDEN_MODE) {
            // A file system whose modes come from its mount refuses: its
            // mode is judged as it is, below.
            Ok(()) | Err(Errno::PERM) => {}
            Err(e) => return Err(OpenError::Io(e.into())),
        }
        meta = meta_of(fd).map_err(|e| OpenError::Io(e.into()))?;
    }
    private(&meta)?;
    Ok(meta)
}

/// Whether the file system of the directory `meta` describes counts its
/// links: a directory has at least one, but some FUSE and network file
/// systems report none.
pub(super) fn counts_links(meta: &Meta) -> bool {
    meta.nlink > 0
}

/// Whether the hidden directory is still the one a root holds: what its name
/// leads to (`None`: nothing) is a directory of the identity `id`, and the
/// directory held (`held`) is still linked, where its file system counted
/// links when the root opened (`links_counted`).
pub(super) fn still_held(
    named: Option<&Meta>,
    held: &Meta,
    id: FileId,
    links_counted: bool,
) -> bool {
    named.is_some_and(|named| named.file_type == FileType::Directory && named.id == id)
        && (!links_counted || held.nlink > 0)
}

/// A folder's root, held open with its hidden directory, and the policy its
/// paths are judged by.
#[derive(Debug)]
pub struct Root {
    fd: OwnedFd,
    /// The hidden directory, held open; `None` for a root that is
    /// [not marked](Root::unmarked).
    hidden: Option<OwnedFd>,
    /// Whether the hidden directory's file system counted its links when the
    /// root opened (some FUSE and network file systems report none).
    links_counted: bool,
    bounds: Bounds,
    /// The hidden directory was found removed or replaced.
    changed: AtomicBool,
    pub(super) policy: NamePolicy,
    pub(super) marker: Marker,
    opener: Opener,
}

impl Root {
    /// Opens the folder's root at `path`, which may lead through symbolic
    /// links: it is the person's choice of folder. Nothing beneath it is
    /// ever reached so. Its `.licketysync` must be this user's and hold
    /// `marker`, or nothing is changed; an empty mount point stays empty. It is
    /// then held open and noted by its file ID, so that no other name reaches
    /// it. One with a looser mode (a copy's `0o755`, say) is narrowed to
    /// `0o700`, and one that group or others can still write after that is
    /// refused. The root itself has no owner rule.
    ///
    /// # Errors
    /// [`OpenError::Io`] when the root cannot be opened as a directory or
    /// examined, or has no hidden directory; [`OpenError::Hidden`] when its
    /// `.licketysync` is a symbolic link, a file or a mount point;
    /// [`OpenError::HiddenNotOwned`] when another user owns it (this fails
    /// closed where a file system invents or remaps owners);
    /// [`OpenError::Unmarked`] when it does not hold `marker`;
    /// [`OpenError::HiddenWritable`] when group or others can still write it
    /// after it was narrowed.
    pub fn open(path: &Path, policy: NamePolicy, marker: &Marker) -> Result<Self, OpenError> {
        Self::open_in(Self::open_root(path)?, policy, marker, Create::No)
    }

    /// Marks the directory `path` as the folder's, since the person chose it,
    /// and opens it as [`Root::open`] does: its `.licketysync` is made (mode
    /// `0o700`) when it is missing, and given `marker` when it is empty. One
    /// that has the marker stays as it is.
    ///
    /// # Errors
    /// As [`Root::open`]'s; [`OpenError::Unmarked`] when its `.licketysync` is
    /// another folder's or holds anything else; [`OpenError::Io`] too when it or
    /// the marker cannot be written, or something has it [locked](Root::lock).
    pub fn mark(path: &Path, policy: NamePolicy, marker: &Marker) -> Result<Self, OpenError> {
        Self::mark_in(Self::open_root(path)?, policy, marker)
    }

    /// The same for a directory that is open already, wherever a path leads by
    /// now.
    pub(crate) fn mark_in(
        fd: OwnedFd,
        policy: NamePolicy,
        marker: &Marker,
    ) -> Result<Self, OpenError> {
        Self::open_in(fd, policy, marker, Create::Directories)
    }

    fn open_in(
        fd: OwnedFd,
        policy: NamePolicy,
        marker: &Marker,
        create: Create,
    ) -> Result<Self, OpenError> {
        let bounds = Self::bounds_of(&fd)?;
        let hidden = Self::open_hidden(fd.as_fd(), bounds, policy, create)?;
        // Before anything in it, or its mode, is changed.
        let unwritten = marker.admits(&hidden, create)?;
        #[cfg(test)]
        if unwritten {
            super::fault::before(super::fault::Op::Narrow).map_err(|e| OpenError::Io(e.into()))?;
        }
        let meta = make_private(hidden.fd.as_fd(), &bounds)?;
        if unwritten {
            // What takes a marker off must not take this one for an older one's.
            let _lock = lock::take(&hidden).map_err(unopened)?.ok_or_else(in_use)?;
            // Until then others could have put something in it.
            marker.admits(&hidden, create)?;
            marker.write(&hidden)?;
        }
        Ok(Self {
            opener: Opener::new(fd.as_fd()).map_err(|e| OpenError::Io(e.into()))?,
            fd,
            hidden: Some(hidden.fd),
            links_counted: counts_links(&meta),
            bounds: Bounds {
                hidden: Some(meta.id),
                ..bounds
            },
            changed: AtomicBool::new(false),
            policy,
            marker: marker.clone(),
        })
    }

    /// The hidden directory in the root `fd`, which must be this user's, made
    /// first when it is missing and `create` says so.
    fn open_hidden(
        fd: BorrowedFd<'_>,
        bounds: Bounds,
        policy: NamePolicy,
        create: Create,
    ) -> Result<Dir, OpenError> {
        let open = || walk_open(fd, HIDDEN_DIR);
        let hidden = match create {
            Create::No => open(),
            Create::Directories => write::open_or_make(fd, HIDDEN_DIR, HIDDEN_MODE, open),
        };
        let hidden = hidden.map_err(|e| match e {
            // O_DIRECTORY and O_NOFOLLOW refuse a link with either.
            Errno::LOOP | Errno::NOTDIR => OpenError::Hidden,
            e => OpenError::Io(e.into()),
        })?;
        owned(hidden.as_fd(), &bounds)?;
        Ok(Dir {
            fd: hidden,
            bounds,
            policy,
        })
    }

    /// The marker in the directory `dir`, of whatever folder, if this device made
    /// it: it has the device's value, and is in a file of this user's.
    ///
    /// # Errors
    /// The system's refusal to say, and [`OpenError::Hidden`] and
    /// [`OpenError::HiddenNotOwned`] as [`Root::open`]'s.
    pub fn marked(
        dir: impl AsFd,
        policy: NamePolicy,
        device: [u8; 16],
    ) -> Result<Option<Marker>, OpenError> {
        let fd = Self::reopen(dir)?;
        match Self::open_hidden(fd.as_fd(), Self::bounds_of(&fd)?, policy, Create::No) {
            Err(OpenError::Io(e)) if e.kind() == ErrorKind::NotFound => Ok(None),
            hidden => Marker::of(&hidden?, device).map_err(unopened),
        }
    }

    /// Takes back what [`Root::mark`] did to the directory `dir`: removes its
    /// `.licketysync` if that holds `marker` and nothing else, or is what a crash
    /// left of marking it or of this. Whether that was so or there is none;
    /// otherwise nothing is changed: another folder's stays, and so does one
    /// that holds more, such as an archive. After an error or a crash this can be
    /// called again.
    ///
    /// # Errors
    /// [`OpenError::Io`] when the directory cannot be changed, or something has
    /// the folder [locked](Root::lock); [`OpenError::Hidden`] and
    /// [`OpenError::HiddenNotOwned`] as [`Root::open`]'s.
    pub fn unmark(dir: impl AsFd, policy: NamePolicy, marker: &Marker) -> Result<bool, OpenError> {
        let fd = Self::reopen(dir)?;
        let bounds = Self::bounds_of(&fd)?;
        let hidden = match Self::open_hidden(fd.as_fd(), bounds, policy, Create::No) {
            Err(OpenError::Io(e)) if e.kind() == ErrorKind::NotFound => return Ok(true),
            found => found?,
        };
        // Nothing is marked or unmarked meanwhile.
        let _lock = lock::take(&hidden).map_err(unopened)?.ok_or_else(in_use)?;
        match marker.admits(&hidden, Create::Directories) {
            Err(OpenError::Unmarked) => return Ok(false),
            admitted => admitted?,
        };
        if !Marker::remove(&hidden).map_err(unopened)? {
            return Ok(false);
        }
        write::remove_hidden(fd.as_fd()).map_err(unopened)?;
        Ok(true)
    }

    /// Whether `path` still leads to this root: not once it is unmounted, moved
    /// or replaced. `None` when this process or the system lacks what it takes
    /// to tell.
    pub(crate) fn is_at(&self, path: &Path) -> Option<bool> {
        let id = |fd: BorrowedFd<'_>| meta_of(fd).map(|meta| meta.id);
        let there = rustix::fs::open(path, ROOT, Mode::empty()).and_then(|fd| id(fd.as_fd()));
        #[cfg(test)]
        let there = if super::fault::has_run_out() {
            Err(Errno::MFILE)
        } else {
            there
        };
        match there {
            Ok(there) => Some(id(self.fd.as_fd()) == Ok(there)),
            Err(Errno::MFILE | Errno::NFILE | Errno::NOMEM | Errno::INTR) => None,
            Err(_) => Some(false),
        }
    }

    /// The directory `fd` before it is [marked](Root::mark) as the folder's,
    /// to see what it holds: nothing is made or changed, and its hidden directory,
    /// if it has one, is not looked at. `marker` is the one it is to get.
    ///
    /// # Errors
    /// [`OpenError::Io`] when it cannot be examined.
    pub(crate) fn unmarked(
        fd: OwnedFd,
        policy: NamePolicy,
        marker: &Marker,
    ) -> Result<Self, OpenError> {
        let bounds = Self::bounds_of(&fd)?;
        Ok(Self {
            opener: Opener::new(fd.as_fd()).map_err(|e| OpenError::Io(e.into()))?,
            fd,
            hidden: None,
            links_counted: false,
            bounds,
            changed: AtomicBool::new(false),
            policy,
            marker: marker.clone(),
        })
    }

    pub(crate) fn open_root(path: &Path) -> Result<OwnedFd, OpenError> {
        rustix::fs::open(path, ROOT, Mode::empty()).map_err(|e| OpenError::Io(e.into()))
    }

    /// A root that is open already, though maybe only to tell which it is.
    pub(crate) fn reopen(dir: impl AsFd) -> Result<OwnedFd, OpenError> {
        rustix::fs::openat(dir, ".", ROOT, Mode::empty()).map_err(|e| OpenError::Io(e.into()))
    }

    /// The root's device and mount.
    fn bounds_of(fd: &OwnedFd) -> Result<Bounds, OpenError> {
        let meta = meta_of(fd.as_fd()).map_err(|e| OpenError::Io(e.into()))?;
        Ok(Bounds {
            dev: meta.id.dev,
            mount: meta.mount,
            hidden: None,
        })
    }

    /// Whether the hidden directory is still the one this root opened: its
    /// name leads to a directory of the identity noted, and the directory
    /// held is still linked (a removed one, whose inode number a new
    /// directory took, is not). Once it is not, the root refuses for good: it
    /// must be opened again. A [`Dir`] handed out before keeps working; it
    /// was checked when it was resolved.
    fn verify(&self) -> Result<(), ResolveError> {
        let (Some(id), Some(held)) = (self.bounds.hidden, self.hidden.as_ref()) else {
            return Ok(());
        };
        if self.changed.load(Ordering::Relaxed) {
            return Err(ResolveError::RootChanged);
        }
        let named = match meta_at(self.fd.as_fd(), HIDDEN_DIR) {
            Ok(named) => Some(named),
            Err(Errno::NOENT) => None,
            Err(e) => return Err(io_error(e)),
        };
        let meta = meta_of(held.as_fd()).map_err(io_error)?;
        if !still_held(named.as_ref(), &meta, id, self.links_counted) {
            self.changed.store(true, Ordering::Relaxed);
            return Err(ResolveError::RootChanged);
        }
        // A `chmod -R` on the folder can have opened it since.
        owned_by(&meta, rustix::process::geteuid().as_raw())
            .and_then(|()| narrowed(held.as_fd(), meta))
            .map_err(unusable)?;
        Ok(())
    }

    /// The hidden directory, through the descriptor this root holds.
    ///
    /// # Errors
    /// [`ResolveError::RootChanged`] when it was removed or replaced,
    /// [`ResolveError::HiddenNotPrivate`] when others can write it and that
    /// cannot be mended, or the system's refusal.
    pub fn hidden_dir(&self) -> Result<Dir, ResolveError> {
        self.verify()?;
        let held = self.hidden.as_ref().ok_or(ResolveError::NotFound)?;
        let fd = rustix::io::fcntl_dupfd_cloexec(held, 0).map_err(io_error)?;
        Ok(self.wrap(fd))
    }

    fn wrap(&self, fd: OwnedFd) -> Dir {
        Dir {
            fd,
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
        #[cfg(test)]
        if super::fault::has_run_out() {
            return Err(io_error(Errno::MFILE));
        }
        let fd = rustix::io::fcntl_dupfd_cloexec(&self.fd, 0).map_err(io_error)?;
        Ok(self.wrap(fd))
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
        let at = above.fd.as_fd();
        let open = || self.opener.open_dir(at, name);
        let opened = match create {
            Create::No => open(),
            Create::Directories => write::open_or_make(at, name, DIRECTORY_MODE, open),
        };
        let fd = opened.map_err(|e| on_the_way(at, name, e))?;
        self.bounds.check(&meta_of(fd.as_fd()).map_err(io_error)?)?;
        refuse_root(fd.as_fd())?;
        let dir = self.wrap(fd);
        self.marker.refuse_hidden(&dir)?;
        Ok(dir)
    }
}

/// The test-only switch to the walk: compiled only in this crate's own test
/// build (`cfg(test)`), so that no other build can reach it.
#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "android"))]
impl Root {
    /// Makes this root walk with `openat`, as on a kernel without `openat2`.
    pub(super) fn force_walk(&mut self) {
        self.opener.force_walk();
    }

    /// Whether this root walks.
    pub(super) fn walks(&self) -> bool {
        self.opener.walks()
    }

    /// How many directories this root opened by `openat2`.
    pub(super) fn by_openat2(&self) -> usize {
        self.opener.by_openat2()
    }

    /// How many directories this root walked to after `openat2` gave up.
    pub(super) fn fell_back(&self) -> usize {
        self.opener.fell_back()
    }
}

/// A directory beneath (or at) a folder's root, held open; every name in it
/// is reached through it.
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
    bounds: Bounds,
    pub(super) policy: NamePolicy,
}

impl Dir {
    /// The descriptor of the directory held, to place a watch on it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn held(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// What is at `name`, without following it: `None` when nothing is.
    ///
    /// # Errors
    /// [`ResolveError::Unstorable`] for a name this directory's policy
    /// refuses, [`ResolveError::Symlink`], [`ResolveError::Special`],
    /// [`ResolveError::OtherFileSystem`] (a mount point),
    /// [`ResolveError::HiddenDirectory`], or the system's refusal.
    pub fn stat(&self, name: &Name) -> Result<Option<Entry>, ResolveError> {
        self.admit(name)?;
        match meta_at(self.fd.as_fd(), name.as_str()) {
            Ok(meta) => self.bounds.entry(&meta).map(Some),
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(classify(e)),
        }
    }

    /// What is at `raw`, a name as [`Dir::entries`] gave it, which no [`Name`]
    /// can be or which reads as another's: to know it, never to open or change
    /// it. Never follows it.
    ///
    /// # Errors
    /// As [`Dir::stat`], and [`ResolveError::NotFound`] when nothing is there or
    /// `raw` is no name.
    pub(crate) fn stat_raw(&self, raw: &[u8]) -> Result<Entry, ResolveError> {
        if matches!(raw, b"" | b"." | b"..") || raw.contains(&b'/') || raw.contains(&0) {
            return Err(ResolveError::NotFound);
        }
        let meta = meta_at(self.fd.as_fd(), raw).map_err(|e| match e {
            Errno::NOENT => ResolveError::NotFound,
            e => io_error(e),
        })?;
        self.bounds.entry(&meta)
    }

    /// Whether `spelling`, a name in any form, leads to what `entry`
    /// describes; `None` when the system does not say. Never follows it.
    pub(crate) fn leads_to(&self, spelling: &str, entry: &Entry) -> Option<bool> {
        if matches!(spelling, "" | "." | "..") || spelling.contains(['/', '\0']) {
            return None;
        }
        match meta_at(self.fd.as_fd(), spelling) {
            Ok(meta) => Some(meta.id == entry.id),
            Err(Errno::NOENT) => Some(false),
            Err(_) => None,
        }
    }

    /// Opens the file at `name` to read it, never following it, and only if
    /// it is still the regular file `expect` describes, on the root's mount:
    /// the same identity, size, times, mode and links.
    ///
    /// # Errors
    /// [`ResolveError::Changed`] when it is not, [`ResolveError::Symlink`]
    /// and [`ResolveError::Special`] for what is never read,
    /// [`ResolveError::OtherFileSystem`], [`ResolveError::NotFound`] when it
    /// is gone, [`ResolveError::Unstorable`] for a name this directory's
    /// policy refuses, or the system's refusal.
    pub fn open_file(&self, name: &Name, expect: &Entry) -> Result<File, ResolveError> {
        self.admit(name)?;
        let fd = rustix::fs::openat(&self.fd, name.as_str(), FILE, Mode::empty()).map_err(|e| {
            match e {
                // A socket: Linux says ENXIO, macOS EOPNOTSUPP.
                Errno::NXIO | Errno::OPNOTSUPP => ResolveError::Special,
                e => classify(e),
            }
        })?;
        let found = self.bounds.entry(&meta_of(fd.as_fd()).map_err(io_error)?)?;
        if found.kind != Kind::File || found != *expect {
            return Err(ResolveError::Changed);
        }
        Ok(File::from(fd))
    }

    /// Which directory this is, for good: a later one can get its inode, but
    /// not the time it was made. `None` where the system does not report that.
    pub(crate) fn identity(&self) -> Result<Option<Identity>, ResolveError> {
        #[cfg(test)]
        if super::fault::is_unborn() {
            return Ok(None);
        }
        let meta = meta_of(self.fd.as_fd()).map_err(io_error)?;
        Ok(meta.born.map(|born| Identity { id: meta.id, born }))
    }

    /// What this directory is now, as [`Dir::stat`] says of a name: the
    /// directory held, whatever its name leads to since.
    ///
    /// # Errors
    /// The system's refusal.
    pub fn entry(&self) -> Result<Entry, ResolveError> {
        self.bounds
            .entry(&meta_of(self.fd.as_fd()).map_err(io_error)?)
    }

    /// The names in this directory, raw, as the file system lists them,
    /// without `.` and `..`; [`NamePolicy::from_disk`] reads them. An `Err`
    /// item means the listing could not go on, so it is incomplete: it never
    /// means that the names not listed were removed.
    ///
    /// # Errors
    /// The system's refusal to read the directory.
    pub fn entries(&self) -> Result<Entries, ResolveError> {
        rustix::fs::Dir::read_from(&self.fd)
            .map(|dir| Entries { dir })
            .map_err(io_error)
    }
}

/// The names in a directory ([`Dir::entries`]).
#[derive(Debug)]
pub struct Entries {
    dir: rustix::fs::Dir,
}

impl Iterator for Entries {
    type Item = Result<Vec<u8>, ResolveError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.dir.read()? {
                Ok(entry) => {
                    let name = entry.file_name().to_bytes();
                    if name != b"." && name != b".." {
                        return Some(Ok(name.to_vec()));
                    }
                }
                Err(e) => return Some(Err(io_error(e))),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;
    use crate::resolver::scratch::{self, Scratch};

    /// Taken for a file, it would say that all beneath it is gone.
    #[test]
    fn a_directory_that_vanished_as_it_was_opened_is_no_file() {
        let scratch = Scratch::new();
        scratch.file("file", b"x");
        let root = scratch::open(&scratch.root(), NamePolicy::native()).unwrap();
        let why = |name| on_the_way(root.fd.as_fd(), name, Errno::NOTDIR);
        assert!(matches!(why("gone"), ResolveError::NotFound));
        assert!(matches!(why("file"), ResolveError::NotADirectory));
    }
}
