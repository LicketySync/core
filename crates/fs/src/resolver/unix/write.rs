// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Changing the disk, one call at a time, for the [writer](crate::writer):
//! each through a directory's descriptor, on a name in it, never through a
//! symbolic link. The tests stop or fail each call (`resolver::fault`).

use std::fs::File;
use std::io::ErrorKind;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt;

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Timespec, Timestamps, UTIME_OMIT};
use rustix::io::Errno;

use super::super::{Create, Entry, FileId, Marker, NewFile, Onto, ResolveError, Time};
use super::{
    DIRECTORY_MODE, Dir, HIDDEN_DIR, HIDDEN_MODE, List, Meta, classify, io_error, make_private,
    meta_at, meta_of, pass_none_on, walk_open,
};
use crate::name::{Name, NameError};

#[cfg(test)]
use super::super::fault::{self, Change, Op};

/// What [`Dir::keep`] and [`Dir::make_dir`] keep other programs from while it
/// lives: nothing here, where no open file stops a move.
pub(crate) struct Kept;

/// How a file is made: open to write, and only if nothing has its name.
const NEW: OFlags = OFlags::RDWR
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The mode of a file made: `0o666`, less the umask, which tells the system's
/// default; it is its owner's alone as soon as that is known. It is made in
/// the hidden directory, which no one else can enter.
const FILE_MODE: Mode = Mode::from_bits_truncate(0o666);

/// Whether this is a file of this user's.
fn is_mine(meta: &Meta) -> bool {
    #[cfg(test)]
    if fault::is_foreign(meta.id.ino) {
        return false;
    }
    meta.uid == rustix::process::geteuid().as_raw()
}

/// Whether a no-replace rename failed because the file system or a sandbox
/// refuses the flag, not the rename: `EINVAL` (ZFS before 2.2, NFS, some FUSE
/// file systems), `ENOTSUP` (macOS), `ENOSYS` or `EPERM` (sandboxes; a real
/// `EPERM` meets the fallback too, which fails with it again).
pub(super) fn refuses_flag(e: Errno) -> bool {
    matches!(e, Errno::INVAL | Errno::NOSYS | Errno::PERM) || unsupported(e)
}

/// `ENOTSUP` or `EOPNOTSUPP`: one number on Linux, two on macOS.
fn unsupported(e: Errno) -> bool {
    e == Errno::NOTSUP || e == Errno::OPNOTSUPP
}

/// A rename that fails with `EEXIST` when `to_name` is taken.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn rename_noreplace(from: &Dir, name: &Name, to: &Dir, to_name: &Name) -> Result<(), Errno> {
    #[cfg(test)]
    if fault::refuses_flags() {
        return Err(Errno::INVAL);
    }
    let flags = rustix::fs::RenameFlags::NOREPLACE;
    rustix::fs::renameat_with(&from.fd, name.as_str(), &to.fd, to_name.as_str(), flags)?;
    #[cfg(test)]
    record_moved(from, name, to, to_name);
    #[cfg(test)]
    fault::after()?;
    Ok(())
}

/// A rename that replaces a file at `to_name`, or an empty directory there
/// when `name` is one.
fn rename(from: &Dir, name: &Name, to: &Dir, to_name: &Name) -> Result<(), Errno> {
    rustix::fs::renameat(&from.fd, name.as_str(), &to.fd, to_name.as_str())?;
    #[cfg(test)]
    record_moved(from, name, to, to_name);
    #[cfg(test)]
    fault::after()?;
    Ok(())
}

/// Records that `name` in `from` is now `to_name` in `to`.
#[cfg(test)]
fn record_moved(from: &Dir, name: &Name, to: &Dir, to_name: &Name) {
    fault::record(|| Change::Move {
        node: node_at(to.fd.as_fd(), to_name.as_str()),
        from: node(from.fd.as_fd()),
        name: name.as_str().to_owned(),
        to: node(to.fd.as_fd()),
        to_name: to_name.as_str().to_owned(),
    });
}

/// No such rename here: always the fallback.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn rename_noreplace(_: &Dir, _: &Name, _: &Dir, _: &Name) -> Result<(), Errno> {
    Err(Errno::NOTSUP)
}

/// `time` as the system takes it, which has other uses for a number of
/// nanoseconds that is no part of a second.
fn timespec(time: Time) -> Option<Timespec> {
    const SECOND: u32 = 1_000_000_000;
    Some(Timespec {
        tv_sec: time.secs.checked_add((time.nanos / SECOND).into())?,
        tv_nsec: (time.nanos % SECOND).into(),
    })
}

/// A refusal to set a file's mode or time that leaves the file as it is: a
/// file system that keeps none, or keeps it for its mount's owner.
fn tolerated(result: Result<(), Errno>) -> Result<(), ResolveError> {
    match result {
        Err(e) if !refuses_flag(e) => Err(io_error(e)),
        _ => Ok(()),
    }
}

/// Writes `bytes` at `offset` in `file`.
pub(crate) fn write_at(file: &File, bytes: &[u8], offset: u64) -> Result<(), ResolveError> {
    #[cfg(test)]
    fault::before(Op::Write).map_err(io_error)?;
    file.write_all_at(bytes, offset).map_err(ResolveError::Io)?;
    #[cfg(test)]
    fault::record(|| Change::Write {
        node: node(file.as_fd()),
        offset,
        bytes: bytes.to_vec(),
    });
    Ok(())
}

/// The inode number of what `fd` holds, for the tests' record of changes.
#[cfg(test)]
fn node(fd: BorrowedFd<'_>) -> u64 {
    meta_of(fd).map_or(0, |meta| u64::try_from(meta.id.ino).unwrap_or(0))
}

/// The inode number of what is at `name` in `at`, as [`node`].
#[cfg(test)]
fn node_at(at: BorrowedFd<'_>, name: &str) -> u64 {
    meta_at(at, name).map_or(0, |meta| u64::try_from(meta.id.ino).unwrap_or(0))
}

/// Records that `name` was made in `at`.
#[cfg(test)]
fn record_made(at: BorrowedFd<'_>, name: &str, directory: bool) {
    fault::record(|| Change::Make {
        dir: node(at),
        name: name.to_owned(),
        node: node_at(at, name),
        directory,
    });
}

/// A file's group and access control list, or those the system would give a
/// thing made in a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Group {
    id: u32,
    /// Its directory passes its group on, which a directory made there does
    /// too (the set-group-ID bit).
    inherited: bool,
    list: List,
    /// They are a directory's to give, not a file's.
    new: bool,
}

impl Group {
    /// Whether the file has an access control list, or may have one: then the
    /// group's permission bits do not say what the group may do.
    pub(crate) fn is_listed(&self) -> bool {
        self.list != List::None
    }
}

/// `mode` for a file whose group could not be made the one the bits were for.
/// That group's members are among everyone else now, and the group it has was
/// among them: both get only what both had.
pub(crate) const fn without_group(mode: u32) -> u32 {
    let both = (mode >> 3) & mode & 0o007;
    (mode & !0o077) | (both << 3) | both
}

/// Gives the file or directory `fd` the group `group`, if it has another, and
/// its list; the mode it may then have, `mode` or less, and whether it has the
/// group. With no `mode`, it is what a list of its directory's says, as the
/// system does, or `default`.
fn give_group(
    fd: BorrowedFd<'_>,
    mode: Option<u32>,
    default: u32,
    group: &Group,
) -> Result<(u32, bool), ResolveError> {
    let change = || rustix::fs::fchown(fd, None, Some(rustix::fs::Gid::from_raw(group.id)));
    #[cfg(test)]
    let change = || fault::before(Op::Group).and_then(|()| change());
    let meta = meta_of(fd).map_err(io_error)?;
    let given = meta.gid == group.id
        || match change() {
            Ok(()) => true,
            Err(e) if refuses_flag(e) => false,
            Err(e) => return Err(io_error(e)),
        };
    let directory = meta.file_type == FileType::Directory;
    let listed = group.list.give(fd, given, directory).map_err(io_error)?;
    let mode = match (mode, listed) {
        (Some(mode), _) => mode,
        // The list set the mode.
        (None, Some(true)) => {
            let most = if directory { 0o777 } else { 0o666 };
            meta_of(fd).map_err(io_error)?.mode & most
        }
        (None, _) => default,
    };
    let mode = match listed {
        // The group bits were the list's mask, and say nothing of the group.
        Some(false) if given && !group.new => mode & !0o070,
        Some(false) => mode & !0o077,
        _ if given => mode,
        _ => without_group(mode),
    };
    Ok((mode, given))
}

/// The mode the system gave `fd`, just made, which `meta` describes. If it
/// inherited a list, that set the mode, not the system: its owner's bits only.
fn default_mode(fd: BorrowedFd<'_>, meta: &Meta) -> u32 {
    if List::of(fd) == List::None {
        meta.mode
    } else {
        meta.mode & !0o077
    }
}

/// Refuses the directory `fd` when it is another folder's root. In one that
/// this user can read but not search, no name can be looked up: it is listed.
fn refuse_root(fd: BorrowedFd<'_>) -> Result<(), ResolveError> {
    match super::refuse_root(fd) {
        Err(ResolveError::Io(e)) if e.kind() == ErrorKind::PermissionDenied => {}
        answer => return answer,
    }
    // Not `Dir::read_from`, which looks `.` up.
    let fd = rustix::io::fcntl_dupfd_cloexec(fd, 0).map_err(io_error)?;
    for entry in rustix::fs::Dir::new(fd).map_err(io_error)? {
        let entry = entry.map_err(io_error)?;
        // Of a type that the file system does not say, it may be one.
        if matches!(entry.file_type(), FileType::Directory | FileType::Unknown)
            && (entry.file_name().to_bytes()).eq_ignore_ascii_case(HIDDEN_DIR.as_bytes())
        {
            return Err(ResolveError::NestedFolder);
        }
    }
    Ok(())
}

/// Gives `file` the group `group` and its list, or takes the bits that were for
/// it away, the permission bits `mode` (`0o777` at most, so never set-user-ID,
/// set-group-ID or sticky) and the modification time `mtime`, as far as its
/// file system keeps them.
pub(crate) fn describe(
    file: &File,
    mode: Option<u32>,
    default: u32,
    group: &Group,
    mtime: Time,
) -> Result<(), ResolveError> {
    #[cfg(test)]
    fault::before(Op::Describe).map_err(io_error)?;
    let (mode, _) = give_group(file.as_fd(), mode, default, group)?;
    tolerated(rustix::fs::fchmod(file, permissions(mode)?))?;
    if let Some(last_modification) = timespec(mtime) {
        // Not std's `set_modified`, which takes no time after January 2038 from
        // the static program for 32-bit ARM.
        let times = Timestamps {
            last_access: Timespec {
                tv_sec: 0,
                tv_nsec: UTIME_OMIT,
            },
            last_modification,
        };
        time_tolerated(rustix::fs::futimens(file, &times))?;
    }
    #[cfg(test)]
    fault::record(|| Change::Mode {
        node: node(file.as_fd()),
        mode,
    });
    Ok(())
}

/// [`tolerated`], and a time that the system cannot take: Linux before 5.1 takes
/// none after January 2038 from a 32-bit program.
fn time_tolerated(result: Result<(), Errno>) -> Result<(), ResolveError> {
    match result {
        Err(Errno::OVERFLOW) => Ok(()),
        result => tolerated(result),
    }
}

/// The nine permission bits of `mode`.
fn permissions(mode: u32) -> Result<Mode, ResolveError> {
    let bits = super::number(mode & 0o777).map_err(io_error)?;
    Ok(Mode::from_bits_truncate(bits))
}

/// Whether a flush waits for the disk: always, but in the tests, where only a
/// few do.
#[cfg(not(test))]
const fn waits() -> bool {
    true
}
#[cfg(test)]
use fault::waits;

/// At most `len` bytes of `file` from `offset`; fewer only at its end.
pub(crate) fn read_at(file: &File, offset: u64, len: usize) -> Result<Vec<u8>, ResolveError> {
    let mut bytes = vec![0; len];
    let mut filled = 0;
    while let Some(rest) = bytes.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match file.read_at(rest, offset.saturating_add(filled as u64)) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(ResolveError::Io(e)),
        }
    }
    bytes.truncate(filled);
    Ok(bytes)
}

/// Waits until `file`'s content and metadata are on the disk.
pub(crate) fn sync_file(file: &File) -> Result<(), ResolveError> {
    #[cfg(test)]
    fault::before(Op::SyncFile)
        .inspect_err(|_| {
            fault::record(|| Change::SyncFailed {
                node: node(file.as_fd()),
            });
        })
        .map_err(io_error)?;
    if waits() {
        file.sync_all().map_err(ResolveError::Io)?;
    }
    #[cfg(test)]
    fault::record(|| Change::SyncFile {
        node: node(file.as_fd()),
    });
    Ok(())
}

/// Waits until the names in the directory `dir` are on the disk. Some network
/// and FUSE file systems cannot (`EINVAL`), which is not a failure.
fn sync_dir(dir: BorrowedFd<'_>) -> Result<(), Errno> {
    #[cfg(test)]
    fault::before(Op::SyncDir)?;
    #[cfg(target_vendor = "apple")]
    let flush = rustix::fs::fcntl_fullfsync;
    #[cfg(not(target_vendor = "apple"))]
    let flush = rustix::fs::fsync;
    let synced = if waits() { flush(dir) } else { Ok(()) };
    match synced {
        Err(e) if e != Errno::INVAL && !unsupported(e) => Err(e),
        _ => {
            #[cfg(test)]
            fault::record(|| Change::SyncDir { dir: node(dir) });
            Ok(())
        }
    }
}

/// Removes `name` in `at`; one already gone is no error, nor is an error after
/// which it is gone, as a network or failing disk can answer.
fn unlink(at: BorrowedFd<'_>, name: &str, flags: AtFlags) -> Result<(), Errno> {
    #[cfg(test)]
    let was = node_at(at, name);
    let removed = rustix::fs::unlinkat(at, name, flags);
    #[cfg(test)]
    let removed = removed.and_then(|()| {
        fault::record(|| Change::Remove {
            dir: node(at),
            name: name.to_owned(),
            node: was,
        });
        fault::after()
    });
    match removed {
        Err(_) if matches!(meta_at(at, name), Err(Errno::NOENT)) => Ok(()),
        removed => removed,
    }
}

/// Removes the hidden directory in the root `at` if it is empty; that is on the
/// disk once this returns.
pub(super) fn remove_hidden(at: BorrowedFd<'_>) -> Result<(), ResolveError> {
    #[cfg(test)]
    fault::before(Op::Remove).map_err(io_error)?;
    unlink(at, HIDDEN_DIR, AtFlags::REMOVEDIR).map_err(io_error)?;
    sync_dir(at).map_err(io_error)
}

/// Makes the directory `name` in `at` with `mode`, less the umask, unless
/// something has the name, and waits until its name is on the disk: a file
/// flushed in a directory that a crash takes away is lost with it. So is that
/// of one that another program makes at once. One made here whose name could
/// not be flushed is removed, so that the next attempt flushes it.
fn make_on_the_way(at: BorrowedFd<'_>, name: &str, mode: Mode) -> Result<(), Errno> {
    #[cfg(test)]
    fault::before(Op::MakeDir)?;
    match rustix::fs::mkdirat(at, name, mode) {
        Ok(()) => {
            #[cfg(test)]
            record_made(at, name, true);
            sync_dir(at).inspect_err(|_| {
                // It is empty, or someone's who filled it at once, and stays.
                let _ = unlink(at, name, AtFlags::REMOVEDIR);
            })
        }
        Err(Errno::EXIST) => sync_dir(at),
        Err(e) => Err(e),
    }
}

/// The directory that `open` opens, `name` in `at`, made with `mode` when it is
/// missing.
pub(super) fn open_or_make(
    at: BorrowedFd<'_>,
    name: &str,
    mode: Mode,
    open: impl Fn() -> Result<OwnedFd, Errno>,
) -> Result<OwnedFd, Errno> {
    match open() {
        Err(Errno::NOENT) => make_on_the_way(at, name, mode).and_then(|()| open()),
        opened => opened,
    }
}

impl Dir {
    /// What is at `name`, as [`Dir::stat`] says, and its group and list.
    pub(crate) fn look(&self, name: &Name) -> Result<Option<(Entry, Group)>, ResolveError> {
        self.admit(name)?;
        match meta_at(self.fd.as_fd(), name.as_str()) {
            Ok(mut meta) => {
                let mut list = List::None;
                if meta.file_type == FileType::RegularFile {
                    list = List::UNTOLD;
                    if let Some(fd) = self.open_to_ask(name) {
                        // All of one file, whatever the name led to before.
                        meta = meta_of(fd.as_fd()).map_err(io_error)?;
                        list = List::of(fd.as_fd());
                    }
                }
                let group = Group {
                    id: meta.gid,
                    inherited: false,
                    list,
                    new: false,
                };
                Ok(Some((self.bounds.entry(&meta)?, group)))
            }
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(classify(e)),
        }
    }

    /// The regular file `name`, opened to ask it for its access control list;
    /// `None` when it cannot be, or no lists are told here.
    fn open_to_ask(&self, name: &Name) -> Option<OwnedFd> {
        if !cfg!(any(target_os = "linux", target_os = "android")) {
            return None;
        }
        rustix::fs::openat(&self.fd, name.as_str(), super::FILE, Mode::empty()).ok()
    }

    /// Another directory of the same file system and policy.
    const fn beside(&self, fd: OwnedFd) -> Self {
        Self {
            fd,
            bounds: self.bounds,
            policy: self.policy,
        }
    }

    /// Keeps other programs from holding this directory open so that nothing can
    /// be put in it: only Windows lets one.
    #[expect(
        clippy::unnecessary_wraps,
        clippy::unused_self,
        reason = "as on Windows"
    )]
    pub(crate) const fn keep(&self) -> Result<Kept, ResolveError> {
        Ok(Kept)
    }

    /// Refuses the directory `name` when it is another folder's root, or a hidden
    /// directory that `marker` knows: their mode and place are not this folder's
    /// to change. One that this user can neither search nor list passes: only
    /// for a caller that then changes nothing in it or of it.
    pub(crate) fn refuse_nested(&self, name: &Name, marker: &Marker) -> Result<(), ResolveError> {
        self.admit(name)?;
        let (at, name) = (self.fd.as_fd(), name.as_str());
        match walk_open(at, name) {
            Ok(fd) => {
                refuse_root(fd.as_fd())?;
                marker.refuse_hidden(&self.beside(fd))
            }
            Err(Errno::ACCESS) => Ok(()),
            Err(e) => Err(super::on_the_way(at, name, e)),
        }
    }

    /// The group the system gives what is made in this directory (this
    /// user's, or the directory's own where that is passed on), and the list.
    pub(crate) fn group_for_new(&self) -> Result<Group, ResolveError> {
        let (id, inherited) = self.group_given()?;
        Ok(Group {
            id,
            inherited,
            list: List::passed_on(self.fd.as_fd()),
            new: true,
        })
    }

    /// The group that what is made in this directory gets, and whether as the
    /// directory's own that is passed on.
    fn group_given(&self) -> Result<(u32, bool), ResolveError> {
        let meta = meta_of(self.fd.as_fd()).map_err(io_error)?;
        let inherited = meta.mode & 0o2000 != 0;
        let id = if inherited || cfg!(target_vendor = "apple") {
            meta.gid
        } else {
            rustix::process::getegid().as_raw()
        };
        Ok((id, inherited))
    }

    /// Whether what is made in this directory gets the group `group` is.
    pub(crate) fn gives(&self, group: &Group) -> Result<bool, ResolveError> {
        Ok(self.group_given()?.0 == group.id)
    }

    /// Whether this directory has an access control list, or may have one
    /// ([`Group::is_listed`]).
    pub(crate) fn is_listed(&self) -> bool {
        List::of(self.fd.as_fd()) != List::None
    }

    /// Makes the file `name`, open to write; `EEXIST` when anything has the
    /// name.
    pub(crate) fn create_file(&self, name: &Name) -> Result<NewFile, ResolveError> {
        self.admit(name)?;
        let file = self.create(name).map(File::from).map_err(classify)?;
        let meta = meta_of(file.as_fd()).map_err(io_error)?;
        let mode = default_mode(file.as_fd(), &meta);
        tolerated(rustix::fs::fchmod(&file, Mode::RUSR | Mode::WUSR))?;
        Ok(NewFile {
            file,
            id: meta.id,
            mode,
        })
    }

    fn create(&self, name: &Name) -> Result<OwnedFd, Errno> {
        #[cfg(test)]
        fault::before(Op::Create)?;
        let made = rustix::fs::openat(&self.fd, name.as_str(), NEW, FILE_MODE)?;
        #[cfg(test)]
        record_made(self.fd.as_fd(), name.as_str(), false);
        Ok(made)
    }

    /// The directory `name`, on the root's mount and never through a
    /// symbolic link; with [`Create::Directories`], made when missing. For the
    /// hidden directory's own, which must be this user's and are narrowed to
    /// it, as the hidden directory is: a person's `chmod -R` or another
    /// user's directory put there would open what is in them to others.
    pub(crate) fn child(&self, name: &Name, create: Create) -> Result<Self, ResolveError> {
        self.admit(name)?;
        let (at, name) = (self.fd.as_fd(), name.as_str());
        let open = || walk_open(at, name);
        let opened = match create {
            Create::No => open(),
            Create::Directories => open_or_make(at, name, HIDDEN_MODE, open),
        };
        let fd = opened.map_err(|e| super::on_the_way(at, name, e))?;
        make_private(fd.as_fd(), &self.bounds).map_err(super::unusable)?;
        Ok(Self {
            fd,
            bounds: self.bounds,
            policy: self.policy,
        })
    }

    /// Makes the directory `name` out of sight in this one, which must be
    /// within the hidden directory: `EEXIST` when anything has the name. It
    /// gets the group `group`, its list and the permission bits `mode` (`None`:
    /// what the list says, or the system's default), its owner's always among them, as
    /// far as its file system keeps them, and they are on the disk.
    pub(crate) fn make_dir(
        &self,
        name: &Name,
        mode: Option<u32>,
        group: &Group,
    ) -> Result<Kept, ResolveError> {
        self.admit(name)?;
        #[cfg(test)]
        fault::before(Op::MakeDir).map_err(io_error)?;
        rustix::fs::mkdirat(&self.fd, name.as_str(), DIRECTORY_MODE).map_err(classify)?;
        #[cfg(test)]
        record_made(self.fd.as_fd(), name.as_str(), true);
        self.describe_dir(name, mode, group).inspect_err(|_| {
            // The next recovery removes it if this cannot.
            let _ = self.remove_dir(name);
        })?;
        Ok(Kept)
    }

    fn describe_dir(
        &self,
        name: &Name,
        mode: Option<u32>,
        group: &Group,
    ) -> Result<(), ResolveError> {
        #[cfg(test)]
        fault::before(Op::Describe).map_err(io_error)?;
        let fd = walk_open(self.fd.as_fd(), name.as_str()).map_err(classify)?;
        let default = default_mode(fd.as_fd(), &meta_of(fd.as_fd()).map_err(io_error)?);
        let (mode, given) = give_group(fd.as_fd(), mode, default, group)?;
        let mut bits = permissions(mode)? | Mode::RWXU;
        if group.inherited && given {
            bits |= Mode::SGID;
        }
        tolerated(rustix::fs::fchmod(&fd, bits))?;
        sync_dir(fd.as_fd()).map_err(io_error)
    }

    /// Gives the directory `name`, if it is still the one `expect` describes,
    /// the permission bits `mode`, its owner's always among them; its
    /// set-group-ID and sticky bits stay. As far as its file system keeps
    /// them. Returns the directory, which the caller flushes.
    pub(crate) fn change_dir_mode(
        &self,
        name: &Name,
        expect: &Entry,
        mode: u32,
        marker: &Marker,
    ) -> Result<Self, ResolveError> {
        self.admit(name)?;
        let at = self.fd.as_fd();
        let fd =
            walk_open(at, name.as_str()).map_err(|e| super::on_the_way(at, name.as_str(), e))?;
        let found = self.bounds.entry(&meta_of(fd.as_fd()).map_err(io_error)?)?;
        if !expect.still(&found) {
            return Err(ResolveError::Changed);
        }
        refuse_root(fd.as_fd())?;
        let dir = self.beside(fd);
        marker.refuse_hidden(&dir)?;
        #[cfg(test)]
        fault::before(Op::Describe).map_err(io_error)?;
        let kept = super::number(found.mode & 0o3000).map_err(io_error)?;
        let bits = permissions(mode)? | Mode::RWXU | Mode::from_bits_truncate(kept);
        tolerated(rustix::fs::fchmod(&dir.fd, bits))?;
        Ok(dir)
    }

    /// The ID of what is at `name`, `None` when that is not known.
    pub(in super::super) fn id_at(&self, name: &Name) -> Option<FileId> {
        let meta = meta_at(self.fd.as_fd(), name.as_str());
        meta.map(|meta| meta.id).ok()
    }

    /// Whether nothing is at `name`, for certain.
    pub(in super::super) fn is_gone(&self, name: &Name) -> bool {
        matches!(meta_at(self.fd.as_fd(), name.as_str()), Err(Errno::NOENT))
    }

    /// [`Dir::move_new`]'s move: a no-replace rename;
    /// where that is refused, what `onto` allows:
    /// - [`Onto::Shared`]: for a directory, a plain rename, which replaces
    ///   nothing but an empty one; for anything else, a hard link, flushed so
    ///   that a crash leaves the file a name, then `name` removed and that
    ///   flushed. A crash between them, or a refusal of either, leaves both
    ///   names on one file. `name` must be in the hidden directory: elsewhere
    ///   another program could put a file there between the two, and it would
    ///   be removed.
    /// - [`Onto::Hidden`]: a plain rename once nothing has the name. Only
    ///   this program names anything there.
    ///
    /// Where a hard link is refused too: [`ResolveError::OtherOwner`] for
    /// another user's file (Linux's `fs.protected_hardlinks`),
    /// [`ResolveError::Unstorable`] when it is the name that the file system
    /// refuses, else `ErrorKind::Unsupported`.
    pub(in super::super) fn try_move(
        &self,
        name: &Name,
        to: &Self,
        to_name: &Name,
        onto: Onto,
    ) -> Result<(), ResolveError> {
        let renamed = || rename_noreplace(self, name, to, to_name);
        #[cfg(test)]
        let renamed = || fault::before(Op::Rename).and_then(|()| renamed());
        let refusal = match renamed() {
            Ok(()) => return Ok(()),
            Err(e) if refuses_flag(e) => e,
            Err(e) => return Err(classify(e)),
        };
        match onto {
            Onto::Hidden => match meta_at(to.fd.as_fd(), to_name.as_str()) {
                Ok(_) => Err(io_error(Errno::EXIST)),
                Err(Errno::NOENT) => rename(self, name, to, to_name).map_err(classify),
                Err(e) => Err(classify(e)),
            },
            Onto::Shared if self.is_dir(name)? => {
                // No hard link to a directory. Its rename never replaces a
                // file, nor a directory unless that is empty.
                rename(self, name, to, to_name).map_err(|e| match e {
                    Errno::NOTDIR | Errno::NOTEMPTY => io_error(Errno::EXIST),
                    e => classify(e),
                })
            }
            Onto::Shared => {
                // No AT_SYMLINK_FOLLOW: a link would be linked itself.
                let (from, onto) = (name.as_str(), to_name.as_str());
                let link = || rustix::fs::linkat(&self.fd, from, &to.fd, onto, AtFlags::empty());
                #[cfg(test)]
                let link = || {
                    fault::before(Op::Link).and_then(|()| link())?;
                    fault::record(|| Change::Link {
                        node: node_at(to.fd.as_fd(), onto),
                        to: node(to.fd.as_fd()),
                        to_name: onto.to_owned(),
                    });
                    fault::after()
                };
                let was = self.id_at(name);
                match link() {
                    Ok(()) => {}
                    // Made all the same.
                    Err(_) if was.is_some() && to.id_at(to_name) == was => {}
                    Err(e) if !refuses_flag(e) || refusal == Errno::PERM => {
                        return Err(classify(e));
                    }
                    Err(Errno::PERM) if !self.is_ours(name)? => {
                        return Err(ResolveError::OtherOwner);
                    }
                    Err(_) if self.refuses_name(to_name) => {
                        return Err(ResolveError::Unstorable(NameError::FileSystem));
                    }
                    Err(_) => {
                        return Err(ResolveError::Io(ErrorKind::Unsupported.into()));
                    }
                }
                // It has its new name; an old one left is a leftover that
                // the next recovery removes. Its removal is flushed too, so
                // that the note a caller removes next does not go first.
                if to.sync().is_ok() && self.remove_file(name).is_ok() {
                    let _ = self.sync();
                }
                Ok(())
            }
        }
    }

    /// [`Dir::move_over`]'s move.
    pub(in super::super) fn try_move_over(
        &self,
        name: &Name,
        to_name: &Name,
    ) -> Result<(), ResolveError> {
        #[cfg(test)]
        fault::before(Op::Rename).map_err(io_error)?;
        rename(self, name, self, to_name).map_err(classify)
    }

    /// Whether `name` is a directory.
    fn is_dir(&self, name: &Name) -> Result<bool, ResolveError> {
        let meta = meta_at(self.fd.as_fd(), name.as_str()).map_err(classify)?;
        Ok(meta.file_type == FileType::Directory)
    }

    /// Whether `name` is this user's.
    pub(crate) fn is_ours(&self, name: &Name) -> Result<bool, ResolveError> {
        let meta = meta_at(self.fd.as_fd(), name.as_str()).map_err(classify)?;
        Ok(is_mine(&meta))
    }

    /// Whether someone else may have written the file `name`, or it is gone.
    pub(crate) fn is_open_to_others(&self, name: &Name) -> Result<bool, ResolveError> {
        match meta_at(self.fd.as_fd(), name.as_str()) {
            Err(Errno::NOENT) => Ok(true),
            // A list's mask is among the group's bits.
            meta => meta
                .map(|meta| meta.mode & 0o022 != 0 || !is_mine(&meta))
                .map_err(classify),
        }
    }

    /// As [`Dir::is_ours`]; on Windows, whoever else may write it.
    pub(crate) fn owns(&self, name: &Name) -> Result<bool, ResolveError> {
        self.is_ours(name)
    }

    /// Whether the file system refuses `name` itself, found by making an
    /// empty file of that name here and removing it: vfat answers a rename to
    /// such a name as it would an unknown flag. For the hidden directory's
    /// own, where nothing else has a name of the folder's.
    fn refuses_name(&self, name: &Name) -> bool {
        match self.create(name) {
            Ok(_) => {
                let _ = self.remove_file(name);
                false
            }
            Err(e) => e == Errno::INVAL || e == Errno::ILSEQ,
        }
    }

    /// Removes the name `name`, which must not be a directory's.
    pub(crate) fn remove_file(&self, name: &Name) -> Result<(), ResolveError> {
        self.admit(name)?;
        #[cfg(test)]
        fault::before(Op::Remove).map_err(io_error)?;
        unlink(self.fd.as_fd(), name.as_str(), AtFlags::empty()).map_err(classify)
    }

    /// The directory `name`, to see what is in it.
    pub(in super::super) fn inside(&self, name: &Name) -> Result<Self, ResolveError> {
        let (at, name) = (self.fd.as_fd(), name.as_str());
        let fd = walk_open(at, name).map_err(|e| super::on_the_way(at, name, e))?;
        Ok(Self {
            fd,
            bounds: self.bounds,
            policy: self.policy,
        })
    }

    /// Whether the time of the last write to `name` can be relied on, as on
    /// Windows it cannot while a program has it open to write.
    #[expect(clippy::unused_self, reason = "as on Windows")]
    pub(crate) const fn is_still(&self, _name: &Name) -> bool {
        true
    }

    /// Lets no one else use what is at `name` in the archive: here nobody can
    /// reach it, since they cannot enter the hidden directory.
    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "as on Windows"
    )]
    pub(crate) const fn close(&self, _name: &Name) -> Result<(), ResolveError> {
        Ok(())
    }

    /// Lets no one but this user use what is at `name`, in the hidden directory,
    /// wherever it goes, and has that on the disk; whether it could: not of
    /// another user's, nor of a file with another name, which its mode is for
    /// too. A file system whose modes come from its mount keeps them, as it does
    /// for a file made there. macOS keeps a list of its own beside the mode,
    /// which stays.
    pub(crate) fn withdraw(&self, name: &Name) -> Result<bool, ResolveError> {
        let at = self.fd.as_fd();
        let meta = meta_at(at, name.as_str()).map_err(classify)?;
        let directory = meta.file_type == FileType::Directory;
        if !is_mine(&meta) || !directory && meta.file_type != FileType::RegularFile {
            return Ok(false);
        }
        // The group's bits, if it has a list, are the most that this gives.
        let alone = !directory && meta.mode & 0o700 == meta.mode;
        if !alone && !directory && meta.nlink > 1 {
            return Ok(false);
        }
        let file = match rustix::fs::openat(at, name.as_str(), super::FILE, Mode::empty()) {
            // Not even its owner may read it, so its mode is not from here.
            Err(Errno::ACCESS) => return Ok(alone),
            opened => File::from(opened.map_err(classify)?),
        };
        if directory {
            pass_none_on(file.as_fd()).map_err(io_error)?;
        }
        if !alone {
            let bits = permissions(meta.mode & 0o700)?;
            let change = || rustix::fs::fchmod(&file, bits);
            #[cfg(test)]
            let change = || fault::before(Op::Describe).and_then(|()| change());
            tolerated(change())?;
            #[cfg(test)]
            fault::record(|| Change::Mode {
                node: node(file.as_fd()),
                mode: meta.mode & 0o700,
            });
        }
        // Also of one that is so already: a run that ended may have made it so.
        if directory {
            sync_dir(file.as_fd()).map_err(io_error)?;
        } else {
            sync_file(&file)?;
        }
        Ok(true)
    }

    /// Removes the directory `name` if it is empty; never a link or a file.
    pub(crate) fn remove_dir(&self, name: &Name) -> Result<(), ResolveError> {
        self.admit(name)?;
        #[cfg(test)]
        fault::before(Op::Remove).map_err(io_error)?;
        unlink(self.fd.as_fd(), name.as_str(), AtFlags::REMOVEDIR).map_err(classify)
    }

    /// Waits until the names in this directory are on the disk, where its
    /// file system can say so.
    pub(crate) fn sync(&self) -> Result<(), ResolveError> {
        sync_dir(self.fd.as_fd()).map_err(io_error)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;
    use crate::resolver::scratch::Scratch;

    #[test]
    fn only_a_refused_flag_leads_to_the_fallback() {
        for e in [Errno::INVAL, Errno::NOTSUP, Errno::NOSYS, Errno::PERM] {
            assert!(refuses_flag(e), "{e}");
        }
        for e in [Errno::EXIST, Errno::NOENT, Errno::NOSPC, Errno::XDEV] {
            assert!(!refuses_flag(e), "{e}");
        }
    }

    #[test]
    fn a_group_and_everyone_else_get_only_what_both_had() {
        for (mode, less) in [
            (0o640, 0o600),
            (0o664, 0o644),
            (0o770, 0o700),
            (0o755, 0o755),
            (0o604, 0o600),
            (0o646, 0o644),
            (0o751, 0o711),
            (0o725, 0o700),
        ] {
            assert_eq!(without_group(mode), less, "{mode:o}");
        }
    }

    #[test]
    fn a_mode_keeps_its_nine_permission_bits_and_no_other() {
        let some = Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::XOTH;
        assert!(matches!(permissions(0o7751), Ok(mode) if mode == some));
        assert!(matches!(permissions(0o7000), Ok(mode) if mode.is_empty()));
    }

    #[test]
    fn a_time_the_system_cannot_take_is_left_out() {
        time_tolerated(Err(Errno::OVERFLOW)).unwrap();
        time_tolerated(Err(Errno::PERM)).unwrap();
        for e in [Errno::IO, Errno::ROFS, Errno::BADF] {
            assert!(time_tolerated(Err(e)).is_err(), "{e}");
        }
        assert!(tolerated(Err(Errno::OVERFLOW)).is_err());
    }

    #[test]
    fn nanoseconds_beyond_a_second_are_seconds() {
        let at = |secs, nanos| timespec(Time { secs, nanos }).map(|t| (t.tv_sec, t.tv_nsec));
        assert_eq!(at(-1, 500_000_000), Some((-1, 500_000_000)));
        assert_eq!(at(5, 999_999_999), Some((5, 999_999_999)));
        // The system takes these two for "now" and "leave it".
        assert_eq!(at(5, 0x3fff_ffff), Some((6, 73_741_823)));
        assert_eq!(at(5, 0x3fff_fffe), Some((6, 73_741_822)));
        assert_eq!(at(i64::MAX, 1_000_000_000), None);
    }

    /// std's `set_modified` refused the last two on 32-bit ARM with musl. The
    /// file system has to keep such times and nanoseconds, as ext4, tmpfs and
    /// APFS do.
    #[test]
    fn a_file_dated_after_2038_keeps_its_time_and_when_it_was_last_read() {
        let scratch = Scratch::new();
        let file = File::create(scratch.at("f")).unwrap();
        let group = Group {
            id: rustix::process::getegid().as_raw(),
            inherited: false,
            list: List::None,
            new: false,
        };
        let times = || {
            let stat = rustix::fs::fstat(&file).unwrap();
            (
                (stat.st_atime, stat.st_atime_nsec),
                (stat.st_mtime, stat.st_mtime_nsec),
            )
        };
        let (read, _) = times();
        for secs in [-1, 1_600_000_000, 2_200_000_000, 5_000_000_000] {
            describe(&file, Some(0o600), 0o600, &group, Time { secs, nanos: 7 }).unwrap();
            assert_eq!(times(), (read, (secs, 7)), "{secs}");
        }
    }
}
