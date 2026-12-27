// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The directory a test works in, and what it does there by paths, as another
//! program would.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::fs::{self, File};
use std::io::{ErrorKind, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
#[cfg(windows)]
use std::os::windows::{
    fs::{OpenOptionsExt as _, symlink_dir, symlink_file},
    io::AsHandle as _,
};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

#[cfg(any(target_os = "linux", target_os = "android"))]
use rustix::io::Errno;

use licketysync_keys::FolderId;

use super::{Marker, OpenError, Root};
use crate::name::{HIDDEN_DIR, NamePolicy};

pub(crate) mod change;

/// The marker's path beneath the root.
pub(crate) const MARK: &str = ".licketysync/folder";

/// The tests' device's value in its markers, and their folders' own.
pub(crate) const DEVICE: [u8; 16] = [0xc3; 16];
pub(crate) const OWN: [u8; 16] = [0xb2; 16];

/// The marker of the tests' folders.
pub(crate) fn marker() -> Marker {
    marker_of(FolderId([0xd1; 32]))
}

/// The marker of another.
pub(crate) fn marker_of(folder: FolderId) -> Marker {
    Marker::new(folder, DEVICE, OWN)
}

/// What the file of [`marker`] holds.
pub(crate) fn mark() -> String {
    let [folder, device, own] = [("d1", 32), ("c3", 16), ("b2", 16)].map(|(s, n)| s.repeat(n));
    format!("1 {folder} {device} {own} {}\n", "0".repeat(32))
}

/// The root at `path` as this device's own: a hidden directory that the test
/// put there has the marker, as far as it can be written, and one that is
/// missing is made.
pub(crate) fn open(path: &Path, policy: NamePolicy) -> Result<Root, OpenError> {
    let hidden = path.join(HIDDEN_DIR);
    match fs::symlink_metadata(&hidden) {
        Err(e) if e.kind() == ErrorKind::NotFound => Root::mark(path, policy, &marker()),
        Ok(found) if found.is_dir() => {
            let _ = fs::write(path.join(MARK), mark());
            Root::open(path, policy, &marker())
        }
        _ => Root::open(path, policy, &marker()),
    }
}

/// Opens what is at `path` itself, a directory or a link too, to ask about it.
#[cfg(windows)]
pub(crate) fn open_itself(path: &Path) -> File {
    /// `FILE_FLAG_BACKUP_SEMANTICS` and `FILE_FLAG_OPEN_REPARSE_POINT`.
    const ITSELF: u32 = 0x0220_0000;
    let options = fs::OpenOptions::new()
        .read(true)
        .custom_flags(ITSELF)
        .clone();
    options.open(path).unwrap()
}

/// A file's content and permission bits, or `None` for a directory.
pub(crate) type Node = Option<(Vec<u8>, u32)>;

/// The attributes of a file's access control list, and of the one that a
/// directory passes on.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) const ACCESS: &str = "system.posix_acl_access";
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) const DEFAULT: &str = "system.posix_acl_default";

/// A fresh directory in the system's temporary directory, holding `root`
/// and `outside`; removed when dropped. The other modules' tests build their
/// trees with it, since only the resolver's files may reach the disk by a
/// path.
pub(crate) struct Scratch {
    pub(super) base: PathBuf,
}

impl Scratch {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            // Semgrep's community rule flags every std::env::temp_dir(): a
            // name there can be taken first by anyone. The name is used only
            // once this test made it, by create_dir, which fails on anything
            // already there, a link included; then the next is tried.
            // nosemgrep: rust.lang.security.temp-dir.temp-dir
            let tmp = std::env::temp_dir();
            let base = tmp.join(format!("licketysync-fs-{}-{n}", std::process::id()));
            match fs::create_dir(&base) {
                Ok(()) => {
                    fs::create_dir(base.join("root")).unwrap();
                    fs::create_dir(base.join("outside")).unwrap();
                    return Self { base };
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => panic!("cannot make a scratch directory: {e}"),
            }
        }
    }

    pub(crate) fn root(&self) -> PathBuf {
        self.base.join("root")
    }

    pub(crate) fn outside(&self) -> PathBuf {
        self.base.join("outside")
    }

    /// A name beneath the root, for the test's own setting up.
    pub(crate) fn at(&self, rel: &str) -> PathBuf {
        self.root().join(rel)
    }

    pub(crate) fn outside_is_empty(&self) -> bool {
        Self::is_empty_at(&self.outside())
    }

    /// Writes the file `rel` beneath the root.
    pub(crate) fn file(&self, rel: &str, content: &[u8]) {
        fs::write(self.at(rel), content).unwrap();
    }

    /// The note of a file held for `path` beneath the root, as a crash leaves it:
    /// with the directory that is there now, if one is.
    pub(crate) fn note(&self, path: &str) -> Vec<u8> {
        let above = path.rsplit_once('/').map_or("", |(above, _)| above);
        let above = self.at(above);
        if !Self::is_dir_at(&above) {
            return path.into();
        }
        let born = fs::symlink_metadata(&above).unwrap().created().unwrap();
        let born = born.duration_since(UNIX_EPOCH).unwrap();
        let (secs, nanos) = (born.as_secs(), born.subsec_nanos());
        format!("{path}\0{} {secs} {nanos}", Self::inode(&above)).into()
    }

    /// Writes the file named by the raw bytes `raw` in the directory `rel`
    /// beneath the root (`""`: the root).
    #[cfg(unix)]
    pub(crate) fn raw_file(&self, rel: &str, raw: &[u8]) {
        fs::write(self.raw_at(rel, raw), b"").unwrap();
    }

    #[cfg(unix)]
    pub(crate) fn raw_at(&self, rel: &str, raw: &[u8]) -> PathBuf {
        use std::os::unix::ffi::OsStrExt;
        self.at(rel).join(std::ffi::OsStr::from_bytes(raw))
    }

    /// Makes the link `raw` to nowhere beneath the root.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn raw_link(&self, raw: &[u8]) {
        symlink("/nowhere", self.raw_at("", raw)).unwrap();
    }

    /// Makes the directory `rel` beneath the root, and those on the way.
    pub(crate) fn dir(&self, rel: &str) {
        fs::create_dir_all(self.at(rel)).unwrap();
    }

    /// Makes `rel` beneath the root a symbolic link to `target`.
    pub(crate) fn link(&self, rel: &str, target: &Path) {
        #[cfg(unix)]
        symlink(target, self.at(rel)).unwrap();
        // Windows has one kind for a file and one for a directory.
        #[cfg(windows)]
        if target.is_dir() {
            symlink_dir(target, self.at(rel)).unwrap();
        } else {
            symlink_file(target, self.at(rel)).unwrap();
        }
    }

    /// Makes `rel` beneath the root a FIFO (Linux and Android) or a socket
    /// (elsewhere, where rustix makes no FIFO), held open until the returned
    /// value is dropped.
    #[cfg(unix)]
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android")),
        expect(clippy::unnecessary_wraps, reason = "a FIFO needs no holder")
    )]
    pub(crate) fn special(&self, rel: &str) -> Option<std::os::unix::net::UnixListener> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            rustix::fs::mkfifoat(
                rustix::fs::CWD,
                self.at(rel),
                rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            )
            .unwrap();
            None
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        Some(std::os::unix::net::UnixListener::bind(self.at(rel)).unwrap())
    }

    /// Sets the permission bits of `rel` beneath the root.
    #[cfg(unix)]
    pub(crate) fn chmod(&self, rel: &str, mode: u32) {
        fs::set_permissions(self.at(rel), fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Windows has none.
    #[cfg(windows)]
    #[expect(clippy::unused_self, reason = "as on Unix")]
    pub(crate) const fn chmod(&self, _rel: &str, _mode: u32) {}

    /// An access control list that lets one more user write, and the group do
    /// nothing.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn a_list() -> Vec<u8> {
        // Version 2; then the owner, a user, the group, the mask and others:
        // tag, permissions, ID.
        let mut list = 2_u32.to_le_bytes().to_vec();
        for (tag, bits, id) in [
            (0x01_u16, 6_u16, u32::MAX),
            (0x02, 6, 12_345),
            (0x04, 0, u32::MAX),
            (0x10, 6, u32::MAX),
            (0x20, 0, u32::MAX),
        ] {
            list.extend(tag.to_le_bytes());
            list.extend(bits.to_le_bytes());
            list.extend(id.to_le_bytes());
        }
        list
    }

    /// Sets the list `which` of what is at `path`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn set_list(path: &Path, which: &str, list: &[u8]) -> Result<(), Errno> {
        rustix::fs::setxattr(path, which, list, rustix::fs::XattrFlags::empty())
    }

    /// Gives `rel` beneath the root [`Scratch::a_list`] as its list `which`.
    /// Whether the file system keeps lists: one that does not fails the test in
    /// CI, where it would otherwise go unnoticed.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn give_list(&self, rel: &str, which: &str) -> bool {
        match Self::set_list(&self.at(rel), which, &Self::a_list()) {
            Err(Errno::OPNOTSUPP) if std::env::var_os("CI").is_none() => {
                #[expect(clippy::print_stderr, reason = "a skipped test says so")]
                {
                    eprintln!("skipped: no access control lists in the temporary directory");
                }
                false
            }
            answer => {
                answer.unwrap();
                true
            }
        }
    }

    /// The list `which` of `rel` beneath the root.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn list(&self, rel: &str, which: &str) -> Option<Vec<u8>> {
        let mut list = [0; 256];
        match rustix::fs::getxattr(self.at(rel), which, &mut list[..]) {
            Ok(length) => Some(list[..length].to_vec()),
            Err(Errno::NODATA) => None,
            Err(e) => panic!("{rel}: {e}"),
        }
    }

    /// Renames `from` to `to`, both beneath the root.
    pub(crate) fn rename(&self, from: &str, to: &str) {
        fs::rename(self.at(from), self.at(to)).unwrap();
    }

    /// Removes the file `rel` beneath the root.
    pub(crate) fn remove(&self, rel: &str) {
        // A link to a directory is removed as one on Windows.
        #[cfg(windows)]
        if self.is_link(rel) && fs::remove_dir(self.at(rel)).is_ok() {
            return;
        }
        fs::remove_file(self.at(rel)).unwrap();
    }

    /// Sets the modification time of `rel` beneath the root to `secs`
    /// seconds since 1970, leaving its size alone.
    pub(crate) fn set_mtime(&self, rel: &str, secs: u64) {
        let file = fs::OpenOptions::new()
            .write(true)
            .open(self.at(rel))
            .unwrap();
        file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
            .unwrap();
    }

    /// The bytes of the file `rel` beneath the root, never through a link;
    /// `None` when it is not a file.
    pub(crate) fn read(&self, rel: &str) -> Option<Vec<u8>> {
        let path = self.at(rel);
        let meta = fs::symlink_metadata(&path).ok()?;
        meta.is_file().then(|| fs::read(path).unwrap())
    }

    /// The permission bits of `rel` beneath the root.
    #[cfg(unix)]
    pub(crate) fn mode(&self, rel: &str) -> u32 {
        fs::symlink_metadata(self.at(rel)).unwrap().mode() & 0o7777
    }

    /// Windows has none: 0, as the resolver says.
    #[cfg(windows)]
    pub(crate) fn mode(&self, rel: &str) -> u32 {
        assert!(Self::present(&self.at(rel)), "{rel}");
        0
    }

    /// The paths of all but directories beneath `rel`, itself beneath the
    /// root, sorted; empty when `rel` is no directory.
    pub(crate) fn files_beneath(&self, rel: &str) -> Vec<String> {
        let mut found = Vec::new();
        for entry in fs::read_dir(self.at(rel)).into_iter().flatten() {
            let entry = entry.unwrap();
            let path = format!("{rel}/{}", entry.file_name().to_str().unwrap());
            if entry.file_type().unwrap().is_dir() {
                found.extend(self.files_beneath(&path));
            } else {
                found.push(path);
            }
        }
        found.sort();
        found
    }

    /// Sets the modification time of the directory `rel` beneath the root.
    #[cfg(unix)]
    pub(crate) fn set_dir_mtime(&self, rel: &str, secs: u64) {
        let dir = File::open(self.at(rel)).unwrap();
        dir.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
            .unwrap();
    }

    /// The inode number of what is at `path`.
    pub(crate) fn inode(path: &Path) -> u64 {
        #[cfg(unix)]
        return fs::symlink_metadata(path).unwrap().ino();
        #[cfg(windows)]
        {
            let at = open_itself(path);
            u64::try_from(licketysync_fs_windows::stat(at.as_handle()).unwrap().id).unwrap()
        }
    }

    /// Whether `rel` beneath the root is a directory, not a link to one.
    pub(crate) fn is_dir(&self, rel: &str) -> bool {
        Self::is_dir_at(&self.at(rel))
    }

    /// Writes the file `name` in every directory in `dir`.
    pub(crate) fn write_into_dirs(dir: &Path, name: &str, content: &[u8]) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                fs::write(path.join(name), content).unwrap();
            }
        }
    }

    /// Writes a file `late` in the directory `path`, or else in one in
    /// `held`; whether there was one.
    pub(crate) fn write_late([path, held]: &[PathBuf; 2]) -> bool {
        let inside = fs::read_dir(held).into_iter().flatten();
        let mut dirs = vec![path.clone()];
        dirs.extend(inside.map(|entry| entry.unwrap().path()));
        dirs.iter()
            .filter(|dir| dir.is_dir())
            .any(|dir| fs::write(dir.join("late"), b"late").is_ok())
    }

    /// Opens the file `rel` beneath the root; what it returns replaces its
    /// content, wherever it is by then.
    pub(crate) fn writer_of(
        &self,
        rel: &str,
        content: &'static [u8],
    ) -> impl FnOnce() + use<> + 'static {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(self.at(rel))
            .unwrap();
        move || file.write_all(content).unwrap()
    }

    /// Moves the file `from` over the file at `to`, or into the directory
    /// there as `inside`.
    pub(crate) fn save_at(from: &Path, to: &Path) {
        if fs::symlink_metadata(to).is_ok_and(|m| m.is_dir()) {
            fs::rename(from, to.join("inside")).unwrap();
        } else {
            fs::rename(from, to).unwrap();
        }
    }

    /// Whether anything, a dangling link included, is at `path`.
    pub(crate) fn present(path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok()
    }

    /// Whether the file at `path` holds `content`.
    pub(crate) fn holds(path: &Path, content: &[u8]) -> bool {
        fs::read(path).is_ok_and(|found| found == content)
    }

    /// Whether the directory at `path` has nothing in it.
    pub(crate) fn is_empty_at(path: &Path) -> bool {
        fs::read_dir(path).unwrap().next().is_none()
    }

    /// Whether a directory is at `path`.
    pub(crate) fn is_dir_at(path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
    }

    /// Writes `content` over the start of the file at `path`, and gives it back
    /// the modification time it had.
    pub(crate) fn edit_unseen(path: &Path, content: &[u8]) {
        let mut file = File::options().write(true).open(path).unwrap();
        let modified = file.metadata().unwrap().modified().unwrap();
        file.write_all(content).unwrap();
        file.set_modified(modified).unwrap();
    }

    /// The file at `path`, open, to change it wherever it is moved.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn open_at(path: &Path) -> File {
        File::open(path).unwrap()
    }

    /// Sets the permission bits of an open file.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn chmod_open(file: &File, mode: u32) {
        file.set_permissions(fs::Permissions::from_mode(mode))
            .unwrap();
    }

    /// Takes the list `which` off `rel` beneath the root.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn take_list(&self, rel: &str, which: &str) {
        rustix::fs::removexattr(self.at(rel), which).unwrap();
    }

    /// Gives an open file the access control list `list`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn set_list_open(file: &File, list: &[u8]) {
        rustix::fs::fsetxattr(file, ACCESS, list, rustix::fs::XattrFlags::empty()).unwrap();
    }

    /// Saves `content` at `path` as a person does, with the directories on the
    /// way and a time that no other save has.
    #[cfg(unix)]
    pub(crate) fn save(path: &Path, content: &[u8]) {
        static SAVES: AtomicU64 = AtomicU64::new(1_500_000_000);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
        let at = Duration::new(SAVES.fetch_add(1, Ordering::Relaxed), 5);
        let file = File::options().write(true).open(path).unwrap();
        file.set_modified(std::time::UNIX_EPOCH + at).unwrap();
    }

    /// Removes whatever is at `path`, if anything.
    #[cfg(unix)]
    pub(crate) fn clear(path: &Path) {
        if Self::is_dir_at(path) {
            fs::remove_dir_all(path).unwrap();
        } else if Self::present(path) {
            fs::remove_file(path).unwrap();
        }
    }

    /// Makes the directory `path`, and those on the way.
    #[cfg(unix)]
    pub(crate) fn make_dir_at(path: &Path) {
        fs::create_dir_all(path).unwrap();
    }

    /// When the file `rel` beneath the root last changed.
    #[cfg(unix)]
    pub(crate) fn ctime(&self, rel: &str) -> (i64, u32) {
        let meta = fs::symlink_metadata(self.at(rel)).unwrap();
        (meta.ctime(), u32::try_from(meta.ctime_nsec()).unwrap())
    }

    /// Renames `from` to `to`, for a hook that cannot borrow the scratch.
    pub(crate) fn rename_paths(from: &Path, to: &Path) {
        fs::rename(from, to).unwrap();
    }

    /// Moves what is at `at`, if anything, to `aside`, and makes `at` a
    /// symbolic link to the directory `target`. Whether it was: Windows moves no
    /// directory while something in it is open.
    pub(crate) fn swap_for_link(at: &Path, aside: &Path, target: &Path) -> bool {
        if Self::present(at) {
            match fs::rename(at, aside) {
                Err(e) if cfg!(windows) && e.kind() == ErrorKind::PermissionDenied => return false,
                moved => moved.unwrap(),
            }
        }
        #[cfg(unix)]
        symlink(target, at).unwrap();
        #[cfg(windows)]
        symlink_dir(target, at).unwrap();
        true
    }

    /// Makes `to` a hard link to `from`, both beneath the root.
    pub(crate) fn hard_link(&self, from: &str, to: &str) {
        fs::hard_link(self.at(from), self.at(to)).unwrap();
    }

    /// Everything beneath the root and the root itself (`""`), each before
    /// what is in it: its path, inode number, and a file's content and mode.
    pub(crate) fn snapshot(&self) -> Vec<(String, u64, Node)> {
        let mut found = vec![(String::new(), Self::inode(&self.root()), None)];
        let mut next = 0;
        while let Some((rel, _, file)) = found.get(next).cloned() {
            next += 1;
            if file.is_some() {
                continue;
            }
            for entry in fs::read_dir(self.at(&rel)).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().into_string().unwrap();
                let rel = if rel.is_empty() {
                    name
                } else {
                    format!("{rel}/{name}")
                };
                let meta = entry.metadata().unwrap();
                #[cfg(unix)]
                let mode = meta.mode() & 0o7777;
                #[cfg(windows)]
                let mode = 0;
                let file = meta
                    .is_file()
                    .then(|| (fs::read(entry.path()).unwrap(), mode));
                found.push((rel, Self::inode(&entry.path()), file));
            }
        }
        found
    }

    /// A group this user is in that new files here do not get, if any.
    #[cfg(unix)]
    pub(crate) fn other_group(&self) -> Option<u32> {
        let ours = fs::metadata(self.root()).unwrap().gid();
        let groups = rustix::process::getgroups().unwrap();
        groups.iter().map(|g| g.as_raw()).find(|g| *g != ours)
    }

    /// Gives `rel` beneath the root the group `group`.
    #[cfg(unix)]
    pub(crate) fn chgrp(&self, rel: &str, group: u32) {
        Self::chgrp_path(&self.at(rel), group);
    }

    /// Gives what is at `path` the group `group`.
    #[cfg(unix)]
    pub(crate) fn chgrp_path(path: &Path, group: u32) {
        std::os::unix::fs::chown(path, None, Some(group)).unwrap();
    }

    /// The group of `rel` beneath the root.
    #[cfg(unix)]
    pub(crate) fn group(&self, rel: &str) -> u32 {
        fs::symlink_metadata(self.at(rel)).unwrap().gid()
    }

    /// Whether `rel` beneath the root is a symbolic link.
    pub(crate) fn is_link(&self, rel: &str) -> bool {
        fs::symlink_metadata(self.at(rel)).is_ok_and(|m| m.is_symlink())
    }

    /// Whether a symbolic link is anywhere beneath `rel`, itself beneath the
    /// root.
    pub(crate) fn holds_link(&self, rel: &str) -> bool {
        self.files_beneath(rel).iter().any(|f| self.is_link(f))
    }

    /// Makes `rel` beneath the root another folder's root: a directory
    /// holding `.licketysync`.
    pub(crate) fn nested_folder(&self, rel: &str) {
        fs::create_dir_all(self.at(rel).join(HIDDEN_DIR)).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

/// Gives the file at `path` another time at each call.
pub(crate) fn rewriting(path: &Path) -> impl FnMut() + use<> {
    let file = File::options().write(true).open(path).unwrap();
    let mut time = UNIX_EPOCH;
    move || {
        time += Duration::from_secs(1);
        file.set_modified(time).unwrap();
    }
}
