// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The key store's file on the disk: read without following a link, and
//! replaced whole or not at all. The caller holds the service's lock
//! (`run/lock`), so no other service writes it.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::KeyStoreError;
use super::format::MAX_FILE;

/// The file's name in the data directory.
pub(super) const NAME: &str = "keys";
/// The next file, until it is whole.
pub(super) const NEW: &str = "keys.new";

/// A new file is in place.
#[derive(Debug)]
#[must_use]
pub(super) enum Placed {
    /// It outlives a power cut.
    Lasting,
    /// The disk failed to make its name last, so a power cut may bring the
    /// old file back.
    Unsure(io::Error),
}

#[derive(Debug)]
pub(super) struct Files {
    dir: PathBuf,
    /// Makes the directory's sync fail.
    #[cfg(test)]
    pub(super) unsure: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Files {
    pub(super) fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            #[cfg(test)]
            unsure: std::sync::Arc::default(),
        }
    }

    fn dir(&self) -> Result<OwnedFd, KeyStoreError> {
        // The data directory may be reached through a link of the person's
        // own; nothing in it may be one.
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let dir = rustix::fs::open(&self.dir, flags, Mode::empty())?;
        if own(&dir, FileType::Directory)?.intersects(Mode::from_raw_mode(0o022)) {
            return Err(KeyStoreError::Unsafe);
        }
        Ok(dir)
    }

    /// The file's bytes, `None` when there is no file.
    pub(super) fn read(&self) -> Result<Option<Vec<u8>>, KeyStoreError> {
        let dir = self.dir()?;
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match rustix::fs::openat(&dir, NAME, flags, Mode::empty()) {
            Ok(file) => file,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => return Err(KeyStoreError::Unsafe),
            Err(e) => return Err(e.into()),
        };
        if own(&file, FileType::RegularFile)?.intersects(Mode::RWXG | Mode::RWXO) {
            rustix::fs::fchmod(&file, Mode::RUSR | Mode::WUSR)?;
        }
        let limit = u64::try_from(MAX_FILE).unwrap_or(u64::MAX);
        let mut bytes = Vec::new();
        File::from(file)
            .take(limit.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FILE {
            return Err(KeyStoreError::Damaged);
        }
        Ok(Some(bytes))
    }

    /// Puts `bytes` in the file's place. After a crash at any moment the old
    /// file or the new one is there, whole; after an error it is the old one.
    pub(super) fn write(&self, bytes: &[u8]) -> Result<Placed, KeyStoreError> {
        let dir = self.dir()?;
        // One that a crash left.
        remove(&dir)?;
        let flags =
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR;
        let mut file = File::from(rustix::fs::openat(&dir, NEW, flags, mode)?);
        let placed = file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| Ok(rustix::fs::renameat(&dir, NEW, &dir, NAME)?));
        if let Err(e) = placed {
            let _ = remove(&dir);
            return Err(e.into());
        }
        // The new name must outlive a power cut too.
        #[cfg(test)]
        if self.unsure.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(Placed::Unsure(Errno::IO.into()));
        }
        Ok(match File::from(dir).sync_all() {
            Ok(()) => Placed::Lasting,
            Err(e) => Placed::Unsure(e),
        })
    }
}

fn remove(dir: &OwnedFd) -> io::Result<()> {
    match rustix::fs::unlinkat(dir, NEW, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Refuses what is not of this kind or not the user's; answers its mode.
fn own(file: impl AsFd, kind: FileType) -> Result<Mode, KeyStoreError> {
    let stat = rustix::fs::fstat(file)?;
    if FileType::from_raw_mode(stat.st_mode) != kind
        || stat.st_uid != rustix::process::geteuid().as_raw()
    {
        return Err(KeyStoreError::Unsafe);
    }
    Ok(Mode::from_raw_mode(stat.st_mode))
}
