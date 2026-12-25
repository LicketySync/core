// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Replacing a file whole or not at all, in a directory that is held open.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;

use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;

/// A new file is in place.
#[derive(Debug)]
#[must_use]
pub(crate) enum Placed {
    /// It outlives a power cut.
    Lasting,
    /// The disk failed to make its name last, so a power cut may bring the
    /// old file back.
    Unsure(io::Error),
}

/// Puts `bytes` in the place of the file `name`, readable by the person
/// alone, by way of `new` beside it. `ready` is asked once the new file is
/// whole and just before it takes the old one's place. After a crash at any
/// moment the old file or the new one is there, whole; after an error it is
/// the old one.
pub(crate) fn replace<E: From<io::Error>>(
    dir: &OwnedFd,
    name: &str,
    new: &str,
    bytes: &[u8],
    ready: impl FnOnce() -> Result<(), E>,
) -> Result<Placed, E> {
    // One that a crash left.
    remove(dir, new)?;
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mode = Mode::RUSR | Mode::WUSR;
    let file = rustix::fs::openat(dir, new, flags, mode).map_err(io::Error::from)?;
    let mut file = File::from(file);
    let placed = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(E::from)
        .and_then(|()| ready())
        .and_then(|()| {
            rustix::fs::renameat(dir, new, dir, name).map_err(|e| io::Error::from(e).into())
        });
    if let Err(e) = placed {
        let _ = remove(dir, new);
        return Err(e);
    }
    // The new name must outlive a power cut too.
    let lasts = dir.try_clone().and_then(|dir| File::from(dir).sync_all());
    Ok(match lasts {
        Ok(()) => Placed::Lasting,
        Err(e) => Placed::Unsure(e),
    })
}

fn remove(dir: &OwnedFd, name: &str) -> io::Result<()> {
    match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}
