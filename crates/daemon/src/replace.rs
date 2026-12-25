// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Replacing a file whole or not at all, in a directory that is held open.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use rustix::path::Arg;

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
/// whole and just before it takes the old one's place. Unless `over`, there
/// should be no old one, and one that comes meanwhile is an error
/// (`AlreadyExists`) where the file system can tell. After a crash at any
/// moment the old file or the new one is there, whole; after an error it is
/// the old one.
pub(crate) fn replace<E: From<io::Error>>(
    dir: &OwnedFd,
    name: &str,
    new: &str,
    bytes: &[u8],
    over: bool,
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
            let renamed = if over {
                rustix::fs::renameat(dir, new, dir, name)
            } else {
                match rename_new(dir, new, name) {
                    // The file system can do neither without replacing. `ready`
                    // has just seen to it that there is nothing to replace.
                    Err(e) if has_no_links(e) => rustix::fs::renameat(dir, new, dir, name),
                    renamed => renamed,
                }
            };
            renamed.map_err(|e| io::Error::from(e).into())
        });
    if let Err(e) = placed {
        let _ = remove(dir, new);
        return Err(e);
    }
    Ok(flushed(dir))
}

/// Renames `from` to `to`, both in `dir`, unless something is at `to`:
/// `renameat2`'s `RENAME_NOREPLACE` on Linux and Android, `renameatx_np`'s
/// `RENAME_EXCL` on macOS and iOS. A file system that refuses the flag gets a
/// second name for the file, which fails too where something is, and then the
/// first name goes.
pub(crate) fn rename_new<P: Arg + Copy>(dir: impl AsFd, from: P, to: P) -> rustix::io::Result<()> {
    let dir = dir.as_fd();
    match rustix::fs::renameat_with(dir, from, dir, to, RenameFlags::NOREPLACE) {
        Err(e) if refuses_flag(e) => {
            rustix::fs::linkat(dir, from, dir, to, AtFlags::empty())?;
            rustix::fs::unlinkat(dir, from, AtFlags::empty())
        }
        renamed => renamed,
    }
}

/// Whether a no-replace rename failed because the file system refuses the
/// flag: `EINVAL` on Linux and Android (some network and FUSE file systems,
/// and ZFS before 2.2), `ENOTSUP` on macOS and iOS (a volume without
/// `VOL_CAP_INT_RENAME_EXCL`).
fn refuses_flag(e: Errno) -> bool {
    matches!(e, Errno::INVAL | Errno::NOTSUP)
}

/// Whether a second name failed because the file system has none.
fn has_no_links(e: Errno) -> bool {
    [Errno::PERM, Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP].contains(&e)
}

/// Makes the names in a directory outlive a power cut.
pub(crate) fn flushed(dir: &OwnedFd) -> Placed {
    let lasts = dir.try_clone().and_then(|dir| File::from(dir).sync_all());
    match lasts {
        Ok(()) => Placed::Lasting,
        Err(e) => Placed::Unsure(e),
    }
}

fn remove(dir: &OwnedFd, name: &str) -> io::Result<()> {
    match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: a macOS or iOS volume without `RENAME_EXCL` answers the
    /// no-replace rename with `ENOTSUP`, not `EINVAL`, and no store could be
    /// made there. Either answer means a second name instead; something already
    /// at the name does not.
    #[test]
    fn a_macos_volume_without_rename_excl_gets_a_hard_link_not_an_error() {
        assert!(refuses_flag(Errno::NOTSUP));
        assert!(refuses_flag(Errno::INVAL));
        assert!(!refuses_flag(Errno::EXIST));
        assert!(!refuses_flag(Errno::NOENT));
    }

    /// Only where it can do neither is a first file put in place by a plain
    /// rename: one that came meanwhile is no reason to replace it.
    #[test]
    fn a_file_system_without_links_is_told_from_a_file_in_the_way() {
        for none in [Errno::PERM, Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP] {
            assert!(has_no_links(none));
        }
        for other in [Errno::EXIST, Errno::NOENT, Errno::NOSPC, Errno::IO] {
            assert!(!has_no_links(other));
        }
    }
}
