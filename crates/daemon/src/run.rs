// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `run/` directory (`spec/local-api.md` §2): the service's lock, its
//! token and its socket, where only the person's own programs reach them.

use std::path::{Path, PathBuf};

/// The directory's name in the data directory.
pub const RUN_DIR: &str = "run";
/// The private listener's socket in it.
pub const SOCKET: &str = "api.sock";
/// The API token in it: 43 base64url characters and nothing else.
pub const TOKEN: &str = "token";

/// The private listener's socket for the service with this data directory.
#[must_use]
pub fn socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join(RUN_DIR).join(SOCKET)
}

/// The API token's file for the service with this data directory.
#[must_use]
pub fn token_path(data_dir: &Path) -> PathBuf {
    data_dir.join(RUN_DIR).join(TOKEN)
}

/// Where the service keeps its data unless told otherwise; `None` when the
/// environment names no home directory.
#[must_use]
pub fn default_data_dir() -> Option<PathBuf> {
    let set = |name| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    if cfg!(windows) {
        return Some(set("LOCALAPPDATA")?.join("LicketySync"));
    }
    if cfg!(target_os = "macos") {
        return Some(set("HOME")?.join("Library/Application Support/LicketySync"));
    }
    set("XDG_DATA_HOME")
        .or_else(|| Some(set("HOME")?.join(".local/share")))
        .map(|dir| dir.join("licketysync"))
}

#[cfg(unix)]
pub use unix::check_run_dir;
#[cfg(unix)]
pub(crate) use unix::{RunDir, is_left_over};

#[cfg(unix)]
mod unix {
    use std::fs::File;
    use std::io::{self, Write};
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::net::{SocketAddr, UnixListener};
    use std::path::{Path, PathBuf};

    use licketysync_api::Secret;
    use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags};
    use rustix::io::Errno;

    use super::{RUN_DIR, SOCKET, TOKEN, socket_path};
    use crate::serve::ServeError;
    use crate::store::{OpenError, Refused, directories};

    /// The lock's name.
    const LOCK: &str = "lock";
    /// The token until it is whole.
    const NEW_TOKEN: &str = "token.new";

    /// Every name in `run/`, the lock last.
    const NAMES: [&str; 4] = [SOCKET, NEW_TOKEN, TOKEN, LOCK];

    const DIRECTORY: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    /// `run/`, checked and locked. Whoever has it is the only service with
    /// this data directory; dropped, it removes the socket and the token,
    /// then gives up the lock; [`Self::hand_over`] leaves the token.
    #[derive(Debug)]
    pub(crate) struct RunDir {
        path: PathBuf,
        /// Whether the token stays, for clients to see that it starts again.
        restarts: bool,
        /// Whether all of it is gone, and what is there since is another's.
        erased: bool,
        /// The data directory that was checked.
        data: OwnedFd,
        dir: OwnedFd,
        /// Open for its lock, which ends when this is dropped.
        lock: File,
    }

    impl RunDir {
        /// Opens `run/` in `data_dir`, making both where they are missing,
        /// and takes the lock. What is in `run/` is opened and removed from
        /// the directory that was checked, not by its path; only the socket
        /// has to be bound by path. Whoever could rename the data directory
        /// could so have it bound elsewhere: a missing one is made only in a
        /// directory whose entries no other user can rename
        /// ([`directories`]). The directories above that one, or above a data
        /// directory already there, are not checked.
        pub(crate) fn open(data_dir: &Path) -> Result<Self, ServeError> {
            let data_dir = std::path::absolute(data_dir)?;
            directories(&data_dir).map_err(|refused| refusal(refused, &data_dir))?;
            // The data directory may be reached through a link of the
            // person's own; `run/` may not be one.
            let data = rustix::fs::open(
                &data_dir,
                DIRECTORY.difference(OFlags::NOFOLLOW),
                Mode::empty(),
            )?;
            // Again, on the one opened: the path may lead elsewhere by now.
            check(&data, 0o022, &data_dir)?;

            let path = data_dir.join(RUN_DIR);
            match rustix::fs::mkdirat(&data, RUN_DIR, Mode::RWXU) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            let opened = rustix::fs::openat(&data, RUN_DIR, DIRECTORY, Mode::empty());
            let dir = checked_run_dir(opened, &path)?;
            // Before the lock is taken, so that nothing is left behind.
            SocketAddr::from_pathname(socket_path(&data_dir))
                .map_err(|_| ServeError::PathTooLong(data_dir.clone()))?;

            let lock = File::from(rustix::fs::openat(
                &dir,
                LOCK,
                OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )?);
            #[cfg(test)]
            crate::forget::cut::meet_lock();
            match rustix::fs::flock(&lock, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => {}
                Err(Errno::WOULDBLOCK) => return Err(ServeError::AlreadyRunning),
                Err(e) => return Err(e.into()),
            }
            // Whoever erased it held it until just now. The next one makes a
            // new one, so this one keeps nobody out.
            if rustix::fs::fstat(&lock)?.st_nlink == 0 {
                return Err(ServeError::AlreadyRunning);
            }
            Ok(Self {
                restarts: false,
                erased: false,
                path,
                data,
                dir,
                lock,
            })
        }

        /// Writes the token's file whole, in place of the last start's.
        pub(crate) fn write_token(&self, token: &Secret) -> Result<(), ServeError> {
            self.remove(NEW_TOKEN)?;
            let mut file = File::from(rustix::fs::openat(
                &self.dir,
                NEW_TOKEN,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )?);
            file.write_all(token.expose().as_bytes())?;
            rustix::fs::renameat(&self.dir, NEW_TOKEN, &self.dir, TOKEN)?;
            Ok(())
        }

        /// Opens the socket, in place of one a crash left.
        pub(crate) fn listen(&self) -> Result<UnixListener, ServeError> {
            self.remove(SOCKET)?;
            let listener = UnixListener::bind(self.path.join(SOCKET))?;
            listener.set_nonblocking(true)?;
            Ok(listener)
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            match rustix::fs::unlinkat(&self.dir, name, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => Ok(()),
                Err(e) => Err(e.into()),
            }
        }

        /// Gives the directory up for the program that goes on in this
        /// process. The token stays until that one writes its own: a client
        /// that finds a token and no service waits a little.
        pub(crate) fn hand_over(mut self) {
            self.restarts = true;
        }

        /// The data directory, whatever its path leads to by now.
        pub(crate) const fn data(&self) -> &OwnedFd {
            &self.data
        }

        /// Whether `path` leads to the data directory that was opened.
        pub(crate) fn is_at(&self, path: &Path) -> bool {
            let held = rustix::fs::fstat(&self.data);
            let there = rustix::fs::stat(path);
            held.is_ok_and(|held| {
                there.is_ok_and(|there| (held.st_dev, held.st_ino) == (there.st_dev, there.st_ino))
            })
        }

        /// Removes what a service makes here, and the directory if nothing
        /// else is in it. The lock goes last: from then on another service may
        /// start, and nothing of it is touched.
        pub(crate) fn erase(&mut self) -> io::Result<()> {
            for name in NAMES {
                #[cfg(test)]
                crate::forget::cut::step()?;
                self.remove(name)?;
            }
            self.erased = true;
            #[cfg(test)]
            crate::forget::cut::step()?;
            match rustix::fs::unlinkat(&self.data, RUN_DIR, AtFlags::REMOVEDIR) {
                Ok(()) | Err(Errno::NOENT | Errno::NOTEMPTY | Errno::EXIST) => Ok(()),
                Err(e) => Err(e.into()),
            }
        }
    }

    /// Whether the data directory has the `run/` of a service, though neither
    /// keys nor a store: a first start or an erasure was cut short. The lock is
    /// made first and removed last, and nothing is ever written to it; without
    /// one, only an empty `run/` with nothing beside it counts. Nothing is made
    /// or changed.
    pub(crate) fn is_left_over(data_dir: &Path) -> io::Result<bool> {
        let run = data_dir.join(RUN_DIR);
        let is_missing = |why: &io::Error| {
            matches!(
                why.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            )
        };
        let is_dir = match std::fs::symlink_metadata(&run) {
            Err(why) if is_missing(&why) => false,
            run => run?.is_dir(),
        };
        if !is_dir {
            return Ok(false);
        }
        let names = |dir: &Path| -> io::Result<Vec<_>> {
            std::fs::read_dir(dir)?
                .map(|entry| Ok(entry?.file_name()))
                .collect()
        };
        let there = names(&run)?;
        if there.is_empty() {
            return Ok(names(data_dir)?.len() == 1);
        }
        let is_ours = |name| NAMES.iter().any(|our| name == our);
        let lock = std::fs::symlink_metadata(run.join(LOCK));
        Ok(there.iter().all(is_ours) && lock.is_ok_and(|lock| lock.is_file() && lock.len() == 0))
    }

    impl Drop for RunDir {
        fn drop(&mut self) {
            if !self.erased {
                // Best effort: the next start replaces what is left.
                for name in [SOCKET, NEW_TOKEN, TOKEN] {
                    if name != TOKEN || !self.restarts {
                        let _ = self.remove(name);
                    }
                }
            }
            // Last, so whoever finds no token can start another. Closing the
            // file is not enough: a program that another thread starts right
            // now holds a copy of it for a moment, and the lock with it.
            let _ = self.lock.unlock();
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    impl RunDir {
        /// The lock file, open.
        pub(crate) const fn lock_file(&self) -> &File {
            &self.lock
        }
    }

    /// Why there is no data directory at `data_dir`, naming the directory at
    /// fault.
    fn refusal(Refused { at, why }: Refused, data_dir: &Path) -> ServeError {
        match why {
            OpenError::NotOwned => ServeError::NotOwned(at),
            OpenError::Exposed if at == data_dir => ServeError::Exposed(at),
            OpenError::Exposed => ServeError::ExposedAbove(at),
            OpenError::Symlink | OpenError::NotAFile => ServeError::NotADirectory(at),
            OpenError::Io(why) => {
                ServeError::Io(io::Error::other(format!("{}: {why}", at.display())))
            }
            // The rest is about the store's files.
            why => ServeError::Io(io::Error::other(why)),
        }
    }

    /// Checks that `run/` in `data_dir` is this user's alone, as the service
    /// left it: what a client does before it sends the token there. Answers
    /// the directory, to read the token's file from the one that was checked.
    ///
    /// # Errors
    /// [`ServeError`]; `Io` with `NotFound` when there is none.
    pub fn check_run_dir(data_dir: &Path) -> Result<OwnedFd, ServeError> {
        let path = data_dir.join(RUN_DIR);
        let opened = rustix::fs::open(&path, DIRECTORY, Mode::empty());
        checked_run_dir(opened, &path)
    }

    fn checked_run_dir(
        opened: rustix::io::Result<OwnedFd>,
        path: &Path,
    ) -> Result<OwnedFd, ServeError> {
        let dir = match opened {
            Ok(dir) => dir,
            // A link gives one or the other, by system.
            Err(Errno::NOTDIR | Errno::LOOP) => {
                return Err(ServeError::NotADirectory(path.to_owned()));
            }
            Err(e) => return Err(e.into()),
        };
        check(&dir, 0o077, path)?;
        Ok(dir)
    }

    /// Refuses a directory that is not the user's or gives group or others
    /// any of the rights in `closed`.
    fn check(dir: impl AsFd, closed: u32, path: &Path) -> Result<(), ServeError> {
        let stat = rustix::fs::fstat(dir)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return Err(ServeError::NotADirectory(path.to_owned()));
        }
        if stat.st_uid != rustix::process::geteuid().as_raw() {
            return Err(ServeError::NotOwned(path.to_owned()));
        }
        if Mode::from_raw_mode(stat.st_mode).as_raw_mode() & closed as rustix::fs::RawMode != 0 {
            return Err(ServeError::Exposed(path.to_owned()));
        }
        Ok(())
    }
}
