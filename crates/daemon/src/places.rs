// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Where a folder may be (`spec/local-api.md` §7.3; TM-21). Directories are
//! told apart by what they are, not by name, so a link or a second name for a
//! directory a rule is about does not lead around the rule. A directory that
//! a hidden link leads *to*, such as a `~/dotfiles/ssh` behind `~/.ssh`, is
//! not hidden itself, and a browser may choose it (§3.5).

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Component, Path, PathBuf};

use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::folders::FolderRef;

use crate::service::Answer;

/// The directories the rules are about.
#[derive(Clone, Debug)]
pub struct Places {
    /// The service's own.
    data_dir: PathBuf,
    /// The person's home directory; without one nothing is known of the
    /// others, and a browser chooses no place.
    home: Option<PathBuf>,
    /// Where programs keep settings.
    settings: Vec<PathBuf>,
    /// Holds a check up at its start: once met, it waits to be met again.
    #[cfg(test)]
    pub(crate) pause: Option<std::sync::Arc<std::sync::Barrier>>,
}

impl Places {
    /// The rules for a service with this data directory and a person with
    /// this home directory; `config` is `$XDG_CONFIG_HOME`, which counts only
    /// when it is absolute.
    #[must_use]
    pub fn new(data_dir: PathBuf, home: Option<PathBuf>, config: Option<PathBuf>) -> Self {
        let mut settings: Vec<_> = config.into_iter().filter(|dir| dir.is_absolute()).collect();
        if let Some(home) = &home {
            // `.config` too: a link there leads to a name that is not hidden.
            settings.extend([".config", "Library", "AppData"].map(|name| home.join(name)));
        }
        Self {
            data_dir,
            home,
            settings,
            #[cfg(test)]
            pause: None,
        }
    }

    /// Checks a directory for a folder: `create` when it may be missing,
    /// `folders` being those there are, and answers its real path. It reads
    /// the disk, so it may take as long as a disk that does not answer. And it
    /// judges the path as it leads now: whoever then opens or makes the
    /// directory must make sure that it is the same one.
    ///
    /// # Errors
    /// `bad-path`, `path-in-use` or, for a browser, `needs-command-line`.
    pub fn check<'a>(
        &self,
        path: &Path,
        create: bool,
        browser: bool,
        folders: impl IntoIterator<Item = (FolderRef, &'a Path)>,
    ) -> Answer<PathBuf> {
        #[cfg(test)]
        if let Some(pause) = &self.pause {
            pause.wait();
            pause.wait();
        }
        let place = Place::chosen(path, create).map_err(|_| ErrorCode::BadPath)?;
        let data = Place::find(&self.data_dir).map_err(|_| ErrorCode::StoreFailed)?;
        if place.touches(&data) {
            return Err(ErrorCode::BadPath.into());
        }
        if browser && !self.is_for_browsers(&place).unwrap_or(false) {
            return Err(ErrorCode::NeedsCommandLine.into());
        }
        for (number, root) in folders {
            if Place::find(root).is_ok_and(|root| root.is(&place)) {
                let mut error = ApiError::new(ErrorCode::PathInUse);
                error.details.r#ref = Some(number);
                return Err(error);
            }
        }
        Ok(place.real)
    }

    /// Whether a browser may choose a place; an error, which is no, when one
    /// of the directories to keep it from cannot be found out.
    fn is_for_browsers(&self, place: &Place) -> io::Result<bool> {
        let home = self.home.as_deref().ok_or(io::ErrorKind::NotFound)?;
        if place.is_hidden() || Place::find(home)?.lies_in(place) {
            return Ok(false);
        }
        for dir in &self.settings {
            if place.touches(&Place::find(dir)?) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Where a path leads, links followed: a directory that is there, and the
/// names below it that are not.
struct Place {
    /// The IDs of the directory that is there and of every one above it.
    chain: Vec<Id>,
    /// The names that are missing.
    missing: Vec<OsString>,
    /// The path without links.
    real: PathBuf,
}

impl Place {
    /// The place a person chose for a folder: a directory, or with `create` a
    /// missing one in a directory. Its own last part may not be a link.
    fn chosen(path: &Path, create: bool) -> io::Result<Self> {
        // A `..` after a link leads elsewhere than it reads.
        let plain = |part: Component<'_>| matches!(part, Component::RootDir | Component::Normal(_));
        if !path.is_absolute() || !path.components().all(plain) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        match Dir::open(path, false) {
            Ok(dir) => Self::at(&dir, Vec::new()),
            Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
                let (Some(above), Some(name)) = (path.parent(), path.file_name()) else {
                    return Err(e);
                };
                Self::at(&Dir::open(above, true)?, vec![name.to_owned()])
            }
            Err(e) => Err(e),
        }
    }

    /// The place of a directory that may be missing, with any number of those
    /// above it.
    fn find(path: &Path) -> io::Result<Self> {
        let mut missing = Vec::new();
        let mut at = path;
        loop {
            match Dir::open(at, true) {
                Ok(dir) => {
                    missing.reverse();
                    return Self::at(&dir, missing);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let (Some(above), Some(name)) = (at.parent(), at.file_name()) else {
                        return Err(e);
                    };
                    missing.push(name.to_owned());
                    at = above;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn at(dir: &Dir, missing: Vec<OsString>) -> io::Result<Self> {
        if let Some(name) = missing.first()
            && !dir.lacks(name)?
        {
            // A link to nothing: what is missing is somewhere else.
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut real = dir.real_path()?;
        real.extend(&missing);
        Ok(Self {
            chain: dir.chain()?,
            missing,
            real,
        })
    }

    /// Whether this is `other` or below it.
    fn lies_in(&self, other: &Self) -> bool {
        if other.missing.is_empty() {
            return other
                .chain
                .first()
                .is_some_and(|id| self.chain.contains(id));
        }
        // Nothing is in what is missing but what is missing too. Case is
        // ignored, as some file systems do; that only refuses more.
        self.chain.first() == other.chain.first()
            && self.missing.len() >= other.missing.len()
            && other
                .missing
                .iter()
                .zip(&self.missing)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// Whether one is the other or lies in it.
    fn touches(&self, other: &Self) -> bool {
        self.lies_in(other) || other.lies_in(self)
    }

    fn is(&self, other: &Self) -> bool {
        self.lies_in(other) && other.lies_in(self)
    }

    fn is_hidden(&self) -> bool {
        self.real.components().any(|part| {
            matches!(part, Component::Normal(name) if name.as_encoded_bytes().starts_with(b"."))
        })
    }
}

/// A directory's device and inode.
type Id = (u64, u64);

/// A directory, held open so that it stays the one that is looked at.
struct Dir(std::os::fd::OwnedFd);

impl Dir {
    /// Opens a directory; links before the last part of `path` are followed,
    /// and there only when `follow` says so.
    fn open(path: &Path, follow: bool) -> io::Result<Self> {
        let mut flags = Self::FLAGS;
        flags.set(rustix::fs::OFlags::NOFOLLOW, !follow);
        Ok(Self(rustix::fs::open(
            path,
            flags,
            rustix::fs::Mode::empty(),
        )?))
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const FLAGS: rustix::fs::OFlags = rustix::fs::OFlags::PATH
        .union(rustix::fs::OFlags::DIRECTORY)
        .union(rustix::fs::OFlags::CLOEXEC);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const FLAGS: rustix::fs::OFlags = rustix::fs::OFlags::RDONLY
        .union(rustix::fs::OFlags::DIRECTORY)
        .union(rustix::fs::OFlags::CLOEXEC);

    #[allow(
        clippy::unnecessary_cast,
        clippy::cast_sign_loss,
        clippy::cast_lossless,
        clippy::allow_attributes,
        reason = "the types differ by system"
    )]
    fn id(&self) -> io::Result<Id> {
        let stat = rustix::fs::fstat(&self.0)?;
        Ok((stat.st_dev as u64, stat.st_ino as u64))
    }

    /// Whether nothing, not even a link, has this name in the directory.
    fn lacks(&self, name: &OsStr) -> io::Result<bool> {
        match rustix::fs::statat(&self.0, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(false),
            Err(rustix::io::Errno::NOENT) => Ok(true),
            Err(e) => Err(e.into()),
        }
    }

    /// The directory's ID and those of every one above it, up to the root.
    fn chain(&self) -> io::Result<Vec<Id>> {
        let mut chain = vec![self.id()?];
        let mut at = Self(rustix::io::dup(&self.0)?);
        loop {
            at = Self(rustix::fs::openat(
                &at.0,
                "..",
                Self::FLAGS,
                rustix::fs::Mode::empty(),
            )?);
            let id = at.id()?;
            if chain.last() == Some(&id) {
                return Ok(chain);
            }
            chain.push(id);
        }
    }

    /// The path without links.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn real_path(&self) -> io::Result<PathBuf> {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStringExt;
        let link = format!("/proc/self/fd/{}", self.0.as_raw_fd());
        let path = rustix::fs::readlink(link, Vec::new())?.into_bytes();
        let path = PathBuf::from(std::ffi::OsString::from_vec(path));
        // One that is gone by now, or out of reach, has no path from the
        // root; the kernel says so in words.
        if Self::open(&path, false)?.id()? != self.id()? {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(path)
    }

    #[cfg(target_os = "macos")]
    fn real_path(&self) -> io::Result<PathBuf> {
        use std::os::unix::ffi::OsStringExt;
        let path = rustix::fs::getpath(&self.0)?.into_bytes();
        Ok(PathBuf::from(std::ffi::OsString::from_vec(path)))
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    fn real_path(&self) -> io::Result<PathBuf> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
