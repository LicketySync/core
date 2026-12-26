// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The record of the data directory, which a start by the system uses: it
//! sees neither the person's shell nor its variables. The record is below the
//! home directory that the system names for the account, never where a
//! variable points, and decides which keys and folders are opened, so nobody
//! but the person may be able to change it.
//!
//! It is one line, the path. A second one, `off`, is there once the start was
//! turned off here: the path stays, since a service that already runs in the
//! unit is started again by it after a crash.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use crate::replace::replace;
use crate::store::{OpenError, directories};

/// The record's name in its directory.
const NAME: &str = "data-dir";
/// The most bytes of a path.
const MAX_PATH: u64 = 4096;
/// The bits that let group or others write.
const OTHERS_WRITE: u32 = 0o022;

/// The second line of a start that was turned off here.
const OFF: &[u8] = b"off";

/// What is on record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Record {
    pub(super) data_dir: PathBuf,
    /// Whether the start was turned on here, and not off again.
    pub(super) on: bool,
}

/// The account the service runs as.
#[derive(Clone, Debug)]
pub struct Account {
    home: PathBuf,
}

/// Why the record cannot be used.
#[derive(Debug)]
pub enum Unusable {
    /// It is a link or no regular file.
    NotAFile(PathBuf),
    /// It, or a directory above it, belongs to another user.
    NotOwned(PathBuf),
    /// Others can change it, or a directory above it.
    Exposed(PathBuf),
    /// What is in it is no full path of a directory.
    NotAPath(PathBuf),
    /// It cannot be read or written.
    Io(PathBuf, io::Error),
    /// The system knows no home directory for this account.
    NoHome,
}

impl fmt::Display for Unusable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAFile(at) => write!(f, "{} is a link, or no file.", at.display()),
            Self::NotOwned(at) => write!(f, "{} belongs to another user.", at.display()),
            Self::Exposed(at) => write!(
                f,
                "Other users, or a group of them, can change {} (chmod go-w keeps them out).",
                at.display()
            ),
            Self::NotAPath(at) => write!(
                f,
                "{} does not hold the full path of a data folder.",
                at.display()
            ),
            Self::Io(at, why) => write!(f, "{} cannot be used ({why}).", at.display()),
            Self::NoHome => f.write_str("This computer names no home folder for you."),
        }
    }
}

impl std::error::Error for Unusable {}

impl Account {
    /// This process's own, as the system's list of users has it.
    ///
    /// # Errors
    /// [`Unusable::NoHome`].
    pub fn own() -> Result<Self, Unusable> {
        let user = nix::unistd::User::from_uid(nix::unistd::geteuid());
        let home = user.ok().flatten().map(|user| user.dir);
        let home = home.filter(|home| home.is_absolute() && home.is_dir());
        Ok(Self::at(home.ok_or(Unusable::NoHome)?))
    }

    /// One with this home directory.
    pub(crate) const fn at(home: PathBuf) -> Self {
        Self { home }
    }

    pub(crate) fn home(&self) -> &Path {
        &self.home
    }

    /// The directory of the record, which no folder may hold.
    #[must_use]
    pub fn record_dir(&self) -> PathBuf {
        self.home.join(".local/state/licketysync")
    }

    pub(super) fn record(&self) -> PathBuf {
        self.record_dir().join(NAME)
    }

    /// The data directory for a start by the system: the recorded one, or
    /// the usual place where none is recorded.
    ///
    /// # Errors
    /// [`Unusable`] when there is a record that cannot be used: another
    /// directory would show the person an empty LicketySync.
    pub fn data_dir(&self) -> Result<PathBuf, Unusable> {
        let usual = || self.home.join(".local/share/licketysync");
        Ok(self.read()?.map_or_else(usual, |record| record.data_dir))
    }

    /// What is recorded; `None` without a record.
    pub(super) fn read(&self) -> Result<Option<Record>, Unusable> {
        let at = self.record();
        let failed = |why: io::Error| Unusable::Io(at.clone(), why);
        // Opened without waiting for anything, as a pipe would make it.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match rustix::fs::open(&at, flags, Mode::empty()) {
            Ok(file) => File::from(file),
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => return Err(Unusable::NotAFile(at)),
            Err(why) => return Err(failed(why.into())),
        };
        let meta = file.metadata().map_err(failed)?;
        if !meta.is_file() {
            return Err(Unusable::NotAFile(at));
        }
        closed(&at, &meta)?;
        self.check_dirs()?;
        let mut bytes = Vec::new();
        file.take(MAX_PATH + 1)
            .read_to_end(&mut bytes)
            .map_err(failed)?;
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
        }
        let mut lines = bytes.splitn(2, |byte| *byte == b'\n');
        let first = lines.next().unwrap_or_default();
        let data_dir = PathBuf::from(OsString::from_vec(first.to_vec()));
        let on = match lines.next() {
            None => true,
            Some(OFF) => false,
            Some(_) => return Err(Unusable::NotAPath(at)),
        };
        if is_recordable(&data_dir) {
            Ok(Some(Record { data_dir, on }))
        } else {
            Err(Unusable::NotAPath(at))
        }
    }

    /// Puts this on record, or with `None` removes the record.
    pub(super) fn write(&self, record: Option<&Record>) -> Result<(), Unusable> {
        let at = self.record();
        let failed = |why: io::Error| Unusable::Io(at.clone(), why);
        let Some(Record { data_dir, on }) = record else {
            return match std::fs::remove_file(&at) {
                Err(why) if why.kind() != io::ErrorKind::NotFound => Err(failed(why)),
                _ => Ok(()),
            };
        };
        if !is_recordable(data_dir) {
            return Err(Unusable::NotAPath(at));
        }
        let mut bytes = data_dir.as_os_str().as_bytes().to_vec();
        bytes.push(b'\n');
        if !on {
            bytes.extend_from_slice(OFF);
            bytes.push(b'\n');
        }
        // First, since a record in a place that others can change would be
        // there and stop every start.
        self.check_dirs()?;
        put(&at, &bytes)
    }

    /// Whether the start was turned on here, and not off again. A record that
    /// cannot be used is one of a start that was on.
    pub(super) fn was_turned_on(&self) -> bool {
        self.read()
            .map_or(true, |record| record.is_some_and(|record| record.on))
    }

    /// Notes that the start was turned off here.
    pub(super) fn turned_off(&self) -> Result<(), Unusable> {
        match self.read() {
            Ok(None) => Ok(()),
            Ok(Some(record)) => self.write(Some(&Record {
                on: false,
                ..record
            })),
            // Nothing in it is worth keeping.
            Err(_) => self.write(None),
        }
    }

    /// Checks who can change the directories from the home directory down to
    /// the record's, as far as they are there.
    fn check_dirs(&self) -> Result<(), Unusable> {
        let dir = self.record_dir();
        for at in dir.ancestors().take_while(|at| at.starts_with(&self.home)) {
            match std::fs::metadata(at) {
                Ok(meta) => closed(at, &meta)?,
                Err(why) if why.kind() == io::ErrorKind::NotFound => {}
                Err(why) => return Err(Unusable::Io(at.to_owned(), why)),
            }
        }
        Ok(())
    }
}

/// Refuses what others own or can change.
fn closed(at: &Path, meta: &std::fs::Metadata) -> Result<(), Unusable> {
    if meta.uid() != rustix::process::geteuid().as_raw() && meta.uid() != 0 {
        return Err(Unusable::NotOwned(at.to_owned()));
    }
    if meta.mode() & OTHERS_WRITE != 0 {
        return Err(Unusable::Exposed(at.to_owned()));
    }
    Ok(())
}

/// Whether something is there, a link that leads nowhere too.
pub(super) fn is_there(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Whether a path can be written on one line and means the same everywhere.
fn is_recordable(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    path.is_absolute()
        && u64::try_from(bytes.len()).is_ok_and(|len| len < MAX_PATH)
        && !bytes.iter().any(u8::is_ascii_control)
        && !path.components().any(|part| part == Component::ParentDir)
}

/// Puts a file in place, whole and for the person alone, and makes the
/// directories it lacks. A link in its place is replaced, not followed.
pub(super) fn put(at: &Path, bytes: &[u8]) -> Result<(), Unusable> {
    let failed = |why: io::Error| Unusable::Io(at.to_owned(), why);
    let wrong = || failed(io::ErrorKind::InvalidInput.into());
    let (dir, name) = at
        .parent()
        .zip(at.file_name().and_then(|name| name.to_str()))
        .ok_or_else(wrong)?;
    directories(dir).map_err(|refused| match refused.why {
        OpenError::NotOwned => Unusable::NotOwned(refused.at),
        OpenError::Exposed => Unusable::Exposed(refused.at),
        OpenError::NotAFile => Unusable::NotAFile(refused.at),
        why => Unusable::Io(refused.at, io::Error::other(why.to_string())),
    })?;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let held: OwnedFd =
        rustix::fs::open(dir, flags, Mode::empty()).map_err(|why| failed(why.into()))?;
    let new = format!("{name}.new");
    // A name that a power cut may take back is no failure: the start is then
    // off, and shows so.
    let placed = replace(&held, name, &new, bytes, true, || Ok::<_, io::Error>(()));
    placed.map(drop).map_err(failed)
}
