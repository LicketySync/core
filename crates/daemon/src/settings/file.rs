// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `settings.ini` on the disk (`spec/settings-file.md`): where it is, and
//! reading and replacing it with care. Other programs and people write it
//! too, so nothing here trusts what is there.

use std::ffi::{CStr, OsStr};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{Access, AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use super::text::MAX_TEXT;
use crate::forget::remove_own;
use crate::places::real;
use crate::replace::{Placed, flushed, rename_new, replace};
use crate::store::{OpenError, directories};

/// The file's name.
const NAME: &str = "settings.ini";
/// The file's own directory in the system's place for settings.
const DIR: &str = "licketysync";
/// The next file, until it is whole.
const NEW: &str = "settings.ini.new";
/// What a wrong file is called once it is set aside; a number follows if there
/// is one already.
const ASIDE: &str = "settings.ini.wrong";
/// The most files that are set aside.
const MAX_ASIDE: usize = 999;
/// The most links that are followed from one to the next.
const MAX_LINKS: usize = 16;

/// Where the file of the service with this data directory is, when it starts
/// for the first time: in the system's place for settings when the data is in
/// its place for data, else with the data, so that a copy is complete.
#[must_use]
pub(crate) fn place(data_dir: &Path) -> PathBuf {
    let set = |name| std::env::var_os(name).map(PathBuf::from);
    place_of(
        data_dir,
        crate::run::default_data_dir().as_deref(),
        set("XDG_CONFIG_HOME"),
        set("HOME"),
    )
}

fn place_of(
    data_dir: &Path,
    default: Option<&Path>,
    config: Option<PathBuf>,
    home: Option<PathBuf>,
) -> PathBuf {
    let usual = default.is_some_and(|default| real(data_dir) == real(default));
    let config = config.filter(|dir| dir.is_absolute());
    let home = home.filter(|dir| dir.is_absolute());
    let dir = config
        .or_else(|| Some(home?.join(".config")))
        // Where macOS keeps a program's data it keeps its settings too.
        .filter(|_| usual && !cfg!(target_os = "macos"))
        .map_or_else(|| real(data_dir), |dir| dir.join(DIR));
    dir.join(NAME)
}

/// The path, and where each link in the file's place leads in turn.
pub(crate) fn steps(path: &Path) -> Vec<PathBuf> {
    let mut steps = vec![path.to_owned()];
    while steps.len() <= MAX_LINKS
        && let Some(last) = steps.last()
        && let Ok(target) = rustix::fs::readlink(last, Vec::new())
    {
        steps.push(beside(last, &target));
    }
    steps
}

/// Where a link that says `target` leads.
fn beside(link: &Path, target: &CStr) -> PathBuf {
    let target = OsStr::from_bytes(target.to_bytes());
    link.parent().unwrap_or(link).join(target)
}

/// What is at the file's place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Found {
    pub(crate) text: Vec<u8>,
    /// Whether another program keeps it: a link, or a file or directory that
    /// this person cannot write. It is read and never replaced.
    pub(crate) managed: bool,
}

/// Why the file cannot be used, whatever is in it.
#[derive(Debug)]
pub(crate) enum Unusable {
    /// It is no regular file.
    NotAFile,
    /// It is larger than [`MAX_TEXT`].
    TooLarge,
    /// Another user has it or its directory, or can change it.
    Exposed,
    /// Its directory is missing, and others can change this one, which that
    /// would be made in.
    NoDirectory(PathBuf),
    /// It cannot be read.
    Io(io::Error),
}

impl fmt::Display for Unusable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAFile => f.write_str("is not a file"),
            Self::TooLarge => f.write_str("is too large"),
            Self::Exposed => f.write_str(
                "can be changed by other users, or its folder can (chmod go-w keeps them out)",
            ),
            Self::NoDirectory(dir) => write!(
                f,
                "cannot be made, as other users can change {} (chmod go-w keeps them out)",
                dir.display()
            ),
            Self::Io(e) => write!(f, "cannot be read ({e})"),
        }
    }
}

impl From<Errno> for Unusable {
    fn from(e: Errno) -> Self {
        Self::Io(e.into())
    }
}

/// Why the file was not replaced.
#[derive(Debug)]
pub(crate) enum NotWritten {
    /// It is not what it was when it was read.
    Changed,
    /// Another program keeps it.
    Managed,
    /// Its directory is not the person's alone.
    Unusable(Unusable),
    /// The disk failed.
    Io,
}

impl From<io::Error> for NotWritten {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            // Where no file was, one came meanwhile.
            io::ErrorKind::AlreadyExists => Self::Changed,
            _ => Self::Io,
        }
    }
}

/// The file at a path.
#[derive(Clone, Debug)]
pub(crate) struct SettingsFile {
    path: PathBuf,
}

impl SettingsFile {
    pub(crate) const fn at(path: PathBuf) -> Self {
        Self { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Reads the file, `None` when nothing is there. Links are followed, each
    /// once it and its directory are the person's or root's.
    ///
    /// # Errors
    /// [`Unusable`].
    pub(crate) fn read(&self) -> Result<Option<Found>, Unusable> {
        let mut at = self.path.clone();
        for link in 0..=MAX_LINKS {
            let (dir, name) = parts(&at).ok_or(Unusable::NotAFile)?;
            let opened = open_dir(dir).and_then(|dir| {
                let stat = rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
                Ok((dir, stat))
            });
            let (held, stat) = match opened {
                Err(Errno::NOENT) if link == 0 => return Ok(None),
                opened => opened?,
            };
            closed(&rustix::fs::fstat(&held)?, true)?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::Symlink {
                let found = read_in(&held, name)?;
                let managed = found.managed || link > 0;
                return Ok(Some(Found { managed, ..found }));
            }
            // In a sticky directory another user could have put it there.
            owned(&stat)?;
            let target = rustix::fs::readlinkat(&held, name, Vec::new())?;
            at = beside(&at, &target);
        }
        Err(Errno::LOOP.into())
    }

    /// Makes the file's name outlive a power cut.
    pub(crate) fn flush(&self) -> io::Result<()> {
        let (dir, _) = parts(&self.path).ok_or(io::ErrorKind::InvalidInput)?;
        File::from(open_dir(dir)?).sync_all()
    }

    /// Puts `text` in the file's place if it is still as it was read, `None`
    /// for no file, and makes its directory if that is missing.
    ///
    /// # Errors
    /// [`NotWritten`]; the file is then as it was.
    pub(crate) fn write(&self, old: Option<&[u8]>, text: &str) -> Result<Placed, NotWritten> {
        let (dir, _) = parts(&self.path).ok_or(NotWritten::Io)?;
        directories(dir).map_err(|refused| match refused.why {
            OpenError::NotOwned | OpenError::Exposed if refused.at == dir => {
                NotWritten::Unusable(Unusable::Exposed)
            }
            OpenError::NotOwned | OpenError::Exposed => {
                NotWritten::Unusable(Unusable::NoDirectory(refused.at))
            }
            _ => NotWritten::Io,
        })?;
        let held = open_dir(dir).map_err(io::Error::from)?;
        // Again, on the one opened: the path may lead elsewhere by now.
        let stat = rustix::fs::fstat(&held).map_err(io::Error::from)?;
        closed(&stat, false).map_err(NotWritten::Unusable)?;
        let still = || match self.read() {
            Ok(None) if old.is_none() => Ok(()),
            Ok(Some(found)) if !found.managed && Some(found.text.as_slice()) == old => Ok(()),
            _ => Err(NotWritten::Changed),
        };
        let over = old.is_some();
        replace(&held, NAME, NEW, text.as_bytes(), over, still)
    }
}

/// A file that got another name, in its directory.
struct Aside {
    dir: OwnedFd,
    name: String,
}

impl SettingsFile {
    /// The file's directory, held open, if there is a file and it is the
    /// person's to replace, whatever is in it.
    ///
    /// # Errors
    /// [`NotWritten`] when it is not: a link, no regular file, or one that the
    /// person cannot write; or when others can write its directory.
    fn held(&self) -> Result<Option<OwnedFd>, NotWritten> {
        let io = |e: Errno| NotWritten::from(io::Error::from(e));
        let (dir, name) = parts(&self.path).ok_or(NotWritten::Io)?;
        let held = match open_dir(dir) {
            Err(Errno::NOENT) => return Ok(None),
            held => held.map_err(io)?,
        };
        let stat = rustix::fs::fstat(&held).map_err(io)?;
        closed(&stat, false).map_err(NotWritten::Unusable)?;
        if !writable(&held, ".".as_ref()) {
            return Err(NotWritten::Managed);
        }
        let stat = match rustix::fs::statat(&held, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => return Ok(None),
            stat => stat.map_err(io)?,
        };
        if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink {
            return Err(NotWritten::Managed);
        }
        regular(&stat).map_err(NotWritten::Unusable)?;
        if !writable(&held, name) {
            return Err(NotWritten::Managed);
        }
        Ok(Some(held))
    }

    /// Whether a link is in the file's place.
    pub(crate) fn is_link(&self) -> bool {
        let there = std::fs::symlink_metadata(&self.path);
        there.is_ok_and(|there| there.is_symlink())
    }

    /// Whether [`Self::put_back`] may take the file's place.
    pub(crate) fn is_replaceable(&self) -> bool {
        self.held().is_ok()
    }

    /// Gives a wrong file another name and puts `text` in its place, or
    /// nothing. No file is lost: it gets a name that nothing has.
    ///
    /// # Errors
    /// [`NotWritten`]; the file then has its name again, unless there is
    /// another by now.
    pub(crate) fn put_back(&self, text: Option<&str>) -> Result<Placed, NotWritten> {
        let aside = self.held()?.map(Aside::put).transpose()?;
        let placed = match (text, &aside) {
            (Some(text), _) => self.write(None, text),
            (None, Some(aside)) => Ok(flushed(&aside.dir)),
            (None, None) => Ok(Placed::Lasting),
        };
        if placed.is_err()
            && let Some(aside) = aside
        {
            let _ = rename_new(&aside.dir, aside.name.as_str(), NAME);
        }
        placed
    }
}

/// The names of wrong files that were set aside, in the order they are used.
fn asides() -> impl Iterator<Item = String> {
    let numbered = (2..=MAX_ASIDE).map(|n| format!("{ASIDE}.{n}"));
    std::iter::once(ASIDE.to_owned()).chain(numbered)
}

impl SettingsFile {
    /// Every name of the file's, itself last.
    fn names() -> impl Iterator<Item = String> {
        asides().chain([NEW, NAME].map(str::to_owned))
    }

    /// Opens the directory the file is in, links followed; `None` when there
    /// is none.
    pub(crate) fn hold(&self) -> io::Result<Option<OwnedFd>> {
        let (dir, _) = parts(&self.path).ok_or(io::ErrorKind::InvalidInput)?;
        match open_dir(dir) {
            Err(Errno::NOENT | Errno::NOTDIR) => Ok(None),
            held => Ok(Some(held?)),
        }
    }

    /// Whether the directory has the file, or one that was set aside.
    pub(crate) fn has_any(held: &OwnedFd) -> bool {
        let is_there = |name: String| {
            let stat = rustix::fs::statat(held, name.as_str(), AtFlags::SYMLINK_NOFOLLOW);
            !matches!(stat, Err(Errno::NOENT))
        };
        Self::names().any(is_there)
    }

    /// Whether the directory the file is in is reached by a link of that name.
    pub(crate) fn is_in_a_link(&self) -> bool {
        self.path.parent().is_some_and(Path::is_symlink)
    }

    /// Removes the file, the next one and those that were set aside from the
    /// directory held, for good, and LicketySync's own directory of settings
    /// once it is empty.
    pub(crate) fn erase(&self, held: &OwnedFd) -> io::Result<()> {
        for name in Self::names() {
            remove_own(held, name.as_ref())?;
        }
        // Some file systems cannot; the files are gone all the same.
        let _ = flushed(held);
        if let Some((dir, _)) = parts(&self.path)
            && dir.file_name() == Some(DIR.as_ref())
        {
            // Whatever is still in it is not LicketySync's.
            let _ = rustix::fs::rmdir(dir);
        }
        Ok(())
    }
}

impl Aside {
    fn put(dir: OwnedFd) -> io::Result<Self> {
        for name in asides() {
            match rename_new(&dir, NAME, name.as_str()) {
                Ok(()) => return Ok(Self { dir, name }),
                Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(io::Error::other("too many files were set aside"))
    }
}

fn parts(path: &Path) -> Option<(&Path, &OsStr)> {
    Some((path.parent()?, path.file_name()?))
}

/// Opens a directory, links followed: the person's own may be one.
fn open_dir(path: &Path) -> rustix::io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    rustix::fs::open(path, flags, Mode::empty())
}

/// Reads the regular file `name`, which may not be a link by now.
fn read_in(dir: &OwnedFd, name: &OsStr) -> Result<Found, Unusable> {
    // Looked at first: to open a device can do something.
    let stat = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    regular(&stat)?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = rustix::fs::openat(dir, name, flags, Mode::empty())?;
    let stat = rustix::fs::fstat(&file)?;
    regular(&stat)?;
    closed(&stat, false)?;
    let limit = u64::try_from(MAX_TEXT).unwrap_or(u64::MAX);
    let mut text = Vec::new();
    File::from(file)
        .take(limit.saturating_add(1))
        .read_to_end(&mut text)
        .map_err(Unusable::Io)?;
    if text.len() > MAX_TEXT {
        return Err(Unusable::TooLarge);
    }
    Ok(Found {
        text,
        managed: !(writable(dir, name) && writable(dir, ".".as_ref())),
    })
}

fn writable(dir: impl AsFd, name: &OsStr) -> bool {
    rustix::fs::accessat(dir, name, Access::WRITE_OK, AtFlags::empty()).is_ok()
}

fn regular(stat: &Stat) -> Result<(), Unusable> {
    if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
        Ok(())
    } else {
        Err(Unusable::NotAFile)
    }
}

/// Refuses what is neither the person's nor root's.
fn owned(stat: &Stat) -> Result<(), Unusable> {
    if stat.st_uid == rustix::process::geteuid().as_raw() || stat.st_uid == 0 {
        Ok(())
    } else {
        Err(Unusable::Exposed)
    }
}

/// Refuses also what others may write. In a `sticky` directory they can
/// neither replace nor remove what is not theirs.
fn closed(stat: &Stat, sticky: bool) -> Result<(), Unusable> {
    owned(stat)?;
    let mode = Mode::from_raw_mode(stat.st_mode);
    if mode.intersects(Mode::from_bits_truncate(0o022)) && !(sticky && mode.contains(Mode::SVTX)) {
        return Err(Unusable::Exposed);
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
