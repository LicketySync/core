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
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::folders::{DirectoryRefusal, FolderRef};
use licketysync_fs::listing::Listing;

use crate::service::Answer;
use crate::settings::file::steps;

/// The directories the rules are about.
#[derive(Clone, Debug)]
pub struct Places {
    /// The service's own.
    data_dir: PathBuf,
    /// The file with its settings, whose directory is its own too.
    settings_file: Option<PathBuf>,
    /// The running program.
    program: Option<PathBuf>,
    /// What decides on the start at sign-in.
    #[cfg(target_os = "linux")]
    start: Option<crate::autostart::Files>,
    /// The person's home directory; without one nothing is known of the
    /// others, and a browser chooses no place.
    home: Option<PathBuf>,
    /// Where programs keep settings.
    settings: Vec<PathBuf>,
    /// Holds up a look at the disk: once met, it waits to be met again.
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
            settings_file: None,
            program: None,
            #[cfg(target_os = "linux")]
            start: None,
            home,
            settings,
            #[cfg(test)]
            pause: None,
        }
    }

    /// Keeps folders away from the settings file too, whose name and contents
    /// a folder would give to others to change.
    pub(crate) fn set_settings_file(&mut self, path: PathBuf) {
        self.settings_file = Some(path);
    }

    /// Keeps folders away from the running program too: a restart starts what
    /// is in its place, which others could change there (TM-29).
    pub(crate) fn set_program(&mut self, path: PathBuf) {
        self.program = Some(path);
    }

    /// Keeps folders away from what decides on the start at sign-in, and from
    /// the program that starts then (TM-29).
    #[cfg(target_os = "linux")]
    pub(crate) fn set_start(&mut self, files: crate::autostart::Files) {
        self.start = Some(files);
    }

    /// The directories that decide on the start at sign-in, and those of the
    /// programs that start then, as they are now. One that cannot be found
    /// starts nothing either.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(clippy::unused_self, reason = "nothing starts there yet")
    )]
    fn start_places(&self) -> (Vec<Place>, Vec<Place>) {
        #[cfg(target_os = "linux")]
        if let Some(files) = &self.start {
            let find = |dir: &Path| Place::find(dir).ok();
            let programs = files.programs();
            return (
                files.dirs().iter().filter_map(|dir| find(dir)).collect(),
                programs
                    .iter()
                    .filter_map(|at| find(at.parent()?))
                    .collect(),
            );
        }
        (Vec::new(), Vec::new())
    }

    /// Checks a folder's place against the start at sign-in once more, which
    /// may have been turned on since [`Places::check`].
    ///
    /// # Errors
    /// `bad-path`.
    pub(crate) fn check_start(&self, path: &Path) -> Answer<()> {
        #[cfg(test)]
        self.wait();
        let place = Place::find(path).map_err(|_| ErrorCode::BadPath)?;
        let (own, programs) = self.start_places();
        if own.iter().any(|dir| place.touches(dir))
            || programs.iter().any(|dir| dir.lies_in(&place))
        {
            return Err(ErrorCode::BadPath.into());
        }
        Ok(())
    }

    /// The directory of the running program, or why it cannot be found.
    fn program_place(&self) -> Option<io::Result<Place>> {
        Some(Place::find(self.program.as_ref()?.parent()?))
    }

    #[cfg(test)]
    fn wait(&self) {
        if let Some(pause) = &self.pause {
            pause.wait();
            pause.wait();
        }
    }

    /// Whether the running program is in one of these folders, which look at
    /// their disks to be told.
    pub(crate) fn shares_program<'a>(&self, roots: impl IntoIterator<Item = &'a Path>) -> bool {
        self.program_place().is_some_and(|dir| holds(dir, roots))
    }

    /// Whether one of these folders is or holds this directory, which need not
    /// be there yet.
    #[cfg(target_os = "linux")]
    pub(crate) fn shares<'a>(dir: &Path, roots: impl IntoIterator<Item = &'a Path>) -> bool {
        holds(Place::find(dir), roots)
    }

    /// Whether it can be told where this directory is, which need not be there
    /// yet.
    #[cfg(target_os = "linux")]
    pub(crate) fn is_found(dir: &Path) -> bool {
        Place::find(dir).is_ok()
    }

    /// Whether one of these folders is, holds or lies in this directory.
    #[cfg(target_os = "linux")]
    pub(crate) fn touches<'a>(dir: &Path, roots: impl IntoIterator<Item = &'a Path>) -> bool {
        // One that cannot be found could be anywhere.
        let Ok(dir) = Place::find(dir) else {
            return true;
        };
        let mut roots = roots.into_iter().filter_map(|root| Place::find(root).ok());
        roots.any(|root| root.touches(&dir))
    }

    /// The settings file's directory, and then each one that links lead on to
    /// from there. One that cannot be found is left out: the file is not read
    /// from there either.
    fn settings_places(&self) -> Vec<Option<Place>> {
        let files = self.settings_file.iter().flat_map(|file| steps(file));
        files.map(|file| Place::find(file.parent()?).ok()).collect()
    }

    /// Whether the settings file is in one of these folders, which look at
    /// their disks to be told.
    pub(crate) fn shares_settings<'a>(&self, roots: impl IntoIterator<Item = &'a Path>) -> bool {
        let settings = self.settings_places();
        roots
            .into_iter()
            .filter_map(|root| Place::find(root).ok())
            .any(|root| settings.iter().flatten().any(|dir| dir.lies_in(&root)))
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
    ) -> Answer<Chosen> {
        let (place, dir) = Place::chosen(path, create).map_err(|_| ErrorCode::BadPath)?;
        self.rules(browser, folders)?.judge(&place)?;
        Ok(Chosen {
            path: place.real,
            dir,
            missing: place.missing.into_iter().next(),
            made: None,
        })
    }

    /// The rules as the disk is now, to judge any number of places by.
    ///
    /// # Errors
    /// `store-failed` when the service's own directory cannot be found, and
    /// `bad-path` when the program's cannot.
    pub(crate) fn rules<'a>(
        &self,
        browser: bool,
        folders: impl IntoIterator<Item = (FolderRef, &'a Path)>,
    ) -> Answer<Rules> {
        #[cfg(test)]
        self.wait();
        let data = Place::find(&self.data_dir).map_err(|_| ErrorCode::StoreFailed)?;
        let mut own = self.settings_places();
        let linked = own.split_off(own.len().min(1));
        let program = self.program_place().transpose();
        let program = program.map_err(|_| ErrorCode::BadPath)?;
        let (start, started) = self.start_places();
        Ok(Rules {
            own: own
                .into_iter()
                .flatten()
                .chain([data])
                .chain(start)
                .collect(),
            others: linked
                .into_iter()
                .flatten()
                .chain(program)
                .chain(started)
                .collect(),
            private: match browser.then(|| self.private()) {
                None => Private::Anything,
                Some(Ok((home, settings))) => Private::KeepOut { home, settings },
                Some(Err(_)) => Private::Unknown,
            },
            roots: folders
                .into_iter()
                .filter_map(|(number, root)| Some((number, Place::find(root).ok()?)))
                .collect(),
        })
    }

    /// The home directory and those with settings; an error when one of them
    /// cannot be found out.
    fn private(&self) -> io::Result<(Place, Vec<Place>)> {
        let home = self.home.as_deref().ok_or(io::ErrorKind::NotFound)?;
        let settings = self.settings.iter().map(|dir| Place::find(dir));
        Ok((Place::find(home)?, settings.collect::<io::Result<_>>()?))
    }

    /// The person's home directory, without links: a home that is one itself
    /// could be neither listed nor chosen by that name.
    pub(crate) fn home(&self) -> Option<PathBuf> {
        let home = self.home.as_deref()?;
        Some(Place::find(home).map_or_else(|_| home.to_owned(), |place| place.real))
    }
}

/// Whether one of these folders is or holds a place. One that cannot be found
/// could be anywhere.
fn holds<'a>(place: io::Result<Place>, roots: impl IntoIterator<Item = &'a Path>) -> bool {
    let Ok(place) = place else { return true };
    let mut roots = roots.into_iter().filter_map(|root| Place::find(root).ok());
    roots.any(|root| place.lies_in(&root))
}

/// A path without links, what is missing at its end too, or as it is when it
/// leads nowhere.
pub(crate) fn real(path: &Path) -> PathBuf {
    Place::find(path)
        .map(|place| place.real)
        .or_else(|_| std::path::absolute(path))
        .unwrap_or_else(|_| path.to_owned())
}

/// A place for a folder that was checked, held so that the directory used is
/// the one checked, whatever the path leads to by then.
#[derive(Debug)]
pub struct Chosen {
    path: PathBuf,
    /// The directory, or the one it is to be made in.
    dir: Dir,
    /// Its name while it is to be made.
    missing: Option<OsString>,
    /// The directory that was made.
    made: Option<Dir>,
}

impl Chosen {
    /// Its path, without links.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens the directory to read it; `None` when it is to be made.
    ///
    /// # Errors
    /// `bad-path` when it cannot be read or another one is there now.
    pub(crate) fn open(&self) -> Answer<Option<Listing>> {
        if self.missing.is_some() {
            return Ok(None);
        }
        let open = || {
            let dir = Listing::open(&self.path)?;
            let same = Dir::of(dir.as_fd())?.id()? == self.dir.id()?;
            Ok::<_, io::Error>(same.then_some(dir))
        };
        let dir = open().map_err(|_| ErrorCode::BadPath)?;
        dir.map(Some).ok_or_else(|| ErrorCode::BadPath.into())
    }

    /// The folder's own directory, held open.
    pub(crate) fn directory(&self) -> BorrowedFd<'_> {
        self.own().0.as_fd()
    }

    fn own(&self) -> &Dir {
        self.made.as_ref().unwrap_or(&self.dir)
    }

    /// Whether the directory was there as it was checked.
    pub(crate) const fn is_there(&self) -> bool {
        self.missing.is_none()
    }

    /// Makes the directory if it is to be made, in the very one that was
    /// checked, and makes sure that the path leads to it.
    ///
    /// # Errors
    /// `bad-path` when it does not, or something came in its place.
    pub(crate) fn make(&mut self) -> Answer<()> {
        if let Some(name) = &self.missing {
            // As any program makes one: less what the person's umask takes.
            let mode = rustix::fs::Mode::from_raw_mode(0o777);
            rustix::fs::mkdirat(&self.dir.0, name, mode).map_err(|_| ErrorCode::BadPath)?;
            self.made = Dir::made(&self.dir, name).ok();
            if self.made.is_none() {
                self.remove_made();
                return Err(ErrorCode::BadPath.into());
            }
        }
        self.stays().inspect_err(|_| self.unmake())
    }

    /// Makes sure that the path still leads to the directory that was checked.
    ///
    /// # Errors
    /// `bad-path`.
    pub(crate) fn stays(&self) -> Answer<()> {
        if self.own().real_path().is_ok_and(|real| real == self.path) {
            Ok(())
        } else {
            Err(ErrorCode::BadPath.into())
        }
    }

    /// Removes the directory again if [`Chosen::make`] made it and it is
    /// empty.
    pub(crate) fn unmake(&self) {
        if self.made.is_some() {
            self.remove_made();
        }
    }

    fn remove_made(&self) {
        if let Some(name) = &self.missing {
            let _ = rustix::fs::unlinkat(&self.dir.0, name, rustix::fs::AtFlags::REMOVEDIR);
        }
    }
}

/// Whether a directory with this owner may be one that `user` just made in one of
/// `above`'s. Some file systems, such as FAT, name one owner for all that is on
/// them; and whoever owns the directory above could as well have made one of this
/// name first.
const fn may_have_made(owner: u32, above: u32, user: u32) -> bool {
    owner == user || owner == above
}

/// Opens the directory at a path, but not one that a link there leads to.
pub(crate) fn open_directory(path: &Path) -> io::Result<OwnedFd> {
    Dir::open(path, false).map(|dir| dir.0)
}

/// The answer for a directory that folder `number` has, or else holds or lies in.
pub(crate) fn in_use(number: FolderRef, same: bool) -> ApiError {
    let mut error = ApiError::new(ErrorCode::PathInUse);
    if !same {
        "This place is inside another folder, or has one inside it.".clone_into(&mut error.message);
    }
    error.details.r#ref = Some(number);
    error
}

/// [`Places`], looked up.
pub(crate) struct Rules {
    /// The service's own directories.
    own: Vec<Place>,
    /// Where a link in the place of the settings file leads, and where programs
    /// are that may be started. A folder that is or holds one would give that
    /// file to others to change; one beneath it does not.
    others: Vec<Place>,
    private: Private,
    roots: Vec<(FolderRef, Place)>,
}

/// What to keep whoever chooses from.
enum Private {
    /// The command line chooses any place.
    Anything,
    /// A browser: not the home directory, nor where settings are.
    KeepOut { home: Place, settings: Vec<Place> },
    /// Where those are cannot be told, so a browser chooses no place.
    Unknown,
}

impl Rules {
    /// Why the directory at `path` cannot be a folder's, if it cannot.
    pub(crate) fn refusal(&self, path: &Path) -> Option<DirectoryRefusal> {
        let place = plain(path)
            .ok_or_else(|| io::ErrorKind::InvalidInput.into())
            .and_then(|path| Place::at(&Dir::glance(&path)?, Vec::new()));
        let Ok(place) = place else {
            return Some(DirectoryRefusal::CannotOpen);
        };
        Some(match self.judge(&place).err()?.code {
            ErrorCode::PathInUse => DirectoryRefusal::InUse,
            ErrorCode::NeedsCommandLine => DirectoryRefusal::NeedsCommandLine,
            // The one thing left that `judge` refuses.
            _ => DirectoryRefusal::OwnData,
        })
    }

    /// Judges whether a directory's names may be listed, by the directory
    /// itself, held open. A browser gets none from where it can choose no
    /// place at any depth; the home directory and those above it are the way
    /// to the others.
    ///
    /// # Errors
    /// `bad-path` in the service's own directories, or when it cannot be told
    /// where this one is; for a browser `needs-command-line`.
    pub(crate) fn check_listing(&self, dir: BorrowedFd<'_>) -> Answer<()> {
        let place = Dir::of(dir).and_then(|dir| Place::at(&dir, Vec::new()));
        let place = place.map_err(|_| ErrorCode::BadPath)?;
        if self.own.iter().any(|own| place.lies_in(own)) {
            return Err(ErrorCode::BadPath.into());
        }
        let fits = match &self.private {
            Private::Anything => true,
            Private::KeepOut { settings, .. } => {
                !place.is_hidden() && !settings.iter().any(|dir| place.lies_in(dir))
            }
            Private::Unknown => false,
        };
        if fits {
            Ok(())
        } else {
            Err(ErrorCode::NeedsCommandLine.into())
        }
    }

    fn judge(&self, place: &Place) -> Answer<()> {
        if self.own.iter().any(|own| place.touches(own))
            || self.others.iter().any(|dir| dir.lies_in(place))
        {
            return Err(ErrorCode::BadPath.into());
        }
        let fits = match &self.private {
            Private::Anything => true,
            Private::KeepOut { home, settings } => {
                !place.is_hidden()
                    && !home.lies_in(place)
                    && !settings.iter().any(|dir| place.touches(dir))
            }
            Private::Unknown => false,
        };
        if !fits {
            return Err(ErrorCode::NeedsCommandLine.into());
        }
        let mut roots = self.roots.iter();
        roots
            .find(|(_, root)| root.touches(place))
            .map_or(Ok(()), |(number, root)| {
                Err(in_use(*number, root.is(place)))
            })
    }
}

/// A path a person gave, if it is absolute and leads where it reads, which a
/// `..` after a link does not. Without a slash at its end, after which the
/// system follows a link.
pub(crate) fn plain(path: &Path) -> Option<PathBuf> {
    let plain = |part: Component<'_>| matches!(part, Component::RootDir | Component::Normal(_));
    (path.is_absolute() && path.components().all(plain)).then(|| path.components().collect())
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
    /// Answers it with the directory that is there, held open.
    fn chosen(path: &Path, create: bool) -> io::Result<(Self, Dir)> {
        let path = plain(path).ok_or(io::ErrorKind::InvalidInput)?;
        let (dir, missing) = match Dir::open(&path, false) {
            Ok(dir) => (dir, Vec::new()),
            Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
                let (Some(above), Some(name)) = (path.parent(), path.file_name()) else {
                    return Err(e);
                };
                (Dir::open(above, true)?, vec![name.to_owned()])
            }
            Err(e) => return Err(e),
        };
        Ok((Self::at(&dir, missing)?, dir))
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
#[derive(Debug)]
struct Dir(OwnedFd);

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

    /// Opens a directory that is no link, only to tell which it is. On Linux
    /// this mounts nothing where the system mounts disks as they are opened;
    /// asking for a directory (`O_DIRECTORY`) would.
    fn glance(path: &Path) -> io::Result<Self> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use rustix::fs::{FileType, Mode, OFlags};
            let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let dir = Self(rustix::fs::open(path, flags, Mode::empty())?);
            match FileType::from_raw_mode(rustix::fs::fstat(&dir.0)?.st_mode) {
                FileType::Directory => Ok(dir),
                _ => Err(io::ErrorKind::NotADirectory.into()),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        Self::open(path, false)
    }

    /// The directory `name` that was just made in `above`. One with something in
    /// it, or that is someone else's, is another, which came in its place.
    fn made(above: &Self, name: &OsStr) -> io::Result<Self> {
        let flags = Self::FLAGS | rustix::fs::OFlags::NOFOLLOW;
        let mode = rustix::fs::Mode::empty();
        let dir = Self(rustix::fs::openat(&above.0, name, flags, mode)?);
        for entry in rustix::fs::Dir::read_from(rustix::fs::openat(
            &dir.0,
            ".",
            rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            mode,
        )?)? {
            if !matches!(entry?.file_name().to_bytes(), b"." | b"..") {
                return Err(io::ErrorKind::DirectoryNotEmpty.into());
            }
        }
        let [owner, above] = [&dir, above].map(|d| rustix::fs::fstat(&d.0).map(|s| s.st_uid));
        if !may_have_made(owner?, above?, rustix::process::geteuid().as_raw()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(dir)
    }

    /// A directory that is open already.
    fn of(dir: BorrowedFd<'_>) -> io::Result<Self> {
        Ok(Self(dir.try_clone_to_owned()?))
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
        if Self::glance(&path)?.id()? != self.id()? {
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

#[cfg(all(test, target_os = "linux"))]
mod tests;
