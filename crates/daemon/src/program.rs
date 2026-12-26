// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The program this service runs, and the one that lies in its place after an
//! update (`spec/local-api.md` §7.1, TM-29): whether it is another one,
//! whether it may be started, and starting it in this process.

use std::fmt;
use std::fs::Metadata;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::Mutex;

use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::service::UpdateState;
#[cfg(target_os = "linux")]
use rustix::fs::{Mode, OFlags};

/// The bits that let group or others write.
#[cfg(target_os = "linux")]
const OTHERS_WRITE: u32 = 0o022;
/// The bits of a program that someone may run.
#[cfg(target_os = "linux")]
const RUNS: u32 = 0o111;

/// One file among those that were ever in one place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileId {
    place: (u64, u64),
    size: u64,
    changed: (i64, i64),
}

impl FileId {
    fn of(meta: &Metadata) -> Self {
        Self {
            place: (meta.dev(), meta.ino()),
            size: meta.size(),
            changed: (meta.mtime(), meta.mtime_nsec()),
        }
    }

    /// Reads what its `Display` wrote.
    #[cfg(target_os = "linux")]
    fn read(text: &str) -> Option<Self> {
        let parts: Vec<i128> = text
            .split(':')
            .map(|part| part.parse().ok())
            .collect::<Option<_>>()?;
        let [device, number, size, seconds, nanos] = parts[..] else {
            return None;
        };
        Some(Self {
            place: (device.try_into().ok()?, number.try_into().ok()?),
            size: size.try_into().ok()?,
            changed: (seconds.try_into().ok()?, nanos.try_into().ok()?),
        })
    }

    /// One that no other number gives.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn numbered(number: u64) -> Self {
        Self {
            place: (0, number),
            size: number,
            changed: (0, 0),
        }
    }

    /// Whether `now` was put there in this one's stead. A new time alone is
    /// somebody's `touch`, and some file systems give one file a new number
    /// now and then.
    fn is_replaced_by(&self, now: &Self) -> bool {
        self.place != now.place && (self.size, self.changed) != (now.size, now.changed)
    }
}

impl fmt::Display for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ((device, number), (seconds, nanos)) = (self.place, self.changed);
        write!(f, "{device}:{number}:{}:{seconds}:{nanos}", self.size)
    }
}

/// Why the program in this one's place is not started.
#[derive(Debug)]
pub enum CannotStart {
    /// Nothing that can be run is there.
    Missing(PathBuf),
    /// What is there is no program, or a link leads to it.
    NotAProgram(PathBuf),
    /// It, or a directory above it, belongs to another user.
    NotOwned(PathBuf),
    /// Others can change it, or a directory above it.
    Exposed(PathBuf),
    /// It cannot be looked at.
    Unreadable(PathBuf, io::Error),
    /// Whoever can change a folder that syncs could change it.
    Synced(PathBuf),
    /// This system cannot start the very file that was checked.
    #[cfg(not(target_os = "linux"))]
    Unsupported,
}

impl CannotStart {
    /// What is wrong, as a sentence, and what to do.
    pub(crate) fn words(&self) -> (String, &'static str) {
        match self {
            Self::Missing(path) => (
                format!("There is no program at {} to start.", path.display()),
                "Stop LicketySync and open it again, or install it again first.",
            ),
            Self::NotAProgram(path) => (
                format!(
                    "What is at {} now is not a program that LicketySync can start.",
                    path.display()
                ),
                "Install LicketySync again, then try again.",
            ),
            Self::NotOwned(path) => (
                format!(
                    "{} belongs to another user, so LicketySync does not start the program there \
                     by itself.",
                    path.display()
                ),
                "Install LicketySync again, as yourself or from its package.",
            ),
            Self::Exposed(path) => (
                format!(
                    "Other users, or a group of them, can change {}, so LicketySync does not \
                     start the program there by itself.",
                    path.display()
                ),
                "Allow only yourself to change it (chmod go-w), then try again.",
            ),
            Self::Unreadable(path, why) => (
                format!("{} cannot be looked at ({why}).", path.display()),
                "Install LicketySync again, then try again.",
            ),
            Self::Synced(path) => (
                format!(
                    "{} is in a folder that syncs, where others may change it, so LicketySync \
                     does not start it by itself.",
                    path.display()
                ),
                "Move the program out of the folder and open it there.",
            ),
            #[cfg(not(target_os = "linux"))]
            Self::Unsupported => (
                "LicketySync cannot restart itself on this system yet.".to_owned(),
                "Run \"licketysync stop\", then open LicketySync again.",
            ),
        }
    }
}

impl fmt::Display for CannotStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.words().0)
    }
}

impl std::error::Error for CannotStart {}

impl From<CannotStart> for ApiError {
    fn from(why: CannotStart) -> Self {
        let (message, fix) = why.words();
        let message = format!("{message} LicketySync was not stopped.");
        Self::in_words(ErrorCode::CannotRestart, &message, fix)
    }
}

/// What the server asks of the program it is part of.
pub trait Program: Send + Sync + 'static {
    /// Where it was started from.
    fn path(&self) -> &Path;
    /// The file that took the running program's place, if one did.
    fn update(&self) -> Option<FileId>;
    /// What to tell the person of an update.
    fn state(&self) -> Option<UpdateState> {
        self.update().map(|_| UpdateState::Ready)
    }
    /// Makes sure that the program there may be started, and that this one is
    /// what [`Installed::start_again`] starts.
    ///
    /// # Errors
    /// [`CannotStart`]: nothing has changed then.
    fn prepare(&self) -> Result<(), CannotStart>;
}

/// The program as it was started from the disk.
#[derive(Debug)]
pub struct Installed {
    /// Where it was started from; on Linux every link in it is followed already.
    path: PathBuf,
    /// The running file.
    running: FileId,
    /// One that the system could not run in its place.
    failed: Option<FileId>,
    /// The directory from which on down the owners are checked. The root,
    /// but in tests.
    #[cfg(target_os = "linux")]
    top: PathBuf,
    /// The running program itself, whatever lies in its place by now.
    #[cfg(target_os = "linux")]
    own: std::os::fd::OwnedFd,
    /// The one to start when it is another: the very file that was checked.
    #[cfg(target_os = "linux")]
    next: Mutex<Option<std::fs::File>>,
}

/// Set for the program that goes on after the one in its place could not be
/// run: that file's [`FileId`], so that it is not tried again and again.
#[cfg(target_os = "linux")]
const FAILED: &str = "LICKETYSYNC_CANNOT_RUN";

impl Installed {
    /// The running program.
    ///
    /// # Errors
    /// When the system does not say which it is.
    #[cfg(target_os = "linux")]
    pub fn new() -> io::Result<Self> {
        Self::below(PathBuf::from("/"))
    }

    /// The same, with the owners of the directories above `top` not checked.
    #[cfg(target_os = "linux")]
    pub(crate) fn below(top: PathBuf) -> io::Result<Self> {
        use std::ffi::OsString;
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

        const RUNNING: &str = "/proc/self/exe";
        // Semgrep's community rule flags every current_exe(): whoever starts
        // a program can choose what it says. That is the person, whose
        // program it is; `prepare` checks who else could change it.
        // nosemgrep: rust.lang.security.current-exe.current-exe
        let named = std::env::current_exe()?;
        // What the system adds when the file has gone from its place, as
        // after a restart that fell back to this one.
        let is_there = there(&named).is_ok();
        let place = named.as_os_str().as_bytes().strip_suffix(b" (deleted)");
        let path = match place {
            Some(place) if !is_there => OsString::from_vec(place.to_vec()).into(),
            _ => named,
        };
        Ok(Self {
            path,
            running: FileId::of(&std::fs::metadata(RUNNING)?),
            failed: std::env::var(FAILED).ok().and_then(|id| FileId::read(&id)),
            top,
            own: open(RUNNING, OFlags::empty())?,
            next: Mutex::default(),
        })
    }

    /// The running program.
    ///
    /// # Errors
    /// When the system does not say which it is.
    #[cfg(not(target_os = "linux"))]
    pub fn new() -> io::Result<Self> {
        // As above; and other systems name it as it was typed.
        // nosemgrep: rust.lang.security.current-exe.current-exe
        let path = std::path::absolute(std::env::current_exe()?)?;
        Ok(Self {
            running: FileId::of(&there(&path)?),
            failed: None,
            path,
        })
    }

    /// Starts the prepared program in this process, with the same arguments
    /// and environment; the running one if there is no other, or if that one
    /// cannot be started. Answers only if neither can.
    ///
    /// With `data_dir` the program is told to use that one: the arguments leave
    /// it to a record, which may say something else by now.
    ///
    /// The signals held back stay so, and one that comes meanwhile waits for
    /// the program that starts.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn start_again(&self, data_dir: Option<&Path>) -> io::Error {
        let next = self.next.lock().ok().and_then(|mut next| next.take());
        let mut failed = self.failed;
        if let Some(next) = next {
            failed = next.metadata().ok().map(|meta| FileId::of(&meta));
            // Whatever is wrong with it, the running one still works.
            let _ = become_program(&next, data_dir, None);
        }
        become_program(&self.own, data_dir, failed)
    }

    /// [`Program::prepare`] refuses, so nobody asks for this.
    #[cfg(not(target_os = "linux"))]
    #[must_use]
    pub fn start_again(&self, _: Option<&Path>) -> io::Error {
        io::ErrorKind::Unsupported.into()
    }
}

impl Program for Installed {
    fn path(&self) -> &Path {
        &self.path
    }

    fn update(&self) -> Option<FileId> {
        let now = FileId::of(&there(&self.path).ok()?);
        (self.running.is_replaced_by(&now) && self.failed != Some(now)).then_some(now)
    }

    fn state(&self) -> Option<UpdateState> {
        if self.update().is_some() {
            // Where `prepare` refuses, the person does it.
            return Some(if cfg!(target_os = "linux") {
                UpdateState::Ready
            } else {
                UpdateState::Reopen
            });
        }
        let failed = self.failed?;
        let there = there(&self.path).ok()?;
        (FileId::of(&there) == failed).then_some(UpdateState::Failed)
    }

    #[cfg(target_os = "linux")]
    fn prepare(&self) -> Result<(), CannotStart> {
        let next = if self.update().is_some() {
            let user = rustix::process::geteuid().as_raw();
            check(&self.path, &self.top, user)?;
            Some(opened(&self.path, user)?)
        } else if there(&self.path).is_ok() {
            None
        } else {
            return Err(CannotStart::Missing(self.path.clone()));
        };
        if let Ok(mut place) = self.next.lock() {
            *place = next;
        }
        Ok(())
    }

    // Only by its path, where another file can be by then; and an access list
    // of macOS shows in no mode.
    #[cfg(not(target_os = "linux"))]
    fn prepare(&self) -> Result<(), CannotStart> {
        Err(CannotStart::Unsupported)
    }
}

/// What is at the program's place. A link there is itself what is there on
/// Linux, which names the program without any; elsewhere the program may have
/// been started by one, and an update is what the link then leads to.
fn there(path: &Path) -> io::Result<std::fs::Metadata> {
    if cfg!(target_os = "linux") {
        std::fs::symlink_metadata(path)
    } else {
        std::fs::metadata(path)
    }
}

/// Checks that nobody but the user and root can change what `path` leads to:
/// the directories from `top` down, each a directory and no link, then the
/// program. From the top down, so that what was checked first keeps what is
/// checked next in its place.
#[cfg(target_os = "linux")]
pub(crate) fn check(path: &Path, top: &Path, user: u32) -> Result<(), CannotStart> {
    let mut all: Vec<&Path> = path.ancestors().filter(|at| at.starts_with(top)).collect();
    all.reverse();
    for at in all {
        let meta = std::fs::symlink_metadata(at).map_err(|why| unreadable(at, why))?;
        if at == path {
            check_program(at, &meta, user)?;
        } else if !meta.is_dir() {
            return Err(CannotStart::NotAProgram(at.to_owned()));
        } else {
            check_owner(at, &meta, user)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn check_program(at: &Path, meta: &Metadata, user: u32) -> Result<(), CannotStart> {
    if !meta.is_file() || meta.mode() & RUNS == 0 {
        return Err(CannotStart::NotAProgram(at.to_owned()));
    }
    check_owner(at, meta, user)
}

#[cfg(target_os = "linux")]
fn check_owner(at: &Path, meta: &Metadata, user: u32) -> Result<(), CannotStart> {
    if meta.uid() != user && meta.uid() != 0 {
        return Err(CannotStart::NotOwned(at.to_owned()));
    }
    // Linux shows an access list that lets someone else write in the group's
    // bits.
    if meta.mode() & OTHERS_WRITE != 0 {
        return Err(CannotStart::Exposed(at.to_owned()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn unreadable(at: &Path, why: io::Error) -> CannotStart {
    if why.kind() == io::ErrorKind::NotFound {
        CannotStart::Missing(at.to_owned())
    } else {
        CannotStart::Unreadable(at.to_owned(), why)
    }
}

/// Opens the program and checks what was opened: that very file is started.
#[cfg(target_os = "linux")]
fn opened(path: &Path, user: u32) -> Result<std::fs::File, CannotStart> {
    let failed = |why| unreadable(path, why);
    let file = std::fs::File::from(open(path, OFlags::NOFOLLOW).map_err(failed)?);
    let meta = file.metadata().map_err(failed)?;
    check_program(path, &meta, user)?;
    Ok(file)
}

/// Opens a file only to name it, which waits for nothing and needs no right
/// to read it.
#[cfg(target_os = "linux")]
fn open(path: impl rustix::path::Arg, more: OFlags) -> io::Result<std::os::fd::OwnedFd> {
    let flags = OFlags::PATH | OFlags::CLOEXEC | more;
    Ok(rustix::fs::open(path, flags, Mode::empty())?)
}

/// Runs `program` in place of this one, and tells it which file `failed` and
/// which data directory to use. Answers only if that failed.
#[cfg(target_os = "linux")]
fn become_program(
    program: &impl std::os::fd::AsFd,
    data_dir: Option<&Path>,
    failed: Option<FileId>,
) -> io::Error {
    use std::ffi::CString;
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

    // The arguments and variables go on as they came, and came as such
    // strings, so none has a zero byte in it.
    // nosemgrep: rust.lang.security.args-os.args-os
    let args: Vec<_> = with_data_dir(std::env::args_os(), data_dir)
        .filter_map(|arg| CString::new(arg.into_vec()).ok())
        .collect();
    let set: Vec<_> = std::env::vars_os()
        .filter(|(name, _)| name != FAILED)
        .chain(failed.map(|id| (FAILED.into(), id.to_string().into())))
        .filter_map(|(name, value)| {
            CString::new([name.as_bytes(), b"=", value.as_bytes()].concat()).ok()
        })
        .collect();
    match nix::unistd::fexecve(program, &args, &set) {
        Ok(never) => match never {},
        Err(why) => why.into(),
    }
}

/// The arguments, the program's own name first, with `--data-dir` after that.
#[cfg(target_os = "linux")]
fn with_data_dir(
    mut args: impl Iterator<Item = std::ffi::OsString>,
    data_dir: Option<&Path>,
) -> impl Iterator<Item = std::ffi::OsString> {
    let name = args.next();
    let given = data_dir.map(|dir| ["--data-dir".into(), dir.into()]);
    name.into_iter()
        .chain(given.into_iter().flatten())
        .chain(args)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;
    use crate::api::tests::TestDir;

    fn allow(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn put(path: &Path, text: &str) {
        // As a package manager does: whole, by a new name.
        let new = path.with_extension("new");
        std::fs::write(&new, text).unwrap();
        allow(&new, 0o755);
        std::fs::rename(new, path).unwrap();
    }

    fn installed(dir: &TestDir) -> Installed {
        let bin = dir.0.join("opt/bin");
        std::fs::create_dir_all(&bin).unwrap();
        for at in [&dir.0.join("opt"), &bin] {
            allow(at, 0o755);
        }
        let path = bin.join("licketysync");
        put(&path, "1");
        // A running program keeps its number on the disk from being used again.
        std::fs::hard_link(&path, dir.0.join("running")).unwrap();
        at(path, dir)
    }

    /// As if the file there were the one that runs.
    fn at(path: PathBuf, dir: &TestDir) -> Installed {
        Installed {
            running: FileId::of(&std::fs::metadata(&path).unwrap()),
            path,
            ..Installed::below(dir.0.clone()).unwrap()
        }
    }

    /// Regression: a service that the system started would have come back with
    /// another data directory if the record of it had changed meanwhile.
    #[test]
    fn a_restart_keeps_the_data_directory_of_the_record() {
        let args = || ["ls", "serve", "--by-system"].map(Into::into).into_iter();
        let again: Vec<_> = with_data_dir(args(), Some(Path::new("/d"))).collect();
        assert_eq!(again, ["ls", "--data-dir", "/d", "serve", "--by-system"]);
        let again: Vec<_> = with_data_dir(args(), None).collect();
        assert_eq!(again, ["ls", "serve", "--by-system"]);
    }

    #[test]
    fn only_another_file_in_its_place_is_an_update() {
        let dir = TestDir::new();
        let program = installed(&dir);
        assert_eq!(program.update(), None);
        program.prepare().unwrap();
        assert!(program.next.lock().unwrap().is_none());

        // The same file with another time.
        let file = std::fs::File::options().write(true).open(&program.path);
        file.unwrap().set_modified(std::time::UNIX_EPOCH).unwrap();
        assert_eq!(program.update(), None, "touched");
        // The same content and time in another file.
        let mut program = at(program.path, &dir);
        let copy = dir.0.join("copy");
        std::fs::write(&copy, "1").unwrap();
        let file = std::fs::File::options().write(true).open(&copy);
        file.unwrap().set_modified(std::time::UNIX_EPOCH).unwrap();
        std::fs::rename(&copy, &program.path).unwrap();
        assert_eq!(program.update(), None, "the same, elsewhere on the disk");

        put(&program.path, "22");
        let update = program.update();
        assert!(update.is_some());
        assert_eq!(program.state(), Some(UpdateState::Ready));
        put(&program.path, "333");
        assert_ne!(program.update(), update, "and another");
        // One that the system could not run is none, and the next one is.
        program.failed = program.update();
        let written = program.failed.unwrap().to_string();
        assert_eq!(FileId::read(&written), program.failed);
        assert_eq!(program.update(), None);
        assert_eq!(program.state(), Some(UpdateState::Failed));
        std::fs::hard_link(dir.0.join("running"), &copy).unwrap();
        let program = Installed {
            failed: program.failed,
            ..at(copy, &dir)
        };
        assert_eq!(program.state(), None, "the running one is back");
        let program = Installed {
            path: dir.0.join("opt/bin/licketysync"),
            ..program
        };
        put(&program.path, "4444");
        assert!(program.update().is_some());
        program.prepare().unwrap();
        assert!(program.next.lock().unwrap().is_some());

        std::fs::remove_file(&program.path).unwrap();
        assert_eq!(program.update(), None);
        assert!(matches!(program.prepare(), Err(CannotStart::Missing(_))));
    }

    #[test]
    fn tm_29_only_what_the_person_or_root_put_there_is_started() {
        let user = rustix::process::geteuid().as_raw();
        let dir = TestDir::new();
        let program = installed(&dir);
        put(&program.path, "22");
        program.prepare().unwrap();

        let bin = program.path.parent().unwrap().to_owned();
        let above = bin.parent().unwrap().to_owned();
        for at in [&program.path, &bin, &above, &dir.0] {
            // Open to a group, to others, and as `/tmp` is.
            for mode in [0o775, 0o757, 0o1777] {
                allow(at, mode);
                let Err(CannotStart::Exposed(found)) = program.prepare() else {
                    unreachable!("{} with {mode:o}", at.display());
                };
                assert_eq!(&found, at);
            }
            allow(at, 0o755);
            program.prepare().unwrap();
        }
        // Whoever else it is: here the files are "another user's".
        let other = check(&program.path, &dir.0, user + 1);
        assert!(matches!(other, Err(CannotStart::NotOwned(at)) if at == dir.0));
        let meta = std::fs::metadata("/").unwrap();
        assert!(meta.uid() != 0 || check_owner(Path::new("/"), &meta, user + 1).is_ok());

        allow(&program.path, 0o644);
        let is_none = || matches!(program.prepare(), Err(CannotStart::NotAProgram(_)));
        assert!(is_none());
        std::fs::remove_file(&program.path).unwrap();
        for there in ["/bin/true", "/nonexistent"] {
            symlink(there, &program.path).unwrap();
            assert!(is_none(), "a link to {there}");
            std::fs::remove_file(&program.path).unwrap();
        }
        std::fs::create_dir(&program.path).unwrap();
        assert!(is_none());
        std::fs::remove_dir(&program.path).unwrap();

        // A directory on the way that is a link by now.
        put(&program.path, "333");
        let away = dir.0.join("away");
        std::fs::rename(&above, &away).unwrap();
        symlink(&away, &above).unwrap();
        assert!(is_none());
    }

    /// It may be another by then than the one that was looked at.
    #[test]
    fn tm_29_what_was_opened_is_checked_too() {
        let user = rustix::process::geteuid().as_raw();
        let dir = TestDir::new();
        let path = installed(&dir).path;
        opened(&path, user).unwrap();
        allow(&path, 0o777);
        assert!(matches!(opened(&path, user), Err(CannotStart::Exposed(_))));
        allow(&path, 0o755);
        let link = dir.0.join("link");
        symlink(&path, &link).unwrap();
        assert!(matches!(
            opened(&link, user),
            Err(CannotStart::NotAProgram(_))
        ));
    }

    #[test]
    fn a_refused_update_leaves_the_running_program_to_start() {
        let dir = TestDir::new();
        let program = installed(&dir);
        put(&program.path, "22");
        allow(&program.path, 0o777);
        assert!(program.prepare().is_err());
        assert!(program.next.lock().unwrap().is_none());
    }
}
