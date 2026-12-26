// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The start at sign-in on Linux: a systemd user unit, or the desktop's own
//! autostart where there is no systemd. How it stands is always read from the
//! system, so that what the person changed there shows.

use std::fmt;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::service::{SignInStart, SignInState};

use super::entry::{self, Files, Find, UNIT};
use super::manager::{Connect, Manager};
use super::record::{Record, Unusable, put};
use super::{Autostart, is};
use crate::dbus::{Bus, BusError};
use crate::places::{Places, real};
use crate::program::{CannotStart, check};
use crate::service::Answer;

/// Where the package has the program; what is in `PATH` is a link to it.
const PACKAGED_PROGRAM: &str = "/usr/lib/licketysync/licketysync";
/// Where the package has its unit.
const PACKAGED_UNIT: &str = "/usr/lib/systemd/user/licketysync.service";
/// There while systemd runs the computer, as its `sd_booted` has it.
const SYSTEMD: &str = "/run/systemd/system";

/// How long systemd may take in all: reading every unit again can take a
/// while on a slow disk.
pub(super) const TIME: Duration = Duration::from_secs(20);
/// How long it may take while somebody waits for LicketySync to open.
pub(super) const START_TIME: Duration = Duration::from_secs(5);

/// The start of one program with one data directory.
pub struct SystemStart {
    pub(super) files: Files,
    pub(super) program: PathBuf,
    pub(super) data_dir: PathBuf,
    /// Whether systemd runs this computer.
    pub(super) has_systemd: bool,
    /// Whether a desktop is there that would start what is in its autostart.
    pub(super) has_desktop: bool,
    /// The package's program and unit.
    pub(super) package: (PathBuf, PathBuf),
    /// The directory from which on down the program's owners are checked.
    pub(super) top: PathBuf,
    pub(super) connect: Box<Connect>,
    /// Held by whatever changes it.
    pub(super) turn: Mutex<()>,
}

/// How a service that the system was asked to start does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Running {
    /// It runs, or is about to.
    Up,
    /// It ended because another one runs, or was stopped.
    Ended,
    /// It could not start.
    Failed,
}

/// What a unit or an autostart entry starts.
#[derive(Clone, Debug)]
enum Entry {
    /// There is none.
    Nothing,
    /// LicketySync's own, for this program.
    Starts(PathBuf),
    /// Somebody else's, in this file.
    Theirs(PathBuf),
}

/// Why it was not turned on or off.
#[derive(Debug)]
enum Failed {
    Program(CannotStart),
    /// The program's path cannot be written into a unit.
    Unwritable(PathBuf),
    /// What decides on the start is in a folder that syncs.
    Shared(PathBuf),
    /// The person masked the unit.
    Masked,
    /// Somebody's own file starts something called LicketySync.
    Theirs(PathBuf),
    /// It is still on, as an administrator turned it on for everyone.
    ForEveryone,
    Record(Unusable),
    Bus(BusError),
    /// systemd runs this computer, but cannot be reached from here.
    Unreachable,
    /// It reads no unit where the person's own would be.
    Elsewhere(PathBuf),
    /// The system took it and does not do it.
    NotTaken,
    Unavailable,
}

impl From<BusError> for Failed {
    fn from(e: BusError) -> Self {
        Self::Bus(e)
    }
}

impl From<Unusable> for Failed {
    fn from(e: Unusable) -> Self {
        Self::Record(e)
    }
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Program(why) => why.fmt(f),
            Self::Unwritable(at) => write!(
                f,
                "The program's path, {}, has a character that a start by the system cannot have.",
                at.display()
            ),
            Self::Shared(at) => write!(
                f,
                "{} is in a folder that syncs, where others could change what starts when you \
                 sign in.",
                at.display()
            ),
            Self::Masked => {
                f.write_str("The start is blocked in this computer's own settings (masked).")
            }
            Self::Theirs(at) => write!(
                f,
                "{} decides on the start of LicketySync here. LicketySync did not write that \
                 file, so it leaves it alone.",
                at.display()
            ),
            Self::ForEveryone => f.write_str(
                "It still starts, because it is turned on for everyone who uses this computer.",
            ),
            Self::Record(why) => why.fmt(f),
            Self::Bus(BusError::TooLate) => f.write_str(
                "The part of this computer that starts programs did not answer in time.",
            ),
            Self::Bus(why) => write!(
                f,
                "The part of this computer that starts programs did not do it ({why})."
            ),
            Self::Unreachable => f.write_str(
                "LicketySync cannot reach the part of this computer that starts programs from \
                 where it was started.",
            ),
            Self::Elsewhere(at) => write!(
                f,
                "This computer does not look in {} for what it starts.",
                at.display()
            ),
            Self::NotTaken => {
                f.write_str("This computer took the change, but would still not start LicketySync.")
            }
            Self::Unavailable => {
                f.write_str("This computer has nothing that starts programs when you sign in.")
            }
        }
    }
}

impl From<Failed> for ApiError {
    fn from(why: Failed) -> Self {
        let fix = match &why {
            Failed::Program(why) => why.words().1,
            Failed::Unwritable(_) => "Move LicketySync to a place with a plain name.",
            Failed::Shared(_) => "Move it out of the folder, or unlink the folder.",
            Failed::Masked => {
                "Run \"systemctl --user unmask licketysync\" in a terminal, then try again."
            }
            Failed::Theirs(_) => {
                "Turn it on or off there: \"systemctl --user enable licketysync\" or \"systemctl \
                 --user disable licketysync\". Or remove that file, then try again."
            }
            Failed::ForEveryone => {
                "To turn it off for yourself, run \"systemctl --user mask licketysync\" in a \
                 terminal."
            }
            Failed::Record(_) => "Put that right, then try again.",
            Failed::Bus(_) | Failed::NotTaken => {
                "Sign out of this computer and in again, then try again."
            }
            Failed::Unreachable => {
                "Run \"licketysync stop\", open LicketySync from your desktop's menu, then try \
                 again."
            }
            Failed::Elsewhere(_) => {
                "Set XDG_CONFIG_HOME for your whole session or not at all, sign out and in again, \
                 then try again."
            }
            Failed::Unavailable => ErrorCode::CannotStartAtSignIn.fix(),
        };
        Self::in_words(ErrorCode::CannotStartAtSignIn, &why.to_string(), fix)
    }
}

type Result<T> = std::result::Result<T, Failed>;

/// Whether two paths are of the same file, or of one place where none is.
fn same(a: &Path, b: &Path) -> bool {
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => real(a) == real(b),
    }
}

fn another(path: &Path) -> SignInStart {
    SignInStart {
        state: SignInState::AnotherCopy,
        other: Some(path.display().to_string()),
    }
}

pub(super) fn is_masked(state: Option<&str>) -> bool {
    matches!(state, Some("masked" | "masked-runtime"))
}

pub(super) fn is_enabled(state: Option<&str>) -> bool {
    matches!(state, Some("enabled" | "enabled-runtime"))
}

impl SystemStart {
    /// The start of `program` with its data in `data_dir`, by the systemd or
    /// the desktop of the person this process runs as; `None` when the system
    /// knows no home directory for them.
    #[must_use]
    pub fn here(program: PathBuf, data_dir: PathBuf) -> Option<Self> {
        let set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
        let desktop = ["XDG_CURRENT_DESKTOP", "WAYLAND_DISPLAY", "DISPLAY"];
        Some(Self {
            files: Files::own().ok()?,
            program,
            data_dir,
            has_systemd: Path::new(SYSTEMD).is_dir(),
            has_desktop: desktop.into_iter().any(set),
            package: (PACKAGED_PROGRAM.into(), PACKAGED_UNIT.into()),
            top: "/".into(),
            connect: Box::new(|time| {
                // The person's own first: a desktop may have a bus to itself,
                // where nobody knows systemd.
                let buses = [crate::serve::user_bus(), crate::serve::session_bus()];
                let mut last = Err(BusError::NoBus);
                for address in buses.into_iter().flatten() {
                    last = Bus::session(&address, time);
                    if !matches!(last, Err(BusError::Gone)) {
                        break;
                    }
                }
                last
            }),
            turn: Mutex::default(),
        })
    }

    /// A connection to the person's systemd; `None` on a computer without.
    fn manager(&self, time: Duration) -> Result<Option<Manager>> {
        if !self.has_systemd {
            return Ok(None);
        }
        match Manager::open(&self.connect, time) {
            Err(BusError::NoBus | BusError::Gone | BusError::Refused(_)) => {
                Err(Failed::Unreachable)
            }
            manager => Ok(Some(manager?)),
        }
    }

    /// What the unit in this file starts.
    fn unit_at(&self, path: Option<PathBuf>) -> Entry {
        match path {
            None => Entry::Nothing,
            Some(path) if path == self.package.1 => Entry::Starts(self.package.0.clone()),
            Some(path) if self.files.own_units().iter().any(|own| same(&path, own)) => {
                read_entry(path, entry::program_of_unit)
            }
            Some(path) => Entry::Theirs(path),
        }
    }

    /// What the desktop's autostart starts, if anything.
    fn entry(&self) -> Entry {
        read_entry(self.files.desktop_entry(), entry::program_of_desktop_entry)
    }

    /// How a start of `program` stands, which the system would do.
    fn judge(&self, entry: Entry) -> SignInStart {
        match entry {
            Entry::Starts(program) if !same(&program, &self.program) => another(&program),
            Entry::Theirs(path) => another(&path),
            Entry::Nothing => is(SignInState::AnotherCopy),
            Entry::Starts(_) => match self.files.account.data_dir() {
                Ok(dir) if same(&dir, &self.data_dir) => is(SignInState::On),
                Ok(dir) => another(&dir),
                Err(_) => another(&self.files.account.record()),
            },
        }
    }

    /// How it stands where nothing starts: the record tells what the person
    /// turned off elsewhere from what nobody turned on.
    fn not_on(&self) -> SignInStart {
        is(if self.files.account.was_turned_on() {
            SignInState::OffInSystem
        } else {
            SignInState::Off
        })
    }

    fn read(&self) -> Result<SignInStart> {
        match self.manager(TIME)? {
            Some(mut manager) => self.read_unit(&mut manager),
            None => Ok(self.read_desktop()),
        }
    }

    fn read_unit(&self, manager: &mut Manager) -> Result<SignInStart> {
        let state = manager.file_state()?;
        let state = state.as_deref();
        Ok(if is_enabled(state) {
            self.judge(self.unit_at(manager.fragment()?))
        } else if matches!(self.entry(), Entry::Starts(_)) {
            // From a time without systemd; a desktop goes by it all the same.
            self.read_desktop()
        } else if is_masked(state) {
            is(SignInState::OffInSystem)
        } else {
            self.not_on()
        })
    }

    fn read_desktop(&self) -> SignInStart {
        let path = self.files.desktop_entry();
        match self.entry() {
            Entry::Nothing if self.has_desktop || self.files.account.was_turned_on() => {
                self.not_on()
            }
            Entry::Nothing => is(SignInState::Unavailable),
            _ if matches!(entry::read(&path), Ok(Some(text)) if entry::is_switched_off(&text)) => {
                is(SignInState::OffInSystem)
            }
            entry => self.judge(entry),
        }
    }

    /// Checks that nobody but the person and root can change what will start,
    /// and gives the program's path as it is written down (TM-29).
    fn check_program(&self, folders: &[PathBuf]) -> Result<&str> {
        let user = rustix::process::geteuid().as_raw();
        check(&self.program, &self.top, user).map_err(Failed::Program)?;
        let roots = folders.iter().map(PathBuf::as_path);
        let dir = self.program.parent();
        if dir.is_none_or(|dir| Places::shares(dir, roots)) {
            let synced = CannotStart::Synced(self.program.clone());
            return Err(Failed::Program(synced));
        }
        check_place(&self.files.account.record(), folders)?;
        entry::plain(&self.program).ok_or_else(|| Failed::Unwritable(self.program.clone()))
    }

    fn turn_on(&self, folders: &[PathBuf]) -> Result<SignInStart> {
        let program = self.check_program(folders)?;
        match self.manager(TIME)? {
            Some(mut manager) => self.turn_on_unit(&mut manager, program, folders),
            None => self.turn_on_desktop(program, folders),
        }
    }

    /// Records this data directory for a start that is on.
    fn record(&self) -> Result<()> {
        Ok(self.files.account.write(Some(&Record {
            data_dir: self.data_dir.clone(),
            on: true,
        }))?)
    }

    /// What to put back on record when the start turns out to be off; `was_on`
    /// when it was on before, which is then no longer so.
    fn record_before(&self, was_on: bool) -> Option<Record> {
        match self.files.account.read() {
            Ok(record) => record.map(|record| Record {
                on: record.on && !was_on,
                ..record
            }),
            // Without one, a start would open the usual place, which a record
            // that cannot be used kept it from.
            Err(_) => Some(Record {
                data_dir: self.data_dir.clone(),
                on: false,
            }),
        }
    }

    fn turn_on_unit(
        &self,
        manager: &mut Manager,
        program: &str,
        folders: &[PathBuf],
    ) -> Result<SignInStart> {
        let dirs = manager.unit_dirs()?;
        let path = self.unit_place(&dirs)?;
        // The link that switches it on goes beside it, and what a person adds
        // to it into any of the others.
        check_place(&path, folders)?;
        for dir in self.files.unit_dirs() {
            // systemd reads nothing from one that cannot be found.
            if Places::is_found(&dir) {
                check_place(&dir.join(UNIT), folders)?;
            }
        }
        // What it has read may be old.
        manager.reload()?;
        let state = manager.file_state()?;
        if is_masked(state.as_deref()) {
            return Err(Failed::Masked);
        }
        let own = read_entry(path.clone(), entry::program_of_unit);
        for entry in [self.unit_at(manager.fragment()?), own] {
            if let Entry::Theirs(path) = entry {
                return Err(Failed::Theirs(path));
            }
        }
        let was_on = is_enabled(state.as_deref());
        let has_entry = matches!(self.entry(), Entry::Starts(_));
        let before = (
            self.record_before(was_on || has_entry),
            entry::read(&path).ok().flatten(),
        );
        // First, since it goes with the record there is; and it would start a
        // second one.
        self.remove_entry()?;
        if was_on {
            // systemd changes no link that leads to another unit. And a unit
            // and a record that do not go together are never switched on.
            manager.disable()?;
        }
        let stays_on = was_on && is_enabled(manager.file_state()?.as_deref());
        let done = self.put_unit(manager, program, &path);
        if done.is_err() {
            // What failed is said, not what then fails too.
            let _ = self.undo_unit(&path, before, stays_on);
        }
        done
    }

    /// Puts the record and the unit in place and switches it on.
    fn put_unit(&self, manager: &mut Manager, program: &str, path: &Path) -> Result<SignInStart> {
        self.record()?;
        if !same(&self.program, &self.package.0) || !self.package.1.is_file() {
            put(path, entry::own_unit(program).as_bytes())?;
        } else {
            // One that another copy wrote would hide the package's.
            remove(path)?;
        }
        manager.reload()?;
        manager.enable()?;
        let now = self.read_unit(manager)?;
        if now.state == SignInState::On {
            Ok(now)
        } else {
            Err(Failed::NotTaken)
        }
    }

    /// Switches the unit off and puts back what was there. While it may be on
    /// for all that is known, unit and record stay as they are: they go
    /// together, and others would open another data directory. One that an
    /// administrator has on for everyone `stays_on`, as it was.
    fn undo_unit(
        &self,
        path: &Path,
        (record, unit): (Option<Record>, Option<String>),
        stays_on: bool,
    ) -> Result<()> {
        // The first connection may have run out of time.
        let Some(mut manager) = self.manager(START_TIME)? else {
            return Ok(());
        };
        manager.disable()?;
        if is_enabled(manager.file_state()?.as_deref()) && !stays_on {
            return Ok(());
        }
        let restored = match &unit {
            now if entry::read(path).is_ok_and(|text| text == *now) => Ok(()),
            Some(text) => put(path, text.as_bytes()).map_err(Failed::from),
            None => remove(path),
        };
        match restored {
            Ok(()) => self.files.account.write(record.as_ref())?,
            // The record that goes with the unit that stays.
            Err(_) => self.files.account.turned_off()?,
        }
        Ok(manager.reload()?)
    }

    /// Where systemd looks for the person's own unit.
    fn unit_place(&self, dirs: &[PathBuf]) -> Result<PathBuf> {
        let [first, second] = self.files.own_units();
        let is_read = |unit: &PathBuf| dirs.iter().any(|dir| Some(dir.as_path()) == unit.parent());
        [first.clone(), second]
            .into_iter()
            .find(is_read)
            .ok_or(Failed::Elsewhere(first))
    }

    fn turn_on_desktop(&self, program: &str, folders: &[PathBuf]) -> Result<SignInStart> {
        if self.read_desktop().state == SignInState::Unavailable {
            return Err(Failed::Unavailable);
        }
        let path = self.files.desktop_entry();
        let was_on = match self.entry() {
            Entry::Theirs(path) => return Err(Failed::Theirs(path)),
            Entry::Starts(_) => true,
            Entry::Nothing => false,
        };
        check_place(&path, folders)?;
        let before = self.record_before(was_on);
        // As with the unit: never one without the record that goes with it.
        remove(&path)?;
        let done = self.put_entry(program, &path);
        if done.is_err() && remove(&path).is_ok() {
            let _ = self.files.account.write(before.as_ref());
        }
        done
    }

    fn put_entry(&self, program: &str, path: &Path) -> Result<SignInStart> {
        self.record()?;
        put(path, entry::desktop_entry(program).as_bytes())?;
        let now = self.read_desktop();
        if now.state == SignInState::On {
            Ok(now)
        } else {
            Err(Failed::NotTaken)
        }
    }

    /// Removes an entry in the desktop's autostart that LicketySync wrote.
    fn remove_entry(&self) -> Result<()> {
        match self.entry() {
            Entry::Starts(_) => remove(&self.files.desktop_entry()),
            _ => Ok(()),
        }
    }

    /// Turns it off, also where it starts another copy: the person asked for
    /// it. The person's own unit stays, disabled, since the service may run
    /// in it.
    fn turn_off(&self) -> Result<SignInStart> {
        let Some(mut manager) = self.manager(TIME)? else {
            if let Entry::Theirs(path) = self.entry() {
                return Err(Failed::Theirs(path));
            }
            self.remove_entry()?;
            self.files.account.turned_off()?;
            return Ok(self.read_desktop());
        };
        if is_enabled(manager.file_state()?.as_deref()) {
            if let Entry::Theirs(path) = self.unit_at(manager.fragment()?) {
                return Err(Failed::Theirs(path));
            }
            let done = manager.disable();
            // It is off once its link is gone, also if the rest failed.
            if is_enabled(manager.file_state()?.as_deref()) {
                done?;
                return Err(Failed::ForEveryone);
            }
        }
        self.remove_entry()?;
        self.files.account.turned_off()?;
        self.read_unit(&mut manager)
    }

    /// Turns it off, and removes the unit, the entry and the record that
    /// LicketySync wrote, if the record is of this data directory.
    fn clean_up(&self) -> Result<()> {
        let account = &self.files.account;
        if !same(&account.data_dir()?, &self.data_dir) {
            return Ok(());
        }
        let off = match self.turn_off() {
            Err(Failed::Unreachable | Failed::Bus(_)) => self.unlink_unit(),
            // A link to a unit that is gone is none that systemd takes away.
            // It starts nothing, nor does one that somebody blocked.
            off => off.map(|_| drop(self.unlink_unit())),
        };
        // The record goes last: whatever still started without it would open
        // the usual data directory.
        for unit in self.files.own_units() {
            match read_entry(unit.clone(), entry::program_of_unit) {
                // Nor what is beside it.
                Entry::Theirs(_) => continue,
                Entry::Starts(_) => remove(&unit)?,
                Entry::Nothing => {}
            }
            remove(&next(&unit))?;
        }
        self.remove_entry()?;
        if !matches!(self.entry(), Entry::Theirs(_)) {
            remove(&next(&self.files.desktop_entry()))?;
        }
        account.forget()?;
        if let Ok(Some(mut manager)) = self.manager(TIME) {
            // It reads them all again at the next sign-in in any case.
            let _ = manager.reload();
        }
        off
    }

    /// Whether [`Self::clean_up`] would find something of the person's.
    fn has_any(&self) -> bool {
        let account = &self.files.account;
        match account.data_dir() {
            Err(Unusable::NoHome) => return false,
            // It may be of this data directory, and is in the way of a start.
            Err(_) => return true,
            Ok(dir) if !same(&dir, &self.data_dir) => return false,
            Ok(_) => {}
        }
        let has_unit = |unit: PathBuf| {
            let is_wanted = wanted(&unit).is_some_and(|link| link.is_symlink());
            match read_entry(unit, entry::program_of_unit) {
                Entry::Starts(_) => true,
                Entry::Nothing => is_wanted,
                Entry::Theirs(_) => false,
            }
        };
        matches!(account.read(), Ok(Some(_)))
            || matches!(self.entry(), Entry::Starts(_))
            || self.files.own_units().into_iter().any(has_unit)
    }

    /// Switches the person's unit off without systemd, by removing the link
    /// that systemd made for it; it is off from the next sign-in on.
    fn unlink_unit(&self) -> Result<()> {
        for unit in self.files.own_units() {
            let Some(link) = wanted(&unit).filter(|link| link.is_symlink()) else {
                continue;
            };
            if let Entry::Theirs(path) = read_entry(unit, entry::program_of_unit) {
                return Err(Failed::Theirs(path));
            }
            remove(&link)?;
        }
        Ok(())
    }

    /// Has the system start its unit, if it has one that starts this program
    /// with this data directory. Whether it does.
    #[must_use]
    pub fn start_unit(&self) -> bool {
        self.try_start().unwrap_or(false)
    }

    fn try_start(&self) -> Result<bool> {
        let Some(mut manager) = self.manager(START_TIME)? else {
            return Ok(false);
        };
        let state = manager.file_state()?;
        if state.is_none() || is_masked(state.as_deref()) {
            return Ok(false);
        }
        let entry = self.unit_at(manager.fragment()?);
        if self.judge(entry).state != SignInState::On {
            return Ok(false);
        }
        manager.start()?;
        Ok(true)
    }

    /// How the unit does that [`Self::start_unit`] had started. One that
    /// cannot be asked about is still waited for.
    #[must_use]
    pub fn running(&self) -> Running {
        let Ok(Some(mut manager)) = self.manager(START_TIME) else {
            return Running::Up;
        };
        let Ok(now) = manager.activity() else {
            return Running::Up;
        };
        match (now.active.as_str(), now.sub.as_str()) {
            ("failed", _) | (_, "auto-restart" | "auto-restart-queued") => Running::Failed,
            // systemd may not have come to it yet.
            ("inactive", _) if !now.has_job => Running::Ended,
            _ => Running::Up,
        }
    }
}

impl Autostart for SystemStart {
    fn look(&self) -> Answer<SignInStart> {
        Ok(self.read()?)
    }

    fn set(&self, on: bool, folders: &[PathBuf]) -> Answer<SignInStart> {
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(if on {
            self.turn_on(folders)?
        } else {
            self.turn_off()?
        })
    }

    fn forget(&self) -> Answer<()> {
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(self.clean_up()?)
    }

    fn is_left(&self) -> bool {
        self.has_any()
    }
}

/// Refuses a file that a folder would give to others to change, or whose
/// directory has a folder in it: what decides on the start can be there too.
fn check_place(path: &Path, folders: &[PathBuf]) -> Result<()> {
    let roots = folders.iter().map(PathBuf::as_path);
    if path.parent().is_none_or(|dir| Places::touches(dir, roots)) {
        return Err(Failed::Shared(path.to_owned()));
    }
    Ok(())
}

fn remove(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(why) if why.kind() != std::io::ErrorKind::NotFound => {
            Err(Unusable::Io(path.to_owned(), why).into())
        }
        _ => Ok(()),
    }
}

/// The link that systemd makes to switch a unit on.
fn wanted(unit: &Path) -> Option<PathBuf> {
    Some(unit.parent()?.join(entry::WANTED_BY).join(UNIT))
}

/// The next one of a file, until [`put`] has it whole.
fn next(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".new");
    name.into()
}

/// What is in a file, as `program` reads it. One that cannot be read is
/// somebody else's.
fn read_entry(path: PathBuf, program: Find) -> Entry {
    match entry::read(&path) {
        Ok(None) => Entry::Nothing,
        Ok(Some(text)) => program(&text).map_or(Entry::Theirs(path), Entry::Starts),
        Err(_) => Entry::Theirs(path),
    }
}
