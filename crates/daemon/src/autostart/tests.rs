// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The start at sign-in against a systemd made up in this process and a home
//! directory of the test's own: no test reaches the person's.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::service::{SignInStart, SignInState};

use super::entry::{self, Files, UNIT, own_unit, plain, unit};
use super::linux::{Running, START_TIME, SystemStart, TIME, is_enabled, is_masked};
use super::record::{Account, GETENT, Record, Unusable, home_from_getent, home_in};
use super::{Autostart as _, is};
use crate::api::tests::TestDir;
use crate::dbus::BusError;
use crate::dbus::tests::{Call, bus_with, bus_without};
use crate::places::Places;

/// Longer than any test takes.
const LONG: Duration = Duration::from_secs(60);

/// A systemd that has at most the one unit.
#[derive(Default)]
struct Systemd {
    /// The directories of units, the first first.
    units: Vec<PathBuf>,
    /// The unit as last read.
    fragment: Option<PathBuf>,
    /// The unit that the link which switches it on leads to.
    enabled: Option<PathBuf>,
    /// An administrator switched it on for everyone.
    everyone: bool,
    masked: bool,
    /// A call that does nothing, and says nothing of it.
    ignores: Option<&'static str>,
    /// How many calls it refuses once it has switched the unit on.
    failing: usize,
    /// Happens at the first of those.
    then: Option<Box<dyn FnOnce() + Send>>,
    /// A call that it refuses, once.
    refuses: Option<&'static str>,
    /// Its error's name for no unit, when it is not the present one.
    missing: Option<&'static str>,
    /// The number of the job that is about to start the unit, or 0.
    job: u32,
    /// `ActiveState` and `SubState`.
    active: (&'static str, &'static str),
    /// The calls that change something.
    calls: Vec<String>,
}

impl Systemd {
    fn read_units(&mut self) {
        let mut units = self.units.iter();
        self.fragment = units.find(|unit| unit.exists()).cloned();
    }

    fn answer(&mut self, call: &Call) -> Vec<u8> {
        let member = call.member();
        // What it is asked about is this unit, and for good.
        let unit = |r: &mut crate::dbus::Reader<'_>| Ok(r.text()? == UNIT);
        let units = |r: &mut crate::dbus::Reader<'_>| {
            let mut names = Vec::new();
            r.array(4, |r| {
                names.push(r.text()?.to_owned());
                Ok(())
            })?;
            Ok(names == [UNIT] && r.u32()? == 0)
        };
        let is_right = match member {
            "GetUnitFileState" | "LoadUnit" | "ResetFailedUnit" => call.message.read("s", unit),
            "StartUnit" => call
                .message
                .read("ss", |r| Ok(unit(r)? && r.text()? == "replace")),
            "EnableUnitFiles" => call
                .message
                .read("asbb", |r| Ok(units(r)? && r.u32()? == 0)),
            "DisableUnitFiles" => call.message.read("asb", units),
            "Reload" | "Get" => Ok(true),
            other => panic!("no call {other}"),
        };
        assert_eq!(is_right, Ok(true), "{member}");
        let is_refused = self.refuses.take_if(|refused| *refused == member).is_some();
        if is_refused || self.failing > 0 && self.enabled.is_some() {
            self.failing = self.failing.saturating_sub(1);
            if let Some(then) = self.then.take() {
                then();
            }
            return call.error(
                crate::dbus::tests::OWNER,
                "org.freedesktop.DBus.Error.Failed",
            );
        }
        if !["GetUnitFileState", "LoadUnit", "Get"].contains(&member) {
            self.calls.push(member.to_owned());
        }
        match member {
            "GetUnitFileState" => {
                let state = match (&self.fragment, &self.enabled) {
                    _ if self.masked => "masked",
                    (None, _) => {
                        return call.error(
                            crate::dbus::tests::OWNER,
                            self.missing
                                .unwrap_or("org.freedesktop.DBus.Error.FileNotFound"),
                        );
                    }
                    (_, Some(_)) => "enabled",
                    _ if self.everyone => "enabled",
                    _ => "disabled",
                };
                call.reply("s", |w| w.text(state))
            }
            "LoadUnit" => call.reply("o", |w| w.text("/unit")),
            "Get" => {
                let name = |r: &mut crate::dbus::Reader<'_>| {
                    r.text()?;
                    Ok(r.text()?.to_owned())
                };
                let name = call.message.read("ss", name).unwrap();
                let manager = "/org/freedesktop/systemd1";
                let of = if name == "UnitPath" { manager } else { "/unit" };
                assert_eq!(call.path(), of);
                let value = match name.as_str() {
                    "UnitPath" => {
                        let dirs = self.units.iter().map(|unit| unit.parent().unwrap());
                        return call.reply("v", |w| {
                            w.signature("as");
                            w.array(4, |w| dirs.for_each(|dir| w.text(dir.to_str().unwrap())));
                        });
                    }
                    "Job" => {
                        return call.reply("v", |w| {
                            w.signature("(uo)");
                            w.align(8);
                            w.u32(self.job);
                            w.text("/job");
                        });
                    }
                    "ActiveState" => self.active.0.to_owned(),
                    "SubState" => self.active.1.to_owned(),
                    "FragmentPath" => self
                        .fragment
                        .as_ref()
                        .map(|path| path.display().to_string())
                        .unwrap_or_default(),
                    other => panic!("no property {other}"),
                };
                call.reply("v", |w| {
                    w.signature("s");
                    w.text(&value);
                })
            }
            "Reload" => {
                self.read_units();
                call.reply("", |_| {})
            }
            "EnableUnitFiles" => {
                if self.enabled.is_some() && self.enabled != self.fragment {
                    return call.error(
                        crate::dbus::tests::OWNER,
                        "org.freedesktop.systemd1.UnitExists",
                    );
                }
                if self.ignores != Some(member) {
                    self.enabled.clone_from(&self.fragment);
                }
                call.reply("", |_| {})
            }
            "DisableUnitFiles" => {
                if self.ignores != Some(member) {
                    self.enabled = None;
                }
                call.reply("", |_| {})
            }
            _ => call.reply("", |_| {}),
        }
    }
}

/// What a test has: a home directory, a program and a systemd.
struct Rig {
    dir: TestDir,
    systemd: Arc<Mutex<Systemd>>,
    start: SystemStart,
}

impl Rig {
    fn new() -> Self {
        let dir = TestDir::new();
        // Whatever the test's own file mask is.
        for made in ["home", "opt", "usr", "home/.config", "home/data"] {
            fs::create_dir(dir.0.join(made)).unwrap();
            chmod(&dir.0.join(made), 0o755);
        }
        for program in ["opt/licketysync", "usr/licketysync"] {
            fs::write(dir.0.join(program), "\x7fELF").unwrap();
            chmod(&dir.0.join(program), 0o755);
        }
        let units = vec![
            dir.0.join("home/.config/systemd/user/licketysync.service"),
            dir.0.join("usr/licketysync.service"),
        ];
        let systemd = Arc::new(Mutex::new(Systemd {
            units,
            active: ("active", "running"),
            ..Systemd::default()
        }));
        let start = SystemStart {
            files: Files::at(dir.0.join("home")),
            program: dir.0.join("opt/licketysync"),
            data_dir: dir.0.join("home/data"),
            has_systemd: true,
            has_desktop: false,
            package: (
                dir.0.join("usr/licketysync"),
                dir.0.join("usr/licketysync.service"),
            ),
            top: dir.0.clone(),
            connect: {
                let systemd = systemd.clone();
                let user = rustix::process::geteuid().as_raw();
                Box::new(move |_| {
                    let systemd = systemd.clone();
                    bus_with(LONG, user, move |call| {
                        vec![systemd.lock().unwrap().answer(call)]
                    })
                })
            },
            turn: Mutex::default(),
        };
        Self {
            dir,
            systemd,
            start,
        }
    }

    /// One on a computer with a desktop and without systemd.
    fn without_systemd() -> Self {
        let mut rig = Self::new();
        rig.start.has_desktop = true;
        rig.start.has_systemd = false;
        rig.start.connect = Box::new(|_| panic!("there is none to ask"));
        rig
    }

    /// Installs the package's unit.
    fn package_unit(&self) {
        let path = self.at("usr/licketysync.service");
        fs::write(path, unit(self.at("usr/licketysync").to_str().unwrap())).unwrap();
        self.systemd().read_units();
    }

    fn at(&self, path: &str) -> PathBuf {
        self.dir.0.join(path)
    }

    fn own_unit(&self) -> PathBuf {
        self.at("home/.config/systemd/user/licketysync.service")
    }

    fn desktop_entry(&self) -> PathBuf {
        self.at("home/.config/autostart/app.licketysync.desktop")
    }

    fn record(&self) -> PathBuf {
        self.at("home/.local/state/licketysync/data-dir")
    }

    fn systemd(&self) -> MutexGuard<'_, Systemd> {
        self.systemd.lock().unwrap()
    }

    fn look(&self) -> SignInStart {
        self.start.look().unwrap()
    }

    fn state(&self) -> SignInState {
        self.look().state
    }

    fn set(&self, on: bool) -> Result<SignInStart, ApiError> {
        self.start.set(on, &[])
    }

    /// The words of a refusal, which leaves no trace.
    fn refused(&self) -> String {
        let before = self.files();
        let error = self.set(true).unwrap_err();
        assert_eq!(error.code, ErrorCode::CannotStartAtSignIn);
        assert_eq!(self.files(), before);
        format!("{} {}", error.message, error.fix)
    }

    /// The files that decide on the start, as they are.
    fn files(&self) -> Vec<Option<Vec<u8>>> {
        [self.own_unit(), self.desktop_entry(), self.record()]
            .iter()
            .map(|path| fs::read(path).ok())
            .collect()
    }
}

/// Makes directories that only the person can change, whatever the test's own
/// file mask is.
fn make_dirs(path: &Path) {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut dirs = fs::DirBuilder::new();
    dirs.recursive(true).mode(0o755).create(path).unwrap();
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn another(path: &Path) -> SignInStart {
    SignInStart {
        state: SignInState::AnotherCopy,
        other: Some(path.display().to_string()),
    }
}

#[test]
fn turned_on_the_system_starts_this_program_with_this_data() {
    let rig = Rig::new();
    assert_eq!(rig.look(), is(SignInState::Off));
    assert_eq!(rig.files(), [None, None, None]);

    assert_eq!(rig.set(true).unwrap(), is(SignInState::On));
    assert_eq!(rig.look(), is(SignInState::On));
    assert_eq!(rig.systemd().enabled, Some(rig.own_unit()));
    let program = rig.at("opt/licketysync");
    let text = fs::read_to_string(rig.own_unit()).unwrap();
    assert_eq!(text, own_unit(program.to_str().unwrap()));
    let account = &rig.start.files.account;
    assert_eq!(account.data_dir().unwrap(), rig.at("home/data"));
    for file in [rig.own_unit(), rig.record()] {
        assert_eq!(
            fs::metadata(file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // The service may run in the unit, so that is not started or stopped.
    let quiet = ["Reload", "EnableUnitFiles"];
    let calls = rig.systemd().calls.clone();
    assert!(
        calls.iter().all(|call| quiet.contains(&call.as_str())),
        "{calls:?}"
    );

    // Twice is as once.
    assert_eq!(rig.set(true).unwrap(), is(SignInState::On));

    assert_eq!(rig.set(false).unwrap(), is(SignInState::Off));
    assert_eq!(rig.look(), is(SignInState::Off));
    assert!(rig.systemd().enabled.is_none());
    assert_eq!(
        rig.start.files.account.data_dir().unwrap(),
        rig.at("home/data")
    );
    assert_eq!(rig.set(false).unwrap(), is(SignInState::Off));
}

#[test]
fn tm_29_a_program_that_others_can_change_is_not_started_at_sign_in() {
    let rig = Rig::new();
    let (program, above) = (rig.at("opt/licketysync"), rig.at("opt"));
    for (path, mode) in [(&program, 0o775), (&program, 0o757), (&above, 0o777)] {
        chmod(path, mode);
        assert!(rig.refused().contains("can change"), "{path:?}");
        chmod(path, 0o755);
    }
    chmod(&program, 0o644);
    assert!(rig.refused().contains("not a program"));
    fs::remove_file(&program).unwrap();
    assert!(rig.refused().contains("no program"));
    // Nothing was even asked of the system.
    assert_eq!(rig.systemd().calls, Vec::<String>::new());
}

#[test]
fn tm_29_nothing_that_decides_on_the_start_is_in_a_folder_that_syncs() {
    let rig = Rig::new();
    let start = |rig: &Rig, folder: &str| rig.start.set(true, &[rig.at(folder)]);
    make_dirs(&rig.at("home/.config/systemd/user/licketysync.service.d"));
    make_dirs(&rig.at("opt/more"));
    for (folder, named) in [
        ("opt", "opt/licketysync"),
        ("home", "state/licketysync"),
        ("home/.config", "licketysync.service"),
        ("home/.config/systemd/user", "licketysync.service"),
        // What is in there changes what starts too.
        (
            "home/.config/systemd/user/licketysync.service.d",
            "licketysync.service",
        ),
    ] {
        let error = start(&rig, folder).unwrap_err();
        assert_eq!(error.code, ErrorCode::CannotStartAtSignIn);
        assert!(error.message.contains(named), "{}", error.message);
        assert_eq!(rig.files(), [None, None, None]);
    }
    assert_eq!(rig.systemd().calls, ["Reload"; 0]);
    // One beside the program changes nothing.
    start(&rig, "opt/more").unwrap();
    make_dirs(&rig.at("home/.local/share"));
    assert!(start(&rig, "home/.local/share").is_err());
    // One that leads nowhere is in no folder.
    symlink("/dev/null/x", rig.at("home/.local/share/systemd")).unwrap();
    start(&rig, "home/data").unwrap();
    // Turning it off is always possible.
    let off = rig.start.set(false, &[rig.at("home")]).unwrap();
    assert_eq!(off, is(SignInState::Off));

    let rig = Rig::without_systemd();
    make_dirs(&rig.at("home/.config/autostart"));
    let error = start(&rig, "home/.config/autostart").unwrap_err();
    assert!(error.message.contains("app.licketysync.desktop"));
    assert_eq!(rig.files(), [None, None, None]);
}

/// Whether nothing that LicketySync wrote for the start is left.
fn is_gone(rig: &Rig) -> bool {
    rig.files() == [None, None, None] && !rig.record().parent().unwrap().exists()
}

/// Makes the link that systemd makes to switch the unit on.
fn wanted(rig: &Rig, unit: &Path) -> PathBuf {
    let link = rig.at("home/.config/systemd/user/default.target.wants/licketysync.service");
    make_dirs(link.parent().unwrap());
    symlink(unit, &link).unwrap();
    link
}

#[test]
fn a_forgotten_start_leaves_nothing() {
    let rig = Rig::new();
    // Nobody turned it on.
    assert!(!rig.start.is_left());
    rig.start.forget().unwrap();
    assert!(is_gone(&rig));

    for turned_off in [false, true] {
        rig.set(true).unwrap();
        if turned_off {
            rig.set(false).unwrap();
        }
        fs::write(rig.record().with_file_name("data-dir.new"), "half").unwrap();
        let next = rig.own_unit().with_file_name("licketysync.service.new");
        fs::write(&next, "half").unwrap();
        assert!(rig.start.is_left());
        rig.start.forget().unwrap();
        assert!(is_gone(&rig) && !next.exists() && !rig.start.is_left());
        assert_eq!(rig.systemd().enabled, None);
        assert_eq!(rig.systemd().fragment, None, "systemd knows of it");
        assert_eq!(rig.look(), is(SignInState::Off));
    }

    let rig = Rig::without_systemd();
    rig.set(true).unwrap();
    rig.start.forget().unwrap();
    assert!(is_gone(&rig));
}

#[test]
fn the_start_of_another_data_directory_is_not_forgotten() {
    let mut rig = Rig::new();
    rig.set(true).unwrap();
    let before = rig.files();
    rig.start.data_dir = rig.at("home/other");
    assert!(!rig.start.is_left());
    rig.start.forget().unwrap();
    assert_eq!(rig.files(), before);
    assert!(rig.systemd().enabled.is_some());
}

#[test]
fn a_start_is_forgotten_without_an_answer_from_systemd() {
    let mut rig = Rig::new();
    rig.set(true).unwrap();
    let link = wanted(&rig, &rig.own_unit());
    rig.start.connect = Box::new(|_| Err(BusError::NoBus));
    rig.start.forget().unwrap();
    assert!(is_gone(&rig));
    assert!(!link.is_symlink());

    // A link that leads nowhere is not one that systemd takes away.
    let mut rig = Rig::new();
    rig.start.data_dir = rig.start.files.account.data_dir().unwrap();
    let link = wanted(&rig, &rig.at("gone"));
    assert!(rig.start.is_left());
    rig.start.forget().unwrap();
    assert!(!link.is_symlink() && !rig.start.is_left());

    // The package's unit stays, and nothing switches it on.
    let mut rig = Rig::new();
    rig.package_unit();
    let link = wanted(&rig, &rig.at("usr/licketysync.service"));
    rig.start.data_dir = rig.start.files.account.data_dir().unwrap();
    rig.start.connect = Box::new(|_| Err(BusError::NoBus));
    rig.start.forget().unwrap();
    assert!(!link.is_symlink());
    assert!(rig.at("usr/licketysync.service").exists());
}

/// A unit without its record would open the usual data directory.
#[test]
fn the_record_goes_after_the_unit() {
    let rig = Rig::new();
    rig.set(true).unwrap();
    let units = rig.own_unit().parent().unwrap().to_owned();
    chmod(&units, 0o500);
    assert!(rig.start.forget().is_err());
    chmod(&units, 0o700);
    assert!(rig.own_unit().exists() && rig.record().exists());
    assert!(rig.start.is_left());
    rig.start.forget().unwrap();
    assert!(is_gone(&rig));
}

/// Regression: the link beside a start that the person had blocked was taken
/// for somebody else's, and a finished erasure for a failed one.
#[test]
fn a_blocked_start_is_no_failure() {
    let mut rig = Rig::new();
    rig.start.data_dir = rig.start.files.account.data_dir().unwrap();
    make_dirs(rig.own_unit().parent().unwrap());
    symlink("/dev/null", rig.own_unit()).unwrap();
    rig.systemd().read_units();
    wanted(&rig, &rig.at("usr/licketysync.service"));
    assert!(!rig.start.is_left());
    rig.start.forget().unwrap();
    assert!(rig.own_unit().is_symlink(), "it stays blocked");
}

#[test]
fn a_start_that_is_not_licketysyncs_to_turn_off_is_said() {
    let forget = |rig: &Rig| rig.start.forget().unwrap_err().message;
    // On for everyone who uses the computer.
    let mut rig = Rig::new();
    rig.package_unit();
    rig.systemd().everyone = true;
    rig.start.data_dir = rig.start.files.account.data_dir().unwrap();
    assert!(forget(&rig).contains("for everyone"));
    assert!(!rig.start.is_left(), "nothing of the person's");

    // The person's own unit, whether systemd answers or not.
    let mut rig = Rig::new();
    rig.start.data_dir = rig.start.files.account.data_dir().unwrap();
    make_dirs(rig.own_unit().parent().unwrap());
    fs::write(rig.own_unit(), "[Service]\nExecStart=/bin/mine\n").unwrap();
    rig.systemd().read_units();
    rig.systemd().enabled = Some(rig.own_unit());
    let link = wanted(&rig, &rig.own_unit());
    let beside = rig.own_unit().with_file_name("licketysync.service.new");
    fs::write(&beside, "mine too").unwrap();
    let before = rig.files();
    assert!(forget(&rig).contains("did not write that file"));
    rig.start.connect = Box::new(|_| Err(BusError::NoBus));
    assert!(forget(&rig).contains("did not write that file"));
    assert_eq!(rig.files(), before);
    assert!(link.is_symlink() && beside.exists() && !rig.start.is_left());

    // A record that others can change names no data directory for sure.
    let rig = Rig::new();
    rig.set(true).unwrap();
    chmod(&rig.record(), 0o666);
    let before = rig.files();
    assert!(forget(&rig).contains("can change"));
    assert!(rig.start.is_left());
    assert_eq!(rig.files(), before);
}

/// Regression: a folder could come to hold the unit, or an older copy that
/// the unit starts, once the start was on.
#[test]
fn tm_29_no_folder_is_added_that_would_decide_on_the_start() {
    for rig in [Rig::new(), Rig::without_systemd()] {
        let has_systemd = rig.start.has_systemd;
        for dir in ["home/.config/systemd/user/x.d", "home/.config/autostart"] {
            make_dirs(&rig.at(dir));
        }
        // Another copy runs than the one that starts.
        let mut places = Places::new(rig.at("home/data"), Some(rig.at("home")), None);
        places.set_program(rig.at("usr/licketysync"));
        places.set_start(rig.start.files.clone());
        let refused = |dir: &str| {
            let checked = places.check(&rig.at(dir), false, false, []).is_err();
            assert_eq!(places.check_start(&rig.at(dir)).is_err(), checked, "{dir}");
            checked
        };
        let units = [
            "home/.config/systemd",
            "home/.config/systemd/user",
            "home/.config/systemd/user/x.d",
        ];
        let starts = ["opt", "home/.config"];
        for dir in units.iter().chain(&starts) {
            assert!(!refused(dir), "{dir}");
        }
        assert!(!refused("home/.config/autostart"));
        rig.set(true).unwrap();
        for dir in starts {
            assert!(refused(dir), "{dir}");
        }
        assert!(units.iter().all(|dir| refused(dir)));
        for dir in [
            "home/.config/systemd/user.control",
            "home/.local/share/systemd",
        ] {
            make_dirs(&rig.at(dir));
            assert!(refused(dir), "{dir}");
        }
        assert_eq!(refused("home/.config/autostart"), !has_systemd);
        assert!(refused("home/.local/state/licketysync"));
    }
}

#[test]
fn the_packages_program_has_the_packages_unit() {
    let mut rig = Rig::new();
    rig.package_unit();
    assert_eq!(rig.state(), SignInState::Off);
    // A copy that came before it wrote a unit of its own, which would hide
    // the package's; systemd changes no link that leads to it.
    rig.set(true).unwrap();
    assert_eq!(rig.systemd().enabled, Some(rig.own_unit()));
    rig.start.program = rig.at("usr/licketysync");
    assert_eq!(rig.look(), another(&rig.at("opt/licketysync")));

    assert_eq!(rig.set(true).unwrap(), is(SignInState::On));
    assert!(!rig.own_unit().exists());
    let packaged = rig.at("usr/licketysync.service");
    assert_eq!(rig.systemd().enabled, Some(packaged));

    // And back.
    rig.start.program = rig.at("opt/licketysync");
    assert_eq!(rig.look(), another(&rig.at("usr/licketysync")));
    assert_eq!(rig.set(true).unwrap(), is(SignInState::On));
    assert_eq!(rig.systemd().enabled, Some(rig.own_unit()));

    // Without its unit, as from an archive unpacked there, it writes one.
    let mut rig = Rig::new();
    rig.start.program = rig.at("usr/licketysync");
    rig.set(true).unwrap();
    assert!(rig.own_unit().exists());
}

#[test]
fn a_unit_that_somebody_else_wrote_is_left_alone() {
    let rig = Rig::new();
    make_dirs(rig.own_unit().parent().unwrap());
    let program = rig.at("opt/licketysync");
    let theirs = unit(program.to_str().unwrap());
    fs::write(rig.own_unit(), &theirs).unwrap();
    rig.systemd().read_units();
    assert!(rig.refused().contains("did not write"));
    rig.systemd().enabled = Some(rig.own_unit());
    assert_eq!(rig.look(), another(&rig.own_unit()));
    let error = rig.set(false).unwrap_err();
    assert!(error.message.contains("licketysync.service"));
    assert!(rig.systemd().enabled.is_some());
    assert_eq!(fs::read_to_string(rig.own_unit()).unwrap(), theirs);

    // Nor is a link followed, as from a collection of settings files.
    fs::remove_file(rig.own_unit()).unwrap();
    let linked = rig.at("home/mine.service");
    fs::write(&linked, own_unit(program.to_str().unwrap())).unwrap();
    symlink(&linked, rig.own_unit()).unwrap();
    assert!(rig.refused().contains("did not write"));
}

#[test]
fn tm_29_only_a_regular_file_of_a_sensible_size_is_read() {
    let rig = Rig::new();
    let at = rig.at("home/some.service");
    let read = || entry::read(&at).map_err(|why| why.to_string());
    assert_eq!(read(), Ok(None));

    let fifo = rustix::fs::FileType::Fifo;
    let mode = rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR;
    rustix::fs::mknodat(rustix::fs::CWD, &at, fifo, mode, 0).unwrap();
    assert_eq!(read(), Err("not a regular file".to_owned()));
    fs::remove_file(&at).unwrap();
    fs::create_dir(&at).unwrap();
    assert_eq!(read(), Err("not a regular file".to_owned()));
    fs::remove_dir(&at).unwrap();

    let large = "x".repeat(64 * 1024);
    fs::write(&at, &large).unwrap();
    assert_eq!(read(), Ok(Some(large.clone())));
    fs::write(&at, large + "x").unwrap();
    assert_eq!(read(), Err("too large".to_owned()));

    let elsewhere = rig.at("home/elsewhere.service");
    fs::write(&elsewhere, "x").unwrap();
    fs::remove_file(&at).unwrap();
    symlink(&elsewhere, &at).unwrap();
    assert!(read().is_err());
}

#[test]
fn what_was_turned_off_in_the_system_shows_and_stays_so() {
    let rig = Rig::new();
    rig.set(true).unwrap();
    rig.systemd().enabled = None;
    assert_eq!(rig.look(), is(SignInState::OffInSystem));
    assert_eq!(rig.look(), is(SignInState::OffInSystem));
    assert!(rig.systemd().enabled.is_none());
    // The person may turn it on again here.
    assert_eq!(rig.set(true).unwrap(), is(SignInState::On));

    rig.systemd().masked = true;
    assert_eq!(rig.look(), is(SignInState::OffInSystem));
    assert!(rig.refused().contains("systemctl --user unmask"));
    assert!(!rig.start.start_unit());

    // What an administrator turned on for everyone goes on.
    let rig = Rig::new();
    rig.package_unit();
    rig.systemd().everyone = true;
    let error = rig.set(false).unwrap_err();
    assert!(error.message.contains("everyone"), "{}", error.message);
}

#[test]
fn another_program_or_data_directory_shows() {
    let mut rig = Rig::new();
    rig.set(true).unwrap();
    let first = rig.start.data_dir.clone();
    rig.start.data_dir = rig.at("home/other");
    assert_eq!(rig.look(), another(&first));
    assert!(!rig.start.start_unit());
    // The one the person uses takes over.
    assert_eq!(rig.set(true).unwrap(), is(SignInState::On));
    assert_eq!(
        rig.start.files.account.data_dir().unwrap(),
        rig.at("home/other")
    );

    // Without a record the system would use the usual place.
    fs::remove_file(rig.record()).unwrap();
    assert_eq!(
        rig.look(),
        another(&rig.at("home/.local/share/licketysync"))
    );
    rig.start.data_dir = rig.at("home/.local/share/licketysync");
    assert_eq!(rig.look(), is(SignInState::On));

    // One that cannot be used stops the start.
    fs::write(rig.record(), "nowhere").unwrap();
    assert_eq!(rig.look(), another(&rig.record()));
}

#[test]
fn what_the_system_does_not_do_is_undone() {
    let rig = Rig::new();
    rig.systemd().ignores = Some("EnableUnitFiles");
    let error = rig.set(true).unwrap_err();
    assert!(error.message.contains("would still not start"));
    assert!(!rig.record().exists());
    assert_eq!(rig.look(), is(SignInState::Off));
}

/// Regression: when systemd failed after it had switched the unit on, the
/// record went and the unit stayed, so the next sign-in opened another data
/// directory.
#[test]
fn a_failure_halfway_leaves_no_unit_without_its_record() {
    // It comes back in time to be asked to undo it.
    let rig = Rig::new();
    rig.systemd().failing = 1;
    assert!(rig.refused().contains("did not do it"));
    assert_eq!(rig.look(), is(SignInState::Off));

    // It does not: what may start then has this data directory.
    let rig = Rig::new();
    rig.systemd().failing = 3;
    rig.set(true).unwrap_err();
    rig.systemd().failing = 0;
    assert_eq!(rig.look(), is(SignInState::On));

    // What another copy had is off then, and its unit and record go together.
    for failing in [1, 3] {
        let mut rig = Rig::new();
        rig.set(true).unwrap();
        rig.start.program = rig.at("usr/licketysync");
        rig.start.data_dir = rig.at("home/other");
        rig.systemd().failing = failing;
        // Taking the old one's place needs answers while that is on.
        rig.systemd().enabled = None;
        rig.set(true).unwrap_err();
        rig.systemd().failing = 0;
        let text = fs::read_to_string(rig.own_unit()).unwrap();
        let (program, data) = if failing == 1 {
            ("opt/licketysync", "home/data")
        } else {
            ("usr/licketysync", "home/other")
        };
        assert_eq!(entry::program_of_unit(&text), Some(rig.at(program)));
        assert_eq!(rig.start.files.account.data_dir().unwrap(), rig.at(data));
        assert_eq!(rig.systemd().enabled.is_some(), failing == 3);
    }

    // One that an administrator has on for everyone goes on as it was.
    let mut rig = Rig::new();
    rig.start.program = rig.at("usr/licketysync");
    rig.package_unit();
    rig.systemd().everyone = true;
    rig.set(true).unwrap();
    rig.start.program = rig.at("opt/licketysync");
    rig.start.data_dir = rig.at("home/other");
    let dir = rig.own_unit().parent().unwrap().to_owned();
    make_dirs(&dir);
    chmod(&dir, 0o500);
    rig.set(true).unwrap_err();
    assert_eq!(
        rig.start.files.account.data_dir().unwrap(),
        rig.at("home/data")
    );
    chmod(&dir, 0o700);

    // One that stopped every start gives way to one that is off.
    let rig = Rig::new();
    rig.set(true).unwrap();
    fs::write(rig.record(), "nowhere").unwrap();
    rig.systemd().ignores = Some("EnableUnitFiles");
    rig.set(true).unwrap_err();
    assert_eq!(rig.look(), is(SignInState::Off));
    assert_eq!(
        rig.start.files.account.data_dir().unwrap(),
        rig.at("home/data")
    );
}

/// Regression: the record was put in place before its directories were
/// checked, and stayed, so that the start seemed turned off in the system.
#[test]
fn a_refused_record_is_not_left_behind() {
    let rig = Rig::new();
    make_dirs(rig.record().parent().unwrap());
    chmod(rig.record().parent().unwrap(), 0o700);
    let above = rig.at("home/.local");
    chmod(&above, 0o775);
    assert!(rig.refused().contains("can change"));
    chmod(&above, 0o755);
    assert_eq!(rig.look(), is(SignInState::Off));
}

/// Regression: a systemd that could not be reached was taken for none, so an
/// entry in the desktop's autostart would have started a second copy, and
/// "off" was said of a unit that stayed on.
#[test]
fn a_systemd_that_does_not_answer_is_not_a_missing_one() {
    let mut rig = Rig::new();
    rig.start.has_desktop = true;
    let cases = [
        (BusError::TooLate, "in time"),
        (BusError::Malformed, "did not do it"),
        (BusError::Gone, "cannot reach"),
        (BusError::NoBus, "cannot reach"),
    ];
    for (error, words) in cases {
        let error = Mutex::new(Some(error));
        let late = move || error.lock().unwrap().take().unwrap_or(BusError::TooLate);
        rig.start.connect = Box::new(move |_| Err(late()));
        assert!(rig.refused().contains(words));
        assert!(rig.start.look().is_err());
        assert!(rig.set(false).is_err());
    }
    // A bus that a desktop has to itself.
    let unknown = "org.freedesktop.DBus.Error.ServiceUnknown";
    rig.start.connect = Box::new(move |_| bus_without(LONG, unknown));
    assert!(rig.refused().contains("cannot reach"));
    // Nor is another user's one the person's own, however well it answers.
    let user = rustix::process::geteuid().as_raw() + 1;
    let systemd = rig.systemd.clone();
    rig.start.connect = Box::new(move |_| {
        let systemd = systemd.clone();
        bus_with(LONG, user, move |call| {
            vec![systemd.lock().unwrap().answer(call)]
        })
    });
    assert!(rig.refused().contains("did not do it"));
    assert_eq!(rig.systemd().calls, [] as [String; 0]);
}

#[test]
fn a_unit_that_systemd_has_not_read_yet_counts_too() {
    let rig = Rig::new();
    let other = rig.at("opt/licketysync.service");
    rig.systemd().units.push(other.clone());
    fs::write(&other, "[Service]\nExecStart=/bin/other\n").unwrap();
    assert!(rig.systemd().fragment.is_none());
    assert!(rig.refused().contains(other.to_str().unwrap()));
}

/// The new unit cannot be taken back, so the record stays the new one too.
#[test]
fn a_unit_that_stays_keeps_the_record_that_goes_with_it() {
    let mut rig = Rig::new();
    rig.set(true).unwrap();
    rig.start.program = rig.at("usr/licketysync");
    rig.start.data_dir = rig.at("home/other");
    let dir = rig.own_unit().parent().unwrap().to_owned();
    {
        let mut systemd = rig.systemd();
        systemd.enabled = None;
        systemd.failing = 1;
        let dir = dir.clone();
        systemd.then = Some(Box::new(move || chmod(&dir, 0o500)));
    }
    rig.set(true).unwrap_err();
    chmod(&dir, 0o700);
    let text = fs::read_to_string(rig.own_unit()).unwrap();
    assert_eq!(
        entry::program_of_unit(&text),
        Some(rig.start.program.clone())
    );
    let account = &rig.start.files.account;
    assert_eq!(account.data_dir().unwrap(), rig.start.data_dir);
    assert_eq!(rig.look(), is(SignInState::Off));
}

/// Something else switched it on meanwhile, or it cannot be switched off.
#[test]
fn a_unit_that_stays_on_keeps_its_record() {
    let mut rig = Rig::new();
    rig.set(true).unwrap();
    rig.set(false).unwrap();
    rig.start.program = rig.at("usr/licketysync");
    rig.start.data_dir = rig.at("home/other");
    rig.systemd().ignores = Some("DisableUnitFiles");
    rig.systemd().failing = 1;
    rig.set(true).unwrap_err();
    assert_eq!(rig.look(), is(SignInState::On));
}

/// Regression: "off" failed when systemd had taken the link away and then did
/// not read its units again, and the page went on saying that it was on.
#[test]
fn it_is_off_once_its_link_is_gone() {
    let rig = Rig::new();
    rig.set(true).unwrap();
    rig.systemd().refuses = Some("Reload");
    assert_eq!(rig.set(false).unwrap(), is(SignInState::Off));
    assert_eq!(rig.look(), is(SignInState::Off));
}

#[test]
fn an_entry_and_its_record_go_together() {
    let mut rig = Rig::without_systemd();
    rig.set(true).unwrap();
    rig.start.data_dir = rig.at("home/other");
    let dir = rig.desktop_entry().parent().unwrap().to_owned();
    // The old one cannot be taken away.
    chmod(&dir, 0o500);
    rig.refused();
    chmod(&dir, 0o700);
    // It is off, and the new one cannot be written.
    rig.start.data_dir = rig.at("home/data");
    rig.set(false).unwrap();
    rig.start.data_dir = rig.at("home/other");
    chmod(&dir, 0o500);
    rig.refused();
    chmod(&dir, 0o700);
    assert_eq!(rig.look(), is(SignInState::Off));
}

#[test]
fn what_systemd_says_is_understood() {
    let words = [
        ("enabled", true, false),
        ("enabled-runtime", true, false),
        ("masked", false, true),
        ("masked-runtime", false, true),
        ("disabled", false, false),
        ("static", false, false),
    ];
    for (word, on, masked) in words {
        assert_eq!(
            (is_enabled(Some(word)), is_masked(Some(word))),
            (on, masked)
        );
    }
    for missing in ["org.freedesktop.systemd1.NoSuchUnit", "System.Error.ENOENT"] {
        let rig = Rig::new();
        rig.systemd().missing = Some(missing);
        assert_eq!(rig.look(), is(SignInState::Off));
    }
}

#[test]
fn the_times_are_the_specs() {
    let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/local-api.md");
    let row = format!(
        "| systemd answering (§7.1.1) | {} s in all; {} s for `licketysync open` |",
        TIME.as_secs(),
        START_TIME.as_secs()
    );
    assert!(fs::read_to_string(spec).unwrap().contains(&row), "{row}");
}

/// Regression: a unit was written where systemd did not look for it.
#[test]
fn the_unit_goes_where_systemd_looks_for_it() {
    let mut rig = Rig::new();
    rig.start.files.config = rig.at("home/settings");
    // It has not the variable that this program has.
    rig.set(true).unwrap();
    assert!(rig.own_unit().exists());
    rig.set(false).unwrap();
    fs::remove_file(rig.own_unit()).unwrap();

    let unit = rig.at("home/settings/systemd/user/licketysync.service");
    rig.systemd().units[0].clone_from(&unit);
    assert_eq!(rig.set(true).unwrap(), is(SignInState::On));
    assert!(unit.exists() && !rig.own_unit().exists());
    rig.set(false).unwrap();

    // It has one that this program has not.
    rig.start.files.config = rig.at("home/.config");
    assert!(rig.refused().contains("does not look in"));
}

#[test]
fn an_entry_from_a_time_without_systemd_shows_and_goes() {
    let mut rig = Rig::without_systemd();
    rig.set(true).unwrap();
    rig.start.has_systemd = true;
    let systemd = rig.systemd.clone();
    let user = rustix::process::geteuid().as_raw();
    rig.start.connect = Box::new(move |_| {
        let systemd = systemd.clone();
        bus_with(LONG, user, move |call| {
            vec![systemd.lock().unwrap().answer(call)]
        })
    });
    assert_eq!(rig.look(), is(SignInState::On));
    // Also while the unit is masked.
    rig.systemd().masked = true;
    assert_eq!(rig.look(), is(SignInState::On));
    rig.systemd().masked = false;
    let entry = fs::read(rig.desktop_entry()).unwrap();
    assert_eq!(rig.set(true).unwrap(), is(SignInState::On));
    assert!(!rig.desktop_entry().exists() && rig.own_unit().exists());
    fs::write(rig.desktop_entry(), entry).unwrap();
    assert_eq!(rig.set(false).unwrap(), is(SignInState::Off));
    assert!(!rig.desktop_entry().exists());
}

#[test]
fn a_desktop_without_systemd_starts_it_too() {
    let mut rig = Rig::without_systemd();
    assert_eq!(rig.look(), is(SignInState::Off));
    assert_eq!(rig.set(true).unwrap(), is(SignInState::On));
    let program = rig.at("opt/licketysync");
    let text = fs::read_to_string(rig.desktop_entry()).unwrap();
    assert_eq!(text, entry::desktop_entry(program.to_str().unwrap()));
    assert!(!rig.own_unit().exists());

    // As desktops turn an entry off.
    for off in ["Hidden=true\n", "X-GNOME-Autostart-enabled=false\n"] {
        fs::write(rig.desktop_entry(), format!("{text}{off}")).unwrap();
        assert_eq!(rig.look(), is(SignInState::OffInSystem));
        assert_eq!(rig.set(true).unwrap(), is(SignInState::On));
    }
    fs::remove_file(rig.desktop_entry()).unwrap();
    assert_eq!(rig.look(), is(SignInState::OffInSystem));

    // Somebody else's is left alone.
    fs::write(rig.desktop_entry(), "[Desktop Entry]\nExec=other\n").unwrap();
    assert!(rig.refused().contains("did not write"));
    assert!(rig.set(false).is_err());
    fs::remove_file(rig.desktop_entry()).unwrap();

    rig.set(true).unwrap();
    assert_eq!(rig.set(false).unwrap(), is(SignInState::Off));
    assert!(!rig.desktop_entry().exists());
    assert!(!rig.start.start_unit());

    // A server without either.
    rig.start.has_desktop = false;
    assert_eq!(rig.look(), is(SignInState::Unavailable));
    assert!(rig.refused().contains("nothing that starts programs"));
}

#[test]
fn open_starts_only_the_unit_of_this_program() {
    let mut rig = Rig::new();
    // There is none yet.
    assert!(!rig.start.start_unit());
    rig.set(true).unwrap();
    // Also once it is off again.
    rig.set(false).unwrap();
    rig.systemd().calls.clear();
    assert!(rig.start.start_unit());
    assert_eq!(rig.systemd().calls, ["ResetFailedUnit", "StartUnit"]);

    for (active, expected) in [
        (("active", "running"), Running::Up),
        (("activating", "start"), Running::Up),
        (("activating", "auto-restart"), Running::Failed),
        (("activating", "auto-restart-queued"), Running::Failed),
        (("failed", "failed"), Running::Failed),
        (("inactive", "dead"), Running::Ended),
    ] {
        rig.systemd().active = active;
        assert_eq!(rig.start.running(), expected, "{active:?}");
    }

    rig.systemd().job = 7;
    assert_eq!(rig.start.running(), Running::Up);

    rig.start.program = rig.at("usr/licketysync");
    assert!(!rig.start.start_unit());
    // The package's is started while it is switched off, too.
    fs::remove_file(rig.own_unit()).unwrap();
    rig.package_unit();
    rig.systemd().enabled = None;
    assert!(rig.start.start_unit());
}

#[test]
fn tm_29_only_the_persons_own_record_is_used() {
    let rig = Rig::new();
    let account = &rig.start.files.account;
    let usual = rig.at("home/.local/share/licketysync");
    assert_eq!(account.data_dir().unwrap(), usual);

    let write = |text: &[u8]| {
        let _ = fs::remove_file(rig.record());
        fs::write(rig.record(), text).unwrap();
        chmod(&rig.record(), 0o600);
    };
    let record = |path: &str, on| Record {
        data_dir: path.into(),
        on,
    };
    account.write(Some(&record("/data/ls", true))).unwrap();
    assert_eq!(account.data_dir().unwrap(), Path::new("/data/ls"));
    let text = fs::read(rig.record()).unwrap();
    assert_eq!(text, b"/data/ls\n");
    for wrong in [
        &b""[..],
        b"\n",
        b"data",
        b"/data\n/other\n",
        b"/data\noff\noff",
        b"off\n",
        b"/data/../other",
        b"/data\0",
        &[b"/", [b'a'; 5000].as_slice()].concat(),
    ] {
        write(wrong);
        let error = account.data_dir().unwrap_err();
        assert!(matches!(error, Unusable::NotAPath(_)), "{error}");
    }
    let odd = record("/data\nExec", true);
    assert!(matches!(
        account.write(Some(&odd)),
        Err(Unusable::NotAPath(_))
    ));

    write(b"/data");
    for path in [".local/state/licketysync/data-dir", ".local/state", "."] {
        let path = rig.at("home").join(path);
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        chmod(&path, mode | 0o020);
        let error = account.data_dir().unwrap_err();
        assert!(matches!(error, Unusable::Exposed(_)), "{path:?}: {error}");
        chmod(&path, mode);
        assert_eq!(account.data_dir().unwrap(), Path::new("/data"));
    }

    // No link and no pipe, which would never end.
    fs::rename(rig.record(), rig.at("home/elsewhere")).unwrap();
    symlink(rig.at("home/elsewhere"), rig.record()).unwrap();
    assert!(matches!(account.data_dir(), Err(Unusable::NotAFile(_))));
    // Turning it on puts a file in its place.
    rig.set(true).unwrap();
    assert!(fs::symlink_metadata(rig.record()).unwrap().is_file());
    assert_eq!(fs::read(rig.at("home/elsewhere")).unwrap(), b"/data");
    fs::remove_file(rig.record()).unwrap();
    let mode = rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR;
    let fifo = rustix::fs::FileType::Fifo;
    rustix::fs::mknodat(rustix::fs::CWD, rig.record(), fifo, mode, 0).unwrap();
    assert!(matches!(account.data_dir(), Err(Unusable::NotAFile(_))));
}

/// Regression: turning it off took the record away, so that a service which
/// ran in the unit and crashed came back with an empty data directory.
#[test]
fn a_crash_after_it_was_turned_off_finds_the_same_data() {
    let rig = Rig::new();
    rig.set(true).unwrap();
    rig.set(false).unwrap();
    let account = &rig.start.files.account;
    assert_eq!(account.data_dir().unwrap(), rig.at("home/data"));
    assert_eq!(
        fs::read(rig.record()).unwrap().last_chunk(),
        Some(b"\noff\n")
    );
    assert_eq!(rig.look(), is(SignInState::Off));
    // One that cannot be used goes.
    fs::write(rig.record(), "nowhere").unwrap();
    assert_eq!(rig.set(false).unwrap(), is(SignInState::Off));
    assert!(!rig.record().exists());
}

#[test]
fn a_program_with_an_odd_path_is_written_nowhere() {
    let mut rig = Rig::new();
    for odd in ["a\"b", "a%b", "a$b", "a\\b", "a`b", "a\nb"] {
        let program = rig.at("opt").join(odd);
        assert_eq!(plain(&program), None);
        fs::copy(rig.at("opt/licketysync"), &program).unwrap();
        rig.start.program = program;
        assert!(rig.refused().contains("plain name"), "{odd:?}");
    }
    let program = Path::new("/home/a b/Über/licketysync");
    let text = plain(program).unwrap();
    let read = entry::program_of_unit(&own_unit(text));
    assert_eq!(read.as_deref(), Some(program));
    let read = entry::program_of_desktop_entry(&entry::desktop_entry(text));
    assert_eq!(read.as_deref(), Some(program));
    // One that starts something else beside it is not ours.
    let two = format!("{}ExecStart=/bin/other\n", own_unit(text));
    assert_eq!(entry::program_of_unit(&two), None);
}

#[test]
fn the_packages_unit_is_the_one_that_is_written() {
    let at = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/linux");
    let packaged = fs::read_to_string(at.join(UNIT)).unwrap();
    let expected = unit("/usr/lib/licketysync/licketysync");
    assert!(packaged.ends_with(&expected), "{packaged}");
    let head = packaged.strip_suffix(expected.as_str()).unwrap();
    assert!(head.lines().all(|line| line.starts_with('#')), "{head}");
}

/// As with `/lib` and `/usr/lib`.
#[test]
fn a_program_is_the_same_by_way_of_a_link() {
    let mut rig = Rig::new();
    symlink(rig.at("usr"), rig.at("lib")).unwrap();
    rig.package_unit();
    rig.start.package.0 = rig.at("lib/licketysync");
    rig.start.program = rig.at("usr/licketysync");
    assert_eq!(rig.set(true).unwrap(), is(SignInState::On));
    assert!(!rig.own_unit().exists());
    rig.start.program = rig.at("opt/licketysync");
    assert_eq!(rig.look(), another(&rig.at("lib/licketysync")));
}

#[test]
fn the_home_is_read_from_one_line_about_this_user() {
    let home = |answer: &str| home_in(answer.as_bytes(), 1000);
    let line = "ann:*:1000:100:Ann, Desk 4:/home/corp/ann:/bin/bash\n";
    assert_eq!(home(line), Some("/home/corp/ann".into()));
    assert_eq!(home("ann:x:1000:100::/srv/ann:\n"), Some("/srv/ann".into()));
    // Another's, a part of a line, more than one, too few or too many fields.
    assert_eq!(home("bob:*:10000:100::/home/bob:/bin/sh\n"), None);
    assert_eq!(home(line.trim_end()), None);
    assert_eq!(home(&line.repeat(2)), None);
    assert_eq!(home("x\nann:*:1000:100::/home/ann:/bin/sh\n"), None);
    assert_eq!(home("ann:*:1000:100:/home/ann:/bin/sh\n"), None);
    assert_eq!(home("ann:*:1000:100::/home/ann:/bin/sh:\n"), None);
    assert_eq!(home(""), None);
}

/// Makes a script. Another program writes it: one that this process has open for
/// writing cannot be started, and a test beside this one may start a program
/// that inherits it open.
fn script_at(program: &Path, script: &str) {
    let made = Command::new("/bin/sh")
        .args([
            "-c",
            r#"printf '#!/bin/sh\n%s\n' "$1" > "$0" && chmod 755 "$0""#,
        ])
        .arg(program)
        .arg(script)
        .status()
        .unwrap();
    assert!(made.success());
}

#[test]
fn an_account_has_the_home_that_getent_names_when_the_c_library_names_none() {
    let dir = TestDir::new();
    let program = dir.0.join("getent");
    let names = |home: &Path| {
        script_at(
            &program,
            &format!("echo 'ann:*:1000:100::{}:/bin/sh'", home.display()),
        );
    };
    let home = |listed: Option<&Path>| {
        let account = Account::listed_or_from(&program, listed.map(Into::into), 1000);
        account.ok().map(|account| account.home)
    };
    names(&dir.0);
    assert_eq!(home(None), Some(dir.0.clone()));
    // The C library's answer stands, also when it is of no use.
    assert_eq!(home(Some(Path::new("/"))), Some("/".into()));
    assert_eq!(home(Some(&dir.0.join("none"))), None);
    // Of no use: no full path, and no directory.
    for none in [Path::new("."), &program] {
        names(none);
        assert_eq!(home(None), None, "{}", none.display());
    }
}

/// The system's own, about whoever runs the tests.
#[cfg(target_os = "linux")]
#[test]
fn the_systems_getent_names_the_home_that_the_c_library_does() {
    let uid = nix::unistd::geteuid();
    let listed = nix::unistd::User::from_uid(uid).unwrap().unwrap().dir;
    assert_eq!(
        home_from_getent(Path::new(GETENT), uid.as_raw(), LONG),
        Some(listed)
    );
}

#[test]
fn a_user_whom_only_getent_knows_has_a_home() {
    let dir = TestDir::new();
    let program = dir.0.join("getent");
    let ask_for = |within, script: &str| {
        script_at(&program, script);
        home_from_getent(&program, 1000, within)
    };
    let ask = |script: &str| ask_for(LONG, script);
    // It is asked for this user alone, and sees no variable of the person's.
    let line = r#"[ "$*" = "passwd 1000" ] && [ -z "${HOME-}" ] && [ "$(pwd)" = / ] || exit 1
        echo "ann:*:1000:100::/home/corp/ann:/bin/sh""#;
    assert_eq!(ask(line), Some("/home/corp/ann".into()));
    // One that never stops talking is cut off.
    assert_eq!(ask("exec cat /dev/zero"), None);
    // One that does not come to an end is given up, and stopped: this waits
    // for its end.
    let unfinished = format!("{line}\nexec sleep 600");
    assert_eq!(ask_for(Duration::from_millis(1), &unfinished), None);
    fs::remove_file(&program).unwrap();
    assert_eq!(home_from_getent(&program, 1000, LONG), None);
}
