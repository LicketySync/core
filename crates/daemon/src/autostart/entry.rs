// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The two files that have the system start the service: a systemd user unit,
//! and for a desktop without systemd an XDG autostart entry.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};

use super::record::{Account, is_there};

/// The unit's name.
pub(super) const UNIT: &str = "licketysync.service";
/// Where systemd puts the link that switches the unit on, in the directory of
/// units: the unit is wanted by that target.
pub(super) const WANTED_BY: &str = "default.target.wants";
/// The autostart entry's name.
pub(super) const DESKTOP_ENTRY: &str = "app.licketysync.desktop";

/// What starts the service, after the program's own path.
const ARGUMENTS: &str = " serve --by-system";

/// The first line of a unit that LicketySync wrote. One without it is
/// somebody's own, and never changed.
const MARK: &str = "# LicketySync wrote this unit, and writes it anew when \"Start when you sign in\" is turned on.";

/// The largest file that is read.
const MAX_FILE: u64 = 64 * 1024;

/// Where the files are that decide on the start of this person's service.
#[derive(Clone, Debug)]
pub(crate) struct Files {
    pub(super) account: Account,
    /// Where programs keep settings.
    pub(super) config: PathBuf,
    /// Where programs keep data.
    pub(super) data: PathBuf,
}

impl Files {
    /// Those of the person this process runs as, or why there can be none.
    pub(crate) fn own() -> Result<Self, super::Unusable> {
        let account = Account::own()?;
        let set = |name, usual| {
            let dir = std::env::var_os(name).map(PathBuf::from);
            let dir = dir.filter(|dir| dir.is_absolute());
            dir.unwrap_or_else(|| account.home().join(usual))
        };
        Ok(Self {
            config: set("XDG_CONFIG_HOME", ".config"),
            data: set("XDG_DATA_HOME", ".local/share"),
            account,
        })
    }

    /// Those below this home directory.
    #[cfg(test)]
    pub(crate) fn at(home: PathBuf) -> Self {
        Self {
            config: home.join(".config"),
            data: home.join(".local/share"),
            account: Account::at(home),
        }
    }

    /// Where systemd may look for the person's own unit: which of the two it
    /// is depends on the variables that systemd has, not on this process's.
    pub(super) fn own_units(&self) -> [PathBuf; 2] {
        [self.config.clone(), self.account.home().join(".config")]
            .map(|config| config.join("systemd/user").join(UNIT))
    }

    pub(super) fn desktop_entry(&self) -> PathBuf {
        self.config.join("autostart").join(DESKTOP_ENTRY)
    }

    /// The directory of the record of the data directory.
    pub(crate) fn record_dir(&self) -> PathBuf {
        self.account.record_dir()
    }

    /// The person's own directories that systemd reads units from. Each of them
    /// can change a unit that is in another.
    pub(super) fn unit_dirs(&self) -> Vec<PathBuf> {
        let home = self.account.home();
        let configs = [self.config.clone(), home.join(".config")];
        let configs = configs.into_iter().flat_map(|config| {
            ["user", "user.control"].map(|name| config.join("systemd").join(name))
        });
        let data = [self.data.clone(), home.join(".local/share")];
        configs
            .chain(data.map(|data| data.join("systemd/user")))
            .collect()
    }

    /// The directories that no folder may hold, be or lie in: whoever can
    /// write there decides what starts. Those of units and entries count once
    /// LicketySync has used them.
    pub(crate) fn dirs(&self) -> Vec<PathBuf> {
        let units = self.own_units();
        let has_unit = units.iter().any(|unit| is_there(unit));
        let mut dirs = vec![self.record_dir()];
        if has_unit || is_there(&self.account.record()) {
            dirs.extend(self.unit_dirs());
        }
        let entry = self.desktop_entry();
        if is_there(&entry) {
            dirs.extend(entry.parent().map(PathBuf::from));
        }
        dirs
    }

    /// The programs that the unit and the entry start, which need not be the
    /// running one.
    pub(crate) fn programs(&self) -> Vec<PathBuf> {
        let units = self.own_units().map(|unit| (unit, program_of_unit as Find));
        let entry = (self.desktop_entry(), program_of_desktop_entry as Find);
        units
            .into_iter()
            .chain([entry])
            .filter_map(|(file, program)| program(&read(&file).ok()??))
            .collect()
    }
}

/// Finds the program in a file's text.
pub(super) type Find = fn(&str) -> Option<PathBuf>;

/// A program's path as both kinds of file have it, if they can: whatever
/// means something to either is refused, rather than written in two ways.
pub(super) fn plain(program: &Path) -> Option<&str> {
    program.to_str().filter(|path| {
        path.starts_with('/')
            && !path
                .chars()
                .any(|c| c.is_control() || "\"\\$`%".contains(c))
    })
}

/// The unit that starts `program`. The package has the same, for its own
/// program.
///
/// It takes nothing that needs a user namespace, such as `ProtectSystem=`: in
/// one, the browser listener could not tell whose a connection is. Nor
/// `UMask=`, which files that sync would show.
pub(super) fn unit(program: &str) -> String {
    format!(
        "[Unit]
Description=LicketySync keeps your folders the same on all your devices
Documentation=https://licketysync.com
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=exec
ExecStart=\"{program}\"{ARGUMENTS}
Restart=on-failure
RestartSec=5
# Another LicketySync has the data already.
RestartPreventExitStatus=4
SuccessExitStatus=4
LimitCORE=0
NoNewPrivileges=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=default.target
"
    )
}

/// The same as the person's own unit.
pub(super) fn own_unit(program: &str) -> String {
    format!(
        "{MARK}
# Changes of your own go in a file beside it: systemctl --user edit licketysync
{}",
        unit(program)
    )
}

/// The program that a unit starts; `None` for one LicketySync did not write.
pub(super) fn program_of_unit(text: &str) -> Option<PathBuf> {
    (text.lines().next() == Some(MARK)).then(|| program_in(text, "ExecStart="))?
}

/// The autostart entry that starts `program`.
pub(super) fn desktop_entry(program: &str) -> String {
    format!(
        "[Desktop Entry]
Type=Application
Name=LicketySync
Comment=Keeps your folders the same on all your devices
Icon=app.licketysync
Exec=\"{program}\"{ARGUMENTS}
Terminal=false
"
    )
}

/// The program that an autostart entry starts; `None` for one LicketySync did
/// not write. Desktops write such files anew, so there is no mark to go by.
pub(super) fn program_of_desktop_entry(text: &str) -> Option<PathBuf> {
    program_in(text, "Exec=")
}

/// Whether a desktop's settings turned the entry off.
pub(super) fn is_switched_off(text: &str) -> bool {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .any(|(name, value)| {
            matches!(
                (name.trim(), value.trim()),
                ("Hidden", "true") | ("X-GNOME-Autostart-enabled", "false")
            )
        })
}

fn program_in(text: &str, name: &str) -> Option<PathBuf> {
    let mut commands = text.lines().filter_map(|line| line.strip_prefix(name));
    let command = commands.next().filter(|_| commands.next().is_none())?;
    let program = command.strip_suffix(ARGUMENTS)?;
    let program = Path::new(program.strip_prefix('"')?.strip_suffix('"')?);
    plain(program).map(PathBuf::from)
}

/// A regular file's bytes, at most [`MAX_FILE`] of them; a link is not one, and
/// a FIFO does not hold the service up.
fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE {
        return Err(io::Error::other("too large"));
    }
    Ok(bytes)
}

/// A file's text; `None` when nothing is there. No link is followed.
pub(super) fn read(path: &Path) -> io::Result<Option<String>> {
    match read_file(path) {
        Err(why) if why.kind() == io::ErrorKind::NotFound => Ok(None),
        bytes => String::from_utf8(bytes?)
            .map(Some)
            .map_err(io::Error::other),
    }
}
