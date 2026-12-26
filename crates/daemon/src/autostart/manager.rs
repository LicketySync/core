// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The person's own systemd, asked over the session bus. No program is run
//! for it, so none in the person's `PATH` can stand in its place.

use std::path::PathBuf;
use std::time::Duration;

use super::entry::UNIT;
use crate::dbus::{Bus, BusError, Target};

const NAME: &str = "org.freedesktop.systemd1";
const PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const UNIT_INTERFACE: &str = "org.freedesktop.systemd1.Unit";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

type Result<T> = std::result::Result<T, BusError>;
/// Opens a new connection to the session bus.
pub(super) type Connect = dyn Fn(Duration) -> Result<Bus> + Send + Sync;

/// A connection to systemd.
pub(super) struct Manager {
    bus: Bus,
    owner: String,
}

/// How a unit is, as `ActiveState` and `SubState` have it.
pub(super) struct Activity {
    pub(super) active: String,
    pub(super) sub: String,
    /// Whether it is about to be started or stopped.
    pub(super) has_job: bool,
}

impl Manager {
    /// `time` is for all that is asked of it.
    pub(super) fn open(connect: &Connect, time: Duration) -> Result<Self> {
        let mut bus = connect(time)?;
        let (owner, user) = bus.find(NAME)?;
        if user != rustix::process::geteuid().as_raw() {
            return Err(BusError::Stranger);
        }
        Ok(Self { bus, owner })
    }

    fn call(
        &mut self,
        member: &str,
        signature: &str,
        arguments: impl FnOnce(&mut crate::dbus::Writer),
    ) -> Result<crate::dbus::Message> {
        let target = Target {
            name: &self.owner,
            path: PATH,
            interface: MANAGER,
        };
        self.bus.call(target, member, signature, arguments)
    }

    /// Whether the unit is `enabled`, `disabled`, `masked` and so on; `None`
    /// when there is none.
    pub(super) fn file_state(&mut self) -> Result<Option<String>> {
        match self.call("GetUnitFileState", "s", |w| w.text(UNIT)) {
            // Older ones give the system's own error a name of its own.
            Err(BusError::Refused(name))
                if [
                    "org.freedesktop.DBus.Error.FileNotFound",
                    "org.freedesktop.systemd1.NoSuchUnit",
                    "System.Error.ENOENT",
                ]
                .contains(&name.as_str()) =>
            {
                Ok(None)
            }
            state => state?.read("s", |r| Ok(Some(r.text()?.to_owned()))),
        }
    }

    /// The file the unit is read from; `None` when there is none.
    pub(super) fn fragment(&mut self) -> Result<Option<PathBuf>> {
        let unit = self.load()?;
        let path = self.text_of(&unit, "FragmentPath")?;
        Ok((!path.is_empty()).then(|| path.into()))
    }

    /// The directories it reads units from.
    pub(super) fn unit_dirs(&mut self) -> Result<Vec<PathBuf>> {
        let mut dirs = Vec::new();
        self.property(PATH, MANAGER, "UnitPath", "as", |r| {
            r.array(4, |r| {
                dirs.push(r.text()?.into());
                Ok(())
            })
        })?;
        Ok(dirs)
    }

    pub(super) fn activity(&mut self) -> Result<Activity> {
        let unit = self.load()?;
        // Asked first: a job that ends meanwhile shows in what follows.
        let has_job = self.property(&unit, UNIT_INTERFACE, "Job", "(uo)", |r| {
            r.align(8)?;
            let id = r.u32()?;
            r.text()?;
            Ok(id != 0)
        })?;
        Ok(Activity {
            active: self.text_of(&unit, "ActiveState")?,
            sub: self.text_of(&unit, "SubState")?,
            has_job,
        })
    }

    fn load(&mut self) -> Result<String> {
        self.call("LoadUnit", "s", |w| w.text(UNIT))?
            .read("o", |r| Ok(r.text()?.to_owned()))
    }

    /// A property of the unit that is a text.
    fn text_of(&mut self, unit: &str, name: &str) -> Result<String> {
        self.property(unit, UNIT_INTERFACE, name, "s", |r| {
            Ok(r.text()?.to_owned())
        })
    }

    fn property<T>(
        &mut self,
        path: &str,
        interface: &str,
        name: &str,
        signature: &str,
        read: impl FnOnce(&mut crate::dbus::Reader<'_>) -> Result<T>,
    ) -> Result<T> {
        let target = Target {
            name: &self.owner,
            path,
            interface: PROPERTIES,
        };
        let answer = self.bus.call(target, "Get", "ss", |w| {
            w.text(interface);
            w.text(name);
        })?;
        answer.read("v", |r| {
            if r.signature()? == signature {
                read(r)
            } else {
                Err(BusError::Malformed)
            }
        })
    }

    /// Has it read every unit again.
    pub(super) fn reload(&mut self) -> Result<()> {
        self.call("Reload", "", |_| {}).map(drop)
    }

    /// Switches the unit on from the next sign-in on, and never over a link
    /// that leads to another one.
    pub(super) fn enable(&mut self) -> Result<()> {
        self.call("EnableUnitFiles", "asbb", |w| {
            w.array(4, |w| w.text(UNIT));
            // Neither until the next start only, nor by force.
            w.u32(0);
            w.u32(0);
        })?;
        self.reload()
    }

    pub(super) fn disable(&mut self) -> Result<()> {
        self.call("DisableUnitFiles", "asb", |w| {
            w.array(4, |w| w.text(UNIT));
            w.u32(0);
        })?;
        self.reload()
    }

    /// Starts the unit now.
    pub(super) fn start(&mut self) -> Result<()> {
        // One that failed often is not started otherwise. It fails when there
        // is nothing to forget.
        let _ = self.call("ResetFailedUnit", "s", |w| w.text(UNIT));
        self.call("StartUnit", "ss", |w| {
            w.text(UNIT);
            w.text("replace");
        })
        .map(drop)
    }
}
