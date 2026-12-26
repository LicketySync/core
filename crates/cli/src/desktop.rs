// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The computer the commands run on: starting the service, the browser,
//! desktop messages, the firewall, and forgetting it.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use licketysync_api::Secret;
#[cfg(unix)]
use licketysync_daemon::forget::Forgetting;
use licketysync_daemon::forget::{Erased, Found};

use crate::failure::{Failure, OTHER_RUNS};
use crate::firewall::{Firewall, Walled};
use crate::forget::Forgets;
use crate::open::{Desktop, Ended};

/// How long a program that starts the browser may take to say that it cannot.
const BROWSER_TIME: Duration = Duration::from_secs(3);
/// The time between two looks at it.
const LOOK_AGAIN: Duration = Duration::from_millis(50);

/// This computer.
pub(crate) struct ThisComputer {
    data: PathBuf,
    service: Option<Child>,
    /// What there is to erase, once that was looked for.
    #[cfg(unix)]
    forgetting: Option<Forgetting>,
    /// The system's unit, if that was started.
    #[cfg(target_os = "linux")]
    unit: Option<licketysync_daemon::autostart::SystemStart>,
}

impl ThisComputer {
    /// With the service's data directory.
    pub(crate) fn new(data: PathBuf) -> Self {
        Self {
            data,
            service: None,
            #[cfg(unix)]
            forgetting: None,
            #[cfg(target_os = "linux")]
            unit: None,
        }
    }
}

/// A program with nothing of this one's: no input, no output, and not the
/// directory it runs in, where a relative entry of `PATH` could find another
/// program.
fn quiet(command: &mut Command) -> &mut Command {
    command
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
}

impl Desktop for ThisComputer {
    fn start_service(&mut self) -> Result<(), Failure> {
        // Semgrep's community rule flags every current_exe(): whoever starts
        // a program can choose what it says. Here that is this user, who gets
        // a service of their own either way.
        // nosemgrep: rust.lang.security.current-exe.current-exe
        let program = std::env::current_exe()?;
        // With a copy beside it, the system would show the unit as stopped,
        // and its next start would find the data taken.
        #[cfg(target_os = "linux")]
        {
            use licketysync_daemon::autostart::SystemStart;
            let unit = SystemStart::here(program.clone(), self.data.clone());
            self.unit = unit.filter(SystemStart::start_unit);
            if self.unit.is_some() {
                return Ok(());
            }
        }
        let mut command = Command::new(program);
        command.arg("--data-dir").arg(&self.data);
        command.args(["serve", "--background"]);
        self.service = Some(quiet(&mut command).spawn()?);
        Ok(())
    }

    fn ended(&mut self) -> Option<Ended> {
        #[cfg(target_os = "linux")]
        if let Some(unit) = &self.unit {
            use licketysync_daemon::autostart::Running;
            return match unit.running() {
                Running::Up => None,
                Running::Ended => Some(Ended::OtherRuns),
                Running::Failed => Some(Ended::Failed),
            };
        }
        match self.service.as_mut()?.try_wait() {
            Ok(None) => None,
            Ok(Some(status)) if status.code() == Some(i32::from(OTHER_RUNS)) => {
                Some(Ended::OtherRuns)
            }
            _ => Some(Ended::Failed),
        }
    }

    async fn open_browser(&mut self, link: &Secret) -> bool {
        let Some(program) = browser() else {
            return false;
        };
        let mut command = Command::new(program);
        let Ok(mut child) = quiet(command.arg(link.expose())).spawn() else {
            return false;
        };
        let ended = async {
            loop {
                match child.try_wait() {
                    Ok(None) => tokio::time::sleep(LOOK_AGAIN).await,
                    Ok(Some(status)) => return status.success(),
                    Err(_) => return false,
                }
            }
        };
        // One that still runs is the browser itself, or waits for it.
        tokio::time::timeout(BROWSER_TIME, ended)
            .await
            .unwrap_or(true)
    }

    fn tell(&mut self, text: &str) {
        if cfg!(target_os = "linux") {
            let mut command = Command::new("notify-send");
            command.args(["--app-name=LicketySync", "--", "LicketySync"]);
            // Nobody is left to tell when there is no such program.
            let _ = quiet(command.arg(crate::text::plain(text))).status();
        }
    }
}

impl Walled for ThisComputer {
    fn firewall(&self) -> Option<Firewall> {
        if cfg!(target_os = "linux") {
            Firewall::here()
        } else {
            None
        }
    }
}

#[cfg(unix)]
impl Forgets for ThisComputer {
    fn find(&mut self) -> Result<Option<Found>, Failure> {
        let options = licketysync_daemon::ServeOptions::new(self.data.clone());
        self.forgetting = Forgetting::begin(&options).map_err(|e| Failure::said(e.to_string()))?;
        Ok(self.forgetting.as_ref().map(|there| there.found().clone()))
    }

    fn erase(&mut self) -> Erased {
        self.forgetting
            .take()
            .map(Forgetting::erase)
            .unwrap_or_default()
    }

    fn leave(&mut self) {
        self.forgetting = None;
    }
}

/// The service does not run there yet, so there is nothing.
#[cfg(not(unix))]
impl Forgets for ThisComputer {
    fn find(&mut self) -> Result<Option<Found>, Failure> {
        Ok(None)
    }

    fn erase(&mut self) -> Erased {
        Erased::default()
    }

    fn leave(&mut self) {}
}

/// The program that opens a link in the person's browser. None on Linux
/// without a screen, where `xdg-open` would start a browser for terminals.
fn browser() -> Option<&'static str> {
    if cfg!(target_os = "macos") {
        return Some("/usr/bin/open");
    }
    let screen = ["WAYLAND_DISPLAY", "DISPLAY"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
    (cfg!(target_os = "linux") && screen).then_some("xdg-open")
}
