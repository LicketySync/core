// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The firewall of a Linux computer, which `doctor` names: it may keep other
//! devices from finding this one, and only an administrator can change that.

use std::fs;
use std::path::Path;

/// The package's file for ufw.
const UFW_FILE: &str = "/etc/ufw/applications.d/licketysync";
/// ufw itself: its settings stay when it is removed.
const UFW: &str = "/usr/sbin/ufw";
/// There while systemd runs firewalld: a unit's control group.
const FIREWALLD_RUNS: &str = "/sys/fs/cgroup/system.slice/firewalld.service";

/// A computer that may have one.
pub(crate) trait Walled {
    /// The firewall that runs.
    fn firewall(&self) -> Option<Firewall>;
}

/// A firewall that runs, and that can be told which ports are LicketySync's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Firewall {
    Ufw,
    Firewalld,
}

impl Firewall {
    /// The one that runs on this computer. Nothing is asked of it: what it
    /// lets in, it tells only to an administrator.
    pub(crate) fn here() -> Option<Self> {
        Self::found(
            fs::read_to_string("/etc/ufw/ufw.conf").ok().as_deref(),
            |at| Path::new(at).exists(),
        )
    }

    /// The one that ufw's own settings and the files that are there tell of.
    fn found(ufw: Option<&str>, is_there: impl Fn(&str) -> bool) -> Option<Self> {
        // It takes over from ufw, whose settings may still say that it is on.
        if is_there(FIREWALLD_RUNS) {
            return Some(Self::Firewalld);
        }
        let set = ufw.unwrap_or_default().lines();
        // As a shell reads them: the last one counts.
        let on = set
            .filter_map(|line| line.trim().strip_prefix("ENABLED="))
            .next_back()
            .is_some_and(|value| value.trim_matches(['"', '\'']).eq_ignore_ascii_case("yes"));
        (on && is_there(UFW) && is_there(UFW_FILE)).then_some(Self::Ufw)
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Ufw => "ufw",
            Self::Firewalld => "firewalld",
        }
    }

    /// What lets the other devices in, for good. firewalld is told the ports
    /// themselves: a zone that names a service whose file is gone, after the
    /// package is removed, makes firewalld drop all of the person's settings.
    /// It takes ports and services only in commands of their own.
    pub(crate) const fn command(self) -> &'static str {
        match self {
            Self::Ufw => "sudo ufw allow LicketySync",
            Self::Firewalld => {
                "sudo firewall-cmd --permanent --add-port=17962/udp --add-port=17962/tcp \
                 --add-port=17963/udp \
                 --add-port=17964-17967/udp --add-port=17964-17967/tcp \
                 && sudo firewall-cmd --permanent --add-service=mdns \
                 && sudo firewall-cmd --reload"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use licketysync_protocol::limits::{BEACON_PORT, SPARE_SYNC_PORTS, SYNC_PORT};

    use super::*;

    fn found(ufw: Option<&str>, files: &[&str]) -> Option<Firewall> {
        Firewall::found(ufw, |at| files.contains(&at))
    }

    #[test]
    fn ufw_is_named_while_it_is_on() {
        for (text, on) in [
            ("# Set to yes\nENABLED=yes\nLOGLEVEL=low\n", true),
            ("ENABLED=\"yes\"\n", true),
            ("ENABLED=no\nENABLED=yes\n", true),
            ("ENABLED=yes\nENABLED=no\n", false),
            ("# ENABLED=yes\n", false),
            ("", false),
        ] {
            let expected = on.then_some(Firewall::Ufw);
            assert_eq!(found(Some(text), &[UFW, UFW_FILE]), expected, "{text}");
        }
        assert_eq!(found(None, &[UFW, UFW_FILE]), None);
    }

    #[test]
    fn firewalld_is_named_while_it_runs() {
        for ufw in [None, Some("ENABLED=no\n"), Some("ENABLED=yes\n")] {
            let files = [FIREWALLD_RUNS, UFW, UFW_FILE];
            assert_eq!(found(ufw, &files), Some(Firewall::Firewalld));
        }
        assert_eq!(found(None, &[UFW, UFW_FILE]), None);
    }

    /// Without the package's file the command would name something that ufw does
    /// not know; without ufw there is nothing to tell.
    #[test]
    fn ufw_is_named_only_with_its_program_and_the_packages_file() {
        for files in [[UFW], [UFW_FILE]] {
            assert_eq!(found(Some("ENABLED=yes"), &files), None);
        }
    }

    /// They open the ports that are listened on, and no other. ufw lets
    /// multicast DNS in by itself.
    #[test]
    fn the_commands_open_the_ports_that_are_used() {
        let at = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/linux");
        let package = fs::read_to_string(at.join("nfpm.yaml")).unwrap();
        assert!(package.contains(&format!("    dst: {UFW_FILE}\n")));
        let ufw = fs::read_to_string(at.join("ufw/licketysync")).unwrap();
        let name = Firewall::Ufw.command().rsplit(' ').next().unwrap();
        assert!(ufw.starts_with(&format!("[{name}]\n")), "{ufw}");
        let (first, last) = SPARE_SYNC_PORTS.into_inner();
        // ufw takes several ports only with their protocol.
        let ports = format!(
            "\nports={SYNC_PORT},{BEACON_PORT},{first}:{last}/udp|{SYNC_PORT},{first}:{last}/tcp\n"
        );
        assert!(ufw.ends_with(&ports), "{ufw}");

        let opens = format!(
            "sudo firewall-cmd --permanent --add-port={SYNC_PORT}/udp --add-port={SYNC_PORT}/tcp \
             --add-port={BEACON_PORT}/udp --add-port={first}-{last}/udp \
             --add-port={first}-{last}/tcp && sudo firewall-cmd --permanent --add-service=mdns \
             && sudo firewall-cmd --reload"
        );
        assert_eq!(Firewall::Firewalld.command(), opens);
    }
}
