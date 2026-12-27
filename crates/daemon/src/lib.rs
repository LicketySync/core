// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The service: folders, the local API over a Unix socket and loopback HTTP,
//! settings, issues and peer status.
//!
//! Status: the device's store ([`store::SqliteStorage`]) and the local API's
//! server ([`serve()`]) on Unix, which finds and connects the devices nearby
//! that have the same folders ([`network`]). No files sync yet: what runs the
//! engine ([`runner`]) is not connected to either. The plan
//! ("LicketySync: Project Plan") is the specification this crate implements;
//! `spec/` in this repository carries the local API, the protocol and the
//! threat model as they are written down.

#[cfg(unix)]
pub mod api;
#[cfg(unix)]
pub mod autostart;
pub mod clock;
#[cfg(target_os = "linux")]
mod dbus;
#[cfg(unix)]
mod directories;
pub mod forget;
pub mod hyper_io;
#[cfg(unix)]
pub mod keystore;
#[cfg(unix)]
pub mod network;
pub mod page;
#[cfg(unix)]
pub mod places;
#[cfg(target_os = "linux")]
pub mod polkit;
#[cfg(unix)]
pub mod program;
#[cfg(unix)]
pub mod prompt;
#[cfg(unix)]
pub mod registry;
#[cfg(unix)]
mod replace;
pub mod run;
#[cfg(unix)]
pub mod runner;
#[cfg(test)]
mod samples;
pub mod serve;
#[cfg(unix)]
pub mod service;
#[cfg(unix)]
pub mod settings;
#[cfg(unix)]
mod sharing;
#[cfg(unix)]
pub mod signals;
#[cfg(all(unix, any(test, feature = "stand-in")))]
pub mod stand_in;
pub mod store;
#[cfg(unix)]
pub mod syncing;

pub use serve::{ServeError, ServeOptions, serve};

// The dev-dependency the `folder_open` example uses, which the unit tests do
// not.
#[cfg(test)]
use licketysync_index as _;

/// The crate's name as it appears in logs and diagnostics.
pub const CRATE: &str = "licketysync-daemon";

/// Lowercase hex.
#[cfg(target_os = "linux")]
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut hex, byte| {
        // Writing to a string cannot fail.
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn crate_name_is_set() {
        assert_eq!(super::CRATE, "licketysync-daemon");
    }
}
