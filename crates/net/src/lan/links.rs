// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What tells the service of a change of the links between two timed readings
//! of the interfaces (`protocol.md` 3.7, "Rounds"; TM-22): the system's events,
//! each link's count of carrier changes, and the time the device slept.
//!
//! A link that goes down and up may come up on another network that uses the
//! same addresses, which no reading of addresses shows. An event says so as it
//! happens; the count, asked for with every reading, says so where events were
//! merged or lost. [`System`] is Linux's, over netlink; elsewhere there is
//! none yet, nor a carrier that needs it.

use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::BTreeMap;
use std::io;

#[cfg(target_os = "linux")]
mod linux;

/// What [`Links`] saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    /// A link or an address changed.
    Change {
        /// The interface, when its link was down or gone then, whatever it is
        /// by now.
        down: Option<u32>,
    },
    /// The answer to [`Links::ask`]: how often each link's carrier has come or
    /// gone, by interface.
    Counts(BTreeMap<u32, u32>),
}

/// The system's reports on its links; dropping it ends them.
pub trait Links: Send {
    /// Asks for the counts; an earlier question not answered yet is dropped.
    fn ask(&mut self);

    /// What was seen next.
    ///
    /// # Errors
    /// When the reports have ended; the caller opens them again.
    fn poll_seen(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Seen>>;
}

/// What opens a [`Links`].
pub trait OpenLinks: Send {
    /// Opens the reports, inside a Tokio runtime.
    ///
    /// # Errors
    /// [`io::ErrorKind::Unsupported`] where there are none; any other error may
    /// pass.
    fn open(&mut self) -> io::Result<Box<dyn Links>>;
}

/// The operating system's reports.
#[derive(Clone, Copy, Debug, Default)]
pub struct System;

impl OpenLinks for System {
    #[cfg(target_os = "linux")]
    fn open(&mut self) -> io::Result<Box<dyn Links>> {
        Ok(Box::new(linux::Reports::open()?))
    }

    #[cfg(not(target_os = "linux"))]
    fn open(&mut self) -> io::Result<Box<dyn Links>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// How long the device has slept since it started: on Linux what the boot time
/// counts and the monotonic time does not, elsewhere zero.
pub(super) fn asleep() -> Duration {
    #[cfg(target_os = "linux")]
    return linux::asleep();
    #[cfg(not(target_os = "linux"))]
    Duration::ZERO
}
