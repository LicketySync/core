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
//! merged or lost. [`System`] is Linux's, over netlink, and Windows', which
//! needs no counts; elsewhere there is none yet, nor a carrier that needs it.

use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::BTreeMap;
use std::io;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux as os;
#[cfg(windows)]
use windows as os;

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
    /// Asks for the counts, a question that goes out when [`Self::poll_seen`] is
    /// polled; an earlier one not answered yet is dropped.
    /// Whether an answer comes: a system that loses no event and hands each
    /// over at once has none.
    fn ask(&mut self) -> bool;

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
    #[cfg(any(target_os = "linux", windows))]
    fn open(&mut self) -> io::Result<Box<dyn Links>> {
        Ok(Box::new(os::Reports::open()?))
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    fn open(&mut self) -> io::Result<Box<dyn Links>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// How long the device has slept since it started: on Linux what the boot time
/// counts and the monotonic time does not, on Windows the time since the start
/// less the time awake, elsewhere zero.
pub(super) fn asleep() -> Duration {
    #[cfg(any(target_os = "linux", windows))]
    return os::asleep();
    #[cfg(not(any(target_os = "linux", windows)))]
    Duration::ZERO
}
