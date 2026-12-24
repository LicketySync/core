// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The sockets of the broadcast and the mDNS carrier (`protocol.md` 3.7).
//!
//! [`Carrier`] is what the service sends and receives with; [`System`] opens
//! the operating system's, on Linux and Windows. Elsewhere it answers
//! [`io::ErrorKind::Unsupported`]: the listener requires each datagram's IP
//! TTL, which no binding this crate may use reports on macOS.

use std::io;
use std::net::IpAddr;
use std::task::{Context, Poll};

use licketysync_protocol::lan::{Broadcast, Via};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "linux", windows))]
mod sockets;
#[cfg(windows)]
mod windows;

/// Where one datagram came from and went to; its payload is in the caller's
/// buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    /// The carrier.
    pub via: Via,
    /// The interface it arrived on.
    pub interface: u32,
    /// Its source address.
    pub source: IpAddr,
    /// The destination address in its IP header.
    pub destination: IpAddr,
    /// Its IP TTL or hop limit.
    pub hop_limit: u8,
    /// The bytes of its payload.
    pub len: usize,
}

/// Open sockets of both carriers; dropping it closes them.
pub trait Carrier: Send {
    /// The next datagram, its payload at the start of `buffer`. `None` stands
    /// for one that was dropped: longer than `buffer`, or without its
    /// interface, destination or TTL.
    ///
    /// # Errors
    /// When the socket failed; the caller opens the carrier again.
    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<Option<Received>>>;

    /// Sends `payload` out of `interface`, from and to the addresses of
    /// `broadcast`, with IP TTL 255 and from a port of its own, so that no port
    /// links two beacons. It never waits.
    ///
    /// # Errors
    /// When the system refuses it, a full queue included.
    fn send(&mut self, interface: u32, broadcast: &Broadcast, payload: &[u8]) -> io::Result<()>;

    /// From now on, hears and sends multicast DNS on `interface` in the groups
    /// that the addresses `from` are for
    /// ([`Link::mdns_sources`](licketysync_protocol::lan::Link::mdns_sources)),
    /// and in no other.
    ///
    /// # Errors
    /// When the system refuses a group; the other still works, and calling this
    /// again tries only what failed.
    fn join(&mut self, interface: u32, from: &[IpAddr]) -> io::Result<()>;

    /// Sends `payload` out of `interface` to the mDNS group of the address
    /// `from`, from there and the port of multicast DNS, with IP TTL or hop
    /// limit 255. It never waits.
    ///
    /// # Errors
    /// [`io::ErrorKind::NotConnected`] in a group not joined; or when the system
    /// refuses it, a full queue included.
    fn multicast(&mut self, interface: u32, from: IpAddr, payload: &[u8]) -> io::Result<()>;
}

/// What opens a [`Carrier`].
pub trait OpenCarrier: Send {
    /// Opens the sockets, inside a Tokio runtime.
    ///
    /// # Errors
    /// [`io::ErrorKind::Unsupported`] where there is no carrier; any other
    /// error may pass, so the caller tries again later.
    fn open(&mut self) -> io::Result<Box<dyn Carrier>>;
}

/// The operating system's sockets, listening on
/// [`BEACON_PORT`](licketysync_protocol::lan::BEACON_PORT) and, where joined, on
/// [`MDNS_PORT`](licketysync_protocol::lan::MDNS_PORT).
#[derive(Clone, Copy, Debug, Default)]
pub struct System;

impl OpenCarrier for System {
    #[cfg(any(target_os = "linux", windows))]
    fn open(&mut self) -> io::Result<Box<dyn Carrier>> {
        Ok(Box::new(sockets::Sockets::open()?))
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    fn open(&mut self) -> io::Result<Box<dyn Carrier>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "LAN discovery is not supported on this system yet",
        ))
    }
}
