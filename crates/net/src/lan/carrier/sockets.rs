// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The carriers' sockets on Linux and Windows.
//!
//! - Broadcast: one socket that only receives, on `BEACON_PORT`, and for each
//!   datagram sent a fresh one, the only kind with `SO_BROADCAST`. One kept for
//!   sending would show the same source port on every interface and every
//!   network, and link the device's beacons by it.
//! - Multicast DNS: for each interface and group one socket on port 5353, which
//!   receives and, since that is every message's source port, sends.
//!
//! Every receiving socket uses address reuse, so that all programs on the
//! machine hear what comes. What the two systems do differently is in [`os`]:
//! how a datagram's interface, addresses and TTL are read and set.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::task::{Context, Poll, ready};

use licketysync_protocol::lan::{
    BEACON_PORT, Broadcast, HOP_LIMIT, MDNS_GROUP_V4, MDNS_GROUP_V6, MDNS_PORT, Via,
};
use socket2::{Domain, InterfaceIndexOrAddress, Socket, Type};
use tokio::io::Interest;

#[cfg(target_os = "linux")]
use super::linux as os;
#[cfg(windows)]
use super::windows as os;
use super::{Carrier, Received};

/// The receiving sockets; broadcasting opens its own.
pub(super) struct Sockets {
    broadcast: os::Receiver,
    groups: Vec<Group>,
    /// The port of multicast DNS.
    mdns_port: u16,
    /// The socket read next, the broadcast one the first, so that none waits
    /// behind a flood on another.
    next: usize,
}

/// The socket of one mDNS group on one interface.
struct Group {
    interface: u32,
    v6: bool,
    socket: os::Receiver,
}

/// What the system reported of a datagram.
#[derive(Clone, Copy, Debug)]
pub(super) struct Raw {
    pub(super) source: Option<SocketAddr>,
    /// Its destination, and the interface it arrived on.
    pub(super) info: Option<(IpAddr, u32)>,
    pub(super) ttl: Option<i32>,
    pub(super) len: usize,
}

impl Raw {
    /// The datagram, or `None` where a part is missing or makes no sense. `mdns`
    /// says which carrier's socket it came by.
    fn described(self, mdns: bool) -> Option<Received> {
        let source = self.source?;
        let (destination, interface) = self.info.filter(|(_, interface)| *interface != 0)?;
        let port = source.port();
        Some(Received {
            via: if mdns {
                Via::Mdns { port }
            } else {
                Via::Broadcast
            },
            interface,
            source: source.ip(),
            destination,
            hop_limit: u8::try_from(self.ttl?).ok()?,
            len: self.len,
        })
    }
}

impl Sockets {
    pub(super) fn open() -> io::Result<Self> {
        Self::on(BEACON_PORT, MDNS_PORT)
    }

    fn on(beacon_port: u16, mdns_port: u16) -> io::Result<Self> {
        let socket = shared(false)?;
        let every = (Ipv4Addr::UNSPECIFIED, beacon_port);
        Ok(Self {
            broadcast: bind(socket, every.into())?,
            groups: Vec::new(),
            mdns_port,
            next: 0,
        })
    }

    /// The next datagram of the socket at `position`.
    fn poll_one(
        &self,
        position: usize,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<Option<Received>>> {
        let group = position.checked_sub(1);
        let group = group.and_then(|position| self.groups.get(position));
        let receiver = group.map_or(&self.broadcast, |group| &group.socket);
        let socket = receiver.socket();
        loop {
            ready!(socket.poll_recv_ready(cx))?;
            match socket.try_io(Interest::READABLE, || receiver.receive(buffer)) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                result => {
                    let described = |raw: Raw| raw.described(group.is_some());
                    return Poll::Ready(result.map(|raw| raw.and_then(described)));
                }
            }
        }
    }
}

/// A receiving socket not bound yet: what it reports of each datagram is asked
/// for first, so that no datagram comes without.
fn shared(v6: bool) -> io::Result<Socket> {
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::DGRAM, None)?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    os::describe(&socket, v6)?;
    Ok(socket)
}

fn bind(socket: Socket, to: SocketAddr) -> io::Result<os::Receiver> {
    socket.bind(&to.into())?;
    os::Receiver::new(tokio::net::UdpSocket::from_std(socket.into())?)
}

/// A socket in one mDNS group on `interface`, on `port`.
fn grouped(interface: u32, v6: bool, port: u16) -> io::Result<os::Receiver> {
    let socket = shared(v6)?;
    os::hear_only_joined(&socket, v6)?;
    if v6 {
        socket.set_only_v6(true)?;
        socket.set_multicast_hops_v6(u32::from(HOP_LIMIT))?;
        socket.join_multicast_v6(&MDNS_GROUP_V6, interface)?;
    } else {
        socket.set_multicast_ttl_v4(u32::from(HOP_LIMIT))?;
        let on = InterfaceIndexOrAddress::Index(interface);
        socket.join_multicast_v4_n(&MDNS_GROUP_V4, &on)?;
    }
    bind(socket, os::mdns_address(interface, v6, port))
}

/// A broadcasting socket, on a random port of the system's choice.
fn sender() -> io::Result<UdpSocket> {
    let socket = os::on_a_random_port()?;
    socket.set_nonblocking(true)?;
    socket.set_broadcast(true)?;
    socket.set_ttl(u32::from(HOP_LIMIT))?;
    Ok(socket)
}

impl Carrier for Sockets {
    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<Option<Received>>> {
        for _ in 0..=self.groups.len() {
            let position = self.next.min(self.groups.len());
            let last = position == self.groups.len();
            self.next = if last { 0 } else { position.saturating_add(1) };
            if let Poll::Ready(received) = self.poll_one(position, cx, buffer) {
                return Poll::Ready(received);
            }
        }
        Poll::Pending
    }

    fn send(&mut self, interface: u32, broadcast: &Broadcast, payload: &[u8]) -> io::Result<()> {
        let Broadcast { from, to } = *broadcast;
        os::send(&sender()?, interface, from.into(), to.into(), payload)
    }

    fn join(&mut self, interface: u32, from: &[IpAddr]) -> io::Result<()> {
        let wanted = |v6| from.iter().any(|ip| ip.is_ipv6() == v6);
        self.groups
            .retain(|group| group.interface != interface || wanted(group.v6));
        let mut result = Ok(());
        for v6 in [false, true] {
            let is = |group: &Group| (group.interface, group.v6) == (interface, v6);
            if !wanted(v6) || self.groups.iter().any(is) {
                continue;
            }
            match grouped(interface, v6, self.mdns_port) {
                Ok(socket) => self.groups.push(Group {
                    interface,
                    v6,
                    socket,
                }),
                Err(error) => result = Err(error),
            }
        }
        result
    }

    fn multicast(&mut self, interface: u32, from: IpAddr, payload: &[u8]) -> io::Result<()> {
        let is = |group: &&Group| (group.interface, group.v6) == (interface, from.is_ipv6());
        let group = self.groups.iter().find(is);
        let group = group.ok_or(io::ErrorKind::NotConnected)?;
        let to = if group.v6 {
            SocketAddrV6::new(MDNS_GROUP_V6, self.mdns_port, 0, interface).into()
        } else {
            (MDNS_GROUP_V4, self.mdns_port).into()
        };
        os::send(group.socket.socket(), interface, from, to, payload)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests;
