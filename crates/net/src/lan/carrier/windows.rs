// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the carriers' sockets do in Windows' own way: a datagram's interface,
//! destination and TTL come and go as Winsock's control messages.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::windows::io::AsSocket;

use licketysync_net_windows as native;
use socket2::{Domain, Socket, Type};

use super::sockets::Raw;

/// Has `socket`, an IPv6 one if `v6`, tell of each datagram what the listener
/// checks.
pub(super) fn describe(socket: &Socket, v6: bool) -> io::Result<()> {
    native::describe(socket.as_socket(), v6)
}

/// The address to bind a socket for multicast DNS to: Windows binds none to a
/// group.
pub(super) fn mdns_address(_interface: u32, v6: bool, port: u16) -> SocketAddr {
    if v6 {
        (Ipv6Addr::UNSPECIFIED, port).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, port).into()
    }
}

/// Has `socket` hear only the group it joins, on the interface it joins it on:
/// always so on Windows.
#[allow(clippy::unnecessary_wraps, reason = "Linux may refuse")]
pub(super) fn hear_only_joined(_socket: &Socket, _v6: bool) -> io::Result<()> {
    Ok(())
}

/// The receiving socket.
pub(super) struct Receiver(native::Receiver<tokio::net::UdpSocket>);

impl Receiver {
    /// Receives with `socket`, which [`describe`] has set up.
    pub(super) fn new(socket: tokio::net::UdpSocket) -> io::Result<Self> {
        Ok(Self(native::Receiver::new(socket)?))
    }

    pub(super) fn socket(&self) -> &tokio::net::UdpSocket {
        self.0.socket()
    }

    /// One datagram, or `None` for one cut short.
    pub(super) fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<Raw>> {
        Ok(self.0.receive(buffer)?.map(|datagram| Raw {
            source: Some(datagram.source),
            info: datagram.info,
            ttl: datagram.ttl,
            len: datagram.len,
        }))
    }
}

/// A socket on a port of the system's choice, made at random when asked.
pub(super) fn on_a_random_port() -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    native::randomize_port(socket.as_socket())?;
    socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())?;
    Ok(socket.into())
}

/// Sends `payload` to `to` by `socket`, out of `interface` and from its address
/// `from`.
pub(super) fn send(
    socket: &impl AsSocket,
    interface: u32,
    from: IpAddr,
    to: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    native::send(socket.as_socket(), payload, interface, from, to)
}
