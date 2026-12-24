// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the carrier's sockets do in Windows' own way: a datagram's interface,
//! destination and TTL come and go as Winsock's control messages.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::windows::io::AsSocket as _;

use licketysync_net_windows::{self as native, Datagram};
use licketysync_protocol::lan::Broadcast;
use socket2::{Domain, Socket, Type};

use super::Received;

/// The receiving socket.
pub(super) struct Receiver(native::Receiver<tokio::net::UdpSocket>);

impl Receiver {
    /// Opens it on `port`: what it reports of each datagram is asked for before
    /// it is bound, so that no datagram comes without.
    pub(super) fn open(port: u16) -> io::Result<Self> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
        socket.set_nonblocking(true)?;
        socket.set_reuse_address(true)?;
        native::describe(socket.as_socket())?;
        socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
        let socket = tokio::net::UdpSocket::from_std(socket.into())?;
        Ok(Self(native::Receiver::new(socket)?))
    }

    pub(super) fn socket(&self) -> &tokio::net::UdpSocket {
        self.0.socket()
    }

    /// One datagram, or `None` for one cut short or without what the listener
    /// checks.
    pub(super) fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<Received>> {
        Ok(self.0.receive(buffer)?.and_then(described))
    }
}

/// A socket on a port of the system's choice, made at random when asked.
pub(super) fn on_a_random_port() -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    native::randomize_port(socket.as_socket())?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())?;
    Ok(socket.into())
}

/// Sends `payload` by `sender`, out of `interface` and between the addresses of
/// `broadcast`.
pub(super) fn send(
    sender: &UdpSocket,
    interface: u32,
    broadcast: &Broadcast,
    payload: &[u8],
) -> io::Result<()> {
    let socket = sender.as_socket();
    native::send(socket, payload, interface, broadcast.from, broadcast.to)
}

/// What the system reported of a datagram, or `None` where a part is missing or
/// makes no sense.
fn described(datagram: Datagram) -> Option<Received> {
    let (destination, interface) = datagram.info.filter(|(_, interface)| *interface != 0)?;
    Some(Received {
        interface,
        source: datagram.source.into(),
        destination: destination.into(),
        hop_limit: u8::try_from(datagram.ttl?).ok()?,
        len: datagram.len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_datagram_is_described_only_in_full() {
        let source = Ipv4Addr::new(192, 168, 1, 9);
        let destination = Ipv4Addr::new(192, 168, 1, 255);
        let whole = Datagram {
            source,
            info: Some((destination, 18)),
            ttl: Some(255),
            len: 105,
        };
        let expected = Received {
            interface: 18,
            source: source.into(),
            destination: destination.into(),
            hop_limit: 255,
            len: 105,
        };
        assert_eq!(described(whole), Some(expected));
        let with = |info, ttl| Datagram { info, ttl, ..whole };
        for (datagram, missing) in [
            (with(None, Some(255)), "its interface and destination"),
            (with(Some((destination, 0)), Some(255)), "an interface: 0"),
            (with(whole.info, None), "its TTL"),
            (with(whole.info, Some(256)), "a TTL: 256"),
            (with(whole.info, Some(-1)), "a TTL: -1"),
        ] {
            assert_eq!(described(datagram), None, "without {missing}");
        }
    }
}
