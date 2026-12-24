// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The broadcast carrier on Linux and Windows: one socket that only receives,
//! on `BEACON_PORT` with address reuse, and for each datagram sent a fresh one,
//! the only kind with `SO_BROADCAST`. One kept for sending would show the same
//! source port on every interface and every network, and link the device's
//! beacons by it. What the two systems do differently is in [`os`]: how a
//! datagram's interface, addresses and TTL are read and set.

use std::io;
use std::net::UdpSocket;
use std::task::{Context, Poll, ready};

use licketysync_protocol::lan::{BEACON_PORT, Broadcast, HOP_LIMIT};
use tokio::io::Interest;

#[cfg(target_os = "linux")]
use super::linux as os;
#[cfg(windows)]
use super::windows as os;
use super::{Carrier, Received};

/// The receiving socket; sending opens its own.
pub(super) struct Sockets {
    receiver: os::Receiver,
}

impl Sockets {
    pub(super) fn open() -> io::Result<Self> {
        Self::on(BEACON_PORT)
    }

    fn on(port: u16) -> io::Result<Self> {
        Ok(Self {
            receiver: os::Receiver::open(port)?,
        })
    }
}

/// A sending socket, on a random port of the system's choice.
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
        let socket = self.receiver.socket();
        loop {
            ready!(socket.poll_recv_ready(cx))?;
            let receive = || self.receiver.receive(buffer);
            match socket.try_io(Interest::READABLE, receive) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                received => return Poll::Ready(received),
            }
        }
    }

    fn send(&mut self, interface: u32, broadcast: &Broadcast, payload: &[u8]) -> io::Result<()> {
        os::send(&sender()?, interface, broadcast, payload)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use std::future::poll_fn;
    use std::net::{Ipv4Addr, SocketAddrV4};

    use super::*;
    use crate::interfaces::{self, Interfaces as _, Kind};

    fn port(sockets: &Sockets) -> u16 {
        sockets.receiver.socket().local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn only_the_sending_socket_may_broadcast_and_it_sends_ttl_255() {
        let sender = sender().unwrap();
        assert!(sender.broadcast().unwrap());
        assert_eq!(sender.ttl().unwrap(), 255);
        let sockets = Sockets::on(0).unwrap();
        assert!(!sockets.receiver.socket().broadcast().unwrap());
        // Every program on the machine hears the beacons: another socket binds.
        Sockets::on(port(&sockets)).unwrap();
    }

    /// Over the loopback interface: what one side sends, the other receives
    /// with its interface, addresses and TTL, and one too long for the buffer
    /// shows as dropped without holding up the next.
    #[tokio::test]
    async fn a_datagram_goes_out_and_comes_in_with_all_the_listener_checks() {
        let interfaces = interfaces::System.list().unwrap();
        let loopback = interfaces.iter().find(|i| i.kind == Kind::Loopback);
        // Down, so not listed, in a network namespace of its own.
        let Some(loopback) = loopback.filter(|i| i.up) else {
            return;
        };
        let mut sockets = Sockets::on(0).unwrap();
        let from = Ipv4Addr::LOCALHOST;
        let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port(&sockets));
        let broadcast = Broadcast { from, to };
        let mut buffer = [0; 8];
        sockets.send(loopback.index, &broadcast, &[1; 9]).unwrap();
        sockets.send(loopback.index, &broadcast, b"beacon").unwrap();
        let long = poll_fn(|cx| sockets.poll_receive(cx, &mut buffer)).await;
        assert_eq!(long.unwrap(), None);
        let whole = poll_fn(|cx| sockets.poll_receive(cx, &mut buffer)).await;
        let expected = Received {
            interface: loopback.index,
            source: from.into(),
            destination: Ipv4Addr::LOCALHOST.into(),
            hop_limit: 255,
            len: 6,
        };
        assert_eq!(whole.unwrap(), Some(expected));
        assert_eq!(buffer.get(..6), Some(&b"beacon"[..]));
    }
}
