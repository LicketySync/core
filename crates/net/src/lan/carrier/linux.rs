// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The broadcast carrier on Linux: one socket that only receives, on
//! `BEACON_PORT` with address reuse, and for each datagram sent a fresh one,
//! the only kind with `SO_BROADCAST`. One kept for sending would show the same
//! source port on every interface and every network, and link the device's
//! beacons by it.

use std::io::{self, IoSlice, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::AsRawFd as _;
use std::task::{Context, Poll, ready};

use licketysync_protocol::lan::{BEACON_PORT, Broadcast, HOP_LIMIT};
use nix::cmsg_space;
use nix::libc::{in_addr, in_pktinfo};
use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType, SockaddrIn,
    bind, recvmsg, sendmsg, setsockopt, socket, sockopt,
};
use tokio::io::Interest;

use super::{Carrier, Received};

/// The receiving socket; sending opens its own.
pub(super) struct Sockets {
    receiver: tokio::net::UdpSocket,
}

impl Sockets {
    pub(super) fn open() -> io::Result<Self> {
        Ok(Self {
            receiver: tokio::net::UdpSocket::from_std(receiver(BEACON_PORT)?)?,
        })
    }
}

/// The receiving socket, on `port`: what it reports of each datagram is asked
/// for before it is bound, so that no datagram comes without.
fn receiver(port: u16) -> io::Result<UdpSocket> {
    let fd = socket(
        AddressFamily::Inet,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )?;
    setsockopt(&fd, sockopt::ReuseAddr, &true)?;
    setsockopt(&fd, sockopt::Ipv4PacketInfo, &true)?;
    setsockopt(&fd, sockopt::Ipv4RecvTtl, &true)?;
    let every = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    bind(fd.as_raw_fd(), &SockaddrIn::from(every))?;
    Ok(UdpSocket::from(fd))
}

/// A sending socket, on a port of the system's choice.
fn sender() -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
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
        loop {
            ready!(self.receiver.poll_recv_ready(cx))?;
            let receive = || receive(&self.receiver, buffer);
            match self.receiver.try_io(Interest::READABLE, receive) {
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
        let info = in_pktinfo {
            ipi_ifindex: i32::try_from(interface).map_err(io::Error::other)?,
            ipi_spec_dst: in_addr {
                s_addr: u32::from(broadcast.from).to_be(),
            },
            ipi_addr: in_addr { s_addr: 0 },
        };
        sendmsg(
            sender()?.as_raw_fd(),
            &[IoSlice::new(payload)],
            &[ControlMessage::Ipv4PacketInfo(&info)],
            MsgFlags::empty(),
            Some(&SockaddrIn::from(broadcast.to)),
        )?;
        Ok(())
    }
}

/// One datagram, or `None` for one cut short or without what the listener
/// checks.
fn receive(socket: &tokio::net::UdpSocket, buffer: &mut [u8]) -> io::Result<Option<Received>> {
    let mut parts = [IoSliceMut::new(buffer)];
    let mut control = cmsg_space!(in_pktinfo, i32);
    let message = recvmsg::<SockaddrIn>(
        socket.as_raw_fd(),
        &mut parts,
        Some(&mut control),
        MsgFlags::empty(),
    )?;
    let cut = MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC;
    if message.flags.intersects(cut) {
        return Ok(None);
    }
    let (mut info, mut ttl) = (None, None);
    for control in message.cmsgs()? {
        match control {
            ControlMessageOwned::Ipv4PacketInfo(i) => info = Some(i),
            ControlMessageOwned::Ipv4Ttl(t) => ttl = Some(t),
            _ => {}
        }
    }
    let len = message.bytes;
    Ok(described(message.address, info, ttl, len))
}

/// What the system reported of a datagram of `len` bytes, or `None` where a
/// part is missing or makes no sense.
fn described(
    source: Option<SockaddrIn>,
    info: Option<in_pktinfo>,
    ttl: Option<i32>,
    len: usize,
) -> Option<Received> {
    let info = info?;
    let interface = u32::try_from(info.ipi_ifindex).ok().filter(|i| *i != 0)?;
    Some(Received {
        interface,
        source: IpAddr::V4(source?.ip()),
        destination: IpAddr::V4(Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr))),
        hop_limit: u8::try_from(ttl?).ok()?,
        len,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, reason = "test code")]
mod tests;
