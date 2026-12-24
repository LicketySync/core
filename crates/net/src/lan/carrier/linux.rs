// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the carriers' sockets do in Linux's own way: a datagram's interface,
//! addresses and TTL come and go as control messages.

use std::io::{self, IoSlice, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::fd::{AsFd, AsRawFd as _};

use licketysync_protocol::lan::{MDNS_GROUP_V4, MDNS_GROUP_V6};
use nix::cmsg_space;
use nix::libc::{in_addr, in_pktinfo, in6_addr, in6_pktinfo};
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg, setsockopt,
    sockopt,
};
use socket2::Socket;

use super::sockets::Raw;

/// Has `socket`, an IPv6 one if `v6`, tell of each datagram what the listener
/// checks.
pub(super) fn describe(socket: &Socket, v6: bool) -> io::Result<()> {
    if v6 {
        setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?;
        setsockopt(socket, sockopt::Ipv6RecvHopLimit, &true)?;
    } else {
        setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?;
        setsockopt(socket, sockopt::Ipv4RecvTtl, &true)?;
    }
    Ok(())
}

/// The address to bind a socket for multicast DNS on `interface` to: the group,
/// so that it takes no unicast datagram meant for the system's responder, which
/// has the same port.
pub(super) fn mdns_address(interface: u32, v6: bool, port: u16) -> SocketAddr {
    if v6 {
        SocketAddrV6::new(MDNS_GROUP_V6, port, 0, interface).into()
    } else {
        (MDNS_GROUP_V4, port).into()
    }
}

/// Has `socket` hear only the group it joins, on the interface it joins it on,
/// not every group a program on the machine joined. An IPv6 one is bound to its
/// interface with its address.
pub(super) fn hear_only_joined(socket: &Socket, v6: bool) -> io::Result<()> {
    if v6 {
        socket.set_multicast_all_v6(false)
    } else {
        socket.set_multicast_all_v4(false)
    }
}

/// The receiving socket.
pub(super) struct Receiver(tokio::net::UdpSocket);

impl Receiver {
    /// Receives with `socket`, which [`describe`] has set up.
    #[allow(clippy::unnecessary_wraps, reason = "Windows may refuse")]
    pub(super) fn new(socket: tokio::net::UdpSocket) -> io::Result<Self> {
        Ok(Self(socket))
    }

    pub(super) fn socket(&self) -> &tokio::net::UdpSocket {
        &self.0
    }

    /// One datagram, or `None` for one cut short.
    pub(super) fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<Raw>> {
        let mut parts = [IoSliceMut::new(buffer)];
        let mut control = cmsg_space!(in6_pktinfo, i32);
        let message = recvmsg::<SockaddrStorage>(
            self.0.as_raw_fd(),
            &mut parts,
            Some(&mut control),
            MsgFlags::empty(),
        )?;
        let cut = MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC;
        if message.flags.intersects(cut) {
            return Ok(None);
        }
        let mut raw = Raw {
            source: message.address.as_ref().and_then(address),
            info: None,
            ttl: None,
            len: message.bytes,
        };
        for control in message.cmsgs()? {
            match control {
                ControlMessageOwned::Ipv4PacketInfo(info) => {
                    let ip = Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr));
                    let interface = u32::try_from(info.ipi_ifindex).ok();
                    raw.info = interface.map(|interface| (ip.into(), interface));
                }
                ControlMessageOwned::Ipv6PacketInfo(info) => {
                    let ip = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                    raw.info = Some((ip.into(), info.ipi6_ifindex));
                }
                ControlMessageOwned::Ipv4Ttl(ttl) | ControlMessageOwned::Ipv6HopLimit(ttl) => {
                    raw.ttl = Some(ttl);
                }
                _ => {}
            }
        }
        Ok(Some(raw))
    }
}

fn address(native: &SockaddrStorage) -> Option<SocketAddr> {
    let v4 = native.as_sockaddr_in().map(|v4| (v4.ip(), v4.port()));
    let v6 = native.as_sockaddr_in6().map(|v6| (v6.ip(), v6.port()));
    v4.map(SocketAddr::from).or(v6.map(SocketAddr::from))
}

/// A socket on a port of the system's choice, which Linux makes at random.
pub(super) fn on_a_random_port() -> io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
}

/// Sends `payload` to `to` by `socket`, out of `interface` and from its address
/// `from`.
pub(super) fn send(
    socket: &impl AsFd,
    interface: u32,
    from: IpAddr,
    to: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    let send = |info| {
        sendmsg(
            socket.as_fd().as_raw_fd(),
            &[IoSlice::new(payload)],
            &[info],
            MsgFlags::empty(),
            Some(&SockaddrStorage::from(to)),
        )
    };
    match from {
        IpAddr::V4(from) => send(ControlMessage::Ipv4PacketInfo(&in_pktinfo {
            ipi_ifindex: i32::try_from(interface).map_err(io::Error::other)?,
            ipi_spec_dst: in_addr {
                s_addr: u32::from(from).to_be(),
            },
            ipi_addr: in_addr { s_addr: 0 },
        })),
        IpAddr::V6(from) => send(ControlMessage::Ipv6PacketInfo(&in6_pktinfo {
            ipi6_addr: in6_addr {
                s6_addr: from.octets(),
            },
            ipi6_ifindex: interface,
        })),
    }?;
    Ok(())
}
