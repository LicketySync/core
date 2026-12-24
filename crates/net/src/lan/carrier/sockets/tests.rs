// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::future::poll_fn;
use std::net::{Ipv6Addr, SocketAddrV4};

use super::*;
use crate::interfaces::{self, Interface, Interfaces as _, Kind};

const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

fn port(receiver: &os::Receiver) -> u16 {
    receiver.socket().local_addr().unwrap().port()
}

/// The loopback interface, unless it is down, as in a network namespace of its
/// own.
fn loopback() -> Option<Interface> {
    let interfaces = interfaces::System.list().unwrap();
    let mut loopback = interfaces.into_iter();
    loopback.find(|i| i.up && i.kind == Kind::Loopback)
}

/// A port for multicast DNS that no program on the machine uses.
fn free_port() -> u16 {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.local_addr().unwrap().port()
}

async fn receive(sockets: &mut Sockets, buffer: &mut [u8]) -> Option<Received> {
    poll_fn(|cx| sockets.poll_receive(cx, buffer))
        .await
        .unwrap()
}

#[tokio::test]
async fn only_the_sending_socket_may_broadcast_and_it_sends_ttl_255() {
    let sender = sender().unwrap();
    assert!(sender.broadcast().unwrap());
    assert_eq!(sender.ttl().unwrap(), 255);
    let sockets = Sockets::on(0, 0).unwrap();
    assert!(!sockets.broadcast.socket().broadcast().unwrap());
    // Every program on the machine hears the beacons: another socket binds.
    Sockets::on(port(&sockets.broadcast), 0).unwrap();
}

/// Over the loopback interface: what one side sends, the other receives with
/// its interface, addresses and TTL, and one too long for the buffer shows as
/// dropped without holding up the next.
#[tokio::test]
async fn a_datagram_goes_out_and_comes_in_with_all_the_listener_checks() {
    let Some(loopback) = loopback() else {
        return;
    };
    let mut sockets = Sockets::on(0, 0).unwrap();
    let from = Ipv4Addr::LOCALHOST;
    let to = SocketAddrV4::new(from, port(&sockets.broadcast));
    let broadcast = Broadcast { from, to };
    let mut buffer = [0; 8];
    sockets.send(loopback.index, &broadcast, &[1; 9]).unwrap();
    sockets.send(loopback.index, &broadcast, b"beacon").unwrap();
    assert_eq!(receive(&mut sockets, &mut buffer).await, None);
    let expected = Received {
        via: Via::Broadcast,
        interface: loopback.index,
        source: V4,
        destination: V4,
        hop_limit: 255,
        len: 6,
    };
    let whole = receive(&mut sockets, &mut buffer).await;
    assert_eq!(whole, Some(expected));
    assert_eq!(buffer.get(..6), Some(&b"beacon"[..]));
}

/// Over the loopback interface: in each group, a message comes back to its
/// sender and to every other program that joined, from the port it is sent to.
#[tokio::test]
async fn a_message_reaches_every_member_of_its_group() {
    let Some(loopback) = loopback() else {
        return;
    };
    let on = loopback.index;
    // Linux routes no IPv6 multicast there: `tests/lan_namespace.rs` sends it.
    let from = if cfg!(windows) {
        vec![V4, V6]
    } else {
        vec![V4]
    };
    let mdns_port = free_port();
    let mut sockets = [(); 2].map(|()| Sockets::on(0, mdns_port).unwrap());
    for member in &mut sockets {
        member.join(on, &from).unwrap();
    }
    let mut buffer = [0; 8];
    for ip in from {
        let [sender, _] = &mut sockets;
        sender.multicast(on, ip, b"message").unwrap();
        for member in &mut sockets {
            let group = if ip.is_ipv4() {
                MDNS_GROUP_V4.into()
            } else {
                MDNS_GROUP_V6.into()
            };
            let expected = Received {
                via: Via::Mdns { port: mdns_port },
                interface: on,
                source: ip,
                destination: group,
                hop_limit: 255,
                len: 7,
            };
            assert_eq!(receive(member, &mut buffer).await, Some(expected));
            assert_eq!(buffer.get(..7), Some(&b"message"[..]));
        }
    }
}

#[tokio::test]
async fn a_group_is_joined_once_and_left_with_its_address() {
    let Some(loopback) = loopback() else {
        return;
    };
    let on = loopback.index;
    let mut sockets = Sockets::on(0, free_port()).unwrap();
    let refused = |sockets: &mut Sockets, on| {
        let sent = sockets.multicast(on, V4, b"message");
        sent.is_err_and(|e| e.kind() == io::ErrorKind::NotConnected)
    };
    assert!(refused(&mut sockets, on), "not joined");
    sockets.join(on, &[V4]).unwrap();
    sockets.join(on, &[V4]).unwrap();
    assert_eq!(sockets.groups.len(), 1);
    assert!(!refused(&mut sockets, on));
    assert!(refused(&mut sockets, on + 1), "another interface");
    // No such interface: refused, and the group joined stays. Windows takes
    // only a number of 24 bits as an index.
    let none = 0x00ff_ffff;
    sockets.join(none, &[V4]).unwrap_err();
    sockets.join(none, &[]).unwrap();
    assert!(!refused(&mut sockets, on));
    sockets.join(on, &[]).unwrap();
    assert!(refused(&mut sockets, on), "left");
}

/// A program that holds one group's port for itself leaves the other; and the
/// next try joins only what is missing.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_group_that_is_refused_leaves_the_other() {
    let Some(loopback) = loopback() else {
        return;
    };
    let on = loopback.index;
    let blocker = UdpSocket::bind((MDNS_GROUP_V4, 0)).unwrap();
    let mdns_port = blocker.local_addr().unwrap().port();
    let mut sockets = Sockets::on(0, mdns_port).unwrap();
    let joined = |sockets: &Sockets| -> Vec<bool> { sockets.groups.iter().map(|g| g.v6).collect() };
    let refused = sockets.join(on, &[V4, V6]).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::AddrInUse);
    assert_eq!(joined(&sockets), [true]);
    drop(blocker);
    sockets.join(on, &[V4, V6]).unwrap();
    assert_eq!(joined(&sockets), [true, false]);
}

/// TM-22: a flood of broadcasts leaves the groups their turn.
#[tokio::test]
async fn the_sockets_take_turns() {
    let Some(loopback) = loopback() else {
        return;
    };
    let on = loopback.index;
    let mut sockets = Sockets::on(0, free_port()).unwrap();
    sockets.join(on, &[V4]).unwrap();
    let from = Ipv4Addr::LOCALHOST;
    let to = SocketAddrV4::new(from, port(&sockets.broadcast));
    for _ in 0..4 {
        sockets
            .send(on, &Broadcast { from, to }, b"beacon")
            .unwrap();
        sockets.multicast(on, V4, b"message").unwrap();
    }
    let mut broadcasts = Vec::new();
    for _ in 0..8 {
        let received = receive(&mut sockets, &mut [0; 8]).await.unwrap();
        broadcasts.push(received.via == Via::Broadcast);
    }
    assert_eq!(broadcasts, [true, false].repeat(4));
}

#[test]
fn a_datagram_is_described_only_in_full() {
    let ip = |last| IpAddr::from([192, 168, 1, last]);
    let whole = Raw {
        source: Some(SocketAddr::new(ip(9), 5_000)),
        info: Some((ip(255), 2)),
        ttl: Some(255),
        len: 105,
    };
    let expected = Received {
        via: Via::Broadcast,
        interface: 2,
        source: ip(9),
        destination: ip(255),
        hop_limit: 255,
        len: 105,
    };
    assert_eq!(whole.described(false), Some(expected));
    let via = Via::Mdns { port: 5_000 };
    let multicast = whole.described(true);
    assert_eq!(multicast, Some(Received { via, ..expected }));
    for (raw, missing) in [
        (
            Raw {
                source: None,
                ..whole
            },
            "its source",
        ),
        (
            Raw {
                info: None,
                ..whole
            },
            "its interface and destination",
        ),
        (
            Raw {
                info: Some((ip(255), 0)),
                ..whole
            },
            "an interface: 0",
        ),
        (Raw { ttl: None, ..whole }, "its TTL"),
        (
            Raw {
                ttl: Some(256),
                ..whole
            },
            "a TTL: 256",
        ),
        (
            Raw {
                ttl: Some(-1),
                ..whole
            },
            "a TTL: -1",
        ),
    ] {
        assert_eq!(raw.described(false), None, "without {missing}");
    }
}
