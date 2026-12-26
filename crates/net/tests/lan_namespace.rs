// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! LAN discovery on real sockets, interfaces and routes, between two network
//! namespaces joined by a virtual Ethernet cable: nothing leaves the machine.
//! And what a node does where `/proc` is hidden, which takes a namespace too.
//!
//! Each test starts itself again in a new user and network namespace
//! (`unshare -Urn`), where it may make the cable. Where none can be made (no
//! `unshare` or `ip`, or unprivileged namespaces are forbidden), it prints why
//! and is skipped, or fails where `LICKETYSYNC_REQUIRE_NS` is set.

#![cfg(target_os = "linux")]
#![allow(
    unused_crate_dependencies,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "integration tests link every dev-dependency; test code"
)]

use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, UdpSocket};
use std::pin::pin;
use std::process::Command;
use std::sync::mpsc;
use std::task::Poll;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use futures::StreamExt as _;
use futures::future::select;
use libp2p_core::Multiaddr;
use libp2p_core::multiaddr::Protocol;
use libp2p_swarm::{NetworkBehaviour as _, SwarmEvent, ToSwarm};
use licketysync_keys::FolderId;
use licketysync_keys::device::Libp2pIdentity;
use licketysync_keys::secret::DeviceSeed;
use licketysync_net::interfaces::{self, Interfaces as _, Kind};
use licketysync_net::lan::carrier::{self, Carrier, OpenCarrier as _, Received};
use licketysync_net::lan::links::{self, OpenLinks as _, Seen};
use licketysync_net::lan::route::{self, Query, Refused, Routes as _};
use licketysync_net::lan::{Behaviour, Event, Parts, Random};
use licketysync_net::limits::Limits;
use licketysync_net::node;
use licketysync_protocol::lan::{
    BEACON_PORT, Broadcast, MAX_MDNS_PACKET, MDNS_GROUP_V4, MDNS_GROUP_V6, MDNS_PORT, Ports,
    Transport, Via,
};
use nix::sched::{CloneFlags, unshare};
use nix::unistd::gettid;
use tokio::sync::oneshot;

/// The two ends of the cable, 24-bit prefixes of one network.
const HERE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const THERE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const EVERYONE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 255);

/// Three rounds of beacons: a device that starts after the other's first round
/// hears its second.
const DEADLINE: Duration = Duration::from_secs(120);

/// How long the service waits for the links' answer.
const ANSWER: Duration = Duration::from_secs(1);
/// How long without a turn the service takes for a sleep.
const STOOD_STILL: Duration = Duration::from_secs(10);

/// The variable that marks the child [`in_namespace`] starts.
const CHILD: &str = "LICKETYSYNC_NET_TEST_IN_NAMESPACE";
/// The variable that makes a skipped test a failure.
const REQUIRE_NS: &str = "LICKETYSYNC_REQUIRE_NS";

/// Whether this process is the child, in a network namespace of its own.
/// Otherwise runs the test `test` in one and asserts that it passed, or skips
/// it.
fn in_namespace(test: &str) -> bool {
    let veth = ["ip", "link", "add", "a0", "type", "veth"];
    in_own(test, &["-Urn"], &veth)
}

/// As [`in_namespace`], in the namespaces that `flags` ask unshare for, if
/// `probe` runs in them.
fn in_own(test: &str, flags: &[&str], probe: &[&str]) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let mut probing = Command::new("unshare");
    let refused = match probing.args(flags).arg("--").args(probe).output() {
        Ok(out) if out.status.success() => None,
        Ok(out) => Some(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
        Err(e) => Some(e.to_string()),
    };
    if let Some(why) = refused {
        assert!(
            std::env::var_os(REQUIRE_NS).is_none_or(|v| v.is_empty()),
            "{test} cannot run, and {REQUIRE_NS} is set: {why}"
        );
        eprintln!("skipped {test}: no such namespace here: {why}");
        return false;
    }
    // It only names this test's own binary, to start it again.
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let exe = std::env::current_exe().unwrap();
    let out = Command::new("unshare")
        .args(flags)
        .arg("--")
        .arg(exe)
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{test} in a namespace:\n{stdout}\n{stderr}"
    );
    false
}

/// Runs `ip` with `args`, in the calling thread's network namespace.
fn ip(args: &str) -> String {
    let args = args.split_whitespace();
    let out = Command::new("ip").args(args.clone()).output().unwrap();
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "ip {args:?}: {why}");
    String::from_utf8(out.stdout).unwrap()
}

/// Waits until `end`'s IPv6 link-local address can be sent from, and gives it.
fn link_local(end: &str) -> Ipv6Addr {
    let start = std::time::Instant::now();
    loop {
        let shown = ip(&format!("-6 -o addr show dev {end} scope link -tentative"));
        let mut fields = shown.split_whitespace().skip_while(|f| *f != "inet6");
        if let Some(address) = fields.nth(1) {
            return address.split('/').next().unwrap().parse().unwrap();
        }
        assert!(
            start.elapsed() < DEADLINE,
            "{end} gets no link-local address"
        );
        thread::yield_now();
    }
}

/// Brings `end` of the cable up with `address`, in the calling thread's
/// namespace.
fn bring_up(end: &str, address: Ipv4Addr) {
    ip(&format!("addr add {address}/24 broadcast + dev {end}"));
    ip(&format!("link set {end} up"));
    ip("link set lo up");
}

/// Waits until the system calls `end` up: until then it sends nothing.
fn wait_up(end: &str) {
    let start = std::time::Instant::now();
    while !ip(&format!("link show {end}")).contains("state UP") {
        assert!(start.elapsed() < DEADLINE, "{end} does not come up");
        thread::yield_now();
    }
}

/// Lays the cable and runs `there` at its far end, in a thread in a namespace
/// of its own, and `here` at this one.
fn on_a_cable(here: impl FnOnce(), there: impl FnOnce() + Send + 'static) {
    let (tell_thread, thread_told) = mpsc::channel();
    let (tell_main, main_told) = mpsc::channel();
    let far = thread::spawn(move || {
        unshare(CloneFlags::CLONE_NEWNET).unwrap();
        tell_main.send(gettid()).unwrap();
        thread_told.recv().unwrap();
        bring_up("there", THERE);
        tell_main.send(gettid()).unwrap();
        wait_up("there");
        there();
        // The namespace, and with it the cable, lasts as long as this thread;
        // an error means that this end is done too.
        let _done = thread_told.recv();
    });
    let id = main_told.recv_timeout(DEADLINE).unwrap();
    ip("link add here type veth peer name there");
    ip(&format!("link set there netns {id}"));
    bring_up("here", HERE);
    tell_thread.send(()).unwrap();
    main_told.recv_timeout(DEADLINE).unwrap();
    wait_up("here");
    here();
    // An error means that the far end failed, which the join shows.
    let _ended = tell_thread.send(());
    far.join().unwrap();
}

/// Runs `test` on a runtime of this thread alone, so that every socket it
/// opens is in the thread's namespace, within [`DEADLINE`].
fn run<T>(test: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async { tokio::time::timeout(DEADLINE, test).await.unwrap() })
}

/// This end's interface, as the system lists it.
fn cable() -> interfaces::Interface {
    let mut all = interfaces::System.list().unwrap();
    all.retain(|i| matches!(i.kind, Kind::Link { .. }));
    all.retain(|i| {
        i.addresses
            .iter()
            .any(|a| [HERE, THERE].map(IpAddr::from).contains(&a.ip))
    });
    assert_eq!(all.len(), 1, "{all:?}");
    let cable = all.remove(0);
    assert!(cable.up);
    let broadcasts = matches!(
        cable.kind,
        Kind::Link {
            broadcast: true,
            ..
        }
    );
    assert!(broadcasts);
    cable
}

async fn receive(carrier: &mut dyn Carrier) -> Option<(Received, Vec<u8>)> {
    receive_up_to(1_500, carrier).await
}

async fn receive_up_to(most: usize, carrier: &mut dyn Carrier) -> Option<(Received, Vec<u8>)> {
    let mut buffer = vec![0; most];
    let received = poll_fn(|cx| carrier.poll_receive(cx, &mut buffer))
        .await
        .unwrap()?;
    Some((received, buffer.get(..received.len)?.to_vec()))
}

#[test]
fn a_broadcast_arrives_with_all_the_listener_checks() {
    if !in_namespace("a_broadcast_arrives_with_all_the_listener_checks") {
        return;
    }
    let (ready, wait) = mpsc::channel::<()>();
    let here = move || {
        run(async {
            // Two programs on one machine both hear.
            let mut first = carrier::System.open().unwrap();
            let mut second = carrier::System.open().unwrap();
            ready.send(()).unwrap();
            let expected = |hop_limit, len| Received {
                via: Via::Broadcast,
                interface: cable().index,
                source: THERE.into(),
                destination: EVERYONE.into(),
                hop_limit,
                len,
            };
            for heard in [&mut first, &mut second] {
                let (received, payload) = receive(heard.as_mut()).await.unwrap();
                assert_eq!(received, expected(255, 6));
                assert_eq!(payload, b"beacon");
                assert_eq!(receive(heard.as_mut()).await, None, "too long");
                let (received, _) = receive(heard.as_mut()).await.unwrap();
                assert_eq!(received, expected(64, 5));
            }
            // Linux gives a unicast datagram to only one of them.
            let (received, _) = select(
                pin!(receive(first.as_mut())),
                pin!(receive(second.as_mut())),
            )
            .await
            .factor_first()
            .0
            .unwrap();
            assert_eq!(received.destination, IpAddr::from(HERE), "unicast");
        });
    };
    let there = move || {
        run(async {
            let mut carrier = carrier::System.open().unwrap();
            wait.recv_timeout(DEADLINE).unwrap();
            let to = SocketAddrV4::new(EVERYONE, BEACON_PORT);
            let broadcast = Broadcast { from: THERE, to };
            let interface = cable().index;
            carrier.send(interface, &broadcast, b"beacon").unwrap();
            // From the sender itself it comes back as its own, looped.
            let (own, _) = receive(carrier.as_mut()).await.unwrap();
            assert_eq!(own.source, IpAddr::from(THERE));
            // The kernel sends it in fragments.
            carrier.send(interface, &broadcast, &[0; 1_501]).unwrap();
            let plain = UdpSocket::bind((THERE, 0)).unwrap();
            plain.set_broadcast(true).unwrap();
            plain.set_ttl(64).unwrap();
            plain.send_to(b"other", to).unwrap();
            plain.send_to(b"unicast", (HERE, BEACON_PORT)).unwrap();
        });
    };
    on_a_cable(here, there);
}

/// A message in each group arrives with its addresses, port and hop limit, at
/// every program on the machine that joined, the system's own responder
/// included, and at none by another interface.
#[test]
fn a_multicast_message_arrives_in_both_groups() {
    const LONG: usize = MAX_MDNS_PACKET - 100;
    if !in_namespace("a_multicast_message_arrives_in_both_groups") {
        return;
    }
    let (ready, wait) = mpsc::channel::<Ipv6Addr>();
    let (tell, told) = mpsc::channel::<Ipv6Addr>();
    let here = move || {
        let interface = cable().index;
        let from = [HERE.into(), link_local("here").into()];
        // As the system's responder has it: bound to every address.
        let other = UdpSocket::from(shared_with_all());
        other.join_multicast_v4(&MDNS_GROUP_V4, &HERE).unwrap();
        other.set_read_timeout(Some(DEADLINE)).unwrap();
        run(async {
            let mut first = carrier::System.open().unwrap();
            let mut second = carrier::System.open().unwrap();
            let mut elsewhere = carrier::System.open().unwrap();
            let loopback = interfaces::System.list().unwrap();
            let loopback = loopback.iter().find(|i| i.kind == Kind::Loopback).unwrap();
            elsewhere
                .join(loopback.index, &[Ipv4Addr::LOCALHOST.into()])
                .unwrap();
            first.join(interface, &from).unwrap();
            second.join(interface, &from).unwrap();
            ready.send(link_local("here")).unwrap();
            let theirs = told.recv_timeout(DEADLINE).unwrap();
            for heard in [&mut first, &mut second] {
                let mut all = Vec::new();
                for _ in 0..4 {
                    let one = receive_up_to(MAX_MDNS_PACKET, heard.as_mut()).await;
                    all.push(one.unwrap());
                }
                let of = |source, destination, len| Received {
                    via: Via::Mdns { port: MDNS_PORT },
                    interface,
                    source,
                    destination,
                    hop_limit: 255,
                    len,
                };
                for (source, group) in [
                    (THERE.into(), MDNS_GROUP_V4.into()),
                    (theirs.into(), MDNS_GROUP_V6.into()),
                ] {
                    let in_group = all.iter().filter(|(r, _)| r.destination == group);
                    let in_group: Vec<_> = in_group.collect();
                    assert_eq!(in_group.len(), 2, "{all:?}");
                    assert_eq!(in_group[0].0, of(source, group, 7));
                    assert_eq!(in_group[0].1, b"message");
                    // Longer than a packet of the link: it came in fragments.
                    assert_eq!(in_group[1].0, of(source, group, LONG));
                }
            }
            let mut buffer = [0; 16];
            assert_eq!(other.recv(&mut buffer).unwrap(), 7, "the other program");
            let one = poll_fn(|cx| Poll::Ready(elsewhere.poll_receive(cx, &mut buffer)));
            assert!(one.await.is_pending(), "by another interface");
        });
    };
    let there = move || {
        let interface = cable().index;
        let own = link_local("there");
        run(async {
            let mut carrier = carrier::System.open().unwrap();
            let theirs = wait.recv_timeout(DEADLINE).unwrap();
            assert_ne!(theirs, own);
            carrier
                .join(interface, &[THERE.into(), own.into()])
                .unwrap();
            for from in [THERE.into(), own.into()] {
                carrier.multicast(interface, from, b"message").unwrap();
                carrier.multicast(interface, from, &[0; LONG]).unwrap();
            }
            carrier.join(interface, &[own.into()]).unwrap();
            let left = carrier.multicast(interface, THERE.into(), b"message");
            assert_eq!(left.unwrap_err().kind(), io::ErrorKind::NotConnected);
            tell.send(own).unwrap();
        });
    };
    on_a_cable(here, there);
}

/// A socket on [`MDNS_PORT`] of every IPv4 address, shared as the system's
/// responder shares its own.
fn shared_with_all() -> socket2::Socket {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
    socket.set_reuse_address(true).unwrap();
    let every = std::net::SocketAddr::from((Ipv4Addr::UNSPECIFIED, MDNS_PORT));
    socket.bind(&every.into()).unwrap();
    socket
}

/// A datagram to the device's own address on the port of multicast DNS is for
/// the system's responder: the carrier leaves it.
#[test]
fn a_unicast_reply_is_left_to_the_systems_responder() {
    if !in_namespace("a_unicast_reply_is_left_to_the_systems_responder") {
        return;
    }
    let (ready, wait) = mpsc::channel::<()>();
    let here = move || {
        let interface = cable().index;
        let responder = UdpSocket::from(shared_with_all());
        responder.set_read_timeout(Some(DEADLINE)).unwrap();
        run(async {
            // The last to bind a shared port is the one Linux gives a unicast
            // datagram.
            let mut carrier = carrier::System.open().unwrap();
            carrier.join(interface, &[HERE.into()]).unwrap();
            ready.send(()).unwrap();
            assert_eq!(responder.recv(&mut [0; 16]).unwrap(), 5);
        });
    };
    let there = move || {
        wait.recv_timeout(DEADLINE).unwrap();
        let plain = UdpSocket::bind((THERE, 0)).unwrap();
        plain.send_to(b"reply", (HERE, MDNS_PORT)).unwrap();
    };
    on_a_cable(here, there);
}

/// What the interfaces say of themselves: a temporary address is known, one
/// still being checked is left out, and a link without multicast has none.
#[test]
fn the_flags_of_interfaces_and_addresses_are_read() {
    if !in_namespace("the_flags_of_interfaces_and_addresses_are_read") {
        return;
    }
    let here = || {
        let multicasts = || {
            let kind = cable().kind;
            matches!(
                kind,
                Kind::Link {
                    multicast: true,
                    ..
                }
            )
        };
        assert!(multicasts());
        ip("link set here multicast off");
        assert!(!multicasts());
        link_local("here");
        // The prefix's own address brings a temporary one with it.
        std::fs::write("/proc/sys/net/ipv6/conf/here/use_tempaddr", "2").unwrap();
        ip("addr add 2001:db8::1/64 dev here valid_lft 9000 preferred_lft 9000 mngtmpaddr");
        let temporary = |address: &interfaces::Address| address.temporary;
        let start = std::time::Instant::now();
        let all = loop {
            let all = cable().addresses;
            if all.iter().any(temporary) {
                break all;
            }
            assert!(start.elapsed() < DEADLINE, "{all:?}");
            thread::yield_now();
        };
        assert_eq!(all.iter().filter(|a| temporary(a)).count(), 1, "{all:?}");
        let shown = ip("-6 -o addr show dev here temporary");
        let random = all.iter().find(|a| temporary(a)).unwrap().ip;
        assert!(shown.contains(&format!("{random}/64")), "{shown}");
        // Checked for longer than this test looks.
        std::fs::write("/proc/sys/net/ipv6/conf/here/dad_transmits", "100").unwrap();
        ip("addr add 2001:db8:2::1/64 dev here");
        let shown = ip("-6 -o addr show dev here tentative");
        assert!(shown.contains("2001:db8:2::1/64"), "{shown}");
        let unchecked = IpAddr::from([0x2001, 0xdb8, 2, 0, 0, 0, 0, 1]);
        assert!(cable().addresses.iter().all(|a| a.ip != unchecked));
    };
    on_a_cable(here, || {});
}

/// TM-22: a beacon leaves by the interface and from the address it is told,
/// where the system would choose others, and no two from the same port.
#[test]
fn a_beacon_leaves_as_told_and_from_a_fresh_port() {
    const PORT: u16 = 5_555;
    const BEACONS: usize = 4;
    if !in_namespace("a_beacon_leaves_as_told_and_from_a_fresh_port") {
        return;
    }
    let second = Ipv4Addr::new(192, 0, 2, 4);
    let (ready, wait) = mpsc::channel::<()>();
    let here = move || {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, PORT)).unwrap();
        socket.set_read_timeout(Some(DEADLINE)).unwrap();
        ready.send(()).unwrap();
        let mut ports = std::collections::BTreeSet::new();
        for _ in 0..BEACONS {
            let mut buffer = [0; 8];
            let (len, from) = socket.recv_from(&mut buffer).unwrap();
            assert_eq!(buffer.get(..len), Some(&b"told"[..]));
            assert_eq!(from.ip(), IpAddr::from(second));
            ports.insert(from.port());
        }
        // The system draws them, so two may be equal by chance.
        assert!(ports.len() > 1, "{ports:?}");
    };
    let there = move || {
        // Another link with the same prefix, set up first: the system's choice.
        ip("link add other type veth peer name end");
        ip(&format!("addr del {THERE}/24 dev there"));
        ip("addr add 192.0.2.3/24 broadcast + dev other");
        ip("link set other up");
        ip("link set end up");
        ip(&format!("addr add {THERE}/24 broadcast + dev there"));
        ip(&format!("addr add {second}/24 broadcast + dev there"));
        let interface = cable().index;
        wait.recv_timeout(DEADLINE).unwrap();
        run(async {
            let mut carrier = carrier::System.open().unwrap();
            let to = SocketAddrV4::new(EVERYONE, PORT);
            let broadcast = Broadcast { from: second, to };
            for _ in 0..BEACONS {
                carrier.send(interface, &broadcast, b"told").unwrap();
            }
        });
    };
    on_a_cable(here, there);
}

/// TM-22: a link that goes down and up at once is reported, by an event and by
/// its count, though its addresses are the same.
#[test]
fn a_link_that_bounces_is_reported() {
    if !in_namespace("a_link_that_bounces_is_reported") {
        return;
    }
    let here = || {
        let before = cable();
        run(async {
            let mut links = links::System.open().unwrap();
            let mut counts = Vec::new();
            for bounced in [false, true] {
                let mut down = !bounced;
                if bounced {
                    ip("link set here down");
                    ip("link set here up");
                    wait_up("here");
                }
                links.ask();
                let mut count = None;
                while count.is_none() || !down {
                    match poll_fn(|cx| links.poll_seen(cx)).await.unwrap() {
                        Seen::Counts(all) => count = Some(all[&before.index]),
                        Seen::Change { down: Some(index) } => down |= index == before.index,
                        Seen::Change { down: None } => {}
                    }
                }
                counts.extend(count);
            }
            assert!(counts[1] > counts[0], "{counts:?}");
        });
        let has = |a: &interfaces::Address| before.addresses.contains(a);
        assert!(cable().addresses.iter().filter(|a| a.ip.is_ipv4()).all(has));
    };
    on_a_cable(here, || {});
}

/// TM-31: a link whose going down waits in the socket is told of in the turn
/// that reads it, before the service sends anything in that turn.
#[test]
fn tm_31_a_link_that_went_down_is_told_of_in_one_turn() {
    if !in_namespace("tm_31_a_link_that_went_down_is_told_of_in_one_turn") {
        return;
    }
    let here = || {
        let index = cable().index;
        run(async {
            let mut links = links::System.open().unwrap();
            links.ask();
            while !matches!(
                poll_fn(|cx| links.poll_seen(cx)).await.unwrap(),
                Seen::Counts(_)
            ) {}
            ip("link set here down");
            // The runtime learns here that the socket has something.
            tokio::task::yield_now().await;
            let mut down = false;
            poll_fn(|cx| {
                while let Poll::Ready(seen) = links.poll_seen(cx) {
                    down |= seen.unwrap() == Seen::Change { down: Some(index) };
                }
                Poll::Ready(())
            })
            .await;
            assert!(down);
        });
    };
    on_a_cable(here, || {});
}

/// Returns once `socket` hears a response of multicast DNS.
async fn a_response(socket: &tokio::net::UdpSocket) {
    let mut buffer = [0; 1_500];
    while socket.recv(&mut buffer).await.is_err() || buffer[2] & 0x80 == 0 {}
}

/// TM-31: the service took no turn since its link went down and up, perhaps on
/// another network: turning the last folder off says no goodbye there. What the
/// service reports as sent decides, since the system may take a while to deliver
/// it.
#[test]
fn tm_31_no_goodbye_goes_out_after_a_bounce_not_seen_yet() {
    if !in_namespace("tm_31_no_goodbye_goes_out_after_a_bounce_not_seen_yet") {
        return;
    }
    let here = || {
        // An IPv6 address would go and come with the link, which tells enough.
        ip("link set here addrgenmode none");
        ip("-6 addr flush dev here");
        run(async {
            // The bounced one first, so that no goodbye due is left for it.
            let mut bounced = true;
            loop {
                let start = Instant::now();
                // As the system's responder, it hears what this machine sends.
                let responder = UdpSocket::from(shared_with_all());
                responder.join_multicast_v4(&MDNS_GROUP_V4, &HERE).unwrap();
                responder.set_nonblocking(true).unwrap();
                let responder = tokio::net::UdpSocket::from_std(responder).unwrap();
                let ports = Ports::new(4_000, 4_000).unwrap();
                let system = Parts::system(random(1));
                let mut lan = Behaviour::new([1; 32], ports, Vec::new(), system);
                lan.set_folders([folder()].into());
                let announced = async {
                    loop {
                        poll_fn(|cx| lan.poll(cx)).await;
                    }
                };
                select(pin!(announced), pin!(a_response(&responder))).await;
                // Its reports until now, none of a goodbye.
                poll_fn(|cx| {
                    while lan.poll(cx).is_ready() {}
                    Poll::Ready(())
                })
                .await;
                if bounced {
                    ip("link set here down");
                    ip("link set here up");
                    wait_up("here");
                }
                lan.set_folders([].into());
                let mut goodbyes = 0;
                let (mut looked, mut held_up) = (Instant::now(), false);
                loop {
                    let next = poll_fn(|cx| {
                        held_up |= looked.elapsed() >= ANSWER;
                        let next = lan.poll(cx);
                        looked = Instant::now();
                        next
                    });
                    match next.await {
                        ToSwarm::GenerateEvent(Event::Multicast { .. }) => goodbyes += 1,
                        ToSwarm::GenerateEvent(Event::Stopped) => break,
                        other => panic!("{other:?}"),
                    }
                }
                if bounced {
                    assert_eq!(goodbyes, 0);
                    bounced = false;
                } else if goodbyes == 0 && (held_up || start.elapsed() >= STOOD_STILL) {
                    // Once more: the machine gave the service no turn for so
                    // long that it rightly says none.
                } else {
                    assert_eq!(goodbyes, 1);
                    break;
                }
            }
        });
    };
    on_a_cable(here, || {});
}

#[test]
fn routes_are_judged_as_the_system_would_dial() {
    if !in_namespace("routes_are_judged_as_the_system_would_dial") {
        return;
    }
    let here = || {
        // A narrower route through a gateway, one narrower without, and a
        // policy rule for one port of TCP.
        ip("route add 192.0.2.128/26 via 192.0.2.2");
        ip("route add 192.0.2.192/26 dev here");
        ip("route add unreachable default table 7");
        ip("rule add ipproto tcp dport 7 lookup 7");
        let cable = cable();
        let check = |address: Ipv4Addr, transport, port, source: Option<Ipv4Addr>| {
            run(route::System.check(Query {
                interface: cable.index,
                held: cable.addresses.clone(),
                source: source.map(IpAddr::from),
                address: address.into(),
                transport,
                port,
            }))
        };
        let at = |last| Ipv4Addr::new(192, 0, 2, last);
        let quic = Transport::Quic;
        assert_eq!(check(THERE, quic, 7, None), Ok(()));
        assert_eq!(check(THERE, quic, 7, Some(HERE)), Ok(()));
        assert_eq!(check(THERE, Transport::Tcp, 8, None), Ok(()));
        assert_eq!(check(at(130), quic, 7, None), Err(Refused::Gateway));
        assert_eq!(check(at(200), quic, 7, None), Err(Refused::NotOwnPrefix));
        let own = check(HERE, quic, 7, None).unwrap_err();
        assert_eq!(own, Refused::NotOwnPrefix, "the device's own");
        let by_rule = check(THERE, Transport::Tcp, 7, None).unwrap_err();
        assert!(matches!(by_rule, Refused::NoAnswer(_)), "{by_rule:?}");
        let off = Ipv4Addr::new(198, 51, 100, 1);
        let none = check(off, quic, 7, None).unwrap_err();
        assert!(matches!(none, Refused::NoAnswer(_)), "{none:?}");
    };
    on_a_cable(here, || {});
}

fn folder() -> FolderId {
    FolderId([5; 32])
}

/// The system's interfaces, every link of them said to be of a kind.
struct Said(Kind);

impl interfaces::Interfaces for Said {
    fn list(&mut self) -> io::Result<Vec<interfaces::Interface>> {
        let mut all = interfaces::System.list()?;
        for interface in &mut all {
            if matches!(interface.kind, Kind::Link { .. }) {
                interface.kind = self.0;
            }
        }
        Ok(all)
    }
}

/// Not random enough for anything but tests; the clock makes each run another.
fn random(seed: u8) -> Random {
    let clock = SystemTime::UNIX_EPOCH.elapsed().unwrap().subsec_nanos();
    let mut state = u64::from(clock) | (u64::from(seed) << 32);
    Box::new(move |out: &mut [u8]| {
        for byte in out {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = state.to_be_bytes()[0];
        }
    })
}

/// A node on every address of this namespace, with LAN discovery on the
/// system's own parts by the carriers of `by`, until it and the other device
/// are each connected by a dial of either side.
async fn finds_the_other(
    seed: u8,
    by: Kind,
    done: oneshot::Sender<()>,
    other: oneshot::Receiver<()>,
) {
    // Public test seeds, never real keys (TM-6).
    let identity = Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([seed; 32]));
    let mut swarm = node::build(&identity, &Limits::default()).unwrap();
    let every = Multiaddr::from(IpAddr::from(Ipv4Addr::UNSPECIFIED));
    let quic = every.clone().with(Protocol::Udp(4_000));
    swarm.listen_on(quic.with(Protocol::QuicV1)).unwrap();
    swarm.listen_on(every.with(Protocol::Tcp(4_000))).unwrap();
    let ports = Ports::new(4_000, 4_000).unwrap();
    let system = Parts {
        interfaces: Box::new(Said(by)),
        ..Parts::system(random(seed))
    };
    let mut lan = Behaviour::new(identity.public_key(), ports, Vec::new(), system);
    lan.set_folders([folder()].into());
    assert!(swarm.behaviour_mut().enable_lan(lan));
    let (mut dialed, mut reached) = (false, false);
    // Both dial: each hears the other's beacon.
    while !(dialed && reached) {
        match swarm.select_next_some().await {
            SwarmEvent::Behaviour(node::Event::Lan(event)) => match event {
                Event::Connected {
                    folders, transport, ..
                } => {
                    assert_eq!(folders, [folder()]);
                    assert_eq!(transport, Transport::Quic);
                    dialed = true;
                }
                Event::Trouble { .. } | Event::DialFailed { .. } => panic!("{event:?}"),
                _ => {}
            },
            SwarmEvent::ConnectionEstablished { endpoint, .. } if endpoint.is_listener() => {
                reached = true;
            }
            _ => {}
        }
    }
    done.send(()).unwrap();
    let mut other = other;
    loop {
        tokio::select! {
            theirs = &mut other => return theirs.unwrap(),
            _ = swarm.select_next_some() => {}
        }
    }
}

fn find_each_other(test: &str, broadcast: bool, multicast: bool) {
    if !in_namespace(test) {
        return;
    }
    let by = Kind::Link {
        broadcast,
        multicast,
    };
    let (here_done, there_waits) = oneshot::channel();
    let (there_done, here_waits) = oneshot::channel();
    on_a_cable(
        move || run(finds_the_other(1, by, here_done, here_waits)),
        move || run(finds_the_other(2, by, there_done, there_waits)),
    );
}

#[test]
fn two_devices_find_each_other_by_broadcast() {
    find_each_other("two_devices_find_each_other_by_broadcast", true, false);
}

#[test]
fn two_devices_find_each_other_by_multicast_dns() {
    find_each_other("two_devices_find_each_other_by_multicast_dns", false, true);
}

#[test]
fn two_devices_find_each_other_by_both_carriers() {
    find_each_other("two_devices_find_each_other_by_both_carriers", true, true);
}

/// TM-31: the time asleep is what the boot time is ahead of the monotonic time.
#[test]
fn tm_31_the_time_asleep_is_how_far_the_boot_time_is_ahead() {
    const AHEAD: Duration = Duration::from_secs(5_000);
    // Before Linux 6 only a forked child is in the new time namespace.
    let flags = ["-UrTf", "--boottime", "5000"];
    if !in_own(
        "tm_31_the_time_asleep_is_how_far_the_boot_time_is_ahead",
        &flags,
        &["true"],
    ) {
        return;
    }
    let mut asleep = Parts::system(Box::new(|_| {})).asleep;
    let (first, second) = (asleep(), asleep());
    assert!(first >= AHEAD, "{first:?}");
    // The clocks run on together.
    assert!(second.abs_diff(first) < Duration::from_secs(1));
}

/// TM-22: a node as every program builds it is refused where the system does
/// not say how much memory the process uses.
#[test]
fn no_node_is_built_where_proc_is_hidden() {
    let hide = ["mount", "-t", "tmpfs", "none", "/proc"];
    let test = "no_node_is_built_where_proc_is_hidden";
    if !in_own(test, &["-Urm"], &hide) {
        return;
    }
    // A public test seed, never a real key (TM-6).
    let identity = Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([0xa3; 32]));
    let hidden = Command::new(hide[0]).args(&hide[1..]).status().unwrap();
    assert!(hidden.success());
    let refused = node::build(&identity, &Limits::default()).err();
    assert!(
        matches!(refused, Some(node::BuildError::MemoryUnreadable)),
        "{refused:?}"
    );
}
