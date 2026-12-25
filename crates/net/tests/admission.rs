// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Admission by source (TM-22's residuals (b) and (i)) on real sockets: one
//! host's connections take at most its share of the pending and established
//! slots, and another host gets in while they are held; and closing them frees
//! their slots, whether or not their peers read.
//!
//! Linux only: the tests' second and further hosts are 127.0.0.2 and up, which
//! Linux routes to loopback with no setup and macOS does not.

#![cfg(target_os = "linux")]
#![allow(
    unused_crate_dependencies,
    clippy::unwrap_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "integration tests link every dev-dependency; test code"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use futures::channel::mpsc;
use futures::{AsyncRead, AsyncWrite, AsyncWriteExt as _, StreamExt as _};
use libp2p_core::Multiaddr;
use libp2p_core::multiaddr::Protocol;
use libp2p_core::upgrade::{OutboundConnectionUpgrade as _, Version};
use libp2p_identity::PeerId;
use libp2p_swarm::{ConnectionError, ConnectionId, ListenError, SwarmEvent};
use licketysync_keys::device::Libp2pIdentity;
use licketysync_keys::secret::DeviceSeed;
use licketysync_net::admission::{Carrier, Class, Refused};
use licketysync_net::identity;
use licketysync_net::limits::Limits;
use licketysync_net::muxer;
use licketysync_net::node::{self, Swarm, dial_opts::DialOpts};
use multistream_select::dialer_select_proto;

/// Every wait's bound: a deadline, never a sleep.
const DEADLINE: Duration = Duration::from_secs(90);

/// The keys crate's fixed test seed `start, start + 1, …`: public, never a
/// real key (TM-6).
fn identity_of(start: u8) -> Libp2pIdentity {
    let seed: [u8; 32] = core::array::from_fn(|i| start.wrapping_add(i as u8));
    Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes(seed))
}

fn peer_of(start: u8) -> PeerId {
    identity::peer_id(&identity_of(start)).unwrap()
}

fn node_of(start: u8, limits: &Limits) -> Swarm {
    node::build(&identity_of(start), limits).unwrap()
}

async fn within<T>(what: &str, fut: impl core::future::Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, fut)
        .await
        .unwrap_or_else(|elapsed| panic!("{what}: not done within {DEADLINE:?} ({elapsed})"))
}

fn host(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, last)
}

fn tcp_on(ip: Ipv4Addr) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4(ip))
        .with(Protocol::Tcp(0))
}

fn quic_on(ip: Ipv4Addr) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4(ip))
        .with(Protocol::Udp(0))
        .with(Protocol::QuicV1)
}

/// Listens on `listen` and returns the address with its `/p2p/` part.
async fn listening(swarm: &mut Swarm, listen: Multiaddr) -> Multiaddr {
    swarm.listen_on(listen).unwrap();
    within("listen", async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                return address.with_p2p(*swarm.local_peer_id()).unwrap();
            }
        }
    })
    .await
}

fn tcp_port(addr: &Multiaddr) -> u16 {
    addr.iter()
        .find_map(|p| match p {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .unwrap()
}

/// What the listener saw.
#[derive(Debug)]
enum Seen {
    Pending,
    Established(PeerId),
    Refused(ListenError),
    Closed(PeerId),
}

/// Runs a listener until the test ends.
fn watch(mut swarm: Swarm) -> mpsc::UnboundedReceiver<Seen> {
    let (tx, rx) = mpsc::unbounded();
    tokio::spawn(async move {
        loop {
            let seen = match swarm.select_next_some().await {
                SwarmEvent::IncomingConnection { .. } => Seen::Pending,
                SwarmEvent::ConnectionEstablished { peer_id, .. } => Seen::Established(peer_id),
                SwarmEvent::IncomingConnectionError { error, .. } => Seen::Refused(error),
                SwarmEvent::ConnectionClosed { peer_id, .. } => Seen::Closed(peer_id),
                _ => continue,
            };
            if tx.unbounded_send(seen).is_err() {
                return;
            }
        }
    });
    rx
}

/// How an inbound connection ended up.
#[derive(Debug)]
enum Outcome {
    Established(PeerId),
    Refused(ListenError),
}

impl Outcome {
    fn established(self) -> PeerId {
        match self {
            Self::Established(peer) => peer,
            Self::Refused(error) => panic!("refused: {error:?}"),
        }
    }

    /// What the admission behaviour said, or a panic naming what came
    /// instead.
    fn refused_by_admission(self) -> Refused {
        match self {
            Self::Refused(ListenError::Denied { cause }) => *cause
                .downcast_ref::<Refused>()
                .unwrap_or_else(|| panic!("refused, but not by admission: {cause:?}")),
            other => panic!("not refused by admission: {other:?}"),
        }
    }
}

/// The next refusal or establishment the listener reports, skipping the
/// pending ones.
async fn outcome(seen: &mut mpsc::UnboundedReceiver<Seen>) -> Outcome {
    within("an outcome", async {
        loop {
            match seen.next().await.unwrap() {
                Seen::Established(peer) => return Outcome::Established(peer),
                Seen::Refused(error) => return Outcome::Refused(error),
                Seen::Pending | Seen::Closed(_) => {}
            }
        }
    })
    .await
}

/// A TCP connection from `from` to the listener's `port` that never speaks.
async fn idle_tcp(from: Ipv4Addr, port: u16) -> tokio::net::TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    // What it leaves unread soon fills it.
    socket.set_recv_buffer_size(4 * 1024).unwrap();
    socket.bind(SocketAddr::from((from, 0))).unwrap();
    within(
        "idle connect",
        socket.connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
    )
    .await
    .unwrap()
}

/// Dials `addr` once from a fresh node (identity `start`) listening on
/// `listen` and waits until the dialer reports the connection.
async fn connects_at_once(start: u8, listen: Option<Multiaddr>, addr: &Multiaddr) -> Swarm {
    let mut dialer = node_of(start, &patient());
    if let Some(listen) = listen {
        listening(&mut dialer, listen).await;
    }
    dialer
        .dial(
            DialOpts::peer_id(peer_of(0xa0))
                .addresses(vec![addr.clone()])
                .build(),
        )
        .unwrap();
    within("connect", async {
        loop {
            match dialer.select_next_some().await {
                SwarmEvent::ConnectionEstablished { .. } => break,
                SwarmEvent::OutgoingConnectionError { error, .. } => {
                    panic!("the first dial was refused: {error}")
                }
                _ => {}
            }
        }
    })
    .await;
    dialer
}

/// Limits under which no handshake ends and no idle or silent connection
/// closes before the test's [`DEADLINE`], however slowly it runs.
fn patient() -> Limits {
    Limits {
        first_stream_timeout: DEADLINE * 2,
        handshake_timeout: DEADLINE * 2,
        idle_timeout: DEADLINE * 2,
        ..Limits::default()
    }
}

/// TM-22's residual (b): one host's 32 TCP connections that never speak,
/// enough to fill every pending slot before, now hold 4; the rest are
/// refused at once, and another host's first dial connects while they stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_one_host_holds_4_pending_slots_and_another_connects_at_once() {
    let mut listener = node_of(0xa0, &patient());
    let addr = listening(&mut listener, tcp_on(Ipv4Addr::LOCALHOST)).await;
    let port = tcp_port(&addr);
    let mut seen = watch(listener);

    let mut idle = Vec::new();
    for _ in 0..32 {
        idle.push(idle_tcp(host(2), port).await);
    }
    for _ in 0..28 {
        assert_eq!(
            outcome(&mut seen).await.refused_by_admission(),
            Refused::PendingPerSource { limit: 4 }
        );
    }

    let _dialer = connects_at_once(0xb0, None, &addr).await;
    assert_eq!(outcome(&mut seen).await.established(), peer_of(0xb0));
    drop(idle);
}

/// TM-22's residual (b), across sources: 8 LAN hosts fill the LAN's TCP
/// budget, a ninth is refused, and a QUIC dial from the LAN still connects at
/// once, its budget its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_full_lan_budget_leaves_quic_its_own() {
    let mut listener = node_of(0xa0, &patient());
    let tcp = listening(&mut listener, tcp_on(Ipv4Addr::LOCALHOST)).await;
    let quic = listening(&mut listener, quic_on(Ipv4Addr::LOCALHOST)).await;
    let port = tcp_port(&tcp);
    let mut seen = watch(listener);

    let mut idle = Vec::new();
    for last in 2..=10 {
        idle.push(idle_tcp(host(last), port).await);
    }
    assert_eq!(
        outcome(&mut seen).await.refused_by_admission(),
        Refused::PendingPerBudget {
            class: Class::Lan,
            carrier: Carrier::Tcp,
            limit: 8
        }
    );

    let _dialer = connects_at_once(0xb0, Some(quic_on(Ipv4Addr::LOCALHOST)), &quic).await;
    assert_eq!(outcome(&mut seen).await.established(), peer_of(0xb0));
    drop(idle);
}

/// Runs a dialer until the test ends; a message on the channel it returns
/// makes it close its connections to the listener (identity 0xa0).
fn drive(mut swarm: Swarm) -> (tokio::task::JoinHandle<()>, mpsc::UnboundedSender<()>) {
    let (tx, mut rx) = mpsc::unbounded();
    let task = tokio::spawn(async move {
        loop {
            futures::select! {
                _ = swarm.select_next_some() => {}
                close = rx.next() => {
                    if close.is_some() {
                        let _ = swarm.disconnect_peer_id(peer_of(0xa0));
                    }
                }
            }
        }
    });
    (task, tx)
}

/// TM-22's residual (i): over QUIC, five identities on one host finish their
/// handshakes; four are kept, the fifth is refused, and another host still
/// connects; once one of the four closes, the host gets its slot back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_one_host_holds_4_established_slots_and_another_connects() {
    // Patient on both sides, so that no connection closes as idle before the
    // fifth arrives.
    let mut listener = node_of(0xa0, &patient());
    let addr = listening(&mut listener, quic_on(Ipv4Addr::LOCALHOST)).await;
    let mut seen = watch(listener);

    let mut held = Vec::new();
    for start in 0xb0..0xb5u8 {
        let mut dialer = node_of(start, &patient());
        listening(&mut dialer, quic_on(host(2))).await;
        dialer
            .dial(
                DialOpts::peer_id(peer_of(0xa0))
                    .addresses(vec![addr.clone()])
                    .build(),
            )
            .unwrap();
        held.push(drive(dialer));
        let outcome = outcome(&mut seen).await;
        if start < 0xb4 {
            assert_eq!(outcome.established(), peer_of(start));
        } else {
            assert_eq!(
                outcome.refused_by_admission(),
                Refused::EstablishedPerSource { limit: 4 }
            );
        }
    }

    let _dialer = connects_at_once(0xc0, Some(quic_on(host(3))), &addr).await;
    assert_eq!(outcome(&mut seen).await.established(), peer_of(0xc0));

    // The first of the four closes its connection; the host's next dial is
    // admitted to the slot it freed.
    held.first().unwrap().1.unbounded_send(()).unwrap();
    within("the first closes", async {
        while !matches!(seen.next().await, Some(Seen::Closed(peer)) if peer == peer_of(0xb0)) {}
    })
    .await;
    let _again = connects_at_once(0xb5, Some(quic_on(host(2))), &addr).await;
    assert_eq!(outcome(&mut seen).await.established(), peer_of(0xb5));
    for (dialer, _) in held {
        dialer.abort();
    }
}

/// A TCP connection from `from`, by identity `start`, on which the listener
/// speaks yamux: the bytes beneath it, encrypted.
async fn raw_yamux(
    from: Ipv4Addr,
    port: u16,
    start: u8,
) -> impl AsyncRead + AsyncWrite + Send + Unpin {
    let tcp = libp2p_tcp::tokio::TcpStream(idle_tcp(from, port).await);
    let (_, tcp) = dialer_select_proto(tcp, ["/tls/1.0.0"], Version::V1)
        .await
        .unwrap();
    let key = identity::keypair(&identity_of(start)).unwrap();
    let (_, tls) = libp2p_tls::Config::new(&key)
        .unwrap()
        .upgrade_outbound(tcp, "/tls/1.0.0")
        .await
        .unwrap();
    let (_, io) = dialer_select_proto(tls, [muxer::PROTOCOL], Version::V1)
        .await
        .unwrap();
    io
}

/// How long the listener takes nothing more before it counts as stuck on
/// answers it cannot send.
const STUCK: Duration = Duration::from_secs(5);

/// `n` yamux pings: version 0, a ping, SYN, stream 0, id 0.
fn pings(n: usize) -> Vec<u8> {
    [0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0].repeat(n)
}

/// Sends yamux pings and reads none of the answers, until the listener takes
/// no more; then returns the connection, still open.
async fn deaf<T: AsyncWrite + Unpin>(mut io: T) -> T {
    let pings = pings(1_000);
    while let Ok(sent) = tokio::time::timeout(STUCK, io.write_all(&pings)).await {
        sent.unwrap();
    }
    io
}

/// TM-22 (i): strangers from enough hosts hold 6 of the LAN's slots and no
/// more, whatever the transport; once one of them proves a key, which the
/// service tells, another peer gets in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_on_the_lan_hold_6_slots_until_one_proves_a_key() {
    let mut listener = node_of(0xa0, &patient());
    let addr = listening(&mut listener, tcp_on(Ipv4Addr::LOCALHOST)).await;
    let port = tcp_port(&addr);
    let mut held = Vec::new();
    for n in 1..=6 {
        held.push(let_in(&mut listener, port, n).await);
    }
    let refused = tokio::spawn(raw_yamux(host(20), port, 0x70));
    let error = within("a refusal", async {
        loop {
            if let SwarmEvent::IncomingConnectionError { error, .. } =
                listener.select_next_some().await
            {
                return error;
            }
        }
    })
    .await;
    let ListenError::Denied { cause } = error else {
        panic!("not refused by a limit: {error:?}");
    };
    assert_eq!(
        cause.downcast_ref::<Refused>(),
        Some(&Refused::UnprovedPerClass {
            class: Class::Lan,
            limit: 6
        })
    );
    refused.abort();
    let (first, _) = held.first().unwrap();
    assert!(listener.behaviour_mut().proved(*first));
    held.push(let_in(&mut listener, port, 7).await);
}

/// Has the peer with identity `n` connect from a host of its own.
async fn let_in(
    listener: &mut Swarm,
    port: u16,
    n: u8,
) -> (
    ConnectionId,
    impl AsyncRead + AsyncWrite + Send + Unpin + use<>,
) {
    let peer = tokio::spawn(raw_yamux(host(1 + n), port, n));
    let id = within("a peer", async {
        loop {
            match listener.select_next_some().await {
                SwarmEvent::ConnectionEstablished { connection_id, .. } => return connection_id,
                SwarmEvent::IncomingConnectionError { error, .. } => {
                    panic!("{n} refused: {error:?}")
                }
                _ => {}
            }
        }
    })
    .await;
    (id, peer.await.unwrap())
}

/// TM-22 (i): streams whose negotiation fails, or never ends, do not keep a
/// connection past the time its peer has for a sync stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_streams_that_agree_on_no_protocol_do_not_keep_a_connection() {
    let limits = Limits {
        first_stream_timeout: Duration::from_secs(2),
        negotiation_timeout: DEADLINE * 2,
        ..patient()
    };
    let mut listener = node_of(0xa0, &limits);
    let addr = listening(&mut listener, tcp_on(Ipv4Addr::LOCALHOST)).await;
    let (id, mut io) = let_in(&mut listener, tcp_port(&addr), 1).await;
    let peer = tokio::spawn(async move {
        // Data that opens stream 1 with a line that is no protocol, then
        // stream 3 with nothing.
        let fails = [0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 3, 2, b'?', b'\n'];
        let stalls = [0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 0];
        io.write_all(&fails).await.unwrap();
        io.write_all(&stalls).await.unwrap();
        io.flush().await.unwrap();
        io
    });
    within("the close", async {
        loop {
            if let SwarmEvent::ConnectionClosed { connection_id, .. } =
                listener.select_next_some().await
            {
                return assert_eq!(connection_id, id);
            }
        }
    })
    .await;
    peer.await.unwrap();
}

/// TM-22's residual (i): peers that do not read hold every inbound slot, and
/// all of them are free soon after the listener closes the connections,
/// though what it had to send was never taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_closing_frees_the_slots_of_peers_that_do_not_read() {
    // Every slot, though no peer here proves a key.
    let limits = Limits {
        max_unproved_incoming_per_class: patient().max_established_incoming,
        ..patient()
    };
    let slots = u8::try_from(limits.max_established_incoming).unwrap();
    let per_source = u8::try_from(limits.max_established_incoming_per_source).unwrap();
    let mut listener = node_of(0xa0, &limits);
    let addr = listening(&mut listener, tcp_on(Ipv4Addr::LOCALHOST)).await;
    let port = tcp_port(&addr);

    let mut ids = Vec::new();
    let mut peers = Vec::new();
    for n in 0..slots {
        let peer = tokio::spawn(raw_yamux(host(2 + n / per_source), port, n));
        let id = within("a peer", async {
            loop {
                match listener.select_next_some().await {
                    SwarmEvent::ConnectionEstablished { connection_id, .. } => {
                        return connection_id;
                    }
                    SwarmEvent::IncomingConnectionError { error, .. } => {
                        panic!("refused: {error:?}")
                    }
                    _ => {}
                }
            }
        });
        ids.push(id.await);
        peers.push(tokio::spawn(deaf(peer.await.unwrap())));
    }
    // Held to the test's end.
    let mut held = Vec::new();
    for peer in peers {
        held.push(within("a listener that takes no more", peer).await.unwrap());
    }
    let established = |listener: &Swarm| {
        let info = listener.network_info();
        info.connection_counters().num_established_incoming()
    };
    assert_eq!(established(&listener), limits.max_established_incoming);

    for id in &ids {
        assert!(listener.close_connection(*id));
    }
    within("every close", async {
        while established(&listener) > 0 {
            if let SwarmEvent::ConnectionClosed { cause, .. } = listener.select_next_some().await {
                let Some(ConnectionError::IO(error)) = cause else {
                    panic!("closed, but not at the limit: {cause:?}");
                };
                assert!(error.to_string().contains("not closed within"), "{error}");
            }
        }
    })
    .await;

    // Newcomers, one from a source that held its share.
    let mut seen = watch(listener);
    let _dialer = connects_at_once(0xb0, None, &addr).await;
    assert_eq!(outcome(&mut seen).await.established(), peer_of(0xb0));
    let _io = raw_yamux(host(2), port, 0xc0).await;
    assert_eq!(outcome(&mut seen).await.established(), peer_of(0xc0));
    drop(held);
}

/// The bytes the system has yet to send to `peer` from `port`, and those it
/// has received and nobody has read, if it still keeps that socket.
fn queued(port: u16, peer: Ipv4Addr) -> Option<(u64, u64)> {
    let ours = format!(":{port:04X}");
    let peer = format!("{:08X}:", u32::from_ne_bytes(peer.octets()));
    let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
    // The columns: a number, the two addresses, the state, the queues.
    table.lines().find_map(|line| {
        let mut columns = line.split_whitespace().skip(1);
        let (from, to) = (columns.next()?, columns.next()?);
        let (send, receive) = columns.nth(1)?.split_once(':')?;
        let bytes = |hex| u64::from_str_radix(hex, 16).unwrap();
        (from.ends_with(&ours) && to.starts_with(&peer)).then(|| (bytes(send), bytes(receive)))
    })
}

/// TM-22's residual (i): a peer that does not read, but leaves room in the
/// system's buffer, lets the close end well; and the system does not go on
/// keeping, for minutes, what was sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_the_system_does_not_keep_what_a_closed_peer_never_reads() {
    let mut listener = node_of(0xa0, &patient());
    let addr = listening(&mut listener, tcp_on(Ipv4Addr::LOCALHOST)).await;
    let port = tcp_port(&addr);
    let peer = tokio::spawn(raw_yamux(host(2), port, 0xb0));
    let id = within("the peer", async {
        loop {
            if let SwarmEvent::ConnectionEstablished { connection_id, .. } =
                listener.select_next_some().await
            {
                return connection_id;
            }
        }
    })
    .await;
    let mut peer = peer.await.unwrap();
    peer.write_all(&pings(2_000)).await.unwrap();
    peer.flush().await.unwrap();

    let mut look = tokio::time::interval(Duration::from_millis(50));
    // More than the peer's buffer still takes; and all of the pings read, as
    // unread bytes would have the system reset the connection by itself.
    within("the pings to be read and answered", async {
        while queued(port, host(2)).is_none_or(|(send, receive)| send < 8 * 1024 || receive > 0) {
            look.tick().await;
        }
    })
    .await;
    assert!(listener.close_connection(id));
    within("the close", async {
        loop {
            if let SwarmEvent::ConnectionClosed { cause, .. } = listener.select_next_some().await {
                assert!(cause.is_none(), "{cause:?}");
                return;
            }
        }
    })
    .await;
    within("the system to give up", async {
        while queued(port, host(2)).is_some() {
            look.tick().await;
        }
    })
    .await;
    drop(peer);
}
