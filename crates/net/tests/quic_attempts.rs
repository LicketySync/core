// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What an attempt at a QUIC connection may cost a node (TM-22 (a) and
//! (b)), on real sockets.
//!
//! - `quic_flood_of_unvalidated_attempts_costs_a_retry_each`
//! - `quic_a_peer_connects_while_attempts_flood_in`
//! - `quic_handshake_timeout_comes_from_the_limits`
//! - `quic_link_local_source_is_refused_unheard`
//! - `quic_one_host_holds_4_pending_slots_and_the_next_is_refused_before_tls`
//!
//! Linux only: the tests' further hosts are 127.0.0.2 and up, which Linux
//! routes to loopback with no setup and macOS does not.

#![cfg(target_os = "linux")]
#![allow(
    unused_crate_dependencies,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "integration tests link every dev-dependency; test code"
)]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures::StreamExt as _;
use libp2p_core::Multiaddr;
use libp2p_core::multiaddr::Protocol;
use libp2p_identity::PeerId;
use libp2p_swarm::{ListenError, SwarmEvent};
use licketysync_keys::device::Libp2pIdentity;
use licketysync_keys::secret::DeviceSeed;
use licketysync_net::admission::Refused;
use licketysync_net::identity;
use licketysync_net::limits::Limits;
use licketysync_net::node::{self, Swarm, dial_opts::DialOpts};
use quinn::crypto::rustls::QuicClientConfig;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// Every wait's bound: a deadline, never a sleep.
const DEADLINE: Duration = Duration::from_secs(60);

/// The attempts of the flood tests.
const ATTEMPTS: usize = 1_000;

/// The keys crate's fixed test seed `start, start + 1, …`: public, never a
/// real key (TM-6).
fn identity_of(start: u8) -> Libp2pIdentity {
    let seed: [u8; 32] = core::array::from_fn(|i| start.wrapping_add(i as u8));
    Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes(seed))
}

fn peer_of(start: u8) -> PeerId {
    identity::peer_id(&identity_of(start)).unwrap()
}

/// Limits under which no handshake ends before the test's deadline.
fn patient() -> Limits {
    Limits {
        handshake_timeout: DEADLINE * 2,
        idle_timeout: DEADLINE * 2,
        ..Limits::default()
    }
}

async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, fut)
        .await
        .unwrap_or_else(|elapsed| panic!("{what}: not done within {DEADLINE:?} ({elapsed})"))
}

/// A node listening over QUIC on `ip`, and its socket address.
async fn node_on(start: u8, ip: impl Into<IpAddr>) -> (Swarm, SocketAddr) {
    node_with(start, ip, &patient()).await
}

async fn node_with(start: u8, ip: impl Into<IpAddr>, limits: &Limits) -> (Swarm, SocketAddr) {
    let ip = ip.into();
    let mut swarm = node::build(&identity_of(start), limits).unwrap();
    swarm.listen_on(quic(SocketAddr::from((ip, 0)))).unwrap();
    let port = within("listen", async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                return address
                    .iter()
                    .find_map(|p| match p {
                        Protocol::Udp(port) => Some(port),
                        _ => None,
                    })
                    .unwrap();
            }
        }
    })
    .await;
    (swarm, SocketAddr::from((ip, port)))
}

fn quic(address: SocketAddr) -> Multiaddr {
    Multiaddr::from(address.ip())
        .with(Protocol::Udp(address.port()))
        .with(Protocol::QuicV1)
}

/// What the node under attack reported.
#[derive(Debug)]
enum Seen {
    Pending,
    Established(PeerId),
    Refused(ListenError),
}

/// Runs a node until the test ends.
fn watch(mut swarm: Swarm) -> mpsc::UnboundedReceiver<Seen> {
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let seen = match swarm.select_next_some().await {
                SwarmEvent::IncomingConnection { .. } => Seen::Pending,
                SwarmEvent::ConnectionEstablished { peer_id, .. } => Seen::Established(peer_id),
                SwarmEvent::IncomingConnectionError { error, .. } => Seen::Refused(error),
                _ => continue,
            };
            if tx.send(seen).is_err() {
                return;
            }
        }
    });
    rx
}

/// Dials `node` once, from a node of its own on `ip`, and returns that node
/// once it is connected.
async fn connects(start: u8, ip: Ipv4Addr, node: SocketAddr) -> Swarm {
    let (mut dialer, _) = node_on(start, ip).await;
    dialer
        .dial(
            DialOpts::peer_id(peer_of(0xa0))
                .addresses(vec![quic(node)])
                .build(),
        )
        .unwrap();
    within("connect", async {
        loop {
            match dialer.select_next_some().await {
                SwarmEvent::ConnectionEstablished { .. } => return,
                SwarmEvent::OutgoingConnectionError { error, .. } => {
                    panic!("the dial failed: {error}")
                }
                _ => {}
            }
        }
    })
    .await;
    dialer
}

/// A raw quinn dialer on `ip` with a libp2p certificate.
fn raw_dialer(ip: impl Into<IpAddr>) -> quinn::Endpoint {
    let key = identity::keypair(&identity_of(0xb0)).unwrap();
    let tls = libp2p_tls::make_client_config(&key, None).unwrap();
    let tls = QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client(SocketAddr::new(ip.into(), 0)).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(tls)));
    endpoint
}

/// The type bits of a QUIC version 1 long header, 0 for an Initial and 3 for
/// a Retry (RFC 9000, 17.2), or `None` for a short one.
fn long_type(packet: &[u8]) -> Option<u8> {
    (packet[0] & 0x80 != 0).then_some((packet[0] >> 4) & 3)
}

const INITIAL: Option<u8> = Some(0);
const RETRY: Option<u8> = Some(3);

/// `count` first packets, each of another connection, as a quinn dialer sends
/// them to a socket that never answers.
async fn first_packets(count: usize) -> Vec<Vec<u8>> {
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let to = silent.local_addr().unwrap();
    let dialer = raw_dialer(Ipv4Addr::LOCALHOST);
    let mut seen = HashSet::new();
    let mut packets = Vec::new();
    let mut buf = vec![0; 65_536];
    while packets.len() < count {
        let dial = dialer.connect(to, "l").unwrap();
        loop {
            let len = within("a first packet", silent.recv(&mut buf))
                .await
                .unwrap();
            let packet = &buf[..len];
            // The destination connection ID, after the flags and the version.
            let id = packet[6..6 + usize::from(packet[5])].to_vec();
            if long_type(packet) == INITIAL && len >= 1_200 && seen.insert(id) {
                packets.push(packet.to_vec());
                break;
            }
        }
        drop(dial);
    }
    packets
}

/// TM-22 (a): an attempt from an address that never answers, as a
/// forged one does not, gets one Retry, smaller than itself, and is
/// forgotten: the swarm hears of none, no handshake is begun (its packets
/// would be Initials of 1 200 bytes), and a thousand leave no memory behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_flood_of_unvalidated_attempts_costs_a_retry_each() {
    let packets = first_packets(ATTEMPTS).await;
    let (node, address) = node_on(0xa0, Ipv4Addr::LOCALHOST).await;
    let mut seen = watch(node);

    let before = memory_stats::memory_stats().unwrap().physical_mem;
    let mut buf = vec![0; 65_536];
    // As many at once as the node lets wait, half of it to be sure of each.
    for (batch, packets) in packets.chunks(32).enumerate() {
        let from = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2 + batch as u8), 0))
            .await
            .unwrap();
        for packet in packets {
            from.send_to(packet, address).await.unwrap();
        }
        for _ in packets {
            let len = within("an answer", from.recv(&mut buf)).await.unwrap();
            assert_eq!(long_type(&buf[..len]), RETRY, "{len} bytes");
            assert!(len < 200, "a Retry of {len} bytes");
        }
        // Nothing more has come for them.
        assert!(from.try_recv(&mut buf).is_err());
    }
    let after = memory_stats::memory_stats().unwrap().physical_mem;
    assert!(
        after.saturating_sub(before) < 16 << 20,
        "{ATTEMPTS} attempts left {} bytes",
        after - before
    );

    // The first thing the swarm hears of is a peer that answers its Retry.
    let _dialer = connects(0xc0, Ipv4Addr::LOCALHOST, address).await;
    assert!(matches!(
        within("pending", seen.recv()).await,
        Some(Seen::Pending)
    ));
    match within("established", seen.recv()).await {
        Some(Seen::Established(peer)) => assert_eq!(peer, peer_of(0xc0)),
        other => panic!("{other:?}"),
    }
}

/// The next thing the node reports but for refusals. A refused dial's hello
/// takes two packets, and the second may arrive after the first was refused,
/// at any later time, and is refused too.
async fn next_but_refusals(what: &str, seen: &mut mpsc::UnboundedReceiver<Seen>) -> Seen {
    loop {
        match within(what, seen.recv()).await.unwrap() {
            Seen::Refused(ListenError::Denied { .. }) => {}
            next => return next,
        }
    }
}

/// While attempts that never bring a token back arrive as fast as they are
/// answered, 32 at a time, a peer's first dial connects. (A flood that fills
/// the socket's queue loses the peer's packets too: TM-22 (a)'s residual.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_a_peer_connects_while_attempts_flood_in() {
    let packets = first_packets(ATTEMPTS).await;
    let (node, address) = node_on(0xa0, Ipv4Addr::LOCALHOST).await;
    let _seen = watch(node);

    let sent = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let flood = tokio::spawn({
        let (sent, done) = (Arc::clone(&sent), Arc::clone(&done));
        async move {
            let from = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
                .await
                .unwrap();
            let mut buf = vec![0; 65_536];
            for (count, packet) in packets.iter().cycle().enumerate() {
                if done.load(Ordering::Relaxed) {
                    return;
                }
                if count >= 32 {
                    within("an answer", from.recv(&mut buf)).await.unwrap();
                }
                from.send_to(packet, address).await.unwrap();
                sent.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    within("the flood", async {
        while sent.load(Ordering::Relaxed) < ATTEMPTS {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let _dialer = connects(0xc0, Ipv4Addr::LOCALHOST, address).await;
    done.store(true, Ordering::Relaxed);
    flood.await.unwrap();
}

/// This machine's IPv6 link-local addresses that are ready for use, each with
/// its interface as the scope.
fn link_local() -> Vec<SocketAddrV6> {
    /// `IFA_F_DADFAILED` and `IFA_F_TENTATIVE`.
    const NOT_READY: u32 = 0x08 | 0x40;
    let table = std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
    let hex = |text| u32::from_str_radix(text, 16).unwrap();
    table
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let ip = Ipv6Addr::from(u128::from_str_radix(fields[0], 16).unwrap());
            (ip.is_unicast_link_local() && hex(fields[4]) & NOT_READY == 0)
                .then(|| SocketAddrV6::new(ip, 0, 0, hex(fields[1])))
        })
        .collect()
}

/// TM-22 (a)'s stated residual: no Retry's token matches a link-local source,
/// so its dial ends there and the swarm hears nothing. When this fails, quinn
/// or `net` has learnt to validate them: say so in the threat model and
/// `protocol.md` 3.7. Checks nothing on a machine without such an address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_link_local_source_is_refused_unheard() {
    let Some(mut to) = link_local().first().copied() else {
        return;
    };
    let (node, address) = node_on(0xa0, Ipv6Addr::UNSPECIFIED).await;
    let mut seen = watch(node);
    to.set_port(address.port());
    let dialer = raw_dialer(Ipv6Addr::UNSPECIFIED);
    match within("the dial", dialer.connect(to.into(), "l").unwrap()).await {
        Err(quinn::ConnectionError::ConnectionClosed(close)) => {
            assert_eq!(close.error_code, quinn::TransportErrorCode::INVALID_TOKEN);
        }
        other => panic!("{other:?}"),
    }
    assert!(seen.try_recv().is_err());
}

/// Carries a dialer's packets to `node` from `host`, and to the dialer only
/// what `passes` lets through. Returns where to dial.
async fn relay(host: Ipv4Addr, node: SocketAddr, passes: fn(&[u8]) -> bool) -> SocketAddr {
    let near = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let far = UdpSocket::bind((host, 0)).await.unwrap();
    far.connect(node).await.unwrap();
    let address = near.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut out, mut back) = (vec![0; 65_536], vec![0; 65_536]);
        let mut dialer = None;
        loop {
            tokio::select! {
                got = near.recv_from(&mut out) => {
                    let (len, from) = got.unwrap();
                    dialer = Some(from);
                    let _ = far.send(&out[..len]).await;
                }
                got = far.recv(&mut back) => {
                    let Ok(len) = got else { continue };
                    if let (Some(dialer), true) = (dialer, passes(&back[..len])) {
                        let _ = near.send_to(&back[..len], dialer).await;
                    }
                }
            }
        }
    });
    address
}

/// TM-22 (b): a dialer that answers the Retry and then never hears the node
/// again is given up when the limits say so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_handshake_timeout_comes_from_the_limits() {
    let limits = Limits {
        handshake_timeout: Duration::from_secs(1),
        ..Limits::default()
    };
    let (node, address) = node_with(0xa0, Ipv4Addr::LOCALHOST, &limits).await;
    let mut seen = watch(node);
    let host = Ipv4Addr::new(127, 0, 0, 2);
    let through = relay(host, address, |packet| long_type(packet) == RETRY).await;
    let begun = Instant::now();
    let dial = raw_dialer(Ipv4Addr::LOCALHOST)
        .connect(through, "l")
        .unwrap();
    assert!(matches!(
        within("pending", seen.recv()).await,
        Some(Seen::Pending)
    ));
    match within("given up", seen.recv()).await {
        Some(Seen::Refused(ListenError::Transport(e))) => {
            assert!(format!("{e:?}").contains("HandshakeTimedOut"), "{e:?}");
        }
        other => panic!("{other:?}"),
    }
    // The default is 5 s.
    let waited = begun.elapsed();
    assert!(
        waited >= limits.handshake_timeout && waited < Duration::from_secs(5),
        "given up after {waited:?}"
    );
    drop(dial);
}

/// TM-22's residual (b) on QUIC: a host whose dialers answer the Retry and
/// then never hear the node again holds 4 pending slots; its fifth dial is
/// refused, before any TLS work, as QUIC's own refusal shows; and another
/// host's first dial connects while the four stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_one_host_holds_4_pending_slots_and_the_next_is_refused_before_tls() {
    let (node, address) = node_on(0xa0, Ipv4Addr::LOCALHOST).await;
    let mut seen = watch(node);
    let host = Ipv4Addr::new(127, 0, 0, 2);
    let dialer = raw_dialer(Ipv4Addr::LOCALHOST);

    let mut held = Vec::new();
    for _ in 0..4 {
        let through = relay(host, address, |packet| long_type(packet) == RETRY).await;
        held.push(dialer.connect(through, "l").unwrap());
        assert!(matches!(
            within("pending", seen.recv()).await,
            Some(Seen::Pending)
        ));
    }

    let through = relay(host, address, |_| true).await;
    let refused = within("the fifth", dialer.connect(through, "l").unwrap()).await;
    match refused {
        Err(quinn::ConnectionError::ConnectionClosed(close)) => assert_eq!(
            close.error_code,
            quinn::TransportErrorCode::CONNECTION_REFUSED
        ),
        other => panic!("{other:?}"),
    }
    match within("refused", seen.recv()).await {
        Some(Seen::Refused(ListenError::Denied { cause })) => assert_eq!(
            cause.downcast_ref::<Refused>(),
            Some(&Refused::PendingPerSource { limit: 4 })
        ),
        other => panic!("{other:?}"),
    }

    let _dialer = connects(0xc0, Ipv4Addr::new(127, 0, 0, 3), address).await;
    let next = next_but_refusals("pending", &mut seen).await;
    assert!(matches!(next, Seen::Pending), "{next:?}");
    match next_but_refusals("established", &mut seen).await {
        Seen::Established(peer) => assert_eq!(peer, peer_of(0xc0)),
        other => panic!("{other:?}"),
    }
    drop(held);
}
