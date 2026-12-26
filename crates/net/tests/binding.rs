// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The channel binding of real connections over QUIC and TCP on 127.0.0.1
//! (`protocol.md` 3.3, TM-33), and that no TLS session is resumed. The peers of
//! some are written here on rustls and quinn alone, so that the binding is
//! compared with one that `net` did not compute. No test sleeps.

#![allow(
    unused_crate_dependencies,
    clippy::unwrap_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "integration tests link every dev-dependency; test code"
)]

use std::future::poll_fn;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures::channel::mpsc;
use futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt as _};
use futures_rustls::{TlsAcceptor, TlsConnector};
use libp2p_core::Multiaddr;
use libp2p_core::multiaddr::Protocol;
use libp2p_core::muxing::{StreamMuxer as _, StreamMuxerExt as _};
use libp2p_core::upgrade::{InboundConnectionUpgrade as _, OutboundConnectionUpgrade as _};
use libp2p_identity::PeerId;
use libp2p_swarm::{Stream, SwarmEvent};
use licketysync_keys::device::Libp2pIdentity;
use licketysync_keys::secret::DeviceSeed;
use licketysync_net::limits::Limits;
use licketysync_net::node::{self, Event, Swarm, dial_opts::DialOpts};
use licketysync_net::{identity, muxer, sync};
use licketysync_protocol::channel::Channel;
use multistream_select::{Version, dialer_select_proto, listener_select_proto};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::ServerName;
use rustls::server::{ServerSessionMemoryCache, StoresServerSessions};
use rustls::{ClientConfig, ServerConfig};
use tickets::Tickets;

mod tickets;

/// A deadline for a loaded machine, not a sleep.
const DEADLINE: Duration = Duration::from_secs(60);

/// The label of `protocol.md` 3.3, written out.
const LABEL: &[u8] = b"licketysync/v1/handshake/channel-binding";

/// What the opener of a stream sends to agree on the sync protocol, and what
/// the other side answers: multistream-select's header and the name, each a
/// line behind its length.
const SYNC: &[u8] = b"\x13/multistream/1.0.0\n\x16/licketysync/sync/0.1\n";

#[derive(Clone, Copy, Debug)]
enum Kind {
    Quic,
    Tcp,
}

/// The device of the public test seed `[byte; 32]`, never a real key (TM-6).
fn identity_of(byte: u8) -> Libp2pIdentity {
    Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([byte; 32]))
}

fn key_of(byte: u8) -> libp2p_identity::Keypair {
    identity::keypair(&identity_of(byte)).unwrap()
}

fn peer_of(byte: u8) -> PeerId {
    key_of(byte).public().to_peer_id()
}

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("{what}: not done within {DEADLINE:?}"))
}

fn address(kind: Kind, at: SocketAddr) -> Multiaddr {
    let ip = Multiaddr::from(at.ip());
    match kind {
        Kind::Quic => ip.with(Protocol::Udp(at.port())).with(Protocol::QuicV1),
        Kind::Tcp => ip.with(Protocol::Tcp(at.port())),
    }
}

fn socket_of(address: &Multiaddr) -> SocketAddr {
    let port = address.iter().find_map(|part| match part {
        Protocol::Udp(port) | Protocol::Tcp(port) => Some(port),
        _ => None,
    });
    (Ipv4Addr::LOCALHOST, port.unwrap()).into()
}

/// A node that listens on loopback, and where. A dialing node does too, so that
/// its QUIC dials leave from there.
async fn node_on(byte: u8, kind: Kind) -> (Swarm, Multiaddr) {
    let mut swarm = node::build(&identity_of(byte), &Limits::default()).unwrap();
    let any = address(kind, (Ipv4Addr::LOCALHOST, 0).into());
    swarm.listen_on(any).unwrap();
    let address = within("listen", async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                return address;
            }
        }
    })
    .await;
    (swarm, address)
}

/// Runs a listening node, and gives the channel and the stream of every stream
/// it accepts.
fn accepts(mut swarm: Swarm) -> mpsc::UnboundedReceiver<(Channel, Stream)> {
    let (tell, told) = mpsc::unbounded();
    tokio::spawn(async move {
        while !tell.is_closed() {
            if let SwarmEvent::Behaviour(Event::Sync(sync::Event::Accepted {
                channel,
                stream,
                ..
            })) = swarm.select_next_some().await
            {
                let _ = tell.unbounded_send((channel, stream));
            }
        }
    });
    told
}

/// Dials `address` and opens the sync stream: its channel, once both ends have
/// agreed on the protocol.
async fn dial(dialer: &mut Swarm, peer: PeerId, address: &Multiaddr) -> (Channel, Stream) {
    let condition = node::dial_opts::PeerCondition::Always;
    let mut dial = DialOpts::peer_id(peer)
        .addresses(vec![address.clone()])
        .condition(condition);
    if address.iter().any(|part| matches!(part, Protocol::Tcp(_))) {
        // Windows refuses a second connection between the same two ports.
        dial = dial.allocate_new_port();
    }
    dialer.dial(dial.build()).unwrap();
    within("dial", async {
        loop {
            match dialer.select_next_some().await {
                SwarmEvent::ConnectionEstablished { connection_id, .. } => {
                    dialer.behaviour_mut().sync().open(peer, connection_id);
                }
                SwarmEvent::Behaviour(Event::Sync(event)) => match event {
                    sync::Event::Opened {
                        channel, stream, ..
                    } => return (channel, stream),
                    event => panic!("{event:?}"),
                },
                SwarmEvent::OutgoingConnectionError { error, .. } => panic!("{error}"),
                _ => {}
            }
        }
    })
    .await
}

/// Both ends of a connection have the same 32 bytes and another connection has
/// others, though it is between the same two devices and, on QUIC, the same two
/// sockets.
async fn both_ends_agree_and_connections_differ(kind: Kind) {
    let (listener, address) = node_on(0xa0, kind).await;
    let mut accepted = accepts(listener);
    let (mut dialer, _) = node_on(0xb0, kind).await;

    let mut seen: Vec<(Channel, Stream, Stream)> = Vec::new();
    for _ in 0..2 {
        let (here, stream) = dial(&mut dialer, peer_of(0xa0), &address).await;
        let (there, other) = within("accept", accepted.next()).await.unwrap();
        assert_eq!(here.kind(), "tls-exporter");
        // Not `assert_eq`, which would show only the kinds.
        assert!(here == there, "the two ends of one connection differ");
        assert!(here != Channel::TlsExporter([0; 32]), "no binding was read");
        for (before, ..) in &seen {
            assert!(here != *before, "two connections have one binding");
        }
        // Both connections stay open.
        seen.push((here, stream, other));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_both_ends_have_one_binding_and_each_connection_its_own() {
    both_ends_agree_and_connections_differ(Kind::Quic).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_both_ends_have_one_binding_and_each_connection_its_own() {
    both_ends_agree_and_connections_differ(Kind::Tcp).await;
}

/// TM-33: someone who has both devices' identities and sits between them, with
/// a session to each, has two bindings, so the proofs of the one do not verify
/// for the other (the protocol crate's vectors show that they are refused).
async fn a_forger_of_both_identities_has_two_bindings(kind: Kind) {
    let (honest, address) = node_on(0xa0, kind).await;
    let mut honest = accepts(honest);
    let (mut caller, _) = node_on(0xb0, kind).await;
    // The forger: to the caller it is 0xa0, to the listener 0xb0.
    let (as_listener, forged) = node_on(0xa0, kind).await;
    let _as_listener = accepts(as_listener);
    let (mut as_caller, _) = node_on(0xb0, kind).await;

    let (dialed, _one) = dial(&mut caller, peer_of(0xa0), &forged).await;
    let (_, _two) = dial(&mut as_caller, peer_of(0xa0), &address).await;
    let (accepted, _three) = within("accept", honest.next()).await.unwrap();
    assert!(dialed != accepted, "the forger joins two sessions unseen");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_a_forger_of_both_identities_has_two_bindings() {
    a_forger_of_both_identities_has_two_bindings(Kind::Quic).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_a_forger_of_both_identities_has_two_bindings() {
    a_forger_of_both_identities_has_two_bindings(Kind::Tcp).await;
}

// Peers that `net` did not write ----------------------------------------------

/// Opens the sync stream on `io` as its dialer, and waits for the answer.
async fn agree(io: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    io.write_all(SYNC).await.unwrap();
    io.flush().await.unwrap();
    let mut answer = vec![0; SYNC.len()];
    io.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer, SYNC);
}

/// A dialer on rustls and yamux: the 32 bytes its session exports, once the
/// sync stream is agreed.
async fn raw_tcp_dial(config: ClientConfig, to: SocketAddr) -> [u8; 32] {
    let socket = tokio::net::TcpStream::connect(to).await.unwrap();
    let socket = libp2p_tcp::tokio::TcpStream(socket);
    let (_, io) = dialer_select_proto(socket, ["/tls/1.0.0"], Version::V1)
        .await
        .unwrap();
    let name = ServerName::IpAddress(Ipv4Addr::UNSPECIFIED.into());
    let tls = TlsConnector::from(Arc::new(config));
    let tls = tls.connect(name, io).await.unwrap();
    let session = tls.get_ref().1;
    let binding = session
        .export_keying_material([0; 32], LABEL, None)
        .unwrap();
    let (_, io) = dialer_select_proto(tls, [muxer::PROTOCOL], Version::V1)
        .await
        .unwrap();
    let yamux = muxer::Config::new(4, Duration::from_secs(2)).unwrap();
    let mut session = yamux.upgrade_outbound(io, muxer::PROTOCOL).await.unwrap();
    let mut stream = poll_fn(|cx| session.poll_outbound_unpin(cx)).await.unwrap();
    // yamux moves only while its connection is polled.
    let run = poll_fn(|cx| Pin::new(&mut session).poll(cx));
    tokio::select! {
        () = agree(&mut stream) => {}
        _ = run => panic!("the connection ended"),
    }
    binding
}

/// The same on quinn.
async fn raw_quic_dial(config: ClientConfig, to: SocketAddr) -> [u8; 32] {
    let config = QuicClientConfig::try_from(config).unwrap();
    let endpoint = quinn::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let config = quinn::ClientConfig::new(Arc::new(config));
    let dial = endpoint.connect_with(config, to, "l").unwrap();
    let connection = dial.await.unwrap();
    let mut binding = [0; 32];
    connection
        .export_keying_material(&mut binding, LABEL, &[])
        .unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(SYNC).await.unwrap();
    let mut answer = vec![0; SYNC.len()];
    recv.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer, SYNC);
    binding
}

/// The binding a node reports is the one `protocol.md` 3.3 says, and the node
/// gives a dialer that would take them no ticket to come back with.
async fn a_foreign_dialer_exports_the_same_and_gets_no_ticket(kind: Kind) {
    let (listener, address) = node_on(0xa0, kind).await;
    let mut accepted = accepts(listener);
    let store = Arc::new(Tickets::default());
    let mut config = libp2p_tls::make_client_config(&key_of(0xb0), None).unwrap();
    tickets::ask(&mut config, Arc::clone(&store));
    let to = socket_of(&address);
    let exported = within("dial", async {
        match kind {
            Kind::Quic => raw_quic_dial(config, to).await,
            Kind::Tcp => raw_tcp_dial(config, to).await,
        }
    })
    .await;
    let (channel, _stream) = within("accept", accepted.next()).await.unwrap();
    assert!(channel == Channel::TlsExporter(exported), "not 3.3's value");
    assert_eq!(store.given(), 0, "tickets given out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_a_foreign_dialer_exports_the_same_binding_and_gets_no_ticket() {
    a_foreign_dialer_exports_the_same_and_gets_no_ticket(Kind::Quic).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_a_foreign_dialer_exports_the_same_binding_and_gets_no_ticket() {
    a_foreign_dialer_exports_the_same_and_gets_no_ticket(Kind::Tcp).await;
}

/// A listener's session store that counts the tickets it gives out and those it
/// is shown.
#[derive(Debug)]
struct Sessions {
    kept: Arc<ServerSessionMemoryCache>,
    given: AtomicUsize,
    shown: AtomicUsize,
}

impl StoresServerSessions for Sessions {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.given.fetch_add(1, Ordering::SeqCst);
        self.kept.put(key, value)
    }
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.shown.fetch_add(1, Ordering::SeqCst);
        self.kept.get(key)
    }
    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.shown.fetch_add(1, Ordering::SeqCst);
        self.kept.take(key)
    }
    fn can_cache(&self) -> bool {
        true
    }
}

/// Answers the dialer's proposal of the sync protocol on `io`.
async fn answer(io: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    let mut asked = vec![0; SYNC.len()];
    io.read_exact(&mut asked).await.unwrap();
    assert_eq!(asked, SYNC);
    io.write_all(SYNC).await.unwrap();
    io.flush().await.unwrap();
}

/// Serves connections on rustls and yamux, one after another, and says where.
async fn raw_tcp_listener(config: ServerConfig) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let at = listener.local_addr().unwrap();
    let tls = TlsAcceptor::from(Arc::new(config));
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = tls.clone();
            tokio::spawn(async move {
                let socket = libp2p_tcp::tokio::TcpStream(socket);
                let (_, io) = listener_select_proto(socket, ["/tls/1.0.0"]).await.unwrap();
                let io = tls.accept(io).await.unwrap();
                // It would go in the clear.
                assert_eq!(io.get_ref().1.server_name(), None);
                let (_, io) = listener_select_proto(io, [muxer::PROTOCOL]).await.unwrap();
                let yamux = muxer::Config::new(4, Duration::from_secs(2)).unwrap();
                let mut session = yamux.upgrade_inbound(io, muxer::PROTOCOL).await.unwrap();
                let mut stream = poll_fn(|cx| session.poll_inbound_unpin(cx)).await.unwrap();
                let run = poll_fn(|cx| Pin::new(&mut session).poll(cx));
                let serve = async {
                    answer(&mut stream).await;
                    std::future::pending::<()>().await;
                };
                tokio::select! {
                    () = serve => {}
                    _ = run => {}
                }
            });
        }
    });
    at
}

/// The same on quinn.
fn raw_quic_listener(config: ServerConfig) -> SocketAddr {
    let config = QuicServerConfig::try_from(config).unwrap();
    let config = quinn::ServerConfig::with_crypto(Arc::new(config));
    let endpoint = quinn::Endpoint::server(config, (Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let at = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let connection = incoming.await.unwrap();
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                let mut asked = vec![0; SYNC.len()];
                recv.read_exact(&mut asked).await.unwrap();
                assert_eq!(asked, SYNC);
                send.write_all(SYNC).await.unwrap();
                connection.closed().await;
            });
        }
    });
    at
}

/// A node that is given tickets shows none at its next dial, so a listener
/// cannot mark a device and know it again.
async fn a_dialer_given_tickets_shows_none(kind: Kind) {
    let sessions = Arc::new(Sessions {
        kept: ServerSessionMemoryCache::new(32),
        given: AtomicUsize::new(0),
        shown: AtomicUsize::new(0),
    });
    let mut config = libp2p_tls::make_server_config(&key_of(0xa0)).unwrap();
    config.session_storage = Arc::clone(&sessions) as Arc<dyn StoresServerSessions>;
    let at = match kind {
        Kind::Quic => raw_quic_listener(config),
        Kind::Tcp => raw_tcp_listener(config).await,
    };
    let (mut dialer, _) = node_on(0xb0, kind).await;
    let mut open = Vec::new();
    for dials in 1..=2 {
        // Its answer comes after the tickets.
        open.push(dial(&mut dialer, peer_of(0xa0), &address(kind, at)).await);
        assert_eq!(sessions.given.load(Ordering::SeqCst), 2 * dials);
        assert_eq!(sessions.shown.load(Ordering::SeqCst), 0, "dial {dials}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_a_dialer_given_tickets_shows_none() {
    a_dialer_given_tickets_shows_none(Kind::Quic).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_a_dialer_given_tickets_shows_none() {
    a_dialer_given_tickets_shows_none(Kind::Tcp).await;
}
