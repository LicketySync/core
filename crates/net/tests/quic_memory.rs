// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! TM-22 (h): what a QUIC peer's one-byte frames keep alive in a node, on
//! loopback. A raw quinn dialer sends frames that the node does not read, each
//! in a packet of its own, and its socket wraps each packet in much more:
//!
//! - `quic_frames_among_joined_datagrams_do_not_keep_the_reads`: each
//!   ends the last of 44 full datagrams, which the system joins into one read
//!   of 64 KiB (GRO). It measures the whole process's resident memory, so it
//!   holds only in a process of its own, as nextest runs each test;
//! - `quic_a_datagram_larger_than_advertised_is_dropped`: a frame that ends one
//!   datagram of 65 000 bytes never arrives, and does once sent plainly.
//!
//! Linux only: other systems neither send nor join datagrams this way.

#![cfg(target_os = "linux")]
#![allow(
    unused_crate_dependencies,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "integration tests link every dev-dependency; test code"
)]

use core::future::poll_fn;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use futures::StreamExt as _;
use libp2p_core::Multiaddr;
use libp2p_core::multiaddr::Protocol;
use libp2p_swarm::SwarmEvent;
use licketysync_keys::device::Libp2pIdentity;
use licketysync_keys::secret::DeviceSeed;
use licketysync_net::identity;
use licketysync_net::limits::Limits;
use licketysync_net::node;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime as _, UdpPoller, VarInt};

/// Every wait's bound: a deadline, never a sleep.
const DEADLINE: Duration = Duration::from_secs(90);

/// The frames sent on each stream: enough that whole reads would pass the bound
/// many times over.
const FRAMES: u64 = 2_040;

/// The most the node may grow by: twice the two streams' 2 × 2 040 datagrams
/// of 1 472 bytes. The 64 KiB reads they come in would keep about 250 MiB.
const MEMORY_BOUND: usize = 12 << 20;

/// multistream-select's header: the node answers it, but the dialer lets it
/// send nothing, so the node reads no further.
const HEADER: &[u8] = b"\x13/multistream/1.0.0\n";

/// The length of the connection IDs quinn gives out.
const CID_LEN: usize = 8;

/// The largest datagram QUIC takes, and how many of them make one read of
/// just under 64 KiB, the most Linux joins.
const LARGEST: usize = 1_472;
const JOINED: usize = 44;

#[derive(Clone, Copy, Debug)]
enum Wrap {
    Large,
    Joined,
}

/// The keys crate's fixed test seed `start, start + 1, …`: public, never a
/// real key (TM-6).
fn identity_of(start: u8) -> Libp2pIdentity {
    let seed: [u8; 32] = core::array::from_fn(|i| start.wrapping_add(i as u8));
    Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes(seed))
}

async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, fut)
        .await
        .unwrap_or_else(|elapsed| panic!("{what}: not done within {DEADLINE:?} ({elapsed})"))
}

/// The dialer's socket: wraps every short-header packet as `wrap` says, until
/// `plain`.
#[derive(Debug)]
struct Wrapping {
    inner: Arc<dyn AsyncUdpSocket>,
    wrap: Wrap,
    plain: AtomicBool,
    /// The wrapped packets sent.
    sent: AtomicU64,
}

/// A packet of `total` bytes with a long header (Handshake, version 1) for the
/// connection `id`, which the node cannot decrypt and passes over.
fn unreadable(id: &[u8], total: usize) -> Vec<u8> {
    let mut packet = vec![0xe0, 0, 0, 0, 1, id.len() as u8];
    packet.extend_from_slice(id);
    packet.push(0);
    let body = (total - packet.len() - 4) as u32;
    packet.extend_from_slice(&(0x8000_0000 | body).to_be_bytes());
    packet.resize(total, 0x5a);
    packet
}

impl AsyncUdpSocket for Wrapping {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let packet = transmit.contents;
        if packet[0] & 0x80 != 0 || self.plain.load(Ordering::SeqCst) {
            return self.inner.try_send(transmit);
        }
        let id = &packet[1..=CID_LEN];
        let (mut contents, segment_size) = match self.wrap {
            Wrap::Large => (unreadable(id, 65_000 - packet.len()), None),
            Wrap::Joined => {
                let mut junk = unreadable(id, LARGEST).repeat(JOINED - 1);
                junk.extend_from_slice(&unreadable(id, LARGEST - packet.len()));
                (junk, Some(LARGEST))
            }
        };
        contents.extend_from_slice(packet);
        self.inner.try_send(&Transmit {
            contents: &contents,
            segment_size,
            ..transmit.clone()
        })?;
        self.sent.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// A node on loopback, run until the test ends. Its time limits are longer
/// than the test takes on a busy machine; the peer never opens a sync stream.
async fn listener() -> SocketAddr {
    let limits = Limits {
        handshake_timeout: DEADLINE * 2,
        idle_timeout: DEADLINE * 2,
        negotiation_timeout: DEADLINE * 2,
        first_stream_timeout: DEADLINE * 2,
        ..Limits::default()
    };
    let mut swarm = node::build(&identity_of(0xa0), &limits).unwrap();
    let address = Multiaddr::from(Ipv4Addr::LOCALHOST)
        .with(Protocol::Udp(0))
        .with(Protocol::QuicV1);
    swarm.listen_on(address).unwrap();
    let port = within("listen", async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                return address.iter().find_map(|p| match p {
                    Protocol::Udp(port) => Some(port),
                    _ => None,
                });
            }
        }
    })
    .await
    .unwrap();
    tokio::spawn(async move {
        loop {
            let _ = swarm.select_next_some().await;
        }
    });
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn dialer(wrap: Wrap) -> (quinn::Endpoint, Arc<Wrapping>) {
    let key = identity::keypair(&identity_of(0xb0)).unwrap();
    let tls = libp2p_tls::make_client_config(&key, None).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    let mut transport = quinn::TransportConfig::default();
    transport
        .stream_receive_window(VarInt::from_u32(0))
        .receive_window(VarInt::from_u32(0))
        .mtu_discovery_config(None);
    config.transport_config(Arc::new(transport));

    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socket = Arc::new(Wrapping {
        inner: quinn::TokioRuntime.wrap_udp_socket(socket).unwrap(),
        wrap,
        plain: AtomicBool::new(false),
        sent: AtomicU64::new(0),
    });
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        Arc::clone(&socket) as _,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    endpoint.set_default_client_config(config);
    (endpoint, socket)
}

/// The system joins what the dialer sends, without which the test below would
/// hold for any node: one receive of quinn's own socket brings many datagrams.
async fn assert_the_system_joins() {
    let [from, to] = [(); 2].map(|()| {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        quinn::TokioRuntime.wrap_udp_socket(socket).unwrap()
    });
    let mut bytes = vec![0; 1 << 16];
    let mut meta = [RecvMeta::default()];
    let transmit = Transmit {
        destination: to.local_addr().unwrap(),
        ecn: None,
        contents: &vec![1; LARGEST * JOINED],
        segment_size: Some(LARGEST),
        src_ip: None,
    };
    within("a joined read", async {
        let mut poller = Arc::clone(&from).create_io_poller();
        poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();
        from.try_send(&transmit).unwrap();
        poll_fn(|cx| to.poll_recv(cx, &mut [IoSliceMut::new(&mut bytes)], &mut meta)).await
    })
    .await
    .unwrap();
    assert_eq!((meta[0].len, meta[0].stride), (LARGEST * JOINED, LARGEST));
}

fn resident() -> usize {
    memory_stats::memory_stats().unwrap().physical_mem
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_frames_among_joined_datagrams_do_not_keep_the_reads() {
    assert_the_system_joins().await;
    let node = listener().await;
    let (dialer, socket) = dialer(Wrap::Joined);
    let connection = within("connect", dialer.connect(node, "l").unwrap())
        .await
        .unwrap();
    let mut streams = Vec::new();
    for _ in 0..Limits::default().max_streams_per_connection / 2 {
        let (mut send, recv) = within("open", connection.open_bi()).await.unwrap();
        send.write_all(HEADER).await.unwrap();
        streams.push((send, recv));
    }

    let before = resident();
    for _ in 0..FRAMES {
        let acknowledged = connection.stats().frame_rx.acks;
        for (send, _) in &mut streams {
            let sent = socket.sent.load(Ordering::SeqCst);
            send.write_all(b"x").await.unwrap();
            // Until it has left, so that the next is not in the same packet.
            within("a frame sent", async {
                while socket.sent.load(Ordering::SeqCst) == sent {
                    tokio::task::yield_now().await;
                }
            })
            .await;
        }
        // Few on their way at once, as the node's socket holds few such reads.
        within("an acknowledgement", async {
            while connection.stats().frame_rx.acks == acknowledged {
                tokio::task::yield_now().await;
            }
        })
        .await;
    }
    let grown = resident().saturating_sub(before);
    for (send, _) in &mut streams {
        let stopped = futures::poll!(core::pin::pin!(send.stopped()));
        assert!(stopped.is_pending(), "the node dropped a stream");
    }
    assert!(connection.close_reason().is_none());
    assert!(
        socket.sent.load(Ordering::SeqCst) >= FRAMES * streams.len() as u64,
        "a packet a frame"
    );
    assert!(grown < MEMORY_BOUND, "{grown} bytes held");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_a_datagram_larger_than_advertised_is_dropped() {
    let node = listener().await;
    let (dialer, socket) = dialer(Wrap::Large);
    let connection = within("connect", dialer.connect(node, "l").unwrap())
        .await
        .unwrap();
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    let before = socket.sent.load(Ordering::SeqCst);
    send.write_all(HEADER).await.unwrap();
    send.finish().unwrap();
    // Done once the node has acknowledged the header, or stops the stream.
    let mut arrived = Box::pin(send.stopped());
    // The header, then quinn's probes for want of an answer.
    within("probes", async {
        while socket.sent.load(Ordering::SeqCst) < before + 4 {
            assert!(futures::poll!(&mut arrived).is_pending(), "it arrived");
            tokio::task::yield_now().await;
        }
    })
    .await;
    socket.plain.store(true, Ordering::SeqCst);
    within("the header sent plainly", arrived).await.unwrap();
}
