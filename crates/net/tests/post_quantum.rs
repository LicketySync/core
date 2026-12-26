// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A node has no connection whose key exchange a quantum computer could undo
//! (`suites.md` 2.6): over QUIC and TCP on 127.0.0.1, dialing and dialed, it
//! refuses a peer without X25519MLKEM768 and connects with one that has it,
//! whatever that peer prefers. The peers are written here on rustls and quinn
//! alone, and differ from one another only in their groups. No test sleeps.

#![allow(
    unused_crate_dependencies,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests link every dev-dependency; test code"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt as _;
use futures_rustls::{TlsAcceptor, TlsConnector};
use libp2p_core::Multiaddr;
use libp2p_core::multiaddr::Protocol;
use libp2p_identity::Keypair;
use libp2p_swarm::SwarmEvent;
use licketysync_keys::device::Libp2pIdentity;
use licketysync_keys::secret::DeviceSeed;
use licketysync_net::identity;
use licketysync_net::limits::Limits;
use licketysync_net::node::{self, Swarm, dial_opts::DialOpts};
use multistream_select::{Version, dialer_select_proto, listener_select_proto};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{KeyShareSelection, KeyShareSelector};
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::version::TLS13;
use rustls::{ClientConfig, DigitallySignedStruct, HandshakeKind, ServerConfig, SignatureScheme};

/// A deadline for a loaded machine, not a sleep.
const DEADLINE: Duration = Duration::from_secs(60);

type Groups = &'static [&'static dyn SupportedKxGroup];

/// Every group of `aws-lc-rs`'s default but the hybrid.
const CLASSICAL: Groups = &[SECP384R1, X25519, SECP256R1];
/// The hybrid too, but last.
const HYBRID_LAST: Groups = &[X25519, SECP384R1, X25519MLKEM768];

#[derive(Clone, Copy, Debug)]
enum Kind {
    Quic,
    Tcp,
}

/// The device of the public test seed `[byte; 32]`, never a real key (TM-6).
fn identity_of(byte: u8) -> Libp2pIdentity {
    Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([byte; 32]))
}

fn key_of(byte: u8) -> Keypair {
    identity::keypair(&identity_of(byte)).unwrap()
}

/// Sends a key share for the first group alone, so that a listener wanting
/// another must ask for it (`HelloRetryRequest`).
#[derive(Debug)]
struct FirstGroupOnly;

impl KeyShareSelector for FirstGroupOnly {
    fn select_key_shares(
        &self,
        _: Option<usize>,
        _: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        KeyShareSelection::new().with(0)
    }
}

/// Takes any listener: who it is, other tests check.
#[derive(Debug)]
struct Anyone;

impl ServerCertVerifier for Anyone {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        panic!("TLS 1.2")
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn provider(groups: Groups) -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = default_provider();
    provider.kx_groups = groups.to_vec();
    Arc::new(provider)
}

fn dialer_config(groups: Groups) -> ClientConfig {
    let libp2p = libp2p_tls::make_client_config(&key_of(0xb0), None).unwrap();
    let mut config = ClientConfig::builder_with_provider(provider(groups))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Anyone))
        .with_client_cert_resolver(libp2p.client_auth_cert_resolver);
    config.alpn_protocols = libp2p.alpn_protocols;
    config.kx_selector = &FirstGroupOnly;
    config
}

fn listener_config(groups: Groups) -> ServerConfig {
    let libp2p = libp2p_tls::make_server_config(&key_of(0xa0)).unwrap();
    let mut config = ServerConfig::builder_with_provider(provider(groups))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(libp2p.cert_resolver);
    config.alpn_protocols = libp2p.alpn_protocols;
    config
}

/// The node of `byte`, listening on loopback, and where.
async fn node_on(byte: u8, kind: Kind) -> (Swarm, SocketAddr) {
    let mut swarm = node::build(&identity_of(byte), &Limits::default()).unwrap();
    let ip = Multiaddr::from(Ipv4Addr::LOCALHOST);
    let any = match kind {
        Kind::Quic => ip.with(Protocol::Udp(0)).with(Protocol::QuicV1),
        Kind::Tcp => ip.with(Protocol::Tcp(0)),
    };
    swarm.listen_on(any).unwrap();
    loop {
        if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
            let port = address.iter().find_map(|part| match part {
                Protocol::Udp(port) | Protocol::Tcp(port) => Some(port),
                _ => None,
            });
            return (swarm, (Ipv4Addr::LOCALHOST, port.unwrap()).into());
        }
    }
}

/// Runs `swarm` for as long as `future` takes.
async fn beside<T>(mut swarm: Swarm, future: impl Future<Output = T>) -> T {
    let run = async {
        loop {
            swarm.select_next_some().await;
        }
    };
    let both = async {
        tokio::select! {
            done = future => done,
            () = run => unreachable!(),
        }
    };
    tokio::time::timeout(DEADLINE, both).await.unwrap()
}

/// How the handshake of a dialer with `groups` to a node ended, and on TCP its
/// kind, which quinn does not tell.
async fn dial_a_node(kind: Kind, groups: Groups) -> Result<Option<HandshakeKind>, String> {
    let (node, to) = node_on(0xa0, kind).await;
    let config = dialer_config(groups);
    beside(node, async {
        match kind {
            Kind::Quic => {
                let config = QuicClientConfig::try_from(config).unwrap();
                let config = quinn::ClientConfig::new(Arc::new(config));
                let any = (Ipv4Addr::LOCALHOST, 0).into();
                let endpoint = quinn::Endpoint::client(any).unwrap();
                let dial = endpoint.connect_with(config, to, "l").unwrap();
                dial.await.map(|_| None).map_err(|e| e.to_string())
            }
            Kind::Tcp => {
                let socket = tokio::net::TcpStream::connect(to).await.unwrap();
                let socket = libp2p_tcp::tokio::TcpStream(socket);
                let select = dialer_select_proto(socket, ["/tls/1.0.0"], Version::V1);
                let (_, io) = select.await.unwrap();
                let name = ServerName::IpAddress(Ipv4Addr::UNSPECIFIED.into());
                let tls = TlsConnector::from(Arc::new(config));
                let dial = tls.connect(name, io).await;
                dial.map(|io| io.get_ref().1.handshake_kind())
                    .map_err(|e| e.to_string())
            }
        }
    })
    .await
}

/// How a node's handshake with a listener that has `groups` ended there.
async fn dialed_by_a_node(kind: Kind, groups: Groups) -> Result<(), String> {
    let config = listener_config(groups);
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let ip = Multiaddr::from(Ipv4Addr::LOCALHOST);
    let (mut node, _) = node_on(0xb0, kind).await;
    let mut dial = |address: Multiaddr| {
        let peer = key_of(0xa0).public().to_peer_id();
        let dial = DialOpts::peer_id(peer).addresses(vec![address]);
        // Over TCP not from the port it listens on: where another program on
        // the computer has that one in use too, the dial fails and nothing
        // arrives. Over QUIC a new port would be on every address (TM-31).
        let dial = match kind {
            Kind::Quic => dial,
            Kind::Tcp => dial.allocate_new_port(),
        };
        node.dial(dial.build()).unwrap();
    };
    match kind {
        Kind::Quic => {
            let config = QuicServerConfig::try_from(config).unwrap();
            let config = quinn::ServerConfig::with_crypto(Arc::new(config));
            let endpoint = quinn::Endpoint::server(config, any).unwrap();
            let port = endpoint.local_addr().unwrap().port();
            dial(ip.with(Protocol::Udp(port)).with(Protocol::QuicV1));
            beside(node, async {
                let incoming = endpoint.accept().await.unwrap();
                incoming.await.map(drop).map_err(|e| e.to_string())
            })
            .await
        }
        Kind::Tcp => {
            let listener = tokio::net::TcpListener::bind(any).await.unwrap();
            dial(ip.with(Protocol::Tcp(listener.local_addr().unwrap().port())));
            beside(node, async {
                let (socket, _) = listener.accept().await.unwrap();
                let socket = libp2p_tcp::tokio::TcpStream(socket);
                let (_, io) = listener_select_proto(socket, ["/tls/1.0.0"]).await.unwrap();
                let accept = TlsAcceptor::from(Arc::new(config)).accept(io);
                accept.await.map(drop).map_err(|e| e.to_string())
            })
            .await
        }
    }
}

async fn a_node_connects_only_where_the_hybrid_is(kind: Kind) {
    // The other end connects as soon as it has the hybrid too, so that alone
    // is why it is refused without. It sent no share for the hybrid, so the
    // node had to ask for one.
    let asked = match kind {
        Kind::Quic => None,
        Kind::Tcp => Some(HandshakeKind::FullWithHelloRetryRequest),
    };
    assert_eq!(dial_a_node(kind, HYBRID_LAST).await, Ok(asked));
    let refused = dial_a_node(kind, CLASSICAL).await.unwrap_err();
    // TLS's alert 40, as quinn and rustls name it.
    let alert = match kind {
        Kind::Quic => "error 40",
        Kind::Tcp => "HandshakeFailure",
    };
    assert!(refused.contains(alert), "{refused}");

    assert_eq!(dialed_by_a_node(kind, HYBRID_LAST).await, Ok(()));
    let refused = dialed_by_a_node(kind, CLASSICAL).await.unwrap_err();
    assert!(refused.contains("NoKxGroupsInCommon"), "{refused}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_a_node_connects_only_where_the_hybrid_is() {
    a_node_connects_only_where_the_hybrid_is(Kind::Quic).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_a_node_connects_only_where_the_hybrid_is() {
    a_node_connects_only_where_the_hybrid_is(Kind::Tcp).await;
}
