// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Whoever answers a dial learns who dialed only once it has proved to be the
//! peer the dial expects (the threat model's 3.1), over QUIC and TCP on
//! 127.0.0.1. The listeners are written here on rustls and quinn alone, and
//! note every certificate a dialer shows them. LAN discovery's dials, which
//! name no peer ID, are tested in `src/lan/tests/dials.rs`. No test sleeps.

#![allow(
    unused_crate_dependencies,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests link every dev-dependency; test code"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::StreamExt as _;
use futures_rustls::TlsAcceptor;
use libp2p_core::Multiaddr;
use libp2p_core::multiaddr::Protocol;
use libp2p_identity::{Keypair, PeerId};
use libp2p_swarm::SwarmEvent;
use libp2p_tls::certificate;
use licketysync_keys::device::Libp2pIdentity;
use licketysync_keys::secret::DeviceSeed;
use licketysync_net::identity;
use licketysync_net::limits::Limits;
use licketysync_net::node::{self, Swarm, dial_opts::DialOpts};
use multistream_select::listener_select_proto;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::{DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};

/// A deadline for a loaded machine, not a sleep.
const DEADLINE: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug)]
enum Kind {
    Quic,
    Tcp,
}

/// The key of the public test seed `[byte; 32]`, never a real one (TM-6).
fn key_of(byte: u8) -> Keypair {
    identity::keypair(&identity_of(byte)).unwrap()
}

fn identity_of(byte: u8) -> Libp2pIdentity {
    Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([byte; 32]))
}

fn peer_of(byte: u8) -> PeerId {
    key_of(byte).public().to_peer_id()
}

/// Takes any dialer's certificate, and notes whose it is.
#[derive(Debug, Default)]
struct Shown(Mutex<Vec<PeerId>>);

impl ClientCertVerifier for Shown {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let peer = certificate::parse(certificate).unwrap().peer_id();
        self.0.lock().unwrap().push(peer);
        Ok(ClientCertVerified::assertion())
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

/// Shows everyone the same certificates, whoever's they are.
#[derive(Debug)]
struct Shows(Arc<CertifiedKey>);

impl ResolvesServerCert for Shows {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// What a listener shows for an identity.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Proof {
    /// Its certificate, signing with that certificate's key.
    Own,
    /// Its certificate, signing with another key, as one who only copied the
    /// certificate would.
    Copy,
    /// As `Own`, with a second certificate behind the first.
    Chain,
}

/// A listener that shows `proof` of `identity`.
fn listener_config(identity: &Keypair, proof: Proof, shown: &Arc<Shown>) -> ServerConfig {
    let (certificate, own) = certificate::generate(identity).unwrap();
    let (second, other) = certificate::generate(identity).unwrap();
    let key = if proof == Proof::Copy { &other } else { &own };
    let mut chain = vec![certificate];
    if proof == Proof::Chain {
        chain.push(second);
    }
    let key = any_supported_type(key).unwrap();
    let certified = Shows(Arc::new(CertifiedKey::new(chain, key)));
    let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::clone(shown) as Arc<dyn ClientCertVerifier>)
        .with_cert_resolver(Arc::new(certified));
    config.alpn_protocols = vec![b"libp2p".to_vec()];
    config
}

/// Listens, and says where, and once the first connection's handshake has ended
/// whether it succeeded.
async fn listen(
    kind: Kind,
    config: ServerConfig,
) -> (Multiaddr, tokio::task::JoinHandle<Result<(), String>>) {
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let ip = Multiaddr::from(Ipv4Addr::LOCALHOST);
    match kind {
        Kind::Quic => {
            let config = QuicServerConfig::try_from(config).unwrap();
            let config = quinn::ServerConfig::with_crypto(Arc::new(config));
            let endpoint = quinn::Endpoint::server(config, any).unwrap();
            let port = endpoint.local_addr().unwrap().port();
            let ended = tokio::spawn(async move {
                let incoming = endpoint.accept().await.unwrap();
                incoming.await.map(drop).map_err(|e| e.to_string())
            });
            (ip.with(Protocol::Udp(port)).with(Protocol::QuicV1), ended)
        }
        Kind::Tcp => {
            let listener = tokio::net::TcpListener::bind(any).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let ended = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let socket = libp2p_tcp::tokio::TcpStream(socket);
                let (_, io) = listener_select_proto(socket, ["/tls/1.0.0"]).await.unwrap();
                let tls = TlsAcceptor::from(Arc::new(config));
                tls.accept(io).await.map(drop).map_err(|e| e.to_string())
            });
            (ip.with(Protocol::Tcp(port)), ended)
        }
    }
}

/// The node 0xb0, listening on loopback so that its QUIC dials leave from there.
fn dialer() -> Swarm {
    let mut swarm = node::build(&identity_of(0xb0), &Limits::default()).unwrap();
    let any = Multiaddr::from(Ipv4Addr::LOCALHOST).with(Protocol::Udp(0));
    swarm.listen_on(any.with(Protocol::QuicV1)).unwrap();
    swarm
}

/// Why `swarm`'s dial failed; the listeners here end every connection.
async fn failure(swarm: &mut Swarm) -> String {
    let failed = async {
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::OutgoingConnectionError { error, .. } => return format!("{error:?}"),
                SwarmEvent::ConnectionClosed { cause, .. } => return format!("{cause:?}"),
                _ => {}
            }
        }
    };
    tokio::time::timeout(DEADLINE, failed).await.unwrap()
}

/// Dials, expecting 0xa0, a listener that shows `proof` of `identity`: how the
/// dial ended, how the listener's handshake did, and whose certificates it was
/// shown.
async fn dial(kind: Kind, identity: u8, proof: Proof) -> (String, Result<(), String>, Vec<PeerId>) {
    let shown = Arc::new(Shown::default());
    let config = listener_config(&key_of(identity), proof, &shown);
    let (address, ended) = listen(kind, config).await;
    let mut dialer = dialer();
    let dial = DialOpts::peer_id(peer_of(0xa0)).addresses(vec![address]);
    dialer.dial(dial.build()).unwrap();
    let both = futures::future::join(failure(&mut dialer), ended);
    let (failed, ended) = tokio::time::timeout(DEADLINE, both).await.unwrap();
    let shown = shown.0.lock().unwrap().clone();
    (failed, ended.unwrap(), shown)
}

async fn only_the_peer_expected_learns_who_dialed(kind: Kind) {
    // The expected peer does, or the other cases would show nothing.
    let (_, ended, shown) = dial(kind, 0xa0, Proof::Own).await;
    assert_eq!((ended, shown), (Ok(()), vec![peer_of(0xb0)]));

    let (failed, ended, shown) = dial(kind, 0xc0, Proof::Own).await;
    assert_eq!((ended.is_ok(), shown), (false, vec![]), "another peer");
    assert!(failed.contains("UnexpectedPeer"), "{failed}");

    // Certificates are no secret: anyone who connected to 0xa0 has one.
    let (failed, ended, shown) = dial(kind, 0xa0, Proof::Copy).await;
    assert_eq!((ended.is_ok(), shown), (false, vec![]), "a copy");
    assert!(!failed.contains("UnexpectedPeer"), "{failed}");
    // Nor does a copy tell whom the dial expects.
    let (_, other, shown) = dial(kind, 0xc0, Proof::Copy).await;
    assert_eq!((other, shown), (ended, vec![]), "a copy of another's");

    // A libp2p certificate comes alone.
    let (failed, ended, shown) = dial(kind, 0xa0, Proof::Chain).await;
    assert_eq!((ended.is_ok(), shown), (false, vec![]), "a chain");
    assert!(failed.contains("more than one certificate"), "{failed}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_only_the_peer_expected_learns_who_dialed() {
    only_the_peer_expected_learns_who_dialed(Kind::Quic).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_only_the_peer_expected_learns_who_dialed() {
    only_the_peer_expected_learns_who_dialed(Kind::Tcp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dial_that_names_no_peer_is_refused() {
    for kind in [Kind::Quic, Kind::Tcp] {
        let shown = Arc::new(Shown::default());
        let config = listener_config(&key_of(0xa0), Proof::Own, &shown);
        let (address, ended) = listen(kind, config).await;
        let mut dialer = dialer();
        dialer.dial(address.clone()).unwrap();
        let failed = failure(&mut dialer).await;
        assert!(failed.contains("NobodyExpected"), "{kind:?}: {failed}");

        // Nothing was sent: the first connection the listener has is the next
        // dial's, which names the peer.
        let dial = DialOpts::peer_id(peer_of(0xa0)).addresses(vec![address]);
        dialer.dial(dial.build()).unwrap();
        let both = futures::future::join(failure(&mut dialer), ended);
        let (_, ended) = tokio::time::timeout(DEADLINE, both).await.unwrap();
        assert_eq!(ended.unwrap(), Ok(()), "{kind:?}: it was dialed");
        assert_eq!(*shown.0.lock().unwrap(), [peer_of(0xb0)], "{kind:?}");
    }
}
