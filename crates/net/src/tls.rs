// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! TLS 1.3 as every connection uses it (`suites.md` 2.6): X25519MLKEM768 as
//! the only key exchange, no session resumption, the peer's identity, and the
//! channel binding (`protocol.md` 3.3, TM-33). [`Upgrade`] is TCP's half; QUIC
//! has TLS inside it.
//!
//! The certificate, the cipher suites and the protocol name are `libp2p-tls`'s.
//! `libp2p-tls` 0.7 cannot leave out the classical groups, and rustls lets no
//! one change the groups of a finished configuration, so the configurations are
//! built here. A peer without X25519MLKEM768 gets no session, so a recording of
//! one stays closed to a future quantum computer.
//!
//! A dialer's certificate carries its identity, and TLS 1.3 sends it only once
//! the listener's has been verified. So a dialer has no configuration without
//! the peer it [expects](Expected): with any other the handshake fails there,
//! and tells whoever answered nothing of the dialer's identity (the threat
//! model's 3.1).
//!
//! No session is resumed. A listener picks the bytes of the tickets it gives
//! out, and a dialer would show them in its later dials, to whoever they are
//! and whoever watches: a mark that tells one device from another across
//! networks (the threat model's section 5). So no ticket is given out, kept or
//! shown, and every connection is a full handshake.

use core::fmt;
use std::io;
use std::sync::Arc;

use futures::{AsyncRead, AsyncWrite};
use futures_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use libp2p_core::upgrade::{InboundConnectionUpgrade as _, OutboundConnectionUpgrade as _};
use libp2p_core::{Endpoint, Negotiated};
use libp2p_identity::{Keypair, PeerId};
use libp2p_tls::certificate::GenError;
use licketysync_keys::labels::HANDSHAKE_CHANNEL_BINDING;
use licketysync_protocol::channel::{BINDING_LEN, Channel};
use multistream_select::{NegotiationError, Version, dialer_select_proto, listener_select_proto};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::version::TLS13;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig,
    SignatureScheme,
};

use crate::expected::Expected;
use crate::muxer;

/// The protocol name multistream-select negotiates on TCP.
const PROTOCOL: &str = "/tls/1.0.0";

/// Why TLS was not configured.
#[derive(Debug)]
pub enum TlsConfigError {
    /// The certificate could not be generated.
    Certificate(GenError),
    /// rustls refused the provider (not expected: it has TLS 1.3's suites and
    /// a group).
    Provider(rustls::Error),
}

impl fmt::Display for TlsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificate(e) => write!(f, "the TLS certificate was not generated: {e}"),
            Self::Provider(e) => write!(f, "TLS was not configured: {e}"),
        }
    }
}

impl std::error::Error for TlsConfigError {}

impl From<GenError> for TlsConfigError {
    fn from(e: GenError) -> Self {
        Self::Certificate(e)
    }
}

impl From<rustls::Error> for TlsConfigError {
    fn from(e: rustls::Error) -> Self {
        Self::Provider(e)
    }
}

/// `libp2p-tls`'s `provider` with X25519MLKEM768 as its only group.
fn post_quantum_only(provider: &CryptoProvider) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![X25519MLKEM768],
        ..provider.clone()
    })
}

/// What a dialer's configurations share. It gives out none that takes any peer.
#[derive(Clone)]
pub(crate) struct Client(ClientConfig);

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Client {
    /// For a dialer whose identity is `keypair`.
    pub(crate) fn new(keypair: &Keypair) -> Result<Self, TlsConfigError> {
        let libp2p = libp2p_tls::make_client_config(keypair, None)?;
        let provider = post_quantum_only(libp2p.crypto_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])?
            // See `expecting`.
            // nosemgrep: rust.lang.security.rustls-dangerous.rustls-dangerous
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Verifier(None)))
            .with_client_cert_resolver(libp2p.client_auth_cert_resolver);
        config.alpn_protocols = libp2p.alpn_protocols;
        config.resumption = Resumption::disabled();
        Ok(Self(config))
    }

    /// The configuration of a dial to `expected`.
    pub(crate) fn expecting(&self, expected: Expected) -> ClientConfig {
        let mut config = self.0.clone();
        let verifier = Arc::new(Verifier(Some(expected)));
        // The rule flags every verifier but rustls's own, which knows no libp2p
        // certificate. This one checks all that `libp2p-tls`'s does, and the peer.
        // nosemgrep: rust.lang.security.rustls-dangerous.rustls-dangerous
        config.dangerous().set_certificate_verifier(verifier);
        config
    }
}

/// Verifies a listener's certificate as `libp2p-tls` does, whose own verifier is
/// private and takes nothing but a peer ID, and that it is the expected peer's.
///
/// The peer is judged last, once it has shown that it holds the certificate's
/// key: refused earlier, a copy of someone's certificate would tell whoever
/// answers whether the dial expects that peer. With nobody expected, nobody is
/// admitted.
#[derive(Debug)]
struct Verifier(Option<Expected>);

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // `verify_tls13_signature`, which TLS 1.3 always calls next, judges whose
        // it is.
        verify_certificate(certificate, intermediates)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(tls12())
    }

    /// That whoever answers holds the certificate's key, not only a copy of the
    /// certificate, and is the expected peer.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let peer = verify_signature(message, certificate, signature)?;
        if !self
            .0
            .as_ref()
            .is_some_and(|expected| expected.admits(&peer))
        {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SCHEMES.to_vec()
    }
}

/// Verifies a dialer's certificate as `libp2p-tls` does, whose own verifier is
/// private. Every dialer must show one. Whose it is, the caller judges.
#[derive(Debug)]
struct AnyDialer;

impl ClientCertVerifier for AnyDialer {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        verify_certificate(certificate, intermediates)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(tls12())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_signature(message, certificate, signature)?;
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SCHEMES.to_vec()
    }
}

/// That `certificate` stands alone, and its dates, its own signature and the
/// identity's.
fn verify_certificate(
    certificate: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> Result<(), rustls::Error> {
    if !intermediates.is_empty() {
        return Err(rustls::Error::General("more than one certificate".into()));
    }
    libp2p_tls::certificate::parse(certificate)?;
    Ok(())
}

/// The peer in `certificate`, once `signature` shows that whoever sent
/// `message` holds the certificate's key.
fn verify_signature(
    message: &[u8],
    certificate: &CertificateDer<'_>,
    signature: &DigitallySignedStruct,
) -> Result<PeerId, rustls::Error> {
    let certificate = libp2p_tls::certificate::parse(certificate)?;
    certificate.verify_signature(signature.scheme, message, signature.signature())?;
    Ok(certificate.peer_id())
}

/// Not expected: the configurations have TLS 1.3 alone.
fn tls12() -> rustls::Error {
    rustls::Error::General("TLS 1.2".into())
}

/// `libp2p-tls`'s, in its order: every scheme that a libp2p certificate may be
/// signed with.
const SCHEMES: [SignatureScheme; 9] = [
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

/// The configuration of a listener whose identity is `keypair`.
pub(crate) fn server_config(keypair: &Keypair) -> Result<ServerConfig, TlsConfigError> {
    let libp2p = libp2p_tls::make_server_config(keypair)?;
    let provider = post_quantum_only(libp2p.crypto_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(Arc::new(AnyDialer))
        .with_cert_resolver(libp2p.cert_resolver);
    config.alpn_protocols = libp2p.alpn_protocols;
    give_no_tickets(&mut config);
    Ok(config)
}

/// Makes a listener give no ticket, asked for (RFC 9149; rustls's default is
/// none) or not.
pub(crate) fn give_no_tickets(config: &mut ServerConfig) {
    config.send_tls13_tickets = 0;
    config.max_tls13_tickets = 0;
}

/// The peer ID in the certificate that TLS has verified.
pub(crate) fn peer_id(certificates: &[CertificateDer<'_>]) -> Option<PeerId> {
    let certificate = libp2p_tls::certificate::parse(certificates.first()?).ok()?;
    Some(certificate.peer_id())
}

/// The channel of a session whose handshake is done. `export` is its exporter:
/// it fills the buffer for a label and a context, or fails.
pub(crate) fn channel<E>(
    export: impl FnOnce(&mut [u8], &[u8], &[u8]) -> Result<(), E>,
) -> Result<Channel, E> {
    let mut binding = [0; BINDING_LEN];
    let label = HANDSHAKE_CHANNEL_BINDING.as_str().as_bytes();
    export(&mut binding, label, &[])?;
    Ok(Channel::TlsExporter(binding))
}

/// Why a TCP connection got no session.
#[derive(Debug)]
pub(crate) enum Error {
    /// The peer does not speak [`PROTOCOL`] or yamux.
    Negotiation(NegotiationError),
    /// The handshake, or the connection beneath it, failed.
    Io(io::Error),
    /// The dial names no peer to expect.
    NobodyExpected,
    /// Another peer than the expected one answered.
    UnexpectedPeer,
    /// The peer's certificate names no libp2p identity (not expected: TLS has
    /// verified it).
    NoIdentity,
    /// The session gave no channel binding (not expected once its handshake is
    /// done).
    NoBinding(rustls::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Negotiation(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "{e}"),
            Self::NobodyExpected => f.write_str("the dial names no peer to expect"),
            Self::UnexpectedPeer => f.write_str("another peer than the expected one answered"),
            Self::NoIdentity => f.write_str("the peer's certificate names no identity"),
            Self::NoBinding(e) => write!(f, "the session gave no channel binding: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<NegotiationError> for Error {
    fn from(e: NegotiationError) -> Self {
        Self::Negotiation(e)
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// What a TCP connection becomes: TLS over it, then yamux.
pub(crate) type Session<C> = muxer::Muxer<Negotiated<TlsStream<Negotiated<C>>>>;

/// Turns a TCP connection into a [`Session`], as `libp2p-core`'s builder
/// would, but for the binding, which its layers hide.
#[derive(Clone)]
pub(crate) struct Upgrade {
    client: Client,
    server: Arc<ServerConfig>,
    yamux: muxer::Config,
}

impl Upgrade {
    /// The upgrade of a device whose libp2p identity is `keypair`.
    pub(crate) fn new(keypair: &Keypair, yamux: muxer::Config) -> Result<Self, TlsConfigError> {
        Ok(Self {
            client: Client::new(keypair)?,
            server: Arc::new(server_config(keypair)?),
            yamux,
        })
    }

    /// The session on `socket`, dialed to reach `expected`, with the peer it
    /// authenticated and its channel. In a hole punch both ends dial, and one
    /// takes TLS's and yamux's listening `role`: its certificate goes first, so
    /// it learns only afterwards who the peer is.
    pub(crate) async fn dial<C>(
        self,
        socket: C,
        role: Endpoint,
        expected: Expected,
    ) -> Result<(PeerId, Session<C>, Channel), Error>
    where
        C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        if role.is_listener() {
            let session = self.accept(socket).await?;
            return if expected.admits(&session.0) {
                Ok(session)
            } else {
                Err(Error::UnexpectedPeer)
            };
        }
        let (_, io) = dialer_select_proto(socket, [PROTOCOL], Version::V1).await?;
        // libp2p's TLS sends no server name: an address makes rustls leave it
        // out.
        let name = ServerName::IpAddress(core::net::Ipv4Addr::UNSPECIFIED.into());
        let tls = TlsConnector::from(Arc::new(self.client.expecting(expected.clone())));
        let stream = tls.connect(name, io).await.map_err(|e| {
            if expected.met_another() {
                Error::UnexpectedPeer
            } else {
                Error::Io(e)
            }
        })?;
        let (peer, stream, channel) = authenticated(stream.into())?;
        let (_, io) = dialer_select_proto(stream, [muxer::PROTOCOL], Version::V1).await?;
        let session = self.yamux.upgrade_outbound(io, muxer::PROTOCOL).await?;
        Ok((peer, session, channel))
    }

    /// The session on `socket`, which a peer dialed, with the peer it
    /// authenticated and its channel.
    pub(crate) async fn accept<C>(self, socket: C) -> Result<(PeerId, Session<C>, Channel), Error>
    where
        C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (_, io) = listener_select_proto(socket, [PROTOCOL]).await?;
        let stream = TlsAcceptor::from(self.server).accept(io).await?;
        let (peer, stream, channel) = authenticated(stream.into())?;
        let (_, io) = listener_select_proto(stream, [muxer::PROTOCOL]).await?;
        let session = self.yamux.upgrade_inbound(io, muxer::PROTOCOL).await?;
        Ok((peer, session, channel))
    }
}

/// `stream`, whose handshake is done, with its peer and its channel.
fn authenticated<C>(stream: TlsStream<C>) -> Result<(PeerId, TlsStream<C>, Channel), Error> {
    let channel = match &stream {
        TlsStream::Client(stream) => channel(|out, label, context| {
            let session = stream.get_ref().1;
            session.export_keying_material(out, label, Some(context))?;
            Ok(())
        }),
        TlsStream::Server(stream) => channel(|out, label, context| {
            let session = stream.get_ref().1;
            session.export_keying_material(out, label, Some(context))?;
            Ok(())
        }),
    }
    .map_err(Error::NoBinding)?;
    let (_, session) = stream.get_ref();
    let peer = session
        .peer_certificates()
        .and_then(peer_id)
        .ok_or(Error::NoIdentity)?;
    Ok((peer, stream, channel))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use core::net::Ipv4Addr;
    use core::time::Duration;

    use libp2p_core::Multiaddr;
    use libp2p_core::multiaddr::Protocol;
    use libp2p_tcp::tokio::TcpStream;
    use libp2p_tls::certificate::generate;
    use rustls::client::ResolvesClientCert;
    use rustls::crypto::aws_lc_rs::sign::any_supported_type;
    use rustls::sign::CertifiedKey;
    use rustls::{CipherSuite, NamedGroup};

    use super::*;
    use crate::expected::Expectations;

    #[test]
    fn a_session_that_exports_nothing_has_no_channel() {
        assert!(channel(|_, _, _| Err(())).is_err());
    }

    /// What a dialer with `config` offers: groups, signature schemes, cipher
    /// suites and protocol names.
    fn offered(
        config: ClientConfig,
    ) -> (
        Vec<NamedGroup>,
        Vec<SignatureScheme>,
        Vec<CipherSuite>,
        Vec<Vec<u8>>,
    ) {
        let name = ServerName::IpAddress(Ipv4Addr::LOCALHOST.into());
        let mut dialer = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let mut hello = Vec::new();
        dialer.write_tls(&mut hello).unwrap();
        let mut acceptor = rustls::server::Acceptor::default();
        acceptor.read_tls(&mut hello.as_slice()).unwrap();
        let accepted = acceptor.accept().unwrap().unwrap();
        let hello = accepted.client_hello();
        (
            hello.named_groups().unwrap().to_vec(),
            hello.signature_schemes().to_vec(),
            hello.cipher_suites().to_vec(),
            hello.alpn().unwrap().map(<[u8]>::to_vec).collect(),
        )
    }

    /// A dialer that expects `key(2)`.
    fn dialer() -> ClientConfig {
        let peer = Protocol::P2p(key(2).public().to_peer_id());
        let expected = Expectations::default().of(&Multiaddr::empty().with(peer));
        Client::new(&key(1)).unwrap().expecting(expected.unwrap())
    }

    #[test]
    fn a_dialer_offers_the_hybrid_alone_and_the_rest_as_libp2p_tls() {
        let (groups, schemes, suites, names) = offered(dialer());
        let theirs = libp2p_tls::make_client_config(&key(1), None).unwrap();
        let (_, their_schemes, their_suites, their_names) = offered(theirs);
        assert_eq!(groups, [NamedGroup::X25519MLKEM768]);
        assert_eq!(schemes, their_schemes);
        // A listener asks a dialer for the same ones.
        assert_eq!(AnyDialer.supported_verify_schemes(), their_schemes);
        assert_eq!(suites, their_suites);
        // In the order of `suites.md` 2.6, so two devices take the first.
        assert_eq!(
            suites,
            [
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_AES_128_GCM_SHA256,
            ]
        );
        assert_eq!(names, their_names);
    }

    #[test]
    fn a_listener_takes_the_hybrid_alone_and_the_rest_as_libp2p_tls() {
        let ours = server_config(&key(1)).unwrap();
        let theirs = libp2p_tls::make_server_config(&key(1)).unwrap();
        let suites = |config: &ServerConfig| config.crypto_provider().cipher_suites.clone();
        let groups = &ours.crypto_provider().kx_groups;
        let groups: Vec<_> = groups.iter().map(|group| group.name()).collect();
        assert_eq!(groups, [NamedGroup::X25519MLKEM768]);
        assert_eq!(suites(&ours), suites(&theirs));
        assert_eq!(ours.alpn_protocols, theirs.alpn_protocols);
    }

    /// Unlike `libp2p-tls`'s, which write them to a file on request (TM-6).
    #[test]
    fn no_session_secret_is_logged() {
        let logs = [dialer().key_log, server_config(&key(1)).unwrap().key_log];
        for log in logs {
            assert_eq!(format!("{log:?}"), "NoKeyLog");
        }
    }

    /// Runs a handshake between `client` and a listener whose identity is
    /// `key(2)`: whose certificate the listener took, or why either refused.
    fn accepted(client: ClientConfig) -> Result<PeerId, rustls::Error> {
        let name = ServerName::IpAddress(Ipv4Addr::LOCALHOST.into());
        let mut client = rustls::ClientConnection::new(Arc::new(client), name).unwrap();
        let config = server_config(&key(2)).unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        while server.is_handshaking() {
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            assert!(!wire.is_empty(), "the handshake stalled");
            let mut rest = wire.as_slice();
            while !rest.is_empty() {
                server.read_tls(&mut rest).unwrap();
                server.process_new_packets()?;
            }
            let mut wire = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
            let mut rest = wire.as_slice();
            while !rest.is_empty() {
                client.read_tls(&mut rest).unwrap();
                client.process_new_packets()?;
            }
        }
        Ok(peer_id(server.peer_certificates().unwrap()).unwrap())
    }

    /// Shows a listener these certificates, or none.
    #[derive(Debug)]
    struct Shows(Option<Arc<CertifiedKey>>);

    impl ResolvesClientCert for Shows {
        fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
            self.0.clone()
        }

        fn has_certs(&self) -> bool {
            self.0.is_some()
        }
    }

    /// As `libp2p-tls`'s listener does.
    #[test]
    fn a_listener_takes_only_a_dialer_that_proves_one_certificate() {
        let (certificate, own) = generate(&key(1)).unwrap();
        let (second, other) = generate(&key(1)).unwrap();
        let shows = |chain: &[&CertificateDer<'static>], key| {
            let chain = chain.iter().copied().cloned().collect();
            let key = any_supported_type(key).unwrap();
            let mut config = dialer();
            let certified = Arc::new(CertifiedKey::new(chain, key));
            config.client_auth_cert_resolver = Arc::new(Shows(Some(certified)));
            accepted(config)
        };
        let peer = key(1).public().to_peer_id();
        assert_eq!(accepted(dialer()), Ok(peer));
        assert_eq!(shows(&[&certificate], &own), Ok(peer));
        // Someone who only copied the certificate.
        assert_eq!(
            shows(&[&certificate], &other),
            Err(CertificateError::BadSignature.into())
        );
        assert_eq!(
            shows(&[&certificate, &second], &own),
            Err(rustls::Error::General("more than one certificate".into()))
        );
        // One that names no libp2p identity.
        let garbage = CertificateDer::from(vec![0x30, 0]);
        assert_eq!(
            shows(&[&garbage], &own),
            Err(CertificateError::BadEncoding.into())
        );
        let mut none = dialer();
        none.client_auth_cert_resolver = Arc::new(Shows(None));
        assert_eq!(accepted(none), Err(rustls::Error::NoCertificatesPresented));
    }

    /// A configuration that was given no peer to expect fails closed.
    #[test]
    fn a_dialer_that_expects_nobody_admits_nobody() {
        let unexpecting = Client::new(&key(1)).unwrap().0;
        assert_eq!(
            accepted(unexpecting),
            Err(CertificateError::ApplicationVerificationFailure.into())
        );
    }

    fn key(byte: u8) -> Keypair {
        Keypair::ed25519_from_bytes([byte; 32]).unwrap()
    }

    /// The upgrades of the two ends of one TCP connection, both dialed: by
    /// `key(1)` as TLS's client and by `key(2)` as its server, each expecting
    /// the key given.
    async fn punch(
        one_expects: u8,
        two_expects: u8,
    ) -> [Result<(PeerId, Session<TcpStream>, Channel), Error>; 2] {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let to = listener.local_addr().unwrap();
        let (dialed, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(to), listener.accept());
        let run = |own, socket, role, expects| {
            let yamux = muxer::Config::new(4, Duration::from_secs(1)).unwrap();
            let peer = Protocol::P2p(key(expects).public().to_peer_id());
            let expected = Expectations::default().of(&Multiaddr::empty().with(peer));
            let upgrade = Upgrade::new(&key(own), yamux).unwrap();
            upgrade.dial(TcpStream(socket), role, expected.unwrap())
        };
        let (one, two) = tokio::join!(
            run(1, dialed.unwrap(), Endpoint::Dialer, one_expects),
            run(2, accepted.unwrap().0, Endpoint::Listener, two_expects),
        );
        [one, two]
    }

    /// A hole punch has both ends dial, and turns the role of one round: the
    /// ends then agree on who is TLS's and yamux's client.
    #[tokio::test]
    async fn two_dialers_with_one_role_turned_round_get_one_session() {
        let [one, two] = punch(2, 1).await;
        let ((peer_of_one, _one, a), (peer_of_two, _two, b)) = (one.unwrap(), two.unwrap());
        assert_eq!(peer_of_one, key(2).public().to_peer_id());
        assert_eq!(peer_of_two, key(1).public().to_peer_id());
        assert!(a == b, "two channels for one session");
    }

    #[tokio::test]
    async fn a_dialer_whose_role_is_turned_round_refuses_another_peer_too() {
        let [_, two] = punch(2, 3).await;
        assert!(matches!(two, Err(Error::UnexpectedPeer)));
    }
}
