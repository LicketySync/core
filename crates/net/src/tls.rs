// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! TLS 1.3 as every connection uses it (`suites.md` 2.6): `libp2p-tls`'s
//! configurations with session resumption off, the peer's identity, and the
//! channel binding (`protocol.md` 3.3, TM-33). [`Upgrade`] is TCP's half; QUIC
//! has TLS inside it.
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
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme,
};

use crate::expected::Expected;
use crate::muxer;

/// The protocol name multistream-select negotiates on TCP.
const PROTOCOL: &str = "/tls/1.0.0";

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
    pub(crate) fn new(keypair: &Keypair) -> Result<Self, GenError> {
        let mut config = libp2p_tls::make_client_config(keypair, None)?;
        config.resumption = Resumption::disabled();
        Ok(Self(config))
    }

    /// The configuration of a dial to `expected`.
    pub(crate) fn expecting(&self, expected: Expected) -> ClientConfig {
        let mut config = self.0.clone();
        let verifier = Arc::new(Verifier(expected));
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
/// answers whether the dial expects that peer.
#[derive(Debug)]
struct Verifier(Expected);

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::General("more than one certificate".into()));
        }
        // Checks the dates, the certificate's own signature and the identity's.
        // `verify_tls13_signature`, which TLS 1.3 always calls next, judges whose
        // it is.
        libp2p_tls::certificate::parse(certificate)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // Not expected: the configuration has TLS 1.3 alone.
        Err(rustls::Error::General("TLS 1.2".into()))
    }

    /// That whoever answers holds the certificate's key, not only a copy of the
    /// certificate, and is the expected peer.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let certificate = libp2p_tls::certificate::parse(certificate)?;
        certificate.verify_signature(signature.scheme, message, signature.signature())?;
        if !self.0.admits(&certificate.peer_id()) {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(HandshakeSignatureValid::assertion())
    }

    /// `libp2p-tls`'s, in its order: every scheme that a libp2p certificate
    /// may be signed with.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

/// The configuration of a listener whose identity is `keypair`.
pub(crate) fn server_config(keypair: &Keypair) -> Result<ServerConfig, GenError> {
    let mut config = libp2p_tls::make_server_config(keypair)?;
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
    pub(crate) fn new(keypair: &Keypair, yamux: muxer::Config) -> Result<Self, GenError> {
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

    use super::*;
    use crate::expected::Expectations;

    #[test]
    fn a_session_that_exports_nothing_has_no_channel() {
        assert!(channel(|_, _, _| Err(())).is_err());
    }

    /// The signature schemes that a dialer with `config` offers.
    fn offered(config: ClientConfig) -> Vec<SignatureScheme> {
        let name = ServerName::IpAddress(Ipv4Addr::LOCALHOST.into());
        let mut dialer = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let mut hello = Vec::new();
        dialer.write_tls(&mut hello).unwrap();
        let mut acceptor = rustls::server::Acceptor::default();
        acceptor.read_tls(&mut hello.as_slice()).unwrap();
        let accepted = acceptor.accept().unwrap().unwrap();
        accepted.client_hello().signature_schemes().to_vec()
    }

    #[test]
    fn a_dialer_offers_the_signature_schemes_of_libp2p_tls() {
        let peer = Protocol::P2p(key(2).public().to_peer_id());
        let expected = Expectations::default().of(&Multiaddr::empty().with(peer));
        let ours = Client::new(&key(1)).unwrap().expecting(expected.unwrap());
        let theirs = libp2p_tls::make_client_config(&key(1), None).unwrap();
        assert_eq!(offered(ours), offered(theirs));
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
