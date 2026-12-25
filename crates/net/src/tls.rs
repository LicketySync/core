// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! TLS 1.3 as every connection uses it (`suites.md` 2.6): `libp2p-tls`'s
//! configurations with session resumption off, the peer's identity, and the
//! channel binding (`protocol.md` 3.3, TM-33). [`Upgrade`] is TCP's half; QUIC
//! has TLS inside it.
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
use libp2p_core::{ConnectedPoint, Negotiated};
use libp2p_identity::{Keypair, PeerId};
use libp2p_tls::certificate::GenError;
use licketysync_keys::labels::HANDSHAKE_CHANNEL_BINDING;
use licketysync_protocol::channel::{BINDING_LEN, Channel};
use multistream_select::{NegotiationError, Version, dialer_select_proto, listener_select_proto};
use rustls::client::Resumption;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ServerConfig};

use crate::muxer;

/// The protocol name multistream-select negotiates on TCP.
const PROTOCOL: &str = "/tls/1.0.0";

/// The configuration of a dialer whose identity is `keypair`.
pub(crate) fn client_config(keypair: &Keypair) -> Result<ClientConfig, GenError> {
    let mut config = libp2p_tls::make_client_config(keypair, None)?;
    config.resumption = Resumption::disabled();
    Ok(config)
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
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    yamux: muxer::Config,
}

impl Upgrade {
    /// The upgrade of a device whose libp2p identity is `keypair`.
    pub(crate) fn new(keypair: &Keypair, yamux: muxer::Config) -> Result<Self, GenError> {
        Ok(Self {
            client: Arc::new(client_config(keypair)?),
            server: Arc::new(server_config(keypair)?),
            yamux,
        })
    }

    /// The session on `socket`, with the peer it authenticated and its channel.
    pub(crate) async fn run<C>(
        self,
        socket: C,
        endpoint: ConnectedPoint,
    ) -> Result<(PeerId, Session<C>, Channel), Error>
    where
        C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        // The role the dial asks for, which a hole punch may turn round.
        let dials = matches!(
            endpoint,
            ConnectedPoint::Dialer { role_override, .. } if role_override.is_dialer()
        );
        if dials {
            let (_, io) = dialer_select_proto(socket, [PROTOCOL], Version::V1).await?;
            // libp2p's TLS sends no server name: an address makes rustls
            // leave it out.
            let name = ServerName::IpAddress(core::net::Ipv4Addr::UNSPECIFIED.into());
            let stream = TlsConnector::from(self.client).connect(name, io).await?;
            let (peer, stream, channel) = authenticated(stream.into())?;
            let (_, io) = dialer_select_proto(stream, [muxer::PROTOCOL], Version::V1).await?;
            let session = self.yamux.upgrade_outbound(io, muxer::PROTOCOL).await?;
            Ok((peer, session, channel))
        } else {
            let (_, io) = listener_select_proto(socket, [PROTOCOL]).await?;
            let stream = TlsAcceptor::from(self.server).accept(io).await?;
            let (peer, stream, channel) = authenticated(stream.into())?;
            let (_, io) = listener_select_proto(stream, [muxer::PROTOCOL]).await?;
            let session = self.yamux.upgrade_inbound(io, muxer::PROTOCOL).await?;
            Ok((peer, session, channel))
        }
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

    use libp2p_core::Endpoint;
    use libp2p_core::Multiaddr;
    use libp2p_core::transport::PortUse;
    use libp2p_tcp::tokio::TcpStream;

    use super::*;

    #[test]
    fn a_session_that_exports_nothing_has_no_channel() {
        assert!(channel(|_, _, _| Err(())).is_err());
    }

    /// A hole punch has both ends dial, and turns the role of one round: the
    /// ends then agree on who is TLS's and yamux's client.
    #[tokio::test]
    async fn two_dialers_with_one_role_turned_round_get_one_session() {
        let keys = [1, 2].map(|seed| Keypair::ed25519_from_bytes([seed; 32]).unwrap());
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let to = listener.local_addr().unwrap();
        let (dialed, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(to), listener.accept());
        let run = |keypair: &Keypair, socket, role_override| {
            let yamux = muxer::Config::new(4, core::time::Duration::from_secs(1)).unwrap();
            Upgrade::new(keypair, yamux).unwrap().run(
                TcpStream(socket),
                ConnectedPoint::Dialer {
                    address: Multiaddr::empty(),
                    role_override,
                    port_use: PortUse::Reuse,
                },
            )
        };
        let (one, two) = tokio::join!(
            run(&keys[0], dialed.unwrap(), Endpoint::Dialer),
            run(&keys[1], accepted.unwrap().0, Endpoint::Listener),
        );
        let ((peer_of_one, _one, a), (peer_of_two, _two, b)) = (one.unwrap(), two.unwrap());
        assert_eq!(peer_of_one, keys[1].public().to_peer_id());
        assert_eq!(peer_of_two, keys[0].public().to_peer_id());
        assert!(a == b, "two channels for one session");
    }
}
