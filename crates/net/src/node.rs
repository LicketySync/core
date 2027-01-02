// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The swarm: a device's two transports, its limits and the sync behaviour
//! (`suites.md` 2.6; TM-1, TM-22).
//!
//! - **QUIC** ([`quic`], on quinn): TLS 1.3 is part of QUIC, with
//!   X25519MLKEM768, on `aws-lc-rs`, as its only key exchange (`tls`). A
//!   dialer's address is validated, and these limits asked, before its
//!   handshake.
//! - **TCP** (`libp2p-tcp`): multistream-select offers exactly one security
//!   protocol, `/tls/1.0.0` (`tls`, the same configurations), then
//!   exactly one muxer, `/yamux/1.0.0` ([`muxer`]: yamux with a fixed
//!   256 KiB window a stream). A dialer that proposes anything else
//!   (Noise, plaintext) is answered `na` and gets no connection: no
//!   unencrypted listener or dialer exists here.
//!
//! Each side's TLS certificate carries its libp2p identity, which the other
//! side verifies; the peer ID a connection reports is the one its peer
//! proved. A dial names the peer ID it expects ([`dial_opts`]), or is LAN
//! discovery's and expects the device of a beacon; any other dial is refused.
//! The dialer's TLS checks that the listener is that peer before the dialer's
//! own certificate, and so its identity, goes out (the threat model's 3.1;
//! TM-32: the peer is known by its key). The folder proof stays the protocol's.
//!
//! A QUIC dial leaves from the endpoint of a QUIC listener of the same
//! address family (one on loopback, for a loopback address) when the swarm
//! has one; with none, the transport binds a dialing socket of its own on
//! every address (`0.0.0.0` or `[::]`, port 0). The tests and
//! `examples/spike.rs` therefore listen on 127.0.0.1 before they dial
//! (TM-31). Beneath either, quinn-udp's checks for GSO and GRO bind a socket
//! on `[::]`, port 0, set one option and close it without sending. Phase 1:
//! the daemon listens on the addresses the user turned on before it dials, so
//! its dials leave from those endpoints, and a dial with no listener of its
//! family is an item for the phase 1 dial path.
//!
//! Every connection is bound to its TLS session: the event of each stream
//! brings the channel, with 32 bytes of the session's exporter
//! ([`sync::Event`]; TM-33). No session is resumed.
//!
//! The TCP upgrade (negotiation, TLS, yamux) ends after
//! [`Limits::handshake_timeout`], which `libp2p`'s own `SwarmBuilder` does not
//! set, so that a connection that never speaks cannot hold a pending slot
//! for ever. Its close ends after [`Limits::close_timeout`] ([`muxer`]), so
//! that a peer that stops reading cannot hold an established one.
//!
//! No node is built on an operating system where `net` has no process-memory
//! limit ([`has_memory_limit`]): on iOS today (TM-22's residual (d)),
//! [`build`] returns [`BuildError::NoMemoryLimitOnThisPlatform`] before it
//! does anything else, so that `net` does not start there until the limit
//! exists.

use core::convert::Infallible;
use core::fmt;
use core::task::{Context, Poll};

use futures::future::Either;
use libp2p_core::muxing::StreamMuxerBox;
use libp2p_core::transport::timeout::TransportTimeout;
use libp2p_core::transport::{Boxed, PortUse, Transport as _};
use libp2p_core::{Endpoint, Multiaddr};
use libp2p_identity::{DecodingError, PeerId};
use libp2p_swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm,
};
use licketysync_keys::device::Libp2pIdentity;

use crate::binding::{self, Bound};
use crate::expected::Expectations;
use crate::limits::{Limits, LimitsError, has_memory_limit};
use crate::provider::{self, ProviderError};
use crate::tls::{self, TlsConfigError};
use crate::{admission, identity, interfaces, lan, muxer, quic, sync, tcp};

pub use libp2p_swarm::dial_opts;

/// The environment variable through which rustls's `KeyLogFile` writes each
/// session's secrets to a file. This crate's configurations log none, but
/// `libp2p-tls` puts it in all of its own, so a node is not built while the
/// variable is set (TM-6: session keys never reach a file or a log).
pub const KEY_LOG_VARIABLE: &str = "SSLKEYLOGFILE";

/// A device's swarm.
pub type Swarm = libp2p_swarm::Swarm<Behaviour>;

/// The behaviours of a node, in the order the swarm consults them: the
/// connection limits, admission by source ([`admission`]), the memory limit
/// (none on iOS yet, TM-22's residual (d)), the sync streams, then LAN
/// discovery ([`lan`]), once it is enabled.
///
/// Written out, not derived: the derive would run each behaviour's handler
/// beside the others, and give an inbound stream the longest of their
/// negotiation timeouts, which for the three limit behaviours' handlers (they
/// run no protocol) is `libp2p-swarm`'s 10 s default. Here a connection's one
/// handler is the sync behaviour's, so every stream negotiates within
/// [`Limits::negotiation_timeout`]; the limit behaviours give only their
/// verdicts.
pub struct Behaviour {
    connection_limits: libp2p_connection_limits::Behaviour,
    admission: admission::Behaviour,
    memory_limit: MemoryLimit,
    sync: sync::Behaviour,
    lan: Option<lan::Behaviour>,
    /// Whom LAN discovery's dials expect, for the transports.
    expectations: Expectations,
}

/// The process-memory limit: `libp2p-memory-connection-limits`, which
/// refuses every new connection, inbound or outbound, while the process's
/// resident memory is above [`Limits::max_process_memory_bytes`].
#[cfg(not(target_os = "ios"))]
type MemoryLimit = libp2p_memory_connection_limits::Behaviour;

/// On iOS, where `libp2p-memory-connection-limits` does not build (its
/// sysinfo 0.38 needs libc items that libc keeps for macOS), a behaviour that
/// refuses nothing, there only so that [`Behaviour`] compiles: [`build`]
/// refuses on iOS before it would make one ([`has_memory_limit`]; TM-22's
/// residual (d)), so no node runs with it. Phase 4 replaces it with an iOS
/// memory check of `net`'s own or an upstream fix.
#[cfg(target_os = "ios")]
type MemoryLimit = libp2p_swarm::dummy::Behaviour;

#[cfg(not(target_os = "ios"))]
fn memory_limit(limits: &Limits) -> MemoryLimit {
    libp2p_memory_connection_limits::Behaviour::with_max_bytes(limits.max_process_memory_bytes)
}

#[cfg(target_os = "ios")]
fn memory_limit(_limits: &Limits) -> MemoryLimit {
    libp2p_swarm::dummy::Behaviour
}

/// The process's resident memory, read as the memory limit reads it. The limit
/// takes a reading that fails for none in use, and then refuses nothing.
fn resident_memory() -> Option<usize> {
    memory_stats::memory_stats().map(|memory| memory.physical_mem)
}

impl fmt::Debug for Behaviour {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Behaviour")
            .field("sync", &self.sync)
            .finish_non_exhaustive()
    }
}

impl Behaviour {
    /// The sync behaviour, to open streams.
    pub fn sync(&mut self) -> &mut sync::Behaviour {
        &mut self.sync
    }

    /// The peer of `connection` proved a key to a folder that is open on it
    /// now. Until this is called an inbound connection holds one of its class's
    /// places for strangers ([`Limits::max_unproved_incoming_per_class`]).
    /// Answers whether it did until now.
    pub fn proved(&mut self, connection: ConnectionId) -> bool {
        self.admission.proved(connection)
    }

    /// Adds LAN discovery, once: a node that has it keeps it and answers
    /// `false`. Its folders and ports change through [`Self::lan`]. While it
    /// runs, it alone calls [`Self::set_link_prefixes`], with its own readings
    /// of the interfaces; when it stops it sets none and reports
    /// [`lan::Event::Stopped`].
    #[must_use = "`false` means that `lan` was dropped"]
    pub fn enable_lan(&mut self, mut lan: lan::Behaviour) -> bool {
        if self.lan.is_some() {
            return false;
        }
        for (connection, peer) in self.sync.connections() {
            lan.connected(connection, peer);
        }
        self.lan = Some(lan);
        true
    }

    /// LAN discovery, once enabled.
    pub fn lan(&mut self) -> Option<&mut lan::Behaviour> {
        self.lan.as_mut()
    }

    /// The prefixes admission counts as the LAN's, beside the fixed ranges.
    #[must_use]
    pub fn link_prefixes(&self) -> &[admission::Prefix] {
        self.admission.link_prefixes()
    }

    /// Sets the prefixes of the addresses this device's beacon interfaces
    /// hold (`protocol.md` §3.7: no tunnel or VPN), so that inbound
    /// connections from inside them count as the LAN's, each address a
    /// source of its own ([`admission`]). While LAN discovery runs the
    /// prefixes are its own, and nothing else calls this.
    pub fn set_link_prefixes(&mut self, prefixes: Vec<admission::Prefix>) {
        self.admission.set_link_prefixes(prefixes);
    }

    /// Reads the interfaces from `source`, and when their link prefixes
    /// changed since `watch`'s last reading, sets them
    /// ([`Self::set_link_prefixes`]). Called at start and whenever the
    /// interfaces may have changed, but not while LAN discovery runs, which
    /// sets the prefixes itself. When it reports [`lan::Event::Stopped`] they
    /// are none: call this with a fresh `watch`, since an old one sees no
    /// change and sets nothing.
    ///
    /// # Errors
    ///
    /// When `source` cannot list the interfaces; the prefixes and `watch`
    /// then stay as they were.
    pub fn follow_interfaces(
        &mut self,
        watch: &mut interfaces::Watch,
        source: &mut impl interfaces::Interfaces,
    ) -> std::io::Result<interfaces::Changes> {
        let changes = watch.update(&source.list()?);
        if let Some(prefixes) = &changes.prefixes {
            self.set_link_prefixes(prefixes.clone());
        }
        Ok(changes)
    }
}

/// A limit behaviour's event, which never exists, as the node's.
fn never<T>(event: ToSwarm<Infallible, Infallible>) -> ToSwarm<Event, T> {
    event
        .map_in(|never| match never {})
        .map_out(|never| match never {})
}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = sync::Handler;
    type ToSwarm = Event;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.connection_limits.handle_pending_inbound_connection(
            connection_id,
            local_addr,
            remote_addr,
        )?;
        self.admission
            .handle_pending_inbound_connection(connection_id, local_addr, remote_addr)?;
        self.memory_limit.handle_pending_inbound_connection(
            connection_id,
            local_addr,
            remote_addr,
        )?;
        self.sync
            .handle_pending_inbound_connection(connection_id, local_addr, remote_addr)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        // The limit behaviours' handlers run no protocol; only their verdicts
        // are kept.
        let libp2p_swarm::dummy::ConnectionHandler = self
            .connection_limits
            .handle_established_inbound_connection(connection_id, peer, local_addr, remote_addr)?;
        let libp2p_swarm::dummy::ConnectionHandler = self
            .admission
            .handle_established_inbound_connection(connection_id, peer, local_addr, remote_addr)?;
        let libp2p_swarm::dummy::ConnectionHandler = self
            .memory_limit
            .handle_established_inbound_connection(connection_id, peer, local_addr, remote_addr)?;
        self.sync.handle_established_inbound_connection(
            connection_id,
            peer,
            local_addr,
            remote_addr,
        )
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        let mut combined = self.connection_limits.handle_pending_outbound_connection(
            connection_id,
            maybe_peer,
            addresses,
            effective_role,
        )?;
        combined.extend(self.memory_limit.handle_pending_outbound_connection(
            connection_id,
            maybe_peer,
            addresses,
            effective_role,
        )?);
        combined.extend(self.sync.handle_pending_outbound_connection(
            connection_id,
            maybe_peer,
            addresses,
            effective_role,
        )?);
        if let Some(lan) = &mut self.lan {
            combined.extend(lan.handle_pending_outbound_connection(
                connection_id,
                maybe_peer,
                addresses,
                effective_role,
            )?);
        }
        // The swarm hands the dial to the transport next.
        let expected = self
            .lan
            .as_mut()
            .and_then(|lan| lan.expected(connection_id));
        self.expectations.note(addresses, expected);
        Ok(combined)
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let libp2p_swarm::dummy::ConnectionHandler = self
            .connection_limits
            .handle_established_outbound_connection(
                connection_id,
                peer,
                addr,
                role_override,
                port_use,
            )?;
        let libp2p_swarm::dummy::ConnectionHandler =
            self.memory_limit.handle_established_outbound_connection(
                connection_id,
                peer,
                addr,
                role_override,
                port_use,
            )?;
        let handler = self.sync.handle_established_outbound_connection(
            connection_id,
            peer,
            addr,
            role_override,
            port_use,
        )?;
        // Last: a dial it passes is taken as connected.
        if let Some(lan) = &mut self.lan {
            let libp2p_swarm::dummy::ConnectionHandler = lan
                .handle_established_outbound_connection(
                    connection_id,
                    peer,
                    addr,
                    role_override,
                    port_use,
                )?;
        }
        Ok(handler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        self.connection_limits.on_swarm_event(event);
        self.admission.on_swarm_event(event);
        self.memory_limit.on_swarm_event(event);
        self.sync.on_swarm_event(event);
        if let Some(lan) = &mut self.lan {
            lan.on_swarm_event(event);
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.sync
            .on_connection_handler_event(peer_id, connection_id, event);
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarm<Event, THandlerInEvent<Self>>> {
        if let Poll::Ready(event) = self.connection_limits.poll(cx) {
            return Poll::Ready(never(event));
        }
        if let Poll::Ready(event) = self.admission.poll(cx) {
            return Poll::Ready(never(event));
        }
        if let Poll::Ready(event) = self.memory_limit.poll(cx) {
            return Poll::Ready(never(event));
        }
        if let Poll::Ready(event) = self.sync.poll(cx) {
            return Poll::Ready(event.map_out(Event::Sync));
        }
        let Some(lan) = &mut self.lan else {
            return Poll::Pending;
        };
        let event = lan.poll(cx);
        if let Some(prefixes) = lan.take_prefixes() {
            self.admission.set_link_prefixes(prefixes);
        }
        event.map(|event| event.map_in(|never| match never {}).map_out(Event::Lan))
    }
}

/// What a node's behaviours report.
#[derive(Debug)]
pub enum Event {
    /// The sync behaviour's event.
    Sync(sync::Event),
    /// LAN discovery's event.
    Lan(lan::Event),
}

/// Why a node was not built.
#[derive(Debug)]
#[non_exhaustive]
pub enum BuildError {
    /// The operating system this runs on is one where `net` has no
    /// process-memory limit, iOS among them ([`has_memory_limit`]; TM-22's
    /// residual (d)).
    NoMemoryLimitOnThisPlatform,
    /// The process's resident memory cannot be read, so the process-memory
    /// limit would refuse nothing (TM-22).
    MemoryUnreadable,
    /// [`KEY_LOG_VARIABLE`] is set in the environment.
    KeyLogRequested,
    /// The process-default rustls provider is not the one `suites.md` 2.6
    /// requires.
    Provider(ProviderError),
    /// A limit is out of range.
    Limits(LimitsError),
    /// The identity's key was refused (not expected; see
    /// [`identity::keypair`]).
    Identity(DecodingError),
    /// TLS could not be configured for TCP.
    Tls(TlsConfigError),
    /// QUIC could not be configured.
    Quic(quic::ConfigError),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoMemoryLimitOnThisPlatform => write!(
                f,
                "no process-memory limit on this platform: net does not start without one"
            ),
            Self::MemoryUnreadable => write!(
                f,
                "how much memory this program uses cannot be read, so its limit would not \
                 hold; on Linux, /proc must be mounted and readable"
            ),
            Self::KeyLogRequested => write!(
                f,
                "{KEY_LOG_VARIABLE} is set: TLS session secrets would be written to a file"
            ),
            Self::Provider(e) => write!(f, "{e}"),
            Self::Limits(e) => write!(f, "{e}"),
            Self::Identity(e) => write!(f, "the libp2p identity was refused: {e}"),
            Self::Tls(e) => write!(f, "{e}"),
            Self::Quic(e) => write!(f, "QUIC was not configured: {e}"),
        }
    }
}

impl std::error::Error for BuildError {}

/// Builds the swarm of the device whose libp2p identity is `identity`, with
/// `limits`. Refuses first, before anything else, on an operating system
/// where `net` has no process-memory limit ([`has_memory_limit`]: iOS
/// today), then where the process's memory cannot be read, since the limit
/// would then refuse nothing. Installs the process-default rustls provider
/// ([`provider::install_default_provider`]). Must run inside a Tokio
/// runtime: connections run as Tokio tasks.
///
/// # Errors
///
/// [`BuildError`]: there is no memory limit on this platform, the process's
/// memory cannot be read, the key-log variable is set, the process default is
/// another provider, a limit is out of range, the identity's key is refused,
/// or TLS or QUIC could not be configured.
pub fn build(identity: &Libp2pIdentity, limits: &Limits) -> Result<Swarm, BuildError> {
    build_on(std::env::consts::OS, resident_memory, identity, limits)
}

/// [`build`] on the operating system `os`, where `memory` reads the process's
/// resident memory. `build` passes [`std::env::consts::OS`] and
/// [`resident_memory`]; a test passes others, to check the refusals on a
/// system it does not run on.
fn build_on(
    os: &str,
    memory: fn() -> Option<usize>,
    identity: &Libp2pIdentity,
    limits: &Limits,
) -> Result<Swarm, BuildError> {
    if !has_memory_limit(os) {
        return Err(BuildError::NoMemoryLimitOnThisPlatform);
    }
    // No process runs in no memory: a reading of 0 is a failed one.
    if memory().is_none_or(|bytes| bytes == 0) {
        return Err(BuildError::MemoryUnreadable);
    }
    if std::env::var_os(KEY_LOG_VARIABLE).is_some() {
        return Err(BuildError::KeyLogRequested);
    }
    provider::install_default_provider().map_err(BuildError::Provider)?;
    limits.check().map_err(BuildError::Limits)?;
    // The executor by which a connection's channel reaches its streams.
    let config = libp2p_swarm::Config::with_executor(binding::Executor);
    swarm(identity, limits, config)
}

/// The node on `config`, which brings its executor.
fn swarm(
    identity: &Libp2pIdentity,
    limits: &Limits,
    config: libp2p_swarm::Config,
) -> Result<Swarm, BuildError> {
    let keypair = identity::keypair(identity).map_err(BuildError::Identity)?;
    let peer_id = keypair.public().to_peer_id();
    let behaviour = behaviour(limits);
    let transport = transport(&keypair, limits, &behaviour.expectations)?;
    let config = config
        .with_idle_connection_timeout(limits.idle_timeout)
        .with_max_negotiating_inbound_streams(to_usize(limits.max_negotiating_inbound_streams));
    Ok(libp2p_swarm::Swarm::new(
        transport, behaviour, peer_id, config,
    ))
}

/// The node's behaviours, every bound taken from `limits`.
fn behaviour(limits: &Limits) -> Behaviour {
    Behaviour {
        connection_limits: libp2p_connection_limits::Behaviour::new(
            libp2p_connection_limits::ConnectionLimits::default()
                .with_max_pending_incoming(Some(limits.max_pending_incoming))
                .with_max_pending_outgoing(Some(limits.max_pending_outgoing))
                .with_max_established_incoming(Some(limits.max_established_incoming))
                .with_max_established_outgoing(Some(limits.max_established_outgoing))
                .with_max_established_per_peer(Some(limits.max_established_per_peer))
                .with_max_established(Some(limits.max_established_total)),
        ),
        admission: admission::Behaviour::new(limits),
        memory_limit: memory_limit(limits),
        sync: sync::Behaviour::new(
            limits.max_inbound_sync_streams,
            limits.negotiation_timeout,
            limits.first_stream_timeout,
        ),
        lan: None,
        expectations: Expectations::default(),
    }
}

/// QUIC, then TCP with TLS and yamux, as one transport.
fn transport(
    keypair: &libp2p_identity::Keypair,
    limits: &Limits,
    expectations: &Expectations,
) -> Result<Boxed<(PeerId, StreamMuxerBox)>, BuildError> {
    let yamux = muxer::Config::new(
        to_usize(limits.max_streams_per_connection),
        limits.close_timeout,
    )
    .ok_or(BuildError::Limits(LimitsError {
        field: "max_streams_per_connection",
        rule: "must be between 1 and YAMUX_MAX_STREAMS",
    }))?;
    let tls = tls::Upgrade::new(keypair, yamux).map_err(BuildError::Tls)?;
    let tcp = tcp::Transport::new(tls, limits.close_timeout, expectations.clone());
    let tcp = TransportTimeout::new(tcp, limits.handshake_timeout);
    let quic = quic::Config::new(keypair, limits).map_err(BuildError::Quic)?;
    let quic = quic::Transport::expecting(quic, expectations.clone());

    Ok(quic
        .map(|(peer, connection), _| {
            let channel = connection.channel();
            (peer, StreamMuxerBox::new(Bound::new(connection, channel)))
        })
        .or_transport(tcp.map(|(peer, session, channel), _| {
            (peer, StreamMuxerBox::new(Bound::new(session, channel)))
        }))
        .map(|either, _| match either {
            Either::Left(output) | Either::Right(output) => output,
        })
        .boxed())
}

fn to_usize(n: u32) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, reason = "test code")]
mod tests {
    use core::time::Duration;

    use futures::StreamExt as _;
    use libp2p_core::ConnectedPoint;
    use libp2p_swarm::behaviour::ConnectionEstablished;
    use libp2p_swarm::{ConnectionHandler as _, SwarmEvent};
    use licketysync_keys::secret::DeviceSeed;

    use super::*;

    /// The peer of the public test seed `[byte; 32]`, never a real key (TM-6).
    fn peer(byte: u8) -> PeerId {
        identity::peer_id(&Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes(
            [byte; 32],
        )))
        .unwrap()
    }

    /// Dials one node from another, with the plain Tokio executor, under which
    /// no connection's channel is known, on one side. Returns the first
    /// event there about a stream or a close.
    async fn without_a_channel(at_dialer: bool) -> SwarmEvent<Event> {
        provider::install_default_provider().unwrap();
        let node = |byte, plain| {
            let config = if plain {
                libp2p_swarm::Config::with_tokio_executor()
            } else {
                libp2p_swarm::Config::with_executor(binding::Executor)
            };
            let identity = Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([byte; 32]));
            swarm(&identity, &Limits::default(), config).unwrap()
        };
        let (mut dialer, mut listener) = (node(1, at_dialer), node(2, !at_dialer));
        listener
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        // Kept, so that nothing but the refusal ends the connection.
        let mut streams = Vec::new();
        let run = async {
            loop {
                let (event, by_dialer) = tokio::select! {
                    event = dialer.select_next_some() => (event, true),
                    event = listener.select_next_some() => (event, false),
                };
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        let dial = dial_opts::DialOpts::peer_id(peer(2)).addresses(vec![address]);
                        dialer.dial(dial.build()).unwrap();
                    }
                    SwarmEvent::ConnectionEstablished { connection_id, .. } if by_dialer => {
                        dialer.behaviour_mut().sync().open(peer(2), connection_id);
                    }
                    event @ (SwarmEvent::Behaviour(Event::Sync(_))
                    | SwarmEvent::ConnectionClosed { .. })
                        if by_dialer == at_dialer =>
                    {
                        return event;
                    }
                    SwarmEvent::Behaviour(Event::Sync(event)) => streams.push(event),
                    _ => {}
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(60), run)
            .await
            .unwrap()
    }

    /// TM-33: should `libp2p-swarm` run a connection's handler where its
    /// channel is not known, no stream is handed over, on either side.
    #[tokio::test]
    async fn a_dialer_that_knows_no_channel_opens_no_stream() {
        let event = without_a_channel(true).await;
        assert!(
            matches!(
                event,
                SwarmEvent::Behaviour(Event::Sync(sync::Event::OpenFailed {
                    error: sync::OpenError::NoChannel,
                    ..
                }))
            ),
            "{event:?}"
        );
    }

    #[tokio::test]
    async fn a_listener_that_knows_no_channel_accepts_no_stream_and_closes() {
        let event = without_a_channel(false).await;
        assert!(
            matches!(event, SwarmEvent::ConnectionClosed { cause: None, .. }),
            "{event:?}"
        );
    }

    /// A connection's one handler is the sync behaviour's, so every stream,
    /// inbound or outbound, negotiates within the limits' 5 s. Derived, the
    /// node would run the limit behaviours' handlers beside it, and an
    /// inbound stream would get the longest of their timeouts, `libp2p-swarm`'s
    /// 10 s.
    #[test]
    fn every_stream_negotiates_within_5_s_not_the_10_s_of_libp2p() {
        let mut node = behaviour(&Limits::default());
        let addr: Multiaddr = "/ip4/127.0.0.2/tcp/1".parse().unwrap();
        let inbound = node
            .handle_established_inbound_connection(
                ConnectionId::new_unchecked(1),
                peer(1),
                &addr,
                &addr,
            )
            .unwrap();
        let mut outbound = node
            .handle_established_outbound_connection(
                ConnectionId::new_unchecked(2),
                peer(2),
                &addr,
                Endpoint::Dialer,
                PortUse::Reuse,
            )
            .unwrap();
        for handler in [&inbound, &outbound] {
            assert_eq!(*handler.listen_protocol().timeout(), Duration::from_secs(5));
        }
        // An id from the behaviour (it answers at once, the swarm not having
        // told it of the connection), handed to the handler as the swarm would.
        outbound.on_behaviour_event(node.sync().open(peer(2), ConnectionId::new_unchecked(2)));
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        match outbound.poll(&mut cx) {
            Poll::Ready(libp2p_swarm::ConnectionHandlerEvent::OutboundSubstreamRequest {
                protocol,
            }) => assert_eq!(*protocol.timeout(), Duration::from_secs(5)),
            _ => panic!("no outbound request"),
        }
    }

    /// Tells `node` that `connection` to `peer` is established, as the swarm
    /// does, at `endpoint`.
    fn established(
        node: &mut Behaviour,
        connection: ConnectionId,
        peer: PeerId,
        endpoint: &ConnectedPoint,
    ) {
        node.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
            peer_id: peer,
            connection_id: connection,
            endpoint,
            failed_addresses: &[],
            other_established: 0,
        }));
    }

    /// What `refused` says, as `libp2p-connection-limits` words it.
    fn exceeded(refused: Option<ConnectionDenied>) -> String {
        refused
            .unwrap()
            .downcast_ref::<libp2p_connection_limits::Exceeded>()
            .unwrap()
            .to_string()
    }

    /// The node's own behaviour, as `build` makes it, holds 20 established
    /// inbound connections and 32 in all, so that peers who fill every
    /// inbound slot leave 12 for this side's dials (TM-22's residual (i)), and
    /// 32 outbound; each limit is named by its own refusal.
    #[test]
    fn established_connections_stop_at_20_inbound_leaving_12_for_dials_out_and_32_in_all() {
        let addr = Multiaddr::empty();
        let listener = ConnectedPoint::Listener {
            local_addr: addr.clone(),
            send_back_addr: addr.clone(),
        };
        let dialer = ConnectedPoint::Dialer {
            address: addr.clone(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::Reuse,
        };
        // Each from a source of its own, so that only the totals bind.
        let inbound = |node: &mut Behaviour, n: u8| {
            let connection = ConnectionId::new_unchecked(n.into());
            let remote: Multiaddr = format!("/ip4/127.0.0.{n}/tcp/1").parse().unwrap();
            let handler =
                node.handle_established_inbound_connection(connection, peer(n), &addr, &remote);
            if handler.is_ok() {
                established(node, connection, peer(n), &listener);
                assert!(node.proved(connection));
            }
            handler.err()
        };
        let outbound = |node: &mut Behaviour, n: u8| {
            let connection = ConnectionId::new_unchecked(n.into());
            let handler = node.handle_established_outbound_connection(
                connection,
                peer(n),
                &addr,
                Endpoint::Dialer,
                PortUse::Reuse,
            );
            if handler.is_ok() {
                established(node, connection, peer(n), &dialer);
            }
            handler.err()
        };

        let mut node = behaviour(&Limits::default());
        for n in 0..20 {
            assert!(inbound(&mut node, n).is_none(), "inbound {n}");
        }
        assert_eq!(
            exceeded(inbound(&mut node, 20)),
            "connection limit exceeded: at most 20 established incoming connections are allowed"
        );
        for n in 21..33 {
            assert!(outbound(&mut node, n).is_none(), "outbound {n}");
        }
        assert_eq!(
            exceeded(outbound(&mut node, 33)),
            "connection limit exceeded: at most 32 established connections are allowed"
        );

        let mut node = behaviour(&Limits::default());
        for n in 0..32 {
            assert!(outbound(&mut node, n).is_none(), "outbound {n}");
        }
        assert_eq!(
            exceeded(outbound(&mut node, 32)),
            "connection limit exceeded: at most 32 established outgoing connections are allowed"
        );
    }

    /// TM-22's residual (d) on `build`'s own path, from any OS: a node asked
    /// for iOS is refused, for want of a memory limit, before anything is
    /// built. `build` passes `std::env::consts::OS` to `build_on`; on Linux,
    /// macOS and Windows every other test of this crate builds its nodes
    /// through it.
    #[test]
    fn a_node_on_ios_is_refused_for_want_of_a_memory_limit() {
        // A public test seed, never a real key (TM-6).
        let seed = DeviceSeed::from_bytes([0xa1; 32]);
        let identity = Libp2pIdentity::from_device_seed(&seed);
        let refused = build_on("ios", resident_memory, &identity, &Limits::default()).err();
        assert!(matches!(
            refused,
            Some(BuildError::NoMemoryLimitOnThisPlatform)
        ));
        assert_ne!(BuildError::NoMemoryLimitOnThisPlatform.to_string(), "");
    }

    /// TM-22: a node whose memory limit could read nothing, and so would refuse
    /// nothing, is not built.
    #[tokio::test]
    async fn a_node_is_refused_where_the_memory_in_use_cannot_be_read() {
        // A public test seed, never a real key (TM-6).
        let seed = DeviceSeed::from_bytes([0xa2; 32]);
        let identity = Libp2pIdentity::from_device_seed(&seed);
        let on = |memory| build_on("linux", memory, &identity, &Limits::default()).err();
        for unread in [|| None, || Some(0)] {
            assert!(matches!(on(unread), Some(BuildError::MemoryUnreadable)));
        }
        assert!(on(|| Some(1)).is_none());
        assert!(BuildError::MemoryUnreadable.to_string().contains("/proc"));
    }

    /// What the check reads is this process's memory: it grows with what is
    /// used, not with what is only reserved.
    #[test]
    fn the_resident_memory_is_what_the_process_uses() {
        const ALONE: &str = "LICKETYSYNC_NET_TEST_ALONE";
        const HALF: usize = 32 << 20;
        // In a process of its own, as in `tests/yamux.rs`: `cargo test` runs the
        // other tests in this one, and what they give back hides the growth.
        if std::env::var_os(ALONE).is_none() {
            // It only names this test's own binary, to start it again.
            // nosemgrep: rust.lang.security.current-exe.current-exe
            let this = std::env::current_exe().unwrap();
            let test = "node::tests::the_resident_memory_is_what_the_process_uses";
            let out = std::process::Command::new(this)
                .args(["--exact", test, "--nocapture", "--test-threads=1"])
                .env(ALONE, "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(said.contains("1 passed"), "it did not run: {said}");
            return;
        }
        let before = resident_memory().unwrap();
        let mut held = Vec::<u8>::with_capacity(2 * HALF);
        let reserved = resident_memory().unwrap();
        assert!(reserved < before + HALF, "{before} then {reserved}");
        held.resize(2 * HALF, 1);
        let used = resident_memory().unwrap();
        assert_eq!(std::hint::black_box(&held).last(), Some(&1));
        assert!(used >= before + HALF, "{before} then {used}");
    }

    /// TM-22 (i): with every place for strangers held, from both classes, 8
    /// inbound slots are left to peers that prove a key.
    #[test]
    fn strangers_hold_at_most_12_of_the_20_inbound_slots() {
        let mut node = behaviour(&Limits::default());
        let local = Multiaddr::empty();
        let mut held = 0;
        for n in 1..=20 {
            for remote in ["/ip4/127.0.0.", "/ip4/203.0.113."] {
                held += 1;
                let id = ConnectionId::new_unchecked(held);
                let remote: Multiaddr = format!("{remote}{n}/tcp/1").parse().unwrap();
                let handler =
                    node.handle_established_inbound_connection(id, peer(n), &local, &remote);
                assert_eq!(handler.is_ok(), n <= 6, "{remote}");
            }
        }
    }

    /// A connection admission counted and the memory limit, consulted after
    /// it, refused: the swarm then reports a `ListenFailure`, which gives
    /// admission's slot back, so refusals elsewhere do not use up a source's
    /// share.
    #[cfg(not(target_os = "ios"))]
    #[test]
    fn a_refusal_after_admission_gives_the_slot_back_on_listen_failure() {
        // Any process is above one byte.
        let mut node = behaviour(&Limits {
            max_process_memory_bytes: 1,
            ..Limits::default()
        });
        let local: Multiaddr = "/ip4/127.0.0.1/tcp/9".parse().unwrap();
        let remote: Multiaddr = "/ip4/127.0.0.2/tcp/1".parse().unwrap();
        for n in 1..=8 {
            let id = ConnectionId::new_unchecked(n);
            let refused = node
                .handle_pending_inbound_connection(id, &local, &remote)
                .unwrap_err();
            assert!(
                refused
                    .downcast_ref::<libp2p_memory_connection_limits::MemoryUsageLimitExceeded>()
                    .is_some(),
                "refused by the memory limit, after admission admitted"
            );
            let error = libp2p_swarm::ListenError::Denied { cause: refused };
            node.on_swarm_event(FromSwarm::ListenFailure(
                libp2p_swarm::behaviour::ListenFailure {
                    local_addr: &local,
                    send_back_addr: &remote,
                    error: &error,
                    connection_id: id,
                    peer_id: None,
                },
            ));
        }
        // Eight refused, all released: the source's 4 are all free.
        for n in 100..104 {
            node.admission
                .handle_pending_inbound_connection(ConnectionId::new_unchecked(n), &local, &remote)
                .unwrap();
        }
    }

    /// The iOS build fix keeps the memory limit everywhere else, its bound
    /// taken from `limits` (`tests/transport.rs` checks that it refuses).
    #[cfg(not(target_os = "ios"))]
    #[test]
    fn memory_limit_off_ios_takes_its_bound_from_limits() {
        let limits = Limits {
            max_process_memory_bytes: 123_456_789,
            ..Limits::default()
        };
        assert_eq!(memory_limit(&limits).max_allowed_bytes(), 123_456_789);
    }

    /// A fake list of interfaces, or a failure to list them.
    struct Listing(std::io::Result<Vec<interfaces::Interface>>);

    impl interfaces::Interfaces for Listing {
        fn list(&mut self) -> std::io::Result<Vec<interfaces::Interface>> {
            match &self.0 {
                Ok(list) => Ok(list.clone()),
                Err(e) => Err(std::io::Error::new(e.kind(), "fake")),
            }
        }
    }

    /// TM-22 (b): once the node follows its interfaces, two hosts on the
    /// Wi-Fi's global IPv6 /64 are each a LAN source of their own, not one
    /// public source; a failed reading keeps the prefixes it had, and an
    /// interface that goes down takes its prefix with it.
    #[test]
    fn following_the_interfaces_sets_the_link_prefixes() {
        let mut node = behaviour(&Limits::default());
        let local: Multiaddr = "/ip6/::/tcp/1".parse().unwrap();
        let mut next = 0;
        let mut pend = |node: &mut Behaviour, remote: &str| {
            next += 1;
            node.admission.handle_pending_inbound_connection(
                ConnectionId::new_unchecked(next),
                &local,
                &remote.parse().unwrap(),
            )
        };
        let wifi = interfaces::Interface {
            index: 2,
            up: true,
            kind: interfaces::Kind::Link {
                broadcast: true,
                multicast: true,
            },
            addresses: vec![interfaces::Address {
                ip: "2001:db8:1:2::1".parse().unwrap(),
                prefix_len: 64,
                temporary: false,
            }],
        };
        let mut watch = interfaces::Watch::new();
        let changes = node
            .follow_interfaces(&mut watch, &mut Listing(Ok(vec![wifi.clone()])))
            .unwrap();
        assert_eq!(changes.came_up, vec![2]);
        let failed = node.follow_interfaces(
            &mut watch,
            &mut Listing(Err(std::io::ErrorKind::Other.into())),
        );
        assert!(failed.is_err());
        for _ in 0..4 {
            pend(&mut node, "/ip6/2001:db8:1:2::a/tcp/1").unwrap();
        }
        pend(&mut node, "/ip6/2001:db8:1:2::a/tcp/1").unwrap_err();
        pend(&mut node, "/ip6/2001:db8:1:2::b/tcp/1").unwrap();

        let down = interfaces::Interface { up: false, ..wifi };
        let changes = node
            .follow_interfaces(&mut watch, &mut Listing(Ok(vec![down])))
            .unwrap();
        assert_eq!(changes.went_down, vec![2]);
        // Off the LAN, the /64 is one source: two hosts share its 4.
        for _ in 0..2 {
            pend(&mut node, "/ip6/2001:db8:1:2::c/tcp/1").unwrap();
            pend(&mut node, "/ip6/2001:db8:1:2::d/tcp/1").unwrap();
        }
        pend(&mut node, "/ip6/2001:db8:1:2::d/tcp/1").unwrap_err();
    }

    /// What an earlier dial expected, one refused before a transport saw it,
    /// say, is not what a later one to the same address does.
    #[tokio::test]
    async fn a_dial_that_names_no_peer_takes_no_older_dials_expectation() {
        let identity = Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([1; 32]));
        let mut node = build(&identity, &Limits::default()).unwrap();
        let to: Multiaddr = "/ip4/127.0.0.1/tcp/1".parse().unwrap();
        let older = crate::expected::Expected::announcer(Vec::new());
        let expectations = &node.behaviour().expectations;
        expectations.note(core::slice::from_ref(&to), Some(older));
        node.dial(to).unwrap();
        let failed = loop {
            if let SwarmEvent::OutgoingConnectionError { error, .. } = node.select_next_some().await
            {
                break format!("{error:?}");
            }
        };
        assert!(failed.contains("NobodyExpected"), "{failed}");
    }
}
