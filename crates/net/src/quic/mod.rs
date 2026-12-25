// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Parts of this file are adapted from libp2p-quic 0.14.0's src/transport.rs, which
// is under this notice:
//
// Copyright 2017-2020 Parity Technologies (UK) Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

//! `net`'s own QUIC transport on quinn (TM-22 (a) and (b)).
//!
//! `libp2p-quic` 0.14 starts a TLS handshake for every first packet, before
//! anyone is asked whether the connection is wanted and whether or not its
//! source address is real. This transport is the same glue between quinn and
//! `libp2p-core`'s [`Transport`](libp2p_core::Transport), with two steps in
//! front of the handshake:
//!
//! 1. **The source is validated.** An attempt whose source has not proved that
//!    it receives what is sent to it is answered with a Retry a packet,
//!    stateless and smaller than the packet it answers, and forgotten (one
//!    whose token has expired or was another address's, with a packet that
//!    closes). Only an attempt that brings back the Retry's token goes on. It
//!    costs every inbound connection one round trip more.
//! 2. **The swarm is asked.** A validated attempt is reported before any TLS
//!    work: [`quinn::Incoming::accept`] runs when its upgrade is first polled.
//!    When the swarm's limits refuse it, the upgrade is dropped unpolled, and
//!    quinn answers with one packet and forgets it. A dialer's later first
//!    packets (a post-quantum hello takes two) may then count as an attempt
//!    each.
//!
//! What waits for either step is bounded too ([`crate::limits`]). The socket
//! beneath quinn (`socket`) sees to it that a small frame no longer keeps a read
//! of 64 KiB, a part of TM-22 (h).
//!
//! Not here: hole punching (phase 2), and QUIC's draft versions.

mod config;
mod connection;
mod socket;

use core::fmt;
use core::pin::Pin;
use core::task::{Context, Poll, Waker, ready};
use core::time::Duration;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;

use futures::future::BoxFuture;
use futures::stream::SelectAll;
use futures::{FutureExt as _, StreamExt as _, TryFutureExt as _};
use if_watch::IfEvent;
use if_watch::tokio::IfWatcher;
use libp2p_core::Endpoint;
use libp2p_core::multiaddr::{Multiaddr, Protocol};
use libp2p_core::transport::{DialOpts, ListenerId, PortUse, TransportError, TransportEvent};
use libp2p_identity::PeerId;

pub use config::{Config, ConfigError};
pub use connection::{Connection, Stream};

use crate::expected::Expectations;

/// The attempts a listener answers in one turn; it then lets the rest of the
/// swarm run, so that a flood does not hold it up.
const ANSWERS_PER_TURN: usize = 64;

/// Why QUIC did not listen or connect.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A socket, or watching the interfaces, failed.
    Io(io::Error),
    /// The dial could not start.
    Connect(quinn::ConnectError),
    /// The connection failed.
    Connection(quinn::ConnectionError),
    /// The dial was not configured (not expected).
    Config(ConfigError),
    /// The dial names no peer to expect.
    NobodyExpected,
    /// Another peer than the expected one answered.
    UnexpectedPeer,
    /// The peer's certificate names no libp2p identity (not expected: TLS has
    /// verified it).
    NoIdentity,
    /// The session gave no channel binding (not expected once its handshake is
    /// done).
    NoBinding,
    /// The handshake took longer than [`crate::limits::Limits::handshake_timeout`].
    HandshakeTimedOut,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Connect(e) => write!(f, "the dial could not start: {e}"),
            Self::Connection(e) => write!(f, "{e}"),
            Self::Config(e) => write!(f, "{e}"),
            Self::NobodyExpected => f.write_str("the dial names no peer to expect"),
            Self::UnexpectedPeer => f.write_str("another peer than the expected one answered"),
            Self::NoIdentity => f.write_str("the peer's certificate names no identity"),
            Self::NoBinding => f.write_str("the session gave no channel binding"),
            Self::HandshakeTimedOut => f.write_str("the handshake timed out"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<quinn::ConnectError> for Error {
    fn from(e: quinn::ConnectError) -> Self {
        Self::Connect(e)
    }
}

impl From<quinn::ConnectionError> for Error {
    fn from(e: quinn::ConnectionError) -> Self {
        Self::Connection(e)
    }
}

/// A handshake under way, or one not begun: nothing is spent on it before it
/// is first polled.
type Upgrade = BoxFuture<'static, Result<(PeerId, Connection), Error>>;

type Event = TransportEvent<Upgrade, Error>;

/// QUIC version 1 as the swarm's transport. Its addresses are
/// `/ip4/…/udp/…/quic-v1` and `/ip6/…/udp/…/quic-v1`, and a dial's names the
/// peer it expects after that. Must run inside a Tokio runtime.
#[derive(Debug)]
pub struct Transport {
    config: Config,
    expectations: Expectations,
    listeners: SelectAll<Listener>,
    /// The endpoint that dials leave from while no listener suits them, by
    /// whether it is IPv4's.
    dialers: HashMap<bool, quinn::Endpoint>,
    /// Woken when a listener is added.
    waker: Option<Waker>,
}

impl Transport {
    /// A transport that listens nowhere yet.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self::expecting(config, Expectations::default())
    }

    /// [`Self::new`], whose dials that name no peer expect what `expectations`
    /// says.
    pub(crate) fn expecting(config: Config, expectations: Expectations) -> Self {
        Self {
            config,
            expectations,
            listeners: SelectAll::new(),
            dialers: HashMap::new(),
            waker: None,
        }
    }

    /// The endpoint a dial to `remote` leaves from: a listener's of its address
    /// family (for a loopback address, one that listens on loopback), always
    /// the same of several, or else a socket of its own on every address.
    fn dialing_endpoint(
        &mut self,
        remote: SocketAddr,
        port_use: PortUse,
    ) -> Result<quinn::Endpoint, Error> {
        if port_use == PortUse::New {
            return Self::dialer(remote);
        }
        let suited: Vec<&Listener> = self
            .listeners
            .iter()
            .filter(|l| !l.closed && l.bound.is_ipv4() == remote.is_ipv4())
            .filter(|l| !remote.ip().is_loopback() || l.addresses.iter().any(IpAddr::is_loopback))
            .collect();
        if let Some(count) = u64::try_from(suited.len()).ok().filter(|count| *count > 0) {
            let mut hasher = DefaultHasher::new();
            remote.hash(&mut hasher);
            let chosen = usize::try_from(hasher.finish() % count).unwrap_or(0);
            if let Some(listener) = suited.get(chosen) {
                return Ok(listener.endpoint.clone());
            }
        }
        if let Some(endpoint) = self.dialers.get(&remote.is_ipv4()) {
            return Ok(endpoint.clone());
        }
        let endpoint = Self::dialer(remote)?;
        self.dialers.insert(remote.is_ipv4(), endpoint.clone());
        Ok(endpoint)
    }

    /// An endpoint on every address of `remote`'s family that accepts nothing.
    fn dialer(remote: SocketAddr) -> Result<quinn::Endpoint, Error> {
        let every: IpAddr = if remote.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let socket = UdpSocket::bind(SocketAddr::new(every, 0))?;
        Self::endpoint(None, socket)
    }

    fn endpoint(
        server: Option<quinn::ServerConfig>,
        socket: UdpSocket,
    ) -> Result<quinn::Endpoint, Error> {
        let config = config::endpoint_config();
        let runtime = Arc::new(quinn::TokioRuntime);
        let socket = quinn::Runtime::wrap_udp_socket(&*runtime, socket)?;
        let largest = u16::try_from(config.get_max_udp_payload_size()).unwrap_or(u16::MAX);
        let socket = Arc::new(socket::Socket::new(socket, largest.into()));
        Ok(quinn::Endpoint::new_with_abstract_socket(
            config, server, socket, runtime,
        )?)
    }

    fn listen(&self, id: ListenerId, address: SocketAddr) -> Result<Listener, Error> {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(address),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        if address.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.bind(&address.into())?;
        let socket = UdpSocket::from(socket);
        let bound = socket.local_addr()?;
        let endpoint = Self::endpoint(Some(self.config.server.clone()), socket)?;
        Listener::new(id, bound, endpoint, self.config.handshake_timeout)
    }
}

impl libp2p_core::Transport for Transport {
    type Output = (PeerId, Connection);
    type Error = Error;
    type ListenerUpgrade = Upgrade;
    type Dial = Upgrade;

    fn listen_on(
        &mut self,
        id: ListenerId,
        address: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        let Some(socket_address) = socket_address(&address) else {
            return Err(TransportError::MultiaddrNotSupported(address));
        };
        let listener = self
            .listen(id, socket_address)
            .map_err(TransportError::Other)?;
        self.listeners.push(listener);
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
        // Dials leave from the listener from now on; the dialing endpoint goes
        // with its last connection.
        self.dialers.remove(&socket_address.is_ipv4());
        Ok(())
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        // `listeners` drops it once it has reported its end.
        let listener = self.listeners.iter_mut().find(|l| l.id == id);
        listener.map(|l| l.close(Ok(()))).is_some()
    }

    fn dial(
        &mut self,
        address: Multiaddr,
        opts: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        let remote = socket_address(&address)
            .filter(|remote| remote.port() != 0 && !remote.ip().is_unspecified());
        // Dialing as the listener is hole punching.
        let (Some(remote), Endpoint::Dialer) = (remote, opts.role) else {
            return Err(TransportError::MultiaddrNotSupported(address));
        };
        let Some(expected) = self.expectations.of(&address) else {
            return Err(TransportError::Other(Error::NobodyExpected));
        };
        let client = self
            .config
            .dialing(expected.clone())
            .map_err(|e| TransportError::Other(Error::Config(e)))?;
        let endpoint = self
            .dialing_endpoint(remote, opts.port_use)
            .map_err(TransportError::Other)?;
        let limit = self.config.handshake_timeout;
        Ok(connection::handshake(
            // A name rustls takes, though the certificate is not checked
            // against it.
            move || Ok(endpoint.connect_with(client, remote, "l")?),
            limit,
        )
        .map_err(move |e| {
            if expected.met_another() {
                Error::UnexpectedPeer
            } else {
                e
            }
        })
        .boxed())
    }

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Event> {
        if let Poll::Ready(Some(event)) = self.listeners.poll_next_unpin(cx) {
            return Poll::Ready(event);
        }
        self.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// One listening socket: a stream of its events, which ends once it is closed.
struct Listener {
    id: ListenerId,
    /// The address its socket is bound to.
    bound: SocketAddr,
    endpoint: quinn::Endpoint,
    handshake_timeout: Duration,
    /// The next attempt.
    accept: BoxFuture<'static, Option<quinn::Incoming>>,
    /// Watches the device's addresses, when bound to every one of them.
    interfaces: Option<IfWatcher>,
    /// Whether its last poll failed.
    interfaces_failed: bool,
    /// The addresses it is reached at.
    addresses: HashSet<IpAddr>,
    /// An event to report first.
    next: Option<Event>,
    closed: bool,
    /// Woken when it is closed.
    waker: Option<Waker>,
}

impl fmt::Debug for Listener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Listener")
            .field("id", &self.id)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

fn accept(endpoint: &quinn::Endpoint) -> BoxFuture<'static, Option<quinn::Incoming>> {
    let endpoint = endpoint.clone();
    async move { endpoint.accept().await }.boxed()
}

impl Listener {
    fn new(
        id: ListenerId,
        bound: SocketAddr,
        endpoint: quinn::Endpoint,
        handshake_timeout: Duration,
    ) -> Result<Self, Error> {
        let mut listener = Self {
            id,
            bound,
            accept: accept(&endpoint),
            endpoint,
            handshake_timeout,
            interfaces: None,
            interfaces_failed: false,
            addresses: HashSet::new(),
            next: None,
            closed: false,
            waker: None,
        };
        if bound.ip().is_unspecified() {
            listener.interfaces = Some(IfWatcher::new()?);
        } else {
            listener.addresses.insert(bound.ip());
            listener.next = Some(TransportEvent::NewAddress {
                listener_id: id,
                listen_addr: multiaddr(bound),
            });
        }
        Ok(listener)
    }

    /// Closes the endpoint, with every connection on it, for `reason`.
    fn close(&mut self, reason: Result<(), Error>) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.endpoint.close(0_u32.into(), &[]);
        self.next = Some(TransportEvent::ListenerClosed {
            listener_id: self.id,
            reason,
        });
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    /// The next change of the device's addresses, of this socket's family.
    fn poll_interfaces(&mut self, cx: &mut Context<'_>) -> Poll<Event> {
        loop {
            let Some(interfaces) = &mut self.interfaces else {
                return Poll::Pending;
            };
            let polled = interfaces.poll_if_event(cx);
            let failed_again = self.interfaces_failed;
            self.interfaces_failed = matches!(polled, Poll::Ready(Err(_)));
            match ready!(polled) {
                Ok(change) => {
                    if let Some(event) = self.address_changed(&change) {
                        return Poll::Ready(event);
                    }
                }
                Err(e) => {
                    // A failed watcher may recover. One that fails twice in a
                    // row has ended and would fail at every poll, which would
                    // keep the listener from its attempts; without it, the
                    // addresses stay as they are.
                    if failed_again {
                        self.interfaces = None;
                    }
                    return Poll::Ready(TransportEvent::ListenerError {
                        listener_id: self.id,
                        error: e.into(),
                    });
                }
            }
        }
    }

    /// Takes in a change of the device's addresses, and says what to report
    /// of it: nothing for the other address family.
    fn address_changed(&mut self, change: &IfEvent) -> Option<Event> {
        let (IfEvent::Up(net) | IfEvent::Down(net)) = change;
        let ip = net.addr();
        if ip.is_ipv4() != self.bound.is_ipv4() {
            return None;
        }
        let listener_id = self.id;
        let listen_addr = multiaddr(SocketAddr::new(ip, self.bound.port()));
        Some(match change {
            IfEvent::Up(_) => {
                self.addresses.insert(ip);
                TransportEvent::NewAddress {
                    listener_id,
                    listen_addr,
                }
            }
            IfEvent::Down(_) => {
                self.addresses.remove(&ip);
                TransportEvent::AddressExpired {
                    listener_id,
                    listen_addr,
                }
            }
        })
    }

    /// The next attempt whose source is validated; every other is answered
    /// with a Retry and forgotten. `None` once the endpoint has ended.
    fn poll_validated(&mut self, cx: &mut Context<'_>) -> Poll<Option<quinn::Incoming>> {
        for _ in 0..ANSWERS_PER_TURN {
            let Some(incoming) = ready!(self.accept.poll_unpin(cx)) else {
                return Poll::Ready(None);
            };
            self.accept = accept(&self.endpoint);
            if incoming.remote_address_validated() {
                return Poll::Ready(Some(incoming));
            }
            // quinn takes a Retry for every attempt that is not validated.
            if let Err(e) = incoming.retry() {
                e.into_incoming().ignore();
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl futures::Stream for Listener {
    type Item = Event;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Event>> {
        if let Some(event) = self.next.take() {
            return Poll::Ready(Some(event));
        }
        if self.closed {
            return Poll::Ready(None);
        }
        if let Poll::Ready(event) = self.poll_interfaces(cx) {
            return Poll::Ready(Some(event));
        }
        match self.poll_validated(cx) {
            Poll::Ready(Some(incoming)) => {
                let send_back_addr = multiaddr(socket::with_scope(incoming.remote_address()));
                let start = move || Ok(incoming.accept()?);
                Poll::Ready(Some(TransportEvent::Incoming {
                    listener_id: self.id,
                    upgrade: connection::handshake(start, self.handshake_timeout).boxed(),
                    local_addr: multiaddr(self.bound),
                    send_back_addr,
                }))
            }
            Poll::Ready(None) => {
                let failed = io::Error::other("the listening socket failed");
                self.close(Err(failed.into()));
                Poll::Ready(self.next.take())
            }
            Poll::Pending => {
                self.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

/// The socket address in `/ip4|ip6/…/udp/…/quic-v1`, with or without the peer
/// IDs that may follow.
fn socket_address(address: &Multiaddr) -> Option<SocketAddr> {
    let mut parts = address.iter();
    let ip: IpAddr = match parts.next()? {
        Protocol::Ip4(ip) => ip.into(),
        Protocol::Ip6(ip) => ip.into(),
        _ => return None,
    };
    let Protocol::Udp(port) = parts.next()? else {
        return None;
    };
    if parts.next()? != Protocol::QuicV1 {
        return None;
    }
    parts
        .all(|part| matches!(part, Protocol::P2p(_)))
        .then_some(SocketAddr::new(ip, port))
}

fn multiaddr(address: SocketAddr) -> Multiaddr {
    Multiaddr::from(address.ip())
        .with(Protocol::Udp(address.port()))
        .with(Protocol::QuicV1)
}

#[cfg(test)]
mod tests;
