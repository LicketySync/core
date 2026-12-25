// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The dials discovery asks for (`protocol.md` 3.7, "Dials"): each attempt's
//! route checked, the attempt handed to the swarm, and the peer it reaches
//! judged. At most as many run as [`Discovery`] lets run.

use core::fmt;
use core::net::IpAddr;
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};

use futures::future::BoxFuture;
use libp2p_core::Multiaddr;
use libp2p_core::multiaddr::Protocol;
use libp2p_identity::PeerId;
use libp2p_swarm::ConnectionId;
use libp2p_swarm::dial_opts::DialOpts;
use licketysync_keys::FolderId;
use licketysync_protocol::lan::{DIAL_TIMEOUT, Dial, DialEnd, Discovery, Now, Transport};
use licketysync_protocol::limits::{HELLO_TIMEOUT, PROOF_TIMEOUT};

use super::peers::Known;
use super::route::{Query, Refused, Routes};
use super::{DialFailure, Event};
use crate::expected::Expected;
use crate::interfaces::Address;

/// A discovery dial's peer that no beacon named, or an attempt given up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct NotWanted;

impl fmt::Display for NotWanted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LAN discovery wants no connection with this peer")
    }
}

impl std::error::Error for NotWanted {}

/// The dials that run.
#[derive(Default)]
pub(super) struct Dials {
    /// The addresses the QUIC listeners are bound to; none for every address.
    bound: Vec<IpAddr>,
    running: BTreeMap<IpAddr, Running>,
    /// The attempts given up while the swarm still makes them: refused if they
    /// connect after all. The swarm ends each, so each leaves. With it, the
    /// address of a dial given up whole, which until then keeps its place among
    /// those that run.
    given_up: BTreeMap<ConnectionId, Option<IpAddr>>,
    /// What to report at the next poll.
    news: VecDeque<Event>,
    /// Where tests dial instead, since loopback is on no link.
    #[cfg(test)]
    pub(super) instead: Option<IpAddr>,
}

struct Running {
    interface: u32,
    /// The addresses the interface held when the dial started.
    held: Vec<Address>,
    /// The attempts left, the current one first.
    attempts: VecDeque<(Transport, u16)>,
    /// When the current attempt, or the proof of the folders once it connected,
    /// has taken too long; zero before the attempt starts.
    deadline: Duration,
    /// Whom the current attempt expects, once the swarm makes it.
    expected: Option<Expected>,
    state: State,
}

enum State {
    /// The next attempt has not started.
    Next,
    /// The routes of the attempt are being looked up, one for each address its
    /// socket may be bound to.
    Checking(VecDeque<BoxFuture<'static, Result<(), Refused>>>),
    /// The swarm makes the attempt.
    Connecting(ConnectionId),
    /// The peer is one a beacon named; the folders to prove until they are
    /// reported.
    Connected(ConnectionId, Vec<FolderId>),
}

impl Dials {
    pub(super) fn new(bound: Vec<IpAddr>) -> Self {
        Self {
            bound,
            ..Self::default()
        }
    }

    /// Starts `dial`, on an interface that holds `held`.
    pub(super) fn start(&mut self, dial: Dial, held: Vec<Address>) {
        let running = Running {
            interface: dial.interface,
            held,
            attempts: dial.attempts.into(),
            deadline: Duration::ZERO,
            expected: None,
            state: State::Next,
        };
        self.running.insert(dial.address, running);
    }

    pub(super) fn set_bound(&mut self, bound: Vec<IpAddr>) {
        self.bound = bound;
    }

    /// Whether the swarm may start the attempt `connection`: not one given up.
    pub(super) fn pending(&self, connection: ConnectionId) -> Result<(), NotWanted> {
        if self.given_up.contains_key(&connection) {
            return Err(NotWanted);
        }
        Ok(())
    }

    /// Whom the attempt `connection` expects, if it is one of ours: the device
    /// of any beacon known to lead there by now.
    pub(super) fn expected(
        &mut self,
        connection: ConnectionId,
        discovery: &Discovery,
    ) -> Option<Expected> {
        let (address, dial) = self.of(connection)?;
        dial.expected = Some(Expected::announcer(discovery.beacons(address)));
        dial.expected.clone()
    }

    /// The address and dial whose attempt is `connection`, connected or not.
    fn of(&mut self, connection: ConnectionId) -> Option<(IpAddr, &mut Running)> {
        self.running
            .iter_mut()
            .find(|(_, dial)| match &dial.state {
                State::Connecting(id) | State::Connected(id, _) => *id == connection,
                State::Next | State::Checking(_) => false,
            })
            .map(|(address, dial)| (*address, dial))
    }

    /// The transport authenticated the identity key `peer` on `connection`,
    /// which is not established yet: refuses it if it is an attempt of ours
    /// and no beacon named the peer.
    pub(super) fn authenticated(
        &mut self,
        connection: ConnectionId,
        now: Now,
        peer: &[u8; 32],
        discovery: &mut Discovery,
        peers: &Known,
    ) -> Result<(), NotWanted> {
        if self.given_up.contains_key(&connection) {
            return Err(NotWanted);
        }
        let Some((address, dial)) = self.of(connection) else {
            return Ok(());
        };
        let folders = discovery.authenticated(now, address, peer, peers);
        if !folders.is_empty() {
            dial.state = State::Connected(connection, folders);
            dial.deadline = now
                .monotonic
                .saturating_add(HELLO_TIMEOUT)
                .saturating_add(PROOF_TIMEOUT);
            return Ok(());
        }
        let refused = dial.next(address, DialFailure::NotThePeer);
        self.running.remove(&address);
        self.news.extend(refused);
        Err(NotWanted)
    }

    /// `connection` with `peer` is established.
    pub(super) fn established(&mut self, connection: ConnectionId, peer: PeerId) {
        let Some((address, dial)) = self.of(connection) else {
            return;
        };
        let transport = dial.attempts.front().map(|(transport, _)| *transport);
        if let (State::Connected(_, folders), Some(transport)) = (&mut dial.state, transport) {
            let folders = core::mem::take(folders);
            self.news.push_back(Event::Connected {
                connection,
                peer,
                address,
                transport,
                folders,
            });
        }
    }

    /// The swarm's attempt `connection` failed, for the reason `why`.
    pub(super) fn failed(
        &mut self,
        connection: ConnectionId,
        now: Now,
        discovery: &mut Discovery,
        why: &str,
    ) {
        if let Some(dialed) = self.given_up.remove(&connection) {
            if let Some(address) = dialed {
                discovery.dial_ended(now, address, DialEnd::GivenUp);
            }
            return;
        }
        if let Some((address, dial)) = self.of(connection) {
            if dial.expected.as_ref().is_some_and(Expected::met_another) {
                let refused = dial.next(address, DialFailure::NotThePeer);
                self.running.remove(&address);
                self.news.extend(refused);
                discovery.dial_ended(now, address, DialEnd::Failed);
                return;
            }
            let failed = dial.next(address, DialFailure::Connect(why.to_owned()));
            self.news.extend(failed);
        }
    }

    /// The connected dial on `connection`, if there is one, came to `end`.
    pub(super) fn proved(
        &mut self,
        connection: ConnectionId,
        now: Now,
        discovery: &mut Discovery,
        end: DialEnd,
    ) {
        let Some((address, _)) = self.of(connection) else {
            return;
        };
        self.running.remove(&address);
        discovery.dial_ended(now, address, end);
    }

    /// Ends the dials that no folder wants any more, but the connected ones,
    /// whose folders the caller has been told.
    pub(super) fn end_unwanted(&mut self, now: Now, discovery: &mut Discovery) {
        self.end(now, discovery, |discovery, address, dial| {
            !matches!(dial.state, State::Connected(..)) && !discovery.wants_dial(address)
        });
    }

    /// Ends every dial on `interface`, whose link went down; the connection of
    /// one that connected stays its owner's.
    pub(super) fn end_on(&mut self, interface: u32, now: Now, discovery: &mut Discovery) {
        self.end(now, discovery, |_, _, dial| dial.interface == interface);
    }

    /// Gives up the dials `which` picks; an attempt the swarm makes is refused
    /// if it connects.
    fn end(
        &mut self,
        now: Now,
        discovery: &mut Discovery,
        which: impl Fn(&Discovery, IpAddr, &Running) -> bool,
    ) {
        let given_up = &mut self.given_up;
        self.running.retain(|address, dial| {
            if !which(discovery, *address, dial) {
                return true;
            }
            if let State::Connecting(connection) = dial.state {
                given_up.insert(connection, Some(*address));
            } else {
                discovery.dial_ended(now, *address, DialEnd::GivenUp);
            }
            false
        });
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.running.is_empty()
    }

    /// The attempts given up that the swarm still makes.
    #[cfg(test)]
    pub(super) fn given_up(&self) -> usize {
        self.given_up.len()
    }

    /// What is still to be reported, but for what the last poll gave.
    pub(super) fn take_news(&mut self) -> VecDeque<Event> {
        core::mem::take(&mut self.news)
    }

    /// The earliest deadline.
    pub(super) fn next_wake(&self) -> Option<Duration> {
        self.running.values().map(|dial| dial.deadline).min()
    }

    /// Takes every dial as far as it goes now, up to the first attempt that is
    /// to be made, which it returns, for the swarm to make at once. What is to
    /// be reported goes to `out`.
    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        now: Now,
        routes: &mut dyn Routes,
        discovery: &mut Discovery,
        out: &mut VecDeque<Event>,
    ) -> Option<DialOpts> {
        #[cfg(test)]
        let instead = self.instead;
        let (bound, given_up) = (&self.bound, &mut self.given_up);
        let mut ready = None;
        out.append(&mut self.news);
        self.running.retain(|address, dial| {
            loop {
                let Some((transport, port)) = dial.attempts.front().copied() else {
                    discovery.dial_ended(now, *address, DialEnd::Failed);
                    return false;
                };
                let late = now.monotonic >= dial.deadline;
                let failure = match &mut dial.state {
                    // The next turn's: its route is checked just before.
                    State::Next | State::Checking(_) if ready.is_some() => return true,
                    State::Next => {
                        dial.deadline = now.monotonic.saturating_add(DIAL_TIMEOUT);
                        let query = |source| Query {
                            interface: dial.interface,
                            held: dial.held.clone(),
                            source,
                            address: *address,
                            transport,
                            port,
                        };
                        let checks = sources(bound, transport, *address);
                        let checks = checks.into_iter().map(|s| routes.check(query(s)));
                        dial.state = State::Checking(checks.collect());
                        continue;
                    }
                    State::Checking(_) if late => DialFailure::Timeout,
                    State::Connecting(connection) if late => {
                        given_up.insert(*connection, None);
                        DialFailure::Timeout
                    }
                    State::Connected(..) if late => {
                        discovery.dial_ended(now, *address, DialEnd::Failed);
                        return false;
                    }
                    State::Connecting(_) | State::Connected(..) => return true,
                    State::Checking(checks) => match first(checks, cx) {
                        Poll::Pending => return true,
                        Poll::Ready(Err(refused)) => DialFailure::Route(refused),
                        Poll::Ready(Ok(())) => {
                            let to = *address;
                            #[cfg(test)]
                            let to = instead.unwrap_or(to);
                            let opts = dial_opts(to, transport, port);
                            dial.state = State::Connecting(opts.connection_id());
                            ready = Some(opts);
                            out.push_back(Event::Dialing {
                                address: *address,
                                transport,
                                port,
                            });
                            return true;
                        }
                    },
                };
                out.extend(dial.next(*address, failure));
            }
        });
        ready
    }
}

impl Running {
    /// The current attempt, to `address`, failed: on to the next.
    fn next(&mut self, address: IpAddr, why: DialFailure) -> Option<Event> {
        self.state = State::Next;
        self.expected = None;
        self.deadline = Duration::ZERO;
        let (transport, _) = self.attempts.pop_front()?;
        Some(Event::DialFailed {
            address,
            transport,
            why,
        })
    }
}

/// Polls `checks` in order: ready with the first refusal, or once all passed.
fn first(
    checks: &mut VecDeque<BoxFuture<'static, Result<(), Refused>>>,
    cx: &mut Context<'_>,
) -> Poll<Result<(), Refused>> {
    while let Some(check) = checks.front_mut() {
        match check.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => checks.pop_front(),
            other => return other,
        };
    }
    Poll::Ready(Ok(()))
}

/// The addresses the socket of a dial to `address` may be bound to: a QUIC
/// dial leaves from one of the listeners of its family, which one
/// [`crate::quic`] does not say, and any other from a socket of its own on every address.
fn sources(bound: &[IpAddr], transport: Transport, address: IpAddr) -> Vec<Option<IpAddr>> {
    let mut sources: Vec<Option<IpAddr>> = Vec::new();
    if transport == Transport::Quic {
        let family = bound.iter().filter(|b| b.is_ipv4() == address.is_ipv4());
        sources.extend(family.map(|b| (!b.is_unspecified()).then_some(*b)));
    }
    if sources.is_empty() {
        sources.push(None);
    }
    sources
}

/// The swarm's dial to `ip`, naming no peer ID ([`Dials::expected`]). TCP
/// leaves from a port of its own: from the listener's, two devices that dial
/// each other at once would make one connection with two dialers.
fn dial_opts(ip: IpAddr, transport: Transport, port: u16) -> DialOpts {
    let address = Multiaddr::from(ip);
    match transport {
        Transport::Quic => DialOpts::unknown_peer_id()
            .address(address.with(Protocol::Udp(port)).with(Protocol::QuicV1))
            .build(),
        Transport::Tcp => DialOpts::unknown_peer_id()
            .address(address.with(Protocol::Tcp(port)))
            .allocate_new_port()
            .build(),
    }
}
