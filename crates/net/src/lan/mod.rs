// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! LAN discovery's network side (`protocol.md` 3.7): the service that drives
//! the protocol crate's [`Discovery`] with the broadcast carrier's sockets,
//! the interfaces, the clocks and the swarm. The mDNS carrier is not here.
//!
//! [`Behaviour`] is one of the node's behaviours
//! ([`crate::node::Behaviour::enable_lan`]), so that the swarm drives it and
//! its verdict on a dialed peer comes before a stream can open.
//!
//! - It follows its folders (TM-25): with none, no socket is open, and no
//!   interface or route is read. It starts with the first and stops with the
//!   last; a dial that no folder wants any more ends at once.
//! - The interfaces are read when it starts, when the system reports a change
//!   ([`links`]) and every [`INTERFACE_INTERVAL`]. A link that went down, even
//!   if it is up again, and every link after the device slept, is taken as down
//!   and then up: what was heard on it is forgotten, what waits unread is
//!   dropped with its socket, and its dials end.
//! - While it runs, it alone sets the prefixes admission counts as the LAN's,
//!   from its readings; when it stops it leaves none and says so
//!   ([`Event::Stopped`]).
//! - Once [`MAX_PER_WAKE`] datagrams came within [`REST`], none is read for
//!   [`REST`], so that a flood leaves the rest of the node its time (TM-22);
//!   the system's buffer drops what it cannot hold.
//! - A socket that fails is reported once, closed, and opened again every
//!   [`RETRY`]. No link went down, so what was heard stays.
//! - A dial names no peer ID. Its route is checked just before each attempt
//!   ([`route`], TM-31), and the peer's identity, once the transport has
//!   authenticated it, against the beacons that led there: any other peer is
//!   refused before the connection is established, so before a stream of either
//!   side (TM-32).
//!
//! The caller proves the folders [`Event::Connected`] and [`Event::Prove`]
//! name, and says what came of it: [`Behaviour::set_standing`] and
//! [`Behaviour::dial_ended`].

pub mod carrier;
mod dials;
mod event;
pub mod links;
mod peers;
pub mod route;
#[cfg(test)]
mod tests;

use core::fmt;
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use libp2p_core::transport::PortUse;
use libp2p_core::{Endpoint, Multiaddr};
use libp2p_identity::PeerId;
use libp2p_swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm, dummy,
};
use licketysync_keys::FolderId;
use licketysync_protocol::lan::{
    Announcement, Datagram, DialEnd, Discovery, Dropped, LinkAddress, Now, Ports, Standing,
};
use tokio::time::{Instant, Sleep};

use crate::admission::Prefix;
use crate::identity::peer_key;
use crate::interfaces::{self, Address, Interface, Interfaces, Watch, link_prefixes};
use carrier::{Carrier, OpenCarrier};
use dials::Dials;
pub use event::{DialFailure, Event, Trouble};
use links::{Links, OpenLinks, Seen};
use peers::Known;
use route::Routes;

/// The time between two readings of the interfaces.
pub const INTERFACE_INTERVAL: Duration = Duration::from_secs(3);
/// The time before sockets that failed are opened again.
pub const RETRY: Duration = Duration::from_secs(10);
/// The least time between two readings, however often the system reports a
/// change.
const SETTLE: Duration = Duration::from_millis(100);
/// How far the time asleep has to grow to count as a sleep, more than two
/// readings of the clocks are ever apart.
const SLEPT: Duration = Duration::from_secs(1);
/// How long the service has to go without a turn, which it takes at every
/// reading, for the device to have slept: on Windows' Modern Standby its
/// programs stand still without a sleep being counted.
const STOOD_STILL: Duration = Duration::from_secs(10);
/// The datagrams read within a [`REST`] before one.
pub const MAX_PER_WAKE: usize = 64;
/// How long nothing is read after [`MAX_PER_WAKE`] datagrams came as fast.
pub const REST: Duration = Duration::from_millis(10);
/// More than the longest beacon, so that a longer datagram shows as cut.
const BUFFER: usize = 1_500;

/// A source of random bytes that the service keeps
/// ([`RandomFill`](licketysync_keys::RandomFill)).
pub type Random = Box<dyn FnMut(&mut [u8]) + Send>;

/// What the service uses of the system it runs on; tests give their own.
pub struct Parts {
    /// The broadcast carrier's sockets.
    pub carrier: Box<dyn OpenCarrier>,
    /// The interfaces.
    pub interfaces: Box<dyn Interfaces + Send>,
    /// The reports of the links' changes.
    pub links: Box<dyn OpenLinks>,
    /// How long the device has slept, since any fixed moment.
    pub asleep: Box<dyn FnMut() -> Duration + Send>,
    /// The routes.
    pub routes: Box<dyn Routes>,
    /// The wall clock, in seconds since the Unix epoch.
    pub unix_seconds: Box<dyn FnMut() -> u64 + Send>,
    /// Random bytes, from the caller's generator.
    pub random: Random,
}

impl Parts {
    /// The operating system's, with `random` for randomness.
    #[must_use]
    pub fn system(random: Random) -> Self {
        Self {
            carrier: Box::new(carrier::System),
            interfaces: Box::new(interfaces::System),
            links: Box::new(links::System),
            asleep: Box::new(links::asleep),
            routes: Box::new(route::System),
            unix_seconds: Box::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs())
            }),
            random,
        }
    }
}

/// LAN discovery's service. One per node.
pub struct Behaviour {
    parts: Parts,
    discovery: Discovery,
    /// Whether a folder has LAN discovery on.
    wanted: bool,
    /// The moment the monotonic times count from.
    epoch: Instant,
    /// The sockets, while the service runs and they work.
    carrier: Option<Box<dyn Carrier>>,
    /// When to open the sockets; `None` for not again until the folders come
    /// anew.
    open_at: Option<Duration>,
    /// Whether a link went down since the sockets opened: what waits in them
    /// may come from the network it was on.
    stale: bool,
    /// When the interfaces were read last, and when to read them next.
    last_read: Duration,
    read_at: Duration,
    /// The links' reports, while the service runs and they work, and when to
    /// open them otherwise.
    links: Option<Box<dyn Links>>,
    links_at: Duration,
    /// The count of carrier changes of each interface in `held`, once known.
    counts: BTreeMap<u32, u32>,
    /// The time asleep, as last taken into account.
    asleep: Option<Duration>,
    /// When the service took its last turn.
    turn_at: Option<Duration>,
    /// The datagrams read since `window`, over at most a [`REST`].
    read: usize,
    window: Duration,
    /// Until when no datagram is read.
    rest_until: Duration,
    watch: Watch,
    /// The addresses of each interface the carrier uses, at the last reading.
    held: BTreeMap<u32, Vec<Address>>,
    /// The last reading's link prefixes, `None` before the first.
    prefixes: Option<Vec<Prefix>>,
    /// Whether `prefixes` changed since the node took them.
    new_prefixes: bool,
    peers: Known,
    dials: Dials,
    troubles: BTreeSet<Trouble>,
    unreadable: u64,
    buffer: Vec<u8>,
    timer: Option<Pin<Box<Sleep>>>,
    out: VecDeque<Event>,
}

impl fmt::Debug for Behaviour {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Behaviour")
            .field("wanted", &self.wanted)
            .field("open", &self.carrier.is_some())
            .finish_non_exhaustive()
    }
}

impl Behaviour {
    /// The service of the device whose libp2p identity key is `identity` and
    /// whose swarm listens for sync on `ports`. `bound` names the addresses
    /// its QUIC listeners are bound to, from which its QUIC dials leave; none
    /// for listeners on every address. It has no folder yet, so it is stopped.
    #[must_use]
    pub fn new(identity: [u8; 32], ports: Ports, bound: Vec<IpAddr>, system: Parts) -> Self {
        Self {
            parts: system,
            discovery: Discovery::new(identity, ports),
            wanted: false,
            epoch: Instant::now(),
            carrier: None,
            open_at: None,
            stale: false,
            last_read: Duration::ZERO,
            read_at: Duration::ZERO,
            links: None,
            links_at: Duration::ZERO,
            counts: BTreeMap::new(),
            asleep: None,
            turn_at: None,
            read: 0,
            window: Duration::ZERO,
            rest_until: Duration::ZERO,
            watch: Watch::new(),
            held: BTreeMap::new(),
            prefixes: None,
            new_prefixes: false,
            peers: Known::default(),
            dials: Dials::new(bound),
            troubles: BTreeSet::new(),
            unreadable: 0,
            buffer: vec![0; BUFFER],
            timer: None,
            out: VecDeque::new(),
        }
    }

    /// The folders that sync with LAN discovery on, all of them. The first
    /// starts the service, and none stops it, at the swarm's next poll; the
    /// dials that no folder left wants end now, and no event delivered from now
    /// on names another folder.
    pub fn set_folders(&mut self, folders: BTreeSet<FolderId>) {
        let now = self.now();
        let wanted = !folders.is_empty();
        if wanted && !self.wanted {
            self.open_at = Some(now.monotonic);
            self.troubles.clear();
        }
        self.wanted = wanted;
        self.out.append(&mut self.dials.take_news());
        self.out.retain_mut(|event| event.keep_folders(&folders));
        for event in &self.out {
            if let Event::Connected {
                connection,
                folders,
                ..
            } = event
                && folders.is_empty()
            {
                let discovery = &mut self.discovery;
                self.dials
                    .proved(*connection, now, discovery, DialEnd::GivenUp);
            }
        }
        self.discovery
            .set_folders(now, folders, &mut *self.parts.random);
        self.dials.end_unwanted(now, &mut self.discovery);
    }

    /// The swarm listens for sync on `ports` from now on, its QUIC listeners
    /// bound to `bound` ([`Self::new`]): a change is announced at once.
    pub fn set_ports(&mut self, ports: Ports, bound: Vec<IpAddr>) {
        let now = self.now();
        self.discovery
            .set_ports(now, ports, &mut *self.parts.random);
        self.dials.set_bound(bound);
    }

    /// Where `folder` stands with `peer`; [`Standing::Unreached`] until said
    /// otherwise, and again once the last connection with the peer closes.
    /// Does nothing for a peer not connected.
    pub fn set_standing(&mut self, peer: &PeerId, folder: FolderId, standing: Standing) {
        if let Ok(key) = peer_key(peer) {
            self.peers.set_standing(key, folder, standing);
        }
    }

    /// The dial that [`Event::Connected`] reported on `connection` ended: at
    /// its first folder opened, or when none will. A connection that closes
    /// first ends its dial as failed by itself.
    pub fn dial_ended(&mut self, connection: ConnectionId, end: DialEnd) {
        let now = self.now();
        self.dials.proved(connection, now, &mut self.discovery, end);
    }

    /// How many datagrams or beacons were dropped for `reason`.
    #[must_use]
    pub fn dropped(&self, reason: Dropped) -> u64 {
        self.discovery.dropped(reason)
    }

    /// How many datagrams the carrier dropped: too long, or not described in
    /// full by the system.
    #[must_use]
    pub fn unreadable(&self) -> u64 {
        self.unreadable
    }

    /// The link prefixes, when they changed since the last call.
    pub(crate) fn take_prefixes(&mut self) -> Option<Vec<Prefix>> {
        core::mem::take(&mut self.new_prefixes).then(|| self.prefixes.clone().unwrap_or_default())
    }

    /// `connection` with `peer` is established.
    pub(crate) fn connected(&mut self, connection: ConnectionId, peer: &PeerId) {
        if let Ok(key) = peer_key(peer) {
            self.peers.connected(connection, key);
        }
    }

    fn now(&mut self) -> Now {
        Now {
            monotonic: self.epoch.elapsed(),
            unix_seconds: (self.parts.unix_seconds)(),
        }
    }

    fn report(&mut self, event: Event) {
        self.out.push_back(event);
    }

    /// Reports `error` unless `what` failed last time too.
    fn trouble(&mut self, what: Trouble, error: io::Error) {
        if self.troubles.insert(what) {
            self.report(Event::Trouble { what, error });
        }
    }

    /// Whether the service runs, its sockets open or to be opened again.
    fn active(&self) -> bool {
        self.carrier.is_some() || self.open_at.is_some()
    }

    /// Opens the sockets when a folder wants them and their time has come, and
    /// stops when none does.
    fn follow_folders(&mut self, now: Now) {
        if !self.wanted {
            if self.active() {
                self.stop(now);
            }
            return;
        }
        if self.carrier.is_some() || self.open_at.is_none_or(|at| at > now.monotonic) {
            return;
        }
        match self.open() {
            Ok(()) => self.report(Event::Started),
            Err(error) => {
                let never = error.kind() == io::ErrorKind::Unsupported;
                self.open_at = (!never).then(|| now.monotonic.saturating_add(RETRY));
                self.trouble(Trouble::Open, error);
            }
        }
    }

    /// Opens the sockets.
    fn open(&mut self) -> io::Result<()> {
        self.carrier = Some(self.parts.carrier.open()?);
        self.open_at = None;
        self.stale = false;
        self.troubles.remove(&Trouble::Open);
        Ok(())
    }

    /// Closes the sockets and opens others if a link went down since they
    /// opened: a beacon that waited in them would pass for one from the
    /// network the link is on now.
    fn renew(&mut self, now: Now) {
        if !self.stale || self.carrier.is_none() {
            return;
        }
        // First, whatever comes of the next: the old ones are never read again.
        self.carrier = None;
        if let Err(error) = self.open() {
            self.open_at = Some(now.monotonic.saturating_add(RETRY));
            self.trouble(Trouble::Open, error);
        }
    }

    /// Closes everything and forgets what was read.
    fn stop(&mut self, now: Now) {
        self.carrier = None;
        self.open_at = None;
        self.links = None;
        self.links_at = Duration::ZERO;
        self.read_at = Duration::ZERO;
        self.asleep = None;
        self.turn_at = None;
        self.all_down(now);
        self.new_prefixes |= self.prefixes.take().is_some();
        self.report(Event::Stopped);
    }

    /// `interface`'s link went down. If it is up again already, the next
    /// reading takes it as come up.
    fn down(&mut self, now: Now, interface: u32) {
        // Also for one not read yet, which may have been up between two
        // readings.
        self.stale = true;
        if self.held.remove(&interface).is_none() {
            return;
        }
        self.watch.forget(interface);
        self.counts.remove(&interface);
        self.troubles.remove(&Trouble::Send(interface));
        self.discovery.link_down(interface);
        self.dials.end_on(interface, now, &mut self.discovery);
    }

    fn all_down(&mut self, now: Now) {
        let held: Vec<u32> = self.held.keys().copied().collect();
        for interface in held {
            self.down(now, interface);
        }
    }

    /// Takes every link as down and up again when the device slept: it may
    /// have woken on another network.
    fn notice_sleep(&mut self, now: Now) {
        let asleep = (self.parts.asleep)();
        let before = *self.asleep.get_or_insert(asleep);
        let turn_at = self.turn_at.replace(now.monotonic);
        let still = turn_at.map(|at| now.monotonic.saturating_sub(at));
        if asleep.saturating_sub(before) >= SLEPT || still >= Some(STOOD_STILL) {
            self.asleep = Some(asleep);
            self.stale = true;
            self.all_down(now);
            self.read_at = now.monotonic;
        }
    }

    /// Takes in what the system reports of its links.
    fn watch_links(&mut self, cx: &mut Context<'_>, now: Now) {
        if self.links.is_none() && self.links_at <= now.monotonic {
            match self.parts.links.open() {
                Ok(links) => {
                    self.troubles.remove(&Trouble::Links);
                    self.links = Some(links);
                    // What changed before went unheard.
                    self.read_soon(now);
                }
                Err(error) => self.links_failed(now, error),
            }
        }
        for _ in 0..MAX_PER_WAKE {
            let Some(links) = &mut self.links else {
                return;
            };
            match links.poll_seen(cx) {
                Poll::Pending => return,
                Poll::Ready(Ok(Seen::Change { down })) => {
                    if let Some(interface) = down {
                        self.down(now, interface);
                    }
                    self.read_soon(now);
                }
                Poll::Ready(Ok(Seen::Counts(counts))) => self.compare(now, &counts),
                Poll::Ready(Err(error)) => self.links_failed(now, error),
            }
        }
        cx.waker().wake_by_ref();
    }

    fn links_failed(&mut self, now: Now, error: io::Error) {
        self.links = None;
        self.links_at = now.monotonic.saturating_add(RETRY);
        self.trouble(Trouble::Links, error);
    }

    /// A link whose carrier came or went since the last counts was down.
    fn compare(&mut self, now: Now, counts: &BTreeMap<u32, u32>) {
        let held: Vec<u32> = self.held.keys().copied().collect();
        for interface in held {
            let Some(count) = counts.get(&interface) else {
                continue;
            };
            let before = self.counts.insert(interface, *count);
            if before.is_some_and(|before| before != *count) {
                self.down(now, interface);
                self.read_soon(now);
            }
        }
    }

    /// Reads the interfaces now, or [`SETTLE`] after the last reading.
    fn read_soon(&mut self, now: Now) {
        let soon = self.last_read.saturating_add(SETTLE).max(now.monotonic);
        self.read_at = self.read_at.min(soon);
    }

    /// Reads the interfaces, when it is time, and passes on what changed.
    fn read_interfaces(&mut self, now: Now) {
        if self.read_at > now.monotonic {
            return;
        }
        self.last_read = now.monotonic;
        self.read_at = now.monotonic.saturating_add(INTERFACE_INTERVAL);
        if let Some(links) = &mut self.links {
            links.ask();
        }
        let mut all = match self.parts.interfaces.list() {
            Ok(all) => all,
            Err(error) => return self.trouble(Trouble::Interfaces, error),
        };
        self.troubles.remove(&Trouble::Interfaces);
        let prefixes = Some(link_prefixes(&all));
        self.new_prefixes |= prefixes != self.prefixes;
        self.prefixes = prefixes;
        let own = all.iter().flat_map(|i| i.addresses.iter().map(|a| a.ip));
        self.discovery.set_own_addresses(own.collect());
        all.retain(Interface::can_broadcast);
        let changes = self.watch.update(&all);
        for interface in changes.went_down {
            self.down(now, interface);
        }
        let to_pass_on: BTreeSet<u32> = changes
            .came_up
            .into_iter()
            .chain(changes.addresses_changed)
            .collect();
        for interface in all.into_iter().filter(|i| to_pass_on.contains(&i.index)) {
            let addresses = interface.addresses.iter();
            let addresses = addresses.filter_map(|a| LinkAddress::new(a.ip, a.prefix_len));
            self.discovery.link_changed(
                now,
                interface.index,
                addresses.collect(),
                &mut *self.parts.random,
            );
            self.held.insert(interface.index, interface.addresses);
        }
    }

    /// Takes the datagrams that wait, until [`MAX_PER_WAKE`] came within a
    /// [`REST`], counted across calls.
    fn listen(&mut self, cx: &mut Context<'_>, now: Now) {
        if self.rest_until > now.monotonic {
            return;
        }
        if now.monotonic >= self.window.saturating_add(REST) {
            self.window = now.monotonic;
            self.read = 0;
        }
        while self.read < MAX_PER_WAKE {
            let Some(carrier) = &mut self.carrier else {
                return;
            };
            let received = match carrier.poll_receive(cx, &mut self.buffer) {
                Poll::Pending => return,
                Poll::Ready(Err(error)) => {
                    self.carrier = None;
                    self.open_at = Some(now.monotonic.saturating_add(RETRY));
                    return self.trouble(Trouble::Receive, error);
                }
                Poll::Ready(Ok(received)) => received,
            };
            self.read = self.read.saturating_add(1);
            self.troubles.remove(&Trouble::Receive);
            let taken = received.and_then(|r| Some((r, self.buffer.get(..r.len)?)));
            let Some((received, payload)) = taken else {
                self.unreadable = self.unreadable.saturating_add(1);
                continue;
            };
            let datagram = Datagram {
                interface: received.interface,
                source: received.source,
                destination: received.destination,
                hop_limit: Some(received.hop_limit),
                payload,
            };
            let random = &mut *self.parts.random;
            if let Ok(prove) = self.discovery.receive(now, &datagram, &self.peers, random) {
                self.report(Event::Heard {
                    interface: received.interface,
                    source: received.source,
                });
                if let Some(prove) = prove {
                    self.report(Event::Prove {
                        peer: prove.peer,
                        folders: prove.folders,
                    });
                }
            }
        }
        self.rest_until = now.monotonic.saturating_add(REST);
    }

    /// Sends the beacons and starts the dials that are due.
    fn act(&mut self, now: Now) {
        if self.carrier.is_none() {
            return;
        }
        let actions = self.discovery.poll(now, &mut *self.parts.random);
        for announcement in actions.announce {
            self.announce(&announcement);
        }
        for dial in actions.dial {
            let held = self.held.get(&dial.interface).cloned().unwrap_or_default();
            self.dials.start(dial, held);
        }
    }

    /// Sends the beacon to each broadcast address of its interface; the
    /// interface is in trouble unless all went.
    fn announce(&mut self, announcement: &Announcement) {
        let interface = announcement.interface;
        let payload = announcement.beacon.encode();
        let (mut sent, mut failed) = (false, None);
        for broadcast in &announcement.broadcast {
            let Some(carrier) = &mut self.carrier else {
                return;
            };
            match carrier.send(interface, broadcast, &payload) {
                Ok(()) => sent = true,
                Err(error) => failed = Some(error),
            }
        }
        if sent {
            self.report(Event::Announced { interface });
        }
        match failed {
            Some(error) => self.trouble(Trouble::Send(interface), error),
            None => {
                self.troubles.remove(&Trouble::Send(interface));
            }
        }
    }

    /// When the next poll has something to do, if nothing else happens.
    fn next_wake(&self, now: Duration) -> Option<Duration> {
        let open = self.carrier.is_some();
        let active = self.active();
        let wakes = [
            self.open_at.filter(|_| !open),
            active.then_some(self.read_at),
            (active && self.links.is_none()).then_some(self.links_at),
            self.discovery.next_wake().filter(|_| open),
            (open && self.rest_until > now).then_some(self.rest_until),
            self.dials.next_wake(),
        ];
        wakes.into_iter().flatten().min()
    }

    /// Has the task woken at `at`.
    fn wake_at(&mut self, cx: &mut Context<'_>, at: Duration) {
        let Some(at) = self.epoch.checked_add(at) else {
            return;
        };
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
        if timer.deadline() != at {
            timer.as_mut().reset(at);
        }
        if timer.as_mut().poll(cx).is_ready() {
            // Its time has come already: another turn, after the rest of the
            // swarm's.
            cx.waker().wake_by_ref();
        }
    }
}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Event;

    fn handle_established_inbound_connection(
        &mut self,
        _connection: ConnectionId,
        _peer: PeerId,
        _local_addr: &Multiaddr,
        _remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    /// Refuses an attempt given up before the swarm made it.
    fn handle_pending_outbound_connection(
        &mut self,
        connection: ConnectionId,
        _maybe_peer: Option<PeerId>,
        _addresses: &[Multiaddr],
        _effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.dials
            .pending(connection)
            .map(|()| Vec::new())
            .map_err(ConnectionDenied::new)
    }

    /// Refuses the peer of a discovery dial that no beacon named. It must be
    /// the last behaviour asked: a dial it passes is taken as connected.
    fn handle_established_outbound_connection(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        _addr: &Multiaddr,
        _role_override: Endpoint,
        _port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let now = self.now();
        let key = peer_key(&peer).map_err(ConnectionDenied::new)?;
        self.dials
            .authenticated(connection, now, &key, &mut self.discovery, &self.peers)
            .map(|()| dummy::ConnectionHandler)
            .map_err(ConnectionDenied::new)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionEstablished(established) => {
                self.connected(established.connection_id, &established.peer_id);
                self.dials
                    .established(established.connection_id, established.peer_id);
            }
            FromSwarm::ConnectionClosed(closed) => {
                self.peers.closed(closed.connection_id);
                self.dial_ended(closed.connection_id, DialEnd::Failed);
            }
            FromSwarm::DialFailure(failure) => {
                let (now, why) = (self.now(), failure.error.to_string());
                self.dials
                    .failed(failure.connection_id, now, &mut self.discovery, &why);
            }
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _peer: PeerId,
        _connection: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarm<Event, THandlerInEvent<Self>>> {
        if self.out.is_empty() {
            let now = self.now();
            self.follow_folders(now);
            if self.active() {
                self.notice_sleep(now);
                self.read_interfaces(now);
                self.watch_links(cx, now);
                self.renew(now);
                self.listen(cx, now);
                self.act(now);
            }
            let routes = &mut *self.parts.routes;
            let dial = self
                .dials
                .poll(cx, now, routes, &mut self.discovery, &mut self.out);
            if let Some(opts) = dial {
                // Before any event, so that the swarm makes it now, while the
                // answer on its route is fresh.
                return Poll::Ready(ToSwarm::Dial { opts });
            }
            if self.out.is_empty() {
                if let Some(at) = self.next_wake(now.monotonic) {
                    self.wake_at(cx, at);
                }
                return Poll::Pending;
            }
        }
        let event = self.out.pop_front();
        event.map_or(Poll::Pending, |event| {
            Poll::Ready(ToSwarm::GenerateEvent(event))
        })
    }
}
