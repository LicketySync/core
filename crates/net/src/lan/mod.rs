// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! LAN discovery's network side (`protocol.md` 3.7): the service that drives
//! the protocol crate's [`Discovery`] with the carriers' sockets, the
//! interfaces, the clocks and the swarm.
//!
//! [`Behaviour`] is one of the node's behaviours
//! ([`crate::node::Behaviour::enable_lan`]), so that the swarm drives it and
//! its verdict on a dialed peer comes before a stream can open.
//!
//! - It follows its folders (TM-25): with none, no socket is open, and no
//!   interface or route is read. It starts with the first and stops with the
//!   last, once it has said goodbye by multicast DNS; a dial that no folder
//!   wants any more ends at once.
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
//!   [`RETRY`]. No link went down, so what was heard stays. So is a group of
//!   multicast DNS that cannot be joined, without closing anything.
//! - A dial names no peer ID. Its route is checked just before each attempt
//!   ([`route`], TM-31), and the peer's identity against the beacons that led
//!   there: within the TLS handshake, before this device's certificate goes
//!   out (the threat model's 3.1), and again once the transport has
//!   authenticated it, for the folders to prove. Any other peer is refused
//!   before the connection is established, so before a stream of either side
//!   (TM-32).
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
    Announcement, Datagram, DialEnd, Discovery, Dropped, Link, LinkAddress, MAX_MDNS_PACKET,
    Multicast, Now, Ports, Standing,
};
use tokio::time::{Instant, Sleep};

use crate::admission::Prefix;
use crate::expected::Expected;
use crate::identity::peer_key;
use crate::interfaces::{self, Address, Interface, Interfaces, Kind, Watch, link_prefixes};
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
/// How long after a new start it is judged whether the service is cut off: past
/// the first beacon and the first messages of multicast DNS.
pub const JUDGE: Duration = Duration::from_secs(8);
/// How long something that was sent shows that a network can be reached: past two
/// rounds of beacons.
const LATELY: Duration = Duration::from_secs(90);
/// The least time between two readings, however often the system reports a
/// change.
const SETTLE: Duration = Duration::from_millis(100);
/// How long the links' counts are waited for; the system has them in less than a
/// millisecond.
const ANSWER: Duration = Duration::from_secs(1);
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
/// More than the longest payload either carrier takes, so that a longer datagram
/// shows as cut.
const BUFFER: usize = MAX_MDNS_PACKET;

/// A source of random bytes that the service keeps
/// ([`RandomFill`](licketysync_keys::RandomFill)).
pub type Random = Box<dyn FnMut(&mut [u8]) + Send>;

/// What the service uses of the system it runs on; tests give their own.
pub struct Parts {
    /// The carriers' sockets.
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

/// The groups of multicast DNS the service is in on one interface.
struct Groups {
    /// The interface.
    link: Link,
    /// When to join, unless it has.
    join_at: Option<Duration>,
    /// Whether the last try to join failed, for one group at least.
    failed: bool,
}

/// LAN discovery's service. One per node.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts, not one state"
)]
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
    /// Until when nothing is sent, for the links' counts asked for.
    awaited: Option<Duration>,
    /// Whether the links were not looked at since, before which the question
    /// does not go out.
    unsent: bool,
    /// Whether the last folder was turned off and the goodbyes wait for them.
    stopping: bool,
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
    /// The addresses of each beacon interface, at the last reading.
    held: BTreeMap<u32, Vec<Address>>,
    /// The groups of each interface in `held` that multicasts.
    groups: BTreeMap<u32, Groups>,
    /// The last reading's link prefixes, `None` before the first.
    prefixes: Option<Vec<Prefix>>,
    /// Whether `prefixes` changed since the node took them.
    new_prefixes: bool,
    peers: Known,
    dials: Dials,
    troubles: BTreeSet<Trouble>,
    /// Whether it can reach no network, as last reported; and whether to say so
    /// again either way, as asked for.
    cut_off: bool,
    unsure: bool,
    /// When to judge that anew, if nothing shows it sooner.
    judge_at: Option<Duration>,
    /// What came of the last sending, by [`Trouble::Send`] and
    /// [`Trouble::Multicast`]: when something went out, or `None`.
    went: BTreeMap<Trouble, Option<Duration>>,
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
            awaited: None,
            unsent: false,
            stopping: false,
            counts: BTreeMap::new(),
            asleep: None,
            turn_at: None,
            read: 0,
            window: Duration::ZERO,
            rest_until: Duration::ZERO,
            watch: Watch::new(),
            held: BTreeMap::new(),
            groups: BTreeMap::new(),
            prefixes: None,
            new_prefixes: false,
            peers: Known::default(),
            dials: Dials::new(bound),
            troubles: BTreeSet::new(),
            cut_off: false,
            unsure: false,
            judge_at: None,
            went: BTreeMap::new(),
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
        if self.wanted && !wanted {
            // Before a goodbye, even if a folder comes back first.
            self.read_at = Duration::ZERO;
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

    /// Starts over on every network, now, after [`Event::CutOff`]: what comes of
    /// it is reported by another within [`JUDGE`], even if it is the same. Does
    /// nothing while no folder wants the service.
    pub fn try_again(&mut self) {
        if !self.wanted || self.stopping {
            return;
        }
        let now = self.now();
        self.unsure = true;
        self.judge_at = None;
        self.judge_later(now);
        self.all_down(now);
        self.read_at = now.monotonic;
        if self.carrier.is_none() {
            self.open_at = Some(now.monotonic);
        }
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

    /// Whom the attempt `connection` expects, if it is one of discovery's: asked
    /// just before the transport makes it.
    pub(crate) fn expected(&mut self, connection: ConnectionId) -> Option<Expected> {
        self.dials.expected(connection, &self.discovery)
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
        let cut_off = match what {
            Trouble::Open => error.kind() != io::ErrorKind::Unsupported,
            Trouble::Receive => true,
            // It goes on with what it read before, if anything.
            Trouble::Interfaces => self.groups.is_empty(),
            // Only what comes of sending tells.
            Trouble::Links | Trouble::Send(_) | Trouble::Multicast(_) => false,
        };
        if self.troubles.insert(what) {
            self.report(Event::Trouble { what, error });
        }
        if cut_off {
            self.set_cut_off(true);
        }
    }

    /// Whether nothing went out of what was last sent, on any network by any
    /// carrier. An interface that nothing is sent on does not count.
    fn sends_nothing(&self) -> bool {
        if self.groups.is_empty() {
            return self.troubles.contains(&Trouble::Interfaces);
        }
        // One that is seldom sent on says nothing of how it is now.
        let lately = self.epoch.elapsed().saturating_sub(LATELY);
        let mut went = self.went.values();
        went.clone().any(Option::is_none) && !went.any(|went| *went >= Some(lately))
    }

    /// Has it judged anew in a while whether the service is cut off, unless
    /// something shows it sooner.
    fn judge_later(&mut self, now: Now) {
        if self.cut_off || self.unsure {
            let at = now.monotonic.saturating_add(JUDGE);
            // Links that change all the time do not put it off for ever.
            self.judge_at.get_or_insert(at);
        }
    }

    /// Judges it, once its time has come.
    fn judge(&mut self, now: Now) {
        if self.carrier.is_some() && self.judge_at.is_some_and(|at| at <= now.monotonic) {
            self.set_cut_off(self.sends_nothing());
        }
    }

    /// Reports it if it is news, or was asked for. A goodbye that goes out is
    /// neither.
    fn set_cut_off(&mut self, cut_off: bool) {
        if self.stopping {
            return;
        }
        self.judge_at = None;
        if core::mem::take(&mut self.unsure) || self.cut_off != cut_off {
            self.cut_off = cut_off;
            self.report(Event::CutOff(cut_off));
        }
    }

    /// Whether the service runs, its sockets open or to be opened again.
    fn active(&self) -> bool {
        self.carrier.is_some() || self.open_at.is_some()
    }

    /// Opens the sockets when a folder wants them and their time has come, and
    /// stops when none does.
    fn follow_folders(&mut self, cx: &mut Context<'_>, now: Now) {
        if !self.wanted || self.stopping {
            if self.active() {
                self.stop(cx, now);
            }
            return;
        }
        if self.carrier.is_some() || self.open_at.is_none_or(|at| at > now.monotonic) {
            return;
        }
        match self.open() {
            Ok(()) => {
                self.judge_later(now);
                self.report(Event::Started);
            }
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
        for groups in self.groups.values_mut() {
            groups.join_at = Some(Duration::ZERO);
        }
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

    /// Reads the links once more, so that a goodbye goes only to the network
    /// that heard the names, says goodbye, closes everything and forgets what
    /// was read.
    fn stop(&mut self, cx: &mut Context<'_>, now: Now) {
        if self.carrier.is_some() {
            self.notice_sleep(now);
            if !core::mem::replace(&mut self.stopping, true) {
                self.read_at = now.monotonic;
                // The goodbyes have the whole time for their own question.
                self.awaited = None;
                self.read_interfaces(now);
            }
            if self.links.is_some() {
                self.watch_links(cx, now);
            }
            self.act(now);
            if self.awaited.is_some() {
                return;
            }
        }
        self.stopping = false;
        self.carrier = None;
        // A folder may want them again by now.
        self.open_at = self.wanted.then_some(now.monotonic);
        self.links = None;
        self.links_at = Duration::ZERO;
        self.read_at = Duration::ZERO;
        self.awaited = None;
        self.asleep = None;
        self.turn_at = None;
        self.all_down(now);
        self.new_prefixes |= self.prefixes.take().is_some();
        (self.cut_off, self.unsure, self.judge_at) = (false, false, None);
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
        self.groups.remove(&interface);
        for what in [Trouble::Send(interface), Trouble::Multicast(interface)] {
            self.troubles.remove(&what);
            self.went.remove(&what);
        }
        self.judge_later(now);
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
                    self.discovery.forget_goodbyes();
                    self.read_soon(now);
                }
                Err(error) => self.links_failed(now, error),
            }
        }
        for _ in 0..MAX_PER_WAKE {
            let Some(links) = &mut self.links else {
                return;
            };
            let seen = links.poll_seen(cx);
            // From here, whatever it told: the question goes out in this look or a
            // later one, and reading the interfaces and sending it may take a
            // busy system long.
            if core::mem::take(&mut self.unsent)
                && let Some(until) = &mut self.awaited
            {
                *until = self.epoch.elapsed().saturating_add(ANSWER);
            }
            match seen {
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
        self.awaited = None;
        self.links_at = now.monotonic.saturating_add(RETRY);
        self.trouble(Trouble::Links, error);
    }

    /// A link whose carrier came or went since the last counts was down. Counts
    /// that come late may be from before the device changed networks, so no
    /// goodbye goes on them.
    fn compare(&mut self, now: Now, counts: &BTreeMap<u32, u32>) {
        let late = self.awaited.take().is_some_and(|until| {
            // By the clock: this turn may have begun before the time was up.
            until <= self.epoch.elapsed()
        });
        if late {
            self.discovery.forget_goodbyes();
        }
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

    /// Asks for the links' counts, and has [`Self::act`] wait for them.
    fn ask_links(&mut self, now: Now) {
        if let Some(links) = &mut self.links
            && links.ask()
        {
            // A question asked again does not extend the wait.
            self.unsent |= self.awaited.is_none();
            let until = now.monotonic.saturating_add(ANSWER);
            self.awaited.get_or_insert(until);
        }
    }

    /// Reads the interfaces, when it is time, and passes on what changed.
    fn read_interfaces(&mut self, now: Now) {
        if self.read_at > now.monotonic {
            return;
        }
        self.last_read = now.monotonic;
        self.read_at = now.monotonic.saturating_add(INTERFACE_INTERVAL);
        self.ask_links(now);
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
        all.retain(Interface::is_beacon_interface);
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
            let link = link(&interface);
            let groups = Groups {
                link: link.clone(),
                join_at: Some(now.monotonic),
                failed: false,
            };
            self.groups.insert(interface.index, groups);
            // It may have nothing left to send from.
            self.went.remove(&Trouble::Send(interface.index));
            self.went.remove(&Trouble::Multicast(interface.index));
            self.judge_later(now);
            self.discovery
                .link_changed(now, interface.index, link, &mut *self.parts.random);
            self.held.insert(interface.index, interface.addresses);
        }
        // There is no network to fail on.
        if self.groups.is_empty() && self.carrier.is_some() {
            self.set_cut_off(false);
        }
    }

    /// Joins the groups of multicast DNS whose time has come. After a failure,
    /// the interface starts over: what it asked and probed went nowhere.
    fn join(&mut self, now: Now) {
        let mut failed = Vec::new();
        let mut renamed = false;
        for (interface, groups) in &mut self.groups {
            let (Some(at), Some(carrier)) = (groups.join_at, &mut self.carrier) else {
                continue;
            };
            if at > now.monotonic {
                continue;
            }
            groups.join_at = None;
            let result = carrier.join(*interface, &groups.link.mdns_sources());
            let again = core::mem::replace(&mut groups.failed, result.is_err());
            match result {
                Ok(()) if again => {
                    renamed = true;
                    let random = &mut *self.parts.random;
                    self.discovery
                        .link_changed(now, *interface, groups.link.clone(), random);
                }
                Ok(()) => {}
                Err(error) => {
                    groups.join_at = Some(now.monotonic.saturating_add(RETRY));
                    failed.push((*interface, error));
                }
            }
        }
        if renamed {
            self.ask_links(now);
        }
        for (interface, error) in failed {
            self.trouble(Trouble::Multicast(interface), error);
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
                via: received.via,
                interface: received.interface,
                source: received.source,
                destination: received.destination,
                hop_limit: Some(received.hop_limit),
                payload,
            };
            let random = &mut *self.parts.random;
            if let Ok(prove) = self.discovery.receive(now, &datagram, &self.peers, random) {
                self.report(Event::Heard {
                    via: received.via,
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
        // From now, not from the start of a turn that reading made long.
        self.rest_until = self.epoch.elapsed().saturating_add(REST);
    }

    /// Sends the beacons and messages and starts the dials that are due, once
    /// the links' counts are in. Without them no goodbye goes: the network may
    /// be another than the one that heard the names (TM-31).
    fn act(&mut self, now: Now) {
        if self.carrier.is_none() || self.awaited.is_some_and(|until| until > now.monotonic) {
            return;
        }
        let unanswered = self.awaited.take().is_some();
        if unanswered || self.links.is_none() || self.troubles.contains(&Trouble::Interfaces) {
            self.discovery.forget_goodbyes();
        }
        let actions = self.discovery.poll(now, &mut *self.parts.random);
        for announcement in actions.announce {
            self.announce(&announcement);
        }
        for message in actions.multicast {
            self.multicast(&message);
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
        let to = &announcement.broadcast;
        let result = self.send_each(to, |carrier, to| carrier.send(interface, to, &payload));
        self.note(
            result,
            Trouble::Send(interface),
            Event::Announced { interface },
        );
    }

    /// Sends the message to the group of each of its interface's addresses, as
    /// [`Self::announce`] does.
    fn multicast(&mut self, message: &Multicast) {
        let interface = message.interface;
        let result = self.send_each(&message.from, |carrier, from| {
            carrier.multicast(interface, *from, &message.payload)
        });
        let sent = Event::Multicast { interface };
        self.note(result, Trouble::Multicast(interface), sent);
    }

    /// Whether any of `all` was sent, and the last error.
    fn send_each<T>(
        &mut self,
        all: &[T],
        mut each: impl FnMut(&mut dyn Carrier, &T) -> io::Result<()>,
    ) -> (bool, Option<io::Error>) {
        let (mut sent, mut failed) = (false, None);
        if let Some(carrier) = &mut self.carrier {
            for one in all {
                match each(&mut **carrier, one) {
                    Ok(()) => sent = true,
                    Err(error) => failed = Some(error),
                }
            }
        }
        (sent, failed)
    }

    /// Reports what came of [`Self::send_each`].
    fn note(&mut self, result: (bool, Option<io::Error>), trouble: Trouble, done: Event) {
        let (sent, failed) = result;
        if sent {
            self.report(done);
        }
        if sent || failed.is_some() {
            let now = self.epoch.elapsed();
            self.went.insert(trouble, sent.then_some(now));
        }
        match failed {
            Some(error) => self.trouble(trouble, error),
            None => {
                self.troubles.remove(&trouble);
            }
        }
        if sent {
            self.set_cut_off(false);
        } else if self.judge_at.is_none() && self.sends_nothing() {
            self.set_cut_off(true);
        }
    }

    /// When the next poll has something to do, if nothing else happens.
    fn next_wake(&self, now: Duration) -> Option<Duration> {
        if self.stopping {
            return self.awaited;
        }
        let open = self.carrier.is_some();
        let active = self.active();
        let joins = self.groups.values().filter_map(|groups| groups.join_at);
        let wakes = [
            joins.min().filter(|_| open),
            self.judge_at.filter(|_| open),
            self.open_at.filter(|_| !open),
            active.then_some(self.read_at),
            (active && self.links.is_none()).then_some(self.links_at),
            self.awaited
                .or_else(|| self.discovery.next_wake())
                .filter(|_| open),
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

/// `interface`, a beacon interface, as the protocol crate takes it.
fn link(interface: &Interface) -> Link {
    let (broadcast, multicast) = match interface.kind {
        Kind::Link {
            broadcast,
            multicast,
        } => (broadcast, multicast),
        _ => (false, false),
    };
    let addresses = interface.addresses.iter().filter_map(|address| {
        let of_link = LinkAddress::new(address.ip, address.prefix_len)?;
        Some(if address.temporary {
            of_link.as_temporary()
        } else {
            of_link
        })
    });
    Link {
        addresses: addresses.collect(),
        broadcast,
        multicast,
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
            self.follow_folders(cx, now);
            if self.active() && !self.stopping {
                self.notice_sleep(now);
                self.read_interfaces(now);
                self.watch_links(cx, now);
                self.renew(now);
                self.join(now);
                self.listen(cx, now);
                self.act(now);
                self.judge(now);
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
