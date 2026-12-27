// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! LAN discovery (`protocol.md` 3.7): what a device announces on its local
//! network, what it takes from the announcements it hears, and whom it dials
//! because of them. Sans-IO: the caller reads the interfaces and the clocks,
//! sends and receives the datagrams and makes the dials; [`Discovery`] says
//! which.
//!
//! - [`Beacon`]: the bytes (`keys.md` section 2.2). A beacon names folders and
//!   its sender only by hashes under a salt of its own, so that whoever holds
//!   neither a folder's ID nor the sender's identity key links no two of them
//!   by their hashes.
//! - Rounds: when each interface's beacons go.
//! - The listener: the cheapest checks first, then token buckets, then at most
//!   `C + 1 + 11 × F` hashes for a beacon, `C` peers being connected and `F`
//!   folders announced; every table has a fixed size (TM-22).
//! - Dials: only to addresses on the link the beacon came on (TM-31), few at
//!   once. A beacon opens nothing: the peer's authenticated identity must
//!   match the beacon's tag before anything is sent to it, and the folder
//!   proof decides (TM-32).
//!
//! Two carriers take the beacons: IPv4 broadcast ([`Actions::announce`]) and
//! multicast DNS ([`Actions::multicast`]).

mod announce;
mod beacon;
mod dial;
mod dns;
mod link;
mod listen;
mod mdns;
mod table;
#[cfg(test)]
mod tests;

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use licketysync_keys::discovery::unix_minute;
use licketysync_keys::{FolderId, RandomFill};

pub use crate::limits::{BEACON_INTERVAL, BEACON_PORT, SPARE_SYNC_PORTS, SYNC_PORT};
pub use announce::{Announcement, Broadcast};
pub use beacon::{Beacon, BeaconError, MAX_BEACON_FOLDERS, Ports};
pub use dial::{DIAL_TIMEOUT, Dial, DialEnd, Transport};
pub use link::{Link, LinkAddress};
pub use listen::{Dropped, Peers, Standing};
pub use mdns::{MAX_MDNS_PACKET, MDNS_GROUP_V4, MDNS_GROUP_V6, MDNS_PORT, Multicast};

use announce::Announcer;
use dial::Dialer;
use dns::{Header, Message};
use link::{Links, is_v6_link_local};
use listen::{Heard, Listener};
use mdns::Publishers;

/// The hop limit every beacon is sent with, and must arrive with: one that
/// passed a router has less.
pub const HOP_LIMIT: u8 = 255;

/// A number from 0 to under `end`, at least 1 and at most a few thousand.
fn below(end: u64, rng: &mut RandomFill<'_>) -> u64 {
    let mut bytes = [0; 8];
    rng(&mut bytes);
    // Of 2^64 values, the remainder's bias over a few thousand is nothing.
    u64::from_be_bytes(bytes) % end
}

/// A time from 0 to `most`, to the millisecond.
fn draw(most: Duration, rng: &mut RandomFill<'_>) -> Duration {
    let steps = u64::try_from(most.as_millis())
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    Duration::from_millis(below(steps, rng))
}

/// The two clocks at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    /// The monotonic time since a moment fixed for this [`Discovery`].
    pub monotonic: Duration,
    /// The wall clock as this device believes it: seconds since the Unix
    /// epoch. Only the minute in the beacons' hashes depends on it.
    pub unix_seconds: u64,
}

/// The carrier whose socket received a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// IPv4 broadcast, on [`BEACON_PORT`].
    Broadcast,
    /// Multicast DNS, on [`MDNS_PORT`].
    Mdns {
        /// The port the datagram came from.
        port: u16,
    },
}

/// A datagram a carrier's socket received. An address a dual-stack
/// socket reports as an IPv4-mapped IPv6 one is handed over as the IPv4
/// address; the mapped form is on no link.
#[derive(Clone, Copy, Debug)]
pub struct Datagram<'a> {
    /// The carrier.
    pub via: Via,
    /// The interface it arrived on.
    pub interface: u32,
    /// Its source address.
    pub source: IpAddr,
    /// The address it was sent to.
    pub destination: IpAddr,
    /// Its IP TTL, if the system reported one.
    pub hop_limit: Option<u8>,
    /// Its payload.
    pub payload: &'a [u8],
}

/// Folders to prove to a peer on a connection already open with it, those
/// [`Peers::standing`] called [`Standing::Provable`], as far as that
/// connection's caps allow; the next beacon asks again for the rest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prove {
    /// The peer's libp2p identity key.
    pub peer: [u8; 32],
    /// The folders.
    pub folders: Vec<FolderId>,
}

/// What [`Discovery::poll`] asks the caller to do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Actions {
    /// Beacons to send by broadcast.
    pub announce: Vec<Announcement>,
    /// Messages to send by multicast DNS.
    pub multicast: Vec<Multicast>,
    /// Dials to make. Each is answered by [`Discovery::authenticated`] if it
    /// connects, and by [`Discovery::dial_ended`].
    pub dial: Vec<Dial>,
}

/// LAN discovery of one device.
///
/// It runs while a folder has LAN discovery on: with none, it sends nothing,
/// takes nothing and dials nothing. After any call, [`Discovery::next_wake`]
/// may have changed.
#[derive(Clone, Debug)]
pub struct Discovery {
    identity: [u8; 32],
    /// The folders that sync with LAN discovery on.
    folders: BTreeSet<FolderId>,
    links: Links,
    announcer: Announcer,
    publishers: Publishers,
    listener: Listener,
    dialer: Dialer,
    dropped: BTreeMap<Dropped, u64>,
}

impl Discovery {
    /// LAN discovery for the device whose libp2p identity key is `identity`,
    /// which listens for sync on `ports`; it has no folder and no interface
    /// yet.
    #[must_use]
    pub fn new(identity: [u8; 32], ports: Ports) -> Self {
        Self {
            identity,
            folders: BTreeSet::new(),
            links: Links::default(),
            announcer: Announcer::new(identity, ports),
            publishers: Publishers::default(),
            listener: Listener::new(),
            dialer: Dialer::new(),
            dropped: BTreeMap::new(),
        }
    }

    /// The folders that sync with LAN discovery on, all of them. A change
    /// triggers a round on every interface; a folder that left is neither
    /// announced nor dialed for from now on. With the last one gone, the next
    /// [`Discovery::poll`] has the goodbyes of multicast DNS.
    pub fn set_folders(&mut self, now: Now, folders: BTreeSet<FolderId>, rng: &mut RandomFill<'_>) {
        if folders == self.folders {
            return;
        }
        self.dialer.keep_folders(&folders);
        let announced = folders.iter().copied().collect();
        self.announcer.set_folders(now.monotonic, announced, rng);
        if folders.is_empty() {
            self.publishers.stop();
        } else if self.folders.is_empty() {
            self.publishers.start(now.monotonic, &self.links, rng);
        } else {
            self.publishers.forget_beacons();
        }
        self.folders = folders;
    }

    /// Beacon interface `interface` came up, or its addresses changed, and it
    /// is `link`: a round on it. The caller names only beacon
    /// interfaces (up, not loopback, not point-to-point, and able to broadcast
    /// or multicast), and tells a link that
    /// went down and came up again as both, even with the same addresses. When
    /// the device resumes from sleep, it tells every link so: the monotonic
    /// clock may or may not have counted the sleep, and the network may be
    /// another.
    pub fn link_changed(&mut self, now: Now, interface: u32, link: Link, rng: &mut RandomFill<'_>) {
        if self.folders.is_empty() {
            // A goodbye still to go may be for another network.
            self.publishers.link_down(interface);
        } else {
            self.publishers
                .link_changed(now.monotonic, interface, &link, rng);
        }
        self.links.set(interface, link);
        self.announcer.link_changed(now.monotonic, interface, rng);
    }

    /// The ports the device listens on for sync changed. A change triggers a
    /// round on every interface, so that no listener keeps the old ones.
    pub fn set_ports(&mut self, now: Now, ports: Ports, rng: &mut RandomFill<'_>) {
        if self.announcer.set_ports(now.monotonic, ports, rng) {
            self.publishers.forget_beacons();
        }
    }

    /// `interface` went down, or is no beacon interface any more: no candidate
    /// heard on it is dialed, even if it comes up again with the same address,
    /// since that may be another network (TM-31). The caller ends the dials
    /// that run on it, and says so with [`Discovery::dial_ended`] and
    /// [`DialEnd::GivenUp`].
    pub fn link_down(&mut self, interface: u32) {
        self.links.remove(interface);
        self.announcer.link_down(interface);
        self.publishers.link_down(interface);
        self.dialer.link_down(interface);
    }

    /// The caller cannot tell whether the links are still on the networks they
    /// were on: no goodbye still to go is sent, on any (TM-31).
    pub fn forget_goodbyes(&mut self) {
        self.publishers.forget_goodbyes();
    }

    /// Every address the device holds, on any interface: none of them is
    /// dialed or listened to. A change lets every address be dialed again.
    pub fn set_own_addresses(&mut self, own: BTreeSet<IpAddr>) {
        if self.links.set_own(own) {
            self.dialer.clear_backoffs();
        }
    }

    /// A datagram on a carrier's socket: the folders to prove to a
    /// peer already connected, if any. A new candidate for a dial shows in
    /// [`Discovery::next_wake`].
    ///
    /// # Errors
    /// [`Dropped`], counted in [`Discovery::dropped`], when a step of the
    /// listener drops it.
    pub fn receive(
        &mut self,
        now: Now,
        datagram: &Datagram<'_>,
        peers: &impl Peers,
        rng: &mut RandomFill<'_>,
    ) -> Result<Option<Prove>, Dropped> {
        let heard = match datagram.via {
            _ if self.folders.is_empty() => Err(Dropped::Stopped),
            Via::Broadcast => self.broadcast_beacon(datagram).map(|b| (b, Vec::new())),
            Via::Mdns { port } => self.multicast_beacon(now.monotonic, port, datagram, rng),
        };
        heard
            .and_then(|(beacon, named)| {
                self.hear(
                    now,
                    datagram.interface,
                    datagram.source,
                    &beacon,
                    &named,
                    peers,
                    rng,
                )
            })
            .inspect_err(|dropped| {
                let count = self.dropped.entry(*dropped).or_default();
                *count = count.saturating_add(1);
            })
    }

    /// Steps 1 to 3 of the listener, for the broadcast carrier.
    fn broadcast_beacon(&self, datagram: &Datagram<'_>) -> Result<Beacon, Dropped> {
        let mut broadcasts = self.links.broadcasts(datagram.interface);
        let broadcast = broadcasts.any(|(_, to)| datagram.destination == to);
        if !broadcast || !Beacon::is_length(datagram.payload.len()) {
            return Err(Dropped::Datagram);
        }
        self.check_source(datagram)?;
        Beacon::decode(datagram.payload).map_err(|_| Dropped::Form)
    }

    /// Steps 1 to 3, for the mDNS carrier: the beacon and its dial addresses. A
    /// query that passes the first two is answered.
    fn multicast_beacon(
        &mut self,
        now: Duration,
        port: u16,
        datagram: &Datagram<'_>,
        rng: &mut RandomFill<'_>,
    ) -> Result<(Beacon, Vec<IpAddr>), Dropped> {
        let Datagram {
            interface,
            destination,
            payload,
            ..
        } = *datagram;
        let link = self.links.get(interface);
        if link.is_none_or(|link| link.mdns_sources().is_empty())
            || !mdns::is_multicast(port, destination, payload.len())
        {
            return Err(Dropped::Datagram);
        }
        let header = Header::decode(payload).ok_or(Dropped::Datagram)?;
        self.check_source(datagram)?;
        let message = Message::decode(&header, payload).map_err(|_| Dropped::Form)?;
        self.publishers.hear(now, interface, &header, &message, rng);
        if !header.response {
            return Err(Dropped::NoBeacon);
        }
        let (beacon, named) = mdns::beacon(&message, &self.links, interface)?;
        if is_v6_link_local(datagram.source) && named.is_empty() {
            return Err(Dropped::Form);
        }
        Ok((beacon, named))
    }

    /// Step 2, for every carrier.
    fn check_source(&self, datagram: &Datagram<'_>) -> Result<(), Dropped> {
        if self.links.is_own(datagram.interface, datagram.source) {
            return Err(Dropped::OwnAddress);
        }
        if datagram.hop_limit != Some(HOP_LIMIT)
            || !self.links.on_link(datagram.interface, datagram.source)
        {
            return Err(Dropped::Source);
        }
        Ok(())
    }

    /// Steps 4 to 8, for a beacon of either carrier from the on-link `source`,
    /// whose message `named` dial addresses.
    #[allow(clippy::too_many_arguments, reason = "one beacon and its context")]
    fn hear(
        &mut self,
        now: Now,
        interface: u32,
        source: IpAddr,
        beacon: &Beacon,
        named: &[IpAddr],
        peers: &impl Peers,
        rng: &mut RandomFill<'_>,
    ) -> Result<Option<Prove>, Dropped> {
        let matched = self.listener.hear(
            now.monotonic,
            unix_minute(now.unix_seconds),
            &self.identity,
            &self.folders,
            peers,
            &Heard {
                beacon,
                source,
                named,
            },
        )?;
        if !matched.dial.is_empty() {
            let addresses = if is_v6_link_local(source) {
                named
            } else {
                &[source]
            };
            self.dialer.offer(
                now.monotonic,
                interface,
                addresses,
                beacon,
                &matched.dial,
                rng,
            );
        }
        Ok(matched.prove.map(|(peer, folders)| Prove { peer, folders }))
    }

    /// What to send and whom to dial at `now`.
    pub fn poll(&mut self, now: Now, rng: &mut RandomFill<'_>) -> Actions {
        let minute = unix_minute(now.unix_seconds);
        let announce = self.announcer.poll(now.monotonic, minute, &self.links, rng);
        for Announcement {
            interface, beacon, ..
        } in &announce
        {
            self.publishers.publish(now.monotonic, *interface, beacon);
        }
        Actions {
            announce,
            multicast: self.publishers.poll(now.monotonic),
            dial: self.dialer.poll(now.monotonic, &self.links),
        }
    }

    /// The monotonic time at which [`Discovery::poll`] next has something to
    /// do, if nothing else happens; it may have passed.
    #[must_use]
    pub fn next_wake(&self) -> Option<Duration> {
        let wakes = [
            self.announcer.next_wake(),
            self.publishers.next_wake(),
            self.dialer.next_wake(),
        ];
        wakes.into_iter().flatten().min()
    }

    /// The beacons that led to the dial to `address`, as they are now. The
    /// transport gives this device's identity only to the device of one of them
    /// ([`Beacon::is_from`]), so it asks before the attempt starts.
    #[must_use]
    pub fn beacons(&self, address: IpAddr) -> Vec<Beacon> {
        self.dialer.beacons(address)
    }

    /// The transport of the dial to `address` authenticated the peer's libp2p
    /// identity key as `peer`: the folders to prove to it. With none, the peer
    /// is not the one a beacon named, or has nothing left to open: the caller
    /// closes the connection, having sent nothing on it, and the dial has
    /// ended.
    pub fn authenticated(
        &mut self,
        now: Now,
        address: IpAddr,
        peer: &[u8; 32],
        peers: &impl Peers,
    ) -> Vec<FolderId> {
        self.dialer
            .authenticated(now.monotonic, address, peer, peers)
    }

    /// Whether a dial to `address` runs whose peer is not authenticated yet
    /// and that a folder still wants: once [`Discovery::set_folders`] took the
    /// last, the caller gives the dial up.
    #[must_use]
    pub fn wants_dial(&self, address: IpAddr) -> bool {
        self.dialer.wants(address)
    }

    /// The dial to `address` ended: at its first folder opened, when it failed,
    /// or once a dial given up makes no attempt any more. Until this is called
    /// the dial counts among the four that may run, and nothing here times it
    /// out: the caller calls it at the latest
    /// [`DIAL_TIMEOUT`] for each attempt, then
    /// [`HELLO_TIMEOUT`](crate::limits::HELLO_TIMEOUT) and
    /// [`PROOF_TIMEOUT`](crate::limits::PROOF_TIMEOUT), after the dial
    /// started: 60 s with two attempts.
    pub fn dial_ended(&mut self, now: Now, address: IpAddr, end: DialEnd) {
        self.dialer.ended(now.monotonic, address, end);
    }

    /// How many datagrams or beacons were dropped for `reason`.
    #[must_use]
    pub fn dropped(&self, reason: Dropped) -> u64 {
        self.dropped.get(&reason).copied().unwrap_or_default()
    }
}
