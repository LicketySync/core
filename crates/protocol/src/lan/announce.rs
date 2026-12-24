// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! When a device sends beacons (`protocol.md` 3.7, "Rounds"): each beacon
//! interface has rounds of its own, at times drawn for it alone.

use core::time::Duration;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

use licketysync_keys::{FolderId, RandomFill};

use super::beacon::{Beacon, MAX_BEACON_FOLDERS, Ports};
use super::link::Links;
use super::{BEACON_INTERVAL, BEACON_PORT, draw};

/// The least time between two beacons on an interface.
const BEACON_SPACING: Duration = Duration::from_secs(6);
/// The longest delay before a round that an event triggers.
const TRIGGER_DELAY: Duration = Duration::from_secs(2);

/// One broadcast datagram's addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Broadcast {
    /// The interface's address to send from.
    pub from: Ipv4Addr,
    /// The directed broadcast address of its prefix, at [`BEACON_PORT`].
    pub to: SocketAddrV4,
}

/// A beacon to send on one interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    /// The interface.
    pub interface: u32,
    /// The beacon, the same for each carrier.
    pub beacon: Beacon,
    /// Where the broadcast carrier sends its bytes, with IP TTL 255: one
    /// datagram for each distinct broadcast address of the interface, none on
    /// an interface without one.
    pub broadcast: Vec<Broadcast>,
}

/// The rounds of one interface.
#[derive(Clone, Debug)]
struct Rounds {
    /// Whether the interface is a beacon interface now. The rounds of one that
    /// went down are kept for as long as its last beacon spaces the next.
    up: bool,
    /// When the next round starts.
    next: Duration,
    /// The beacon the round under way sends next, or `None` between rounds.
    under_way: Option<usize>,
    /// When the last beacon went.
    last: Option<Duration>,
}

impl Rounds {
    /// The earliest time the spacing allows a beacon.
    fn spaced(&self) -> Duration {
        self.last
            .map_or(Duration::ZERO, |last| last.saturating_add(BEACON_SPACING))
    }

    fn due(&self) -> Duration {
        if self.under_way.is_some() {
            self.spaced()
        } else {
            self.next.max(self.spaced())
        }
    }

    /// An event: what is left of the round under way is out of date, and a new
    /// one starts within 2 s, never later than one already set.
    fn trigger(&mut self, now: Duration, fresh: bool, rng: &mut RandomFill<'_>) {
        let at = now.saturating_add(draw(TRIGGER_DELAY, rng));
        self.next = if fresh { at } else { self.next.min(at) };
        self.under_way = None;
    }
}

/// The announcer of every beacon interface.
#[derive(Clone, Debug)]
pub(crate) struct Announcer {
    identity: [u8; 32],
    ports: Ports,
    /// The folders announced, sorted.
    folders: Vec<FolderId>,
    rounds: BTreeMap<u32, Rounds>,
}

impl Announcer {
    pub(crate) fn new(identity: [u8; 32], ports: Ports) -> Self {
        Self {
            identity,
            ports,
            folders: Vec::new(),
            rounds: BTreeMap::new(),
        }
    }

    /// The folders announced changed: a round on every interface.
    pub(crate) fn set_folders(
        &mut self,
        now: Duration,
        folders: Vec<FolderId>,
        rng: &mut RandomFill<'_>,
    ) {
        let starting = self.folders.is_empty();
        self.folders = folders;
        for rounds in self.rounds.values_mut() {
            rounds.trigger(now, starting, rng);
        }
    }

    /// The device listens on `ports` now: if that is a change, a round on
    /// every interface.
    pub(crate) fn set_ports(&mut self, now: Duration, ports: Ports, rng: &mut RandomFill<'_>) {
        if ports == self.ports {
            return;
        }
        self.ports = ports;
        for rounds in self.rounds.values_mut() {
            rounds.trigger(now, false, rng);
        }
    }

    /// `interface` came up or its addresses changed: a round on it.
    pub(crate) fn link_changed(&mut self, now: Duration, interface: u32, rng: &mut RandomFill<'_>) {
        self.rounds.retain(|_, r| r.up || r.spaced() > now);
        let rounds = self.rounds.entry(interface).or_insert(Rounds {
            up: false,
            next: now,
            under_way: None,
            last: None,
        });
        let fresh = !rounds.up;
        rounds.up = true;
        rounds.trigger(now, fresh, rng);
    }

    /// `interface` went down: nothing more on it.
    pub(crate) fn link_down(&mut self, interface: u32) {
        if let Some(rounds) = self.rounds.get_mut(&interface) {
            rounds.up = false;
        }
    }

    /// The beacons due at `now`, each made now, at the Unix `minute`.
    pub(crate) fn poll(
        &mut self,
        now: Duration,
        minute: u64,
        links: &Links,
        rng: &mut RandomFill<'_>,
    ) -> Vec<Announcement> {
        let mut out = Vec::new();
        let full = self.folders.chunks(MAX_BEACON_FOLDERS).len() > 1;
        for (interface, rounds) in &mut self.rounds {
            if !rounds.up || rounds.due() > now {
                continue;
            }
            let index = rounds.under_way.unwrap_or(0);
            let mut left = self.folders.chunks(MAX_BEACON_FOLDERS).skip(index);
            let Some(beacon) = left.next().and_then(|folders| {
                Beacon::make(&self.identity, self.ports, folders, full, minute, rng)
            }) else {
                continue;
            };
            if index == 0 {
                // 24 to 36 s from the start of this round.
                let shortest = BEACON_INTERVAL.saturating_mul(4) / 5;
                let spread = BEACON_INTERVAL.saturating_mul(2) / 5;
                rounds.next = now
                    .saturating_add(shortest)
                    .saturating_add(draw(spread, rng));
            }
            rounds.under_way = left.next().map(|_| index.saturating_add(1));
            rounds.last = Some(now);
            out.push(Announcement {
                interface: *interface,
                beacon,
                broadcast: broadcasts(links, *interface),
            });
        }
        out
    }

    /// When [`Announcer::poll`] next has something to send.
    pub(crate) fn next_wake(&self) -> Option<Duration> {
        if self.folders.is_empty() {
            return None;
        }
        let up = self.rounds.values().filter(|r| r.up);
        up.map(Rounds::due).min()
    }

    /// The interfaces whose rounds are kept.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.rounds.len()
    }
}

/// One datagram for each distinct broadcast address of `interface`.
fn broadcasts(links: &Links, interface: u32) -> Vec<Broadcast> {
    let mut out: Vec<Broadcast> = Vec::new();
    for address in links.get(interface).unwrap_or_default() {
        if let (IpAddr::V4(from), Some(to)) = (address.ip(), address.broadcast()) {
            let to = SocketAddrV4::new(to, BEACON_PORT);
            if out.iter().all(|b| b.to != to) {
                out.push(Broadcast { from, to });
            }
        }
    }
    out
}
