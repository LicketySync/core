// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which addresses a device dials because of the beacons it heard, and when
//! (`protocol.md` 3.7, "Dials"): on-link ones only, a few at a time, each left
//! alone for a while after a dial that opened nothing (TM-22).

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

use licketysync_keys::{FolderId, RandomFill};

use super::beacon::{Beacon, Ports};
use super::draw;
use super::link::Links;
use super::listen::{Peers, Standing};
use super::table::Recent;

/// The candidates that wait for a dial.
pub(crate) const MAX_CANDIDATES: usize = 16;
/// The beacons kept for one candidate.
const MAX_KEPT: usize = 4;
/// The discovery dials that run at once.
pub(crate) const MAX_RUNNING: usize = 4;
/// The discovery dials that start in any [`START_WINDOW`].
pub(crate) const MAX_STARTS: usize = 16;
const START_WINDOW: Duration = Duration::from_secs(60);
/// The longest delay before a candidate's dial.
const DIAL_DELAY: Duration = Duration::from_secs(1);
/// How long one attempt of a dial, on one transport, may take to connect.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// How long an address is left alone after its first dial that opened nothing,
/// doubled after each more.
const FIRST_BACKOFF: Duration = Duration::from_secs(30);
const LONGEST_BACKOFF: Duration = Duration::from_secs(600);
/// The addresses whose backoff is kept.
pub(crate) const MAX_BACKOFFS: usize = 256;

/// The transport of one attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// QUIC, over UDP.
    Quic,
    /// TCP.
    Tcp,
}

/// A dial to make: to each of `attempts` in turn, until one connects, each for
/// at most [`DIAL_TIMEOUT`], naming no peer ID, and only while the system's
/// route to `address`, looked up at that moment with the dial socket's own
/// selectors, is `interface`'s own prefix with no gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dial {
    /// The interface the beacon came on.
    pub interface: u32,
    /// The address to dial, on-link for it.
    pub address: IpAddr,
    /// The transports and ports to try, in order: one or two.
    pub attempts: Vec<(Transport, u16)>,
}

/// How a dial ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialEnd {
    /// A folder opened on its connection.
    Opened,
    /// It did not connect, its route was refused, or its connection ended with
    /// no folder opened.
    Failed,
    /// The caller gave it up for a reason that is not the address's: its link
    /// went down, or its last folder was turned off. The address's backoff
    /// stays as it was.
    GivenUp,
}

/// A beacon that named folders of this device's.
#[derive(Clone, Debug)]
struct Kept {
    beacon: Beacon,
    folders: Vec<FolderId>,
}

/// An address to dial.
#[derive(Clone, Debug)]
struct Candidate {
    interface: u32,
    /// Its place among the candidates, by age.
    number: u64,
    /// The earliest time of its dial.
    due: Duration,
    /// The newest last, at least one.
    kept: VecDeque<Kept>,
}

#[derive(Clone, Copy, Debug)]
struct Backoff {
    delay: Duration,
    until: Duration,
}

/// The candidates, the dials that run and the backoffs, by IP address.
#[derive(Clone, Debug)]
pub(crate) struct Dialer {
    made: u64,
    waiting: BTreeMap<IpAddr, Candidate>,
    /// The beacons each running dial was made for.
    running: BTreeMap<IpAddr, VecDeque<Kept>>,
    /// When the last [`MAX_STARTS`] dials started.
    starts: VecDeque<Duration>,
    backoffs: Recent<Backoff>,
}

impl Dialer {
    pub(crate) fn new() -> Self {
        Self {
            made: 0,
            waiting: BTreeMap::new(),
            running: BTreeMap::new(),
            starts: VecDeque::new(),
            backoffs: Recent::new(MAX_BACKOFFS),
        }
    }

    /// `beacon`, which came on `interface`, names `folders`: each of
    /// `addresses` is a candidate for them.
    pub(crate) fn offer(
        &mut self,
        now: Duration,
        interface: u32,
        addresses: &[IpAddr],
        beacon: &Beacon,
        folders: &[FolderId],
        rng: &mut RandomFill<'_>,
    ) {
        for address in addresses {
            if !self.waiting.contains_key(address) {
                self.make_room();
                self.made = self.made.saturating_add(1);
            }
            let candidate = self.waiting.entry(*address).or_insert_with(|| Candidate {
                interface,
                number: self.made,
                due: now.saturating_add(draw(DIAL_DELAY, rng)),
                kept: VecDeque::new(),
            });
            candidate.interface = interface;
            if candidate.kept.len() >= MAX_KEPT {
                candidate.kept.pop_front();
            }
            candidate.kept.push_back(Kept {
                beacon: beacon.clone(),
                folders: folders.to_vec(),
            });
        }
    }

    /// Drops the oldest candidate when the table is full.
    fn make_room(&mut self) {
        if self.waiting.len() >= MAX_CANDIDATES {
            let oldest = self.waiting.iter().min_by_key(|(_, c)| c.number);
            if let Some(address) = oldest.map(|(address, _)| *address) {
                self.waiting.remove(&address);
            }
        }
    }

    /// The earliest time `address`, a candidate due at `due`, may be dialed,
    /// or `None` while a dial has to end first.
    fn startable(&self, address: IpAddr, due: Duration) -> Option<Duration> {
        if self.running.len() >= MAX_RUNNING || self.running.contains_key(&address) {
            return None;
        }
        let backed_off = self.backoffs.peek(address).map_or(due, |b| b.until);
        let window = match self.starts.front() {
            Some(first) if self.starts.len() >= MAX_STARTS => first.saturating_add(START_WINDOW),
            _ => due,
        };
        Some(due.max(backed_off).max(window))
    }

    /// The dials to start at `now`.
    pub(crate) fn poll(&mut self, now: Duration, links: &Links) -> Vec<Dial> {
        self.waiting
            .retain(|address, c| links.on_link(c.interface, *address));
        let mut order: Vec<(Duration, u64, IpAddr)> = self
            .waiting
            .iter()
            .map(|(address, c)| (c.due, c.number, *address))
            .collect();
        order.sort_unstable();
        let mut out = Vec::new();
        for (due, _, address) in order {
            if self.startable(address, due).is_none_or(|at| at > now) {
                continue;
            }
            let Some(candidate) = self.waiting.remove(&address) else {
                continue;
            };
            let Some(newest) = candidate.kept.back() else {
                continue;
            };
            out.push(Dial {
                interface: candidate.interface,
                address,
                attempts: attempts(newest.beacon.ports()),
            });
            if self.starts.len() >= MAX_STARTS {
                self.starts.pop_front();
            }
            self.starts.push_back(now);
            self.running.insert(address, candidate.kept);
        }
        out
    }

    /// When [`Dialer::poll`] next has a dial to start, if nothing else happens.
    pub(crate) fn next_wake(&self) -> Option<Duration> {
        self.waiting
            .iter()
            .filter_map(|(address, c)| self.startable(*address, c.due))
            .min()
    }

    /// The beacons kept for `address`, those of the dial that runs and those
    /// that came since.
    pub(crate) fn beacons(&self, address: IpAddr) -> Vec<Beacon> {
        let running = self.running.get(&address).into_iter().flatten();
        let waiting = self.waiting.get(&address).into_iter();
        running
            .chain(waiting.flat_map(|candidate| &candidate.kept))
            .map(|kept| kept.beacon.clone())
            .collect()
    }

    /// The dial to `address` connected to the peer whose authenticated identity
    /// is `peer`: the folders to prove to it, those of every beacon kept for
    /// the address whose tag is the peer's, but the ones open with it already.
    /// None ends the dial as failed.
    pub(crate) fn authenticated(
        &mut self,
        now: Duration,
        address: IpAddr,
        peer: &[u8; 32],
        peers: &impl Peers,
    ) -> Vec<FolderId> {
        let Some(kept) = self.running.get_mut(&address) else {
            return Vec::new();
        };
        let mut folders = BTreeSet::new();
        for kept in core::mem::take(kept) {
            if kept.beacon.is_from(peer) {
                folders.extend(kept.folders);
            }
        }
        if let Some(candidate) = self.waiting.get_mut(&address) {
            candidate.kept.retain(|kept| {
                let theirs = kept.beacon.is_from(peer);
                if theirs {
                    folders.extend(kept.folders.iter().copied());
                }
                !theirs
            });
            if candidate.kept.is_empty() {
                self.waiting.remove(&address);
            }
        }
        // A folder that opened meanwhile, by the peer's own dial say, needs no
        // proof here. When that leaves none, the dial counts as failed and
        // backs its address off, which is harmless: the peer is connected.
        if peers.connected().any(|p| p == *peer) {
            folders.retain(|folder| peers.standing(peer, folder) != Standing::Open);
        }
        if folders.is_empty() {
            self.ended(now, address, DialEnd::Failed);
        }
        folders.into_iter().collect()
    }

    /// The dial to `address` ended.
    pub(crate) fn ended(&mut self, now: Duration, address: IpAddr, end: DialEnd) {
        if self.running.remove(&address).is_none() {
            return;
        }
        match end {
            DialEnd::Opened => self.backoffs.remove(address),
            DialEnd::Failed => {
                let backoff = self.backoffs.use_or_insert(address, || Backoff {
                    delay: FIRST_BACKOFF / 2,
                    until: now,
                });
                backoff.delay = backoff.delay.saturating_mul(2).min(LONGEST_BACKOFF);
                backoff.until = now.saturating_add(backoff.delay);
            }
            // It counts among the starts of its minute all the same.
            DialEnd::GivenUp => {}
        }
    }

    /// `interface` went down: its candidates were on the network it was on.
    pub(crate) fn link_down(&mut self, interface: u32) {
        self.waiting.retain(|_, c| c.interface != interface);
    }

    /// The device's own addresses changed: every address may be dialed again.
    pub(crate) fn clear_backoffs(&mut self) {
        self.backoffs.clear();
    }

    /// Only `folders` have LAN discovery on now: no dial is for any other, and
    /// a dial under way proves no other.
    pub(crate) fn keep_folders(&mut self, folders: &BTreeSet<FolderId>) {
        let keep = |all: &mut VecDeque<Kept>| {
            all.retain_mut(|kept| {
                kept.folders.retain(|folder| folders.contains(folder));
                !kept.folders.is_empty()
            });
        };
        self.running.values_mut().for_each(keep);
        self.waiting.retain(|_, candidate| {
            keep(&mut candidate.kept);
            !candidate.kept.is_empty()
        });
    }

    /// Whether the dial that runs to `address` still has a folder to open.
    pub(crate) fn wants(&self, address: IpAddr) -> bool {
        self.running
            .get(&address)
            .is_some_and(|kept| !kept.is_empty())
    }

    /// Whether `address` is a candidate.
    #[cfg(test)]
    pub(crate) fn waits(&self, address: IpAddr) -> bool {
        self.waiting.contains_key(&address)
    }

    /// Whether a backoff of `address` is kept.
    #[cfg(test)]
    pub(crate) fn backs_off(&self, address: IpAddr) -> bool {
        self.backoffs.peek(address).is_some()
    }

    /// The candidates waiting, the dials running and the backoffs kept.
    #[cfg(test)]
    pub(crate) fn sizes(&self) -> (usize, usize, usize) {
        (self.waiting.len(), self.running.len(), self.backoffs.len())
    }
}

/// QUIC first, then TCP, but no port of 0.
fn attempts(ports: Ports) -> Vec<(Transport, u16)> {
    [
        (Transport::Quic, ports.quic()),
        (Transport::Tcp, ports.tcp()),
    ]
    .into_iter()
    .filter(|(_, port)| *port != 0)
    .collect()
}
