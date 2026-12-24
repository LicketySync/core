// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a device takes from the beacons it hears (`protocol.md` 3.7, "The
//! listener"): steps 4 to 8, for every carrier. Steps 1 to 3 are the
//! carrier's, in [`super::Discovery::receive`].

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

use licketysync_keys::FolderId;

use super::beacon::Beacon;
use super::table::{Bucket, Rate, Recent};

/// How long a salt is remembered: as long as its beacon's hashes can match.
/// [`IN_ALL`] lets at most 21 184 beacons through in that time, which bounds
/// the salts remembered.
const SALT_MEMORY: Duration = Duration::from_secs(11 * 60);
/// The addresses remembered with a salt.
const MAX_SALT_ADDRESSES: usize = 4;
/// The beacons taken from one source address.
const PER_SOURCE: Rate = Rate {
    period: Duration::from_secs(5),
    burst: 3,
};
/// The source addresses with a bucket.
pub(crate) const MAX_SOURCES: usize = 512;
/// The beacons taken in all, 32 a second.
const IN_ALL: Rate = Rate {
    period: Duration::from_micros(31_250),
    burst: 64,
};

/// Why a datagram or beacon was dropped, by the step of `protocol.md` 3.7 that
/// dropped it. No drop raises an issue, since anyone on the network can send a
/// beacon.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dropped {
    /// No folder has LAN discovery on.
    Stopped,
    /// Step 1: not from a beacon interface, not to its broadcast address or the
    /// mDNS group, of no beacon's length, or with no plain DNS header.
    Datagram,
    /// Step 2: from an address of the device's own. The system hands a device
    /// its own broadcasts, so this rises with each round it sends.
    OwnAddress,
    /// Step 2: from any other address not on-link, or with a hop limit other
    /// than 255 or none reported.
    Source,
    /// Step 3: not a beacon, or no DNS message.
    Form,
    /// Step 3: an mDNS message with no beacon: a query, a goodbye, or another
    /// service's.
    NoBeacon,
    /// Step 4: a beacon heard before from the same device's addresses.
    Copy,
    /// Step 4: a beacon heard before from another address.
    Replay,
    /// Step 5: too many from this source.
    SourceRate,
    /// Step 6: too many in all.
    TotalRate,
    /// Step 7: the device's own beacon, replayed.
    Own,
    /// Step 8: it names no folder of this device's, or its minute is more than
    /// 5 from this device's.
    NoFolder,
}

/// Where a folder stands with a peer this device has a connection open with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Open on an on-link direct connection with the peer: nothing to do.
    Open,
    /// On such a connection, no `FolderProof` for the folder has crossed in
    /// either direction, 3.5 step 2 allows one there, and the connection is
    /// below its proof and folder caps: prove the folder there.
    Provable,
    /// Anything else: the peer is dialed as any other would be.
    Unreached,
}

/// What this device knows of its open connections.
pub trait Peers {
    /// The authenticated libp2p identity key of each peer this device has a
    /// connection open with, over any route.
    fn connected(&self) -> impl Iterator<Item = [u8; 32]>;

    /// Where `folder` stands with `peer`, one of [`Peers::connected`].
    fn standing(&self, peer: &[u8; 32], folder: &FolderId) -> Standing;
}

/// A beacon that passed its carrier's steps 1 to 3.
pub(crate) struct Heard<'a> {
    pub(crate) beacon: &'a Beacon,
    pub(crate) source: IpAddr,
    /// The dial addresses its message lists (mDNS), at most three.
    pub(crate) named: &'a [IpAddr],
}

/// What a beacon asks for: folders to prove to a peer already connected, and
/// folders to dial its source for.
#[derive(Debug, Default)]
pub(crate) struct Matched {
    pub(crate) prove: Option<([u8; 32], Vec<FolderId>)>,
    pub(crate) dial: Vec<FolderId>,
}

/// The listener's memory: every table of fixed size (TM-22).
#[derive(Clone, Debug)]
pub(crate) struct Listener {
    /// The addresses each remembered salt came from or named.
    salts: BTreeMap<[u8; 16], Vec<IpAddr>>,
    /// The remembered salts and when each was heard, the oldest first.
    heard: VecDeque<(Duration, [u8; 16])>,
    sources: Recent<Bucket>,
    in_all: Bucket,
}

impl Listener {
    pub(crate) fn new() -> Self {
        Self {
            salts: BTreeMap::new(),
            heard: VecDeque::new(),
            sources: Recent::new(MAX_SOURCES),
            in_all: Bucket::new(IN_ALL, Duration::ZERO),
        }
    }

    /// Steps 4 to 8, for the device `identity`, which has LAN discovery on for
    /// `folders`, at its Unix `minute`.
    pub(crate) fn hear(
        &mut self,
        now: Duration,
        minute: u64,
        identity: &[u8; 32],
        folders: &BTreeSet<FolderId>,
        peers: &impl Peers,
        heard: &Heard<'_>,
    ) -> Result<Matched, Dropped> {
        let beacon = heard.beacon;
        self.remember(now, heard)?;
        if beacon.is_from(identity) {
            return Err(Dropped::Own);
        }
        let mut found: Vec<FolderId> = folders
            .iter()
            .filter(|folder| beacon.names(folder, minute))
            .copied()
            .collect();
        if found.is_empty() {
            return Err(Dropped::NoFolder);
        }
        let mut matched = Matched::default();
        if let Some(peer) = peers.connected().find(|peer| beacon.is_from(peer)) {
            let mut prove = Vec::new();
            found.retain(|folder| match peers.standing(&peer, folder) {
                Standing::Open => false,
                Standing::Provable => {
                    prove.push(*folder);
                    false
                }
                Standing::Unreached => true,
            });
            matched.prove = (!prove.is_empty()).then_some((peer, prove));
        }
        matched.dial = found;
        Ok(matched)
    }

    /// Steps 4 to 6: drops a salt heard before and a beacon past a bucket, and
    /// remembers the salt of any other.
    fn remember(&mut self, now: Duration, heard: &Heard<'_>) -> Result<(), Dropped> {
        while let Some((at, salt)) = self.heard.front()
            && at.saturating_add(SALT_MEMORY) <= now
        {
            self.salts.remove(salt);
            self.heard.pop_front();
        }
        let addresses = || core::iter::once(&heard.source).chain(heard.named);
        let salt = heard.beacon.salt();
        if let Some(before) = self.salts.get(salt) {
            return Err(if addresses().any(|ip| before.contains(ip)) {
                Dropped::Copy
            } else {
                Dropped::Replay
            });
        }
        let source = self
            .sources
            .use_or_insert(heard.source, || Bucket::new(PER_SOURCE, now));
        if !source.take(PER_SOURCE, now) {
            return Err(Dropped::SourceRate);
        }
        if !self.in_all.take(IN_ALL, now) {
            return Err(Dropped::TotalRate);
        }
        self.salts.insert(
            *salt,
            addresses().take(MAX_SALT_ADDRESSES).copied().collect(),
        );
        self.heard.push_back((now, *salt));
        Ok(())
    }

    /// The salts and the sources remembered.
    #[cfg(test)]
    pub(crate) fn sizes(&self) -> (usize, usize) {
        assert_eq!(self.salts.len(), self.heard.len());
        (self.salts.len(), self.sources.len())
    }
}
