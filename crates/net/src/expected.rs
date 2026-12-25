// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Whom a dial expects to answer, for the TLS handshake to check before this
//! device's certificate goes out ([`crate::tls`]).
//!
//! A dial that names a peer ID carries it in its address, where the swarm puts
//! it. A LAN discovery dial names none (`protocol.md` 3.7): it expects the
//! device of a beacon, known only by the beacon's salted tag, which no address
//! can carry. The swarm asks its behaviour about a dial and then hands it to
//! the transport in one call, so the node leaves the beacons in
//! [`Expectations`] in the first step, and the transport takes them in the
//! second. A dial that has neither is refused.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use libp2p_core::Multiaddr;
use libp2p_core::multiaddr::Protocol;
use libp2p_identity::PeerId;
use licketysync_protocol::lan::Beacon;

use crate::identity::peer_key;

/// The peer a dial expects. Clones share what [`Self::met_another`] says.
#[derive(Clone, Debug)]
pub(crate) struct Expected {
    who: Who,
    met_another: Arc<AtomicBool>,
}

#[derive(Clone, Debug)]
enum Who {
    Peer(PeerId),
    /// The device that sent one of these.
    Announcer(Vec<Beacon>),
}

impl Expected {
    /// The device that sent one of `beacons`.
    pub(crate) fn announcer(beacons: Vec<Beacon>) -> Self {
        Self::new(Who::Announcer(beacons))
    }

    fn new(who: Who) -> Self {
        Self {
            who,
            met_another: Arc::default(),
        }
    }

    /// Whether `peer`, who answered and proved its identity, is the one
    /// expected. If not, [`Self::met_another`] says so from then on.
    pub(crate) fn admits(&self, peer: &PeerId) -> bool {
        let admitted = match &self.who {
            Who::Peer(expected) => expected == peer,
            Who::Announcer(beacons) => {
                peer_key(peer).is_ok_and(|key| beacons.iter().any(|beacon| beacon.is_from(&key)))
            }
        };
        if !admitted {
            self.met_another.store(true, Ordering::Relaxed);
        }
        admitted
    }

    /// Whether another peer answered, which is why the dial failed.
    pub(crate) fn met_another(&self) -> bool {
        self.met_another.load(Ordering::Relaxed)
    }
}

/// The node's note to its transports on the dial the swarm is about to make.
#[derive(Clone, Debug, Default)]
pub(crate) struct Expectations(Arc<Mutex<Option<(Multiaddr, Expected)>>>);

impl Expectations {
    /// The next dial, if it is to the one address in `addresses` and names no
    /// peer ID, expects `expected`. Whatever was noted before is forgotten.
    pub(crate) fn note(&self, addresses: &[Multiaddr], expected: Option<Expected>) {
        let note = match (addresses, expected) {
            ([address], Some(expected)) => Some((address.clone(), expected)),
            _ => None,
        };
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = note;
    }

    /// Whom the dial to `address` expects: the peer it names, or else the one
    /// noted for it, once.
    pub(crate) fn of(&self, address: &Multiaddr) -> Option<Expected> {
        // The last is the one the swarm goes by.
        if let Some(Protocol::P2p(peer)) = address.iter().last() {
            return Some(Expected::new(Who::Peer(peer)));
        }
        let mut note = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        note.take()
            .filter(|(noted, _)| noted == address)
            .map(|(_, expected)| expected)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use licketysync_keys::device::Libp2pIdentity;
    use licketysync_keys::secret::DeviceSeed;

    use super::*;

    /// The peer of a public test seed, never a real key (TM-6).
    fn peer(byte: u8) -> PeerId {
        let seed = DeviceSeed::from_bytes([byte; 32]);
        crate::identity::peer_id(&Libp2pIdentity::from_device_seed(&seed)).unwrap()
    }

    fn address(text: &str) -> Multiaddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_last_peer_an_address_names_is_expected_whatever_was_noted() {
        let expectations = Expectations::default();
        let to = address("/ip4/127.0.0.1/tcp/9");
        let named = to.clone().with(Protocol::P2p(peer(1)));
        let named = named.with(Protocol::P2p(peer(2)));
        let noted = Expected::new(Who::Peer(peer(3)));
        expectations.note(core::slice::from_ref(&named), Some(noted));
        let expected = expectations.of(&named).unwrap();
        assert!(expected.admits(&peer(2)));
        assert!(!expected.met_another());
        assert!(!expected.clone().admits(&peer(1)));
        assert!(expected.met_another(), "a clone's finding is lost");
        assert!(!expected.admits(&peer(3)));
    }

    #[test]
    fn a_note_serves_one_dial_to_its_address() {
        let expectations = Expectations::default();
        let (to, other) = (
            address("/ip4/127.0.0.1/tcp/9"),
            address("/ip4/127.0.0.1/tcp/8"),
        );
        let note = |to: &[Multiaddr]| {
            expectations.note(to, Some(Expected::new(Who::Peer(peer(1)))));
        };
        assert!(expectations.of(&to).is_none(), "nothing noted");
        note(core::slice::from_ref(&to));
        assert!(expectations.of(&to).is_some());
        assert!(expectations.of(&to).is_none(), "used twice");
        note(core::slice::from_ref(&to));
        assert!(expectations.of(&other).is_none(), "another address");
        note(core::slice::from_ref(&to));
        expectations.note(core::slice::from_ref(&to), None);
        assert!(expectations.of(&to).is_none(), "an older dial's");
        note(&[to.clone(), other]);
        assert!(expectations.of(&to).is_none(), "which of the two?");
    }

    #[test]
    fn no_beacon_admits_nobody() {
        assert!(!Expected::announcer(Vec::new()).admits(&peer(1)));
    }
}
