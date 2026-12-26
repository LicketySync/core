// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a device says on the local network (`protocol.md` 7).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use licketysync_keys::FolderId;
use licketysync_protocol::lan::{
    Actions, BEACON_PORT, Beacon, Datagram, Discovery, Link, LinkAddress, MDNS_GROUP_V4, MDNS_PORT,
    Now, Peers, Ports, SYNC_PORT, Standing, Via,
};

use super::{bytes, folder};
use crate::clock::Random as _;
use crate::clock::testing::CountingRandom;

/// When the samples were sent: listeners take a beacon of this minute.
const SENT: u64 = 1_800_000_000;
const SENDER: [u8; 32] = [0x51; 32];

/// A listener that is connected with nobody.
struct Nobody;

impl Peers for Nobody {
    fn connected(&self) -> impl Iterator<Item = [u8; 32]> {
        std::iter::empty()
    }

    fn standing(&self, _: &[u8; 32], _: &FolderId) -> Standing {
        unreachable!("nobody is connected")
    }
}

fn now(after: Duration) -> Now {
    Now {
        monotonic: after,
        unix_seconds: SENT,
    }
}

/// The same bytes at each start.
fn random() -> impl FnMut(&mut [u8]) {
    let random = CountingRandom::default();
    move |out| random.fill(out).unwrap()
}

/// A device at `address` that shares [`folder`].
fn at(address: &str, identity: [u8; 32]) -> Discovery {
    let ports = Ports::new(SYNC_PORT, SYNC_PORT + 1).unwrap();
    let mut rng = random();
    let mut discovery = Discovery::new(identity, ports);
    let folders = BTreeSet::from([folder().verifier().folder_id()]);
    discovery.set_folders(now(Duration::ZERO), folders, &mut rng);
    let link = Link {
        addresses: vec![LinkAddress::new(address.parse().unwrap(), 24).unwrap()],
        broadcast: true,
        multicast: true,
    };
    discovery.link_changed(now(Duration::ZERO), 1, link, &mut rng);
    discovery
}

/// The first of what the sender does that `pick` takes.
fn sent(pick: impl Fn(&Actions) -> Option<Vec<u8>>) -> Vec<u8> {
    let mut sender = at("192.0.2.1", SENDER);
    let mut rng = random();
    for _ in 0..100 {
        let wake = sender.next_wake().unwrap();
        let actions = sender.poll(now(wake), &mut rng);
        if let Some(bytes) = pick(&actions) {
            return bytes;
        }
    }
    panic!("it was not sent")
}

/// Whether a device that shares the folder dials the sender of `payload`.
fn is_heard(via: Via, destination: IpAddr, payload: &[u8]) -> bool {
    let mut listener = at("192.0.2.2", [0x52; 32]);
    let datagram = Datagram {
        via,
        interface: 1,
        source: "192.0.2.1".parse().unwrap(),
        destination,
        hop_limit: Some(255),
        payload,
    };
    let after = Duration::from_secs(60);
    let rng = &mut random();
    let proven = listener.receive(now(after), &datagram, &Nobody, rng);
    assert_eq!(proven, Ok(None));
    let mut dials = listener.poll(now(after + Duration::from_secs(60)), rng);
    let dial = dials.dial.pop();
    dial.is_some_and(|dial| dial.address == datagram.source)
}

#[test]
fn the_kept_beacon_is_heard() {
    let kept = bytes("beacon.json", "A beacon, sent by broadcast", || {
        sent(|actions| Some(actions.announce.first()?.beacon.encode()))
    });
    let beacon = Beacon::decode(&kept).unwrap();
    assert_eq!(beacon.encode(), kept);
    assert_eq!(beacon.ports(), Ports::new(17_962, 17_963).unwrap());
    assert!(beacon.is_from(&SENDER));
    assert!(beacon.names(&folder().verifier().folder_id(), SENT / 60));
    let broadcast = "192.0.2.255".parse().unwrap();
    assert!(is_heard(Via::Broadcast, broadcast, &kept));
    assert_eq!(BEACON_PORT, 17_963);
}

#[test]
fn the_kept_multicast_message_is_heard() {
    let kept = bytes(
        "mdns.json",
        "A beacon in a message of multicast DNS",
        || {
            sent(|actions| {
                // The answer, not the question or the probe before it.
                let messages = actions.multicast.iter().map(|m| &m.payload);
                let mut answers = messages.filter(|m| m[2] & 0x80 != 0);
                answers.next().cloned()
            })
        },
    );
    let via = Via::Mdns { port: MDNS_PORT };
    assert!(is_heard(via, MDNS_GROUP_V4.into(), &kept));
}
