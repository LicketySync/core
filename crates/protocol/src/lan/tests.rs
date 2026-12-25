// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! LAN discovery on a fake clock, with seeded randomness (`protocol.md` 8,
//! item 16): the announcer, the listener's steps in their order, the dials and
//! a flood.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod mdns;

use core::cell::Cell;
use std::net::SocketAddrV4;

use proptest::prelude::*;

use super::beacon::hashes;
use super::dial::{MAX_BACKOFFS, MAX_CANDIDATES, MAX_RUNNING, MAX_STARTS};
use super::listen::MAX_SOURCES;
use super::*;

/// The salts the listener may remember (`protocol.md` 3.7, step 4).
const MAX_SALTS: usize = 21_184;

/// The wall clock when the monotonic one is 0: the start of a minute.
const EPOCH: u64 = 1_800_000_000;
const HEARER: [u8; 32] = [0xaa; 32];
const SENDER: [u8; 32] = [0xbb; 32];
const LAN: u32 = 1;

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

fn at(millis: u64) -> Now {
    Now {
        monotonic: ms(millis),
        unix_seconds: EPOCH + millis / 1000,
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// An IPv4 address, given as numbers: `ci/no-hostnames.sh` takes one in a string
/// for a host the code contacts.
fn v4(octets: [u8; 4]) -> IpAddr {
    IpAddr::from(octets)
}

fn host(last: u8) -> IpAddr {
    v4([192, 168, 1, last])
}

fn folder(n: u16) -> FolderId {
    let mut id = [0x0f; 32];
    id[..2].copy_from_slice(&n.to_be_bytes());
    FolderId(id)
}

fn folders(n: u16) -> BTreeSet<FolderId> {
    (0..n).map(folder).collect()
}

fn ports() -> Ports {
    Ports::new(SYNC_PORT, SYNC_PORT).unwrap()
}

/// A seeded generator (`SplitMix64`), which tests nothing about randomness.
fn seeded(seed: u64) -> impl FnMut(&mut [u8]) {
    let mut state = seed;
    move |out: &mut [u8]| {
        for chunk in out.chunks_mut(8) {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            chunk.copy_from_slice(&(z ^ (z >> 31)).to_be_bytes()[..chunk.len()]);
        }
    }
}

/// The open connections a test gives: peers, and where their folders stand.
#[derive(Default)]
struct Fake {
    peers: Vec<[u8; 32]>,
    standing: BTreeMap<FolderId, Standing>,
    asked: Cell<usize>,
}

impl Peers for Fake {
    fn connected(&self) -> impl Iterator<Item = [u8; 32]> {
        self.peers.iter().copied()
    }

    fn standing(&self, _: &[u8; 32], folder: &FolderId) -> Standing {
        self.asked.set(self.asked.get() + 1);
        self.standing
            .get(folder)
            .copied()
            .unwrap_or(Standing::Unreached)
    }
}

fn nobody() -> Fake {
    Fake::default()
}

/// The device at 192.168.1.7/24 on interface 1, holding folders 0 to `n - 1`,
/// its first round due within 2 s.
fn device(n: u16) -> Discovery {
    let mut rng = seeded(1);
    let mut d = Discovery::new(HEARER, ports());
    let address = LinkAddress::new(host(7), 24).unwrap();
    d.set_own_addresses([host(7)].into());
    d.set_folders(at(0), folders(n), &mut rng);
    d.link_changed(at(0), LAN, wired(vec![address]), &mut rng);
    d
}

/// An interface that takes broadcast alone.
fn wired(addresses: Vec<LinkAddress>) -> Link {
    Link {
        addresses,
        broadcast: true,
        multicast: false,
    }
}

/// A beacon of `SENDER` for `folders`, made at the Unix `minute`.
fn beacon_at(folders: &[FolderId], minute: u64, salt: u64, ports: Ports) -> Vec<u8> {
    Beacon::make(&SENDER, ports, folders, false, minute, &mut seeded(salt))
        .unwrap()
        .encode()
}

fn beacon(folders: &[FolderId], salt: u64) -> Vec<u8> {
    beacon_at(folders, EPOCH / 60, salt, ports())
}

fn datagram(source: IpAddr, payload: &[u8]) -> Datagram<'_> {
    Datagram {
        via: Via::Broadcast,
        interface: LAN,
        source,
        destination: host(255),
        hop_limit: Some(HOP_LIMIT),
        payload,
    }
}

fn hear(
    d: &mut Discovery,
    now: Now,
    source: IpAddr,
    payload: &[u8],
) -> Result<Option<Prove>, Dropped> {
    d.receive(now, &datagram(source, payload), &nobody(), &mut seeded(7))
}

/// The dials that start from `from` to `to`, polled whenever the device asks.
fn dials(d: &mut Discovery, from: u64, to: u64) -> Vec<(u64, Dial)> {
    run(d, from, to)
        .into_iter()
        .flat_map(|(t, actions)| actions.dial.into_iter().map(move |dial| (t, dial)))
        .collect()
}

/// Polls the device at each of its wakes from `from` to `to`.
fn run(d: &mut Discovery, from: u64, to: u64) -> Vec<(u64, Actions)> {
    let mut rng = seeded(from ^ 0x55);
    let mut now = from;
    let mut out = Vec::new();
    while let Some(wake) = d.next_wake() {
        now = now.max(u64::try_from(wake.as_millis()).unwrap());
        if now > to {
            break;
        }
        let actions = d.poll(at(now), &mut rng);
        assert_ne!(actions, Actions::default(), "a wake with nothing to do");
        out.push((now, actions));
    }
    out
}

/// When each beacon on `interface` goes from `from` to `to`.
fn sent(d: &mut Discovery, interface: u32, from: u64, to: u64) -> Vec<(u64, Announcement)> {
    run(d, from, to)
        .into_iter()
        .flat_map(|(t, actions)| actions.announce.into_iter().map(move |a| (t, a)))
        .filter(|(_, a)| a.interface == interface)
        .collect()
}

fn times(sent: &[(u64, Announcement)]) -> Vec<u64> {
    sent.iter().map(|(t, _)| *t).collect()
}

// The announcer.

#[test]
fn rounds_go_at_the_start_and_every_24_to_36_s() {
    let mut d = device(1);
    let sent = sent(&mut d, LAN, 0, 600_000);
    let times = times(&sent);
    assert!(times[0] <= 2_000, "{times:?}");
    for pair in times.windows(2) {
        assert!((24_000..=36_000).contains(&(pair[1] - pair[0])), "{pair:?}");
    }
    // Drawn from the whole range.
    let between = times.windows(2).map(|p| p[1] - p[0]);
    assert!(between.clone().any(|gap| gap < 26_000), "{times:?}");
    assert!(between.clone().any(|gap| gap > 34_000), "{times:?}");
    let salts: BTreeSet<_> = sent.iter().map(|(_, a)| *a.beacon.salt()).collect();
    assert_eq!(salts.len(), sent.len(), "a fresh salt each");
    for (t, a) in &sent {
        let minute = at(*t).unix_seconds / 60;
        assert!(a.beacon.names(&folder(0), minute));
        assert!(a.beacon.is_from(&HEARER));
        assert_eq!(a.beacon.ports(), ports());
        assert_eq!(a.beacon.encode().len(), 105, "not padded to 64");
        assert_eq!(
            a.broadcast,
            [Broadcast {
                from: [192, 168, 1, 7].into(),
                to: SocketAddrV4::new([192, 168, 1, 255].into(), BEACON_PORT),
            }]
        );
    }
}

#[test]
fn nothing_is_sent_without_a_folder_or_an_interface() {
    let mut rng = seeded(3);
    let mut d = device(0);
    assert_eq!(d.next_wake(), None);
    assert_eq!(d.poll(at(50_000), &mut rng), Actions::default());
    d.set_folders(at(50_000), folders(1), &mut rng);
    let first = times(&sent(&mut d, LAN, 50_000, 60_000));
    assert!((50_000..=52_000).contains(&first[0]), "{first:?}");
    d.link_down(LAN);
    assert_eq!(d.next_wake(), None);
    assert_eq!(d.poll(at(500_000), &mut rng), Actions::default());
    d.link_down(9);
}

#[test]
fn an_event_triggers_a_round_within_2_s_but_6_s_after_the_last_beacon() {
    let address = LinkAddress::new(host(8), 24).unwrap();
    let events = [
        "folders",
        "same folders",
        "ports",
        "same ports",
        "addresses",
        "link",
    ];
    for event in events {
        let mut d = device(1);
        let first = times(&sent(&mut d, LAN, 0, 2_000))[0];
        let mut rng = seeded(4);
        // Soon after the first beacon, the spacing holds the round back.
        let now = first + 1_000;
        match event {
            "folders" => d.set_folders(at(now), folders(2), &mut rng),
            "same folders" => d.set_folders(at(now), folders(1), &mut rng),
            "ports" => d.set_ports(at(now), Ports::new(5, 6).unwrap(), &mut rng),
            "same ports" => d.set_ports(at(now), ports(), &mut rng),
            "addresses" => d.link_changed(at(now), LAN, wired(vec![address]), &mut rng),
            _ => {
                d.link_down(LAN);
                d.link_changed(at(now), LAN, wired(vec![address]), &mut rng);
            }
        }
        let sent = sent(&mut d, LAN, now, first + 60_000);
        let next = sent[0].0;
        let announced = sent[0].1.beacon.ports();
        assert_eq!(announced == ports(), event != "ports", "{event}");
        if event.starts_with("same") {
            assert!(next >= first + 24_000, "{event}: no change, no round");
        } else {
            assert_eq!(next, first + 6_000, "{event}");
        }
    }
    // Later, only the drawn delay does.
    let mut d = device(1);
    let first = times(&sent(&mut d, LAN, 0, 2_000))[0];
    d.set_folders(at(first + 10_000), folders(2), &mut seeded(5));
    let next = times(&sent(&mut d, LAN, first + 10_000, first + 60_000))[0];
    assert!((first + 10_000..=first + 12_000).contains(&next));
}

#[test]
fn repeated_events_do_not_put_a_round_off() {
    let mut d = device(1);
    let mut rng = seeded(6);
    let mut beacons = Vec::new();
    for step in 0..600u64 {
        let now = at(step * 100);
        d.set_folders(now, folders(1 + u16::from(step % 2 == 0)), &mut rng);
        if !d.poll(now, &mut rng).announce.is_empty() {
            beacons.push(step * 100);
        }
    }
    assert!(beacons.len() >= 8, "{beacons:?}");
    assert!(beacons.windows(2).all(|p| p[1] - p[0] >= 6_000));
}

#[test]
fn the_rounds_of_two_interfaces_are_drawn_apart_under_other_salts() {
    let mut d = device(1);
    let other = LinkAddress::new(v4([10, 0, 0, 7]), 24).unwrap();
    d.link_changed(at(0), 2, wired(vec![other]), &mut seeded(8));
    let mut both = d.clone();
    let one = sent(&mut d, 1, 0, 600_000);
    let two = sent(&mut both, 2, 0, 600_000);
    assert!(one.len() > 10 && two.len() > 10);
    assert!(times(&one).iter().all(|t| !times(&two).contains(t)));
    let salts = |all: &[(u64, Announcement)]| -> BTreeSet<_> {
        all.iter().map(|(_, a)| *a.beacon.salt()).collect()
    };
    assert!(salts(&one).is_disjoint(&salts(&two)));
    assert_eq!(two[0].1.broadcast[0].to.ip().octets(), [10, 0, 0, 255]);
}

#[test]
fn more_than_64_folders_go_in_beacons_of_64_at_least_6_s_apart() {
    let mut d = device(65);
    let sent = sent(&mut d, LAN, 0, 20_000);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].0 - sent[0].0, 6_000);
    let named: Vec<usize> = sent
        .iter()
        .map(|(t, a)| {
            assert_eq!(a.beacon.encode().len(), 1_065, "both padded to 64");
            let minute = at(*t).unix_seconds / 60;
            folders(65)
                .iter()
                .filter(|f| a.beacon.names(f, minute))
                .count()
        })
        .collect();
    assert_eq!(named, [64, 1]);
}

#[test]
fn a_round_past_256_folders_outlasts_the_interval_and_no_minute_has_more_than_ten() {
    let mut d = device(400);
    let times = times(&sent(&mut d, LAN, 0, 600_000));
    // Seven beacons a round, 6 s apart, one after another: 42 s a round.
    assert!(times.windows(2).all(|p| p[1] - p[0] == 6_000), "{times:?}");
    for (i, start) in times.iter().enumerate() {
        let minute = times[i..].iter().filter(|t| **t < start + 60_000);
        assert!(minute.count() <= 10);
    }
}

#[test]
fn a_folder_turned_off_in_mid_round_is_announced_no_more() {
    let mut d = device(65);
    let first = sent(&mut d, LAN, 0, 2_000)[0].0;
    d.set_folders(at(first + 1), folders(64), &mut seeded(9));
    for (t, a) in sent(&mut d, LAN, first + 1, 100_000) {
        assert!(!a.beacon.names(&folder(64), at(t).unix_seconds / 60));
    }
}

#[test]
fn an_interface_broadcasts_once_to_each_prefix() {
    let mut d = device(1);
    let addresses = [
        (host(7), 24),
        (host(8), 24),
        (v4([10, 0, 0, 7]), 8),
        (v4([10, 9, 0, 1]), 31),
        (ip("fd00::7"), 64),
    ];
    let addresses = addresses.map(|(address, len)| LinkAddress::new(address, len).unwrap());
    d.link_changed(at(0), LAN, wired(addresses.to_vec()), &mut seeded(2));
    let sent = sent(&mut d, LAN, 0, 2_000);
    let to: Vec<IpAddr> = sent[0]
        .1
        .broadcast
        .iter()
        .map(|b| {
            assert_eq!(b.to.port(), 17_963);
            IpAddr::V4(*b.to.ip())
        })
        .collect();
    assert_eq!(to, [host(255), v4([10, 255, 255, 255])]);
}

#[test]
fn a_flapping_interface_keeps_its_spacing() {
    let mut d = device(1);
    let mut rng = seeded(10);
    let address = LinkAddress::new(host(7), 24).unwrap();
    let mut beacons = Vec::new();
    for step in 0..600u64 {
        let now = at(step * 100);
        // Down and up every 3 s.
        if step % 30 == 0 {
            d.link_down(LAN);
            d.link_changed(now, LAN, wired(vec![address]), &mut rng);
        }
        if !d.poll(now, &mut rng).announce.is_empty() {
            beacons.push(step * 100);
        }
    }
    assert!(beacons.len() >= 8, "{beacons:?}");
    assert!(
        beacons.windows(2).all(|p| p[1] - p[0] >= 6_000),
        "{beacons:?}"
    );
}

#[test]
fn an_interface_that_went_down_is_forgotten_once_it_spaces_no_beacon() {
    let mut d = device(1);
    let mut rng = seeded(10);
    let address = LinkAddress::new(host(7), 24).unwrap();
    d.link_changed(at(0), 2, wired(vec![address]), &mut rng);
    let last = sent(&mut d, 2, 0, 2_000)[0].0;
    d.link_down(2);
    // Another interface's events, which clear out what is of no more use.
    d.link_changed(at(last + 5_999), 3, wired(vec![address]), &mut rng);
    assert_eq!(d.announcer.len(), 3);
    d.link_changed(at(last + 6_000), 3, wired(vec![address]), &mut rng);
    assert_eq!(d.announcer.len(), 2);
    // Those still up keep their rounds however long ago their last beacon was.
    let later = sent(&mut d, LAN, last + 6_000, last + 60_000);
    assert!(later.len() > 1, "{later:?}");
}

// The listener, step by step.

#[test]
fn step_1_takes_only_a_beacon_broadcast_on_a_beacon_interface() {
    let mut d = device(1);
    let payload = beacon(&[folder(0)], 1);
    let good = datagram(host(8), &payload);
    let peers = nobody();
    for (why, bad) in [
        (
            "unicast",
            Datagram {
                destination: host(7),
                ..good
            },
        ),
        (
            "limited broadcast",
            Datagram {
                destination: v4([255, 255, 255, 255]),
                ..good
            },
        ),
        (
            "no beacon interface",
            Datagram {
                interface: 2,
                ..good
            },
        ),
        (
            "a byte short",
            Datagram {
                payload: &payload[1..],
                ..good
            },
        ),
        (
            "empty",
            Datagram {
                payload: &[],
                ..good
            },
        ),
    ] {
        let got = d.receive(at(0), &bad, &peers, &mut seeded(1));
        assert_eq!(got, Err(Dropped::Datagram), "{why}");
    }
    assert_eq!(d.dropped(Dropped::Datagram), 5);
    assert_eq!(d.receive(at(0), &good, &peers, &mut seeded(1)), Ok(None));
    d.link_down(LAN);
    let got = d.receive(at(0), &good, &peers, &mut seeded(1));
    assert_eq!(got, Err(Dropped::Datagram), "the interface went down");
}

#[test]
fn step_2_takes_only_an_on_link_source_with_hop_limit_255() {
    let mut d = device(1);
    let payload = beacon(&[folder(0)], 1);
    let good = datagram(host(8), &payload);
    let peers = nobody();
    // A device hears its own broadcasts, which are counted apart.
    let own = Datagram {
        source: host(7),
        ..good
    };
    let got = d.receive(at(0), &own, &peers, &mut seeded(1));
    assert_eq!(got, Err(Dropped::OwnAddress));
    d.set_own_addresses([host(7), host(9)].into());
    let elsewhere = Datagram {
        source: host(9),
        ..good
    };
    let got = d.receive(at(0), &elsewhere, &peers, &mut seeded(1));
    assert_eq!(got, Err(Dropped::OwnAddress), "on another interface");
    assert_eq!(d.dropped(Dropped::OwnAddress), 2);
    for source in [
        v4([192, 168, 2, 8]),
        v4([127, 0, 0, 1]),
        v4([224, 0, 0, 251]),
        host(255),
        v4([0, 0, 0, 0]),
    ] {
        let bad = Datagram { source, ..good };
        let got = d.receive(at(0), &bad, &peers, &mut seeded(1));
        assert_eq!(got, Err(Dropped::Source), "{source}");
    }
    for hop_limit in [None, Some(254), Some(1)] {
        let bad = Datagram { hop_limit, ..good };
        let got = d.receive(at(0), &bad, &peers, &mut seeded(1));
        assert_eq!(got, Err(Dropped::Source), "{hop_limit:?}");
    }
    assert_eq!(d.dropped(Dropped::Source), 8);
    assert_eq!(d.receive(at(0), &good, &peers, &mut seeded(1)), Ok(None));
}

#[test]
fn step_3_drops_a_malformed_beacon_unremembered() {
    let mut d = device(1);
    let good = beacon(&[folder(0)], 1);
    let mut bad = good.clone();
    bad[3] = 2;
    assert_eq!(hear(&mut d, at(0), host(8), &bad), Err(Dropped::Form));
    assert_eq!(hear(&mut d, at(0), host(8), &good), Ok(None));
}

#[test]
fn step_4_drops_a_salt_heard_before_as_a_copy_or_a_replay() {
    let mut d = device(1);
    let payload = beacon(&[folder(0)], 1);
    assert_eq!(hear(&mut d, at(0), host(8), &payload), Ok(None));
    assert_eq!(hear(&mut d, at(1), host(8), &payload), Err(Dropped::Copy));
    assert_eq!(hear(&mut d, at(1), host(9), &payload), Err(Dropped::Replay));
    let late = 5 * 60_000 + 30_000;
    assert_eq!(
        hear(&mut d, at(late), host(9), &payload),
        Err(Dropped::Replay)
    );
    // The last moment it is remembered, and the first it is not, when its
    // minute is past.
    assert_eq!(
        hear(&mut d, at(659_999), host(9), &payload),
        Err(Dropped::Replay)
    );
    assert_eq!(
        hear(&mut d, at(660_000), host(9), &payload),
        Err(Dropped::NoFolder)
    );
}

#[test]
fn a_replay_is_dropped_while_its_minute_matches_a_listener_5_minutes_behind() {
    let mut d = device(1);
    // Made 5 minutes ahead of the listener's clock: it matches for 11 minutes.
    let payload = beacon_at(&[folder(0)], EPOCH / 60 + 5, 1, ports());
    assert_eq!(hear(&mut d, at(0), host(8), &payload), Ok(None));
    assert_eq!(
        hear(&mut d, at(600_000), host(9), &payload),
        Err(Dropped::Replay)
    );
    assert_eq!(
        hear(&mut d, at(660_000), host(9), &payload),
        Err(Dropped::NoFolder)
    );
}

#[test]
fn a_beacon_by_both_carriers_is_a_copy_by_the_addresses_it_names() {
    let mut d = device(1);
    let bytes = beacon(&[folder(0)], 1);
    let parsed = Beacon::decode(&bytes).unwrap();
    let link_local = ip("fe80::8");
    let named = [host(8), ip("fd00::8")];
    let mut rng = seeded(1);
    // As the mDNS carrier will hand it over.
    let got = d.hear(at(0), LAN, link_local, &parsed, &named, &nobody(), &mut rng);
    assert_eq!(got, Ok(None));
    assert_eq!(hear(&mut d, at(1), host(8), &bytes), Err(Dropped::Copy));
    assert_eq!(hear(&mut d, at(1), host(9), &bytes), Err(Dropped::Replay));
    // Dialed at the addresses it named that are on-link, never at a link-local
    // address (fd00::8 is on no prefix of this interface).
    let dialed: Vec<IpAddr> = dials(&mut d, 1, 2_000)
        .iter()
        .map(|(_, d)| d.address)
        .collect();
    assert_eq!(dialed, [host(8)]);
    // From an address that can be dialed, only the source is.
    let mut d = device(1);
    d.hear(at(0), LAN, host(9), &parsed, &named, &nobody(), &mut rng)
        .unwrap();
    let dialed: Vec<IpAddr> = dials(&mut d, 1, 2_000)
        .iter()
        .map(|(_, d)| d.address)
        .collect();
    assert_eq!(dialed, [host(9)]);
}

#[test]
fn step_5_takes_a_burst_of_3_from_a_source_then_one_every_5_s() {
    let mut d = device(1);
    let mut take = |millis, salt| hear(&mut d, at(millis), host(8), &beacon(&[folder(9)], salt));
    for salt in 0..3 {
        assert_eq!(take(0, salt), Err(Dropped::NoFolder));
    }
    assert_eq!(take(4_999, 3), Err(Dropped::SourceRate));
    // Dropped unremembered: the same beacon passes once the bucket has a token.
    assert_eq!(take(5_000, 3), Err(Dropped::NoFolder));
    assert_eq!(take(5_000, 4), Err(Dropped::SourceRate));
}

#[test]
fn a_beacon_dropped_at_one_step_costs_nothing_of_the_later_ones() {
    // A copy spends no token of its source.
    let mut d = device(1);
    for salt in [0, 0, 0, 0, 1, 2] {
        let copy = d.listener.sizes().0 == 1 && salt == 0;
        let got = hear(&mut d, at(0), host(8), &beacon(&[folder(9)], salt));
        let expected = if copy {
            Dropped::Copy
        } else {
            Dropped::NoFolder
        };
        assert_eq!(got, Err(expected), "{salt}");
    }
    // One past its source's rate spends none of the bucket in all, which has 61
    // tokens left.
    for salt in 3..100 {
        let got = hear(&mut d, at(0), host(8), &beacon(&[folder(9)], salt));
        assert_eq!(got, Err(Dropped::SourceRate));
    }
    for last in 10..71 {
        let got = hear(
            &mut d,
            at(0),
            host(last),
            &beacon(&[folder(9)], 100 + u64::from(last)),
        );
        assert_eq!(got, Err(Dropped::NoFolder), "{last}");
    }
    // One past the rate in all is not remembered: it passes a second later.
    let late = beacon(&[folder(9)], 200);
    assert_eq!(
        hear(&mut d, at(0), host(71), &late),
        Err(Dropped::TotalRate)
    );
    assert_eq!(
        hear(&mut d, at(1_000), host(71), &late),
        Err(Dropped::NoFolder)
    );
}

#[test]
fn the_513th_source_evicts_the_least_recently_seen() {
    let mut d = device(1);
    let mut salt = 0u64;
    let mut from = |now: u64, source: IpAddr| {
        salt += 1;
        hear(&mut d, at(now), source, &beacon(&[folder(9)], salt))
    };
    let mut l = Vec::new();
    // Time enough between them for the bucket in all; a /24 holds 253 others,
    // so the sources are counted on the listener itself below.
    for last in 8..=20 {
        l.push(from(u64::from(last) * 40, host(last)));
    }
    assert!(l.iter().all(|r| *r == Err(Dropped::NoFolder)));

    let mut listener = Listener::new();
    let mut hear = |now, n: u16, salt| {
        let [hi, lo] = n.to_be_bytes();
        let bytes = beacon(&[folder(9)], salt);
        let heard = Heard {
            beacon: &Beacon::decode(&bytes).unwrap(),
            source: IpAddr::from([10, 0, hi, lo]),
            named: &[],
        };
        let got = listener.hear(ms(now), EPOCH / 60, &HEARER, &folders(1), &nobody(), &heard);
        (got.unwrap_err(), listener.sizes().1)
    };
    // Source 0 spends its burst; 511 others follow; then source 0 is seen
    // again, so the 513th source evicts source 1, not source 0.
    for salt in 0..3 {
        assert_eq!(hear(1_000_000, 0, salt).0, Dropped::NoFolder);
    }
    for n in 1..512 {
        let got = hear(1_000_000 + u64::from(n), n, 100 + u64::from(n)).0;
        assert!(matches!(got, Dropped::NoFolder | Dropped::TotalRate));
    }
    assert_eq!(
        hear(1_004_000, 0, 1_000),
        (Dropped::SourceRate, MAX_SOURCES)
    );
    assert_eq!(
        hear(1_004_000, 600, 1_001),
        (Dropped::NoFolder, MAX_SOURCES)
    );
    assert_eq!(
        hear(1_004_000, 0, 1_002).0,
        Dropped::SourceRate,
        "still held"
    );
}

#[test]
fn step_6_takes_64_beacons_at_once_then_32_a_second() {
    let mut d = device(1);
    let mut from = |now, last: u8| {
        let payload = beacon(&[folder(9)], u64::from(last));
        hear(&mut d, at(now), host(last), &payload)
    };
    for last in 10..74 {
        assert_eq!(from(0, last), Err(Dropped::NoFolder));
    }
    assert_eq!(from(0, 74), Err(Dropped::TotalRate));
    let passed = (100..200)
        .filter(|last| from(1_000, *last) == Err(Dropped::NoFolder))
        .count();
    assert_eq!(passed, 32);
}

#[test]
fn step_7_drops_the_devices_own_beacon_replayed() {
    let mut d = device(1);
    let own = sent(&mut d, LAN, 0, 2_000)[0].1.beacon.encode();
    assert_eq!(hear(&mut d, at(2_000), host(9), &own), Err(Dropped::Own));
}

#[test]
fn step_7_dials_a_connected_peer_only_for_what_its_connection_cannot_do() {
    let (open, provable, relayed) = (folder(0), folder(1), folder(2));
    let peers = Fake {
        peers: vec![[1; 32], SENDER],
        standing: [
            (open, Standing::Open),
            (provable, Standing::Provable),
            (relayed, Standing::Unreached),
        ]
        .into(),
        ..Fake::default()
    };
    for (named, prove, dial) in [
        (vec![open], vec![], false),
        (vec![open, provable], vec![provable], false),
        (vec![open, provable, relayed], vec![provable], true),
    ] {
        let mut d = device(3);
        let payload = beacon(&named, 1);
        let got = d
            .receive(at(0), &datagram(host(8), &payload), &peers, &mut seeded(1))
            .unwrap();
        let expected = (!prove.is_empty()).then_some(Prove {
            peer: SENDER,
            folders: prove,
        });
        assert_eq!(got, expected);
        assert_eq!(dials(&mut d, 0, 2_000).len(), usize::from(dial));
        if dial {
            // The dial proves the folder the first connection could not.
            let folders = d.authenticated(at(2_000), host(8), &SENDER, &peers);
            assert_eq!(folders, [relayed]);
        }
    }
    // A peer that did not send the beacon is asked nothing about.
    let other = Fake {
        peers: vec![[1; 32]],
        ..Fake::default()
    };
    let mut d = device(1);
    let payload = beacon(&[open], 1);
    let got = d.receive(at(0), &datagram(host(8), &payload), &other, &mut seeded(1));
    assert_eq!((got, other.asked.get()), (Ok(None), 0));
}

#[test]
fn another_connected_peer_does_not_say_what_the_dialed_one_needs() {
    let other = Fake {
        peers: vec![[1; 32]],
        standing: [(folder(0), Standing::Open)].into(),
        ..Fake::default()
    };
    let mut d = device(1);
    offered(&mut d, 0, [8]);
    assert_eq!(dials(&mut d, 0, 1_000).len(), 1);
    let folders = d.authenticated(at(1_000), host(8), &SENDER, &other);
    assert_eq!((folders, other.asked.get()), (vec![folder(0)], 0));
}

#[test]
fn a_dial_does_not_prove_a_folder_that_opened_meanwhile() {
    let mut d = device(2);
    let payload = beacon(&[folder(0), folder(1)], 1);
    assert_eq!(hear(&mut d, at(0), host(8), &payload), Ok(None));
    assert_eq!(dials(&mut d, 0, 1_000).len(), 1);
    // The peer's own dial got there first, and opened one of the two.
    let meanwhile = Fake {
        peers: vec![SENDER],
        standing: [(folder(0), Standing::Open)].into(),
        ..Fake::default()
    };
    let folders = d.authenticated(at(1_000), host(8), &SENDER, &meanwhile);
    assert_eq!(folders, [folder(1)]);
}

#[test]
fn step_8_finds_a_folder_within_5_minutes_only() {
    for (offset, found) in [(-6i64, false), (-5, true), (0, true), (5, true), (6, false)] {
        let minute = (EPOCH / 60).checked_add_signed(offset).unwrap();
        let mut d = device(3);
        let payload = beacon_at(&[folder(2)], minute, 1, ports());
        let got = hear(&mut d, at(0), host(8), &payload);
        let expected = if found {
            Ok(None)
        } else {
            Err(Dropped::NoFolder)
        };
        assert_eq!(got, expected, "{offset}");
        assert_eq!(dials(&mut d, 0, 2_000).len(), usize::from(found));
    }
}

#[test]
fn a_device_without_a_folder_takes_nothing() {
    let mut d = device(0);
    let payload = beacon(&[folder(0)], 1);
    assert_eq!(
        hear(&mut d, at(0), host(8), &payload),
        Err(Dropped::Stopped)
    );
}

// The dials.

/// The device after beacons of `SENDER` for folder 0 from each of `hosts`, at
/// time `now`.
fn offered(d: &mut Discovery, now: u64, hosts: impl IntoIterator<Item = u8>) {
    for last in hosts {
        let payload = beacon_at(
            &[folder(0)],
            at(now).unix_seconds / 60,
            now << 8 | u64::from(last),
            ports(),
        );
        assert_eq!(hear(d, at(now), host(last), &payload), Ok(None));
    }
}

#[test]
fn a_match_is_dialed_within_a_second_by_quic_then_tcp() {
    use Transport::{Quic, Tcp};
    for (quic, tcp, attempts) in [
        (1, 2, vec![(Quic, 1), (Tcp, 2)]),
        (0, 2, vec![(Tcp, 2)]),
        (1, 0, vec![(Quic, 1)]),
    ] {
        let mut d = device(1);
        let ports = Ports::new(quic, tcp).unwrap();
        let payload = beacon_at(&[folder(0)], EPOCH / 60, 1, ports);
        assert_eq!(hear(&mut d, at(0), host(8), &payload), Ok(None));
        let dials = dials(&mut d, 0, 60_000);
        assert_eq!(dials.len(), 1);
        assert!(dials[0].0 <= 1_000);
        let expected = Dial {
            interface: LAN,
            address: host(8),
            attempts,
        };
        assert_eq!(dials[0].1, expected);
    }
}

#[test]
fn the_delays_of_the_dials_are_drawn_from_0_to_1_s() {
    let mut delays = Vec::new();
    for seed in 0..40 {
        let mut d = device(1);
        let payload = beacon(&[folder(0)], 1);
        let datagram = datagram(host(8), &payload);
        let got = d.receive(at(0), &datagram, &nobody(), &mut seeded(seed));
        assert_eq!(got, Ok(None));
        delays.push(dials(&mut d, 0, 1_000)[0].0);
    }
    assert!(delays.iter().any(|delay| *delay < 200), "{delays:?}");
    assert!(delays.iter().any(|delay| *delay > 800), "{delays:?}");
}

#[test]
fn a_dial_proves_the_folders_of_the_beacons_whose_tag_is_the_peers() {
    let mut d = device(3);
    let mut rng = seeded(1);
    // Two devices behind one address, by two beacons each.
    for (sender, n, salt) in [(SENDER, 0, 1), ([0xcc; 32], 1, 2), (SENDER, 2, 3)] {
        let beacon = Beacon::make(
            &sender,
            ports(),
            &[folder(n)],
            false,
            EPOCH / 60,
            &mut seeded(salt),
        );
        let payload = beacon.unwrap().encode();
        let got = d.receive(at(0), &datagram(host(8), &payload), &nobody(), &mut rng);
        assert_eq!(got, Ok(None));
    }
    assert_eq!(dials(&mut d, 0, 1_000).len(), 1, "one dial to one address");
    // One that comes while the dial runs waits, and serves it too.
    let late = beacon(&[folder(1)], 4);
    assert_eq!(hear(&mut d, at(5_000), host(8), &late), Ok(None));
    assert_eq!(dials(&mut d, 5_000, 9_000), []);
    let salts = |d: &Discovery, address| -> Vec<_> {
        let beacons = d.beacons(address).into_iter();
        beacons.map(|beacon| *beacon.salt()).collect()
    };
    let all = salts(&d, host(8));
    assert_eq!(all.len(), 4, "the dial's three and the late one");
    assert_eq!(all[3], *Beacon::decode(&late).unwrap().salt());
    assert_eq!(salts(&d, host(9)), [[0; 16]; 0]);
    let folders = d.authenticated(at(9_000), host(8), &SENDER, &nobody());
    assert_eq!(folders, [folder(0), folder(1), folder(2)]);
    d.dial_ended(at(9_100), host(8), DialEnd::Opened);
    assert_eq!(d.dialer.sizes(), (0, 0, 0));
}

#[test]
fn a_peer_no_beacon_names_ends_the_dial_and_backs_its_address_off() {
    let mut d = device(1);
    offered(&mut d, 0, [8]);
    assert_eq!(dials(&mut d, 0, 1_000).len(), 1);
    let folders = d.authenticated(at(1_000), host(8), &[0xcc; 32], &nobody());
    assert_eq!(folders, []);
    assert_eq!(d.dialer.sizes(), (0, 0, 1));
    // Nor does an answer to no dial.
    assert_eq!(d.authenticated(at(1_000), host(9), &SENDER, &nobody()), []);
    d.dial_ended(at(1_000), host(9), DialEnd::Failed);
    assert_eq!(d.dialer.sizes(), (0, 0, 1));
}

#[test]
fn a_dial_that_opens_nothing_backs_off_from_30_s_to_10_min() {
    let mut d = device(1);
    offered(&mut d, 0, [8]);
    let mut failed = dials(&mut d, 0, 1_000)[0].0;
    d.dial_ended(at(failed), host(8), DialEnd::Failed);
    for wait in [30, 60, 120, 240, 480, 600, 600] {
        // A beacon that comes meanwhile waits for the backoff's end.
        offered(&mut d, failed + 6_000, [8]);
        let next = dials(&mut d, failed + 6_000, failed + 1_000_000)[0].0;
        assert_eq!(next, failed + wait * 1_000);
        d.dial_ended(at(next), host(8), DialEnd::Failed);
        failed = next;
    }
}

/// Regression: a dial that the device itself gave up, as when its link
/// bounced, backed its address off, though the address did nothing wrong.
#[test]
fn a_dial_given_up_leaves_the_backoff_of_its_address_alone() {
    let mut d = device(1);
    offered(&mut d, 0, [8]);
    let t = dials(&mut d, 0, 1_000)[0].0;
    d.dial_ended(at(t), host(8), DialEnd::GivenUp);
    assert!(!d.dialer.backs_off(host(8)));
    offered(&mut d, 6_000, [8]);
    let t = dials(&mut d, 6_000, 7_000)[0].0;
    // Nor does it clear or shorten one.
    d.dial_ended(at(t), host(8), DialEnd::Failed);
    offered(&mut d, t + 6_000, [8]);
    let second = dials(&mut d, t + 6_000, 100_000)[0].0;
    assert_eq!(second, t + 30_000);
    d.dial_ended(at(second), host(8), DialEnd::GivenUp);
    offered(&mut d, second + 6_000, [8]);
    let third = dials(&mut d, second + 6_000, 200_000)[0].0;
    d.dial_ended(at(third), host(8), DialEnd::Failed);
    offered(&mut d, third + 6_000, [8]);
    let fourth = dials(&mut d, third + 6_000, 300_000)[0].0;
    assert_eq!(fourth, third + 60_000, "the second failure doubles it");
}

/// TM-22: a link that flaps has its dials given up without a backoff, but no
/// more of them start than otherwise.
#[test]
fn tm_22_a_flapping_link_starts_no_more_than_sixteen_dials_in_a_minute() {
    let mut d = device(1);
    let address = LinkAddress::new(host(7), 24).unwrap();
    let mut started = Vec::new();
    for bounce in 0..100u64 {
        let now = bounce * 1_500;
        let last = 10 + u8::try_from(bounce * 4 % 100).unwrap();
        offered(&mut d, now, last..last + 4);
        let dials = dials(&mut d, now, now + 1_000);
        assert!(dials.len() <= MAX_RUNNING);
        started.extend(dials.iter().map(|(t, _)| *t));
        d.link_down(LAN);
        for (_, dial) in dials {
            d.dial_ended(at(now + 1_000), dial.address, DialEnd::GivenUp);
        }
        d.link_changed(
            at(now + 1_000),
            LAN,
            wired(vec![address]),
            &mut seeded(bounce),
        );
    }
    assert!(started.len() > 2 * MAX_STARTS, "{started:?}");
    for minute in started.windows(MAX_STARTS + 1) {
        assert!(minute[MAX_STARTS] >= minute[0] + 60_000, "{minute:?}");
    }
}

#[test]
fn an_opened_folder_and_a_change_of_address_clear_a_backoff() {
    for clear in ["opened", "address", "nothing"] {
        let mut d = device(1);
        offered(&mut d, 0, [8]);
        let (t, _) = dials(&mut d, 0, 1_000)[0].clone();
        d.dial_ended(at(t), host(8), DialEnd::Failed);
        let mut now = t + 6_000;
        match clear {
            "opened" => {
                now = t + 30_000;
                offered(&mut d, now, [8]);
                now = dials(&mut d, now, now + 1_000)[0].0;
                d.dial_ended(at(now), host(8), DialEnd::Opened);
                now += 6_000;
            }
            "address" => d.set_own_addresses([host(7), v4([10, 0, 0, 7])].into()),
            _ => d.set_own_addresses([host(7)].into()),
        }
        offered(&mut d, now, [8]);
        let soon = dials(&mut d, now, now + 1_000).len();
        assert_eq!(soon, usize::from(clear != "nothing"), "{clear}");
    }
}

#[test]
fn four_dials_run_at_once_and_sixteen_start_in_a_minute() {
    let mut d = device(1);
    offered(&mut d, 0, 10..=25);
    let first = dials(&mut d, 0, 5_000);
    assert_eq!(first.len(), MAX_RUNNING, "a fifth waits");
    let mut started = first;
    let mut now = 5_000;
    while started.len() < MAX_STARTS {
        let running: Vec<IpAddr> = started
            .iter()
            .rev()
            .take(4)
            .map(|(_, d)| d.address)
            .collect();
        for address in running {
            d.dial_ended(at(now), address, DialEnd::Failed);
        }
        started.extend(dials(&mut d, now, now + 1_000));
        now += 1_000;
    }
    assert_eq!(started.len(), MAX_STARTS);
    for (_, dial) in &started {
        d.dial_ended(at(now), dial.address, DialEnd::Opened);
    }
    offered(&mut d, now, [30]);
    let seventeenth = dials(&mut d, now, 200_000);
    assert_eq!(seventeenth[0].0, started[0].0 + 60_000);
}

#[test]
fn a_seventeenth_candidate_drops_the_oldest_and_a_fifth_beacon_the_oldest_kept() {
    let mut d = device(5);
    offered(&mut d, 0, 10..=26);
    assert_eq!(d.dialer.sizes().0, MAX_CANDIDATES);
    let mut reached = BTreeSet::new();
    let mut now = 0;
    while reached.len() < MAX_CANDIDATES {
        for (_, dial) in dials(&mut d, now, now + 1_000) {
            d.dial_ended(at(now + 1_000), dial.address, DialEnd::Opened);
            reached.insert(dial.address);
        }
        now += 1_000;
    }
    assert!(!reached.contains(&host(10)) && reached.contains(&host(26)));

    let mut dialer = Dialer::new();
    let mut links = Links::default();
    let link = wired(vec![LinkAddress::new(host(7), 24).unwrap()]);
    links.set(LAN, link);
    for n in 0..5u16 {
        let port = Ports::new(1_000 + n, 0).unwrap();
        let bytes = beacon_at(&[folder(n)], EPOCH / 60, u64::from(n), port);
        let kept = Beacon::decode(&bytes).unwrap();
        dialer.offer(ms(0), LAN, &[host(8)], &kept, &[folder(n)], &mut seeded(1));
    }
    let dial = dialer.poll(ms(1_000), &links);
    assert_eq!(
        dial[0].attempts,
        [(Transport::Quic, 1_004)],
        "the newest's port"
    );
    let folders = dialer.authenticated(ms(1_000), host(8), &SENDER, &nobody());
    assert_eq!(folders, [folder(1), folder(2), folder(3), folder(4)]);
}

#[test]
fn a_candidate_no_longer_on_link_or_with_no_folder_left_is_not_dialed() {
    let other = LinkAddress::new(v4([10, 0, 0, 7]), 24).unwrap();
    for event in ["down", "moved", "own", "folder"] {
        let mut d = device(1);
        sent(&mut d, LAN, 0, 2_000);
        offered(&mut d, 2_000, [8]);
        let mut rng = seeded(1);
        match event {
            "down" => d.link_down(LAN),
            "moved" => d.link_changed(at(2_000), LAN, wired(vec![other]), &mut rng),
            "own" => d.set_own_addresses([host(7), host(8)].into()),
            _ => d.set_folders(at(2_000), [folder(1)].into(), &mut rng),
        }
        assert_eq!(d.poll(at(3_000), &mut rng).dial, [], "{event}");
        assert_eq!(d.dialer.sizes().0, 0, "{event}");
    }
    // Turned off while the dial runs: not proven.
    let mut d = device(2);
    let payload = beacon(&[folder(0), folder(1)], 1);
    assert_eq!(hear(&mut d, at(0), host(8), &payload), Ok(None));
    assert_eq!(dials(&mut d, 0, 1_000).len(), 1);
    d.set_folders(at(1_000), [folder(1)].into(), &mut seeded(1));
    let folders = d.authenticated(at(1_000), host(8), &SENDER, &nobody());
    assert_eq!(folders, [folder(1)]);
}

#[test]
fn a_running_dial_is_wanted_until_its_last_folder_goes_or_its_peer_is_known() {
    let mut d = device(2);
    assert!(!d.wants_dial(host(8)), "no dial");
    let payload = beacon(&[folder(0), folder(1)], 1);
    assert_eq!(hear(&mut d, at(0), host(8), &payload), Ok(None));
    assert!(!d.wants_dial(host(8)), "it waits");
    assert_eq!(dials(&mut d, 0, 1_000).len(), 1);
    assert!(d.wants_dial(host(8)));
    let mut known = d.clone();
    d.set_folders(at(1_000), [folder(1)].into(), &mut seeded(1));
    assert!(d.wants_dial(host(8)));
    d.set_folders(at(1_000), [folder(5)].into(), &mut seeded(1));
    assert!(!d.wants_dial(host(8)));
    let folders = known.authenticated(at(1_000), host(8), &SENDER, &nobody());
    assert_eq!(folders.len(), 2);
    assert!(!known.wants_dial(host(8)));
}

#[test]
fn a_candidate_with_a_folder_left_after_a_change_is_still_dialed() {
    let mut d = device(2);
    let payload = beacon(&[folder(0), folder(1)], 1);
    assert_eq!(hear(&mut d, at(0), host(8), &payload), Ok(None));
    d.set_folders(at(0), [folder(1)].into(), &mut seeded(1));
    assert_eq!(dials(&mut d, 0, 1_000).len(), 1);
    let folders = d.authenticated(at(1_000), host(8), &SENDER, &nobody());
    assert_eq!(folders, [folder(1)]);
}

/// Regression: a candidate outlived its link and was dialed on the next
/// network, when that covered its address too and no poll came between.
#[test]
fn a_candidate_does_not_follow_the_device_to_another_network_with_the_same_addresses() {
    let address = LinkAddress::new(host(7), 24).unwrap();
    let mut rng = seeded(1);
    for backed_off in [false, true] {
        let mut d = device(1);
        offered(&mut d, 0, [8]);
        let mut now = 0;
        if backed_off {
            now = dials(&mut d, 0, 1_000)[0].0;
            d.dial_ended(at(now), host(8), DialEnd::Failed);
            now += 6_000;
            offered(&mut d, now, [8]);
        }
        d.link_down(LAN);
        d.link_changed(at(now), LAN, wired(vec![address]), &mut rng);
        assert_eq!(dials(&mut d, now, now + 700_000), [], "{backed_off}");
    }
    // One heard on another interface stays.
    let mut d = device(1);
    let other = LinkAddress::new(v4([10, 0, 0, 7]), 24).unwrap();
    d.link_changed(at(0), 2, wired(vec![other]), &mut rng);
    offered(&mut d, 0, [8]);
    d.link_down(2);
    assert_eq!(dials(&mut d, 0, 1_000).len(), 1);
}

#[test]
fn the_backoffs_of_257_addresses_forget_the_oldest() {
    let mut dialer = Dialer::new();
    let mut links = Links::default();
    let address = LinkAddress::new(v4([10, 0, 255, 1]), 16).unwrap();
    links.set(LAN, wired(vec![address]));
    let bytes = beacon(&[folder(0)], 1);
    let kept = Beacon::decode(&bytes).unwrap();
    for n in 0..=u16::try_from(MAX_BACKOFFS).unwrap() {
        let [hi, lo] = (n + 1).to_be_bytes();
        let address = IpAddr::from([10, 0, hi, lo]);
        let now = Duration::from_secs(10 * u64::from(n));
        dialer.offer(now, LAN, &[address], &kept, &[folder(0)], &mut seeded(1));
        let later = now + ms(1_000);
        assert_eq!(dialer.poll(later, &links).len(), 1);
        dialer.ended(later, address, DialEnd::Failed);
    }
    assert_eq!(dialer.sizes(), (0, 0, MAX_BACKOFFS));
    assert!(!dialer.backs_off(v4([10, 0, 0, 1])));
    assert!(dialer.backs_off(v4([10, 0, 0, 2])));
}

// Floods.

/// A device at 10.0.0.1/16 with `n` folders, which a flood can reach from
/// thousands of sources.
fn device_of_16(n: u16, rng: &mut RandomFill<'_>) -> Discovery {
    let own = v4([10, 0, 0, 1]);
    let mut d = Discovery::new(HEARER, ports());
    d.set_own_addresses([own].into());
    let address = LinkAddress::new(own, 16).unwrap();
    d.link_changed(at(0), LAN, wired(vec![address]), rng);
    d.set_folders(at(0), folders(n), rng);
    d
}

/// A datagram from `source` to that device's network.
fn flooding(source: IpAddr, payload: &[u8]) -> Datagram<'_> {
    Datagram {
        destination: v4([10, 0, 255, 255]),
        ..datagram(source, payload)
    }
}

/// The `n`th of 10 000 forged sources.
fn forged_source(n: u32) -> IpAddr {
    let [_, _, hi, lo] = (n % 10_000 + 256).to_be_bytes();
    IpAddr::from([10, 0, hi, lo])
}

#[test]
fn a_strangers_flood_costs_its_budget_and_an_honest_beacon_is_dialed_afterwards() {
    let mut rng = seeded(11);
    let mut d = device_of_16(1_000, &mut rng);
    let mut passed = 0;
    // 100 000 forged beacons in 10 s, from 10 000 sources, by someone who knows
    // no folder: under a new salt each, no ID in them matches.
    let template = beacon(&[folder(0)], 0);
    hashes::take();
    for n in 0..100_000u32 {
        let now = at(u64::from(n) / 10);
        let mut forged = template.clone();
        forged[4..8].copy_from_slice(&n.to_be_bytes());
        let datagram = flooding(forged_source(n), &forged);
        match d.receive(now, &datagram, &nobody(), &mut rng) {
            Err(Dropped::TotalRate | Dropped::SourceRate) => {}
            Err(Dropped::NoFolder) => passed += 1,
            other => panic!("{other:?}"),
        }
        assert!(d.listener.sizes().1 <= MAX_SOURCES);
    }
    assert_eq!(passed, 64 + 319, "the burst, then 32 a second");
    assert_eq!(d.listener.sizes(), (passed, MAX_SOURCES));
    // Its own tag, then each folder at each of 11 minutes.
    let budget = u64::try_from(passed).unwrap() * (1 + 11 * 1_000);
    assert_eq!(hashes::take(), budget);
    assert_eq!(d.dialer.sizes(), (0, 0, 0));

    let honest = beacon(&[folder(0)], 1);
    let source = v4([10, 0, 200, 1]);
    let got = d.receive(at(11_000), &flooding(source, &honest), &nobody(), &mut rng);
    assert_eq!(got, Ok(None));
    let dialed = dials(&mut d, 11_000, 12_000);
    assert!(dialed.iter().any(|(_, d)| d.address == source));
}

#[test]
fn a_flood_by_someone_who_knows_a_folder_fills_the_dialer_and_no_more() {
    let mut rng = seeded(11);
    let mut d = device_of_16(1_000, &mut rng);
    let mut started = 0;
    // 10 000 beacons in 10 s, each made for a folder of the device's.
    for n in 0..10_000u32 {
        let now = at(u64::from(n));
        let forged = beacon(&[folder(0)], u64::from(n) + 2);
        let datagram = flooding(forged_source(n), &forged);
        match d.receive(now, &datagram, &nobody(), &mut rng) {
            Ok(None) | Err(Dropped::TotalRate) => {}
            other => panic!("{other:?}"),
        }
        // Each dial fails at once, but for the last four, which hang.
        for dial in d.poll(now, &mut rng).dial {
            started += 1;
            if started <= MAX_STARTS - MAX_RUNNING {
                d.dial_ended(now, dial.address, DialEnd::Failed);
            }
        }
        let (waiting, running, backoffs) = d.dialer.sizes();
        assert!(waiting <= MAX_CANDIDATES && running <= MAX_RUNNING && backoffs <= MAX_BACKOFFS);
    }
    assert_eq!(started, MAX_STARTS, "in any minute");
    assert_eq!(
        d.dialer.sizes(),
        (MAX_CANDIDATES, MAX_RUNNING, MAX_STARTS - MAX_RUNNING)
    );
    assert_eq!(d.listener.sizes().1, MAX_SOURCES);
    // An honest beacon is taken, and takes the oldest candidate's place.
    let honest = beacon(&[folder(0)], 1);
    let source = v4([10, 0, 200, 1]);
    let got = d.receive(at(11_000), &flooding(source, &honest), &nobody(), &mut rng);
    assert_eq!(got, Ok(None));
    assert!(d.dialer.waits(source));
    assert_eq!(d.dialer.sizes().0, MAX_CANDIDATES);
}

#[test]
fn the_salts_remembered_are_bounded_by_the_bucket_in_all() {
    let mut listener = Listener::new();
    let template = beacon(&[folder(9)], 0);
    let mut most = 0;
    // The most that can pass: the whole burst at once, then one each time the
    // bucket in all has a token again, each from a source of its own.
    for n in 0..22_000u32 {
        let mut bytes = template.clone();
        bytes[4..8].copy_from_slice(&n.to_be_bytes());
        let [_, b, c, d] = n.to_be_bytes();
        let heard = Heard {
            beacon: &Beacon::decode(&bytes).unwrap(),
            source: IpAddr::from([10, b, c, d]),
            named: &[],
        };
        let now = Duration::from_micros(31_250) * n.saturating_sub(63);
        let got = listener.hear(now, EPOCH / 60, &HEARER, &folders(1), &nobody(), &heard);
        assert_eq!(got.unwrap_err(), Dropped::NoFolder);
        most = most.max(listener.sizes().0);
    }
    assert_eq!(most, MAX_SALTS - 1);
}

proptest! {
    #![proptest_config(crate::testkit::proptest_config(256))]

    /// Whatever arrives and however dials end, no table passes its cap, no
    /// dial goes off-link or to an address dialed already, and the beacons
    /// keep their spacing.
    #[test]
    fn any_sequence_keeps_the_caps(
        steps in proptest::collection::vec((0u8..9, any::<u8>(), 0u64..3_000), 0..200),
    ) {
        let mut rng = seeded(12);
        let mut d = device(2);
        let mut now = 0;
        let mut running: BTreeSet<IpAddr> = BTreeSet::new();
        let mut starts: Vec<u64> = Vec::new();
        let mut last_beacon: Option<u64> = None;
        // Whom a beacon came from since the link last came up.
        let mut heard: BTreeSet<IpAddr> = BTreeSet::new();
        for (index, (op, byte, wait)) in steps.into_iter().enumerate() {
            now += wait;
            let address = host(byte);
            match op {
                0..=3 => {
                    let minute = at(now).unix_seconds / 60;
                    let named = [folder(u16::from(byte % 3))];
                    let payload = beacon_at(&named, minute, index as u64, ports());
                    if hear(&mut d, at(now), address, &payload).is_ok() {
                        heard.insert(address);
                    }
                }
                4 => {
                    if d.authenticated(at(now), address, &SENDER, &nobody()).is_empty() {
                        running.remove(&address);
                    }
                }
                5 => {
                    let ends = [DialEnd::Opened, DialEnd::Failed, DialEnd::GivenUp];
                    let end = ends[usize::from(byte % 3)];
                    for address in core::mem::take(&mut running) {
                        d.dial_ended(at(now), address, end);
                    }
                }
                6 => d.set_folders(at(now), folders(u16::from(byte % 4)), &mut rng),
                7 => d.set_own_addresses([host(7), host(byte)].into()),
                _ => {
                    d.link_down(LAN);
                    heard.clear();
                    for address in core::mem::take(&mut running) {
                        d.dial_ended(at(now), address, DialEnd::GivenUp);
                    }
                    let address = LinkAddress::new(host(7), 24).unwrap();
                    d.link_changed(at(now), LAN, wired(vec![address]), &mut rng);
                }
            }
            let actions = d.poll(at(now), &mut rng);
            for dial in actions.dial {
                prop_assert!(d.links.on_link(dial.interface, dial.address));
                prop_assert!(heard.contains(&dial.address));
                prop_assert!(running.insert(dial.address));
                starts.push(now);
            }
            prop_assert!(running.len() <= MAX_RUNNING);
            let recent = starts.iter().filter(|t| **t + 60_000 > now).count();
            prop_assert!(recent <= MAX_STARTS);
            prop_assert!(d.dialer.sizes().0 <= MAX_CANDIDATES);
            if !actions.announce.is_empty() {
                prop_assert!(last_beacon.is_none_or(|t| now - t >= 6_000));
                last_beacon = Some(now);
            }
            prop_assert!(d.next_wake().is_none_or(|wake| wake > ms(now)));
        }
    }
}
