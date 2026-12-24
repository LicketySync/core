#![no_main]
//! A device's LAN discovery fed datagrams and events (`protocol.md` 3.7,
//! TM-3, TM-22). Each step of the input is an operation byte, an argument byte
//! and a wait, whose square is milliseconds. A datagram's payload is the bytes
//! that follow it, a beacon one of four other devices has just made for the
//! same folder, or the last such beacon again, each by broadcast or by
//! multicast DNS, or a query of the service. Whatever comes, a dial goes
//! only to an on-link address that is not the device's own and that a beacon
//! came from since the link came up; at most 4 run at once and 16 start in a
//! minute; beacons keep 6 s apart, and mDNS responses 1 s, but for the goodbye
//! to names that change; and nothing due is left after a poll.
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use licketysync_keys::FolderId;
use licketysync_protocol::lan::{
    Datagram, DialEnd, Discovery, Link, LinkAddress, MDNS_GROUP_V4, MDNS_PORT, Now, Peers, Ports,
    Standing, Via,
};

const FOLDER: FolderId = FolderId([3; 32]);
/// The connected peer: the first of the four other devices.
const PEER: [u8; 32] = [16; 32];
const LINK: u32 = 1;
const START: i64 = 1_800_000_000;

/// A peer already connected, or none.
struct Known(bool, Standing);

impl Peers for Known {
    fn connected(&self) -> impl Iterator<Item = [u8; 32]> {
        self.0.then_some(PEER).into_iter()
    }

    fn standing(&self, peer: &[u8; 32], _: &FolderId) -> Standing {
        assert_eq!(*peer, PEER);
        self.1
    }
}

/// Address `last` of the network the device's link was first on.
fn host(last: u8) -> IpAddr {
    IpAddr::from([192, 168, 1, last])
}

/// The device's link while it holds `address`, a /24.
fn link_with(address: IpAddr) -> Link {
    Link {
        addresses: vec![LinkAddress::new(address, 24).expect("a /24")],
        broadcast: true,
        multicast: true,
    }
}

fn device(identity: [u8; 32], now: Now, rng: &mut dyn FnMut(&mut [u8])) -> Discovery {
    let mut device = Discovery::new(identity, Ports::new(1, 2).expect("ports"));
    device.set_own_addresses([host(7)].into());
    device.set_folders(now, [FOLDER].into(), rng);
    device.link_changed(now, LINK, link_with(host(7)), rng);
    device
}

/// A beacon the device `identity` makes for the folder now, as its broadcast,
/// its mDNS announcement and the query it starts with.
fn fresh(identity: [u8; 32], now: Now, rng: &mut dyn FnMut(&mut [u8])) -> [Vec<u8>; 3] {
    let mut device = device(identity, now, rng);
    let (mut beacon, mut multicast) = (Vec::new(), Vec::new());
    // The round starts within 2 s; the probes take at most 1 s.
    while beacon.is_empty() || multicast.len() < 5 {
        let monotonic = device.next_wake().expect("a device that announces");
        let actions = device.poll(Now { monotonic, ..now }, rng);
        beacon.extend(actions.announce.iter().flat_map(|a| a.beacon.encode()));
        multicast.extend(actions.multicast.into_iter().map(|m| m.payload));
    }
    // Responses have the first bit of the flags; a query has one question.
    let is = |response: bool| {
        let mut all = multicast.iter();
        all.find(|m| (m[2] & 0x80 != 0) == response && (response || m[5] == 1))
    };
    let announcement = is(true).cloned().unwrap_or_default();
    [beacon, announcement, is(false).cloned().unwrap_or_default()]
}

fuzz_target!(|data: &[u8]| {
    let mut count = 0u64;
    let mut rng = |out: &mut [u8]| {
        for byte in out {
            count = count
                .wrapping_mul(0x5851_f42d_4c95_7f2d)
                .wrapping_add(0x1405_7b7e_f767_814f);
            *byte = (count >> 56) as u8;
        }
    };
    let mut monotonic = Duration::ZERO;
    // How far the device's wall clock is off, in minutes; the others' is right.
    let mut skew = 0i64;
    let at = |monotonic: Duration, skew: i64| Now {
        monotonic,
        unix_seconds: (START + skew * 60) as u64 + monotonic.as_secs(),
    };
    let mut ours = device([1; 32], at(monotonic, skew), &mut rng);
    // The device's addresses on its link, while that is up, and elsewhere.
    let mut link = Some(host(7));
    let mut own: BTreeSet<IpAddr> = [host(7)].into();
    let mut last_heard = <[Vec<u8>; 3]>::default();
    // Whom a beacon that was taken came from since the link came up.
    let mut heard: BTreeSet<IpAddr> = BTreeSet::new();
    let mut running: BTreeSet<IpAddr> = BTreeSet::new();
    let mut starts: Vec<Duration> = Vec::new();
    let mut last: Option<Duration> = None;
    // The last mDNS response sent under the names of now.
    let mut responded: Option<Duration> = None;
    let mut rest = data;
    while let Some((&[op, argument, wait], after)) = rest.split_first_chunk::<3>() {
        rest = after;
        monotonic += Duration::from_millis(u64::from(wait) * u64::from(wait));
        let mut now = at(monotonic, skew);
        let standing = match op >> 6 {
            0 => Standing::Open,
            1 => Standing::Provable,
            _ => Standing::Unreached,
        };
        let peers = Known(op & 0x20 != 0, standing);
        let variant = op >> 3 & 3;
        let mut renamed = false;
        match op % 8 {
            kind @ 0..=3 => {
                // Broadcast twice, an mDNS announcement or a query.
                let carrier = usize::from(op >> 6).saturating_sub(1);
                let mdns = Via::Mdns { port: MDNS_PORT };
                let (via, destination) = match carrier {
                    0 => (Via::Broadcast, host(255)),
                    _ => (mdns, MDNS_GROUP_V4.into()),
                };
                let mut datagram = Datagram {
                    via,
                    interface: LINK,
                    source: host(argument),
                    destination,
                    hop_limit: Some(255),
                    payload: &[],
                };
                match kind {
                    0 => {
                        let (payload, after) =
                            rest.split_at(rest.len().min([105, 3_000, 3_000][carrier]));
                        rest = after;
                        datagram.payload = payload;
                    }
                    1 => last_heard = fresh([16 + variant; 32], at(monotonic, 0), &mut rng),
                    2 => {}
                    _ => match variant {
                        0 => datagram.hop_limit = None,
                        1 => datagram.hop_limit = Some(254),
                        2 => datagram.destination = host(7),
                        _ => datagram.interface = LINK + 1,
                    },
                }
                if kind != 0 {
                    datagram.payload = &last_heard[carrier];
                }
                match ours.receive(now, &datagram, &peers, &mut rng) {
                    Ok(prove) => {
                        assert_ne!(kind, 3, "off the link, or to the device alone");
                        heard.insert(datagram.source);
                        if let Some(prove) = prove {
                            assert_eq!((prove.peer, &prove.folders[..]), (PEER, &[FOLDER][..]));
                        }
                    }
                    Err(reason) => assert!(ours.dropped(reason) > 0),
                }
            }
            4 => {
                let address = host(argument);
                let proven = ours.authenticated(now, address, &[16 + variant; 32], &peers);
                assert!(proven.is_empty() || (proven == [FOLDER] && running.contains(&address)));
                if proven.is_empty() {
                    running.remove(&address);
                }
            }
            5 => {
                let end = match argument % 3 {
                    0 => DialEnd::Opened,
                    1 => DialEnd::Failed,
                    _ => DialEnd::GivenUp,
                };
                if let Some(address) = running.pop_first() {
                    ours.dial_ended(now, address, end);
                }
            }
            6 => {
                own = [host(7), host(argument)].into();
                ours.set_own_addresses(own.clone());
            }
            _ => match variant {
                0 => {
                    let on = argument % 2 == 1;
                    renamed = true;
                    let folders = on.then_some(FOLDER).into_iter().collect();
                    ours.set_folders(now, folders, &mut rng);
                }
                // Down, or up again on the same network or on another.
                1 | 2 => {
                    ours.link_down(LINK);
                    renamed = true;
                    heard.clear();
                    for address in std::mem::take(&mut running) {
                        ours.dial_ended(now, address, DialEnd::GivenUp);
                    }
                    link = (variant == 2).then(|| match argument % 2 {
                        0 => host(7),
                        _ => IpAddr::from([10, 0, 0, 7]),
                    });
                    if let Some(address) = link {
                        ours.link_changed(now, LINK, link_with(address), &mut rng);
                    }
                }
                _ => {
                    skew = i64::from(argument) - 128;
                    now = at(monotonic, skew);
                }
            },
        }
        let actions = ours.poll(now, &mut rng);
        for dial in actions.dial {
            assert_eq!(dial.interface, LINK);
            assert_eq!(link, Some(host(7)), "every beacon came from that network");
            assert!(!own.contains(&dial.address));
            assert!(![0, 7, 255].map(host).contains(&dial.address));
            assert!(heard.contains(&dial.address));
            assert!(running.insert(dial.address));
            starts.push(monotonic);
        }
        assert!(running.len() <= 4);
        starts.retain(|at| *at + Duration::from_secs(60) > monotonic);
        assert!(starts.len() <= 16);
        if !actions.announce.is_empty() {
            assert!(link.is_some());
            assert!(last.is_none_or(|at| monotonic - at >= Duration::from_secs(6)));
            last = Some(monotonic);
        }
        let responses = actions
            .multicast
            .iter()
            .filter(|m| m.payload[2] & 0x80 != 0);
        let responses = responses.count();
        assert!(responses <= 1 && actions.multicast.len() <= 2);
        if responses == 1 {
            let spaced = responded.is_none_or(|at| monotonic - at >= Duration::from_secs(1));
            assert!(renamed || spaced);
            responded = Some(monotonic);
        }
        if renamed {
            responded = None;
        }
        assert!(ours.next_wake().is_none_or(|wake| wake > monotonic));
    }
});
