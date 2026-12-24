// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Item 16, LAN discovery: the beacon's codec (decoder vectors), over the
//! inputs of the keys crate's `discovery.json` (`keys.md` 9, item 5), and the
//! messages of its mDNS carrier.

use core::time::Duration;

use licketysync_keys::FolderId;
use serde_json::{Map, Value, json};

use super::{check, h, input, seed};
use crate::lan::{
    Beacon, BeaconError, Datagram, Discovery, HOP_LIMIT, Link, LinkAddress, MDNS_GROUP_V4,
    MDNS_PORT, Now, Peers, Ports, SYNC_PORT, Standing, Via,
};

const DISCOVERY: &str = include_str!("../../../keys/tests/vectors/discovery.json");

fn bytes<const N: usize>(inputs: &Value, name: &str) -> [u8; N] {
    let text = inputs[name].as_str().unwrap();
    hex::decode(text).unwrap().try_into().unwrap()
}

/// `count` folders: the inputs' own, then made-up IDs.
fn folders(first: FolderId, count: u8) -> Vec<FolderId> {
    core::iter::once(first)
        .chain((1..count).map(|i| FolderId([i; 32])))
        .collect()
}

/// Gives the salt first, then bytes that count up through every filler.
fn generator(salt: [u8; 16]) -> impl FnMut(&mut [u8]) {
    let mut salt = Some(salt);
    let mut filler = 0u8;
    move |out: &mut [u8]| {
        if let Some(salt) = salt.take() {
            out.copy_from_slice(&salt);
        } else {
            filler += 1;
            out.fill(filler);
        }
    }
}

fn outcome(result: Result<Beacon, BeaconError>) -> String {
    match result {
        Ok(_) => "accepted".into(),
        Err(e) => format!("malformed: {e}"),
    }
}

/// The strings as a TXT record's RDATA holds them, each after its length.
fn rdata(strings: &[Vec<u8>]) -> Vec<u8> {
    let with_length = |s: &Vec<u8>| [&[u8::try_from(s.len()).unwrap()], &s[..]].concat();
    strings.iter().flat_map(with_length).collect()
}

/// A beacon with `ids` IDs, its count byte `count` and otherwise well formed.
fn with_ids(good: &[u8], ids: u8, count: u8) -> Vec<u8> {
    let mut out = good[..40].to_vec();
    out.push(count);
    out.extend((0..ids).flat_map(|i| [i; 16]));
    out
}

#[test]
fn vector_lan_beacon() {
    let inputs: Value = serde_json::from_str(DISCOVERY).unwrap();
    let salt: [u8; 16] = bytes(&inputs, "salt");
    let identity: [u8; 32] = bytes(&inputs, "announcer_libp2p_pk");
    let first = FolderId(bytes(&inputs, "folder_id"));
    let minute = inputs["minute"].as_u64().unwrap();
    let ports = Ports::new(SYNC_PORT, SYNC_PORT).unwrap();
    let make = |folders: &[FolderId], full: bool, salt: [u8; 16]| {
        Beacon::make(
            &identity,
            ports,
            folders,
            full,
            minute,
            &mut generator(salt),
        )
        .unwrap()
    };

    let all = folders(first, 65);
    let mut other_salt = salt;
    other_salt[0] ^= 0xff;
    let mut accepted = Map::new();
    for (name, beacon, len) in [
        ("1-folder", make(&all[..1], false, salt), 105),
        ("5-folders", make(&all[..5], false, salt), 169),
        ("64-folders", make(&all[..64], false, salt), 1_065),
        ("65-folders-first", make(&all[..64], true, salt), 1_065),
        (
            "65-folders-second",
            make(&all[64..], true, other_salt),
            1_065,
        ),
    ] {
        let encoded = beacon.encode();
        assert_eq!(encoded.len(), len, "{name}");
        assert_eq!(Beacon::decode(&encoded).as_ref(), Ok(&beacon));
        assert!(beacon.is_from(&identity));
        let strings = beacon.txt_strings();
        let refs: Vec<&[u8]> = strings.iter().map(Vec::as_slice).collect();
        assert_eq!(Beacon::from_txt_strings(&refs).as_ref(), Ok(&beacon));
        seed("lan_beacon", name, &encoded);
        seed("lan_beacon", &format!("{name}-txt"), &rdata(&strings));
        let strings: Vec<Value> = strings.iter().map(|s| h(s)).collect();
        accepted.insert(
            name.into(),
            json!({ "beacon": h(&encoded), "txt": strings }),
        );
    }

    // The hashes are the keys crate's, in place.
    let one = make(&all[..1], false, salt).encode();
    assert_eq!(one[4..20], salt);
    assert_eq!(h(&one[20..36]), inputs["peer_tag"]);
    let lan_id: [u8; 16] = bytes(&inputs, "lan_id");
    assert!(one[41..].chunks(16).any(|id| id == lan_id));

    let mut refused = Map::new();
    let mut refuse = |name: &str, bytes: &[u8]| {
        let outcome = outcome(Beacon::decode(bytes));
        assert!(outcome.starts_with("malformed"), "{name}");
        seed("lan_beacon", name, bytes);
        refused.insert(
            name.into(),
            json!({ "beacon": h(bytes), "outcome": outcome }),
        );
    };
    for ids in [4u8, 8, 16, 32, 64] {
        let good = with_ids(&one, ids, ids);
        assert!(Beacon::decode(&good).is_ok());
        refuse(&format!("{ids}-ids-a-byte-short"), &good[..good.len() - 1]);
        refuse(
            &format!("{ids}-ids-a-byte-long"),
            &[&good[..], &[0xff]].concat(),
        );
    }
    for count in [0, 3, 5, 128] {
        refuse(&format!("{count}-ids"), &with_ids(&one, count, count));
    }
    refuse("count-8-with-4-ids", &with_ids(&one, 4, 8));
    let mut edit = |name: &str, change: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = one.clone();
        change(&mut bytes);
        refuse(name, &bytes);
    };
    edit("another-prefix", &|b| b[2] = b'c');
    edit("version-2", &|b| b[3] = 2);
    edit("both-ports-0", &|b| b[36..40].fill(0));
    edit("two-equal-ids", &|b| b.copy_within(41..57, 57));
    edit("two-ids-out-of-order", &|b| {
        let first = b[41..57].to_vec();
        b.copy_within(57..73, 41);
        b[57..73].copy_from_slice(&first);
    });

    let whole = make(&all[..64], false, salt).txt_strings();
    let mut refused_txt = Map::new();
    let mut refuse = |name: &str, change: &dyn Fn(&mut Vec<Vec<u8>>)| {
        let mut strings = whole.clone();
        change(&mut strings);
        let refs: Vec<&[u8]> = strings.iter().map(Vec::as_slice).collect();
        let outcome = outcome(Beacon::from_txt_strings(&refs));
        assert!(outcome.starts_with("malformed"), "{name}");
        let strings: Vec<Value> = strings.iter().map(|s| h(s)).collect();
        refused_txt.insert(name.into(), json!({ "txt": strings, "outcome": outcome }));
    };
    refuse("no-strings", &Vec::clear);
    refuse("a-piece-missing", &|s| drop(s.remove(1)));
    refuse("the-last-piece-missing", &|s| drop(s.pop()));
    refuse("249-bytes-before-the-last", &|s| s[1].truncate(252));
    refuse("251-bytes-before-the-last", &|s| s[1].push(0));
    refuse("a-key-repeated", &|s| s[2] = s[1].clone());
    refuse("a-key-repeated-as-one-more", &|s| s.push(s[1].clone()));
    refuse("a-key-in-upper-case", &|s| s[1][0] = b'B');
    refuse("another-string", &|s| s.push(b"x=1".to_vec()));
    refuse("another-string-for-a-piece", &|s| s[4] = b"x=1".to_vec());
    refuse("a-sixth-piece", &|s| s.push(b"b5=".to_vec()));
    let whole_beacon = [b"b0=", &with_ids(&one, 16, 16)[..]].concat();
    refuse("a-whole-beacon-in-one-string", &|s| {
        *s = vec![whole_beacon.clone()];
    });

    check(
        "lan_beacon",
        &json!({
            "inputs": {
                "from": "keys/tests/vectors/discovery.json: salt, announcer_libp2p_pk, folder_id, minute",
                "ports": { "quic": SYNC_PORT, "tcp": SYNC_PORT },
                "folders": "folder_id, then made-up ones: folder i, from 1, is 32 bytes of i",
                "fillers": "filler i of a beacon, from 1, is 16 bytes of i",
                "salt_of_65-folders-second": h(&other_salt),
            },
            "accepted": accepted,
            "refused": refused,
            "refused_txt": refused_txt,
        }),
    );
}

/// The `lan_discovery` target's seeds: steps of an operation, an argument and a
/// wait, whose square is milliseconds.
#[test]
fn vector_lan_discovery_seeds() {
    const SECOND: u8 = 32;
    // The device at `from` announces itself in a beacon just made.
    let fresh = |from: u8, wait: u8| [0x01, from, wait];
    let replayed = |from: u8, wait: u8| [0x02, from, wait];
    let (opened, failed, idle) = ([0x05, 0, 1], [0x05, 1, 1], |wait| [0x05, 2, wait]);
    let proven = [0x04, 8, 1];
    let folders = |on: u8| [0x07, on, 1];
    let (down, up, moved) = ([0x0f, 0, 1], [0x17, 0, 1], [0x17, 1, 1]);
    let clock = |minutes: u8| [0x1f, minutes, 1];
    let steps = |all: &[[u8; 3]]| all.concat();
    // 17 devices, whose dials each open a folder.
    let many: Vec<[u8; 3]> = (8..25)
        .flat_map(|from| [fresh(from, SECOND), idle(SECOND), opened])
        .collect();
    let mut raw = steps(&[[0x00, 9, 1]]);
    raw.extend(with_ids(&[b"lsb\x01", &[7u8; 36][..]].concat(), 4, 4));
    for (name, input) in [
        (
            "heard-dialed-opened",
            steps(&[fresh(8, SECOND), idle(SECOND), proven, opened]),
        ),
        (
            // Dialed again once the 30 s are over, not in between.
            "failed-then-backed-off",
            steps(&[
                fresh(8, SECOND),
                idle(SECOND),
                failed,
                fresh(8, 80),
                idle(100),
                idle(180),
            ]),
        ),
        (
            "replayed",
            steps(&[
                fresh(8, SECOND),
                replayed(9, 1),
                replayed(8, 1),
                idle(SECOND),
            ]),
        ),
        (
            "provable-on-a-connection",
            steps(&[[0x61, 8, SECOND], idle(SECOND)]),
        ),
        (
            "stopped-and-started",
            steps(&[
                fresh(8, SECOND),
                folders(0),
                idle(SECOND),
                folders(1),
                idle(SECOND),
                idle(200),
            ]),
        ),
        (
            "address-changed",
            steps(&[fresh(8, SECOND), [0x06, 8, 1], idle(SECOND)]),
        ),
        (
            "link-down-and-up-before-the-dial",
            steps(&[fresh(8, SECOND), down, up, idle(SECOND)]),
        ),
        (
            "moved-to-another-network",
            steps(&[fresh(8, SECOND), moved, idle(SECOND), up, idle(SECOND)]),
        ),
        (
            // The device's wall clock 10 minutes ahead for a while: no beacon
            // names its folder until it is back.
            "clock-jumped",
            steps(&[
                clock(138),
                fresh(8, SECOND),
                clock(128),
                fresh(9, SECOND),
                idle(SECOND),
            ]),
        ),
        ("seventeen-devices", steps(&many)),
        ("raw-beacon", raw),
    ] {
        seed("lan_discovery", name, &input);
    }
}

/// A device's addresses in the network 192.168.1.0/24, `last` its last byte.
fn link(last: u8) -> Link {
    let v4 = LinkAddress::new([192, 168, 1, last].into(), 24).unwrap();
    let mut v6 = [0; 16];
    v6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    v6[15] = last;
    let v6 = LinkAddress::new(v6.into(), 64).unwrap().as_temporary();
    Link {
        addresses: vec![v4, v6],
        broadcast: false,
        multicast: true,
    }
}

/// A device of one folder on that link, with the messages it multicasts until
/// `until`.
fn announcer(
    identity: [u8; 32],
    folder: FolderId,
    last: u8,
    until: Duration,
) -> (Discovery, Vec<Vec<u8>>) {
    let ports = Ports::new(SYNC_PORT, SYNC_PORT).unwrap();
    let mut device = Discovery::new(identity, ports);
    let mut rng = counting();
    let link = link(last);
    device.set_own_addresses(link.addresses.iter().map(|a| a.ip()).collect());
    device.set_folders(moment(Duration::ZERO), [folder].into(), &mut rng);
    device.link_changed(moment(Duration::ZERO), 1, link, &mut rng);
    let mut sent = Vec::new();
    while let Some(wake) = device.next_wake().filter(|wake| *wake <= until) {
        let actions = device.poll(moment(wake), &mut rng);
        sent.extend(actions.multicast.into_iter().map(|m| m.payload));
    }
    (device, sent)
}

/// Bytes that count up.
fn counting() -> impl FnMut(&mut [u8]) {
    let mut count = 0u8;
    move |out: &mut [u8]| {
        for byte in out {
            count = count.wrapping_add(1);
            *byte = count;
        }
    }
}

fn moment(monotonic: Duration) -> Now {
    Now {
        monotonic,
        unix_seconds: 1_800_000_000,
    }
}

struct Nobody;

impl Peers for Nobody {
    fn connected(&self) -> impl Iterator<Item = [u8; 32]> {
        core::iter::empty()
    }

    fn standing(&self, _: &[u8; 32], _: &FolderId) -> Standing {
        Standing::Unreached
    }
}

#[test]
fn vector_lan_mdns() {
    let inputs: Value = serde_json::from_str(DISCOVERY).unwrap();
    let identity: [u8; 32] = bytes(&inputs, "announcer_libp2p_pk");
    let folder = FolderId(bytes(&inputs, "folder_id"));
    let settled = Duration::from_secs(5);
    let (mut device, sent) = announcer(identity, folder, 7, settled);
    // A response has the first bit of the flags; a query of the service has
    // one question and a probe two.
    let first = |response: bool, questions: u8| {
        let is = |m: &&Vec<u8>| (m[2] >> 7 == 1) == response && m[5] == questions;
        sent.iter().find(is).unwrap().clone()
    };
    let (query, probe) = (first(false, 1), first(false, 2));
    let announcement = first(true, 0);

    let hear = |device: &mut Discovery, payload: &[u8], port: u16| {
        let datagram = Datagram {
            via: Via::Mdns { port },
            interface: 1,
            source: [192, 168, 1, 9].into(),
            destination: MDNS_GROUP_V4.into(),
            hop_limit: Some(HOP_LIMIT),
            payload,
        };
        let now = moment(Duration::from_secs(8));
        device.receive(now, &datagram, &Nobody, &mut counting())
    };
    assert!(hear(&mut device, &query, MDNS_PORT).is_err());
    let answered = device.next_wake().unwrap();
    let mut multicast = device.poll(moment(answered), &mut counting()).multicast;
    let answer = multicast.pop().unwrap().payload;
    device.set_folders(moment(answered), [].into(), &mut counting());
    let mut multicast = device.poll(moment(answered), &mut counting()).multicast;
    let goodbye = multicast.pop().unwrap().payload;

    // What another device takes.
    let (listener, _) = announcer([9; 32], folder, 8, settled);
    let mut outcomes = Map::new();
    let mut outcome = |name: &str, payload: &[u8], port: u16| {
        let heard = hear(&mut listener.clone(), payload, port);
        let heard = heard.map_or_else(|e| format!("dropped: {e:?}"), |_| "heard".into());
        // As a step of the fuzz target: an mDNS message from 192.168.1.9.
        if payload.len() <= 3_000 {
            seed("lan_discovery", name, &[&[0x80, 9, 0], payload].concat());
        }
        let message = json!({ "message": input(payload), "port": port, "outcome": heard });
        outcomes.insert(name.into(), message);
        heard
    };
    for (name, payload) in [("announcement", &announcement), ("answer", &answer)] {
        assert_eq!(outcome(name, payload, MDNS_PORT), "heard");
    }
    for (name, payload) in [("query", &query), ("probe", &probe), ("goodbye", &goodbye)] {
        assert_eq!(outcome(name, payload, MDNS_PORT), "dropped: NoBeacon");
    }
    assert_eq!(
        outcome("port-5354", &announcement, 5_354),
        "dropped: Datagram"
    );
    // Records of an unknown type behind it, each named by a pointer to one name
    // of 255 bytes.
    let long_names = |m: &mut Vec<u8>, records: u8| {
        m[7] += records + 1;
        let at = u16::try_from(m.len()).unwrap() | 0xc000;
        let rest = [0, 99, 0, 1, 0, 0, 0, 9, 0, 0];
        m.extend(b"\x01a".repeat(127));
        m.extend([&[0][..], &rest].concat());
        let named = [&at.to_be_bytes()[..], &rest].concat();
        m.extend(named.repeat(records.into()));
    };
    let mut long = announcement.clone();
    long_names(&mut long, 14);
    assert_eq!(
        outcome("names-of-under-4096-bytes", &long, MDNS_PORT),
        "heard"
    );
    let mut edit = |name: &str, expected: &str, change: &dyn Fn(&mut Vec<u8>)| {
        let mut payload = announcement.clone();
        change(&mut payload);
        let expected = format!("dropped: {expected}");
        assert_eq!(outcome(name, &payload, MDNS_PORT), expected, "{name}");
    };
    // The flags are bytes 2 and 3, the counts 4 to 11, the first name 12 to 36.
    edit("a-query-with-a-beacon", "NoBeacon", &|m| m[2] = 0);
    edit("a-probe-with-a-beacon", "NoBeacon", &|m| {
        m[2] = 0;
        m.swap(7, 9);
    });
    edit("a-beacon-among-authorities", "NoBeacon", &|m| m.swap(7, 9));
    edit("opcode-1", "Datagram", &|m| m[2] |= 8);
    edit("rcode-3", "Datagram", &|m| m[3] = 3);
    edit("65-records", "Datagram", &|m| m[7] = 65);
    edit("a-record-too-many", "Form", &|m| m[7] += 1);
    edit("a-byte-too-many", "Form", &|m| m.push(0));
    edit("a-byte-too-few", "Form", &|m| m.truncate(m.len() - 1));
    edit("a-pointer-to-itself", "Form", &|m| {
        m[12..14].copy_from_slice(&[0xc0, 12]);
    });
    edit("a-pointer-forwards", "Form", &|m| {
        m[12..14].copy_from_slice(&[0xc0, 40]);
    });
    edit("names-of-over-4096-bytes", "Form", &|m| long_names(m, 15));
    edit("8973-bytes", "Datagram", &|m| m.resize(8_973, 0));

    check(
        "lan_mdns",
        &json!({
            "inputs": {
                "from": "keys/tests/vectors/discovery.json: announcer_libp2p_pk, folder_id",
                "ports": { "quic": SYNC_PORT, "tcp": SYNC_PORT },
                "unix_seconds": 1_800_000_000,
                "random": "bytes that count up from 1",
                "source": "host 9 of the IPv4 prefix, on the link",
            },
            "messages": outcomes,
        }),
    );
}
