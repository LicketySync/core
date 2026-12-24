// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Item 16, LAN discovery: the beacon's codec (decoder vectors), over the
//! inputs of the keys crate's `discovery.json` (`keys.md` 9, item 5).

use licketysync_keys::FolderId;
use serde_json::{Map, Value, json};

use super::{check, h, seed};
use crate::lan::{Beacon, BeaconError, Ports, SYNC_PORT};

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
