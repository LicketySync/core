// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The mDNS carrier: its names, probes, announcements, answers, queries and
//! goodbyes, and the beacons it hears.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::super::dns::{self, Data, Header, Message, Name, Question, Record};
use super::*;

/// What one message of the device is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sort {
    Query,
    Probe,
    Goodbye,
    Announcement,
    Answer,
}

/// The device's link-local address and its temporary one, both in /64.
fn local() -> IpAddr {
    ip("fe80::7")
}

fn temporary(last: u16) -> IpAddr {
    Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, last).into()
}

fn stable(address: IpAddr) -> LinkAddress {
    let len = if address.is_ipv4() { 24 } else { 64 };
    LinkAddress::new(address, len).unwrap()
}

/// An interface that multicasts alone.
fn multicast(addresses: Vec<LinkAddress>) -> Link {
    Link {
        addresses,
        broadcast: false,
        multicast: true,
    }
}

/// 192.168.1.7, [`local`] and [`temporary`] address 7.
fn home() -> Link {
    multicast(vec![
        stable(host(7)),
        stable(local()),
        stable(temporary(7)).as_temporary(),
    ])
}

/// The device with `n` folders on `link`, which came up at 0.
fn on(link: Link, n: u16) -> Discovery {
    let mut rng = seeded(1);
    let mut d = Discovery::new(HEARER, Ports::new(0x1234, 5).unwrap());
    d.set_own_addresses(link.addresses.iter().map(|a| a.ip()).collect());
    d.set_folders(at(0), folders(n), &mut rng);
    d.link_changed(at(0), LAN, link, &mut rng);
    d
}

fn decode(payload: &[u8]) -> (Header, Message<'_>) {
    let header = Header::decode(payload).unwrap();
    (header, Message::decode(&header, payload).unwrap())
}

fn sort(payload: &[u8]) -> Sort {
    let (header, message) = decode(payload);
    match (header.response, message.questions.len()) {
        (false, 1) => Sort::Query,
        (false, _) => Sort::Probe,
        _ if message.answers[0].ttl == 0 => Sort::Goodbye,
        _ if message.additional.is_empty() => Sort::Announcement,
        _ => Sort::Answer,
    }
}

/// Every message the device multicasts from `from` to `to`.
fn said(d: &mut Discovery, from: u64, to: u64) -> Vec<(u64, Multicast)> {
    let all = run(d, from, to).into_iter();
    all.flat_map(|(t, actions)| actions.multicast.into_iter().map(move |m| (t, m)))
        .collect()
}

fn sorts(said: &[(u64, Multicast)]) -> Vec<(u64, Sort)> {
    said.iter().map(|(t, m)| (*t, sort(&m.payload))).collect()
}

fn times(said: &[(u64, Multicast)], of: Sort) -> Vec<u64> {
    let all = sorts(said).into_iter().filter(|(_, sort)| *sort == of);
    all.map(|(t, _)| t).collect()
}

/// The payload of the last message of that sort.
fn last(said: &[(u64, Multicast)], of: Sort) -> Vec<u8> {
    let found = said.iter().rfind(|(_, m)| sort(&m.payload) == of);
    found.unwrap().1.payload.clone()
}

/// The names in an announcement or a goodbye: the instance and the host.
fn names(payload: &[u8]) -> (Name, Name) {
    let (_, message) = decode(payload);
    match &message.answers[..] {
        [
            Record {
                data: Data::Ptr(instance),
                ..
            },
            Record {
                name,
                data: Data::Srv { host, .. },
                ..
            },
            ..,
        ] if name == instance => (instance.clone(), host.clone()),
        other => panic!("{other:?}"),
    }
}

/// The two names a probe asks for.
fn probed(payload: &[u8]) -> (Name, Name) {
    let (_, message) = decode(payload);
    let [instance, host] = &message.questions[..] else {
        panic!("{message:?}")
    };
    assert_eq!((instance.kind, host.kind), (dns::ANY, dns::ANY));
    (instance.name.clone(), host.name.clone())
}

fn group(source: IpAddr) -> IpAddr {
    if source.is_ipv4() {
        MDNS_GROUP_V4.into()
    } else {
        MDNS_GROUP_V6.into()
    }
}

fn from(source: IpAddr, payload: &[u8]) -> Datagram<'_> {
    Datagram {
        via: Via::Mdns { port: MDNS_PORT },
        destination: group(source),
        ..datagram(source, payload)
    }
}

fn take(d: &mut Discovery, now: u64, datagram: &Datagram<'_>) -> Result<Option<Prove>, Dropped> {
    d.receive(at(now), datagram, &nobody(), &mut seeded(now))
}

fn asking(name: &Name, kind: u16) -> Question {
    Question {
        name: name.clone(),
        kind,
    }
}

/// A query from the neighbour 192.168.1.9.
fn ask(d: &mut Discovery, now: u64, questions: &[Question]) {
    let payload = dns::query(questions);
    let heard = take(d, now, &from(host(9), &payload));
    assert_eq!(heard, Err(Dropped::NoBeacon));
}

fn ask_ptr(d: &mut Discovery, now: u64) {
    ask(d, now, &[asking(&Name::service(), dns::PTR)]);
}

/// A query of `question` that lists `known`, a record of the name asked for: a
/// response's bytes behind a query's, the name a pointer to the question's.
fn listing(question: &Question, known: &Record<'_>) -> Vec<u8> {
    let mut payload = dns::query(core::slice::from_ref(question));
    // Without the header, or the type and class.
    let name = payload.len() - 12 - 4;
    payload[7] = 1;
    payload.extend([0xc0, 12]);
    payload.extend(&dns::response(&[known], &[])[12 + name..]);
    payload
}

/// The device with its names its own and its first beacon announced twice, the
/// next round being more than 20 s away; and when the second went, with its
/// bytes.
fn settled(link: Link, n: u16) -> (Discovery, u64, Vec<u8>) {
    let mut d = on(link, n);
    let said = said(&mut d, 0, 5_000);
    let twice = times(&said, Sort::Announcement);
    assert_eq!(twice.len(), 2, "{said:?}");
    (d, twice[1], last(&said, Sort::Announcement))
}

// What the device says.

#[test]
fn a_device_asks_probes_and_announces_when_its_link_comes_up() {
    let mut d = on(home(), 1);
    let said = said(&mut d, 0, 20_000);
    for (_, m) in &said {
        assert_eq!((m.interface, &m.from), (LAN, &vec![host(7), local()]));
    }
    // It asks who is there after 20 to 120 ms, and 1 s and 3 s after that.
    let asked = times(&said, Sort::Query);
    assert!((20..=120).contains(&asked[0]), "{asked:?}");
    assert_eq!(asked[1..], [asked[0] + 1_000, asked[0] + 3_000]);
    let (_, query) = decode(&said[0].1.payload);
    assert_eq!(query.questions, [asking(&Name::service(), dns::PTR)]);
    // Three probes 250 ms apart, the first within 250 ms.
    let probes = times(&said, Sort::Probe);
    assert!(probes[0] <= 250, "{probes:?}");
    assert_eq!(probes[1..], [probes[0] + 250, probes[0] + 500]);
    // The beacon, twice, 1 s apart, no sooner than 250 ms after the last probe.
    let announced = times(&said, Sort::Announcement);
    assert!(announced[0] >= probes[0] + 750, "{announced:?}");
    assert_eq!(announced[1..], [announced[0] + 1_000]);
    assert_eq!(said.len(), 8, "nothing else: {:?}", sorts(&said));
    let announcement = last(&said, Sort::Announcement);
    assert_eq!(names(&announcement), probed(&last(&said, Sort::Probe)));
}

#[test]
fn a_beacon_made_during_the_probes_waits_for_the_names() {
    // Rounds start within 2 s, so some start before the probes are over.
    let mut waited = 0;
    for seed in 0..40 {
        let mut d = Discovery::new(HEARER, ports());
        d.set_folders(at(0), folders(1), &mut seeded(seed));
        d.link_changed(at(0), LAN, home(), &mut seeded(seed + 100));
        let actions = run(&mut d, 0, 4_000);
        let round = actions.iter().find(|(_, a)| !a.announce.is_empty());
        let (round, beacon) = round.map(|(t, a)| (*t, &a.announce[0].beacon)).unwrap();
        let said: Vec<_> = actions
            .iter()
            .flat_map(|(t, a)| a.multicast.iter().map(|m| (*t, m.clone())))
            .collect();
        let live = times(&said, Sort::Probe)[2] + 250;
        assert_eq!(times(&said, Sort::Announcement)[0], round.max(live));
        waited += u32::from(round < live);
        // Both carriers send the same beacon.
        let payload = last(&said, Sort::Announcement);
        let (_, message) = decode(&payload);
        let texts = Data::Txt(&dns::txt_data(&beacon.txt_strings()));
        assert_eq!(message.answers[2].data, texts);
    }
    assert!((1..40).contains(&waited), "{waited}");
}

#[test]
fn an_announcement_has_every_record_in_its_answer_section() {
    let mut link = home();
    // A stable address first, then five temporary ones, of which four go.
    link.addresses.insert(0, stable(temporary(99)));
    let more = (1..=4).map(|n| stable(temporary(n)).as_temporary());
    link.addresses.extend(more);
    // A second IPv4 address, and a link-local one someone calls temporary.
    link.addresses.push(stable(host(8)));
    link.addresses
        .insert(0, stable(ip("fe80::8")).as_temporary());
    let (_, _, payload) = settled(link, 64);
    // An IPv4 or IPv6 packet of at most 1 500 bytes.
    assert!(payload.len() <= 1_500 - 48, "{}", payload.len());
    let (_, message) = decode(&payload);
    let (instance, host_name) = names(&payload);
    assert_eq!(message.additional, []);
    assert!(message.answers.iter().all(|r| r.ttl == 120));
    let host_records: Vec<_> = message.answers[3..].iter().collect();
    assert!(host_records.iter().all(|r| r.name == host_name));
    let v6 = |last| match temporary(last) {
        IpAddr::V6(ip) => Data::Aaaa(ip),
        IpAddr::V4(_) => unreachable!(),
    };
    let data: Vec<_> = host_records.iter().map(|r| r.data.clone()).collect();
    let v4 = Data::A(Ipv4Addr::new(192, 168, 1, 7));
    assert_eq!(data, [v4, v6(7), v6(1), v6(2), v6(3)]);
    assert_eq!(message.answers[0].name, Name::service());
    let srv = Data::Srv {
        port: 0x1234,
        host: host_name,
    };
    assert_eq!(message.answers[1].data, srv);
    assert_eq!(message.answers[2].name, instance);
    let Data::Txt(strings) = message.answers[2].data else {
        panic!("{message:?}")
    };
    assert_eq!(strings.len(), 1_085);
}

#[test]
fn names_are_16_random_letters_and_digits_of_each_interface() {
    let mut d = on(home(), 1);
    d.link_changed(at(0), 2, home(), &mut seeded(9));
    let said = said(&mut d, 0, 5_000);
    let mut labels = BTreeSet::new();
    for interface in [LAN, 2] {
        let on = said.iter().filter(|(_, m)| m.interface == interface);
        let payload = last(&on.cloned().collect::<Vec<_>>(), Sort::Announcement);
        // The instance is first written in the PTR's data, the host in the
        // SRV's.
        for at in [47, 84] {
            let (len, label) = payload[at..at + 17].split_first().unwrap();
            assert_eq!(*len, 16);
            let allowed = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
            assert!(label.iter().all(allowed), "{label:?}");
            assert!(label.iter().collect::<BTreeSet<_>>().len() > 4);
            labels.insert(label.to_vec());
        }
    }
    assert_eq!(labels.len(), 4, "each drawn alone: {labels:?}");
}

/// Both a LAN and a link-local IPv4 address, as `NetworkManager` can give one
/// interface.
#[test]
fn an_ipv4_link_local_address_is_used_only_alone() {
    let automatic = stable(v4([169, 254, 3, 7]));
    for (addresses, used) in [
        (vec![automatic, stable(host(7))], host(7)),
        (vec![stable(host(7)), automatic, stable(host(9))], host(7)),
        (vec![automatic], automatic.ip()),
    ] {
        let link = multicast(addresses);
        assert_eq!(link.mdns_sources(), [used]);
        assert_eq!(link.listed(), [used]);
    }
}

#[test]
fn no_beacon_goes_by_mdns_where_no_address_may_be_listed() {
    // A stable IPv6 address alone: it asks, and says nothing of itself.
    let link = multicast(vec![stable(local()), stable(temporary(1))]);
    let mut d = on(link, 1);
    let all = said(&mut d, 0, 60_000);
    let only: Vec<_> = sorts(&all).into_iter().map(|(_, sort)| sort).collect();
    assert_eq!(only, [Sort::Query; 3]);
    assert_eq!(all[0].1.from, [local()]);
    let query = dns::query(&[asking(&Name::service(), dns::PTR)]);
    let heard = take(&mut d, 60_000, &from(temporary(9), &query));
    assert_eq!(heard, Err(Dropped::NoBeacon));
    assert_eq!(said(&mut d, 60_000, 63_000), []);
    // Link-local IPv6 alone, no multicast, or no folder: nothing at all.
    let mut deaf = home();
    deaf.multicast = false;
    for (link, n) in [
        (multicast(vec![stable(local())]), 1),
        (deaf, 1),
        (home(), 0),
    ] {
        assert_eq!(said(&mut on(link, n), 0, 60_000), []);
    }
}

#[test]
fn every_round_is_announced_twice_and_nothing_goes_twice_in_a_second() {
    let mut d = on(home(), 65);
    let said = said(&mut d, 0, 120_000);
    let announced = times(&said, Sort::Announcement);
    assert!(announced.len() >= 12, "{announced:?}");
    for pair in announced.as_chunks::<2>().0 {
        assert_eq!(pair[1], pair[0] + 1_000);
    }
    // Ten updates of the TXT record in any minute at most.
    let updates: Vec<u64> = announced.iter().copied().step_by(2).collect();
    assert!(updates.windows(2).all(|w| w[1] - w[0] >= 5_000));
    assert_eq!(times(&said, Sort::Query).len(), 3, "it asks at the start");
}

// What it answers.

#[test]
fn a_query_for_the_service_is_answered_20_to_120_ms_later_with_every_record() {
    let mut delays = BTreeSet::new();
    let (settled, end, announcement) = settled(home(), 1);
    for now in end + 1_000..end + 1_200 {
        let mut d = settled.clone();
        ask_ptr(&mut d, now);
        let answers = said(&mut d, now, now + 3_000);
        assert_eq!(answers.len(), 1);
        delays.insert(answers[0].0 - now);
        assert_eq!(answers[0].1.from, [host(7), local()]);
        // The PTR answers, and the latest beacon's other records go with it.
        let (_, answer) = decode(&answers[0].1.payload);
        let (_, whole) = decode(&announcement);
        assert_eq!(answer.answers, whole.answers[..1]);
        assert_eq!(answer.additional, whole.answers[1..]);
    }
    assert!(delays.iter().all(|d| (20..=120).contains(d)), "{delays:?}");
    assert!(delays.len() > 40, "drawn: {delays:?}");
}

#[test]
fn a_query_for_a_record_of_its_own_is_answered_at_once() {
    let (settled, end, announcement) = settled(home(), 1);
    let now = end + 1_000;
    let (_, whole) = decode(&announcement);
    let (instance, host) = names(&announcement);
    let service = Name::service();
    for (name, kind, answered) in [
        (&instance, dns::SRV, &[1][..]),
        (&instance, dns::TXT, &[2]),
        (&instance, dns::ANY, &[1, 2]),
        (&host, dns::A, &[3]),
        (&host, dns::AAAA, &[4]),
        (&host, dns::ANY, &[3, 4]),
        (&host, dns::PTR, &[]),
        (&instance, dns::PTR, &[]),
        (&service, dns::SRV, &[]),
        (&Name::instance(b"another"), dns::ANY, &[]),
    ] {
        let mut d = settled.clone();
        ask(&mut d, now, &[asking(name, kind)]);
        let said = said(&mut d, now, now + 3_000);
        if answered.is_empty() {
            assert_eq!(said, [], "{name:?} {kind}");
            continue;
        }
        assert_eq!(sorts(&said), [(now, Sort::Answer)], "{name:?} {kind}");
        let (_, answer) = decode(&said[0].1.payload);
        let expected: Vec<_> = answered.iter().map(|i| whole.answers[*i].clone()).collect();
        assert_eq!(answer.answers, expected);
        assert_eq!(answer.answers.len() + answer.additional.len(), 5);
    }
    // Asked for both, it waits as for the shared one.
    let mut d = settled.clone();
    let both = [asking(&instance, dns::TXT), asking(&service, dns::ANY)];
    ask(&mut d, now, &both);
    let said = said(&mut d, now, now + 3_000);
    assert!(said[0].0 >= now + 20, "{said:?}");
    let (_, answer) = decode(&said[0].1.payload);
    assert_eq!(answer.answers.len(), 2);
}

#[test]
fn answers_and_announcements_keep_a_second_between_them() {
    let (mut d, end, _) = settled(home(), 1);
    // Just after the second announcement: due at once, sent a second after it.
    let (instance, host_name) = {
        let (_, _, payload) = settled(home(), 1);
        names(&payload)
    };
    ask(&mut d, end + 1, &[asking(&instance, dns::SRV)]);
    // A later question joins the answer, and does not put it off.
    ask(&mut d, end + 900, &[asking(&host_name, dns::A)]);
    ask_ptr(&mut d, end + 950);
    let said = said(&mut d, end + 950, end + 5_000);
    assert_eq!(sorts(&said), [(end + 1_000, Sort::Answer)]);
    let (_, answer) = decode(&said[0].1.payload);
    let kinds: Vec<u16> = answer.answers.iter().map(|r| r.data.kind()).collect();
    assert_eq!(kinds, [dns::PTR, dns::SRV, dns::A]);
}

#[test]
fn a_question_for_a_unique_record_hastens_an_answer_that_waits() {
    let (mut d, end, payload) = settled(home(), 1);
    let now = end + 2_000;
    ask_ptr(&mut d, now);
    ask(&mut d, now + 1, &[asking(&names(&payload).0, dns::TXT)]);
    let said = said(&mut d, now + 1, now + 3_000);
    assert_eq!(sorts(&said), [(now + 1, Sort::Answer)]);
    assert_eq!(decode(&said[0].1.payload).1.answers.len(), 2);
}

#[test]
fn an_announcement_answers_what_was_asked() {
    // A question between the two announcements of a beacon.
    let mut d = on(home(), 1);
    let first = loop {
        let wake = u64::try_from(d.next_wake().unwrap().as_millis()).unwrap();
        let all = said(&mut d, wake, wake);
        if !times(&all, Sort::Announcement).is_empty() {
            break wake;
        }
    };
    ask_ptr(&mut d, first + 500);
    let said = said(&mut d, first + 500, first + 5_000);
    let records: Vec<_> = sorts(&said)
        .into_iter()
        .filter(|(_, sort)| *sort != Sort::Query)
        .collect();
    assert_eq!(records, [(first + 1_000, Sort::Announcement)]);
}

#[test]
fn an_answer_the_asker_knows_for_half_its_time_is_left_out() {
    let (settled, end, announcement) = settled(home(), 1);
    let now = end + 1_000;
    let (_, whole) = decode(&announcement);
    let (instance, _) = names(&announcement);
    for (position, kind) in [(0, dns::PTR), (1, dns::SRV), (2, dns::TXT)] {
        for (ttl, silent) in [(120, true), (60, true), (59, false), (0, false)] {
            let known = Record {
                ttl,
                ..whole.answers[position].clone()
            };
            let payload = listing(&asking(&known.name, kind), &known);
            let mut d = settled.clone();
            let heard = take(&mut d, now, &from(host(9), &payload));
            assert_eq!(heard, Err(Dropped::NoBeacon));
            let said = said(&mut d, now, now + 3_000);
            assert_eq!(said.is_empty(), silent, "{position} {ttl}");
        }
    }
    // Another's record of the same name is not it.
    let known = Record {
        data: Data::Ptr(Name::instance(b"another")),
        ..whole.answers[0].clone()
    };
    let payload = listing(&asking(&Name::service(), dns::PTR), &known);
    let mut d = settled.clone();
    let _heard = take(&mut d, now, &from(host(9), &payload));
    assert_eq!(said(&mut d, now, now + 3_000).len(), 1);
    // One known, another not: the known one still goes along.
    let payload = listing(&asking(&instance, dns::ANY), &whole.answers[1]);
    let mut d = settled.clone();
    let _heard = take(&mut d, now, &from(host(9), &payload));
    let said = said(&mut d, now, now + 3_000);
    let (_, answer) = decode(&said[0].1.payload);
    assert_eq!(answer.answers, whole.answers[2..3]);
    assert_eq!(answer.additional.len(), 4);
}

#[test]
fn a_query_that_fails_the_first_steps_is_not_answered() {
    let (settled, end, _) = settled(home(), 1);
    let now = end + 1_000;
    let payload = dns::query(&[asking(&Name::service(), dns::PTR)]);
    let good = from(host(9), &payload);
    let legacy = Via::Mdns { port: 5_354 };
    for (bad, dropped) in [
        (
            Datagram {
                via: legacy,
                ..good
            },
            Dropped::Datagram,
        ),
        (
            Datagram {
                destination: host(7),
                ..good
            },
            Dropped::Datagram,
        ),
        (
            Datagram {
                destination: MDNS_GROUP_V6.into(),
                source: temporary(7),
                ..good
            },
            Dropped::OwnAddress,
        ),
        (
            Datagram {
                source: v4([10, 0, 0, 9]),
                ..good
            },
            Dropped::Source,
        ),
        (
            Datagram {
                hop_limit: Some(254),
                ..good
            },
            Dropped::Source,
        ),
        (
            Datagram {
                hop_limit: None,
                ..good
            },
            Dropped::Source,
        ),
        (
            Datagram {
                interface: 2,
                ..good
            },
            Dropped::Datagram,
        ),
    ] {
        let mut d = settled.clone();
        assert_eq!(take(&mut d, now, &bad), Err(dropped), "{bad:?}");
        assert_eq!(said(&mut d, now, now + 3_000), [], "{bad:?}");
        assert_eq!(d.dropped(dropped), 1);
    }
    // One that asks for a unicast answer is answered to the group.
    let mut unicast = payload.clone();
    let class = unicast.len() - 2;
    unicast[class] = 0x80;
    let mut d = settled.clone();
    let _heard = take(&mut d, now, &from(host(9), &unicast));
    assert_eq!(said(&mut d, now, now + 3_000).len(), 1);
}

#[test]
fn nothing_is_answered_while_the_names_are_probed() {
    // A seed whose first beacon is made while the names are still probed.
    let mut found = false;
    for seed in 0..40 {
        let mut d = Discovery::new([1; 32], ports());
        d.set_folders(at(0), folders(1), &mut seeded(seed));
        d.link_changed(at(0), LAN, home(), &mut seeded(seed));
        let mut all = Vec::new();
        for now in (0..3_000).step_by(10) {
            all.extend(run(&mut d, now, now + 9));
            ask_ptr(&mut d, now + 9);
        }
        let position = |wanted: &dyn Fn(&Actions) -> bool| {
            all.iter().position(|(_, actions)| wanted(actions)).unwrap()
        };
        let has =
            |a: &Actions, wanted: Sort| a.multicast.iter().any(|m| sort(&m.payload) == wanted);
        let probes = all.iter().filter(|(_, a)| has(a, Sort::Probe));
        let last_probe = probes.map(|(at, _)| *at).max().unwrap();
        let beacon = position(&|a| !a.announce.is_empty());
        found |= all[beacon].0 < last_probe;
        let answer = |a: &Actions| has(a, Sort::Answer) || has(a, Sort::Announcement);
        let first = position(&answer);
        assert!(all[first].0 >= last_probe + 250, "{seed}");
        assert!(has(&all[first].1, Sort::Announcement), "{seed}");
    }
    assert!(found);
}

#[test]
fn a_folder_turned_off_is_in_no_answer_nor_announcement() {
    let (settled, end, _) = settled(home(), 2);
    let now = end + 1_000;
    let changes: [fn(&mut Discovery, Now); 2] = [
        |d, now| d.set_folders(now, folders(1), &mut seeded(3)),
        |d, now| d.set_ports(now, ports(), &mut seeded(3)),
    ];
    for change in changes {
        let mut d = settled.clone();
        ask_ptr(&mut d, now);
        change(&mut d, at(now));
        ask_ptr(&mut d, now + 1);
        let actions = run(&mut d, now + 1, now + 10_000);
        let round = actions.iter().find(|(_, a)| !a.announce.is_empty());
        let first = actions.iter().find(|(_, a)| !a.multicast.is_empty());
        let (round, first) = (round.unwrap(), first.unwrap());
        assert_eq!(round.0, first.0, "nothing before the next beacon");
        assert_eq!(sort(&first.1.multicast[0].payload), Sort::Announcement);
    }
    // The ports unchanged change nothing.
    let mut d = settled.clone();
    d.set_ports(at(now), Ports::new(0x1234, 5).unwrap(), &mut seeded(3));
    ask_ptr(&mut d, now);
    assert_eq!(said(&mut d, now, now + 3_000).len(), 1);
}

// Its names.

#[test]
fn a_probe_conflict_draws_new_names_and_waits_a_second() {
    let mut d = on(home(), 1);
    let probe = said(&mut d, 0, 400);
    let (instance, host_name) = probed(&last(&probe, Sort::Probe));
    let taken = |name: &Name| {
        dns::response(
            &[&Record {
                name: name.clone(),
                ttl: 120,
                data: Data::A(Ipv4Addr::new(192, 168, 1, 9)),
            }],
            &[],
        )
    };
    // Another's name, and its own from off the link, change nothing.
    let mut same = d.clone();
    let other = taken(&Name::host(b"another"));
    assert_eq!(
        take(&mut same, 401, &from(host(9), &other)),
        Err(Dropped::NoBeacon)
    );
    let ours = taken(&host_name);
    let far = from(v4([10, 0, 0, 9]), &ours);
    assert_eq!(take(&mut same, 401, &far), Err(Dropped::Source));
    // Nor does a question for them.
    ask(&mut same, 401, &[asking(&host_name, dns::ANY)]);
    let after = said(&mut same, 401, 5_000);
    assert_eq!(names(&last(&after, Sort::Announcement)).1, host_name);

    // Between two probes, and in the wait after the last.
    let third = times(&said(&mut d.clone(), 401, 1_000), Sort::Probe);
    let third = *third.last().unwrap();
    for (name, now) in [
        (&instance, 401),
        (&host_name, 401),
        (&host_name, third + 249),
    ] {
        let mut d = d.clone();
        let _probes = said(&mut d, 401, now);
        let heard = take(&mut d, now, &from(host(9), &taken(name)));
        assert_eq!(heard, Err(Dropped::NoBeacon));
        let after = said(&mut d, now, 5_000);
        let again = [now + 1_000, now + 1_250, now + 1_500];
        assert_eq!(times(&after, Sort::Probe), again);
        assert!(times(&after, Sort::Announcement)[0] >= now + 1_750);
        let new = names(&last(&after, Sort::Announcement));
        assert!(new.0 != instance && new.1 != host_name);
        assert_eq!(times(&after, Sort::Goodbye), [0u64; 0]);
    }
}

#[test]
fn a_conflict_after_the_probes_changes_nothing() {
    let (mut d, end, payload) = settled(home(), 1);
    // Another device repeats the whole announcement.
    let heard = take(&mut d, end, &from(host(9), &payload));
    assert_eq!(heard, Err(Dropped::Own));
    let next = said(&mut d, end + 1, end + 40_000);
    assert_eq!(times(&next, Sort::Probe), [0u64; 0]);
    assert_eq!(names(&last(&next, Sort::Announcement)), names(&payload));
}

/// The goodbye takes back every record of `announcement`, without its beacon.
fn takes_back(goodbye: &[u8], announcement: &[u8]) {
    assert_eq!(names(goodbye), names(announcement));
    let (_, back) = decode(goodbye);
    let (_, announced) = decode(announcement);
    let kinds = |m: &Message<'_>| m.answers.iter().map(|r| r.data.kind()).collect::<Vec<_>>();
    assert_eq!(kinds(&back), kinds(&announced));
    assert!(back.answers.iter().all(|r| r.ttl == 0));
    assert_eq!(back.answers[2].data, Data::Txt(&[0]));
    assert_eq!(back.answers[3..].len(), announced.answers[3..].len());
}

#[test]
fn an_address_change_within_the_network_takes_the_old_names_back() {
    let (mut d, end, old) = settled(home(), 1);
    let mut link = home();
    link.addresses[0] = stable(host(17));
    // Another network beside the ones it was in.
    link.addresses.push(stable(v4([10, 1, 1, 1])));
    d.link_changed(at(end + 100), LAN, link, &mut seeded(4));
    assert_eq!(d.next_wake(), Some(Duration::ZERO));
    let said = said(&mut d, end + 100, end + 9_000);
    assert_eq!(sorts(&said)[0], (end + 100, Sort::Goodbye));
    assert_eq!(times(&said, Sort::Goodbye).len(), 1);
    assert_eq!(said[0].1.from, [host(17), local()]);
    takes_back(&said[0].1.payload, &old);
    let new = names(&last(&said, Sort::Announcement));
    assert!(new.0 != names(&old).0 && new.1 != names(&old).1);
    assert_eq!(times(&said, Sort::Probe).len(), 3);
    assert_eq!(times(&said, Sort::Query).len(), 3);
}

#[test]
fn no_goodbye_ties_two_networks() {
    let moved = |addresses: Vec<IpAddr>| multicast(addresses.into_iter().map(stable).collect());
    let elsewhere = v4([10, 1, 1, 7]);
    let zeroconf = v4([169, 254, 3, 7]);
    for (before, after, goodbye) in [
        (moved(vec![host(7)]), moved(vec![elsewhere]), false),
        (moved(vec![host(7)]), moved(vec![host(8)]), true),
        // One of its two networks is gone.
        (moved(vec![host(7), elsewhere]), moved(vec![host(7)]), false),
        // It had only an address that is the same on every network.
        (moved(vec![zeroconf]), moved(vec![zeroconf, host(7)]), false),
        (moved(vec![host(7), local()]), moved(vec![host(8)]), true),
        (
            multicast(vec![stable(host(7)), stable(ip("2001:db8::7"))]),
            multicast(vec![stable(host(7)), stable(ip("2001:db8::8"))]),
            true,
        ),
        // Another prefix of the same length, and the same bits at another.
        (
            home(),
            multicast(vec![stable(host(7)), stable(ip("2001:db8:0:2::7"))]),
            false,
        ),
        (
            moved(vec![host(7)]),
            multicast(vec![LinkAddress::new(host(7), 25).unwrap()]),
            false,
        ),
        // Nothing to send from any more.
        (moved(vec![host(7)]), moved(vec![local()]), false),
    ] {
        let (mut d, end, _) = settled(before.clone(), 1);
        d.link_changed(at(end), LAN, after.clone(), &mut seeded(4));
        let said = said(&mut d, end, end + 9_000);
        let goodbyes = times(&said, Sort::Goodbye).len();
        assert_eq!(goodbyes, usize::from(goodbye), "{before:?} {after:?}");
    }
    // The link went down between, though the address is the same.
    let (mut d, end, old) = settled(home(), 1);
    d.link_down(LAN);
    assert_eq!(said(&mut d, end, end + 60_000), []);
    d.link_changed(at(end + 60_000), LAN, home(), &mut seeded(4));
    let said = said(&mut d, end + 60_000, end + 69_000);
    assert_eq!(times(&said, Sort::Goodbye), [0u64; 0]);
    assert_ne!(names(&last(&said, Sort::Announcement)), names(&old));
}

#[test]
fn a_goodbye_still_to_go_is_dropped_when_the_network_may_be_another() {
    let elsewhere = multicast(vec![stable(v4([10, 1, 1, 7]))]);
    // The service stopped, or the address changed within the network, just
    // before.
    for stopped in [true, false] {
        for after in [elsewhere.clone(), Link::default()] {
            let (mut d, end, _) = settled(home(), 1);
            if stopped {
                d.set_folders(at(end), folders(0), &mut seeded(4));
            } else {
                d.link_changed(at(end), LAN, home(), &mut seeded(4));
            }
            d.link_changed(at(end), LAN, after, &mut seeded(5));
            let said = said(&mut d, end, end + 9_000);
            assert_eq!(times(&said, Sort::Goodbye), [0u64; 0], "{stopped}");
        }
    }
}

#[test]
fn a_goodbye_still_to_go_is_dropped_with_the_link() {
    let (mut d, end, _) = settled(home(), 1);
    d.link_changed(at(end), 2, home(), &mut seeded(4));
    let _announced = said(&mut d, end, end + 5_000);
    d.set_folders(at(end + 5_000), folders(0), &mut seeded(4));
    d.link_down(LAN);
    let said = said(&mut d, end + 5_000, end + 9_000);
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].1.interface, 2);
}

#[test]
fn a_goodbye_still_to_go_is_dropped_when_the_caller_is_in_doubt() {
    let (mut d, end, _) = settled(home(), 1);
    d.set_folders(at(end), folders(0), &mut seeded(4));
    d.forget_goodbyes();
    assert_eq!(said(&mut d, end, end + 9_000), []);
}

#[test]
fn the_last_folder_turned_off_takes_the_names_back() {
    let (mut d, end, old) = settled(home(), 1);
    d.set_folders(at(end + 1), folders(0), &mut seeded(4));
    let all = said(&mut d, end + 1, end + 60_000);
    assert_eq!(sorts(&all), [(end + 1, Sort::Goodbye)]);
    takes_back(&all[0].1.payload, &old);
    assert_eq!(all[0].1.from, [host(7), local()]);
    // On again: other names, probed.
    let later = end + 60_000;
    d.set_folders(at(later), folders(1), &mut seeded(5));
    let again = said(&mut d, later, later + 5_000);
    assert_eq!(times(&again, Sort::Probe).len(), 3);
    assert_ne!(names(&last(&again, Sort::Announcement)), names(&old));
    // Names never announced are not taken back.
    let mut d = on(home(), 1);
    let _probes = said(&mut d, 0, 300);
    d.set_folders(at(300), folders(0), &mut seeded(4));
    assert_eq!(said(&mut d, 300, 9_000), []);
}

// What it hears.

/// The records of a neighbour whose beacon names folder 0.
struct Neighbour {
    strings: Vec<u8>,
    addresses: Vec<IpAddr>,
}

impl Neighbour {
    fn new(addresses: &[IpAddr]) -> Self {
        let beacon = Beacon::decode(&beacon(&[folder(0)], 5)).unwrap();
        Self {
            strings: dns::txt_data(&beacon.txt_strings()),
            addresses: addresses.to_vec(),
        }
    }

    fn records(&self) -> Vec<Record<'_>> {
        let (instance, name) = (Name::instance(b"theirs"), Name::host(b"their-host"));
        let record = |name: &Name, data| Record {
            name: name.clone(),
            ttl: 120,
            data,
        };
        let srv = Data::Srv {
            port: 0,
            host: name.clone(),
        };
        let mut out = vec![
            record(&Name::service(), Data::Ptr(instance.clone())),
            record(&instance, srv),
            record(&instance, Data::Txt(&self.strings)),
        ];
        out.extend(self.addresses.iter().map(|ip| {
            let data = match ip {
                IpAddr::V4(ip) => Data::A(*ip),
                IpAddr::V6(ip) => Data::Aaaa(*ip),
            };
            record(&name, data)
        }));
        out
    }

    /// The response, its first record alone in the Answer section.
    fn response(&self) -> Vec<u8> {
        encode(&self.records())
    }
}

fn encode(records: &[Record<'_>]) -> Vec<u8> {
    let all: Vec<_> = records.iter().collect();
    let (answers, additional) = all.split_at(1.min(all.len()));
    dns::response(answers, additional)
}

/// A device in the home network whose own rounds are out of the way.
fn listening() -> (Discovery, u64) {
    let (d, end, _) = settled(home(), 1);
    (d, end + 2_000)
}

/// The addresses dialed for `payload` from `source`.
fn dialed(source: IpAddr, payload: &[u8]) -> Result<Vec<IpAddr>, Dropped> {
    let (mut d, now) = listening();
    take(&mut d, now, &from(source, payload))?;
    let dials = dials(&mut d, now, now + 5_000);
    Ok(dials.into_iter().map(|(_, dial)| dial.address).collect())
}

#[test]
fn a_beacon_from_a_routable_source_is_dialed_there() {
    let payload = Neighbour::new(&[host(99), temporary(9)]).response();
    assert_eq!(dialed(host(9), &payload), Ok(vec![host(9)]));
    assert_eq!(dialed(temporary(8), &payload), Ok(vec![temporary(8)]));
    let bare = Neighbour::new(&[]).response();
    assert_eq!(dialed(host(9), &bare), Ok(vec![host(9)]));
}

#[test]
fn a_beacon_from_a_link_local_source_is_dialed_at_the_addresses_it_lists() {
    let theirs = ip("fe80::9");
    let list = |addresses: &[IpAddr]| dialed(theirs, &Neighbour::new(addresses).response());
    let sorted =
        |addresses: &[IpAddr]| list(addresses).map(|all| all.into_iter().collect::<BTreeSet<_>>());
    assert_eq!(list(&[host(9)]), Ok(vec![host(9)]));
    // The first IPv4 address and the first two of IPv6 that are on the link,
    // link-local, off-link and own ones apart.
    let far = v4([10, 0, 0, 9]);
    let listed = [
        far,
        host(7),
        ip("fe80::a"),
        ip("2001:db8:0:2::1"),
        host(9),
        host(10),
        temporary(1),
        temporary(2),
        temporary(3),
    ];
    let expected = [host(9), temporary(1), temporary(2)];
    assert_eq!(sorted(&listed), Ok(expected.into()));
    for none in [&[][..], &[far], &[ip("fe80::a")]] {
        assert_eq!(list(none), Err(Dropped::Form));
    }
    // Neither records of another host, nor those taken back, nor an SRV of
    // another instance.
    let neighbour = Neighbour::new(&[host(9)]);
    for (position, change) in [(3, Name::host(b"x")), (1, Name::instance(b"x"))] {
        let mut records = neighbour.records();
        records[position].name = change;
        assert_eq!(dialed(theirs, &encode(&records)), Err(Dropped::Form));
    }
    for position in [1, 3] {
        let mut records = neighbour.records();
        records[position].ttl = 0;
        assert_eq!(dialed(theirs, &encode(&records)), Err(Dropped::Form));
    }
}

#[test]
fn a_response_dropped_for_its_form_is_not_remembered() {
    let (mut d, now) = listening();
    let alone = Neighbour::new(&[]).response();
    let heard = take(&mut d, now, &from(ip("fe80::9"), &alone));
    assert_eq!(heard, Err(Dropped::Form));
    let whole = Neighbour::new(&[host(9)]).response();
    assert_eq!(take(&mut d, now, &from(host(9), &whole)), Ok(None));
    assert_eq!(dials(&mut d, now, now + 5_000).len(), 1);
}

#[test]
fn the_same_beacon_by_the_other_carrier_is_a_copy() {
    let mut link = home();
    link.broadcast = true;
    let bytes = beacon(&[folder(0)], 5);
    let response = Neighbour::new(&[host(9)]).response();
    let broadcast = datagram(host(9), &bytes);
    let over_v6 = from(ip("fe80::9"), &response);
    for (first, second) in [(over_v6, broadcast), (broadcast, over_v6)] {
        let (mut d, end, _) = settled(link.clone(), 1);
        let now = end + 2_000;
        assert_eq!(take(&mut d, now, &first), Ok(None));
        assert_eq!(take(&mut d, now, &second), Err(Dropped::Copy));
        let dials = dials(&mut d, now, now + 5_000);
        assert_eq!(dials.len(), 1);
        assert_eq!(dials[0].1.address, host(9));
    }
    // From an address it does not name, it is a replay.
    let (mut d, now) = listening();
    assert_eq!(take(&mut d, now, &over_v6), Ok(None));
    let replay = from(host(10), &response);
    let heard = take(&mut d, now, &replay);
    assert_eq!(heard, Err(Dropped::Copy), "it names the first address");
    let bare = Neighbour::new(&[]).response();
    let heard = take(&mut d, now, &from(host(10), &bare));
    assert_eq!(heard, Err(Dropped::Replay));
}

#[test]
fn a_message_without_exactly_one_beacon_is_dropped() {
    let neighbour = Neighbour::new(&[host(9)]);
    let with = |change: &dyn Fn(&mut Vec<Record<'_>>)| {
        let mut records = neighbour.records();
        change(&mut records);
        dialed(host(9), &encode(&records))
    };
    assert_eq!(with(&|_| {}), Ok(vec![host(9)]));
    assert_eq!(with(&|r| r[2].ttl = 0), Err(Dropped::NoBeacon), "a goodbye");
    assert_eq!(
        with(&|r| r[2].name = Name::host(b"x")),
        Err(Dropped::NoBeacon)
    );
    assert_eq!(with(&|r| drop(r.remove(2))), Err(Dropped::NoBeacon));
    assert_eq!(with(&|r| r.push(r[2].clone())), Err(Dropped::Form));
    for strings in [
        &b""[..],
        b"\0",
        b"\x04b0=x",
        b"\x05b0=",
        b"\x01x\x01x\x01x\x01x\x01x\x01x",
    ] {
        let heard = with(&|r| r[2].data = Data::Txt(strings));
        assert_eq!(heard, Err(Dropped::Form), "{strings:?}");
    }
    // Two in the Authority section and one in a query are none.
    let mut query = neighbour.response();
    query[2] = 0;
    assert_eq!(dialed(host(9), &query), Err(Dropped::NoBeacon));
    let mut authority = neighbour.response();
    authority.swap(11, 9);
    assert_eq!(dialed(host(9), &authority), Err(Dropped::NoBeacon));
    // Bytes left over, and a header alone cut short.
    let mut long = neighbour.response();
    long.push(0);
    assert_eq!(dialed(host(9), &long), Err(Dropped::Form));
    assert_eq!(dialed(host(9), &long[..11]), Err(Dropped::Datagram));
}

#[test]
fn a_packet_of_9_000_bytes_is_read_and_one_of_9_001_is_not() {
    for (source, headers) in [(host(9), 28), (temporary(9), 48)] {
        for (packet, dropped) in [(9_000, Dropped::Form), (9_001, Dropped::Datagram)] {
            let mut payload = Neighbour::new(&[]).response();
            payload.resize(packet - headers, 0);
            assert_eq!(dialed(source, &payload), Err(dropped), "{packet}");
        }
    }
}

#[test]
fn nothing_is_heard_with_no_folder_or_on_an_interface_without_mdns() {
    let payload = Neighbour::new(&[]).response();
    let mut d = on(home(), 0);
    let heard = take(&mut d, 0, &from(host(9), &payload));
    assert_eq!(heard, Err(Dropped::Stopped));
    let mut link = home();
    link.multicast = false;
    let mut d = on(link, 1);
    let heard = take(&mut d, 0, &from(host(9), &payload));
    assert_eq!(heard, Err(Dropped::Datagram));
    // Nor is a broadcast where the interface takes none.
    let mut d = on(home(), 1);
    let bytes = beacon(&[folder(0)], 5);
    let heard = take(&mut d, 0, &datagram(host(9), &bytes));
    assert_eq!(heard, Err(Dropped::Datagram));
}

#[test]
fn a_flood_of_questions_gets_one_answer_a_second() {
    let (mut d, end, _) = settled(home(), 1);
    let mut answers = 0;
    for now in end..end + 5_000 {
        ask_ptr(&mut d, now);
        answers += said(&mut d, now, now).len();
    }
    assert!((4..=6).contains(&answers), "{answers}");
}
