// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The mDNS carrier in the service: which groups it joins and when, what it
//! hears there, and its goodbyes.

use std::net::Ipv6Addr;

use licketysync_protocol::lan::{MDNS_GROUP_V4, MDNS_GROUP_V6, MDNS_PORT};

use super::*;

/// The link-local addresses of [`OURS`]'s and [`THEIRS`]' interfaces.
const OURS_V6: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 7);
const THEIRS_V6: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 9);

/// Long enough to probe and announce.
const SETTLED: Duration = Duration::from_secs(6);

/// The [`LAN`], with multicast; and broadcast, if `broadcast`.
fn both_families(broadcast: bool) -> Interface {
    let kind = Kind::Link {
        broadcast,
        multicast: true,
    };
    let mut lan = interface(LAN, kind, OURS);
    lan.addresses.push(Address {
        ip: OURS_V6.into(),
        prefix_len: 64,
        temporary: false,
    });
    lan
}

/// The service on that interface alone, wanting folder 1.
fn started(broadcast: bool) -> (Fake, Behaviour) {
    let fake = Fake::new();
    fake.world(|w| w.interfaces = vec![both_families(broadcast)]);
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    (fake, lan)
}

fn both() -> Vec<IpAddr> {
    vec![OURS.into(), OURS_V6.into()]
}

fn is_response(payload: &[u8]) -> bool {
    payload[2] & 0x80 != 0
}

/// The first announcement of [`PEER`], a device at [`THEIRS`] that names folder
/// 1.
fn announcement() -> Vec<u8> {
    let now = |millis| Now {
        monotonic: Duration::from_millis(millis),
        unix_seconds: UNIX,
    };
    let mut random = random(1);
    let mut theirs = Discovery::new(PEER, Ports::new(5_000, 0).unwrap());
    theirs.set_folders(now(0), folders(&[1]), &mut *random);
    let link = Link {
        addresses: vec![
            LinkAddress::new(THEIRS.into(), 24).unwrap(),
            LinkAddress::new(THEIRS_V6.into(), 64).unwrap(),
        ],
        broadcast: false,
        multicast: true,
    };
    theirs.link_changed(now(0), 1, link, &mut *random);
    let messages = (0..5_000)
        .step_by(10)
        .flat_map(|at| theirs.poll(now(at), &mut *random).multicast);
    let mut payloads = messages.map(|message| message.payload);
    payloads.find(|payload| is_response(payload)).unwrap()
}

#[tokio::test(start_paused = true)]
async fn it_joins_both_groups_once_then_probes_and_announces_from_both_addresses() {
    let (fake, mut lan) = started(false);
    let out = told(&during(&mut lan, SETTLED).await);
    assert_eq!(out[0], "started");
    assert!(out[1..].iter().all(|told| told == "multicast 2"), "{out:?}");
    fake.world(|w| {
        assert_eq!(w.joins, [(LAN, both())]);
        assert!(w.sent.is_empty(), "no broadcast");
        for from in both() {
            let all = w.multicast.iter().filter(|(_, by, _)| *by == from);
            let responses: Vec<bool> = all.map(|(.., payload)| is_response(payload)).collect();
            assert!(!responses[0], "a probe comes first");
            assert_eq!(responses.iter().filter(|r| **r).count(), 2, "{from}");
        }
    });
}

#[tokio::test(start_paused = true)]
async fn an_announcement_in_either_group_is_heard_and_dialed() {
    let cases: [(IpAddr, IpAddr); 2] = [
        (THEIRS.into(), MDNS_GROUP_V4.into()),
        (THEIRS_V6.into(), MDNS_GROUP_V6.into()),
    ];
    for (source, destination) in cases {
        let (fake, mut lan) = started(false);
        during(&mut lan, SETTLED).await;
        let payload = announcement();
        let received = Received {
            via: Via::Mdns { port: MDNS_PORT },
            interface: LAN,
            source,
            destination,
            hop_limit: 255,
            len: payload.len(),
        };
        // By the other carrier's socket it is no beacon.
        let by_broadcast = Received {
            via: Via::Broadcast,
            ..received
        };
        fake.fetches(Ok(Some((by_broadcast, payload.clone()))));
        during(&mut lan, Duration::from_millis(1)).await;
        assert_eq!(lan.dropped(Dropped::Datagram), 1);
        fake.fetches(Ok(Some((received, payload))));
        let out = during(&mut lan, Duration::from_secs(5)).await;
        let heard = out.iter().any(|output| {
            matches!(
                output,
                ToSwarm::GenerateEvent(Event::Heard { via: Via::Mdns { .. }, source: from, .. })
                    if *from == source
            )
        });
        assert!(heard, "{source}: {out:?}");
        assert!(told(&out).contains(&"dialing Quic 5000".to_owned()));
        let checked = fake.world(|w| w.checked[0].address);
        assert_eq!(checked, IpAddr::from(THEIRS), "the address it lists");
    }
}

/// TM-25: turning the last folder off takes the names back before the sockets
/// close.
#[tokio::test(start_paused = true)]
async fn tm_25_the_service_says_goodbye_before_it_stops() {
    let (fake, mut lan) = started(true);
    during(&mut lan, SETTLED).await;
    fake.world(|w| w.multicast.clear());
    lan.set_folders(folders(&[]));
    let out = during(&mut lan, MINUTE).await;
    assert_eq!(told(&out), ["multicast 2", "stopped"]);
    fake.world(|w| {
        let from: Vec<IpAddr> = w.multicast.iter().map(|(_, from, _)| *from).collect();
        assert_eq!(from, both());
        assert!(w.multicast.iter().all(|(.., payload)| is_response(payload)));
        assert_eq!(w.open, 0);
    });
}

/// TM-31: a goodbye names what the last network was told, so another one does
/// not hear it.
#[tokio::test(start_paused = true)]
async fn tm_31_no_goodbye_goes_to_a_network_joined_since() {
    for how in [
        "a sleep",
        "an event",
        "a count",
        "an address",
        "no reports",
        "no counts",
        "no reading",
    ] {
        let (fake, mut lan) = started(false);
        fake.world(|w| w.counts = BTreeMap::from([(LAN, 1)]));
        during(&mut lan, SETTLED).await;
        fake.world(|w| w.multicast.clear());
        match how {
            "a sleep" => fake.world(|w| w.asleep = SLEPT),
            "a count" => fake.world(|w| w.counts = BTreeMap::from([(LAN, 3)])),
            "no counts" => fake.world(|w| w.counts_silent = true),
            "an event" => fake.reports(Ok(Seen::Change { down: Some(LAN) })),
            "an address" => fake.world(|w| {
                w.interfaces[0].addresses[0].ip = Ipv4Addr::new(10, 0, 0, 7).into();
            }),
            "no reports" => {
                fake.world(|w| w.links_fail = true);
                fake.reports(Err(io::ErrorKind::BrokenPipe.into()));
            }
            _ => fake.world(|w| w.listing_fails = true),
        }
        lan.set_folders(folders(&[]));
        let mut out = told(&during(&mut lan, MINUTE).await);
        out.retain(|told| !told.starts_with("trouble"));
        assert_eq!(out, ["stopped"], "{how}");
        assert!(fake.world(|w| w.multicast.is_empty()), "{how}");
    }
}

/// TM-31: nor does another network with the same prefix hear the old names when
/// the device's address there is another.
#[tokio::test(start_paused = true)]
async fn tm_31_an_address_change_says_goodbye_only_where_the_network_is_the_same() {
    for (how, says) in [
        ("nothing else", true),
        ("a count", false),
        ("no reports", false),
        ("no counts", false),
    ] {
        let (fake, mut lan) = started(false);
        fake.world(|w| w.counts = BTreeMap::from([(LAN, 1)]));
        during(&mut lan, SETTLED).await;
        if how == "no reports" {
            fake.world(|w| w.links_fail = true);
            fake.reports(Err(io::ErrorKind::BrokenPipe.into()));
            during(&mut lan, Duration::from_millis(1)).await;
        }
        fake.world(|w| {
            w.multicast.clear();
            w.interfaces[0].addresses[0].ip = Ipv4Addr::new(192, 168, 1, 17).into();
            match how {
                "a count" => w.counts = BTreeMap::from([(LAN, 3)]),
                "no counts" => w.counts_silent = true,
                _ => {}
            }
        });
        during(&mut lan, INTERFACE_INTERVAL + SETTLED).await;
        fake.world(|w| {
            // Else a probe or a query is first.
            assert_eq!(is_response(&w.multicast[0].2), says, "{how}");
            assert!(w.multicast.iter().any(|(.., p)| !is_response(p)), "{how}");
        });
    }
}

/// TM-31: nor when the reports come back in the turn that finds the address.
#[tokio::test(start_paused = true)]
async fn tm_31_reports_opened_again_do_not_vouch_for_the_time_before() {
    let (fake, mut lan) = started(false);
    during(&mut lan, SETTLED).await;
    fake.world(|w| w.links_fail = true);
    fake.reports(Err(io::ErrorKind::BrokenPipe.into()));
    during(&mut lan, RETRY / 2).await;
    fake.world(|w| {
        w.links_fail = false;
        w.multicast.clear();
        w.interfaces[0].addresses[0].ip = Ipv4Addr::new(192, 168, 1, 17).into();
    });
    // One turn is late for both.
    tokio::time::advance(RETRY * 6 / 10).await;
    during(&mut lan, SETTLED).await;
    fake.world(|w| {
        assert_eq!(w.links_opened, 2);
        assert!(!is_response(&w.multicast[0].2), "a goodbye");
    });
}

/// TM-31: the links' answer decides, though it comes turns later, and though a
/// folder is on again by the next turn.
#[tokio::test(start_paused = true)]
async fn tm_31_a_goodbye_waits_for_the_links_answer() {
    for back in [false, true] {
        for (count, says) in [(1, true), (3, false)] {
            let (fake, mut lan) = started(false);
            fake.world(|w| w.counts = BTreeMap::from([(LAN, 1)]));
            during(&mut lan, SETTLED).await;
            fake.world(|w| {
                w.multicast.clear();
                w.counts_silent = true;
            });
            lan.set_folders(folders(&[]));
            if back {
                lan.set_folders(folders(&[1]));
            }
            during(&mut lan, ANSWER / 2).await;
            assert!(fake.world(|w| w.multicast.is_empty()));
            fake.world(|w| w.counts_silent = false);
            fake.reports(Ok(Seen::Counts(BTreeMap::from([(LAN, count)]))));
            during(&mut lan, Duration::from_millis(1)).await;
            let goodbye = fake.world(|w| w.multicast.iter().any(|(.., p)| is_response(p)));
            assert_eq!(goodbye, says, "{back} {count}");
        }
    }
}

/// The time a busy system takes to list the interfaces and to take the question
/// is not counted against the links' answer, nor is an earlier question's.
#[tokio::test(start_paused = true)]
async fn a_goodbye_is_not_lost_to_a_slow_system() {
    let slow = ANSWER * 2;
    let none = Duration::ZERO;
    for (listing, asking, earlier) in [(slow, none, false), (none, slow, false), (none, none, true)]
    {
        let (fake, mut lan) = started(false);
        fake.world(|w| w.counts = BTreeMap::from([(LAN, 1)]));
        during(&mut lan, SETTLED).await;
        fake.world(|w| w.counts_silent = true);
        if earlier {
            fake.reports(Ok(Seen::Change { down: None }));
            during(&mut lan, ANSWER * 3 / 4).await;
        }
        fake.world(|w| {
            w.multicast.clear();
            (w.listing_takes, w.asking_takes) = (listing, asking);
        });
        lan.set_folders(folders(&[]));
        let out = told(&during(&mut lan, ANSWER / 2).await);
        assert!(out.is_empty(), "{listing:?} {asking:?} {earlier}: {out:?}");
        fake.reports(Ok(Seen::Counts(BTreeMap::from([(LAN, 1)]))));
        let out = told(&during(&mut lan, Duration::from_millis(1)).await);
        assert_eq!(out, ["multicast 2", "stopped"]);
    }
}

/// TM-31: counts that come when the time is up may be from before the device
/// changed networks, so no goodbye goes on them, though they are the same.
#[tokio::test(start_paused = true)]
async fn tm_31_no_goodbye_goes_on_a_late_answer() {
    // Also where the turn that asks ends on many other reports.
    for (after, reports, says) in [
        (ANSWER / 2, 0, true),
        (ANSWER / 2, MAX_PER_WAKE, true),
        (ANSWER, 0, false),
        (ANSWER, MAX_PER_WAKE, false),
        (ANSWER * 5, 0, false),
    ] {
        let (fake, mut lan) = started(false);
        fake.world(|w| w.counts = BTreeMap::from([(LAN, 1)]));
        during(&mut lan, SETTLED).await;
        fake.world(|w| {
            w.multicast.clear();
            w.counts_silent = true;
        });
        for _ in 0..reports {
            fake.reports(Ok(Seen::Change { down: None }));
        }
        lan.set_folders(folders(&[]));
        poll_fn(|cx| {
            assert!(lan.poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        // The service has no turn meanwhile.
        tokio::time::advance(after).await;
        fake.reports(Ok(Seen::Counts(BTreeMap::from([(LAN, 1)]))));
        let out = told(&during(&mut lan, Duration::from_millis(1)).await);
        assert_eq!(out.last().unwrap(), "stopped");
        let goodbye = fake.world(|w| w.multicast.iter().any(|(.., p)| is_response(p)));
        assert_eq!(goodbye, says, "{after:?} {reports}");
    }
}

/// Links that keep changing while no answer comes hold nothing back for longer.
#[tokio::test(start_paused = true)]
async fn a_question_asked_again_does_not_extend_the_wait() {
    let (fake, mut lan) = started(false);
    during(&mut lan, SETTLED).await;
    fake.world(|w| {
        w.counts_silent = true;
        w.sent.clear();
        w.multicast.clear();
    });
    // Longer than between two beacons.
    let mut looks = 0;
    while fake.world(|w| w.sent.is_empty() && w.multicast.is_empty()) {
        assert!(looks < 4 * 60, "nothing is sent");
        looks += 1;
        fake.reports(Ok(Seen::Change { down: None }));
        during(&mut lan, ANSWER / 4).await;
    }
}

/// A folder turned on again while the goodbyes wait starts the service anew.
#[tokio::test(start_paused = true)]
async fn a_folder_that_comes_back_while_it_stops_starts_it_again() {
    let (fake, mut lan) = started(false);
    during(&mut lan, SETTLED).await;
    fake.world(|w| w.counts_silent = true);
    lan.set_folders(folders(&[]));
    let out = told(&during(&mut lan, ANSWER / 2).await);
    assert!(out.is_empty(), "{out:?}");
    lan.set_folders(folders(&[1]));
    fake.world(|w| {
        w.counts_silent = false;
        w.multicast.clear();
    });
    let out = told(&during(&mut lan, SETTLED).await);
    assert_eq!(out[..3], ["multicast 2", "stopped", "started"]);
    fake.world(|w| {
        assert_eq!((w.open, w.opened), (1, 2));
        assert!(w.multicast.iter().any(|(.., payload)| is_response(payload)));
    });
}

#[tokio::test(start_paused = true)]
async fn sockets_opened_again_join_again() {
    for how in ["a sleep", "a failure"] {
        let (fake, mut lan) = started(false);
        during(&mut lan, SETTLED).await;
        fake.world(|w| w.multicast.clear());
        match how {
            "a sleep" => fake.world(|w| w.asleep = SLEPT),
            _ => fake.fetches(Err(io::ErrorKind::NotConnected.into())),
        }
        during(&mut lan, INTERFACE_INTERVAL + RETRY).await;
        fake.world(|w| {
            assert_eq!(w.opened, 2, "{how}");
            assert_eq!(w.joined[&LAN], both(), "{how}");
        });
        // It is in the groups, and says so again when asked to stop.
        lan.set_folders(folders(&[]));
        let out = told(&during(&mut lan, MINUTE).await);
        assert_eq!(out, ["multicast 2", "stopped"], "{how}");
    }
}

/// Another program may hold port 5353 for itself: broadcasting goes on, and
/// joining is tried again.
#[tokio::test(start_paused = true)]
async fn a_group_that_cannot_be_joined_is_reported_once_and_tried_again() {
    let (fake, mut lan) = started(true);
    fake.world(|w| w.unjoinable = both());
    let out = told(&during(&mut lan, RETRY * 29 / 10).await);
    let trouble = "trouble Multicast(2) AddrInUse";
    let troubles = |out: &[String]| out.iter().filter(|t| t.starts_with("trouble")).count();
    assert_eq!(troubles(&out), 1, "{out:?}");
    assert!(out.contains(&trouble.to_owned()));
    assert!(out.contains(&"announced 2".to_owned()));
    assert_eq!(fake.world(|w| w.joins.len()), 3);
    fake.world(|w| w.unjoinable.clear());
    let out = told(&during(&mut lan, 3 * MINUTE).await);
    assert!(out.contains(&"multicast 2".to_owned()), "{out:?}");
    assert_eq!(troubles(&out), 0, "{out:?}");
    assert_eq!(fake.world(|w| w.joins.len()), 4, "and no more");
    // What worked and fails again is reported again.
    fake.world(|w| {
        w.unjoinable = both();
        w.asleep = SLEPT;
    });
    let out = told(&during(&mut lan, SETTLED).await);
    assert_eq!(troubles(&out), 1, "{out:?}");
}

#[tokio::test(start_paused = true)]
async fn the_groups_follow_the_addresses() {
    let (fake, mut lan) = started(false);
    during(&mut lan, SETTLED).await;
    let v6 = both_families(false).addresses.pop();
    fake.world(|w| w.interfaces[0].addresses.retain(|a| Some(*a) != v6));
    during(&mut lan, INTERFACE_INTERVAL + SETTLED).await;
    assert_eq!(fake.world(|w| w.joined[&LAN].clone()), both()[..1]);
    // Without IPv4 only the link-local address is left, and nobody to dial.
    fake.world(|w| w.interfaces[0].addresses = v6.into_iter().collect());
    during(&mut lan, INTERFACE_INTERVAL).await;
    assert!(fake.world(|w| w.joined[&LAN].is_empty()));
    fake.world(|w| w.multicast.clear());
    let out = during(&mut lan, 5 * MINUTE).await;
    assert!(out.is_empty(), "{out:?}");
}

/// Another program may hold one of the two groups for itself: the other goes
/// on, and once both are joined the device probes and asks again.
#[tokio::test(start_paused = true)]
async fn one_group_goes_on_without_the_other() {
    let (fake, mut lan) = started(false);
    fake.world(|w| w.unjoinable = vec![OURS.into()]);
    let mut troubles = 0;
    let out = told(&during(&mut lan, RETRY * 9 / 10).await);
    troubles += out.iter().filter(|t| t.starts_with("trouble")).count();
    fake.world(|w| {
        let from = |(_, from, _): &(u32, IpAddr, Vec<u8>)| *from == IpAddr::from(OURS_V6);
        assert!(w.multicast.iter().all(from));
        assert!(w.multicast.iter().any(|(.., payload)| is_response(payload)));
        w.multicast.clear();
        w.unjoinable.clear();
    });
    let out = told(&during(&mut lan, SETTLED).await);
    troubles += out.iter().filter(|t| t.starts_with("trouble")).count();
    assert_eq!(troubles, 1, "{out:?}");
    fake.world(|w| {
        let by = w
            .multicast
            .iter()
            .filter(|(_, by, _)| *by == IpAddr::from(OURS));
        let all: Vec<&Vec<u8>> = by.map(|(.., payload)| payload).collect();
        // Three probes and three queries; the goodbye is for the names that
        // went to the other group.
        assert_eq!(all.iter().filter(|p| !is_response(p)).count(), 6);
        assert_eq!(all.iter().filter(|p| is_response(p)).count(), 3);
    });
}

/// TM-31: that start over takes the old names back only on the same network.
#[tokio::test(start_paused = true)]
async fn tm_31_starting_over_after_a_failed_join_asks_the_links_first() {
    for (count, says) in [(1, true), (3, false)] {
        let (fake, mut lan) = started(false);
        fake.world(|w| {
            w.unjoinable = vec![OURS.into()];
            w.counts = BTreeMap::from([(LAN, 1)]);
        });
        // The last reading before the next try to join is at 9 s.
        during(&mut lan, RETRY * 95 / 100).await;
        fake.world(|w| {
            assert!(w.multicast.iter().any(|(.., p)| is_response(p)));
            w.multicast.clear();
            w.unjoinable.clear();
            w.counts = BTreeMap::from([(LAN, count)]);
        });
        during(&mut lan, RETRY / 10).await;
        fake.world(|w| {
            let goodbye = w.multicast.iter().any(|(.., p)| is_response(p));
            assert_eq!(goodbye, says, "{count}");
        });
    }
}

/// TM-31: of its IPv6 addresses the device lists only the temporary one.
#[tokio::test(start_paused = true)]
async fn tm_31_a_stable_address_is_never_listed() {
    let fake = Fake::new();
    let address = |last, temporary| Address {
        ip: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0xaaaa, 0xbbbb, 0xcccc, last).into(),
        prefix_len: 64,
        temporary,
    };
    let mut link = both_families(false);
    link.addresses.extend([address(1, false), address(2, true)]);
    fake.world(|w| w.interfaces = vec![link]);
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, SETTLED).await;
    let holds = |payload: &[u8], address: Address| {
        let IpAddr::V6(ip) = address.ip else {
            return false;
        };
        payload.windows(16).any(|bytes| bytes == ip.octets())
    };
    fake.world(|w| {
        let mut responses = 0;
        for (.., payload) in &w.multicast {
            assert!(!holds(payload, address(1, false)));
            responses += usize::from(is_response(payload));
            assert_eq!(holds(payload, address(2, true)), is_response(payload));
        }
        assert!(responses > 0);
    });
}

/// The longest message of multicast DNS reaches the decoder whole.
#[tokio::test(start_paused = true)]
async fn the_longest_message_is_read_whole() {
    let (fake, mut lan) = started(false);
    during(&mut lan, SETTLED).await;
    let mut payload = announcement();
    payload.resize(MAX_MDNS_PACKET - 28, 0);
    let received = Received {
        via: Via::Mdns { port: MDNS_PORT },
        interface: LAN,
        source: THEIRS.into(),
        destination: MDNS_GROUP_V4.into(),
        hop_limit: 255,
        len: payload.len(),
    };
    fake.fetches(Ok(Some((received, payload))));
    during(&mut lan, Duration::from_millis(1)).await;
    assert_eq!((lan.dropped(Dropped::Form), lan.unreadable()), (1, 0));
}
