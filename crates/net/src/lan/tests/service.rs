// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The service: its folders, sockets, interfaces and beacons, on fakes.

use std::net::SocketAddrV4;

use super::*;

#[tokio::test(start_paused = true)]
async fn tm_25_the_service_follows_its_folders() {
    let fake = Fake::new();
    let mut lan = fake.service();
    assert!(during(&mut lan, 2 * MINUTE).await.is_empty());
    let touched = |w: &mut World| (w.opened, w.links_opened, w.listed, w.sent.len());
    assert_eq!(fake.world(touched), (0, 0, 0, 0), "no folder, nothing done");

    lan.set_folders(folders(&[1]));
    let out = during(&mut lan, Duration::from_secs(3)).await;
    assert_eq!(told(&out), ["started", "announced 2"]);
    fake.world(|w| {
        assert_eq!((w.opened, w.open), (1, 1));
        let (interface, broadcast, payload) = w.sent.remove(0);
        assert_eq!(interface, LAN);
        assert_eq!(broadcast.from, OURS);
        assert_eq!(broadcast.to, SocketAddrV4::new(EVERYONE, BEACON_PORT));
        let ports = Beacon::decode(&payload).unwrap().ports();
        assert_eq!((ports.quic(), ports.tcp()), (4_000, 4_001));
    });

    lan.set_folders(folders(&[]));
    let listed = fake.world(|w| w.listed);
    assert_eq!(told(&during(&mut lan, 2 * MINUTE).await), ["stopped"]);
    fake.world(|w| {
        assert_eq!((w.opened, w.open), (1, 0), "the sockets are closed");
        assert_eq!((w.links_opened, w.links_open), (1, 0), "and netlink's");
        let once_more = listed + 1;
        assert_eq!((w.listed, w.sent.len()), (once_more, 0), "for the goodbyes");
    });

    lan.set_folders(folders(&[2]));
    let out = during(&mut lan, Duration::from_secs(3)).await;
    assert_eq!(told(&out), ["started", "announced 2"]);
}

#[tokio::test(start_paused = true)]
async fn only_a_link_that_is_up_and_broadcasts_carries_broadcasts() {
    let fake = Fake::new();
    let at = |n| Ipv4Addr::new(10, 0, n, 1);
    let silent = Kind::Link {
        broadcast: false,
        multicast: true,
    };
    let mut down = lan_at(at(6));
    (down.index, down.up) = (6, false);
    fake.world(|w| {
        w.interfaces.extend([
            interface(1, Kind::Loopback, Ipv4Addr::LOCALHOST),
            interface(3, Kind::PointToPoint, at(3)),
            interface(4, Kind::Unknown, at(4)),
            interface(5, silent, at(5)),
            down,
        ]);
    });
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, 5 * MINUTE).await;
    fake.world(|w| {
        assert!(w.sent.len() >= 8);
        assert!(w.sent.iter().all(|(interface, ..)| *interface == LAN));
    });
}

#[tokio::test(start_paused = true)]
async fn a_changed_address_brings_a_round_within_the_interval_and_a_gone_link_none() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(10)).await;
    let moved = Ipv4Addr::new(10, 9, 8, 7);
    fake.world(|w| {
        w.sent.clear();
        w.interfaces = vec![lan_at(moved)];
    });
    during(&mut lan, INTERFACE_INTERVAL + Duration::from_secs(3)).await;
    fake.world(|w| {
        assert_eq!(w.sent.len(), 1);
        assert_eq!(w.sent[0].1.from, moved);
        assert_eq!(w.sent[0].1.to.ip(), &Ipv4Addr::new(10, 9, 8, 255));
        w.sent.clear();
        w.interfaces.clear();
    });
    assert!(during(&mut lan, 2 * MINUTE).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn admission_learns_the_prefixes_and_forgets_them_when_the_service_stops() {
    let fake = Fake::new();
    let mut lan = fake.service();
    assert_eq!(lan.take_prefixes(), None);
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(10)).await;
    let ours = Prefix::new(OURS.into(), 24).unwrap();
    assert_eq!(lan.take_prefixes(), Some(vec![ours]));
    assert_eq!(lan.take_prefixes(), None, "only a change");
    lan.set_folders(folders(&[]));
    during(&mut lan, Duration::from_secs(1)).await;
    assert_eq!(lan.take_prefixes(), Some(vec![]));
    // The first reading sets them even when there are none, over what the
    // caller had set.
    fake.world(|w| w.interfaces.clear());
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(1)).await;
    assert_eq!(lan.take_prefixes(), Some(vec![]));
}

#[tokio::test(start_paused = true)]
async fn sockets_that_do_not_open_are_reported_once_and_tried_again() {
    let fake = Fake::new();
    let taken = Some(io::ErrorKind::AddrInUse);
    fake.world(|w| w.openings = [taken, taken, taken].into());
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    let out = during(&mut lan, RETRY * 29 / 10).await;
    assert_eq!(told(&out), ["trouble Open AddrInUse", "cut off true"]);
    assert_eq!(fake.world(|w| w.opened), 3);
    let out = during(&mut lan, Duration::from_secs(5)).await;
    assert_eq!(told(&out), ["started", "announced 2", "cut off false"]);
}

#[tokio::test(start_paused = true)]
async fn a_system_without_the_carrier_is_asked_once() {
    let fake = Fake::new();
    let never = Some(io::ErrorKind::Unsupported);
    fake.world(|w| w.openings = [never, never].into());
    let mut lan = fake.service();
    for opened in 1..=2 {
        lan.set_folders(folders(&[1]));
        let out = during(&mut lan, 5 * MINUTE).await;
        assert_eq!(told(&out), ["trouble Open Unsupported"]);
        assert_eq!(fake.world(|w| w.opened), opened);
        lan.set_folders(folders(&[]));
        assert!(during(&mut lan, MINUTE).await.is_empty());
    }
    assert_eq!(fake.world(|w| (w.listed, w.links_opened)), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn a_socket_that_fails_is_opened_again_and_what_was_heard_stays() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(3)).await;
    fake.arrives(THEIRS, beacon(PEER, (5_000, 0), &[1], 1));
    fake.fetches(Err(io::ErrorKind::NotConnected.into()));
    let out = during(&mut lan, RETRY * 9 / 10).await;
    let heard = format!("heard {THEIRS}");
    let trouble = "trouble Receive NotConnected";
    assert_eq!(told(&out), [heard.as_str(), trouble, "cut off true"]);
    assert_eq!(fake.world(|w| w.open), 0);
    let out = during(&mut lan, Duration::from_secs(5)).await;
    assert_eq!(told(&out), ["dial", "started", "dialing Quic 5000"]);
    assert_eq!(fake.world(|w| w.open), 1);
}

#[tokio::test(start_paused = true)]
async fn failing_sends_and_readings_are_reported_once_and_stop_nothing() {
    let fake = Fake::new();
    fake.world(|w| w.sending_fails = true);
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    let out = during(&mut lan, 2 * MINUTE).await;
    let trouble = "trouble Send(2) PermissionDenied";
    assert_eq!(told(&out), ["started", trouble, "cut off true"]);
    fake.world(|w| {
        w.sending_fails = false;
        w.listing_fails = true;
    });
    let out = told(&during(&mut lan, MINUTE).await);
    assert_eq!(out.iter().filter(|t| t.starts_with("trouble")).count(), 1);
    assert!(out.contains(&"trouble Interfaces OutOfMemory".to_owned()));
    assert!(out.contains(&"announced 2".to_owned()), "as last read");
    assert_eq!(fake.world(|w| (w.opened, w.open)), (1, 1));
}

/// A network with both carriers, at [`OURS`].
fn both_carriers() -> Interface {
    let kind = Kind::Link {
        broadcast: true,
        multicast: true,
    };
    interface(LAN, kind, OURS)
}

fn cut_offs(out: &[Output]) -> Vec<String> {
    let mut told = told(out);
    told.retain(|event| event.starts_with("cut off"));
    told
}

#[tokio::test(start_paused = true)]
async fn it_is_cut_off_only_while_every_carrier_fails_on_every_network() {
    let fake = Fake::new();
    fake.world(|w| {
        w.interfaces = vec![both_carriers()];
        w.sending_fails = true;
    });
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    // Multicast DNS goes on.
    let out = during(&mut lan, 3 * MINUTE).await;
    assert_eq!(cut_offs(&out), Vec::<String>::new());
    lan.set_folders(folders(&[]));
    during(&mut lan, MINUTE).await;

    fake.world(|w| w.unjoinable = vec![OURS.into()]);
    lan.set_folders(folders(&[1]));
    let out = during(&mut lan, 3 * MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off true"]);
    // One that works is enough: here a second network.
    let other = Ipv4Addr::new(10, 0, 0, 7);
    let kind = Kind::Link {
        broadcast: false,
        multicast: true,
    };
    fake.world(|w| w.interfaces.push(interface(LAN + 1, kind, other)));
    let out = during(&mut lan, 3 * MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off false"]);
    fake.world(|w| {
        w.interfaces.pop();
    });
    let out = during(&mut lan, 3 * MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off true"]);
    // With no network at all nothing is wrong here.
    fake.world(|w| w.interfaces.clear());
    let out = during(&mut lan, 3 * MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off false"]);
}

#[tokio::test(start_paused = true)]
async fn it_is_cut_off_while_the_sockets_fail_or_no_network_was_ever_read() {
    let fake = Fake::new();
    fake.world(|w| w.listing_fails = true);
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    let out = during(&mut lan, 3 * MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off true"]);
    fake.world(|w| w.listing_fails = false);
    let out = during(&mut lan, 3 * MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off false"]);
    // It goes on with what it read.
    fake.world(|w| w.listing_fails = true);
    let out = during(&mut lan, 3 * MINUTE).await;
    assert_eq!(cut_offs(&out), Vec::<String>::new());

    fake.world(|w| w.listing_fails = false);
    fake.fetches(Err(io::ErrorKind::NotConnected.into()));
    let out = during(&mut lan, 3 * MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off true", "cut off false"]);
}

/// Such as a container's: it hides nothing, and nothing waits for it.
#[tokio::test(start_paused = true)]
async fn a_network_with_nothing_to_send_from_does_not_count() {
    let kind = Kind::Link {
        broadcast: true,
        multicast: true,
    };
    let mut bare = interface(LAN + 1, kind, OURS);
    bare.addresses[0].ip = "fe80::1".parse().unwrap();
    let fake = Fake::new();
    fake.world(|w| {
        w.interfaces = vec![both_carriers(), bare.clone()];
        w.sending_fails = true;
        w.unjoinable = vec![OURS.into()];
    });
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    let out = during(&mut lan, 3 * MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off true"]);
    // Neither with the other gone, nor once that has only such an address.
    fake.world(|w| w.interfaces = vec![bare.clone()]);
    let out = during(&mut lan, MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off false"]);
    lan.try_again();
    let out = during(&mut lan, JUDGE).await;
    assert_eq!(cut_offs(&out), ["cut off false"]);
    fake.world(|w| w.interfaces = vec![both_carriers()]);
    let out = during(&mut lan, MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off true"]);
    bare.index = LAN;
    fake.world(|w| w.interfaces = vec![bare]);
    let out = during(&mut lan, MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off false"]);
}

/// Nothing is sent there after the start: with no address to give out, no
/// beacon goes.
#[tokio::test(start_paused = true)]
async fn what_went_out_long_ago_hides_nothing() {
    let v6 = |ip: &str| Address {
        ip: ip.parse().unwrap(),
        prefix_len: 64,
        temporary: false,
    };
    let mut quiet = both_carriers();
    quiet.index = LAN + 1;
    quiet.addresses = vec![v6("2001:db8::1"), v6("fe80::1")];
    let fake = Fake::new();
    fake.world(|w| w.interfaces = vec![both_carriers(), quiet]);
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    let out = told(&during(&mut lan, 3 * MINUTE).await);
    assert!(out.contains(&"multicast 3".to_owned()), "{out:?}");
    fake.world(|w| {
        w.sending_fails = true;
        w.joined.get_mut(&LAN).unwrap().clear();
    });
    let out = during(&mut lan, 3 * MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off true"]);
}

/// The first to fail is not all that is tried.
#[tokio::test(start_paused = true)]
async fn trying_again_waits_for_both_carriers() {
    let fake = Fake::new();
    fake.world(|w| {
        w.interfaces = vec![both_carriers()];
        w.sending_fails = true;
        w.unjoinable = vec![OURS.into()];
    });
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    let out = during(&mut lan, MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off true"]);
    fake.world(|w| w.unjoinable.clear());
    lan.try_again();
    let out = during(&mut lan, MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off false"]);
}

/// Nothing may go out by which it would show.
#[tokio::test(start_paused = true)]
async fn sockets_that_open_again_are_judged_anew() {
    let mut quiet = both_carriers();
    quiet.addresses[0].ip = "2001:db8::1".parse().unwrap();
    let fake = Fake::new();
    fake.world(|w| w.interfaces = vec![quiet]);
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, 3 * MINUTE).await;
    fake.fetches(Err(io::ErrorKind::NotConnected.into()));
    let out = during(&mut lan, 3 * MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off true", "cut off false"]);
}

/// The bug: each failed try to join one group said that nothing was reached.
#[tokio::test(start_paused = true)]
async fn a_network_that_one_address_reaches_is_reached() {
    let mut there = both_carriers();
    there.kind = Kind::Link {
        broadcast: false,
        multicast: true,
    };
    there.addresses.push(Address {
        ip: "fe80::7".parse().unwrap(),
        prefix_len: 64,
        temporary: false,
    });
    let fake = Fake::new();
    fake.world(|w| {
        w.interfaces = vec![there];
        w.unjoinable = vec![OURS.into()];
    });
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    let out = during(&mut lan, 12 * MINUTE).await;
    assert_eq!(cut_offs(&out), Vec::<String>::new());
    lan.try_again();
    let out = during(&mut lan, JUDGE).await;
    assert_eq!(cut_offs(&out), ["cut off false"]);
    fake.world(|w| w.unjoinable.push("fe80::7".parse().unwrap()));
    lan.try_again();
    let out = during(&mut lan, JUDGE).await;
    assert_eq!(cut_offs(&out), ["cut off true"]);
}

/// Whether the service stopped in between or not.
#[tokio::test(start_paused = true)]
async fn what_is_cut_off_after_a_pause_is_told_again_and_so_is_its_end() {
    let fake = Fake::new();
    fake.world(|w| w.sending_fails = true);
    let mut lan = fake.service();
    for _ in 0..2 {
        lan.set_folders(folders(&[1]));
        let out = during(&mut lan, MINUTE).await;
        assert_eq!(cut_offs(&out), ["cut off true"]);
        lan.set_folders(folders(&[]));
        let out = during(&mut lan, MINUTE).await;
        assert_eq!(told(&out), ["stopped"]);
    }
    lan.set_folders(folders(&[1]));
    during(&mut lan, MINUTE).await;
    lan.set_folders(folders(&[]));
    lan.set_folders(folders(&[1]));
    fake.world(|w| w.sending_fails = false);
    let out = during(&mut lan, MINUTE).await;
    assert_eq!(cut_offs(&out), ["cut off false"]);
}

/// Whoever asked has to hear, also that nothing changed.
#[tokio::test(start_paused = true)]
async fn trying_again_says_soon_what_came_of_it() {
    // Within the 10 s that a person's request waits (`local-api.md` §9).
    assert_eq!(JUDGE, Duration::from_secs(8));
    let soon = JUDGE;
    let refused = || Some(io::ErrorKind::PermissionDenied);
    let fake = Fake::new();
    fake.world(|w| w.openings = [refused(), refused()].into());
    let mut lan = fake.service();
    // Nothing runs that could be tried.
    lan.try_again();
    assert!(during(&mut lan, soon).await.is_empty());
    lan.set_folders(folders(&[1]));
    let out = during(&mut lan, soon).await;
    assert_eq!(cut_offs(&out), ["cut off true"]);
    lan.try_again();
    let out = during(&mut lan, soon).await;
    assert_eq!(told(&out), ["cut off true"]);
    fake.world(|w| w.sending_fails = true);
    lan.try_again();
    let out = during(&mut lan, soon).await;
    assert_eq!(cut_offs(&out), ["cut off true"]);
    fake.world(|w| w.sending_fails = false);
    lan.try_again();
    let out = during(&mut lan, soon).await;
    assert_eq!(cut_offs(&out), ["cut off false"]);
    // Not only when it next reads the networks.
    fake.world(|w| w.sending_fails = true);
    let asked = Instant::now();
    lan.try_again();
    let told = async { while cut_offs(&[next(&mut lan).await]).is_empty() {} };
    tokio::time::timeout(MINUTE, told).await.unwrap();
    assert_eq!(asked.elapsed(), soon);
    fake.world(|w| w.sending_fails = false);
    lan.try_again();
    during(&mut lan, soon).await;
    // Asked once, it says it once.
    let out = during(&mut lan, 3 * MINUTE).await;
    assert_eq!(cut_offs(&out), Vec::<String>::new());
    fake.world(|w| w.interfaces.clear());
    lan.try_again();
    let out = during(&mut lan, soon).await;
    assert_eq!(cut_offs(&out), ["cut off false"]);
}

/// TM-22: whatever arrives, a turn reads at most [`MAX_PER_WAKE`] datagrams,
/// and the next [`REST`] none; the beacons still go.
#[tokio::test(start_paused = true)]
async fn tm_22_a_flood_is_read_a_little_at_a_time() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    let out = during(&mut lan, Duration::from_secs(3)).await;
    assert_eq!(told(&out), ["started", "announced 2"]);
    fake.world(|w| w.arriving.extend((0..500_000).map(|_| Ok(None))));
    fake.fetches(Ok(None));
    assert!(during(&mut lan, REST / 2).await.is_empty());
    assert_eq!(fake.world(|w| w.received), MAX_PER_WAKE);
    let out = during(&mut lan, Duration::from_secs(60)).await;
    let read = fake.world(|w| w.received);
    assert!(read <= 6_100 * MAX_PER_WAKE, "{read} in a minute");
    assert_eq!(lan.unreadable(), u64::try_from(read).unwrap());
    assert!(told(&out).contains(&"announced 2".to_owned()));
}

/// TM-22: on a slow machine too, where reading them takes longer than the rest.
#[tokio::test(start_paused = true)]
async fn tm_22_the_rest_begins_once_the_datagrams_are_read() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(3)).await;
    fake.world(|w| {
        w.arriving.extend((0..10_000).map(|_| Ok(None)));
        w.reading_takes = Duration::from_millis(1);
    });
    fake.fetches(Ok(None));
    let turn = Duration::from_millis(1) * u32::try_from(MAX_PER_WAKE).unwrap();
    during(&mut lan, turn + REST / 2).await;
    assert_eq!(fake.world(|w| w.received), MAX_PER_WAKE);
    during(&mut lan, REST).await;
    assert_eq!(fake.world(|w| w.received), 2 * MAX_PER_WAKE);
}

#[tokio::test(start_paused = true)]
async fn a_datagram_reaches_the_listener_as_it_came() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(3)).await;
    let good = beacon(PEER, (5_000, 0), &[1], 1);
    let sent = |change: fn(&mut Received)| {
        let mut received = Received {
            via: Via::Broadcast,
            interface: LAN,
            source: THEIRS.into(),
            destination: EVERYONE.into(),
            hop_limit: 255,
            len: good.len(),
        };
        change(&mut received);
        fake.fetches(Ok(Some((received, good.clone()))));
    };
    sent(|r| r.interface = 9);
    sent(|r| r.destination = OURS.into());
    sent(|r| r.hop_limit = 254);
    sent(|r| r.source = Ipv4Addr::new(192, 168, 2, 9).into());
    sent(|r| r.source = OURS.into());
    sent(|r| r.len -= 1);
    assert!(during(&mut lan, Duration::from_secs(1)).await.is_empty());
    assert_eq!(lan.dropped(Dropped::Datagram), 3);
    assert_eq!(lan.dropped(Dropped::Source), 2);
    assert_eq!(lan.dropped(Dropped::OwnAddress), 1);
    sent(|_| {});
    let out = during(&mut lan, Duration::from_millis(1)).await;
    let heard = format!("heard {THEIRS}");
    assert_eq!(told(&out)[0], heard);
}

/// TM-22: a flood that comes no faster than it is read rests the listener too,
/// though each turn finds only one datagram.
#[tokio::test(start_paused = true)]
async fn tm_22_a_trickling_flood_rests_the_listener_too() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(3)).await;
    fake.world(|w| w.trickling = 10 * MAX_PER_WAKE);
    fake.fetches(Ok(None));
    during(&mut lan, REST / 2).await;
    assert_eq!(fake.world(|w| w.received), MAX_PER_WAKE);
    during(&mut lan, Duration::from_secs(1)).await;
    assert_eq!(fake.world(|w| w.received), 10 * MAX_PER_WAKE + 1);
}

/// TM-22, TM-31: a link that went down and up, or a sleep, may bring another
/// network with the same addresses: a new round, and nothing heard before is
/// dialed.
#[tokio::test(start_paused = true)]
async fn tm_31_a_link_that_bounced_unseen_by_the_readings_is_a_new_one() {
    for (how, bounced) in [
        ("an event", true),
        ("its count", true),
        ("a sleep", true),
        ("a standstill", true),
        ("the same count", false),
        ("a pause too short for a sleep", false),
        ("another link's event", false),
    ] {
        let fake = Fake::new();
        fake.world(|w| w.counts = [(LAN, 3)].into());
        let mut lan = fake.service();
        lan.set_folders(folders(&[1]));
        during(&mut lan, Duration::from_secs(10)).await;
        // The address backs off, so its next candidate waits.
        fake.world(|w| w.routes = [Refused::Gateway].into());
        fake.arrives(THEIRS, beacon(PEER, (5_000, 0), &[1], 1));
        during(&mut lan, Duration::from_secs(2)).await;
        fake.arrives(THEIRS, beacon(PEER, (5_000, 0), &[1], 2));
        during(&mut lan, Duration::from_secs(1)).await;
        fake.world(|w| w.sent.clear());
        let down = |interface| {
            Ok(Seen::Change {
                down: Some(interface),
            })
        };
        match how {
            "an event" => fake.reports(down(LAN)),
            "another link's event" => fake.reports(down(LAN + 1)),
            "its count" => fake.world(|w| w.counts = [(LAN, 5)].into()),
            "a sleep" => fake.world(|w| w.asleep = SLEPT),
            "a standstill" => tokio::time::advance(STOOD_STILL).await,
            "the same count" => {}
            _ => fake.world(|w| w.asleep = SLEPT / 2),
        }
        during(&mut lan, Duration::from_secs(8)).await;
        let sent = fake.world(|w| w.sent.len());
        assert_eq!(sent, usize::from(bounced), "{how}: rounds");
        let out = told(&during(&mut lan, Duration::from_secs(30)).await);
        assert_eq!(!out.contains(&"dial".to_owned()), bounced, "{how}: {out:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_reported_change_is_read_at_once_but_a_storm_of_them_ten_times_a_second() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(1)).await;
    let change = || Ok(Seen::Change { down: None });
    let listed = |fake: &Fake| fake.world(|w| core::mem::take(&mut w.listed));
    listed(&fake);
    fake.reports(change());
    during(&mut lan, Duration::from_millis(1)).await;
    assert_eq!(listed(&fake), 1);
    for _ in 0..1_000 {
        fake.reports(change());
        during(&mut lan, Duration::from_millis(1)).await;
    }
    let read = listed(&fake);
    assert!((9..=11).contains(&read), "{read}");
}

#[tokio::test(start_paused = true)]
async fn without_the_links_reports_the_timed_readings_go_on() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(3)).await;
    fake.world(|w| w.links_fail = true);
    fake.reports(Err(io::ErrorKind::BrokenPipe.into()));
    let listed = fake.world(|w| w.listed);
    let out = told(&during(&mut lan, RETRY * 29 / 10).await);
    let troubles: Vec<_> = out.iter().filter(|t| t.starts_with("trouble")).collect();
    assert_eq!(troubles, ["trouble Links BrokenPipe"]);
    fake.world(|w| {
        assert_eq!((w.links_opened, w.links_open), (3, 0));
        assert!(w.listed >= listed + 9);
        w.links_fail = false;
    });
    during(&mut lan, RETRY).await;
    assert_eq!(fake.world(|w| w.links_open), 1);
}

#[tokio::test(start_paused = true)]
async fn a_changed_port_is_announced_and_the_service_goes_on() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(10)).await;
    fake.world(|w| w.sent.clear());
    lan.set_ports(Ports::new(7_000, 0).unwrap(), vec![OURS.into()]);
    let out = during(&mut lan, Duration::from_secs(3)).await;
    assert_eq!(told(&out), ["announced 2"]);
    let payload = fake.world(|w| w.sent.remove(0).2);
    assert_eq!(Beacon::decode(&payload).unwrap().ports().quic(), 7_000);
    fake.arrives(THEIRS, beacon(PEER, (5_000, 0), &[1], 1));
    during(&mut lan, Duration::from_secs(2)).await;
    assert_eq!(fake.world(|w| w.checked[0].source), Some(OURS.into()));
}

/// Whichever of an interface's prefixes fails, the first sent or the last, the
/// others' beacons go.
#[tokio::test(start_paused = true)]
async fn an_interface_is_in_trouble_while_one_of_its_prefixes_is() {
    let second = Ipv4Addr::new(10, 9, 8, 7);
    for (refused, other) in [(OURS, second), (second, OURS)] {
        let fake = Fake::new();
        fake.world(|w| {
            w.interfaces[0].addresses.push(Address {
                ip: second.into(),
                prefix_len: 24,
                temporary: false,
            });
            w.refused_from = Some(refused);
        });
        let mut lan = fake.service();
        lan.set_folders(folders(&[1]));
        let out = told(&during(&mut lan, 5 * MINUTE).await);
        let troubles = out.iter().filter(|t| t.starts_with("trouble")).count();
        assert_eq!(troubles, 1, "{out:?}");
        let sent = fake.world(|w| core::mem::take(&mut w.sent));
        assert!(sent.len() > 5, "from {other}: {}", sent.len());
        assert!(sent.iter().all(|(_, to, _)| to.from == other));
    }
}

/// How many of `outputs` report `trouble`.
fn troubles(outputs: &[Output], trouble: &str) -> usize {
    let told = told(outputs);
    told.iter().filter(|t| t.starts_with(trouble)).count()
}

/// Trouble that passed is reported again when it comes back.
#[tokio::test(start_paused = true)]
async fn trouble_that_comes_back_is_reported_again() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(3)).await;
    for _ in 0..2 {
        // Receiving works again with the first datagram taken.
        fake.fetches(Err(io::ErrorKind::NotConnected.into()));
        let out = during(&mut lan, RETRY * 2).await;
        assert_eq!(troubles(&out, "trouble Receive"), 1);
        fake.fetches(Ok(None));
        during(&mut lan, Duration::from_secs(1)).await;

        fake.reports(Err(io::ErrorKind::BrokenPipe.into()));
        let out = during(&mut lan, RETRY * 2).await;
        assert_eq!(troubles(&out, "trouble Links"), 1);

        fake.world(|w| w.sending_fails = true);
        let out = during(&mut lan, 2 * MINUTE).await;
        assert_eq!(troubles(&out, "trouble Send"), 1);
        // A new link has not failed yet.
        fake.reports(Ok(Seen::Change { down: Some(LAN) }));
        let out = during(&mut lan, 2 * MINUTE).await;
        assert_eq!(troubles(&out, "trouble Send"), 1, "on the new link");
        fake.world(|w| w.sending_fails = false);
        during(&mut lan, 2 * MINUTE).await;
    }
}

/// An event and the count both tell of one bounce: it is taken as one.
#[tokio::test(start_paused = true)]
async fn a_bounce_told_twice_is_one() {
    let fake = Fake::new();
    fake.world(|w| w.counts = [(LAN, 3)].into());
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(10)).await;
    bounces(&fake, "its count");
    bounces(&fake, "an event");
    during(&mut lan, Duration::from_secs(10)).await;
    assert_eq!(fake.world(|w| w.opened), 2, "one new socket");
}

/// TM-31: a beacon from an address of this device's own on another interface,
/// Wi-Fi beside Ethernet on one LAN say, is its own.
#[tokio::test(start_paused = true)]
async fn an_address_of_another_interface_is_the_devices_own() {
    let fake = Fake::new();
    let mut wifi = lan_at(THEIRS);
    wifi.index = LAN + 1;
    fake.world(|w| w.interfaces.push(wifi));
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(3)).await;
    fake.arrives(THEIRS, beacon(PEER, (5_000, 0), &[1], 1));
    let out = told(&during(&mut lan, Duration::from_secs(3)).await);
    assert!(!out.contains(&"dial".to_owned()), "{out:?}");
    assert_eq!(lan.dropped(Dropped::OwnAddress), 1);
}

/// Three ways a link's bounce shows at the next poll.
fn bounces(fake: &Fake, how: &str) {
    match how {
        "an event" => fake.reports(Ok(Seen::Change { down: Some(LAN) })),
        "its count" => fake.world(|w| w.counts = [(LAN, 5)].into()),
        _ => fake.world(|w| w.asleep += SLEPT),
    }
}

/// Regression, TM-31: a beacon still unread when its link bounced or the device
/// slept passed for one heard on the network the link is on now.
#[tokio::test(start_paused = true)]
async fn tm_31_a_beacon_unread_when_the_link_bounced_is_dropped() {
    for how in ["an event", "its count", "a sleep"] {
        let fake = Fake::new();
        fake.world(|w| w.counts = [(LAN, 3)].into());
        let mut lan = fake.service();
        lan.set_folders(folders(&[1]));
        during(&mut lan, Duration::from_secs(10)).await;
        // Past the next reading, which asks for the counts.
        tokio::time::advance(INTERFACE_INTERVAL).await;
        fake.arrives(THEIRS, beacon(PEER, (5_000, 0), &[1], 1));
        bounces(&fake, how);
        let out = told(&during(&mut lan, Duration::from_secs(5)).await);
        assert_eq!(out, ["announced 2"], "{how}: the sockets go unsaid");
        assert_eq!(fake.world(|w| (w.opened, w.open)), (2, 1), "{how}");
        // The new socket is read.
        fake.arrives(THEIRS, beacon(PEER, (5_000, 0), &[1], 2));
        let out = told(&during(&mut lan, Duration::from_secs(2)).await);
        assert!(out.contains(&"dial".to_owned()), "{how}: {out:?}");
    }
}

/// TM-31: when no new socket opens after a bounce, the old one is closed all
/// the same, and the next is tried like after any other failure.
#[tokio::test(start_paused = true)]
async fn tm_31_the_old_socket_is_not_kept_when_no_new_one_opens() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, Duration::from_secs(10)).await;
    fake.world(|w| w.openings = [Some(io::ErrorKind::AddrInUse)].into());
    fake.arrives(THEIRS, beacon(PEER, (5_000, 0), &[1], 1));
    bounces(&fake, "a sleep");
    let out = told(&during(&mut lan, RETRY * 9 / 10).await);
    assert_eq!(out, ["trouble Open AddrInUse", "cut off true"]);
    assert_eq!(fake.world(|w| (w.opened, w.open)), (2, 0));
    let out = told(&during(&mut lan, RETRY / 2).await);
    assert_eq!(out, ["started", "announced 2", "cut off false"]);
    assert_eq!(fake.world(|w| (w.opened, w.open)), (3, 1));
}
