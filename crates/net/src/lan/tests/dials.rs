// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The dials: their course on fakes, and between real nodes on loopback.

use futures::StreamExt as _;
use libp2p_core::multiaddr::Protocol;
use libp2p_swarm::{DialError, SwarmEvent};
use licketysync_keys::device::Libp2pIdentity;
use licketysync_keys::secret::DeviceSeed;
use licketysync_protocol::lan::DIAL_TIMEOUT;
use licketysync_protocol::limits::{HELLO_TIMEOUT, PROOF_TIMEOUT};

use super::*;
use crate::identity;
use crate::limits::Limits;
use crate::node::{self, Swarm};
use crate::sync;

const SECOND: Duration = Duration::from_secs(1);

/// A public test seed's identity, never a real key (TM-6).
fn device(byte: u8) -> Libp2pIdentity {
    Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([byte; 32]))
}

fn peer_id(byte: u8) -> PeerId {
    identity::peer_id(&device(byte)).unwrap()
}

/// A running service that heard the beacon of the device `device(9)` for
/// folder 1, up to the first dial's outputs.
async fn dialing(fake: &Fake, ports: (u16, u16)) -> (Behaviour, Vec<Output>) {
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, 3 * SECOND).await;
    fake.arrives(THEIRS, beacon(device(9).public_key(), ports, &[1], 1));
    let out = during(&mut lan, 2 * SECOND).await;
    (lan, out)
}

/// The addresses and connection of the one dial among `outputs`, checked to
/// name no peer.
fn dial_of(outputs: &[Output]) -> ConnectionId {
    let mut dials = outputs.iter().filter_map(|o| match o {
        ToSwarm::Dial { opts } => Some(opts),
        _ => None,
    });
    let opts = dials.next().unwrap();
    assert!(dials.next().is_none());
    assert_eq!(opts.get_peer_id(), None);
    opts.connection_id()
}

/// What the service says when `connection` reached the peer `peer`.
fn reaches(lan: &mut Behaviour, connection: ConnectionId, peer: PeerId) -> bool {
    lan.handle_established_outbound_connection(
        connection,
        peer,
        &Multiaddr::empty(),
        Endpoint::Dialer,
        PortUse::Reuse,
    )
    .is_ok()
}

/// Whether the swarm may start the attempt `connection`.
fn may_start(lan: &mut Behaviour, connection: ConnectionId) -> bool {
    lan.handle_pending_outbound_connection(connection, None, &[], Endpoint::Dialer)
        .is_ok()
}

fn fails(lan: &mut Behaviour, connection: ConnectionId) {
    lan.on_swarm_event(FromSwarm::DialFailure(
        libp2p_swarm::behaviour::DialFailure {
            peer_id: None,
            error: &DialError::Aborted,
            connection_id: connection,
        },
    ));
}

#[tokio::test(start_paused = true)]
async fn an_attempt_is_dialed_once_its_route_passed_quic_first_then_tcp() {
    let fake = Fake::new();
    let (mut lan, out) = dialing(&fake, (5_000, 5_001)).await;
    let heard = format!("heard {THEIRS}");
    assert_eq!(told(&out), [heard.as_str(), "dial", "dialing Quic 5000"]);
    let query = |transport, port| Query {
        interface: LAN,
        held: lan_at(OURS).addresses,
        source: None,
        address: THEIRS.into(),
        transport,
        port,
    };
    let quic = query(Transport::Quic, 5_000);
    assert_eq!(fake.world(|w| core::mem::take(&mut w.checked)), [quic]);
    fails(&mut lan, dial_of(&out));
    let out = during(&mut lan, SECOND).await;
    let told = told(&out);
    assert_eq!(told[0], "dial", "{told:?}");
    assert!(told[1].starts_with("failed Quic Connect"), "{told:?}");
    assert_eq!(told[2..], ["dialing Tcp 5001"]);
    let tcp = query(Transport::Tcp, 5_001);
    assert_eq!(fake.world(|w| core::mem::take(&mut w.checked)), [tcp]);
    fails(&mut lan, dial_of(&out));
    let out = during(&mut lan, 20 * SECOND).await;
    let told = super::told(&out);
    assert!(told[0].starts_with("failed Tcp Connect"), "{told:?}");
    assert!(!told.contains(&"dial".to_owned()), "no attempt is left");
}

/// TM-31.
#[tokio::test(start_paused = true)]
async fn tm_31_a_refused_route_never_dials() {
    let fake = Fake::new();
    fake.world(|w| w.routes = [Refused::Gateway, Refused::Unsupported].into());
    let (mut lan, out) = dialing(&fake, (5_000, 5_001)).await;
    let failed = [
        "failed Quic Route(Gateway)",
        "failed Tcp Route(Unsupported)",
    ];
    assert_eq!(told(&out)[1..], failed);
    // It counts as a dial that failed: the address is left alone for 30 s.
    let again = beacon(device(9).public_key(), (5_000, 0), &[1], 2);
    fake.arrives(THEIRS, again);
    let out = told(&during(&mut lan, 20 * SECOND).await);
    assert!(out.contains(&format!("heard {THEIRS}")));
    assert!(!out.contains(&"dial".to_owned()));
    let out = told(&during(&mut lan, 12 * SECOND).await);
    assert!(out.contains(&"dial".to_owned()), "and then dialed: {out:?}");
}

#[tokio::test(start_paused = true)]
async fn the_route_is_checked_from_every_address_quic_may_leave_from() {
    let fake = Fake::new();
    let other = Ipv4Addr::new(10, 0, 0, 1);
    let v6 = std::net::Ipv6Addr::LOCALHOST;
    let every = Ipv4Addr::UNSPECIFIED;
    let bound = vec![OURS.into(), other.into(), every.into(), v6.into()];
    let mut lan = Behaviour::new(ME, Ports::new(1, 1).unwrap(), bound, fake.parts());
    lan.set_folders(folders(&[1]));
    during(&mut lan, 3 * SECOND).await;
    fake.world(|w| w.routes = [Refused::Gateway].into());
    fake.arrives(THEIRS, beacon(PEER, (5_000, 5_001), &[1], 1));
    during(&mut lan, 2 * SECOND).await;
    let checked: Vec<_> =
        fake.world(|w| w.checked.iter().map(|q| (q.transport, q.source)).collect());
    let quic = |ip: Ipv4Addr| (Transport::Quic, Some(ip.into()));
    let any = |transport| (transport, None);
    let expected = [
        quic(OURS),
        quic(other),
        any(Transport::Quic),
        any(Transport::Tcp),
    ];
    assert_eq!(checked, expected);
}

#[tokio::test(start_paused = true)]
async fn an_attempt_past_its_time_is_given_up_and_refused_if_it_connects_late() {
    let fake = Fake::new();
    let (mut lan, out) = dialing(&fake, (5_000, 5_001)).await;
    let late = dial_of(&out);
    let out = during(&mut lan, DIAL_TIMEOUT).await;
    let out: Vec<_> = out
        .into_iter()
        .filter(|o| !matches!(o, ToSwarm::GenerateEvent(Event::Announced { .. })))
        .collect();
    let expected = ["dial", "failed Quic Timeout", "dialing Tcp 5001"];
    assert_eq!(told(&out), expected);
    assert!(!reaches(&mut lan, late, peer_id(9)), "even the right peer");
    assert_eq!(lan.dials.given_up(), 1);
    fails(&mut lan, late);
    assert_eq!(lan.dials.given_up(), 0);
    assert!(reaches(&mut lan, dial_of(&out), peer_id(9)));
}

/// TM-25: a folder turned off is dialed for no more.
#[tokio::test(start_paused = true)]
async fn tm_25_stopping_gives_up_the_dials() {
    let fake = Fake::new();
    let (mut lan, out) = dialing(&fake, (5_000, 5_001)).await;
    lan.set_folders(folders(&[]));
    assert_eq!(told(&during(&mut lan, 60 * SECOND).await), ["stopped"]);
    assert!(!reaches(&mut lan, dial_of(&out), peer_id(9)));
}

/// TM-25: of several folders, the one a dial was for goes: the dial ends at
/// once, before its next attempt, and whatever the swarm asks is refused.
#[tokio::test(start_paused = true)]
async fn tm_25_a_dial_ends_with_its_last_folder() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1, 2]));
    during(&mut lan, 3 * SECOND).await;
    fake.arrives(
        THEIRS,
        beacon(device(9).public_key(), (5_000, 5_001), &[1], 1),
    );
    let connection = dial_of(&during(&mut lan, 2 * SECOND).await);
    assert!(may_start(&mut lan, connection));
    lan.set_folders(folders(&[1, 3]));
    assert!(may_start(&mut lan, connection), "folder 1 still wants it");
    lan.set_folders(folders(&[2, 3]));
    assert!(lan.dials.is_empty());
    assert!(!may_start(&mut lan, connection));
    assert!(!reaches(&mut lan, connection, peer_id(9)));
    fails(&mut lan, connection);
    assert_eq!(lan.dials.given_up(), 0);
    let out = told(&during(&mut lan, 20 * SECOND).await);
    assert!(!out.contains(&"dial".to_owned()), "no TCP: {out:?}");
}

/// TM-25, TM-31: each attempt is handed over in the turn that checked its
/// route, before any event, so that none is left to go once the caller, told of
/// the first, has turned the folder off.
#[tokio::test(start_paused = true)]
async fn tm_25_no_dial_goes_once_its_folder_is_off() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, 3 * SECOND).await;
    for n in 0..3 {
        let from = Ipv4Addr::new(192, 168, 1, 20 + n);
        fake.arrives(from, beacon(PEER, (5_000, 0), &[1], n.into()));
    }
    // All three are due at the next poll.
    assert_eq!(
        told(&[next(&mut lan).await])[0].split(' ').next(),
        Some("heard")
    );
    tokio::time::advance(2 * SECOND).await;
    while !matches!(next(&mut lan).await, ToSwarm::Dial { .. }) {}
    assert_eq!(fake.world(|w| w.checked.len()), 1, "one at a time");
    lan.set_folders(folders(&[]));
    let out = told(&during(&mut lan, 60 * SECOND).await);
    assert!(!out.contains(&"dial".to_owned()), "{out:?}");
}

/// TM-31: a link that goes down ends its dials, since the next network may use
/// the same addresses.
#[tokio::test(start_paused = true)]
async fn tm_31_a_link_that_goes_down_ends_its_dials() {
    for connected in [false, true] {
        let fake = Fake::new();
        let (mut lan, out) = dialing(&fake, (5_000, 5_001)).await;
        let connection = dial_of(&out);
        if connected {
            assert!(reaches(&mut lan, connection, peer_id(9)));
        }
        fake.reports(Ok(Seen::Change { down: Some(LAN) }));
        during(&mut lan, SECOND / 1_000).await;
        assert!(lan.dials.is_empty());
        if !connected {
            assert!(!reaches(&mut lan, connection, peer_id(9)));
            fails(&mut lan, connection);
        }
        let out = told(&during(&mut lan, 20 * SECOND).await);
        assert!(!out.contains(&"dial".to_owned()), "no TCP: {out:?}");
    }
}

/// The link bounces, and is up again at the next reading.
async fn bounce(fake: &Fake, lan: &mut Behaviour) {
    fake.reports(Ok(Seen::Change { down: Some(LAN) }));
    during(lan, SECOND).await;
}

/// Regression: a dial that a bounce of the link ended backed its address off
/// for 30 s and more, though the address did nothing wrong.
#[tokio::test(start_paused = true)]
async fn an_address_is_dialed_again_soon_after_its_link_bounced() {
    for connected in [false, true] {
        let fake = Fake::new();
        let (mut lan, out) = dialing(&fake, (5_000, 0)).await;
        let connection = dial_of(&out);
        if connected {
            assert!(reaches(&mut lan, connection, peer_id(9)));
        }
        bounce(&fake, &mut lan).await;
        if !connected {
            fails(&mut lan, connection);
        }
        during(&mut lan, 5 * SECOND).await;
        let again = beacon(device(9).public_key(), (5_000, 0), &[1], 2);
        fake.arrives(THEIRS, again);
        dial_of(&during(&mut lan, 2 * SECOND).await);
    }
}

/// However a dial ends, its place among the four is free again and its address
/// can be dialed: at once when the device gave it up, after the backoff when
/// it ran out of time.
#[tokio::test(start_paused = true)]
async fn a_dial_that_ended_leaves_its_address_to_be_dialed_again() {
    for (how, backs_off) in [
        ("folder off, connecting", false),
        ("folder off, connection unreported", false),
        ("connected too long", true),
    ] {
        let fake = Fake::new();
        let (mut lan, out) = dialing(&fake, (5_000, 0)).await;
        let connection = dial_of(&out);
        if how == "folder off, connecting" {
            lan.set_folders(folders(&[]));
            fails(&mut lan, connection);
        } else {
            assert!(reaches(&mut lan, connection, peer_id(9)));
            lan.dials.established(connection, peer_id(9));
        }
        if how == "connected too long" {
            during(&mut lan, HELLO_TIMEOUT + PROOF_TIMEOUT).await;
        } else {
            lan.set_folders(folders(&[2]));
        }
        assert!(lan.dials.is_empty(), "{how}");
        lan.set_folders(folders(&[1]));
        // Past the time in which a second beacon from one source is dropped.
        during(&mut lan, 6 * SECOND).await;
        let again = beacon(device(9).public_key(), (5_000, 0), &[1], 2);
        fake.arrives(THEIRS, again);
        let soon = during(&mut lan, 2 * SECOND).await;
        let soon_dialed = told(&soon).contains(&"dial".to_owned());
        assert_eq!(soon_dialed, !backs_off, "{how}");
        if backs_off {
            dial_of(&during(&mut lan, 30 * SECOND).await);
        }
    }
}

/// A connected dial goes on while one of its folders is on, and is the caller's
/// to end even when none is.
#[tokio::test(start_paused = true)]
async fn a_change_of_folders_leaves_a_reported_connection_its_dial() {
    let fake = Fake::new();
    let (mut lan, out) = dialing(&fake, (5_000, 0)).await;
    let connection = dial_of(&out);
    assert!(reaches(&mut lan, connection, peer_id(9)));
    lan.dials.established(connection, peer_id(9));
    assert_eq!(connected_for(during(&mut lan, SECOND).await), [folder(1)]);
    for on in [&[1, 2][..], &[2]] {
        lan.set_folders(folders(on));
        during(&mut lan, SECOND).await;
        assert!(!lan.dials.is_empty(), "{on:?}");
    }
    lan.dial_ended(connection, DialEnd::Opened);
    assert!(lan.dials.is_empty());
}

/// TM-22: a dial given up keeps its place among the four until the swarm's
/// attempt ends, so that a flapping link never has more under way.
#[tokio::test(start_paused = true)]
async fn tm_22_a_flapping_link_has_no_more_than_four_attempts_under_way() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1]));
    during(&mut lan, 3 * SECOND).await;
    let mut under_way = Vec::new();
    for bounced in 0..5u8 {
        for n in 0..4 {
            let host = 20 + bounced * 4 + n;
            let from = Ipv4Addr::new(192, 168, 1, host);
            fake.arrives(from, beacon(PEER, (5_000, 0), &[1], host.into()));
        }
        for output in during(&mut lan, 2 * SECOND).await {
            if let ToSwarm::Dial { opts } = output {
                under_way.push(opts.connection_id());
            }
        }
        assert_eq!(under_way.len(), 4);
        bounce(&fake, &mut lan).await;
        // One ends: one more may start on the network after.
        fails(&mut lan, under_way.remove(0));
    }
}

/// The folders of the one [`Event::Connected`] among `outputs`.
fn connected_for(outputs: Vec<Output>) -> Vec<FolderId> {
    let mut folders = outputs.into_iter().filter_map(|output| match output {
        ToSwarm::GenerateEvent(Event::Connected { folders, .. }) => Some(folders),
        _ => None,
    });
    let first = folders.next().unwrap();
    assert!(folders.next().is_none());
    first
}

/// Regression, TM-25: a connection reported after a folder was turned off still
/// named that folder. With none left the dial has ended.
#[tokio::test(start_paused = true)]
async fn tm_25_a_connection_is_not_reported_for_a_folder_turned_off() {
    for (on, left, ended) in [
        (&[2, 3][..], &[2][..], false),
        (&[3], &[], true),
        (&[], &[], true),
    ] {
        let fake = Fake::new();
        let mut lan = fake.service();
        lan.set_folders(folders(&[1, 2]));
        during(&mut lan, 3 * SECOND).await;
        let payload = beacon(device(9).public_key(), (5_000, 0), &[1, 2], 1);
        fake.arrives(THEIRS, payload);
        let connection = dial_of(&during(&mut lan, 2 * SECOND).await);
        assert!(reaches(&mut lan, connection, peer_id(9)));
        lan.dials.established(connection, peer_id(9));
        lan.set_folders(folders(on));
        assert_eq!(lan.dials.is_empty(), ended, "{on:?}");
        let named = connected_for(during(&mut lan, SECOND).await);
        assert_eq!(named, left.iter().map(|n| folder(*n)).collect::<Vec<_>>());
    }
}

/// TM-25: nor is a folder turned off asked to be proved.
#[tokio::test(start_paused = true)]
async fn tm_25_no_proof_is_asked_for_a_folder_turned_off() {
    for (on, asked) in [(&[1, 2][..], &[1, 2][..]), (&[2], &[2]), (&[3], &[])] {
        let fake = Fake::new();
        let mut lan = fake.service();
        lan.set_folders(folders(&[1, 2]));
        during(&mut lan, 3 * SECOND).await;
        lan.connected(ConnectionId::new_unchecked(77), &peer_id(9));
        for n in [1, 2] {
            lan.set_standing(&peer_id(9), folder(n), Standing::Provable);
        }
        let payload = beacon(device(9).public_key(), (5_000, 0), &[1, 2], 1);
        fake.arrives(THEIRS, payload);
        // The proof is asked for with this event, and waits behind it.
        let heard = told(&[next(&mut lan).await]);
        assert_eq!(heard, [format!("heard {THEIRS}")]);
        lan.set_folders(folders(on));
        let mut proved = BTreeSet::new();
        for output in during(&mut lan, SECOND).await {
            if let ToSwarm::GenerateEvent(Event::Prove { folders, .. }) = output {
                assert_ne!(folders, Vec::new());
                proved.extend(folders);
            }
        }
        assert_eq!(proved, folders(asked), "{on:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_connected_dial_the_caller_never_ends_ends_by_itself() {
    let fake = Fake::new();
    let (mut lan, out) = dialing(&fake, (5_000, 0)).await;
    assert!(reaches(&mut lan, dial_of(&out), peer_id(9)));
    during(&mut lan, HELLO_TIMEOUT + PROOF_TIMEOUT * 9 / 10).await;
    assert!(!lan.dials.is_empty());
    during(&mut lan, PROOF_TIMEOUT / 9).await;
    assert!(lan.dials.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_route_that_is_never_answered_times_out() {
    let fake = Fake::new();
    fake.world(|w| w.routes_silent = true);
    let (mut lan, _) = dialing(&fake, (5_000, 5_001)).await;
    let out = told(&during(&mut lan, 2 * DIAL_TIMEOUT).await);
    let failed: Vec<_> = out.iter().filter(|t| !t.starts_with("announced")).collect();
    assert_eq!(failed, ["failed Quic Timeout", "failed Tcp Timeout"]);
}

/// The device of any beacon that led to the dial is expected, one heard since
/// it started among them, and nobody else.
#[tokio::test(start_paused = true)]
async fn an_attempt_expects_the_device_of_every_beacon_heard_by_then() {
    let fake = Fake::new();
    let (mut lan, out) = dialing(&fake, (5_000, 0)).await;
    let connection = dial_of(&out);
    during(&mut lan, 6 * SECOND).await;
    fake.arrives(THEIRS, beacon(device(8).public_key(), (5_000, 0), &[1], 2));
    during(&mut lan, SECOND).await;
    let expected = lan.expected(connection).unwrap();
    assert!(expected.admits(&peer_id(9)));
    assert!(expected.admits(&peer_id(8)));
    assert!(!expected.admits(&peer_id(7)));
    let other = ConnectionId::new_unchecked(usize::MAX);
    assert!(lan.expected(other).is_none(), "no dial of discovery's");
}

/// An address where another device answers is not tried over TCP too, and is
/// left alone for a while.
#[tokio::test(start_paused = true)]
async fn an_attempt_that_met_another_device_ends_its_dial_as_failed() {
    let fake = Fake::new();
    let (mut lan, out) = dialing(&fake, (5_000, 5_001)).await;
    let connection = dial_of(&out);
    let expected = lan.expected(connection).unwrap();
    assert!(!expected.admits(&peer_id(8)));
    fails(&mut lan, connection);
    assert!(lan.dials.is_empty());
    let out = told(&during(&mut lan, SECOND).await);
    assert_eq!(out, ["failed Quic NotThePeer"]);
    let again = beacon(device(9).public_key(), (5_000, 0), &[1], 2);
    fake.arrives(THEIRS, again);
    let out = told(&during(&mut lan, 20 * SECOND).await);
    assert!(!out.contains(&"dial".to_owned()), "{out:?}");
    let out = told(&during(&mut lan, 12 * SECOND).await);
    assert!(out.contains(&"dial".to_owned()), "and then dialed: {out:?}");
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_is_no_discovery_dial_is_not_judged() {
    let fake = Fake::new();
    let (mut lan, _) = dialing(&fake, (5_000, 0)).await;
    let other = ConnectionId::new_unchecked(usize::MAX);
    assert!(reaches(&mut lan, other, peer_id(8)));
}

#[tokio::test(start_paused = true)]
async fn a_connected_peers_beacon_asks_to_prove_or_for_nothing() {
    let fake = Fake::new();
    let mut lan = fake.service();
    lan.set_folders(folders(&[1, 2, 3]));
    during(&mut lan, 3 * SECOND).await;
    let (peer, connection) = (peer_id(9), ConnectionId::new_unchecked(77));
    lan.set_standing(&peer, folder(1), Standing::Open);
    lan.connected(connection, &peer);
    lan.set_standing(&peer, folder(1), Standing::Open);
    lan.set_standing(&peer, folder(2), Standing::Provable);
    let from = device(9).public_key();
    fake.arrives(THEIRS, beacon(from, (5_000, 0), &[1, 2], 1));
    let out = during(&mut lan, 2 * SECOND).await;
    let [
        _,
        ToSwarm::GenerateEvent(Event::Prove { peer: to, folders }),
    ] = &out[..]
    else {
        panic!("{:?}", told(&out));
    };
    assert_eq!((*to, folders.as_slice()), (from, &[folder(2)][..]));
    // Once the connection is gone, so is what was said of its folders.
    lan.peers.closed(connection);
    fake.arrives(THEIRS, beacon(from, (5_000, 0), &[1], 2));
    let out = told(&during(&mut lan, 2 * SECOND).await);
    assert!(out.contains(&"dial".to_owned()), "{out:?}");
}

/// A node on loopback and, when it has LAN discovery, its fakes.
fn node_of(byte: u8, fake: Option<&Fake>) -> Swarm {
    node_with(byte, fake, &Limits::default())
}

fn node_with(byte: u8, fake: Option<&Fake>, limits: &Limits) -> Swarm {
    let mut swarm = node::build(&device(byte), limits).unwrap();
    // A QUIC dial leaves from this one, so never from a wildcard socket.
    swarm.listen_on(loopback(Transport::Quic)).unwrap();
    if let Some(fake) = fake {
        assert!(swarm.behaviour_mut().enable_lan(lan_of(byte, fake)));
    }
    swarm
}

/// The service of the device `device(byte)`, on for folder 1.
fn lan_of(byte: u8, fake: &Fake) -> Behaviour {
    let ports = Ports::new(1, 0).unwrap();
    let key = device(byte).public_key();
    let mut lan = Behaviour::new(key, ports, Vec::new(), fake.parts());
    lan.dials.instead = Some(Ipv4Addr::LOCALHOST.into());
    lan.set_folders(folders(&[1]));
    lan
}

fn loopback(transport: Transport) -> Multiaddr {
    let ip = Multiaddr::from(IpAddr::from(Ipv4Addr::LOCALHOST));
    match transport {
        Transport::Quic => ip.with(Protocol::Udp(0)).with(Protocol::QuicV1),
        Transport::Tcp => ip.with(Protocol::Tcp(0)),
    }
}

/// The next event of `swarm`, within a minute.
async fn event(swarm: &mut Swarm) -> SwarmEvent<node::Event> {
    let minute = Duration::from_secs(60);
    tokio::time::timeout(minute, swarm.select_next_some())
        .await
        .unwrap()
}

/// The device `device(9)`, listening on loopback, and its two ports.
async fn listener() -> (Swarm, (u16, u16)) {
    let mut swarm = node_of(9, None);
    swarm.listen_on(loopback(Transport::Tcp)).unwrap();
    let mut ports = (0, 0);
    while ports.0 == 0 || ports.1 == 0 {
        if let SwarmEvent::NewListenAddr { address, .. } = event(&mut swarm).await {
            for part in &address {
                match part {
                    Protocol::Udp(port) => ports.0 = port,
                    Protocol::Tcp(port) => ports.1 = port,
                    _ => {}
                }
            }
        }
    }
    (swarm, ports)
}

/// `work`'s result, within a minute, however many events come meanwhile.
async fn within_a_minute<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(60 * SECOND, work).await.unwrap()
}

/// The connection the dialer reports for the peer `device(9)` over
/// `transport`.
async fn connects(dialer: &mut Swarm, theirs: &mut Swarm, transport: Transport) -> ConnectionId {
    within_a_minute(async {
        loop {
            tokio::select! {
                ours = event(dialer) => {
                    if let SwarmEvent::Behaviour(node::Event::Lan(Event::Connected {
                        connection, peer, address, transport: by, folders,
                    })) = ours {
                        assert_eq!((peer, by), (peer_id(9), transport));
                        assert_eq!(address, IpAddr::from(THEIRS));
                        assert_eq!(folders, [folder(1)]);
                        return connection;
                    }
                }
                _ = event(theirs) => {}
            }
        }
    })
    .await
}

#[tokio::test]
async fn a_beacons_device_is_dialed_over_quic_and_a_stream_opens() {
    let (mut theirs, ports) = listener().await;
    let fake = Fake::new();
    let mut dialer = node_of(1, Some(&fake));
    fake.arrives(THEIRS, beacon(device(9).public_key(), ports, &[1], 1));
    let connection = connects(&mut dialer, &mut theirs, Transport::Quic).await;
    dialer.behaviour_mut().sync().open(peer_id(9), connection);
    loop {
        tokio::select! {
            ours = event(&mut dialer) => {
                if let SwarmEvent::Behaviour(node::Event::Sync(event)) = ours {
                    assert!(matches!(event, sync::Event::Opened { .. }), "{event:?}");
                    break;
                }
            }
            _ = event(&mut theirs) => {}
        }
    }
    let lan = dialer.behaviour_mut().lan().unwrap();
    assert!(!lan.dials.is_empty());
    lan.dial_ended(connection, DialEnd::Opened);
    assert!(lan.dials.is_empty());
}

/// The next event of LAN discovery on `ours`, while `theirs` runs too.
async fn lan_event(ours: &mut Swarm, theirs: &mut Swarm) -> Event {
    loop {
        tokio::select! {
            ours = event(ours) => {
                if let SwarmEvent::Behaviour(node::Event::Lan(event)) = ours {
                    return event;
                }
            }
            _ = event(theirs) => {}
        }
    }
}

/// A folder open with a peer is forgotten with the connection: the peer's next
/// beacon has it dialed again.
#[tokio::test]
async fn a_peer_whose_connection_closed_is_dialed_again() {
    let (mut theirs, ports) = listener().await;
    let fake = Fake::new();
    let mut dialer = node_of(1, Some(&fake));
    let key = device(9).public_key();
    fake.arrives(THEIRS, beacon(key, ports, &[1], 1));
    let connection = connects(&mut dialer, &mut theirs, Transport::Quic).await;
    let lan = dialer.behaviour_mut().lan().unwrap();
    lan.set_standing(&peer_id(9), folder(1), Standing::Open);
    lan.dial_ended(connection, DialEnd::Opened);
    assert!(dialer.disconnect_peer_id(peer_id(9)).is_ok());
    while !matches!(
        event(&mut dialer).await,
        SwarmEvent::ConnectionClosed { .. }
    ) {}
    fake.arrives(THEIRS, beacon(key, ports, &[1], 2));
    connects(&mut dialer, &mut theirs, Transport::Quic).await;
}

/// A service enabled on a node with connections knows them, and a second one
/// changes nothing.
#[tokio::test]
async fn a_node_takes_one_service_which_knows_the_connections_open_before() {
    let (mut theirs, ports) = listener().await;
    let mut ours = node_of(1, None);
    let to = Multiaddr::from(IpAddr::from(Ipv4Addr::LOCALHOST));
    let to = to.with(Protocol::Udp(ports.0)).with(Protocol::QuicV1);
    let to = to.with(Protocol::P2p(peer_id(9)));
    ours.dial(to).unwrap();
    loop {
        tokio::select! {
            ours = event(&mut ours) => {
                if matches!(ours, SwarmEvent::ConnectionEstablished { .. }) {
                    break;
                }
            }
            _ = event(&mut theirs) => {}
        }
    }
    let fake = Fake::new();
    assert!(ours.behaviour_mut().enable_lan(lan_of(1, &fake)));
    let other = Fake::new();
    assert!(!ours.behaviour_mut().enable_lan(lan_of(1, &other)));
    let lan = ours.behaviour_mut().lan().unwrap();
    lan.set_standing(&peer_id(9), folder(1), Standing::Provable);
    fake.arrives(THEIRS, beacon(device(9).public_key(), ports, &[1], 1));
    let proves = async {
        loop {
            match lan_event(&mut ours, &mut theirs).await {
                Event::Prove { peer, .. } => {
                    assert_eq!(peer, device(9).public_key());
                    break;
                }
                Event::Dialing { .. } => panic!("dialed a connected peer"),
                _ => {}
            }
        }
    };
    within_a_minute(proves).await;
    assert_eq!(other.world(|w| w.opened), 0);
}

/// TM-22: the node hands the service's prefixes to admission, and none once it
/// has stopped.
#[tokio::test]
async fn tm_22_admission_has_the_services_prefixes_while_it_runs() {
    let fake = Fake::new();
    let mut node = node_of(1, Some(&fake));
    let told = async |node: &mut Swarm| loop {
        if let SwarmEvent::Behaviour(node::Event::Lan(event)) = event(node).await {
            return event;
        }
    };
    while !matches!(told(&mut node).await, Event::Announced { .. }) {}
    let ours = Prefix::new(OURS.into(), 24).unwrap();
    assert_eq!(node.behaviour().link_prefixes(), [ours]);
    let lan = node.behaviour_mut().lan().unwrap();
    lan.set_folders(folders(&[]));
    assert!(matches!(told(&mut node).await, Event::Stopped));
    assert_eq!(node.behaviour().link_prefixes(), []);
    // As the docs say: a fresh watch sets them again.
    let mut again = Fake::new();
    let mut watch = Watch::new();
    node.behaviour_mut()
        .follow_interfaces(&mut watch, &mut again)
        .unwrap();
    assert_eq!(node.behaviour().link_prefixes(), [ours]);
}

#[tokio::test]
async fn quic_failing_falls_back_to_tcp() {
    let (mut theirs, ports) = listener().await;
    // A socket that never answers.
    let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let ports = (silent.local_addr().unwrap().port(), ports.1);
    let fake = Fake::new();
    let limits = Limits {
        handshake_timeout: 2 * SECOND,
        ..Limits::default()
    };
    let mut dialer = node_with(1, Some(&fake), &limits);
    fake.arrives(THEIRS, beacon(device(9).public_key(), ports, &[1], 1));
    connects(&mut dialer, &mut theirs, Transport::Tcp).await;
}

/// TM-32: a beacon replayed from another device's address leads to that
/// device, whose identity matches no tag. The handshake fails before the
/// dialer's certificate goes, so the other device never learns who dialed.
#[tokio::test]
async fn tm_32_a_peer_no_beacon_named_ends_before_a_stream() {
    let (mut theirs, ports) = listener().await;
    for ports in [(ports.0, 0), (0, ports.1)] {
        let fake = Fake::new();
        let mut dialer = node_of(1, Some(&fake));
        fake.arrives(THEIRS, beacon(PEER, ports, &[1], 1));
        let (mut told, mut ended) = (false, false);
        while !(told && ended) {
            tokio::select! {
                ours = event(&mut dialer) => match ours {
                    SwarmEvent::Behaviour(node::Event::Lan(Event::DialFailed { why, .. })) => {
                        assert_eq!(why, DialFailure::NotThePeer);
                        told = true;
                    }
                    SwarmEvent::ConnectionEstablished { .. } => panic!("established"),
                    _ => {}
                },
                other = event(&mut theirs) => match other {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                        panic!("it learned who dialed: {peer_id}")
                    }
                    SwarmEvent::IncomingConnectionError { .. } => ended = true,
                    _ => {}
                },
            }
        }
        assert_eq!(dialer.network_info().num_peers(), 0);
    }
}

#[tokio::test]
async fn a_dial_whose_connection_closes_has_ended() {
    let (mut theirs, ports) = listener().await;
    let fake = Fake::new();
    let mut dialer = node_of(1, Some(&fake));
    fake.arrives(THEIRS, beacon(device(9).public_key(), ports, &[1], 1));
    connects(&mut dialer, &mut theirs, Transport::Quic).await;
    assert!(dialer.disconnect_peer_id(peer_id(9)).is_ok());
    while !matches!(
        event(&mut dialer).await,
        SwarmEvent::ConnectionClosed { .. }
    ) {}
    let lan = dialer.behaviour_mut().lan().unwrap();
    assert!(lan.dials.is_empty());
}

/// TM-25: the node asks the service before the swarm makes an attempt.
#[tokio::test]
async fn tm_25_the_node_refuses_an_attempt_given_up() {
    let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = silent.local_addr().unwrap().port();
    let fake = Fake::new();
    let mut node = node_of(1, Some(&fake));
    fake.arrives(THEIRS, beacon(device(9).public_key(), (port, 0), &[1], 1));
    let connection = loop {
        if let SwarmEvent::Dialing { connection_id, .. } = event(&mut node).await {
            break connection_id;
        }
    };
    let asked = |node: &mut Swarm| {
        node.behaviour_mut()
            .handle_pending_outbound_connection(connection, None, &[], Endpoint::Dialer)
            .is_ok()
    };
    assert!(asked(&mut node));
    let lan = node.behaviour_mut().lan().unwrap();
    lan.set_folders(folders(&[]));
    assert!(!asked(&mut node));
}
