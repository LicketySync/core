// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The transport on its own, on loopback; `tests/quic_attempts.rs` attacks it
//! and `tests/transport.rs` runs nodes on it.

#![allow(clippy::unwrap_used, clippy::panic, reason = "test code")]

use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, Ordering};
use std::task::Wake;

use futures::future::join;
use libp2p_core::{StreamMuxer as _, Transport as _};
use licketysync_keys::device::Libp2pIdentity;
use licketysync_keys::secret::DeviceSeed;

use super::*;
use crate::limits::Limits;

const DEADLINE: Duration = Duration::from_secs(60);

fn keypair() -> libp2p_identity::Keypair {
    // A public test seed, never a real key (TM-6).
    let seed = DeviceSeed::from_bytes([0xa0; 32]);
    crate::identity::keypair(&Libp2pIdentity::from_device_seed(&seed)).unwrap()
}

/// The end of an address that names the peer every [`transport`] is.
fn this_peer() -> Protocol<'static> {
    Protocol::P2p(keypair().public().to_peer_id())
}

fn transport() -> Transport {
    Transport::new(Config::new(&keypair(), &Limits::default()).unwrap())
}

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

async fn next(transport: &mut Transport) -> Event {
    let event = poll_fn(|cx| Pin::new(&mut *transport).poll(cx));
    tokio::time::timeout(DEADLINE, event).await.unwrap()
}

/// Listens on `ip` and returns the listener and its address.
async fn listen(transport: &mut Transport, ip: &str) -> (ListenerId, Multiaddr) {
    let id = ListenerId::next();
    transport
        .listen_on(id, address(&format!("{ip}/udp/0/quic-v1")))
        .unwrap();
    match next(transport).await {
        TransportEvent::NewAddress {
            listener_id,
            listen_addr,
        } => {
            assert_eq!(listener_id, id);
            (id, listen_addr)
        }
        other => panic!("{other:?}"),
    }
}

const DIAL: DialOpts = DialOpts {
    role: Endpoint::Dialer,
    port_use: PortUse::Reuse,
};

#[test]
fn only_quic_v1_addresses_are_taken() {
    let peer = "12D3KooWLbwYqHM4QPD4kWLnzHbn8dPJzFp8PkrjVZW5WtF4LmBs";
    for (text, taken) in [
        ("/ip4/127.0.0.1/udp/9/quic-v1", Some("127.0.0.1:9")),
        ("/ip6/::1/udp/9/quic-v1", Some("[::1]:9")),
        ("/ip4/127.0.0.1/udp/9/quic", None),
        ("/ip4/127.0.0.1/udp/9", None),
        ("/ip4/127.0.0.1/tcp/9", None),
        ("/ip4/127.0.0.1/udp/9/quic-v1/webtransport", None),
        ("/dns4/localhost/udp/9/quic-v1", None),
        ("/ip4/127.0.0.1", None),
    ] {
        let taken = taken.map(|t| t.parse().unwrap());
        assert_eq!(socket_address(&address(text)), taken, "{text}");
        if let Some(socket) = taken {
            assert_eq!(multiaddr(socket), address(text));
        }
    }
    let named = Multiaddr::from(Ipv4Addr::LOCALHOST)
        .with(Protocol::Udp(9))
        .with(Protocol::QuicV1);
    let named = named.with(Protocol::P2p(peer.parse().unwrap()));
    assert_eq!(socket_address(&named), "127.0.0.1:9".parse().ok());
}

#[tokio::test]
async fn a_dial_to_no_address_or_as_the_listener_is_refused() {
    let mut transport = transport();
    let as_listener = DialOpts {
        role: Endpoint::Listener,
        port_use: PortUse::New,
    };
    for (to, opts) in [
        ("/ip4/127.0.0.1/udp/0/quic-v1", DIAL),
        ("/ip4/0.0.0.0/udp/9/quic-v1", DIAL),
        ("/ip6/::/udp/9/quic-v1", DIAL),
        ("/ip4/127.0.0.1/tcp/9", DIAL),
        ("/ip4/127.0.0.1/udp/9/quic-v1", as_listener),
    ] {
        assert!(
            matches!(
                transport.dial(address(to), opts),
                Err(TransportError::MultiaddrNotSupported(a)) if a == address(to)
            ),
            "{to}"
        );
    }
}

/// A dial leaves from a listener's socket, which on loopback keeps it on
/// loopback (TM-31), and always from the same one.
#[tokio::test]
async fn a_dial_leaves_from_a_listener_of_its_family() {
    let mut transport = transport();
    let mut ports = HashSet::new();
    for _ in 0..3 {
        let (_, listening) = listen(&mut transport, "/ip4/127.0.0.1").await;
        ports.insert(socket_address(&listening).unwrap().port());
    }
    let mut used = HashSet::new();
    for port in 1..=64 {
        let remote = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut from = || {
            let endpoint = transport.dialing_endpoint(remote, PortUse::Reuse).unwrap();
            endpoint.local_addr().unwrap()
        };
        let first = from();
        assert_eq!(first, from());
        assert!(first.ip().is_loopback() && ports.contains(&first.port()));
        used.insert(first.port());
    }
    assert_eq!(used, ports, "64 addresses use every listener");
    assert!(transport.dialers.is_empty());
}

/// The port a dial to `remote` leaves from.
fn port_for(transport: &mut Transport, remote: &str, port_use: PortUse) -> u16 {
    let remote: SocketAddr = remote.parse().unwrap();
    let endpoint = transport.dialing_endpoint(remote, port_use).unwrap();
    let from = endpoint.local_addr().unwrap();
    assert_eq!(from.is_ipv4(), remote.is_ipv4());
    from.port()
}

const NEAR: &str = "127.0.0.1:9";
const FAR: &str = "192.0.2.1:9";

/// A listener not on loopback carries no loopback dial, none carries a dial of
/// the other family or one that asks for a new port; those leave from a socket
/// of their own, kept until a listener comes.
#[tokio::test]
async fn a_dial_no_listener_suits_has_its_own_socket() {
    let mut transport = transport();
    let own = port_for(&mut transport, FAR, PortUse::Reuse);
    assert_eq!(port_for(&mut transport, FAR, PortUse::Reuse), own);

    let (_, listening) = listen(&mut transport, "/ip4/127.0.0.1").await;
    let port = socket_address(&listening).unwrap().port();
    assert!(transport.dialers.is_empty(), "the socket goes");
    assert_eq!(port_for(&mut transport, FAR, PortUse::Reuse), port);
    assert_eq!(port_for(&mut transport, NEAR, PortUse::Reuse), port);
    assert_ne!(port_for(&mut transport, FAR, PortUse::New), port);
    assert_ne!(
        port_for(&mut transport, "[2001:db8::1]:9", PortUse::Reuse),
        port
    );

    // As on a listener bound to every address of a device without loopback.
    for listener in &mut transport.listeners {
        listener.addresses = HashSet::from(["192.0.2.2".parse().unwrap()]);
    }
    assert_eq!(port_for(&mut transport, FAR, PortUse::Reuse), port);
    assert_ne!(port_for(&mut transport, NEAR, PortUse::Reuse), port);
}

/// Regression: every socket had the same reset key, so a dialing socket told
/// anyone who asked the token that ends a connection of the listener's. Asked
/// for the reset of one connection ID, two sockets now give two tokens.
#[tokio::test]
async fn a_reset_from_one_socket_ends_no_connection_of_another() {
    let mut transport = transport();
    let asking = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    // An Initial of QUIC version 1 to an 8-byte ID that no socket knows, from
    // no ID, without a token, its 80 bytes of payload nonsense.
    let mut initial = vec![0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x40, 80];
    initial.extend([0; 80]);
    let mut tokens = HashSet::new();
    let mut kept = Vec::new();
    for _ in 0..2 {
        let remote = NEAR.parse().unwrap();
        let endpoint = transport.dialing_endpoint(remote, PortUse::New).unwrap();
        let port = endpoint.local_addr().unwrap().port();
        kept.push(endpoint);
        let to = (Ipv4Addr::LOCALHOST, port);
        asking.send_to(&initial, to).await.unwrap();
        let mut reset = [0; 1_500];
        let answer = tokio::time::timeout(DEADLINE, asking.recv(&mut reset));
        let len = answer.await.unwrap().unwrap();
        // The token is a reset's last 16 bytes (RFC 9000, 10.3).
        tokens.insert(reset.get(len - 16..len).unwrap().to_vec());
    }
    assert_eq!(tokens.len(), 2);
}

/// An IPv6 listener leaves IPv4's port of the same number free.
#[tokio::test]
async fn an_ipv6_listener_takes_no_ipv4() {
    let transport = transport();
    let every = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
    // Another program may hold the IPv4 port of one of them.
    let free = (0..5).any(|_| {
        let listener = transport.listen(ListenerId::next(), every).unwrap();
        UdpSocket::bind((Ipv4Addr::UNSPECIFIED, listener.bound.port())).is_ok()
    });
    assert!(free);
}

/// Address changes are reported with the listener's port, for its family
/// alone, and kept for choosing the socket of a dial.
#[tokio::test]
async fn address_changes_are_reported_and_kept() {
    let mut transport = transport();
    let (id, listening) = listen(&mut transport, "/ip4/127.0.0.1").await;
    let port = socket_address(&listening).unwrap().port();
    let listener = transport.listeners.iter_mut().next().unwrap();
    let ip: IpAddr = "192.0.2.2".parse().unwrap();
    let expected = multiaddr(SocketAddr::new(ip, port));

    let up = listener.address_changed(&IfEvent::Up("192.0.2.2/24".parse().unwrap()));
    assert!(matches!(
        up,
        Some(TransportEvent::NewAddress { listener_id, listen_addr })
            if listener_id == id && listen_addr == expected
    ));
    assert!(listener.addresses.contains(&ip));
    for change in [IfEvent::Up, IfEvent::Down] {
        let other = change("2001:db8::1/64".parse().unwrap());
        assert!(listener.address_changed(&other).is_none());
    }
    assert_eq!(listener.addresses.len(), 2);
    let down = listener.address_changed(&IfEvent::Down("192.0.2.2/24".parse().unwrap()));
    assert!(matches!(
        down,
        Some(TransportEvent::AddressExpired { listener_id, listen_addr })
            if listener_id == id && listen_addr == expected
    ));
    assert!(!listener.addresses.contains(&ip));
}

/// Whether it was woken.
struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Adding a listener, and closing one, wake a transport that is waiting.
#[tokio::test]
async fn a_waiting_transport_hears_of_a_new_and_a_closed_listener() {
    let mut transport = transport();
    let woken = Arc::new(Woken(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&woken));
    let mut cx = Context::from_waker(&waker);

    assert!(Pin::new(&mut transport).poll(&mut cx).is_pending());
    let id = ListenerId::next();
    transport
        .listen_on(id, address("/ip4/127.0.0.1/udp/0/quic-v1"))
        .unwrap();
    assert!(woken.0.swap(false, Ordering::SeqCst));

    assert!(Pin::new(&mut transport).poll(&mut cx).is_ready());
    assert!(Pin::new(&mut transport).poll(&mut cx).is_pending());
    woken.0.store(false, Ordering::SeqCst);
    assert!(transport.remove_listener(id));
    assert!(woken.0.load(Ordering::SeqCst));
}

/// Closing a listener ends the connections it took.
#[tokio::test]
async fn a_closed_listener_ends_its_connections() {
    let (mut listening, mut dialing) = (transport(), transport());
    let (id, to) = listen(&mut listening, "/ip4/127.0.0.1").await;
    let dial = dialing.dial(to.with(this_peer()), DIAL).unwrap();
    let accept = async {
        match next(&mut listening).await {
            TransportEvent::Incoming { upgrade, .. } => upgrade.await.unwrap(),
            other => panic!("{other:?}"),
        }
    };
    let both = tokio::time::timeout(DEADLINE, join(accept, dial));
    let ((_, _kept), dialed) = both.await.unwrap();
    let (_, mut dialed) = dialed.unwrap();
    assert!(listening.remove_listener(id));
    let ended = poll_fn(|cx| Pin::new(&mut dialed).poll_inbound(cx));
    assert!(
        tokio::time::timeout(DEADLINE, ended)
            .await
            .unwrap()
            .is_err()
    );
}

/// A listener that is closed reports it once, is gone, and carries no more
/// dials.
#[tokio::test]
async fn a_closed_listener_says_so_and_carries_no_dial() {
    let mut transport = transport();
    let (id, listening) = listen(&mut transport, "/ip4/127.0.0.1").await;
    let port = socket_address(&listening).unwrap().port();
    assert_eq!(port_for(&mut transport, NEAR, PortUse::Reuse), port);
    assert!(!transport.remove_listener(ListenerId::next()));
    assert!(transport.remove_listener(id));
    assert_ne!(port_for(&mut transport, NEAR, PortUse::Reuse), port);
    match next(&mut transport).await {
        TransportEvent::ListenerClosed {
            listener_id,
            reason: Ok(()),
        } => assert_eq!(listener_id, id),
        other => panic!("{other:?}"),
    }
    let polled = poll_fn(|cx| Poll::Ready(Pin::new(&mut transport).poll(cx).is_pending())).await;
    assert!(polled);
    assert!(!transport.remove_listener(id));
}

/// An IPv6 link-local address of this machine's that is ready for use, with
/// its interface.
fn link_local() -> Option<SocketAddr> {
    let interfaces = if_addrs::get_if_addrs().unwrap();
    interfaces.into_iter().find_map(|interface| {
        let (IpAddr::V6(ip), Some(index)) = (interface.ip(), interface.index) else {
            return None;
        };
        let address = std::net::SocketAddrV6::new(ip, 0, 0, index);
        (ip.is_unicast_link_local() && UdpSocket::bind(address).is_ok()).then_some(address.into())
    })
}

/// Regression (TM-22 (a)): no Retry's token matched an IPv6 link-local source,
/// so its dial always ended there. Now it connects, and is reported by the
/// address it has. Checks nothing on a machine without such an address.
#[tokio::test]
async fn a_link_local_source_connects() {
    let Some(mut to) = link_local() else {
        return;
    };
    let mut listening = transport();
    let every = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
    let id = ListenerId::next();
    listening.listen_on(id, multiaddr(every)).unwrap();
    to.set_port(listening.listeners.iter().next().unwrap().bound.port());

    let raw = quinn::Endpoint::client(every).unwrap();
    let this = Multiaddr::empty().with(this_peer());
    let expected = Expectations::default().of(&this).unwrap();
    let client = transport().config.dialing(expected).unwrap();
    let dial = async { raw.connect_with(client, to, "l").unwrap().await };
    let accept = async {
        loop {
            if let TransportEvent::Incoming {
                upgrade,
                send_back_addr,
                ..
            } = next(&mut listening).await
            {
                return (upgrade.await.unwrap(), send_back_addr);
            }
        }
    };
    let both = tokio::time::timeout(DEADLINE, join(accept, dial)).await;
    let ((_kept, from), dialed) = both.unwrap();
    dialed.unwrap();
    assert_eq!(socket_address(&from).unwrap().ip(), to.ip());
}
