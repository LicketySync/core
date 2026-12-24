// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The calls on the loopback interface, which every Windows has.

use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Networking::WinSock::{WSAENOTSOCK, WSAETIMEDOUT};

use super::*;

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// A bound socket that describes what it receives, and its address.
fn receiver() -> (Receiver<UdpSocket>, SocketAddr) {
    receiver_at(LOCAL.into())
}

fn receiver_at(ip: IpAddr) -> (Receiver<UdpSocket>, SocketAddr) {
    let socket = UdpSocket::bind((ip, 0)).unwrap();
    describe(socket.as_socket(), ip.is_ipv6()).unwrap();
    let address = socket.local_addr().unwrap();
    (Receiver::new(socket).unwrap(), address)
}

/// The loopback interface's index, from the route to it.
fn loopback() -> u32 {
    route(None, LOCAL.into()).unwrap().interface
}

#[test]
fn addresses_are_the_same_both_ways() {
    let v4 = Ipv4Addr::new(192, 168, 1, 9).into();
    let v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, 9).into();
    for address in [v4, v6].map(|ip| SocketAddr::new(ip, 5_353)) {
        assert_eq!(from_native(&to_native(address)), Some(address));
    }
    assert_eq!(from_native(&SOCKADDR_INET::default()), None);
}

#[test]
fn a_datagram_comes_with_its_interface_addresses_and_ttl() {
    for local in [LOCAL.into(), IpAddr::from(Ipv6Addr::LOCALHOST)] {
        let (receiver, to) = receiver_at(local);
        let sender = UdpSocket::bind((local, 0)).unwrap();
        let options = socket2::SockRef::from(&sender);
        if local.is_ipv4() {
            options.set_ttl_v4(255).unwrap();
        } else {
            options.set_unicast_hops_v6(255).unwrap();
        }
        send(sender.as_socket(), b"beacon", loopback(), local, to).unwrap();
        let mut buffer = [0; 16];
        let datagram = receiver.receive(&mut buffer).unwrap().unwrap();
        assert_eq!(
            datagram,
            Datagram {
                source: sender.local_addr().unwrap(),
                info: Some((local, loopback())),
                ttl: Some(255),
                len: 6,
            }
        );
        assert_eq!(buffer.get(..6), Some(&b"beacon"[..]));
    }
}

#[test]
fn a_datagram_longer_than_the_buffer_is_none_and_the_next_one_comes() {
    let (receiver, to) = receiver();
    let sender = UdpSocket::bind((LOCAL, 0)).unwrap();
    sender.send_to(&[7; 17], to).unwrap();
    sender.send_to(&[7; 16], to).unwrap();
    let mut buffer = [0; 16];
    assert_eq!(receiver.receive(&mut buffer).unwrap(), None);
    assert_eq!(receiver.receive(&mut buffer).unwrap().unwrap().len, 16);
    receiver.socket().set_nonblocking(true).unwrap();
    let none = receiver.receive(&mut buffer).unwrap_err();
    assert_eq!(none.kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn a_datagram_leaves_only_by_an_interface_and_address_there_are() {
    let (_receiver, to) = receiver();
    let sender = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let foreign = Ipv4Addr::new(203, 0, 113, 9);
    send(sender.as_socket(), b"x", loopback(), foreign.into(), to).unwrap_err();
    send(sender.as_socket(), b"x", u32::MAX, LOCAL.into(), to).unwrap_err();
    let other_family = Ipv6Addr::LOCALHOST.into();
    let mixed = send(sender.as_socket(), b"x", loopback(), other_family, to).unwrap_err();
    assert_eq!(mixed.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn loopback_is_an_adapter_but_no_ethernet_segment() {
    let adapter = adapter(loopback()).unwrap();
    assert!(!adapter.is_ethernet_segment(), "{adapter:?}");
    super::adapter(u32::MAX).unwrap_err();
}

#[test]
fn an_address_is_asked_about_only_where_it_is_held() {
    assert!(!is_tentative(loopback(), LOCAL.into()).unwrap());
    assert!(!is_temporary(loopback(), LOCAL.into()).unwrap());
    let foreign = Ipv4Addr::new(203, 0, 113, 9);
    let refused = is_tentative(loopback(), foreign.into()).unwrap_err();
    assert_eq!(refused.raw_os_error(), Some(1168), "ERROR_NOT_FOUND");
}

/// The bug: Windows reports an ICMP message, which anyone can forge, as an
/// error of the socket, and the service closed its sockets for 10 s.
#[test]
fn regression_an_icmp_message_does_not_fail_the_socket() {
    for (code, one) in [
        (WSAEMSGSIZE, true),
        (WSAECONNRESET, true),
        (WSAENETRESET, true),
        (WSAENOTSOCK, false),
    ] {
        let error = io::Error::from_raw_os_error(code);
        assert_eq!(is_about_one_datagram(&error), one, "{code}");
    }
    let (receiver, _) = receiver();
    let closed = UdpSocket::bind((LOCAL, 0)).unwrap().local_addr().unwrap();
    receiver.socket().send_to(b"x", closed).unwrap();
    receiver
        .socket()
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    // The system answers that nobody listens there, or says nothing.
    match receiver.receive(&mut [0; 16]) {
        Ok(got) => assert_eq!(got, None),
        Err(e) => assert_eq!(e.raw_os_error(), Some(WSAETIMEDOUT)),
    }
}

/// Without the option Windows gives the ports in order.
#[test]
fn ports_are_random() {
    let ports: Vec<u16> = (0..16)
        .map(|_| {
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None);
            let socket = socket.unwrap();
            randomize_port(socket.as_socket()).unwrap();
            let any = SocketAddr::new(LOCAL.into(), 0);
            socket.bind(&any.into()).unwrap();
            UdpSocket::from(socket).local_addr().unwrap().port()
        })
        .collect();
    assert!(!ports.is_sorted(), "{ports:?}");
}

#[test]
fn a_route_names_its_interface_and_prefix() {
    let own = route(None, LOCAL.into()).unwrap();
    assert_eq!(own.gateway, None);
    assert_eq!(own.prefix, (LOCAL.into(), 32));
    let bound = route(Some(LOCAL.into()), LOCAL.into()).unwrap();
    assert_eq!(bound, own);
    // An address of the other family cannot be the source.
    route(Some(Ipv6Addr::LOCALHOST.into()), LOCAL.into()).unwrap_err();
}

/// Ending the reports waits for the system's callbacks, so what they call is
/// gone afterwards.
#[test]
fn a_watch_that_ends_lets_go_of_what_it_called() {
    struct Gone(Arc<AtomicBool>);
    impl Drop for Gone {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let gone = Arc::new(AtomicBool::new(false));
    let held = Gone(Arc::clone(&gone));
    let watch = watch(move |_| {
        let _held = &held;
    })
    .unwrap();
    assert!(!gone.load(Ordering::SeqCst));
    drop(watch);
    assert!(gone.load(Ordering::SeqCst));
}

/// The callbacks, called as the system does.
#[test]
fn a_callback_passes_on_the_interface_and_the_address() {
    let (tell, told) = std::sync::mpsc::channel();
    let closure: Told = Box::new(move |change| tell.send(change).unwrap());
    let context: *const c_void = ptr::from_ref(&closure).cast();
    let interface = MIB_IPINTERFACE_ROW {
        InterfaceIndex: 18,
        ..Default::default()
    };
    let address = MIB_UNICASTIPADDRESS_ROW {
        InterfaceIndex: 18,
        Address: ip_to_native(LOCAL.into()),
        ..Default::default()
    };
    // SAFETY: the context points to a live `Told`, and the row is live.
    unsafe { interface_changed(context, &raw const interface, 0) };
    // SAFETY: as above.
    unsafe { address_changed(context, &raw const address, 0) };
    // SAFETY: as above, but for the row, which may be null.
    unsafe { address_changed(context, ptr::null(), 0) };
    drop(closure);
    let told: Vec<Change> = told.iter().collect();
    assert_eq!(
        told,
        [Change::Interface(18), Change::Address(18, LOCAL.into())]
    );
}

#[test]
fn the_time_asleep_does_not_grow_while_awake() {
    let before = asleep();
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_millis(100) {
        std::hint::spin_loop();
    }
    let grown = asleep().saturating_sub(before);
    // The clocks tick every 16 ms at most, and may do so between two readings.
    assert!(grown < Duration::from_millis(20), "{grown:?}");
}
