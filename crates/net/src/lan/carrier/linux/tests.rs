// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;

fn info(index: i32) -> in_pktinfo {
    in_pktinfo {
        ipi_ifindex: index,
        ipi_spec_dst: in_addr { s_addr: 0 },
        ipi_addr: in_addr {
            s_addr: u32::from(Ipv4Addr::new(192, 168, 1, 255)).to_be(),
        },
    }
}

#[test]
fn a_datagram_is_described_only_in_full() {
    let source = Some(SockaddrIn::new(192, 168, 1, 9, 5000));
    let whole = Received {
        interface: 2,
        source: Ipv4Addr::new(192, 168, 1, 9).into(),
        destination: Ipv4Addr::new(192, 168, 1, 255).into(),
        hop_limit: 255,
        len: 105,
    };
    assert_eq!(
        described(source, Some(info(2)), Some(255), 105),
        Some(whole)
    );
    for (source, info, ttl, missing) in [
        (None, Some(info(2)), Some(255), "its source"),
        (source, None, Some(255), "its interface and destination"),
        (source, Some(info(2)), None, "its TTL"),
        (source, Some(info(0)), Some(255), "an interface: index 0"),
        (source, Some(info(-1)), Some(255), "an interface: index -1"),
        (source, Some(info(2)), Some(256), "a TTL: 256"),
        (source, Some(info(2)), Some(-1), "a TTL: -1"),
    ] {
        assert_eq!(described(source, info, ttl, 105), None, "without {missing}");
    }
}

#[tokio::test]
async fn only_the_sending_socket_may_broadcast_and_it_sends_ttl_255() {
    let sender = sender().unwrap();
    assert!(sender.broadcast().unwrap());
    assert_eq!(sender.ttl().unwrap(), 255);
    let receiver = receiver(0).unwrap();
    assert!(!receiver.broadcast().unwrap());
    // Every program on the machine hears the beacons: another socket binds.
    super::receiver(receiver.local_addr().unwrap().port()).unwrap();
}
