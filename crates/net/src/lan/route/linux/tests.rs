// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::net::{Ipv4Addr, Ipv6Addr};

use licketysync_protocol::limits::SYNC_PORT;

use super::*;
use crate::interfaces::Address;

const GATEWAY: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));

/// A dial to 192.168.1.9 over interface 2, which holds 192.168.1.7/24 and
/// `fd00::7/64`.
fn query() -> Query {
    Query {
        interface: 2,
        held: vec![
            Address {
                ip: Ipv4Addr::new(192, 168, 1, 7).into(),
                prefix_len: 24,
                temporary: false,
            },
            Address {
                ip: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 7).into(),
                prefix_len: 64,
                temporary: false,
            },
        ],
        source: None,
        address: Ipv4Addr::new(192, 168, 1, 9).into(),
        transport: Transport::Quic,
        port: SYNC_PORT,
    }
}

/// A table's entry for `prefix`.
fn entry(prefix: IpAddr, len: u8, more: Vec<RouteAttribute>) -> RouteMessage {
    let mut route = RouteMessage::default();
    route.header.destination_prefix_length = len;
    route.header.kind = RouteType::Unicast;
    route.attributes = vec![RouteAttribute::Destination(prefix.into())];
    route.attributes.extend(more);
    route
}

fn own(more: Vec<RouteAttribute>) -> RouteMessage {
    entry(Ipv4Addr::new(192, 168, 1, 0).into(), 24, more)
}

#[test]
fn only_the_interfaces_own_prefix_passes() {
    let leaves = || RouteAttribute::Oif(2);
    assert_eq!(judge(&query(), &own(vec![leaves()])), Ok(()));
    let v6 = entry(
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0).into(),
        64,
        vec![leaves()],
    );
    assert_eq!(judge(&query(), &v6), Ok(()));

    let elsewhere = own(vec![RouteAttribute::Oif(3)]);
    assert_eq!(judge(&query(), &elsewhere), Err(Refused::OtherInterface));
    assert_eq!(judge(&query(), &own(vec![])), Err(Refused::OtherInterface));
    let several = own(vec![leaves(), RouteAttribute::MultiPath(vec![])]);
    assert_eq!(judge(&query(), &several), Err(Refused::OtherInterface));

    let gateway = own(vec![leaves(), RouteAttribute::Gateway(GATEWAY.into())]);
    assert_eq!(judge(&query(), &gateway), Err(Refused::Gateway));
    let tunnel = own(vec![leaves(), RouteAttribute::Encap(vec![])]);
    assert_eq!(judge(&query(), &tunnel), Err(Refused::Gateway));

    let mut default = RouteMessage::default();
    default.header.kind = RouteType::Unicast;
    default.attributes = vec![leaves()];
    assert_eq!(judge(&query(), &default), Err(Refused::NotOwnPrefix));
    let narrower = entry(Ipv4Addr::new(192, 168, 1, 0).into(), 25, vec![leaves()]);
    assert_eq!(judge(&query(), &narrower), Err(Refused::NotOwnPrefix));
    let other = entry(Ipv4Addr::new(192, 168, 2, 0).into(), 24, vec![leaves()]);
    assert_eq!(judge(&query(), &other), Err(Refused::NotOwnPrefix));
    let mut local = own(vec![leaves()]);
    local.header.kind = RouteType::Local;
    assert_eq!(judge(&query(), &local), Err(Refused::NotOwnPrefix));
}

#[test]
fn the_question_carries_the_dials_selectors() {
    let mut query = query();
    query.transport = Transport::Tcp;
    query.source = Some(Ipv4Addr::new(192, 168, 1, 7).into());
    let message = request(&query);
    assert_eq!(message.header.address_family, AddressFamily::Inet);
    assert_eq!(message.header.destination_prefix_length, 32);
    assert_eq!(message.header.source_prefix_length, 32);
    assert_eq!(message.header.flags, RouteFlags::FibMatch);
    let other = |kind, value| RouteAttribute::Other(DefaultNla::new(kind, value));
    assert_eq!(
        message.attributes,
        [
            RouteAttribute::Destination(query.address.into()),
            other(27, vec![6]),
            other(29, SYNC_PORT.to_be_bytes().to_vec()),
            RouteAttribute::Source(Ipv4Addr::new(192, 168, 1, 7).into()),
        ]
    );
    query.address = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9).into();
    query.source = None;
    let message = request(&query);
    assert_eq!(message.header.address_family, AddressFamily::Inet6);
    assert_eq!(message.header.destination_prefix_length, 128);
    assert_eq!(message.header.source_prefix_length, 0);
}
