// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Linux's routes, asked over netlink with `RTM_F_FIB_MATCH`, which answers
//! with the table's entry rather than the resolved route, so that the entry's
//! prefix shows.

use std::net::IpAddr;

use futures::StreamExt as _;
use futures::future::{Either, select};
use licketysync_protocol::lan::Transport;
use rtnetlink::packet_core::DefaultNla;
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteFlags, RouteMessage, RouteType,
};

use super::{Entry, Query, Refused};

/// The attributes, and their values, that netlink-packet-route has no names
/// for: `RTA_IP_PROTO` and `RTA_DPORT` of `linux/rtnetlink.h`, and the two IP
/// protocol numbers.
const RTA_IP_PROTO: u16 = 27;
const RTA_DPORT: u16 = 29;
const TCP: u8 = 6;
const UDP: u8 = 17;

/// Asks for the route of `query`'s dial and judges it.
pub(super) async fn check(query: Query) -> Result<(), Refused> {
    let (connection, handle, _messages) =
        rtnetlink::new_connection().map_err(|e| Refused::NoAnswer(e.to_string()))?;
    let answers = handle.route().get(request(&query)).execute();
    futures::pin_mut!(answers);
    match select(answers.next(), connection).await {
        Either::Left((Some(Ok(route)), _)) => judge(&query, &route),
        Either::Left((Some(Err(e)), _)) => Err(Refused::NoAnswer(e.to_string())),
        Either::Left((None, _)) | Either::Right(_) => {
            Err(Refused::NoAnswer("netlink gave no answer".to_owned()))
        }
    }
}

/// The question, with every selector of the dial's socket that a policy rule
/// may look at. Its user is this process's, which the kernel takes when none is
/// named; it has no mark.
fn request(query: &Query) -> RouteMessage {
    let mut message = RouteMessage::default();
    let (family, bits) = match query.address {
        IpAddr::V4(_) => (AddressFamily::Inet, 32),
        IpAddr::V6(_) => (AddressFamily::Inet6, 128),
    };
    message.header.address_family = family;
    message.header.destination_prefix_length = bits;
    message.header.flags = RouteFlags::FibMatch;
    let protocol = match query.transport {
        Transport::Quic => UDP,
        Transport::Tcp => TCP,
    };
    let other = |kind, value| RouteAttribute::Other(DefaultNla::new(kind, value));
    message.attributes = vec![
        RouteAttribute::Destination(query.address.into()),
        other(RTA_IP_PROTO, vec![protocol]),
        other(RTA_DPORT, query.port.to_be_bytes().to_vec()),
    ];
    if let Some(source) = query.source {
        message.header.source_prefix_length = bits;
        message
            .attributes
            .push(RouteAttribute::Source(source.into()));
    }
    message
}

/// Whether `route`, a table's entry, is the interface's own prefix.
fn judge(query: &Query, route: &RouteMessage) -> Result<(), Refused> {
    let (mut interface, mut address, mut gateway) = (None, None, false);
    for attribute in &route.attributes {
        match attribute {
            RouteAttribute::Oif(index) => interface = Some(*index),
            RouteAttribute::Destination(RouteAddress::Inet(ip)) => {
                address = Some(IpAddr::V4(*ip));
            }
            RouteAttribute::Destination(RouteAddress::Inet6(ip)) => {
                address = Some(IpAddr::V6(*ip));
            }
            RouteAttribute::MultiPath(_) => return Err(Refused::OtherInterface),
            RouteAttribute::Gateway(_)
            | RouteAttribute::Via(_)
            | RouteAttribute::Encap(_)
            | RouteAttribute::EncapType(_) => gateway = true,
            _ => {}
        }
    }
    let address = address.filter(|_| route.header.kind == RouteType::Unicast);
    let entry = Entry {
        interface,
        gateway,
        prefix: address.map(|address| (address, route.header.destination_prefix_length)),
    };
    super::judge(query, &entry)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests;
