// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Windows' routes, asked of its IP Helper. Windows has no rules that send one
//! program's or port's traffic another way, so the addresses are the whole
//! question. A VPN that redirects connections in a filter driver does not show
//! in the routing table.

use core::future::{Ready, ready};

use licketysync_net_windows::Route;

use super::{Entry, Query, Refused};

/// Asks for the route of `query`'s dial, which takes no wait, and judges it.
#[allow(
    clippy::needless_pass_by_value,
    reason = "as on Linux, where the answer is waited for"
)]
pub(super) fn check(query: Query) -> Ready<Result<(), Refused>> {
    ready(judged(&query))
}

fn judged(query: &Query) -> Result<(), Refused> {
    let route = licketysync_net_windows::route(query.source, query.address)
        .map_err(|e| Refused::NoAnswer(e.to_string()))?;
    super::judge(query, &entry(&route))
}

fn entry(route: &Route) -> Entry {
    Entry {
        interface: Some(route.interface),
        gateway: route.gateway.is_some(),
        prefix: Some(route.prefix),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use licketysync_protocol::lan::Transport;
    use licketysync_protocol::limits::SYNC_PORT;

    use super::*;
    use crate::interfaces::Address;

    #[test]
    fn an_entry_is_the_route_with_its_gateway() {
        let own = (Ipv4Addr::new(192, 168, 1, 0).into(), 24);
        let gateway = Some(Ipv4Addr::new(192, 168, 1, 1).into());
        for gateway in [None, gateway] {
            let entry = entry(&Route {
                interface: 18,
                gateway,
                prefix: own,
            });
            assert_eq!(entry.interface, Some(18));
            assert_eq!(entry.gateway, gateway.is_some());
            assert_eq!(entry.prefix, Some(own));
        }
    }

    /// The system's own table, about the one address every machine has.
    #[tokio::test]
    async fn the_systems_route_is_judged() {
        let address = Ipv4Addr::LOCALHOST.into();
        let route = licketysync_net_windows::route(None, address).ok();
        let interface = route.map_or(0, |route| route.interface);
        let query = |interface, prefix_len| Query {
            interface,
            held: vec![Address {
                ip: address,
                prefix_len,
                temporary: false,
            }],
            source: None,
            address,
            transport: Transport::Quic,
            port: SYNC_PORT,
        };
        assert_eq!(check(query(interface, 32)).await, Ok(()));
        // The device's own address is no neighbour's prefix.
        let own = check(query(interface, 8)).await;
        assert_eq!(own, Err(Refused::NotOwnPrefix));
        let other = check(query(interface + 1, 32)).await;
        assert_eq!(other, Err(Refused::OtherInterface));
        let mut wrong_source = query(interface, 32);
        wrong_source.source = Some(std::net::Ipv6Addr::LOCALHOST.into());
        let refused = check(wrong_source).await;
        assert!(matches!(refused, Err(Refused::NoAnswer(_))), "{refused:?}");
    }
}
