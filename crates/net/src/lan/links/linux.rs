// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Linux's reports on its links, over netlink: the kernel's link and address
//! events, and `IFLA_CARRIER_CHANGES`.

use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::BTreeMap;
use std::io;

use futures::future::BoxFuture;
use futures::stream::BoxStream;
use futures::{FutureExt as _, StreamExt as _, TryFutureExt as _, TryStreamExt as _};
use nix::time::ClockId;
use rtnetlink::packet_core::NetlinkPayload;
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::{Handle, MulticastGroup};

use super::{Links, Seen};

type Counts = BTreeMap<u32, u32>;

/// A netlink socket that hears of links and addresses.
pub(super) struct Reports {
    /// What reads and writes the socket, while it is polled.
    socket: BoxFuture<'static, ()>,
    handle: Handle,
    events: BoxStream<'static, Seen>,
    asked: Option<BoxFuture<'static, io::Result<Counts>>>,
}

impl Reports {
    pub(super) fn open() -> io::Result<Self> {
        let (socket, handle, messages) = rtnetlink::new_multicast_connection(&[
            MulticastGroup::Link,
            MulticastGroup::Ipv4Ifaddr,
            MulticastGroup::Ipv6Ifaddr,
        ])?;
        Ok(Self {
            socket: socket.boxed(),
            handle,
            events: messages.map(|(message, _)| event(&message.payload)).boxed(),
            asked: None,
        })
    }
}

impl Links for Reports {
    fn ask(&mut self) -> bool {
        let links = self.handle.link().get().execute();
        let counts = links.try_filter_map(|link| async move { Ok(count(&link)) });
        let counts = counts.try_collect().map_err(io::Error::other);
        self.asked = Some(counts.boxed());
        true
    }

    fn poll_seen(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Seen>> {
        let closed = || io::Error::other("the netlink socket closed");
        // The second time for what the socket read the first: a link that went
        // down is told before the caller sends anything (TM-31).
        for _ in 0..2 {
            if let Poll::Ready(event) = self.events.poll_next_unpin(cx) {
                return Poll::Ready(event.ok_or_else(closed));
            }
            if let Some(asked) = &mut self.asked
                && let Poll::Ready(counts) = asked.poll_unpin(cx)
            {
                self.asked = None;
                return Poll::Ready(counts.map(Seen::Counts));
            }
            if self.socket.poll_unpin(cx).is_ready() {
                return Poll::Ready(Err(closed()));
            }
        }
        Poll::Pending
    }
}

/// What a message of the kernel's says. A bridge reports its ports under its
/// own address family, a port that leaves it as a link deleted: not the link's
/// own state.
fn event(message: &NetlinkPayload<RouteNetlinkMessage>) -> Seen {
    let down = match message {
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) => {
            (!link.header.flags.contains(LinkFlags::Running)).then_some(link)
        }
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(link)) => Some(link),
        _ => None,
    };
    let down = down.filter(|link| link.header.interface_family == AddressFamily::Unspec);
    Seen::Change {
        down: down.map(|link| link.header.index),
    }
}

/// `link`'s index and its count of carrier changes.
fn count(link: &LinkMessage) -> Option<(u32, u32)> {
    link.attributes
        .iter()
        .find_map(|attribute| match attribute {
            LinkAttribute::CarrierChanges(count) => Some((link.header.index, *count)),
            _ => None,
        })
}

/// The boot time less the monotonic time.
pub(super) fn asleep() -> Duration {
    // In this order, a pause between the two readings only adds.
    let monotonic = ClockId::CLOCK_MONOTONIC.now();
    match (monotonic, ClockId::CLOCK_BOOTTIME.now()) {
        (Ok(monotonic), Ok(boot)) => Duration::from(boot).saturating_sub(monotonic.into()),
        _ => Duration::ZERO,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;

    fn link(index: u32, family: AddressFamily, flags: LinkFlags) -> LinkMessage {
        let mut link = LinkMessage::default();
        link.header.index = index;
        link.header.interface_family = family;
        link.header.flags = flags;
        link
    }

    #[test]
    fn a_link_not_running_or_deleted_is_down_but_not_a_bridges_port() {
        let up = LinkFlags::Up | LinkFlags::Running;
        let new = RouteNetlinkMessage::NewLink;
        let del = RouteNetlinkMessage::DelLink;
        let (own, bridge) = (AddressFamily::Unspec, AddressFamily::Bridge);
        for (message, down) in [
            (new(link(3, own, up)), None),
            (new(link(3, own, LinkFlags::Up)), Some(3)),
            (del(link(3, own, up)), Some(3)),
            (del(link(3, bridge, up)), None),
            (new(link(3, bridge, LinkFlags::Up)), None),
        ] {
            let seen = event(&NetlinkPayload::InnerMessage(message.clone()));
            assert_eq!(seen, Seen::Change { down }, "{message:?}");
        }
    }

    #[test]
    fn a_links_count_is_its_carrier_changes() {
        let mut link = link(3, AddressFamily::Unspec, LinkFlags::Up);
        assert_eq!(count(&link), None);
        link.attributes = vec![LinkAttribute::Mtu(9), LinkAttribute::CarrierChanges(4)];
        assert_eq!(count(&link), Some((3, 4)));
    }
}
