// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which addresses are on a link the device is on (`protocol.md` 3.7,
//! "Interfaces"): the only ones a beacon is taken from, and the only ones
//! dialed because of one (TM-22, TM-31).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One address of a beacon interface, with its prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LinkAddress {
    ip: IpAddr,
    prefix_len: u8,
    temporary: bool,
}

impl LinkAddress {
    /// `ip` with a prefix of `prefix_len` bits, or `None` when that is more
    /// bits than the address has.
    #[must_use]
    pub fn new(ip: IpAddr, prefix_len: u8) -> Option<Self> {
        (prefix_len <= width(ip)).then_some(Self {
            ip,
            prefix_len,
            temporary: false,
        })
    }

    /// The same address, one of IPv6 that the system made at random, replaces
    /// within days and still prefers (RFC 8981): the only kind the mDNS carrier
    /// lists. Any other may be the device's on every network it joins.
    #[must_use]
    pub fn as_temporary(self) -> Self {
        Self {
            temporary: true,
            ..self
        }
    }

    /// The address.
    #[must_use]
    pub fn ip(self) -> IpAddr {
        self.ip
    }

    /// The directed broadcast address of an IPv4 prefix; none for a /31 or
    /// /32, for a prefix so short that it would be 255.255.255.255, or for
    /// IPv6.
    #[must_use]
    pub fn broadcast(self) -> Option<Ipv4Addr> {
        let IpAddr::V4(ip) = self.ip else {
            return None;
        };
        let last = Ipv4Addr::from(u32::from(ip) | host_mask_v4(self.prefix_len));
        (self.prefix_len < 31 && !last.is_broadcast()).then_some(last)
    }

    /// The address with its host bits zero.
    fn network(self) -> IpAddr {
        match self.ip {
            IpAddr::V4(ip) => Ipv4Addr::from(u32::from(ip) & !host_mask_v4(self.prefix_len)).into(),
            IpAddr::V6(ip) => {
                Ipv6Addr::from(u128::from(ip) & !host_mask_v6(self.prefix_len)).into()
            }
        }
    }

    /// Whether `ip` lies in this address's prefix, one shorter than /16
    /// (IPv4) or /64 (IPv6) counting only as that /16 or /64.
    fn covers(self, ip: IpAddr) -> bool {
        match (self.ip, ip) {
            (IpAddr::V4(ours), IpAddr::V4(ip)) => {
                (u32::from(ours) ^ u32::from(ip)) & !host_mask_v4(self.prefix_len.max(16)) == 0
            }
            (IpAddr::V6(ours), IpAddr::V6(ip)) => {
                (u128::from(ours) ^ u128::from(ip)) & !host_mask_v6(self.prefix_len.max(64)) == 0
            }
            _ => false,
        }
    }

    /// Whether `ip` is this prefix's network address (IPv6's subnet-router
    /// address) or its IPv4 broadcast address. A /31 or /127 has neither, nor
    /// has a single address's prefix.
    fn reserves(self, ip: IpAddr) -> bool {
        match (self.ip, ip) {
            (IpAddr::V4(ours), IpAddr::V4(ip)) => {
                let host = host_mask_v4(self.prefix_len);
                let (ours, ip) = (u32::from(ours), u32::from(ip));
                self.prefix_len < 31 && (ip == ours & !host || ip == ours | host)
            }
            (IpAddr::V6(ours), IpAddr::V6(ip)) => {
                let host = host_mask_v6(self.prefix_len);
                self.prefix_len < 127 && u128::from(ip) == u128::from(ours) & !host
            }
            _ => false,
        }
    }
}

/// The most IPv6 addresses the mDNS carrier lists for an interface.
const MAX_LISTED_V6: usize = 4;

/// A beacon interface: its addresses and the carriers it takes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Link {
    /// The addresses it holds, in ascending order.
    pub addresses: Vec<LinkAddress>,
    /// Whether it can send IPv4 broadcasts.
    pub broadcast: bool,
    /// Whether it can multicast.
    pub multicast: bool,
}

impl Link {
    /// The first IPv4 address, a link-local one only where there is no other.
    fn ipv4(&self) -> Option<IpAddr> {
        let all = self.addresses.iter().filter_map(|a| match a.ip {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        });
        all.min_by_key(Ipv4Addr::is_link_local).map(IpAddr::V4)
    }

    /// The addresses the mDNS carrier sends from, one for each group it uses:
    /// an IPv4 address to 224.0.0.251, and the IPv6 link-local address to
    /// `ff02::fb`. None on an interface with link-local IPv6 addresses alone,
    /// where phase 1 can dial nobody.
    #[must_use]
    pub fn mdns_sources(&self) -> Vec<IpAddr> {
        let mut all = self.addresses.iter().map(|a| a.ip);
        if !self.multicast || all.all(is_v6_link_local) {
            return Vec::new();
        }
        let mut all = self.addresses.iter().map(|a| a.ip);
        let link_local = all.find(|ip| is_v6_link_local(*ip));
        self.ipv4().into_iter().chain(link_local).collect()
    }

    /// The addresses the mDNS carrier lists for others to dial: one of IPv4 and
    /// at most four temporary ones of IPv6.
    pub(crate) fn listed(&self) -> Vec<IpAddr> {
        let temporary = self.addresses.iter().filter(|a| a.temporary);
        let temporary = temporary.map(|a| a.ip).filter(|ip| !is_v6_link_local(*ip));
        self.ipv4()
            .into_iter()
            .chain(temporary.take(MAX_LISTED_V6))
            .collect()
    }

    /// The prefixes of its addresses but the link-local ones, which are the
    /// same on every network.
    pub(crate) fn networks(&self) -> BTreeSet<(IpAddr, u8)> {
        let routable = |a: &&LinkAddress| match a.ip {
            IpAddr::V4(ip) => !ip.is_link_local(),
            ip @ IpAddr::V6(_) => !is_v6_link_local(ip),
        };
        let all = self.addresses.iter().filter(routable);
        all.map(|a| (a.network(), a.prefix_len)).collect()
    }
}

/// The bits of an address of `ip`'s family.
fn width(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

/// The host bits after a prefix of `len` bits.
fn host_mask_v4(len: u8) -> u32 {
    u32::MAX.checked_shr(u32::from(len)).unwrap_or(0)
}

/// The host bits after a prefix of `len` bits.
fn host_mask_v6(len: u8) -> u128 {
    u128::MAX.checked_shr(u32::from(len)).unwrap_or(0)
}

/// Whether `ip` is an IPv6 link-local address, which phase 1's transports
/// cannot dial.
pub(crate) fn is_v6_link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
}

/// The beacon interfaces and their addresses, and every address the device
/// holds on any interface.
#[derive(Clone, Debug, Default)]
pub(crate) struct Links {
    links: BTreeMap<u32, Link>,
    own: BTreeSet<IpAddr>,
}

impl Links {
    /// Beacon interface `interface` is `link`.
    pub(crate) fn set(&mut self, interface: u32, link: Link) {
        self.links.insert(interface, link);
    }

    /// Every beacon interface.
    pub(crate) fn all(&self) -> impl Iterator<Item = (u32, &Link)> {
        self.links
            .iter()
            .map(|(interface, link)| (*interface, link))
    }

    /// `interface` is a beacon interface no longer.
    pub(crate) fn remove(&mut self, interface: u32) {
        self.links.remove(&interface);
    }

    /// The device holds `own`; whether that is a change.
    pub(crate) fn set_own(&mut self, own: BTreeSet<IpAddr>) -> bool {
        let changed = self.own != own;
        self.own = own;
        changed
    }

    /// The beacon interface `interface`, or `None` when it is none.
    pub(crate) fn get(&self, interface: u32) -> Option<&Link> {
        self.links.get(&interface)
    }

    /// The addresses of `interface`, none when it is no beacon interface.
    fn addresses(&self, interface: u32) -> &[LinkAddress] {
        self.get(interface)
            .map_or(&[][..], |link| &link.addresses[..])
    }

    /// The directed broadcast addresses of `interface`, each with the address
    /// it is for; none where it cannot broadcast.
    pub(crate) fn broadcasts(&self, interface: u32) -> impl Iterator<Item = (Ipv4Addr, Ipv4Addr)> {
        let link = self.get(interface).filter(|link| link.broadcast);
        let addresses = link.into_iter().flat_map(|link| &link.addresses);
        addresses.filter_map(|a| match a.ip {
            IpAddr::V4(from) => a.broadcast().map(|to| (from, to)),
            IpAddr::V6(_) => None,
        })
    }

    /// Whether `ip` is an address of the device's own: one of `interface`'s, or
    /// one it holds on any other.
    pub(crate) fn is_own(&self, interface: u32, ip: IpAddr) -> bool {
        let here = self.addresses(interface);
        self.own.contains(&ip) || here.iter().any(|a| a.ip == ip)
    }

    /// Whether `ip` is on-link for `interface`.
    pub(crate) fn on_link(&self, interface: u32, ip: IpAddr) -> bool {
        let Some(Link { addresses, .. }) = self.get(interface) else {
            return false;
        };
        let unusable = ip.is_loopback()
            || ip.is_multicast()
            || ip.is_unspecified()
            || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
            || matches!(ip, IpAddr::V6(v6) if is_mapped(v6))
            || self.is_own(interface, ip)
            || addresses.iter().any(|a| a.reserves(ip));
        !unusable && (is_v6_link_local(ip) || addresses.iter().any(|a| a.covers(ip)))
    }
}

/// Whether `ip` carries an IPv4 address, which only a dual-stack socket
/// reports: the caller hands those over as the IPv4 address.
fn is_mapped(ip: Ipv6Addr) -> bool {
    ip.to_ipv4_mapped().is_some()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// An IPv4 address outside the documentation ranges, given as numbers:
    /// `ci/no-hostnames.sh` takes one in a string for a host the code contacts.
    fn v4(octets: [u8; 4]) -> IpAddr {
        IpAddr::from(octets)
    }

    fn address(ip: IpAddr, len: u8) -> LinkAddress {
        LinkAddress::new(ip, len).unwrap()
    }

    fn links(addresses: &[(IpAddr, u8)]) -> Links {
        let mut links = Links::default();
        links.set_own(addresses.iter().map(|(ip, _)| *ip).collect());
        let addresses = addresses.iter().map(|(ip, len)| address(*ip, *len));
        let link = Link {
            addresses: addresses.collect(),
            ..Link::default()
        };
        links.set(1, link);
        links
    }

    fn on_link(links: &Links, ip: IpAddr) -> bool {
        links.on_link(1, ip)
    }

    #[test]
    fn a_prefix_past_the_address_width_is_refused() {
        assert!(LinkAddress::new(Ipv4Addr::LOCALHOST.into(), 32).is_some());
        assert!(LinkAddress::new(Ipv4Addr::LOCALHOST.into(), 33).is_none());
        assert!(LinkAddress::new(Ipv6Addr::LOCALHOST.into(), 128).is_some());
        assert!(LinkAddress::new(Ipv6Addr::LOCALHOST.into(), 129).is_none());
    }

    #[test]
    fn the_directed_broadcast_address_comes_from_the_prefix() {
        let of = |ip, len| address(ip, len).broadcast().map(IpAddr::V4);
        assert_eq!(of(ip("192.0.2.7"), 24), Some(ip("192.0.2.255")));
        assert_eq!(of(v4([10, 1, 2, 3]), 8), Some(v4([10, 255, 255, 255])));
        assert_eq!(of(ip("192.0.2.5"), 30), Some(ip("192.0.2.7")));
        assert_eq!(of(ip("192.0.2.4"), 31), None);
        assert_eq!(of(ip("192.0.2.4"), 32), None);
        assert_eq!(of(ip("192.0.2.4"), 0), None, "never the limited broadcast");
        let last = v4([255, 255, 255, 1]);
        assert_eq!(of(last, 24), None, "nor by a prefix at the end");
        assert_eq!(of(ip("fd00::1"), 64), None);
    }

    #[test]
    fn on_link_is_inside_a_prefix_and_never_a_reserved_or_own_address() {
        let l = links(&[(ip("192.0.2.7"), 24), (ip("fd00:0:0:1::7"), 64)]);
        assert!(on_link(&l, ip("192.0.2.8")));
        assert!(on_link(&l, ip("fd00:0:0:1::8")));
        assert!(on_link(&l, ip("fe80::1")), "link-local, on this interface");
        for refused in [
            ip("192.0.2.7"),
            ip("192.0.2.0"),
            ip("192.0.2.255"),
            v4([192, 0, 3, 1]),
            v4([127, 0, 0, 1]),
            v4([224, 0, 0, 251]),
            v4([0, 0, 0, 0]),
            v4([255, 255, 255, 255]),
            ip("203.0.113.8"),
            ip("::"),
            ip("::1"),
            ip("ff02::fb"),
            ip("fd00:0:0:1::7"),
            ip("fd00:0:0:1::"),
            ip("fd00:0:0:2::8"),
            ip("::ffff:192.0.2.8"),
        ] {
            assert!(!on_link(&l, refused), "{refused}");
        }
        assert!(!l.on_link(2, ip("192.0.2.8")), "another interface");
        assert!(!l.on_link(2, ip("fe80::1")));
    }

    /// Each inside a prefix that would cover it, so that only its kind refuses
    /// it.
    #[test]
    fn an_address_of_no_single_host_is_refused_inside_a_prefix_too() {
        for (ours, len, refused, host) in [
            (v4([127, 0, 0, 5]), 8, v4([127, 0, 0, 1]), None),
            (v4([224, 0, 0, 5]), 24, v4([224, 0, 0, 251]), None),
            (v4([0, 0, 0, 1]), 31, v4([0, 0, 0, 0]), None),
            (v4([255, 255, 255, 254]), 31, v4([255, 255, 255, 255]), None),
            (ip("::5"), 64, ip("::1"), Some(ip("::6"))),
            (ip("::5"), 64, ip("::ffff:192.0.2.8"), Some(ip("::6"))),
            (ip("ff02::5"), 64, ip("ff02::fb"), None),
        ] {
            let l = links(&[(ours, len)]);
            assert!(address(ours, len).covers(refused), "{refused}");
            assert!(!on_link(&l, refused), "{refused}");
            assert!(host.is_none_or(|host| on_link(&l, host)), "{ours}");
        }
    }

    #[test]
    fn an_address_of_another_interface_is_the_devices_own() {
        let mut l = links(&[(ip("192.0.2.7"), 24)]);
        let other = ip("192.0.2.9");
        assert!(on_link(&l, other));
        assert!(l.set_own([other].into()));
        assert!(!on_link(&l, other));
        assert!(!on_link(&l, ip("192.0.2.7")), "nor the interface's own");
        assert!(!l.set_own([other].into()));
    }

    #[test]
    fn a_short_prefix_counts_only_as_its_16_or_64() {
        let l = links(&[(v4([10, 1, 2, 3]), 8), (ip("fd00:0:0:1::7"), 48)]);
        assert!(on_link(&l, v4([10, 1, 200, 1])));
        assert!(!on_link(&l, v4([10, 2, 0, 1])), "in the /8, not the /16");
        assert!(on_link(&l, ip("fd00:0:0:1::8")));
        assert!(!on_link(&l, ip("fd00:0:0:2::8")), "in the /48, not the /64");
        assert!(on_link(&l, v4([10, 1, 255, 255])), "a host of the /8");
    }

    #[test]
    fn a_31_and_a_127_have_two_hosts_and_a_32_has_none() {
        let l = links(&[(ip("192.0.2.4"), 31), (ip("fd00::2"), 127)]);
        assert!(on_link(&l, ip("192.0.2.5")));
        assert!(!on_link(&l, ip("192.0.2.6")));
        assert!(on_link(&l, ip("fd00::3")));
        let l = links(&[(ip("192.0.2.5"), 31)]);
        assert!(on_link(&l, ip("192.0.2.4")));
        let l = links(&[(ip("fd00::3"), 127)]);
        assert!(on_link(&l, ip("fd00::2")), "no subnet-router address");
        let l = links(&[(ip("192.0.2.4"), 32)]);
        assert!(!on_link(&l, ip("192.0.2.5")));
    }
}
