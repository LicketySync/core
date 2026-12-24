// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The device's network interfaces: which are beacon interfaces
//! (`protocol.md` §3.7), the prefixes of their addresses, and what changed
//! between two readings (TM-22's residual (b)).
//!
//! The interfaces are read through [`Interfaces`], so that tests give a fake
//! list; [`System`] reads the operating system's. A [`Watch`] compares each
//! reading with the one before and says which beacon interfaces came up, had
//! their addresses change or went down (what LAN discovery's rounds and mDNS
//! names follow) and, when they changed, the prefixes that are the LAN for
//! admission ([`crate::node::Behaviour::follow_interfaces`]). When to read is
//! the caller's: nothing here keeps time or waits.
//!
//! A **beacon interface** is up (its link running), not loopback, not
//! point-to-point (so no tunnel, nor most VPNs), of a kind the system
//! source can tell, and can broadcast or multicast. Its addresses' prefixes, a prefix shorter than /16
//! (IPv4) or /64 (IPv6) counting only as that /16 or /64, are the link
//! prefixes, at most [`MAX_LINK_PREFIXES`] of them, so that admission's
//! check of each inbound connection stays bounded.

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;

use crate::admission::Prefix;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux::Extras;
#[cfg(windows)]
use windows::Extras;

/// The most link prefixes a reading yields; past them, the lowest interface
/// indexes' addresses are kept, and the rest count as any address does.
pub const MAX_LINK_PREFIXES: usize = 256;

/// What an interface is, for LAN discovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The loopback interface.
    Loopback,
    /// A point-to-point link: a tunnel or most VPNs.
    PointToPoint,
    /// A link not known to be a LAN (on Windows, an adapter that is neither
    /// Ethernet nor Wi-Fi: see [`System`]); never a beacon interface.
    Unknown,
    /// Any other link, a LAN if it can broadcast or multicast.
    Link {
        /// Whether it can send IPv4 broadcasts (the broadcast carrier).
        broadcast: bool,
        /// Whether it can send multicast (the mDNS carrier).
        multicast: bool,
    },
}

/// One address an interface holds, with its prefix length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address {
    /// The address.
    pub ip: IpAddr,
    /// The length of its prefix, in bits.
    pub prefix_len: u8,
    /// Whether it is an IPv6 address that the system made at random, replaces
    /// within days and still prefers (RFC 8981).
    pub temporary: bool,
}

/// One network interface and its addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    /// The system's index for it, stable while it exists.
    pub index: u32,
    /// Whether its link is up and running.
    pub up: bool,
    /// What it is.
    pub kind: Kind,
    /// Its addresses.
    pub addresses: Vec<Address>,
}

impl Interface {
    /// Whether this is a beacon interface (`protocol.md` §3.7): up, not
    /// loopback, not point-to-point, and able to broadcast or multicast.
    #[must_use]
    pub fn is_beacon_interface(&self) -> bool {
        self.up
            && matches!(
                self.kind,
                Kind::Link {
                    broadcast: true,
                    ..
                } | Kind::Link {
                    multicast: true,
                    ..
                }
            )
    }
}

/// A source of the device's interfaces.
pub trait Interfaces {
    /// The interfaces as they are now.
    ///
    /// # Errors
    ///
    /// When the system cannot list them.
    fn list(&mut self) -> io::Result<Vec<Interface>>;
}

/// The operating system's interfaces, read with `if-addrs`.
///
/// `if-addrs` reports, per address, the interface's index, whether its link
/// is running (`IFF_RUNNING`, or Windows' operational status), whether it is
/// point-to-point, and an IPv4 address's broadcast address. Link-local
/// addresses are listed too (its `link-local` feature).
///
/// What it cannot tell, and what follows:
/// - Whether an IPv6 address is temporary: read from the kernel's own list on
///   Linux and from the address's entry on Windows. On another system none is
///   known to be, so the mDNS carrier would list none.
/// - On Windows it calls an adapter point-to-point only when its type is PPP
///   or tunnel, so a Wintun adapter (a VPN adapter of a virtual type) would
///   pass for a LAN, and it gives every IPv4 address a broadcast address. So
///   each adapter's type is read there too, and only Ethernet and Wi-Fi
///   adapters are a [`Kind::Link`]; any other that is not loopback, PPP or
///   tunnel is [`Kind::Unknown`].
///   It lists only addresses in use there, so one still being checked for a
///   duplicate, as each is after its link comes up, is a change of address
///   once it can be sent from.
/// - On Linux and macOS, the broadcast address comes only with
///   `IFF_BROADCAST`, but whether an interface can multicast is not reported.
///   On Linux its flags are read too: a cellular link (`wwan*`, Android's
///   `rmnet_data*`) can do neither, and is no beacon interface. On macOS every
///   link that is neither loopback nor point-to-point is taken to, which must
///   be closed before mDNS goes out there.
/// - On Linux, an address still being checked for a duplicate is left out, so
///   that it is a change of address once it can be sent from.
/// - An address whose interface has no index (an interface removed or
///   renamed while it is read) is left out: it cannot be told apart from the
///   next reading's.
#[derive(Clone, Copy, Debug, Default)]
pub struct System;

impl Interfaces for System {
    fn list(&mut self) -> io::Result<Vec<Interface>> {
        let all = if_addrs::get_if_addrs()?;
        // After the list: an address without its flags would pass for one that
        // is neither temporary nor being checked.
        let extras = Extras::read()?;
        Ok(group(all.into_iter().filter_map(|entry| {
            let index = entry.index?;
            let (address, broadcast) = match &entry.addr {
                if_addrs::IfAddr::V4(v4) => (
                    Address {
                        ip: IpAddr::V4(v4.ip),
                        prefix_len: v4.prefixlen,
                        temporary: false,
                    },
                    v4.broadcast.is_some(),
                ),
                if_addrs::IfAddr::V6(v6) => (
                    Address {
                        ip: IpAddr::V6(v6.ip),
                        prefix_len: v6.prefixlen,
                        temporary: false,
                    },
                    false,
                ),
            };
            let extra = extras.of(&entry.name, index, address.ip)?;
            Some(Entry {
                index,
                kind_known: extra.kind_known,
                up: entry.is_oper_up(),
                loopback: entry.is_loopback(),
                point_to_point: entry.is_p2p(),
                broadcast,
                multicast: extra.multicast,
                address: Address {
                    temporary: extra.temporary,
                    ..address
                },
            })
        })))
    }
}

/// What `if-addrs` does not tell of an address and its interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Extra {
    /// Whether the interface, unless its flags say loopback or point-to-point,
    /// is a link like any other.
    kind_known: bool,
    /// Whether it can multicast.
    multicast: bool,
    /// Whether the address is temporary, and still to be used.
    temporary: bool,
}

#[cfg(not(any(target_os = "linux", windows)))]
struct Extras;

#[cfg(not(any(target_os = "linux", windows)))]
impl Extras {
    #[allow(clippy::unnecessary_wraps, reason = "other systems' reading fails")]
    fn read() -> io::Result<Self> {
        Ok(Self)
    }

    #[allow(clippy::unused_self, clippy::unnecessary_wraps, reason = "as above")]
    fn of(&self, _name: &str, _index: u32, _ip: IpAddr) -> Option<Extra> {
        Some(Extra {
            kind_known: true,
            multicast: true,
            temporary: false,
        })
    }
}

/// One address of one interface, as the system lists it.
#[derive(Clone, Copy, Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the system's flags, folded into a Kind by group"
)]
struct Entry {
    index: u32,
    kind_known: bool,
    up: bool,
    loopback: bool,
    point_to_point: bool,
    broadcast: bool,
    multicast: bool,
    address: Address,
}

/// The entries grouped by interface, in index order: an interface is up if
/// any entry says so, loopback if any of its addresses is, point-to-point if
/// any entry says so, of an unknown kind if any entry's kind is not known,
/// can broadcast if any IPv4 address has a broadcast address, and can multicast
/// if any entry says so.
fn group(entries: impl Iterator<Item = Entry>) -> Vec<Interface> {
    let mut by_index: BTreeMap<u32, (Entry, Vec<Address>)> = BTreeMap::new();
    for entry in entries {
        let (seen, addresses) = by_index
            .entry(entry.index)
            .or_insert_with(|| (entry, Vec::new()));
        seen.up |= entry.up;
        seen.kind_known &= entry.kind_known;
        seen.loopback |= entry.loopback;
        seen.point_to_point |= entry.point_to_point;
        seen.broadcast |= entry.broadcast;
        seen.multicast |= entry.multicast;
        addresses.push(entry.address);
    }
    by_index
        .into_iter()
        .map(|(index, (seen, mut addresses))| {
            addresses.sort_unstable();
            addresses.dedup();
            let kind = if seen.loopback {
                Kind::Loopback
            } else if seen.point_to_point {
                Kind::PointToPoint
            } else if !seen.kind_known {
                Kind::Unknown
            } else {
                Kind::Link {
                    broadcast: seen.broadcast,
                    multicast: seen.multicast,
                }
            };
            Interface {
                index,
                up: seen.up,
                kind,
                addresses,
            }
        })
        .collect()
}

/// The prefixes of the addresses the beacon interfaces among `interfaces`
/// hold, each once, sorted, at most [`MAX_LINK_PREFIXES`]: lowest interface
/// index first, then lowest address. Loopback, unspecified and multicast
/// addresses, and a prefix length past the address's bits, give none.
#[must_use]
pub fn link_prefixes(interfaces: &[Interface]) -> Vec<Prefix> {
    let mut beacon: Vec<&Interface> = interfaces
        .iter()
        .filter(|i| i.is_beacon_interface())
        .collect();
    beacon.sort_unstable_by_key(|i| i.index);
    let mut addresses: Vec<Address> = Vec::new();
    for interface in beacon {
        let mut own = interface.addresses.clone();
        own.sort_unstable();
        addresses.extend(own);
    }
    let mut prefixes: Vec<Prefix> = Vec::new();
    for address in addresses {
        if prefixes.len() == MAX_LINK_PREFIXES {
            break;
        }
        let ip = address.ip;
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            continue;
        }
        if let Some(prefix) = Prefix::new(ip, address.prefix_len)
            && !prefixes.contains(&prefix)
        {
            prefixes.push(prefix);
        }
    }
    prefixes.sort_unstable();
    prefixes
}

/// What changed between two readings of the interfaces.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// The beacon interfaces that were not one before: new, their link come
    /// up, or no longer loopback or point-to-point. Each needs a round and,
    /// for mDNS, new names with no goodbye for the old.
    pub came_up: Vec<u32>,
    /// The beacon interfaces, beacon interfaces before too, whose addresses
    /// changed, or the carriers they take. Each needs a round and new mDNS names.
    pub addresses_changed: Vec<u32>,
    /// The interfaces that were beacon interfaces and are no longer: gone,
    /// down, or turned into another kind. Their beacons stop.
    pub went_down: Vec<u32>,
    /// The link prefixes ([`link_prefixes`]), when they differ from the last
    /// reading's (the first reading's always).
    pub prefixes: Option<Vec<Prefix>>,
}

impl Changes {
    /// Whether nothing changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.came_up.is_empty()
            && self.addresses_changed.is_empty()
            && self.went_down.is_empty()
            && self.prefixes.is_none()
    }
}

/// The last reading of the interfaces, to say what the next one changed.
#[derive(Clone, Debug, Default)]
pub struct Watch {
    /// Each beacon interface's kind and addresses, sorted, by index.
    beacon: BTreeMap<u32, (Kind, Vec<Address>)>,
    /// The last reading's link prefixes, `None` before the first.
    prefixes: Option<Vec<Prefix>>,
}

impl Watch {
    /// A watch that has seen no reading.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The link prefixes of the last reading, empty before the first.
    #[must_use]
    pub fn prefixes(&self) -> &[Prefix] {
        self.prefixes.as_deref().unwrap_or_default()
    }

    /// Forgets `interface`, so that the next reading takes it as come up if it
    /// is there: its link went down since the last, whatever a reading shows.
    pub fn forget(&mut self, interface: u32) {
        self.beacon.remove(&interface);
    }

    /// Takes a reading and says what changed since the last.
    pub fn update(&mut self, interfaces: &[Interface]) -> Changes {
        let mut beacon = BTreeMap::new();
        for interface in interfaces.iter().filter(|i| i.is_beacon_interface()) {
            let mut addresses = interface.addresses.clone();
            addresses.sort_unstable();
            addresses.dedup();
            beacon.insert(interface.index, (interface.kind, addresses));
        }
        let mut changes = Changes::default();
        for (index, now) in &beacon {
            match self.beacon.get(index) {
                None => changes.came_up.push(*index),
                Some(before) if before != now => changes.addresses_changed.push(*index),
                Some(_) => {}
            }
        }
        changes.went_down = self
            .beacon
            .keys()
            .filter(|index| !beacon.contains_key(index))
            .copied()
            .collect();
        let prefixes = link_prefixes(interfaces);
        if self.prefixes.as_ref() != Some(&prefixes) {
            changes.prefixes = Some(prefixes.clone());
            self.prefixes = Some(prefixes);
        }
        self.beacon = beacon;
        changes
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, reason = "test code")]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    /// Addresses built from octets, which `ci/no-hostnames.sh` would
    /// otherwise read as hosts.
    fn v4(a: u8, b: u8, c: u8, d: u8, prefix_len: u8) -> Address {
        Address {
            ip: IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
            prefix_len,
            temporary: false,
        }
    }

    fn v6(ip: &str, prefix_len: u8) -> Address {
        Address {
            ip: IpAddr::V6(ip.parse::<Ipv6Addr>().unwrap()),
            prefix_len,
            temporary: false,
        }
    }

    const LAN: Kind = Kind::Link {
        broadcast: true,
        multicast: true,
    };

    fn interface(index: u32, kind: Kind, addresses: Vec<Address>) -> Interface {
        Interface {
            index,
            up: true,
            kind,
            addresses,
        }
    }

    fn prefix(address: Address) -> Prefix {
        Prefix::new(address.ip, address.prefix_len).unwrap()
    }

    #[test]
    fn beacon_interfaces_are_up_lans_that_broadcast_or_multicast() {
        let lan = interface(2, LAN, vec![]);
        assert!(lan.is_beacon_interface());
        for (broadcast, multicast, beacon) in [
            (true, false, true),
            (false, true, true),
            (false, false, false),
        ] {
            let i = interface(
                2,
                Kind::Link {
                    broadcast,
                    multicast,
                },
                vec![],
            );
            assert_eq!(i.is_beacon_interface(), beacon, "{i:?}");
        }
        assert!(!interface(1, Kind::Loopback, vec![]).is_beacon_interface());
        assert!(!interface(3, Kind::PointToPoint, vec![]).is_beacon_interface());
        assert!(!interface(4, Kind::Unknown, vec![]).is_beacon_interface());
        let down = Interface { up: false, ..lan };
        assert!(!down.is_beacon_interface());
    }

    /// TM-22 (b): only beacon interfaces' addresses are the LAN, so a
    /// tunnel's or a down link's are not, nor loopback.
    #[test]
    fn link_prefixes_come_from_beacon_interfaces_only() {
        let wifi = v4(192, 168, 1, 20, 24);
        let global = v6("2001:db8:1:2::20", 64);
        let interfaces = [
            interface(1, Kind::Loopback, vec![v4(127, 0, 0, 1, 8)]),
            interface(2, LAN, vec![wifi, global]),
            interface(3, Kind::PointToPoint, vec![v4(100, 64, 0, 7, 32)]),
            Interface {
                up: false,
                ..interface(4, LAN, vec![v4(203, 0, 113, 9, 24)])
            },
        ];
        let mut expected = vec![prefix(wifi), prefix(global)];
        expected.sort_unstable();
        assert_eq!(link_prefixes(&interfaces), expected);
    }

    /// One prefix held by two addresses or two interfaces is listed once;
    /// a /8 counts as its /16, and a /10 IPv6 prefix as its /64.
    #[test]
    fn link_prefixes_are_canonical_and_listed_once() {
        let interfaces = [
            interface(
                2,
                LAN,
                vec![
                    v4(10, 1, 2, 3, 8),
                    v4(10, 1, 9, 9, 8),
                    v6("fe80::1", 10),
                    v6("fe80::2", 64),
                ],
            ),
            interface(5, LAN, vec![v4(10, 1, 200, 1, 16)]),
        ];
        let prefixes = link_prefixes(&interfaces);
        assert_eq!(
            prefixes,
            vec![
                Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)), 16).unwrap(),
                Prefix::new("fe80::".parse().unwrap(), 64).unwrap(),
            ]
        );
        let first = prefixes.first().unwrap();
        assert!(first.contains(IpAddr::V4(Ipv4Addr::new(10, 1, 77, 1))));
        assert!(!first.contains(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))));
    }

    #[test]
    fn unusable_addresses_give_no_prefix() {
        let interfaces = [interface(
            2,
            LAN,
            vec![
                v4(0, 0, 0, 0, 24),
                v4(224, 0, 0, 251, 24),
                v6("::1", 128),
                v6("::", 64),
                v6("ff02::fb", 64),
                v4(192, 168, 1, 2, 33),
                v6("2001:db8::1", 129),
            ],
        )];
        assert_eq!(link_prefixes(&interfaces), []);
    }

    /// A device with thousands of addresses yields a bounded list, the lowest
    /// indexes' first.
    #[test]
    fn link_prefixes_are_bounded() {
        let many: Vec<Interface> = (0..=u8::MAX)
            .rev()
            .flat_map(|a| {
                [
                    interface(
                        u32::from(a) + 10,
                        LAN,
                        vec![v4(10, a, 0, 1, 16), v4(172, 16, a, 1, 24)],
                    ),
                    interface(u32::from(a) + 1000, LAN, vec![v4(192, 168, a, 1, 24)]),
                ]
            })
            .collect();
        let prefixes = link_prefixes(&many);
        assert_eq!(prefixes.len(), MAX_LINK_PREFIXES);
        // Indexes 10 to 137 give two each; index 1000 and on give none.
        assert!(prefixes.contains(&prefix(v4(10, 127, 0, 1, 16))));
        assert!(prefixes.contains(&prefix(v4(172, 16, 127, 1, 24))));
        assert!(!prefixes.contains(&prefix(v4(10, 128, 0, 1, 16))));
        assert!(!prefixes.contains(&prefix(v4(192, 168, 0, 1, 24))));
    }

    #[test]
    fn the_first_reading_brings_every_beacon_interface_up() {
        let mut watch = Watch::new();
        assert_eq!(watch.prefixes(), []);
        let lan = v4(192, 168, 1, 20, 24);
        let changes = watch.update(&[
            interface(1, Kind::Loopback, vec![v4(127, 0, 0, 1, 8)]),
            interface(2, LAN, vec![lan]),
        ]);
        assert_eq!(
            changes,
            Changes {
                came_up: vec![2],
                addresses_changed: vec![],
                went_down: vec![],
                prefixes: Some(vec![prefix(lan)]),
            }
        );
        assert_eq!(watch.prefixes(), [prefix(lan)]);
    }

    /// A first reading with no beacon interface still tells the node (an
    /// empty list), once.
    #[test]
    fn an_empty_first_reading_is_told_once() {
        let mut watch = Watch::new();
        let changes = watch.update(&[]);
        assert_eq!(changes.prefixes, Some(vec![]));
        assert!(!changes.is_empty());
        assert!(watch.update(&[]).is_empty());
    }

    #[test]
    fn an_unchanged_reading_changes_nothing() {
        let mut watch = Watch::new();
        let reading = [interface(2, LAN, vec![v4(192, 168, 1, 20, 24)])];
        watch.update(&reading);
        let mut repeated = reading.clone();
        for interface in &mut repeated {
            interface.addresses.push(v4(192, 168, 1, 20, 24));
        }
        assert!(watch.update(&reading).is_empty());
        assert!(watch.update(&repeated).is_empty());
    }

    /// Joining another Wi-Fi network with the same address takes the link
    /// down and up: a reading while it is down sees it go down, the next one
    /// sees it come up.
    #[test]
    fn a_link_going_down_and_up_is_seen() {
        let mut watch = Watch::new();
        let up = interface(2, LAN, vec![v4(192, 168, 1, 20, 24)]);
        watch.update(core::slice::from_ref(&up));
        let down = Interface {
            up: false,
            ..up.clone()
        };
        let changes = watch.update(&[down]);
        assert_eq!(changes.went_down, vec![2]);
        assert_eq!(changes.prefixes, Some(vec![]));
        let changes = watch.update(&[up]);
        assert_eq!(changes.came_up, vec![2]);
        assert_eq!(changes.went_down, [] as [u32; 0]);
        assert_eq!(changes.addresses_changed, [] as [u32; 0]);
    }

    /// An address change within the prefix is an address change, and the
    /// prefixes stay as they were.
    #[test]
    fn an_address_change_within_the_prefix_keeps_the_prefixes() {
        let mut watch = Watch::new();
        watch.update(&[interface(2, LAN, vec![v6("2001:db8:1:2::a", 64)])]);
        let changes = watch.update(&[interface(2, LAN, vec![v6("2001:db8:1:2::b", 64)])]);
        assert_eq!(
            changes,
            Changes {
                addresses_changed: vec![2],
                ..Changes::default()
            }
        );
    }

    /// Moving to another network: new prefixes.
    #[test]
    fn a_new_network_brings_new_prefixes() {
        let mut watch = Watch::new();
        watch.update(&[interface(2, LAN, vec![v4(192, 168, 1, 20, 24)])]);
        let other = v4(10, 0, 5, 20, 24);
        let changes = watch.update(&[interface(2, LAN, vec![other])]);
        assert_eq!(changes.addresses_changed, vec![2]);
        assert_eq!(changes.prefixes, Some(vec![prefix(other)]));
    }

    /// A LAN interface that turns into a tunnel, or disappears, stops being a
    /// beacon interface; a tunnel appearing is not one.
    #[test]
    fn interfaces_that_go_or_change_kind_go_down() {
        let mut watch = Watch::new();
        watch.update(&[
            interface(2, LAN, vec![v4(192, 168, 1, 20, 24)]),
            interface(3, LAN, vec![v4(192, 168, 7, 20, 24)]),
        ]);
        let changes = watch.update(&[
            interface(3, Kind::PointToPoint, vec![v4(192, 168, 7, 20, 24)]),
            interface(9, Kind::PointToPoint, vec![v4(100, 64, 0, 1, 32)]),
        ]);
        assert_eq!(changes.went_down, vec![2, 3]);
        assert_eq!(changes.came_up, [] as [u32; 0]);
        assert_eq!(changes.prefixes, Some(vec![]));
    }

    #[test]
    fn system_entries_group_by_index() {
        let entry = |index, address, broadcast| Entry {
            index,
            kind_known: true,
            up: true,
            loopback: false,
            point_to_point: false,
            broadcast,
            multicast: true,
            address,
        };
        let lan4 = v4(192, 168, 1, 20, 24);
        let lan6 = v6("fe80::20", 64);
        let interfaces = group(
            [
                entry(4, lan6, false),
                Entry {
                    loopback: true,
                    ..entry(1, v4(127, 0, 0, 1, 8), false)
                },
                Entry {
                    up: false,
                    ..entry(4, lan4, true)
                },
                Entry {
                    point_to_point: true,
                    ..entry(7, v4(100, 64, 0, 1, 32), false)
                },
                entry(8, v6("2001:db8::8", 64), false),
                entry(4, lan6, false),
            ]
            .into_iter(),
        );
        let kinds: Vec<(u32, Kind)> = interfaces.iter().map(|i| (i.index, i.kind)).collect();
        assert_eq!(
            kinds,
            vec![
                (1, Kind::Loopback),
                (4, LAN),
                (7, Kind::PointToPoint),
                (
                    8,
                    Kind::Link {
                        broadcast: false,
                        multicast: true
                    }
                ),
            ]
        );
        let lan = interfaces.get(1).unwrap();
        assert!(lan.up);
        assert_eq!(lan.addresses, vec![lan4, lan6]);
    }

    fn system_entry(index: u32, address: Address) -> Entry {
        Entry {
            index,
            kind_known: true,
            up: true,
            loopback: false,
            point_to_point: false,
            broadcast: false,
            multicast: true,
            address,
        }
    }

    /// The bug: every link was taken to multicast, so a cellular one was a
    /// beacon interface.
    #[test]
    fn regression_a_link_that_can_neither_broadcast_nor_multicast_is_none() {
        let mobile = Entry {
            multicast: false,
            ..system_entry(9, v4(100, 64, 0, 7, 24))
        };
        let interfaces = group([mobile].into_iter());
        assert!(!interfaces.first().unwrap().is_beacon_interface());
        // Any entry that says so is enough.
        let both = [mobile, system_entry(9, v6("fe80::7", 64))];
        let interfaces = group(both.into_iter());
        assert!(interfaces.first().unwrap().is_beacon_interface());
    }

    /// The bug: on Windows, `if-addrs` calls a
    /// Wintun adapter (a VPN's) neither point-to-point nor
    /// loopback and gives its IPv4 address a broadcast address, so it passed
    /// for a LAN. An adapter whose kind is not known is never a beacon
    /// interface, and its prefix is not the LAN.
    #[test]
    fn regression_a_windows_wintun_adapter_is_not_a_beacon_interface() {
        let tunnel = v4(100, 64, 0, 7, 10);
        let interfaces = group(
            [Entry {
                kind_known: false,
                broadcast: true,
                ..system_entry(12, tunnel)
            }]
            .into_iter(),
        );
        let only = interfaces.first().unwrap();
        assert_eq!(only.kind, Kind::Unknown);
        assert!(!only.is_beacon_interface());
        assert_eq!(link_prefixes(&interfaces), []);
        // One entry of unknown kind makes the whole interface unknown.
        let mixed = group(
            [
                system_entry(12, v6("fe80::7", 64)),
                Entry {
                    kind_known: false,
                    ..system_entry(12, tunnel)
                },
            ]
            .into_iter(),
        );
        assert_eq!(mixed.first().unwrap().kind, Kind::Unknown);
    }

    /// A link that holds only a link-local address (an IPv6 link with no
    /// router, two computers on one cable) is a beacon interface.
    #[test]
    fn a_link_local_only_interface_is_a_beacon_interface() {
        let only = v6("fe80::5", 64);
        let interfaces = group([system_entry(6, only)].into_iter());
        let link = interfaces.first().unwrap();
        assert!(link.is_beacon_interface());
        assert_eq!(link_prefixes(&interfaces), [prefix(only)]);
    }

    #[test]
    fn a_link_that_gains_multicast_has_changed() {
        let after = Entry {
            broadcast: true,
            ..system_entry(2, v4(192, 168, 1, 7, 24))
        };
        let before = Entry {
            multicast: false,
            ..after
        };
        let mut watch = Watch::new();
        watch.update(&group([before].into_iter()));
        let changes = watch.update(&group([after].into_iter()));
        assert_eq!(changes.addresses_changed, [2]);
        assert_eq!((changes.came_up, changes.went_down), (vec![], vec![]));
    }

    /// The system's own list reads (in a network namespace whose loopback is
    /// down too), and no loopback, point-to-point or unknown interface in it
    /// is a beacon interface.
    #[test]
    fn the_system_list_reads() {
        let interfaces = System.list().unwrap();
        for interface in &interfaces {
            if !matches!(interface.kind, Kind::Link { .. }) {
                assert!(!interface.is_beacon_interface(), "{interface:?}");
            }
        }
    }

    /// On Windows a link is one exactly when its adapter is on an Ethernet
    /// segment, asked of the system by itself.
    #[cfg(windows)]
    #[test]
    fn windows_links_are_the_ethernet_segments() {
        let interfaces = System.list().unwrap();
        let mut kinds = interfaces.iter().map(|i| i.kind);
        assert!(kinds.any(|kind| kind == Kind::Loopback), "{interfaces:?}");
        for interface in &interfaces {
            let adapter = licketysync_net_windows::adapter(interface.index).unwrap();
            let link = matches!(interface.kind, Kind::Link { .. });
            assert_eq!(link, adapter.is_ethernet_segment(), "{interface:?}");
        }
    }
}
