// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What `if-addrs` does not tell on Linux: which interfaces can multicast, and
//! which IPv6 addresses are temporary or not to be used yet.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv6Addr};

use nix::ifaddrs::getifaddrs;
use nix::net::if_::InterfaceFlags;

use super::Extra;

/// The kernel's list of this thread's network namespace.
const IPV6_ADDRESSES: &str = "/proc/thread-self/net/if_inet6";
/// `IFA_F_TEMPORARY`, `IFA_F_DEPRECATED` and `IFA_F_TENTATIVE`.
const TEMPORARY: u8 = 0x01;
const DEPRECATED: u8 = 0x20;
const TENTATIVE: u8 = 0x40;

/// One reading.
pub(super) struct Extras {
    multicast: BTreeSet<String>,
    flags: BTreeMap<(u32, Ipv6Addr), u8>,
}

impl Extras {
    pub(super) fn read() -> io::Result<Self> {
        let multicast = getifaddrs()?
            .filter(|entry| entry.flags.contains(InterfaceFlags::IFF_MULTICAST))
            .map(|entry| entry.interface_name);
        // Without the list, as without IPv6, no address is known to be
        // temporary, and the mDNS carrier lists none.
        let flags = std::fs::read_to_string(IPV6_ADDRESSES).unwrap_or_default();
        Ok(Self {
            multicast: multicast.collect(),
            flags: flags.lines().filter_map(flags_of).collect(),
        })
    }

    /// Of the address `ip` of the interface `name`, `index`; `None` for one not
    /// to be used yet.
    pub(super) fn of(&self, name: &str, index: u32, ip: IpAddr) -> Option<Extra> {
        let flags = match ip {
            IpAddr::V4(_) => 0,
            IpAddr::V6(ip) => self.flags.get(&(index, ip)).copied().unwrap_or_default(),
        };
        (flags & TENTATIVE == 0).then(|| Extra {
            kind_known: true,
            multicast: self.multicast.contains(name),
            temporary: flags & (TEMPORARY | DEPRECATED) == TEMPORARY,
        })
    }
}

/// The interface, address and flags in a `line` of the kernel's list: in
/// hexadecimal, the address, the interface's index, the prefix length, the scope
/// and the flags, then the interface's name.
fn flags_of(line: &str) -> Option<((u32, Ipv6Addr), u8)> {
    let mut fields = line.split_ascii_whitespace();
    let address = u128::from_str_radix(fields.next()?, 16).ok()?;
    let index = u32::from_str_radix(fields.next()?, 16).ok()?;
    let flags = u8::from_str_radix(fields.nth(2)?, 16).ok()?;
    Some(((index, Ipv6Addr::from(address)), flags))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;

    const LINE: &str = "20010db8000000000000000000000009 1f 40 00 01     wlan0";

    fn ip() -> Ipv6Addr {
        "2001:db8::9".parse().unwrap()
    }

    #[test]
    fn a_line_of_the_kernels_list_gives_the_flags_of_an_address() {
        assert_eq!(flags_of(LINE), Some(((0x1f, ip()), 1)));
        for wrong in ["", "x", "00 01 40 00", "00 01 40 00 zz lo"] {
            assert_eq!(flags_of(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn an_address_is_temporary_while_preferred_and_left_out_while_tentative() {
        let of = |flags| {
            let extras = Extras {
                multicast: ["wlan0".to_owned()].into(),
                flags: [((3, ip()), flags)].into(),
            };
            extras.of("wlan0", 3, ip().into())
        };
        let temporary = |flags| of(flags).unwrap().temporary;
        assert!(temporary(TEMPORARY));
        assert!(!temporary(TEMPORARY | DEPRECATED));
        assert!(!temporary(0));
        assert!(!temporary(0x80));
        assert_eq!(of(TEMPORARY | TENTATIVE), None);
        assert_eq!(of(0x80 | TENTATIVE), None);
    }

    #[test]
    fn what_was_not_read_is_neither_multicast_nor_temporary() {
        let extras = Extras {
            multicast: ["wlan0".to_owned()].into(),
            flags: [((3, ip()), TEMPORARY)].into(),
        };
        let v4 = IpAddr::from([192, 168, 1, 9]);
        let seen = |name, index, ip| {
            let extra = extras.of(name, index, ip).unwrap();
            assert!(extra.kind_known);
            (extra.multicast, extra.temporary)
        };
        assert_eq!(seen("wlan0", 3, ip().into()), (true, true));
        assert_eq!(seen("wlan0", 3, v4), (true, false));
        assert_eq!(seen("wwan0", 3, v4), (false, false));
        assert_eq!(seen("wlan0", 4, ip().into()), (true, false));
    }
}
