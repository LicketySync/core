// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the numbers mean that Windows describes an adapter, an address, a route
//! and the time by.

use std::net::IpAddr;
use std::time::Duration;

/// `IF_TYPE_ETHERNET_CSMACD`.
pub const ETHERNET: u32 = 6;
/// `IF_TYPE_IEEE80211`.
pub const WIFI: u32 = 71;
/// `NdisMedium802_3`: frames as on Ethernet, which Wi-Fi adapters present too.
pub const FRAMES_802_3: i32 = 0;
/// `NdisPhysicalMediumWirelessWan`: mobile broadband.
pub const MOBILE: i32 = 8;
/// `NdisPhysicalMediumWiMax`.
pub const WIMAX: i32 = 12;
/// `NET_IF_ACCESS_BROADCAST`.
pub const BROADCAST: i32 = 2;
/// `IfOperStatusUp`.
pub const UP: i32 = 1;
/// `MediaConnectStateDisconnected`.
pub const DISCONNECTED: i32 = 2;
/// `IpDadStateTentative`.
pub const TENTATIVE: i32 = 1;
/// `IpDadStatePreferred`.
pub const PREFERRED: i32 = 4;
/// `IpSuffixOriginRandom`.
pub const RANDOM: i32 = 5;

/// An adapter, as `MIB_IF_ROW2` describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adapter {
    /// Its IANA interface type (`Type`).
    pub kind: u32,
    /// The frames it presents to the system (`MediaType`).
    pub medium: i32,
    /// What carries them (`PhysicalMediumType`); 0 when it does not say.
    pub physical: i32,
    /// How it reaches others (`AccessType`).
    pub access: i32,
    /// Its state (`OperStatus`).
    pub status: i32,
    /// Its medium's state (`MediaConnectState`).
    pub media: i32,
}

impl Adapter {
    /// Whether it is on an Ethernet segment, real, wireless or virtual: the
    /// only links that carry broadcasts to every neighbour. The tunnel adapters
    /// of most VPNs are not: Wintun and `WireGuard`'s driver call themselves
    /// broadcast links too, but of the virtual type (53) and with bare IP
    /// packets for frames. Nor is mobile broadband, whose older drivers pass
    /// for Ethernet in all but what carries the frames. Anything not known to
    /// be a LAN is none.
    #[must_use]
    pub fn is_ethernet_segment(&self) -> bool {
        matches!(self.kind, ETHERNET | WIFI)
            && self.medium == FRAMES_802_3
            && !matches!(self.physical, MOBILE | WIMAX)
            && self.access == BROADCAST
    }

    /// Whether it is up, and its medium not known to be disconnected: some
    /// virtual adapters do not say.
    #[must_use]
    pub fn is_up(&self) -> bool {
        self.status == UP && self.media != DISCONNECTED
    }
}

/// Whether an address in `state` (`DadState`) is still being checked for a
/// duplicate, as each is after its link comes up.
#[must_use]
pub fn is_tentative(state: i32) -> bool {
    state == TENTATIVE
}

/// Whether an address in `state` (`DadState`) whose last bits come from `origin`
/// (`SuffixOrigin`) is a temporary one that is still to be used: Windows calls
/// the last bits of no other random.
#[must_use]
pub fn is_temporary(state: i32, origin: i32) -> bool {
    state == PREFERRED && origin == RANDOM
}

/// The gateway of a route whose next hop is `next`: none when that is
/// unspecified.
#[must_use]
pub fn gateway(next: IpAddr) -> Option<IpAddr> {
    Some(next).filter(|next| !next.is_unspecified())
}

/// The time asleep, from the time since the start and the time `awake` of it,
/// both in units of 100 ns.
#[must_use]
pub fn asleep(awake: u64, since_start: u64) -> Duration {
    Duration::from_nanos(since_start.saturating_sub(awake).saturating_mul(100))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    const CARD: Adapter = Adapter {
        kind: ETHERNET,
        medium: FRAMES_802_3,
        physical: 14,
        access: BROADCAST,
        status: UP,
        media: 1,
    };

    /// The bug: `if-addrs` tells only PPP and tunnel types apart, so Wintun's
    /// adapter passed for a LAN.
    #[test]
    fn regression_only_ethernet_and_wifi_are_a_lan() {
        assert!(CARD.is_ethernet_segment());
        let with = |kind, medium, physical, access| Adapter {
            kind,
            medium,
            physical,
            access,
            ..CARD
        };
        assert!(with(WIFI, FRAMES_802_3, 9, BROADCAST).is_ethernet_segment());
        assert!(with(ETHERNET, FRAMES_802_3, 0, BROADCAST).is_ethernet_segment());
        for (what, other) in [
            ("Wintun", with(53, 19, 0, BROADCAST)),
            ("a virtual type", with(53, FRAMES_802_3, 0, BROADCAST)),
            ("bare IP packets", with(ETHERNET, 19, 0, BROADCAST)),
            ("mobile broadband", with(243, 9, 8, 3)),
            (
                "mobile broadband as Ethernet",
                with(ETHERNET, FRAMES_802_3, 8, BROADCAST),
            ),
            ("WiMAX", with(ETHERNET, FRAMES_802_3, 12, BROADCAST)),
            ("point to point", with(ETHERNET, FRAMES_802_3, 0, 3)),
            ("PPP", with(23, FRAMES_802_3, 0, BROADCAST)),
            ("loopback", with(24, 17, 0, 1)),
        ] {
            assert!(!other.is_ethernet_segment(), "{what}");
        }
    }

    #[test]
    fn an_adapter_is_up_unless_it_or_its_medium_says_otherwise() {
        let with = |status, media| Adapter {
            status,
            media,
            ..CARD
        };
        assert!(with(1, 1).is_up());
        assert!(with(1, 0).is_up());
        assert!(!with(1, 2).is_up());
        assert!(!with(2, 1).is_up());
        assert!(!with(5, 0).is_up());
    }

    #[test]
    fn only_an_address_being_checked_is_tentative() {
        let states = [0, 1, 2, 3, 4].map(is_tentative);
        assert_eq!(states, [false, true, false, false, false]);
    }

    #[test]
    fn only_a_preferred_address_with_a_random_end_is_temporary() {
        assert!(is_temporary(PREFERRED, RANDOM));
        // Deprecated, tentative; from a router's prefix and the adapter's ID.
        for (state, origin) in [(3, RANDOM), (TENTATIVE, RANDOM), (PREFERRED, 4)] {
            assert!(!is_temporary(state, origin), "{state} {origin}");
        }
    }

    #[test]
    fn an_unspecified_next_hop_is_no_gateway() {
        assert_eq!(gateway(Ipv4Addr::UNSPECIFIED.into()), None);
        assert_eq!(gateway(Ipv6Addr::UNSPECIFIED.into()), None);
        let router = Ipv4Addr::new(192, 168, 1, 1).into();
        assert_eq!(gateway(router), Some(router));
    }

    #[test]
    fn the_time_asleep_is_what_the_time_awake_leaves() {
        assert_eq!(asleep(70_000_000, 100_000_000), Duration::from_secs(3));
        assert_eq!(asleep(5, 5), Duration::ZERO);
        assert_eq!(asleep(6, 5), Duration::ZERO);
    }
}
