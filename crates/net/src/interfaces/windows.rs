// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What `if-addrs` does not tell on Windows: whether an adapter is a LAN's, and
//! which IPv6 addresses are temporary. Every Ethernet and Wi-Fi adapter can
//! multicast.

use std::io;
use std::net::IpAddr;

use licketysync_net_windows::{adapter, is_temporary};

use super::Extra;

/// One reading; each answer is asked for when it is wanted.
pub(super) struct Extras;

impl Extras {
    #[allow(clippy::unnecessary_wraps, reason = "other systems' reading fails")]
    pub(super) fn read() -> io::Result<Self> {
        Ok(Self)
    }

    /// Of the address `ip` of the interface `index`. `if-addrs` lists none that
    /// is not to be used yet.
    #[allow(clippy::unused_self, clippy::unnecessary_wraps, reason = "as above")]
    pub(super) fn of(&self, _name: &str, index: u32, ip: IpAddr) -> Option<Extra> {
        Some(Extra {
            kind_known: adapter(index).is_ok_and(|adapter| adapter.is_ethernet_segment()),
            multicast: true,
            temporary: ip.is_ipv6() && is_temporary(index, ip).unwrap_or(false),
        })
    }
}
