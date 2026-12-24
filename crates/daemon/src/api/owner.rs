// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which user owns the other end of a loopback connection
//! (`spec/local-api.md` §3.2, item 1).

use std::net::SocketAddr;

/// A user of the system, by number.
pub type Owner = u32;

/// Asks the operating system who made a connection.
pub trait OwnerLookup: Send + Sync + 'static {
    /// The user who owns the established connection from `client` to
    /// `listener`, by the client's own row in the system's table; `None` when
    /// that cannot be learned. May block.
    fn owner(&self, client: SocketAddr, listener: SocketAddr) -> Option<Owner>;
}

/// The operating system's own table, where there is a way to read it. Without
/// one the browser listener is not offered.
#[cfg_attr(
    target_os = "linux",
    expect(clippy::unnecessary_wraps, reason = "other systems have none")
)]
#[must_use]
pub(crate) fn system() -> Option<Box<dyn OwnerLookup>> {
    #[cfg(target_os = "linux")]
    return Some(Box::new(linux::ProcNet));
    #[cfg(not(target_os = "linux"))]
    None
}

#[cfg(target_os = "linux")]
pub(super) mod linux {
    use std::fs::File;
    use std::io::{BufRead, BufReader};
    use std::net::{IpAddr, SocketAddr};

    use super::{Owner, OwnerLookup};

    /// `/proc/net/tcp`, and `/proc/net/tcp6` for a client with an IPv6
    /// socket.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct ProcNet;

    /// The kernel fills the table while others change it, and can then miss a
    /// row: a table without it is read again.
    const READS: usize = 3;

    impl OwnerLookup for ProcNet {
        fn owner(&self, client: SocketAddr, listener: SocketAddr) -> Option<Owner> {
            for _ in 0..READS {
                for table in ["/proc/self/net/tcp", "/proc/self/net/tcp6"] {
                    let Ok(file) = File::open(table) else {
                        continue;
                    };
                    match find(BufReader::new(file), client, listener) {
                        Found::Owner(owner) => return Some(owner),
                        Found::NotEstablished => return None,
                        Found::Nothing => {}
                    }
                }
            }
            None
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Found {
        Owner(Owner),
        /// The row is there, but shows no owner to trust.
        NotEstablished,
        Nothing,
    }

    /// `TCP_ESTABLISHED`.
    const ESTABLISHED: &str = "01";

    /// Looks for the client's row: the one whose local address is the
    /// client's and whose remote one is the listener's.
    pub(crate) fn find(table: impl BufRead, client: SocketAddr, listener: SocketAddr) -> Found {
        for line in table.lines().skip(1).map_while(Result::ok) {
            let mut fields = line.split_ascii_whitespace().skip(1);
            let (Some(local), Some(remote), Some(state)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if !(is(local, client) && is(remote, listener)) {
                continue;
            }
            // tx_queue:rx_queue, tr:tm->when, retrnsmt, uid.
            let owner = fields.nth(3).and_then(|uid| uid.parse().ok());
            return match owner {
                Some(owner) if state == ESTABLISHED => Found::Owner(owner),
                _ => Found::NotEstablished,
            };
        }
        Found::Nothing
    }

    /// Whether a table's address is `address`, an IPv4 one, also written as
    /// IPv6 (`::ffff:127.0.0.1`).
    fn is(text: &str, address: SocketAddr) -> bool {
        let IpAddr::V4(ip) = address.ip() else {
            return false;
        };
        // The kernel prints each 32-bit word of the address as a number in
        // the machine's own byte order.
        let v4 = format!("{:08X}", u32::from_ne_bytes(ip.octets()));
        let Some((ip, port)) = text.split_once(':') else {
            return false;
        };
        let ip_is_it = ip == v4 || {
            let mapped = u32::from_ne_bytes([0, 0, 0xff, 0xff]);
            ip.strip_prefix("0000000000000000")
                .and_then(|ip| ip.strip_prefix(&format!("{mapped:08X}")))
                == Some(v4.as_str())
        };
        ip_is_it && port == format!("{:04X}", address.port())
    }
}
