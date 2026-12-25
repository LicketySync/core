// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Inbound admission by source address (TM-22's residuals (b) and (i)).
//!
//! `libp2p-connection-limits` counts inbound connections across every
//! source, so one host can hold every pending or established slot. This
//! behaviour counts them by where they come from, and refuses one past:
//!
//! - [`Limits::max_pending_incoming_per_source`] connections in their
//!   handshake from one source;
//! - [`Limits::max_pending_incoming_per_budget`] in their handshake from one
//!   address class ([`Class`]: the LAN or the rest) over one transport
//!   ([`Carrier`]: QUIC or TCP), so that connections from the internet cannot
//!   take the LAN's slots, nor QUIC's TCP's;
//! - [`Limits::max_established_incoming_per_source`] established inbound
//!   connections from one source;
//! - [`Limits::max_unproved_incoming_per_class`] established inbound
//!   connections of one class whose peers have proved no key to a folder yet,
//!   which the service tells ([`Behaviour::proved`]), so that strangers hold
//!   neither every slot nor, from the internet, any of the LAN's.
//!
//! A source is the remote IP address (an IPv4-mapped IPv6 address counting as
//! the IPv4 address it carries), exactly, except that an IPv6 address beyond
//! the LAN counts by its /64, a host's usual share of the internet. The LAN is
//! what is on-link as `protocol.md` §3.7 defines it, inside the prefix of an
//! address one of this device's beacon interfaces holds (no tunnel or VPN is
//! one), a prefix shorter than /16
//! (IPv4) or /64 (IPv6) counting only as that /16 or /64
//! ([`Behaviour::set_link_prefixes`]), so that the global IPv6 addresses of a
//! home network's devices are each a source of their own; and, whatever the
//! interfaces, loopback, the private ranges (10/8, 172.16/12, 192.168/16,
//! `fc00::/7`) and link-local (169.254/16, `fe80::/10`). The interfaces are
//! told, not read here: QUIC reports only its listener's (often unspecified)
//! address as the local one, so the remote address is judged against the
//! interfaces' prefixes. Unlike §3.7, nothing inside a prefix is excluded (the
//! device's own addresses, multicast, a prefix's network or broadcast
//! address): such a source, which only a forged packet carries, is counted
//! like any other. An inbound address that is not IP over TCP or UDP is
//! refused. Outbound connections are not counted here.
//!
//! A slot is released when its connection fails or closes, as the swarm
//! reports it ([`FromSwarm::ListenFailure`], [`FromSwarm::ConnectionClosed`]),
//! whichever behaviour refused it.

use core::convert::Infallible;
use core::fmt;
use core::task::{Context, Poll};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libp2p_core::multiaddr::Protocol;
use libp2p_core::transport::PortUse;
use libp2p_core::{Endpoint, Multiaddr};
use libp2p_identity::PeerId;
use libp2p_swarm::behaviour::{ConnectionClosed, ListenFailure};
use libp2p_swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm, dummy,
};

use crate::limits::Limits;

/// Where an address lies, for the pending budgets and that of strangers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    /// Loopback, private or link-local.
    Lan,
    /// Everything else.
    Public,
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Lan => "the LAN",
            Self::Public => "beyond the LAN",
        })
    }
}

/// The transport an inbound connection came over.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Carrier {
    /// QUIC, over UDP.
    Quic,
    /// TCP.
    Tcp,
}

impl fmt::Display for Carrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Quic => "QUIC",
            Self::Tcp => "TCP",
        })
    }
}

/// The prefix of an address a beacon interface of this device holds: the
/// remote addresses inside it are on-link (`protocol.md` §3.7). Two
/// addresses of one prefix make equal values: only the prefix's own bits are
/// kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    address: IpAddr,
    len: u8,
}

impl Prefix {
    /// The prefix of `address` with `len` bits, or `None` when `len` is past
    /// the address's 32 or 128 bits. A prefix shorter than /16 (IPv4) or /64
    /// (IPv6) counts only as that /16 or /64.
    #[must_use]
    pub fn new(address: IpAddr, len: u8) -> Option<Self> {
        let (bits, shortest) = match address {
            IpAddr::V4(_) => (32, 16),
            IpAddr::V6(_) => (128, 64),
        };
        let len = len.max(shortest);
        (len <= bits).then(|| Self {
            address: mask(address, len),
            len,
        })
    }

    /// Whether `ip` lies inside this prefix.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.address.is_ipv4() == ip.is_ipv4() && mask(ip, self.len) == self.address
    }
}

/// `ip` with every bit past the first `len` cleared; `len` is at most the
/// address's 32 or 128 bits (a longer one clears nothing).
pub(crate) fn mask(ip: IpAddr, len: u8) -> IpAddr {
    let len = u32::from(len);
    match ip {
        IpAddr::V4(v4) => {
            let mask = u32::MAX
                .checked_shl(32_u32.saturating_sub(len))
                .unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX
                .checked_shl(128_u32.saturating_sub(len))
                .unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// The source of an inbound connection, as this behaviour counts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Source {
    /// The address counted: exact, or an IPv6 /64 with the rest zero.
    pub key: IpAddr,
    /// Its class.
    pub class: Class,
    /// The transport.
    pub carrier: Carrier,
}

impl Source {
    /// The source of a connection from `remote`, given the prefixes of the
    /// beacon interfaces, or `None` when `remote` is not IP over TCP or UDP.
    #[must_use]
    pub fn of(remote: &Multiaddr, link: &[Prefix]) -> Option<Self> {
        let mut parts = remote.iter();
        let ip = match parts.next()? {
            Protocol::Ip4(ip) => IpAddr::V4(ip),
            Protocol::Ip6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
            _ => return None,
        };
        let carrier = match parts.next()? {
            Protocol::Tcp(_) => Carrier::Tcp,
            Protocol::Udp(_) => Carrier::Quic,
            _ => return None,
        };
        let class = if link.iter().any(|p| p.contains(ip)) {
            Class::Lan
        } else {
            class_of(ip)
        };
        let key = match ip {
            IpAddr::V6(v6) if class == Class::Public => IpAddr::V6(slash_64(v6)),
            other => other,
        };
        Some(Self {
            key,
            class,
            carrier,
        })
    }
}

fn class_of(ip: IpAddr) -> Class {
    let lan = match ip {
        IpAddr::V4(v4) => is_lan_v4(v4),
        IpAddr::V6(v6) => is_lan_v6(v6),
    };
    if lan { Class::Lan } else { Class::Public }
}

fn is_lan_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private() || ip.is_link_local()
}

fn is_lan_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    // fc00::/7 (unique local) and fe80::/10 (link-local).
    ip.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
}

fn slash_64(ip: Ipv6Addr) -> Ipv6Addr {
    let s = ip.segments();
    Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0)
}

/// Why this behaviour refused an inbound connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refused {
    /// The remote address is not IP over TCP or UDP.
    NotIp,
    /// [`Limits::max_pending_incoming_per_source`] from this source.
    PendingPerSource {
        /// The limit.
        limit: u32,
    },
    /// [`Limits::max_pending_incoming_per_budget`] from this class over this
    /// transport.
    PendingPerBudget {
        /// The class.
        class: Class,
        /// The transport.
        carrier: Carrier,
        /// The limit.
        limit: u32,
    },
    /// [`Limits::max_established_incoming_per_source`] from this source.
    EstablishedPerSource {
        /// The limit.
        limit: u32,
    },
    /// [`Limits::max_unproved_incoming_per_class`] from this class.
    UnprovedPerClass {
        /// The class.
        class: Class,
        /// The limit.
        limit: u32,
    },
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotIp => f.write_str("inbound address is not IP over TCP or UDP"),
            Self::PendingPerSource { limit } => {
                write!(f, "at most {limit} pending inbound connections a source")
            }
            Self::PendingPerBudget {
                class,
                carrier,
                limit,
            } => write!(
                f,
                "at most {limit} pending inbound connections from {class} over {carrier}"
            ),
            Self::EstablishedPerSource { limit } => {
                write!(
                    f,
                    "at most {limit} established inbound connections a source"
                )
            }
            Self::UnprovedPerClass { class, limit } => write!(
                f,
                "at most {limit} inbound connections from {class} whose peers proved no key"
            ),
        }
    }
}

impl std::error::Error for Refused {}

/// The admission behaviour. Its handler runs no protocol; the node keeps only
/// its verdicts.
#[derive(Debug)]
pub struct Behaviour {
    per_source: u32,
    per_budget: u32,
    established_per_source: u32,
    unproved_per_class: u32,
    link: Vec<Prefix>,
    pending: HashMap<ConnectionId, Source>,
    established: HashMap<ConnectionId, Source>,
    /// Those of `established` whose peers proved a key.
    proved: HashSet<ConnectionId>,
}

impl Behaviour {
    /// The behaviour with the bounds of `limits`.
    #[must_use]
    pub fn new(limits: &Limits) -> Self {
        Self {
            per_source: limits.max_pending_incoming_per_source,
            per_budget: limits.max_pending_incoming_per_budget,
            established_per_source: limits.max_established_incoming_per_source,
            unproved_per_class: limits.max_unproved_incoming_per_class,
            link: Vec::new(),
            pending: HashMap::new(),
            established: HashMap::new(),
            proved: HashSet::new(),
        }
    }

    /// The peer of `connection` proved a key to a folder that is open on it
    /// now, so it counts no more as a stranger's. Answers whether it did until
    /// now: not an outbound connection, nor one that is gone.
    pub fn proved(&mut self, connection: ConnectionId) -> bool {
        self.established.contains_key(&connection) && self.proved.insert(connection)
    }

    /// Sets the prefixes of the addresses this device's beacon interfaces
    /// (`protocol.md` §3.7) hold: the
    /// LAN, for every connection admitted from now on. Called whenever they
    /// change; until the first call, only the fixed LAN ranges count. Only
    /// the first [`MAX_LINK_PREFIXES`](crate::interfaces::MAX_LINK_PREFIXES)
    /// are kept, so that each inbound connection's check stays bounded.
    pub fn set_link_prefixes(&mut self, mut prefixes: Vec<Prefix>) {
        prefixes.truncate(crate::interfaces::MAX_LINK_PREFIXES);
        self.link = prefixes;
    }

    /// The prefixes [`Self::set_link_prefixes`] set last.
    pub(crate) fn link_prefixes(&self) -> &[Prefix] {
        &self.link
    }

    fn release(&mut self, connection: ConnectionId) {
        self.pending.remove(&connection);
        self.established.remove(&connection);
        self.proved.remove(&connection);
    }
}

fn count(table: &HashMap<ConnectionId, Source>, matches: impl Fn(&Source) -> bool) -> usize {
    table.values().filter(|s| matches(s)).count()
}

/// Whether `n` held reaches `limit`.
fn at(limit: u32, n: usize) -> bool {
    match u32::try_from(n) {
        Ok(n) => n >= limit,
        Err(_) => true,
    }
}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        _local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        let source = Source::of(remote_addr, &self.link)
            .ok_or_else(|| ConnectionDenied::new(Refused::NotIp))?;
        if at(
            self.per_source,
            count(&self.pending, |s| s.key == source.key),
        ) {
            return Err(ConnectionDenied::new(Refused::PendingPerSource {
                limit: self.per_source,
            }));
        }
        if at(
            self.per_budget,
            count(&self.pending, |s| {
                s.class == source.class && s.carrier == source.carrier
            }),
        ) {
            return Err(ConnectionDenied::new(Refused::PendingPerBudget {
                class: source.class,
                carrier: source.carrier,
                limit: self.per_budget,
            }));
        }
        self.pending.insert(connection_id, source);
        Ok(())
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        _peer: PeerId,
        _local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        // Out of the pending count either way; a refusal here is then
        // reported as a `ListenFailure`, which releases nothing more. Counted
        // as the source it was pending as, whatever the prefixes say now.
        let source = match self.pending.remove(&connection_id) {
            Some(source) => source,
            None => Source::of(remote_addr, &self.link)
                .ok_or_else(|| ConnectionDenied::new(Refused::NotIp))?,
        };
        if at(
            self.established_per_source,
            count(&self.established, |s| s.key == source.key),
        ) {
            return Err(ConnectionDenied::new(Refused::EstablishedPerSource {
                limit: self.established_per_source,
            }));
        }
        let unproved = self.established.iter().filter(|(connection, held)| {
            held.class == source.class && !self.proved.contains(connection)
        });
        if at(self.unproved_per_class, unproved.count()) {
            return Err(ConnectionDenied::new(Refused::UnprovedPerClass {
                class: source.class,
                limit: self.unproved_per_class,
            }));
        }
        self.established.insert(connection_id, source);
        Ok(dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        _peer: PeerId,
        _addr: &Multiaddr,
        _role_override: Endpoint,
        _port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ListenFailure(ListenFailure { connection_id, .. })
            | FromSwarm::ConnectionClosed(ConnectionClosed { connection_id, .. }) => {
                self.release(connection_id);
            }
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _peer_id: PeerId,
        _connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(&mut self, _cx: &mut Context<'_>) -> Poll<ToSwarm<Infallible, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, reason = "test code")]
mod tests {
    use libp2p_core::ConnectedPoint;
    use libp2p_swarm::ListenError;
    use licketysync_keys::device::Libp2pIdentity;
    use licketysync_keys::secret::DeviceSeed;

    use super::*;

    /// The peer of a public test seed, never a real key (TM-6).
    fn peer() -> PeerId {
        crate::identity::peer_id(&Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes(
            [0x5a; 32],
        )))
        .unwrap()
    }

    fn addr(s: &str) -> Multiaddr {
        s.parse().unwrap()
    }

    fn source(s: &str) -> Source {
        Source::of(&addr(s), &[]).unwrap()
    }

    /// The LAN's IPv4 ranges at their edges, built from octets (not written
    /// as addresses, which `ci/no-hostnames.sh` would read as hosts).
    fn lan_v4() -> [Ipv4Addr; 7] {
        [
            Ipv4Addr::new(127, 0, 0, 2),
            Ipv4Addr::new(10, 1, 2, 3),
            Ipv4Addr::new(10, 255, 255, 255),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(172, 31, 255, 1),
            Ipv4Addr::new(192, 168, 1, 9),
            Ipv4Addr::new(169, 254, 0, 1),
        ]
    }

    #[test]
    fn lan_addresses_are_lan_and_exact() {
        for ip in lan_v4() {
            for remote in [
                format!("/ip4/{ip}/tcp/1"),
                format!("/ip4/{ip}/udp/1/quic-v1"),
                format!("/ip6/::ffff:{ip}/tcp/1"),
            ] {
                let s = source(&remote);
                assert_eq!((s.class, s.key), (Class::Lan, IpAddr::V4(ip)), "{remote}");
            }
        }
        for (remote, key) in [
            ("/ip6/::1/tcp/1", "::1"),
            ("/ip6/fd00::1:2:3:4:5/tcp/1", "fd00::1:2:3:4:5"),
            ("/ip6/fc00::1:2:3:4:5/tcp/1", "fc00::1:2:3:4:5"),
            ("/ip6/fe80::1:2:3:4/tcp/1", "fe80::1:2:3:4"),
            ("/ip6/febf::1:2:3:4/tcp/1", "febf::1:2:3:4"),
        ] {
            let s = source(remote);
            assert_eq!(s.class, Class::Lan, "{remote}");
            assert_eq!(s.key, key.parse::<IpAddr>().unwrap(), "{remote}");
        }
    }

    #[test]
    fn public_ipv4_is_exact_and_public_ipv6_is_its_64() {
        let s = source("/ip4/203.0.113.7/tcp/1");
        assert_eq!(
            (s.class, s.key),
            (Class::Public, "203.0.113.7".parse().unwrap())
        );
        // Just outside 172.16/12, fc00::/7 and fe80::/10.
        for ip in [
            Ipv4Addr::new(172, 32, 0, 1),
            Ipv4Addr::new(172, 15, 255, 255),
            Ipv4Addr::new(11, 0, 0, 1),
            Ipv4Addr::new(192, 169, 0, 1),
            Ipv4Addr::new(169, 255, 0, 1),
        ] {
            let s = source(&format!("/ip4/{ip}/tcp/1"));
            assert_eq!((s.class, s.key), (Class::Public, IpAddr::V4(ip)), "{ip}");
        }
        assert_eq!(source("/ip6/fe00::1/tcp/1").class, Class::Public);
        assert_eq!(source("/ip6/fec0::1/tcp/1").class, Class::Public);
        let a = source("/ip6/2001:db8:1:2:aaaa:bbbb:cccc:dddd/tcp/1");
        let b = source("/ip6/2001:db8:1:2::1/udp/1/quic-v1");
        let c = source("/ip6/2001:db8:1:3::1/tcp/1");
        assert_eq!(a.class, Class::Public);
        assert_eq!(a.key, "2001:db8:1:2::".parse::<IpAddr>().unwrap());
        assert_eq!(a.key, b.key);
        assert_ne!(a.key, c.key);
    }

    /// An IPv4-mapped IPv6 address, as a dual-stack socket reports one, is
    /// the IPv4 address it carries, not a /64 shared with every IPv4 host.
    #[test]
    fn ipv4_mapped_ipv6_counts_as_its_ipv4_address() {
        let p = source("/ip6/::ffff:203.0.113.7/tcp/1");
        assert_eq!(p, source("/ip4/203.0.113.7/tcp/1"));
        assert_ne!(p, source("/ip6/::ffff:203.0.113.8/tcp/1"));
    }

    #[test]
    fn transport_is_tcp_or_quic_and_anything_else_is_no_source() {
        assert_eq!(source("/ip4/127.0.0.1/tcp/1").carrier, Carrier::Tcp);
        assert_eq!(
            source("/ip4/127.0.0.1/udp/1/quic-v1").carrier,
            Carrier::Quic
        );
        for other in [
            "/dns4/peer.invalid/tcp/1",
            "/ip4/127.0.0.1",
            "/ip4/127.0.0.1/ip4/127.0.0.2",
            "",
        ] {
            assert_eq!(Source::of(&addr(other), &[]), None, "{other}");
        }
    }

    fn limits() -> Limits {
        Limits::default()
    }

    struct Node {
        behaviour: Behaviour,
        next: usize,
    }

    impl Node {
        fn new() -> Self {
            Self {
                behaviour: Behaviour::new(&limits()),
                next: 0,
            }
        }

        fn id(&mut self) -> ConnectionId {
            self.next += 1;
            ConnectionId::new_unchecked(self.next)
        }

        /// A pending inbound connection from `remote`: its id, or the refusal.
        fn pend(&mut self, remote: &str) -> Result<ConnectionId, Refused> {
            let id = self.id();
            let local = addr("/ip4/127.0.0.1/tcp/9");
            match self
                .behaviour
                .handle_pending_inbound_connection(id, &local, &addr(remote))
            {
                Ok(()) => Ok(id),
                Err(denied) => Err(*denied.downcast_ref::<Refused>().unwrap()),
            }
        }

        fn establish(&mut self, id: ConnectionId, remote: &str) -> Result<(), Refused> {
            let local = addr("/ip4/127.0.0.1/tcp/9");
            self.behaviour
                .handle_established_inbound_connection(id, peer(), &local, &addr(remote))
                .map(|dummy::ConnectionHandler| ())
                .map_err(|denied| *denied.downcast_ref::<Refused>().unwrap())
        }

        fn fail(&mut self, id: ConnectionId) {
            let local = addr("/ip4/127.0.0.1/tcp/9");
            let error = ListenError::Aborted;
            self.behaviour
                .on_swarm_event(FromSwarm::ListenFailure(ListenFailure {
                    local_addr: &local,
                    send_back_addr: &local,
                    error: &error,
                    connection_id: id,
                    peer_id: None,
                }));
        }

        fn close(&mut self, id: ConnectionId) {
            let local = addr("/ip4/127.0.0.1/tcp/9");
            let endpoint = ConnectedPoint::Listener {
                local_addr: local.clone(),
                send_back_addr: local,
            };
            self.behaviour
                .on_swarm_event(FromSwarm::ConnectionClosed(ConnectionClosed {
                    peer_id: peer(),
                    connection_id: id,
                    endpoint: &endpoint,
                    cause: None,
                    remaining_established: 0,
                }));
        }
    }

    /// TM-22's residual (b): one source holds at most 4 pending slots, and
    /// another source still gets one.
    #[test]
    fn a_source_holds_at_most_4_pending_and_another_still_gets_in() {
        let mut node = Node::new();
        for _ in 0..4 {
            node.pend("/ip4/127.0.0.2/tcp/1").unwrap();
        }
        // Same source over the other transport, or from another port.
        assert_eq!(
            node.pend("/ip4/127.0.0.2/udp/7/quic-v1"),
            Err(Refused::PendingPerSource { limit: 4 })
        );
        assert_eq!(
            node.pend("/ip4/127.0.0.2/tcp/2"),
            Err(Refused::PendingPerSource { limit: 4 })
        );
        node.pend("/ip4/127.0.0.3/tcp/1").unwrap();
    }

    /// A public IPv6 host's whole /64 is one source.
    #[test]
    fn a_public_ipv6_64_is_one_source() {
        let mut node = Node::new();
        for n in 1..=4 {
            node.pend(&format!("/ip6/2001:db8::{n}/tcp/1")).unwrap();
        }
        assert_eq!(
            node.pend("/ip6/2001:db8::ffff:5/tcp/1"),
            Err(Refused::PendingPerSource { limit: 4 })
        );
        node.pend("/ip6/2001:db8:0:1::1/tcp/1").unwrap();
    }

    /// The 8 pending slots of each class and transport: public QUIC full
    /// leaves public TCP and LAN QUIC their own.
    #[test]
    fn each_class_and_transport_has_its_own_8_pending() {
        let mut node = Node::new();
        for n in 1..=8 {
            node.pend(&format!("/ip4/203.0.113.{n}/udp/1/quic-v1"))
                .unwrap();
        }
        assert_eq!(
            node.pend("/ip4/203.0.113.9/udp/1/quic-v1"),
            Err(Refused::PendingPerBudget {
                class: Class::Public,
                carrier: Carrier::Quic,
                limit: 8
            })
        );
        for n in 1..=8 {
            node.pend(&format!("/ip4/203.0.113.{n}/tcp/1")).unwrap();
        }
        assert_eq!(
            node.pend("/ip4/203.0.113.9/tcp/1"),
            Err(Refused::PendingPerBudget {
                class: Class::Public,
                carrier: Carrier::Tcp,
                limit: 8
            })
        );
        for n in 1..=8 {
            node.pend(&format!("/ip4/127.0.0.{n}/udp/1/quic-v1"))
                .unwrap();
        }
        for n in 1..=8 {
            node.pend(&format!("/ip4/127.0.1.{n}/tcp/1")).unwrap();
        }
        assert_eq!(
            node.pend("/ip4/127.0.2.1/tcp/1"),
            Err(Refused::PendingPerBudget {
                class: Class::Lan,
                carrier: Carrier::Tcp,
                limit: 8
            })
        );
    }

    #[test]
    fn a_non_ip_address_is_refused() {
        let mut node = Node::new();
        assert_eq!(node.pend("/dns4/peer.invalid/tcp/1"), Err(Refused::NotIp));
        assert_eq!(
            node.establish(ConnectionId::new_unchecked(99), "/dns4/peer.invalid/tcp/1"),
            Err(Refused::NotIp)
        );
    }

    /// A failed handshake, and an established connection, give the pending
    /// slot back.
    #[test]
    fn a_pending_slot_is_released_on_failure_and_on_establishment() {
        let mut node = Node::new();
        let remote = "/ip4/127.0.0.2/tcp/1";
        let first = node.pend(remote).unwrap();
        let second = node.pend(remote).unwrap();
        node.pend(remote).unwrap();
        node.pend(remote).unwrap();
        node.pend(remote).unwrap_err();
        node.fail(first);
        let again = node.pend(remote).unwrap();
        node.pend(remote).unwrap_err();
        node.establish(second, remote).unwrap();
        node.pend(remote).unwrap();
        node.pend(remote).unwrap_err();
        // An unknown id changes nothing.
        node.fail(ConnectionId::new_unchecked(1_000));
        node.close(ConnectionId::new_unchecked(1_000));
        node.pend(remote).unwrap_err();
        node.fail(again);
        node.pend(remote).unwrap();
    }

    /// TM-22's residual (i): one source holds at most 4 established inbound
    /// connections, another still gets one, and a closed or refused one
    /// gives its slot back.
    #[test]
    fn a_source_holds_at_most_4_established_and_closing_one_frees_it() {
        let mut node = Node::new();
        let remote = "/ip4/127.0.0.2/udp/1/quic-v1";
        let mut held = || {
            let id = node.pend(remote).unwrap();
            node.establish(id, remote).unwrap();
            id
        };
        let (first, second) = (held(), held());
        held();
        held();
        let fifth = node.pend(remote).unwrap();
        assert_eq!(
            node.establish(fifth, remote),
            Err(Refused::EstablishedPerSource { limit: 4 })
        );
        // The swarm reports the refusal; it releases nothing held.
        node.fail(fifth);
        let other = node.pend("/ip4/127.0.0.3/tcp/1").unwrap();
        node.establish(other, "/ip4/127.0.0.3/tcp/1").unwrap();
        node.close(first);
        let id = node.pend(remote).unwrap();
        node.establish(id, remote).unwrap();
        let full = node.pend(remote).unwrap();
        node.establish(full, remote).unwrap_err();
        // A connection another behaviour refused after this one admitted it:
        // the swarm reports the failure, which frees its slot.
        node.close(second);
        let refused_later = node.pend(remote).unwrap();
        node.establish(refused_later, remote).unwrap();
        node.fail(refused_later);
        let id = node.pend(remote).unwrap();
        node.establish(id, remote).unwrap();
        let full = node.pend(remote).unwrap();
        node.establish(full, remote).unwrap_err();
    }

    /// TM-22 (i): strangers of one class hold at most 6 connections, over both
    /// transports, and the other class still gets in; one whose peer proves a
    /// key makes room, once, and one that closes does too.
    #[test]
    fn a_class_holds_at_most_6_connections_that_proved_no_key() {
        let mut node = Node::new();
        let held = |node: &mut Node, remote: String| {
            let id = node.pend(&remote).unwrap();
            node.establish(id, &remote).map(|()| id)
        };
        let lan = |n: u8| format!("/ip4/127.0.0.{n}/tcp/1");
        let first = held(&mut node, lan(1)).unwrap();
        for n in 2..=3 {
            held(&mut node, lan(n)).unwrap();
        }
        for n in 1..=3 {
            held(&mut node, format!("/ip4/127.0.0.{n}/udp/1/quic-v1")).unwrap();
        }
        let full = Err(Refused::UnprovedPerClass {
            class: Class::Lan,
            limit: 6,
        });
        assert_eq!(held(&mut node, lan(9)), full);
        for n in 1..=6 {
            held(&mut node, format!("/ip4/203.0.113.{n}/tcp/1")).unwrap();
        }
        held(&mut node, "/ip4/203.0.113.9/tcp/1".to_owned()).unwrap_err();

        assert!(node.behaviour.proved(first));
        assert!(!node.behaviour.proved(first));
        // Not a connection that is held: it makes no room.
        assert!(!node.behaviour.proved(ConnectionId::new_unchecked(1_000)));
        let seventh = held(&mut node, lan(9)).unwrap();
        assert_eq!(held(&mut node, lan(10)), full);
        node.close(seventh);
        held(&mut node, lan(10)).unwrap();
        assert_eq!(held(&mut node, lan(11)), full);
        // The proved one held no stranger's place, and leaves none.
        node.close(first);
        assert_eq!(held(&mut node, lan(11)), full);
        assert!(node.behaviour.proved.is_empty());
    }

    /// Outbound connections are this side's own, never counted or refused.
    #[test]
    fn outbound_connections_are_not_counted() {
        let mut node = Node::new();
        let to = addr("/ip4/127.0.0.2/tcp/1");
        for n in 0..10 {
            node.behaviour
                .handle_established_outbound_connection(
                    ConnectionId::new_unchecked(n),
                    peer(),
                    &to,
                    Endpoint::Dialer,
                    PortUse::Reuse,
                )
                .unwrap();
        }
        for _ in 0..4 {
            node.pend("/ip4/127.0.0.2/tcp/1").unwrap();
        }
        assert!(node.behaviour.established.is_empty());
    }

    fn prefix(address: &str, len: u8) -> Prefix {
        Prefix::new(address.parse().unwrap(), len).unwrap()
    }

    /// The bug the reviews found: two hosts of one home network, on global
    /// IPv6 addresses in its /64, were one public source, so that one device
    /// on the Wi-Fi could hold the slots of every IPv6 peer on it. Inside an
    /// interface's prefix they are the LAN, each a source of its own.
    #[test]
    fn regression_two_hosts_in_one_on_link_global_64_are_two_lan_sources() {
        let a = "/ip6/2001:db8:1:2::a/tcp/1";
        let b = "/ip6/2001:db8:1:2::b/udp/1/quic-v1";
        let off = |s: &str| Source::of(&addr(s), &[]).unwrap();
        assert_eq!(off(a).key, off(b).key);
        assert_eq!(off(a).class, Class::Public);
        let link = [prefix("2001:db8:1:2::1", 64)];
        let on = |s: &str| Source::of(&addr(s), &link).unwrap();
        assert_eq!(on(a).class, Class::Lan);
        assert_eq!(on(a).key, "2001:db8:1:2::a".parse::<IpAddr>().unwrap());
        assert_ne!(on(a).key, on(b).key);
        // Another /64 of the same /48 is not on-link.
        let other = on("/ip6/2001:db8:1:3::a/tcp/1");
        assert_eq!(other.class, Class::Public);
        assert_eq!(other.key, "2001:db8:1:3::".parse::<IpAddr>().unwrap());

        let mut node = Node::new();
        node.behaviour.set_link_prefixes(link.to_vec());
        for _ in 0..4 {
            node.pend(a).unwrap();
        }
        node.pend(a).unwrap_err();
        node.pend(b).unwrap();
    }

    /// A prefix keeps only its own bits, so two addresses of one network
    /// make one prefix; it never holds an address of the other family.
    #[test]
    fn a_prefix_is_its_network_and_one_family() {
        let v4 = |d| IpAddr::V4(Ipv4Addr::new(192, 168, 1, d));
        assert_eq!(Prefix::new(v4(5), 24), Prefix::new(v4(200), 24));
        assert_ne!(Prefix::new(v4(5), 25), Prefix::new(v4(200), 25));
        assert_eq!(prefix("2001:db8:1:2::a", 64), prefix("2001:db8:1:2::b", 48));
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 5).to_ipv6_mapped());
        let ipv4 = Prefix::new(v4(5), 32).unwrap();
        assert!(ipv4.contains(v4(5)));
        assert!(!ipv4.contains(mapped));
        assert!(!prefix("::ffff:0:0", 96).contains(v4(5)));
        assert!(!prefix("::", 64).contains(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert_eq!(Prefix::new(v4(5), 33), None);
        assert_eq!(Prefix::new(mapped, 129), None);
    }

    /// Admission keeps at most 256 link prefixes, whoever sets them.
    #[test]
    fn at_most_256_link_prefixes_are_kept() {
        let many: Vec<Prefix> = (0..=u16::from(u8::MAX) + 44)
            .map(|n| {
                let [a, b] = n.to_be_bytes();
                Prefix::new(IpAddr::V4(Ipv4Addr::new(10, a, b, 0)), 24).unwrap()
            })
            .collect();
        assert_eq!(many.len(), 300);
        let mut node = Node::new();
        node.behaviour.set_link_prefixes(many.clone());
        assert_eq!(
            node.behaviour.link,
            many.get(..crate::interfaces::MAX_LINK_PREFIXES).unwrap()
        );
    }

    /// A LAN numbered from public IPv4 or from 100.64/10 is on-link when an
    /// interface holds an address there; a prefix shorter than /16 or /64
    /// counts only as that /16 or /64.
    #[test]
    fn on_link_ipv4_and_short_prefixes() {
        // Addresses built from octets, which `ci/no-hostnames.sh` would
        // otherwise read as hosts.
        let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        let tcp = |ip: IpAddr| format!("/ip4/{ip}/tcp/1");
        let link = [
            Prefix::new(v4(203, 0, 113, 1), 24).unwrap(),
            Prefix::new(v4(100, 64, 0, 1), 10).unwrap(),
        ];
        let class = |s: &str| Source::of(&addr(s), &link).unwrap().class;
        assert_eq!(class("/ip4/203.0.113.200/tcp/1"), Class::Lan);
        assert_eq!(class(&tcp(v4(203, 0, 114, 1))), Class::Public);
        // 100.64/10 taken as 100.64/16.
        assert_eq!(class(&tcp(v4(100, 64, 200, 1))), Class::Lan);
        assert_eq!(class(&tcp(v4(100, 65, 0, 1))), Class::Public);
        let wide = [prefix("2001:db8::1", 32)];
        let class6 = |s: &str| Source::of(&addr(s), &wide).unwrap().class;
        assert_eq!(class6("/ip6/2001:db8::9/tcp/1"), Class::Lan);
        assert_eq!(class6("/ip6/2001:db8:0:1::9/tcp/1"), Class::Public);
        // Families do not mix; an IPv4-mapped address is judged as IPv4.
        assert_eq!(class("/ip6/::ffff:203.0.113.9/tcp/1"), Class::Lan);
        assert_eq!(class6("/ip4/203.0.113.9/tcp/1"), Class::Public);
    }

    #[test]
    fn a_prefix_is_at_most_the_address_and_contains_its_edges() {
        let v4: IpAddr = "203.0.113.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(Prefix::new(v4, 33).is_none());
        assert!(Prefix::new(v6, 129).is_none());
        let host = Prefix::new(v4, 32).unwrap();
        assert!(host.contains(v4));
        assert!(!host.contains("203.0.113.2".parse().unwrap()));
        let all6 = Prefix::new(v6, 128).unwrap();
        assert!(all6.contains(v6));
        assert!(!all6.contains("2001:db8::2".parse().unwrap()));
        let net = Prefix::new(v4, 24).unwrap();
        assert!(net.contains("203.0.113.0".parse().unwrap()));
        assert!(net.contains("203.0.113.255".parse().unwrap()));
        let octets = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        assert!(!net.contains(octets(203, 0, 112, 255)));
        // /0 counts as /16 and /64.
        assert!(!Prefix::new(v4, 0).unwrap().contains(octets(203, 1, 0, 1)));
        assert!(Prefix::new(v4, 0).unwrap().contains(octets(203, 0, 0, 1)));
        assert!(
            !Prefix::new(v6, 0)
                .unwrap()
                .contains("2001:db8:0:1::1".parse().unwrap())
        );
    }

    /// A connection keeps the source it was admitted as when the prefixes
    /// change before it is established.
    #[test]
    fn a_pending_connection_keeps_its_source_when_the_prefixes_change() {
        let mut node = Node::new();
        let remote = "/ip6/2001:db8:1:2::a/tcp/1";
        let id = node.pend(remote).unwrap();
        node.behaviour
            .set_link_prefixes(vec![prefix("2001:db8:1:2::1", 64)]);
        node.establish(id, remote).unwrap();
        let held = node.behaviour.established.get(&id).unwrap();
        assert_eq!(held.class, Class::Public);
    }

    #[test]
    fn refusals_say_what_was_exceeded() {
        for (refused, said) in [
            (Refused::NotIp, "inbound address is not IP over TCP or UDP"),
            (
                Refused::PendingPerSource { limit: 4 },
                "at most 4 pending inbound connections a source",
            ),
            (
                Refused::PendingPerBudget {
                    class: Class::Lan,
                    carrier: Carrier::Quic,
                    limit: 8,
                },
                "at most 8 pending inbound connections from the LAN over QUIC",
            ),
            (
                Refused::PendingPerBudget {
                    class: Class::Public,
                    carrier: Carrier::Tcp,
                    limit: 8,
                },
                "at most 8 pending inbound connections from beyond the LAN over TCP",
            ),
            (
                Refused::EstablishedPerSource { limit: 4 },
                "at most 4 established inbound connections a source",
            ),
            (
                Refused::UnprovedPerClass {
                    class: Class::Public,
                    limit: 6,
                },
                "at most 6 inbound connections from beyond the LAN whose peers proved no key",
            ),
        ] {
            assert_eq!(refused.to_string(), said);
        }
    }
}
