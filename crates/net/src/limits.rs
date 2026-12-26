// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Every bound the transport sets (TM-2, TM-22), in one place, with its
//! default. What is fixed here is that each one exists, is set explicitly
//! rather than left at a library's default, and is checked before a swarm is
//! built.
//!
//! What these bound, and what they do not. TM-22 is the list of what the
//! transports as built leave open: its lettered residuals (b) to (i), each
//! with the phase that closes it, all required before 1.0. A new one is added
//! there, not here. The bullets below are the ones that bear on these bounds,
//! those of the swarm's QUIC and TCP, each with TM-22's letter where it has
//! one; the WebTransport listener's (feature `webtransport`, off by default)
//! are in TM-22 only.
//!
//! - At most [`Limits::max_established_total`] connections, each holding at
//!   most [`Limits::connection_receive_window`] bytes a peer sent and this
//!   side has not read, on QUIC. Of them at most
//!   [`Limits::max_established_incoming`] inbound, fewer than in all, so that
//!   this side's own dials keep the rest, and at most
//!   [`Limits::max_established_incoming_per_source`] from one source
//!   ([`crate::admission`]). Anyone can finish a handshake with a fresh
//!   identity, so of one address class at most
//!   [`Limits::max_unproved_incoming_per_class`] are held for peers that have
//!   proved no key, and a peer that opens no sync stream within
//!   [`Limits::first_stream_timeout`] is closed.
//! - At most [`Limits::max_pending_incoming`] connections in their handshake
//!   as the swarm counts them, each ended by [`Limits::handshake_timeout`]; of
//!   them at most [`Limits::max_pending_incoming_per_source`] from one source
//!   and [`Limits::max_pending_incoming_per_budget`] from one address class
//!   (LAN or not) over one transport ([`crate::admission`]). On TCP a
//!   connection one past is refused at once and costs only its socket (the
//!   TCP flood and pending lockout tests); on QUIC it is refused with one
//!   packet, before any TLS work ([`crate::quic`]). Sources enough to fill a
//!   class's budget lock that class out of that transport for the handshake
//!   timeout, renewably (TM-22's residual (b)).
//! - At most [`QUIC_MAX_WAITING_ATTEMPTS`] attempts a QUIC listener wait to be
//!   put to those limits; one whose source is not validated never is.
//! - A closing TCP connection keeps its slot for at most
//!   [`Limits::close_timeout`], whether or not its peer reads
//!   ([`crate::muxer`]).
//! - No new connection while the process's resident memory is above
//!   [`Limits::max_process_memory_bytes`] (`libp2p-memory-connection-limits`,
//!   read at most every 100 ms). A node is built only on an operating system
//!   where that limit exists, [`has_memory_limit`]: Linux, Android, macOS and
//!   Windows. Elsewhere [`crate::node::build`] refuses with
//!   [`BuildError::NoMemoryLimitOnThisPlatform`](crate::node::BuildError::NoMemoryLimitOnThisPlatform),
//!   so that no node there takes a connection without it; and where the memory
//!   cannot be read as the node starts, as on Linux without `/proc`, with
//!   [`BuildError::MemoryUnreadable`](crate::node::BuildError::MemoryUnreadable).
//!   A later reading that fails keeps the last one.
//! - On iOS, therefore, no node at all (TM-22's residual (d)).
//!   `libp2p-memory-connection-limits` 0.6 does not build for iOS (its
//!   sysinfo 0.38 uses libc items that libc 0.2.190 and later keep for
//!   macOS), so `net` is built there without it and refuses to start until
//!   phase 4 brings one (an iOS memory check of `net`'s own, or an upstream
//!   release on a sysinfo that builds for iOS), required before 1.0.
//! - On TCP, at most 256 KiB a stream that a peer sent and this side has not
//!   read: yamux's connection window is fixed at
//!   [`Limits::max_streams_per_connection`] times 256 KiB ([`crate::muxer`]),
//!   so no stream's window grows, however a remote answers yamux's pings.
//!   The cost: one TCP stream carries at most about 256 KiB a round trip.
//!   yamux keeps each frame as an allocation of its own, so a stream may have
//!   at most [`MAX_UNREAD_FRAMES`](crate::muxer::MAX_UNREAD_FRAMES) unread,
//!   and none longer than its window. With a frame of which the last byte
//!   is unread, kept whole: under 850 KiB a stream, and one part-read frame of
//!   up to 256 KiB a connection.
//! - And not bounded: the memory behind a QUIC connection's unread bytes.
//!   [`Limits::connection_receive_window`] counts bytes, not memory. The
//!   socket beneath quinn hands it one datagram a buffer ([`crate::quic`]), so
//!   a small frame no longer keeps a read of 64 KiB, but no total is stated for
//!   a connection yet, and the process memory limit above only refuses new
//!   ones. TM-22's residual (h) requires it before 1.0.

use core::fmt;
use core::time::Duration;

use licketysync_protocol::limits::HELLO_TIMEOUT;

/// The most streams a connection may have: yamux's connection window, fixed
/// at 256 KiB a stream ([`crate::muxer`]), is then at most 1 GiB, yamux's
/// default ceiling.
pub const YAMUX_MAX_STREAMS: u32 = 4096;

/// QUIC: the most connection attempts of one listener that wait, for their
/// source's validation or for the swarm's answer. A packet that would start one
/// more is dropped unanswered, and an honest dialer sends it again.
pub const QUIC_MAX_WAITING_ATTEMPTS: usize = 64;

/// QUIC: the bytes one waiting attempt may add to its first packet. A TLS
/// client hello with a post-quantum key share takes two packets.
pub const QUIC_WAITING_ATTEMPT_BYTES: u64 = 64 << 10;

/// QUIC: the bytes one listener's waiting attempts may add in all.
pub const QUIC_WAITING_ATTEMPTS_BYTES: u64 = 1 << 20;

/// Whether `net` has its process-memory limit on the operating system `os`,
/// named as [`std::env::consts::OS`] names it. [`crate::node::build`] asks
/// this of the OS it runs on and builds no node where the answer is no.
///
/// Yes on Linux, Android, macOS and Windows, the systems besides iOS that the
/// project builds `net` for, where `libp2p-memory-connection-limits` is
/// compiled in and reads the process's resident memory through
/// `memory-stats`. No on iOS, where it is not compiled in (TM-22's residual
/// (d): `net` refuses to start there until the limit exists). No on every
/// other OS too: the project neither builds
/// `net` for nor tests any of them, and on most `memory-stats` reads nothing,
/// so the limit would refuse nothing.
#[must_use]
pub fn has_memory_limit(os: &str) -> bool {
    matches!(os, "linux" | "android" | "macos" | "windows")
}

/// The bounds of one node. Build one with [`Limits::default`] and change what
/// a test or a phase needs; [`Limits::check`] runs before a swarm is built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Inbound connections still in their handshake (TCP: multistream-select,
    /// TLS and yamux; QUIC: its handshake). One past it is refused at once.
    pub max_pending_incoming: u32,
    /// Inbound connections still in their handshake from one source (an IP
    /// address, or a public IPv6 /64; [`crate::admission`]). One past it is
    /// refused at once.
    pub max_pending_incoming_per_source: u32,
    /// Inbound connections still in their handshake from one address class
    /// (the LAN, or the rest) over one transport (QUIC, or TCP). One past it
    /// is refused at once. The four budgets' sum is, by default,
    /// [`Limits::max_pending_incoming`].
    pub max_pending_incoming_per_budget: u32,
    /// Outbound connections still in their handshake.
    pub max_pending_outgoing: u32,
    /// Established inbound connections. Fewer than
    /// [`Limits::max_established_total`], so that connections anyone can
    /// make leave room for this side's own dials.
    pub max_established_incoming: u32,
    /// Established inbound connections from one source, as
    /// [`Limits::max_pending_incoming_per_source`] counts sources.
    pub max_established_incoming_per_source: u32,
    /// Established inbound connections from one address class (the LAN, or the
    /// rest) whose peers have not proved a key to a folder
    /// ([`crate::node::Behaviour::proved`]). One past it is refused. At most
    /// [`Limits::max_established_incoming`]; the two classes' are fewer in all
    /// by default, so that strangers never hold every inbound slot.
    pub max_unproved_incoming_per_class: u32,
    /// Established outbound connections.
    pub max_established_outgoing: u32,
    /// Established connections with one peer, both directions.
    pub max_established_per_peer: u32,
    /// Established connections in all.
    pub max_established_total: u32,
    /// No connection is accepted or dialed while the process's resident
    /// memory is above this many bytes. No node is built where this cannot be
    /// enforced, iOS among them ([`has_memory_limit`]; TM-22's residual (d)).
    pub max_process_memory_bytes: usize,
    /// A connection's handshake ends with an error after this long (TCP:
    /// the whole upgrade; QUIC: its handshake, at most the idle timeout).
    pub handshake_timeout: Duration,
    /// A connection with no open stream is closed after this long.
    pub idle_timeout: Duration,
    /// An inbound connection whose peer has opened no sync stream after this
    /// long is closed, whatever other streams it has open. From then on the
    /// conversation has deadlines of its own (`protocol.md` 3.3).
    pub first_stream_timeout: Duration,
    /// TCP: closing a connection ends with an error after this long, sent or
    /// not, and its slot is free; a remote that does not read would otherwise
    /// hold it ([`crate::muxer`]). QUIC's close waits for nobody. On
    /// Linux and Android the system then gives up what the peer has not taken
    /// once it has taken nothing for this long (`tcp`). Between 1 ms, below
    /// which they would take it for no limit, and [`Limits::idle_timeout`].
    pub close_timeout: Duration,
    /// Streams open at once on one connection, in both directions. The swarm's
    /// QUIC lets the remote open half of them, rounded down (and no
    /// unidirectional one), and holds the next back; the WebTransport listener
    /// lets it open all of them, of either kind; on yamux one past it, opened
    /// by either side, ends the connection. Between 2 and
    /// [`YAMUX_MAX_STREAMS`]. The protocol runs one stream per connection
    /// (`protocol.md` 3.1) and nothing else opens one, so two are in use when
    /// each side opens one.
    pub max_streams_per_connection: u32,
    /// Inbound streams still negotiating their protocol, per connection; the
    /// swarm takes no further stream from the connection until one finishes.
    pub max_negotiating_inbound_streams: u32,
    /// A stream's protocol negotiation (multistream-select), inbound or
    /// outbound, ends with an error after this long, and the stream is
    /// dropped. At most [`Limits::idle_timeout`].
    pub negotiation_timeout: Duration,
    /// Streams of the sync protocol the remote may open over one
    /// connection's whole life; later ones are refused in negotiation. The
    /// protocol runs one stream per connection (`protocol.md` 3.1).
    pub max_inbound_sync_streams: u32,
    /// QUIC: bytes the remote may send on one connection before this side reads
    /// them and, on the swarm's QUIC, bytes this side keeps until the remote
    /// acknowledges them.
    pub connection_receive_window: u32,
    /// QUIC: bytes the remote may send on one stream before this side reads
    /// them.
    pub stream_receive_window: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_pending_incoming: 32,
            max_pending_incoming_per_source: 4,
            max_pending_incoming_per_budget: 8,
            max_pending_outgoing: 32,
            max_established_incoming: 20,
            max_established_incoming_per_source: 4,
            max_unproved_incoming_per_class: 6,
            max_established_outgoing: 32,
            max_established_per_peer: 2,
            max_established_total: 32,
            max_process_memory_bytes: 1 << 30,
            handshake_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(30),
            first_stream_timeout: HELLO_TIMEOUT,
            close_timeout: Duration::from_secs(2),
            max_streams_per_connection: 4,
            max_negotiating_inbound_streams: 4,
            negotiation_timeout: Duration::from_secs(5),
            max_inbound_sync_streams: 1,
            connection_receive_window: 4 << 20,
            stream_receive_window: 4 << 20,
        }
    }
}

/// A [`Limits`] that cannot be built: the field and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitsError {
    /// The field at fault.
    pub field: &'static str,
    /// What it must be.
    pub rule: &'static str,
}

impl fmt::Display for LimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "limit {} {}", self.field, self.rule)
    }
}

impl std::error::Error for LimitsError {}

impl Limits {
    /// Checks the bounds against each other and against what the libraries
    /// accept, so that building a swarm never panics on them.
    ///
    /// # Errors
    ///
    /// [`LimitsError`] naming the first field at fault.
    pub fn check(&self) -> Result<(), LimitsError> {
        let fail = |field, rule| Err(LimitsError { field, rule });
        if self.max_established_incoming >= self.max_established_total {
            return fail(
                "max_established_incoming",
                "must be less than max_established_total",
            );
        }
        if self.max_pending_incoming_per_source == 0
            || self.max_pending_incoming_per_source > self.max_pending_incoming_per_budget
        {
            return fail(
                "max_pending_incoming_per_source",
                "must be between 1 and max_pending_incoming_per_budget",
            );
        }
        if self.max_established_incoming_per_source == 0 {
            return fail("max_established_incoming_per_source", "must be at least 1");
        }
        if self.max_unproved_incoming_per_class == 0
            || self.max_unproved_incoming_per_class > self.max_established_incoming
        {
            return fail(
                "max_unproved_incoming_per_class",
                "must be between 1 and max_established_incoming",
            );
        }
        // QUIC lets the remote have half of them.
        if self.max_streams_per_connection < 2
            || self.max_streams_per_connection > YAMUX_MAX_STREAMS
        {
            return fail(
                "max_streams_per_connection",
                "must be between 2 and YAMUX_MAX_STREAMS",
            );
        }
        if self.max_negotiating_inbound_streams == 0 {
            return fail("max_negotiating_inbound_streams", "must be at least 1");
        }
        if self.negotiation_timeout.is_zero() {
            return fail("negotiation_timeout", "must be longer than zero");
        }
        if self.handshake_timeout.is_zero() {
            return fail("handshake_timeout", "must be longer than zero");
        }
        if self.first_stream_timeout.is_zero() {
            return fail("first_stream_timeout", "must be longer than zero");
        }
        if self.idle_timeout.is_zero() {
            return fail("idle_timeout", "must be longer than zero");
        }
        if self.close_timeout < Duration::from_millis(1) {
            return fail("close_timeout", "must be at least 1 ms");
        }
        // QUIC's idle timeout is a u32 of milliseconds; a longer one would be
        // cut short.
        if u32::try_from(self.idle_timeout.as_millis()).is_err() {
            return fail("idle_timeout", "must fit in u32 milliseconds");
        }
        if self.handshake_timeout > self.idle_timeout {
            return fail("handshake_timeout", "must not be longer than idle_timeout");
        }
        if self.close_timeout > self.idle_timeout {
            return fail("close_timeout", "must not be longer than idle_timeout");
        }
        if self.negotiation_timeout > self.idle_timeout {
            return fail(
                "negotiation_timeout",
                "must not be longer than idle_timeout",
            );
        }
        if self.stream_receive_window == 0 || self.connection_receive_window == 0 {
            return fail(
                "stream_receive_window",
                "and connection_receive_window must be at least 1",
            );
        }
        if self.stream_receive_window > self.connection_receive_window {
            return fail(
                "stream_receive_window",
                "must not be more than connection_receive_window",
            );
        }
        Ok(())
    }

    /// QUIC's idle timeout in milliseconds, as [`Limits::check`] allows.
    pub(crate) fn idle_timeout_millis(&self) -> u32 {
        u32::try_from(self.idle_timeout.as_millis()).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TM-22's residual (d): no node on iOS until it has a memory limit.
    #[test]
    fn ios_has_no_memory_limit_so_no_node_is_built_there() {
        assert!(!has_memory_limit("ios"));
    }

    #[test]
    fn linux_android_macos_and_windows_have_the_memory_limit() {
        for os in ["linux", "android", "macos", "windows"] {
            assert!(has_memory_limit(os), "{os}");
        }
    }

    /// An OS the project neither builds nor tests is refused, as are the
    /// other Apple systems (whose memory `memory-stats` does not read) and
    /// names not spelled as `std::env::consts::OS` spells them.
    #[test]
    fn every_other_os_has_no_memory_limit() {
        for os in [
            "freebsd", "openbsd", "netbsd", "tvos", "watchos", "visionos", "", "IOS", "Linux",
        ] {
            assert!(!has_memory_limit(os), "{os}");
        }
    }

    #[test]
    fn defaults_pass_their_own_check() {
        assert_eq!(Limits::default().check(), Ok(()));
    }

    /// A source may hold a whole budget; and a budget or a source's share
    /// above the totals is allowed, the totals then binding first.
    #[test]
    fn admission_bounds_may_reach_or_pass_the_totals() {
        let mut limits = Limits::default();
        limits.max_pending_incoming_per_source = limits.max_pending_incoming_per_budget;
        assert_eq!(limits.check(), Ok(()));
        limits.max_pending_incoming_per_budget = limits.max_pending_incoming + 1;
        limits.max_established_incoming_per_source = limits.max_established_incoming + 1;
        assert_eq!(limits.check(), Ok(()));
    }

    /// The defaults as TM-22 and the threat model's 3.10 quote them (32
    /// pending, 4 a source and 8 a class and transport, 20 established
    /// inbound of 32, 4 a source and 6 a class unproved, the 10 s to a first
    /// stream, the 5 s handshake timeout, the 2 s close timeout, 4 streams and
    /// 4 negotiating with the 5 s negotiation timeout, QUIC's 4 MiB connection
    /// window) and the rest, and yamux's stream ceiling as this module derives
    /// it: changing one changes this test and those texts together.
    #[test]
    fn defaults_are_the_values_the_threat_model_quotes() {
        let quoted = Limits {
            max_pending_incoming: 32,
            max_pending_incoming_per_source: 4,
            max_pending_incoming_per_budget: 8,
            max_pending_outgoing: 32,
            max_established_incoming: 20,
            max_established_incoming_per_source: 4,
            max_unproved_incoming_per_class: 6,
            max_established_outgoing: 32,
            max_established_per_peer: 2,
            max_established_total: 32,
            max_process_memory_bytes: 1 << 30,
            handshake_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(30),
            first_stream_timeout: Duration::from_secs(10),
            close_timeout: Duration::from_secs(2),
            max_streams_per_connection: 4,
            max_negotiating_inbound_streams: 4,
            negotiation_timeout: Duration::from_secs(5),
            max_inbound_sync_streams: 1,
            connection_receive_window: 4 * 1024 * 1024,
            stream_receive_window: 4 * 1024 * 1024,
        };
        assert_eq!(Limits::default(), quoted);
        // 1 GiB over 256 KiB.
        assert_eq!(YAMUX_MAX_STREAMS, (1 << 30) / (256 << 10));
    }

    #[test]
    fn a_close_may_take_from_1_ms_to_the_idle_timeout() {
        let mut limits = Limits::default();
        for close_timeout in [Duration::from_millis(1), limits.idle_timeout] {
            limits.close_timeout = close_timeout;
            assert_eq!(limits.check(), Ok(()));
        }
    }

    /// A change to the defaults and the field its check must name.
    type Case = (fn(&mut Limits), &'static str);

    #[test]
    fn each_rule_names_its_field() {
        let cases: [Case; 21] = [
            (
                |l| l.max_unproved_incoming_per_class = 0,
                "max_unproved_incoming_per_class",
            ),
            (
                |l| l.max_unproved_incoming_per_class = l.max_established_incoming + 1,
                "max_unproved_incoming_per_class",
            ),
            (
                |l| l.first_stream_timeout = Duration::ZERO,
                "first_stream_timeout",
            ),
            (
                |l| l.max_pending_incoming_per_source = 0,
                "max_pending_incoming_per_source",
            ),
            (
                |l| l.max_pending_incoming_per_source = l.max_pending_incoming_per_budget + 1,
                "max_pending_incoming_per_source",
            ),
            (
                |l| l.max_established_incoming_per_source = 0,
                "max_established_incoming_per_source",
            ),
            (
                |l| l.max_established_incoming = l.max_established_total,
                "max_established_incoming",
            ),
            (
                |l| l.max_streams_per_connection = 1,
                "max_streams_per_connection",
            ),
            (
                |l| l.max_streams_per_connection = YAMUX_MAX_STREAMS + 1,
                "max_streams_per_connection",
            ),
            (
                |l| l.max_negotiating_inbound_streams = 0,
                "max_negotiating_inbound_streams",
            ),
            (
                |l| l.negotiation_timeout = Duration::ZERO,
                "negotiation_timeout",
            ),
            (
                |l| l.negotiation_timeout = l.idle_timeout * 2,
                "negotiation_timeout",
            ),
            // However long: longer than the idle timeout is refused, as it is
            // for the handshake timeout.
            (
                |l| l.negotiation_timeout = Duration::MAX,
                "negotiation_timeout",
            ),
            (
                |l| l.handshake_timeout = Duration::ZERO,
                "handshake_timeout",
            ),
            (|l| l.idle_timeout = Duration::ZERO, "idle_timeout"),
            (
                |l| l.close_timeout = Duration::from_micros(999),
                "close_timeout",
            ),
            (|l| l.close_timeout = Duration::MAX, "close_timeout"),
            (
                |l| l.idle_timeout = Duration::from_secs(u64::MAX),
                "idle_timeout",
            ),
            (
                |l| l.handshake_timeout = l.idle_timeout * 2,
                "handshake_timeout",
            ),
            (
                |l| l.stream_receive_window = l.connection_receive_window + 1,
                "stream_receive_window",
            ),
            (|l| l.connection_receive_window = 0, "stream_receive_window"),
        ];
        for (change, field) in cases {
            let mut limits = Limits::default();
            change(&mut limits);
            assert_eq!(limits.check().map_err(|e| e.field), Err(field));
        }
    }
}
