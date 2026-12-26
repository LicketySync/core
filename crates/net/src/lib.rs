// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Networking on rust-libp2p: QUIC and TCP, each with TLS 1.3 on `aws-lc-rs`
//! with X25519MLKEM768 as its only key exchange, the device's libp2p identity, connection
//! limits, and the one byte stream of the sync protocol.
//!
//! Status: the transports, not yet wired to the engine. The
//! plan ("LicketySync: Project Plan") is the specification; `spec/suites.md`
//! section 2.6 fixes the transport suite and section 3.1 the crates, and
//! `spec/threat-model.md` the rules this crate enforces (TM-1, TM-2, TM-6,
//! TM-22, TM-23, TM-31, TM-32). What is here:
//!
//! - [`identity`]: the libp2p keypair and peer ID of a device, from the keys
//!   crate's [`Libp2pIdentity`](licketysync_keys::device::Libp2pIdentity).
//! - [`provider`]: the process-default rustls provider, `aws-lc-rs` with
//!   X25519MLKEM768 first, installed before any connection exists.
//! - [`limits`]: every bound on connections, streams and buffers, with the
//!   defaults.
//! - [`muxer`]: yamux for TCP, its window fixed at 256 KiB a stream, its
//!   unread frames counted (`frames`) and its close bounded.
//! - [`quic`]: the QUIC transport, on quinn: a source is validated and the
//!   swarm asked before a handshake costs anything.
//! - [`admission`]: inbound connections counted by source address, class
//!   and transport.
//! - [`interfaces`]: the device's beacon interfaces and their prefixes, and
//!   what changed between two readings.
//! - [`lan`]: LAN discovery's network side: the beacons' sockets, the service
//!   that follows the folders, and its dials.
//! - `tls`, `binding`, `expected`: TLS 1.3 with X25519MLKEM768 alone and no session
//!   resumed ([`TlsConfigError`]: why it was not configured), its channel
//!   binding, brought to each stream's event, and the peer each dial expects,
//!   checked before the dialer shows who it is.
//! - [`node`]: the swarm: QUIC and TCP, each with exactly one security
//!   protocol (TLS 1.3, `libp2p-tls`), yamux on TCP, the limit behaviours and
//!   [`sync`].
//! - [`sync`]: the behaviour that opens and accepts streams of
//!   [`PROTOCOL_ID`], at most a fixed number per connection.
//! - [`pieces`]: reading such a stream as the engine's runtime contract asks:
//!   bytes in order, at most [`pieces::MAX_PIECE`] at a time, and the end
//!   reported.
//! - `webtransport` (feature `webtransport`, off by default):
//!   a device-side WebTransport listener that a browser dials with only an
//!   address and a certificate hash, Noise inside it.
//!
//! The engine is not wired to the network and no daemon runs: that is
//! phase 1. Nothing here logs; libp2p's own crates log through `tracing`,
//! and the daemon that installs a subscriber redacts addresses (TM-6).

// The dev-dependencies the integration tests and the example use, which the
// unit tests do not.
#[cfg(test)]
use {getrandom as _, hex as _, serde_json as _};

// idna_adapter is a dependency only to hold idna on its ASCII-only back end
// (an exception to the stay-current rule; Cargo.toml says why).
use idna_adapter as _;

pub mod admission;
mod binding;
mod expected;
mod frames;
pub mod identity;
pub mod interfaces;
pub mod lan;
pub mod limits;
pub mod muxer;
pub mod node;
pub mod pieces;
pub mod provider;
pub mod quic;
pub mod sync;
mod tcp;
mod tls;
#[cfg(feature = "webtransport")]
pub mod webtransport;

/// The one protocol a stream carries, the sync protocol by the protocol
/// crate's identifier (imported, not defined here).
pub use licketysync_protocol::PROTOCOL_ID;
pub use tls::TlsConfigError;
