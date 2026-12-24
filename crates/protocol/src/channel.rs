// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The channel a connection runs on, as the transcript hash binds it
//! (`protocol.md` 3.3, TM-33): the kind of path and its binding, so that
//! proofs made on one session do not verify on another. Each side takes both
//! from its own transport and never from anything the peer says; no message
//! carries either.

use core::fmt;

/// The length of every binding that is not empty.
pub const BINDING_LEN: usize = 32;

/// A path's `channel_kind` with its binding. Each kind holds exactly the
/// binding the table of 3.3 gives it, so the two cannot be mismatched.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Channel {
    /// TCP, a circuit between two native ends, and QUIC through `net`'s own
    /// transport: the 32 bytes of the session's TLS 1.3 exporter.
    TlsExporter([u8; BINDING_LEN]),
    /// TCP and those circuits until `net` reads the exporter; not in 1.0.
    TlsUnbound,
    /// QUIC through `libp2p-quic`, which hides the exporter; not in 1.0.
    QuicUnbound,
    /// WebSocket, with the dialer's libp2p identity key.
    NoiseWebSocket([u8; BINDING_LEN]),
    /// WebTransport, with the dialer's libp2p identity key.
    NoiseWebTransport([u8; BINDING_LEN]),
    /// WebRTC, with the dialer's libp2p identity key.
    NoiseWebRtc([u8; BINDING_LEN]),
    /// A circuit with a browser client at one end, with the dialer's libp2p
    /// identity key.
    NoiseCircuit([u8; BINDING_LEN]),
    /// The simulator's channel: 32 bytes of 0x01.
    Simulator,
}

/// What a side's own transport reports of a connection: the channel and the
/// peer it authenticated there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerChannel {
    /// The path and its binding.
    pub channel: Channel,
    /// The peer's libp2p identity key, as the transport authenticated it
    /// (`protocol.md` 3.1). Only the simulator's channel may lack one.
    pub identity: Option<[u8; 32]>,
}

impl PeerChannel {
    /// The simulator's channel, which authenticates no one.
    pub const SIMULATOR: PeerChannel = PeerChannel {
        channel: Channel::Simulator,
        identity: None,
    };
}

/// Why a kind and a binding make no [`Channel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelError {
    /// No kind has this name.
    Kind,
    /// The binding is not the length the kind takes; the length found.
    BindingLength(usize),
    /// The simulator's binding is not its fixed one.
    Binding,
}

impl fmt::Display for ChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kind => f.write_str("unknown channel kind"),
            Self::BindingLength(n) => write!(f, "a channel binding of {n} bytes"),
            Self::Binding => f.write_str("not the simulator's channel binding"),
        }
    }
}

impl std::error::Error for ChannelError {}

/// Names the kind only: a TLS exporter's value is never logged (3.3).
impl fmt::Debug for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Channel({})", self.kind())
    }
}

const SIMULATOR_BINDING: [u8; BINDING_LEN] = [1; BINDING_LEN];

impl Channel {
    /// The channel of `kind` whose transport gave `binding`.
    ///
    /// # Errors
    /// [`ChannelError`]: a kind goes with exactly the binding length the table
    /// of 3.3 gives, and a caller with any other ends the connection before
    /// Hello, never falling back to another kind.
    pub fn new(kind: &str, binding: &[u8]) -> Result<Channel, ChannelError> {
        let wrong = ChannelError::BindingLength(binding.len());
        let full = || <[u8; BINDING_LEN]>::try_from(binding).map_err(|_| wrong);
        let empty = |channel| {
            if binding.is_empty() {
                Ok(channel)
            } else {
                Err(wrong)
            }
        };
        match kind {
            "tls-exporter" => full().map(Channel::TlsExporter),
            "tls-unbound" => empty(Channel::TlsUnbound),
            "quic-unbound" => empty(Channel::QuicUnbound),
            "noise-websocket" => full().map(Channel::NoiseWebSocket),
            "noise-webtransport" => full().map(Channel::NoiseWebTransport),
            "noise-webrtc" => full().map(Channel::NoiseWebRtc),
            "noise-circuit" => full().map(Channel::NoiseCircuit),
            "simulator" => {
                if full()? == SIMULATOR_BINDING {
                    Ok(Channel::Simulator)
                } else {
                    Err(ChannelError::Binding)
                }
            }
            _ => Err(ChannelError::Kind),
        }
    }

    /// The `channel_kind` of 3.3.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::TlsExporter(_) => "tls-exporter",
            Self::TlsUnbound => "tls-unbound",
            Self::QuicUnbound => "quic-unbound",
            Self::NoiseWebSocket(_) => "noise-websocket",
            Self::NoiseWebTransport(_) => "noise-webtransport",
            Self::NoiseWebRtc(_) => "noise-webrtc",
            Self::NoiseCircuit(_) => "noise-circuit",
            Self::Simulator => "simulator",
        }
    }

    /// The `binding` of 3.3: 32 bytes, or none. Only the transcript reads it.
    #[must_use]
    pub(crate) const fn binding(&self) -> &[u8] {
        match self {
            Self::TlsExporter(b)
            | Self::NoiseWebSocket(b)
            | Self::NoiseWebTransport(b)
            | Self::NoiseWebRtc(b)
            | Self::NoiseCircuit(b) => b,
            Self::TlsUnbound | Self::QuicUnbound => &[],
            Self::Simulator => &SIMULATOR_BINDING,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;

    #[test]
    fn a_kind_goes_with_exactly_its_binding_length() {
        for (kind, len) in [
            ("tls-exporter", 32),
            ("tls-unbound", 0),
            ("quic-unbound", 0),
            ("noise-websocket", 32),
            ("noise-webtransport", 32),
            ("noise-webrtc", 32),
            ("noise-circuit", 32),
            ("simulator", 32),
        ] {
            let binding = vec![1; len];
            let channel = Channel::new(kind, &binding).unwrap();
            assert_eq!(channel.kind(), kind);
            assert_eq!(channel.binding(), binding);
            assert_eq!(format!("{channel:?}"), format!("Channel({kind})"));
            for wrong in [0, 31, 32, 33] {
                if wrong != len {
                    assert_eq!(
                        Channel::new(kind, &vec![1; wrong]),
                        Err(ChannelError::BindingLength(wrong)),
                        "{kind} {wrong}"
                    );
                }
            }
        }
        assert_eq!(
            Channel::new("simulator", &[2; 32]),
            Err(ChannelError::Binding)
        );
        for kind in ["", "tls", "TLS-EXPORTER"] {
            assert_eq!(Channel::new(kind, &[1; 32]), Err(ChannelError::Kind));
        }
        for e in [
            ChannelError::Kind,
            ChannelError::BindingLength(3),
            ChannelError::Binding,
        ] {
            assert_ne!(e.to_string(), "");
        }
    }
}
