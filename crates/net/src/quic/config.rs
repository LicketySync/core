// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Parts of this file are adapted from libp2p-quic 0.14.0's src/config.rs, which
// is under this notice:
//
// Copyright 2017-2020 Parity Technologies (UK) Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

//! QUIC's configuration: TLS as every connection uses it (`tls`), and every
//! bound on what a connection, or an attempt at one, may hold.

use core::fmt;
use core::time::Duration;
use std::sync::Arc;

use quinn::crypto::rustls::{NoInitialCipherSuite, QuicClientConfig, QuicServerConfig};

use crate::expected::Expected;
use crate::limits::{
    Limits, QUIC_MAX_WAITING_ATTEMPTS, QUIC_WAITING_ATTEMPT_BYTES, QUIC_WAITING_ATTEMPTS_BYTES,
};
use crate::tls;

/// An idle connection says so this often, well within the 30 s after which it
/// would be closed.
const KEEP_ALIVE: Duration = Duration::from_secs(5);

/// Why QUIC was not configured.
#[derive(Debug)]
pub enum ConfigError {
    /// The TLS certificate could not be generated.
    Certificate(libp2p_tls::certificate::GenError),
    /// The TLS configuration lacks the cipher suite QUIC's first packets use
    /// (not expected: `libp2p-tls` lists it).
    CipherSuite(NoInitialCipherSuite),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificate(e) => write!(f, "the TLS certificate was not generated: {e}"),
            Self::CipherSuite(e) => write!(f, "TLS does not suit QUIC: {e}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// The configuration of a [`Transport`](super::Transport).
#[derive(Clone, Debug)]
pub struct Config {
    client: tls::Client,
    transport: Arc<quinn::TransportConfig>,
    pub(super) server: quinn::ServerConfig,
    pub(super) handshake_timeout: Duration,
}

impl Config {
    /// QUIC for the device whose libp2p identity is `keypair`, every bound
    /// taken from `limits`, which has passed [`Limits::check`].
    ///
    /// This does not look at `SSLKEYLOGFILE`, which [`crate::node::build`]
    /// refuses (TM-6).
    ///
    /// # Errors
    ///
    /// [`ConfigError`], when TLS cannot be configured.
    pub fn new(keypair: &libp2p_identity::Keypair, limits: &Limits) -> Result<Self, ConfigError> {
        let client = tls::Client::new(keypair).map_err(ConfigError::Certificate)?;
        let server_tls = QuicServerConfig::try_from(
            tls::server_config(keypair).map_err(ConfigError::Certificate)?,
        )
        .map_err(ConfigError::CipherSuite)?;

        let transport = Arc::new(transport_config(limits));

        let mut validation = quinn::ValidationTokenConfig::default();
        // Only a Retry's token, good for one address and 15 s, counts as
        // validation; none is given out for later connections.
        validation.sent(0).log(Arc::new(quinn::NoneTokenLog));
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(server_tls));
        server
            .transport_config(Arc::clone(&transport))
            // The swarm is told of no address change, so none is followed.
            .migration(false)
            .validation_token_config(validation)
            .max_incoming(QUIC_MAX_WAITING_ATTEMPTS)
            .incoming_buffer_size(QUIC_WAITING_ATTEMPT_BYTES)
            .incoming_buffer_size_total(QUIC_WAITING_ATTEMPTS_BYTES);

        Ok(Self {
            client,
            transport,
            server,
            handshake_timeout: limits.handshake_timeout,
        })
    }

    /// The configuration of a dial to `expected`.
    pub(super) fn dialing(&self, expected: Expected) -> Result<quinn::ClientConfig, ConfigError> {
        let tls = QuicClientConfig::try_from(self.client.expecting(expected))
            .map_err(ConfigError::CipherSuite)?;
        let mut client = quinn::ClientConfig::new(Arc::new(tls));
        client
            .transport_config(Arc::clone(&self.transport))
            // A peer's token for later connections would only tie them together.
            .token_store(Arc::new(quinn::NoneTokenStore));
        Ok(client)
    }
}

/// The configuration of one socket. Never share it between sockets: it holds
/// the stateless-reset key, which is random. A socket that only dials answers
/// any connection ID it does not know with that ID's reset token, so with one
/// key anyone who sees a listener's connection could ask a dialing socket for
/// the token that ends it (RFC 9000, 21.11).
///
/// After a crash a peer learns that its connection is gone from its own idle
/// timeout, not from a reset, and no key is derived from the identity's.
pub(super) fn endpoint_config() -> quinn::EndpointConfig {
    let mut endpoint = quinn::EndpointConfig::default();
    endpoint.supported_versions(vec![1]);
    endpoint
}

/// What a connection may hold and how long it may idle.
fn transport_config(limits: &Limits) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_uni_streams(0_u32.into())
        .max_concurrent_bidi_streams((limits.max_streams_per_connection / 2).into())
        // No datagrams.
        .datagram_receive_buffer_size(None)
        .keep_alive_interval(Some(KEEP_ALIVE))
        .max_idle_timeout(Some(
            quinn::VarInt::from_u32(limits.idle_timeout_millis()).into(),
        ))
        .allow_spin(false)
        .stream_receive_window(limits.stream_receive_window.into())
        .receive_window(limits.connection_receive_window.into())
        // What this side keeps until the peer acknowledges it: as much as a
        // peer with the same limits takes. quinn's default is 10 MB.
        .send_window(limits.connection_receive_window.into());
    transport
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use licketysync_keys::device::Libp2pIdentity;
    use licketysync_keys::secret::DeviceSeed;

    use super::*;

    /// quinn's settings can be read only as it prints them.
    fn printed(limits: &Limits) -> String {
        assert_eq!(limits.check(), Ok(()));
        // A public test seed, never a real key (TM-6).
        let seed = DeviceSeed::from_bytes([0xa0; 32]);
        let keypair = crate::identity::keypair(&Libp2pIdentity::from_device_seed(&seed)).unwrap();
        format!("{:?}", Config::new(&keypair, limits).unwrap())
    }

    /// That `printed` says each of `settings`, `times` times.
    #[track_caller]
    fn says(printed: &str, times: usize, settings: &[&str]) {
        for setting in settings {
            assert_eq!(
                printed.matches(setting).count(),
                times,
                "{setting} in {printed}"
            );
        }
    }

    #[test]
    fn each_quic_bound_comes_from_limits_dialing_and_listening() {
        // Values that are neither the defaults of `Limits` nor quinn's.
        let printed = printed(&Limits {
            handshake_timeout: Duration::from_millis(1_234),
            idle_timeout: Duration::from_millis(5_678),
            max_streams_per_connection: 14,
            connection_receive_window: 3 << 20,
            stream_receive_window: 1 << 20,
            ..Limits::default()
        });
        // Once for dialing, once for listening.
        says(
            &printed,
            2,
            &[
                " max_concurrent_bidi_streams: 7,",
                " max_concurrent_uni_streams: 0,",
                " max_idle_timeout: Some(5678),",
                " receive_window: 3145728,",
                " send_window: 3145728,",
                " stream_receive_window: 1048576,",
                " datagram_receive_buffer_size: None,",
                " keep_alive_interval: Some(5s),",
                " allow_spin: false,",
            ],
        );
        says(&printed, 1, &[" handshake_timeout: 1.234s "]);
    }

    /// The defaults QUIC is built with: TM-22's 5 s handshake (residual (b)),
    /// 2 streams a connection of the peer's, 4 MiB each way and packets of at
    /// most 1 472 bytes (the memory of (h)), and what an attempt may hold before
    /// it is accepted ((a)).
    #[test]
    fn default_quic_config_has_the_bounds_the_threat_model_quotes() {
        let printed = printed(&Limits::default());
        says(
            &printed,
            2,
            &[
                " max_concurrent_bidi_streams: 2,",
                " receive_window: 4194304,",
                " send_window: 4194304,",
            ],
        );
        says(
            &printed,
            1,
            &[
                " handshake_timeout: 5s ",
                " migration: false,",
                " max_incoming: 64,",
                " incoming_buffer_size: 65536,",
                " incoming_buffer_size_total: 1048576,",
                " retry_token_lifetime: 15s,",
                " sent: 0,",
            ],
        );
        says(
            &format!("{:?}", endpoint_config()),
            1,
            &[" supported_versions: [1],", " max_udp_payload_size: 1472,"],
        );
    }
}
