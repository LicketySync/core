// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Counts the session tickets a listener gives out.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustls::client::{ClientSessionMemoryCache, ClientSessionStore, Resumption, TicketRequest};
use rustls::client::{Tls12ClientSessionValue, Tls13ClientSessionValue};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, NamedGroup};

/// A dialer's session store that counts the tickets it is given.
#[derive(Debug)]
pub(crate) struct Tickets(ClientSessionMemoryCache, AtomicUsize);

impl Default for Tickets {
    fn default() -> Self {
        Self(ClientSessionMemoryCache::new(32), AtomicUsize::new(0))
    }
}

impl Tickets {
    pub(crate) fn given(&self) -> usize {
        self.1.load(Ordering::SeqCst)
    }
}

impl ClientSessionStore for Tickets {
    fn set_kx_hint(&self, name: ServerName<'static>, group: NamedGroup) {
        self.0.set_kx_hint(name, group);
    }
    fn kx_hint(&self, name: &ServerName<'_>) -> Option<NamedGroup> {
        self.0.kx_hint(name)
    }
    fn set_tls12_session(&self, _: ServerName<'static>, _: Tls12ClientSessionValue) {}
    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }
    fn remove_tls12_session(&self, _: &ServerName<'static>) {}
    fn insert_tls13_ticket(&self, name: ServerName<'static>, value: Tls13ClientSessionValue) {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.insert_tls13_ticket(name, value);
    }
    fn take_tls13_ticket(&self, name: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        self.0.take_tls13_ticket(name)
    }
}

/// Has a dialer ask for tickets (RFC 9149) and keep them in `store`.
pub(crate) fn ask(config: &mut ClientConfig, store: Arc<Tickets>) {
    config.resumption = Resumption::store(store);
    config.send_ticket_request = Some(TicketRequest {
        new_session_count: 2,
        resumption_count: 1,
    });
}
