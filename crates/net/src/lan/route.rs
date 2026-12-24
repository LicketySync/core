// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The check of an address's route before discovery dials it (`protocol.md`
//! 3.7, "Dials"; TM-31): the system must reach it through the beacon's
//! interface, by that interface's own prefix and through no gateway.
//!
//! [`System`] asks Linux's routing tables, policy rules included, over
//! netlink. Elsewhere, and whenever the question cannot be answered, the
//! answer is a refusal.

use core::fmt;
use std::net::IpAddr;

use futures::future::BoxFuture;
use licketysync_protocol::lan::Transport;

use crate::interfaces::Address;

#[cfg(target_os = "linux")]
mod linux;

/// A dial about to be made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// The interface the beacon came on.
    pub interface: u32,
    /// The addresses that interface holds.
    pub held: Vec<Address>,
    /// The address the dial's socket is bound to, or `None` for any.
    pub source: Option<IpAddr>,
    /// The address to dial.
    pub address: IpAddr,
    /// The transport of the dial.
    pub transport: Transport,
    /// The port to dial.
    pub port: u16,
}

/// Why an address is not dialed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refused {
    /// Routes cannot be read on this system yet.
    Unsupported,
    /// The system has no route, or did not answer: its reason.
    NoAnswer(String),
    /// The route leaves by another interface, or by several.
    OtherInterface,
    /// The route goes through a gateway or a tunnel.
    Gateway,
    /// The route is not for a prefix of an address the interface holds.
    NotOwnPrefix,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => {
                f.write_str("the route cannot be checked on this system yet, so nothing is dialed")
            }
            Self::NoAnswer(why) => write!(f, "the system gave no route: {why}"),
            Self::OtherInterface => {
                f.write_str("the route does not leave by the beacon's interface")
            }
            Self::Gateway => f.write_str("the route goes through a gateway or a tunnel"),
            Self::NotOwnPrefix => f.write_str("the route is not the interface's own prefix"),
        }
    }
}

impl std::error::Error for Refused {}

/// What looks routes up.
pub trait Routes: Send {
    /// Whether the dial `query` describes may be made; polled inside a Tokio
    /// runtime.
    fn check(&mut self, query: Query) -> BoxFuture<'static, Result<(), Refused>>;
}

/// The operating system's routes.
#[derive(Clone, Copy, Debug, Default)]
pub struct System;

impl Routes for System {
    #[cfg(target_os = "linux")]
    fn check(&mut self, query: Query) -> BoxFuture<'static, Result<(), Refused>> {
        Box::pin(linux::check(query))
    }

    #[cfg(not(target_os = "linux"))]
    fn check(&mut self, _query: Query) -> BoxFuture<'static, Result<(), Refused>> {
        Box::pin(core::future::ready(Err(Refused::Unsupported)))
    }
}
