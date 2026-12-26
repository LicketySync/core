// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The local API's server (`spec/local-api.md`; TM-21, TM-39): its two
//! listeners, HTTP, browser sessions and events. What the answers say comes
//! from a [`crate::service::Backend`].

mod answer;
mod connection;
mod events;
mod keyring;
mod owner;
mod request;
mod server;
mod sessions;
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests;
mod update;

pub use events::Changes;
pub(crate) use owner::system as system_owners;
pub use owner::{Owner, OwnerLookup};
pub use server::{Ending, Log, LogLine, Parts, Server};
