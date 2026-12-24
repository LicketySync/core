// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The local API (`spec/local-api.md`) as types: every route, request, answer,
//! event and error, the limits, and the words people read, so that the
//! service, the command line and the web GUI cannot disagree. Section numbers
//! in the docs below refer to that file.
//!
//! - [`route`]: the route table, one [`Endpoint`] for each route, which names
//!   its request and answer types.
//! - [`session`], [`service`], [`settings`], [`folders`], [`peers`],
//!   [`issues`], [`event`]: the types of sections 3 to 7.
//! - [`error`]: the error codes with their status, message, fix and page.
//! - [`texts`]: every other word people read.
//! - [`mod@body`]: bodies to and from JSON.
//! - [`limits`]: section 9.
//! - [`proof`]: how the service proves itself to a page (section 3.4).
//! - [`openapi`]: the description, generated from the route table.
//!
//! Nothing here does I/O or reads a clock, and it builds for
//! `wasm32-unknown-unknown`.
//!
//! # Versions (section 4)
//!
//! An answer may gain fields and values: a reader ignores a field it does not
//! know and reads a value it does not know as `Other`. A request is the
//! opposite: an unknown field, an unknown value or a number above
//! [`limits::MAX_NUMBER`] is refused as it is read.
//!
//! # Secrets
//!
//! Keys, codes, tokens and passphrases travel in a [`Secret`], which is wiped
//! on drop and prints nothing (TM-6). Write and read bodies with
//! [`body::write`] and [`body::read`] only: `serde_json`'s own functions grow
//! their buffer, which leaves copies, and serde's error text repeats names and
//! values it was given, so it is never logged or answered. Two things stay
//! unwiped or the caller's: the buffer a body arrives in is the caller's to
//! wipe, and `serde_json` unescapes a string whose JSON holds a backslash (a
//! passphrase with one, words over several lines) in a buffer of its own,
//! which it frees unwiped. So a client turns the line breaks in a key into
//! spaces before it sends it.

#[macro_use]
mod wire;

pub mod body;
pub mod error;
pub mod event;
pub mod folders;
pub mod issues;
pub mod limits;
pub mod openapi;
pub mod peers;
pub mod proof;
pub mod route;
pub mod secret;
pub mod service;
pub mod session;
pub mod settings;
pub mod texts;

pub use error::{ApiError, ErrorCode};
pub use event::Event;
pub use proof::session_proof;
pub use route::{Endpoint, ROUTES, Route};
pub use secret::Secret;
pub use wire::{Empty, Page, Types, Unfit, Wire};

#[cfg(test)]
mod tests;
