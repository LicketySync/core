// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The Windows calls beneath `licketysync-net`'s LAN discovery (TM-7, TM-22,
//! TM-31).
//!
//! Discovery's rules are in `licketysync-net`; here is only what std, tokio and
//! socket2 have no safe form of, each a function that is safe to call with any
//! argument:
//! - `adapter`, `is_tentative` and `is_temporary` say what an interface is, and
//!   whether an address it holds is still being checked for a duplicate, or is
//!   one of IPv6 that is soon replaced;
//! - `watch` tells of changes of the interfaces and their addresses, and
//!   `asleep` how long the device slept;
//! - `describe`, `Receiver`, `randomize_port` and `send` pass a datagram
//!   with its interface, addresses and TTL;
//! - `route` gives the entry of the routing table that leads to an address.
//!
//! Only `sys` calls Windows. What the numbers it gives mean ([`reading`]) and
//! the bytes of a datagram's control messages ([`control`]) are plain code,
//! tested on every platform.

pub mod control;
pub mod reading;

#[cfg(windows)]
mod sys;

#[cfg(windows)]
pub use sys::{
    Change, Datagram, Receiver, Route, Watch, adapter, asleep, describe, is_temporary,
    is_tentative, randomize_port, route, send, watch,
};
