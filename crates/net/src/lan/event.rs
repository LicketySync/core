// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the service reports.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;

use libp2p_identity::PeerId;
use libp2p_swarm::ConnectionId;
use licketysync_keys::FolderId;
use licketysync_protocol::lan::{Transport, Via};
#[cfg(doc)]
use licketysync_protocol::limits::{HELLO_TIMEOUT, PROOF_TIMEOUT};

/// Something the service cannot do for now; it goes on trying, except where
/// the system has no carrier ([`io::ErrorKind::Unsupported`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trouble {
    /// Opening the sockets; [`io::ErrorKind::AddrInUse`] when another program
    /// holds the beacon port without address reuse.
    Open,
    /// Receiving.
    Receive,
    /// Broadcasting on this interface.
    Send(u32),
    /// Multicast DNS on this interface: joining a group or sending to it. The
    /// other carrier goes on.
    Multicast(u32),
    /// Reading the interfaces.
    Interfaces,
    /// Hearing of the links' changes ([`links`](super::links)); until it works,
    /// only the timed readings see them, and miss a link that goes down and up.
    Links,
}

/// Why an attempt of a dial came to nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DialFailure {
    /// Its route was refused, so nothing was sent.
    Route(super::route::Refused),
    /// It did not connect: the swarm's reason. It may hold text the peer chose,
    /// of any length: untrusted, to be escaped and shortened where it is shown.
    Connect(String),
    /// It took longer than
    /// [`DIAL_TIMEOUT`](licketysync_protocol::lan::DIAL_TIMEOUT).
    Timeout,
    /// The peer is not one a beacon named, or has nothing left to open. The
    /// connection was refused, and no other attempt follows.
    NotThePeer,
}

/// What the service reports.
#[derive(Debug)]
pub enum Event {
    /// The sockets opened.
    Started,
    /// The last folder went: nothing is open or read any more. Admission's link
    /// prefixes, which were the service's while it ran, are none now: a caller
    /// that wants them reads them again, with a fresh
    /// [`Watch`](crate::interfaces::Watch)
    /// ([`follow_interfaces`](crate::node::Behaviour::follow_interfaces)).
    Stopped,
    /// A beacon went out on this interface by broadcast.
    Announced {
        /// The interface.
        interface: u32,
    },
    /// A message went out on this interface by multicast DNS: a beacon, a query,
    /// a probe or a goodbye.
    Multicast {
        /// The interface.
        interface: u32,
    },
    /// A beacon that names a folder of this device's came. Every other
    /// datagram only counts ([`Behaviour::dropped`](super::Behaviour::dropped)).
    Heard {
        /// The carrier it came by.
        via: Via,
        /// The interface it came on.
        interface: u32,
        /// Its source.
        source: IpAddr,
    },
    /// An attempt of a dial started, its route checked. If no folder wants the
    /// dial any more, or its link goes down, it is given up and nothing more is
    /// said of it.
    Dialing {
        /// The address.
        address: IpAddr,
        /// The transport.
        transport: Transport,
        /// The port.
        port: u16,
    },
    /// An attempt of a dial came to nothing; the next, if any, follows.
    DialFailed {
        /// The address.
        address: IpAddr,
        /// The transport.
        transport: Transport,
        /// Why.
        why: DialFailure,
    },
    /// A dial connected to a peer that a beacon named: prove these folders to
    /// it, then call [`Behaviour::dial_ended`](super::Behaviour::dial_ended).
    /// Without that call the dial ends as failed after [`HELLO_TIMEOUT`] and
    /// [`PROOF_TIMEOUT`], and at once when its link goes down; the connection
    /// stays the caller's to close.
    ///
    /// A folder turned off before this event is delivered is not in it. When
    /// that leaves none, the dial has ended, and the event only hands over the
    /// connection: the caller closes it unless it has another use for it.
    Connected {
        /// The connection.
        connection: ConnectionId,
        /// The authenticated peer.
        peer: PeerId,
        /// The address dialed.
        address: IpAddr,
        /// The transport.
        transport: Transport,
        /// The folders to prove; none if all were turned off meanwhile.
        folders: Vec<FolderId>,
    },
    /// Prove these folders to a peer on a connection already open with it,
    /// where they stand as
    /// [`Standing::Provable`](licketysync_protocol::lan::Standing::Provable).
    /// A folder turned off before this event is delivered is not in it, nor is
    /// the event itself delivered for none.
    Prove {
        /// The peer's libp2p identity key.
        peer: [u8; 32],
        /// The folders, at least one.
        folders: Vec<FolderId>,
    },
    /// Something failed that did not fail before.
    Trouble {
        /// What.
        what: Trouble,
        /// Why.
        error: io::Error,
    },
    /// Whether the service reaches no network at all, when that changed: its
    /// sockets fail, or nothing of what it sends goes out on any. It is over once
    /// something was sent, or when there is nothing to send on. Not reported at the
    /// start nor when the service stops, where nothing is known to fail.
    CutOff(bool),
}

impl Event {
    /// Takes the folders not in `on` out of an event not delivered yet, and
    /// says whether it is still to be delivered.
    pub(super) fn keep_folders(&mut self, on: &BTreeSet<FolderId>) -> bool {
        match self {
            Self::Connected { folders, .. } => {
                folders.retain(|folder| on.contains(folder));
                true
            }
            Self::Prove { folders, .. } => {
                folders.retain(|folder| on.contains(folder));
                !folders.is_empty()
            }
            _ => true,
        }
    }
}
