// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the service knows of the node's open connections, for the protocol
//! crate's [`Peers`].

use std::collections::{BTreeMap, BTreeSet};

use libp2p_swarm::ConnectionId;
use licketysync_keys::FolderId;
use licketysync_protocol::lan::{Peers, Standing};

/// The peers connected, by identity key.
#[derive(Debug, Default)]
pub(super) struct Known(BTreeMap<[u8; 32], Peer>);

#[derive(Debug, Default)]
struct Peer {
    connections: BTreeSet<ConnectionId>,
    /// What the caller said of each folder, but [`Standing::Unreached`].
    folders: BTreeMap<FolderId, Standing>,
}

impl Known {
    pub(super) fn connected(&mut self, connection: ConnectionId, peer: [u8; 32]) {
        let peer = self.0.entry(peer).or_default();
        peer.connections.insert(connection);
    }

    pub(super) fn closed(&mut self, connection: ConnectionId) {
        self.0.retain(|_, peer| {
            peer.connections.remove(&connection);
            !peer.connections.is_empty()
        });
    }

    pub(super) fn set_standing(&mut self, peer: [u8; 32], folder: FolderId, standing: Standing) {
        let Some(peer) = self.0.get_mut(&peer) else {
            return;
        };
        if standing == Standing::Unreached {
            peer.folders.remove(&folder);
        } else {
            peer.folders.insert(folder, standing);
        }
    }
}

impl Peers for Known {
    fn connected(&self) -> impl Iterator<Item = [u8; 32]> {
        self.0.keys().copied()
    }

    fn standing(&self, peer: &[u8; 32], folder: &FolderId) -> Standing {
        self.0
            .get(peer)
            .and_then(|peer| peer.folders.get(folder))
            .copied()
            .unwrap_or(Standing::Unreached)
    }
}
