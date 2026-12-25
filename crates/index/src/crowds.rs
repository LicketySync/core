// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The versions at a path that has very many at once (`protocol.md` 4.4
//! steps 3 and 6).
//!
//! A write holder may sign any number of concurrent versions of one path, and
//! every peer holds them all. Each record that arrives there is judged against
//! those held: whether one covers it, and which it covers. Past
//! [`CROWD`](crate::state::CROWD) of them that is found here, by search, so
//! that finding them costs no more at a path with 100 000 versions than at one
//! with 33. Only such paths are kept here, since few folders have one and the
//! entries take several times the room of a record's hash.

use std::collections::BTreeSet;

use licketysync_keys::{DeviceId, PathTag, RecordHash};
use licketysync_protocol::record::{Dot, Meta, Vector};

use crate::covers::Covers;

/// The vectors and dots of the versions at crowded path tags.
#[derive(Clone, Debug, Default)]
pub(crate) struct Crowds {
    covers: Covers<PathTag>,
    dots: BTreeSet<(PathTag, DeviceId, u64, RecordHash)>,
}

impl Crowds {
    pub(crate) fn insert(&mut self, tag: &PathTag, hash: &RecordHash, meta: &Meta) {
        self.covers.insert(*tag, *hash, &meta.vector);
        self.dots
            .insert((*tag, meta.dot.device, meta.dot.counter, *hash));
    }

    pub(crate) fn remove(&mut self, tag: &PathTag, hash: &RecordHash, meta: &Meta) {
        self.covers.remove(*tag, hash, &meta.vector);
        self.dots
            .remove(&(*tag, meta.dot.device, meta.dot.counter, *hash));
    }

    /// A version at `tag` whose vector covers `dot`.
    pub(crate) fn covering(&self, tag: &PathTag, dot: &Dot) -> Option<RecordHash> {
        self.covers.covering(*tag, dot, None)
    }

    /// The versions at `tag` that `vector` covers: one search for each of its
    /// entries, and one step for each version found.
    pub(crate) fn covered(
        &self,
        tag: PathTag,
        vector: &Vector,
    ) -> impl Iterator<Item = RecordHash> {
        vector.entries().iter().flat_map(move |e| {
            let least = (tag, e.device, 0, RecordHash([0; 32]));
            let most = (tag, e.device, e.counter, RecordHash([0xff; 32]));
            self.dots.range(least..=most).map(|(_, _, _, hash)| *hash)
        })
    }
}
