// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which held record's vector covers a dot, without reading each vector
//! (`protocol.md` 4.4 step 3).
//!
//! A write holder may sign any number of concurrent records at one place, all
//! of them held, and each record that arrives there is judged against them
//! all. [`Covers`] keeps the entries of their vectors ordered by place, device
//! and counter: a vector covers the dot `(d, c)` exactly when its entry for
//! `d` is at least `c`, so one search finds a record that covers it.

use std::collections::BTreeSet;

use licketysync_keys::{DeviceId, RecordHash};
use licketysync_protocol::record::{Dot, Vector};

/// The vector entries of records, each at a place `K`.
#[derive(Clone, Debug)]
pub(crate) struct Covers<K>(BTreeSet<(K, DeviceId, u64, RecordHash)>);

impl<K> Default for Covers<K> {
    fn default() -> Self {
        Self(BTreeSet::new())
    }
}

impl<K: Copy + Ord> Covers<K> {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Adds the record `hash`, at `place`, with its vector.
    pub(crate) fn insert(&mut self, place: K, hash: RecordHash, vector: &Vector) {
        let entries = vector.entries().iter();
        self.0
            .extend(entries.map(|e| (place, e.device, e.counter, hash)));
    }

    /// Takes out what [`Self::insert`] added.
    pub(crate) fn remove(&mut self, place: K, hash: &RecordHash, vector: &Vector) {
        for e in vector.entries() {
            self.0.remove(&(place, e.device, e.counter, *hash));
        }
    }

    /// A record at `place`, other than `except`, whose vector covers `dot`.
    pub(crate) fn covering(
        &self,
        place: K,
        dot: &Dot,
        except: Option<&RecordHash>,
    ) -> Option<RecordHash> {
        let least = (place, dot.device, dot.counter, RecordHash([0; 32]));
        let most = (place, dot.device, u64::MAX, RecordHash([0xff; 32]));
        self.0
            .range(least..=most)
            .map(|(_, _, _, hash)| *hash)
            .find(|hash| Some(hash) != except)
    }
}
