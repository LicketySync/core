// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The directories of one folder, and which of them are on the timer: a small
//! change must cost no look at each directory there is (TM-22).

use std::collections::BTreeSet;
use std::ops::Deref;

use super::{How, Known, Why};
use crate::paths::{Id, Paths};

/// The directories known, by path. They are read as [`Paths`] and changed here.
#[derive(Debug, Default)]
pub(super) struct Dirs {
    known: Paths<Known>,
    /// Those with [`How::Timed`].
    timed: BTreeSet<Id>,
}

impl Deref for Dirs {
    type Target = Paths<Known>;

    fn deref(&self) -> &Paths<Known> {
        &self.known
    }
}

impl Dirs {
    pub(super) fn insert(&mut self, path: &str, known: Known) {
        let id = self.known.insert(path, known);
        self.set(id, known);
    }

    /// Has `known` said of the directory `id`; what was before, `None` if it is
    /// known no more.
    pub(super) fn set(&mut self, id: Id, known: Known) -> Option<Known> {
        let before = std::mem::replace(self.known.at_mut(id)?, known);
        if known.timed().is_some() {
            self.timed.insert(id);
        } else {
            self.timed.remove(&id);
        }
        Some(before)
    }

    /// Forgets the directory `id`; those beneath it stay.
    pub(super) fn remove(&mut self, id: Id) {
        self.known.remove(id);
        self.timed.remove(&id);
    }

    /// Takes out the directory at `path` and all beneath it.
    pub(super) fn take(&mut self, path: &str) -> impl Iterator<Item = Known> + use<> {
        let taken = self.known.take(path);
        for (id, _) in &taken {
            self.timed.remove(id);
        }
        taken.into_iter().map(|(_, known)| known)
    }

    /// The set of those on the timer as it is kept.
    #[cfg(test)]
    pub(super) const fn kept(&self) -> &BTreeSet<Id> {
        &self.timed
    }

    /// Those on the timer, and why.
    pub(super) fn timed(&self) -> impl Iterator<Item = (Id, Why)> {
        let timed = self.timed.iter();
        timed.filter_map(|id| Some((*id, self.known.at(*id)?.timed()?)))
    }

    /// Moves every directory that has a watch to the timer, for `why`.
    pub(super) fn time_all(&mut self, why: Why) {
        for (id, known) in self.known.values_mut() {
            if known.watch().is_some() {
                known.how = How::Timed(why);
                self.timed.insert(id);
            }
        }
    }
}
