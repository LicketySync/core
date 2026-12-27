// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The first write after a start (`protocol.md` 4.4, "The first write after a
//! start").
//!
//! A computer that was set back whole, files and store together, learns from
//! its peers alone that it went back, and what it writes before it has learned
//! so could seem to follow versions it lost. So a write holder that opens a
//! folder with a store from before writes nothing in it, no cleanup and no
//! watermark either, until a round ended caught up on some connection, or
//! `FIRST_WRITE_WAIT` passed ([`Writing::from`](crate::folder::Writing)).
//!
//! Meanwhile the disk is read and walked as ever. A path found to differ from
//! its base is kept by name (`Pending::held`), and since a change of a
//! person's is written down before anything is put at its path
//! (`crate::place`), nothing from a peer is put there or taken away. Once the
//! wait is over each is looked at afresh. A write asked for by a call is
//! refused ([`WriteFailure::Starting`](crate::write::WriteFailure)).

use crate::engine::Engine;
use crate::runtime::Context;
use crate::timers::Purpose;

impl Engine {
    /// Arms the timer for the folder whose wait is over first.
    pub(crate) fn arm_first_writes(&mut self, cx: &mut dyn Context) {
        let first = self.folders.values().filter_map(|f| f.writing.from).min();
        if let Some(at) = first
            && !self.timers.arm(cx, Purpose::FirstWrite, at)
        {
            self.counters.bug();
        }
    }

    /// The timer fired: every folder that has waited long enough writes, what
    /// its watermark check owes in this handler's commit.
    pub(crate) fn first_writes_due(&mut self, cx: &mut dyn Context) {
        let now = cx.now();
        for f in self.folders.values_mut() {
            if f.writing.from.is_some_and(|at| at <= now) {
                f.writing.from = None;
            }
        }
        self.arm_first_writes(cx);
    }

    /// The changes on the disk that waited for a folder's first write are to be
    /// looked at, where it writes now.
    pub(crate) fn release_held(&mut self) {
        for (id, pending) in &mut self.local.folders {
            let f = self.folders.get(id);
            if f.is_some_and(|f| f.writing.from.is_none()) {
                pending.release();
            }
        }
    }
}
