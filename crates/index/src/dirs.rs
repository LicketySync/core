// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The held applied tree deletes by directory, in a trie of path components
//! (`protocol.md` 4.4 step 3: "the held tree deletes are kept in a trie by
//! path, so the lookup costs `O(L)` work").
//!
//! Whether a record lies beneath a held tree delete that covers it is a walk
//! down the trie along its path's components, one map lookup each, and one
//! search of what the tree deletes at each of those directories cover, so a
//! path of `L` bytes costs `O(L)` work up to the logarithms of the trie's
//! fan-out and of the tree deletes held; no ancestor path is built, compared
//! whole or hashed. The trie holds one node per directory component of the path
//! of a held tree delete that covers something, and nothing for any other
//! record. Recursion here is bounded by the components of one path, at
//! most `MAX_PATH_BYTES / 2`.

use std::collections::BTreeMap;

use licketysync_keys::RecordHash;
use licketysync_protocol::record::{Dot, Vector};

use crate::covers::Covers;

/// One directory of the trie: what the tree deletes held at it cover, and the
/// directories beneath it that hold one at or beneath them.
#[derive(Clone, Debug, Default)]
struct Dir {
    children: BTreeMap<Box<str>, Dir>,
    here: Covers<()>,
}

impl Dir {
    fn is_empty(&self) -> bool {
        self.here.is_empty() && self.children.is_empty()
    }

    fn insert<'p>(
        &mut self,
        mut parts: impl Iterator<Item = &'p str>,
        hash: RecordHash,
        vector: &Vector,
    ) {
        match parts.next() {
            Some(p) => self
                .children
                .entry(p.into())
                .or_default()
                .insert(parts, hash, vector),
            None => self.here.insert((), hash, vector),
        }
    }

    fn remove<'p>(
        &mut self,
        mut parts: impl Iterator<Item = &'p str>,
        hash: &RecordHash,
        vector: &Vector,
    ) {
        match parts.next() {
            Some(p) => {
                if let Some(child) = self.children.get_mut(p) {
                    child.remove(parts, hash, vector);
                    if child.is_empty() {
                        self.children.remove(p);
                    }
                }
            }
            None => self.here.remove((), hash, vector),
        }
    }
}

/// The held applied tree deletes, by the components of their directory.
#[derive(Clone, Default)]
pub(crate) struct Dirs {
    root: Dir,
    /// The path bytes the lookups walked, for the test of the `O(L)` bound.
    #[cfg(test)]
    pub(crate) walked: core::cell::Cell<usize>,
}

/// The trie alone, without the tests' count, so that a rollback compares
/// exactly.
impl core::fmt::Debug for Dirs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.root.fmt(f)
    }
}

impl Dirs {
    /// Adds a held tree delete of `dir` with this vector.
    pub(crate) fn insert(&mut self, dir: &str, hash: RecordHash, vector: &Vector) {
        // One that covers nothing is never looked for, and would leave its
        // directories behind.
        if !vector.is_empty() {
            self.root.insert(dir.split('/'), hash, vector);
        }
    }

    /// Removes a tree delete no longer held.
    pub(crate) fn remove(&mut self, dir: &str, hash: &RecordHash, vector: &Vector) {
        self.root.remove(dir.split('/'), hash, vector);
    }

    /// A tree delete held at `path` itself or at an ancestor directory, other
    /// than `except`, whose vector covers `dot`: the deepest such, found in
    /// one pass down the trie along the path, which stops where the trie holds
    /// nothing deeper, and one search for each directory passed that holds
    /// one, however many it holds.
    pub(crate) fn covering(
        &self,
        path: &str,
        dot: &Dot,
        except: Option<&RecordHash>,
    ) -> Option<RecordHash> {
        let mut found = None;
        let mut node = &self.root;
        for part in path.split('/') {
            #[cfg(test)]
            self.walked.set(self.walked.get() + part.len() + 1);
            let Some(next) = node.children.get(part) else {
                break;
            };
            node = next;
            found = node.here.covering((), dot, except).or(found);
        }
        found
    }
}
