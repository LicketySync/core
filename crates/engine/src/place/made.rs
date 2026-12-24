// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The directories that are there only for what is beneath them
//! ([`crate::place`], "Directories").

use std::collections::BTreeSet;

use super::{beneath, parent};

/// Directories that no record names and no person made: each one kept here and
/// every one above it, but for those a record names, which whoever asks has
/// told apart. So a path costs its own length once, however deep it is (TM-22).
#[derive(Default)]
pub(crate) struct Made(BTreeSet<String>);

impl Made {
    /// `dir`, and what is above it, is there for what is beneath it.
    pub(crate) fn insert(&mut self, dir: &str) {
        if self.contains(dir) {
            return;
        }
        for (i, _) in dir.match_indices('/') {
            self.0.remove(dir.get(..i).unwrap_or_default());
        }
        self.0.insert(dir.to_owned());
    }

    pub(crate) fn contains(&self, dir: &str) -> bool {
        self.0.contains(dir) || beneath(&self.0, dir)
    }

    /// No directory is at `path` any more; those above it stay.
    pub(crate) fn gone(&mut self, path: &str) {
        if !self.contains(path) {
            return;
        }
        let dir = format!("{path}/");
        let dirs = self.0.range::<String, _>(&dir..);
        let dirs: Vec<String> = dirs.take_while(|p| p.starts_with(&dir)).cloned().collect();
        for d in &dirs {
            self.0.remove(d);
        }
        self.0.remove(path);
        if let Some(above) = parent(path) {
            self.insert(above);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn made(dirs: &[&str]) -> Made {
        let mut made = Made::default();
        for dir in dirs {
            made.insert(dir);
        }
        made
    }

    #[test]
    fn a_directory_and_those_above_it_are_kept_as_one_path() {
        for order in [["a", "a/b", "a/b/c"], ["a/b/c", "a/b", "a"]] {
            let made = made(&order);
            assert_eq!(made.0.len(), 1, "the paths would add up to its square");
            assert!(order.iter().all(|d| made.contains(d)));
            assert!(!made.contains("a/b/c/d") && !made.contains("a/bc") && !made.contains("b"));
        }
        assert_eq!(made(&["a/b", "a/c", "a.b"]).0.len(), 3);
    }

    #[test]
    fn a_directory_gone_takes_those_beneath_it_and_leaves_those_above() {
        let mut m = made(&["a/b/c/d", "a/b/e", "a/bc"]);
        m.gone("a/b");
        assert!(!m.contains("a/b") && !m.contains("a/b/c") && !m.contains("a/b/e"));
        assert!(m.contains("a") && m.contains("a/bc"));
        m.gone("a/bc");
        assert!(m.contains("a"));
        m.gone("x");
        assert!(!m.contains("x"));
        m.gone("a");
        assert!(m.0.is_empty());
        // One that was never there leaves nothing above it.
        m.gone("y/z");
        assert!(m.0.is_empty());
    }
}
