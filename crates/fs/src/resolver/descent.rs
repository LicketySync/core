// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reaching many directories one after another, without walking down from the
//! root to each.

use std::collections::VecDeque;

use super::common::check_policy;
use super::{Create, Dir, ResolveError, Root};
use crate::name::IndexPath;

/// The most directories a [`Descent`] holds open; each folder walked at the
/// same time has its own. On Windows a directory held open keeps the person
/// from renaming those above it, so there it is only the one reached last.
pub(crate) const HELD: usize = if cfg!(windows) { 1 } else { 16 };

/// Opens directories as [`Root::dir`] does, each from the nearest one above it
/// that is still held. In a tree walked depth first, each costs about one
/// step, and never more on average than one for each [`HELD`] levels of its
/// depth besides, where [`Root::dir`] takes one for every level.
///
/// A directory held is the one that was at its path when it was opened, and is
/// not checked again. If it was moved since, became another folder's root or
/// has a mount over it, all that is beneath it is still reached by the old path
/// for as long as the walk stays there, so a caller must read no content
/// through what it gets and has to bear names, stats and watches from there.
/// The directory asked for is itself always opened anew, with every check of
/// [`Root::dir`].
#[derive(Debug)]
pub(crate) struct Descent<'r> {
    root: &'r Root,
    /// The names on the way to the directory reached last.
    names: Vec<String>,
    /// The last directories on that way, the one reached last at the back.
    held: VecDeque<Dir>,
}

impl<'r> Descent<'r> {
    pub(crate) const fn new(root: &'r Root) -> Self {
        Self {
            root,
            names: Vec::new(),
            held: VecDeque::new(),
        }
    }

    /// The directory at `path`, or the root.
    ///
    /// # Errors
    /// As [`Root::dir`]'s: whatever fails on the way from a directory held is
    /// tried again from the root.
    pub(crate) fn dir(&mut self, path: Option<&IndexPath>) -> Result<&Dir, ResolveError> {
        // Asks the root whether it is still the folder's, each time.
        let top = match self.root.top() {
            // It may be for want of what is held here.
            Err(ResolveError::Io(_)) if !self.held.is_empty() => {
                self.forget();
                self.root.top()
            }
            top => top,
        }?;
        let names: Vec<&str> = path.into_iter().flat_map(IndexPath::names).collect();
        if let Some(path) = path {
            check_policy(path, self.root.policy())?;
        }
        self.climb(&names);
        if !self.held.is_empty() && self.go_down(&top, &names).is_err() {
            self.forget();
        }
        if self.held.is_empty()
            && let Err(e) = self.go_down(&top, &names)
        {
            // For want of descriptors, too, those held must not be kept.
            self.forget();
            return Err(e);
        }
        if names.is_empty() {
            self.held.clear();
            self.held.push_back(top);
        }
        self.held.back().ok_or(ResolveError::NotFound)
    }

    fn forget(&mut self) {
        self.names.clear();
        self.held.clear();
    }

    /// Lets go of what is not above the directory at `names`.
    fn climb(&mut self, names: &[&str]) {
        let (_, above) = names.split_last().unwrap_or((&"", &[]));
        let shared = self.names.iter().zip(above).take_while(|(a, b)| a == b);
        let shared = shared.count();
        let let_go = self.names.len().saturating_sub(shared);
        self.held.truncate(self.held.len().saturating_sub(let_go));
        self.names.truncate(shared);
        if self.held.is_empty() {
            self.names.clear();
        }
    }

    /// Opens the rest of the way to the directory at `names`.
    fn go_down(&mut self, top: &Dir, names: &[&str]) -> Result<(), ResolveError> {
        for name in names.iter().skip(self.names.len()) {
            let above = self.held.back().unwrap_or(top);
            let there = self.root.step(above, name, Create::No)?;
            if self.held.len() >= HELD {
                self.held.pop_front();
            }
            self.held.push_back(there);
            self.names.push((*name).to_owned());
        }
        Ok(())
    }
}

// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
mod tests;
