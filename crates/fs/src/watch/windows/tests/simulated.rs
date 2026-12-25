// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What Windows would report of a real directory, made from how it differs
//! from the last look at it.

#![allow(
    clippy::unnecessary_wraps,
    clippy::unused_self,
    reason = "in the shape of Windows' own"
)]

use std::path::PathBuf;

use super::*;
use crate::resolver::scratch::change::{Node, nodes};

/// The system beneath the watcher.
pub(super) struct Beneath {
    top: PathBuf,
    /// Reports are wanted.
    folder: Option<Folder>,
    seen: BTreeMap<String, Node>,
    reports: Vec<Report>,
}

impl Beneath {
    pub(super) fn new(s: &Scratch) -> Self {
        Self {
            top: s.root(),
            folder: None,
            seen: BTreeMap::new(),
            reports: Vec::new(),
        }
    }

    pub(super) fn open(&mut self, folder: Folder, _: &Root) -> Result<(), Refusal> {
        self.folder = Some(folder);
        self.reports.clear();
        self.seen = nodes(&self.top);
        Ok(())
    }

    pub(super) fn close(&mut self, folder: Folder) {
        if self.folder == Some(folder) {
            self.folder = None;
        }
    }

    /// Reports what is not as it was, only the top of a tree that came or
    /// went, and that the time of the directory above changed.
    pub(super) fn changed(&mut self, _: &Scratch) {
        self.look();
    }

    fn look(&mut self) {
        let now = nodes(&self.top);
        let before = std::mem::replace(&mut self.seen, now);
        let now = &self.seen;
        let same = |path: &str| {
            let id = |nodes: &BTreeMap<String, Node>| nodes.get(path).map(|n| (n.0, n.1));
            path.is_empty() || id(&before).is_some() && id(&before) == id(now)
        };
        let paths = before.keys().chain(now.keys());
        let mut paths: Vec<&String> = paths.collect();
        paths.sort();
        paths.dedup();
        let mut reports = Vec::new();
        let mut report = |what, directory, path: &str| {
            reports.push(Report {
                what,
                directory,
                reparse: false,
                path: path.to_owned(),
            });
        };
        for path in paths {
            let dir = above(path).unwrap_or_default().to_owned();
            if !same(&dir) || before.get(path) == now.get(path) {
                continue;
            }
            if same(path) {
                report(What::Changed, false, path);
                continue;
            }
            if let Some(node) = before.get(path) {
                report(What::Left, node.1, path);
            }
            if let Some(node) = now.get(path) {
                report(What::Arrived, node.1, path);
            }
            if !dir.is_empty() {
                report(What::Changed, true, &dir);
            }
        }
        self.reports.append(&mut reports);
    }

    pub(super) fn read(&mut self, each: &mut dyn FnMut(Folder, Told)) -> bool {
        if let Some(folder) = self.folder {
            self.look();
            for report in self.reports.drain(..) {
                each(folder, Told::Report(report));
            }
        }
        false
    }

    /// A name leads to what is listed so in any case.
    pub(super) fn listed_as(&self, dir: &Dir, name: &str) -> io::Result<Option<Vec<u8>>> {
        let raws: Vec<Vec<u8>> = dir.entries().unwrap().map(Result::unwrap).collect();
        let exact = raws.iter().find(|raw| raw.as_slice() == name.as_bytes());
        let folded = |raw: &&Vec<u8>| raw.eq_ignore_ascii_case(name.as_bytes());
        Ok(exact.or_else(|| raws.iter().find(folded)).cloned())
    }

    pub(super) fn lost(&self, _: Folder, root: &Root) -> Option<Lost> {
        matches!(root.top(), Err(ResolveError::RootChanged)).then_some(Lost::Removed)
    }
}
