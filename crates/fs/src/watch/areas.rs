// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a watcher still owes its caller for one folder, whatever the system:
//! the areas waiting to be named ([`Pending`]), those named and not handed
//! back, what a scan did not read, and the directories that arrived and whose
//! contents are named once a listing has shown them. What was not handed back
//! or not read is named again on the timer, so that a scan which failed or
//! never came back loses nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

#[cfg(any(windows, test))]
use super::pending::MAX_AREAS;
use super::pending::{Pending, beneath, key};
use crate::name::IndexPath;
use crate::scan::{Area, Depth, Scan, Skip, parent_of};

/// What a scan did not read.
#[derive(Debug)]
struct Unread {
    at: Option<IndexPath>,
    /// The system refused: the person is told. Else it was left alone, as
    /// another folder or file system, or the scan was of an earlier root.
    refused: bool,
    /// When.
    noted: Duration,
}

/// An area named and not handed back yet.
#[derive(Debug)]
struct Out {
    area: Area,
    /// When it was first named: the scan handed back may have begun then.
    first: Duration,
    /// When it was last named, for a change seen until then.
    last: Duration,
}

/// One folder's areas.
#[derive(Debug, Default)]
pub(super) struct Areas {
    /// What a scan did not read, by its key: named whole on the timer, with
    /// the directory above it, until a scan of all beneath it reads it.
    unread: BTreeMap<String, Unread>,
    /// The listings and the trees named and not handed back yet, by their
    /// directory's key.
    listings_out: BTreeMap<String, Out>,
    trees_out: BTreeMap<String, Out>,
    /// How many scans of each listing are still to be handed back: more than one
    /// when it was named again on the timer. One that never comes back only has
    /// what arrives there named again with each listing.
    open: BTreeMap<String, usize>,
    /// The directories that arrived, by their keys, and when: each is named
    /// with all beneath it once a listing of the one above has shown it.
    arrived: BTreeMap<String, Duration>,
    /// Those of them that the listing last handed back settled.
    settled: BTreeSet<String>,
    pending: Pending,
}

impl Areas {
    /// `area` changed at `now`.
    pub(super) fn add(&mut self, area: Area, now: Duration) {
        self.pending.add(area, now);
    }

    /// The directory `at` came to be there, or became the folder's own, at
    /// `now`, and what it holds is not known. The one above is named first: a
    /// listing that shows another directory in the place of one says nothing of
    /// what is in it, so what was read of that before would not count.
    #[cfg(any(windows, test))]
    pub(super) fn arrived(&mut self, at: Option<IndexPath>, now: Duration) {
        let Some(at) = at.filter(|_| self.arrived.len() < MAX_AREAS) else {
            self.arrived.clear();
            self.add(Area::WHOLE, now);
            return;
        };
        self.arrived.insert(at.as_str().to_owned(), now);
        self.add(Area::listing(parent_of(&at)), now);
    }

    /// Whether the whole folder waits for a change seen at `now`, which stands
    /// for any other seen then.
    #[cfg(any(windows, test))]
    pub(super) fn is_whole_since(&self, now: Duration) -> bool {
        self.pending.is_whole_since(now)
    }

    /// `at` was not read by a scan.
    pub(super) fn unread(&mut self, at: Option<IndexPath>, refused: bool, now: Duration) {
        let key = key(at.as_ref()).to_owned();
        let noted = now;
        self.unread.insert(key, Unread { at, refused, noted });
    }

    /// The scan of `area` was handed back, and `read` it. A tree stands for
    /// what lies beneath it, but only for what was named or noted before the
    /// tree was: its scan may have passed there before a later change. When
    /// a tree that was not named was scanned is not known, so it stands for
    /// nothing.
    pub(super) fn handed_back(&mut self, area: &Area, read: bool, now: Duration) {
        self.pending.scanned(area, read, now);
        let base = key(area.dir.as_ref());
        self.settled.clear();
        if area.depth == Depth::Listing {
            let open = self.open.remove(base).unwrap_or_default();
            if open > 1 {
                self.open.insert(base.to_owned(), open.saturating_sub(1));
            }
            // Of several, which one came back is not known, so not when it was
            // named: it may have begun before what arrived since.
            if let Some(Out { first, .. }) = self.listings_out.remove(base)
                && read
                && open == 1
            {
                self.settled = self.settle(base, false, first);
            }
        } else if let Some(Out { first, .. }) = self.trees_out.remove(base)
            && read
        {
            let here = |k: &str| {
                base.is_empty()
                    || k.strip_prefix(base)
                        .is_some_and(|k| k.is_empty() || k.starts_with('/'))
            };
            self.listings_out.retain(|k, o| !here(k) || o.last > first);
            self.trees_out.retain(|k, o| !here(k) || o.last > first);
            self.unread.retain(|k, u| !here(k) || u.noted > first);
            self.settle(base, true, first);
        }
    }

    /// Takes out the directories in `base`, or `all` beneath it, that arrived
    /// before `first`, when the scan that was handed back was named.
    fn settle(&mut self, base: &str, all: bool, first: Duration) -> BTreeSet<String> {
        let within = |k: &str| {
            let rest = k.get(base.len()..).unwrap_or_default();
            all || !rest.trim_start_matches('/').contains('/')
        };
        let here = self.arrived.range(beneath(base));
        let settled: BTreeSet<String> = here
            .filter(|(k, noted)| within(k) && **noted < first)
            .map(|(k, _)| k.clone())
            .collect();
        self.arrived.retain(|k, _| !settled.contains(k));
        settled
    }

    /// Learns from a scan what was not read.
    pub(super) fn learn_unread(&mut self, scan: &Scan, now: Duration) {
        for s in scan.skipped().iter().filter(|s| s.why.hides()) {
            let refused = matches!(s.why, Skip::Unreadable(_));
            self.unread(s.path.clone(), refused, now);
        }
    }

    /// The scan last handed back found the directory `at`: if it arrived, or
    /// one before did not read it and it can be read again, it is named with
    /// all beneath it.
    pub(super) fn found(&mut self, at: &IndexPath, now: Duration) {
        let key = at.as_str();
        if self.unread.contains_key(key)
            || self.settled.contains(key)
            || self.arrived.contains_key(key)
        {
            self.add(Area::tree(Some(at.clone())), now);
        }
    }

    /// The timer ran out: what is out, and what was not read, is named again.
    pub(super) fn again(&mut self, now: Duration) {
        for out in self.listings_out.values().chain(self.trees_out.values()) {
            self.pending.add(out.area.clone(), now);
        }
        for Unread { at, .. } in self.unread.values() {
            let parent = at.as_ref().and_then(parent_of);
            self.pending.add(Area::listing(parent), now);
            self.pending.add(Area::tree(at.clone()), now);
        }
    }

    /// Whether the timer has something to name again.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn is_owed(&self) -> bool {
        !self.listings_out.is_empty() || !self.trees_out.is_empty() || !self.unread.is_empty()
    }

    /// Takes the areas that are due at `now`, the smallest scans first; they
    /// are out until handed back.
    pub(super) fn take(&mut self, now: Duration) -> Vec<Area> {
        let areas = self.pending.take(now);
        for area in &areas {
            let out = match area.depth {
                Depth::Listing => &mut self.listings_out,
                Depth::Tree => &mut self.trees_out,
            };
            let key = key(area.dir.as_ref());
            if area.depth == Depth::Listing {
                let open = self.open.entry(key.to_owned()).or_default();
                *open = open.saturating_add(1);
            }
            let out = out.entry(key.to_owned());
            out.or_insert(Out {
                area: area.clone(),
                first: now,
                last: now,
            })
            .last = now;
        }
        areas
    }

    /// When the next area is due.
    pub(super) fn wake(&self) -> Option<Duration> {
        self.pending.wake()
    }

    /// How many directories the system refused to read.
    pub(super) fn refused(&self) -> u64 {
        let refused = self.unread.values().filter(|u| u.refused).count();
        u64::try_from(refused).unwrap_or(u64::MAX)
    }

    /// The directories of the listings and of the trees that are out, and of
    /// what was not read.
    #[cfg(test)]
    pub(super) fn owed(&self) -> [Vec<&str>; 3] {
        let out = [&self.listings_out, &self.trees_out];
        let [listings, trees] = out.map(|out| out.keys().map(String::as_str).collect());
        [
            listings,
            trees,
            self.unread.keys().map(String::as_str).collect(),
        ]
    }
}
