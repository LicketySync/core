// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The areas waiting to be named: changes close together become one notice,
//! a subtree inside another is dropped, and too many areas become the whole
//! folder. After a batch of scans the next of its kind rests in proportion to
//! what they took ([`Pace`]). The kinds are the whole folder, subtrees and
//! single directories' listings: none waits for another, and a listing is
//! never folded into a larger scan, whose result comes only at its end. So a
//! saved file is named soon whatever else is scanned.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::time::Duration;

use super::TIMED_SCAN;
use crate::name::IndexPath;
use crate::scan::{Area, Depth};

/// How long an area must be quiet before it is named.
pub(super) const QUIET: Duration = Duration::from_millis(250);

/// The longest an area waits for quiet: a file written without pause is
/// still named this often.
pub(super) const LONGEST: Duration = Duration::from_secs(2);

/// The most areas of one folder that wait; one more, and the whole folder
/// is named instead.
pub(super) const MAX_AREAS: usize = 256;

/// A rest lasts this many times as long as the scans before it took: they
/// take a fifth of the time at most, while no rest is cut to the longest.
const REST_FACTOR: u32 = 4;

/// The longest rest, whatever a scan took or seemed to take.
pub(super) const LONGEST_REST: Duration = TIMED_SCAN;

/// The shortest rest after a scan of the whole folder.
pub(super) const SHORTEST_REST: Duration = Duration::from_secs(1);

/// The key a directory has in this module's and the watcher's maps: its
/// path, or `""` for the root.
pub(super) fn key(dir: Option<&IndexPath>) -> &str {
    dir.map_or("", IndexPath::as_str)
}

/// The keys strictly beneath `key`. (`0` is the character after `/`.)
pub(super) fn beneath(key: &str) -> (Bound<String>, Bound<String>) {
    if key.is_empty() {
        (Bound::Excluded(String::new()), Bound::Unbounded)
    } else {
        (
            Bound::Included(format!("{key}/")),
            Bound::Excluded(format!("{key}0")),
        )
    }
}

/// Takes what lies strictly beneath `key` out of `map`.
pub(super) fn take_beneath<V>(map: &mut BTreeMap<String, V>, key: &str) -> Vec<V> {
    let keys: Vec<String> = map.range(beneath(key)).map(|(k, _)| k.clone()).collect();
    keys.iter().filter_map(|k| map.remove(k)).collect()
}

/// When the next batch of one kind may be named: once every area of the last
/// was handed back, and a rest after that. So a flood of changes cannot keep
/// the disk busy.
#[derive(Debug, Default)]
struct Pace {
    /// The areas named and not handed back yet.
    out: Vec<Area>,
    /// When they were named, or the last of them handed back since.
    heard: Duration,
    /// The time from here on is not charged yet.
    since: Duration,
    /// What scans took that no rest followed yet.
    spent: Duration,
    /// When the rest after the last batch ends.
    until: Duration,
}

impl Pace {
    /// `areas` are named at `now`.
    fn start(&mut self, areas: &[Area], now: Duration) {
        self.out = areas.to_vec();
        self.heard = now;
        self.since = now;
    }

    /// The scan of `area` was handed back at `now`; whether it was the last
    /// of its batch.
    fn scanned(&mut self, area: &Area, now: Duration) -> bool {
        let Some(at) = self.out.iter().position(|a| a == area) else {
            return false;
        };
        self.out.swap_remove(at);
        self.spent = self.spent.saturating_add(now.saturating_sub(self.since));
        self.heard = now;
        self.since = now;
        self.out.is_empty()
    }

    /// Rests from `now` for what was spent, at least `shortest`.
    fn rest(&mut self, shortest: Duration, now: Duration) {
        let rest = std::mem::take(&mut self.spent).saturating_mul(REST_FACTOR);
        self.until = now.saturating_add(rest.clamp(shortest, LONGEST_REST));
    }

    /// When the next batch may be named. One of which nothing was heard for
    /// as long as the timer seems lost.
    fn free(&self) -> Duration {
        if self.out.is_empty() {
            self.until
        } else {
            self.heard.saturating_add(TIMED_SCAN)
        }
    }
}

#[derive(Debug)]
struct Waiting {
    area: Area,
    /// When its first and its last change were seen.
    first: Duration,
    last: Duration,
}

impl Waiting {
    fn due(&self) -> Duration {
        self.last
            .saturating_add(QUIET)
            .min(self.first.saturating_add(LONGEST))
    }
}

/// Waiting areas of one kind, by their directory's key, and their pace.
#[derive(Debug, Default)]
struct Queue {
    areas: BTreeMap<String, Waiting>,
    pace: Pace,
}

impl Queue {
    /// `area` changed at `now`; it waits since `first`.
    fn add(&mut self, area: Area, first: Duration, now: Duration) {
        let key = key(area.dir.as_ref()).to_owned();
        let waiting = self.areas.entry(key).or_insert(Waiting {
            area,
            first,
            last: now,
        });
        waiting.last = now;
    }

    /// Takes the areas that are due at `now`.
    fn take(&mut self, now: Duration) -> Vec<Area> {
        if self.pace.free() > now {
            return Vec::new();
        }
        let due: Vec<String> = self
            .areas
            .iter()
            .filter(|(_, w)| w.due() <= now)
            .map(|(k, _)| k.clone())
            .collect();
        let areas: Vec<Area> = due
            .iter()
            .filter_map(|k| self.areas.remove(k))
            .map(|w| w.area)
            .collect();
        if !areas.is_empty() {
            self.pace.start(&areas, now);
        }
        areas
    }

    /// When the next area is due.
    fn wake(&self) -> Option<Duration> {
        let due = self.areas.values().map(Waiting::due).min()?;
        Some(due.max(self.pace.free()))
    }
}

/// One folder's waiting areas.
#[derive(Debug, Default)]
pub(super) struct Pending {
    /// The whole folder, alone in its queue.
    whole: Queue,
    trees: Queue,
    listings: Queue,
    /// Whether a scan that read the whole folder was handed back.
    opened: bool,
    /// When too many smaller areas last became the whole folder: the others
    /// of that moment go with them.
    spilled: Option<Duration>,
}

impl Pending {
    /// `area` changed at `now`.
    pub(super) fn add(&mut self, area: Area, now: Duration) {
        if area == Area::WHOLE {
            self.whole.add(area, now, now);
            return;
        }
        if self.spilled == Some(now) && !self.whole.areas.is_empty() {
            return;
        }
        if area.depth == Depth::Tree {
            self.add_tree(area, now);
        } else {
            self.listings.add(area, now, now);
        }
        if self.listings.areas.len() + self.trees.areas.len() > MAX_AREAS {
            self.listings.areas.clear();
            self.trees.areas.clear();
            self.whole.add(Area::WHOLE, now, now);
            self.spilled = Some(now);
        }
    }

    /// The tree `area` changed at `now`: one that waits above it takes it in,
    /// and it takes in those beneath it.
    fn add_tree(&mut self, area: Area, now: Duration) {
        let key = key(area.dir.as_ref());
        let areas = &mut self.trees.areas;
        let above = key
            .match_indices('/')
            .filter_map(|(at, _)| key.get(..at))
            .find(|k| areas.contains_key(*k));
        if let Some(over) = above.and_then(|k| areas.get_mut(k)) {
            over.last = now;
            return;
        }
        let beneath = take_beneath(areas, key);
        let first = beneath.iter().map(|w| w.first).min().unwrap_or(now);
        self.trees.add(area, first, now);
    }

    /// Whether the whole folder waits, and last changed at `now`.
    #[cfg(any(windows, test))]
    pub(super) fn is_whole_since(&self, now: Duration) -> bool {
        self.whole.areas.values().any(|w| w.last == now)
    }

    /// The scan of `area` was handed back at `now`, and `read` it or failed.
    pub(super) fn scanned(&mut self, area: &Area, read: bool, now: Duration) {
        // Smaller scans may have waited for a larger one: that is not their
        // time.
        if *area == Area::WHOLE {
            if self.whole.pace.scanned(area, now) {
                if self.opened || !read {
                    self.whole.pace.rest(SHORTEST_REST, now);
                } else {
                    // On Linux, what changed while the first scan ran is found
                    // by the second alone, since no watch was in place: it
                    // follows at once, and the rest after it counts both.
                    self.whole.pace.until = now.saturating_add(SHORTEST_REST);
                }
            }
            self.opened |= read;
            self.trees.pace.since = now;
            self.listings.pace.since = now;
        } else if area.depth == Depth::Tree {
            if self.trees.pace.scanned(area, now) {
                self.trees.pace.rest(Duration::ZERO, now);
            }
            self.listings.pace.since = now;
        } else if self.listings.pace.scanned(area, now) {
            self.listings.pace.rest(Duration::ZERO, now);
        }
    }

    /// Takes the areas that are due at `now`, the smallest scans first.
    pub(super) fn take(&mut self, now: Duration) -> Vec<Area> {
        let mut areas = self.listings.take(now);
        let whole = self.whole.take(now);
        if whole.is_empty() {
            areas.extend(self.trees.take(now));
        } else {
            self.trees.areas.clear();
            areas.extend(whole);
        }
        areas
    }

    /// When the next area is due.
    pub(super) fn wake(&self) -> Option<Duration> {
        let queues = [&self.listings, &self.trees, &self.whole];
        queues.into_iter().filter_map(Queue::wake).min()
    }
}

// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
mod tests;
