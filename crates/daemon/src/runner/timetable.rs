// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! When each folder is scanned beside what its watcher names. No I/O, and no
//! clock: it is told the time.
//!
//! - **The whole folder every hour**, for what no event tells of (writes through
//!   mapped memory or by a hard link's other name), and at most a fiftieth of the time.
//! - **Every ten minutes** where nothing watches it or something is wrong with it,
//!   and at most a fifth of the time.
//! - **A closed folder** is tried again every minute: its drive may be back.
//!   So that one that keeps opening and closing is not scanned all the time, it
//!   rests as after sleep.
//! - **After sleep**, at once, but for a rest of four times what the scans of the
//!   whole folder before took, at most twelve times what the last did.
//! - **A scan of the whole folder that failed** is made again after a minute, then
//!   ever more rarely, down to every ten minutes.
//! - **What is in doubt** ([`FolderDisk::doubts`]) after two seconds, so that a
//!   deletion is told once two scans agree; then ever more rarely while that
//!   settles nothing, each area for itself, and all at most a fifth of the time.
//!
//! [`FolderDisk::doubts`]: licketysync_fs::disk::FolderDisk::doubts

use std::collections::BTreeMap;
use std::time::Duration;

use licketysync_fs::scan::Area;
use licketysync_fs::watch::TIMED_SCAN;
use licketysync_keys::FolderId;

/// How long after a scan of the whole folder the next begins, and how many times
/// as long as that scan took.
pub(super) const WATCHED: (Duration, u32) = (Duration::from_secs(60 * 60), 49);
/// The same where nothing watches the folder.
pub(super) const UNWATCHED: (Duration, u32) = (TIMED_SCAN, 4);
/// How long after a try to open a folder, or a scan of the whole that failed, the
/// next begins.
pub(super) const CLOSED: Duration = Duration::from_secs(60);
/// How many times as long as scans of the whole folder took it rests from them,
/// however it stands.
const RESTS: u32 = 4;
/// The longest such a rest, in times what the last one took: that of three, as when
/// a folder opens and is then scanned twice for the watcher. One that the watcher
/// names again and again would owe days.
const MOST_RESTS: u32 = 3 * RESTS;
/// The same for what is in doubt, the first time.
pub(super) const DOUBTED: (Duration, u32) = (Duration::from_secs(2), 4);

/// How a folder stands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Stands {
    pub(super) open: bool,
    /// Something is wrong with it that no event tells the end of.
    pub(super) trouble: bool,
    pub(super) watched: bool,
    /// What is to be scanned again soon; `None`: not known now, and as it was.
    pub(super) doubts: Option<Vec<Area>>,
}

/// What a folder's thread tells of its scans.
#[derive(Debug, Default)]
pub(super) struct Report {
    pub(super) stands: Stands,
    /// The last scan of the whole folder that ended since the last report.
    pub(super) walked: Option<Walked>,
    /// How long all other scans took since then, but for those the watcher named: it
    /// has them rest, and they may never end.
    pub(super) spent: Duration,
}

/// A scan of the whole folder.
#[derive(Clone, Copy, Debug)]
pub(super) struct Walked {
    pub(super) took: Duration,
    /// Nothing can be said of the folder.
    pub(super) failed: bool,
}

/// What is to be scanned.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Scan {
    /// The whole folder; one without a watcher is to get one.
    Walk,
    These(Vec<Area>),
}

/// An area in doubt.
#[derive(Debug)]
struct Doubt {
    area: Area,
    /// How many times it was scanned.
    tries: u32,
    /// When it is scanned; `None` while it is being.
    at: Option<Duration>,
}

#[derive(Debug, Default)]
struct Doubts {
    areas: Vec<Doubt>,
    /// What scans took since the doubts were last told.
    spent: Duration,
    /// The whole folder was in doubt, so a scan of it counts too.
    whole: bool,
    /// None is scanned before.
    rest: Duration,
}

impl Doubts {
    fn told(&mut self, doubts: Option<Vec<Area>>, now: Duration) {
        let Some(doubts) = doubts else { return };
        let (first, times) = DOUBTED;
        let rest = std::mem::take(&mut self.spent).saturating_mul(times);
        let rest = now.saturating_add(rest.min(TIMED_SCAN));
        self.rest = self.rest.max(rest);
        let mut before = std::mem::take(&mut self.areas);
        for area in doubts {
            let known = before.iter().position(|doubt| doubt.area == area);
            let mut doubt = known.map_or(
                Doubt {
                    area,
                    tries: 0,
                    at: None,
                },
                |at| before.swap_remove(at),
            );
            let pause = first.saturating_mul(2_u32.saturating_pow(doubt.tries));
            let at = now.saturating_add(pause.min(TIMED_SCAN));
            doubt.at.get_or_insert(at);
            self.areas.push(doubt);
        }
    }

    fn next(&self) -> Option<Duration> {
        let at = self.areas.iter().filter_map(|doubt| doubt.at).min()?;
        Some(at.max(self.rest))
    }

    /// Those due at `now`.
    fn take(&mut self, now: Duration) -> Vec<Area> {
        let mut due = Vec::new();
        if self.rest <= now {
            for doubt in &mut self.areas {
                if doubt.at.take_if(|at| *at <= now).is_some() {
                    doubt.tries = doubt.tries.saturating_add(1);
                    self.whole |= doubt.area == Area::WHOLE;
                    due.push(doubt.area.clone());
                }
            }
        }
        due
    }
}

/// What finds the changes in a folder.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum By {
    /// Nothing: it is closed.
    #[default]
    None,
    Scans,
    /// The watcher, and nothing else has to be looked for.
    Watcher,
}

#[derive(Debug, Default)]
struct Row {
    by: By,
    /// When the last scan of the whole folder ended, or the folder opened or
    /// closed, and how long the scan took.
    since: Duration,
    took: Duration,
    /// When it has rested for all of them ([`RESTS`]).
    rested: Duration,
    /// It is to be scanned at once.
    now: bool,
    /// A scan of it was ordered and has not ended.
    ordered: bool,
    /// How many scans of it failed one after another.
    failed: u32,
    doubts: Doubts,
}

impl Row {
    /// When the whole folder is to be scanned; `None` while it is being.
    fn walk_at(&self, blind: bool) -> Option<Duration> {
        let (pause, times) = match self.by {
            By::None => (CLOSED, 0),
            _ if self.failed > 0 => {
                let more = 2_u32.saturating_pow(self.failed.saturating_sub(1));
                (CLOSED.saturating_mul(more).min(TIMED_SCAN), 0)
            }
            By::Watcher if !blind => WATCHED,
            By::Watcher | By::Scans => UNWATCHED,
        };
        let pause = pause.max(self.took.saturating_mul(times));
        let at = if self.now {
            Duration::ZERO
        } else {
            self.since.saturating_add(pause)
        };
        (!self.ordered).then_some(at.max(self.rested))
    }
}

/// The folders whose disks have told of themselves.
#[derive(Debug, Default)]
pub(super) struct Timetable(BTreeMap<FolderId, Row>);

impl Timetable {
    pub(super) fn told(&mut self, folder: FolderId, report: Report, now: Duration) {
        let Report {
            stands,
            walked,
            spent,
        } = report;
        let is_new = !self.0.contains_key(&folder);
        let row = self.0.entry(folder).or_default();
        // It is scanned as it opens.
        if is_new || walked.is_some() || stands.open && row.by == By::None {
            row.since = now;
        }
        row.doubts.spent = row.doubts.spent.saturating_add(spent);
        if let Some(Walked { took, failed }) = walked {
            row.took = took;
            row.ordered = false;
            // It did not rest while that lasted.
            let before = row.rested.saturating_add(took).max(now);
            let owed = before.saturating_add(took.saturating_mul(RESTS));
            let most = now.saturating_add(took.saturating_mul(MOST_RESTS));
            row.rested = row.rested.max(owed.min(most));
            row.failed = if failed {
                row.failed.saturating_add(1)
            } else {
                0
            };
            if std::mem::take(&mut row.doubts.whole) {
                row.doubts.spent = row.doubts.spent.saturating_add(took);
            }
        }
        if !stands.open && row.by != By::None {
            row.since = now;
            row.failed = 0;
        }
        row.by = match stands {
            Stands { open: false, .. } => By::None,
            Stands {
                watched: true,
                trouble: false,
                ..
            } => By::Watcher,
            _ => By::Scans,
        };
        row.doubts.told(stands.doubts, now);
    }

    /// The computer slept: anything may have changed.
    pub(super) fn woke(&mut self) {
        for row in self.0.values_mut() {
            row.now = true;
        }
    }

    /// What is due at `now`. `blind`: the watcher tells of nothing.
    pub(super) fn due(&mut self, now: Duration, blind: bool) -> Vec<(FolderId, Scan)> {
        let mut due = Vec::new();
        for (folder, row) in &mut self.0 {
            if row.walk_at(blind).is_some_and(|at| at <= now) {
                row.now = false;
                row.ordered = true;
                due.push((*folder, Scan::Walk));
            }
            let areas = row.doubts.take(now);
            if !areas.is_empty() {
                due.push((*folder, Scan::These(areas)));
            }
        }
        due
    }

    /// When something is due next.
    pub(super) fn next(&self, blind: bool) -> Option<Duration> {
        let rows = self.0.values();
        rows.flat_map(|row| [row.walk_at(blind), row.doubts.next()])
            .flatten()
            .min()
    }
}

#[cfg(test)]
mod tests;
