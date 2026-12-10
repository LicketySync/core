// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The change brake (`protocol.md` §4.7 item 9, `threat-model.md` TM-35):
//! which destructive changes found on this device's own disk are written and
//! which are held back on the folder's brake list.
//!
//! A **destructive change** is a deletion of a file (alone, beneath a deleted
//! directory, or by a file turned into a directory), except of a file this
//! device created less than [`BRAKE_WINDOW`] ago, or a **rewrite**: new
//! content at a path whose file had not changed for at least
//! [`BRAKE_WINDOW`]. Nothing else is: a mode or time change, identical
//! content, a new file, a rename found by file ID or chunk hash, a rewrite of
//! a younger file, and anything the engine places itself (an incoming
//! version, a restore, an undo), which the scanner never reports.
//!
//! A file found by file ID or chunk hash (renamed, or copied) keeps the times
//! of the file it came from, so that renaming or copying first and then
//! deleting or rewriting is counted ([`Base`]).
//!
//! Every destructive change waits [`BRAKE_SETTLE`] before it is decided, so
//! that a fast mass event is counted whole; other changes are written at
//! once. It is decided as of its own settle instant, however late
//! [`Brake::poll`] runs (a device asleep for hours decides as if it had not
//! slept): it is written unless the destructive changes found in the
//! [`BRAKE_WINDOW`] before that instant number more than the threshold
//! allows ([`Threshold::allows`]), in which case it goes on the brake list.
//! A path is counted at most once per window: found again less than
//! [`BRAKE_WINDOW`] after it was counted, or while its change settles, it is
//! not counted again, and its count leaves the window an hour after the
//! first finding; a change still counts itself when it is decided after
//! that. A change put back still counts. A braked path takes nothing in and
//! sends nothing out; it leaves the list quietly when the disk matches its
//! first head again ([`Brake::withdraw`]), or when the person confirms or
//! undoes it ([`Brake::confirm`], [`Brake::undo`]). No time, restart or peer
//! ends it.
//!
//! The module is pure and deterministic: time is the runtime's monotonic
//! clock, passed in as an [`Instant`] with each call (the clock that counts
//! time asleep, TM-40: the window and the settle time are advisory local uses
//! of it, never sent and never ordering versions). It holds no path in its
//! `Debug` output (TM-6). Its tables are local state bounded by the folder's
//! own files; no byte from a peer reaches it.

use core::fmt;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::runtime::Instant;

/// The sliding window the brake counts destructive changes in, and the age
/// below which a file's rewrite, or the deletion of a file this device
/// created, is not destructive.
pub const BRAKE_WINDOW: Duration = Duration::from_secs(60 * 60);

/// How long a destructive change found on the disk waits before it is
/// decided, so that a fast mass event is caught whole.
pub const BRAKE_SETTLE: Duration = Duration::from_secs(10);

/// A folder of fewer files than this when the window starts is exempt from
/// the count: nothing in it is braked.
pub const BRAKE_MIN_FILES: u64 = 10;

/// The default threshold's share of the folder's files, in percent.
pub const DEFAULT_BRAKE_PERCENT: u8 = 20;

/// The default threshold's ceiling, in files.
pub const DEFAULT_BRAKE_FILES: u64 = 1_000;

/// A folder's brake threshold, a folder setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Threshold {
    /// No change is ever braked.
    Off,
    /// More than `min(⌈percent % of n⌉, files)` destructive changes in one
    /// window trip the brake, where `n` is the folder's files when the window
    /// starts.
    Limit {
        /// The share of the folder's files, in percent.
        percent: u8,
        /// The ceiling, in files.
        files: u64,
    },
}

impl Default for Threshold {
    /// `min(⌈20 % of n⌉, 1 000)`.
    fn default() -> Self {
        Self::Limit {
            percent: DEFAULT_BRAKE_PERCENT,
            files: DEFAULT_BRAKE_FILES,
        }
    }
}

impl Threshold {
    /// The most destructive changes one window lets through in a folder of
    /// `files` files, or `None` when nothing is braked there: the threshold is
    /// [`Threshold::Off`] or the folder has fewer than [`BRAKE_MIN_FILES`].
    #[must_use]
    pub fn allows(self, files: u64) -> Option<u64> {
        match self {
            Self::Off => None,
            Self::Limit { .. } if files < BRAKE_MIN_FILES => None,
            Self::Limit {
                percent,
                files: cap,
            } => {
                let share = (u128::from(files) * u128::from(percent)).div_ceil(100);
                Some(u64::try_from(share).unwrap_or(u64::MAX).min(cap))
            }
        }
    }
}

/// What a scan or the watcher found at a path that had a file as its base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// The file is gone: deleted alone, beneath a deleted directory, or
    /// replaced by a directory.
    Gone,
    /// New content: plaintext hashes that differ from the base's.
    NewContent,
    /// The content is in the folder at another path, found by file ID or
    /// chunk hash: a rename.
    Moved,
    /// Only the mode or the times changed, or the content is identical.
    SameContent,
    /// A file where the path had none.
    NewFile,
}

/// What this device knows of the file at a path, from its own disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Base {
    /// When the file's content on this disk last changed, written here or
    /// placed by the engine; a file created here sets it too. `None` when that
    /// was before the clock started (a restart), which is older than any
    /// window. A file found by file ID or chunk hash (renamed or copied) keeps
    /// the time of the file it came from.
    pub changed_at: Option<Instant>,
    /// When this device created the file, a new file found on its own disk
    /// whose content is new to the folder; `None` when a peer's version
    /// created it, the creation was before the clock started, or it was found
    /// by file ID or chunk hash (renamed or copied), whose original's time it
    /// keeps instead.
    pub created_here_at: Option<Instant>,
}

/// A destructive change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destructive {
    /// A file was deleted.
    Deletion,
    /// An old file was rewritten.
    Rewrite,
}

/// Whether `found` against `base`, at `now`, is a destructive change, and
/// which (module documentation).
#[must_use]
pub fn classify(found: Found, base: Base, now: Instant) -> Option<Destructive> {
    let young = |at: Option<Instant>| at.is_some_and(|t| now < t.saturating_add(BRAKE_WINDOW));
    match found {
        Found::Gone if !young(base.created_here_at) => Some(Destructive::Deletion),
        Found::NewContent if !young(base.changed_at) => Some(Destructive::Rewrite),
        _ => None,
    }
}

/// What to do now with a change [`Brake::observe`] was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Not destructive: write its record now.
    Write,
    /// Destructive: write nothing yet; [`Brake::poll`] decides it at `until`.
    Settle {
        /// When it has settled.
        until: Instant,
    },
    /// The path is on the brake list: write nothing.
    Braked,
}

/// What became of a destructive change that settled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Write its record from the disk as it stands.
    Write,
    /// It is on the brake list now.
    Brake,
}

/// A destructive change that settled, as [`Brake::poll`] returns it.
#[derive(Clone, PartialEq, Eq)]
pub struct Settled<P> {
    /// The path.
    pub path: P,
    /// The change.
    pub change: Destructive,
    /// What became of it.
    pub outcome: Outcome,
}

impl<P> fmt::Debug for Settled<P> {
    /// The change and the outcome, never the path (TM-6).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settled")
            .field("change", &self.change)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

/// An entry of the brake list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The change held back, the latest found at the path.
    pub change: Destructive,
    /// When it was first found.
    pub found_at: Instant,
}

/// A destructive change still settling.
#[derive(Clone, Copy)]
struct Pending {
    change: Destructive,
    found_at: Instant,
    /// The folder's files when the window it was found in started.
    files: u64,
    /// When its path was counted, as of its first finding.
    counted_at: Instant,
}

/// One folder's change brake: the window's count, the changes settling and
/// the brake list (module documentation). `P` is the folder's path type.
pub struct Brake<P> {
    threshold: Threshold,
    /// The latest instant given, so that the window and the settle queue
    /// stay in order whatever a caller passes.
    now: Instant,
    /// The folder's files when the current window started.
    files: u64,
    /// The destructive changes counted, by when they were found, oldest
    /// first; kept while a settling change's window still holds them.
    window: VecDeque<(Instant, P)>,
    /// When each path in `window` was last counted.
    counted: BTreeMap<P, Instant>,
    /// The changes settling, by path.
    settling: BTreeMap<P, Pending>,
    /// The same, by when they were found.
    queue: BTreeSet<(Instant, P)>,
    /// The brake list.
    braked: BTreeMap<P, Entry>,
}

impl<P> fmt::Debug for Brake<P> {
    /// Counts only, never a path (TM-6).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Brake")
            .field("threshold", &self.threshold)
            .field("files", &self.files)
            .field("counted", &self.window.len())
            .field("settling", &self.settling.len())
            .field("braked", &self.braked.len())
            .finish_non_exhaustive()
    }
}

impl<P: Ord + Clone> Brake<P> {
    /// A brake with `threshold`, nothing counted and an empty brake list.
    #[must_use]
    pub fn new(threshold: Threshold) -> Self {
        Self {
            threshold,
            now: Instant::ZERO,
            files: 0,
            window: VecDeque::new(),
            counted: BTreeMap::new(),
            settling: BTreeMap::new(),
            queue: BTreeSet::new(),
            braked: BTreeMap::new(),
        }
    }

    /// The threshold.
    #[must_use]
    pub fn threshold(&self) -> Threshold {
        self.threshold
    }

    /// Changes the threshold; it decides every change that settles from now
    /// on, and leaves the brake list as it is.
    pub fn set_threshold(&mut self, threshold: Threshold) {
        self.threshold = threshold;
    }

    /// A change found on the disk at `path` at `now`, in a folder of `files`
    /// files, and what to do with it. `files` is taken when the window starts
    /// (no destructive change counted less than [`BRAKE_WINDOW`] before), and
    /// must be the folder's files as its index holds them, not a count of the
    /// disk after the event. A path on the brake list stays there whatever is
    /// found (its entry takes a destructive change's kind). A settling path
    /// keeps its first finding's time and count; one found not destructive is
    /// written at once and stays counted. A start-up walk or a full rescan
    /// passes one `now` for everything it finds. The caller polls at
    /// [`Self::next_deadline`].
    pub fn observe(
        &mut self,
        now: Instant,
        path: P,
        found: Found,
        base: Base,
        files: u64,
    ) -> Verdict {
        let now = self.advance(now);
        let change = classify(found, base, now);
        if let Some(entry) = self.braked.get_mut(&path) {
            if let Some(change) = change {
                entry.change = change;
            }
            return Verdict::Braked;
        }
        let Some(change) = change else {
            self.unsettle(&path);
            return Verdict::Write;
        };
        if let Some(pending) = self.settling.get_mut(&path) {
            // Counted at its first finding, and never again while it
            // settles, so that no window counts it twice.
            pending.change = change;
            return Verdict::Settle {
                until: pending.found_at.saturating_add(BRAKE_SETTLE),
            };
        }
        let live = |t: &Instant| now < t.saturating_add(BRAKE_WINDOW);
        if !self.window.back().is_some_and(|(t, _)| live(t)) {
            self.files = files;
        }
        let counted_at = match self.counted.get(&path) {
            Some(t) if live(t) => *t,
            _ => {
                self.counted.insert(path.clone(), now);
                self.window.push_back((now, path.clone()));
                now
            }
        };
        self.settling.insert(
            path.clone(),
            Pending {
                change,
                found_at: now,
                files: self.files,
                counted_at,
            },
        );
        self.queue.insert((now, path));
        Verdict::Settle {
            until: now.saturating_add(BRAKE_SETTLE),
        }
    }

    /// Decides every change that has settled by `now`, in the order found
    /// (by path among those found at once), each as of its own settle
    /// instant: written while the destructive changes found in the
    /// [`BRAKE_WINDOW`] before that instant number no more than the threshold
    /// allows for the folder's files when its window started, braked when
    /// they number more. A change counts itself, even when its path was
    /// counted at an earlier finding that has left that window. How late the
    /// poll comes changes nothing.
    pub fn poll(&mut self, now: Instant) -> Vec<Settled<P>> {
        let now = self.advance(now);
        let mut settled = Vec::new();
        while let Some((found_at, path)) = self.queue.first().cloned() {
            let decided = found_at.saturating_add(BRAKE_SETTLE);
            if now < decided {
                break;
            }
            self.queue.remove(&(found_at, path.clone()));
            let Some(pending) = self.settling.remove(&path) else {
                continue;
            };
            // A change counts itself even when its path's count, made at
            // its first finding, has left the window before it settled.
            let own = decided < pending.counted_at.saturating_add(BRAKE_WINDOW);
            let count = self.count_before(decided) + usize::from(!own);
            let outcome = if self.over(pending.files, count) {
                self.braked.insert(
                    path.clone(),
                    Entry {
                        change: pending.change,
                        found_at: pending.found_at,
                    },
                );
                Outcome::Brake
            } else {
                Outcome::Write
            };
            settled.push(Settled {
                path,
                change: pending.change,
                outcome,
            });
        }
        self.expire();
        settled
    }

    /// When the next settling change settles, for the caller's timer.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.queue
            .first()
            .map(|(at, _)| at.saturating_add(BRAKE_SETTLE))
    }

    /// Whether the window up to the latest instant given holds more
    /// destructive changes than the threshold allows.
    #[must_use]
    pub fn tripped(&self) -> bool {
        self.over(self.files, self.count_live(self.now))
    }

    /// Moves the brake's clock to `now` and returns the destructive changes
    /// counted in the window up to it.
    pub fn advance_and_count(&mut self, now: Instant) -> usize {
        let now = self.advance(now);
        self.count_live(now)
    }

    /// `path` leaves quietly: its disk matches its first head again (the
    /// person put the file back, or an incoming version agrees with the disk).
    /// It is taken off the brake list or out of the settling changes, with
    /// nothing written; whether it was on either. It stays counted.
    pub fn withdraw(&mut self, path: &P) -> bool {
        // A braked path is never also settling (`observe`).
        if self.braked.remove(path).is_some() {
            return true;
        }
        self.unsettle(path)
    }

    /// The person confirms the braked changes at `path`, or at every path
    /// when `None`: each leaves the list, and the caller writes its record
    /// from the disk as it stands, against the path's bases.
    pub fn confirm(&mut self, path: Option<&P>) -> Vec<(P, Entry)> {
        self.take(path)
    }

    /// The person undoes the braked changes at `path`, or at every path when
    /// `None`: each leaves the list, and the caller moves a rewrite's content
    /// to the archive and places the path's first head, writing no record.
    pub fn undo(&mut self, path: Option<&P>) -> Vec<(P, Entry)> {
        self.take(path)
    }

    /// Whether `path` is on the brake list.
    #[must_use]
    pub fn is_braked(&self, path: &P) -> bool {
        self.braked.contains_key(path)
    }

    /// The brake list, by path.
    pub fn braked(&self) -> impl Iterator<Item = (&P, &Entry)> {
        self.braked.iter()
    }

    /// Whether `count` destructive changes are more than the threshold allows
    /// in a folder of `files` files.
    fn over(&self, files: u64, count: usize) -> bool {
        self.threshold
            .allows(files)
            .is_some_and(|allowed| u64::try_from(count).unwrap_or(u64::MAX) > allowed)
    }

    /// The destructive changes counted that were found less than
    /// [`BRAKE_WINDOW`] before `at`, and before it.
    fn count_before(&self, at: Instant) -> usize {
        let old = self
            .window
            .partition_point(|(t, _)| t.saturating_add(BRAKE_WINDOW) <= at);
        let found = self.window.partition_point(|(t, _)| *t < at);
        found.saturating_sub(old)
    }

    /// The destructive changes counted that were found less than
    /// [`BRAKE_WINDOW`] before `at`, up to the latest instant given.
    fn count_live(&self, at: Instant) -> usize {
        let old = self
            .window
            .partition_point(|(t, _)| t.saturating_add(BRAKE_WINDOW) <= at);
        self.window.len().saturating_sub(old)
    }

    /// Takes `path`'s entry, or every entry, off the brake list.
    fn take(&mut self, path: Option<&P>) -> Vec<(P, Entry)> {
        match path {
            Some(path) => self.braked.remove_entry(path).into_iter().collect(),
            None => core::mem::take(&mut self.braked).into_iter().collect(),
        }
    }

    /// Takes `path` out of the settling changes; whether it was there.
    fn unsettle(&mut self, path: &P) -> bool {
        let Some(pending) = self.settling.remove(path) else {
            return false;
        };
        self.queue.remove(&(pending.found_at, path.clone()));
        true
    }

    /// Moves the brake's clock to `now` (never back) and forgets what no
    /// window needs any more.
    fn advance(&mut self, now: Instant) -> Instant {
        self.now = self.now.max(now);
        self.expire();
        self.now
    }

    /// Drops from the window every change found [`BRAKE_WINDOW`] or more
    /// before both the brake's clock and the earliest settle instant still to
    /// be decided.
    fn expire(&mut self) {
        let until = self.next_deadline().map_or(self.now, |d| d.min(self.now));
        while let Some((at, _)) = self.window.front() {
            if until < at.saturating_add(BRAKE_WINDOW) {
                break;
            }
            if let Some((at, path)) = self.window.pop_front()
                && self.counted.get(&path) == Some(&at)
            {
                self.counted.remove(&path);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const SETTLE_NS: u64 = 10_000_000_000;
    const WINDOW_NS: u64 = 3_600_000_000_000;

    /// A file that has stood since before the clock started.
    const OLD: Base = Base {
        changed_at: None,
        created_here_at: None,
    };

    fn at(secs: u64) -> Instant {
        Instant::from_secs(secs)
    }

    /// Observes `count` deletions of old files, paths `0..count`, at `now`.
    fn delete(b: &mut Brake<u32>, now: Instant, paths: core::ops::Range<u32>, files: u64) {
        for p in paths {
            let v = b.observe(now, p, Found::Gone, OLD, files);
            assert_eq!(
                v,
                Verdict::Settle {
                    until: now.saturating_add(BRAKE_SETTLE)
                }
            );
        }
    }

    /// The outcomes of everything that has settled by `now`, as
    /// (written, braked).
    fn outcomes(b: &mut Brake<u32>, now: Instant) -> (usize, usize) {
        let settled = b.poll(now);
        let braked = settled
            .iter()
            .filter(|s| s.outcome == Outcome::Brake)
            .count();
        (settled.len() - braked, braked)
    }

    /// Deletes `deleted` old files of a folder of `files` at once under the
    /// default threshold; (written, braked).
    fn mass_delete(files: u64, deleted: u32) -> (usize, usize) {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..deleted, files);
        outcomes(&mut b, at(10))
    }

    #[test]
    fn constants_are_the_specs() {
        assert_eq!(BRAKE_WINDOW.as_nanos(), u128::from(WINDOW_NS));
        assert_eq!(BRAKE_SETTLE.as_nanos(), u128::from(SETTLE_NS));
        assert_eq!(BRAKE_MIN_FILES, 10);
        assert_eq!(
            Threshold::default(),
            Threshold::Limit {
                percent: 20,
                files: 1_000
            }
        );
    }

    #[test]
    fn the_threshold_is_a_fifth_rounded_up_at_most_a_thousand() {
        let t = Threshold::default();
        for files in 0..10 {
            assert_eq!(t.allows(files), None, "{files} files are exempt");
        }
        for (files, allowed) in [
            (10, 2),
            (11, 3),
            (14, 3),
            (15, 3),
            (16, 4),
            (100, 20),
            (101, 21),
            (4_994, 999),
            (4_995, 999),
            (4_996, 1_000),
            (4_999, 1_000),
            (5_000, 1_000),
            (5_001, 1_000),
            (u64::MAX, 1_000),
        ] {
            assert_eq!(t.allows(files), Some(allowed), "{files} files");
        }
        assert_eq!(Threshold::Off.allows(5_000), None);
        let all = Threshold::Limit {
            percent: 255,
            files: u64::MAX,
        };
        assert_eq!(all.allows(u64::MAX), Some(u64::MAX), "saturates");
        let none = Threshold::Limit {
            percent: 0,
            files: 1_000,
        };
        assert_eq!(none.allows(10), Some(0));
        let cap = Threshold::Limit {
            percent: 100,
            files: 7,
        };
        assert_eq!(cap.allows(10), Some(7));
        assert_eq!(cap.allows(9), None);
    }

    #[test]
    fn deletions_and_rewrites_of_old_files_are_destructive() {
        let now = at(7_200);
        assert_eq!(classify(Found::Gone, OLD, now), Some(Destructive::Deletion));
        assert_eq!(
            classify(Found::NewContent, OLD, now),
            Some(Destructive::Rewrite)
        );
        for found in [Found::Moved, Found::SameContent, Found::NewFile] {
            assert_eq!(classify(found, OLD, now), None, "{found:?}");
            let young = Base {
                changed_at: Some(now),
                created_here_at: Some(now),
            };
            assert_eq!(classify(found, young, now), None, "{found:?}");
        }
    }

    #[test]
    fn rewrites_of_files_younger_than_the_window_do_not_count() {
        let now = Instant::from_nanos(WINDOW_NS + 5);
        let changed = |t: u64| Base {
            changed_at: Some(Instant::from_nanos(t)),
            created_here_at: None,
        };
        assert_eq!(classify(Found::NewContent, changed(6), now), None);
        assert_eq!(
            classify(Found::NewContent, changed(5), now),
            Some(Destructive::Rewrite),
            "exactly the window old"
        );
        assert_eq!(
            classify(Found::NewContent, changed(u64::MAX), at(0)),
            None,
            "saturates"
        );
        // A recent change does not make a deletion harmless.
        assert_eq!(
            classify(Found::Gone, changed(6), now),
            Some(Destructive::Deletion)
        );
    }

    #[test]
    fn deleting_a_file_this_device_created_within_the_window_does_not_count() {
        let now = Instant::from_nanos(WINDOW_NS + 5);
        let created = |t: u64| Base {
            changed_at: None,
            created_here_at: Some(Instant::from_nanos(t)),
        };
        assert_eq!(classify(Found::Gone, created(6), now), None);
        assert_eq!(
            classify(Found::Gone, created(5), now),
            Some(Destructive::Deletion)
        );
        // A thousand files made and deleted while the service runs.
        let mut b = Brake::new(Threshold::default());
        for p in 0..1_000 {
            let base = created(WINDOW_NS);
            assert_eq!(b.observe(now, p, Found::Gone, base, 1_010), Verdict::Write);
        }
        assert_eq!(b.advance_and_count(now), 0);
        assert_eq!(b.next_deadline(), None);
    }

    #[test]
    fn a_change_that_is_not_destructive_is_written_at_once() {
        let mut b = Brake::new(Threshold::default());
        for (p, found) in [Found::Moved, Found::SameContent, Found::NewFile]
            .into_iter()
            .enumerate()
        {
            let p = u32::try_from(p).unwrap();
            assert_eq!(b.observe(at(0), p, found, OLD, 100), Verdict::Write);
        }
        assert_eq!(b.advance_and_count(at(0)), 0);
        assert_eq!(b.poll(at(100)).len(), 0);
    }

    #[test]
    fn a_destructive_change_waits_exactly_the_settle_time() {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(5), 0..1, 100);
        assert_eq!(b.next_deadline(), Some(at(15)));
        assert_eq!(b.poll(Instant::from_nanos(15 * 1_000_000_000 - 1)).len(), 0);
        assert_eq!(
            b.poll(at(15)),
            vec![Settled {
                path: 0,
                change: Destructive::Deletion,
                outcome: Outcome::Write
            }]
        );
        assert_eq!(b.next_deadline(), None);
        assert!(!b.is_braked(&0));
    }

    #[test]
    fn a_mass_delete_above_the_threshold_is_braked_whole() {
        assert_eq!(mass_delete(100, 20), (20, 0));
        assert_eq!(mass_delete(100, 21), (0, 21));
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..21, 100);
        assert!(b.tripped());
        b.poll(at(10));
        assert_eq!(b.braked().count(), 21);
        assert!((0..21).all(|p| b.is_braked(&p)));
        assert_eq!(
            b.braked().next(),
            Some((
                &0,
                &Entry {
                    change: Destructive::Deletion,
                    found_at: at(0)
                }
            ))
        );
    }

    #[test]
    fn the_fifth_and_the_thousand_cross_at_five_thousand_files() {
        for files in [4_999, 5_000, 5_001] {
            assert_eq!(mass_delete(files, 1_000), (1_000, 0), "{files}");
            assert_eq!(mass_delete(files, 1_001), (0, 1_001), "{files}");
        }
        assert_eq!(mass_delete(4_994, 999), (999, 0));
        assert_eq!(mass_delete(4_994, 1_000), (0, 1_000));
    }

    #[test]
    fn a_folder_of_fewer_than_ten_files_is_exempt() {
        assert_eq!(mass_delete(9, 9), (9, 0));
        assert_eq!(mass_delete(10, 2), (2, 0));
        assert_eq!(mass_delete(10, 3), (0, 3));
    }

    #[test]
    fn a_brake_set_to_off_brakes_nothing() {
        let mut b = Brake::new(Threshold::Off);
        assert_eq!(b.threshold(), Threshold::Off);
        delete(&mut b, at(0), 0..5_000, 5_000);
        assert!(!b.tripped());
        assert_eq!(outcomes(&mut b, at(10)), (5_000, 0));
        b.set_threshold(Threshold::default());
        assert_eq!(b.threshold(), Threshold::default());
        delete(&mut b, at(20), 5_000..5_001, 5_000);
        assert_eq!(outcomes(&mut b, at(30)), (0, 1), "the window still counts");
    }

    #[test]
    fn deletions_and_rewrites_share_one_count() {
        let mut b = Brake::new(Threshold::default());
        for p in 0..600 {
            b.observe(at(0), p, Found::Gone, OLD, 10_000);
        }
        for p in 600..1_200 {
            b.observe(at(0), p, Found::NewContent, OLD, 10_000);
        }
        let settled = b.poll(at(10));
        assert_eq!(settled.len(), 1_200);
        assert!(settled.iter().all(|s| s.outcome == Outcome::Brake));
        assert_eq!(settled[0].change, Destructive::Deletion);
        assert_eq!(settled[600].change, Destructive::Rewrite);
    }

    #[test]
    fn the_folders_files_are_taken_when_the_window_starts() {
        let mut b = Brake::new(Threshold::default());
        // Threshold 20 of 100; the count of files then falls as they go.
        for p in 0..20 {
            b.observe(at(0), p, Found::Gone, OLD, 100 - u64::from(p));
        }
        assert_eq!(outcomes(&mut b, at(10)), (20, 0));
        // An hour on, the window is empty again and starts from 80 files.
        delete(&mut b, at(3_600), 100..117, 80);
        assert_eq!(outcomes(&mut b, at(3_610)), (0, 17), "16 of 80 allowed");
    }

    /// Finds one deletion of 100 files every `interval_ns`, 21 in all, and
    /// polls each as it settles; (written, the changes braked).
    fn trickle(interval_ns: u64) -> (usize, Vec<u32>) {
        let mut b = Brake::new(Threshold::default());
        let mut written = 0;
        let mut braked = Vec::new();
        for p in 0..21 {
            let t = u64::from(p) * interval_ns;
            delete(&mut b, Instant::from_nanos(t), p..p + 1, 100);
            for s in b.poll(Instant::from_nanos(t + SETTLE_NS)) {
                match s.outcome {
                    Outcome::Write => written += 1,
                    Outcome::Brake => braked.push(s.path),
                }
            }
        }
        (written, braked)
    }

    #[test]
    fn a_trickle_at_the_threshold_per_window_never_trips() {
        // 20 of 100 an hour, counted when each settles: the first leaves the
        // window exactly as the twenty-first is decided, 20 × 179.5 s + 10 s
        // after it was found.
        assert_eq!(trickle(179_500_000_000), (21, vec![]));
    }

    #[test]
    fn the_brake_sends_at_most_the_threshold_before_it_trips() {
        // A nanosecond faster, the twenty-first is decided inside the window.
        assert_eq!(trickle(179_500_000_000 - 1), (20, vec![20]));
    }

    #[test]
    fn a_mass_delete_polled_after_a_sleep_is_still_braked() {
        // The device sleeps within the settle time and wakes two hours on.
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..5_000, 10_000);
        assert_eq!(outcomes(&mut b, at(2 * 3_600)), (0, 5_000));
        // The same when the first call after waking is a finding.
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..5_000, 10_000);
        assert_eq!(
            b.observe(at(2 * 3_600), 9_999, Found::NewFile, OLD, 5_000),
            Verdict::Write
        );
        assert_eq!(outcomes(&mut b, at(2 * 3_600)), (0, 5_000));
        assert_eq!(b.advance_and_count(at(2 * 3_600)), 0);
    }

    #[test]
    fn a_late_poll_counts_only_what_was_found_before_each_settled() {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..20, 100);
        delete(&mut b, at(15), 20..21, 100);
        assert!(b.tripped());
        let settled = b.poll(at(30));
        let braked: Vec<u32> = settled
            .iter()
            .filter(|s| s.outcome == Outcome::Brake)
            .map(|s| s.path)
            .collect();
        assert_eq!(settled.len(), 21);
        assert_eq!(braked, vec![20], "the first 20 settled at 10 s, before it");
    }

    #[test]
    fn a_change_found_as_another_settles_does_not_count_for_it() {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..20, 100);
        delete(&mut b, at(10), 20..21, 100);
        assert_eq!(outcomes(&mut b, at(10)), (20, 0));
        assert_eq!(outcomes(&mut b, at(20)), (0, 1));
    }

    #[test]
    fn a_path_found_again_after_its_window_counts_again() {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..1, 100);
        assert!(b.withdraw(&0));
        delete(&mut b, Instant::from_nanos(WINDOW_NS - 1), 0..1, 100);
        assert!(b.withdraw(&0));
        assert_eq!(b.advance_and_count(at(3_600)), 0, "counted once, at 0 s");
        delete(&mut b, at(3_600), 0..1, 100);
        assert_eq!(b.advance_and_count(at(3_600)), 1);
    }

    #[test]
    fn a_change_refound_as_its_count_expires_still_counts_itself() {
        // Ten files allow two. Path 0 was counted at 0 s and put back; found
        // again 5 s before that count leaves the window, it is not counted
        // again, and settles after its count has left.
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..1, 10);
        assert!(b.withdraw(&0));
        delete(&mut b, at(3_595), 0..3, 10);
        let settled = b.poll(at(3_605));
        let braked: Vec<u32> = settled
            .iter()
            .filter(|s| s.outcome == Outcome::Brake)
            .map(|s| s.path)
            .collect();
        assert_eq!(settled.len(), 3);
        assert_eq!(braked, vec![0], "1 and 2 see two; 0 sees them and itself");
    }

    /// Path 0 counted at 0 s and put back, then found with paths 1 and 2 at
    /// `found` s (and again at `again` s); (written, braked paths) once all
    /// three settled, in a folder of ten files.
    fn refound(found: u64, again: Option<u64>) -> (usize, Vec<u32>) {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..1, 10);
        assert!(b.withdraw(&0));
        delete(&mut b, at(found), 0..3, 10);
        if let Some(t) = again {
            b.observe(at(t), 0, Found::Gone, OLD, 10);
        }
        let settled = b.poll(at(found + 10));
        let braked: Vec<u32> = settled
            .iter()
            .filter(|s| s.outcome == Outcome::Brake)
            .map(|s| s.path)
            .collect();
        (settled.len() - braked.len(), braked)
    }

    #[test]
    fn a_change_whose_count_leaves_the_window_as_it_settles_counts_itself() {
        // Counted at 0 s, decided at 3 600 s: that count has just left.
        assert_eq!(refound(3_590, None), (2, vec![0]));
        // Counted again at the very instant it is decided, which that
        // window does not hold.
        assert_eq!(refound(3_595, Some(3_605)), (2, vec![0]));
    }

    #[test]
    fn a_path_found_exactly_a_window_after_its_count_counts_again() {
        // Path 1 settling keeps the old count in memory; path 0, found
        // exactly an hour after it was counted, is counted afresh.
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..1, 100);
        assert!(b.withdraw(&0));
        delete(&mut b, at(3_589), 1..2, 100);
        delete(&mut b, at(3_600), 0..1, 100);
        assert_eq!(b.advance_and_count(at(3_600)), 2);
        assert_eq!(format!("{b:?}").matches("counted: 3").count(), 1, "{b:?}");
        // Once path 1 is decided the old count is dropped, and the new one
        // stays: path 0 found again is not counted a third time.
        assert_eq!(outcomes(&mut b, at(3_600)), (1, 0));
        assert_eq!(outcomes(&mut b, at(3_609)), (0, 0));
        assert_eq!(outcomes(&mut b, at(3_610)), (1, 0));
        assert!(format!("{b:?}").contains("counted: 2"), "{b:?}");
        delete(&mut b, at(3_620), 0..1, 100);
        assert_eq!(b.advance_and_count(at(3_620)), 2);
        // The window forgets each count exactly an hour after it.
        assert!(format!("{b:?}").contains("counted: 2"), "{b:?}");
        b.withdraw(&0);
        b.advance_and_count(Instant::from_nanos(3_589 * 1_000_000_000 + WINDOW_NS - 1));
        assert!(format!("{b:?}").contains("counted: 2"), "{b:?}");
        b.advance_and_count(Instant::from_nanos(3_589 * 1_000_000_000 + WINDOW_NS));
        assert!(format!("{b:?}").contains("counted: 1"), "{b:?}");
        b.advance_and_count(at(3_600 + 3_600));
        assert!(format!("{b:?}").contains("counted: 0"), "{b:?}");
    }

    #[test]
    fn a_settling_path_found_again_is_not_counted_twice() {
        // Ten files allow two. Path 0 is counted at 0 s and put back, found
        // with path 1 at 3 595 s, and found again at 3 601 s, after its
        // count left, and at 7 201 s; the late poll decides it at 3 605 s,
        // where paths 1 and 0 make two.
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..1, 10);
        assert!(b.withdraw(&0));
        delete(&mut b, at(3_595), 0..2, 10);
        for t in [3_601, 7_201] {
            assert_eq!(
                b.observe(at(t), 0, Found::Gone, OLD, 10),
                Verdict::Settle { until: at(3_605) }
            );
        }
        assert_eq!(outcomes(&mut b, at(7_201)), (2, 0));
    }

    #[test]
    fn a_braked_change_is_never_confirmed_by_time() {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..30, 100);
        b.poll(at(10));
        let later = at(400 * 24 * 3_600);
        assert_eq!(b.poll(later).len(), 0);
        assert_eq!(b.advance_and_count(later), 0);
        assert!(!b.tripped());
        assert_eq!(b.braked().count(), 30);
        // The window is empty, so a new deletion is written; the list stays.
        delete(&mut b, later, 100..101, 70);
        assert_eq!(outcomes(&mut b, later.saturating_add(BRAKE_SETTLE)), (1, 0));
        assert_eq!(b.braked().count(), 30);
    }

    #[test]
    fn a_braked_path_stays_braked_whatever_is_found() {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..30, 100);
        b.poll(at(10));
        for found in [Found::NewFile, Found::SameContent] {
            assert_eq!(b.observe(at(20), 0, found, OLD, 100), Verdict::Braked);
        }
        assert_eq!(b.braked().next().unwrap().1.change, Destructive::Deletion);
        assert_eq!(
            b.observe(at(20), 0, Found::NewContent, OLD, 100),
            Verdict::Braked
        );
        assert_eq!(
            b.braked().next().unwrap().1,
            &Entry {
                change: Destructive::Rewrite,
                found_at: at(0)
            }
        );
        assert_eq!(b.poll(at(100)).len(), 0);
    }

    #[test]
    fn confirm_and_undo_take_one_path_or_all() {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..30, 100);
        b.poll(at(10));
        let entry = Entry {
            change: Destructive::Deletion,
            found_at: at(0),
        };
        assert_eq!(b.confirm(Some(&3)), vec![(3, entry)]);
        assert!(!b.is_braked(&3));
        assert_eq!(b.confirm(Some(&3)).len(), 0);
        assert_eq!(b.undo(Some(&4)), vec![(4, entry)]);
        assert_eq!(b.undo(Some(&4)).len(), 0);
        let rest = b.undo(None);
        assert_eq!(rest.len(), 28);
        assert_eq!(rest[0], (0, entry));
        assert_eq!(b.braked().count(), 0);
        delete(&mut b, at(20), 100..131, 100);
        b.poll(at(30));
        assert_eq!(b.confirm(None).len(), 31);
        assert_eq!(b.braked().count(), 0);
    }

    #[test]
    fn a_path_leaves_quietly_when_its_disk_matches_again() {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..30, 100);
        b.poll(at(10));
        assert!(b.withdraw(&0));
        assert!(!b.is_braked(&0));
        assert!(!b.withdraw(&0));
        // A settling change put back before it settles: nothing to decide.
        delete(&mut b, at(20), 100..101, 100);
        assert!(b.withdraw(&100));
        assert_eq!(b.next_deadline(), None);
        assert_eq!(b.poll(at(100)).len(), 0);
        assert!(!b.withdraw(&100));
        assert_eq!(b.braked().count(), 29);
    }

    #[test]
    fn a_settling_path_keeps_its_first_time_and_counts_once() {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..1, 100);
        assert_eq!(
            b.observe(at(5), 0, Found::NewContent, OLD, 100),
            Verdict::Settle { until: at(10) }
        );
        assert_eq!(b.advance_and_count(at(5)), 1);
        assert_eq!(
            b.poll(at(10)),
            vec![Settled {
                path: 0,
                change: Destructive::Rewrite,
                outcome: Outcome::Write
            }]
        );
        // Found again and put back, again and again: one count.
        for t in 20..40 {
            delete(&mut b, at(t), 1..2, 100);
            assert!(b.withdraw(&1));
        }
        assert_eq!(b.advance_and_count(at(40)), 2);
    }

    #[test]
    fn a_settling_path_found_harmless_is_written_at_once() {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..1, 100);
        assert_eq!(
            b.observe(at(1), 0, Found::SameContent, OLD, 100),
            Verdict::Write
        );
        assert_eq!(b.next_deadline(), None);
        assert_eq!(b.poll(at(10)).len(), 0);
        assert_eq!(b.advance_and_count(at(10)), 1, "it stays counted");
    }

    #[test]
    fn the_brakes_clock_never_goes_back() {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(100), 0..1, 100);
        // An earlier reading is taken as the latest one.
        assert_eq!(
            b.observe(at(0), 1, Found::Gone, OLD, 100),
            Verdict::Settle { until: at(110) }
        );
        assert_eq!(b.poll(at(50)).len(), 0);
        assert_eq!(b.advance_and_count(at(0)), 2);
        assert_eq!(b.advance_and_count(at(3_700)), 0);
        assert_eq!(b.advance_and_count(at(0)), 0);
    }

    #[test]
    fn settled_changes_come_in_the_order_found() {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(1), 9..10, 100);
        delete(&mut b, at(2), 5..6, 100);
        delete(&mut b, at(2), 1..2, 100);
        let order: Vec<u32> = b.poll(at(20)).into_iter().map(|s| s.path).collect();
        assert_eq!(order, vec![9, 1, 5]);
    }

    #[test]
    fn debug_shows_no_path() {
        let mut b = Brake::new(Threshold::default());
        delete(&mut b, at(0), 0..30, 100);
        let before = format!("{b:?}");
        let settled = b.poll(at(10));
        let path = "secret-name".to_owned();
        let s = Settled {
            path: path.clone(),
            change: Destructive::Deletion,
            outcome: Outcome::Brake,
        };
        assert!(!format!("{s:?}").contains(&path));
        assert!(format!("{s:?}").contains("Deletion"));
        let mut named: Brake<String> = Brake::new(Threshold::default());
        named.observe(at(0), path.clone(), Found::Gone, OLD, 100);
        assert!(!format!("{named:?}").contains(&path));
        assert!(before.contains("settling: 30"), "{before}");
        assert!(format!("{b:?}").contains("braked: 30"), "{b:?}");
        assert_eq!(settled.len(), 30);
    }

    /// One step of [`a_brake_matches_its_model`].
    #[derive(Clone, Debug)]
    enum Op {
        /// Finds (`found`, a base younger than the window when `young`) at a
        /// path after `dt` seconds, in a folder of `files`.
        Observe {
            dt: u64,
            path: u8,
            found: Found,
            young: bool,
            files: u64,
        },
        Withdraw(u8),
        /// Polls after `dt` seconds.
        Poll(u64),
        Confirm(Option<u8>),
        Undo(Option<u8>),
    }

    fn op() -> impl Strategy<Value = Op> {
        let found = prop_oneof![
            Just(Found::Gone),
            Just(Found::NewContent),
            Just(Found::SameContent),
            Just(Found::NewFile),
        ];
        // Steps near the window as well as short and long ones, so that a
        // path is found again just before and after its count leaves.
        let dt = prop_oneof![0u64..4, 0u64..30, 3_590u64..3_610, 0u64..8_000];
        // A few paths often, so that each is found many times.
        let path = prop_oneof![0u8..3, 0u8..12];
        prop_oneof![
            6 => (dt.clone(), path, found, any::<bool>(), 8u64..30).prop_map(
                |(dt, path, found, young, files)| Op::Observe { dt, path, found, young, files }
            ),
            1 => (0u8..12).prop_map(Op::Withdraw),
            2 => dt.prop_map(Op::Poll),
            1 => proptest::option::of(0u8..12).prop_map(Op::Confirm),
            1 => proptest::option::of(0u8..12).prop_map(Op::Undo),
        ]
    }

    /// The rules of the module documentation, kept naively: every counted
    /// finding is remembered, and every decision counts them afresh.
    #[derive(Default)]
    struct Model {
        now: u64,
        files: u64,
        found: Vec<(u64, u8)>,
        settling: BTreeMap<u8, (Destructive, u64, u64)>,
        braked: BTreeMap<u8, Entry>,
    }

    impl Model {
        fn observe(&mut self, path: u8, change: Option<Destructive>, files: u64) -> Verdict {
            let now = self.now;
            if let Some(e) = self.braked.get_mut(&path) {
                if let Some(c) = change {
                    e.change = c;
                }
                return Verdict::Braked;
            }
            let Some(change) = change else {
                self.settling.remove(&path);
                return Verdict::Write;
            };
            if let Some(e) = self.settling.get_mut(&path) {
                e.0 = change;
                return Verdict::Settle {
                    until: Instant::from_nanos(e.1 + SETTLE_NS),
                };
            }
            if !self.found.iter().any(|&(t, _)| now < t + WINDOW_NS) {
                self.files = files;
            }
            if !self
                .found
                .iter()
                .any(|&(t, p)| p == path && now < t + WINDOW_NS)
            {
                self.found.push((now, path));
            }
            self.settling.insert(path, (change, now, self.files));
            Verdict::Settle {
                until: Instant::from_nanos(now + SETTLE_NS),
            }
        }

        fn poll(&mut self, threshold: Threshold) -> Vec<Settled<u8>> {
            let mut due: Vec<(u64, u8)> = self
                .settling
                .iter()
                .filter(|(_, e)| e.1 + SETTLE_NS <= self.now)
                .map(|(&p, e)| (e.1, p))
                .collect();
            due.sort_unstable();
            let mut out = Vec::new();
            for (found_at, path) in due {
                let (change, _, files) = self.settling.remove(&path).unwrap();
                let d = found_at + SETTLE_NS;
                let window: Vec<u8> = self
                    .found
                    .iter()
                    .filter(|&&(t, _)| t < d && d < t + WINDOW_NS)
                    .map(|&(_, p)| p)
                    .collect();
                let count = window.len() as u64 + u64::from(!window.contains(&path));
                let outcome = if threshold.allows(files).is_some_and(|a| count > a) {
                    let found_at = Instant::from_nanos(found_at);
                    self.braked.insert(path, Entry { change, found_at });
                    Outcome::Brake
                } else {
                    Outcome::Write
                };
                out.push(Settled {
                    path,
                    change,
                    outcome,
                });
            }
            out
        }

        fn take(&mut self, path: Option<u8>) -> Vec<(u8, Entry)> {
            match path {
                Some(p) => self.braked.remove(&p).map(|e| (p, e)).into_iter().collect(),
                None => core::mem::take(&mut self.braked).into_iter().collect(),
            }
        }
    }

    proptest! {
        #![proptest_config(crate::testkit::proptest_config(256))]

        /// For any times of finding distinct old files deleted, polled at
        /// any times, however late: a change is braked exactly when the
        /// changes found in the window before its own settle instant number
        /// more than the threshold allows.
        #[test]
        fn a_change_is_braked_exactly_when_its_window_is_over_the_threshold(
            gaps in proptest::collection::vec(0u64..400, 1..80),
            polls in proptest::collection::vec(0u64..40_000, 0..20),
            files in 0u64..200,
            percent in 0u8..=100,
        ) {
            let threshold = Threshold::Limit { percent, files: 1_000 };
            let found: Vec<u64> = gaps
                .iter()
                .scan(0, |t, g| {
                    *t += g * 1_000_000_000;
                    Some(*t)
                })
                .collect();
            // Every event in time order, a finding before a poll at once;
            // a last poll decides everything.
            let last = found.last().unwrap() + SETTLE_NS;
            let mut events: Vec<(u64, bool, usize)> = found
                .iter()
                .enumerate()
                .map(|(i, &f)| (f, false, i))
                .chain(polls.iter().map(|&p| (p * 1_000_000_000, true, 0)))
                .chain([(last, true, 0)])
                .collect();
            events.sort_unstable();
            let mut b = Brake::new(threshold);
            let mut got = vec![None; found.len()];
            for (now, poll, i) in events {
                let now = Instant::from_nanos(now);
                if poll {
                    for s in b.poll(now) {
                        got[s.path] = Some(s.outcome);
                    }
                } else {
                    b.observe(now, i, Found::Gone, OLD, files);
                }
            }
            for (i, &f) in found.iter().enumerate() {
                let decided = f + SETTLE_NS;
                let count = found
                    .iter()
                    .filter(|&&g| g < decided && decided < g + WINDOW_NS)
                    .count() as u64;
                let braked = threshold.allows(files).is_some_and(|a| count > a);
                let want = if braked { Outcome::Brake } else { Outcome::Write };
                prop_assert_eq!(got[i], Some(want), "change {}", i);
            }
            prop_assert_eq!(
                b.braked().count(),
                got.iter().filter(|o| **o == Some(Outcome::Brake)).count()
            );
        }

        /// For any sequence of findings at repeated paths, withdrawals,
        /// polls, confirms and undos, the brake answers as the naive model
        /// of its rules does, and holds the same brake list.
        #[test]
        fn a_brake_matches_its_model(ops in proptest::collection::vec(op(), 1..120)) {
            let threshold = Threshold::default();
            let mut b = Brake::new(threshold);
            let mut m = Model::default();
            for op in ops {
                match op {
                    Op::Observe { dt, path, found, young, files } => {
                        m.now += dt * 1_000_000_000;
                        let now = Instant::from_nanos(m.now);
                        let base = if young {
                            Base { changed_at: Some(now), created_here_at: Some(now) }
                        } else {
                            OLD
                        };
                        let want = m.observe(path, classify(found, base, now), files);
                        prop_assert_eq!(b.observe(now, path, found, base, files), want);
                    }
                    Op::Withdraw(p) => {
                        let want = m.braked.remove(&p).is_some() | m.settling.remove(&p).is_some();
                        prop_assert_eq!(b.withdraw(&p), want);
                    }
                    Op::Poll(dt) => {
                        m.now += dt * 1_000_000_000;
                        let want = m.poll(threshold);
                        prop_assert_eq!(b.poll(Instant::from_nanos(m.now)), want);
                    }
                    Op::Confirm(p) => prop_assert_eq!(b.confirm(p.as_ref()), m.take(p)),
                    Op::Undo(p) => prop_assert_eq!(b.undo(p.as_ref()), m.take(p)),
                }
                let braked: Vec<(u8, Entry)> = b.braked().map(|(p, e)| (*p, *e)).collect();
                let want: Vec<(u8, Entry)> = m.braked.iter().map(|(p, e)| (*p, *e)).collect();
                prop_assert_eq!(braked, want);
                prop_assert_eq!(
                    b.next_deadline(),
                    m.settling.values().map(|e| Instant::from_nanos(e.1 + SETTLE_NS)).min()
                );
            }
        }
    }
}
