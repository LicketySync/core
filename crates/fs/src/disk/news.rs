// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What there is to report: the difference between what a scan found and what
//! the engine was last told (`engine::disk`, item 11). No I/O.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use licketysync_engine::disk::Stamp;

use super::sight::{Sight, is_file, stamp};
use crate::resolver::{Entry, Kind, Time};
use crate::scan::{Area, Depth, Scan, Skip};

/// How long after a refusal nothing could be seen to end it is reported
/// again all the same, in seconds.
pub(super) const RETRY_SECS: u64 = 600;

/// What the engine was told of a path that is not absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Told {
    Here {
        stamp: Stamp,
        /// A directory's is not in its stamp.
        mode: Option<u32>,
        /// When its inode last changed, and the mode a scan reads: a reason to
        /// look again, since a scan sees neither lists nor groups, but no news
        /// alone. Two changes in one tick of the clock have one time.
        inode: (Time, u32),
    },
    Foreign,
    Unseen,
}

impl Told {
    /// Whether a scan that found `entry` found what this was.
    fn is_still(self, entry: &Entry) -> bool {
        matches!(self, Self::Here { stamp: old, inode, .. }
            if old == stamp(entry) && inode == (entry.ctime, entry.mode))
    }

    /// Whether the engine hears the same of both.
    fn says(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::Here { stamp, mode, .. },
                Self::Here {
                    stamp: other,
                    mode: other_mode,
                    ..
                },
            ) => stamp == other && mode == other_mode,
            _ => self == other,
        }
    }

    /// `None` for what is absent.
    pub(super) fn from(sight: &Sight) -> Option<Self> {
        match sight {
            Sight::Absent => None,
            Sight::Here(here) => {
                let found = here.found();
                Some(Self::Here {
                    stamp: found.stamp,
                    mode: found.mode,
                    inode: (here.entry.ctime, here.entry.mode),
                })
            }
            Sight::Foreign => Some(Self::Foreign),
            Sight::Unseen(_) => Some(Self::Unseen),
        }
    }

    fn is_file(self) -> bool {
        matches!(self, Self::Here { stamp, .. } if is_file(&stamp))
    }

    const fn is_hidden(self) -> bool {
        matches!(self, Self::Foreign | Self::Unseen)
    }
}

/// What was refused: what the path and the way to it were like then, and when.
#[derive(Debug)]
struct Refused {
    /// It was to change the path, which a look or a read allowed since does not
    /// show to be possible.
    changing: bool,
    evidence: u64,
    at: Time,
}

/// A path to report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Candidate {
    /// Something is there, or one look saw nothing.
    Changed,
    /// Two scans in a row found nothing.
    Gone,
}

/// The most paths that [`Marks`] keeps one by one.
pub(super) const MAX_MARKS: usize = if cfg!(test) { 64 } else { 65_536 };

/// The paths that events named, each marked until a look shows what is there or
/// the engine knows that nothing is.
#[derive(Debug, Default)]
pub(super) struct Marks {
    paths: BTreeSet<String>,
    /// If there were more: every path is marked but these, which a look showed
    /// since.
    shown: Option<BTreeSet<String>>,
    /// The whole folder was not scanned since there were more.
    due: bool,
}

impl Marks {
    /// Marks `path`; `false` if there are too many to look at each, so that its
    /// look waits for the scan of the whole folder that is due.
    pub(super) fn add(&mut self, path: &str) -> bool {
        if self.due {
            // Marked with the others, if it was not shown since.
            if let Some(shown) = &mut self.shown {
                shown.remove(path);
            }
        } else if self.paths.len() < MAX_MARKS || self.paths.contains(path) {
            self.paths.insert(path.to_owned());
        } else {
            self.paths.clear();
            self.shown = Some(BTreeSet::new());
            self.due = true;
        }
        !self.due
    }

    fn has(&self, path: &str) -> bool {
        let shown = self.shown.as_ref();
        self.paths.contains(path) || shown.is_some_and(|shown| !shown.contains(path))
    }

    /// A look showed what is at `path`; whether it was marked.
    fn show(&mut self, path: &str) -> bool {
        let had = self.has(path);
        self.paths.remove(path);
        if let Some(shown) = &mut self.shown {
            shown.insert(path.to_owned());
        }
        had
    }

    /// Nothing is at `path`.
    fn end(&mut self, path: &str) {
        self.paths.remove(path);
        // What comes there is marked, which costs one more read of it; to keep
        // the path would cost memory for each that ever was.
        if let Some(shown) = &mut self.shown {
            shown.remove(path);
        }
    }

    /// The whole folder was scanned; `known` are the paths known before.
    fn scanned<'a>(&mut self, scan: &Scan, known: impl Iterator<Item = &'a String>) {
        self.due = false;
        let Some(shown) = &mut self.shown else {
            return;
        };
        // What went while the folder was closed is no longer known.
        let known: BTreeSet<&String> = known.collect();
        shown.retain(|path| scan.entry(path).is_some() || known.contains(path));
        let mut found = scan.found();
        let unsure = |why: &Skip| why.hides() || matches!(why, Skip::Vanished);
        if !scan.skipped().iter().any(|skipped| unsure(&skipped.why))
            && found.all(|found| shown.contains(found.path.as_str()))
            && known.iter().all(|path| shown.contains(*path))
        {
            self.shown = None;
        }
    }
}

/// What the engine was told, and what it is to hear next.
#[derive(Debug, Default)]
pub(super) struct News {
    /// Every path that is there or that the engine asked for, but for those it
    /// was told are absent. `None`: what it was told no longer holds, so
    /// whatever is there is news.
    known: BTreeMap<String, Option<Told>>,
    /// The known paths that the last scan of them found gone.
    suspects: BTreeSet<String>,
    /// The paths at which one look found nothing, or failed, since the last scan
    /// of them, and the directories that were gone when they were to be scanned.
    missed: BTreeSet<String>,
    pending: BTreeMap<String, Candidate>,
    refused: BTreeMap<String, Refused>,
    marks: Marks,
}

/// Whether a scan of `area` looks at `path` itself.
fn covers(area: &Area, path: &str) -> bool {
    let inner = match &area.dir {
        Some(dir) => path
            .strip_prefix(dir.as_str())
            .and_then(|rest| rest.strip_prefix('/')),
        None => Some(path),
    };
    inner.is_some_and(|inner| area.depth == Depth::Tree || !inner.contains('/'))
}

impl News {
    /// Nothing was told yet, and events left `marks`.
    pub(super) fn after(marks: Marks) -> Self {
        // As in `named`.
        let known = marks.paths.iter().map(|path| (path.clone(), None));
        Self {
            known: known.collect(),
            marks,
            ..Self::default()
        }
    }

    pub(super) fn into_marks(self) -> Marks {
        self.marks
    }

    /// The engine asked for `path`.
    pub(super) fn asked(&mut self, path: &str) {
        self.known.entry(path.to_owned()).or_default();
    }

    /// The engine was told, in a listing, that `entry` is at `path`.
    pub(super) fn listed(&mut self, path: &str, entry: &Entry) {
        // No scan has missed it since.
        self.suspects.remove(path);
        if let Some(candidate) = self.pending.get_mut(path) {
            *candidate = Candidate::Changed;
        }
        let is_new = !self.known.contains_key(path);
        let told = self.known.entry(path.to_owned()).or_default();
        // If the mode alone is another, the next scan still has to find that.
        if matches!(told, Some(Told::Here { stamp: old, .. }) if *old == stamp(entry)) {
            return;
        }
        *told = Some(Told::Here {
            stamp: stamp(entry),
            mode: None,
            inode: (entry.ctime, entry.mode),
        });
        // A file's stamp changes with its mode, a directory's does not. What was
        // not known may be gone since the walk.
        if is_new || entry.kind == Kind::Directory {
            self.suggest(path);
        }
    }

    /// An event named the file at `path`: a report follows, refused or not and
    /// whether or not it differs from what was told.
    pub(super) fn named(&mut self, path: &str) {
        if self.marks.add(path) {
            self.look_for(path);
        }
    }

    /// `path` is to be looked at.
    pub(super) fn look_for(&mut self, path: &str) {
        // If nothing is there, two scans find that and end it.
        self.asked(path);
        self.pending
            .entry(path.to_owned())
            .or_insert(Candidate::Changed);
    }

    #[cfg(test)]
    pub(super) fn shown(&self) -> Option<usize> {
        self.marks.shown.as_ref().map(BTreeSet::len)
    }

    #[cfg(test)]
    pub(super) fn marked(&self) -> usize {
        self.marks.paths.len()
    }

    /// Whether an event named `path`, which a look now shows, since the last
    /// that did.
    pub(super) fn was_named(&mut self, path: &str) -> bool {
        self.marks.show(path)
    }

    /// Whatever is at `path` is news.
    pub(super) fn forget(&mut self, path: &str) {
        self.suspects.remove(path);
        self.known.insert(path.to_owned(), None);
    }

    /// Whatever there is is news, refused or not.
    pub(super) fn forget_all(&mut self) {
        self.refused.clear();
        for told in self.known.values_mut() {
            *told = None;
        }
    }

    /// An answer said that `now` is at `path`: a report of the same is none,
    /// and of anything else it is. What is no directory speaks for all beneath
    /// it.
    pub(super) fn answered(&mut self, path: &str, now: Option<Told>, directory: bool) {
        if now.is_none() {
            self.absent(path);
        } else if self.has_told(path, now) {
            self.known.insert(path.to_owned(), now);
        } else {
            self.forget(path);
        }
        if !directory {
            // `0` is the character after `/`.
            for (_, told) in self.known.range_mut(format!("{path}/")..format!("{path}0")) {
                *told = None;
            }
        }
    }

    /// Whether the engine was told of `path` what it would hear of `now`.
    fn has_told(&self, path: &str, now: Option<Told>) -> bool {
        let told = self.known.get(path).copied().flatten();
        told.zip(now).is_some_and(|(told, now)| told.says(now))
    }

    /// The engine knows that nothing is at `path`.
    fn absent(&mut self, path: &str) {
        self.known.remove(path);
        self.suspects.remove(path);
        self.missed.remove(path);
        self.pending.remove(path);
        self.marks.end(path);
    }

    /// `path` was changed, or may have been, and the directories on the way
    /// with it.
    pub(super) fn changed(&mut self, path: &str) {
        for (at, _) in path.match_indices('/') {
            if let Some(dir) = path.get(..at) {
                self.forget(dir);
            }
        }
        self.forget(path);
    }

    /// The engine took `path` away.
    pub(super) fn removed(&mut self, path: &str) {
        self.changed(path);
        self.absent(path);
    }

    /// The request for `path` was refused at `at`, when it was as `evidence`
    /// says: it is reported once that may have changed.
    pub(super) fn refuse(&mut self, path: &str, changing: bool, evidence: u64, at: Time) {
        // An event's report is made all the same.
        if !self.marks.has(path) {
            self.pending.remove(path);
        }
        self.suspects.remove(path);
        let refused = Refused {
            changing,
            evidence,
            at,
        };
        self.refused.insert(path.to_owned(), refused);
    }

    /// The request for `path` was not refused.
    pub(super) fn allowed(&mut self, path: &str, changing: bool) {
        if changing || self.refused.get(path).is_some_and(|r| !r.changing) {
            self.refused.remove(path);
        }
    }

    /// Every path refused is news.
    pub(super) fn retry_all(&mut self) {
        self.end_refusals(|_, _| true);
    }

    /// The paths refused whose refusal may have ended by `now` are news: those
    /// in `area` that `evidence` finds otherwise, and those refused long ago.
    pub(super) fn retry(&mut self, area: &Area, now: Time, evidence: impl Fn(&str) -> u64) {
        self.end_refusals(|path, refused| {
            now.secs.abs_diff(refused.at.secs) >= RETRY_SECS
                || covers(area, path) && evidence(path) != refused.evidence
        });
    }

    fn end_refusals(&mut self, has_ended: impl Fn(&str, &Refused) -> bool) {
        let refused = self.refused.iter();
        let ended: Vec<String> = refused
            .filter(|(path, refused)| has_ended(path, refused))
            .map(|(path, _)| path.clone())
            .collect();
        for path in ended {
            self.refused.remove(&path);
            self.forget(&path);
            self.pending.insert(path, Candidate::Changed);
        }
    }

    /// Takes in what a scan of `area` found.
    pub(super) fn scanned(&mut self, area: &Area, scan: &Scan) {
        if *area == Area::WHOLE {
            self.marks.scanned(scan, self.known.keys());
        }
        // One the engine knows is told gone in its turn; of another nothing is
        // left to tell.
        let known = &self.known;
        let is_over = |path: &str| !known.contains_key(path) && scan.lacks(path);
        self.missed
            .retain(|path| !covers(area, path) && !is_over(path));
        for found in scan.found() {
            let path = found.path.as_str();
            self.suspects.remove(path);
            let told = self.known.get(path).copied().flatten();
            if self.marks.has(path) {
                self.look_for(path);
            } else if !told.is_some_and(|told| told.is_still(&found.entry)) {
                self.suggest(path);
            }
        }
        for skipped in scan.skipped() {
            let Some(path) = &skipped.path else { continue };
            self.suspects.remove(path.as_str());
            if !matches!(skipped.why, Skip::Vanished) {
                self.hidden(path.as_str());
            } else if area.dir.as_ref() == Some(path) && self.known.contains_key(path.as_str()) {
                // Only a listing of the one above can say that it is gone.
                self.missed.insert(path.as_str().to_owned());
            }
        }
        let within = area.dir.as_ref().map(|dir| format!("{}/", dir.as_str()));
        let within = within.unwrap_or_default();
        let from = (Bound::Included(within.as_str()), Bound::Unbounded);
        let known = self.known.range::<str, _>(from);
        let rest: Vec<String> = known
            .map(|(path, _)| path)
            .take_while(|path| path.starts_with(&within))
            .filter(|path| scan.entry(path).is_none())
            .cloned()
            .collect();
        for path in rest {
            // One refused is news once its refusal may have ended.
            if self.refused.contains_key(&path) {
                continue;
            }
            if scan.lacks(&path) {
                if self.suspects.remove(&path) {
                    self.pending.insert(path, Candidate::Gone);
                } else {
                    self.suspects.insert(path);
                }
                continue;
            }
            if covers(area, &path) {
                self.suspects.remove(&path);
                self.hidden(&path);
            }
        }
    }

    /// Something hides `path`: news, unless the engine knows.
    fn hidden(&mut self, path: &str) {
        let told = self.known.get(path).copied().flatten();
        if !told.is_some_and(Told::is_hidden) {
            self.suggest(path);
        }
    }

    fn suggest(&mut self, path: &str) {
        if !self.refused.contains_key(path) {
            self.pending.insert(path.to_owned(), Candidate::Changed);
        }
    }

    /// What is at `path` could not be told: the next scan of it looks again.
    pub(super) fn unsure(&mut self, path: String) {
        self.missed.insert(path);
    }

    /// The directories (`""`: the root) whose listings settle all that is due to
    /// be scanned again, in one round or a few; `None` if that is the whole
    /// folder, or more than `most`. To be asked when no path waits to be looked
    /// at, since each may be in doubt again.
    pub(super) fn doubts(&self, most: usize) -> Option<BTreeSet<&str>> {
        let mut dirs = BTreeSet::new();
        if self.marks.due {
            return None;
        }
        for path in self.suspects.iter().chain(&self.missed) {
            // A listing shows what is gone from a directory that is there, with
            // all beneath it, also where a file took its place. If one above may be
            // gone too, its turn is enough.
            let mut above = path.as_str();
            let dir = loop {
                above = above.rsplit_once('/').map_or("", |(dir, _)| dir);
                let told = self.known.get(above);
                if above.is_empty() || told.is_some_and(|told| !told.is_some_and(Told::is_file)) {
                    break above;
                }
            };
            if self.suspects.contains(dir) || self.missed.contains(dir) {
                continue;
            }
            dirs.insert(dir);
            if dirs.len() > most {
                return None;
            }
        }
        Some(dirs)
    }

    /// The next path to look at, in the order of their bytes.
    pub(super) fn next(&mut self) -> Option<(String, Candidate)> {
        self.pending.pop_first()
    }

    pub(super) fn has_next(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Whether a look at `candidate` is a report: `now` is there. If so it
    /// counts as told.
    pub(super) fn tell(&mut self, path: &str, candidate: Candidate, now: Option<Told>) -> bool {
        match (now, candidate) {
            // One look proves nothing: the next scans say.
            (None, Candidate::Changed) => {
                if self.known.contains_key(path) {
                    self.missed.insert(path.to_owned());
                }
                false
            }
            (None, Candidate::Gone) => {
                let news = self.known.contains_key(path);
                self.absent(path);
                news
            }
            (now, _) => {
                let news = !self.has_told(path, now);
                self.known.insert(path.to_owned(), now);
                news
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::FileId;

    const AT: Time = Time {
        secs: 1_000,
        nanos: 0,
    };

    fn after(secs: i64) -> Time {
        Time {
            secs: AT.secs + secs,
            ..AT
        }
    }

    #[test]
    fn a_mode_changed_within_a_tick_of_the_clock_is_seen() {
        let entry = Entry {
            kind: Kind::Directory,
            id: FileId { dev: 1, ino: 2 },
            size: 0,
            mtime: AT,
            ctime: AT,
            mode: 0o755,
            nlink: 2,
            born: Some(AT),
        };
        let told = Told::Here {
            stamp: stamp(&entry),
            mode: Some(entry.mode),
            inode: (entry.ctime, entry.mode),
        };
        assert!(told.is_still(&entry));
        assert!(!told.is_still(&Entry {
            mode: 0o700,
            ..entry
        }));
        assert!(!told.is_still(&Entry {
            ctime: after(1),
            ..entry
        }));
    }

    #[test]
    fn a_refusal_is_reported_once_its_evidence_changes_or_its_time_is_up() {
        let secs = RETRY_SECS.cast_signed();
        for (all, now, same, ended) in [
            (false, after(secs - 1), true, false),
            (false, after(secs - 1), false, true),
            (false, after(secs), true, true),
            // A clock set back does not keep it for ever.
            (false, after(-secs), true, true),
            (true, AT, true, true),
        ] {
            let mut news = News::default();
            news.asked("a");
            news.refuse("a", true, 1, AT);
            // Until then a scan's word is none.
            news.suggest("a");
            assert!(!news.has_next());
            if all {
                news.retry_all();
            } else {
                news.retry(&Area::WHOLE, now, |_| u64::from(same));
            }
            let expected = ended.then(|| ("a".to_owned(), Candidate::Changed));
            assert_eq!(news.next(), expected, "{all} {now:?} {same}");
            assert_eq!(news.refused.is_empty(), ended);
        }
        let mut news = News::default();
        news.refuse("a", true, 1, AT);
        news.forget_all();
        assert!(news.refused.is_empty());
    }

    #[test]
    fn a_scan_looks_for_the_end_of_refusals_in_its_area_alone() {
        let policy = crate::name::NamePolicy::native();
        let dir = policy.index_path("d").ok();
        let tree = Area {
            dir: dir.clone(),
            depth: Depth::Tree,
        };
        for (area, ended) in [
            (Area::WHOLE, &["a", "d/b", "d/e/c", "dd"][..]),
            (Area::listing(None), &["a", "dd"]),
            (Area::listing(dir), &["d/b"]),
            (tree, &["d/b", "d/e/c"]),
        ] {
            let mut news = News::default();
            for path in ["a", "d/b", "d/e/c", "dd"] {
                news.refuse(path, true, 0, AT);
            }
            news.retry(&area, AT, |_| 1);
            let told: Vec<_> = news.pending.keys().collect();
            assert_eq!(told, ended, "{area:?}");
        }
    }

    #[test]
    fn a_change_refused_stays_refused_when_a_look_is_not() {
        for (refused, allowed, stays) in [
            (true, false, true),
            (true, true, false),
            (false, false, false),
            (false, true, false),
        ] {
            let mut news = News::default();
            news.refuse("a", refused, 0, AT);
            news.allowed("a", allowed);
            assert_eq!(!news.refused.is_empty(), stays, "{refused} {allowed}");
        }
    }

    #[test]
    fn what_is_no_directory_speaks_for_all_beneath_it_alone() {
        let mut news = News::default();
        let told = Some(Told::Foreign);
        for path in ["a", "a-b", "a/b", "a/b/c", "ab"] {
            news.known.insert(path.into(), told);
        }
        news.answered("a", told, true);
        assert!(news.known.values().all(|t| *t == told));
        news.answered("a", None, false);
        let left: Vec<_> = news.known.iter().map(|(p, t)| (&**p, *t)).collect();
        let expected = [("a-b", told), ("a/b", None), ("a/b/c", None), ("ab", told)];
        assert_eq!(left, expected);
    }

    #[test]
    fn only_news_is_told() {
        let mut news = News::default();
        let told = Some(Told::Foreign);
        assert!(news.tell("a", Candidate::Changed, told));
        assert!(!news.tell("a", Candidate::Changed, told));
        assert!(!news.tell("a", Candidate::Changed, None));
        assert!(news.tell("a", Candidate::Gone, None));
        assert!(!news.tell("a", Candidate::Gone, None));
        assert!(news.tell("a", Candidate::Gone, told));
        news.forget_all();
        assert!(news.tell("a", Candidate::Changed, told));
        // A change of what is beneath a directory may have changed it.
        news.changed("a/b/c");
        assert_eq!(news.known.get("a"), Some(&None));
        news.removed("a/b/c");
        assert_eq!(news.known.get("a/b"), Some(&None));
        assert!(!news.known.contains_key("a/b/c"));
    }

    /// A listing tells no mode, so a look that finds one has news; and what was
    /// told by a look is not told less by a listing of the same.
    #[test]
    fn what_was_listed_is_told_but_for_the_mode() {
        let entry = Entry {
            kind: Kind::File,
            id: FileId { dev: 1, ino: 2 },
            size: 3,
            mtime: AT,
            ctime: AT,
            mode: 0o644,
            nlink: 1,
            born: Some(AT),
        };
        let told = |entry: &Entry, mode| Told::Here {
            stamp: stamp(entry),
            mode,
            inode: (entry.ctime, entry.mode),
        };
        let seen = told(&entry, Some(0o644));
        let mut news = News::default();
        news.listed("a", &entry);
        assert_eq!(news.known.get("a"), Some(&Some(told(&entry, None))));
        // It may be gone since the walk.
        assert_eq!(news.next(), Some(("a".to_owned(), Candidate::Changed)));
        assert!(news.tell("a", Candidate::Changed, Some(seen)));
        news.listed("a", &entry);
        assert!(!news.tell("a", Candidate::Changed, Some(seen)));
        assert!(!news.has_next());
        let later = Entry {
            ctime: after(1),
            ..entry
        };
        news.listed("a", &later);
        assert!(news.tell("a", Candidate::Changed, Some(seen)));
    }

    /// A listing speaks only of what it found: what waits is still to be looked
    /// at, but no scan has missed the path since.
    #[test]
    fn what_waits_for_a_look_waits_past_a_listing() {
        let entry = Entry {
            kind: Kind::File,
            id: FileId { dev: 1, ino: 2 },
            size: 3,
            mtime: AT,
            ctime: AT,
            mode: 0o644,
            nlink: 1,
            born: Some(AT),
        };
        for waits in [Candidate::Changed, Candidate::Gone] {
            let mut news = News::default();
            news.asked("a");
            news.pending.insert("a".into(), waits);
            news.listed("a", &entry);
            let next = Some(("a".to_owned(), Candidate::Changed));
            assert_eq!(news.next(), next, "{waits:?}");
        }
    }

    /// The file changed again since the look, which nothing else would tell.
    #[test]
    fn a_path_shown_past_the_limit_is_marked_by_another_event() {
        let mut marks = Marks::default();
        for n in 0..=MAX_MARKS {
            assert_eq!(marks.add(&n.to_string()), n < MAX_MARKS);
        }
        assert!(marks.show("a"));
        assert!(!marks.has("a"));
        assert!(!marks.add("a"));
        assert!(marks.has("a"));
    }

    #[test]
    fn a_path_named_and_found_gone_is_still_found_gone() {
        let mut news = News::default();
        news.pending.insert("a".into(), Candidate::Gone);
        news.named("a");
        assert_eq!(news.next(), Some(("a".to_owned(), Candidate::Gone)));
        assert!(news.was_named("a"));
        assert!(!news.was_named("a"));
    }
}
