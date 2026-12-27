// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What there is in a folder compared with its bases, a page at a time, and
//! the proof that a file is gone (`protocol.md` 4.7 item 6; TM-35).
//!
//! **The walk.** After a start, once a folder that was gone is back, after a
//! store failure and when more names waited than are kept, the engine lists the
//! whole folder ([`Action::List`]). What a page finds as it was last seen costs
//! one read of the store; anything else takes its turn (`crate::local`), and no
//! page is asked for while many wait. What a page hides is unseen from then on
//! (`crate::entries`), and what it neither found nor hid was **missed**. The
//! files whose version is still to be put in place are looked at whatever the
//! walk says.
//!
//! **What is gone.** One listing can miss a file that was moved while it ran,
//! and one look can fall between the two steps by which a program saves a file.
//! So nothing a person may have deleted is written down as deleted before
//! - two listings in a row missed it, both begun after its base was committed and
//!   after anything was last seen there, the second [`APART`] after the first
//!   ended at the earliest;
//! - and a look then finds nothing there.
//!
//! The walk is one such listing. A report or a look that finds nothing is none:
//! it only makes the path one to be proven gone. The directories that such paths
//! are in are listed, in rounds: where a path is in a directory that is gone too,
//! that directory is looked for in its own, and what proves it gone, or a file in
//! its place, proves the same of all beneath it. Anything seen at the path, or
//! beneath it, by a report, a look or a listing, ends the proof, and so does a
//! version the engine is about to put there. While a walk has pages left no round
//! is made, unless the walk waits for room: files that wait for a deletion above
//! them may be what fills it. The walk then begins again after the round.
//!
//! None of this is kept by the store: a start begins with a walk.

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use licketysync_index::Place;
use licketysync_keys::FolderId;
use licketysync_protocol::record::Kind;

use crate::disk::{Action, Found, MAX_LISTED, Outcome, Page, Refusal, Seen};
use crate::engine::Engine;
use crate::familiar::Turn;
use crate::local::{At, LOCAL_RETRY, MAX_WAITING};
use crate::place::{above, parent};
use crate::runtime::{Context, Instant};
use crate::sync::disk::{State, file};
use crate::write::Edit;

/// The least time between two listings that prove a path gone: longer than a
/// program takes to save a file by deleting or renaming the old one.
pub(crate) const APART: Duration = Duration::from_secs(2);

/// The paths asked for at once; fewer in the unit tests.
pub(crate) const PAGE: u32 = if cfg!(test) { 8 } else { MAX_LISTED };

/// A page may have as many names to wait for their turn.
const _: () = assert!(PAGE as usize <= MAX_WAITING / 2);

/// What is listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Listing {
    /// The whole folder.
    Walk,
    /// What is in one directory, for a round.
    Round,
}

/// A walk under way.
struct Walk {
    /// The files that the bases said were there when it began, but for those
    /// on the pages taken.
    expected: BTreeSet<String>,
    after: Option<String>,
    /// When it was asked for.
    began: Instant,
}

/// A round under way: the directories still to be listed, the root being the
/// empty path, each with the paths looked for in it.
#[derive(Default)]
struct Round {
    ahead: BTreeMap<String, BTreeSet<String>>,
    at: Option<Listed>,
}

/// The directory of a round being listed.
struct Listed {
    dir: String,
    wanted: BTreeSet<String>,
    after: Option<String>,
    /// When it was asked for.
    began: Instant,
}

/// One folder's walks (module documentation).
#[derive(Default)]
pub(crate) struct Walks {
    /// The whole folder is to be walked.
    owed: bool,
    walk: Option<Walk>,
    round: Option<Round>,
    /// The paths to be proven gone, each with when a listing that missed it had
    /// ended. Bounded by the paths held, as is `gone`, and the directories above
    /// them, of which a path has at most 127.
    missed: BTreeMap<String, Option<Instant>>,
    /// Those that two listings missed. All that is beneath one is gone too.
    gone: BTreeSet<String>,
    /// No walk begins before this, after one failed.
    walk_at: Option<Instant>,
    /// No round begins before this.
    round_at: Option<Instant>,
}

/// Takes the paths from `paths` that a page up to `through` tells of.
fn reached(paths: &mut BTreeSet<String>, through: Option<&str>) -> BTreeSet<String> {
    let Some(through) = through else {
        return core::mem::take(paths);
    };
    let mut rest = paths.split_off(through);
    let last = rest.take(through);
    let mut reached = core::mem::replace(paths, rest);
    reached.extend(last);
    reached
}

/// The paths beneath `dir` of `from`, which gives those from a path on.
fn beneath<'a, I>(from: impl FnOnce(String) -> I, dir: &str) -> Vec<String>
where
    I: Iterator<Item = &'a String>,
{
    let dir = format!("{dir}/");
    let after = from(dir.clone());
    let beneath = after.take_while(|path| path.starts_with(&dir));
    beneath.cloned().collect()
}

impl Walks {
    /// The whole folder is to be walked, once a walk under way has ended.
    /// Whether it was not before.
    pub(crate) fn owe(&mut self) -> bool {
        !core::mem::replace(&mut self.owed, true)
    }

    /// Nothing known until now holds: the folder is walked afresh.
    pub(crate) fn begin_again(&mut self) {
        *self = Self {
            owed: true,
            ..Self::default()
        };
    }

    /// Nothing is left to be listed.
    pub(crate) fn idle(&self) -> bool {
        !self.owed && self.walk.is_none() && self.round.is_none() && self.missed.is_empty()
    }

    /// `path` was found gone at `now`: by a listing begun `since`, after its base
    /// was committed, if that is given. Whether that is proven by now.
    pub(crate) fn misses(&mut self, path: &str, since: Option<Instant>, now: Instant) -> bool {
        if self.is_gone(path) {
            self.gone.insert(path.to_owned());
            return true;
        }
        let missed = self.missed.entry(path.to_owned()).or_default();
        let Some(since) = since else {
            return false;
        };
        let before = *missed.get_or_insert(now);
        let proven = before.saturating_add(APART) <= since;
        if proven {
            self.proves(path);
        }
        proven
    }

    /// The paths beneath `path` that are to be proven gone.
    fn missed_beneath(&self, path: &str) -> Vec<String> {
        let missed = |from| self.missed.range::<String, _>(from..).map(|(path, _)| path);
        beneath(missed, path)
    }

    /// `path` is gone, and all that is beneath it.
    fn proves(&mut self, path: &str) {
        for path in self
            .missed_beneath(path)
            .into_iter()
            .chain([path.to_owned()])
        {
            self.missed.remove(&path);
            self.gone.insert(path);
        }
    }

    /// Whether `path` is proven to be gone.
    pub(crate) fn is_gone(&self, path: &str) -> bool {
        self.gone.contains(path) || above(path).any(|dir| self.gone.contains(dir))
    }

    /// Whether `path` was found gone, proven or not.
    pub(crate) fn doubts(&self, path: &str) -> bool {
        self.missed.contains_key(path) || self.gone.contains(path)
    }

    /// Something is at `path`, or is about to be: neither it nor a directory
    /// above it is gone, whatever a listing under way says. The directories
    /// above it that it ends the search for.
    pub(crate) fn appears(&mut self, path: &str) -> Vec<String> {
        let sought = |dir: &&str| {
            let ahead = self.walk.as_ref().map(|walk| &walk.expected);
            self.doubts(dir) || ahead.is_some_and(|ahead| ahead.contains(*dir))
        };
        let sought = above(path).filter(sought).map(str::to_owned).collect();
        for path in above(path).chain([path]) {
            self.forgets(path);
            if let Some(walk) = &mut self.walk {
                walk.expected.remove(path);
            }
            let Some(round) = &mut self.round else {
                continue;
            };
            let dir = parent(path).unwrap_or_default();
            if let Some(wanted) = round.ahead.get_mut(dir) {
                wanted.remove(path);
            }
            if let Some(at) = round.at.as_mut().filter(|at| at.dir == dir) {
                at.wanted.remove(path);
            }
        }
        sought
    }

    /// No base says any more that something is at `path`.
    pub(crate) fn forgets(&mut self, path: &str) {
        self.missed.remove(path);
        self.gone.remove(path);
    }

    /// What may be listed at `now`, with `room` for the names of a page.
    pub(crate) fn next(&self, now: Instant, room: bool) -> Option<Listing> {
        let passed = |at: Option<Instant>| at.is_none_or(|at| at <= now);
        let owed = self.owed && self.round.is_none() && passed(self.walk_at);
        if room && (self.walk.is_some() || owed) {
            return Some(Listing::Walk);
        }
        let round = self.round.is_some() || !self.missed.is_empty() && passed(self.round_at);
        round.then_some(Listing::Round)
    }

    /// When something may be listed that may not be at `now`.
    pub(crate) fn wakes(&self, now: Instant) -> Option<Instant> {
        if self.round.is_some() {
            return None;
        }
        let walk = self.walk_at.filter(|_| self.owed);
        let round = self.round_at.filter(|_| !self.missed.is_empty());
        let times = [walk, round].into_iter().flatten();
        times.filter(|at| *at > now).min()
    }

    /// A round for all that is to be proven gone.
    fn plan(&self) -> Round {
        let mut round = Round::default();
        for path in self.missed.keys() {
            // What proves the directory gone proves it of this.
            if !above(path).any(|dir| self.missed.contains_key(dir)) {
                round.wants(path);
            }
        }
        round
    }

    /// The next request of the round, at `now`; `None` when it is over.
    fn asks_round(&mut self, now: Instant) -> Option<Action> {
        // The disk goes on with its last listing alone.
        self.owed |= self.walk.take().is_some();
        if self.round.is_none() {
            self.round = Some(self.plan());
        }
        let round = self.round.as_mut()?;
        while round.at.as_ref().is_none_or(|at| at.wanted.is_empty()) {
            let mut ahead = core::iter::from_fn(|| round.ahead.pop_first());
            // Of one gone with what is above it, only the highest is sought.
            let sought = |dir: &str| !self.missed.contains_key(dir);
            let next = ahead.find(|(dir, _)| above(dir).chain([dir.as_str()]).all(sought));
            round.at = next.map(|(dir, wanted)| Listed {
                dir,
                wanted,
                after: None,
                began: now,
            });
            if round.at.is_none() {
                self.round = None;
                return None;
            }
        }
        let at = round.at.as_ref()?;
        Some(Action::List {
            dir: (!at.dir.is_empty()).then(|| at.dir.clone()),
            deep: false,
            after: at.after.clone(),
            max: PAGE,
        })
    }

    /// The listing under way failed: what it missed so far counts for nothing
    /// more, and another begins after `at`.
    fn fails(&mut self, listing: Listing, at: Instant) {
        match listing {
            Listing::Walk => {
                self.owed |= self.walk.take().is_some();
                self.walk_at = Some(at);
            }
            Listing::Round => {
                self.round = None;
                self.round_at = Some(at);
            }
        }
    }
}

impl Round {
    fn wants(&mut self, path: &str) {
        let dir = parent(path).unwrap_or_default();
        let wanted = self.ahead.entry(dir.to_owned()).or_default();
        wanted.insert(path.to_owned());
    }
}

impl Engine {
    /// Every file of `folder` that is not what it is to be is due a look, and
    /// the others are looked for in a walk, once the marker has a new tag.
    pub(crate) fn walk_all(&mut self, folder: FolderId) {
        self.look_at_unsettled(folder);
        let pending = self.local.pending(folder);
        pending.walks.begin_again();
        pending.marker.turn = Turn::Now;
        pending.marker.used = false;
    }

    /// Asks `folder`'s disk for the next page of `listing`; whether there was
    /// anything to ask.
    pub(crate) fn list(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        listing: Listing,
    ) -> bool {
        let now = cx.now();
        let action = match listing {
            Listing::Walk => {
                if self.local.pending(folder).walks.walk.is_none() {
                    let expected = self.expected(folder);
                    let walks = &mut self.local.pending(folder).walks;
                    walks.owed = false;
                    walks.walk = Some(Walk {
                        expected,
                        after: None,
                        began: now,
                    });
                }
                let walk = self.local.pending(folder).walks.walk.as_ref();
                Some(Action::List {
                    dir: None,
                    deep: true,
                    after: walk.and_then(|w| w.after.clone()),
                    max: PAGE,
                })
            }
            Listing::Round => self.local.pending(folder).walks.asks_round(now),
        };
        let Some(action) = action else {
            let at = now.saturating_add(APART);
            self.local.pending(folder).walks.round_at = Some(at);
            return false;
        };
        self.request(cx, folder, crate::local::What::List(listing), action);
        true
    }

    /// The files that the bases of `folder` say are on its disk.
    fn expected(&self, folder: FolderId) -> BTreeSet<String> {
        let Some(f) = self.folders.get(&folder) else {
            return BTreeSet::new();
        };
        let bases = f.index.live_bases_beneath("");
        bases.map(|(p, place)| file(p, place).to_owned()).collect()
    }

    /// The answer to a [`What::List`](crate::local::What::List).
    pub(crate) fn listed(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        listing: Listing,
        outcome: Outcome,
    ) {
        match outcome {
            Outcome::Listed(page) => {
                if let Some(f) = self.folders.get_mut(&folder) {
                    f.disk.used = true;
                }
                match listing {
                    Listing::Walk => self.walked(cx, folder, &page),
                    Listing::Round => {
                        self.round_listed(cx.now(), folder, &page);
                        self.page_finds(cx, folder, &page);
                    }
                }
            }
            other => {
                if !matches!(
                    other,
                    Outcome::Later(_) | Outcome::Cannot(Refusal::NoWalk | Refusal::Name)
                ) {
                    self.counters.bug();
                }
                let at = cx.now().saturating_add(LOCAL_RETRY);
                self.local.pending(folder).walks.fails(listing, at);
            }
        }
    }

    /// A page of the walk.
    fn walked(&mut self, cx: &mut dyn Context, folder: FolderId, page: &Page) {
        let now = cx.now();
        let walks = &mut self.local.pending(folder).walks;
        // One begun again since has no walk yet, and this page is of the old.
        let Some(walk) = &mut walks.walk else {
            return;
        };
        let reached = reached(&mut walk.expected, page.through.as_deref());
        let began = walk.began;
        let before = core::mem::replace(&mut walk.after, page.through.clone());
        if page.through.is_none() {
            walks.walk = None;
        }
        self.page_hides(folder, page, before.as_deref());
        self.page_finds(cx, folder, page);
        for path in reached {
            if finds(page, &path).is_some() {
                continue;
            }
            if page.hides(&path) {
                // Of a folder hidden whole nothing else marks it, and the disk
                // may have forgotten why after the next start.
                if self.hide(folder, &path) {
                    self.local.pending(folder).due.insert(path);
                }
            } else {
                self.missing((folder, path), Some(began), now);
            }
        }
        // The next listing is to be later than this.
        let walks = &mut self.local.pending(folder).walks;
        walks.round_at = Some(now.saturating_add(APART));
    }

    /// A page of a directory listed for a round.
    fn round_listed(&mut self, now: Instant, folder: FolderId, page: &Page) {
        let walks = &mut self.local.pending(folder).walks;
        let Some(round) = &mut walks.round else {
            return;
        };
        let Some(mut at) = round.at.take() else {
            return;
        };
        if at.after.is_none() && !at.dir.is_empty() && page.hides(&at.dir) {
            // It is gone itself, or cannot be read, which shows in a listing of
            // the one above it.
            if !at.wanted.is_empty() {
                round.wants(&at.dir);
                walks.missed.entry(at.dir).or_default();
            }
            return;
        }
        let reached = reached(&mut at.wanted, page.through.as_deref());
        let began = at.began;
        let before = core::mem::replace(&mut at.after, page.through.clone());
        if page.through.is_some() {
            round.at = Some(at);
        }
        self.page_hides(folder, page, before.as_deref());
        for path in reached {
            let at = (folder, path);
            match finds(page, &at.1) {
                Some(Kind::Directory) => self.not_gone(&at),
                Some(Kind::File) => {
                    // What was in the directory it replaced is not there.
                    let beneath = self.local.pending(folder).walks.missed_beneath(&at.1);
                    self.local.pending(folder).due.insert(at.1.clone());
                    self.appears(&at);
                    for path in beneath {
                        self.missing((folder, path), Some(began), now);
                    }
                }
                None if page.hides(&at.1) => {
                    self.hide(folder, &at.1);
                    self.not_gone(&at);
                }
                None => self.missing(at, Some(began), now),
            }
        }
    }

    /// Something is at `at`, or it cannot be seen: it and what was thought to
    /// be gone with it are looked at.
    fn not_gone(&mut self, at: &At) {
        let pending = self.local.pending(at.0);
        let walks = &mut pending.walks;
        for path in walks.missed_beneath(&at.1) {
            walks.forgets(&path);
            pending.due.insert(path);
        }
        pending.due.insert(at.1.clone());
        self.appears(at);
    }

    /// Something is at `at`, or is about to be. What is on record beneath a
    /// directory that was thought to be gone may still be, and is looked at.
    /// Whether `at` itself was thought to be gone.
    pub(crate) fn appears(&mut self, at: &At) -> bool {
        let walks = &mut self.local.pending(at.0).walks;
        let doubted = above(&at.1).chain([at.1.as_str()]);
        let doubted = doubted.filter(|path| walks.doubts(path));
        let highest = doubted.min_by_key(|path| path.len());
        let highest = highest.map(|path| (at.0, path.to_owned()));
        let itself = walks.doubts(&at.1);
        let sought = walks.appears(&at.1);
        // The look may have failed, and what was seen may have gone again: the
        // disk tells no second time that a directory above is gone.
        self.local.pending(at.0).due.extend(sought);
        if let Some(dir) = highest {
            self.look_beneath(&dir);
        }
        itself
    }

    /// What `page` found is looked at if it is not as known, whatever the listing
    /// was for: the disk reports nothing again that a listing told of.
    fn page_finds(&mut self, cx: &mut dyn Context, folder: FolderId, page: &Page) {
        for (path, found) in &page.found {
            let at = (folder, path.clone());
            self.local.pending(folder).tells(path, Seen::Here(*found));
            // It may have gone since the page was made, and a report have said so
            // before the page came: what was doubted is looked at.
            if self.appears(&at) || !self.is_as_known(cx, &at, *found) {
                self.local.pending(folder).wait(at.1);
            }
        }
    }

    /// What `page` hides is unseen from now on, and looked at: it may be back
    /// since the walk. Pages up to `before` told of the rest.
    fn page_hides(&mut self, folder: FolderId, page: &Page, before: Option<&str>) {
        // What a folder hidden whole does not show is marked path by path.
        let new = |path: &&String| path.as_str() > before.unwrap_or_default();
        for path in page.hidden.iter().filter(new) {
            if self.hide(folder, path) {
                self.local.pending(folder).due.insert(path.clone());
            }
        }
    }

    /// Nothing was found at `at` at `now`, by a listing begun `since` if that is
    /// given: it is to be proven gone, if that would be a person's deletion that
    /// this device may write down.
    pub(crate) fn missing(&mut self, at: At, since: Option<Instant>, now: Instant) {
        let deletes = self.refuse_up_front(at.0, &Edit::Delete { path: &at.1 });
        let Some(f) = self.folders.get(&at.0) else {
            return;
        };
        if f.disk.is_unseen(&at.1) || f.disk.hides_beneath(&at.1) {
            // Nobody is known to have deleted it: a look puts it back. What is hidden
            // beneath it is looked at too: it would wait for the doubts above it, and
            // no listing settles those while something is hidden.
            let pending = self.local.pending(at.0);
            let hidden = |p: &String| f.disk.is_unseen(p) || f.disk.hides_beneath(p);
            let beneath = pending.walks.missed_beneath(&at.1);
            for path in beneath.into_iter().filter(hidden).chain([at.1]) {
                pending.walks.forgets(&path);
                pending.due.insert(path);
            }
            return;
        }
        if deletes.is_err() {
            return;
        }
        let base = f.index.base(&at.1, Place::Path);
        let is_here = base.is_some_and(|b| !b.deleted);
        let sought = self.local.pending(at.0).walks.doubts(&at.1);
        if !is_here && !sought {
            // No change: a conflict copy that a person deleted, say.
            return;
        }
        // A version with the same content that comes now is not on the disk for
        // that, and the deletion is not to cover it.
        let bases = f.index.live_bases_beneath(&at.1);
        let files = bases.map(|(path, place)| file(path, place).to_owned());
        let files: Vec<String> = files.chain(is_here.then(|| at.1.clone())).collect();
        if let Some(f) = self.folders.get_mut(&at.0) {
            f.disk.unsure.extend(files);
        }
        let walks = &mut self.local.pending(at.0).walks;
        if !walks.misses(&at.1, since, now) {
            return;
        }
        // The highest of what is gone with a base: the look at it settles what
        // is beneath. The rest was only looked for because of what is in it.
        let f = self.folders.get(&at.0);
        let here = |path: &str| {
            let base = f.and_then(|f| f.index.base(path, Place::Path));
            base.is_some_and(|b| !b.deleted)
        };
        let mut due: BTreeSet<String> = BTreeSet::new();
        let beneath = beneath(|from| walks.gone.range::<String, _>(from..), &at.1);
        for path in core::iter::once(at.1).chain(beneath) {
            if !here(&path) {
                walks.gone.remove(&path);
            } else if !above(&path).any(|dir| due.contains(dir)) {
                due.insert(path);
            }
        }
        self.local.pending(at.0).due.append(&mut due);
    }

    /// Nothing is unsure of the files beneath `at` that are on record no more.
    pub(crate) fn sure_beneath(&mut self, at: &At) {
        let Some(f) = self.folders.get_mut(&at.0) else {
            return;
        };
        let live = f.index.live_bases_beneath(&at.1);
        let live: BTreeSet<&str> = live.map(|(path, place)| file(path, place)).collect();
        for path in beneath(|from| f.disk.unsure.range::<String, _>(from..), &at.1) {
            if !live.contains(path.as_str()) {
                f.disk.unsure.remove(&path);
            }
        }
    }

    /// The deletion of `at`, proven gone, is written down, by this device or by
    /// another. What is still on record beneath it is gone with it: the look at
    /// `at` was to settle it, so each is looked at now if that deletion does not
    /// cover it.
    pub(crate) fn deleted(&mut self, at: &At) {
        self.sure_beneath(at);
        let Some(f) = self.folders.get(&at.0) else {
            return;
        };
        let live = f.index.live_bases_beneath(&at.1);
        let live = live.filter(|(_, place)| **place == Place::Path);
        let live: Vec<String> = live.map(|(path, _)| path.to_owned()).collect();
        let walks = &mut self.local.pending(at.0).walks;
        walks.forgets(&at.1);
        walks.gone.extend(live.iter().cloned());
        let current = |path: &str| f.index.current(path);
        let left = live
            .into_iter()
            .filter(|p| current(p).is_some_and(|b| !b.deleted));
        self.local.pending(at.0).due.extend(left);
    }

    /// Another device's deletion of `at`, which was missed and is not proven gone.
    /// While something is on record beneath it the search goes on, or one such
    /// deletion after another would keep it from ever ending. What is beneath and
    /// not sought yet is looked at.
    pub(crate) fn deleted_unproven(&mut self, at: &At) {
        let Some(f) = self.folders.get(&at.0) else {
            return;
        };
        let live = f.index.live_bases_beneath(&at.1);
        let live: Vec<String> = live.map(|(p, place)| file(p, place).to_owned()).collect();
        let pending = self.local.pending(at.0);
        if live.is_empty() {
            pending.walks.forgets(&at.1);
        }
        let walks = &pending.walks;
        let unsought = live.into_iter().filter(|path| !walks.doubts(path));
        pending.due.extend(unsought);
    }

    /// Whether `found` at `at` is what was last seen there, with nothing left to
    /// be done: then no turn is needed.
    pub(crate) fn is_as_known(&mut self, cx: &mut dyn Context, at: &At, found: Found) -> bool {
        let unseen = |f: &crate::folder::Folder| f.disk.is_unseen(&at.1);
        if self.folders.get(&at.0).is_none_or(unseen) || self.local.pending(at.0).seeks(&at.1) {
            return false;
        }
        let Some(target) = self.target(at).filter(crate::place::Target::settled) else {
            return false;
        };
        let known = if found.kind == Kind::Directory {
            matches!(target.own(), State::Directory)
        } else {
            let held = self.held_with(cx, at.0, &at.1, found.stamp);
            held.is_some() && held == target.record()
        };
        if known {
            self.local.pending(at.0).reported.remove(&at.1);
            self.follows(at);
        }
        known
    }
}

/// The kind of what `page` found at `path`.
fn finds(page: &Page, path: &str) -> Option<Kind> {
    let at = page.found.binary_search_by(|(p, _)| p.as_str().cmp(path));
    let (_, found) = page.found.get(at.ok()?)?;
    Some(found.kind)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
mod tests;
