// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a folder lost, and how long it is kept (`protocol.md` 4.7 item 9;
//! TM-35), at a read or write holder.
//!
//! Nothing holds a deletion or a rewrite back. Instead every version of a file
//! that a commit drops while its content was all here is a **loss**, listed in
//! that commit, and its chunks stay stored while it is listed, whatever the
//! pending-free list says ([`Losses::names`]). A loss that counts stays for
//! [`ARCHIVE_DAYS`], one that a **large change** took in for [`LARGE_KEEP`], and
//! any other for an hour. Nothing else ends a keep: no newer change, no limit and
//! no full disk. While the file itself is still on the disk, since nothing that
//! replaced it is here (4.4, "A version whose content is not here"), the loss stays
//! listed, and its days run from the first tick after that.
//!
//! # How long content has been here
//!
//! A loss counts if its content had been here for an hour. So each version that
//! comes is an **arrival**, until all of it has been here that long: a version
//! that is no arrival has been here longer. What is lost or changed at rest
//! therefore makes content older, and keeps more.
//!
//! # Moves
//!
//! An arrival with the content of a loss at another path, each within an hour of
//! the other, **excuses** it, one each, and takes over its age. Once the arrival
//! is gone within that hour, the loss at the old path is excused no more, and the
//! one at the new path is of a file that *moved there*: it does not count, if one
//! that it hands back does. A second move excuses the first path's loss again, and
//! so does one back to that path.
//!
//! # The same content again
//!
//! What is replaced by the content of a loss at its path is kept as long as a
//! large change: that may be a file put back by mistake. A loss of content that is
//! listed at its path already takes the older one's place, so a file that goes
//! back and forth costs a row for each content and not for each time. It is kept
//! no shorter for it: as long as the older one would be, from now. Only one that a
//! large change took in stays beside it, to be put back with that change.
//!
//! # Time
//!
//! By [`Moment`]s: the wall clock alone could be set, so an hour has passed only
//! when the device has run that long too, and a day is counted when the clock
//! shows a new date and the device has run an hour since the last one counted.
//! What it ran is saved with each change here and every [`TICK`], so a crash
//! makes a keep longer.
//!
//! # A failed commit
//!
//! Everything changes through the three `put_*`, which note what was there, as
//! the index does: [`Losses::stage`] (in [`rows`]) stages what they changed, and the commit's
//! end is [`Losses::keep`] or [`Losses::undo`].

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use licketysync_index::{Came, Content, FileChanges, Gone};
use licketysync_keys::records::SignedRecord;
use licketysync_keys::{CipherHash, PathTag, RecordHash};

use crate::inspect::{LargeChange, LossView};
use crate::runtime::Instant;

mod rows;

pub(crate) use rows::lost_file;

/// `LARGE_WINDOW`, in microseconds: the losses of an hour are one change, and
/// content that was here for less does not count.
const HOUR: u64 = 3_600_000_000;
const DAY: u64 = 24 * HOUR;
/// `LARGE_KEEP`: the days a large change is kept.
const LARGE_KEEP: u32 = 30;
/// The days that any other loss that counts is kept.
const ARCHIVE_DAYS: u32 = 30;
/// A folder of fewer files has no large change, unless it is emptied.
const LARGE_MIN_FILES: usize = 10;
/// The most losses in an hour that are never a large change, but for the share
/// that is less.
const LARGE_MAX_COUNT: usize = 1_000;

/// How often the time that ran is saved while something is listed, and what has
/// had its time goes.
pub(crate) const TICK: Duration = Duration::from_secs(600);

/// How many losses with the same chunks at one path are compared with a version
/// that came or goes: with one that has more, it is taken for older content.
const MOST_ALIKE: usize = 64;

/// Whether `counted` files lost within an hour are too many to be told of one by
/// one: `live` have a version, the content of `waiting` of them still to come, so
/// that they are none of the files here, but no folder is small for that.
fn is_large(counted: usize, live: usize, waiting: usize) -> bool {
    let share = live.saturating_sub(waiting).saturating_add(counted);
    live.saturating_add(counted) >= LARGE_MIN_FILES
        && counted > share.div_ceil(5).min(LARGE_MAX_COUNT)
}

/// The chunks of a version, in file order: what the same content is looked for
/// by, before [`Content::fits`] says whether it is.
type Chunks = Arc<[CipherHash]>;

/// When something happened (module documentation, "Time").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Moment {
    /// The wall clock, in microseconds.
    wall: u64,
    /// How long the device had run with the folder open, in microseconds.
    ran: u64,
    /// The days counted.
    day: u32,
}

impl Moment {
    /// Whether an hour has passed since `then`.
    const fn hour_since(&self, then: &Self) -> bool {
        self.ran.saturating_sub(then.ran) >= HOUR && is_old(then.wall, self.wall)
    }
}

/// Whether what the clock said at `since` was an hour before `now`, or in its
/// future, which no clock that kept going says.
const fn is_old(since: u64, now: u64) -> bool {
    since > now || now - since >= HOUR
}

/// Since when content has been here, by the wall clock.
///
/// Less is longer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Since {
    LongAgo,
    At(u64),
    /// Not all of it is here yet.
    NotYet,
}

impl Since {
    const fn old_at(self, now: u64) -> bool {
        match self {
            Self::NotYet => false,
            Self::LongAgo => true,
            Self::At(since) => is_old(since, now),
        }
    }
}

/// A version whose content came within the last hour, or has not all come
/// (module documentation).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is a fact of its own, one bit of the row"
)]
struct Arrival {
    tag: PathTag,
    content: Content,
    /// When its record came.
    at: Moment,
    since: Since,
    whole: bool,
    /// It excused a loss: it excuses no other.
    used: bool,
    /// Its record came within the last hour. Not stored.
    recent: bool,
}

/// One loss (module documentation).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is a fact of its own, one bit of the row"
)]
struct Loss {
    tag: PathTag,
    content: Content,
    at: Moment,
    /// Since when its content had been here.
    since: Since,
    /// The record that took its place.
    by: Option<RecordHash>,
    /// `by` is a deletion, or there is none.
    deleted: bool,
    /// The arrival that excuses it.
    excused: Option<RecordHash>,
    /// Its excuse ended when the file was deleted where it had moved to: a file
    /// with its content that comes to its own path has moved back.
    may_return: bool,
    /// The file had moved here from a path whose loss counts in its place.
    moved_here: bool,
    /// It is kept as long as a large change: what took its place has the content
    /// of a loss at the path, it was itself listed before and was to stay, or a
    /// tick found its file still on the disk when it was old.
    long: bool,
    /// The large change that took it in.
    change: Option<u64>,
    /// Its file was on the disk at the last tick, or when it was listed.
    on_disk: bool,
    /// It happened within the last hour. Not stored.
    recent: bool,
}

impl Loss {
    /// Whether it counts, for the size of a change and for the days it is kept.
    fn counts(&self) -> bool {
        self.excused.is_none()
            && !self.moved_here
            && !self.content.chunks().is_empty()
            && self.since.old_at(self.at.wall)
    }

    /// Whether a large change may take it in, in its hour.
    const fn may_be_taken(&self) -> bool {
        self.excused.is_none() && !self.moved_here && self.change.is_none()
    }

    /// Whether it is kept for more than its hour.
    fn stays(&self) -> bool {
        self.change.is_some() || self.long || self.counts()
    }

    /// Whether it has been listed for its time, `now` past its hour.
    fn is_over(&self, now: &Moment) -> bool {
        if self.on_disk {
            return false;
        }
        let days = if self.change.is_some() || self.long {
            LARGE_KEEP.max(ARCHIVE_DAYS)
        } else if self.counts() {
            ARCHIVE_DAYS
        } else {
            return !self.recent;
        };
        now.day.saturating_sub(self.at.day) > days
    }
}

/// One large change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Change {
    /// When it became large.
    began: Moment,
    /// The wall clock when it was seen to be over; `None` while it goes on.
    ended: Option<u64>,
}

/// What is saved beside the lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Kept {
    /// How long the device ran, as last saved.
    ran: u64,
    days: u32,
    /// The date of the last day counted, in days since the epoch.
    date: u64,
    /// How long it had run then.
    counted_at: u64,
    /// The last large change's number.
    last: u64,
}

/// What was there before a change here.
#[derive(Debug)]
enum Was {
    Loss(RecordHash, Option<Loss>),
    Arrival(RecordHash, Option<Arrival>),
    Change(u64, Option<Change>),
    Kept(Kept),
}

/// A folder's losses (module documentation).
#[derive(Debug, Default)]
pub(crate) struct Losses {
    /// The losses, by the version that went.
    listed: BTreeMap<RecordHash, Loss>,
    arrivals: BTreeMap<RecordHash, Arrival>,
    changes: BTreeMap<u64, Change>,
    kept: Kept,
    /// When this instance opened the folder: `kept.ran` is as of then.
    opened: Instant,
    /// A tick is due: every [`TICK`], at the stop, and at an open that mended
    /// something.
    pub(crate) due: bool,
    ticked: bool,
    /// This handler staged what changed.
    staged: bool,
    undo: Vec<Was>,
    /// The arrivals [`Self::filled`] changed since the last commit.
    unsaved: BTreeSet<RecordHash>,
    /// The losses and large changes whose rows the open could not read: what it
    /// made of them is stored with the next tick, or a keep would start over at
    /// every open.
    mended: (BTreeSet<RecordHash>, BTreeSet<u64>),
    /// Rows read at the open that stand for nothing: they go with the next tick.
    stray: Vec<Vec<u8>>,
    /// The losses that the open found without a record to tell what they are.
    pub(crate) unread: usize,
    /// The records of the losses this handler listed.
    records: BTreeMap<RecordHash, SignedRecord>,

    // Computed from the losses and the arrivals.
    /// How often the losses name each chunk.
    named: BTreeMap<CipherHash, u32>,
    /// Every loss by its content and path, the oldest content first.
    by_content: BTreeSet<(Chunks, PathTag, Since, RecordHash)>,
    /// How many losses each large change took in at each path.
    taken: BTreeMap<(u64, PathTag), u32>,
    /// And in all.
    members: BTreeMap<u64, u32>,
    /// Those of the last hour, by when they happened.
    recent: BTreeSet<(u64, RecordHash)>,
    /// Of those, how many count at each path.
    counted: BTreeMap<PathTag, u32>,
    /// Of those, each with content that nothing excuses and that may be, by
    /// content.
    unexcused: BTreeSet<(Chunks, PathTag, RecordHash)>,
    /// Of those, the ones that may return.
    returning: BTreeSet<(Chunks, PathTag, RecordHash)>,
    /// And the others by the arrival that excuses them.
    excusing: BTreeSet<(RecordHash, RecordHash)>,
    /// How many arrivals are not whole at each path that has any.
    waiting: BTreeMap<PathTag, u32>,
    /// The arrivals of the last hour, by when they came.
    fresh: BTreeSet<(u64, RecordHash)>,
    /// Of those, each with content that may excuse a loss, by content.
    unused: BTreeSet<(Chunks, PathTag, RecordHash)>,
}

const FIRST: RecordHash = RecordHash([0; 32]);
const LAST: RecordHash = RecordHash([0xff; 32]);
const LAST_TAG: PathTag = PathTag([0xff; 32]);

/// The first in `set` of `chunks` at a path other than `tag`.
fn elsewhere(
    set: &BTreeSet<(Chunks, PathTag, RecordHash)>,
    chunks: &Chunks,
    tag: PathTag,
) -> Option<RecordHash> {
    let start = (chunks.clone(), PathTag([0; 32]), FIRST);
    let end = (chunks.clone(), LAST_TAG, LAST);
    let before = set.range(start..(chunks.clone(), tag, FIRST)).next();
    let after = || {
        set.range((chunks.clone(), tag, LAST)..=end)
            .find(|e| e.1 != tag)
    };
    before.or_else(after).map(|(_, _, hash)| *hash)
}

/// The first in `set` of `chunks` at `tag`.
fn at(
    set: &BTreeSet<(Chunks, PathTag, RecordHash)>,
    chunks: &Chunks,
    tag: PathTag,
) -> Option<RecordHash> {
    let here = (chunks.clone(), tag, FIRST)..=(chunks.clone(), tag, LAST);
    set.range(here).next().map(|(_, _, hash)| *hash)
}

fn bump<K: Ord>(map: &mut BTreeMap<K, u32>, key: K, more: bool) {
    if more {
        *map.entry(key).or_insert(0) += 1;
    } else if let Some(n) = map.get_mut(&key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(&key);
        }
    }
}

fn mark<K: Ord>(set: &mut BTreeSet<K>, key: K, there: bool) {
    if there {
        set.insert(key);
    } else {
        set.remove(&key);
    }
}

impl Losses {
    /// Whether a loss that is listed names `chunk`: its blob stays.
    pub(crate) fn names(&self, chunk: &CipherHash) -> bool {
        self.named.contains_key(chunk)
    }

    /// Every chunk that one names.
    pub(crate) fn chunks(&self) -> impl Iterator<Item = &CipherHash> {
        self.named.keys()
    }

    /// Whether there is anything whose time is to be counted.
    pub(crate) fn has_any(&self) -> bool {
        !(self.listed.is_empty() && self.arrivals.is_empty())
    }

    fn now(&self, wall: u64, now: Instant) -> Moment {
        let since = now.saturating_duration_since(self.opened).as_micros();
        let since = u64::try_from(since).unwrap_or(u64::MAX);
        Moment {
            wall,
            ran: self.kept.ran.saturating_add(since),
            day: self.kept.days,
        }
    }

    // What changes them.

    fn index_loss(&mut self, hash: RecordHash, l: &Loss, there: bool) {
        let key = (l.content.chunks().clone(), l.tag, l.since, hash);
        mark(&mut self.by_content, key, there);
        if let Some(change) = l.change {
            bump(&mut self.taken, (change, l.tag), there);
            bump(&mut self.members, change, there);
        }
        if !l.recent {
            return;
        }
        mark(&mut self.recent, (l.at.ran, hash), there);
        if l.counts() {
            bump(&mut self.counted, l.tag, there);
        }
        if let Some(by) = l.excused {
            mark(&mut self.excusing, (by, hash), there);
        } else if !l.moved_here && !l.content.chunks().is_empty() {
            let key = (l.content.chunks().clone(), l.tag, hash);
            if l.may_return {
                mark(&mut self.returning, key.clone(), there);
            }
            mark(&mut self.unexcused, key, there);
        }
    }

    fn index_arrival(&mut self, hash: RecordHash, a: &Arrival, there: bool) {
        if !a.whole {
            bump(&mut self.waiting, a.tag, there);
        }
        if !a.recent {
            return;
        }
        mark(&mut self.fresh, (a.at.ran, hash), there);
        if !a.used && !a.content.chunks().is_empty() {
            let key = (a.content.chunks().clone(), a.tag, hash);
            mark(&mut self.unused, key, there);
        }
    }

    fn set_loss(&mut self, hash: RecordHash, to: Option<Loss>) -> Option<Loss> {
        let was = self.listed.remove(&hash);
        // One that only changes names what it did.
        if was.is_some() != to.is_some() {
            for chunk in was
                .iter()
                .chain(&to)
                .flat_map(|l| l.content.chunks().iter())
            {
                bump(&mut self.named, *chunk, to.is_some());
            }
        }
        if let Some(l) = &was {
            self.index_loss(hash, l, false);
        }
        if let Some(l) = to {
            self.index_loss(hash, &l, true);
            self.listed.insert(hash, l);
        }
        was
    }

    fn set_arrival(&mut self, hash: RecordHash, to: Option<Arrival>) -> Option<Arrival> {
        let was = self.arrivals.remove(&hash);
        if let Some(a) = &was {
            self.index_arrival(hash, a, false);
        }
        if let Some(a) = to {
            self.index_arrival(hash, &a, true);
            self.arrivals.insert(hash, a);
        }
        was
    }

    fn set_change(&mut self, number: u64, to: Option<Change>) -> Option<Change> {
        match to {
            Some(c) => self.changes.insert(number, c),
            None => self.changes.remove(&number),
        }
    }

    fn put_loss(&mut self, hash: RecordHash, to: Option<Loss>) {
        let was = self.set_loss(hash, to);
        self.undo.push(Was::Loss(hash, was));
    }

    fn put_arrival(&mut self, hash: RecordHash, to: Option<Arrival>) {
        let was = self.set_arrival(hash, to);
        if was.is_some() || self.arrivals.contains_key(&hash) {
            self.undo.push(Was::Arrival(hash, was));
        }
    }

    fn put_change(&mut self, number: u64, to: Option<Change>) {
        let was = self.set_change(number, to);
        self.undo.push(Was::Change(number, was));
    }

    fn put_kept(&mut self, to: Kept) {
        self.undo.push(Was::Kept(self.kept));
        self.kept = to;
    }

    /// Changes the loss `hash`, if it is listed.
    fn with_loss(&mut self, hash: RecordHash, f: impl FnOnce(&mut Loss)) {
        if let Some(mut l) = self.listed.get(&hash).cloned() {
            f(&mut l);
            self.put_loss(hash, Some(l));
        }
    }

    fn with_arrival(&mut self, hash: RecordHash, f: impl FnOnce(&mut Arrival)) {
        if let Some(mut a) = self.arrivals.get(&hash).cloned() {
            f(&mut a);
            self.put_arrival(hash, Some(a));
        }
    }

    /// The handler's commit succeeded.
    pub(crate) fn keep(&mut self) {
        if core::mem::take(&mut self.staged) {
            self.unsaved.clear();
            self.stray.clear();
            self.mended = Default::default();
        }
        self.undo.clear();
        self.records.clear();
        if core::mem::take(&mut self.ticked) {
            self.due = false;
        }
    }

    /// The handler's commit failed: everything is as it was.
    pub(crate) fn undo(&mut self) {
        while let Some(was) = self.undo.pop() {
            match was {
                Was::Loss(hash, l) => {
                    self.set_loss(hash, l);
                }
                Was::Arrival(hash, a) => {
                    self.set_arrival(hash, a);
                }
                Was::Change(number, c) => {
                    self.set_change(number, c);
                }
                Was::Kept(k) => self.kept = k,
            }
        }
        self.records.clear();
        self.ticked = false;
        self.staged = false;
    }

    // The rule.

    /// All the content of the version `hash` is here since now. It is saved with
    /// the next commit: one lost to a crash makes the content older.
    pub(crate) fn filled(&mut self, hash: &RecordHash, wall: u64) {
        if let Some(mut a) = self.arrivals.get(hash).filter(|a| !a.whole).cloned() {
            a.is_whole(wall);
            self.set_arrival(*hash, Some(a));
            self.unsaved.insert(*hash);
        }
    }

    /// A commit drops and brings `changes`, and leaves `live` paths with a file.
    /// `whole` says whether a version's content may all be here, and `stored`
    /// whether a chunk is.
    pub(crate) fn changed(
        &mut self,
        (wall, now): (u64, Instant),
        live: usize,
        changes: FileChanges,
        whole: impl Fn(&RecordHash) -> bool,
        stored: impl Fn(&CipherHash) -> bool,
        on_disk: impl Fn(&RecordHash) -> bool,
    ) {
        if changes.came.is_empty() && changes.gone.is_empty() {
            return;
        }
        let mut now = self.now(wall, now);
        if !changes.gone.is_empty() {
            self.count_day(&mut now, true);
        }
        self.pass_time(&now, live);
        let came: Vec<RecordHash> = changes.came.iter().map(|c| c.hash).collect();
        // Those that have the content of a loss listed at their path.
        let mut put_back = BTreeSet::new();
        for c in changes.came {
            let (hash, whole) = (c.hash, c.content.chunks().iter().all(&stored));
            if self.comes(c, whole, &now) {
                put_back.insert(hash);
            }
        }
        let mut lost = Vec::new();
        let mut gone = Vec::new();
        // First, since they give what came its age.
        for g in changes.gone {
            if let Some(same) = g.same {
                self.goes_on(g.record.hash(), same, &mut lost);
            } else {
                gone.push(g);
            }
        }
        // The one on the disk last, since no other of its content takes its place.
        gone.sort_by_key(|g| g.on_disk);
        for g in gone {
            let same = self.listed_at(g.tag, &g.content);
            let left = same.filter(|(h, l)| l.on_disk && !on_disk(h));
            for h in left.map(|(h, _)| h).collect::<Vec<_>>() {
                self.leaves(h, &now);
            }
            // The book of chunks knows no version without one.
            let empty = g.content.chunks().is_empty();
            let here = g.on_disk || empty || whole(&g.record.hash());
            let long = g.by.is_some_and(|by| put_back.contains(&by));
            self.goes(g, (here, long), &now, &mut lost);
        }
        for hash in &lost {
            self.look_for_its_new_path(*hash);
        }
        for hash in came {
            self.look_for_its_old_path(hash);
        }
        self.judge(&lost, live, &now);
    }

    /// Counts a day if a new one began and the device ran for an hour since the
    /// last. A loss is about to be `listed`: what is left of today is no day of its
    /// keep, or it would go before its last one is over.
    fn count_day(&mut self, now: &mut Moment, listed: bool) {
        let date = now.wall / DAY;
        let ran = now.ran.saturating_sub(self.kept.counted_at);
        let counts = self.has_any() && ran >= HOUR;
        if date == self.kept.date || !(counts || listed) {
            return;
        }
        let mut to = Kept { date, ..self.kept };
        if counts {
            now.day = now.day.saturating_add(1);
            to.days = now.day;
            // Else the hour goes on, or one loss a day on a computer that runs for
            // less would keep every day from being counted.
            to.counted_at = now.ran;
        }
        self.put_kept(to);
    }

    /// The losses with the chunks of `content` at `tag`, the oldest content first.
    fn alike(&self, tag: PathTag, content: &Content) -> impl Iterator<Item = RecordHash> {
        let first = (content.chunks().clone(), tag, Since::LongAgo, FIRST);
        let last = (content.chunks().clone(), tag, Since::NotYet, LAST);
        self.by_content.range(first..=last).map(|(.., h)| *h)
    }

    /// Of the first [`MOST_ALIKE`] of those, the ones of the same content. Whoever
    /// signs a version of a path can give each other plaintext hashes.
    fn listed_at(
        &self,
        tag: PathTag,
        content: &Content,
    ) -> impl Iterator<Item = (RecordHash, &Loss)> {
        let all = self.alike(tag, content).take(MOST_ALIKE);
        let all = all.filter_map(|h| Some((h, self.listed.get(&h)?)));
        all.filter(|(_, l)| l.content.fits(content))
    }

    /// A version came. Whether a loss of its content is listed at its path, or may
    /// be.
    fn comes(&mut self, c: Came, whole: bool, now: &Moment) -> bool {
        let since = self.listed_at(c.tag, &c.content).next();
        let since = since.map(|(_, l)| l.since);
        let more = || self.alike(c.tag, &c.content).nth(MOST_ALIKE);
        let since = since.or_else(|| more().map(|_| Since::LongAgo));
        let mut arrival = Arrival {
            tag: c.tag,
            content: c.content,
            at: *now,
            since: since.unwrap_or(Since::NotYet),
            whole: false,
            used: false,
            recent: true,
        };
        if whole {
            arrival.is_whole(now.wall);
        }
        self.put_arrival(c.hash, Some(arrival));
        since.is_some()
    }

    /// The version `hash` went and `same`, with its content, took its place: only
    /// its time or mode changed, and `same` stands for it. It is no arrival then if
    /// `hash` was none. Adds to `lost` the losses that nothing excuses any more.
    fn goes_on(&mut self, hash: RecordHash, same: RecordHash, lost: &mut Vec<RecordHash>) {
        let was = self.arrivals.get(&hash).cloned();
        self.put_arrival(hash, None);
        // It excuses one, also when it stands for several that did: else whoever
        // writes it anew each time has all of them written.
        let mut free = self.excused_by(same).is_empty();
        for l in self.excused_by(hash) {
            let by = core::mem::take(&mut free).then_some(same);
            self.with_loss(l, |l| l.excused = by);
            if by.is_none() {
                lost.push(l);
            }
        }
        let both = self.arrivals.get(&same).cloned().zip(was);
        let both = both.map(|(now, was)| {
            let first = [&was, &now].into_iter().min_by_key(|a| a.at.ran);
            let (at, recent) = first.map_or((now.at, now.recent), |a| (a.at, a.recent));
            Arrival {
                at,
                recent,
                since: now.since.min(was.since),
                used: now.used || was.used,
                ..now
            }
        });
        self.put_arrival(same, both);
    }

    /// The losses of the last hour that the arrival `hash` excuses.
    fn excused_by(&self, hash: RecordHash) -> Vec<RecordHash> {
        let excused = self.excusing.range((hash, FIRST)..=(hash, LAST));
        excused.map(|(_, l)| *l).collect()
    }

    /// A version went, its content all `here` or not, and to be kept `long` or not
    /// whether it counts or not. Adds to `lost` the losses that this lists or that
    /// nothing excuses any more.
    fn goes(
        &mut self,
        g: Gone,
        (here, long): (bool, bool),
        now: &Moment,
        lost: &mut Vec<RecordHash>,
    ) {
        let hash = g.record.hash();
        let was = self.arrivals.get(&hash).cloned();
        let excused = self.excused_by(hash);
        self.put_arrival(hash, None);
        // Only if one counts in its place, or neither would.
        let mut moved_here = false;
        for l in excused {
            self.with_loss(l, |l| {
                l.excused = None;
                l.may_return = g.deleted;
            });
            moved_here |= self.listed.get(&l).is_some_and(Loss::counts);
            lost.push(l);
        }
        if !here {
            return;
        }
        let since = was.map_or(Since::LongAgo, |a| match a.since {
            // Not seen to come: since its record did, at most.
            Since::NotYet => Since::At(a.at.wall),
            since => since,
        });
        let mut entry = Loss {
            tag: g.tag,
            content: g.content,
            at: *now,
            since,
            by: g.by,
            deleted: g.deleted,
            excused: None,
            may_return: false,
            moved_here,
            long,
            change: None,
            on_disk: g.on_disk,
            recent: true,
        };
        let older = self.take_over(hash, &mut entry);
        self.put_loss(hash, Some(entry));
        self.records.insert(hash, g.record);
        for hash in older {
            self.put_loss(hash, None);
        }
        lost.push(hash);
    }

    /// Gives `entry`, about to be listed as `hash`, what is listed of the same
    /// content at its path, `hash` itself included if it was lost before and sent
    /// again, so that it is kept no shorter than that would be. Returns the losses
    /// whose place it takes.
    fn take_over(&self, hash: RecordHash, entry: &mut Loss) -> Vec<RecordHash> {
        let mut older = Vec::new();
        // Itself by name: it may not be among those that `listed_at` looks at.
        let itself = self.listed.get(&hash).map(|l| (hash, l));
        let others = self.listed_at(entry.tag, &entry.content);
        for (h, l) in itself.into_iter().chain(others.filter(|(h, _)| *h != hash)) {
            if h == hash {
                entry.change = l.change;
            } else if l.change.is_some() || l.excused.is_some() || l.on_disk {
                continue;
            } else {
                older.push((h, l.recent && l.counts()));
            }
            entry.since = entry.since.min(l.since);
            // Only by itself for a version that went in this very commit.
            entry.long |= l.long || (l.stays() && l.at != entry.at);
        }
        // One that counts for this hour stays if this does not count for it.
        let counts = entry.counts();
        older.retain(|(_, counted)| counts || !counted);
        older.into_iter().map(|(h, _)| h).collect()
    }

    /// An arrival at another path excuses the loss `hash`, if there is one.
    fn look_for_its_new_path(&mut self, hash: RecordHash) {
        let Some(l) = self.listed.get(&hash).filter(|l| !l.moved_here) else {
            return;
        };
        let elsewhere = elsewhere(&self.unused, l.content.chunks(), l.tag);
        let back = || at(&self.unused, l.content.chunks(), l.tag).filter(|_| l.may_return);
        if let Some(arrival) = elsewhere.or_else(back) {
            self.excuse(hash, arrival);
        }
    }

    /// The arrival `hash` excuses a loss at another path, if there is one, or else
    /// one at its own whose file went away and came back.
    fn look_for_its_old_path(&mut self, hash: RecordHash) {
        let Some(a) = self.arrivals.get(&hash).filter(|a| !a.used) else {
            return;
        };
        let (chunks, tag) = (a.content.chunks(), a.tag);
        let back = || at(&self.returning, chunks, tag);
        if let Some(loss) = elsewhere(&self.unexcused, chunks, tag).or_else(back) {
            self.excuse(loss, hash);
        }
    }

    /// The arrival excuses the loss, if they are the same content.
    fn excuse(&mut self, loss: RecordHash, arrival: RecordHash) {
        let both = self.listed.get(&loss).zip(self.arrivals.get(&arrival));
        let Some((l, _)) = both.filter(|(l, a)| l.content.fits(&a.content)) else {
            return;
        };
        let since = l.since;
        let open = self.open_change().map(|(number, _)| number);
        self.with_loss(loss, |l| {
            l.excused = Some(arrival);
            // One that is over is not rewritten: it was told as it is.
            if l.change == open {
                l.change = None;
            }
        });
        self.with_arrival(arrival, |a| {
            a.used = true;
            a.since = a.since.min(since);
        });
    }

    /// Whether the losses of the last hour that count are too many.
    fn too_many(&self, live: usize) -> bool {
        is_large(self.counted.len(), live, self.waiting.len())
    }

    /// The change that goes on, if one does.
    fn open_change(&self) -> Option<(u64, Change)> {
        let last = self.changes.last_key_value();
        last.map(|(n, c)| (*n, *c))
            .filter(|(_, c)| c.ended.is_none())
    }

    /// What of `lost` a large change takes in, and whether one begins.
    fn judge(&mut self, lost: &[RecordHash], live: usize, now: &Moment) {
        let mut take = Vec::new();
        for hash in lost {
            let l = self.listed.get(hash).filter(|l| l.may_be_taken());
            take.extend(l.map(|l| (*hash, l.tag)));
        }
        let emptied = live == 0 && !take.is_empty();
        if let Some((number, _)) = self.open_change() {
            for (hash, tag) in take {
                if !self.taken.contains_key(&(number, tag)) {
                    self.with_loss(hash, |l| l.change = Some(number));
                }
            }
        } else if emptied || self.too_many(live) {
            let number = self.kept.last.saturating_add(1);
            self.put_kept(Kept {
                last: number,
                ..self.kept
            });
            let change = Change {
                began: *now,
                ended: None,
            };
            self.put_change(number, Some(change));
            let hour = self.recent.iter().map(|(_, h)| *h);
            let may = |h: &RecordHash| self.listed.get(h).is_some_and(Loss::may_be_taken);
            let hour: Vec<RecordHash> = hour.filter(may).collect();
            for hash in hour {
                self.with_loss(hash, |l| l.change = Some(number));
            }
        }
        self.forget_empty_changes();
    }

    /// Changes whose losses are all gone, or were moves after all.
    fn forget_empty_changes(&mut self) {
        let empty = self.changes.keys();
        let empty = empty.filter(|n| !self.members.contains_key(*n));
        for number in empty.copied().collect::<Vec<_>>() {
            self.put_change(number, None);
        }
    }

    /// What an hour has passed for, and whether the change that went on is over.
    fn pass_time(&mut self, now: &Moment, live: usize) {
        while let Some((_, hash)) = self.recent.first().copied() {
            let at = self.listed.get(&hash).map(|l| l.at);
            if !at.is_some_and(|at| now.hour_since(&at)) {
                break;
            }
            self.with_loss(hash, |l| l.recent = false);
        }
        while let Some((_, hash)) = self.fresh.first().copied() {
            let at = self.arrivals.get(&hash).map(|a| a.at);
            if !at.is_some_and(|at| now.hour_since(&at)) {
                break;
            }
            self.with_arrival(hash, |a| a.recent = false);
        }
        // An hour at least, or a folder whose one file comes and goes would have a
        // change each time.
        if let Some((number, change)) = self.open_change()
            && now.hour_since(&change.began)
            && !self.too_many(live)
        {
            let ended = Some(now.wall);
            self.put_change(number, Some(Change { ended, ..change }));
        }
    }

    /// The file of the loss `hash` is off the disk: its days run from here.
    fn leaves(&mut self, hash: RecordHash, now: &Moment) {
        self.with_loss(hash, |l| {
            l.on_disk = false;
            l.at.day = now.day;
        });
    }

    /// Counts the time that passed, and drops what has had its own. Returns the
    /// chunks that no loss names any more.
    /// `whole` as [`Self::changed`] takes it; `on_disk` says whether a version's
    /// file is.
    pub(crate) fn tick(
        &mut self,
        (wall, now): (u64, Instant),
        live: usize,
        whole: impl Fn(&RecordHash) -> bool,
        on_disk: impl Fn(&RecordHash) -> bool,
    ) -> Vec<CipherHash> {
        self.ticked = true;
        let mut now = self.now(wall, now);
        self.count_day(&mut now, false);
        self.pass_time(&now, live);
        // Seen to come by no one: a crash lost it.
        let late = self.arrivals.iter();
        let late = late.filter(|(h, a)| !a.recent && !a.whole && whole(h));
        for hash in late.map(|(h, _)| *h).collect::<Vec<_>>() {
            self.with_arrival(hash, |a| a.is_whole(a.at.wall));
        }
        let arrivals = self.arrivals.iter();
        let known = |a: &Arrival| !a.recent && a.whole && a.since.old_at(now.wall);
        let known = arrivals.filter(|(_, a)| known(a)).map(|(h, _)| *h);
        for hash in known.collect::<Vec<_>>() {
            self.put_arrival(hash, None);
        }
        let left = self.listed.iter().filter(|(_, l)| l.on_disk);
        let left = left.filter(|(h, _)| !on_disk(h)).map(|(h, _)| *h);
        for hash in left.collect::<Vec<_>>() {
            self.leaves(hash, &now);
        }
        // One that went young, but whose file is still there now that it is old.
        let grown = self.listed.iter().filter(|(_, l)| {
            let old = l.since.old_at(now.wall);
            l.on_disk && !l.long && !l.counts() && old && l.excused.is_none() && !l.moved_here
        });
        for hash in grown.map(|(h, _)| *h).collect::<Vec<_>>() {
            self.with_loss(hash, |l| l.long = true);
        }
        let over = self.listed.iter().filter(|(_, l)| l.is_over(&now));
        let over = over.map(|(h, l)| (*h, l.content.chunks().clone()));
        let over: Vec<(RecordHash, Chunks)> = over.collect();
        let mut chunks = BTreeSet::new();
        for (hash, named) in over {
            self.put_loss(hash, None);
            chunks.extend(named.iter().copied());
        }
        self.forget_empty_changes();
        chunks.retain(|c| !self.names(c));
        chunks.into_iter().collect()
    }

    /// The losses listed, by record, for the views.
    pub(crate) fn list(&self) -> impl Iterator<Item = LossView> + '_ {
        self.listed.iter().map(|(hash, l)| LossView {
            record: *hash,
            by: l.by,
            deleted: l.deleted,
            lost_us: l.at.wall,
            counts: l.counts(),
            change: l.change,
            on_disk: l.on_disk,
        })
    }

    /// The large changes, by number.
    pub(crate) fn large(&self) -> impl Iterator<Item = LargeChange> + '_ {
        self.changes.iter().map(|(number, c)| LargeChange {
            number: *number,
            began_us: c.began.wall,
            ended_us: c.ended,
            versions: self.members.get(number).copied().unwrap_or(0),
        })
    }
}

impl Arrival {
    /// All its content is here.
    fn is_whole(&mut self, wall: u64) {
        self.whole = true;
        if self.since == Since::NotYet {
            self.since = Since::At(wall);
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
mod engine_tests;
