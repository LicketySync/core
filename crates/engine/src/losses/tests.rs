// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The rule of `protocol.md` 4.7 item 9, over a real index with one device's
//! writes: every commit is stored and read back, and every one is first made,
//! failed and undone, after which nothing may differ.

use licketysync_index::{Arrival as Accept, Change as Write, Index, Place, Put};
use licketysync_keys::chunk::PlainHash;
use licketysync_keys::{DeviceId, FolderId, Tier};
use licketysync_protocol::connection::NoteBudget;
use licketysync_protocol::record::{Chunk, Kind, Record};

use super::*;
use crate::runtime::Storage;
use crate::testkit::{FakeStorage, folder_key};

const MINUTE: u64 = 60;
const HOURS: u64 = 3_600;
const DAYS: u64 = 24 * HOURS;
/// Noon of some day.
const START: u64 = 20_000 * DAYS + 12 * HOURS;

struct Rig {
    index: Index,
    storage: FakeStorage,
    losses: Losses,
    /// Seconds of the wall clock, and of the one that only goes on.
    wall: u64,
    ran: u64,
    /// The chunks that are here.
    here: BTreeSet<CipherHash>,
    writes: u64,
    /// The losses were told of changes that the index did not make.
    told: bool,
}

fn chunk(content: u16) -> CipherHash {
    let mut hash = [7; 32];
    hash[..2].copy_from_slice(&content.to_be_bytes());
    CipherHash(hash)
}

fn plain(content: u16) -> PlainHash {
    let mut hash = [1; 32];
    hash[..2].copy_from_slice(&content.to_be_bytes());
    PlainHash(hash)
}

/// A version of `path`; `content` 0 is an empty file.
fn put(path: &str, content: u16) -> Put {
    let full = content != 0;
    let chunks = full.then(|| Chunk {
        cipher_hash: chunk(content),
        stored_len: 46,
    });
    Put {
        path: path.into(),
        kind: Kind::File,
        size: full.into(),
        mtime_ns: 0,
        mode: 0o644,
        chunks: chunks.into_iter().collect(),
        plain_hashes: full.then_some(plain(content)).into_iter().collect(),
        deleted: false,
    }
}

fn gone(path: &str) -> Write {
    Write::Put(Put {
        deleted: true,
        size: 0,
        ..put(path, 0)
    })
}

fn is(path: &str, content: u16) -> Write {
    Write::Put(put(path, content))
}

impl Rig {
    fn new() -> Self {
        Self::of(1)
    }

    /// One whose writer ID is all `writer`.
    fn of(writer: u8) -> Self {
        let mut fill = |b: &mut [u8]| b.fill(writer);
        let (index, _) = Index::create(folder_key(1, 1), &mut fill).unwrap();
        assert_eq!(index.key().tier(), Tier::Write);
        Self {
            index,
            storage: FakeStorage::default(),
            losses: Losses::default(),
            wall: START,
            ran: 0,
            here: BTreeSet::new(),
            writes: 0,
            told: false,
        }
    }

    fn folder(&self) -> FolderId {
        self.index.verifier().folder_id()
    }

    fn clock(&self) -> (u64, Instant) {
        (self.wall * 1_000_000, Instant::from_secs(self.ran))
    }

    /// Time passes, with the ticks that come in it.
    fn wait(&mut self, seconds: u64) {
        let mut left = seconds;
        while left > 0 {
            // Days go by the hour.
            let ticks = if left > 2 * DAYS { 6 } else { 1 };
            let step = left.min(ticks * TICK.as_secs());
            left -= step;
            self.wall += step;
            self.ran += step;
            if step >= TICK.as_secs() {
                self.tick();
            }
        }
    }

    fn tick(&mut self) -> Vec<CipherHash> {
        self.losses.due = true;
        let before = format!("{:?}", self.losses);
        self.tick_only();
        self.fail(&before);
        let freed = self.tick_only();
        self.commit();
        assert!(!self.losses.due);
        freed
    }

    fn tick_only(&mut self) -> Vec<CipherHash> {
        let clock = self.clock();
        let (index, here) = (&self.index, &self.here);
        let whole = |h: &RecordHash| {
            let v = index.file_version(h);
            v.is_some_and(|v| v.content.chunks().iter().all(|c| here.contains(c)))
        };
        self.losses
            .tick(clock, index.live_files(), whole, |h| index.is_base(h))
    }

    /// The commit fails once all is staged: nothing differs from `before`.
    fn fail(&mut self, before: &str) {
        let (folder, clock) = (self.folder(), self.clock());
        self.losses
            .stage(&mut self.storage, &folder, clock)
            .unwrap();
        self.storage.rollback();
        self.losses.undo();
        assert_eq!(format!("{:?}", self.losses), before, "undone");
    }

    fn commit(&mut self) {
        let (folder, clock) = (self.folder(), self.clock());
        if self
            .losses
            .stage(&mut self.storage, &folder, clock)
            .unwrap()
        {
            self.storage.commit().unwrap();
        }
        self.losses.keep();
        if self.told {
            return;
        }
        let read = Losses::load(&self.storage, &self.index, &self.here, clock).unwrap();
        assert_eq!(read.stray, Vec::<Vec<u8>>::new());
        let state = |l: &Losses| (l.listed.clone(), l.arrivals.clone(), l.changes.clone());
        // Whether an hour has passed is seen at the next change.
        let mut mine = Losses::default();
        let now = self.losses.now(clock.0, clock.1);
        for (h, l) in &self.losses.listed {
            let recent = !now.hour_since(&l.at);
            mine.set_loss(
                *h,
                Some(Loss {
                    recent,
                    ..l.clone()
                }),
            );
        }
        for (h, a) in &self.losses.arrivals {
            let recent = !now.hour_since(&a.at);
            let mut a = Arrival {
                recent,
                ..a.clone()
            };
            // An open takes what is here as having come with its record.
            if a.content.chunks().iter().all(|c| self.here.contains(c)) {
                a.is_whole(a.at.wall);
            }
            mine.set_arrival(*h, Some(a));
        }
        mine.changes.clone_from(&self.losses.changes);
        assert_eq!(state(&read), state(&mine));
        assert_eq!(derived(&read), derived(&mine));
        assert_eq!(
            (read.kept.days, read.kept.last),
            (self.losses.kept.days, self.losses.kept.last)
        );
    }

    /// The computer starts again after `seconds`.
    fn restart(&mut self, seconds: u64) {
        self.wall += seconds;
        // Another run's clock.
        self.ran = 5;
        self.losses = Losses::load(&self.storage, &self.index, &self.here, self.clock()).unwrap();
    }

    /// One commit with `writes`, whose content is all here.
    fn write(&mut self, writes: &[Write]) {
        for w in writes {
            if let Write::Put(p) | Write::Rename { to: p, .. } = w {
                self.here.extend(p.chunks.iter().map(|c| c.cipher_hash));
            }
        }
        self.write_only(writes);
    }

    /// The same, whatever is here.
    fn write_only(&mut self, writes: &[Write]) {
        let before = format!("{:?}", self.losses);
        let clock = self.clock();
        let writes: Vec<Write> = writes.iter().cloned().map(|w| self.timed(w)).collect();
        for fails in [true, false] {
            let mut txn = self.index.begin();
            let mut fill = |b: &mut [u8]| b.fill(9);
            txn.write(&writes, clock.0, &mut fill).unwrap();
            let changes = txn.file_changes();
            // What a book that was made before says of what goes.
            let known: BTreeMap<RecordHash, Vec<CipherHash>> = changes
                .gone
                .iter()
                .map(|g| (g.record.hash(), g.content.chunks().to_vec()))
                .collect();
            let here = &self.here;
            let whole = |h: &RecordHash| {
                known
                    .get(h)
                    .is_some_and(|c| c.iter().all(|c| here.contains(c)))
            };
            let live = txn.index().live_files();
            let stored = |c: &CipherHash| here.contains(c);
            let on_disk = |h: &RecordHash| txn.index().is_base(h);
            self.losses
                .changed(clock, live, changes, whole, stored, on_disk);
            if fails {
                drop(txn);
                self.fail(&before);
            } else {
                let (_, pending) = txn.finish();
                pending.commit();
            }
        }
        self.commit();
    }

    /// Every version has a time of its own.
    fn timed(&mut self, w: Write) -> Write {
        self.writes += 1;
        let mtime_ns = i64::try_from(self.writes).unwrap();
        match w {
            Write::Put(p) => Write::Put(Put { mtime_ns, ..p }),
            other => other,
        }
    }

    /// Everything that `from` holds, in one commit.
    fn take(&mut self, from: &Self) {
        self.here.extend(&from.here);
        let clock = self.clock();
        let mut txn = self.index.begin();
        let mut notes = NoteBudget::for_tests();
        for r in from.index.records() {
            let signed = from.index.signed(&r.hash).unwrap().clone();
            let record = Record::parse(signed, txn.index().verifier()).unwrap();
            let mut rng = |b: &mut [u8]| b.fill(9);
            let mut arrival = Accept {
                peer: DeviceId(*from.index.writer_id().unwrap().as_bytes()),
                notes: &mut notes,
                clock_us: clock.0,
                rng: &mut rng,
            };
            txn.accept(record, &mut arrival).unwrap();
        }
        let live = txn.index().live_files();
        let changes = txn.file_changes();
        let stored = |c: &CipherHash| self.here.contains(c);
        let on_disk = |h: &RecordHash| txn.index().is_base(h);
        self.losses
            .changed(clock, live, changes, |_| true, stored, on_disk);
        let (_, pending) = txn.finish();
        pending.commit();
        self.commit();
    }

    /// The next write covers every version that `path` has.
    fn see_all(&mut self, path: &str) {
        let heads = self.index.path(path).unwrap().heads;
        let hashes: Vec<RecordHash> = heads.iter().map(|h| h.hash).collect();
        let mut txn = self.index.begin();
        for (i, hash) in hashes.into_iter().enumerate() {
            let place = match i {
                0 => Place::Path,
                _ => Place::Copy(format!("{path} {i}")),
            };
            txn.set_base(path, place, Some(hash)).unwrap();
        }
        txn.finish().1.commit();
    }

    /// The one version of `path` is what the disk has there.
    fn put_on_disk(&mut self, path: &str) {
        let heads = self.index.path(path).unwrap().heads;
        assert_eq!(heads.len(), 1);
        let hash = heads[0].hash;
        let mut txn = self.index.begin();
        txn.set_base(path, Place::Path, Some(hash)).unwrap();
        txn.finish().1.commit();
    }

    /// Another device replaces `path`, which the disk here has, with the content `n`.
    fn replaced_elsewhere(&mut self, path: &str, n: u16) {
        self.put_on_disk(path);
        let mut other = Self::of(2);
        other.take(self);
        other.see_all(path);
        other.write(&[is(path, n)]);
        self.take(&other);
        assert_eq!(self.index.path(path).unwrap().heads.len(), 1);
    }

    /// The losses are told of `changes` that the index did not make.
    fn tell(&mut self, changes: FileChanges) {
        let (clock, live) = (self.clock(), self.index.live_files());
        self.losses
            .changed(clock, live, changes, |_| true, |_| true, |_| false);
        self.told = true;
        self.commit();
    }

    /// `n` files with content of their own, here for long.
    fn with_files(n: u16) -> Self {
        let mut rig = Self::new();
        rig.fill(1..=n);
        rig.wait(2 * HOURS);
        rig
    }

    fn fill(&mut self, range: core::ops::RangeInclusive<u16>) {
        let writes: Vec<Write> = range.map(|n| is(&format!("f{n}"), n)).collect();
        self.write(&writes);
    }

    fn delete(&mut self, range: core::ops::RangeInclusive<u16>) {
        let writes: Vec<Write> = range.map(|n| gone(&format!("f{n}"))).collect();
        self.write(&writes);
    }

    /// The record of a loss, as stored.
    fn losses_record(&self, record: &RecordHash) -> SignedRecord {
        let row = self
            .storage
            .get(&crate::store::lost_key(&self.folder(), record));
        SignedRecord::from_bytes(&row.unwrap().unwrap()).unwrap()
    }

    /// The losses of the content `n`, the first first.
    fn lost(&self, n: u16) -> Vec<LossView> {
        let with = self.losses.listed.iter();
        let with = with.filter(|(_, l)| l.content.chunks().contains(&chunk(n)));
        let with: BTreeSet<RecordHash> = with.map(|(h, _)| *h).collect();
        let mut out: Vec<LossView> = self.losses.list().collect();
        out.retain(|l| with.contains(&l.record));
        out.sort_by_key(|l| l.lost_us);
        out
    }

    /// How many are listed, how many of them count, and how many large changes
    /// took in.
    fn counts(&self) -> (usize, usize, usize) {
        let all: Vec<LossView> = self.losses.list().collect();
        let counts = all.iter().filter(|l| l.counts).count();
        let taken = all.iter().filter(|l| l.change.is_some()).count();
        (all.len(), counts, taken)
    }

    fn large(&self) -> Vec<LargeChange> {
        self.losses.large().collect()
    }
}

fn derived(l: &Losses) -> String {
    let sets = (
        &l.named,
        &l.by_content,
        &l.taken,
        &l.members,
        &l.counted,
        &l.waiting,
    );
    let recent = (&l.recent, &l.unexcused, &l.returning, &l.excusing);
    format!("{sets:?}{recent:?}{:?}{:?}", l.fresh, l.unused)
}

#[test]
fn a_change_is_large_past_a_fifth_of_ten_files_or_more_and_past_a_thousand() {
    for (counted, live, large) in [
        (2, 8, false),
        (3, 7, true),
        (8, 1, false),
        (3, 8, false),
        (4, 7, true),
        (20, 80, false),
        (21, 79, true),
        (1_000, 4_000, false),
        (1_001, 3_999, true),
        (1_000, 100_000, false),
        (1_001, 100_000, true),
        (0, 0, false),
    ] {
        assert_eq!(is_large(counted, live, 0), large, "{counted} of {live}");
    }
    // Files still to come are no part of what is here, but make no folder small.
    for (counted, live, waiting, large) in [
        (5, 515, 500, true),
        (4, 516, 500, false),
        (9, 1, 1, true),
        (2, 8, 8, true),
        (1, 8, 8, false),
    ] {
        assert_eq!(
            is_large(counted, live, waiting),
            large,
            "{counted} of {live}"
        );
    }
}

#[test]
fn a_file_deleted_and_one_overwritten_are_listed_and_keep_their_chunks() {
    let mut rig = Rig::with_files(20);
    rig.write(&[gone("f1"), is("f2", 200)]);
    let (one, two) = (rig.lost(1)[0], rig.lost(2)[0]);
    assert!(one.deleted && one.counts && one.by.is_some());
    assert!(!two.deleted && two.counts);
    assert_eq!(one.lost_us, rig.clock().0);
    assert!(rig.losses.names(&chunk(1)) && rig.losses.names(&chunk(2)));
    assert!(!rig.losses.names(&chunk(200)));
    assert_eq!(rig.counts(), (2, 2, 0));
    assert_eq!(rig.large(), []);
}

#[test]
fn what_counts_is_kept_thirty_days_and_all_else_an_hour() {
    let mut rig = Rig::with_files(20);
    rig.write(&[is("new", 100)]);
    rig.wait(30 * MINUTE);
    rig.write(&[gone("f1"), gone("new")]);
    assert_eq!(rig.counts(), (2, 1, 0), "one was here for half an hour");
    rig.wait(50 * MINUTE);
    assert_eq!(rig.counts().0, 2);
    rig.wait(20 * MINUTE);
    assert_eq!(rig.counts(), (1, 1, 0));
    assert!(!rig.losses.names(&chunk(100)));
    rig.wait(30 * DAYS - 2 * HOURS);
    assert_eq!(rig.counts().0, 1, "not thirty days yet");
    rig.wait(DAYS + 2 * HOURS);
    assert_eq!(rig.counts().0, 0);
    assert!(rig.losses.named.is_empty());
    assert!(!rig.losses.has_any());
}

#[test]
fn what_is_over_says_which_chunks_nothing_else_keeps() {
    let mut rig = Rig::with_files(3);
    rig.fill(4..=30);
    rig.write(&[is("x", 90), is("y", 91)]);
    rig.write(&[gone("x"), gone("y"), gone("f1")]);
    rig.write(&[is("x", 90)]);
    rig.write(&[gone("x")]);
    rig.ran += HOURS;
    rig.wall += HOURS;
    let mut freed = rig.tick();
    freed.sort_unstable();
    assert_eq!(freed, [chunk(90), chunk(91)]);
}

#[test]
fn a_fifth_of_the_files_within_an_hour_is_one_large_change_with_all_it_took() {
    let mut rig = Rig::with_files(100);
    rig.write(&[is("young", 500), is("empty", 0)]);
    rig.write(&[gone("young"), gone("empty")]);
    rig.delete(1..=10);
    rig.wait(30 * MINUTE);
    rig.delete(11..=20);
    assert!(rig.large().is_empty(), "20 of 100 is no more than a fifth");
    rig.delete(21..=21);
    let large = rig.large();
    assert_eq!(large.len(), 1);
    assert_eq!((large[0].number, large[0].versions), (1, 23));
    assert_eq!(large[0].began_us, rig.clock().0);
    assert_eq!(large[0].ended_us, None);
    assert_eq!(
        rig.counts(),
        (23, 21, 23),
        "what does not count is in it too"
    );
    // It goes on, and takes in what comes.
    rig.delete(22..=30);
    assert_eq!(rig.large()[0].versions, 32);
    // Its losses are kept, the young one's too.
    rig.wait(30 * DAYS - 2 * HOURS);
    assert_eq!(rig.counts().0, 32);
    assert!(rig.large()[0].ended_us.is_some());
    rig.wait(2 * DAYS);
    assert_eq!(rig.counts().0, 0);
    assert!(rig.large().is_empty(), "and it goes with the last of them");
}

#[test]
fn losses_spread_over_more_than_an_hour_are_no_large_change() {
    let mut rig = Rig::with_files(100);
    for n in 1..=6 {
        rig.delete(5 * n - 4..=5 * n);
        rig.wait(40 * MINUTE);
    }
    assert!(rig.large().is_empty(), "never more than ten of eighty");
    assert_eq!(rig.counts(), (30, 30, 0));
}

#[test]
fn a_large_change_ends_and_the_next_is_another() {
    let mut rig = Rig::with_files(100);
    rig.delete(1..=30);
    rig.wait(2 * HOURS);
    let ended = rig.large()[0].ended_us;
    assert!(ended.is_some_and(|t| t <= rig.clock().0));
    rig.delete(31..=31);
    assert_eq!(rig.large().len(), 1);
    assert_eq!(rig.lost(31)[0].change, None, "one file is no part of it");
    rig.delete(32..=60);
    let large = rig.large();
    assert_eq!(
        (large.len(), large[1].number, large[1].versions),
        (2, 2, 30)
    );
    assert_eq!(rig.lost(31)[0].change, Some(2), "of the same hour");
}

#[test]
fn a_change_that_no_tick_saw_end_takes_in_nothing_after_its_hour() {
    let mut rig = Rig::with_files(100);
    rig.delete(1..=30);
    rig.wall += 2 * HOURS;
    rig.ran += 2 * HOURS;
    rig.delete(31..=31);
    assert_eq!(rig.lost(31)[0].change, None);
}

#[test]
fn a_later_loss_at_a_path_the_change_took_is_not_taken() {
    let mut rig = Rig::with_files(100);
    rig.delete(1..=30);
    rig.write(&[is("f1", 600)]);
    rig.write(&[is("f1", 601)]);
    assert_eq!(rig.lost(1)[0].change, Some(1));
    assert_eq!(rig.lost(600)[0].change, None, "only the first at a path");
}

#[test]
fn a_folder_of_a_few_files_that_is_emptied_is_a_large_change_and_else_is_not() {
    let mut rig = Rig::with_files(4);
    rig.delete(1..=3);
    assert_eq!(rig.large(), []);
    rig.delete(4..=4);
    assert_eq!(rig.large()[0].versions, 4);
    // Even when nothing of it was here for an hour.
    let mut young = Rig::new();
    young.fill(1..=2);
    young.delete(1..=2);
    assert_eq!((young.counts(), young.large().len()), ((2, 0, 2), 1));
}

#[test]
fn a_file_moved_loses_nothing_whichever_half_comes_first() {
    for split in 0..3 {
        let mut rig = Rig::with_files(20);
        match split {
            0 => rig.write(&[gone("f1"), is("moved", 1)]),
            1 => {
                rig.write(&[gone("f1")]);
                assert_eq!(rig.counts().1, 1);
                rig.wait(50 * MINUTE);
                rig.write(&[is("moved", 1)]);
            }
            _ => {
                rig.write(&[is("moved", 1)]);
                rig.wait(50 * MINUTE);
                rig.write(&[gone("f1")]);
            }
        }
        assert_eq!(rig.counts(), (1, 0, 0), "listed for its hour, {split}");
        rig.wait(3 * HOURS);
        assert_eq!(rig.counts().0, 0);
        // It has the age of the file it was.
        rig.write(&[gone("moved")]);
        assert_eq!(rig.counts(), (1, 1, 0), "{split}");
    }
}

#[test]
fn a_moved_file_deleted_soon_after_counts_once_for_its_old_path() {
    for split in [false, true] {
        let mut rig = Rig::with_files(20);
        rig.write(&[gone("f1"), is("moved", 1)]);
        rig.wait(10 * MINUTE);
        if split {
            rig.restart(MINUTE);
        }
        rig.write(&[gone("moved")]);
        let lost = rig.lost(1);
        assert_eq!(lost.len(), 2);
        assert_eq!((lost[0].counts, lost[1].counts), (true, false));
        assert!(lost[0].lost_us < lost[1].lost_us, "from when it went");
    }
}

#[test]
fn a_moved_file_deleted_after_its_hour_counts_with_its_old_age() {
    let mut rig = Rig::with_files(20);
    rig.write(&[gone("f1"), is("moved", 1)]);
    rig.wait(61 * MINUTE);
    rig.write(&[gone("moved")]);
    let lost = rig.lost(1);
    assert_eq!(lost.last().map(|l| l.counts), Some(true));
}

#[test]
fn a_folder_moved_twice_or_there_and_back_is_no_large_change() {
    let paths =
        |dir: &str| -> Vec<Write> { (1..=50).map(|n| is(&format!("{dir}{n}"), n)).collect() };
    let deletes =
        |dir: &str| -> Vec<Write> { (1..=50).map(|n| gone(&format!("{dir}{n}"))).collect() };
    for (second, back) in [("g", false), ("f", true)] {
        for first_the_new in [false, true] {
            let mut rig = Rig::with_files(60);
            let mut both = deletes("f");
            both.extend(paths("m"));
            rig.write(&both);
            assert_eq!(rig.large(), []);
            rig.wait(10 * MINUTE);
            let (a, b) = (paths(second), deletes("m"));
            let steps = if first_the_new { [a, b] } else { [b, a] };
            for step in &steps {
                rig.write(step);
                rig.wait(MINUTE);
            }
            let case = format!("back {back}, the new first {first_the_new}");
            assert!(rig.large().is_empty(), "{case}: {:?}", rig.large());
            assert_eq!(rig.counts().1, 0, "{case}");
        }
    }
}

#[test]
fn one_arrival_excuses_one_loss_and_an_empty_file_none() {
    let mut rig = Rig::with_files(20);
    rig.write(&[is("same", 1)]);
    rig.write(&[is("empty", 0)]);
    rig.wait(2 * HOURS);
    rig.write(&[
        gone("f1"),
        gone("same"),
        gone("empty"),
        is("new", 1),
        is("e", 0),
    ]);
    let lost = rig.lost(1);
    assert_eq!(lost.iter().filter(|l| l.counts).count(), 1);
    assert_eq!(rig.counts(), (3, 1, 0));
}

#[test]
fn a_copy_older_than_an_hour_excuses_nothing() {
    let mut rig = Rig::with_files(20);
    rig.write(&[is("copy", 1)]);
    rig.wait(61 * MINUTE);
    rig.write(&[gone("f1")]);
    assert_eq!(rig.counts().1, 1);
    rig.wait(61 * MINUTE);
    rig.write(&[is("later", 1)]);
    assert_eq!(rig.counts().1, 1);
}

#[test]
fn a_new_time_of_the_same_content_is_no_loss_and_keeps_its_age() {
    let mut rig = Rig::with_files(20);
    rig.write(&[is("f1", 1)]);
    assert_eq!(rig.counts().0, 0);
    rig.write(&[gone("f1")]);
    assert_eq!(rig.counts(), (1, 1, 0), "here for long");
    // One that came just now stays as young, and excuses once.
    rig.write(&[is("n", 300)]);
    rig.write(&[is("n", 300)]);
    rig.write(&[gone("n")]);
    assert!(!rig.lost(300)[0].counts);
    rig.write(&[gone("f2"), is("m", 2)]);
    rig.write(&[is("m", 2)]);
    rig.wait(MINUTE);
    rig.write(&[gone("m")]);
    assert_eq!(rig.lost(2).iter().filter(|l| l.counts).count(), 1);
    assert!(!rig.lost(2)[1].counts, "it had moved there");
}

#[test]
fn both_sides_of_a_conflict_made_one_leave_the_age_of_the_older() {
    let mut a = Rig::with_files(1);
    let mut b = Rig::of(2);
    b.write(&[is("f1", 1)]);
    a.take(&b);
    assert_eq!(a.index.path("f1").unwrap().heads.len(), 2);
    // What is on the disk is written over with every version of its content.
    let on_disk = a.index.path("f1").unwrap().heads[0].hash;
    let mut txn = a.index.begin();
    txn.set_base("f1", Place::Path, Some(on_disk)).unwrap();
    txn.finish().1.commit();
    a.write(&[is("f1", 1)]);
    assert_eq!(a.index.path("f1").unwrap().heads.len(), 1);
    assert_eq!(a.counts().0, 0);
    a.write(&[gone("f1")]);
    assert!(a.lost(1)[0].counts);
}

#[test]
fn a_file_put_back_is_as_old_as_it_was_and_what_it_replaced_is_kept_as_long() {
    let mut rig = Rig::with_files(20);
    rig.write(&[is("f1", 700)]);
    rig.write(&[is("f1", 1)]);
    let over = rig.lost(700)[0];
    assert!(!over.counts);
    rig.wait(5 * DAYS);
    assert_eq!(rig.lost(700).len(), 1, "kept, though it does not count");
    rig.write(&[gone("f1")]);
    let lost = rig.lost(1);
    assert_eq!(lost.len(), 1, "in the place of the first");
    assert!(lost[0].counts && lost[0].lost_us == rig.clock().0);
    rig.wait(31 * DAYS);
    assert_eq!(rig.counts().0, 0);
}

/// The files of `range`, each with content of its own, `over` more than its number.
fn all(range: core::ops::RangeInclusive<u16>, over: u16) -> Vec<Write> {
    range.map(|n| is(&format!("f{n}"), n + over)).collect()
}

#[test]
fn files_put_back_and_spoiled_again_are_kept_again_and_told() {
    let mut rig = Rig::with_files(20);
    let last = |rig: &Rig| rig.large().last().unwrap().number;
    for round in 1..=3 {
        rig.write(&all(1..=8, 700));
        assert_eq!(last(&rig), 2 * round - 1, "spoiled");
        rig.wait(20 * DAYS);
        for n in 1..=8 {
            assert!(rig.lost(n).iter().any(|l| l.counts), "{round}: {n}");
        }
        rig.write(&all(1..=8, 0));
        assert_eq!(last(&rig), 2 * round, "that is one more");
        rig.wait(2 * HOURS);
    }
}

/// Junk that was in the folder before, beside the files or where they moved to,
/// is written over them (TM-35).
#[test]
fn files_overwritten_with_junk_that_was_there_before_are_a_large_change() {
    let junk =
        |over: u16| -> Vec<Write> { (1..=8).map(|n| is(&format!("g{n}"), n + over)).collect() };
    let gone_f = || (1..=8).map(|n| gone(&format!("f{n}"))).collect::<Vec<_>>();
    // The files move over the junk, both halves at once or one an hour's part later.
    for split in 0..3 {
        let mut rig = Rig::with_files(20);
        rig.write(&junk(700));
        rig.wait(2 * HOURS);
        let halves = match split {
            0 => vec![[junk(0), gone_f()].concat()],
            1 => vec![junk(0), gone_f()],
            _ => vec![gone_f(), junk(0)],
        };
        for half in halves {
            rig.write(&half);
            rig.wait(30 * MINUTE);
        }
        rig.wait(2 * HOURS);
        let told = rig.large().len();
        rig.write(&junk(700));
        assert_eq!(rig.large().len(), told + 1, "{split}");
        assert!((1..=8).all(|n| rig.lost(n).iter().any(|l| l.counts)));
    }
    // It lies beside each file until a version of the file covers both.
    let mut rig = Rig::with_files(20);
    let mut other = Rig::of(2);
    other.write(&all(1..=8, 700));
    rig.take(&other);
    rig.wait(2 * HOURS);
    (1..=8).for_each(|n| rig.see_all(&format!("f{n}")));
    rig.write(&all(1..=8, 0));
    assert!(
        (1..=8).all(|n| rig.lost(700 + n)[0].counts),
        "the junk went"
    );
    assert_eq!(rig.large().len(), 1);
    rig.wait(2 * HOURS);
    rig.write(&all(1..=8, 700));
    assert_eq!(rig.large().len(), 2);
}

/// A copy that was here for less than an hour does not count in the place of the
/// file that excused it, whose own loss must then (TM-35).
#[test]
fn a_young_copy_deleted_first_does_not_hide_the_file() {
    let mut rig = Rig::with_files(20);
    // The file is no older than its arrival, or it is one that was put back.
    for (put_back, content) in [(false, 300), (true, 1)] {
        if put_back {
            rig.write(&[gone("f1")]);
            rig.wait(2 * HOURS);
        }
        let path = if put_back { "f1" } else { "q" };
        rig.write(&[is(path, content)]);
        rig.wait(10 * MINUTE);
        rig.write(&[is("r", content)]);
        rig.wait(48 * MINUTE);
        rig.write(&[gone("r")]);
        rig.wait(if put_back { MINUTE } else { 31 * MINUTE });
        rig.write(&[gone(path)]);
        let last = *rig.lost(content).last().unwrap();
        assert!(last.counts, "{put_back}");
        rig.wait(3 * HOURS);
        assert!(rig.lost(content).contains(&last));
    }
}

/// A record that was lost is sent again, by whoever kept it, and lost again in a
/// way that alone would keep it an hour (TM-35).
#[test]
fn a_loss_listed_twice_is_kept_no_shorter_and_stays_in_its_large_change() {
    for deleted in [1, 30] {
        let mut rig = Rig::with_files(100);
        rig.write(&[is("copy", 1)]);
        rig.wait(2 * HOURS);
        let version = |rig: &Rig| {
            let hash = rig.index.path("f1").unwrap().heads[0].hash;
            rig.index.file_version(&hash).unwrap()
        };
        let came = version(&rig);
        rig.delete(1..=deleted);
        let first = rig.lost(1)[0];
        assert_eq!(first.change.is_some(), deleted == 30);
        rig.wait(20 * DAYS);
        // It comes, takes the place of a file with its content, and goes.
        let sent = |came: &Came| FileChanges {
            came: vec![came.clone()],
            gone: vec![],
        };
        rig.tell(sent(&came));
        rig.write(&[gone("copy")]);
        assert!(!rig.lost(1).last().unwrap().counts, "it moved");
        let went = Gone {
            record: rig.losses_record(&first.record),
            tag: came.tag,
            content: came.content.clone(),
            on_disk: false,
            by: None,
            deleted: true,
            same: None,
        };
        rig.tell(FileChanges {
            came: vec![],
            gone: vec![went],
        });
        rig.told = false;
        // And a new copy excuses it.
        rig.write(&[is("copy", 1)]);
        rig.wait(20 * DAYS);
        let lost = rig.lost(1);
        let now = lost.iter().find(|l| l.record == first.record).unwrap();
        assert_eq!(now.change, first.change);
        assert!(now.lost_us > first.lost_us, "kept from then on");
        rig.wait(12 * DAYS);
        assert!(rig.lost(1).iter().all(|l| l.record != first.record));
    }
}

/// A version with the chunks of another and plaintext hashes they do not have
/// takes nothing of it off the list, wherever it comes (TM-35).
#[test]
fn a_false_copy_of_a_file_hides_no_loss() {
    let forged = |path: &str| {
        let plain_hashes = vec![PlainHash([66; 32])];
        Write::Put(Put {
            plain_hashes,
            ..put(path, 1)
        })
    };
    // In its place, beside a deletion before and after it, and as a file put back.
    let mut rig = Rig::with_files(20);
    rig.write(&[forged("f1")]);
    assert_eq!(rig.counts(), (1, 1, 0));
    for new_first in [false, true] {
        let mut rig = Rig::with_files(20);
        let steps = [forged("moved"), gone("f1")];
        let order = if new_first { [0, 1] } else { [1, 0] };
        for i in order {
            rig.write(&steps[i..=i]);
        }
        assert_eq!(rig.counts(), (1, 1, 0));
    }
    let mut rig = Rig::with_files(20);
    rig.write(&[is("f1", 700)]);
    rig.wait(2 * HOURS);
    rig.write(&[forged("f1")]);
    assert!(rig.lost(700)[0].counts, "it puts nothing back");
}

#[test]
fn a_version_that_never_came_is_no_loss() {
    let mut rig = Rig::with_files(20);
    rig.write_only(&[is("f1", 800)]);
    assert_eq!(rig.counts().0, 1);
    rig.write_only(&[is("f1", 801)]);
    assert_eq!(rig.counts().0, 1, "nothing of 800 was here");
}

#[test]
fn content_counts_from_when_all_of_it_came() {
    let mut rig = Rig::with_files(20);
    rig.write_only(&[is("late", 800)]);
    let hash = rig.losses.arrivals.keys().copied().collect::<Vec<_>>();
    rig.wait(2 * HOURS);
    assert_eq!(rig.losses.arrivals.len(), 1, "it is waited for");
    rig.here.insert(chunk(800));
    rig.losses.filled(&hash[0], rig.clock().0);
    rig.wait(30 * MINUTE);
    rig.write(&[gone("late")]);
    assert!(!rig.lost(800)[0].counts);
    // The same, but the program ended before it could note that.
    let mut rig = Rig::with_files(20);
    rig.write_only(&[is("late", 800)]);
    rig.wait(2 * HOURS);
    rig.here.insert(chunk(800));
    rig.restart(MINUTE);
    rig.tick();
    rig.write(&[gone("late")]);
    assert!(rig.lost(800)[0].counts, "since its record came, at most");
}

#[test]
fn an_hour_passes_only_with_the_clock_and_with_time_that_ran() {
    // The clock is set a year on: nothing ran.
    let mut rig = Rig::with_files(100);
    rig.write(&[is("young", 900)]);
    rig.write(&[gone("young")]);
    rig.delete(1..=1);
    rig.wall += 365 * DAYS;
    rig.tick();
    assert_eq!(rig.counts().0, 2);
    // It runs, but the clock stands still.
    let mut rig = Rig::with_files(100);
    rig.write(&[is("young", 900)]);
    rig.write(&[gone("young")]);
    rig.ran += 5 * HOURS;
    rig.tick();
    assert_eq!(rig.counts().0, 1);
    // Set back, it is not waited for.
    rig.wall -= 3 * DAYS;
    rig.tick();
    assert_eq!(rig.counts().0, 0);
}

#[test]
fn a_day_counts_only_with_an_hour_that_ran() {
    let mut rig = Rig::with_files(20);
    rig.delete(1..=1);
    for _ in 0..100 {
        rig.wall += DAYS;
        rig.ran += 10 * MINUTE;
        rig.tick();
    }
    // 1 000 minutes: at most sixteen days.
    assert_eq!(rig.counts().0, 1);
    for _ in 0..40 {
        rig.wall += DAYS;
        rig.ran += HOURS;
        rig.tick();
    }
    assert_eq!(rig.counts().0, 0);
}

#[test]
fn starting_again_every_day_still_ends_a_keep_and_never_before_thirty_days() {
    let mut rig = Rig::with_files(20);
    rig.delete(1..=1);
    for day in 1..=40 {
        rig.restart(22 * HOURS);
        rig.wait(2 * HOURS);
        if day <= 30 {
            assert_eq!(rig.counts().0, 1, "day {day}");
        }
    }
    assert_eq!(rig.counts().0, 0);
}

#[test]
fn a_loss_whose_state_is_damaged_starts_over_and_one_without_its_record_goes() {
    let mut rig = Rig::with_files(20);
    rig.delete(1..=2);
    rig.wait(20 * DAYS);
    let folder = rig.folder();
    let (one, two) = (rig.lost(1)[0].record, rig.lost(2)[0].record);
    let state = crate::store::key_of(crate::store::LOSSES, &folder, one.as_bytes());
    rig.storage.flip(&state);
    let envelope = crate::store::lost_key(&folder, &two);
    rig.storage.committed.insert(envelope.clone(), vec![1, 2]);
    rig.restart(MINUTE);
    let lost = rig.lost(1);
    assert_eq!(lost[0].lost_us, rig.clock().0);
    assert!(lost[0].counts && lost[0].on_disk, "the next tick looks");
    assert_eq!(rig.lost(2), []);
    rig.tick();
    assert!(!rig.storage.committed.contains_key(&envelope));
    rig.wait(20 * DAYS);
    assert_eq!(rig.counts().0, 1);
    // Starting again does not start the keep again.
    rig.restart(MINUTE);
    assert_eq!(rig.lost(1)[0].lost_us, lost[0].lost_us);
    rig.wait(12 * DAYS);
    assert_eq!(rig.counts().0, 0);
}

#[test]
fn a_change_whose_row_is_lost_is_over_and_its_number_is_not_used_again() {
    let mut rig = Rig::with_files(100);
    rig.delete(1..=30);
    let folder = rig.folder();
    let number = 1u64.to_be_bytes();
    let row = crate::store::key_of(crate::store::LARGE, &folder, &number);
    assert!(rig.storage.committed.remove(&row).is_some());
    rig.storage
        .committed
        .remove(&crate::store::ran_key(&folder));
    rig.restart(MINUTE);
    assert_eq!(rig.large().len(), 1);
    assert!(rig.large()[0].ended_us.is_some());
    rig.delete(31..=31);
    assert_eq!(rig.large()[1].number, 2);
}

/// Two bytes less or more, or one that differs: each row is then as if it were not
/// there, and what is left keeps more.
#[test]
fn a_damaged_row_reads_as_none_and_is_mended() {
    let mut rig = Rig::with_files(100);
    rig.delete(1..=30);
    rig.write(&[gone("f31"), is("m", 31), is("f32", 1)]);
    rig.wait(2 * MINUTE);
    let folder = rig.folder();
    let damage = |row: &[u8]| {
        let half = &row[..row.len() / 2];
        let twice = |half: &[u8]| [half, half].concat();
        let mut all: Vec<Vec<u8>> = (0..half.len()).map(|len| twice(&half[..len])).collect();
        all.push(twice(&[half, &[0]].concat()));
        for at in 0..row.len() {
            let mut other = row.to_vec();
            other[at] ^= 1;
            all.push(other);
        }
        all.push(row[..row.len() - 1].to_vec());
        all
    };
    let load = |rig: &Rig, key: &[u8], row: Vec<u8>| {
        let mut storage = rig.storage.clone();
        storage.committed.insert(key.to_vec(), row);
        let read = Losses::load(&storage, &rig.index, &rig.here, rig.clock()).unwrap();
        assert!(read.due, "it is mended");
        read
    };
    let row_of = |rig: &Rig, kind, id: &[u8]| {
        let key = crate::store::key_of(kind, &folder, id);
        (key.clone(), rig.storage.committed[&key].clone())
    };
    let loss = rig.lost(31)[0].record;
    let (key, row) = row_of(&rig, crate::store::LOSSES, loss.as_bytes());
    for row in damage(&row) {
        let read = load(&rig, &key, row);
        let l = &read.listed[&loss];
        assert!(l.counts() && l.recent && l.at.wall == rig.clock().0);
        assert_eq!(read.listed.len(), rig.losses.listed.len());
    }
    let arrival = *rig.losses.arrivals.keys().next().unwrap();
    let (key, row) = row_of(&rig, crate::store::CAME, arrival.as_bytes());
    for row in damage(&row) {
        let read = load(&rig, &key, row);
        assert!(!read.arrivals.contains_key(&arrival));
        assert_eq!(read.stray, std::slice::from_ref(&key));
    }
    let (key, row) = row_of(&rig, crate::store::LARGE, &1u64.to_be_bytes());
    for row in damage(&row) {
        let read = load(&rig, &key, row);
        assert!(read.changes[&1].ended.is_some());
        assert_eq!(read.members, rig.losses.members);
    }
}

#[test]
fn a_file_that_goes_back_and_forth_is_listed_once_for_each_content_and_kept_from_the_last() {
    // Two contents, one of them empty, and one that comes and goes.
    for (one, two) in [(1, 700), (1, 0)] {
        let mut rig = Rig::with_files(20);
        for n in 0..100 {
            rig.write(&[is("f1", if n % 2 == 0 { two } else { one })]);
            rig.wait(MINUTE);
            assert!(rig.counts().0 <= 2, "{n}");
        }
        let last = rig.lost(1)[0];
        assert!(last.counts && last.lost_us > rig.clock().0 - 3 * MINUTE * 1_000_000);
        rig.wait(30 * DAYS - HOURS);
        assert_eq!(rig.counts().0, 2, "both");
        rig.wait(2 * DAYS);
        assert_eq!(rig.counts().0, 0);
    }
}

/// So does the only file of a folder, whose every loss empties it.
#[test]
fn a_folder_whose_only_file_comes_and_goes_has_one_large_change_an_hour() {
    let mut rig = Rig::new();
    for _ in 0..50 {
        rig.write(&[is("tmp", 5)]);
        rig.wait(MINUTE);
        rig.write(&[gone("tmp")]);
        rig.wait(MINUTE);
    }
    assert_eq!(rig.large().len(), 2);
    assert!(rig.counts().0 <= 3, "{:?}", rig.counts());
}

#[test]
fn a_loss_that_a_large_change_took_stays_beside_a_later_one_of_the_same_content() {
    let mut rig = Rig::with_files(20);
    rig.delete(1..=8);
    rig.wait(2 * HOURS);
    for _ in 0..3 {
        rig.write(&[is("f1", 1)]);
        rig.wait(2 * HOURS);
        rig.write(&[gone("f1")]);
    }
    let lost = rig.lost(1);
    assert_eq!((lost[0].change, lost[1].change), (Some(1), None));
    assert_eq!(lost.len(), 2);
}

#[test]
fn versions_nobody_has_and_several_at_one_path_do_not_raise_the_number_of_files() {
    // Records of content that never comes.
    let mut rig = Rig::with_files(20);
    let junk: Vec<Write> = (0..500).map(|n| is(&format!("j{n}"), 1_000 + n)).collect();
    rig.write_only(&junk);
    rig.delete(1..=5);
    assert_eq!(rig.large().len(), 1, "five of twenty");
    // The same beside every file of a small folder.
    let mut rig = Rig::with_files(10);
    let mut other = Rig::of(2);
    other.write(&all(1..=10, 900));
    other.here.clear();
    rig.take(&other);
    assert_eq!(rig.losses.waiting.len(), 10);
    rig.delete(1..=9);
    assert_eq!(rig.large().len(), 1, "nine of ten");
    // What several devices each had.
    let mut rig = Rig::with_files(100);
    for d in 2..=5 {
        let mut other = Rig::of(d);
        other.fill(1..=100);
        rig.take(&other);
    }
    rig.wait(2 * HOURS);
    (1..=21).for_each(|n| rig.see_all(&format!("f{n}")));
    rig.delete(1..=20);
    assert_eq!(rig.large(), []);
    rig.delete(21..=21);
    assert_eq!(rig.large().len(), 1);
    // A folder whose file changes is not empty until the new content comes.
    let mut rig = Rig::with_files(1);
    rig.write_only(&[is("f1", 800)]);
    assert!(rig.lost(1)[0].counts && rig.large().is_empty());
}

#[test]
fn what_counts_is_kept_for_thirty_whole_days_after_quiet_ones() {
    for (hour, minute) in [(0, 0), (8, 0), (12, 0), (23, 40), (23, 55)] {
        for quiet in [0, 5] {
            let mut rig = Rig::with_files(20);
            rig.wait(quiet * DAYS);
            let at = hour * HOURS + minute * MINUTE;
            rig.wait((at + DAYS - rig.wall % DAYS) % DAYS);
            let start = rig.wall;
            rig.delete(1..=1);
            rig.wait(29 * DAYS);
            for _ in 0..3 * 144 {
                if rig.counts().0 > 0 {
                    rig.wait(10 * MINUTE);
                }
            }
            let kept = rig.wall - start;
            let most = 31 * DAYS + 2 * HOURS;
            assert!((30 * DAYS..most).contains(&kept), "{hour}:{minute} {kept}");
        }
    }
}

/// The device ran for 40 days when the row of that is lost.
#[test]
fn a_lost_row_of_the_time_that_ran_makes_no_loss_one_of_this_hour_again() {
    for damaged in [false, true] {
        let mut rig = Rig::with_files(60);
        rig.delete(60..=60);
        rig.wait(40 * DAYS);
        for n in 1..=4 {
            rig.delete(4 * n - 3..=4 * n);
            rig.wait(2 * HOURS);
        }
        let days = rig.losses.kept.days;
        assert!(days >= 30);
        let row = crate::store::ran_key(&rig.folder());
        if damaged {
            // One bit of the days counted, which would end every keep.
            rig.storage.committed.get_mut(&row).unwrap()[10] ^= 1;
        } else {
            assert!(rig.storage.committed.remove(&row).is_some());
        }
        rig.restart(MINUTE);
        assert_eq!(rig.losses.kept.days, days);
        assert_eq!(
            rig.losses.kept.counted_at, rig.losses.kept.ran,
            "no day yet"
        );
        rig.wait(2 * HOURS);
        rig.delete(17..=17);
        assert_eq!(rig.large(), []);
        assert_eq!(rig.counts().0, 17);
        rig.wait(33 * DAYS);
        assert_eq!(rig.counts().0, 0);
    }
}

/// A day counts once an hour ran, whatever was lost before that (each loss would
/// else put it off, and no keep would end).
#[test]
fn a_loss_a_day_on_a_computer_that_runs_for_less_than_an_hour_does_not_stop_the_days() {
    let mut rig = Rig::with_files(100);
    for n in 1..=70 {
        rig.delete(n..=n);
        rig.wait(50 * MINUTE);
        rig.wall += DAYS - 50 * MINUTE;
        if n <= 31 {
            assert_eq!(rig.lost(1).len(), 1, "day {n}");
        }
    }
    assert!(rig.lost(1).is_empty() && rig.lost(2).is_empty());
}

#[test]
fn what_twins_and_versions_of_one_content_put_back_or_replaced_is_kept_as_long() {
    // Kept long as what a put-back replaced, then lost again with a twin.
    let mut rig = Rig::with_files(20);
    rig.write(&[is("f1", 700)]);
    rig.write(&[is("f1", 1)]);
    rig.write(&[is("f1", 700)]);
    let mut other = Rig::of(2);
    other.write(&[is("f1", 700)]);
    rig.take(&other);
    rig.see_all("f1");
    rig.write(&[gone("f1")]);
    rig.wait(3 * HOURS);
    assert_eq!(rig.lost(700).len(), 1);
    // What is put back stands for an old version with its content as well.
    let mut rig = Rig::with_files(20);
    rig.write(&[is("f1", 2_000)]);
    rig.wait(2 * HOURS);
    rig.write(&[is("f1", 1)]);
    rig.wait(2 * HOURS);
    assert_eq!(rig.lost(1).len(), 1);
    let mut other = Rig::of(2);
    other.write(&[is("f1", 900)]);
    rig.take(&other);
    rig.see_all("f1");
    rig.write(&[is("f1", 1)]);
    rig.wait(3 * HOURS);
    assert_eq!(rig.lost(900).len(), 1);
}

/// TM-22: of any number of losses with the chunks of one version and false
/// plaintext hashes few are looked at, and the version is taken for older content.
#[test]
fn many_false_versions_at_a_path_hide_no_put_back() {
    let mut rig = Rig::with_files(20);
    let forged = |n: usize| {
        let mut hash = [66; 32];
        hash[..8].copy_from_slice(&n.to_be_bytes());
        Write::Put(Put {
            plain_hashes: vec![PlainHash(hash)],
            ..put("g", 1)
        })
    };
    // They are older than the file, which so comes after them.
    for n in 0..=MOST_ALIKE {
        rig.write(&[forged(n)]);
        rig.wait(1);
    }
    rig.write(&[is("g", 1)]);
    rig.wait(1);
    rig.write(&[is("g", 700)]);
    assert_eq!(rig.lost(1).len(), MOST_ALIKE + 2);
    let listed = rig.losses.listed.values();
    let last = listed.max_by_key(|l| l.since).unwrap().clone();
    let same = |l: &&Loss| l.content.fits(&last.content);
    assert_eq!(rig.losses.listed.values().filter(same).count(), 1);
    let found = rig.losses.listed_at(last.tag, &last.content).count();
    assert_eq!(found, 0, "it is past those looked at");
    rig.write(&[is("g", 1)]);
    rig.wait(3 * HOURS);
    assert_eq!(rig.lost(700).len(), 1, "what a put-back replaced");
}

/// As many others as are looked at, and more, come before it.
#[test]
fn a_loss_sent_again_among_many_stays_in_its_large_change() {
    let mut rig = Rig::with_files(20);
    rig.delete(1..=10);
    let (hash, loss) = rig.losses.listed.last_key_value().unwrap();
    // It stays for the change alone.
    let (hash, loss) = (
        *hash,
        Loss {
            since: Since::At(loss.at.wall),
            ..loss.clone()
        },
    );
    assert!(loss.change.is_some() && !loss.counts());
    rig.losses.put_loss(hash, Some(loss.clone()));
    rig.wall += 1;
    for n in 0..=MOST_ALIKE {
        let other = RecordHash([u8::try_from(n).unwrap(); 32]);
        let first = Loss {
            since: Since::LongAgo,
            ..loss.clone()
        };
        rig.losses.put_loss(other, Some(first));
    }
    let mut found = rig.losses.listed_at(loss.tag, &loss.content);
    assert!(found.all(|(h, _)| h != hash));
    drop(found);
    let clock = rig.clock();
    let mut again = Loss {
        change: None,
        long: false,
        at: rig.losses.now(clock.0, clock.1),
        ..loss.clone()
    };
    rig.losses.take_over(hash, &mut again);
    assert_eq!((again.change, again.long), (loss.change, true));
}

#[test]
fn a_move_after_a_large_change_is_over_takes_no_loss_out_of_it() {
    let mut rig = Rig::with_files(20);
    rig.delete(1..=10);
    rig.wait(50 * MINUTE);
    rig.delete(11..=11);
    let change = rig.lost(11)[0].change;
    assert!(change.is_some());
    rig.wait(25 * MINUTE);
    assert!(rig.large()[0].ended_us.is_some());
    rig.write(&[is("new", 11)]);
    let loss = &rig.lost(11)[0];
    assert_eq!((loss.counts, loss.change), (false, change));
}

#[test]
fn a_young_file_deleted_twice_is_kept_for_an_hour() {
    let mut rig = Rig::with_files(20);
    for _ in 0..2 {
        rig.write(&[is("f1", 700)]);
        rig.wait(MINUTE);
        rig.write(&[gone("f1")]);
        rig.wait(MINUTE);
    }
    assert_eq!(rig.lost(700).len(), 1);
    rig.wait(3 * HOURS);
    assert_eq!(rig.lost(700), []);
}

#[test]
fn a_file_put_back_excuses_a_loss_for_its_hour() {
    let mut rig = Rig::with_files(20);
    rig.write(&[is("copy", 1)]);
    rig.wait(2 * HOURS);
    rig.write(&[gone("f1")]);
    rig.wait(2 * HOURS);
    rig.write(&[is("f1", 1)]);
    rig.wait(20 * MINUTE);
    rig.write(&[gone("copy")]);
    assert!(!rig.lost(1).last().unwrap().counts, "it is at f1 again");
}

#[test]
fn a_loss_at_a_path_a_file_moved_to_takes_no_excuse_from_another() {
    let mut rig = Rig::with_files(20);
    rig.write(&[is("copy", 1)]);
    rig.wait(2 * HOURS);
    rig.write(&[gone("f1"), is("g", 1)]);
    rig.write(&[gone("g"), is("h", 1), is("k", 1)]);
    rig.write(&[gone("copy")]);
    assert_eq!(
        rig.counts().1,
        0,
        "three went, and two came where one is no loss"
    );
    // And one that counts this hour stays beside one that does not.
    let mut rig = Rig::with_files(20);
    rig.write(&[is("copy", 1)]);
    rig.wait(2 * HOURS);
    rig.write(&[gone("f1")]);
    rig.write(&[gone("copy"), is("f1", 1)]);
    rig.write(&[gone("f1")]);
    assert_eq!(rig.counts(), (3, 2, 0));
}

#[test]
fn a_new_time_makes_an_arrival_that_waits_for_its_content_no_later() {
    let mut rig = Rig::with_files(20);
    rig.write_only(&[is("late", 800)]);
    rig.wait(2 * HOURS);
    rig.write_only(&[is("late", 800)]);
    let arrival = rig.losses.arrivals.values().next().unwrap();
    assert!(!arrival.recent && rig.losses.fresh.is_empty());
}

/// TM-22: whoever writes a path has no more written here for it than one version's
/// rows, whatever that version took the place of or excused.
#[test]
fn a_new_time_of_a_version_that_covered_many_writes_few_rows() {
    let mut rig = Rig::with_files(1);
    for d in 2..=30u8 {
        let mut other = Rig::of(d);
        other.write(&[is("f1", 1_000 + u16::from(d))]);
        rig.take(&other);
    }
    rig.wait(2 * HOURS);
    rig.see_all("f1");
    let mine = |rig: &Rig| rig.index.path("f1").unwrap().heads.len();
    assert_eq!(mine(&rig), 30);
    rig.write(&[is("f1", 1)]);
    assert_eq!((mine(&rig), rig.counts().0), (1, 29));
    for _ in 0..3 {
        rig.storage.commit_log.clear();
        rig.write(&[is("f1", 1)]);
        let rows: usize = rig.storage.commit_log.iter().map(BTreeSet::len).sum();
        assert!(rows <= 4, "{rows}");
    }
}

#[test]
fn a_version_that_stands_for_two_that_excused_a_loss_each_excuses_one() {
    let mut rig = Rig::with_files(20);
    rig.write(&[is("x", 1), is("y", 1)]);
    rig.wait(2 * HOURS);
    for d in [2, 3] {
        let mut other = Rig::of(d);
        other.write(&[is("g", 1)]);
        rig.take(&other);
    }
    rig.write(&[gone("x"), gone("y")]);
    assert_eq!(rig.counts(), (2, 0, 0), "one each");
    rig.see_all("g");
    rig.write(&[is("g", 1)]);
    assert_eq!(rig.counts(), (2, 1, 0));
    rig.write(&[gone("g")]);
    assert_eq!(rig.counts(), (3, 2, 0), "and it moved there");
}

#[test]
fn a_new_time_leaves_the_arrival_its_age_its_excuse_and_what_it_puts_back() {
    // The age: 40 minutes and 25 more make an hour.
    let mut rig = Rig::with_files(20);
    rig.write(&[is("n", 300)]);
    rig.wait(40 * MINUTE);
    rig.write(&[is("n", 300)]);
    rig.wait(15 * MINUTE);
    rig.write(&[is("n", 300)]);
    rig.wait(10 * MINUTE);
    rig.write(&[gone("n")]);
    assert!(rig.lost(300)[0].counts);
    // And how long it may excuse another.
    let mut rig = Rig::with_files(20);
    rig.write(&[is("m", 1)]);
    rig.wait(40 * MINUTE);
    rig.write(&[is("m", 1)]);
    rig.wait(25 * MINUTE);
    rig.write(&[gone("f1")]);
    assert!(rig.lost(1)[0].counts);
    // One that excused a loss excuses no other.
    let mut rig = Rig::with_files(20);
    rig.write(&[is("copy", 1)]);
    rig.wait(2 * HOURS);
    rig.write(&[gone("f1"), is("m", 1)]);
    rig.write(&[is("m", 1)]);
    rig.write(&[gone("copy")]);
    assert_eq!(rig.counts(), (2, 1, 0));
}

#[test]
fn a_file_moved_while_a_large_change_goes_on_is_no_part_of_it() {
    let mut rig = Rig::with_files(100);
    rig.delete(1..=30);
    rig.write(&[gone("f40"), is("m", 40)]);
    assert_eq!(rig.lost(40)[0].change, None);
    rig.write(&[gone("m")]);
    let lost = rig.lost(40);
    assert_eq!((lost[0].change, lost[1].change), (Some(1), None));
    // And one taken in before its new path is known leaves it.
    rig.delete(50..=50);
    assert_eq!(rig.lost(50)[0].change, Some(1));
    rig.write(&[is("m2", 50)]);
    assert_eq!(rig.lost(50)[0].change, None);
}

#[test]
fn content_that_was_not_seen_to_come_is_as_old_as_its_record() {
    for (minutes, counts) in [(50, false), (61, true)] {
        let mut rig = Rig::with_files(20);
        rig.write_only(&[is("late", 800)]);
        rig.wall += minutes * MINUTE;
        rig.ran += minutes * MINUTE;
        rig.here.insert(chunk(800));
        rig.write(&[gone("late")]);
        assert_eq!(rig.lost(800)[0].counts, counts, "{minutes}");
    }
    // A tick sees it once its hour is over.
    let mut rig = Rig::with_files(20);
    rig.write_only(&[is("late", 800)]);
    rig.wait(30 * MINUTE);
    rig.here.insert(chunk(800));
    rig.wait(20 * MINUTE);
    assert!(rig.losses.arrivals.values().all(|a| !a.whole));
    rig.wait(50 * MINUTE);
    assert!(rig.losses.arrivals.is_empty() && rig.losses.waiting.is_empty());
}

#[test]
fn a_loss_whose_file_is_still_on_the_disk_stays_and_its_days_run_from_when_it_left() {
    let mut rig = Rig::with_files(20);
    rig.replaced_elsewhere("f1", 200);
    let lost = rig.lost(1)[0];
    assert!(lost.on_disk && lost.counts);
    rig.wait(40 * DAYS);
    rig.restart(DAYS);
    rig.wait(DAYS);
    assert_eq!(rig.lost(1)[0], lost);
    rig.put_on_disk("f1");
    rig.wait(TICK.as_secs());
    let left = LossView {
        on_disk: false,
        ..lost
    };
    assert_eq!(rig.lost(1), [left]);
    rig.wait(29 * DAYS);
    assert_eq!(rig.lost(1), [left], "not thirty days yet");
    rig.wait(3 * DAYS);
    assert_eq!(rig.lost(1), []);
    assert!(!rig.losses.names(&chunk(1)));
}

#[test]
fn a_young_file_that_stayed_on_the_disk_until_it_was_old_is_kept_like_an_old_one() {
    for (stays, kept) in [(3 * HOURS, true), (20 * MINUTE, false)] {
        let mut rig = Rig::with_files(20);
        rig.write(&[is("new", 100)]);
        rig.wait(10 * MINUTE);
        rig.replaced_elsewhere("new", 200);
        let lost = rig.lost(100)[0];
        assert!(lost.on_disk && !lost.counts);
        rig.wait(stays);
        assert_eq!(rig.lost(100), [lost]);
        assert_eq!(rig.losses.listed[&lost.record].long, kept);
        rig.put_on_disk("new");
        rig.wait(2 * HOURS);
        assert_eq!(rig.lost(100).len(), usize::from(kept));
        rig.wait(28 * DAYS);
        assert_eq!(rig.lost(100).len(), usize::from(kept));
        rig.wait(4 * DAYS);
        assert_eq!(rig.lost(100), []);
    }
}

#[test]
fn a_young_file_that_stayed_is_not_kept_for_long_where_another_has_its_content() {
    let mut rig = Rig::with_files(20);
    rig.write(&[is("new", 100)]);
    rig.wait(10 * MINUTE);
    rig.replaced_elsewhere("new", 200);
    let lost = rig.lost(100)[0].record;
    rig.write(&[is("copy", 100)]);
    assert!(rig.losses.listed[&lost].excused.is_some());
    rig.wait(3 * HOURS);
    assert!(rig.losses.listed.get(&lost).is_none_or(|l| !l.long));
}

/// Bug: a twin of the file on the disk took its place in the list, and what the
/// file held was freed after thirty days.
#[test]
fn a_twin_takes_no_loss_whose_file_is_on_the_disk() {
    for own in [0, 1] {
        let mut rig = Rig::with_files(20);
        let mut twin = Rig::of(2);
        twin.write(&[is("f1", 1)]);
        rig.take(&twin);
        let heads = rig.index.path("f1").unwrap().heads;
        let mut hashes: Vec<RecordHash> = heads.iter().map(|h| h.hash).collect();
        hashes.sort_unstable();
        assert_eq!(hashes.len(), 2);
        let mut third = Rig::of(3);
        third.take(&rig);
        third.see_all("f1");
        third.write(&[is("f1", 200)]);
        let mut txn = rig.index.begin();
        txn.set_base("f1", Place::Path, Some(hashes[own])).unwrap();
        txn.finish().1.commit();
        rig.take(&third);
        let lost = rig.lost(1);
        assert_eq!(lost.len(), 1, "one content");
        assert_eq!((lost[0].record, lost[0].on_disk), (hashes[own], true));
        // The same content comes and goes elsewhere, while the file stays.
        third.write(&[is("f1", 1)]);
        rig.take(&third);
        third.write(&[is("f1", 201)]);
        rig.take(&third);
        rig.wait(40 * DAYS);
        assert_eq!(rig.lost(1).len(), 1);
        assert_eq!(rig.lost(1)[0].record, hashes[own]);
        assert!(rig.losses.names(&chunk(1)));
    }
}

/// Bug: a tick after a long sleep took every version replaced before it for one that
/// had stayed on the disk until then.
#[test]
fn versions_replaced_before_a_sleep_go_after_their_hour() {
    let mut rig = Rig::with_files(20);
    for n in 0..39 {
        rig.write(&[is("new", 1000 + n)]);
        rig.put_on_disk("new");
        rig.wait(10);
    }
    let seconds = 8 * HOURS;
    rig.wall += seconds;
    rig.ran += seconds;
    rig.wait(2 * HOURS);
    assert_eq!(rig.counts().0, 0);
}

#[test]
fn content_that_goes_back_and_forth_on_the_disk_between_two_ticks_is_listed_once() {
    let mut rig = Rig::with_files(20);
    for n in [1, 50, 1, 50, 1, 50] {
        rig.write(&[is("f1", n)]);
        rig.put_on_disk("f1");
        rig.wait(1);
    }
    assert_eq!((rig.lost(1).len(), rig.lost(50).len()), (1, 1));
    // The next one with the content takes the place of one whose file has left since,
    // though no tick has seen that.
    rig.write(&[is("f1", 1)]);
    let before = rig.index.path("f1").unwrap().heads[0].hash;
    rig.replaced_elsewhere("f1", 51);
    assert!(rig.lost(1)[0].on_disk);
    rig.put_on_disk("f1");
    rig.write(&[is("f1", 1)]);
    let next = rig.index.path("f1").unwrap().heads[0].hash;
    assert_eq!(rig.lost(1)[0].record, before);
    rig.write(&[is("f1", 52)]);
    let lost = rig.lost(1);
    assert_eq!(
        (lost.len(), lost[0].record, lost[0].on_disk),
        (1, next, false)
    );
}
