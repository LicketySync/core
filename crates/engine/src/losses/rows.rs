// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The losses as they are stored (`crate::store`, "Key layout").
//!
//! A loss is two rows, its envelope written once and what is known of it, which
//! changes. The latter is 1 (the format), the flags ([`flag`]; 2 bytes), when it
//! went, since when its content was here (8 bytes, 0 for long ago), and, where
//! their flags are set, the record that took its place (32 bytes), the arrival that
//! excuses it (32 bytes) and its large change (8 bytes). A time is by the wall
//! clock and by the time that ran (8 bytes each) and the days counted (4 bytes). An
//! arrival is the same up to since when, with flags of its own ([`came`]). Numbers
//! are big-endian and times are in microseconds. All but the envelope is stored
//! twice, one after the other, and is damaged if the two differ: one bit of the days
//! counted would else end every keep.
//!
//! What is lost or changed at rest keeps more: a loss whose second row does not
//! decode went just now and counts, an arrival whose row does not is none, and
//! without the time that ran the latest that a row names is taken. Only a loss
//! without its envelope is lost itself: nothing says any more what its chunks were.
//! The envelope of a loss is opened, to compare its content, and verified only when
//! that is read (TM-9).

use std::collections::{BTreeMap, BTreeSet};

use licketysync_index::{Came, Content, Index, is_file};
use licketysync_keys::records::SignedRecord;
use licketysync_keys::sealed_meta::RecordKeys;
use licketysync_keys::{CipherHash, FolderId, FolderVerifier, RecordHash};
use licketysync_protocol::record::{Meta, Record};

use super::{Arrival, Change, Kept, Loss, Losses, Moment, Since, Was};
use crate::runtime::{Instant, Storage, StorageError};
use crate::store::{CAME, LARGE, LOSSES, LOST, key_of, lost_key, prefix, ran_key, suffix};

/// The flags of a loss.
mod flag {
    pub(super) const BY: u16 = 1;
    pub(super) const EXCUSED: u16 = 2;
    pub(super) const CHANGE: u16 = 4;
    pub(super) const DELETED: u16 = 8;
    pub(super) const MAY_RETURN: u16 = 16;
    pub(super) const MOVED_HERE: u16 = 32;
    pub(super) const LONG: u16 = 64;
    pub(super) const ON_DISK: u16 = 128;
}

/// Those of an arrival.
mod came {
    pub(super) const NOT_YET: u16 = 1;
    pub(super) const WHOLE: u16 = 2;
    pub(super) const USED: u16 = 4;
}

const FORMAT: u8 = 1;

/// How many envelopes the open reads at once: each is a few KiB, or many more for
/// a large file, and only its content stays in memory.
const PAGE: usize = if cfg!(test) { 7 } else { 256 };

/// The sum of the flags that are set, each given once.
fn sum<const N: usize>(flags: [(bool, u16); N]) -> u16 {
    flags.iter().filter(|(set, _)| *set).map(|(_, f)| f).sum()
}

/// The row, twice over.
fn twice(row: &[u8]) -> Vec<u8> {
    [row, row].concat()
}

/// Reads a row from its start; each gives nothing past its end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// Of a row as stored, if both its halves say the same.
    fn new(stored: &'a [u8]) -> Option<Self> {
        let (one, other) = stored.split_at_checked(stored.len() / 2)?;
        (one == other).then_some(Self(one))
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    fn number(&mut self) -> Option<u64> {
        self.take().map(u64::from_be_bytes)
    }

    fn format(&mut self) -> Option<()> {
        (self.take::<1>()? == [FORMAT]).then_some(())
    }

    fn moment(&mut self) -> Option<Moment> {
        Some(Moment {
            wall: self.number()?,
            ran: self.number()?,
            day: self.take().map(u32::from_be_bytes)?,
        })
    }

    fn since(&mut self) -> Option<Since> {
        Some(match self.number()? {
            0 => Since::LongAgo,
            wall => Since::At(wall),
        })
    }

    fn end(self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

fn put_moment(row: &mut Vec<u8>, at: &Moment) {
    row.extend_from_slice(&at.wall.to_be_bytes());
    row.extend_from_slice(&at.ran.to_be_bytes());
    row.extend_from_slice(&at.day.to_be_bytes());
}

/// What the rows of a loss and of an arrival begin with.
fn head(flags: u16, at: &Moment, since: Since) -> Vec<u8> {
    let mut row = vec![FORMAT];
    row.extend_from_slice(&flags.to_be_bytes());
    put_moment(&mut row, at);
    let since = match since {
        Since::LongAgo | Since::NotYet => 0,
        Since::At(wall) => wall,
    };
    row.extend_from_slice(&since.to_be_bytes());
    row
}

fn encode_loss(l: &Loss) -> Vec<u8> {
    let flags = sum([
        (l.by.is_some(), flag::BY),
        (l.excused.is_some(), flag::EXCUSED),
        (l.change.is_some(), flag::CHANGE),
        (l.deleted, flag::DELETED),
        (l.may_return, flag::MAY_RETURN),
        (l.moved_here, flag::MOVED_HERE),
        (l.long, flag::LONG),
        (l.on_disk, flag::ON_DISK),
    ]);
    let mut row = head(flags, &l.at, l.since);
    for hash in [l.by, l.excused].iter().flatten() {
        row.extend_from_slice(hash.as_bytes());
    }
    row.extend(l.change.iter().flat_map(|n| n.to_be_bytes()));
    twice(&row)
}

/// The loss of the version `of` that `row` tells of.
fn decode_loss(row: &[u8], of: Came, now: &Moment) -> Option<Loss> {
    let mut r = Reader::new(row)?;
    r.format()?;
    let flags = r.take().map(u16::from_be_bytes)?;
    let has = |flag| flags & flag != 0;
    let (at, since) = (r.moment()?, r.since()?);
    let mut hash = |flag| {
        if has(flag) {
            r.take().map(|h| Some(RecordHash(h)))
        } else {
            Some(None)
        }
    };
    let (by, excused) = (hash(flag::BY)?, hash(flag::EXCUSED)?);
    let change = if has(flag::CHANGE) {
        Some(r.number()?)
    } else {
        None
    };
    r.end()?;
    Some(Loss {
        at,
        since,
        by,
        deleted: has(flag::DELETED),
        excused,
        may_return: has(flag::MAY_RETURN),
        moved_here: has(flag::MOVED_HERE),
        long: has(flag::LONG),
        change,
        on_disk: has(flag::ON_DISK),
        recent: !now.hour_since(&at),
        ..unknown(of, now)
    })
}

/// A loss of which nothing is known but the version: just now, of content that
/// was here for long.
fn unknown(of: Came, now: &Moment) -> Loss {
    Loss {
        tag: of.tag,
        content: of.content,
        at: *now,
        since: Since::LongAgo,
        by: None,
        deleted: true,
        excused: None,
        may_return: false,
        moved_here: false,
        long: false,
        change: None,
        // The next tick knows.
        on_disk: true,
        recent: true,
    }
}

/// The version of a file whose envelope is stored at the key that ends in `id`.
fn version(id: Option<&[u8]>, envelope: &[u8], index: &Index, keys: &RecordKeys) -> Option<Came> {
    let (record, meta) = lost_file(envelope, id?, index.verifier(), keys)?;
    Some(Came {
        hash: record.hash(),
        tag: record.path_tag()?,
        content: Content::of(&record, &meta),
    })
}

/// The version of a file, and what it seals, that `envelope` holds, if it is that
/// of the record `id`. Its signature is not verified.
pub(crate) fn lost_file(
    envelope: &[u8],
    id: &[u8],
    verifier: &FolderVerifier,
    keys: &RecordKeys,
) -> Option<(Record, Meta)> {
    let signed = SignedRecord::from_bytes(envelope).ok()?;
    let signed = Some(signed).filter(|s| s.hash().as_bytes() == id)?;
    let record = Record::parse(signed, verifier).ok()?;
    let opened = record.open(keys).ok()?;
    let meta = opened.meta().filter(|m| is_file(m))?.clone();
    Some((record, meta))
}

fn encode_arrival(a: &Arrival) -> Vec<u8> {
    let flags = sum([
        (a.since == Since::NotYet, came::NOT_YET),
        (a.whole, came::WHOLE),
        (a.used, came::USED),
    ]);
    twice(&head(flags, &a.at, a.since))
}

fn decode_arrival(row: &[u8], hash: &RecordHash, index: &Index, now: &Moment) -> Option<Arrival> {
    let mut r = Reader::new(row)?;
    r.format()?;
    let flags = r.take().map(u16::from_be_bytes)?;
    let has = |flag| flags & flag != 0;
    let (at, since) = (r.moment()?, r.since()?);
    r.end()?;
    let version = index.file_version(hash)?;
    Some(Arrival {
        tag: version.tag,
        content: version.content,
        at,
        since: if has(came::NOT_YET) {
            Since::NotYet
        } else {
            since
        },
        whole: has(came::WHOLE),
        used: has(came::USED),
        recent: !now.hour_since(&at),
    })
}

fn encode_change(c: &Change) -> Vec<u8> {
    let mut row = vec![FORMAT];
    put_moment(&mut row, &c.began);
    row.extend(c.ended.iter().flat_map(|t| t.to_be_bytes()));
    twice(&row)
}

fn decode_change(row: &[u8]) -> Option<Change> {
    let mut r = Reader::new(row)?;
    r.format()?;
    let began = r.moment()?;
    let ended = if r.0.is_empty() {
        None
    } else {
        Some(r.number()?)
    };
    r.end()?;
    Some(Change { began, ended })
}

fn encode_kept(k: &Kept, ran: u64) -> Vec<u8> {
    let mut row = vec![FORMAT];
    row.extend_from_slice(&ran.to_be_bytes());
    row.extend_from_slice(&k.days.to_be_bytes());
    for n in [k.date, k.counted_at, k.last] {
        row.extend_from_slice(&n.to_be_bytes());
    }
    twice(&row)
}

fn decode_kept(row: &[u8]) -> Option<Kept> {
    let mut r = Reader::new(row)?;
    r.format()?;
    let kept = Kept {
        ran: r.number()?,
        days: r.take().map(u32::from_be_bytes)?,
        date: r.number()?,
        counted_at: r.number()?,
        last: r.number()?,
    };
    r.end()?;
    Some(kept)
}

/// What a store without a readable row of them has at least: the most that ran
/// and the most days counted that a row of `rows` names, each led by its format and
/// `flags` bytes. Starting at none would have every loss go within this hour for as
/// long as the device had ever run.
fn at_least<'a>(rows: impl Iterator<Item = (&'a Vec<u8>, usize)>) -> Kept {
    let moments =
        rows.filter_map(|(row, flags)| Reader(Reader::new(row)?.0.get(1 + flags..)?).moment());
    let most = moments.fold((0, 0), |(ran, day), m| (m.ran.max(ran), m.day.max(day)));
    Kept {
        ran: most.0,
        counted_at: most.0,
        days: most.1,
        ..Kept::default()
    }
}

impl Losses {
    /// Reads those of the folder of `index`, opened at `now`, whose chunks `stored`
    /// has; none at a sealed holder.
    ///
    /// # Errors
    /// The storage's own error when it cannot be read.
    pub(crate) fn load(
        storage: &dyn Storage,
        index: &Index,
        stored: &BTreeSet<CipherHash>,
        (wall, now): (u64, Instant),
    ) -> Result<Self, StorageError> {
        let folder = &index.verifier().folder_id();
        let Some(keys) = index.key().record_keys() else {
            return Ok(Self::default());
        };
        let mut out = Self {
            opened: now,
            ..Self::default()
        };
        let losses = storage.scan(&prefix(LOSSES, folder))?;
        let arrivals = storage.scan(&prefix(CAME, folder))?;
        let changes = storage.scan(&prefix(LARGE, folder))?;
        let kept = storage.get(&ran_key(folder))?;
        out.kept = kept.and_then(|row| decode_kept(&row)).unwrap_or_else(|| {
            let both = losses.iter().chain(&arrivals).map(|(_, row)| (row, 2));
            at_least(both.chain(changes.iter().map(|(_, row)| (row, 0))))
        });
        let now = out.now(wall, now);
        let start = prefix(LARGE, folder);
        for (key, row) in changes {
            let number = suffix(&key, &start).and_then(|n| n.try_into().ok());
            let number = number.map(u64::from_be_bytes);
            if let Some((number, change)) = number.zip(decode_change(&row)) {
                out.kept.last = out.kept.last.max(number);
                out.changes.insert(number, change);
            } else {
                out.stray.push(key);
            }
        }
        let start = prefix(LOSSES, folder);
        let mut known = BTreeMap::new();
        for (key, row) in losses {
            match suffix(&key, &start).and_then(RecordHash::from_slice) {
                Some(hash) => {
                    known.insert(hash, row);
                }
                None => out.stray.push(key),
            }
        }
        out.load_losses(storage, (index, &keys), known, &now)?;
        let start = prefix(CAME, folder);
        for (key, row) in arrivals {
            let hash = suffix(&key, &start).and_then(RecordHash::from_slice);
            match hash.and_then(|h| Some((h, decode_arrival(&row, &h, index, &now)?))) {
                Some((hash, mut arrival)) => {
                    // The program ended before that was saved: only what comes in
                    // this run is as young as its last chunk.
                    if arrival.content.chunks().iter().all(|c| stored.contains(c)) {
                        arrival.is_whole(arrival.at.wall);
                    }
                    out.set_arrival(hash, Some(arrival));
                }
                None => out.stray.push(key),
            }
        }
        // Else the first tick is soon enough, and an open changes nothing.
        out.due = !(out.stray.is_empty() && out.mended.0.is_empty() && out.mended.1.is_empty());
        Ok(out)
    }

    /// Reads each loss whose envelope is stored, with what `known` has of it.
    fn load_losses(
        &mut self,
        storage: &dyn Storage,
        (index, keys): (&Index, &RecordKeys),
        mut known: BTreeMap<RecordHash, Vec<u8>>,
        now: &Moment,
    ) -> Result<(), StorageError> {
        let folder = &index.verifier().folder_id();
        let start = prefix(LOST, folder);
        let mut page = storage.scan_from(&start, None, PAGE)?;
        while let Some((last, _)) = page.last() {
            let next = storage.scan_from(&start, Some(last), PAGE)?;
            for (key, envelope) in core::mem::replace(&mut page, next) {
                let Some(of) = version(suffix(&key, &start), &envelope, index, keys) else {
                    // One with a second row is told of below.
                    let hash = suffix(&key, &start).and_then(RecordHash::from_slice);
                    let alone = hash.is_none_or(|h| !known.contains_key(&h));
                    self.unread = self.unread.saturating_add(alone.into());
                    self.stray.push(key);
                    continue;
                };
                let row = known.remove(&of.hash);
                self.load_loss(of, row.as_deref(), now);
            }
        }
        // Those whose envelope is gone or damaged.
        self.unread = self.unread.saturating_add(known.len());
        let lone = known.into_keys();
        self.stray
            .extend(lone.map(|h| key_of(LOSSES, folder, h.as_bytes())));
        Ok(())
    }

    /// Takes in the loss of the version `of` that `row` tells of.
    fn load_loss(&mut self, of: Came, row: Option<&[u8]>, now: &Moment) {
        let hash = of.hash;
        let loss = row.and_then(|row| decode_loss(row, of.clone(), now));
        let loss = loss.unwrap_or_else(|| {
            self.mended.0.insert(hash);
            unknown(of, now)
        });
        if let Some(number) = loss.change {
            self.kept.last = self.kept.last.max(number);
            // Its own row was lost: it is over.
            let mended = &mut self.mended.1;
            self.changes.entry(number).or_insert_with(|| {
                mended.insert(number);
                Change {
                    began: loss.at,
                    ended: Some(loss.at.wall),
                }
            });
        }
        self.set_loss(hash, Some(loss));
    }

    /// Stages what this handler changed, if anything; whether it did.
    ///
    /// # Errors
    /// The storage's error: nothing more is staged then, and the handler rolls
    /// back.
    pub(crate) fn stage(
        &mut self,
        storage: &mut dyn Storage,
        folder: &FolderId,
        (wall, now): (u64, Instant),
    ) -> Result<bool, StorageError> {
        if self.undo.is_empty() && !self.ticked {
            return Ok(false);
        }
        for key in &self.stray {
            storage.delete(key)?;
        }
        let mut arrivals = self.unsaved.clone();
        // Each that changed, and whether its rows are there.
        let there = |h: &RecordHash| (*h, true);
        let mut losses: BTreeMap<_, _> = self.mended.0.iter().map(there).collect();
        let mut changes = self.mended.1.clone();
        for was in &self.undo {
            match was {
                Was::Loss(hash, was) => {
                    losses.entry(*hash).or_insert(was.is_some());
                }
                Was::Arrival(hash, _) => {
                    arrivals.insert(*hash);
                }
                Was::Change(number, _) => {
                    changes.insert(*number);
                }
                Was::Kept(_) => {}
            }
        }
        for (hash, was) in losses {
            let key = key_of(LOSSES, folder, hash.as_bytes());
            if let Some(l) = self.listed.get(&hash) {
                if let Some(record) = self.records.get(&hash).filter(|_| !was) {
                    storage.put(&lost_key(folder, &hash), &record.to_bytes())?;
                }
                storage.put(&key, &encode_loss(l))?;
            } else if was {
                storage.delete(&lost_key(folder, &hash))?;
                storage.delete(&key)?;
            }
        }
        for hash in arrivals {
            let key = key_of(CAME, folder, hash.as_bytes());
            match self.arrivals.get(&hash) {
                Some(a) => storage.put(&key, &encode_arrival(a))?,
                None => storage.delete(&key)?,
            }
        }
        for number in changes {
            let key = key_of(LARGE, folder, &number.to_be_bytes());
            match self.changes.get(&number) {
                Some(c) => storage.put(&key, &encode_change(c))?,
                None => storage.delete(&key)?,
            }
        }
        let ran = self.now(wall, now).ran;
        storage.put(&ran_key(folder), &encode_kept(&self.kept, ran))?;
        self.staged = true;
        Ok(true)
    }
}
