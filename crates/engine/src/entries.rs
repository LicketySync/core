// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What was last seen of each file, kept over a restart (`protocol.md` 4.7
//! item 6; TM-35): one **entry** for every file and directory that a base says
//! is on the disk, by its path there, so a conflict copy has its own.
//!
//! An entry says two things.
//!
//! - **The stamp** the file had when its content was last known to be that of
//!   its base: read and compared, written down, or put there. While the disk
//!   gives the same stamp the file is not read again, after a restart either,
//!   and one too long to be read can still be replaced.
//! - **Whether it was seen** since something hid it. A path that a symlink
//!   took, or that is beneath one, is *unseen* from then on, over restarts,
//!   until a look finds something there again. If it is absent instead,
//!   nobody is known to have deleted it: its version is put back
//!   (`crate::place`) and no deletion is written, nor is a tree delete above
//!   it ([`OnDisk::hides_beneath`]).
//!
//! **Entries move with the bases**, in the same commit ([`save`]): one is
//! written for a base that comes to hold something, follows it to a version of
//! the same content, and goes with it. What was seen while no base moved is
//! gathered, and saved once the folder asks its disk nothing more or
//! [`SAVE_AT`] entries wait; that something was hidden is saved at once. A file
//! whose entry is missing, does not decode or names no base of the file counts
//! as unseen, so a damaged store deletes nothing.
//!
//! **When no stamp is believed.** A file that was being saved when the power
//! failed can have new bytes under the stamp it had. So the store says which
//! boot of the system the engine runs in, until it stops in order
//! ([`Trust`]): a start that finds another boot there, or cannot tell, reads
//! every file again before it relies on one or replaces it. So does a folder
//! whose drive went away while it was in use. A program that crashed, on a
//! system that went on, costs nothing: what the system had taken is written
//! out all the same. The power failing after the program stopped in order is
//! not noticed, nor is anything of this while the store takes no commit, a drive
//! pulled out while no instance runs, or the power of a server that has the
//! files.
//!
//! **When nothing is believed.** A folder that waited for its verification key
//! (`crate::learn`) has no bases by which to keep that something was hidden.
//! So the store says that it waited ([`Running::Waited`]) until the entries are
//! saved again, and every file counts as unseen at the open.

use std::collections::{BTreeMap, BTreeSet};

use licketysync_index::{Change, Index, Place, Put};
use licketysync_keys::{FolderId, RecordHash};

use crate::disk::{STAMP_LEN, Stamp};
use crate::engine::Engine;
use crate::folder::Folder;
use crate::runtime::{BOOT_LEN, BootId, Context, Storage, StorageError};
use crate::store::{entry_key, trust_key};
use crate::sync::disk::{OnDisk, file};
use crate::write::same_hashes;

/// So many entries wait at most for one commit while the disk is asked more.
pub(crate) const SAVE_AT: usize = 256;

/// The first byte of an entry: how the rest is laid out.
const FORMAT: u8 = 1;

/// What an entry says, by whether it is unseen and whether it has a stamp. Any
/// two differ in four bits, so that no single one that changes at rest makes a
/// hidden file a seen one.
const STATES: [(u8, bool, bool); 4] = [
    (0x0f, false, false),
    (0x33, false, true),
    (0x55, true, false),
    (0x69, true, true),
];

/// An instance stopped in order, or runs: they differ in all bits.
const STOPPED: u8 = 0x0f;
const RUNS: u8 = 0xf0;
/// The folder waited for its key: four bits from either.
const WAITED: u8 = 0x33;

/// The state a file was in when it held the content of a version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sight {
    pub(crate) record: RecordHash,
    /// `None` when only that something is there is known, as of a directory.
    pub(crate) stamp: Option<Stamp>,
}

/// One entry (module documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The version whose content the file held, if there is a stamp; else one
    /// that a base of the file names.
    pub(crate) record: RecordHash,
    /// Nothing was seen at its path since it was hidden.
    pub(crate) unseen: bool,
    /// The stamp the file had then, and the [`Trust::generation`] it is
    /// believed in.
    pub(crate) stamp: Option<(Stamp, u64)>,
}

impl Entry {
    fn encode(&self) -> Vec<u8> {
        let says = (self.unseen, self.stamp.is_some());
        let state = STATES.iter().find(|s| (s.1, s.2) == says);
        let mut out = vec![FORMAT, state.map_or(0, |s| s.0)];
        out.extend_from_slice(self.record.as_bytes());
        if let Some((stamp, generation)) = &self.stamp {
            out.extend_from_slice(&generation.to_be_bytes());
            out.extend_from_slice(&stamp.0);
        }
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (&[format, state], rest) = bytes.split_first_chunk::<2>()?;
        if format != FORMAT {
            return None;
        }
        let (_, unseen, stamped) = *STATES.iter().find(|s| s.0 == state)?;
        let (record, rest) = rest.split_first_chunk::<32>()?;
        let stamp = if stamped {
            let (generation, stamp) = rest.split_first_chunk::<8>()?;
            let stamp: [u8; STAMP_LEN] = stamp.try_into().ok()?;
            Some((Stamp(stamp), u64::from_be_bytes(*generation)))
        } else {
            rest.is_empty().then_some(None)?
        };
        Some(Self {
            record: RecordHash(*record),
            unseen,
            stamp,
        })
    }
}

/// Which stamps of a folder are believed (module documentation).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Trust {
    /// Drawn afresh when none kept until then is.
    pub(crate) generation: u64,
    pub(crate) running: Running,
}

/// Whether an instance of the engine uses the folder, by the store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Running {
    /// The last one stopped in order.
    #[default]
    No,
    /// One does, or ended without stopping, in this boot of the system if that
    /// could be told.
    In(Option<BootId>),
    /// The last one had no verification key, and kept nothing of what was
    /// hidden meanwhile.
    Waited,
}

impl Trust {
    fn encode(&self) -> Vec<u8> {
        let mut out = self.generation.to_be_bytes().to_vec();
        match self.running {
            Running::No => out.push(STOPPED),
            Running::Waited => out.push(WAITED),
            Running::In(boot) => {
                out.push(RUNS);
                out.extend(boot.iter().flat_map(|b| b.0));
            }
        }
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (generation, rest) = bytes.split_first_chunk::<8>()?;
        let running = match rest {
            [STOPPED] => Running::No,
            [WAITED] => Running::Waited,
            [RUNS] => Running::In(None),
            [RUNS, boot @ ..] => Running::In(Some(BootId(<[u8; BOOT_LEN]>::try_from(boot).ok()?))),
            _ => return None,
        };
        Some(Self {
            generation: u64::from_be_bytes(*generation),
            running,
        })
    }

    /// Whether the stamps kept are still believed by an instance that starts
    /// in `boot`.
    fn holds_in(&self, boot: Option<BootId>) -> bool {
        match self.running {
            Running::No => true,
            Running::In(then) => then.is_some() && then == boot,
            Running::Waited => false,
        }
    }
}

/// What a start reads of a folder's entries: each with its path, `None` for
/// one that does not decode.
#[derive(Default)]
pub(crate) struct Kept {
    entries: Vec<(String, Option<Entry>)>,
    trust: Option<Trust>,
}

impl Kept {
    /// The same files, nothing of them believed (module documentation).
    pub(crate) fn none_believed(self) -> Self {
        let entries = self.entries.into_iter().map(|(path, _)| (path, None));
        Self {
            entries: entries.collect(),
            trust: None,
        }
    }
}

/// Reads a folder's entries.
///
/// # Errors
/// The storage's own error when it cannot be read.
pub(crate) fn load(storage: &dyn Storage, folder: &FolderId) -> Result<Kept, StorageError> {
    let start = entry_key(folder, "");
    let entries = storage
        .scan(&start)?
        .into_iter()
        .filter_map(|(key, value)| {
            let path = core::str::from_utf8(key.get(start.len()..)?).ok()?;
            Some((path.to_owned(), Entry::decode(&value)))
        });
    let trust = storage.get(&trust_key(folder))?;
    let kept = Kept {
        entries: entries.collect(),
        trust: trust.and_then(|t| Trust::decode(&t)),
    };
    let waited = kept.trust.is_some_and(|t| t.running == Running::Waited);
    Ok(if waited { kept.none_believed() } else { kept })
}

/// No entry of the folder is believed at its next open, in a commit of its own
/// (module documentation).
///
/// # Errors
/// The storage's own error: the caller rolls back.
pub(crate) fn disbelieve(storage: &mut dyn Storage, folder: &FolderId) -> Result<(), StorageError> {
    let waited = Trust {
        generation: 0,
        running: Running::Waited,
    };
    storage.put(&trust_key(folder), &waited.encode())?;
    storage.commit()
}

/// The records of the bases that say the file at `path` is on the disk: its
/// own, then that of the conflict copy of this name.
fn live(index: &Index, copies: &BTreeMap<String, String>, path: &str) -> Vec<RecordHash> {
    let own = (path, Place::Path);
    let copy = copies.get(path);
    let copy = copy.map(|beside| (beside.as_str(), Place::Copy(path.to_owned())));
    let bases = [Some(own), copy].into_iter().flatten();
    let bases = bases.filter_map(|(path, place)| index.base(path, place));
    bases.filter(|b| !b.deleted).map(|b| b.hash).collect()
}

/// The files whose bases one transaction may move, and what is known of each.
#[derive(Default)]
pub(crate) struct Moves {
    files: BTreeSet<String>,
    /// The files a write says are there, with their stamps if it knows them.
    written: BTreeMap<String, Option<Stamp>>,
    /// The base of a file that goes from one version to another of the same
    /// content.
    same: BTreeMap<(String, RecordHash), RecordHash>,
    /// Files whose bases follow what the engine left there.
    followed: Vec<String>,
}

impl Moves {
    /// The base of `file` moves.
    pub(crate) fn moved(&mut self, file: &str) {
        self.files.insert(file.to_owned());
    }

    /// The base of `file` moves to what the engine left there, which is forgotten
    /// once that is committed: if it fails, only that tells a file that a person
    /// put there from the engine's own.
    pub(crate) fn follows(&mut self, file: &str) {
        self.moved(file);
        self.followed.push(file.to_owned());
    }

    /// The base of `file` goes from `was` to `now`, of the same content.
    pub(crate) fn same(&mut self, file: &str, was: Option<RecordHash>, now: Option<RecordHash>) {
        self.moved(file);
        if let (Some(was), Some(now)) = (was, now) {
            self.same.insert((file.to_owned(), was), now);
        }
    }

    /// The files whose bases `changes` move, before they are written.
    pub(crate) fn before(&mut self, index: &Index, changes: &[Change]) {
        let mut at = |path: &str| {
            for (place, _) in index.bases(path) {
                self.files.insert(file(path, &place).to_owned());
            }
            self.files.insert(path.to_owned());
        };
        let mut trees = Vec::new();
        for change in changes {
            match change {
                Change::Put(p) => at(&p.path),
                Change::Rename { from, to } | Change::Promote { from, to, .. } => {
                    at(from);
                    at(&to.path);
                }
                Change::TreeDelete { path, .. } => {
                    at(path);
                    trees.push(path);
                }
            }
        }
        for path in trees {
            let beneath = index.live_bases_beneath(path);
            self.files
                .extend(beneath.map(|(p, place)| file(p, place).to_owned()));
        }
    }

    /// `changes` are written, and the file at `target` had `stamp`; `was` is
    /// the index before them ([`copied`]).
    pub(crate) fn written(
        &mut self,
        index: &Index,
        changes: &[Change],
        was: Vec<(String, RecordHash)>,
        target: Option<&str>,
        stamp: Option<Stamp>,
    ) {
        for (file, was) in was {
            let now = index.current(&file).map(|b| b.hash);
            self.same(&file, Some(was), now);
        }
        for change in changes {
            let Change::Put(Put { path, .. }) = change else {
                continue;
            };
            let stamp = stamp.filter(|_| target == Some(path));
            self.written.insert(path.clone(), stamp);
        }
    }
}

/// The conflict copies `changes` make files of their own, and the versions of
/// the same content that each file may be known to hold: the copy's, or one of
/// its own.
pub(crate) fn copied(index: &Index, changes: &[Change]) -> Vec<(String, RecordHash)> {
    let mut copied = Vec::new();
    for change in changes {
        if let Change::Promote { from, copy, to } = change {
            let own = index.current(&to.path);
            let is = [own, index.base(from, Place::Copy(copy.clone()))];
            let is = is.into_iter().flatten();
            let is = is.filter(|b| same_hashes(&b.plain_hashes, &to.plain_hashes));
            copied.extend(is.map(|b| (to.path.clone(), b.hash)));
        }
    }
    copied
}

/// What a transaction staged of a folder's entries, for [`OnDisk::saved`].
#[derive(Default)]
pub(crate) struct Saved {
    files: Vec<(String, After)>,
    /// [`Moves::follows`].
    followed: Vec<String>,
    /// All that waited, and the trust.
    all: bool,
    /// Something was staged.
    pub(crate) staged: bool,
}

/// What is to be kept in memory of a file whose entry is as it is to be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum After {
    /// That it is unseen.
    Unseen,
    /// What was seen of it that no base says yet.
    Sight,
    /// Nothing.
    Nothing,
}

/// Stages the entries of the files whose bases moved, and of all that wait if
/// they are due (module documentation).
///
/// # Errors
/// The storage's error: the handler rolls back. An entry that could not be read
/// is written over at the next try, or it would stop the folder for good.
pub(crate) fn save(
    index: &Index,
    disk: &mut OnDisk,
    moves: &Moves,
    folder: &FolderId,
    storage: &mut dyn Storage,
) -> Result<Saved, StorageError> {
    let mut out = Saved {
        all: disk.save_now,
        followed: moves.followed.clone(),
        ..Saved::default()
    };
    let waiting = disk.unsaved.iter().filter(|_| out.all);
    // The file written down in place of a directory shows that what was beneath
    // is gone, and only in the commit that has its record.
    let written = |dir: &&String| moves.written.contains_key(*dir);
    let replaced = disk.replaced.as_ref().filter(written);
    let gone = |file: &&String| replaced.is_some_and(|dir| is_beneath(file, dir));
    let shown = disk.unseen.iter().filter(gone);
    let files: BTreeSet<&String> = moves.files.iter().chain(waiting).chain(shown).collect();
    for file in files {
        let key = entry_key(folder, file);
        let unread = disk.unread.contains(file);
        let kept = if unread {
            None
        } else {
            match storage.get(&key) {
                Ok(kept) => kept,
                Err(e) => {
                    disk.unread.insert(file.clone());
                    return Err(e);
                }
            }
        };
        let live = live(index, &disk.copies, file);
        let Some(first) = live.first() else {
            if kept.is_some() || unread {
                storage.delete(&key)?;
                out.staged = true;
            }
            out.files.push((file.clone(), After::Nothing));
            continue;
        };
        let written = moves.written.get(file);
        let shown = written.is_some() || gone(&file);
        let unseen = disk.covers(file) || disk.unseen.contains(file) && !shown;
        let old = kept.as_deref().and_then(Entry::decode);
        // The version one of the file's bases names by now, if this one had
        // its content.
        let follow = |mut record: RecordHash| {
            for _ in 0..=moves.same.len() {
                if live.contains(&record) {
                    return Some(record);
                }
                record = *moves.same.get(&(file.clone(), record))?;
            }
            None
        };
        let generation = disk.trust.generation;
        let sight = disk.sights.get(file);
        let seen = match (written, sight) {
            (Some(stamp), _) => Some(Entry {
                record: *first,
                unseen,
                stamp: stamp.map(|s| (s, generation)),
            }),
            (None, Some(s)) => follow(s.record).map(|record| Entry {
                record,
                unseen,
                stamp: s.stamp.map(|s| (s, generation)),
            }),
            (None, None) => None,
        };
        let after = match sight {
            _ if unseen => After::Unseen,
            Some(_) if seen.is_none() => After::Sight,
            _ => After::Nothing,
        };
        let kept_on = || {
            let old = old?;
            let record = follow(old.record)?;
            Some(Entry {
                record,
                unseen,
                ..old
            })
        };
        let new = seen.or_else(kept_on).unwrap_or(Entry {
            record: *first,
            unseen,
            stamp: None,
        });
        if old != Some(new) {
            storage.put(&key, &new.encode())?;
            out.staged = true;
        }
        out.files.push((file.clone(), after));
    }
    if out.all && !disk.trust_saved {
        storage.put(&trust_key(folder), &disk.trust.encode())?;
        out.staged = true;
    }
    Ok(out)
}

/// Whether `path` is beneath the directory `dir`.
fn is_beneath(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir).is_some_and(|p| p.starts_with('/'))
}

/// What was found hidden while a request was out. Its answer may tell of what
/// was so before, and shows none of it: this counts while the answer is taken,
/// so that no commit in between says that something hidden was seen.
pub(crate) struct Overtaken {
    /// The path the request asked of.
    asked: String,
    /// What was found hidden, if that is `asked` or a directory above it: the
    /// highest one.
    hidden: Option<String>,
    /// Something beneath `asked` was.
    beneath: bool,
}

impl Overtaken {
    pub(crate) fn new(asked: &str) -> Self {
        Self {
            asked: asked.to_owned(),
            hidden: None,
            beneath: false,
        }
    }

    /// `path` was found hidden.
    pub(crate) fn hides(&mut self, path: &str) {
        self.beneath |= is_beneath(path, &self.asked);
        let above = path == self.asked || is_beneath(&self.asked, path);
        if above && self.hidden.as_ref().is_none_or(|h| is_beneath(h, path)) {
            self.hidden = Some(path.to_owned());
        }
    }

    /// The path asked of, if the answer could not show it: what is there now
    /// is still to be told.
    pub(crate) fn again(self) -> Option<String> {
        self.hidden.map(|_| self.asked)
    }

    /// Whether the answer cannot show `path`.
    fn covers(&self, path: &str) -> bool {
        let of = |dir: &String| path == dir || is_beneath(path, dir);
        self.hidden.as_ref().is_some_and(of)
    }
}

impl OnDisk {
    /// What a transaction saved is committed.
    pub(crate) fn saved(&mut self, saved: Saved) {
        for file in saved.followed {
            self.left.remove(&file);
        }
        for (file, after) in saved.files {
            self.unsaved.remove(&file);
            self.unread.remove(&file);
            if after != After::Sight {
                self.sights.remove(&file);
            }
            if after == After::Unseen {
                self.unseen.insert(file);
            } else {
                self.unseen.remove(&file);
                self.waits_above.remove(&file);
            }
        }
        if saved.all {
            self.save_now = false;
            self.trust_saved = true;
        }
    }

    /// The file at `path` holds the content of `record`.
    pub(crate) fn holds(&mut self, path: &str, sight: Sight) {
        self.sights.insert(path.to_owned(), sight);
        self.unsaved.insert(path.to_owned());
    }

    /// Whether the answer being taken tells of `path` as it was before
    /// something hid it.
    fn covers(&self, path: &str) -> bool {
        self.overtaken.as_ref().is_some_and(|o| o.covers(path))
    }

    /// Whether the answer being taken may be of before something beneath its
    /// path was hidden, so that a file there does not show that this is gone.
    pub(crate) fn hidden_beneath_since(&self) -> bool {
        self.overtaken.as_ref().is_some_and(|o| o.beneath)
    }

    /// What is at `path` was seen.
    pub(crate) fn sees(&mut self, path: &str) {
        if !self.covers(path) && self.unseen.remove(path) {
            self.unsaved.insert(path.to_owned());
        }
    }

    /// Whether the file at `path` was hidden, or never seen, and nothing was
    /// seen there since.
    pub(crate) fn is_unseen(&self, path: &str) -> bool {
        self.unseen.contains(path)
    }

    /// Whether such a file is beneath `dir`: no deletion of `dir` takes it.
    pub(crate) fn hides_beneath(&self, dir: &str) -> bool {
        let dir = format!("{dir}/");
        let next = self.unseen.range::<String, _>(&dir..).next();
        next.is_some_and(|p| p.starts_with(&dir))
    }

    /// No stamp kept until now is believed any more; `generation` is new.
    fn doubt(&mut self, generation: u64) {
        self.trust.generation = generation;
        self.trust_saved = false;
        self.save_now = true;
        self.sights.clear();
    }
}

impl Folder {
    /// Takes up what the store `kept` of its files, as it opens in `boot`;
    /// `generation` is new. Every conflict copy is known by its name by then.
    pub(crate) fn take_entries(&mut self, kept: Kept, boot: Option<BootId>, generation: u64) {
        if self.record_keys.is_none() {
            // No file of the folder is on this disk.
            return;
        }
        let disk = &mut self.disk;
        let live_files = self.index.live_bases_beneath("");
        disk.unseen = live_files
            .map(|(p, place)| file(p, place).to_owned())
            .collect();
        for (path, entry) in kept.entries {
            let of_base = |e: &Entry| live(&self.index, &disk.copies, &path).contains(&e.record);
            if !entry.is_some_and(|e| of_base(&e)) {
                disk.unsaved.insert(path);
            } else if entry.is_some_and(|e| !e.unseen) {
                disk.unseen.remove(&path);
            }
        }
        // Those that had no entry get one.
        disk.unsaved.extend(disk.unseen.iter().cloned());
        let trust = kept.trust.filter(|t| t.holds_in(boot));
        disk.trust = Trust {
            generation: trust.map_or(generation, |t| t.generation),
            running: Running::In(boot),
        };
        disk.trust_saved = kept.trust == Some(disk.trust);
        // An instance that did not stop may have been using a drive that went
        // away since.
        disk.used = kept.trust.is_some_and(|t| t.running != Running::No);
        disk.save_now = !disk.trust_saved;
    }

    /// The file at `path` may have changed though its stamp did not: it is read
    /// again before the stamp is believed.
    pub(crate) fn forget_stamp(&mut self, path: &str) {
        if let Some(record) = live(&self.index, &self.disk.copies, path).first() {
            let (record, stamp) = (*record, None);
            self.disk.holds(path, Sight { record, stamp });
        }
    }

    /// The engine stops in order: the stamps kept are believed at the next
    /// start. No commit is made for a folder that did not open as it should.
    fn stops(&mut self) {
        if self.record_keys.is_some() {
            self.disk.trust.running = Running::No;
            self.disk.trust_saved = false;
            self.disk.save_now = true;
        }
    }
}

/// A new [`Trust::generation`].
pub(crate) fn draw(cx: &mut dyn Context) -> u64 {
    let mut bytes = [0; 8];
    cx.fill_random(&mut bytes);
    u64::from_be_bytes(bytes)
}

impl Engine {
    /// The version whose content the file at `path` is known to hold if it has
    /// `stamp`, by what was seen since the start or by its entry.
    pub(crate) fn held_with(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        path: &str,
        stamp: Stamp,
    ) -> Option<RecordHash> {
        let f = self.folders.get(&folder)?;
        if let Some(sight) = f.disk.sights.get(path) {
            return (sight.stamp == Some(stamp)).then_some(sight.record);
        }
        let Ok(kept) = cx.storage().get(&entry_key(&folder, path)) else {
            // It is read, which settles it.
            cx.storage().rollback();
            crate::issues::bump(&mut self.counters.read_errors);
            return None;
        };
        let entry = Entry::decode(&kept?)?;
        let believed = entry.stamp == Some((stamp, f.disk.trust.generation));
        let of_base = || live(&f.index, &f.disk.copies, path).contains(&entry.record);
        (believed && of_base()).then_some(entry.record)
    }

    /// Something no record holds is at `path`, or it cannot be seen: what the
    /// bases say is there and beneath it is unseen from now on. Whether some of
    /// it was not before.
    pub(crate) fn hide(&mut self, folder: FolderId, path: &str) -> bool {
        let Some(f) = self.folders.get_mut(&folder) else {
            return false;
        };
        // A conflict copy of `path` itself is beside it.
        let beneath = f.index.live_bases_beneath(path);
        let beneath = beneath.filter(|(p, _)| *p != path);
        let mut files: Vec<String> = beneath
            .map(|(p, place)| file(p, place).to_owned())
            .collect();
        if !live(&f.index, &f.disk.copies, path).is_empty() {
            files.push(path.to_owned());
        }
        let mut new = false;
        for file in files {
            if f.disk.unseen.insert(file.clone()) {
                f.disk.unsaved.insert(file);
                f.disk.save_now = true;
                new = true;
            }
        }
        new
    }

    /// The disk of `folder` went away while it was in use.
    pub(crate) fn doubt_entries(&mut self, cx: &mut dyn Context, folder: FolderId) {
        let generation = draw(cx);
        if let Some(f) = self.folders.get_mut(&folder)
            && f.record_keys.is_some()
        {
            f.disk.doubt(generation);
        }
    }

    /// Commits the entries that are due.
    pub(crate) fn save_entries(&mut self, cx: &mut dyn Context) {
        let mut due = false;
        for (id, f) in &mut self.folders {
            let waiting = f.disk.unsaved.len();
            if waiting >= if self.local.asks(id) { SAVE_AT } else { 1 } {
                f.disk.save_now = true;
            }
            due |= f.disk.save_now && f.accepting();
        }
        if due {
            self.run(cx, |_, _, _| ());
        }
    }

    /// Every folder's stamps are to be believed at the next start.
    pub(crate) fn stop_entries(&mut self) {
        self.folders.values_mut().for_each(Folder::stops);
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
pub(crate) use tests::check;
