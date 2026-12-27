// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **Nothing a person wrote is lost** (TM-35): people edit the files of three
//! devices at random, through crashes and failures, and an oracle of its own
//! follows every file they saved.
//!
//! [`crate::oracle`] asks whether the devices agree. A program that deletes
//! everything everywhere passes it. This one asks what became of the bytes: it
//! holds, for each content a person saved, the paths it has to be at.
//! Only a person's own act on a device that showed the file there takes a path
//! away: saving over it, moving or deleting it. At the end each content has to
//! be in a file at each of its paths, or in a conflict copy beside it. One that
//! is only in an archive counts as lost, since nobody deleted it.
//!
//! Two people who put the same file in the same place have one file there, and
//! who then takes it away takes it from both, if the engine had not written it
//! down for each. A file that one puts back where another has just changed that
//! very file stands for the one that was changed.
//!
//! A person can also delete or overwrite by mistake, and then every device with a
//! key that had the file keeps it (`protocol.md` 4.7 item 9): what an engine took
//! from its disk for another device's change, and what a person took where the
//! engine had written it down, has to read back whole from that device's store.
//!
//! A file that a version replaced which nobody has any more, after a backup was put
//! back, has to stay on the disks that have it until something else replaces it
//! (`Stays`).
//!
//! What excuses the engine:
//! - a power cut that takes back what no sync had written out, unless a record
//!   says the engine had written it down (it promises to do so only with what is
//!   on the disk to stay);
//! - a backup put back, files and store together, which takes back what nobody
//!   else had yet;
//! - what it still does wrong, each by a name of its own, only where it happened
//!   (`Gap`).
//!
//! One thing more it still does wrong, which no script here does: a conflict
//! copy that a person deletes stays on the other devices. For that and each `Gap`
//! a test below (`..._still_...`) holds that it is wrong: it fails once that is
//! mended, and then the excuse goes, or the scripts do it.
//!
//! A file that moves can still be at neither name for a moment on another device,
//! if the new one takes longer to be read than the old one to be proven gone. No
//! script looks for that.
//!
//! No script takes a link away again: before the disk told of the link, that is
//! a deletion of the file it hid (TM-35), and a script does not know when it
//! did.
//!
//! On a device with a read key people edit nothing here: its files are then no
//! longer what its engine says, which the common oracle cannot tell from a
//! fault. A test of its own does that.
//!
//! What cannot be said here yet, since the engine or the simulated disk has no
//! such thing: ignored files, a folder that comes back empty or is another one,
//! an older disk or database alone, joining again, and putting back what a change
//! removed. Nor do the scripts make empty files, which no content tells apart, files of several
//! chunks, other modes, a directory where a file was or a file where a directory
//! was, or names that differ only in case.
//!
//! An act is decided when its turn comes, by what is on the disk at that
//! moment, as a person does ([`Act`]). So any part of a script is a script, and
//! a run that fails is cut down to the fewest acts that still fail, which the
//! report lists.

use core::fmt;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use licketysync_engine::disk::{Seen, Trouble};
use licketysync_engine::inspect::{FileView, Place};
use licketysync_engine::runtime::{Instant, PeerId};
use licketysync_engine::{FolderState, IssueKind};
use licketysync_keys::{FolderId, RecordHash, Tier};

use super::{Plan, Run, p};
use crate::disk::{DiskFault, Edit, SimDisk};
use crate::member::{Ledger, Member, content};
use crate::network::Partition;
use crate::rng::SimRng;
use crate::scenario::{Fault, PutBack, Sim, Watch};
use crate::storage::FailureMode;
use crate::world::MAIN;

/// The files and directories people name; what else is on the disk by then
/// they use too.
const FILES: [&str; 6] = ["f", "g", "d/f", "d/g", "d/e/f", "h/f"];
const DIRS: [&str; 4] = ["d", "d/e", "h", "i"];

/// How close to a store's failure, or to another device's change, a change is
/// that may leave an old version on a sealed device.
const SOON: Duration = Duration::from_secs(10);

/// The files on a device that hold something: where, and what.
type Contents = BTreeMap<String, Vec<u8>>;

/// How long before an act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// This many milliseconds.
    Ms(u64),
    /// This many events of the simulator while something is under way, so that
    /// an act falls between any two steps of the engine and the disk.
    Events(u64),
    /// Until the device's disk is to change a path, or for two seconds, and then
    /// this many events more. The act is at that path if it can be.
    Change(u64),
}

/// What is done, on or to one device.
#[derive(Clone, Debug, PartialEq, Eq)]
enum What {
    /// Just this, whatever is there.
    #[cfg(test)]
    Do(Edit),
    /// Saves a file of this many bytes in place.
    Save(usize),
    /// Saves one as editors do: written beside it, and then renamed.
    SafeSave(usize),
    Mkdir,
    Delete,
    Move,
    /// Puts a link where a file or directory is, which deletes nothing.
    Link,
    /// The system writes everything out.
    Sync,
    /// The process dies, and starts again.
    Crash,
    PowerCut,
    Files(DiskFault),
    /// The store's commits fail.
    Commits,
    /// The store is full.
    StoreFull,
    Watch(Watch),
    /// The device meets no other.
    Apart,
    /// The device's store and files are copied, over an earlier copy.
    BackUp,
    /// That copy takes the place of its store and files, if there is one, and
    /// it starts again.
    PutBack,
}

/// One act; `pick` chooses among what is there, and how long a failure lasts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Act {
    peer: PeerId,
    wait: Wait,
    what: What,
    pick: [u64; 2],
}

impl fmt::Display for Act {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}, {}: {:?}", self.wait, self.peer, self.what)
    }
}

/// One of `all`, if there is one.
fn one_of<T: Clone>(all: &[T], pick: u64) -> Option<T> {
    let at = pick.checked_rem(all.len() as u64)?;
    all.get(usize::try_from(at).ok()?).cloned()
}

/// The number of the content a person saved ([`Person::fresh`]), for a report.
fn number(bytes: &[u8]) -> u64 {
    let first = bytes.first_chunk().copied().unwrap_or_default();
    u64::from_be_bytes(first)
}

/// `edit` in a report: [`Edit`]'s own text has every byte.
fn told(edit: &Edit) -> String {
    match edit {
        Edit::Write { path, content } => {
            format!(
                "saves {path}: #{}, {} bytes",
                number(content),
                content.len()
            )
        }
        other => format!("{other:?}"),
    }
}

/// The path a conflict copy stands beside, if `path` is the name of one.
fn beside(path: &str) -> Option<&str> {
    let (of, hash) = path.strip_suffix(')')?.rsplit_once(" (conflict ")?;
    hash.bytes().all(|b| b.is_ascii_hexdigit()).then_some(of)
}

/// Whether what is at `at` stands for `path`: there, or a conflict copy of it.
fn stands_for(at: &str, path: &str) -> bool {
    at == path || beside(at) == Some(path)
}

/// One path where a content has to be.
#[derive(Clone, Copy, Debug)]
struct Put {
    /// On which device a person put it there.
    by: PeerId,
    /// How many records there were then.
    since: usize,
    /// It has to be there only if a record written since says that it was.
    if_written: bool,
    /// The device may not have known then that a later version had replaced
    /// these bytes ([`unaware`]).
    late: bool,
}

impl Put {
    /// Whether this is another device's file, by the engine's word: the same
    /// bytes were written down there at the same path, and still stood when
    /// they were put here, as far as this device can have known ([`Put::late`]),
    /// never as this device's own; and another person then took them away, which
    /// was written down too. Two people who put the same file in the same place
    /// have one file there. `away` says who took these
    /// bytes from where, and how many records there were.
    fn belongs_to_another(
        &self,
        ledger: &Ledger,
        path: &str,
        bytes: &[u8],
        away: &[(PeerId, String, usize)],
    ) -> bool {
        let is = |(_, at, hash): &(PeerId, String, RecordHash)| {
            at == path && ledger.bytes.get(hash).is_some_and(|b| b == bytes)
        };
        let all = || ledger.written.iter().enumerate();
        // Another version, or a deletion of what is around it.
        let change = |w: &(PeerId, String, RecordHash)| {
            let deleted = within(path, &w.1) && ledger.deletions.contains(&w.2);
            !is(w) && (w.1 == path || deleted)
        };
        let own = all().any(|(n, w)| n >= self.since && w.0 == self.by && is(w));
        !own && all().any(|(first, w)| {
            let mut later = all().skip(first + 1);
            let mut before = later.clone().take_while(|(n, _)| *n < self.since);
            let mut away = away.iter();
            w.0 != self.by
                && is(w)
                && (self.late || !before.any(|(_, w)| change(w)))
                && later.any(|(_, w)| w.0 != self.by && change(w))
                && away.any(|(by, at, n)| *by != self.by && at == path && *n > first)
        })
    }
}

/// A path where a person put a file by hand on `peer`, whose engine held `bytes`
/// to be the last version there.
#[derive(Clone, Debug)]
struct Over {
    peer: PeerId,
    path: String,
    bytes: Vec<u8>,
    /// What the file holds.
    new: Vec<u8>,
    /// How many records there were.
    since: usize,
}

impl Over {
    /// Whether another put the same bytes there after this change and before it
    /// was written down. That is the version this change was made from once more,
    /// so the change comes after it.
    fn comes_after(&self, ledger: &Ledger, path: &str, bytes: &[u8], put: Put) -> bool {
        let mut later = ledger.written.iter().enumerate().skip(self.since);
        let first = later.find(|(_, w)| w.0 == self.peer && w.1 == path);
        self.peer != put.by
            && self.path == path
            && self.bytes == bytes
            && self.since <= put.since
            && self.new != bytes
            && first
                .is_some_and(|(n, w)| n >= put.since && ledger.bytes.get(&w.2) == Some(&self.new))
    }
}

/// Whether a device where a person puts bytes back may not know that a later
/// version has replaced them: its engine still takes them for the version there
/// (`current`), or is stopped, or its store or files are `failing`. Never if the
/// engine has `archived` them from there: that it did for the later version.
/// Each of the three occurs, in the seeds 4471, 19832 and 4199.
const fn unaware(failing: bool, current: bool, archived: bool) -> bool {
    (failing || current) && !archived
}

/// Where one content has to be.
#[derive(Clone, Debug, Default)]
struct Places {
    at: BTreeMap<String, Put>,
    /// The paths a person took it from while it was not one of those: another
    /// had taken it there before. If it is moved back there, that may go
    /// unseen, and then the other's act stands.
    taken: BTreeSet<String>,
    /// Who took it from where by hand and has not put it back, and how many
    /// records there were then.
    away: Vec<(PeerId, String, usize)>,
}

/// Every content people saved, and the paths where it has to be.
#[derive(Clone, Debug, Default)]
struct Wrote(BTreeMap<Vec<u8>, Places>);

/// The files in `one` that `other` does not have, or not with those bytes.
fn only_in<'a>(
    one: &'a Contents,
    other: &'a Contents,
) -> impl Iterator<Item = (&'a String, &'a Vec<u8>)> {
    one.iter()
        .filter(|(path, bytes)| other.get(*path) != Some(*bytes))
}

impl Wrote {
    /// `bytes` were put at `path` on `by`, with `records` written so far, `late`
    /// or not ([`Put::late`]).
    fn put(&mut self, by: PeerId, path: &str, bytes: &[u8], records: usize, late: bool) {
        let places = self.0.entry(bytes.to_vec()).or_default();
        places.away.retain(|(id, at, _)| *id != by || at != path);
        let put = Put {
            by,
            since: records,
            if_written: places.taken.contains(path),
            late,
        };
        places.at.insert(path.to_owned(), put);
    }

    /// A person changed `peer`'s files from `before` to `after`, and by a link
    /// if `link`. What is no longer at a path is gone from it by their will; but
    /// a link deletes nothing that was written down. `late` is [`Put::late`]. The
    /// paths and contents that the act took away.
    fn by_hand(
        &mut self,
        peer: PeerId,
        before: &Contents,
        after: &Contents,
        link: bool,
        late: impl Fn(&str, &[u8]) -> bool,
        ledger: &Ledger,
    ) -> Vec<(String, Vec<u8>)> {
        let mut took = Vec::new();
        for (path, bytes) in only_in(before, after) {
            let Some(places) = self.0.get_mut(bytes) else {
                continue;
            };
            let away = (peer, path.clone(), ledger.written.len());
            let mut place = [path.as_str()].into_iter().chain(beside(path));
            let place = place.find(|p| places.at.contains_key(*p));
            let Some(place) = place else {
                places.taken.insert(path.clone());
                places.away.push(away);
                continue;
            };
            let put = places.at.get(place);
            let stays = put.is_some_and(|put| link && written(ledger, put.since, place, bytes));
            if !stays {
                places.away.push(away);
                places.at.remove(place);
                took.push((place.to_owned(), bytes.clone()));
            }
        }
        for (path, bytes) in only_in(after, before) {
            let late = late(path, bytes);
            self.put(peer, path, bytes, ledger.written.len(), late);
        }
        took
    }

    /// The power failed and took `peer`'s files from `before` to `after`.
    /// What went and was not written down is excused. If the cut undid a
    /// person's act, the file is again where that took it from: `undid` says
    /// so of a path and its bytes. How many are excused.
    fn power_cut(
        &mut self,
        peer: PeerId,
        before: &Contents,
        after: &Contents,
        ledger: &Ledger,
        undid: impl Fn(&str, &[u8]) -> bool,
    ) -> u64 {
        let mut undone = BTreeSet::new();
        for (path, bytes) in only_in(before, after) {
            if let Some(places) = self.0.get_mut(bytes)
                && let Some(put) = places.at.get(path)
                && !written(ledger, put.since, path, bytes)
            {
                places.at.remove(path);
                undone.insert(bytes);
            }
        }
        for (path, bytes) in only_in(after, before) {
            if undone.contains(bytes) || undid(path, bytes) {
                self.put(peer, path, bytes, ledger.written.len(), false);
            }
        }
        undone.len() as u64
    }

    /// The first content that is not where it has to be, if one is not: `files`
    /// are each device's, `archived` whether an archive has it. One that is only
    /// there passes if `excused` says so of its path and bytes; how many did.
    fn check(
        &self,
        files: &[(PeerId, Contents)],
        ledger: &Ledger,
        over: &[Over],
        archived: impl Fn(&[u8]) -> bool,
        excused: impl Fn(&str, &Vec<u8>) -> bool,
    ) -> Result<u64, String> {
        let mut passed = 0;
        for (bytes, places) in &self.0 {
            for (path, put) in &places.at {
                if put.if_written && !written(ledger, put.since, path, bytes) {
                    continue;
                }
                let all = files
                    .iter()
                    .flat_map(|(id, f)| f.iter().map(move |x| (id, x)));
                let at: Vec<_> = all.filter(|(_, (_, b))| *b == bytes).collect();
                if at.iter().any(|(_, (p, _))| stands_for(p, path)) {
                    continue;
                }
                if put.belongs_to_another(ledger, path, bytes, &places.away)
                    || over
                        .iter()
                        .any(|o| o.comes_after(ledger, path, bytes, *put))
                {
                    continue;
                }
                let n = number(bytes);
                let kept = archived(bytes);
                if (!at.is_empty() || kept) && excused(path, bytes) {
                    passed += 1;
                    continue;
                }
                return Err(if let Some((id, (p, _))) = at.first() {
                    format!("#{n}, which a person has at {path}, is only at {p} on {id}")
                } else if kept {
                    format!("#{n}, which a person has at {path}, is only in an archive")
                } else {
                    format!("#{n}, which a person has at {path}, is lost")
                });
            }
        }
        Ok(passed)
    }
}

/// Whether `inner` is `outer` or beneath it.
fn within(inner: &str, outer: &str) -> bool {
    let rest = inner.strip_prefix(outer);
    rest.is_some_and(|r| r.is_empty() || r.starts_with('/'))
}

/// What a person took from a path by hand, or put there: the bytes, the path, and
/// how many records there were then.
type ByHand = (Vec<u8>, String, usize);

/// A device's backup.
#[derive(Clone, Debug)]
struct Backup {
    at: Instant,
    /// How many records there were then.
    records: usize,
    /// What its person had taken by then.
    taken: BTreeSet<ByHand>,
    /// What its person had put where it was to be then.
    put: BTreeSet<ByHand>,
}

/// What the devices hold, and where.
type Held = BTreeSet<(String, Vec<u8>)>;

/// A device's store and files put back from a backup, by how many records there
/// were.
#[derive(Clone, Debug)]
struct Restored {
    peer: PeerId,
    /// At the backup.
    from: usize,
    /// When it was put back.
    until: usize,
    /// What its person took in between.
    undone: BTreeSet<ByHand>,
}

impl Restored {
    /// Whether the device had last written, since the backup, that `bytes` were
    /// not at `path` any more, and after the restore no more that they are, though
    /// its person put them there by hand after it, which is `put`: it cannot tell
    /// that from what the backup had.
    fn seems_untouched(&self, ledger: &Ledger, path: &str, bytes: &Vec<u8>, put: Put) -> bool {
        let of = |w: &&(PeerId, String, RecordHash)| w.0 == self.peer;
        let is = |hash: &RecordHash| ledger.bytes.get(hash) == Some(bytes);
        let between = ledger.written.iter().take(self.until).skip(self.from);
        let mut newest_first = between.rev().filter(of);
        let last = newest_first.find(|w| within(path, &w.1));
        let mut again = ledger.written.iter().skip(self.until).filter(of);
        put.by == self.peer
            && put.since >= self.until
            && last.is_some_and(|(_, _, hash)| !is(hash))
            && !again.any(|(_, at, hash)| at == path && is(hash))
    }
}

/// A file that a device has to keep, since the version that replaced it is nowhere
/// any more (`protocol.md` 4.4, "A version whose content is not here").
#[derive(Clone, Debug)]
struct Stays {
    peer: PeerId,
    path: String,
    bytes: Vec<u8>,
    /// Its version.
    record: RecordHash,
    /// Those that replaced it, or were put beside it, and are nowhere.
    lost: Vec<RecordHash>,
    /// How many records there were.
    since: usize,
}

/// How often a script did what, by what came of it.
type Did = BTreeMap<&'static str, u64>;

/// The people of one run and what they do.
#[derive(Clone, Debug)]
pub struct Person {
    script: Script,
    folder: FolderId,
    wrote: Wrote,
    did: Did,
    gone: Vec<String>,
    /// Each device's last backup.
    backed_up: BTreeMap<PeerId, Backup>,
    restored: Vec<Restored>,
    /// Which files have to stay on whose disk since.
    stays: Vec<Stays>,
    /// The version that each device's engine held to be at each path when last
    /// looked at.
    bases: BTreeMap<PeerId, BTreeMap<String, RecordHash>>,
    /// What people changed that an engine had on record.
    edits: Vec<Over>,
    /// Whose store failed, from when and until when.
    broke: Vec<(PeerId, Instant, Instant)>,
    /// Whose files failed, likewise.
    stuck: Vec<(PeerId, Instant, Instant)>,
    /// How many records there were at each act.
    acted: Vec<(Instant, usize)>,
    /// What each device's person took from a path, and the disk's
    /// [`SimDisk::syncs`] then.
    took: Vec<(PeerId, String, Vec<u8>, u64)>,
    /// The path the disk was to change when an act waited for that.
    aim: Option<String>,
    /// Until when each device's files take no edit.
    shut: BTreeMap<PeerId, Instant>,
    /// By when every failure has passed.
    over: Instant,
    /// The last content's number.
    last: u64,
    /// What was done, a line each, for the report of a failure.
    log: Vec<String>,
}

/// What the engine still does wrong, and is excused. Each goes with the change
/// that mends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gap {
    /// A sealed device keeps what was in a directory that was deleted, and then
    /// the one around it, while it was away.
    SealedKeepsNested,
    /// A sealed device keeps an old version of a file that was replaced or
    /// deleted while a store failed, its own or another's, or soon after.
    SealedKeepsReplaced,
    /// A sealed device keeps an old version of a file that two devices changed
    /// within seconds of each other.
    SealedKeepsContested,
    /// An empty directory stays on one device where a person deleted or moved
    /// it, or what is around or in it: if a new file in it moved away before it
    /// was written down, and it may be otherwise too.
    EmptyDirectoryStays,
    /// After a device was put back from a backup, files and store together, its
    /// person put back by hand what it no longer knows that it had written off,
    /// which is no change to it.
    UnnoticedRestore,
}

/// Every excuse there is.
const GAPS: &[Gap] = &[
    Gap::SealedKeepsNested,
    Gap::SealedKeepsReplaced,
    Gap::SealedKeepsContested,
    Gap::EmptyDirectoryStays,
    Gap::UnnoticedRestore,
];

/// What a run is made from.
#[derive(Clone, Debug)]
struct Script {
    name: &'static str,
    seed: u64,
    /// The third device's tier; it edits only with the write key.
    third: Tier,
    /// Each act waits until the one before is on every device, whose files are
    /// then just the editor's.
    calm: bool,
    /// People also delete, move and link conflict copies.
    copies: bool,
    /// The run keeps every event.
    traced: bool,
    /// What the engine is known to do wrong is excused.
    excused: &'static [Gap],
    acts: Vec<Act>,
}

/// `disk`'s files that hold something.
fn files(disk: &SimDisk, folder: FolderId) -> Contents {
    let of = disk.paths().filter(|at| at.0 == folder);
    of.filter_map(|at| Some((at.1.clone(), disk.content(at)?.to_vec())))
        .filter(|(_, bytes)| !bytes.is_empty())
        .collect()
}

/// The files on `disk` that a placement has moved aside and that hold something.
fn aside(disk: &SimDisk, folder: FolderId) -> Contents {
    let of = disk.aside(folder).filter(|(_, bytes)| !bytes.is_empty());
    of.map(|(path, bytes)| (path.to_owned(), bytes.to_vec()))
        .collect()
}

/// Everything on `disk`: each file's bytes, `None` for a directory.
fn tree(disk: &SimDisk, folder: FolderId) -> BTreeMap<String, Option<Vec<u8>>> {
    let of = disk.paths().filter(|at| at.0 == folder);
    of.map(|at| (at.1.clone(), disk.content(at).map(<[u8]>::to_vec)))
        .collect()
}

/// Whether a record written after the first `since` says `path` held `bytes`.
fn written(ledger: &Ledger, since: usize, path: &str, bytes: &[u8]) -> bool {
    let mut at = ledger
        .written
        .iter()
        .skip(since)
        .filter(|(_, p, _)| p == path);
    at.any(|(_, _, hash)| ledger.bytes.get(hash).is_some_and(|b| b == bytes))
}

impl Person {
    fn new(script: Script, folder: FolderId) -> Self {
        Self {
            script,
            folder,
            wrote: Wrote::default(),
            did: Did::default(),
            gone: Vec::new(),
            backed_up: BTreeMap::new(),
            stays: Vec::new(),
            restored: Vec::new(),
            bases: BTreeMap::new(),
            edits: Vec::new(),
            broke: Vec::new(),
            stuck: Vec::new(),
            acted: Vec::new(),
            took: Vec::new(),
            aim: None,
            shut: BTreeMap::new(),
            over: Instant::ZERO,
            last: 0,
            log: Vec::new(),
        }
    }

    fn count(&mut self, what: &'static str, n: u64) {
        *self.did.entry(what).or_default() += n;
    }

    /// Does every act, and waits until every failure has passed.
    pub(super) fn act(&mut self, run: &mut Run) -> Result<(), String> {
        for (n, act) in self.script.acts.clone().into_iter().enumerate() {
            self.wait(&mut run.sim, act.peer, act.wait);
            self.one(run, &act);
            if self.script.calm {
                self.settled(run, &act)
                    .map_err(|e| format!("act {n} ({act}): {e}"))?;
            }
        }
        run.sim.run_until(self.over);
        Ok(())
    }

    fn wait(&mut self, sim: &mut Sim<Member>, peer: PeerId, wait: Wait) {
        self.aim = None;
        match wait {
            Wait::Ms(ms) => {
                let until = sim.now().saturating_add(Duration::from_millis(ms));
                sim.run_until(until);
            }
            Wait::Change(n) => {
                let until = sim.now().saturating_add(Duration::from_secs(2));
                while sim.now() < until && self.changing(sim, peer).is_none() && sim.step() {}
                let aim = self.changing(sim, peer);
                self.wait(sim, peer, Wait::Events(n));
                self.aim = aim;
            }
            Wait::Events(n) => {
                for _ in 0..n {
                    if sim.in_flight() == 0 || !sim.step() {
                        break;
                    }
                    self.count("waits for an event", 1);
                }
            }
        }
    }

    /// The path that `peer`'s disk is changing.
    fn changing(&self, sim: &Sim<Member>, peer: PeerId) -> Option<String> {
        sim.disk(peer).and_then(|d| d.changing(self.folder))
    }

    fn one(&mut self, run: &mut Run, act: &Act) {
        let peer = act.peer;
        let now = run.sim.now();
        let lasts = Duration::from_millis(200 + act.pick[0] % 6000);
        let until = now.saturating_add(lasts);
        self.acted.push((now, run.ledger.borrow().written.len()));
        if matches!(act.what, What::Commits | What::StoreFull) {
            self.broke.push((peer, now, until));
        }
        self.look(&run.sim, peer);
        let fault = match act.what.clone() {
            #[cfg(test)]
            What::Do(edit) => return self.hand(run, peer, edit),
            What::Save(_)
            | What::SafeSave(_)
            | What::Mkdir
            | What::Delete
            | What::Move
            | What::Link
            | What::Sync => {
                if self.shut.get(&peer).is_none_or(|until| *until < now) {
                    self.edit(run, act);
                }
                return;
            }
            What::PowerCut => {
                self.cut_power(run, peer);
                Fault::Restart { peer, at: until }
            }
            What::BackUp => {
                let written = run.ledger.borrow().written.len();
                let backup = Backup {
                    at: now,
                    records: written,
                    taken: self.taken_by(peer),
                    put: self.put_by(peer),
                };
                self.backed_up.insert(peer, backup);
                Fault::BackUp { peer, at: now }
            }
            What::PutBack => {
                let Some(backup) = self.backed_up.get(&peer).cloned() else {
                    return;
                };
                // What one that is off had in its store cannot be told here.
                if run.sim.peer(peer).and_then(Member::engine).is_none() {
                    return;
                }
                let (since, before) = (backup.at, self.held(run, None));
                // What it still sends first.
                run.sim.inject(Fault::Crash { peer, at: now });
                run.sim.run_until(now);
                if self.others_know(&run.sim, peer) {
                    self.put_back(run, peer, &backup, &before);
                    self.broke.push((peer, since, until));
                }
                Fault::Restart { peer, at: until }
            }
            What::Crash => {
                run.sim.inject(Fault::Crash { peer, at: now });
                Fault::Restart { peer, at: until }
            }
            What::Files(fault) => {
                self.stuck.push((peer, now, until));
                if matches!(
                    fault,
                    DiskFault::Gone | DiskFault::ReadOnly | DiskFault::Full
                ) {
                    self.shut.insert(peer, until);
                }
                Fault::FilesFail {
                    peer,
                    from: now,
                    until,
                    fault,
                }
            }
            What::Commits => Fault::CommitsFail {
                peer,
                from: now,
                until,
                mode: FailureMode::DropsStaged,
            },
            What::StoreFull => Fault::DiskFull {
                peer,
                from: now,
                until,
            },
            What::Watch(how) => Fault::WatchFails {
                peer,
                from: now,
                until,
                how,
            },
            What::Apart => Fault::Partition {
                partition: Partition::isolate(peer, (0..3).map(p).filter(|q| *q != peer)),
                from: now,
                until,
            },
        };
        self.note(now, peer, &format!("{fault:?}"));
        run.sim.inject(fault);
        self.over = self.over.max(until);
    }

    /// `peer`'s files, one that a placement has moved aside for a moment
    /// included.
    fn files(&self, sim: &Sim<Member>, peer: PeerId) -> Contents {
        let Some(disk) = sim.disk(peer) else {
            return Contents::new();
        };
        let mut all = aside(disk, self.folder);
        all.extend(files(disk, self.folder));
        all
    }

    fn cut_power(&mut self, run: &mut Run, peer: PeerId) {
        // Whatever else falls on this instant first.
        run.sim.run_until(run.sim.now());
        let before = self.files(&run.sim, peer);
        let at = run.sim.now();
        let syncs = run.sim.disk(peer).map(SimDisk::syncs);
        run.sim.inject(Fault::PowerCut { peer, at });
        run.sim.run_until(at);
        let after = self.files(&run.sim, peer);
        self.note(at, peer, "loses power");
        let ledger = run.ledger.borrow();
        let took = &self.took;
        let undid = |path: &str, bytes: &[u8]| {
            let mut took = took.iter().filter(|t| t.0 == peer && Some(t.3) == syncs);
            took.any(|t| t.1 == path && t.2 == bytes)
        };
        let excused = self.wrote.power_cut(peer, &before, &after, &ledger, undid);
        drop(ledger);
        self.count("loses to a power cut", excused);
        self.took.retain(|t| t.0 != peer);
    }

    /// What `peer`'s person has taken by hand.
    fn taken_by(&self, peer: PeerId) -> BTreeSet<ByHand> {
        let all = self.wrote.0.iter();
        let all = all.flat_map(|(bytes, places)| places.away.iter().map(move |a| (bytes, a)));
        all.filter(|(_, away)| away.0 == peer)
            .map(|(bytes, (_, path, n))| (bytes.clone(), path.clone(), *n))
            .collect()
    }

    /// What `peer`'s person has put where it is to be.
    fn put_by(&self, peer: PeerId) -> BTreeSet<ByHand> {
        let all = self.wrote.0.iter();
        let all = all.flat_map(|(bytes, places)| places.at.iter().map(move |a| (bytes, a)));
        all.filter(|(_, (_, put))| put.by == peer)
            .map(|(bytes, (path, put))| (bytes.clone(), path.clone(), put.since))
            .collect()
    }

    /// What is on any disk but `except`'s, a conflict copy at its path too, or in
    /// any such store as a version.
    fn held(&self, run: &Run, except: Option<PeerId>) -> Held {
        let mut has = Held::new();
        let ids = run.world.ids().into_iter();
        for id in ids.filter(|id| Some(*id) != except) {
            for (path, bytes) in self.files(&run.sim, id) {
                has.extend(beside(&path).map(|of| (of.to_owned(), bytes.clone())));
                has.insert((path, bytes));
            }
            let engine = run.sim.peer(id).and_then(Member::engine);
            let Some((engine, store)) = engine.zip(run.sim.storage(id)) else {
                continue;
            };
            for file in engine.files(&self.folder) {
                let read = |h: &RecordHash| engine.read_file(store, &self.folder, h).ok();
                let heads = file.heads.iter().filter(|h| h.is_file());
                let all = heads.filter_map(|h| read(&h.hash));
                has.extend(all.map(|bytes| (file.path.clone(), bytes)));
            }
        }
        has
    }

    /// `peer` is put back as it was at `backup`. A content that was `held`
    /// somewhere where it was to be, and is nowhere any more, went with that; one
    /// that was missing before is lost all the same. What its person had put there
    /// since the backup is no longer that, though the backup may have it there from
    /// before.
    fn put_back(&mut self, run: &mut Run, peer: PeerId, backup: &Backup, held: &Held) {
        let at = run.sim.now();
        let (of, what) = (peer, PutBack::Both);
        run.sim.inject(Fault::PutBack { peer, of, at, what });
        run.sim.run_until(at);
        self.note(at, peer, "is put back from its backup");
        let (has, elsewhere) = (self.held(run, None), self.held(run, Some(peer)));
        let mut lost = 0;
        let mut struck = Held::new();
        for (bytes, places) in &mut self.wrote.0 {
            let before = places.at.len();
            places.at.retain(|path, put| {
                let one = (path.clone(), bytes.clone());
                let by_hand = (bytes.clone(), path.clone(), put.since);
                let undone = put.by == peer && !backup.put.contains(&by_hand);
                let has = if undone { &elsewhere } else { &has };
                let stays = has.contains(&one) || !held.contains(&one);
                if !stays && !has.contains(&one) {
                    struck.insert(one);
                }
                stays
            });
            lost += (before - places.at.len()) as u64;
        }
        self.count("is put back", 1);
        self.count("loses to a backup put back", lost);
        let until = run.ledger.borrow().written.len();
        let undone = self.taken_by(peer);
        let undone = undone.difference(&backup.taken).cloned().collect();
        let from = backup.records;
        self.restored.push(Restored {
            peer,
            from,
            until,
            undone,
        });
        self.took.retain(|t| t.0 != peer);
        self.bases.remove(&peer);
        self.stays.retain(|s| s.peer != peer);
        for id in run.world.ids().into_iter().filter(|id| *id != peer) {
            self.has_to_keep(run, id, &struck);
        }
        run.ledger.borrow_mut().put_back(peer);
    }

    /// `peer` holds the records of versions that nobody has any more (`struck`),
    /// and may have the files that they were to replace.
    fn has_to_keep(&mut self, run: &Run, peer: PeerId, struck: &Held) {
        let Some(engine) = run.sim.peer(peer).and_then(Member::engine) else {
            return;
        };
        let disk = self.files(&run.sim, peer);
        let ledger = run.ledger.borrow();
        let mut found = Vec::new();
        for f in engine.files(&self.folder) {
            let own = f.bases.iter().find(|(place, _)| *place == Place::Path);
            let own = own.and_then(|(_, record)| Some((*record, ledger.bytes.get(record)?)));
            let own = own.filter(|(_, b)| disk.get(&f.path) == Some(*b));
            let Some((record, bytes)) = own else {
                continue;
            };
            let gone = |h: &RecordHash| {
                let content = ledger.bytes.get(h);
                content.is_some_and(|b| b != bytes && struck.contains(&(f.path.clone(), b.clone())))
            };
            // Another version there may have replaced the same file.
            if !f.heads.is_empty() && f.heads.iter().all(|h| gone(&h.hash)) {
                found.push(Stays {
                    peer,
                    path: f.path.clone(),
                    bytes: bytes.clone(),
                    record,
                    lost: f.heads.iter().map(|h| h.hash).collect(),
                    since: ledger.written.len(),
                });
            }
        }
        drop(ledger);
        self.count("has a file whose replacement is lost", found.len() as u64);
        self.stays.extend(found);
    }

    /// Whether each file that has to stay did: unless another version than those that
    /// are lost replaced it or one with its bytes, something was written above its path
    /// since or deleted there ever, or what replaced it turned up.
    fn stayed(&self, run: &Run, ledger: &Ledger) -> Result<(), String> {
        for s in &self.stays {
            // Another version there with its bytes takes its place, and then goes
            // with what replaced that one.
            let bytes = |h: &RecordHash| ledger.bytes.get(h) == Some(&s.bytes);
            let there = ledger.written.iter().filter(|w| w.1 == s.path);
            let same = there.map(|w| w.2).filter(bytes);
            let same: Vec<RecordHash> = same.chain([s.record]).collect();
            let mut written = ledger.written.iter().enumerate();
            let replaced = |(n, (_, at, hash)): (usize, &(PeerId, String, RecordHash))| {
                if *at == s.path {
                    let known = |old: &RecordHash| ledger.replaces(hash, old) == Some(false);
                    return !s.lost.contains(hash) && *hash != s.record && !same.iter().all(known);
                }
                within(&s.path, at) && (n >= s.since || ledger.deletions.contains(hash))
            };
            if written.any(replaced) {
                continue;
            }
            let engine = run.sim.peer(s.peer).and_then(Member::engine);
            let files = engine.map(|e| e.files(&self.folder)).unwrap_or_default();
            let of = files.iter().find(|f| f.path == s.path);
            let disk = self.files(&run.sim, s.peer);
            let is =
                |(at, bytes): (&String, &Vec<u8>)| *bytes == s.bytes && stands_for(at, &s.path);
            let lost = |f: &FileView| s.lost.iter().all(|h| f.not_here.contains(h));
            if of.is_some_and(lost) && !disk.iter().any(is) {
                let (n, path, peer) = (number(&s.bytes), &s.path, s.peer);
                return Err(format!(
                    "{peer} let go of #{n} at {path} for a version that nobody has"
                ));
            }
        }
        Ok(())
    }

    /// Whether every other device that was put back has heard since what there is.
    /// Two that were put back at once can only tell each other of what both forgot
    /// (`protocol.md` 4.4, "Why it is safe" 8).
    fn others_know(&self, sim: &Sim<Member>, peer: PeerId) -> bool {
        let mut others = self.restored.iter().filter(|r| r.peer != peer);
        others.all(|r| {
            let engine = sim.peer(r.peer).and_then(Member::engine);
            let view = engine.and_then(|e| e.folder(&self.folder));
            // What nobody has any more may lack for ever.
            view.is_some_and(|v| match v.state {
                FolderState::UpToDate => true,
                FolderState::Syncing {
                    rounds_pending,
                    open_on,
                    ..
                } => rounds_pending == 0 && open_on > 0,
                _ => false,
            })
        })
    }

    /// Which version `peer`'s engine holds to be at each path, if it runs and has
    /// opened the folder.
    fn look(&mut self, sim: &Sim<Member>, peer: PeerId) {
        let Some(engine) = sim.peer(peer).and_then(Member::engine) else {
            return;
        };
        let files = engine.files(&self.folder);
        if files.is_empty() {
            return;
        }
        let bases = files.into_iter().filter_map(|f| {
            let base = f.bases.iter().find(|(place, _)| *place == Place::Path)?.1;
            Some((f.path, base))
        });
        self.bases.insert(peer, bases.collect());
    }

    /// One edit of `peer`'s files, and who has to be where after it.
    fn hand(&mut self, run: &mut Run, peer: PeerId, edit: Edit) {
        self.look(&run.sim, peer);
        let before = self.files(&run.sim, peer);
        self.note(run.sim.now(), peer, &told(&edit));
        let link = matches!(edit, Edit::Link { .. });
        let what = match edit {
            Edit::Write { .. } => "saves",
            Edit::Mkdir { .. } => "makes a directory",
            Edit::Delete { .. } => "deletes",
            Edit::Rename { .. } => "moves",
            Edit::Link { .. } => "links",
            Edit::Sync => "syncs",
        };
        let all = |sim: &Sim<Member>| {
            let disk = sim.disk(peer)?;
            let looks = disk.paths().filter(|at| at.0 == self.folder);
            Some(
                looks
                    .map(|at| (at.1.clone(), disk.look(at)))
                    .collect::<Vec<_>>(),
            )
        };
        let was = all(&run.sim);
        let dirs = match &edit {
            Edit::Delete { path } => vec![path],
            Edit::Rename { from, to } => vec![from, to],
            _ => Vec::new(),
        };
        self.gone.extend(dirs.into_iter().cloned());
        let now = run.sim.now();
        let retried = Duration::from_secs(2);
        let fails = |spans: &[(PeerId, Instant, Instant)], retried| {
            spans.iter().any(|(id, from, until)| {
                *id == peer && *from <= now && now <= until.saturating_add(retried)
            })
        };
        let stopped = run.sim.peer(peer).and_then(Member::engine).is_none();
        let failing = stopped || fails(&self.broke, retried) || fails(&self.stuck, retried);
        let engine = run.sim.peer(peer).and_then(Member::engine);
        let known = engine.map(|e| e.files(&self.folder)).unwrap_or_default();
        let known = known.into_iter().filter_map(|f| Some((f.path, f.current?)));
        let known: BTreeMap<String, RecordHash> = known.collect();
        let at_work = run.sim.in_flight() > 0;
        let syncs = run.sim.disk(peer).map_or(0, SimDisk::syncs);
        run.sim.edit(peer, self.folder, edit);
        // What was aside behind a file that went is not there by this act.
        let mut after = self.files(&run.sim, peer);
        let disk = run.sim.disk(peer);
        let real = disk.map(|d| files(d, self.folder)).unwrap_or_default();
        after.retain(|path, bytes| real.contains_key(path) || before.get(path) == Some(bytes));
        let synced = run.sim.disk(peer).map_or(0, SimDisk::syncs) > syncs;
        if synced || was != all(&run.sim) {
            self.count(what, 1);
        }
        if before != after {
            self.count("changes files while the engine works", at_work.into());
        }
        self.stays.retain(|s| {
            let took = |(at, bytes): (&String, &Vec<u8>)| {
                stands_for(at, &s.path) && *bytes == s.bytes && after.get(at) != Some(bytes)
            };
            s.peer != peer || !before.iter().any(took)
        });
        let ledger = run.ledger.borrow();
        for (path, base) in self.bases.get(&peer).into_iter().flatten() {
            if let Some(new) = after.get(path).filter(|new| before.get(path) != Some(*new))
                && let Some(bytes) = ledger.bytes.get(base)
            {
                self.edits.push(Over {
                    peer,
                    path: path.clone(),
                    bytes: bytes.clone(),
                    new: new.clone(),
                    since: ledger.written.len(),
                });
            }
        }
        let late = |path: &str, bytes: &[u8]| {
            let current = known.get(path).and_then(|head| ledger.bytes.get(head));
            let mut archive = disk.into_iter().flat_map(SimDisk::archive);
            let archived = archive.any(|(at, was)| at.1 == path && was == bytes);
            unaware(failing, current.is_some_and(|c| c == bytes), archived)
        };
        let took = self
            .wrote
            .by_hand(peer, &before, &after, link, late, &ledger);
        let took = took.into_iter().map(|(p, b)| (peer, p, b, syncs));
        self.took.extend(took);
    }

    fn note(&mut self, at: Instant, peer: PeerId, what: &str) {
        self.log.push(format!("{at} {peer} {what}"));
    }

    /// New bytes, never the same twice.
    fn fresh(&mut self, len: usize) -> Vec<u8> {
        self.last += 1;
        let mut bytes = self.last.to_be_bytes().to_vec();
        bytes.extend(content(self.script.seed, self.last, len));
        bytes
    }

    /// Whether a person does something with `path` on `disk`. A link, and what
    /// is above or beneath one, they leave alone, and a conflict copy unless the
    /// script says otherwise.
    fn free(&self, disk: &SimDisk, path: &str) -> bool {
        let at = (self.folder, path.to_owned());
        let mut all = disk.paths().filter(|q| q.0 == self.folder);
        !matches!(disk.look(&at), Seen::Foreign | Seen::Unseen)
            && !all.any(|q| {
                let copy = !self.script.copies && beside(&q.1).is_some();
                within(&q.1, path) && (copy || disk.look(q) == Seen::Foreign)
            })
    }

    fn edit(&mut self, run: &mut Run, act: &Act) {
        let peer = act.peer;
        let [first, second] = act.pick;
        let Some(disk) = run.sim.disk(peer) else {
            return;
        };
        let names = |of: &[&str]| of.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let there = disk.paths().filter(|at| at.0 == self.folder);
        let (files, dirs): (Vec<String>, Vec<String>) = there
            .map(|at| at.1.clone())
            .filter(|path| self.free(disk, path))
            .partition(|path| disk.content(&(self.folder, path.clone())).is_some());
        let of = |new: &[&str], old: &[String]| -> Vec<String> {
            let all = names(new).into_iter().chain(old.iter().cloned());
            all.filter(|p| self.free(disk, p)).collect()
        };
        let (new_files, new_dirs) = (of(&FILES, &files), of(&DIRS, &dirs));
        let (file, dir) = (one_of(&new_files, second), one_of(&new_dirs, second));
        let any: Vec<String> = files.iter().chain(&dirs).cloned().collect();
        let aim = self.aim.clone().filter(|path| self.free(disk, path));
        let new = |path: &String| files.contains(path) || FILES.contains(&path.as_str());
        let file = aim.clone().filter(new).or(file);
        let there = aim.filter(|path| any.contains(path));
        let any = there.or_else(|| one_of(&any, first));
        let aimed = self.aim.is_some() && self.aim == file;
        self.count("aims at a change", aimed.into());
        let edit = match act.what {
            What::Save(len) => file.map(|path| Edit::Write {
                path,
                content: self.fresh(len),
            }),
            What::SafeSave(len) => {
                if let Some(path) = file {
                    self.safe_save(run, peer, &path, len, first);
                }
                None
            }
            What::Mkdir => dir.map(|path| Edit::Mkdir { path }),
            What::Delete => any.map(|path| Edit::Delete { path }),
            What::Move => any.and_then(|from| {
                let to = if files.contains(&from) {
                    new_files
                } else {
                    new_dirs
                };
                let to: Vec<String> = to.into_iter().filter(|to| !within(to, &from)).collect();
                one_of(&to, second).map(|to| Edit::Rename { from, to })
            }),
            What::Link => any.map(|path| Edit::Link { path }),
            _ => Some(Edit::Sync),
        };
        if let Some(edit) = edit {
            self.hand(run, peer, edit);
        }
    }

    /// Saves `path` as editors do, with a moment between the steps.
    fn safe_save(&mut self, run: &mut Run, peer: PeerId, path: &str, len: usize, how: u64) {
        self.count("saves safely", 1);
        let (new, old) = (format!("{path}.new"), format!("{path}.old"));
        let rename = |from: &str, to: &str| Edit::Rename {
            from: from.to_owned(),
            to: to.to_owned(),
        };
        let delete = |path: &str| Edit::Delete {
            path: path.to_owned(),
        };
        let write = Edit::Write {
            path: new.clone(),
            content: self.fresh(len),
        };
        let steps = match how % 3 {
            0 => vec![write, rename(&new, path)],
            1 => vec![write, rename(path, &old), rename(&new, path), delete(&old)],
            _ => vec![write, delete(path), rename(&new, path)],
        };
        for (n, step) in steps.into_iter().enumerate() {
            self.hand(run, peer, step);
            self.wait(&mut run.sim, peer, Wait::Ms((how >> (8 * n)) % 2500));
        }
    }

    /// In a calm run: every device's files are the editor's, soon.
    fn settled(&self, run: &mut Run, act: &Act) -> Result<(), String> {
        let of = |sim: &Sim<Member>, id| sim.disk(id).map(|d| tree(d, self.folder));
        let want = of(&run.sim, act.peer);
        let limit = run.sim.now().saturating_add(Duration::from_secs(300));
        // The watcher's delay first: until then nothing is under way.
        let end = run.sim.run_until_quiescent(limit);
        if !(end.converged && end.quiescent) {
            return Err("the devices do not agree".to_owned());
        }
        for id in run.world.ids() {
            if run.world.tier(id, MAIN) != Some(Tier::Sealed) && of(&run.sim, id) != want {
                return Err(format!("{id} does not have the files of {}", act.peer));
            }
        }
        Ok(())
    }

    /// Every content is where it has to be (module documentation).
    pub(super) fn check(&self, run: &Run) -> Result<u64, String> {
        let ids = run.world.ids().into_iter();
        let ids: Vec<PeerId> = ids
            .filter(|id| run.world.tier(*id, MAIN) != Some(Tier::Sealed))
            .collect();
        let files: Vec<_> = ids.iter().map(|id| (*id, self.kept(run, *id))).collect();
        let archived = |bytes: &[u8]| {
            let disks = ids.iter().filter_map(|id| run.sim.disk(*id));
            disks.flat_map(SimDisk::archive).any(|(_, b)| b == bytes)
        };
        let ledger = run.ledger.borrow();
        let excused = |path: &str, bytes: &Vec<u8>| {
            let mut restored = self.restored.iter();
            let is = |gap| self.script.excused.contains(&gap);
            let put = self
                .wrote
                .0
                .get(bytes)
                .and_then(|places| places.at.get(path));
            is(Gap::UnnoticedRestore)
                && put.is_some_and(|put| {
                    restored.any(|r| r.seems_untouched(&ledger, path, bytes, *put))
                })
        };
        self.stale(run, &ledger, &self.broken(&ledger))?;
        self.stayed(run, &ledger)?;
        for id in &ids {
            self.leftover(run, *id)?;
            let mut held = run.sim.disk(*id).into_iter();
            if let Some((path, _)) = held.find_map(|d| d.aside(self.folder).next()) {
                return Err(format!("{id} keeps what was at {path} out of sight"));
            }
        }
        for id in &ids {
            self.can_be_put_back(run, *id, &ledger)?;
        }
        self.wrote
            .check(&files, &ledger, &self.edits, archived, excused)
    }

    /// Whether `id` still has all that its engine took from its disk for another
    /// device's change, and all that its own person took once the engine had
    /// written it down there: as a version, or as one that went and is kept, whole
    /// (`protocol.md` 4.7 item 9). No script lasts for the hour that the least of
    /// them is.
    fn can_be_put_back(&self, run: &Run, id: PeerId, ledger: &Ledger) -> Result<(), String> {
        let sim = &run.sim;
        let Some((engine, store)) = sim.peer(id).and_then(Member::engine).zip(sim.storage(id))
        else {
            return Ok(());
        };
        let view = engine.folder(&self.folder);
        let lost = view.iter().flat_map(|v| &v.losses);
        let lost = lost.filter_map(|l| engine.read_kept(store, &self.folder, &l.record).ok());
        let files = engine.files(&self.folder);
        let heads = files.iter().flat_map(|f| &f.heads).filter(|h| h.is_file());
        let heads = heads.filter_map(|h| engine.read_file(store, &self.folder, &h.hash).ok());
        let has: BTreeSet<Vec<u8>> = lost.chain(heads).collect();
        let versions: BTreeSet<&[u8]> = ledger.bytes.values().map(Vec::as_slice).collect();
        let archive = sim.disk(id).into_iter().flat_map(SimDisk::archive);
        // What was in no record yet is a file only an archive has.
        let archive = archive.filter(|(_, bytes)| versions.contains(bytes));
        for (at, bytes) in archive {
            if !has.contains(bytes) {
                let n = number(bytes);
                return Err(format!(
                    "{id} took #{n} from {} and cannot put it back",
                    at.1
                ));
            }
        }
        for (bytes, places) in &self.wrote.0 {
            let own = |(by, path, n): &&(PeerId, String, usize)| {
                // Not what a backup put back made it forget.
                let forgot = |n| {
                    let mut restored = self.restored.iter().filter(|r| r.peer == id);
                    restored.any(|r| (r.from..r.until).contains(&n))
                };
                let all = ledger.written.iter().enumerate();
                let mut all = all.filter(|(n, _)| !forgot(*n)).map(|(_, w)| w);
                let undone = |r: &Restored| {
                    let taken = (bytes.clone(), path.clone(), *n);
                    r.peer == id && r.undone.contains(&taken)
                };
                *by == id
                    && !self.restored.iter().any(undone)
                    && all.any(|(p, at, hash)| {
                        p == by && at == path && ledger.bytes.get(hash) == Some(bytes)
                    })
            };
            if let Some((_, path, _)) = places.away.iter().find(own)
                && !has.contains(bytes)
            {
                let n = number(bytes);
                return Err(format!(
                    "a person took #{n} from {path} on {id}, which cannot put it back"
                ));
            }
        }
        Ok(())
    }

    /// The records written while a store failed, or by the first act 10 s after.
    fn broken(&self, ledger: &Ledger) -> Vec<core::ops::Range<usize>> {
        let count = |at: Instant| {
            let after = self.acted.iter().find(|(then, _)| *then >= at);
            after.map_or(ledger.written.len(), |(_, n)| *n)
        };
        let spans = self.broke.iter();
        spans
            .map(|(_, from, until)| count(*from)..count(until.saturating_add(SOON)))
            .collect()
    }

    /// What a sealed device keeps that no other holds is excused by name. How
    /// many records that is.
    fn stale(
        &self,
        run: &Run,
        ledger: &Ledger,
        broken: &[core::ops::Range<usize>],
    ) -> Result<u64, String> {
        let of = |id| run.sim.peer(id).and_then(Member::engine);
        let records = |id| -> BTreeSet<RecordHash> {
            let view = of(id).and_then(|e| e.folder(&self.folder));
            view.map(|v| v.records.iter().map(|r| r.hash).collect())
                .unwrap_or_default()
        };
        let (sealed, others) = (records(p(2)), records(p(0)));
        if self.script.third != Tier::Sealed {
            return Ok(0);
        }
        let replaced = |path: &str, hash: &RecordHash| {
            let all = ledger.written.iter().enumerate();
            let mut later = all.skip_while(|(_, (_, _, h))| h != hash).skip(1);
            self.script.excused.contains(&Gap::SealedKeepsReplaced)
                && later.any(|(n, (_, at, _))| {
                    within(path, at) && broken.iter().any(|b| b.contains(&n))
                })
        };
        let deleted = ledger.written.iter();
        let deleted = deleted.filter(|(_, _, hash)| ledger.deletions.contains(hash));
        let deleted: Vec<&String> = deleted.map(|(_, path, _)| path).collect();
        let nested = |path: &str| {
            let mut inner = deleted.iter().filter(|dir| within(path, dir));
            self.script.excused.contains(&Gap::SealedKeepsNested)
                && inner.any(|i| deleted.iter().any(|o| i != o && within(i, o)))
        };
        // The last act before each record: no later than it was written.
        let when = |n: usize| {
            let before = self.acted.iter().rev().find(|(_, count)| *count <= n);
            before.map_or(Instant::default(), |(at, _)| *at)
        };
        // Two changes, not both by one device, the kept one or later ones.
        let contested = |path: &str, hash: &RecordHash| {
            let all = ledger.written.iter().enumerate();
            let here = all.filter(|(_, (_, at, _))| at == path);
            let here: Vec<_> = here.map(|(n, (id, _, h))| (when(n), id, h)).collect();
            let from = here.iter().position(|(_, _, h)| *h == hash);
            let from = from.map_or(&[][..], |n| here.get(n..).unwrap_or_default());
            let near = |a: Instant, b: Instant| a.max(b) <= a.min(b).saturating_add(SOON);
            self.script.excused.contains(&Gap::SealedKeepsContested)
                && from.iter().any(|(a, one, _)| {
                    let mut others = here.iter();
                    others.any(|(b, other, _)| one != other && near(*a, *b))
                })
        };
        let mut kept = 0;
        for hash in sealed.difference(&others) {
            kept += 1;
            let path = ledger.written.iter().find(|(_, _, h)| h == hash);
            let path = path.map_or("", |(_, path, _)| path);
            if !replaced(path, hash) && !contested(path, hash) && !nested(path) {
                return Err(format!("the sealed device keeps {hash} of {path:?}"));
            }
        }
        Ok(kept)
    }

    /// An empty directory that no record names is excused by name.
    fn leftover(&self, run: &Run, id: PeerId) -> Result<(), String> {
        let engine = run.sim.peer(id).and_then(Member::engine);
        let (Some(engine), Some(disk)) = (engine, run.sim.disk(id)) else {
            return Ok(());
        };
        let named = engine.files(&self.folder);
        let named = |dir: &str| {
            let live = |f: &FileView| f.heads.iter().any(|h| !h.tombstone);
            named.iter().any(|f| within(&f.path, dir) && live(f))
        };
        let moved = |dir: &str| {
            let mut gone = self.gone.iter();
            gone.any(|g| within(dir, g) || within(g, dir))
        };
        for (dir, bytes) in tree(disk, self.folder) {
            let link = disk.look(&(self.folder, dir.clone())) == Seen::Foreign;
            if bytes.is_none() && !link && !named(&dir) && !moved(&dir) {
                return Err(format!("{id} keeps {dir}, which nobody deleted"));
            }
        }
        Ok(())
    }

    /// `peer`'s files, and what its engine has for each path that a link hides
    /// there, with the conflict copies that would be beside it.
    fn kept(&self, run: &Run, peer: PeerId) -> Contents {
        let mut files = self.files(&run.sim, peer);
        let engine = run.sim.peer(peer).and_then(Member::engine);
        let (Some(engine), Some(store), Some(disk)) =
            (engine, run.sim.storage(peer), run.sim.disk(peer))
        else {
            return files;
        };
        let read = |head| engine.read_file(store, &self.folder, &head).ok();
        for file in engine.files(&self.folder) {
            let look = disk.look(&(self.folder, file.path.clone()));
            if look == Seen::Unseen {
                let copies = file.conflict_copies.iter().zip(0_u64..);
                files.extend(copies.filter_map(|(head, n)| {
                    let name = format!("{} (conflict {n:08x})", file.path);
                    Some((name, read(*head)?))
                }));
            }
            if let (Seen::Foreign | Seen::Unseen, Some(head)) = (look, file.current)
                && let Some(bytes) = read(head)
            {
                files.insert(file.path, bytes);
            }
        }
        files
    }

    /// The fewest acts found that still fail, if perhaps otherwise, one a line:
    /// halves, quarters and so on are left out while the rest fails.
    pub(super) fn smallest(&self) -> String {
        let fails = |acts: &[Act]| -> Option<String> {
            let script = Script {
                acts: acts.to_vec(),
                ..self.script.clone()
            };
            let mut run = script.build();
            run.shrinks = false;
            let why = run.check().outcome.failure?;
            let log = run.person.map(|p| p.log).unwrap_or_default();
            Some(format!("{why}, after\n  {}", log.join("\n  ")))
        };
        let mut found = fails(&self.script.acts).unwrap_or_default();
        let mut acts = self.script.acts.clone();
        let mut size = acts.len().div_ceil(2);
        while size > 0 {
            let mut from = 0;
            while from < acts.len() {
                let kept = acts.iter().enumerate();
                let kept: Vec<Act> = kept
                    .filter(|(n, _)| !(from..from + size).contains(n))
                    .map(|(_, a)| a.clone())
                    .collect();
                if let Some(why) = fails(&kept) {
                    (acts, found) = (kept, why);
                } else {
                    from += size;
                }
            }
            size /= 2;
        }
        let n = acts.len();
        format!("the fewest acts that still fail, perhaps in another way ({n}): {found}")
    }
}

impl Script {
    fn build(self) -> Run {
        let mut plan = Plan::quiet(3);
        plan.world = plan.world.holds(p(2), MAIN, Some(self.third));
        plan.expect.store_failure = true;
        plan.expect.promoted = true;
        plan.expect.own_counter_ahead = self.acts.iter().any(|a| a.what == What::PutBack);
        plan.expect.lost = plan.expect.own_counter_ahead;
        plan.expect.no_key = self.third != Tier::Write;
        // [`Person::check`] looks closer.
        let excused = |gap| self.excused.contains(&gap);
        plan.expect.stale = self.third == Tier::Sealed
            && [
                Gap::SealedKeepsNested,
                Gap::SealedKeepsReplaced,
                Gap::SealedKeepsContested,
            ]
            .into_iter()
            .any(excused);
        plan.expect.leftover = excused(Gap::EmptyDirectoryStays);
        plan.expect.files = &[
            IssueKind::DiskRefused,
            IssueKind::DiskFull,
            IssueKind::DiskTrouble(Trouble::Gone),
            IssueKind::DiskTrouble(Trouble::ReadOnly),
            IssueKind::MarkerRefused,
        ];
        let folder = plan.world.folder_id(MAIN).unwrap_or(FolderId([0; 32]));
        let mut run = plan.build(self.name, self.seed, |s| s.record_trace(self.traced));
        run.person = Some(Person::new(self, folder));
        run
    }
}

/// Which acts a script has.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Acts {
    /// Edits only, each everywhere before the next.
    Calm,
    /// Edits and failures.
    All,
    /// Edits, crashes and backups put back.
    Restores,
}

/// `n` acts for `seed`.
fn script(name: &'static str, seed: u64, n: usize, acts: Acts) -> Script {
    // Each after a number of 8 bytes, which makes it unlike any other.
    const SIZES: [usize; 5] = [0, 50, 50, 5000, 60_000];
    const FAULTS: [DiskFault; 5] = [
        DiskFault::Full,
        DiskFault::Io,
        DiskFault::ReadOnly,
        DiskFault::Denied,
        DiskFault::Gone,
    ];
    const WATCHES: [Watch; 3] = [Watch::Lost, Watch::Late, Watch::Twice];
    let calm = acts == Acts::Calm;
    // Apart from the run's own draws from the seed.
    let mut rng = SimRng::from_seed(seed ^ 0x9e75_0a11);
    let third = one_of(&[Tier::Write, Tier::Read, Tier::Sealed], rng.next_u64());
    let third = match third {
        // One that is sealed is offered old versions by a device put back, whose
        // content nobody has any more, and waits for it until a cleanup names
        // them once more (`protocol.md` 4.4, "Stale copies at a sealed peer").
        Some(Tier::Sealed) if acts == Acts::Restores => Tier::Write,
        third => third.unwrap_or(Tier::Write),
    };
    let acts = (0..n)
        .map(|_| {
            let size = one_of(&SIZES, rng.next_u64()).unwrap_or(0);
            let kinds = match acts {
                Acts::Calm => 12,
                Acts::Restores => 18,
                Acts::All => 24,
            };
            let backup = acts == Acts::Restores && rng.below(5) == 0;
            let kind = rng.below(if backup { 2 } else { kinds });
            let what = match kind {
                0 if backup => What::BackUp,
                _ if backup => What::PutBack,
                0..=3 => What::Save(size),
                4 | 5 => What::SafeSave(size),
                6 => What::Mkdir,
                7 | 8 => What::Delete,
                9..=12 => What::Move,
                13 => What::Link,
                14 => What::Sync,
                15 | 16 => What::Crash,
                17 => What::PowerCut,
                18 | 19 => What::Files(one_of(&FAULTS, rng.next_u64()).unwrap_or(DiskFault::Io)),
                20 => What::Commits,
                21 => What::StoreFull,
                22 => What::Watch(one_of(&WATCHES, rng.next_u64()).unwrap_or(Watch::Lost)),
                _ => What::Apart,
            };
            let edits = matches!(
                what,
                What::Save(_)
                    | What::SafeSave(_)
                    | What::Mkdir
                    | What::Delete
                    | What::Move
                    | What::Link
                    | What::Sync
            );
            let hands = if edits && third != Tier::Write { 2 } else { 3 };
            let wait = if calm || rng.below(2) == 0 {
                Wait::Ms(rng.below(3000))
            } else if rng.below(2) == 0 {
                Wait::Change(rng.below(6))
            } else {
                Wait::Events(rng.below(60))
            };
            Act {
                peer: p(rng.below(hands)),
                wait,
                what,
                pick: [rng.next_u64(), rng.next_u64()],
            }
        })
        .collect();
    Script {
        name,
        seed,
        third,
        calm,
        copies: false,
        traced: false,
        excused: GAPS,
        acts,
    }
}

/// Forty acts, each soon after the last (module documentation).
pub(super) fn person(seed: u64) -> Run {
    script("engine-person", seed, 40, Acts::All).build()
}

/// Forty acts, among them backups made and put back, and three times one person
/// saves a file once after the backup and twice after that was put back: the
/// first save while the program is off, the second soon after its start and
/// before it can meet the others again. The version that the device lost lies
/// between the two for them, so the second would seem to follow it.
pub(super) fn restored(seed: u64) -> Run {
    let mut script = script("engine-person-restored", seed, 40, Acts::Restores);
    let mut rng = SimRng::from_seed(seed ^ 0x0bac_4a11);
    let hands = if script.third == Tier::Write { 3 } else { 2 };
    for _ in 0..3 {
        let (peer, file) = (p(rng.below(hands)), rng.below(6));
        // How long an act lasts goes by its pick: it is off for 3.2 s, and meets
        // nobody for 6.2 s.
        let mut act = |ms, lasts, what| Act {
            peer,
            wait: Wait::Ms(ms + rng.below(1000)),
            what,
            pick: [lasts, file],
        };
        let acts = [
            act(0, 0, What::BackUp),
            act(0, 0, What::Save(50)),
            act(5000, 3000, What::PutBack),
            act(0, 5999, What::Apart),
            act(0, 0, What::Save(50)),
            act(3000, 0, What::Save(50)),
        ];
        let at = usize::try_from(rng.below(script.acts.len() as u64)).unwrap_or(0);
        script.acts.splice(at..at, acts);
        // Put back while the others fetch what it has just saved: they have its
        // record, and nobody the content.
        let wait = |wait, lasts, what| Act {
            peer,
            wait,
            what,
            pick: [lasts, file],
        };
        let soon = Wait::Events(rng.below(120));
        let acts = [
            wait(Wait::Ms(5000), 0, What::BackUp),
            wait(Wait::Ms(0), 0, What::Save(60_000)),
            wait(Wait::Ms(250), 0, What::Sync),
            wait(soon, 3000, What::PutBack),
        ];
        let at = usize::try_from(rng.below(script.acts.len() as u64)).unwrap_or(0);
        script.acts.splice(at..at, acts);
    }
    script.build()
}

/// Twelve edits, each made once the one before is on every device: then every
/// device has just the files of the one that made it, so that keeping too much,
/// and doing nothing, fail too.
pub(super) fn calm(seed: u64) -> Run {
    script("engine-person-calm", seed, 12, Acts::Calm).build()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]
mod tests {
    use super::*;
    use crate::oracle::{self, Expect};
    use crate::trace::EventKind;

    fn save(path: &str, n: u64) -> What {
        let content = [&n.to_be_bytes()[..], b"what a person wrote"].concat();
        let path = path.to_owned();
        What::Do(Edit::Write { path, content })
    }

    fn mkdir(path: &str) -> What {
        What::Do(Edit::Mkdir {
            path: path.to_owned(),
        })
    }

    fn delete(path: &str) -> What {
        What::Do(Edit::Delete {
            path: path.to_owned(),
        })
    }

    fn rename(from: &str, to: &str) -> What {
        What::Do(Edit::Rename {
            from: from.to_owned(),
            to: to.to_owned(),
        })
    }

    /// Each act: how many milliseconds after the last, on which device, what.
    /// A failure lasts 6.2 s. Nothing is excused but what a power cut takes.
    fn just(third: Tier, acts: &[(u64, u64, What)]) -> Run {
        seeded(0, third, acts)
    }

    fn seeded(seed: u64, third: Tier, acts: &[(u64, u64, What)]) -> Run {
        excusing(&[], seed, third, acts)
    }

    fn excusing(excused: &'static [Gap], seed: u64, third: Tier, acts: &[(u64, u64, What)]) -> Run {
        let acts = acts.iter();
        let acts: Vec<_> = acts
            .map(|(ms, peer, what)| (Wait::Ms(*ms), *peer, what.clone()))
            .collect();
        waiting(excused, seed, third, &acts)
    }

    fn waiting(excused: &'static [Gap], seed: u64, third: Tier, acts: &[(Wait, u64, What)]) -> Run {
        let acts = acts.iter().map(|(wait, peer, what)| Act {
            peer: p(*peer),
            wait: *wait,
            what: what.clone(),
            pick: [5999, 0],
        });
        let script = Script {
            name: "by-hand",
            seed,
            third,
            calm: false,
            copies: true,
            traced: false,
            excused,
            acts: acts.collect(),
        };
        let mut run = script.build();
        run.shrinks = false;
        run
    }

    fn failure(mut run: Run) -> Option<String> {
        run.check().outcome.failure
    }

    /// The first seed with which `acts` fail for the reason `why`. What a run
    /// does at once goes by the hashes of its records, so the seed that shows a
    /// case changes with the folder key's suite.
    fn seed_that_fails(third: Tier, acts: &[(u64, u64, What)], why: &str) -> u64 {
        (0..SEEDS)
            .find(|seed| failure(seeded(*seed, third, acts)).is_some_and(|f| f.contains(why)))
            .unwrap_or_else(|| panic!("no seed below {SEEDS} fails with {why:?}"))
    }

    const SEEDS: u64 = 64;

    /// Two devices change one file at once, and one deletes it.
    fn contested() -> [(u64, u64, What); 5] {
        [
            (0, 0, save("f", 1)),
            (6000, 0, delete("f")),
            (2500, 1, save("f", 2)),
            (1500, 0, save("f", 3)),
            (3000, 1, delete("f")),
        ]
    }

    fn on(run: &Run, peer: u64) -> Contents {
        files(
            run.sim.disk(p(peer)).unwrap(),
            run.world.folder_id(MAIN).unwrap(),
        )
    }

    const ONLY_ARCHIVED: &str = "is only in an archive";

    fn fails_with(run: Run, why: &str) {
        let failed = failure(run);
        assert!(
            failed.as_ref().is_some_and(|f| f.contains(why)),
            "{failed:?}: if this is mended, its excuse goes (module documentation)"
        );
    }

    /// `acts` fail, and with the excuse of that name alone they do not.
    fn is_gap(gap: Gap, third: Tier, acts: &[(u64, u64, What)], why: &str) {
        is_gap_at(0, gap, third, acts, why);
    }

    fn is_gap_at(seed: u64, gap: Gap, third: Tier, acts: &[(u64, u64, What)], why: &str) {
        fails_with(seeded(seed, third, acts), why);
        for one in GAPS.chunks(1) {
            let failed = failure(excusing(one, seed, third, acts));
            assert_eq!(failed.is_none(), one == [gap], "{one:?}: {failed:?}");
        }
    }

    const HOUR_MS: u64 = 3_700_000;

    fn views(run: &Run) -> Vec<licketysync_engine::inspect::FolderView> {
        let folder = run.world.folder_id(MAIN).unwrap();
        let engine = |n| run.sim.peer(p(n)).and_then(Member::engine).unwrap();
        (0..3).map(|n| engine(n).folder(&folder).unwrap()).collect()
    }

    /// Ten files here for more than an hour, and then `acts`.
    fn after_an_hour(acts: impl IntoIterator<Item = (u64, u64, What)>) -> Run {
        let files = (0..10).map(|n| (50, 0, save(&format!("f{n}"), n)));
        let mut acts: Vec<_> = acts.into_iter().collect();
        acts[0].0 += HOUR_MS;
        let mut run = just(Tier::Read, &files.chain(acts).collect::<Vec<_>>());
        assert_eq!(run.check().outcome.failure, None);
        run
    }

    #[test]
    fn what_a_mass_deletion_or_overwrite_took_is_kept_by_every_device_as_one_change() {
        for overwrites in [false, true] {
            let run = after_an_hour((0..6).map(|n| {
                let path = format!("f{n}");
                let act = if overwrites {
                    save(&path, 100 + n)
                } else {
                    delete(&path)
                };
                (100, n % 2, act)
            }));
            for (n, view) in views(&run).iter().enumerate() {
                let changes = &view.large_changes;
                assert_eq!(changes.len(), 1, "device {n}");
                assert_eq!(changes[0].versions, 6, "device {n}");
                let all = view.losses.iter();
                assert!(all.clone().all(|l| l.counts && l.deleted != overwrites));
                assert_eq!(all.count(), 6, "device {n}");
            }
        }
    }

    #[test]
    fn files_moved_and_moved_again_are_a_large_change_nowhere() {
        let first = (0..8).map(|n| (100, 0, rename(&format!("f{n}"), &format!("g{n}"))));
        let then = (0..8).map(|n| (100, 1, rename(&format!("g{n}"), &format!("h{n}"))));
        let mut acts: Vec<_> = first.chain(then).collect();
        acts[8].0 = 20_000;
        let run = after_an_hour(acts);
        for (n, view) in views(&run).iter().enumerate() {
            assert!(view.large_changes.is_empty(), "device {n}");
            assert!(view.losses.iter().all(|l| !l.counts), "device {n}");
        }
    }

    #[test]
    fn a_device_that_cannot_put_back_what_it_took_fails_the_run() {
        let acts = [(0, 0, save("f", 1)), (4000, 0, delete("f"))];
        let mut run = just(Tier::Write, &acts);
        assert_eq!(run.check().outcome.failure, None);
        let person = run.person.clone().unwrap();
        let ledger = run.ledger.borrow().clone();
        let bytes = ledger.bytes.values().find(|b| !b.is_empty()).unwrap();
        for id in 0..3 {
            assert_eq!(person.can_be_put_back(&run, p(id), &ledger), Ok(()));
        }
        // On another run no device has it, and here a person says one did.
        let mut empty = just(Tier::Write, &[(0, 0, save("g", 2))]);
        assert_eq!(empty.check().outcome.failure, None);
        let failed = person.can_be_put_back(&empty, p(0), &ledger).unwrap_err();
        assert!(failed.contains("a person took #1 from f"), "{failed}");
        assert_eq!(person.can_be_put_back(&empty, p(1), &ledger), Ok(()));
        // What the engine took is in the archive of device 1 alone.
        let mut archive = run.sim.disk(p(1)).unwrap().archive();
        assert!(archive.any(|(_, b)| b == bytes), "as the check above saw");
        // Hours later the engine lists a young file that went no more, and here it
        // would have had to.
        let acts = [
            (0, 0, save("f", 1)),
            (0, 0, save("g", 2)),
            (4000, 0, delete("f")),
        ];
        let mut run = just(Tier::Write, &acts);
        assert_eq!(run.check().outcome.failure, None);
        let ledger = run.ledger.borrow().clone();
        let person = run.person.clone().unwrap();
        assert_eq!(person.can_be_put_back(&run, p(1), &ledger), Ok(()));
        let later = run.sim.now().saturating_add(Duration::from_secs(3 * 3600));
        run.sim.run_until(later);
        let failed = person.can_be_put_back(&run, p(1), &ledger).unwrap_err();
        assert!(failed.contains("took #1 from f"), "{failed}");
    }

    /// Bug: both devices save `f` at once. Device 0 makes its own a conflict copy and
    /// puts the other's in its place, but its store fails about then, and the person
    /// deletes what is at `f`, perhaps with the program stopped. The engine took that
    /// for a deletion of its own version, and the copy went to the archive.
    #[test]
    fn a_file_replaced_while_the_store_fails_is_not_lost_with_the_one_in_its_place() {
        for (stops, seed) in [false, true]
            .into_iter()
            .flat_map(|s| (0..3).map(move |n| (s, n)))
        {
            // Before, its version goes to its copy name.
            for steps in 5..56 {
                let mut acts = vec![
                    (Wait::Ms(0), 0, save("f", 1)),
                    (Wait::Ms(0), 1, save("f", 2)),
                    (Wait::Change(steps), 0, What::StoreFull),
                    (Wait::Ms(1000), 0, delete("f")),
                ];
                if stops {
                    acts.insert(3, (Wait::Ms(500), 0, What::Crash));
                }
                let failed = failure(waiting(&[], seed, Tier::Write, &acts));
                assert_eq!(failed, None, "stops {stops}, seed {seed}, {steps} events");
            }
        }
    }

    // What is still wrong.

    #[test]
    fn an_empty_directory_that_was_to_go_is_still_left_when_a_new_file_in_it_moves() {
        let acts = [
            (0, 0, mkdir("h")),
            (4000, 1, What::Watch(Watch::Lost)),
            (100, 1, save("h/f", 1)),
            (1500, 0, delete("h")),
            // The deletion has come by then.
            (4000, 1, rename("h/f", "f")),
        ];
        let why = "h is on the disk and is no base";
        is_gap(Gap::EmptyDirectoryStays, Tier::Write, &acts, why);
        // Not if nobody had deleted it.
        let mut run = excusing(GAPS, 0, Tier::Write, &acts);
        assert_eq!(run.check().outcome.failure, None);
        let mut person = run.person.clone().unwrap();
        person.gone.clear();
        let failed = person.check(&run).unwrap_err();
        assert!(failed.contains("which nobody deleted"), "{failed}");
    }

    #[test]
    fn a_sealed_device_still_keeps_what_was_in_a_directory_deleted_while_it_was_away() {
        let acts = [
            (0, 0, mkdir("d/e")),
            (100, 0, save("d/e/f", 1)),
            (6000, 2, What::Apart),
            (0, 0, delete("d/e")),
            (2500, 0, delete("d")),
        ];
        let why = "hold different records";
        let seed = seed_that_fails(Tier::Sealed, &acts, why);
        is_gap_at(seed, Gap::SealedKeepsNested, Tier::Sealed, &acts, why);
        let run = seeded(seed, Tier::Sealed, &acts[..4]);
        assert_eq!(failure(run), None, "a directory in no other");
    }

    #[test]
    fn a_sealed_device_whose_store_failed_still_keeps_an_old_version_of_a_file() {
        // It misses the deletion, which names the first version; the second
        // names the deletion alone. Both others note the first to name it in a
        // cleanup, but no round follows in which they do.
        let acts = |how| {
            [
                (0, 0, save("f", 1)),
                (4000, 2, how),
                (100, 0, delete("f")),
                (4000, 0, save("f", 2)),
            ]
        };
        for how in [What::StoreFull, What::Commits] {
            let why = "hold different records";
            is_gap(Gap::SealedKeepsReplaced, Tier::Sealed, &acts(how), why);
        }
        let run = just(Tier::Sealed, &acts(What::Apart));
        assert_eq!(failure(run), None, "it connects again");
        // Not if no store had failed then.
        let mut run = excusing(GAPS, 0, Tier::Sealed, &acts(What::Commits));
        assert_eq!(run.check().outcome.failure, None);
        let mut person = run.person.clone().unwrap();
        assert_eq!(person.check(&run), Ok(0));
        // Nor if it failed only later.
        let now = run.sim.now();
        for later in [None, Some((p(2), now, now))] {
            person.broke = later.into_iter().collect();
            let failed = person.check(&run).unwrap_err();
            assert!(failed.contains("the sealed device keeps"), "{failed}");
        }
    }

    #[test]
    fn a_sealed_device_still_keeps_an_old_version_of_a_file_that_two_devices_change_at_once() {
        // No device and no store fails. One in nine such timings does this.
        let acts = contested();
        let why = "hold different records";
        let seed = seed_that_fails(Tier::Sealed, &acts, why);
        is_gap_at(seed, Gap::SealedKeepsContested, Tier::Sealed, &acts, why);
        // Not if the changes were further apart.
        let mut run = excusing(GAPS, seed, Tier::Sealed, &acts);
        assert_eq!(run.check().outcome.failure, None);
        let mut person = run.person.clone().unwrap();
        assert!(person.check(&run).is_ok());
        let records = run.ledger.borrow().written.len();
        let mut at = Instant::ZERO;
        person.acted.clear();
        for n in 0..records {
            person.acted.push((at, n));
            at = at.saturating_add(SOON * 2);
        }
        let failed = person.check(&run).unwrap_err();
        assert!(failed.contains("the sealed device keeps"), "{failed}");
    }

    #[test]
    fn a_link_taken_away_again_deletes_nothing() {
        let link = What::Do(Edit::Link { path: "f".into() });
        let run = just(
            Tier::Write,
            &[
                (0, 0, save("f", 1)),
                (4000, 0, link),
                (4000, 0, delete("f")),
            ],
        );
        assert_eq!(failure(run), None);
    }

    #[test]
    fn a_conflict_copy_a_person_deleted_still_stays_on_the_other_devices() {
        let mut run = just(
            Tier::Write,
            &[
                (0, 1, What::Apart),
                (100, 0, save("f", 1)),
                (100, 1, save("f", 2)),
                // The second of its files.
                (12_000, 1, What::Delete),
            ],
        );
        run.person.as_mut().unwrap().script.acts[3].pick = [1, 0];
        let _ = run.check();
        assert_eq!(on(&run, 1).len(), 1, "{:?}", on(&run, 1).keys());
        let mended = "if this is mended, let the scripts do it (`Script::copies`)";
        assert_eq!(on(&run, 0).len(), 2, "{mended}");
    }

    #[test]
    fn a_file_moved_elsewhere_has_a_name_here_all_along() {
        // The new name is written down while the old one is still looked for.
        for seed in 0..12 {
            let mut run = seeded(seed, Tier::Write, &[(0, 0, save("f", 1))]);
            assert_eq!(run.check().outcome.failure, None);
            let folder = run.world.folder_id(MAIN).unwrap();
            let (from, to) = ("f".to_owned(), "g".to_owned());
            run.sim.edit(p(0), folder, Edit::Rename { from, to });
            while on(&run, 1).contains_key("f") {
                assert!(run.sim.step());
                assert!(!on(&run, 1).is_empty(), "seed {seed}");
            }
            assert!(on(&run, 1).contains_key("g"));
        }
    }

    /// The scripts cannot do this: [`crate::oracle`] takes a device's files to be
    /// what its engine says is there.
    #[test]
    fn a_file_deleted_on_a_device_with_a_read_key_stays_away_until_its_next_version() {
        let mut acts = vec![
            (0, 0, save("f", 1)),
            (4000, 2, delete("f")),
            (4000, 2, What::Crash),
        ];
        let mut run = just(Tier::Read, &acts);
        let failed = run.check().outcome.failure.unwrap();
        assert!(
            failed.contains("p2: the file at f is not its base"),
            "{failed}"
        );
        assert_eq!((on(&run, 0).len(), on(&run, 2).len()), (1, 0));
        acts.push((8000, 0, save("f", 2)));
        let mut run = just(Tier::Read, &acts);
        assert_eq!(run.check().outcome.failure, None);
        assert_eq!(on(&run, 2), on(&run, 0));
    }

    // What the oracle sees.

    #[test]
    fn a_file_no_person_deleted_that_goes_from_every_device_fails_the_run() {
        let acts = [(0, 0, save("d/f", 1)), (4000, 0, save("g", 2))];
        let mut run = just(Tier::Write, &acts);
        assert_eq!(run.check().outcome.failure, None);
        let folder = run.world.folder_id(MAIN).unwrap();
        let path = "d/f".to_owned();
        run.sim.edit(p(1), folder, Edit::Delete { path });
        run.sim
            .run_until(run.sim.now().saturating_add(Duration::from_secs(30)));
        let person = run.person.as_ref().unwrap();
        let failed = person.check(&run).unwrap_err();
        assert!(failed.contains(ONLY_ARCHIVED), "{failed}");
    }

    /// Deletes `path` on `peer` as no act does, and says what the oracle does.
    fn behind_its_back(mut run: Run, peer: u64, path: &str) -> Result<u64, String> {
        assert_eq!(run.check().outcome.failure, None);
        assert!(on(&run, peer).contains_key(path));
        let folder = run.world.folder_id(MAIN).unwrap();
        let path = path.to_owned();
        run.sim.edit(p(peer), folder, Edit::Delete { path });
        run.sim
            .run_until(run.sim.now().saturating_add(Duration::from_secs(30)));
        run.person.as_ref().unwrap().check(&run)
    }

    #[test]
    fn a_file_that_a_device_had_is_not_excused_by_its_directory_deleted_there_before() {
        let acts = [
            (0, 0, What::Apart),
            (100, 1, save("h/f", 1)),
            (100, 0, mkdir("h")),
            (2000, 0, delete("h")),
        ];
        let run = excusing(GAPS, 0, Tier::Write, &acts);
        assert!(behind_its_back(run, 1, "h/f").is_err());
    }

    #[test]
    fn a_file_whose_deletion_a_power_cut_undid_is_followed_again() {
        let acts = [
            (0, 0, save("f", 1)),
            (6000, 0, delete("f")),
            (0, 0, What::PowerCut),
        ];
        let mut back = 0;
        for seed in 0..16 {
            let mut run = seeded(seed, Tier::Write, &acts);
            assert_eq!(run.check().outcome.failure, None);
            if on(&run, 0).contains_key("f") {
                back += 1;
                let run = seeded(seed, Tier::Write, &acts);
                assert!(behind_its_back(run, 0, "f").is_err(), "seed {seed}");
            }
        }
        assert!(back > 0);
    }

    #[test]
    fn a_file_moved_back_long_after_another_took_it_away_is_followed_again() {
        let acts = [
            (0, 0, save("f", 1)),
            (6000, 1, What::Apart),
            (500, 0, save("f", 2)),
            (500, 1, rename("f", "g")),
            (20_000, 1, rename("g", "f")),
        ];
        let run = just(Tier::Write, &acts);
        assert!(behind_its_back(run, 1, "f").is_err());
    }

    #[test]
    fn a_file_moved_aside_for_a_moment_is_still_shown() {
        // Another's `f` arrives while a person saves theirs twice, the second
        // time with the first just moved aside.
        let mut hit = 0;
        for steps in 0..8 {
            let mut run = just(Tier::Write, &[(0, 0, save("f", 1))]);
            assert_eq!(run.check().outcome.failure, None);
            let mut person = run.person.take().unwrap();
            person.last = 1;
            let write = |person: &mut Person| Edit::Write {
                path: "f".into(),
                content: person.fresh(9),
            };
            let edit = write(&mut person);
            person.hand(&mut run, p(1), edit);
            while person.changing(&run.sim, p(0)).is_none() {
                assert!(run.sim.step());
            }
            person.wait(&mut run.sim, p(0), Wait::Events(steps));
            let edit = write(&mut person);
            person.hand(&mut run, p(0), edit);
            for _ in 0..40 {
                if run.sim.disk(p(0)).unwrap().aside(person.folder).count() > 0 {
                    let edit = write(&mut person);
                    person.hand(&mut run, p(0), edit);
                    hit += 1;
                    break;
                }
                assert!(run.sim.step());
            }
            let limit = run.sim.now().saturating_add(Duration::from_secs(300));
            assert!(run.sim.run_until_quiescent(limit).converged);
            assert_eq!(person.check(&run), Ok(0), "{steps} events");
        }
        assert!(hit > 0);
    }

    #[test]
    fn a_file_moved_back_after_a_restore_still_goes_for_the_deletion_that_the_backup_lacks() {
        let acts = [
            (100, 0, save("d/f", 1)),
            (5000, 0, rename("d", "h")),
            // `h/f` is written down by now, that `d/f` is gone not yet.
            (2000, 0, What::BackUp),
            (5000, 0, What::PutBack),
            // The program is off. Moving its directory does not touch a file.
            (100, 0, rename("h", "d")),
        ];
        is_gap(Gap::UnnoticedRestore, Tier::Write, &acts, ONLY_ARCHIVED);
    }

    /// What the device lost lies between two saves that it makes before it can
    /// know: the second does not take its place.
    #[test]
    fn a_version_that_a_backup_took_back_is_not_replaced_by_the_second_save_after() {
        let acts = [
            (100, 0, save("f", 1)),
            (3000, 0, What::BackUp),
            (100, 0, save("f", 2)),
            (5000, 0, What::PutBack),
            (100, 0, What::Apart),
            (100, 0, save("f", 3)),
            (5950, 0, save("f", 4)),
        ];
        let run = just(Tier::Write, &acts);
        assert_eq!(failure(run), None);
    }

    #[test]
    fn a_script_with_restores_does_what_it_says() {
        let mut did = Did::new();
        for seed in 0..20 {
            let mut run = super::restored(seed);
            run.shrinks = false;
            assert_eq!(run.check().outcome.failure, None, "seed {seed}");
            person_total(&mut did, &run.person.as_ref().unwrap().did);
        }
        for (what, n) in [
            ("saves", 200),
            ("is put back", 60),
            ("loses to a backup put back", 3),
            ("has a file whose replacement is lost", 1),
        ] {
            assert!(did.get(what).is_some_and(|m| *m >= n), "{what}: {did:?}");
        }
    }

    #[test]
    fn a_script_does_what_it_says() {
        const SEEDS: u64 = 40;
        let mut did = Did::new();
        for seed in 0..SEEDS {
            let mut script = script("traced", seed, 40, Acts::All);
            script.traced = true;
            let tier = match script.third {
                Tier::Write => "third writes",
                Tier::Read => "third reads",
                Tier::Sealed => "third is sealed",
            };
            let mut run = script.build();
            run.shrinks = false;
            assert_eq!(run.check().outcome.failure, None, "seed {seed}");
            let copies = on(&run, 0).keys().any(|path| beside(path).is_some());
            let person = run.person.as_mut().unwrap();
            person.count(tier, 1);
            person.count("ends with a conflict copy", copies.into());
            for event in run.sim.trace().unwrap() {
                let what = match event.kind {
                    EventKind::Crash => "crashes",
                    EventKind::PowerCut => "power cuts",
                    EventKind::PartitionStart => "partitions",
                    EventKind::DiskFull => "stores full",
                    EventKind::CommitsFail => "commits fail",
                    EventKind::FilesFail => "files fail",
                    EventKind::WatchFails => "watchers fail",
                    _ => continue,
                };
                person.count(what, 1);
            }
            let said = |what: &str| person.log.iter().filter(|l| l.contains(what)).count();
            let hows = [
                ("lost", said("how: Lost")),
                ("late", said("how: Late")),
                ("twice", said("how: Twice")),
                ("files full", said("fault: Full")),
                ("files io", said("fault: Io")),
                ("files read only", said("fault: ReadOnly")),
                ("files denied", said("fault: Denied")),
                ("files gone", said("fault: Gone")),
            ];
            for (what, n) in hows {
                person.count(what, n as u64);
            }
            let person = person.clone();
            let excused = person.check(&run).unwrap();
            let ledger = run.ledger.borrow();
            let kept = person
                .stale(&run, &ledger, &person.broken(&ledger))
                .unwrap();
            drop(ledger);
            *did.entry("excused at the sealed device").or_default() += kept;
            person_total(&mut did, &run.person.as_ref().unwrap().did);
            *did.entry("excused").or_default() += excused;
        }
        let least = [
            ("saves", 400),
            ("saves safely", 40),
            ("syncs", 20),
            ("makes a directory", 20),
            ("deletes", 80),
            ("moves", 200),
            ("links", 20),
            ("changes files while the engine works", 200),
            ("aims at a change", 20),
            ("waits for an event", 2000),
            ("crashes", 100),
            ("power cuts", 20),
            ("partitions", 20),
            ("stores full", 20),
            ("commits fail", 20),
            ("files fail", 50),
            ("watchers fail", 20),
            ("lost", 5),
            ("late", 5),
            ("twice", 5),
            ("files full", 5),
            ("files io", 5),
            ("files read only", 5),
            ("files denied", 5),
            ("files gone", 5),
            ("third writes", 5),
            ("third reads", 5),
            ("third is sealed", 5),
            ("ends with a conflict copy", 5),
        ];
        for (what, n) in least {
            assert!(did.get(what).is_some_and(|m| *m >= n), "{what}: {did:?}");
        }
        let most = [
            ("excused", 8),
            ("excused at the sealed device", 20),
            ("loses to a power cut", 40),
        ];
        for (what, n) in most {
            assert!(did.get(what).is_none_or(|m| *m <= n), "{what}: {did:?}");
        }
    }

    fn person_total(all: &mut Did, one: &Did) {
        for (what, n) in one {
            *all.entry(what).or_default() += n;
        }
    }

    #[test]
    fn a_calm_script_fails_where_a_device_has_other_files_than_the_editor() {
        let mut run = just(Tier::Write, &[(0, 0, save("f", 1))]);
        assert_eq!(run.check().outcome.failure, None);
        let folder = run.world.folder_id(MAIN).unwrap();
        let person = run.person.take().unwrap();
        let act = person.script.acts[0].clone();
        assert_eq!(person.settled(&mut run, &act), Ok(()));
        // p1's own deletion reaches every device after the look at p0's files.
        let path = "f".to_owned();
        run.sim.edit(p(1), folder, Edit::Delete { path });
        let failed = person.settled(&mut run, &act).unwrap_err();
        assert!(failed.contains("does not have the files of"), "{failed}");
    }

    #[test]
    fn a_directory_deleted_or_moved_leaves_what_never_reached_that_device() {
        // Device 0 has no room for `h/f`, but then gets `h/e`, a later record of
        // the same device. In the second case a link hides `h/f` on device 1, and
        // no archive could give it back. In the third, device 0 had it once.
        let cases = [
            (
                Tier::Write,
                vec![(100, 1, save("h/f", 1)), (3000, 1, mkdir("h/e"))],
            ),
            (
                Tier::Sealed,
                vec![
                    (100, 1, save("h/f", 1)),
                    (3000, 1, mkdir("h/e")),
                    (1500, 1, What::Do(Edit::Link { path: "h/f".into() })),
                ],
            ),
            (
                Tier::Write,
                vec![(100, 1, rename("f", "h/f")), (3000, 1, mkdir("h/e"))],
            ),
        ];
        for goes in [delete("h"), rename("h", "i")] {
            for (n, (third, there)) in cases.iter().enumerate() {
                let mut acts = vec![(0, 0, mkdir("h"))];
                if n == 2 {
                    acts.push((100, 0, save("h/f", 1)));
                    acts.push((4000, 0, rename("h/f", "f")));
                }
                acts.push((4000, 0, What::Files(DiskFault::Full)));
                acts.extend(there.iter().cloned());
                acts.push((8000, 0, goes.clone()));
                assert_eq!(failure(just(*third, &acts)), None, "case {n}, {goes:?}");
            }
        }
    }

    #[test]
    fn what_every_device_hides_behind_a_link_is_not_lost() {
        let link = || What::Do(Edit::Link { path: "f".into() });
        let acts = [
            (0, 0, save("f", 1)),
            (6000, 0, link()),
            (0, 1, link()),
            (0, 2, link()),
        ];
        let run = just(Tier::Write, &acts);
        assert_eq!(failure(run), None);

        // Two versions, and only a sealed device sees neither link.
        let link = || What::Do(Edit::Link { path: "d".into() });
        let acts = [
            (0, 0, save("d/f", 1)),
            (0, 1, save("d/f", 2)),
            (6000, 0, link()),
            (0, 1, link()),
        ];
        assert_eq!(failure(just(Tier::Sealed, &acts)), None);
    }

    #[test]
    fn a_base_that_is_not_the_first_head_is_excused_only_behind_a_link() {
        let bases = |hides: bool| {
            let mut acts = vec![(0, 0, save("f", 1))];
            if hides {
                acts.push((4000, 0, What::Do(Edit::Link { path: "f".into() })));
            }
            acts.push((4000, 0, What::Files(DiskFault::Full)));
            acts.push((100, 1, save("f", 2)));
            let mut run = just(Tier::Write, &acts);
            let mut person = run.person.take().unwrap();
            for act in person.script.acts.clone() {
                person.wait(&mut run.sim, act.peer, act.wait);
                person.one(&mut run, &act);
            }
            person.wait(&mut run.sim, p(0), Wait::Ms(4000));
            let view = |id| {
                let engine = run.sim.peer(id).and_then(Member::engine).unwrap();
                (id, engine.folder(&person.folder).unwrap())
            };
            {
                let views = [view(p(0)), view(p(1))];
                let stored = oracle::stored(views.iter().map(|(_, v)| v));
                let ledger = run.ledger.borrow();
                oracle::check_bases(&run.sim, &ledger, &person.folder, &views, &stored)
            }
        };
        assert!(bases(false).unwrap_err().contains("is not its heads"));
        assert_eq!(bases(true), Ok(()));
    }

    #[test]
    fn a_file_put_back_beneath_a_change_of_it_stands_for_the_one_changed() {
        let hash = |n| RecordHash([n; 32]);
        let one = b"one".to_vec();
        // Record 1 has these bytes and record 3 those of the change. The change was
        // made after the first record, and the file put after the second.
        let after = |by, changed: usize, path: &str, of: &[u8], all: &[(u64, &str, u8)]| {
            let mut ledger = Ledger::default();
            let all = all.iter();
            ledger.written = all
                .map(|(q, at, n)| (p(*q), (*at).into(), hash(*n)))
                .collect();
            ledger.bytes = [(hash(1), one.clone()), (hash(3), b"new".to_vec())].into();
            let over = Over {
                peer: p(1),
                path: path.to_owned(),
                bytes: of.to_vec(),
                new: b"new".to_vec(),
                since: changed,
            };
            let put = Put {
                by: p(by),
                since: 2,
                if_written: false,
                late: false,
            };
            over.comes_after(&ledger, "f", &one, put)
        };
        let all = [(1, "f", 1), (0, "f", 2), (0, "f", 1), (1, "f", 3)];
        assert!(after(0, 1, "f", b"one", &all));
        assert!(after(0, 2, "f", b"one", &all), "at once");
        assert!(!after(1, 1, "f", b"one", &all), "by the same person");
        assert!(!after(0, 3, "f", b"one", &all), "changed later");
        assert!(!after(0, 1, "g", b"one", &all), "elsewhere");
        assert!(!after(0, 1, "f", b"two", &all), "of another version");
        assert!(!after(0, 1, "f", b"one", &all[..3]), "never written down");
        let known = [(1, "f", 1), (1, "f", 3), (0, "f", 1), (1, "f", 3)];
        assert!(!after(0, 1, "f", b"one", &known), "written down before");
        let other = [(1, "f", 1), (0, "f", 2), (0, "f", 1), (1, "f", 4)];
        assert!(!after(0, 1, "f", b"one", &other), "another change");
    }

    #[test]
    fn a_file_put_where_another_has_the_same_is_the_others_unless_written_down() {
        let hash = |n| RecordHash([n; 32]);
        let one = b"one".to_vec();
        let ledger = |all: &[(u64, &str, u8)]| {
            let mut ledger = Ledger::default();
            for (peer, path, n) in all {
                ledger.written.push((p(*peer), (*path).into(), hash(*n)));
            }
            // Records 1 and 2 have these bytes, any other has others.
            // Record 4 is a deletion.
            ledger.bytes = [(hash(1), one.clone()), (hash(2), one.clone())].into();
            ledger.deletions = [hash(4)].into();
            ledger
        };
        let put = |late, away: &[(PeerId, String, usize)], since, all: &[(u64, &str, u8)]| {
            let put = Put {
                by: p(1),
                since,
                if_written: false,
                late,
            };
            put.belongs_to_another(&ledger(all), "h/f", &one, away)
        };
        let taken = |away: &[_], since, all: &[_]| put(false, away, since, all);
        let away = |by, n| [(p(by), "h/f".to_owned(), n)];
        let of_another = |since, all: &[_]| taken(&away(0, 1), since, all);
        assert!(of_another(1, &[(0, "h/f", 1), (0, "h/f", 3)]));
        assert!(
            of_another(1, &[(0, "h/f", 1), (0, "h", 4)]),
            "its directory"
        );
        assert!(
            !of_another(1, &[(0, "h/f", 1), (0, "h", 3)]),
            "its directory was made"
        );
        let all = [(0, "h/f", 1), (0, "h/f", 4)];
        assert!(!taken(&[], 1, &all), "nobody took it");
        assert!(!taken(&away(1, 1), 1, &all), "the same person took it");
        assert!(!taken(&away(0, 0), 1, &all), "taken before it was there");
        let gone = [(0, "h/f", 1), (0, "h/f", 4), (0, "h/f", 3)];
        assert!(!of_another(2, &gone), "gone before it was put");
        assert!(
            of_another(0, &[(0, "h/f", 1), (0, "h/f", 3)]),
            "written later"
        );
        assert!(!of_another(1, &[(0, "h/f", 1)]), "nobody changed it");
        assert!(
            !of_another(2, &[(0, "h/f", 1), (0, "h/f", 3)]),
            "before it was put"
        );
        assert!(!of_another(1, &[(0, "h/f", 1), (0, "g", 3)]), "elsewhere");
        assert!(
            !of_another(1, &[(0, "h/f", 1), (1, "h/f", 3)]),
            "by the same person"
        );
        assert!(
            !of_another(1, &[(0, "f", 1), (0, "h/f", 3)]),
            "no such file there"
        );
        let own = [(0, "h/f", 1), (1, "h/f", 2), (0, "h/f", 3)];
        assert!(!of_another(1, &own), "it is written down");
        // A device that is unaware of it.
        assert!(unaware(true, false, false) && unaware(false, true, false));
        assert!(!unaware(false, false, false), "it knows what is there");
        assert!(
            !unaware(true, true, true),
            "it took these bytes away itself"
        );
        let late = |since, all: &[_]| put(true, &away(0, 1), since, all);
        assert!(late(2, &gone[..2]));
        assert!(late(2, &[(0, "h/f", 1), (0, "h/f", 3)]));
        assert!(!late(2, &[(0, "h/f", 1)]), "nobody changed it");
        assert!(!late(2, &[(0, "h/f", 1), (1, "h/f", 3)]), "but itself");
        assert!(!put(true, &[], 2, &gone), "nobody took it");
        assert!(!late(1, &own), "it is written down");
    }

    #[test]
    fn two_people_who_move_one_file_to_one_place_have_one_file_there() {
        // Device 0 moves `g` to `f`, and another file over it, just as device 1
        // moves its own `g` to `f`: to the engine that is the same file.
        let acts = [
            (0, 0, save("g", 1)),
            (100, 0, save("d/f", 2)),
            (6000, 0, rename("g", "f")),
            (1000, 0, rename("d/f", "f")),
            (0, 1, rename("g", "f")),
        ];
        // Had nobody taken it from there, it would be missed: with a seed that
        // has both at once.
        let is_missed = |seed: &u64| {
            let mut run = seeded(*seed, Tier::Write, &acts);
            assert_eq!(run.check().outcome.failure, None, "seed {seed}");
            let person = run.person.as_mut().unwrap();
            for places in person.wrote.0.values_mut() {
                places.away.clear();
            }
            person.edits.clear();
            let missed = run.person.as_ref().unwrap().check(&run);
            missed.is_err_and(|why| why.contains(ONLY_ARCHIVED))
        };
        assert!((0..SEEDS).any(|seed| is_missed(&seed)));
    }

    #[test]
    fn a_file_put_back_that_the_engine_had_taken_away_is_no_other_persons() {
        // Device 1's store fails about when its engine deletes `f`, or replaces
        // it, and then a person there puts the same bytes back.
        for next in [delete("f"), save("f", 2)] {
            for (fault, steps) in [What::StoreFull, What::Commits]
                .into_iter()
                .flat_map(|fault| (0..60).map(move |n| (fault.clone(), n)))
            {
                let acts = [
                    (Wait::Ms(0), 0, save("f", 1)),
                    (Wait::Ms(6000), 0, next.clone()),
                    (Wait::Change(steps), 1, fault),
                    (Wait::Ms(1000), 1, save("f", 1)),
                ];
                assert_eq!(
                    failure(waiting(&[], 1, Tier::Write, &acts)),
                    None,
                    "{steps}"
                );
            }
        }
    }

    #[test]
    fn a_state_may_change_once_it_was_checked_only_if_it_needed_an_excuse() {
        let first = contested();
        let seed = seed_that_fails(Tier::Sealed, &first, "hold different records");
        // A sealed device keeps an old version, or one save reached every device.
        for (acts, third, changed) in [
            (&first[..], Tier::Sealed, None),
            (
                &first[..1],
                Tier::Write,
                Some("the state changed during the recheck"),
            ),
        ] {
            let mut run = excusing(&[Gap::SealedKeepsContested], seed, third, acts);
            assert_eq!(run.check().outcome.failure, None);
            assert_eq!(run.recheck(), None, "nothing happens");
            let What::Do(edit) = save("g", 4) else {
                unreachable!()
            };
            run.sim.inject(Fault::Edit {
                peer: p(0),
                at: run.sim.now().saturating_add(Duration::from_secs(5)),
                folder: run.world.folder_id(MAIN).unwrap(),
                edit,
            });
            assert_eq!(run.recheck().as_deref(), changed, "{third:?}");
        }
    }

    #[test]
    fn a_run_is_looked_at_again_after_it_was_checked() {
        let mut run = just(Tier::Write, &[(0, 0, save("f", 1))]);
        assert_eq!(run.check().outcome.failure, None);
        let agreed = run.sim.first_converged().unwrap();
        assert!(run.sim.now() >= agreed.saturating_add(super::super::RECHECK));
    }

    /// `path` goes from `peer`'s disk and no person did it, and all is quiet again.
    fn vanishes(run: &mut Run, peer: u64, path: &str) {
        let folder = run.world.folder_id(MAIN).unwrap();
        run.sim.edit(p(peer), folder, delete_of(path));
        let quiet = run.sim.now().saturating_add(Duration::from_secs(40));
        run.sim.run_until(quiet);
    }

    fn delete_of(path: &str) -> Edit {
        Edit::Delete { path: path.into() }
    }

    fn missed(run: &Run) -> String {
        run.person.as_ref().unwrap().check(run).unwrap_err()
    }

    #[test]
    fn a_file_moved_away_and_back_that_then_vanishes_is_missed() {
        let acts = [
            (0, 0, save("f", 1)),
            (6000, 1, rename("f", "g")),
            (0, 1, rename("g", "f")),
        ];
        let mut run = excusing(GAPS, 0, Tier::Write, &acts);
        assert_eq!(run.check().outcome.failure, None);
        vanishes(&mut run, 0, "f");
        assert!(missed(&run).contains(ONLY_ARCHIVED), "{}", missed(&run));
    }

    #[test]
    fn a_file_that_two_people_moved_away_and_back_that_then_vanishes_is_missed() {
        let acts = [
            (0, 0, save("f", 1)),
            (6000, 0, rename("f", "g")),
            (0, 0, rename("g", "f")),
            (6000, 1, rename("f", "g")),
            (0, 1, rename("g", "f")),
        ];
        let mut run = excusing(GAPS, 0, Tier::Write, &acts);
        assert_eq!(run.check().outcome.failure, None);
        vanishes(&mut run, 0, "f");
        assert!(missed(&run).contains(ONLY_ARCHIVED), "{}", missed(&run));
    }

    #[test]
    fn a_file_that_vanishes_after_a_link_hid_it_is_missed() {
        for later in [0, 6000] {
            let acts = [
                (0, 0, save("f", 1)),
                (6000, 0, What::Do(Edit::Link { path: "f".into() })),
                (later, 1, rename("f", "g")),
                (0, 1, rename("g", "f")),
            ];
            let mut run = excusing(GAPS, 0, Tier::Write, &acts);
            assert_eq!(run.check().outcome.failure, None);
            // The link goes, and the file is back.
            vanishes(&mut run, 0, "f");
            assert!(run.person.as_ref().unwrap().check(&run).is_ok());
            vanishes(&mut run, 0, "f");
            assert!(missed(&run).contains(ONLY_ARCHIVED), "{}", missed(&run));
        }
    }

    #[test]
    fn a_file_moved_back_where_an_old_version_was_that_then_vanishes_is_missed() {
        let acts = [(0, 0, save("f", 1)), (6000, 0, rename("f", "g"))];
        let mut run = excusing(GAPS, 0, Tier::Write, &acts);
        assert_eq!(run.check().outcome.failure, None);
        let mut person = run.person.take().unwrap();
        let mut hand = |run: &mut Run, peer, what| {
            let What::Do(edit) = what else { unreachable!() };
            person.hand(run, p(peer), edit);
        };
        hand(&mut run, 1, rename("g", "f"));
        let folder = run.world.folder_id(MAIN).unwrap();
        run.sim.edit(p(1), folder, delete_of("f"));
        let soon = run.sim.now().saturating_add(Duration::from_millis(300));
        run.sim.run_until(soon);
        hand(&mut run, 0, save("f", 2));
        let quiet = run.sim.now().saturating_add(Duration::from_secs(40));
        run.sim.run_until(quiet);
        run.person = Some(person);
        assert!(missed(&run).contains(ONLY_ARCHIVED), "{}", missed(&run));
    }

    #[test]
    fn a_file_saved_in_a_directory_made_again_that_then_vanishes_is_missed() {
        let acts = [
            (0, 0, mkdir("h")),
            (4000, 0, delete("h")),
            (8000, 0, save("h/f", 1)),
        ];
        let mut run = excusing(GAPS, 0, Tier::Write, &acts);
        assert_eq!(run.check().outcome.failure, None);
        vanishes(&mut run, 0, "h");
        assert!(missed(&run).contains(ONLY_ARCHIVED), "{}", missed(&run));
    }

    #[test]
    fn a_watcher_that_reports_twice_does() {
        let reports = |how: Option<Watch>| {
            let mut acts = vec![(0, 0, save("f", 1))];
            if let Some(how) = how {
                acts.insert(0, (900, 0, What::Watch(how)));
            }
            let mut run = just(Tier::Write, &acts);
            let mut script = run.person.take().unwrap().script;
            script.traced = true;
            let mut run = script.build();
            run.shrinks = false;
            assert_eq!(run.check().outcome.failure, None);
            let trace = run.sim.trace().unwrap();
            let reported = trace
                .iter()
                .filter(|e| e.peer == Some(p(0)) && matches!(e.kind, EventKind::DiskReport(_)));
            reported.count()
        };
        assert_eq!(reports(Some(Watch::Twice)), reports(None) + 1);
    }

    #[test]
    fn what_is_expected_of_the_engine_excuses_no_more() {
        let mut run = just(Tier::Write, &[(0, 0, save("f", 1))]);
        assert_eq!(run.check().outcome.failure, None);
        let says = |run: &Run, expect| oracle::check(&run.sim, &run.ledger, expect);
        let (common, promoted) = (
            run.expect,
            Expect {
                promoted: false,
                ..run.expect
            },
        );
        // A record nobody asked for passes with bytes the ledger knows alone.
        let hash = run.ledger.borrow().written[0].2;
        let bytes = run.ledger.borrow_mut().bytes.remove(&hash).unwrap();
        assert!(says(&run, common).unwrap_err().contains("other bytes"));
        let other = RecordHash([1; 32]);
        run.ledger.borrow_mut().bytes.insert(other, bytes);
        assert_eq!(says(&run, common), Ok(()));
        assert!(says(&run, promoted).is_err());
        // A write refused for another reason than the key.
        run.ledger.borrow_mut().refused = 1;
        let no_key = Expect {
            no_key: true,
            ..common
        };
        assert!(says(&run, no_key).is_err());
        run.ledger.borrow_mut().no_key = 1;
        assert_eq!(says(&run, no_key), Ok(()));
        assert!(says(&run, common).is_err());
    }

    #[test]
    fn a_failing_script_is_cut_down_to_the_acts_that_fail() {
        let acts = [
            (0, 1, save("d/f", 7)),
            (900, 0, save("f", 1)),
            (100, 1, mkdir("j")),
            (4000, 2, What::StoreFull),
            (100, 0, delete("f")),
            (3900, 0, save("f", 2)),
            (100, 1, save("g", 8)),
        ];
        // Four acts are enough: a file, a store that fails, the file's end and
        // its return. With some seeds a fifth only moves the others in time,
        // and stays.
        let why = "different records";
        let mut seen = Vec::new();
        for seed in 0..SEEDS {
            if !failure(seeded(seed, Tier::Sealed, &acts)).is_some_and(|f| f.contains(why)) {
                continue;
            }
            let mut run = seeded(seed, Tier::Sealed, &acts);
            run.shrinks = true;
            let failed = failure(run).unwrap();
            let (_, least) = failed.split_once("in another way (").unwrap();
            let left = least.lines().skip(1).count();
            assert!(
                least.starts_with(&format!("{left}): ")) && left < acts.len(),
                "seed {seed}: {failed}"
            );
            if left == 4 && least.contains(why) {
                return;
            }
            seen.push(left);
        }
        panic!("no seed below {SEEDS} fails with four acts: {seen:?}");
    }

    /// How many milliseconds after a file is saved, at 1 s, device 0 writes it
    /// down, its watcher failing as `how` says from 0.9 s for 6.2 s.
    fn noticed(seed: u64, how: Option<Watch>) -> u64 {
        let mut acts = vec![(900, 0, What::Sync), (100, 0, save("f", 1))];
        if let Some(how) = how {
            acts[0].2 = What::Watch(how);
        }
        let mut run = seeded(seed, Tier::Write, &acts);
        let mut person = run.person.take().unwrap();
        for act in person.script.acts.clone() {
            person.wait(&mut run.sim, act.peer, act.wait);
            person.one(&mut run, &act);
        }
        while run.ledger.borrow().written.is_empty() {
            assert!(run.sim.step());
        }
        (run.sim.now().as_nanos() / 1_000_000).saturating_sub(1000)
    }

    #[test]
    fn a_watcher_that_loses_events_is_made_up_for_by_a_walk_and_a_late_one_is_late() {
        assert!((0..20).all(|seed| noticed(seed, None) < 2500));
        assert!((0..20).all(|seed| noticed(seed, Some(Watch::Twice)) < 2500));
        assert!((0..20).any(|seed| noticed(seed, Some(Watch::Late)) > 5000));
        // It works again 6.1 s after the file was saved.
        assert!((0..20).all(|seed| noticed(seed, Some(Watch::Lost)) > 6000));
    }

    // What a person's acts make of it.

    fn files_of(all: &[(&str, &str)]) -> Contents {
        all.iter()
            .map(|(p, b)| ((*p).to_owned(), b.as_bytes().to_vec()))
            .collect()
    }

    /// The paths each content has to be at.
    fn at(wrote: &Wrote) -> Vec<(String, Vec<&str>)> {
        let all = wrote.0.iter().map(|(bytes, places)| {
            let sure = places.at.iter().filter(|(_, put)| !put.if_written);
            let paths: Vec<&str> = sure.map(|(path, _)| path.as_str()).collect();
            (String::from_utf8(bytes.clone()).unwrap(), paths)
        });
        all.filter(|(_, paths)| !paths.is_empty()).collect()
    }

    fn does(wrote: &mut Wrote, before: &[(&str, &str)], after: &[(&str, &str)]) {
        wrote.by_hand(
            p(0),
            &files_of(before),
            &files_of(after),
            false,
            |_, _| false,
            &Ledger::default(),
        );
    }

    #[test]
    fn a_person_moves_overwrites_and_deletes_and_each_content_follows() {
        let mut w = Wrote::default();
        does(&mut w, &[], &[("f", "one")]);
        does(&mut w, &[("f", "one")], &[("g", "one"), ("f", "two")]);
        let both = [("one".into(), vec!["g"]), ("two".into(), vec!["f"])];
        assert_eq!(at(&w), both);
        // Another device, which never showed `one`, deletes `f` alone.
        does(&mut w, &[("f", "two")], &[]);
        assert_eq!(at(&w), both[..1]);
        // A conflict copy deleted stands for the path beside it.
        does(&mut w, &[("g (conflict 0a1b)", "one")], &[]);
        assert_eq!(at(&w), []);
    }

    #[test]
    fn what_one_person_deleted_another_who_moves_it_back_does_not_restore() {
        let mut w = Wrote::default();
        does(&mut w, &[], &[("f", "one")]);
        does(&mut w, &[("f", "one")], &[]);
        does(&mut w, &[("f", "one")], &[("g", "one")]);
        does(&mut w, &[("g", "one")], &[("f", "one")]);
        assert_eq!(at(&w), []);
    }

    #[test]
    fn a_power_cut_that_undoes_a_move_leaves_the_file_where_it_was() {
        let mut w = Wrote::default();
        does(&mut w, &[], &[("f", "one")]);
        does(&mut w, &[("f", "one")], &[("g", "one")]);
        let (before, after) = (files_of(&[("g", "one")]), files_of(&[("f", "one")]));
        let none = Ledger::default();
        assert_eq!(w.power_cut(p(0), &before, &after, &none, |_, _| false), 1);
        assert_eq!(at(&w), [("one".into(), vec!["f"])]);
    }

    #[test]
    fn a_power_cut_excuses_only_what_no_record_says_was_written_down() {
        let hash = licketysync_keys::RecordHash([1; 32]);
        let mut ledger = Ledger::default();
        let cut = |ledger: &Ledger| {
            let mut w = Wrote::default();
            does(&mut w, &[], &[("f", "one")]);
            let excused = w.power_cut(
                p(0),
                &files_of(&[("f", "one")]),
                &files_of(&[]),
                ledger,
                |_, _| false,
            );
            (excused, at(&w).len())
        };
        assert_eq!(cut(&ledger), (1, 0));
        ledger.bytes.insert(hash, b"one".to_vec());
        ledger.written.push((p(1), "g".into(), hash));
        assert_eq!(cut(&ledger), (1, 0), "at another path");
        ledger.written.push((p(1), "f".into(), hash));
        assert_eq!(cut(&ledger), (0, 1));
    }

    #[test]
    fn a_content_counts_at_its_path_or_in_a_conflict_copy_beside_it() {
        let mut w = Wrote::default();
        does(&mut w, &[], &[("f", "one")]);
        let check = |there: &[(&str, &str)], archived: bool, excused: bool| {
            let files = [(p(0), files_of(there))];
            let none = Ledger::default();
            w.check(&files, &none, &[], |_| archived, |_, _| excused)
        };
        assert_eq!(check(&[("f", "one")], false, false), Ok(0));
        assert_eq!(check(&[("f (conflict 0a1b)", "one")], false, false), Ok(0));
        let failed = |r: Result<u64, String>, why| assert!(r.unwrap_err().ends_with(why));
        failed(
            check(&[("f (conflict of hers)", "one")], true, false),
            "on p0",
        );
        assert_eq!(check(&[("g", "one")], false, true), Ok(1));
        failed(check(&[("f", "two")], true, false), ONLY_ARCHIVED);
        assert_eq!(check(&[("f", "two")], true, true), Ok(1));
        failed(check(&[], false, true), "is lost");
    }
}
