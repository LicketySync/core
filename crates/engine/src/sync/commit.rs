// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Phase B: one transaction per folder with work, one storage commit
//! (`protocol.md` 4.7 item 1; the module documentation of `super`).
//!
//! Per folder, in this order: a local write (first, so that a write the
//! index refuses is dropped with nothing else staged), the records of each
//! queued page, the ends of rounds with their cleanups, the cursors, an epoch
//! drawn for a reset, the chunk frees due, a write holder's check for a
//! watermark (last, so that it sees every record the commit holds, and only
//! in a transaction that signed no other cleanup; `crate::watermark`), then
//! the bases of every path whose content is now on the disk
//! (`super::disk`), with the entries of the files whose bases moved
//! (`crate::entries`). Each transaction's
//! change set is staged, with the chunks it left unnamed onto the
//! pending-free list, beside the chunk blobs phase A staged and the blobs
//! found changed at rest whose deletion was pending; then one commit. On
//! success every transaction is committed; on failure they are dropped,
//! which undoes them exactly, the folders they changed are paused
//! (`crate::pause`), and the ends of rounds and the cursors that waited for
//! this commit in any other folder wait for the next.

use std::collections::BTreeSet;

use licketysync_index::{Arrival, Change, ChangeSet, Pending, Place, Txn, WriteError};
use licketysync_keys::chunk::SealedChunk;
use licketysync_keys::{CipherHash, FolderId, RecordHash};
use licketysync_protocol::Cause;
use licketysync_protocol::connection::{Judgement, Page};
use licketysync_protocol::record::Record;

use super::disk::OnDisk;
use super::{Judged, Op, Placed, SyncWork};
use crate::chunks::ChunkBook;
use crate::conn::Conn;
use crate::engine::{Engine, tick};
use crate::entries::{Moves, Saved, copied, save};
use crate::folder::{Folder, OpenChanges};
use crate::issues::{Counters, Issue, IssueKind, Issues, Subject, bump};
use crate::losses::Losses;
use crate::runtime::{Context, PeerId, StorageError};
use crate::store::{free_key, stage_changes, stage_chunk, stage_chunk_delete, verifying_key};
use crate::work::Work;
use crate::write::{WriteFailure, write_error};

/// What one folder's transaction leaves for after the commit.
struct Done<'a> {
    folder: FolderId,
    pending: Pending<'a>,
    /// The chunks it left unnamed, now on the pending-free list.
    freed: Vec<CipherHash>,
    /// The pending frees it carried out: deleted (not named any more).
    deleted: Vec<CipherHash>,
    /// The pending frees it took off the list.
    took_frees: bool,
    /// It carried what the open left to store ([`stage_open`]).
    took_open: bool,
    /// What its watermark check did.
    check: Check,
    /// The entries it wrote (`crate::entries`).
    saved: Saved,
    began: Began,
    /// It raised the greatest watermark held and expired a record, or
    /// lowered it: rounds are owed once it commits.
    moved: bool,
}

/// What a folder's writes go by after its transaction (`Writing`).
#[derive(Clone, Copy)]
struct Began {
    /// It writes: it did before, or a round of it ended caught up.
    writes: bool,
    /// A peer's cursor drew a new writer ID since the folder opened.
    cursor_drew: bool,
}

impl Began {
    const fn of(f: &Folder) -> Self {
        Self {
            writes: f.writing.from.is_none(),
            cursor_drew: f.writing.cursor_drew,
        }
    }

    /// Whether the folder writes, now that a round of it ended.
    const fn round_ended(&mut self, caught_up: bool) -> bool {
        self.writes |= caught_up;
        self.writes
    }

    /// The transaction serves a peer whose cursor is above the local sequence
    /// (4.5): a new epoch, and once each time the folder opens, since a peer can
    /// claim that falsely, a new writer ID (4.4, "Writer IDs" 3).
    fn redraw(&mut self, txn: &mut Txn<'_>, cx: &mut dyn Context) {
        let rng = &mut |b: &mut [u8]| cx.fill_random(b);
        txn.redraw_epoch(rng);
        if !self.cursor_drew {
            txn.draw_writer_id(rng);
            self.cursor_drew = true;
        }
    }
}

/// What one folder's transaction did about a watermark check.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Check {
    /// It made none: none was due, the device signs none, or the transaction
    /// signed another cleanup (the check stays due).
    NotMade,
    /// It made the check, which signed nothing.
    Made,
    /// It made the check, which signed a watermark.
    Signed,
}

/// The engine's state one folder's transaction reads and writes beside the
/// folder.
struct Shared<'e> {
    conns: &'e mut std::collections::BTreeMap<PeerId, Conn>,
    sync: &'e mut SyncWork,
    counters: &'e mut Counters,
    issues: &'e mut Issues,
    clock_us: u64,
    /// The runtime's monotonic clock now, for the watermark's interval.
    now: crate::runtime::Instant,
    /// `WATERMARK_INTERVAL`, as the timing scales it.
    watermark_interval: core::time::Duration,
    /// The blobs stored again since they were found changed at rest, and those
    /// a local write stored: their deletion is not staged.
    restored: BTreeSet<(FolderId, CipherHash)>,
}

impl Engine {
    /// Phase B (module documentation): on success the handler may send; on
    /// failure every folder it changed is paused.
    pub(crate) fn commit(&mut self, cx: &mut dyn Context, work: &mut Work) {
        for (folder, ops) in core::mem::take(&mut self.deferred) {
            // An entry with no work in it asks for a commit all the same.
            work.sync.ops.entry(folder).or_default().extend(ops);
        }
        let result = match work.failed.take() {
            Some(e) => Err(e),
            None => self.run_transactions(cx, work),
        };
        match result {
            Ok(()) => {
                work.committed = true;
                for f in self.folders.values_mut() {
                    f.book.keep_staged();
                    f.losses.keep();
                }
                for (folder, n) in core::mem::take(&mut work.sync.new_chunks) {
                    for _ in 0..n {
                        work.chunk_stored(folder);
                    }
                }
                if core::mem::take(&mut work.sync.probing) {
                    self.resume(cx, work);
                }
            }
            Err(e) => {
                // The folders phase B meant to change, or that staged a
                // chunk in phase A, changed; any other folder with work had
                // its pages skipped.
                let changed: BTreeSet<FolderId> = work
                    .sync
                    .changed
                    .iter()
                    .chain(work.touched.iter())
                    .copied()
                    .collect();
                self.failed_commit(cx, work, &changed, e);
            }
        }
        // Committed long since, so announced whatever became of this commit;
        // a failed one leaves their paths to apply to the next.
        for (folder, n) in core::mem::take(&mut work.read_again) {
            for _ in 0..n {
                work.chunk_stored(folder);
            }
            if !work.committed {
                self.deferred.entry(folder).or_default();
            }
        }
    }

    /// Every folder's transaction, the staging and the one commit.
    fn run_transactions(
        &mut self,
        cx: &mut dyn Context,
        work: &mut Work,
    ) -> Result<(), StorageError> {
        let clock_us = cx.wall_time_us();
        let now = cx.now();
        let watermark_interval = self.settings.timing.watermark_interval;
        let Self {
            folders,
            conns,
            counters,
            issues,
            forget,
            ..
        } = self;
        let restored = forget
            .iter()
            .filter(|(f, h)| folders.get(f).is_some_and(|f| f.book.is_stored(h)))
            .copied()
            .collect();
        let mut shared = Shared {
            conns,
            sync: &mut work.sync,
            counters,
            issues,
            clock_us,
            now,
            watermark_interval,
            restored,
        };
        let mut done: Vec<Done<'_>> = Vec::new();
        let mut staged = work.staged;
        for (id, f) in folders.iter_mut() {
            let ops = shared.sync.ops.remove(id).unwrap_or_default();
            let owes = f.free_due
                || f.open_changes.is_some()
                || f.checks()
                || f.disk.save_now
                || f.losses.due;
            if ops.is_empty() && !owes {
                continue;
            }
            if f.held_paused() || !f.credentialed() {
                // Held paused: its store refuses changes until it resumes;
                // pages were answered skipped in phase A, writes refused up
                // front, and the ends of rounds and cursors wait for a round
                // after the resume.
                continue;
            }
            if !ops.is_empty() {
                shared.sync.changed.insert(*id);
            }
            let outcome = match run_folder(f, ops, &mut shared, cx) {
                Ok(o) => o,
                Err(e) => {
                    shared.sync.changed.insert(*id);
                    return Err(e);
                }
            };
            if outcome.staged {
                shared.sync.changed.insert(*id);
            }
            staged |= outcome.staged;
            done.push(outcome.done);
        }
        // A handler whose change sets are all empty (a page of duplicates,
        // say) commits nothing: its transactions are committed in memory
        // only. The deletions of blobs found changed at rest ride a commit
        // that happens anyway (the `work` module).
        let mut forgotten = Vec::new();
        if staged {
            forgotten = stage_forgotten(forget, &shared.restored, cx)?;
        }
        let commit = if staged {
            cx.storage().commit()
        } else {
            Ok(())
        };
        if let Err(e) = commit {
            forget.extend(forgotten);
            return Err(e);
        }
        let mut after = Vec::new();
        for d in done {
            d.pending.commit();
            if d.moved {
                work.sync.moved.insert(d.folder);
            }
            after.push((
                d.folder,
                d.freed,
                d.deleted,
                d.took_frees,
                d.took_open,
                d.check,
                d.saved,
                d.began,
            ));
        }
        for (id, freed, deleted, took, took_open, check, saved, began) in after {
            if let Some(f) = folders.get_mut(&id) {
                f.disk.saved(saved);
                if began.writes {
                    f.writing.from = None;
                }
                f.writing.cursor_drew = began.cursor_drew;
                if check != Check::NotMade {
                    f.check_due = false;
                }
                if check == Check::Signed {
                    f.signed_at = Some(now);
                }
                if took {
                    f.pending_free.clear();
                    f.free_due = false;
                }
                if took_open {
                    f.open_stored();
                }
                f.pending_free.extend(freed);
                // Each deleted blob marks the book; what the transaction
                // held or dropped marked it in phase B.
                for h in &deleted {
                    f.book.forget(h);
                }
            }
        }
        Ok(())
    }
}

/// Stages the deletion of each blob found changed at rest whose deletion was
/// pending, and its marker. Returns what it took from the pending set, to
/// put back if the commit fails (and every entry is put back then, a blob
/// stored again in this handler included: its good copy was rolled back with
/// the rest). A blob stored again since (`restored`) overwrote both, so its
/// deletion is not staged; such an entry goes only once the commit succeeds.
fn stage_forgotten(
    forget: &mut BTreeSet<(FolderId, CipherHash)>,
    restored: &BTreeSet<(FolderId, CipherHash)>,
    cx: &mut dyn Context,
) -> Result<Vec<(FolderId, CipherHash)>, StorageError> {
    let taken: Vec<(FolderId, CipherHash)> = core::mem::take(forget).into_iter().collect();
    let storage = cx.storage();
    let staged = taken
        .iter()
        .filter(|blob| !restored.contains(blob))
        .try_for_each(|(f, h)| stage_chunk_delete(storage, f, h));
    match staged {
        Ok(()) => Ok(taken),
        Err(e) => {
            forget.extend(taken);
            Err(e)
        }
    }
}

/// What one folder's transaction gave.
struct FolderOutcome<'a> {
    done: Done<'a>,
    staged: bool,
}

/// One folder's transaction (module documentation).
fn run_folder<'f>(
    f: &'f mut Folder,
    ops: Vec<Op>,
    shared: &mut Shared<'_>,
    cx: &mut dyn Context,
) -> Result<FolderOutcome<'f>, StorageError> {
    // Whether a check is due and the device signs, and the last signing's time.
    let (due, signed_at) = (f.check_due && f.signs(), f.signed_at);
    let mut began = Began::of(f);
    let Folder {
        id,
        index,
        book,
        disk,
        record_keys,
        pending_free,
        free_due,
        open_changes,
        losses,
        ..
    } = f;
    let folder = *id;
    let mut staged = stage_open(cx, &folder, open_changes.as_ref())?;
    let mut txn = index.begin();
    let mut paths: BTreeSet<String> = BTreeSet::new();
    let mut bases = Moves::default();
    let mut do_free = *free_due;
    for op in ops {
        match op {
            Op::Write {
                changes,
                blobs,
                target,
                stamp,
            } => {
                // A copy that a person deleted is seen to be gone.
                disk.due.extend(promoted(&changes));
                bases.before(txn.index(), &changes);
                let copied = copied(txn.index(), &changes);
                match write(
                    &mut txn,
                    &changes,
                    &blobs,
                    target.as_deref(),
                    folder,
                    shared,
                    cx,
                    book,
                ) {
                    Ok(written_paths) => {
                        staged = true;
                        paths.extend(written_paths);
                        bases.written(txn.index(), &changes, copied, target.as_deref(), stamp);
                    }
                    Err(Stop::Store(e)) => return Err(e),
                    // The index signs a batch whole before it stages anything
                    // of it (`Txn::write`), so the transaction goes on.
                    Err(Stop::Refused(why)) => refused(why, folder, shared),
                }
            }
            Op::Records {
                peer,
                page,
                records,
            } => {
                let judged = accept_page(
                    &mut txn, folder, peer, page, records, shared, cx, book, &mut paths,
                );
                shared.sync.judged.push(judged);
            }
            Op::RoundEnded {
                peer,
                device,
                caught_up,
                cursor,
            } => {
                txn.round_ended(device, caught_up, cursor, shared.clock_us);
                if began.round_ended(caught_up) {
                    round_cleanups(&mut txn, folder, peer, shared, cx, book, &mut paths);
                }
                do_free = true;
            }
            Op::CursorAdvanced {
                device,
                epoch,
                through,
            } => txn.cursor_advanced(device, epoch, through),
            Op::Placed(files) => placed(&mut txn, disk, files, &mut paths, &mut bases),
            Op::Redraw => began.redraw(&mut txn, cx),
        }
    }
    let due = due && began.writes;
    let check = check_watermark(&mut txn, folder, (due, signed_at), shared, cx, &mut paths);
    book.dirty |= matches!(check, Check::Signed);
    // After everything that drops a version, before what of it is freed and
    // before the disk follows.
    let mut listed = Listed::default();
    if record_keys.is_some() {
        listed = stage_losses(&txn, losses, book, folder, shared, cx)?;
        staged |= listed.staged;
    }
    let mut deleted = Vec::new();
    if do_free {
        deleted = stage_frees(&txn, losses, folder, pending_free, cx)?;
        staged |= !pending_free.is_empty();
    }
    let moved = txn.watermark_moved();
    let mut saved = Saved::default();
    if record_keys.is_some() {
        paths = super::disk::apply(&mut txn, book, disk, paths, &mut bases, shared.counters);
        saved = save(txn.index(), disk, &bases, &folder, cx.storage())?;
        staged |= saved.staged;
        shared.sync.touched.insert(folder, paths);
    }
    let (changes, pending): (ChangeSet, Pending<'f>) = txn.finish();
    book.kept_no_more(&changes.base_only_remove);
    staged |= stage_index(cx, &folder, &changes)?;
    Ok(FolderOutcome {
        done: Done {
            folder,
            pending,
            freed: changes.freed.into_iter().chain(listed.unkept).collect(),
            deleted,
            took_frees: do_free,
            took_open: open_changes.is_some(),
            check,
            saved,
            began,
            moved,
        },
        staged,
    })
}

/// Stages `changes` of the index; whether there are any.
fn stage_index(
    cx: &mut dyn Context,
    folder: &FolderId,
    changes: &ChangeSet,
) -> Result<bool, StorageError> {
    let any = !changes.is_empty() || !changes.freed.is_empty();
    if any {
        stage_changes(cx.storage(), folder, changes)?;
    }
    Ok(any)
}

/// What [`stage_losses`] did.
#[derive(Default)]
struct Listed {
    staged: bool,
    /// The chunks that only a loss named whose time is up.
    unkept: Vec<CipherHash>,
}

/// Lists what the transaction dropped, and takes what was kept for its time off
/// the list (`crate::losses`).
fn stage_losses(
    txn: &Txn<'_>,
    losses: &mut Losses,
    book: &ChunkBook,
    folder: FolderId,
    shared: &Shared<'_>,
    cx: &mut dyn Context,
) -> Result<Listed, StorageError> {
    let clock = (shared.clock_us, shared.now);
    let live = txn.index().live_files();
    let ready = |h: &RecordHash| book.ready(h);
    let on_disk = |h: &RecordHash| txn.index().is_base(h);
    let mut unkept = Vec::new();
    if losses.due {
        unkept = losses.tick(clock, live, ready, on_disk);
    }
    let here = |h: &RecordHash| book.may_be_here(h);
    let stored = |c: &CipherHash| book.is_stored(c);
    losses.changed(clock, live, txn.file_changes(), here, stored, on_disk);
    let staged = losses.stage(cx.storage(), &folder, clock)?;
    // What something names again by then stays, as each on the list does.
    for h in &unkept {
        cx.storage().put(&free_key(&folder, h), &[])?;
    }
    Ok(Listed { staged, unkept })
}

/// Stages what the folder's open left to store, the verification key before
/// anything of the folder. Whether there was anything.
pub(crate) fn stage_open(
    cx: &mut dyn Context,
    folder: &FolderId,
    open: Option<&OpenChanges>,
) -> Result<bool, StorageError> {
    let Some(open) = open else {
        return Ok(false);
    };
    if let Some(v) = &open.key {
        cx.storage()
            .put(&verifying_key(folder), v.verifying_key())?;
    }
    stage_changes(cx.storage(), folder, &open.changes)?;
    Ok(true)
}

/// Stages the freeing of `pending`, and the deletion of each chunk among them
/// that no record and no loss names: those. What a loss names goes back on the
/// list with it (`crate::losses`).
fn stage_frees(
    txn: &Txn<'_>,
    losses: &Losses,
    folder: FolderId,
    pending: &BTreeSet<CipherHash>,
    cx: &mut dyn Context,
) -> Result<Vec<CipherHash>, StorageError> {
    let mut deleted = Vec::new();
    for h in pending {
        cx.storage().delete(&free_key(&folder, h))?;
        if !txn.index().names_chunk(h) && !losses.names(h) {
            stage_chunk_delete(cx.storage(), &folder, h)?;
            deleted.push(*h);
        }
    }
    Ok(deleted)
}

/// A write holder's check for a watermark (4.4, "When a write holder signs
/// one"), last in the folder's transaction, if one is `due`:
/// none when the transaction signed a cleanup already, which leaves the check owed
/// for a commit of its own; otherwise the index computes the candidate and signs it when it may, the
/// cleanup it signs pushed once committed. A version whose content is not here is
/// waited for again once the tombstone shown instead of it is among what expires, so
/// the chunk book is computed afresh.
fn check_watermark(
    txn: &mut Txn<'_>,
    folder: FolderId,
    (due, signed_at): (bool, Option<crate::runtime::Instant>),
    shared: &mut Shared<'_>,
    cx: &mut dyn Context,
    paths: &mut BTreeSet<String>,
) -> Check {
    if !due || txn.wrote_cleanup() {
        return Check::NotMade;
    }
    let since = signed_at.map(|at| shared.now.saturating_duration_since(at));
    let checked = txn.check_watermark(
        shared.clock_us,
        since,
        shared.watermark_interval,
        &mut |b: &mut [u8]| cx.fill_random(b),
    );
    match checked {
        Ok(w) => {
            for (hash, seq) in &w.records {
                if seq.is_some() {
                    shared.sync.push(folder, *hash, None);
                }
            }
            paths.extend(w.paths);
            if w.watermark.is_none() {
                return Check::Made;
            }
            bump(&mut shared.counters.watermarks_signed);
            Check::Signed
        }
        Err(WriteError::CounterExhausted) => {
            counter_exhausted(folder, shared);
            Check::Made
        }
        Err(e) => {
            not_signed(&e, shared);
            Check::Made
        }
    }
}

/// The paths of the conflict copies that `changes` make files of their own.
fn promoted(changes: &[Change]) -> impl Iterator<Item = String> + '_ {
    changes.iter().filter_map(|c| match c {
        Change::Promote { to, .. } => Some(to.path.clone()),
        _ => None,
    })
}

/// The bases of `files`, which are in place, follow. A base that moved
/// meanwhile, or a record gone since, leaves its file to be looked at again.
fn placed(
    txn: &mut Txn<'_>,
    disk: &mut OnDisk,
    files: Vec<Placed>,
    paths: &mut BTreeSet<String>,
    moves: &mut Moves,
) {
    for p in files {
        let bases = txn.index().bases(&p.path);
        let is = bases.iter().find(|(place, _)| *place == p.place);
        let still = is.map(|(_, record)| *record) == p.was;
        let file = p.file().to_owned();
        let copy_gone = p.place != Place::Path && p.now.is_none();
        if !still || txn.set_base(&p.path, p.place, p.now).is_err() {
            disk.due.insert(file);
        } else {
            moves.follows(&file);
            if copy_gone {
                disk.forget_copy(&file);
            }
        }
        paths.insert(p.path);
    }
}

/// The cleanups of a round's end (4.4, "Cleanup", cases (b) and (c)):
/// pushed once committed, and, when one was written, another round owed on
/// the connection whose round ended, so that the next ends at `EQUAL` once
/// they have done their work (4.5, "Round owed").
fn round_cleanups(
    txn: &mut Txn<'_>,
    folder: FolderId,
    peer: PeerId,
    shared: &mut Shared<'_>,
    cx: &mut dyn Context,
    book: &mut ChunkBook,
    paths: &mut BTreeSet<String>,
) {
    match txn.end_round(shared.clock_us, &mut |b: &mut [u8]| cx.fill_random(b)) {
        Ok(w) => {
            for (hash, seq) in &w.records {
                if seq.is_some() {
                    shared.sync.push(folder, *hash, None);
                }
            }
            if w.cleanup {
                shared.sync.owe.insert((folder, Some(peer)));
            }
            if !w.dropped.is_empty() {
                book.dirty = true;
            }
            paths.extend(w.paths);
        }
        Err(WriteError::CounterExhausted) => counter_exhausted(folder, shared),
        Err(e) => not_signed(&e, shared),
    }
}

/// The index could not make a cleanup or a watermark, and staged nothing:
/// counted, a library that could not sign apart from an engine bug. The notes
/// it would have named stay for the next round's end.
fn not_signed(e: &WriteError, shared: &mut Shared<'_>) {
    if write_error(e) == WriteFailure::Signing {
        bump(&mut shared.counters.signing_failures);
    } else {
        shared.counters.bug();
    }
}

/// This device's next counter in `folder` would pass `MAX_COUNTER`, so the
/// index refused what it would sign (4.4, "The counter ceiling"; section 5):
/// counted, and the issue saying the folder must be shared again raised,
/// one entry per folder however often.
fn counter_exhausted(folder: FolderId, shared: &mut Shared<'_>) {
    shared.counters.log(Cause::CounterExhausted);
    shared.issues.raise(Issue {
        folder: Some(folder),
        kind: IssueKind::CounterExhausted,
        subject: Subject::None,
    });
}

/// Why a write stopped.
enum Stop {
    /// The store failed: the handler rolls back.
    Store(StorageError),
    /// The index refused the write; nothing of it was staged.
    Refused(WriteFailure),
}

/// The index refused the write of `folder`, for `why`.
fn refused(why: WriteFailure, folder: FolderId, shared: &mut Shared<'_>) {
    if why == WriteFailure::CounterExhausted {
        counter_exhausted(folder, shared);
    }
    if why == WriteFailure::Signing {
        bump(&mut shared.counters.signing_failures);
    }
    shared.sync.written = Some(Err(why));
}

/// A local write in the transaction: the records signed, the new chunks'
/// blobs staged, the records to push, and the version the write returns.
#[allow(
    clippy::too_many_arguments,
    reason = "one phase B step and its context"
)]
fn write(
    txn: &mut Txn<'_>,
    changes: &[Change],
    blobs: &[SealedChunk],
    target: Option<&str>,
    folder: FolderId,
    shared: &mut Shared<'_>,
    cx: &mut dyn Context,
    book: &mut ChunkBook,
) -> Result<Vec<String>, Stop> {
    let written = txn
        .write(changes, shared.clock_us, &mut |b: &mut [u8]| {
            cx.fill_random(b);
        })
        .map_err(|e| Stop::Refused(crate::write::write_error(&e)))?;
    for blob in blobs {
        stage_chunk(cx.storage(), &folder, &blob.cipher_hash, &blob.stored).map_err(Stop::Store)?;
        if !book.is_stored(&blob.cipher_hash) {
            let n = shared.sync.new_chunks.entry(folder).or_insert(0);
            *n = n.saturating_add(1);
        }
        book.mark_stored(blob.cipher_hash);
        shared.restored.insert((folder, blob.cipher_hash));
    }
    let held: BTreeSet<RecordHash> = written.records.iter().map(|(h, _)| *h).collect();
    for (hash, seq) in &written.records {
        if seq.is_some() {
            shared.sync.push(folder, *hash, None);
        }
    }
    let at = match target {
        Some(path) => txn
            .index()
            .path(path)
            .and_then(|v| v.heads.iter().map(|h| h.hash).find(|h| held.contains(h))),
        None => written.records.first().map(|(h, _)| *h),
    };
    shared.sync.written = Some(at.ok_or(WriteFailure::Internal));
    // A write holds what it signed, so the chunk book is computed again.
    book.written(held);
    book.dirty = true;
    Ok(written.paths)
}

/// Steps 2 to 9 of 4.4 for one page's records from `peer`, in order, up to
/// and including the first refusal that closes (a forged record), with the
/// connection's own verification budget. Its judgements.
#[allow(
    clippy::too_many_arguments,
    reason = "one phase B step and its context"
)]
fn accept_page(
    txn: &mut Txn<'_>,
    folder: FolderId,
    peer: PeerId,
    page: Page,
    records: Vec<Record>,
    shared: &mut Shared<'_>,
    cx: &mut dyn Context,
    book: &mut ChunkBook,
    paths: &mut BTreeSet<String>,
) -> Judged {
    let n = records.len();
    let t = tick(cx, peer);
    let Shared {
        conns,
        sync,
        counters,
        issues,
        clock_us,
        ..
    } = shared;
    let device = conns.get(&peer).and_then(|c| c.device);
    let notes = conns
        .get_mut(&peer)
        .and_then(|c| c.protocol.notes_mut(t, &folder));
    let (Some(device), Some(notes)) = (device, notes) else {
        // The connection closed since the page came: nothing to judge for.
        return Judged::skipped(peer, folder, page, n);
    };
    let mut fill = |b: &mut [u8]| cx.fill_random(b);
    let mut arrival = Arrival {
        peer: device,
        notes,
        clock_us: *clock_us,
        rng: &mut fill,
    };
    let mut results = Vec::with_capacity(n);
    for record in records {
        match txn.accept(record, &mut arrival) {
            Ok(acc) => {
                results.push(Ok(acc.judgement));
                for cause in &acc.rows {
                    counters.log(*cause);
                }
                if acc.judgement.held() {
                    sync.push(folder, acc.hash, Some(peer));
                }
                // A page that held or dropped nothing (duplicates, say)
                // changes nothing the chunk book is computed from.
                book.dirty |= acc.judgement.held() || !acc.dropped.is_empty();
                paths.extend(acc.paths.iter().cloned());
                note(folder, acc.hash, &acc, issues, counters);
            }
            Err(cause) => {
                counters.log(cause);
                results.push(Err(cause));
                break;
            }
        }
    }
    Judged {
        peer,
        folder,
        page,
        results,
    }
}

/// The issues and counters one accepted record raises (4.7 item 7).
fn note(
    folder: FolderId,
    hash: RecordHash,
    acc: &licketysync_index::Accepted,
    issues: &mut Issues,
    counters: &mut Counters,
) {
    let mut raise = |kind, subject| {
        issues.raise(Issue {
            folder: Some(folder),
            kind,
            subject,
        });
    };
    if let Some(fault) = &acc.writer_fault {
        let shared = fault.is_shared();
        raise(IssueKind::WriterFault { shared }, Subject::Record(hash));
    }
    if acc.own_ahead {
        raise(IssueKind::OwnCounterAhead, Subject::None);
    }
    if acc.noted {
        bump(&mut counters.stale_noted);
    }
    if acc.not_noted.is_some() {
        bump(&mut counters.stale_not_noted);
    }
}

impl Engine {
    /// The commit failed (or a put before it): every transaction was
    /// dropped, which undid it, and the storage is rolled back. The pages
    /// judged report their held records skipped (a reply that lost a page
    /// is void up to its last), nothing is pushed, a local write fails, and
    /// every folder the handler meant to change is paused; any other folder
    /// whose records it skipped is owed a round, and its ends of rounds and
    /// cursors wait for the next commit.
    fn failed_commit(
        &mut self,
        cx: &mut dyn Context,
        work: &mut Work,
        changed: &BTreeSet<FolderId>,
        e: StorageError,
    ) {
        cx.storage().rollback();
        bump(&mut self.counters.store_failures);
        // The folders whose resets promise an epoch that was not drawn.
        let mut not_drawn = changed.clone();
        let cause = crate::issues::StoreFailureCause::of(&e);
        work.chunks_stored.clear();
        work.sync.pushes.clear();
        if work.wrote && !matches!(work.sync.written, Some(Err(_))) {
            work.sync.written = Some(Err(WriteFailure::Store(cause)));
        }
        // The work no transaction took: a put in phase A failed, or the
        // transaction of a folder before it. The entry is kept even when
        // nothing is left in it, since a resumed folder's asks for a commit
        // by being there. This cannot repeat for ever: each failure pauses a
        // folder, whose waiting work the next commit drops, or is the resume
        // probe's, which its own timer paces.
        for (folder, ops) in core::mem::take(&mut work.sync.ops) {
            let mut wait = Vec::new();
            for op in ops {
                match op {
                    Op::Records {
                        peer,
                        page,
                        records,
                    } => {
                        let skipped = Judged::skipped(peer, folder, page, records.len());
                        work.sync.judged.push(skipped);
                    }
                    // Failed with its handler (above).
                    Op::Write { .. } => {}
                    Op::RoundEnded { .. } | Op::CursorAdvanced { .. } => wait.push(op),
                    // The files are there; their next look finds them so.
                    Op::Placed(placed) => {
                        if let Some(f) = self.folders.get_mut(&folder) {
                            let files = placed.iter().map(|p| p.file().to_owned());
                            f.disk.due.extend(files);
                        }
                    }
                    // Not drawn later either: its reset goes now, without the
                    // claim that spends the connection's one redraw (4.5), so
                    // the peer could force another. The rounds' root checks
                    // find what a cursor of the old epoch hides.
                    Op::Redraw => {
                        not_drawn.insert(folder);
                    }
                }
            }
            // A folder about to pause would only have it dropped.
            if !changed.contains(&folder) {
                self.deferred.entry(folder).or_default().extend(wait);
            }
        }
        for j in &mut work.sync.judged {
            let mut lost = false;
            for r in &mut j.results {
                if matches!(r, Ok(x) if x.held()) {
                    *r = Ok(Judgement::Skipped);
                    lost = true;
                }
            }
            if lost
                || j.results
                    .iter()
                    .any(|r| matches!(r, Ok(Judgement::Skipped)))
            {
                work.skipped.insert(j.folder);
                if let (Page::Reply { last: false, .. }, Some(c)) =
                    (j.page, self.conns.get_mut(&j.peer))
                {
                    c.sync.void.insert(j.folder);
                }
            }
        }
        for c in self.conns.values_mut() {
            c.sync.undo_redraws(&not_drawn);
        }
        for folder in changed {
            self.undo_folder(folder);
            self.pause(cx, work, *folder, cause);
        }
        let skipped: Vec<FolderId> = work.skipped.difference(changed).copied().collect();
        for folder in skipped {
            if self.folders.get(&folder).is_some_and(|f| !f.held_paused()) {
                self.lost_rounds(&folder);
                work.sync.owe.insert((folder, None));
            }
        }
        work.failed = Some(e);
    }

    /// What the handler changed of `folder` beside its index, undone after a
    /// rollback. Its files need nothing: the folder pauses, and every one is
    /// looked at when it resumes.
    fn undo_folder(&mut self, folder: &FolderId) {
        if let Some(f) = self.folders.get_mut(folder) {
            f.book.undo_staged();
            f.losses.undo();
        }
    }

    /// Every connection where `folder` is open: no longer caught up.
    pub(crate) fn lost_rounds(&mut self, folder: &FolderId) {
        for c in self.conns.values_mut() {
            c.sync.lost_round(folder);
        }
    }
}
