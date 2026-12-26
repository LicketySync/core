// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Local writes in the simulator's file model, where a folder's files are its
//! bases plus its chunk store (there is no disk in phase 0; the scanner,
//! journals, the path resolver and atomic writes are phase 1's, TM-4, TM-35;
//! `crate::sync::disk`).
//!
//! Each write is a handler of its own, with the same three phases as any
//! other ([`crate::work`]), called by the harness from its own timers:
//!
//! 1. It refuses up front, recording nothing and sending nothing, for a read
//!    or sealed key (`keys.md` 1.3: it cannot sign), a folder paused, kept
//!    closed or not usable, a path that `check_path` refuses, or a rename
//!    that would write one path twice in one commit (step 3). NFC is the
//!    caller's duty in phase 0 (gap G8: no normaliser is in the dependency
//!    set; the workloads use ASCII; phase 1's scanner adds one).
//! 2. A file is cut by the folder's keyed chunker (`keys.md` 3.2,
//!    `ChunkKeys::chunker`), so every key holder cuts identical content into
//!    identical chunks; an empty file has none, and one of more than
//!    `MAX_CHUNKS` is refused ([`WriteFailure::TooLarge`]). Each chunk is
//!    sealed by the keys crate (`seal_chunk`: convergent, Padmé-padded,
//!    TM-12, TM-15).
//! 3. The change, built from what is on the disk, never from what the index
//!    holds (4.4, "The vector and names of a new record"; 4.7 item 6): an
//!    edit, a delete (a tombstone taking the kind of the base it deletes) or
//!    a new file is a put at the path; a rename is a put at the new path with
//!    the old path's base content, then a tombstone at the old path; deleting
//!    a directory is one tree delete of it, or, when that would cover a
//!    version whose content is not on the disk
//!    (`Folder::tree_delete_takes_unseen`; 4.4, "Why it is safe" 8a), a
//!    tombstone of the directory alone. What had a base beneath it is then
//!    looked at (`crate::local`), and each path that is gone is deleted by
//!    itself, in the same way. The version outlives them all, and its file
//!    comes with the directories it needs. The index builds every vector from
//!    the path's bases and their twins (the heads of a base's content
//!    concurrent with it and, at the path, after it in display order, never
//!    the first head), so a version still arriving (not yet a base, its
//!    content not on the disk, or a later version of a base with its
//!    content) stays a head beside the write: a conflict, never a silent
//!    loss, while a twin is covered with its base. A write over a conflict
//!    first writes each conflict copy on the disk as a version at its own
//!    path (`Change::Promote`), in the same commit, so it becomes an
//!    ordinary file (4.4, "What becomes of a conflict copy"). A copy with no
//!    place on the disk (`crate::sync::disk`) is left a head, a conflict.
//!    While a version this device wrote is a head at a path the write writes
//!    and is not on the disk, the write is refused
//!    ([`WriteFailure::OwnVersionNotOnDisk`]); a deletion only when a tree
//!    delete of the path would cover that version or another not on the disk,
//!    and otherwise it is that tree delete, of a file too.
//! 4. In phase B the index signs the records (`Txn::write`, counters from the
//!    high-water mark and the wall clock), and each blob that is not stored
//!    as it should be is staged then: a blob the book counts as stored is
//!    read back first, and one that changed at rest (TM-10) is staged again,
//!    with an issue, so that the new record never names a blob this device
//!    cannot serve; one that cannot be read is staged again too, counted,
//!    with no issue. Everything is committed, and only then pushed to every
//!    connection where the folder is open. A failed put or commit rolls back
//!    and pauses the folder, and the write returns [`WriteFailure::Store`]
//!    with nothing sent.

use core::fmt;
use std::collections::BTreeSet;

use licketysync_index::{Change, Index, PathView, Place, Put, WriteError};
use licketysync_keys::chunk::{PlainHash, SealedChunk, seal_chunk};
use licketysync_keys::chunker::Chunker;
use licketysync_keys::{CipherHash, FolderId, RecordHash};
use licketysync_protocol::limits::MAX_CHUNKS;
use licketysync_protocol::record::{Chunk, DraftError, Kind, PathError, check_path};

use crate::disk::Stamp;
use crate::engine::Engine;
use crate::issues::{Issue, IssueKind, StoreFailureCause, Subject, bump};
use crate::runtime::Context;
use crate::store::chunk_key;
use crate::sync::Op;
use crate::work::Work;

/// Why a write made no record. Nothing was staged or sent, but for
/// [`WriteFailure::Store`], whose staging was rolled back. No variant carries
/// a path (TM-6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WriteFailure {
    /// No such folder.
    UnknownFolder,
    /// This device holds the read or sealed key, which cannot sign
    /// (`keys.md` 1.3; the index's `WriteError::NotWriteKey`).
    NotWriteKey,
    /// The folder is paused for a store failure.
    Paused,
    /// The folder is misconfigured or its store unreadable.
    NotUsable,
    /// A path the write names breaks the grammar of `SealedMeta.path` (4.4).
    Path(PathError),
    /// A delete or a rename of a path with nothing on the disk.
    NoSuchPath,
    /// A rename that would write one path twice in one commit: onto its own
    /// path, between a path and the name of one of the conflict copies on
    /// the disk beside it, or between two paths with a copy of one name. A
    /// rename first writes each copy beside either path as a version at the
    /// copy's name (4.4, "What becomes of a conflict copy"). Checked before
    /// [`WriteFailure::NoSuchPath`], so a rename from a copy's name onto its
    /// path is this refusal: a copy is no file of its own until a write over
    /// its path promotes it.
    RenameOntoItself,
    /// More chunks than a record may name (`MAX_CHUNKS`).
    TooLarge,
    /// A version this device wrote is a head at the path and is not on its
    /// disk, being the record of no base there: a conflict copy with no
    /// place there (no name fits, or a copy before it in display order has
    /// its name), or a version whose content this device lacks, as after a
    /// restored backup or a lost chunk (4.4, "What becomes of a conflict
    /// copy"). The write would leave it a head beside a later record of this
    /// device's, whose dot would let any record built on that one cover the
    /// version unseen (4.4, "Coverage"). The refusal lasts until the content
    /// arrives or another device acts: one with the version on its disk
    /// writes, deletes or renames over it, or one puts it at the path (by a
    /// delete or rename of the path, or a write there with an earlier
    /// modification time) or frees a shared name. For a version whose
    /// content no device has (every copy of it lost, or a record forged
    /// under this device's ID with its content withheld), no other honest
    /// device's write, delete or rename ends it: only the content arriving,
    /// a write holder's record that covers or names it (the forger relenting,
    /// for example), a tree delete above the path by a device that never held
    /// its record, or the folder shared again. A deletion is refused only
    /// when a tree delete of the path would take a version unseen (module
    /// documentation, step 3).
    OwnVersionNotOnDisk,
    /// The next counter would pass `MAX_COUNTER`: the folder must be shared
    /// again (4.4, section 5), as the issue [`IssueKind::CounterExhausted`]
    /// says.
    CounterExhausted,
    /// A put or the commit failed: the folder is paused.
    Store(StoreFailureCause),
    /// The cryptography library could not sign (it is out of memory):
    /// nothing was kept, and the same write may succeed later.
    Signing,
    /// The index or the keys crate refused what the engine built: an engine
    /// bug, counted.
    Internal,
}

impl fmt::Display for WriteFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownFolder => f.write_str("no such folder"),
            Self::NotWriteKey => f.write_str("this device holds no write key for the folder"),
            Self::Paused => f.write_str("the folder is paused"),
            Self::NotUsable => f.write_str("the folder cannot be used"),
            Self::Path(e) => write!(f, "{e}"),
            Self::NoSuchPath => f.write_str("nothing is on the disk at that path"),
            Self::RenameOntoItself => f.write_str("a rename that would write one path twice"),
            Self::TooLarge => f.write_str("the file needs more chunks than a record names"),
            Self::OwnVersionNotOnDisk => {
                f.write_str("a version this device wrote is a head there that is not on its disk")
            }
            Self::CounterExhausted => {
                f.write_str("the folder's counter is exhausted: share it again")
            }
            Self::Store(c) => write!(f, "the store failed ({c:?})"),
            Self::Signing => f.write_str("the change could not be signed"),
            Self::Internal => f.write_str("internal error"),
        }
    }
}

impl std::error::Error for WriteFailure {}

/// The index's refusal as a write failure. A path the index refuses is one
/// the engine built, its bug: every path the write names passed
/// `check_path` up front, and a conflict copy's name does too
/// (`crate::sync::disk::copy_name`).
pub(crate) fn write_error(e: &WriteError) -> WriteFailure {
    match e {
        WriteError::NotWriteKey => WriteFailure::NotWriteKey,
        WriteError::CounterExhausted => WriteFailure::CounterExhausted,
        WriteError::Draft(DraftError::Signing(_)) => WriteFailure::Signing,
        _ => WriteFailure::Internal,
    }
}

/// What a write is.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Edit<'a> {
    File {
        path: &'a str,
        content: &'a [u8],
        /// Write nothing when the path's base holds this content already.
        unless_same: bool,
        /// The stamp the file had when `content` was read from the disk.
        stamp: Option<Stamp>,
    },
    Delete {
        path: &'a str,
    },
    Rename {
        from: &'a str,
        to: &'a str,
    },
    Mkdir {
        path: &'a str,
    },
}

impl Edit<'_> {
    /// The path whose version the write returns.
    fn path(&self) -> &str {
        match self {
            Self::File { path, .. } | Self::Delete { path } | Self::Mkdir { path } => path,
            Self::Rename { to, .. } => to,
        }
    }
}

/// Whether the content of `head`, a version at the path `view` shows, is on
/// the disk there by `bases`: it is the record of a base, which a write
/// covers; or, not being a conflict copy, it holds the shown version's
/// content, a twin that a write covers with that version's base (4.4,
/// "Bases").
fn on_disk(view: &PathView, bases: &[(Place, RecordHash)], head: &RecordHash) -> bool {
    let is_base = |r: &RecordHash| bases.iter().any(|(_, base)| base == r);
    is_base(head)
        || (!view.conflict_copies.contains(head) && view.current.as_ref().is_some_and(is_base))
}

/// Whether a version this device wrote is a head at `path` that is not on its
/// disk there ([`WriteFailure::OwnVersionNotOnDisk`]).
fn own_off_disk(index: &Index, path: &str) -> bool {
    let own = index.own();
    let mine = |record: &RecordHash| {
        let dot = index.record(record).and_then(|r| r.dot);
        dot.is_some_and(|d| d.device == own)
    };
    let bases = index.bases(path);
    index.path(path).is_some_and(|v| {
        let mut heads = v.heads.iter();
        heads.any(|h| !h.tombstone && mine(&h.hash) && !on_disk(&v, &bases, &h.hash))
    })
}

/// The names of the conflict copies on the disk beside `path`: its
/// `Place::Copy` bases. A write over `path` promotes those whose record is
/// still a head (`Engine::promotions`); a slot whose record is no head is
/// named here too, which only refuses more, and that copy is still on the
/// disk.
fn copy_names(index: &Index, path: &str) -> BTreeSet<String> {
    index
        .bases(path)
        .into_iter()
        .filter_map(|(place, _)| match place {
            Place::Copy(name) => Some(name),
            Place::Path => None,
        })
        .collect()
}

/// The plaintext pieces of `content`, cut by the folder's keyed chunker
/// (`keys.md` 3.2); none for an empty file.
///
/// # Errors
/// [`WriteFailure::TooLarge`] past `MAX_CHUNKS` pieces.
pub(crate) fn cut<'d>(
    chunker: &mut Chunker,
    content: &'d [u8],
) -> Result<Vec<&'d [u8]>, WriteFailure> {
    at_most_max_chunks(chunker.chunks(content))
}

/// The pieces, unless there are more than `MAX_CHUNKS` of them: a record
/// names at most that many chunks. Stops cutting at the first piece too many.
fn at_most_max_chunks<'d>(
    pieces: impl Iterator<Item = &'d [u8]>,
) -> Result<Vec<&'d [u8]>, WriteFailure> {
    let pieces: Vec<&[u8]> = pieces.take(MAX_CHUNKS + 1).collect();
    if pieces.len() > MAX_CHUNKS {
        return Err(WriteFailure::TooLarge);
    }
    Ok(pieces)
}

/// Whether two files' chunks are the same, each hash compared in constant
/// time.
pub(crate) fn same_hashes(a: &[PlainHash], b: &[PlainHash]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| bool::from(a.ct_eq(b)))
}

/// One write's three parts, from [`Engine::changes`].
struct Planned {
    /// The changes of the write.
    changes: Vec<Change>,
    /// The blobs to stage.
    blobs: Vec<SealedChunk>,
    /// The path whose version the write returns.
    target: Option<String>,
}

impl Engine {
    /// Writes `content` at `path` (module documentation).
    ///
    /// # Errors
    /// [`WriteFailure`].
    pub fn write_file(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        path: &str,
        content: &[u8],
        mtime_ns: i64,
    ) -> Result<RecordHash, WriteFailure> {
        let edit = Edit::File {
            path,
            content,
            unless_same: false,
            stamp: None,
        };
        self.write(cx, folder, edit, mtime_ns)
    }

    /// Deletes what is on the disk at `path`: a tombstone for a file, one tree
    /// delete for a directory and everything beneath it (4.4, "Tree deletes").
    /// When that would take a version that is not on the disk, the directory
    /// gets a tombstone, and what is gone from the disk beneath it is found
    /// and deleted path by path (module documentation, step 3), so the caller
    /// has taken it off the disk first: what is still there stays.
    ///
    /// # Errors
    /// [`WriteFailure`].
    pub fn delete(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        path: &str,
        mtime_ns: i64,
    ) -> Result<RecordHash, WriteFailure> {
        self.write(cx, folder, Edit::Delete { path }, mtime_ns)
    }

    /// Renames `from` to `to`: a version at `to` with the content of `from`'s
    /// base, then a tombstone at `from`, in one commit (4.7 item 6). A rename
    /// that would write one path twice is refused
    /// ([`WriteFailure::RenameOntoItself`]).
    ///
    /// # Errors
    /// [`WriteFailure`].
    pub fn rename(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        from: &str,
        to: &str,
        mtime_ns: i64,
    ) -> Result<RecordHash, WriteFailure> {
        self.write(cx, folder, Edit::Rename { from, to }, mtime_ns)
    }

    /// Makes a directory at `path`.
    ///
    /// # Errors
    /// [`WriteFailure`].
    pub fn mkdir(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        path: &str,
        mtime_ns: i64,
    ) -> Result<RecordHash, WriteFailure> {
        self.write(cx, folder, Edit::Mkdir { path }, mtime_ns)
    }

    fn write(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        op: Edit<'_>,
        mtime_ns: i64,
    ) -> Result<RecordHash, WriteFailure> {
        self.write_unless_same(cx, folder, op, mtime_ns)
            .and_then(|written| written.ok_or(WriteFailure::Internal))
    }

    /// Makes the write `op`; `None` when it is a file whose content the
    /// path's base holds already and it asks for no record then
    /// (`Edit::File`).
    pub(crate) fn write_unless_same(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        op: Edit<'_>,
        mtime_ns: i64,
    ) -> Result<Option<RecordHash>, WriteFailure> {
        let (queued, mut work) =
            self.run(cx, |e, cx, w| e.decide_write(cx, w, folder, op, mtime_ns));
        let result = queued.and_then(|queued| {
            if !queued {
                return Ok(None);
            }
            work.sync
                .written
                .take()
                .unwrap_or(Err(WriteFailure::Internal))
                .map(Some)
        });
        if result.is_err() {
            bump(&mut self.counters.writes_refused);
        }
        if result == Err(WriteFailure::Internal) {
            self.counters.bug();
        }
        result
    }

    /// Steps 1 to 3 of the module documentation, in phase A: the write is
    /// queued for phase B, or there is nothing to write (`false`).
    fn decide_write(
        &mut self,
        cx: &mut dyn Context,
        work: &mut Work,
        folder: FolderId,
        op: Edit<'_>,
        mtime_ns: i64,
    ) -> Result<bool, WriteFailure> {
        self.refuse_up_front(folder, &op)?;
        let stamp = match op {
            Edit::File { stamp, .. } => stamp,
            _ => None,
        };
        let pieces = match op {
            Edit::File { content, .. } => self.pieces(folder, content)?,
            _ => Vec::new(),
        };
        // First: a file that did not change is refused for nothing, and
        // nothing of it is sealed.
        if let Edit::File {
            path,
            unless_same: true,
            ..
        } = op
            && self.holds(folder, path, &pieces)
        {
            return Ok(false);
        }
        let promotes = self.promotions(folder, &op)?;
        let Planned {
            mut changes,
            blobs,
            target,
        } = self.changes(cx, folder, op, &pieces, mtime_ns)?;
        changes.extend(self.replaced_beneath(folder, mtime_ns));
        promotes
            .into_iter()
            .rev()
            .for_each(|c| changes.insert(0, c));
        work.wrote = true;
        work.sync.queue(
            folder,
            Op::Write {
                changes,
                blobs,
                target,
                stamp,
            },
        );
        Ok(true)
    }

    pub(crate) fn refuse_up_front(
        &self,
        folder: FolderId,
        op: &Edit<'_>,
    ) -> Result<(), WriteFailure> {
        if self.waiting.contains_key(&folder) {
            return Err(WriteFailure::NotWriteKey);
        }
        let f = self
            .folders
            .get(&folder)
            .ok_or(WriteFailure::UnknownFolder)?;
        if f.index.key().write_key().is_none() {
            return Err(WriteFailure::NotWriteKey);
        }
        if !f.usable() {
            return Err(WriteFailure::NotUsable);
        }
        if f.held_paused() {
            return Err(WriteFailure::Paused);
        }
        check_path(op.path()).map_err(WriteFailure::Path)?;
        if let Edit::Rename { from, to } = op {
            check_path(from).map_err(WriteFailure::Path)?;
            let (beside_from, beside_to) = (copy_names(&f.index, from), copy_names(&f.index, to));
            if from == to
                || beside_from.contains(*to)
                || beside_to.contains(*from)
                || !beside_from.is_disjoint(&beside_to)
            {
                return Err(WriteFailure::RenameOntoItself);
            }
        }
        Ok(())
    }

    /// The changes of `op` from the disk, the blobs to stage, and the path
    /// whose version the write returns. `pieces` are a file's content.
    fn changes(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        op: Edit<'_>,
        pieces: &[&[u8]],
        mtime_ns: i64,
    ) -> Result<Planned, WriteFailure> {
        let f = self
            .folders
            .get(&folder)
            .ok_or(WriteFailure::UnknownFolder)?;
        let target = Some(op.path().to_owned());
        let planned = |change, blobs, target| Planned {
            changes: vec![change],
            blobs,
            target,
        };
        match op {
            Edit::Mkdir { path } => Ok(planned(
                Change::Put(Put::directory(path.to_owned(), mtime_ns)),
                vec![],
                target,
            )),
            Edit::Delete { path } => {
                let base = f
                    .index
                    .current(path)
                    .filter(|c| !c.deleted)
                    .ok_or(WriteFailure::NoSuchPath)?;
                let directory = base.kind == Kind::Directory;
                let whole = directory && !f.tree_delete_takes_unseen(path);
                // In the second case `promotions` found the same, for a file
                // too, and a tree delete's dot goes into no later write at the
                // path, as a tombstone's would.
                if whole || own_off_disk(&f.index, path) {
                    let tree = Change::TreeDelete {
                        path: path.to_owned(),
                        mtime_ns,
                    };
                    return Ok(planned(tree, vec![], None));
                }
                let tombstone = Put::tombstone(path.to_owned(), base.kind, mtime_ns);
                if directory {
                    // Each path beneath takes its turn, whose own deletion
                    // covers no other's version.
                    self.look_beneath(&(folder, path.to_owned()));
                }
                Ok(planned(Change::Put(tombstone), vec![], target))
            }
            Edit::Rename { from, to } => {
                let base = f
                    .index
                    .current(from)
                    .filter(|c| !c.deleted)
                    .ok_or(WriteFailure::NoSuchPath)?;
                Ok(planned(
                    Change::Rename {
                        from: from.to_owned(),
                        to: Put {
                            path: to.to_owned(),
                            kind: base.kind,
                            size: base.size,
                            mtime_ns,
                            mode: 0,
                            chunks: base.chunks,
                            plain_hashes: base.plain_hashes,
                            deleted: false,
                        },
                    },
                    vec![],
                    target,
                ))
            }
            Edit::File { path, content, .. } => {
                let (chunks, plain_hashes, blobs) = self.seal(cx, folder, pieces)?;
                Ok(planned(
                    Change::Put(Put {
                        path: path.to_owned(),
                        kind: Kind::File,
                        size: content.len() as u64,
                        mtime_ns,
                        mode: 0,
                        chunks,
                        plain_hashes,
                        deleted: false,
                    }),
                    blobs,
                    target,
                ))
            }
        }
    }

    /// The deletions of what the bases say is beneath the directory whose place
    /// a file took, if that is what is being written: one for each path, which
    /// covers what was on this disk there and nothing that never came. A path
    /// where a version this device wrote is not on its disk is left to its own
    /// look, since a tombstone would cover that too.
    fn replaced_beneath(&self, folder: FolderId, mtime_ns: i64) -> Vec<Change> {
        let f = self.folders.get(&folder);
        let Some((f, dir)) = f.and_then(|f| Some((f, f.disk.replaced.as_deref()?))) else {
            return Vec::new();
        };
        let beneath = f.index.live_bases_beneath(dir);
        let paths = beneath.filter(|(path, place)| *path != dir && **place == Place::Path);
        let there = paths.filter(|(path, _)| !own_off_disk(&f.index, path));
        let gone = there.filter_map(|(path, _)| {
            let kind = f.index.current(path)?.kind;
            Some(Change::Put(Put::tombstone(path.to_owned(), kind, mtime_ns)))
        });
        gone.collect()
    }

    /// The conflict copies on the disk at the paths `op` writes, each written
    /// as a version at its own path first (4.4, "What becomes of a conflict
    /// copy").
    ///
    /// # Errors
    /// [`WriteFailure::OwnVersionNotOnDisk`]: a version this device wrote is a
    /// head at one of those paths that is not on the disk there, but for a
    /// deletion whose tree delete takes no version unseen, which it then is.
    pub(crate) fn promotions(
        &self,
        folder: FolderId,
        op: &Edit<'_>,
    ) -> Result<Vec<Change>, WriteFailure> {
        let Some(f) = self.folders.get(&folder) else {
            return Ok(Vec::new());
        };
        let paths: Vec<&str> = match op {
            Edit::Rename { from, to } => vec![*from, *to],
            _ => vec![op.path()],
        };
        let mut out = Vec::new();
        for path in paths {
            let view = f.index.path(path);
            let bases = f.index.bases(path);
            let by_tree = || matches!(op, Edit::Delete { .. }) && !f.tree_delete_takes_unseen(path);
            if own_off_disk(&f.index, path) && !by_tree() {
                return Err(WriteFailure::OwnVersionNotOnDisk);
            }
            let heads = view.map(|v| v.heads).unwrap_or_default();
            for (place, record) in bases {
                let Place::Copy(name) = place else {
                    continue;
                };
                let Some(head) = heads.iter().find(|h| h.hash == record) else {
                    continue;
                };
                // Still at the path too, whose base the write covers.
                if f.index.current(path).is_some_and(|b| b.hash == record) {
                    continue;
                }
                // A person who changed the copy made it a file of its own
                // already, which stays as it is.
                if let Some(own) = f.index.current(&name).filter(|b| !b.deleted) {
                    out.push(Change::Promote {
                        from: path.to_owned(),
                        copy: name.clone(),
                        to: Put {
                            path: name,
                            kind: own.kind,
                            size: own.size,
                            mtime_ns: own.mtime_ns,
                            mode: 0,
                            chunks: own.chunks,
                            plain_hashes: own.plain_hashes,
                            deleted: false,
                        },
                    });
                    continue;
                }
                let content = f.index.file(&record);
                out.push(Change::Promote {
                    from: path.to_owned(),
                    copy: name.clone(),
                    to: Put {
                        path: name,
                        kind: head.kind,
                        size: head.size,
                        mtime_ns: head.mtime_ns,
                        mode: 0,
                        chunks: content
                            .as_ref()
                            .map(|c| c.chunks.clone())
                            .unwrap_or_default(),
                        plain_hashes: content.map(|c| c.plain_hashes).unwrap_or_default(),
                        deleted: false,
                    },
                });
            }
        }
        Ok(out)
    }

    /// `content` cut by the folder's chunker.
    fn pieces<'d>(
        &mut self,
        folder: FolderId,
        content: &'d [u8],
    ) -> Result<Vec<&'d [u8]>, WriteFailure> {
        let f = self
            .folders
            .get_mut(&folder)
            .ok_or(WriteFailure::UnknownFolder)?;
        let chunker = f.chunker.as_mut().ok_or(WriteFailure::NotWriteKey)?;
        #[cfg(test)]
        if let Some(len) = self.settings.fixed_chunks {
            return at_most_max_chunks(content.chunks(len.max(1)));
        }
        cut(chunker, content)
    }

    /// The plaintext hashes of the chunks of a file that holds `content`.
    pub(crate) fn plain_hashes(
        &mut self,
        folder: FolderId,
        content: &[u8],
    ) -> Result<Vec<PlainHash>, WriteFailure> {
        let pieces = self.pieces(folder, content)?;
        let f = self.folders.get(&folder);
        let keys = f.and_then(|f| f.chunk_keys.as_ref());
        let keys = keys.ok_or(WriteFailure::NotWriteKey)?;
        Ok(pieces.iter().map(|p| keys.plain_hash(p)).collect())
    }

    /// Whether the base of `path` is a file of the content `pieces`, by their
    /// hashes.
    fn holds(&self, folder: FolderId, path: &str, pieces: &[&[u8]]) -> bool {
        let Some(f) = self.folders.get(&folder) else {
            return false;
        };
        let (Some(keys), Some(base)) = (&f.chunk_keys, f.index.current(path)) else {
            return false;
        };
        let hashes = || {
            pieces
                .iter()
                .map(|p| keys.plain_hash(p))
                .collect::<Vec<_>>()
        };
        !base.deleted
            && base.kind == Kind::File
            && base.plain_hashes.len() == pieces.len()
            && same_hashes(&base.plain_hashes, &hashes())
    }

    /// A file's chunks sealed, and the blobs among them not stored as they
    /// are (module documentation, step 4).
    #[allow(clippy::type_complexity, reason = "the chunks, their hashes and blobs")]
    fn seal(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        pieces: &[&[u8]],
    ) -> Result<(Vec<Chunk>, Vec<PlainHash>, Vec<SealedChunk>), WriteFailure> {
        let f = self
            .folders
            .get_mut(&folder)
            .ok_or(WriteFailure::UnknownFolder)?;
        let keys = f.chunk_keys.as_ref().ok_or(WriteFailure::NotWriteKey)?;
        let sealed: Vec<SealedChunk> = pieces
            .iter()
            .map(|raw| seal_chunk(keys, raw))
            .collect::<Result<_, _>>()
            .map_err(|_| WriteFailure::Internal)?;
        let mut chunks = Vec::with_capacity(sealed.len());
        let mut plain_hashes = Vec::with_capacity(sealed.len());
        let mut changed: Vec<CipherHash> = Vec::new();
        let mut blobs = Vec::new();
        let mut seen = BTreeSet::new();
        for s in sealed {
            chunks.push(Chunk {
                cipher_hash: s.cipher_hash,
                stored_len: u32::try_from(s.stored.len()).map_err(|_| WriteFailure::Internal)?,
            });
            plain_hashes.push(s.plain_hash);
            if f.book.is_stored(&s.cipher_hash) {
                match cx.storage().get(&chunk_key(&folder, &s.cipher_hash)) {
                    Ok(Some(b)) if b == s.stored => continue,
                    Ok(_) => changed.push(s.cipher_hash),
                    // No sign it changed: staged again, no issue.
                    Err(_) => bump(&mut self.counters.read_errors),
                }
            }
            if seen.insert(s.cipher_hash) {
                blobs.push(s);
            }
        }
        for hash in changed {
            self.issues.raise(Issue {
                folder: Some(folder),
                kind: IssueKind::LocalChunkCorrupt,
                subject: Subject::Chunk(hash),
            });
        }
        Ok((chunks, plain_hashes, blobs))
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::assert_is_empty,
    reason = "test code"
)]
mod tests {
    use super::*;
    use crate::testkit::{noise, write_key};
    use licketysync_keys::chunker::MIN_CHUNK_LEN;
    use licketysync_protocol::limits::MAX_CHUNK_PLAINTEXT;

    /// 24 MiB: some 16 chunks of `keys.md` 3.2's mean 1.47 MiB.
    const LARGE: usize = 24 << 20;

    fn lens(pieces: &[&[u8]]) -> Vec<usize> {
        pieces.iter().map(|p| p.len()).collect()
    }

    #[test]
    fn identical_content_under_one_folder_key_cuts_identically_for_write_and_read_keys() {
        let content = noise(1, LARGE);
        let w = write_key(1);
        let mut chunker = w.chunk_keys().chunker();
        let by_write = cut(&mut chunker, &content).unwrap();
        assert!(by_write.len() > 4, "{} chunks", by_write.len());
        assert_eq!(by_write.concat(), content, "the pieces are the content");
        assert_eq!(
            cut(&mut write_key(1).chunk_keys().chunker(), &content).unwrap(),
            by_write
        );
        assert_eq!(
            cut(&mut w.read_key().chunk_keys().chunker(), &content).unwrap(),
            by_write
        );
        // The folder's one chunker, kept between writes, cuts alike again,
        // even after a stream it left unfinished.
        assert_eq!(chunker.next_cut(&content[..MIN_CHUNK_LEN]), None);
        assert_eq!(cut(&mut chunker, &content).unwrap(), by_write);
    }

    #[test]
    fn a_different_folder_key_cuts_the_same_content_elsewhere() {
        let content = noise(2, LARGE);
        let one = lens(&cut(&mut write_key(1).chunk_keys().chunker(), &content).unwrap());
        let two = lens(&cut(&mut write_key(2).chunk_keys().chunker(), &content).unwrap());
        assert_ne!(one, two);
        let ends = |l: &[usize]| -> BTreeSet<usize> {
            l.iter()
                .scan(0, |end, n| {
                    *end += n;
                    Some(*end)
                })
                .collect()
        };
        assert_eq!(
            ends(&one)
                .intersection(&ends(&two))
                .copied()
                .collect::<Vec<_>>(),
            vec![content.len()],
            "no cut in common but the end"
        );
    }

    #[test]
    fn every_chunk_is_within_the_chunkers_bounds() {
        let keys = write_key(3).chunk_keys();
        // Repeated content: no window of this key cuts, so every chunk is the
        // longest (a run of one byte value cuts at the shortest in one folder in
        // 2^20, keys.md 3.2).
        let flat = vec![0u8; 3 * MAX_CHUNK_PLAINTEXT + 5];
        assert_eq!(
            lens(&cut(&mut keys.chunker(), &flat).unwrap()),
            vec![
                MAX_CHUNK_PLAINTEXT,
                MAX_CHUNK_PLAINTEXT,
                MAX_CHUNK_PLAINTEXT,
                5
            ]
        );
        let content = noise(3, LARGE);
        let pieces = cut(&mut keys.chunker(), &content).unwrap();
        let (last, rest) = pieces.split_last().unwrap();
        assert!(!last.is_empty() && last.len() <= MAX_CHUNK_PLAINTEXT);
        for p in rest {
            assert!(
                (MIN_CHUNK_LEN..=MAX_CHUNK_PLAINTEXT).contains(&p.len()),
                "{}",
                p.len()
            );
        }
    }

    #[test]
    fn an_insertion_near_the_start_of_a_large_file_changes_only_its_first_chunk() {
        let keys = write_key(4).chunk_keys();
        let old = noise(4, LARGE);
        let mut new = old.clone();
        new.splice(1_000..1_000, *b"inserted");
        let before = cut(&mut keys.chunker(), &old).unwrap();
        let after = cut(&mut keys.chunker(), &new).unwrap();
        assert_eq!(before.len(), after.len());
        assert_ne!(before[0], after[0]);
        assert_eq!(before[0].len() + 8, after[0].len());
        assert_eq!(before[1..], after[1..], "every later chunk is unchanged");
    }

    #[test]
    fn small_and_empty_files_are_one_chunk_and_none() {
        let keys = write_key(5).chunk_keys();
        assert!(cut(&mut keys.chunker(), &[]).unwrap().is_empty());
        let small = noise(5, MIN_CHUNK_LEN);
        assert_eq!(cut(&mut keys.chunker(), &small).unwrap(), vec![&small[..]]);
    }

    #[test]
    fn at_most_max_chunks_pieces_are_kept_and_one_more_is_too_large() {
        let content = vec![7u8; MAX_CHUNKS + 1];
        let max = at_most_max_chunks(content[..MAX_CHUNKS].chunks(1)).unwrap();
        assert_eq!(max.len(), MAX_CHUNKS);
        assert_eq!(
            at_most_max_chunks(content.chunks(1)),
            Err(WriteFailure::TooLarge)
        );
        let mut taken = 0;
        let over = content
            .chunks(1)
            .chain(content.chunks(1))
            .inspect(|_| taken += 1);
        assert_eq!(at_most_max_chunks(over), Err(WriteFailure::TooLarge));
        assert_eq!(
            taken,
            MAX_CHUNKS + 1,
            "cutting stops at the first piece too many"
        );
    }

    #[test]
    fn every_write_failure_displays() {
        for e in [
            WriteFailure::UnknownFolder,
            WriteFailure::NotWriteKey,
            WriteFailure::Paused,
            WriteFailure::NotUsable,
            WriteFailure::Path(PathError::Empty),
            WriteFailure::NoSuchPath,
            WriteFailure::RenameOntoItself,
            WriteFailure::TooLarge,
            WriteFailure::OwnVersionNotOnDisk,
            WriteFailure::CounterExhausted,
            WriteFailure::Store(StoreFailureCause::Full),
            WriteFailure::Internal,
        ] {
            assert_ne!(e.to_string(), "");
        }
    }

    #[test]
    fn index_refusals_map_to_write_failures() {
        assert_eq!(
            write_error(&WriteError::NotWriteKey),
            WriteFailure::NotWriteKey
        );
        assert_eq!(
            write_error(&WriteError::CounterExhausted),
            WriteFailure::CounterExhausted
        );
        assert_eq!(
            write_error(&WriteError::Path(PathError::TooLong(5_000))),
            WriteFailure::Internal,
            "a path the index refuses is one the engine built: its bug"
        );
        assert_eq!(
            write_error(&WriteError::DuplicatePath("a".into())),
            WriteFailure::Internal
        );
    }
}
