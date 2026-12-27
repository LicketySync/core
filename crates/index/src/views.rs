// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the engine reads of a folder's index (`protocol.md` 4.4 "Heads,
//! display order and conflicts", "Bases"; 4.7 items 5 and 6): the
//! heads of each path in display order with the version at the path and the
//! conflict copies, the opaque records after them, the record and file views,
//! the chunks the folder wants and which hashes held records name, the
//! `extra_versions` of Status, the fingerprint the simulator compares, and
//! the bases the engine names.

use core::cmp::Reverse;
use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use licketysync_keys::chunk::PlainHash;
use licketysync_keys::{CipherHash, PathTag, RecordHash, Tier};
use licketysync_protocol::record::{Applied, Chunk, Dot, Kind, Meta, Vector};

use crate::index::{Index, Txn};
use crate::state::{BaseRecord, is_file};
use crate::store::Place;

/// One head of a path, in display order (4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// The record.
    pub hash: RecordHash,
    /// A tombstone.
    pub tombstone: bool,
    /// File or directory.
    pub kind: Kind,
    /// Bytes of content.
    pub size: u64,
    /// Modification time, nanoseconds since the Unix epoch.
    pub mtime_ns: i64,
}

/// One path as a read or write holder sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathView {
    /// The path.
    pub path: String,
    /// Its heads in display order: non-tombstones first, directories before
    /// files; tombstones last, their kind not compared; then the greater
    /// `mtime_ns`; then the smaller record hash.
    pub heads: Vec<Head>,
    /// The first head whose content is here, a tombstone too; `None` where no
    /// head's is.
    pub shown: Option<RecordHash>,
    /// The version that sits at the path: [`Self::shown`] unless that is a
    /// tombstone, or, where no head's content is here, the first head, which is
    /// waited for. `None` when a deletion is shown or there is no head.
    pub current: Option<RecordHash>,
    /// Every other head whose content is here, is no tombstone's and differs
    /// from the current one's (another kind, or other plaintext hashes).
    pub conflict_copies: Vec<RecordHash>,
    /// The heads whose content is not here, in display order.
    pub not_here: Vec<RecordHash>,
    /// Every head is a tombstone.
    pub deleted: bool,
    /// Opaque records live at the path's tag, after every head, by ascending
    /// record hash: shown as updates this release cannot read.
    pub opaque: Vec<RecordHash>,
    /// The tree deletes held at the path's tag (the path is their
    /// directory), by ascending record hash: what the engine puts on its disk
    /// at a path left with no heads, the greatest of them.
    pub trees: Vec<RecordHash>,
}

/// What a record is to this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordState {
    /// Applied: step 7 found nothing wrong.
    Applied,
    /// Held opaque: a writer fault.
    Opaque,
    /// Held unopened, at a sealed holder.
    Sealed,
}

/// One held record, for the engine's views.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordView {
    /// The record.
    pub hash: RecordHash,
    /// How this device holds it.
    pub state: RecordState,
    /// Its local sequence number.
    pub seq: u64,
    /// Its dot, for an applied record at a read or write holder.
    pub dot: Option<Dot>,
    /// A cleanup.
    pub cleanup: bool,
    /// The watermark an applied cleanup carries at a read or write holder,
    /// 0 for none (4.4, "Expiry by the watermark"); 0 for any other record.
    pub forget_before: u64,
}

/// A file version's content, by record hash, for reassembly.
#[derive(Clone, Debug)]
pub struct FileContent {
    /// The chunks in file order.
    pub chunks: Vec<Chunk>,
    /// The plaintext hash per chunk.
    pub plain_hashes: Vec<PlainHash>,
    /// Bytes of content.
    pub size: u64,
}

/// The base at a path, for a rename's content and the kind a delete takes.
#[derive(Clone, Debug)]
pub struct Current {
    /// The base record.
    pub hash: RecordHash,
    /// File or directory.
    pub kind: Kind,
    /// Bytes of content.
    pub size: u64,
    /// Its modification time.
    pub mtime_ns: i64,
    /// The chunks.
    pub chunks: Vec<Chunk>,
    /// The plaintext hashes.
    pub plain_hashes: Vec<PlainHash>,
    /// A deletion.
    pub deleted: bool,
}

/// One chunk a wanted record names.
#[derive(Clone, Copy, Debug)]
pub struct WantedChunk {
    /// The ciphertext hash.
    pub hash: CipherHash,
    /// The stored length the record names.
    pub stored_len: u32,
    /// The plaintext hash at its position, for an applied record at a read
    /// or write holder.
    pub plain: Option<PlainHash>,
}

/// A record whose chunks the folder wants (4.7 item 5).
#[derive(Clone, Debug)]
pub struct Wanted {
    /// The record.
    pub record: RecordHash,
    /// Whether it is held, or else kept only as a base.
    pub held: bool,
    /// Its chunks in file order.
    pub chunks: Vec<WantedChunk>,
    /// The file's size, for an applied record at a read or write holder.
    pub size: Option<u64>,
}

/// Why a base could not be set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BaseError {
    /// This device keeps no bases: a sealed holder puts nothing on disk.
    Sealed,
    /// The record is neither held nor kept as a base here.
    Unknown,
    /// The record is not applied (opaque records are never bases).
    NotApplied,
    /// The record lies at another path.
    OtherPath,
}

impl fmt::Display for BaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sealed => "a sealed holder keeps no bases",
            Self::Unknown => "the record is not held here",
            Self::NotApplied => "an opaque record is never a base",
            Self::OtherPath => "the record lies at another path",
        })
    }
}

impl std::error::Error for BaseError {}

/// The display order's key (4.4), for heads and for `S` alike:
/// non-tombstones first, directories before files, tombstones last; then
/// the greater `mtime_ns`; then the smaller record hash.
pub(crate) fn display_rank(hash: &RecordHash, m: &Meta) -> (bool, bool, Reverse<i64>, RecordHash) {
    (
        m.deleted,
        !m.deleted && m.kind == Kind::File,
        Reverse(m.mtime_ns),
        *hash,
    )
}

/// Whether a version has no content that could be missing: a directory, an empty
/// file and a deletion.
const fn needs_none(m: &Meta) -> bool {
    m.plain_hashes.is_empty()
}

/// Whether two heads' contents differ: another kind, or, between two files,
/// other plaintext hashes (compared in constant time, each pair).
fn differs(a: &Meta, b: &Meta) -> bool {
    if a.kind != b.kind {
        return true;
    }
    if a.kind == Kind::Directory {
        return false;
    }
    a.plain_hashes.len() != b.plain_hashes.len()
        || a.plain_hashes
            .iter()
            .zip(&b.plain_hashes)
            .any(|(x, y)| !bool::from(x.ct_eq(y)))
}

/// Whether two records at one path hold the same content, the first
/// condition of **twins** (4.4, "Bases"; the others are concurrency and the
/// display order, `write::twin_of`): two tombstones, whatever their kinds,
/// or two versions whose content does not differ (two directories, or two
/// files with the same plaintext hashes, whatever their times or modes). A
/// tree delete is no one's twin.
pub(crate) fn same_content(a: &Meta, b: &Meta) -> bool {
    if a.tree || b.tree {
        return false;
    }
    match (a.deleted, b.deleted) {
        (true, true) => true,
        (false, false) => !differs(a, b),
        _ => false,
    }
}

impl Index {
    /// The heads and opaque records at a tag; `here` as [`Self::path_with`] takes
    /// it.
    fn view_at(&self, tag: &PathTag, path: &str, here: impl Fn(&RecordHash) -> bool) -> PathView {
        let mut heads: Vec<(RecordHash, &Meta)> = Vec::new();
        let mut opaque = Vec::new();
        let mut trees = Vec::new();
        for h in self.s.at_tag.get(tag).into_iter().flatten() {
            let Some(held) = self.s.held.get(h) else {
                continue;
            };
            match held.meta() {
                Some(m) if !m.tree => heads.push((*h, m)),
                Some(_) => trees.push(*h),
                None => opaque.push(*h),
            }
        }
        heads.sort_by_key(|(h, m)| display_rank(h, m));
        let (found, missing): (Vec<_>, Vec<_>) =
            (heads.iter().copied()).partition(|(h, m)| needs_none(m) || here(h));
        let shown = found.first().copied();
        let current = shown.or(heads.first().copied());
        let current = current.filter(|(_, m)| !m.deleted);
        let conflict_copies = match current {
            Some((ch, cm)) => found
                .iter()
                .filter(|(h, m)| *h != ch && !m.deleted && differs(cm, m))
                .map(|(h, _)| *h)
                .collect(),
            None => Vec::new(),
        };
        PathView {
            path: path.to_owned(),
            deleted: !heads.is_empty() && heads.iter().all(|(_, m)| m.deleted),
            shown: shown.map(|(h, _)| h),
            current: current.map(|(h, _)| h),
            conflict_copies,
            not_here: missing.into_iter().map(|(h, _)| h).collect(),
            heads: heads
                .iter()
                .map(|(h, m)| Head {
                    hash: *h,
                    tombstone: m.deleted,
                    kind: m.kind,
                    size: m.size,
                    mtime_ns: m.mtime_ns,
                })
                .collect(),
            opaque,
            trees,
        }
    }

    /// The path `path` (read and write holders; `None` at a sealed holder).
    #[must_use]
    pub fn path(&self, path: &str) -> Option<PathView> {
        self.path_with(path, |_| true)
    }

    /// The path `path` where only the content of the files that `here` names is
    /// here (4.4, "A version whose content is not here"). A directory, an empty
    /// file and a deletion always are, and `here` is not asked about them.
    #[must_use]
    pub fn path_with(&self, path: &str, here: impl Fn(&RecordHash) -> bool) -> Option<PathView> {
        let tag = self.keys.as_ref()?.path_tag(path);
        Some(self.view_at(&tag, path, here))
    }

    /// The heads of the base `base`'s path that cover or name it, and whether a
    /// tree delete at or above that path covers it: what replaced a base that is no
    /// head any more.
    #[must_use]
    pub fn replaced_by(&self, base: &RecordHash) -> (Vec<RecordHash>, bool) {
        let both = self.s.base_record(base).zip(self.s.base_meta(base));
        let Some((tag, m)) = both.and_then(|(r, m)| Some((r.path_tag()?, m))) else {
            return (Vec::new(), false);
        };
        let heads = self.s.at_tag.get(&tag).into_iter().flatten();
        let replaces = |h: &&RecordHash| {
            let held = self.s.held.get(*h);
            held.and_then(|r| Some((r, r.meta()?)))
                .is_some_and(|(r, by)| {
                    !by.tree && (by.vector.covers(&m.dot) || r.record.replaces().contains(base))
                })
        };
        let by = heads.filter(replaces).copied().collect();
        let tree = self.s.covering_tree_delete(&m.path, &m.dot, None);
        (by, tree.is_some())
    }

    /// Of `lacking`, versions whose content is not here, those that something else at
    /// their path is shown instead of: another version, one that `here` names, that
    /// needs no content or whose file is on the disk, or a deletion. One on the disk
    /// itself is not passed over, though chunks of it are missing.
    #[must_use]
    pub fn passed_over(
        &self,
        lacking: impl IntoIterator<Item = RecordHash>,
        here: impl Fn(&RecordHash) -> bool,
    ) -> BTreeSet<RecordHash> {
        let on_disk = |h: &RecordHash| self.s.slots_of.contains_key(h);
        // Each path is read once, however many versions it lacks.
        let mut by_tag: BTreeMap<PathTag, Vec<RecordHash>> = BTreeMap::new();
        for hash in lacking {
            let held = self.s.held.get(&hash).filter(|r| r.meta().is_some());
            if let Some(tag) = held.and_then(|r| r.record.path_tag()) {
                by_tag.entry(tag).or_default().push(hash);
            }
        }
        by_tag.retain(|tag, _| {
            let mut at = self.s.at_tag.get(tag).into_iter().flatten();
            at.any(|h| {
                let meta = self.s.held.get(h).and_then(|r| r.meta());
                meta.is_some_and(|m| !m.tree && (needs_none(m) || on_disk(h) || here(h)))
            })
        });
        let passed = by_tag.into_values().flatten();
        passed.filter(|h| !on_disk(h)).collect()
    }

    /// Every path that has heads, in path order.
    pub fn paths(&self) -> impl Iterator<Item = &str> + '_ {
        self.s
            .paths
            .iter()
            .filter(|(_, hs)| self.holds_a_version(hs))
            .map(|(p, _)| p.as_str())
    }

    /// The base slots at or beneath `dir`, in path order (a path's slots
    /// in [`Place`] order, its own first): each slot's path (its base
    /// record's), its place and its base record. The root, `""`, is every
    /// slot. A slot is listed whether or not its path has heads, so that a
    /// base without a head, kept only as a base, can be seen from outside
    /// the index; the slots come from the path-ordered index of the slots,
    /// two ranges by path (`dir` itself, then `dir/` up to `dir0`), never a
    /// walk of every slot. A sealed holder keeps none.
    pub fn bases_beneath<'a>(
        &'a self,
        dir: &str,
    ) -> impl Iterator<Item = (&'a str, &'a Place, &'a RecordHash)> + use<'a> {
        self.s
            .base_slots_at_or_beneath(dir)
            .map(|(path, slot, hash)| (path, &slot.1, hash))
    }

    /// The base slots at `dir` itself and beneath it whose base is no
    /// deletion, ascending by path, past none that is.
    pub fn live_bases_beneath<'a>(
        &'a self,
        dir: &str,
    ) -> impl Iterator<Item = (&'a str, &'a Place)> + use<'a> {
        self.s.live_bases_at_or_beneath(dir)
    }

    /// How many paths have a version of a file, however many each has: the size
    /// of the folder (4.7 item 9). 0 at a sealed holder.
    #[must_use]
    pub fn live_files(&self) -> usize {
        self.s.live_files.len()
    }

    /// Whether one of `hashes` is an applied record held that is not a tree
    /// delete.
    fn holds_a_version(&self, hashes: &BTreeSet<RecordHash>) -> bool {
        hashes.iter().any(|h| {
            self.s
                .held
                .get(h)
                .and_then(|r| r.meta())
                .is_some_and(|m| !m.tree)
        })
    }

    /// Every held record, in local-sequence order.
    pub fn records(&self) -> impl Iterator<Item = RecordView> + '_ {
        self.s.by_seq.values().filter_map(|h| self.record(h))
    }

    /// One held record.
    #[must_use]
    pub fn record(&self, hash: &RecordHash) -> Option<RecordView> {
        let held = self.s.held.get(hash)?;
        let state = match &held.verdict {
            None => RecordState::Sealed,
            Some(Ok(_)) => RecordState::Applied,
            Some(Err(_)) => RecordState::Opaque,
        };
        Some(RecordView {
            hash: *hash,
            state,
            seq: held.seq,
            dot: held.applied().map(|a| *a.dot()),
            cleanup: held.record.is_cleanup(),
            forget_before: held.applied().map_or(0, Applied::forget_before),
        })
    }

    /// What the held version `hash` replaces (4.4, "Coverage"): its vector and the
    /// records it names.
    #[must_use]
    pub fn made_from(&self, hash: &RecordHash) -> Option<(&Vector, &[RecordHash])> {
        let held = self.s.held.get(hash)?;
        Some((&held.meta()?.vector, held.record.replaces()))
    }

    /// The held record itself, as received.
    #[must_use]
    pub fn signed(&self, hash: &RecordHash) -> Option<&licketysync_keys::records::SignedRecord> {
        self.s.held.get(hash).map(|h| h.record.signed())
    }

    /// The writer fault of an opaque record held.
    #[must_use]
    pub fn fault(&self, hash: &RecordHash) -> Option<&licketysync_protocol::record::WriterFault> {
        self.s.held.get(hash)?.verdict.as_ref()?.as_ref().err()
    }

    /// The content of an applied file version held (any head).
    #[must_use]
    pub fn file(&self, hash: &RecordHash) -> Option<FileContent> {
        self.s.held.get(hash)?;
        self.file_or_base(hash)
    }

    /// The content of a version of a file held or kept only as a base.
    #[must_use]
    pub fn file_or_base(&self, hash: &RecordHash) -> Option<FileContent> {
        let (record, m) = self.s.base_record(hash).zip(self.s.base_meta(hash))?;
        is_file(m).then(|| FileContent {
            chunks: record.chunks().to_vec(),
            plain_hashes: m.plain_hashes.clone(),
            size: m.size,
        })
    }

    /// The path of an applied record held or kept as a base.
    #[must_use]
    pub fn path_of(&self, hash: &RecordHash) -> Option<&str> {
        Some(self.s.base_meta(hash)?.path.as_str())
    }

    /// The base at `path` (its `Place::Path` slot), for a rename's content
    /// and the kind a delete takes.
    #[must_use]
    pub fn current(&self, path: &str) -> Option<Current> {
        self.base(path, Place::Path)
    }

    /// The base in the slot `place` of `path`, held or kept only as a base.
    #[must_use]
    pub fn base(&self, path: &str, place: Place) -> Option<Current> {
        let tag = self.keys.as_ref()?.path_tag(path);
        let hash = *self.s.bases.get(&(tag, place))?;
        let m = self.s.base_meta(&hash)?;
        let record = self.s.base_record(&hash)?;
        Some(Current {
            hash,
            kind: m.kind,
            size: m.size,
            mtime_ns: m.mtime_ns,
            chunks: record.chunks().to_vec(),
            plain_hashes: m.plain_hashes.clone(),
            deleted: m.deleted,
        })
    }

    /// Whether `hash` is a base in any place.
    #[must_use]
    pub fn is_base(&self, hash: &RecordHash) -> bool {
        self.s.slots_of.contains_key(hash)
    }

    /// The bases at `path`: each place and its record.
    #[must_use]
    pub fn bases(&self, path: &str) -> Vec<(Place, RecordHash)> {
        let Some(tag) = self.keys.as_ref().map(|k| k.path_tag(path)) else {
            return Vec::new();
        };
        self.s
            .bases_at(&tag)
            .into_iter()
            .map(|((_, place), h)| (place, h))
            .collect()
    }

    /// The records whose chunks the folder wants (4.7 item 5): every held
    /// record with chunks (at a key holder every head of a conflict and the
    /// opaque records too, which it keeps to serve to a release that reads
    /// them; their plaintext hashes are not to be trusted, so none is given), and
    /// every file kept only as a base, whose content is needed to put it beside its
    /// path (4.4, "A version whose content is not here").
    #[must_use]
    pub fn wanted(&self) -> Vec<Wanted> {
        let held = self.s.by_seq.values().filter_map(|h| self.s.held.get(h));
        let held = held.map(|held| (&held.record, held.meta(), true));
        let bases = self.s.base_only.values();
        let bases = bases.map(|b| (&b.record, Some(&b.meta), false));
        held.chain(bases)
            .filter(|(record, ..)| !record.chunks().is_empty())
            .map(|(record, meta, held)| Wanted {
                record: record.hash(),
                held,
                chunks: record
                    .chunks()
                    .iter()
                    .enumerate()
                    .map(|(i, c)| WantedChunk {
                        hash: c.cipher_hash,
                        stored_len: c.stored_len,
                        plain: meta.and_then(|m| m.plain_hashes.get(i).copied()),
                    })
                    .collect(),
                size: meta.map(|m| m.size),
            })
            .collect()
    }

    /// Whether a held record names this chunk: what this device may serve
    /// when it stores the blob, and the re-check before a pending free.
    #[must_use]
    pub fn names_chunk(&self, hash: &CipherHash) -> bool {
        self.s.chunks.contains_key(hash)
    }

    /// `FolderStatus.extra_versions` (4.5): at a sealed holder the index
    /// records it holds beyond one per file ID; at a read or write holder the
    /// extra heads of its conflicts, that is its heads beyond one per path,
    /// every one counted: a tombstone beside a version, and two heads of one
    /// content, are heads too. Latest only, so every applied record held at a
    /// tag, other than a tree delete, is a head there: counted per tag, with
    /// no view built.
    #[must_use]
    pub fn extra_versions(&self) -> u64 {
        let sealed = self.key.tier() == Tier::Sealed;
        let n: usize = self
            .s
            .at_tag
            .values()
            .map(|hs| {
                let heads = if sealed {
                    hs.len()
                } else {
                    hs.iter()
                        .filter(|h| {
                            self.s
                                .held
                                .get(h)
                                .and_then(|r| r.meta())
                                .is_some_and(|m| !m.tree)
                        })
                        .count()
                };
                heads.saturating_sub(1)
            })
            .sum();
        u64::try_from(n).unwrap_or(u64::MAX)
    }

    /// What two devices that converged on the folder agree on (4.7 item 6,
    /// "Conflicts"): the root set digest, equal on every tier for equal
    /// records, then, at a read or write holder, each path's heads by hash in
    /// display order.
    pub fn fingerprint(&self, out: &mut dyn FnMut(&[u8])) {
        out(b"root");
        out(self.root_digest().as_bytes());
        if self.keys.is_some() {
            out(b"heads");
            for path in self.paths() {
                out(b"/");
                out(path.as_bytes());
                if let Some(v) = self.path(path) {
                    for h in v.heads {
                        out(h.hash.as_bytes());
                    }
                }
            }
        }
    }
}

impl Txn<'_> {
    /// Names the base of `path` at `place` (4.4, "Bases"): the record
    /// applied there (its content in place, or the path removed), the record
    /// whose content a conflict copy holds, or `None` to clear the slot. A
    /// record replaced stays, kept only as a base, until the engine names a
    /// newer one there.
    ///
    /// # Errors
    /// [`BaseError`].
    pub fn set_base(
        &mut self,
        path: &str,
        place: Place,
        record: Option<RecordHash>,
    ) -> Result<(), BaseError> {
        let tag = self.tag(path).ok_or(BaseError::Sealed)?;
        let Some(hash) = record else {
            self.ix
                .s
                .set_base((tag, place), None, None, Some(&mut self.undo));
            return Ok(());
        };
        let held = self.ix.s.held.get(&hash);
        let (rec, meta) = match (held, self.ix.s.base_only.get(&hash)) {
            (Some(h), _) => (
                h.record.clone(),
                h.meta().ok_or(BaseError::NotApplied)?.clone(),
            ),
            (None, Some(b)) => (b.record.clone(), b.meta.clone()),
            (None, None) => return Err(BaseError::Unknown),
        };
        if meta.path != path {
            return Err(BaseError::OtherPath);
        }
        self.ix.s.set_base(
            (tag, place),
            Some(hash),
            Some(BaseRecord { record: rec, meta }),
            Some(&mut self.undo),
        );
        Ok(())
    }
}
