// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which versions of files a transaction dropped and which it brought
//! (`protocol.md` 4.7 item 9): read off its undo log, so a version that came
//! and went within it is neither. A sealed holder reads no record's kind, and
//! its transactions report none.

use std::collections::BTreeMap;
use std::sync::Arc;

use licketysync_keys::chunk::PlainHash;
use licketysync_keys::records::SignedRecord;
use licketysync_keys::{CipherHash, PathTag, RecordHash};
use licketysync_protocol::record::{Meta, Record};

use crate::index::{Index, Txn};
use crate::state::{Held, State, Undo, is_file};

/// The content of a version of a file as its record names it. Two are the same
/// ([`Self::fits`]) only if all of it is, what lies beneath the seal included: a
/// writer can sign the chunks of another version with plaintext hashes that they
/// do not have, and that one's content is nothing.
#[derive(Clone, Debug)]
pub struct Content {
    chunks: Arc<[CipherHash]>,
    /// Each chunk's stored length and plaintext hash, and the size.
    rest: Arc<(Vec<(u32, PlainHash)>, u64)>,
}

impl Content {
    /// That of `record`, whose metadata is `meta`.
    #[must_use]
    pub fn of(record: &Record, meta: &Meta) -> Self {
        let chunks = record.chunks();
        let lens = chunks.iter().map(|c| c.stored_len);
        let rest = lens.zip(meta.plain_hashes.iter().copied()).collect();
        Self {
            chunks: chunks.iter().map(|c| c.cipher_hash).collect(),
            rest: Arc::new((rest, meta.size)),
        }
    }

    /// The chunks, in file order; none for an empty file. What fits has the same
    /// ones, so this finds it.
    #[must_use]
    pub const fn chunks(&self) -> &Arc<[CipherHash]> {
        &self.chunks
    }

    /// Whether `other` is the same content. The plaintext hashes are compared in
    /// constant time.
    #[must_use]
    pub fn fits(&self, other: &Self) -> bool {
        let (mine, theirs) = (&self.rest.0, &other.rest.0);
        let mut pairs = mine.iter().zip(theirs);
        self.chunks == other.chunks
            && self.rest.1 == other.rest.1
            && mine.len() == theirs.len()
            && pairs.all(|((a, x), (b, y))| a == b && bool::from(x.ct_eq(y)))
    }
}

impl PartialEq for Content {
    fn eq(&self, other: &Self) -> bool {
        self.fits(other)
    }
}

impl Eq for Content {}

/// A version of a file that is held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Came {
    /// The record.
    pub hash: RecordHash,
    /// The tag of its path.
    pub tag: PathTag,
    /// Its content.
    pub content: Content,
}

/// A version of a file that a transaction dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gone {
    /// The record, as signed.
    pub record: SignedRecord,
    /// The tag of its path.
    pub tag: PathTag,
    /// Its content.
    pub content: Content,
    /// It is still a base: its file is on this device's disk.
    pub on_disk: bool,
    /// The record that took its place: one at its path that covers it, else
    /// the tree delete that does. `None` when only a name replaced it.
    pub by: Option<RecordHash>,
    /// [`Self::by`] is a deletion, or there is none.
    pub deleted: bool,
    /// A version of the same content that came to its path in its place: its
    /// content is not lost.
    pub same: Option<RecordHash>,
}

/// The versions of files that came and went.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileChanges {
    /// Those that came, by record hash.
    pub came: Vec<Came>,
    /// Those that went, by record hash.
    pub gone: Vec<Gone>,
}

fn file(held: &Held) -> Option<(PathTag, &Meta)> {
    let meta = held.meta().filter(|m| is_file(m))?;
    Some((held.record.path_tag()?, meta))
}

/// The versions that came, by path and chunks: of several, that of the least hash.
type ByChunks = BTreeMap<(PathTag, Arc<[CipherHash]>), (RecordHash, Content)>;

impl State {
    fn came(&self, hash: &RecordHash) -> Option<Came> {
        let held = self.held.get(hash)?;
        let (tag, meta) = file(held)?;
        Some(Came {
            hash: *hash,
            tag,
            content: Content::of(&held.record, meta),
        })
    }

    /// What dropping `held` lost, `came` having come. It reads no version of a
    /// path that has very many but the one that covers it (`crate::crowds`), so a
    /// record costs the same however many its path has (TM-22).
    fn gone(&self, held: &Held, came: &ByChunks) -> Option<Gone> {
        let (tag, meta) = file(held)?;
        let hash = held.record.hash();
        let by = self.covering_at_tag(&tag, &meta.dot);
        let by = by.or_else(|| self.covering_tree_delete(&meta.path, &meta.dot, None));
        let by_meta = by.and_then(|h| self.held.get(&h)?.meta());
        let deleted = by_meta.is_none_or(|m| m.deleted);
        let content = Content::of(&held.record, meta);
        let same = came.get(&(tag, content.chunks().clone()));
        let same = same.filter(|(_, c)| c.fits(&content)).map(|(h, _)| *h);
        Some(Gone {
            record: held.record.signed().clone(),
            tag,
            on_disk: self.slots_of.contains_key(&hash),
            by,
            deleted,
            same,
            content,
        })
    }
}

impl Index {
    /// The version `hash`, if it is one of a file and held.
    #[must_use]
    pub fn file_version(&self, hash: &RecordHash) -> Option<Came> {
        self.s.came(hash)
    }
}

impl Txn<'_> {
    /// The versions of files that this transaction dropped and brought, as
    /// staged so far.
    #[must_use]
    pub fn file_changes(&self) -> FileChanges {
        let mut before: BTreeMap<RecordHash, Option<&Held>> = BTreeMap::new();
        for entry in &self.undo {
            match entry {
                Undo::Held(h) => {
                    before.entry(*h).or_insert(None);
                }
                Undo::Unheld(held) => {
                    before.entry(held.record.hash()).or_insert(Some(held));
                }
                _ => {}
            }
        }
        let mut out = FileChanges::default();
        let mut by_chunks = ByChunks::new();
        for (hash, _) in before.iter().filter(|(_, was)| was.is_none()) {
            if let Some(came) = self.ix.s.came(hash) {
                let key = (came.tag, came.content.chunks().clone());
                let this = || (*hash, came.content.clone());
                by_chunks.entry(key).or_insert_with(this);
                out.came.push(came);
            }
        }
        for (hash, was) in &before {
            if let Some(held) = was
                && !self.ix.s.held.contains_key(hash)
            {
                out.gone.extend(self.ix.s.gone(held, &by_chunks));
            }
        }
        out
    }
}
