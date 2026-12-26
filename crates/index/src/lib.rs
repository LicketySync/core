// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The index of one folder (`spec/protocol.md` 4.4 to 4.7): the latest
//! versions of each path, ordered by the version vectors inside their seals
//! at a read or write holder and by the names in their clear fields at a
//! sealed holder; tree deletes and signed cleanups; expiry by the watermark a
//! write holder signs; the set digests that reconcile two devices' records;
//! and what it serves to a peer that asks.
//!
//! - [`Index`]: one folder's committed state. It changes only through a
//!   [`Txn`] ([`Index::begin`]), which stages every change of one engine
//!   handler; [`Txn::finish`] gives the change set the engine persists in its
//!   one commit and a [`Pending`] it then commits, or drops, which undoes the
//!   changes exactly, with nothing rebuilt ([`store`]).
//! - Arrival, steps 2 to 9 of 4.4's verification ([`Txn::accept`]): a
//!   duplicate, an obsolete or an expired record is ignored without its
//!   signature being verified (unless a write holder notes it as a stale copy
//!   or forgotten record, which verifies it first); everything else is
//!   verified, then held, or held opaque, or dropped at once beneath a tree
//!   delete, dropping what it replaces; no record is judged by a clock.
//! - Writing ([`Txn::write`], [`Change`]): `S` from the path's bases and
//!   their twins (the heads of a base's content concurrent with it and, at
//!   the path, after it in display order, never the first head), the vector
//!   its join pruned to 32, the names, tree deletes with their tombstones
//!   and cleanup, conflict copies made ordinary files, one batch one commit;
//!   the cleanups of a round's end ([`Txn::end_round`]); and a write holder's
//!   check for a watermark ([`Txn::check_watermark`]).
//! - Expiry by the watermark (`protocol.md` 4.4): the greatest watermark the
//!   applied cleanups held carry, `H`; every tombstone, tree delete and
//!   cleanup at or below it forgotten in the commit that raises it, at open
//!   and on arrival; a write holder's arrivals of them, by its wall clock,
//!   kept and persisted with them; its candidate, the greatest counter of
//!   one held a year below every one held less, found by walking the index
//!   by counter from its low end; and whether a commit moved `H` so as to owe
//!   rounds ([`Txn::watermark_moved`]).
//! - Opening ([`Index::open`]): every stored record and base checked again on
//!   every core (TM-9), held again in its stored order, the high-water mark
//!   checked, the arrivals read back, expiry by the greatest watermark held;
//!   no record is judged by its counter against the clock.
//! - Serving ([`serve`]) and the views ([`views`]): Since replies, reconcile
//!   replies and `RECORDS` pages lazily from committed state (a page in key
//!   order from the last key sent), pushes, the heads of each path in display
//!   order, the chunks the folder wants, the fingerprint.
//! - Beneath them, private: the set-digest trie and its cache (`trie`); per
//!   device, the applied records by path with their least counters, which
//!   judge a tree delete without a walk, `O(L log n)` a query for paths of
//!   `L` bytes (`bypath`); the held tree deletes in a trie of path
//!   components, which finds those above a path in `O(L)` work (`dirs`); and the
//!   versions of each path with very many, found by what they cover
//!   (`crowds`).
//! - What a transaction dropped and brought of files' versions, for what the
//!   engine keeps of them ([`Txn::file_changes`]).
//!
//! Every record from a peer is untrusted: nothing is charged to anyone before
//! its signature verifies (TM-9, section 5 "No blame before a signature"),
//! nothing it carries is used as an index or a length, and every table that
//! outlives a connection is bounded by the spec's constants or by the
//! records held (TM-22). Ordering follows the vectors and the names alone,
//! never a clock (TM-40); what a device holds, refuses and shows is a
//! function of the records it holds, in any arrival order, whatever it held
//! and dropped before and whatever its clock (TM-17, TM-41); a write
//! holder's clock decides only when it signs a watermark (TM-40).
//! Randomness comes only through the caller's `RandomFill`, and every clock
//! is a parameter.

mod bypath;
mod covers;
mod crowds;
mod dirs;
mod index;
mod lost;
mod open;
pub mod serve;
mod state;
pub mod store;
mod trie;
mod verify;
pub mod views;
mod write;

#[cfg(test)]
mod tests;

pub use index::{Accepted, Arrival, Index, NoVerifyingKey, NotNoted, OpenReport, Pending, Txn};
pub use lost::{Came, Content, FileChanges, Gone};
pub use serve::{RecordsReply, SincePlan, SinceReply};
pub use state::is_file;
pub use store::{
    BaseSlot, ChangeSet, Commit, MemoryStore, PeerState, Place, Store, StoreError, Stored,
    StoredMeta,
};
pub use views::{
    BaseError, Current, FileContent, Head, PathView, RecordState, RecordView, Wanted, WantedChunk,
};
pub use write::{Change, Put, WriteError, Written};

/// The crate's name as it appears in logs and diagnostics.
pub const CRATE: &str = "licketysync-index";
