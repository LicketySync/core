// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The folder's verification key at a read or sealed holder (`protocol.md`
//! 3.5, "The folder's verification key"; 4.4, "Opening a folder"; TM-9).
//!
//! A read or sealed key string carries the folder's ID and not the key that
//! verifies its records, so a new holder asks its peers for it. Two copies
//! are kept once it is known: the index store's (`e/k/<f>`, this module's)
//! and the key store's, which comes with the folder's key in the config.
//!
//! At the start, a folder whose index store has a good copy opens with it.
//! Otherwise the config's copy, if it has one, is written there first, in a
//! commit of its own: one that fails leaves the folder to open from memory,
//! and the next start tries again. With neither the folder is **waiting**
//! ([`Waiting`]): it has no entry in `Engine::folders`, so nothing reads its
//! records or its files, writes a change down or asks a peer for a chunk of
//! it. It is proven to peers, asks them for the key, and answers their
//! requests as a side that holds no record does. What its disk reports is
//! kept as for a paused folder (`crate::local`), since the disk makes each
//! report once: the paths to look at, the directories that are a person's and
//! how the folder stands.
//!
//! What a link hid meanwhile is not kept, so once a folder that held records
//! has waited, no file counts as seen before: each is read once, and one that
//! is gone is put back rather than taken for deleted. The store says so from
//! the start of the wait ([`entries::disbelieve`]), for a restart that finds
//! the key or brings it; one after a store that took no commit then does not
//! know of the wait.
//!
//! The first `FolderKey` that hashes to the folder ID, which the connection
//! has checked, opens the folder as a start would. Its key goes with the
//! folder's first transaction, and is kept in memory until a commit carries
//! it (`Folder::open_changes`), as what an open changed is. Then every
//! connection where the folder is open hears of it: each starts a round, and
//! passes the key on to a peer that asked for it.

use licketysync_keys::folder::FolderVerifier;
use licketysync_keys::{FolderId, FolderKey, SetDigest, Tier};
use licketysync_protocol::connection::{IndexServe, ReconcileServe};
use licketysync_protocol::exchange::reconcile_outcome;
use licketysync_protocol::messages::{IndexRecords, ReconcileOutcome, ReconcileReply};

use crate::engine::{Engine, tick};
use crate::entries;
use crate::folder::{Folder, FolderState, OpenCounts, Transitions};
use crate::inspect::FolderView;
use crate::issues::{IssueKind, bump};
use crate::runtime::{Context, PeerId, StorageError};
use crate::store::{holds_records, verifying_key};
use crate::sync::Serving;
use crate::work::Work;

/// A folder that waits for its verification key (module documentation).
pub(crate) struct Waiting {
    pub(crate) key: FolderKey,
    /// The index epoch it answers its peers with, drawn for the wait. The
    /// index takes another when it opens, so that no peer keeps a cursor
    /// from before.
    epoch: u64,
    pub(crate) transitions: Transitions,
}

impl Waiting {
    /// The page of a side that holds no record.
    fn empty_page(&self, request_id: u32) -> IndexRecords {
        IndexRecords {
            folder_id: self.key.folder_id().0.to_vec(),
            records: Vec::new(),
            more: false,
            request_id,
            epoch: self.epoch,
            through: 0,
            reset: false,
        }
    }

    /// The answer to an `IndexRequest`, as `Index::since_plan` gives it for a
    /// side whose local sequence is 0; it draws no new epoch.
    pub(crate) fn index(&self, request: &IndexServe) -> Serving {
        let request_id = request.request_id;
        if (request.epoch, request.since) == (self.epoch, 0) {
            Serving::Empty(self.empty_page(request_id))
        } else {
            Serving::Reset {
                request_id,
                redrew: false,
            }
        }
    }

    /// The answer of a side that holds no record, and the empty page that
    /// follows one that says `RECORDS`.
    fn reconcile(&self, request: &ReconcileServe) -> (ReconcileReply, Option<IndexRecords>) {
        let (none, prefix) = (SetDigest::EMPTY, request.prefix.depth());
        let outcome = reconcile_outcome(prefix, &request.digest, &none, 0);
        let reply = ReconcileReply {
            folder_id: self.key.folder_id().0.to_vec(),
            request_id: request.request_id,
            outcome: outcome.as_u32(),
            children: Vec::new(),
            epoch: self.epoch,
            through: 0,
        };
        let page =
            (outcome == ReconcileOutcome::Records).then(|| self.empty_page(request.request_id));
        (reply, page)
    }

    /// The view of it, for `Engine::folder`.
    pub(crate) fn view(&self) -> FolderView {
        FolderView {
            folder: self.key.folder_id(),
            tier: self.key.tier(),
            state: FolderState::WaitingForKey,
            transitions: self.transitions.list(),
            open: OpenCounts::default(),
            credentialed: true,
            records: Vec::new(),
            extra_versions: 0,
            hw: 0,
            watermark: 0,
            last_signed_us: None,
            stored_chunks: Vec::new(),
            pending_free: Vec::new(),
            losses: Vec::new(),
            kept_chunks: Vec::new(),
            large_changes: Vec::new(),
            lacking: Vec::new(),
            bytes_needed: 0,
        }
    }
}

impl Engine {
    /// The verification key of `folder`, once this device holds it: for the
    /// key store's copy.
    #[must_use]
    pub fn verification_key(&self, folder: &FolderId) -> Option<&FolderVerifier> {
        self.folders.get(folder).map(|f| f.index.verifier())
    }

    /// Opens `key`'s folder at the start, or has it wait for its verification
    /// key (module documentation).
    pub(crate) fn open_or_wait(&mut self, cx: &mut dyn Context, mut key: FolderKey) {
        let mut transitions = Transitions::default();
        transitions.record(cx.now(), FolderState::Checking);
        if key.tier() != Tier::Write {
            let id = key.folder_id();
            let read = cx.storage().get(&verifying_key(&id));
            let unread = read.is_err();
            let stored = read.ok().flatten();
            if stored.is_none_or(|vk| key.learn_verifying_key(&vk).is_err()) {
                let Some(verifier) = key.verifier() else {
                    self.wait_for_key(cx, key, transitions, unread);
                    return;
                };
                match save(cx, &id, verifier) {
                    Ok(()) => bump(&mut self.counters.folder_keys_restored),
                    Err(_) => bump(&mut self.counters.store_failures),
                }
            }
        }
        self.open_one(cx, key, transitions, false);
    }

    /// `unread`: the store failed when the key was read, so a good copy may
    /// lie there. The issue then says that the store cannot be read, not that
    /// the key is lost.
    fn wait_for_key(
        &mut self,
        cx: &mut dyn Context,
        key: FolderKey,
        mut transitions: Transitions,
        unread: bool,
    ) {
        let id = key.folder_id();
        transitions.record(cx.now(), FolderState::WaitingForKey);
        let kind = match holds_records(cx.storage(), &id) {
            Ok(false) if !unread => None,
            Ok(true) if !unread => Some(IssueKind::FolderKeyLost),
            _ => Some(IssueKind::Unreadable),
        };
        if let Some(kind) = kind {
            self.raise_error(id, kind);
            // After a read that failed (`Storage`).
            cx.storage().rollback();
            if entries::disbelieve(cx.storage(), &id).is_err() {
                cx.storage().rollback();
                bump(&mut self.counters.store_failures);
            }
        }
        let epoch = entries::draw(cx).max(1);
        self.waiting.insert(
            id,
            Waiting {
                key,
                epoch,
                transitions,
            },
        );
    }

    /// A peer sent `verifier`, which the connection has checked against the
    /// folder's ID. One this device holds by now changes nothing.
    pub(crate) fn on_folder_key(
        &mut self,
        cx: &mut dyn Context,
        work: &mut Work,
        verifier: &FolderVerifier,
    ) {
        let id = verifier.folder_id();
        let Some(mut waiting) = self.waiting.remove(&id) else {
            return;
        };
        if !waiting.key.learn(verifier) {
            // It is of the folder the entry was found by.
            self.counters.bug();
            self.waiting.insert(id, waiting);
            return;
        }
        for kind in [IssueKind::FolderKeyLost, IssueKind::Unreadable] {
            self.issues.clear(id, kind);
        }
        self.open_one(cx, waiting.key, waiting.transitions, true);
        self.refresh_credentials();
        if !self.folders.get(&id).is_some_and(Folder::usable) {
            return;
        }
        for peer in self.open_on(&id) {
            if let Some(out) = self.with_conn(cx, peer, |c, t| c.folder_key_held(t, verifier)) {
                self.apply(cx, work, peer, out);
            }
        }
    }

    /// Phase C: the reply to the peer's request under way for a folder that
    /// waits for its key, as `Engine::serve_page` for one that holds nothing.
    pub(crate) fn serve_nothing(
        &mut self,
        cx: &mut dyn Context,
        work: &mut Work,
        peer: PeerId,
        folder: FolderId,
    ) -> bool {
        let t = tick(cx, peer);
        let (Some(w), Some(conn)) = (self.waiting.get(&folder), self.conns.get_mut(&peer)) else {
            return false;
        };
        let Some(reply) = conn.sync.reply(&folder) else {
            return false;
        };
        let (sent, page) = match &reply.serving {
            Serving::Reconcile(request) => {
                let (answer, page) = w.reconcile(request);
                (conn.protocol.send_reconcile_reply(t, &answer), page)
            }
            Serving::Reset { request_id, .. }
            | Serving::Since { request_id, .. }
            | Serving::Records { request_id, .. } => {
                let id = *request_id;
                (
                    conn.protocol.send_reset(t, folder, id, w.epoch, false),
                    None,
                )
            }
            Serving::Empty(page) => {
                let page = page.clone();
                return self.send_reply_page(cx, work, peer, folder, page);
            }
        };
        match sent {
            Ok(out) => {
                match page {
                    Some(page) => reply.serving = Serving::Empty(page),
                    None => conn.sync.end_reply(&folder),
                }
                self.apply(cx, work, peer, out);
                true
            }
            Err(e) => self.reply_unsent(cx, work, peer, folder, &e),
        }
    }
}

/// Writes the index store's copy, in a commit of its own.
fn save(cx: &mut dyn Context, id: &FolderId, v: &FolderVerifier) -> Result<(), StorageError> {
    let storage = cx.storage();
    let saved = storage
        .put(&verifying_key(id), v.verifying_key())
        .and_then(|()| storage.commit());
    if saved.is_err() {
        storage.rollback();
    }
    saved
}

#[cfg(test)]
mod tests;
