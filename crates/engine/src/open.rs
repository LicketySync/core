// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Opening every folder at start (`protocol.md` 4.4, "Opening a folder";
//! 4.7 item 8; TM-9).
//!
//! For each folder the engine shows **Checking**, reads its stored state
//! (counting the entries that do not decode, gap G6) and its stored-chunk
//! markers, and opens the index, which checks every stored record and every
//! base kept only as a base again on every core (gap G2: the verdicts are
//! joined in input order, so nothing about threads reaches the run). A
//! folder with no stored state is created afresh (`Index::create`, its first
//! epoch drawn). What the open changed (records another replaces or that
//! expired, a new epoch, a repaired high-water mark, records numbered
//! afresh, per-peer state past its horizon) is staged with the folder's
//! first transaction, on-start's one commit, and kept until a commit carries
//! it (`Folder::open_changes`); so are the frees the pending-free list still
//! holds ("an open finishes whatever it lists before the folder syncs"). A
//! failure there pauses the folder, which stages it all again once it
//! resumes. Phase 0 opens
//! synchronously inside `on_start`: the runtime connects no peer before it
//! returns, so no peer's folder proof can arrive while a folder is being
//! checked (gap G5).
//!
//! Then: one issue for what the open found (records dropped, entries that
//! did not decode, a corrupt high-water mark, records numbered afresh,
//! misplaced bases), with the counts and at most 16 record hashes; and
//! **Misconfigured** when the store returned something and nothing passed,
//! in which case the folder is never proven to a peer and an error issue is
//! raised, so the engine never fills an empty index from a store of another
//! folder or key. No folder is kept closed for its clock: a store far ahead
//! of the clock opens like any other. At a write holder, once the open is
//! done, the folder owes a check for a watermark (4.4, "When a write holder
//! signs one"), which on-start's commit makes.

use licketysync_index::Index;
use licketysync_keys::FolderKey;
use licketysync_protocol::proof::FolderCredential;

use crate::chunks::ChunkBook;
use crate::engine::Engine;
use crate::entries::{self, Kept};
use crate::folder::{Folder, FolderState, Health, OpenCounts, Transitions};
use crate::issues::{Issue, IssueKind, Subject, open_subject};
use crate::runtime::Context;
use crate::store::{Loaded, load, load_stored_chunks};
use crate::sync::disk::OnDisk;
use crate::work::Work;

impl Engine {
    /// `on_start`'s work: every folder of the config opened, then the
    /// credentials of those that may be proven.
    pub(crate) fn open_folders(&mut self, cx: &mut dyn Context, work: &mut Work) {
        for key in core::mem::take(&mut self.to_open) {
            self.open_one(cx, key);
        }
        self.refresh_credentials();
        work.passes.extend(self.folders.keys().copied());
        self.arm_watermark_checks(cx);
    }

    /// The credentials of every folder that may be proven now
    /// (`Folder::credentialed`): what a new connection proves, and what a
    /// peer's proof is checked against.
    pub(crate) fn refresh_credentials(&mut self) {
        self.credentials = self
            .folders
            .values()
            .filter(|f| f.credentialed())
            .filter_map(|f| FolderCredential::new(f.index.key()))
            .collect();
    }

    fn open_one(&mut self, cx: &mut dyn Context, key: FolderKey) {
        let id = key.folder_id();
        let tier = key.tier();
        let chunk_keys = key.chunk_keys();
        let record_keys = key.record_keys();
        let mut transitions = Transitions::default();
        transitions.record(cx.now(), FolderState::Checking);
        let clock_us = cx.wall_time_us();
        let storage = cx.storage();
        let read = load(storage, &id).and_then(|l| {
            let chunks = load_stored_chunks(storage, &id)?;
            Ok((l, chunks, entries::load(storage, &id)?))
        });
        let mut health = Health::Usable;
        let (loaded, stored_chunks, kept) = read.unwrap_or_else(|_| {
            health = Health::Unreadable;
            (
                Loaded::default(),
                std::collections::BTreeSet::default(),
                Kept::default(),
            )
        });
        let returned =
            loaded.stored.records.len() + loaded.stored.base_only.len() + loaded.stored.undecodable;
        let mut open = OpenCounts::default();
        let pending_free = loaded.pending_free;
        let fill = &mut |b: &mut [u8]| cx.fill_random(b);
        let (index, changes) = if loaded.existed {
            let opened = Index::open(key, self.own, loaded.stored, clock_us, fill);
            let Ok((index, report)) = opened else {
                // The config was checked in `Engine::new`.
                self.counters.bug();
                return;
            };
            open = OpenCounts {
                dropped: report.dropped.len() as u64,
                undecodable: report.undecodable as u64,
                hw_corrupt: report.hw_corrupt,
                renumbered: report.renumbered,
                misplaced_bases: report.misplaced_bases.len() as u64,
            };
            if let Some(subject) = open_subject(&report) {
                self.issues.raise(Issue {
                    folder: Some(id),
                    kind: IssueKind::OpenReport,
                    subject,
                });
            }
            (index, report.changes)
        } else {
            let Ok(created) = Index::create(key, self.own, fill) else {
                self.counters.bug();
                return;
            };
            created
        };
        if health == Health::Usable && returned > 0 && index.is_empty() {
            health = Health::Misconfigured {
                dropped: open.dropped,
                undecodable: open.undecodable,
            };
        }
        match health {
            Health::Misconfigured { .. } => self.raise_error(id, IssueKind::Misconfigured),
            Health::Unreadable => self.raise_error(id, IssueKind::Unreadable),
            Health::Usable => {}
        }
        let open_changes = (health == Health::Usable
            && (!changes.is_empty() || !changes.freed.is_empty()))
        .then_some(changes);
        self.folders.insert(
            id,
            Folder {
                id,
                tier,
                index,
                chunker: chunk_keys
                    .as_ref()
                    .map(licketysync_keys::chunk::ChunkKeys::chunker),
                chunk_keys,
                record_keys,
                book: ChunkBook::new(stored_chunks),
                health,
                paused: None,
                open,
                state: FolderState::Checking,
                transitions,
                disk: OnDisk::default(),
                free_due: !pending_free.is_empty(),
                pending_free,
                open_changes,
                check_due: tier == licketysync_keys::Tier::Write && health == Health::Usable,
                signed_at: None,
            },
        );
        self.look_at_all(id, "");
        self.made_before(id);
        let generation = entries::draw(cx);
        if let Some(f) = self.folders.get_mut(&id) {
            f.take_entries(kept, cx.boot(), generation);
        }
    }

    fn raise_error(&mut self, folder: licketysync_keys::FolderId, kind: IssueKind) {
        self.issues.raise(Issue {
            folder: Some(folder),
            kind,
            subject: Subject::None,
        });
    }
}
