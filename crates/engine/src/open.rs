// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Opening every folder at start (`protocol.md` 4.4, "Opening a folder";
//! 4.7 item 8; TM-9).
//!
//! A read or sealed holder's folder opens once its verification key is known
//! (`crate::learn`). For each folder the engine shows **Checking**, reads its
//! stored state (counting the entries that do not decode, gap G6) and its
//! stored-chunk markers, and opens the index, which checks every stored record
//! and every base kept only as a base again on every core (gap G2: the verdicts are
//! joined in input order, so nothing about threads reaches the run). A
//! folder with no stored state is created afresh (`Index::create`, its first
//! epoch drawn). What the open changed (records another replaces or that
//! expired, a new epoch, a repaired high-water mark, records numbered
//! afresh, per-peer state past its horizon) is staged with the folder's
//! first transaction, on-start's one commit, and kept until a commit carries
//! it (`Folder::open_changes`); so are the frees the pending-free list still
//! holds ("an open finishes whatever it lists before the folder syncs"). A
//! failure there pauses the folder, which stages it all again once it
//! resumes.
//!
//! An open is synchronous (gap G5). At the start, inside `on_start`, no peer
//! is connected yet. A folder that waited for its verification key opens when
//! the key comes (`crate::learn`), and every other connection waits while its
//! stored records are checked.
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

use std::collections::BTreeSet;

use licketysync_index::{Index, OpenReport, Stored};
use licketysync_keys::{CipherHash, FolderId, FolderKey, RandomFill};
use licketysync_protocol::proof::FolderCredential;

use crate::chunks::ChunkBook;
use crate::engine::Engine;
use crate::entries::{self, Kept};
use crate::familiar::{self, Tags};
use crate::folder::{Folder, FolderState, Health, OpenChanges, OpenCounts, Transitions, Writing};
use crate::issues::{Issue, IssueKind, Subject, open_subject};
use crate::losses::Losses;
use crate::runtime::Context;
use crate::store::{Loaded, load, load_stored_chunks};
use crate::sync::disk::OnDisk;
use crate::work::Work;

/// What the open of the index found, for [`crate::inspect`].
fn counts(report: &OpenReport) -> OpenCounts {
    OpenCounts {
        dropped: report.dropped.len() as u64,
        undecodable: report.undecodable as u64,
        hw_corrupt: report.hw_corrupt,
        renumbered: report.renumbered,
        misplaced_bases: report.misplaced_bases.len() as u64,
    }
}

/// The stored chunks that no record and no loss names: what a loss that cannot be
/// read leaves, since nothing says any more which chunks were its own. Not to be
/// asked where a record is damaged as well: its chunks may be all there is of a
/// file that a peer still has the record of.
fn orphans<'a>(
    stored: &'a BTreeSet<CipherHash>,
    index: &'a Index,
    losses: &'a Losses,
) -> impl Iterator<Item = CipherHash> + 'a {
    let named = |c: &CipherHash| index.names_chunk(c) || losses.names(c);
    stored.iter().filter(move |c| !named(c)).copied()
}

/// The index of `key`'s folder from what is `stored`, with a new epoch where
/// the folder's key was `learned`, or a new one; `None` where its verification
/// key is not known.
fn index_of(
    key: FolderKey,
    stored: Option<Stored>,
    clock_us: u64,
    learned: bool,
    fill: &mut RandomFill<'_>,
) -> Option<(Index, OpenReport)> {
    let Some(stored) = stored else {
        let (index, changes) = Index::create(key, fill).ok()?;
        let mut report = OpenReport::default();
        report.changes = changes;
        return Some((index, report));
    };
    let (mut index, mut report) = Index::open(key, stored, clock_us, fill).ok()?;
    if learned {
        let mut txn = index.begin();
        txn.redraw_epoch(fill);
        let (drawn, pending) = txn.finish();
        pending.commit();
        report.changes.meta = drawn.meta;
    }
    Some((index, report))
}

impl Engine {
    /// `on_start`'s work: every folder of the config opened, then the
    /// credentials of those that may be proven.
    pub(crate) fn open_folders(&mut self, cx: &mut dyn Context, work: &mut Work) {
        for key in core::mem::take(&mut self.to_open) {
            self.open_or_wait(cx, key);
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
            .map(|f| f.index.key())
            .chain(self.waiting.values().map(|w| &w.key))
            .map(FolderCredential::new)
            .collect();
    }

    /// Opens `key`'s folder, whose verification key is known: at the start,
    /// or (`learned`) once a peer sent it, when a store from before gets a
    /// new epoch (`protocol.md` 4.5).
    pub(crate) fn open_one(
        &mut self,
        cx: &mut dyn Context,
        key: FolderKey,
        transitions: Transitions,
        learned: bool,
    ) {
        let id = key.folder_id();
        let tier = key.tier();
        let chunk_keys = key.chunk_keys();
        let record_keys = key.record_keys();
        let clock_us = cx.wall_time_us();
        let storage = cx.storage();
        let read = load(storage, &id).and_then(|l| {
            let chunks = load_stored_chunks(storage, &id)?;
            let tags = familiar::load(storage, &id)?;
            Ok((l, chunks, entries::load(storage, &id)?, tags))
        });
        let mut health = Health::Usable;
        let (loaded, stored_chunks, kept, tags) = read.unwrap_or_else(|_| {
            health = Health::Unreadable;
            <(Loaded, BTreeSet<_>, Kept, Tags)>::default()
        });
        let returned = loaded.stored.records.len()
            + loaded.stored.base_only.len()
            + loaded.stored.undecodable
            + loaded.stored.unreadable.len();
        let mut pending_free = loaded.pending_free;
        let existed = loaded.existed;
        let fill = &mut |b: &mut [u8]| cx.fill_random(b);
        let stored = existed.then_some(loaded.stored);
        let Some((index, mut report)) = index_of(key, stored, clock_us, learned, fill) else {
            // Its verification key is known.
            self.counters.bug();
            return;
        };
        let changes = core::mem::take(&mut report.changes);
        let mut open = counts(&report);
        let mut losses = Losses::default();
        if health == Health::Usable && record_keys.is_some() {
            let clock = (clock_us, cx.now());
            let read = Losses::load(cx.storage(), &index, &stored_chunks, clock);
            losses = read.unwrap_or_else(|_| {
                health = Health::Unreadable;
                Losses::default()
            });
        }
        if health == Health::Usable && returned > 0 && index.is_empty() {
            health = Health::Misconfigured {
                dropped: open.dropped,
                undecodable: open.undecodable,
            };
        }
        if losses.unread > 0 {
            if health == Health::Usable && open.dropped == 0 && open.undecodable == 0 {
                pending_free.extend(orphans(&stored_chunks, &index, &losses));
            }
            report.undecodable = report.undecodable.saturating_add(losses.unread);
            open = counts(&report);
        }
        self.told_open(id, &report);
        self.told_health(id, health);
        let open_changes = (health == Health::Usable
            && (!changes.is_empty() || !changes.freed.is_empty()))
        .then(|| OpenChanges {
            key: learned.then(|| index.verifier().clone()),
            changes,
        });
        // What a base names was verified before it was put on the disk.
        let in_place = index.bases_beneath("").map(|(.., hash)| *hash).collect();
        let generation = entries::draw(cx);
        // 4.4, "The first write after a start".
        let wait = self.settings.timing.first_write;
        let waits = existed && tier == licketysync_keys::Tier::Write && !wait.is_zero();
        let from = waits.then(|| cx.now().saturating_add(wait));
        let mut check_from = [0; 32];
        check_from[..8].copy_from_slice(&generation.to_be_bytes());
        let book = ChunkBook::new(stored_chunks).with_in_place(in_place, CipherHash(check_from));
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
                book,
                health,
                paused: None,
                open,
                state: FolderState::Checking,
                transitions,
                disk: OnDisk::default(),
                free_due: !pending_free.is_empty(),
                pending_free,
                losses,
                open_changes,
                check_due: tier == licketysync_keys::Tier::Write && health == Health::Usable,
                signed_at: None,
                writing: Writing {
                    from,
                    ..Writing::default()
                },
                made_now: !existed,
            },
        );
        self.arm_first_writes(cx);
        self.walk_all(id);
        self.made_before(id);
        let familiar = self.opened(id, tags);
        if let Some(f) = self.folders.get_mut(&id) {
            if learned {
                f.take_entries(kept.none_believed(), cx.boot(), generation);
                f.disk.used = familiar;
            } else {
                f.take_entries(kept, cx.boot(), generation);
            }
        }
    }

    /// Raises the issue of what an open dropped, if it did.
    fn told_open(&mut self, id: FolderId, report: &OpenReport) {
        if let Some(subject) = open_subject(report) {
            self.issues.raise(Issue {
                folder: Some(id),
                kind: IssueKind::OpenReport,
                subject,
            });
        }
    }

    /// Raises the issue of a folder that did not open well.
    fn told_health(&mut self, id: FolderId, health: Health) {
        match health {
            Health::Misconfigured { .. } => self.raise_error(id, IssueKind::Misconfigured),
            Health::Unreadable => self.raise_error(id, IssueKind::Unreadable),
            Health::Usable => {}
        }
    }

    pub(crate) fn raise_error(&mut self, folder: FolderId, kind: IssueKind) {
        self.issues.raise(Issue {
            folder: Some(folder),
            kind,
            subject: Subject::None,
        });
    }
}
