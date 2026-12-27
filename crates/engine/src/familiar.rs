// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Whether a folder on the disk is the one the store knows (TM-35; item 12 of
//! [`crate::disk`]).
//!
//! A store put back from a backup knows less than the folder holds, and a
//! folder put back from one holds less than the store knows: either way what is
//! not there would read as deleted, and be deleted on every other device. So
//! the folder's marker and the store both hold a [`Tag`], drawn afresh before
//! the folder is walked, and a folder whose tag the store does not know is
//! **unfamiliar**: nothing is asked of it, so nothing in it is written down,
//! deleted or put there, as in one that is gone ([`Pending::gone`]). The person
//! is told ([`IssueKind::Unfamiliar`]), and it goes on by itself once the right
//! folder is back.
//!
//! **What is familiar.** The store keeps two tags: the marker's, and while it is
//! being changed the next one, since a crash can leave either there. A folder
//! with one of them is familiar. So is any while no base says that a file is on
//! the disk: nothing can read as deleted then, and a file is only put where
//! nothing is. That takes in a folder just added, and one emptied before it was
//! put back, whose files count as a person's. The store and the folder may not
//! belong together all the same, so where its tag is another the device goes on
//! under a new writer ID and keeps no base (`protocol.md` 4.4, "Writer IDs" 2),
//! in the commit that takes the tag, before anything is asked of the folder. The
//! zeros of a marker just made are never familiar otherwise: a marker made by
//! hand has them.
//!
//! **A new tag** goes in the store as the next one, in a commit of its own, then
//! in the marker ([`Action::Mark`]), and once that is on the disk to stay it is
//! the store's only one. So at every moment the store knows the marker's tag.
//! It is the first request after a start, after the folder was gone and after a
//! store failure, and one more when a walk is owed because names were dropped;
//! not before each round of second looks, nor when a walk failed.
//! - Neither tag can be told from the other until the disk has made the change,
//!   so the same change is asked for until it has. As the marker may then have
//!   had the next one for long, it gets another right after.
//! - A disk that refuses it, a full one say, keeps the old tag, and the folder
//!   goes on with that until the next walk: a backup made since the last change
//!   is not told from the folder. Only zeros are never gone on with.
//! - While the store takes no commit, nothing is asked of the folder. That the
//!   marker has its new tag is noted as soon as the store takes one again, even
//!   if the folder is unfamiliar by then.
//!
//! The disk itself changes and tells nothing of a folder before a request named
//! its marker's tag, so none is touched before the engine knows it.

use licketysync_index::ChangeSet;
use licketysync_keys::FolderId;

use crate::disk::{Action, Delay, Outcome, Refusal, TAG_LEN, Tag, Trouble};
use crate::engine::Engine;
use crate::folder::Folder;
use crate::issues::{IssueKind, bump};
use crate::local::{Pending, What};
use crate::runtime::{Context, Storage, StorageError};
use crate::store::{stage_changes, tags_key};
use crate::sync::commit::stage_open;

/// The tags the store knows a folder by (module documentation).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Tags {
    /// The marker's, unless it has `next`.
    tag: Option<Tag>,
    /// The one it is being given.
    next: Option<Tag>,
}

impl Tags {
    /// Whether the marker may hold `tag`.
    fn names(&self, tag: Tag) -> bool {
        self.tag == Some(tag) || self.next == Some(tag)
    }

    /// `tag`, then `next` if there is one.
    fn encode(&self) -> Vec<u8> {
        let tags = self.tag.iter().chain(&self.next);
        tags.flat_map(|tag| tag.0).collect()
    }

    /// Nothing for what does not decode: the folder is unfamiliar then.
    fn decode(bytes: &[u8]) -> Self {
        let tag = |b: &[u8]| Some(Tag(b.try_into().ok()?));
        let (tag, next) = match bytes.len() {
            TAG_LEN => (tag(bytes), None),
            n if n == 2 * TAG_LEN => {
                let (now, next) = bytes.split_at(TAG_LEN);
                (tag(now), tag(next))
            }
            _ => (None, None),
        };
        Self { tag, next }
    }
}

/// Reads the tags of `folder`.
///
/// # Errors
/// The storage's own error when it cannot be read.
pub(crate) fn load(storage: &dyn Storage, folder: &FolderId) -> Result<Tags, StorageError> {
    let kept = storage.get(&tags_key(folder))?;
    Ok(kept.map_or_else(Tags::default, |bytes| Tags::decode(&bytes)))
}

/// Writes the tags of `folder`, in a commit of its own.
fn save(storage: &mut dyn Storage, folder: &FolderId, tags: &Tags) -> Result<(), StorageError> {
    save_with(storage, folder, tags, &ChangeSet::default())
}

/// Writes the tags of `folder` and `changes` of its index, in one commit.
fn save_with(
    storage: &mut dyn Storage,
    folder: &FolderId,
    tags: &Tags,
    changes: &ChangeSet,
) -> Result<(), StorageError> {
    let saved = storage
        .put(&tags_key(folder), &tags.encode())
        .and_then(|()| stage_changes(storage, folder, changes))
        .and_then(|()| storage.commit());
    if saved.is_err() {
        storage.rollback();
    }
    saved
}

/// The device goes on with `f` though its marker's tag is not the store's: saves
/// `tags`, with a new writer ID and no base kept (`protocol.md` 4.4, "Writer
/// IDs" 2).
fn goes_on(cx: &mut dyn Context, f: &mut Folder, tags: &Tags) -> Result<(), StorageError> {
    let mut txn = f.index.begin();
    txn.start_afresh(&mut |b: &mut [u8]| cx.fill_random(b));
    let (changes, pending) = txn.finish();
    // What the open left to store goes first: a later commit would put its
    // writer ID back.
    let staged = stage_open(cx, &f.id, f.open_changes.as_ref());
    if let Err(e) = staged.and_then(|_| save_with(cx.storage(), &f.id, tags, &changes)) {
        cx.storage().rollback();
        return Err(e);
    }
    pending.commit();
    f.open_stored();
    f.pending_free.extend(changes.freed);
    f.book.dirty = true;
    Ok(())
}

/// Whether the marker is to get a new tag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Turn {
    #[default]
    No,
    /// Before anything else is asked.
    Now,
    /// Likewise, once the retry timer fires.
    Later,
}

/// What is known of one folder's marker.
#[derive(Default)]
pub(crate) struct Marker {
    /// What the store knows, or a commit that failed may have left there.
    pub(crate) tags: Tags,
    /// The tag the disk last told of.
    pub(crate) found: Option<Tag>,
    /// The folder is there, and familiar.
    familiar: bool,
    pub(crate) turn: Turn,
    /// The change asked for last was asked for before.
    again: bool,
    /// The marker has this tag, and the store failed to note it as the only one.
    unnoted: Option<Tag>,
    /// Something was asked of the disk since the folder was last to be walked
    /// afresh. Else it need not be again: this spares a start its second pass over
    /// every path.
    pub(crate) used: bool,
}

impl Marker {
    pub(crate) const fn familiar(&self) -> bool {
        self.familiar
    }

    /// Whether something waits for the retry timer.
    pub(crate) fn retries(&self) -> bool {
        self.turn == Turn::Later || self.unnoted.is_some()
    }
}

impl Engine {
    /// The disk says how `folder` stands.
    pub(crate) fn folder_stands(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        trouble: Option<Trouble>,
        tag: Option<Tag>,
    ) {
        let waits = self.waiting.contains_key(&folder);
        if !waits && !self.folders.contains_key(&folder) {
            return;
        }
        let pending = self.local.pending(folder);
        let was_gone = pending.gone();
        let same = pending.marker.found == tag;
        let before = core::mem::replace(&mut pending.trouble, trouble);
        pending.marker.found = tag;
        if let Some(before) = before.filter(|_| before != trouble) {
            self.issues.clear(folder, IssueKind::DiskTrouble(before));
        }
        if !waits {
            // One that waits for its key is judged when it opens.
            self.judge(folder);
            let pending = self.local.pending(folder);
            let gone = pending.gone();
            let strange = tag.is_some_and(|tag| !pending.marker.tags.names(tag));
            let afresh = !gone && pending.marker.used && (was_gone || strange && !same);
            if let Some(f) = self.folders.get_mut(&folder) {
                if !gone {
                    // The drive is there, and may be in use.
                    f.disk.used = true;
                } else if core::mem::take(&mut f.disk.used) {
                    self.doubt_entries(cx, folder);
                }
            }
            let pending = self.local.pending(folder);
            pending.doubt_temp();
            if trouble.is_none() {
                pending.due.append(&mut pending.stuck);
            }
            if afresh {
                self.walk_all(folder);
            }
        }
        if let Some(trouble) = trouble {
            self.raise_local(folder, IssueKind::DiskTrouble(trouble));
        }
    }

    /// `folder` opened, and the store knows it by `tags`: whether it is there and
    /// familiar, by what the disk told of it before.
    pub(crate) fn opened(&mut self, folder: FolderId, tags: Tags) -> bool {
        self.local.pending(folder).marker.tags = tags;
        self.judge(folder);
        !self.local.pending(folder).gone()
    }

    /// Judges whether `folder` is familiar (module documentation).
    fn judge(&mut self, folder: FolderId) {
        // Of a store that could not be read nothing is known, and an issue says
        // so.
        let Some(f) = self.folders.get(&folder).filter(|f| f.usable()) else {
            self.local.pending(folder).marker.familiar = false;
            return;
        };
        let nothing_kept = f.index.live_bases_beneath("").next().is_none();
        let pending = self.local.pending(folder);
        let there = !pending.trouble.is_some_and(Trouble::closes);
        let Some(found) = pending.marker.found.filter(|_| there) else {
            pending.marker.familiar = false;
            return;
        };
        let known = found != Tag::default() && pending.marker.tags.names(found);
        let familiar = nothing_kept || known;
        pending.marker.familiar = familiar;
        if familiar {
            self.issues.clear(folder, IssueKind::Unfamiliar);
        } else {
            self.raise_local(folder, IssueKind::Unfamiliar);
        }
    }

    /// Gives `folder`'s marker a new tag, or goes on with giving it the last one
    /// (module documentation).
    pub(crate) fn mark(&mut self, cx: &mut dyn Context, folder: FolderId) {
        let marker = &mut self.local.pending(folder).marker;
        marker.turn = Turn::Later;
        let mut afresh = false;
        let Some(found) = marker.found else {
            // Nothing is asked of a folder before the disk told of it.
            self.counters.bug();
            return;
        };
        let (old, new, again) = match marker.tags {
            Tags {
                tag: Some(old),
                next: Some(new),
            } if marker.tags.names(found) => (old, new, true),
            _ => {
                // Of a folder it goes on with whose tag is another's; one just
                // added, with a store made as it opened, has none yet.
                let f = self.folders.get_mut(&folder);
                let f = f.filter(|f| !(f.made_now && marker.tags == Tags::default()));
                let strange = f.filter(|_| !marker.tags.names(found));
                let mut new = Tag::default();
                cx.fill_random(&mut new.0);
                let tags = Tags {
                    tag: Some(found),
                    next: Some(new),
                };
                let goes_on = strange.map(|f| goes_on(cx, f, &tags));
                afresh = goes_on.is_some();
                let saved = goes_on.unwrap_or_else(|| save(cx.storage(), &folder, &tags));
                if saved.is_err() {
                    bump(&mut self.counters.store_failures);
                    return;
                }
                marker.tags = tags;
                // The store has what the marker had until now.
                marker.unnoted = None;
                (found, new, false)
            }
        };
        marker.again = again;
        marker.turn = Turn::No;
        if afresh {
            self.look_at_unsettled(folder);
        }
        self.request(cx, folder, What::Mark(new), Action::Mark { old, new });
    }

    /// The answer to a [`What::Mark`] that gives the marker the tag `new`.
    pub(crate) fn marked(
        &mut self,
        cx: &mut dyn Context,
        folder: FolderId,
        new: Tag,
        outcome: &Outcome,
    ) {
        let marker = &mut self.local.pending(folder).marker;
        match outcome {
            Outcome::Done(_) => {
                let tags = Tags {
                    tag: Some(new),
                    next: None,
                };
                // Whatever the store holds, the old one is a backup's by now.
                marker.tags = tags;
                if marker.familiar {
                    marker.found = Some(new);
                }
                if save(cx.storage(), &folder, &tags).is_err() {
                    marker.turn = Turn::Later;
                    marker.unnoted = Some(new);
                    bump(&mut self.counters.store_failures);
                    return;
                }
                if marker.again {
                    // It may have had that one for long: a backup has it too.
                    marker.turn = Turn::Now;
                }
                self.issues.clear(folder, IssueKind::MarkerRefused);
                return;
            }
            Outcome::Later(Delay::Gone) => {
                marker.turn = Turn::Later;
                return;
            }
            Outcome::Later(_) | Outcome::Cannot(_) => {}
            _ => self.counters.bug(),
        }
        let marker = &mut self.local.pending(folder).marker;
        if marker.tags.tag == Some(Tag::default()) {
            marker.turn = Turn::Later;
        }
        match outcome {
            Outcome::Later(Delay::Full) => self.raise_local(folder, IssueKind::DiskFull),
            // The disk said so of the whole folder.
            Outcome::Cannot(Refusal::ReadOnly) => {}
            _ => self.raise_local(folder, IssueKind::MarkerRefused),
        }
    }
}

impl Engine {
    /// Notes the tag that each marker got while the store failed. Of a folder that
    /// is no longer familiar too: else the one it was given before, which a backup
    /// has, would be known again after a restart.
    pub(crate) fn note_tags(&mut self, cx: &mut dyn Context) {
        for (folder, pending) in &mut self.local.folders {
            let marker = &mut pending.marker;
            if marker.unnoted.is_none() {
                continue;
            }
            let tags = Tags {
                tag: marker.unnoted,
                next: None,
            };
            if save(cx.storage(), folder, &tags).is_ok() {
                marker.unnoted = None;
            } else {
                bump(&mut self.counters.store_failures);
            }
        }
    }
}

impl Pending {
    /// Nothing can be asked of the folder: it is not there, the disk has not
    /// told of it yet, or it is not familiar.
    pub(crate) const fn gone(&self) -> bool {
        !self.marker.familiar()
    }
}
