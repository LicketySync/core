// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Where the folders and their keys meet what syncs them.

use std::path::PathBuf;

use licketysync_api::folders::FolderRef;
use licketysync_keys::FolderKey;
use licketysync_keys::secret::DeviceSeed;

/// A folder to sync.
pub struct OpenFolder {
    /// Its number on this device.
    pub number: FolderRef,
    /// Its directory, without links when it was chosen.
    pub path: PathBuf,
    /// Its key. A read or sealed key may lack the folder's verification key,
    /// which then has to come from a peer (`keys.md` §1.4).
    pub key: FolderKey,
    /// Whether the person paused it.
    pub paused: bool,
    /// Where its link said to look for the first peer; hints, as untrusted as
    /// the link.
    pub addresses: Vec<String>,
}

/// Every folder to sync, once the key store is open.
pub struct OpenFolders {
    /// What this device proves itself with.
    pub device: DeviceSeed,
    /// The folders whose keys are here.
    pub folders: Vec<OpenFolder>,
}

/// What syncs the folders.
pub trait Syncing: Send + Sync + 'static {
    /// These folders, with these keys, are open, and no others. Called with
    /// all of them when the key store opens and after each change to one,
    /// one call at a time. It must neither wait nor call back.
    fn open(&self, folders: OpenFolders);
}

/// Nothing syncs yet: folders are kept with their keys, and wait.
#[derive(Clone, Copy, Debug, Default)]
pub struct NotSyncing;

impl Syncing for NotSyncing {
    fn open(&self, _: OpenFolders) {}
}
