// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Where the folders and their keys meet what syncs them.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};

use licketysync_api::folders::FolderRef;
use licketysync_api::issues::IssueCode;
use licketysync_api::peers::Connection;
use licketysync_keys::secret::DeviceSeed;
use licketysync_keys::{FolderKey, Tier};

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
    /// Whether LAN discovery is on for it.
    pub lan: bool,
    /// Whether direct connections are on for it.
    pub direct: bool,
    /// Where its link said to look for the first peer; hints, as untrusted as
    /// the link.
    pub addresses: Vec<String>,
}

/// Every folder to sync, once the key store is open.
pub struct OpenFolders {
    /// What this device proves itself with.
    pub device: DeviceSeed,
    /// What this device calls itself.
    pub name: String,
    /// The folders whose keys are here.
    pub folders: Vec<OpenFolder>,
}

/// A folder a device proved a key to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedFolder {
    /// The folder.
    pub folder: FolderRef,
    /// What the device's key allows, as it reports it.
    pub tier: Tier,
    /// How the device is connected for it; `None` when it is not.
    pub via: Option<Connection>,
}

/// A device that proved a key to at least one folder here since the service
/// started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenDevice {
    /// A number of its own, for the pages of a list.
    pub number: u64,
    /// Its device ID.
    pub device: String,
    /// What it calls itself: untrusted text.
    pub name: Option<String>,
    /// When it was last connected, in milliseconds since 1970.
    pub last_seen: u64,
    /// The folders, at least one.
    pub folders: Vec<SharedFolder>,
}

/// A device whose version of LicketySync cannot talk to this one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateNeeded {
    /// A number of its own, as long as it stands.
    pub number: u64,
    /// The device ID and name of a device that proved a key to a folder here;
    /// `None` for any other.
    pub device: Option<(String, Option<String>)>,
    /// A folder both have.
    pub folder: FolderRef,
    /// How often it was found.
    pub count: u64,
    /// When last, in milliseconds since 1970.
    pub last_seen: u64,
}

/// Something that is wrong with what syncs the folders itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// Its number, as long as it stands; never one of an [`UpdateNeeded`].
    pub number: u64,
    /// What is wrong.
    pub code: IssueCode,
    /// How often it was found.
    pub count: u64,
    /// When last, in milliseconds since 1970.
    pub last_seen: u64,
}

/// What syncs the folders.
pub trait Syncing: Send + Sync + 'static {
    /// These folders, with these keys, are open, and no others. Called with
    /// all of them when the key store opens and after each change to one or to
    /// the device's settings, one call at a time. It must neither wait nor call back.
    fn open(&self, folders: OpenFolders);

    /// The devices seen in the folders. It must neither wait nor call back.
    fn seen(&self) -> Vec<SeenDevice>;

    /// The devices that this one cannot talk to until one is updated. It must
    /// neither wait nor call back.
    fn updates_needed(&self) -> Vec<UpdateNeeded>;

    /// Takes the one of this number off that list; `false` if there is none.
    /// It must neither wait nor call back.
    fn dismiss_update(&self, number: u64) -> bool;

    /// What is wrong now, and tried again by itself. It must neither wait nor
    /// call back.
    fn problems(&self) -> Vec<Problem>;

    /// Tries again now whatever is wrong. The receiver's sender goes once that
    /// is over, whatever came of it; at once if nothing is wrong. It must
    /// neither wait nor call back.
    fn look_again(&self) -> Receiver<()>;
}

/// Folders are kept with their keys, and wait.
#[derive(Clone, Copy, Debug, Default)]
pub struct NotSyncing;

impl Syncing for NotSyncing {
    fn open(&self, _: OpenFolders) {}

    fn seen(&self) -> Vec<SeenDevice> {
        Vec::new()
    }

    fn updates_needed(&self) -> Vec<UpdateNeeded> {
        Vec::new()
    }

    fn dismiss_update(&self, _: u64) -> bool {
        false
    }

    fn problems(&self) -> Vec<Problem> {
        Vec::new()
    }

    fn look_again(&self) -> Receiver<()> {
        channel().1
    }
}
