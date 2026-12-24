// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the network is to do: this device's keys, and the folders with what
//! each allows.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use licketysync_api::folders::FolderRef;
use licketysync_keys::device::{DeviceKey, DeviceKeyError, Libp2pIdentity};
use licketysync_keys::secret::DeviceSeed;
use licketysync_keys::sig::Signing;
use licketysync_keys::{FolderId, Tier};
use licketysync_protocol::limits::MAX_DEVICE_NAME_BYTES;
use licketysync_protocol::proof::FolderCredential;

use crate::syncing::OpenFolders;

/// This device's keys. `Debug` shows neither.
#[derive(Debug)]
pub(super) struct Device {
    /// What it proves itself with.
    pub(super) key: DeviceKey,
    /// What it is on the network.
    pub(super) identity: Libp2pIdentity,
}

impl Device {
    fn from_seed(seed: &DeviceSeed) -> Result<Self, DeviceKeyError> {
        Ok(Self {
            key: DeviceKey::from_device_seed(seed, Signing::Hedged)?,
            identity: Libp2pIdentity::from_device_seed(seed),
        })
    }
}

/// Everything the network follows. Empty until the key store is open, and
/// once the service stops.
#[derive(Debug, Default)]
pub(super) struct Wanted {
    pub(super) device: Option<Arc<Device>>,
    /// What this device calls itself, as the protocol allows it.
    pub(super) name: String,
    /// Every folder here.
    pub(super) folders: BTreeMap<FolderId, FolderRef>,
    /// The folders to announce: LAN discovery is on, they are not paused, and
    /// this device can prove its key.
    pub(super) announced: BTreeSet<FolderId>,
    /// What may open on a connection whose peer's address is on-link, and on
    /// any other direct one.
    on_link: Vec<FolderCredential>,
    off_link: Vec<FolderCredential>,
    /// Whether the service stops: nothing is wanted any more.
    pub(super) stopped: bool,
}

impl Wanted {
    /// What these folders ask for. `before` keeps the device's keys if they
    /// are the same.
    pub(super) fn new(open: OpenFolders, before: &Self) -> Result<Self, DeviceKeyError> {
        let identity = Libp2pIdentity::from_device_seed(&open.device).public_key();
        let same = before.device.as_ref();
        let same = same.filter(|device| device.identity.public_key() == identity);
        let device = match same {
            Some(device) => device.clone(),
            None => Arc::new(Device::from_seed(&open.device)?),
        };
        let mut wanted = Self {
            device: Some(device),
            name: protocol_name(&open.name),
            ..Self::default()
        };
        for folder in open.folders {
            let id = folder.key.folder_id();
            wanted.folders.insert(id, folder.number);
            if folder.paused {
                continue;
            }
            // A key without the folder's verification key can prove nothing
            // yet (`keys.md` §1.4).
            if (folder.lan || folder.direct)
                && let Some(credential) = FolderCredential::new(&folder.key)
            {
                wanted.on_link.push(credential);
                if folder.lan {
                    wanted.announced.insert(id);
                }
            }
            if folder.direct
                && let Some(credential) = FolderCredential::new(&folder.key)
            {
                wanted.off_link.push(credential);
            }
        }
        Ok(wanted)
    }

    /// What a stopping service wants.
    pub(super) fn stopped() -> Self {
        Self {
            stopped: true,
            ..Self::default()
        }
    }

    /// The keys to the folders that may open on a direct connection, whose
    /// peer's address is on-link or not (`protocol.md` §3.7, "Which folders
    /// open").
    pub(super) fn allowed(&self, on_link: bool) -> &[FolderCredential] {
        if on_link {
            &self.on_link
        } else {
            &self.off_link
        }
    }

    /// The tier of this device's key to a folder that may open there.
    pub(super) fn tier(&self, folder: &FolderId, on_link: bool) -> Option<Tier> {
        let mut allowed = self.allowed(on_link).iter();
        let found = allowed.find(|credential| credential.folder_id() == *folder);
        found.map(FolderCredential::tier)
    }

    /// Whether `device` is still this device.
    pub(super) fn is_device(&self, device: &Arc<Device>) -> bool {
        self.device
            .as_ref()
            .is_some_and(|now| Arc::ptr_eq(now, device))
    }
}

/// `name` as the protocol allows it: no control character, and cut to fit.
fn protocol_name(name: &str) -> String {
    let mut fits = String::new();
    for letter in name.chars().filter(|letter| !letter.is_control()) {
        if fits.len() + letter.len_utf8() > MAX_DEVICE_NAME_BYTES {
            break;
        }
        fits.push(letter);
    }
    fits
}
