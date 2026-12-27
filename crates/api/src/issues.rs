// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Issues (section 7.5). A code enters [`IssueCode`] with the change that
//! detects the problem, is never reused, and names its Troubleshooting page.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::folders::FolderRef;
use crate::peers::PeerName;
use crate::wire::{Types, Unfit, Wire};

/// The number of an issue on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IssueId(pub u64);

impl fmt::Display for IssueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Wire for IssueId {
    fn schema(types: &mut Types) -> Value {
        u64::schema(types)
    }

    fn check(&self) -> Result<(), Unfit> {
        self.0.check()
    }
}

words! {
    /// What is wrong with the device or a folder.
    pub enum IssueCode {
        /// A path has versions that were changed apart.
        Conflict = "conflict",
        /// The change brake holds changes found on this device.
        ManyChangesHeld = "many-changes-held",
        /// The disk is full.
        DiskFull = "disk-full",
        /// The folder's records cannot be saved.
        RecordsNotSaved = "records-not-saved",
        /// The folder's records cannot be read.
        RecordsUnreadable = "records-unreadable",
        /// The folder's stored records are not this folder's.
        RecordsWrong = "records-wrong",
        /// Some stored records were damaged and dropped.
        RecordsDamaged = "records-damaged",
        /// Stored contents changed on this device's disk.
        StoredFileDamaged = "stored-file-damaged",
        /// A file's contents arrived damaged from the device that wrote it.
        FileDamaged = "file-damaged",
        /// A change that this version cannot use.
        ChangeUnreadable = "change-unreadable",
        /// A device sent something that breaks the rules.
        DeviceMisbehaved = "device-misbehaved",
        /// A device runs a version that cannot talk to this one.
        UpdateNeeded = "update-needed",
        /// This device was restored from a backup, or runs twice.
        DeviceCopied = "device-copied",
        /// Too many folders are open with one device.
        TooManyFolders = "too-many-folders",
        /// The service cannot use the network.
        NetworkFailed = "network-failed",
        /// Every port that a firewall's rules can name is taken.
        PortsTaken = "ports-taken",
        /// Devices nearby cannot be looked for.
        DiscoveryFailed = "discovery-failed",
        /// The folder takes no more changes from this device.
        FolderWornOut = "folder-worn-out",
    }

    /// What a person can do about an issue.
    pub enum Action {
        /// Try again now.
        Retry = "retry",
        /// Send the held changes to the other devices.
        Confirm = "confirm",
        /// Undo the held changes.
        Undo = "undo",
        /// Keep the chosen versions of a conflict.
        Keep = "keep",
        /// Keep every version of a conflict.
        KeepAll = "keep-all",
        /// Take the issue off the list.
        Dismiss = "dismiss",
    }
}

/// How much an issue needs the person, the most first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Urgency {
    /// The folder has stopped or waits for the person: its state is `problem`.
    Stops,
    /// Something else is wrong on this device.
    Here,
    /// Other devices or what they wrote cause it, so they decide how many
    /// there are.
    FromOthers,
    /// There is one for each file.
    EachFile,
}

impl IssueCode {
    /// How much it needs the person.
    #[must_use]
    pub const fn urgency(self) -> Urgency {
        match self {
            Self::ManyChangesHeld
            | Self::DiskFull
            | Self::RecordsNotSaved
            | Self::RecordsUnreadable
            | Self::RecordsWrong
            | Self::FolderWornOut => Urgency::Stops,
            Self::RecordsDamaged
            | Self::StoredFileDamaged
            | Self::DeviceCopied
            | Self::TooManyFolders
            | Self::NetworkFailed
            | Self::PortsTaken
            | Self::DiscoveryFailed
            | Self::Other => Urgency::Here,
            Self::FileDamaged
            | Self::ChangeUnreadable
            | Self::DeviceMisbehaved
            | Self::UpdateNeeded => Urgency::FromOthers,
            Self::Conflict => Urgency::EachFile,
        }
    }
}

answers! {
    /// One problem.
    pub struct Issue {
        /// Its number on this device.
        pub id: IssueId,
        /// What is wrong.
        pub code: IssueCode,
        /// What is wrong, in words.
        pub message: String,
        /// What to do, in words.
        pub fix: String,
        /// Its Troubleshooting page.
        pub page: String,
        /// How often it happened.
        pub count: u64,
        /// When it last happened.
        pub last_seen: u64,
        /// The folder it concerns.
        pub r#ref: Option<FolderRef>,
        /// The path it concerns.
        pub path: Option<String>,
        /// The device it concerns.
        pub peer: Option<PeerName>,
        /// What the person can do.
        pub actions: Vec<Action>,
        /// A conflict's versions.
        pub versions: Option<Vec<ConflictVersion>>,
    }

    /// The issues, in pages or the first few.
    pub struct Issues {
        /// The issues.
        pub items: Vec<Issue>,
        /// What to pass as `after` for the next page; missing on the last and
        /// with `top`.
        pub next: Option<u64>,
        /// How many issues there are in all, listed here or not.
        pub count: u64,
    }

    /// One version of a path in conflict.
    pub struct ConflictVersion {
        /// Its number, which `keep` names.
        pub number: u64,
        /// The device that wrote it.
        pub device: PeerName,
        /// When the file was changed.
        pub time: u64,
        /// Its size, in bytes.
        pub size: u64,
    }
}

requests! {
    /// Runs an action. Each field is for the actions it names.
    #[derive(Default)]
    pub struct RunAction {
        /// `keep`: the versions to keep, the one for the path first.
        pub versions: Option<Vec<u64>>,
        /// `confirm` and `undo`: only these paths; all of them if missing.
        pub paths: Option<Vec<String>>,
        /// `confirm` and `undo`: the value a `confirm-needed` answer gave.
        pub confirm: Option<String>,
    }
}
