// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Issues (section 7.5). A code enters [`IssueCode`] with the change that
//! detects the problem, is never reused, and names its Troubleshooting page.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{ApiError, ErrorCode};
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
        /// Many of a folder's files were deleted or changed within an hour.
        ManyFilesChanged = "many-files-changed",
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
        /// Put back what a large change took.
        PutBack = "put-back",
        /// Delete for good what this device keeps of a large change.
        DeleteKept = "delete-kept",
        /// Keep the chosen versions of a conflict.
        Keep = "keep",
        /// Keep every version of a conflict.
        KeepAll = "keep-all",
        /// The person has seen it: take the issue off the list, or end the
        /// notice of the large changes.
        Dismiss = "dismiss",
    }

    /// Where putting a file back stands.
    pub enum PutBackState {
        /// Still to be done, or waiting for a device that has its contents.
        Waiting = "waiting",
        /// It was put back. It may have changed again after that.
        Back = "back",
        /// It changed again since, so it was left alone.
        ChangedSince = "changed-since",
        /// It has a conflict, which comes first.
        Conflict = "conflict",
        /// Something is in its place.
        Blocked = "blocked",
        /// This device does not have its contents.
        NotHere = "not-here",
        /// It could not be written.
        Failed = "failed",
    }
}

/// How much an issue needs the person, the most first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Urgency {
    /// The folder has stopped or waits for the person: its state is `problem`.
    Stops,
    /// Many files went at once. It stops nothing, but the days to put them
    /// back are counted.
    FilesGone,
    /// Something else is wrong on this device.
    Here,
    /// Other devices or what they wrote cause it, so they decide how many
    /// there are.
    FromOthers,
    /// The person has seen it, and it is only kept to go back to.
    Dismissed,
    /// There is one for each file.
    EachFile,
}

impl IssueCode {
    /// How much it needs the person.
    #[must_use]
    pub const fn urgency(self) -> Urgency {
        match self {
            Self::ManyFilesChanged => Urgency::FilesGone,
            Self::DiskFull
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

impl Issue {
    /// How much it needs the person.
    #[must_use]
    pub fn urgency(&self) -> Urgency {
        if self.dismissed == Some(true) {
            Urgency::Dismissed
        } else {
            self.code.urgency()
        }
    }
}

impl LargeChange {
    /// How many files it took.
    #[must_use]
    pub const fn files(&self) -> u64 {
        self.deleted.saturating_add(self.changed)
    }

    /// Whether it is over and every file was put back, so that it asks nothing
    /// more. While it goes on they may be spoiled again, which it does not
    /// count.
    #[must_use]
    pub fn is_back(&self) -> bool {
        let back = self.put_back.as_ref().map_or(0, |counts| counts.back);
        !self.ongoing && back != 0 && back >= self.files()
    }
}

impl RunAction {
    /// Checks that it has what `action` needs and nothing that `action` would
    /// pass over: `delete-kept` with `paths`, say, deletes more than was asked.
    ///
    /// # Errors
    ///
    /// `bad-request`.
    pub fn check(&self, action: Action) -> Result<(), ApiError> {
        let puts_back = action == Action::PutBack;
        let of_change = puts_back || action == Action::DeleteKept;
        let wrong = (self.versions.is_some() && action != Action::Keep)
            || (self.change.is_some() && !of_change && action != Action::Dismiss)
            || (self.change.is_none() && of_change)
            || self.paths.as_ref().is_some_and(Vec::is_empty)
            || (!puts_back && (self.paths.is_some() || self.anyway.is_some()));
        if wrong {
            return Err(ErrorCode::BadRequest.into());
        }
        Ok(())
    }
}

impl Issues {
    /// How many of all the issues the person has not dismissed.
    #[must_use]
    pub fn open(&self) -> u64 {
        self.count.saturating_sub(self.dismissed.unwrap_or(0))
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
        /// How often it happened; for [`IssueCode::ManyFilesChanged`], how
        /// many large changes there are.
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
        /// The newest of a folder's large changes, at most
        /// [`FIRST_ENTRIES`](crate::limits::FIRST_ENTRIES), the newest first.
        pub changes: Option<Vec<LargeChange>>,
        /// Whether the person has dismissed it, and it stays listed all the
        /// same; missing when not.
        pub dismissed: Option<bool>,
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
        /// How many of them the person has dismissed; missing for none.
        pub dismissed: Option<u64>,
    }

    /// Many files of a folder deleted or changed within an hour
    /// (`protocol.md` section 4.7 item 9).
    pub struct LargeChange {
        /// Its number in the folder, which its actions name.
        pub number: u64,
        /// When it began.
        pub began: u64,
        /// Whether it still goes on.
        pub ongoing: bool,
        /// How many files it deleted.
        pub deleted: u64,
        /// How many files it changed.
        pub changed: u64,
        /// Whether some of it was done on this device.
        pub here: bool,
        /// Whether some of it was done on other devices.
        pub elsewhere: bool,
        /// Whether some of that came after this device had been away.
        pub away: bool,
        /// Until when what it took is listed, and kept where it is.
        pub kept_until: u64,
        /// How many of the files this device keeps as they were.
        pub kept: u64,
        /// How far putting its files back has come, once that was asked for.
        pub put_back: Option<PutBackCounts>,
        /// What the person can do about it.
        pub actions: Vec<Action>,
    }

    /// How many files of a large change stand where, of those to be put back.
    pub struct PutBackCounts {
        /// Put back. They may have changed again after that.
        pub back: u64,
        /// Still to be done.
        pub waiting: u64,
        /// Left alone, since they changed again.
        pub changed_since: u64,
        /// Left alone for another reason, which the list of files gives.
        pub stuck: u64,
    }

    /// The files that a large change took, in pages or the first few.
    pub struct TakenFiles {
        /// The files.
        pub items: Vec<TakenFile>,
        /// What to pass as `after` for the next page; missing on the last and
        /// with `top`.
        pub next: Option<u64>,
        /// How many files there are in all, listed here or not.
        pub count: u64,
    }

    /// A file that a large change took, as it was before.
    pub struct TakenFile {
        /// Its path in the folder.
        pub path: String,
        /// Whether it was deleted in the end; if not, it was changed.
        pub deleted: bool,
        /// When it was last changed before that.
        pub time: u64,
        /// Its size then, in bytes.
        pub size: u64,
        /// Whether this device keeps it as it was.
        pub kept: bool,
        /// Where putting it back stands, once that was asked for.
        pub put_back: Option<PutBackState>,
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
        /// `put-back` and `delete-kept`: the number of the large change.
        /// `dismiss`: the newest one the person has seen; all if missing.
        pub change: Option<u64>,
        /// `put-back`: only these paths; all that the change took if missing.
        pub paths: Option<Vec<String>>,
        /// `put-back`: also over files that changed again since, of a whole
        /// change only those listed as such; no if left out.
        pub anyway: Option<bool>,
        /// `delete-kept` and `put-back`: the value a `confirm-needed` answer gave.
        pub confirm: Option<String>,
    }
}
