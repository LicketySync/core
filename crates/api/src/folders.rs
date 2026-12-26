// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Folders, keys and directories (sections 5 and 7.3), and what a request
//! that needs confirming answers (section 4, "Confirming").

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{ApiError, ErrorCode};
use crate::issues::IssueId;
use crate::limits::MAX_NUMBER;
use crate::secret::Secret;
use crate::settings::{
    ConnectivitySetting, NumberSetting, SettingChange, SettingId, check_changes,
};
use crate::wire::{Types, Unfit, Wire};

/// The number this device gives a folder, which means nothing elsewhere
/// (section 4, "What stays out of URLs").
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FolderRef(u64);

impl FolderRef {
    /// `None` above [`MAX_NUMBER`], which JSON cannot carry exactly.
    #[must_use]
    pub const fn new(number: u64) -> Option<Self> {
        if number > MAX_NUMBER {
            return None;
        }
        Some(Self(number))
    }

    /// The number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for FolderRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Wire for FolderRef {
    fn schema(types: &mut Types) -> Value {
        u64::schema(types)
    }

    fn check(&self) -> Result<(), Unfit> {
        self.0.check()
    }
}

impl KeyForm {
    /// Whether this version shows and reads keys in this form. The words name
    /// no version, so test versions have none (`suites.md` 1.1).
    #[must_use]
    pub const fn is_offered(self) -> bool {
        !matches!(self, Self::Words | Self::Other)
    }
}

words! {
    /// What a folder key allows.
    pub enum Tier {
        /// Changing the files.
        Write = "write",
        /// Reading the files.
        Read = "read",
        /// Storing the files encrypted, without being able to open them.
        Sealed = "sealed",
    }

    /// A folder's state.
    pub enum FolderState {
        /// Everything is here.
        UpToDate = "up-to-date",
        /// Files are on their way.
        Syncing = "syncing",
        /// Looking for changes on this device.
        Checking = "checking",
        /// Paused; `by` says by whom.
        Paused = "paused",
        /// No device with this folder is connected.
        WaitingForPeers = "waiting-for-peers",
        /// A device with this folder is connected; no files sync in this
        /// version yet.
        Connected = "connected",
        /// The key store is locked.
        Locked = "locked",
        /// Something is wrong; `issue` says what.
        Problem = "problem",
    }

    /// Who paused a folder.
    pub enum PausedBy {
        /// The person.
        Person = "person",
        /// An issue.
        Issue = "issue",
    }

    /// The form a key is shown in.
    pub enum KeyForm {
        /// A key string.
        String = "string",
        /// 24 words, for a write key only.
        Words = "words",
        /// A link.
        Link = "link",
    }

    /// Why a directory cannot be chosen.
    pub enum DirectoryRefusal {
        /// It is a link.
        Link = "link",
        /// It is a folder already.
        InUse = "in-use",
        /// It is, holds or lies in the service's own data, or holds the program.
        OwnData = "own-data",
        /// The command line can choose it, a browser cannot.
        NeedsCommandLine = "needs-command-line",
        /// It cannot be opened.
        CannotOpen = "cannot-open",
    }

    /// What confirming a request will do.
    pub enum ConsequenceKind {
        /// The files in the directory become the new folder's.
        FilesShared = "files-shared",
        /// Joining with a write key: the files in the directory are merged
        /// with the folder's.
        FilesMerged = "files-merged",
        /// Joining with a read key: the files in the directory stay this
        /// device's own where they differ.
        FilesKept = "files-kept",
        /// Joining with a sealed key: the files in the directory are left
        /// alone.
        FilesIgnored = "files-ignored",
        /// The folder stops syncing here; its files stay.
        FolderUnlinked = "folder-unlinked",
        /// The setting turns on in a folder.
        SettingTurnsOn = "setting-turns-on",
        /// Held changes go to every other device.
        ChangesSent = "changes-sent",
        /// Held changes are undone and the files come back.
        ChangesUndone = "changes-undone",
    }
}

answers! {
    /// A folder in the list.
    pub struct Folder {
        /// Its number on this device.
        pub r#ref: FolderRef,
        /// Its name on this device.
        pub name: String,
        /// What this device's key allows.
        pub tier: Tier,
        /// Its state.
        pub state: FolderState,
        /// Who paused it.
        pub by: Option<PausedBy>,
        /// The issue behind a pause or a problem.
        pub issue: Option<IssueId>,
        /// The size of its files, in bytes.
        pub size: u64,
        /// The number of its files.
        pub files: u64,
        /// Bytes still to come.
        pub bytes_needed: u64,
        /// Devices connected.
        pub peers_connected: u64,
        /// Files not in sync.
        pub waiting: u64,
        /// Issues that concern it.
        pub issues: u64,
    }

    /// Everything about one folder.
    pub struct FolderDetail {
        /// What the list shows of it.
        pub folder: Folder,
        /// The number a change names.
        pub revision: u64,
        /// Where it is on this device.
        pub path: String,
        /// Its folder ID, the same on every device.
        pub folder_id: String,
        /// Its connectivity switches.
        pub switches: Vec<ConnectivitySetting>,
        /// Its change brake. Missing where nothing is held back yet.
        pub brake: Option<Brake>,
        /// How many days its replaced and deleted files are kept. Missing
        /// where nothing is kept yet.
        pub archive_days: Option<NumberSetting>,
    }

    /// The change brake: holds back deletions and rewrites found on this
    /// device when more than the smaller of `percent` of the folder's files
    /// and `files` come within an hour.
    pub struct Brake {
        /// Whether it is on.
        pub on: bool,
        /// The share of the folder's files, in percent.
        pub percent: u32,
        /// The number of files.
        pub files: u64,
    }

    /// The folder just made or joined.
    pub struct AddedFolder {
        /// Its number on this device.
        pub r#ref: FolderRef,
    }

    /// A key on show.
    pub struct ShownKey {
        /// The key, in the form asked for.
        pub key: Secret,
    }

    /// What a key is. It never holds the key.
    pub struct InspectedKey {
        /// What the key allows.
        pub tier: Tier,
        /// Whether it is a link with addresses in it.
        pub addresses: bool,
        /// The folder, if it is already here.
        pub r#ref: Option<FolderRef>,
        /// What this device's own key of that folder allows.
        pub held: Option<Tier>,
    }

    /// The subdirectories of a directory, or the places to start.
    pub struct Directories {
        /// The directory; missing for the places to start.
        pub path: Option<String>,
        /// The directory that holds it, if there is one.
        pub parent: Option<String>,
        /// What is in it.
        pub entries: Vec<Directory>,
        /// Whether there are more than the service lists.
        pub cut: bool,
    }

    /// A directory to choose.
    pub struct Directory {
        /// Its name.
        pub name: String,
        /// Its path.
        pub path: String,
        /// Why it cannot be chosen, if it cannot.
        pub refused: Option<DirectoryRefusal>,
    }

    /// One thing that confirming a request will do.
    pub struct Consequence {
        /// What.
        pub kind: ConsequenceKind,
        /// The same in words.
        pub message: String,
        /// The folder it does it to.
        pub r#ref: Option<FolderRef>,
        /// The setting it concerns.
        pub setting: Option<SettingId>,
        /// How many files it concerns.
        pub files: Option<u64>,
    }
}

requests! {
    /// Sets the change brake, as [`Brake`] describes it.
    pub struct SetBrake {
        /// Whether it is on.
        pub on: bool,
        /// The share of the folder's files, in percent, at most 100.
        pub percent: u32,
        /// The number of files.
        pub files: u64,
    }

    /// Makes a folder, or joins one.
    pub struct AddFolder {
        /// The directory: an absolute path.
        pub path: String,
        /// The folder's name on this device; the directory's if missing.
        pub name: Option<String>,
        /// Make the directory if it is missing; no if left out.
        pub create: Option<bool>,
        /// To join: a key string, 24 words or a link.
        pub key: Option<Secret>,
        /// The switches that differ from the default.
        pub switches: Option<Vec<SettingChange>>,
        /// The value a `confirm-needed` answer gave.
        pub confirm: Option<String>,
    }

    /// Applies every staged change to a folder at once, or none.
    pub struct ChangeFolder {
        /// The revision the changes were made from.
        pub revision: u64,
        /// Its name on this device.
        pub name: Option<String>,
        /// The switches to change.
        pub switches: Option<Vec<SettingChange>>,
        /// Its change brake, where [`FolderDetail`] has it.
        pub brake: Option<SetBrake>,
        /// How many days its replaced and deleted files are kept, where
        /// [`FolderDetail`] has it.
        pub archive_days: Option<u32>,
    }

    /// Takes a higher key for a folder already here, or says what a key is.
    pub struct KeyInput {
        /// A key string, 24 words or a link.
        pub key: Secret,
    }

    /// Repeats a request that needs confirming.
    #[derive(Default)]
    pub struct Confirm {
        /// The value the `confirm-needed` answer gave.
        pub confirm: Option<String>,
    }

    /// Asks for a key to show.
    pub struct ShowKey {
        /// Which key.
        pub tier: Tier,
        /// In which form.
        pub form: KeyForm,
        /// Whether a link carries this device's addresses; no if left out.
        pub addresses: Option<bool>,
        /// The key store's passphrase, on the private listener only, where
        /// the system cannot ask the person.
        pub passphrase: Option<Secret>,
    }

    /// Asks for the subdirectories of a path.
    #[derive(Default)]
    pub struct ListDirectories {
        /// An absolute path; missing for the places to start.
        pub path: Option<String>,
    }
}

impl ConsequenceKind {
    /// What joining a folder over a directory that holds files does to them.
    #[must_use]
    pub const fn of_joining(tier: Tier) -> Self {
        match tier {
            Tier::Write => Self::FilesMerged,
            Tier::Read => Self::FilesKept,
            Tier::Sealed => Self::FilesIgnored,
            Tier::Other => Self::Other,
        }
    }
}

impl AddFolder {
    /// Checks the values before anything is made.
    ///
    /// # Errors
    ///
    /// `bad-setting`, as [`check_changes`] has it.
    pub fn check_values(&self) -> Result<(), ApiError> {
        check_changes(self.switches.as_deref().unwrap_or_default(), true)
    }
}

impl ChangeFolder {
    /// Checks the values before any applies.
    ///
    /// # Errors
    ///
    /// `bad-setting`: as [`check_changes`] has it, or for a brake above 100
    /// percent.
    pub fn check_values(&self) -> Result<(), ApiError> {
        check_changes(self.switches.as_deref().unwrap_or_default(), true)?;
        if self.brake.as_ref().is_some_and(|brake| brake.percent > 100) {
            return Err(ErrorCode::BadSetting.into());
        }
        Ok(())
    }
}
