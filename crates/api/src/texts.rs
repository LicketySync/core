// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The words people read, so that the GUI and the command line say the same.
//! The words of an error are beside its code, in [`crate::error`].

use crate::error::KeyProblem;
use crate::folders::{ConsequenceKind, DirectoryRefusal, FolderState, Tier};
use crate::issues::{
    Action, Issue, IssueCode, LargeChange, PutBackCounts, PutBackState, TakenFile,
};
use crate::peers::{Connection, HeldBy, Reason};
use crate::service::{KeyStoreLock, KeyStoreState, SignInState, UpdateState};
use crate::settings::{
    ChangedSetting, FileProblem, PutBack, SettingId, SettingLevel, SettingState,
};

/// The question the first-run setup asks.
pub const SETUP_QUESTION: &str = "Turn on the recommended ways to find and reach your devices?";

/// What "yes" to [`SETUP_QUESTION`] never does (TM-25).
pub const SETUP_PROMISE: &str = "Nothing here shows anyone your files, their names or your \
    keys. With the recommended settings, your device never carries strangers' files. Until you \
    answer, none of these is used.";

/// What the setup and the About page say of a test version: one before 1.0, or
/// one with a suffix, such as 1.0.0-rc.1. `packaging/release.py` marks the same
/// versions, in the same words.
#[must_use]
pub fn test_version_warning(version: &str) -> Option<&'static str> {
    (version.starts_with("0.") || version.contains('-'))
        .then_some("This is an early test version. Use it only for folders that are backed up.")
}

/// Said where a person would think that files sync, until they do.
pub const NO_SYNC_YET: &str = "No files sync in this version yet.";

/// The setting `device_name`.
pub const DEVICE_NAME: &str = "This device's name";

/// The setting `archive_days`, of the device and of a folder; a number of days
/// follows.
pub const ARCHIVE_NAME: &str = "Keep replaced and deleted files for";

/// What 0 days mean, wherever [`ARCHIVE_NAME`] is offered (TM-35).
pub const ARCHIVE_OFF: &str = "With 0 days this device keeps no replaced or deleted files from \
    then on. If no other device keeps them either, an accidental mass deletion cannot be undone.";

/// The setting `advanced`.
pub const ADVANCED_NAME: &str = "Show advanced details";

/// The folder setting `tell_large_changes`.
pub const LARGE_CHANGES_NAME: &str = "Tell me when many files are deleted or changed at once";

/// What [`LARGE_CHANGES_NAME`] does not change.
pub const LARGE_CHANGES_HINT: &str = "Nothing is held back, and what can be kept is kept either \
    way. Without this, a large change is listed but not brought to your attention.";

/// The button that puts back what [`Action::PutBack`] left alone, since it
/// changed again.
pub const PUT_BACK_ANYWAY: &str = "Put back those that changed again too";

/// What [`PUT_BACK_ANYWAY`] does to those files.
pub const PUT_BACK_ANYWAY_NOTE: &str = "If you put those back too, their newer versions are \
    replaced. They go to the archive, if it is on.";

/// Said of an issue that was dismissed and is still listed.
pub const DISMISSED_NOTE: &str = "This asks nothing of you. It stays listed so that you can come \
    back to it.";

/// Said once files are to be put back, which takes its time.
pub const PUTTING_BACK: &str = "LicketySync puts the files back. The issue says how far it is.";

/// A number with its thousands apart: "12,345".
#[must_use]
pub fn number(n: u64) -> String {
    let digits = n.to_string();
    let mut text = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

/// "1 file", "1,200 files".
#[must_use]
pub fn count(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", number(n), if n == 1 { one } else { many })
}

/// What to do about [`IssueCode::ManyFilesChanged`] with a key of `tier`:
/// only a write key can put files back.
#[must_use]
pub const fn many_files_fix(tier: Tier) -> &'static str {
    if matches!(tier, Tier::Write) {
        IssueCode::ManyFilesChanged.fix()
    } else {
        "If that was meant, all is well. If not, first stop the program that did it, or disconnect \
         the computer it runs on. Then put the files back on a device that can change files."
    }
}

impl LargeChange {
    /// What happened, in words.
    #[must_use]
    pub fn message(&self) -> String {
        let were = |n| count(n, "file was", "files were");
        let what = match (self.deleted, self.changed) {
            (deleted, 0) => format!("{} deleted", were(deleted)),
            (0, changed) => format!("{} changed", were(changed)),
            (deleted, changed) => {
                format!("{} deleted and {} changed", were(deleted), number(changed))
            }
        };
        let place = match (self.here, self.elsewhere) {
            (true, true) => " on this device and on others",
            (true, false) => " on this device",
            (false, true) => " on other devices",
            (false, false) => "",
        };
        let away = if self.away {
            " Some of that came after this device had been away."
        } else {
            ""
        };
        format!("{what}{place}.{away}")
    }

    /// When it began, in words: `ago` is how long ago.
    #[must_use]
    pub fn when(&self, ago: &str) -> String {
        let still = if self.ongoing {
            ", and still going on"
        } else {
            ""
        };
        format!("Began {ago}{still}.")
    }

    /// Whether the files can come back from this device, and for how long:
    /// `now` is in milliseconds since 1970.
    #[must_use]
    pub fn keeps(&self, now: u64) -> String {
        const DAY: u64 = 24 * 60 * 60 * 1000;
        let days = self.kept_until.saturating_sub(now).div_ceil(DAY).max(1);
        let days = count(days, "more day", "more days");
        if self.kept == 0 {
            format!(
                "This device keeps none of these files, only the list, for {days}. They can come \
                 back only from another device that kept them."
            )
        } else if self.kept >= self.files() {
            format!("This device keeps the files as they were before for {days}.")
        } else {
            format!(
                "This device keeps {} of these {} as they were before for {days}. The others can \
                 come back only from another device that kept them.",
                number(self.kept),
                count(self.files(), "file", "files")
            )
        }
    }
}

impl TakenFile {
    /// What happened to it, in words.
    #[must_use]
    pub const fn what(&self) -> &'static str {
        match (self.deleted, self.kept) {
            (true, true) => "Deleted",
            (false, true) => "Changed",
            (true, false) => "Deleted, and not kept on this device",
            (false, false) => "Changed, and not kept on this device",
        }
    }
}

impl Issue {
    /// How many large changes it is about beyond those it lists, in words.
    /// Those of a `sealed` folder have no list of files.
    #[must_use]
    pub fn older_changes(&self, sealed: bool) -> Option<String> {
        let listed = self.changes.as_ref()?;
        let oldest = listed.iter().map(|change| change.number).min()?;
        let more = self.count.saturating_sub(listed.len() as u64);
        if more == 0 {
            return None;
        }
        let more = count(more, "older large change is", "older large changes are");
        let files = if sealed {
            String::new()
        } else {
            format!(
                " \"licketysync issues files {} --change NUMBER\" lists the files of one.",
                self.id
            )
        };
        Some(format!(
            "{more} not shown, with numbers below {oldest}.{files}"
        ))
    }
}

impl PutBackCounts {
    /// How far it has come, in words; empty when there is nothing to say.
    #[must_use]
    pub fn words(&self) -> String {
        let mut parts = Vec::new();
        for (n, one, many) in [
            (self.back, "file was put back", "files were put back"),
            (
                self.waiting,
                "file is still to come",
                "files are still to come",
            ),
            (
                self.changed_since,
                "file changed again since and was left alone",
                "files changed again since and were left alone",
            ),
            (
                self.stuck,
                "file could not be put back (the list of files says why)",
                "files could not be put back (the list of files says why)",
            ),
        ] {
            if n != 0 {
                parts.push(count(n, one, many));
            }
        }
        if parts.is_empty() {
            return String::new();
        }
        let waits = if self.waiting == 0 {
            ""
        } else {
            " Files come back while the folder is not paused, from this device or from one \
             that is connected."
        };
        format!("{}.{waits}", parts.join(", "))
    }
}

impl PutBackState {
    /// Where putting the file back stands, in words.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Waiting => "On its way back, or waiting for a device that kept it",
            Self::Back => "Was put back",
            Self::ChangedSince => "Changed again since, so it was left alone",
            Self::Conflict => "Has a conflict: choose which versions to keep first",
            Self::Blocked => "Something else is in its place: move that away first",
            Self::NotHere => "This device has no copy of it",
            Self::Failed => "Could not be written",
            Self::Other => "Other",
        }
    }
}

/// What happens to the versions that [`Action::Keep`] leaves out, in a folder
/// that keeps replaced files for `archive_days`, or has no archive.
#[must_use]
pub const fn keep_note(archive_days: Option<u32>) -> &'static str {
    if matches!(archive_days, None | Some(0)) {
        "This folder keeps no replaced files, so the versions you do not keep are deleted and \
         cannot be brought back."
    } else {
        "The versions you do not keep go to the archive, so you can still get them back."
    }
}

/// How to keep out someone who has a folder's key, and what that does not do
/// (TM-42, `keys.md` section 7.4).
pub const KEEP_OUT: &str = "A key cannot be taken back. To keep someone out from now on, move \
    everyone else to a new folder. First pause the folder, and bring back from the archive what \
    that person changed or deleted. Then unlink the folder on every device that stays, add one \
    copy as a new folder and share its new key with the others. A device that still uses the old \
    key keeps syncing with that person. Devices with the sealed key store the new folder from \
    scratch, and their old copy goes only when you unlink it there. The other person keeps the \
    old folder, its key and every file they already have.";

/// Shown for a folder that is a `problem` without an issue (section 7.3).
pub const KEY_GONE: &str = "This folder's key is no longer on this device, so the folder cannot \
    sync. Its files are still there. To bring it back, join the folder again with its key.";

/// Shown with a write key's 24 words, after its [`Tier::key_warning`] (TM-39).
pub const WORDS_WARNING: &str = "These 24 words look like the recovery phrase of a \
    cryptocurrency wallet, but they are the write key of this one folder. Keep them just as \
    secret, and type them nowhere but in LicketySync.";

/// Shown beside the button that copies a key (section 5).
pub const CLIPBOARD_WARNING: &str = "Other programs on this device can read what you copy. \
    Paste the key where it belongs, then copy something else.";

/// What a connectivity setting is, in words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingText {
    /// Its name.
    pub name: &'static str,
    /// What turning it on gives.
    pub gives: &'static str,
    /// What turning it on shows, and to whom (`threat-model.md` section 5).
    pub shows: &'static str,
}

impl SettingId {
    /// The setting in words.
    #[must_use]
    pub const fn text(self) -> SettingText {
        let (name, gives, shows) = match self {
            Self::LanDiscovery => (
                "Find devices on my network",
                "Your devices find each other by themselves at home or at work, and sync at \
                 full speed.",
                "Everyone on the same network can see that this device runs LicketySync and \
                 roughly how many folders it has, but not which, unless they were ever given a \
                 key to one.",
            ),
            Self::DirectConnections => (
                "Connect directly",
                "Your devices send files straight to each other, the fastest way there is.",
                "The devices you connect to see your internet address. Anyone who can reach \
                 this device can see that LicketySync runs here and roughly how many folders it \
                 has, and can recognise this device again later.",
            ),
            Self::HolePunching => (
                "Connect through home routers",
                "Most home routers block connections from outside. Two devices behind such routers \
                 can still get through when both call at the same moment, which is called hole \
                 punching. The first time can take a quarter of an hour or more, and some routers \
                 never allow it. It also needs \"Connect directly\" and \"Find devices over the \
                 internet\".",
                "Anyone who was ever given a key to a folder can see your internet address and \
                 roughly when this device is online. They can also make it send a few packets to \
                 public addresses they choose, and whoever is there sees your internet address \
                 too.",
            ),
            Self::InternetDiscovery => (
                "Find devices over the internet",
                "Your devices find each other wherever they are, through the public directory \
                 that BitTorrent uses too.",
                "Strangers' computers in that directory see your internet address and codes \
                 that change every day. Anyone who was ever given a key to a folder can work \
                 out its codes and see which addresses have it.",
            ),
            Self::PortMapping => (
                "Let my router open a door",
                "LicketySync asks your router to let your other devices in, so that more of \
                 them can connect directly.",
                "Anyone on the internet who finds the door can see that LicketySync runs here \
                 and roughly how many folders it has, and can recognise this device again \
                 later. Without a key they see no folder and no file. Your router, and others \
                 on your network, see the request.",
            ),
            Self::InternetDirectory => (
                "Be part of the internet directory",
                "This device answers other people's searches in the public directory, which \
                 helps to keep it running.",
                "Strangers see your internet address and ask this device questions at any time.",
            ),
            Self::BrowserWebSocket => (
                "Let devices connect as web traffic",
                "Some hotels and companies let only web traffic through. A device on such \
                 a network can then still connect to this one.",
                "Anyone who can reach this device can see that LicketySync runs here and \
                 roughly how many folders it has, and can recognise this device again later. \
                 With a certificate for a name of your own, that name becomes public.",
            ),
            Self::Other => (
                "A newer setting",
                "This version does not know this setting.",
                "Update LicketySync to see what it does.",
            ),
        };
        SettingText { name, gives, shows }
    }
}

impl FileProblem {
    /// What it does to the settings until the file is right.
    #[must_use]
    pub fn effect(&self) -> String {
        let names: Vec<_> = self
            .off
            .iter()
            .map(|id| format!("\"{}\"", id.text().name))
            .collect();
        match names.split_last() {
            None => "Until this is fixed, your settings stay as they were.".to_owned(),
            Some((last, rest)) => {
                let (names, are) = if rest.is_empty() {
                    (last.clone(), "is")
                } else {
                    (format!("{} and {last}", rest.join(", ")), "are")
                };
                format!(
                    "Until this is fixed, {names} {are} off, and your other settings stay as \
                     they were."
                )
            }
        }
    }
}

/// Said beside [`PutBack::LastGood`] while something is off.
pub const OPENS_AGAIN: &str = "The last good settings can turn on again what is off now.";

impl FileProblem {
    /// Whether putting the last good settings back can turn on what is off.
    #[must_use]
    pub fn opens_again(&self) -> bool {
        self.put_back == Some(PutBack::LastGood) && !self.off.is_empty()
    }
}

impl PutBack {
    /// What the button says that does it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::LastGood => "Put the last good settings back",
            Self::Nothing | Self::Other => "Set this file aside",
        }
    }
}

impl ChangedSetting {
    /// The change in words, such as "Connect directly: was Off, now On". A value
    /// may be another program's text.
    #[must_use]
    pub fn words(&self) -> String {
        let (name, connects) = match self.name.as_str() {
            "device-name" => (DEVICE_NAME, false),
            "archive-days" => (ARCHIVE_NAME, false),
            "advanced" => (ADVANCED_NAME, false),
            id => (SettingId::from_word(id).text().name, true),
        };
        let value = |word: &str| {
            if connects {
                SettingState::from_word(word).label().to_owned()
            } else {
                word.to_owned()
            }
        };
        format!(
            "{name}: was {}, now {}",
            value(&self.before),
            value(&self.after)
        )
    }
}

/// Said of a file that is managed.
pub const ONLY_READ: &str =
    "LicketySync only reads that file, because it is a link or cannot be written.";

/// Said above the list of [`ChangedSetting`]s.
pub const CHANGED_OUTSIDE: &str = "Settings were changed outside LicketySync, in their file:";

impl UpdateState {
    /// The state in words, with what to do.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ready => "An update is ready. LicketySync uses it once it has started again.",
            Self::Reopen | Self::Other => {
                "An update is ready. Stop LicketySync and open it again to use it."
            }
            Self::Failed => {
                "An update could not be started, so LicketySync goes on as the version before. \
                 Install it again."
            }
        }
    }
}

/// The switch for the start at sign-in.
pub const SIGN_IN_NAME: &str = "Start when you sign in";

/// The last question of the first-run setup.
pub const SIGN_IN_QUESTION: &str = "Start LicketySync when you sign in?";

/// What the setup says at its end.
pub const KEEPS_WORKING: &str = "LicketySync keeps working when you close this page. To open it \
    again, choose LicketySync in your apps, or type \"licketysync open\" in a terminal.";

/// Said when nothing starts the service at sign-in.
pub const ONLY_WHEN_OPENED: &str =
    "After you restart the computer, it starts again only when you open it.";

impl SignInState {
    /// The state in words.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::On => "On",
            Self::Off => "Off",
            Self::OffInSystem => "Turned off in this computer's own settings",
            Self::AnotherCopy => "Something else starts: another copy, or another data folder",
            Self::Unavailable => "This computer has nothing that could start it",
            Self::Other => "Not known",
        }
    }
}

/// Said before a restart when a passphrase opens the key store.
pub const UNLOCK_AFTERWARDS: &str = "Afterwards your folder keys are locked: open a terminal and \
                                     type \"licketysync unlock\".";

impl SettingState {
    /// The state of a device's setting in words. Show what `default` stands
    /// for beside it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unconfirmed => "Off until you choose",
            Self::Default => "Recommended",
            Self::At(level) => level.label(),
        }
    }

    /// The same of a folder's setting, whose default is the device's.
    #[must_use]
    pub const fn folder_label(self) -> &'static str {
        match self {
            Self::Default => "As on this device",
            state => state.label(),
        }
    }
}

impl SettingLevel {
    /// The level in words.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::On => "On",
            Self::Other => "Other",
        }
    }
}

impl KeyStoreState {
    /// The key store's state in words.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Open => "Your folder keys are ready",
            Self::Locked => "Your folder keys are locked: unlock them first",
            Self::Missing => "There is no safe place for folder keys yet: set a passphrase",
            Self::Other => "Other",
        }
    }
}

impl KeyStoreLock {
    /// What opens the key store, in words.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Keyring => "This computer's keyring opens them",
            Self::Passphrase => "Your passphrase opens them",
            Self::Other => "Other",
        }
    }
}

impl Tier {
    /// The key's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Write => "Write key",
            Self::Read => "Read key",
            Self::Sealed => "Sealed key",
            Self::Other => "Other key",
        }
    }
    /// What the key allows, in words.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Write => "Can change files",
            Self::Read => "Can read files",
            Self::Sealed => "Stores encrypted files that it cannot open",
            Self::Other => "Other",
        }
    }

    /// What to say wherever such a key is shown (TM-39, TM-42).
    #[must_use]
    pub const fn key_warning(self) -> &'static str {
        match self {
            Self::Write => {
                "This key gives full control of the folder: whoever has it can read, change and \
                 delete everything in it. Once given, it cannot be taken back."
            }
            Self::Read => {
                "Whoever has this key can read everything in the folder, now and later. Once \
                 given, it cannot be taken back."
            }
            Self::Sealed => {
                "Whoever has this key stores the folder's files encrypted. They see how many \
                 there are, how big they are, when they change and the names of the devices, but \
                 cannot open the files or read their names. Once given, it cannot be taken back."
            }
            Self::Other => "Once given, a key cannot be taken back.",
        }
    }
}

impl FolderState {
    /// The state in words.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::UpToDate => "Up to date",
            Self::Syncing => "Syncing",
            Self::Checking => "Looking for changes",
            Self::Paused => "Paused",
            Self::WaitingForPeers => "Waiting for another device",
            Self::Connected => "Connected, but files do not sync yet",
            Self::Locked => "Locked: needs your passphrase",
            Self::Problem => "Needs your attention",
            Self::Other => "Other",
        }
    }
}

impl DirectoryRefusal {
    /// Why the directory cannot be chosen, in words.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Link => "This is a link to another place",
            Self::InUse => "Is in a folder already, or holds one",
            Self::OwnData => "LicketySync keeps its own files here",
            Self::NeedsCommandLine => "Can only be added from the command line",
            Self::CannotOpen => "Cannot be opened",
            Self::Other => "Cannot be chosen",
        }
    }
}

impl ConsequenceKind {
    /// What will happen, in words.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::FilesShared => {
                "The files already in this place become part of the folder and go to everyone \
                 you share it with."
            }
            Self::FilesMerged => {
                "The files already in this place are combined with the folder's and go to \
                 everyone who has it. Where a file differs, both versions are kept."
            }
            Self::FilesKept => {
                "Files already in this place that match the folder's are not downloaded again. \
                 The others are not overwritten, and nothing already here goes to anyone."
            }
            Self::FilesIgnored => {
                "This device will store the folder's files encrypted and cannot open them. The \
                 files already in this place do not become part of it and go to no one."
            }
            Self::FolderUnlinked => {
                "The folder stops syncing on this device. Its files stay where they are, and \
                 the replaced and deleted files LicketySync kept stay too. This device forgets \
                 the folder's key: to add the folder again you need the key, so save it first \
                 or have it on another device."
            }
            Self::SettingTurnsOn => "This turns on for the folder.",
            Self::KeptDeleted => {
                "This device deletes what it kept from before that change, for good. After that, \
                 only another device that kept the files can bring them back. The files in the \
                 folder now stay as they are."
            }
            Self::PutBackEnds => {
                "Some of these files are still on their way back. Those will come back only if \
                 another device has them."
            }
            Self::NewerReplaced => {
                "Files that changed again since are replaced by how they were before. The archive \
                 is off, so this device keeps nothing of their newer versions."
            }
            Self::Other => {
                "This does something this version does not know. Update LicketySync first."
            }
        }
    }
}

impl KeyProblem {
    /// Why the key was refused, in words.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Malformed => "Part of the key is missing or changed.",
            Self::NeedsNewerRelease => "This key needs a newer release of LicketySync.",
            Self::TestVersion => "Another test version of LicketySync made this key.",
            Self::WordCount => "A write key has 24 words.",
            Self::UnknownWord => "One of the words is not a word such a key can have.",
            Self::WordChecksum => {
                "The words do not belong together: one of them is wrong, or they are out of order."
            }
            Self::WrongLink => "This link is not one of LicketySync's.",
            Self::Other => "This version does not know what is wrong with it.",
        }
    }

    /// What to do, in words.
    #[must_use]
    pub const fn fix(self) -> &'static str {
        match self {
            Self::Malformed => "Copy the whole key again from the device that has the folder.",
            Self::NeedsNewerRelease | Self::Other => "Update LicketySync, then try again.",
            Self::TestVersion => {
                "Install the same version on both devices, then share the folder again: its old \
                 keys no longer work."
            }
            Self::WordCount => "Check that you typed all 24 words, with a space between them.",
            Self::UnknownWord => "Check the spelling of the words.",
            Self::WordChecksum => "Compare the words and their order with the ones you wrote down.",
            Self::WrongLink => "Ask for the link again, or for the key itself.",
        }
    }
}

impl Connection {
    /// How the device is connected, in words.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Lan => "On the same network",
            Self::Direct => "Directly over the internet",
            Self::Other => "Other",
        }
    }
}

impl Reason {
    /// Why the file is not in sync, in words.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotScanned => "Not looked at yet",
            Self::NoPeerHasIt => "No connected device has it",
            Self::Queued => "Waiting its turn",
            Self::Slow => "On its way",
            Self::Held => "On hold",
            Self::PeerCannotTake => "The other device cannot take it now",
            Self::CannotWrite => "Cannot be saved on this device",
            Self::CannotRead => "This device cannot read what was sent about it",
            Self::Other => "Other",
        }
    }
}

impl HeldBy {
    /// What holds the file, in words.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SelectiveSync => "You chose not to keep it on this device",
            Self::IgnoreRule => "It is on the ignore list",
            Self::Schedule => "The schedule says to wait",
            Self::Pause => "The folder is paused",
            Self::Other => "Other",
        }
    }
}

impl Action {
    /// The action's button.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Retry => "Try again now",
            Self::PutBack => "Put them back",
            Self::DeleteKept => "Delete the kept files",
            Self::Keep => "Keep the chosen versions",
            Self::KeepAll => "Keep all versions",
            Self::Dismiss => "Got it",
            Self::Other => "Other",
        }
    }
}

/// `name` as a message quotes it: no quotation mark of its own, nor a few `'`
/// in a row, which look like one, ends the quotation, after which the rest
/// would read as the program's words. Every run of marks is one `'`, whatever
/// invisible characters it holds.
#[must_use]
pub fn in_quotes(name: &str) -> String {
    let is_mark = |c| {
        matches!(c, '"' | '\'' | '`' | '\u{ab}' | '\u{b4}' | '\u{bb}' | '\u{2b9}'..='\u{2bc}'
            | '\u{2ee}' | '\u{5f3}' | '\u{5f4}' | '\u{2018}'..='\u{201f}' | '\u{2032}'..='\u{2037}'
            | '\u{301d}'..='\u{301f}' | '\u{ff02}' | '\u{ff07}')
    };
    // Unicode's Default_Ignorable_Code_Point, and the line separators.
    let is_invisible = |c| {
        matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}'
            | '\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
    };
    let mut quoted = String::with_capacity(name.len());
    let mut in_run = false;
    for c in name.chars() {
        if !is_mark(c) {
            quoted.push(c);
            in_run &= is_invisible(c);
        } else if !in_run {
            quoted.push('\'');
            in_run = true;
        }
    }
    quoted
}

/// What a look for issues leaves out, as long as no files sync.
pub const FOLDERS_NOT_CHECKED: &str = "LicketySync cannot check your folders for problems yet, only \
                                       its network and its settings file.";

/// The message of [`IssueCode::UpdateNeeded`] about the device that calls
/// itself `name`, or about one that is not known.
#[must_use]
pub fn update_needed(name: Option<&str>) -> String {
    let name = name.map(in_quotes).filter(|name| !name.trim().is_empty());
    let other = name.map_or_else(
        || "a device nearby".to_owned(),
        |name| format!("\"{name}\""),
    );
    format!("This device and {other} run versions of LicketySync that cannot talk to each other.")
}

impl IssueCode {
    /// What is wrong, in words.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Conflict => "This file was changed in two places at once.",
            Self::ManyFilesChanged => {
                "Many or all of the files in this folder were deleted or changed at once."
            }
            Self::DiskFull => "The disk is full, so this folder is paused.",
            Self::RecordsNotSaved => {
                "LicketySync could not save its notes about this folder, so the folder is paused."
            }
            Self::RecordsUnreadable => "LicketySync could not read its notes about this folder.",
            Self::RecordsWrong => "The notes LicketySync found do not belong to this folder.",
            Self::RecordsDamaged => {
                "Some of LicketySync's notes about this folder were damaged and were left out."
            }
            Self::StoredFileDamaged => {
                "Part of a file was damaged on this device's disk. LicketySync gets it again \
                 from another device."
            }
            Self::FileDamaged => "A file was already damaged when another device shared it.",
            Self::ChangeUnreadable => "This version of LicketySync cannot use a change to a file.",
            Self::DeviceMisbehaved => {
                "Another device sent something that makes no sense, so LicketySync closed the \
                 connection."
            }
            Self::UpdateNeeded => {
                "This device and another one run versions of LicketySync that cannot talk to \
                 each other."
            }
            Self::DeviceCopied => {
                "This device seems to have been restored from a backup, or to be running twice."
            }
            Self::TooManyFolders => {
                "This folder may not sync with one of your devices, because the two share very \
                 many folders."
            }
            Self::NetworkFailed => {
                "LicketySync cannot use the network, so this device and your other devices do not \
                 find each other."
            }
            Self::PortsTaken => {
                "Other programs use all the network ports that LicketySync normally uses (17962 and \
                 17964 to 17967), so a firewall may keep your other devices from reaching this one."
            }
            Self::DiscoveryFailed => {
                "LicketySync cannot look for devices on your network, so this device and your \
                 other devices may not find each other."
            }
            Self::FolderWornOut => "This device can send no more changes to this folder.",
            Self::Other => "Something is wrong that this version does not know.",
        }
    }

    /// What to do, in words.
    #[must_use]
    pub const fn fix(self) -> &'static str {
        match self {
            Self::Conflict => "On a device that can change files, choose which versions to keep.",
            Self::ManyFilesChanged => {
                "If that was meant, all is well. If not, first stop the program that did it, or \
                 disconnect the computer it runs on. Then put the files back."
            }
            Self::DiskFull => "Free some space. The folder then goes on by itself.",
            Self::RecordsNotSaved => {
                "Check that the disk works and is not write-protected. LicketySync keeps trying."
            }
            Self::RecordsUnreadable => {
                "Restart LicketySync. If that does not help, unlink the folder and add it \
                 again. Your files stay, but this device forgets the folder's key, so save the \
                 key first or have it on another device."
            }
            Self::RecordsWrong => {
                "Unlink the folder and add it again. Your files stay, but this device forgets \
                 the folder's key, so save the key first or have it on another device."
            }
            Self::RecordsDamaged => {
                "Nothing now: LicketySync gets them again from your other devices. If it \
                 happens again, check the disk."
            }
            Self::StoredFileDamaged => {
                "Nothing now. If it happens again, check the disk: it may be failing."
            }
            Self::FileDamaged => "Save the file again on the device where it was last changed.",
            Self::ChangeUnreadable => {
                "Update LicketySync on all your devices. If it stays, save the file again on a \
                 device that can change files."
            }
            Self::DeviceMisbehaved => {
                "Update LicketySync on both devices. If you do not know the device, you can \
                 ignore this."
            }
            Self::UpdateNeeded => "Update LicketySync on both, the way you installed it.",
            Self::DeviceCopied => {
                "If you restored a backup, all is well. If you copied this device's disk to \
                 another computer, stop LicketySync on one of them."
            }
            Self::TooManyFolders => {
                "Unlink folders you no longer need, or put several into one folder."
            }
            Self::NetworkFailed => {
                "Nothing now: LicketySync keeps trying. If this stays, restart this device. The \
                 log of the service says what went wrong."
            }
            Self::PortsTaken => {
                "Close a program that uses one of these ports. LicketySync then takes the port \
                 within five minutes, or at once when you try again."
            }
            Self::DiscoveryFailed => {
                "Nothing now: LicketySync keeps trying. If this stays, look whether a firewall or \
                 a VPN on this device blocks your own network. The log of the service says what \
                 went wrong."
            }
            Self::FolderWornOut => {
                "Unlink the folder, which keeps its files, then add the same place as a new \
                 folder and share its new key."
            }
            Self::Other => "Update LicketySync to learn more.",
        }
    }

    /// Its Troubleshooting page.
    #[must_use]
    pub const fn page(self) -> &'static str {
        self.as_str()
    }
}
