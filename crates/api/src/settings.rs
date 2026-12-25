// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Settings and the first-run setup (section 7.2).

use std::fmt;

use serde_json::{Value, json};

use crate::error::{ApiError, ErrorCode};
use crate::wire::{Types, Unfit, Wire};

words! {
    /// A connectivity setting (`threat-model.md` TM-25).
    pub enum SettingId {
        /// Finding devices on the same network.
        LanDiscovery = "lan-discovery",
        /// Connecting straight to other devices.
        DirectConnections = "direct-connections",
        /// Which devices may help two others connect directly.
        HolePunching = "hole-punching",
        /// Finding devices over the internet (the DHT, as a client).
        InternetDiscovery = "internet-discovery",
        /// Going through public relays.
        PublicRelays = "public-relays",
        /// Connecting through Tor.
        Tor = "tor",
        /// Asking the router to open a port.
        PortMapping = "port-mapping",
        /// Helping other devices connect directly.
        Coordinating = "coordinating",
        /// Carrying strangers' encrypted traffic.
        Relaying = "relaying",
        /// Answering strangers' DHT lookups.
        InternetDirectory = "internet-directory",
        /// Accepting browsers over WebTransport.
        BrowserConnections = "browser-connections",
        /// Accepting browsers over a secure WebSocket.
        BrowserWebSocket = "browser-web-socket",
    }

    /// What can take the place of a settings file that is not used.
    pub enum PutBack {
        /// The last right file.
        LastGood = "last-good",
        /// None: there never was a right one, so the wrong one is only set
        /// aside.
        Nothing = "nothing",
    }

    /// What a connectivity setting does.
    pub enum SettingLevel {
        /// Nothing.
        Off = "off",
        /// What it says.
        On = "on",
        /// Hole punching: helped by peers of a folder this device has.
        FolderPeers = "folder-peers",
        /// Hole punching: helped also by any device connected directly.
        ConnectedDevices = "connected-devices",
        /// Hole punching: helped also by any device this one knows, and by
        /// public relays where they are on.
        KnownDevices = "known-devices",
        /// Coordinating: for the devices of this device's own folders.
        OwnFolders = "own-folders",
        /// Coordinating: for anyone.
        Anyone = "anyone",
    }
}

impl SettingId {
    /// Whether each folder can override it.
    #[must_use]
    pub const fn is_folder_switch(self) -> bool {
        matches!(
            self,
            Self::LanDiscovery
                | Self::DirectConnections
                | Self::HolePunching
                | Self::InternetDiscovery
                | Self::PublicRelays
                | Self::Tor
        )
    }

    /// The levels a person can choose, the most private first.
    #[must_use]
    pub const fn levels(self) -> &'static [SettingLevel] {
        use SettingLevel::{
            Anyone, ConnectedDevices, FolderPeers, KnownDevices, Off, On, OwnFolders,
        };
        match self {
            Self::HolePunching => &[Off, FolderPeers, ConnectedDevices, KnownDevices],
            Self::Coordinating => &[Off, OwnFolders, Anyone],
            Self::Other => &[],
            _ => &[Off, On],
        }
    }

    /// The recommended default on a computer (TM-25, "What it suggests").
    #[must_use]
    pub const fn recommended(self) -> SettingLevel {
        match self {
            Self::LanDiscovery
            | Self::DirectConnections
            | Self::InternetDiscovery
            | Self::PublicRelays
            | Self::PortMapping => SettingLevel::On,
            Self::HolePunching => SettingLevel::KnownDevices,
            Self::Coordinating => SettingLevel::OwnFolders,
            _ => SettingLevel::Off,
        }
    }
}

/// The state of a connectivity setting. It travels as one word: a level,
/// `default` or `unconfirmed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingState {
    /// Not answered yet, which acts as off. [`check_changes`] refuses it.
    Unconfirmed,
    /// Follows the default.
    Default,
    /// What the person chose.
    At(SettingLevel),
}

impl SettingState {
    /// The word it travels as.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unconfirmed => "unconfirmed",
            Self::Default => "default",
            Self::At(level) => level.as_str(),
        }
    }

    /// Reads a word; one this version does not know is `At(Other)`.
    #[must_use]
    pub fn from_word(word: &str) -> Self {
        match word {
            "unconfirmed" => Self::Unconfirmed,
            "default" => Self::Default,
            level => Self::At(SettingLevel::from_word(level)),
        }
    }
}

impl fmt::Display for SettingState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl serde::Serialize for SettingState {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for SettingState {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        crate::wire::read_word(d, Self::from_word)
    }
}

impl Wire for SettingState {
    fn schema(types: &mut Types) -> Value {
        types.named("SettingState", |_| {
            let states = [Self::Unconfirmed, Self::Default];
            let levels = SettingLevel::ALL.iter().map(|level| Self::At(*level));
            let words: Vec<_> = states.into_iter().chain(levels).map(Self::as_str).collect();
            json!({
                "type": "string",
                "description": "The state of a connectivity setting: a level the person chose, \
                    `default`, or `unconfirmed`, which acts as off and which no request can set.",
                "enum": words,
            })
        })
    }

    fn check(&self) -> Result<(), Unfit> {
        match self {
            Self::At(level) => level.check(),
            _ => Ok(()),
        }
    }
}

answers! {
    /// Every setting of the device.
    pub struct Settings {
        /// The number a change names.
        pub revision: u64,
        /// The first-run setup.
        pub setup: Setup,
        /// The connectivity settings this release has.
        pub connectivity: Vec<ConnectivitySetting>,
        /// This device's name, as other devices see it.
        pub device_name: TextSetting,
        /// How many days replaced and deleted files are kept. Missing where
        /// nothing is kept yet.
        pub archive_days: Option<NumberSetting>,
        /// Whether advanced views show.
        pub advanced: SwitchSetting,
        /// The file they are in, as it was when the service last looked.
        /// Missing where there is none.
        pub file: Option<SettingsFile>,
    }

    /// The file that holds the device's settings (`settings-file.md`).
    pub struct SettingsFile {
        /// Where it is.
        pub path: String,
        /// Whether another program keeps it, so that the service only reads
        /// it.
        pub managed: bool,
        /// Why it is not used; missing when it is.
        pub problem: Option<FileProblem>,
        /// What a person or another program changed in it, until somebody has
        /// seen that.
        pub changed: Vec<ChangedSetting>,
    }

    /// Why the settings file is not used. The last right settings stay.
    pub struct FileProblem {
        /// The first line that is wrong, from 1, if it is a line.
        pub line: Option<u64>,
        /// What that line says, cut short, unless it may hold a key.
        pub text: Option<String>,
        /// What is wrong, in words.
        pub message: String,
        /// What to do, in words.
        pub fix: String,
        /// The connectivity settings that are off until the file is right,
        /// whatever was chosen.
        pub off: Vec<SettingId>,
        /// What the service can put in its place; missing when only the
        /// person can mend it.
        pub put_back: Option<PutBack>,
    }

    /// A setting that was changed in the file.
    pub struct ChangedSetting {
        /// Its name there.
        pub name: String,
        /// Its value before.
        pub before: String,
        /// Its value since.
        pub after: String,
    }

    /// The first-run setup.
    pub struct Setup {
        /// Whether it is answered. Until then no folder is made or joined.
        pub answered: bool,
        /// The settings still to ask about.
        pub ask: Vec<SettingId>,
    }

    /// A connectivity setting of the device or a folder.
    pub struct ConnectivitySetting {
        /// Which one.
        pub id: SettingId,
        /// Its state.
        pub state: SettingState,
        /// What `default` stands for.
        pub default: SettingLevel,
        /// What it does now.
        pub effective: SettingLevel,
        /// Whether applying a change interrupts connections.
        pub restarts: bool,
        /// What the settings file says of an unconfirmed one, which counts
        /// only once the person confirms it.
        pub in_file: Option<SettingState>,
    }

    /// A setting that holds text.
    pub struct TextSetting {
        /// Its value.
        pub value: String,
        /// Its default.
        pub default: String,
    }

    /// A setting that holds a number.
    pub struct NumberSetting {
        /// Its value.
        pub value: u32,
        /// Its default.
        pub default: u32,
    }

    /// A setting that is on or off.
    pub struct SwitchSetting {
        /// Its value.
        pub value: bool,
        /// Its default.
        pub default: bool,
    }
}

requests! {
    /// Applies every staged change at once, or none.
    pub struct ChangeSettings {
        /// The revision the changes were made from.
        pub revision: u64,
        /// The connectivity settings to change.
        pub connectivity: Option<Vec<SettingChange>>,
        /// This device's name.
        pub device_name: Option<String>,
        /// How many days replaced and deleted files are kept, where
        /// [`Settings`] has it.
        pub archive_days: Option<u32>,
        /// Whether advanced views show.
        pub advanced: Option<bool>,
    }

    /// Puts something right in the place of a settings file that is not used.
    pub struct PutBackSettings {
        /// Every connectivity setting at `default`, whatever the file says, in
        /// place of the last right settings.
        pub defaults: Option<bool>,
    }

    /// Takes the notice of what was changed in the settings file away.
    pub struct SeenSettings {
        /// The revision the person saw.
        pub revision: u64,
    }

    /// A new state for one connectivity setting.
    pub struct SettingChange {
        /// Which one.
        pub id: SettingId,
        /// Its new state: a level it has, or `default`.
        pub state: SettingState,
    }
}

impl ChangeSettings {
    /// Checks the values before any applies.
    ///
    /// # Errors
    ///
    /// `bad-setting`, as [`check_changes`] has it.
    pub fn check_values(&self) -> Result<(), ApiError> {
        check_changes(self.connectivity.as_deref().unwrap_or_default(), false)
    }
}

/// Checks a list of changes, a folder's switches when `folder` is set: each
/// setting once, at a state a person can choose for it.
///
/// # Errors
///
/// `bad-setting`, naming the first setting that is wrong.
pub fn check_changes(changes: &[SettingChange], folder: bool) -> Result<(), ApiError> {
    for (i, change) in changes.iter().enumerate() {
        let state = match change.state {
            SettingState::Unconfirmed => false,
            SettingState::Default => change.id != SettingId::Other,
            SettingState::At(level) => change.id.levels().contains(&level),
        };
        let twice = changes.iter().take(i).any(|before| before.id == change.id);
        if !state || twice || (folder && !change.id.is_folder_switch()) {
            let mut error = ApiError::new(ErrorCode::BadSetting);
            error.details.setting = Some(change.id);
            return Err(error);
        }
    }
    Ok(())
}

impl Settings {
    /// Why their file is not used, if it is not.
    #[must_use]
    pub fn file_problem(&self) -> Option<&FileProblem> {
        self.file.as_ref()?.problem.as_ref()
    }

    /// Whether another program keeps their file.
    #[must_use]
    pub fn is_managed(&self) -> bool {
        self.file.as_ref().is_some_and(|file| file.managed)
    }
}
