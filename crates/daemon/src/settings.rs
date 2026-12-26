// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The device's settings and the first-run setup (`spec/local-api.md` §7.2;
//! TM-25), as every backend keeps them, and the file the device's are in
//! (`spec/settings-file.md`).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::Path;

use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::folders::{
    Brake, ChangeFolder, Consequence, ConsequenceKind, Folder, FolderDetail, FolderRef,
};
use licketysync_api::limits::MAX_ARCHIVE_DAYS;
use licketysync_api::settings::{
    ChangeSettings, ConnectivitySetting, NumberSetting, SettingChange, SettingId, SettingLevel,
    SettingState, Settings, Setup, SwitchSetting, TextSetting, check_changes,
};
use serde::{Deserialize, Serialize};

use crate::service::{Answer, check_revision};

pub(crate) mod file;
pub(crate) mod kept;
mod text;

/// How long replaced and deleted files are kept unless the person says
/// otherwise.
const ARCHIVE_DAYS: u32 = 30;
/// The change brake's threshold unless the person says otherwise: a share of the
/// folder's files in percent, and a number of them.
const BRAKE_PERCENT: u32 = 20;
const BRAKE_FILES: u64 = 1000;
/// The longest name of a device or a folder, in characters.
const MAX_NAME: usize = 64;

/// The settings a release has. It shows no other, and refuses to change one.
#[derive(Clone, Copy, Debug)]
pub struct Has {
    /// The connectivity settings (TM-25).
    pub connectivity: &'static [SettingId],
    /// Whether replaced and deleted files are kept.
    pub archive: bool,
    /// Whether the change brake holds anything back.
    pub brake: bool,
}

impl Has {
    /// Checks that a change is to connectivity settings this release has.
    fn check(&self, changes: Option<&Vec<SettingChange>>) -> Answer<()> {
        let mut changes = changes.into_iter().flatten();
        match changes.find(|change| !self.connectivity.contains(&change.id)) {
            Some(unknown) => {
                let mut error = ApiError::new(ErrorCode::BadSetting);
                error.details.setting = Some(unknown.id);
                Err(error)
            }
            None => Ok(()),
        }
    }

    /// The number of days to keep replaced and deleted files that a change
    /// asks for.
    ///
    /// # Errors
    /// `bad-setting` above ten years, or where nothing is kept.
    fn archive_days(&self, days: u32) -> Answer<u32> {
        if !self.archive || days > MAX_ARCHIVE_DAYS {
            return Err(ErrorCode::BadSetting.into());
        }
        Ok(days)
    }
}

/// The settings as they are kept. What an older release did not write yet is
/// at its default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Book {
    revision: u64,
    /// Once true, for good.
    answered: bool,
    /// What the person chose. A setting that is missing is unconfirmed.
    connectivity: BTreeMap<SettingId, SettingState>,
    /// What `default` stood for when they chose it.
    defaults: BTreeMap<SettingId, SettingLevel>,
    /// `None` is the computer's own name.
    device_name: Option<String>,
    archive_days: u32,
    advanced: bool,
    /// Off whatever was chosen, from a wrong settings file until a right one.
    closed: BTreeSet<SettingId>,
}

/// The file as it was before a person changed it.
#[derive(Clone, Copy, Debug)]
struct Last<'a> {
    /// The last right text.
    saved: &'a str,
    /// The one before, if the save of that may not have reached the disk. A
    /// line that is still like this is no edit.
    before: Option<&'a str>,
}

impl Default for Book {
    fn default() -> Self {
        Self {
            revision: 1,
            answered: false,
            connectivity: BTreeMap::new(),
            defaults: BTreeMap::new(),
            device_name: None,
            archive_days: ARCHIVE_DAYS,
            advanced: false,
            closed: BTreeSet::new(),
        }
    }
}

impl Book {
    /// The settings as the API shows them, those this release has.
    #[must_use]
    pub fn view(&self, has: &Has, computer: &str) -> Settings {
        Settings {
            revision: self.revision,
            setup: Setup {
                answered: self.answered,
                ask: has
                    .connectivity
                    .iter()
                    .copied()
                    .filter(|id| self.state(*id) == SettingState::Unconfirmed)
                    .collect(),
            },
            connectivity: has
                .connectivity
                .iter()
                .map(|id| ConnectivitySetting {
                    id: *id,
                    state: self.state(*id),
                    default: id.recommended(),
                    effective: self.effective(*id),
                    restarts: restarts(*id),
                    in_file: None,
                })
                .collect(),
            device_name: TextSetting {
                value: self.device_name(computer).to_owned(),
                default: computer.to_owned(),
            },
            archive_days: has.archive.then_some(NumberSetting {
                value: self.archive_days,
                default: ARCHIVE_DAYS,
            }),
            advanced: SwitchSetting {
                value: self.advanced,
                default: false,
            },
            file: None,
        }
    }

    /// The book with every connectivity setting at default, which answers the
    /// setup too (TM-25).
    pub(crate) fn recommended(&self, has: &Has) -> Self {
        let mut new = self.clone();
        for id in has.connectivity {
            new.choose(*id, SettingState::Default);
        }
        new.answered = true;
        new.revision += 1;
        new
    }

    /// What each setting that can be in the file is, by its name there; `None`
    /// for a device's name that is the computer's.
    fn values(&self, has: &Has) -> BTreeMap<&'static str, Option<String>> {
        let states = has.connectivity.iter();
        let mut values: BTreeMap<_, _> = states
            .map(|id| (id.as_str(), Some(self.state(*id).as_str().to_owned())))
            .collect();
        values.insert(text::Which::DeviceName.as_str(), self.device_name.clone());
        // The rest as the file has it.
        for entry in self.entries(has) {
            values.insert(entry.name.as_str(), Some(entry.value));
        }
        values
    }

    /// The book with a change applied, wholly or not at all.
    ///
    /// # Errors
    /// `changed-elsewhere` or `bad-setting`.
    pub fn changed(&self, change: &ChangeSettings, has: &Has) -> Answer<Self> {
        check_revision(change.revision, self.revision)?;
        let mut new = self.clone();
        change.check_values()?;
        has.check(change.connectivity.as_ref())?;
        for change in change.connectivity.iter().flatten() {
            new.choose(change.id, change.state);
        }
        if let Some(name) = &change.device_name {
            new.device_name = Some(checked_name(name)?);
        }
        if let Some(days) = change.archive_days {
            new.archive_days = has.archive_days(days)?;
        }
        if let Some(advanced) = change.advanced {
            new.advanced = advanced;
        }
        new.answered |= has
            .connectivity
            .iter()
            .all(|id| new.state(*id) != SettingState::Unconfirmed);
        new.revision += 1;
        Ok(new)
    }

    fn choose(&mut self, id: SettingId, state: SettingState) {
        self.connectivity.insert(id, state);
        self.defaults.insert(id, id.recommended());
    }

    /// Makes a setting at default unconfirmed where this release's default
    /// allows more than the one the person confirmed (TM-25).
    fn check_defaults(&mut self) {
        let defaults = &self.defaults;
        self.connectivity.retain(|id, state| {
            let confirmed = defaults.get(id).and_then(|level| rank(*id, *level));
            *state != SettingState::Default
                || confirmed.is_some_and(|confirmed| rank(*id, id.recommended()) <= Some(confirmed))
        });
    }

    /// Makes what a wrong file closed unconfirmed, where no right file can
    /// open it again.
    fn doubt_closed(&mut self) {
        let closed = std::mem::take(&mut self.closed);
        let known = self.connectivity.len();
        self.connectivity.retain(|id, _| !closed.contains(id));
        if self.connectivity.len() != known {
            self.revision += 1;
        }
    }

    /// The book after the person changed the file from `last` to `new`, which
    /// holds `values`. A connectivity setting is answered only by a line that
    /// changed, and only once the setup is. A file whose lines may be somebody
    /// else's answers nothing: one from before the setup, and one without a
    /// `last`, which is new to this data directory or was open to others. Where
    /// it differs from what the person chose here, the setting is unconfirmed.
    fn taken(&self, last: Option<Last>, new: &str, values: text::Values, has: &Has) -> Self {
        let mut book = self.clone();
        let new = text::said(new);
        let saved = last.map(|last| text::said(last.saved));
        let before = last.and_then(|last| last.before).map(text::said);
        for id in has.connectivity {
            match values.connectivity.get(id) {
                None => {
                    book.connectivity.remove(id);
                }
                Some(state) => {
                    let line = new.get(id);
                    let is_in = |old: &Option<BTreeMap<_, _>>| {
                        old.as_ref().is_some_and(|old| old.get(id) == line)
                    };
                    if is_in(&saved) || self.connectivity.get(id) == Some(state) {
                        // As it was, unconfirmed too.
                    } else if self.answered && saved.is_some() && !is_in(&before) {
                        book.choose(*id, *state);
                    } else {
                        book.connectivity.remove(id);
                    }
                }
            }
        }
        book.device_name = values.device_name;
        book.advanced = values.advanced.unwrap_or_default();
        if has.archive {
            book.archive_days = values.archive_days.unwrap_or(ARCHIVE_DAYS);
        }
        if book != *self {
            book.revision += 1;
        }
        book
    }

    /// The book under a new number, when clients show something else of it.
    fn renumber(&mut self) {
        self.revision += 1;
    }

    /// What the file says of these settings: those a release has and the
    /// person has chosen.
    fn entries(&self, has: &Has) -> Vec<text::Entry> {
        let connectivity = has.connectivity.iter().filter_map(|id| {
            let state = self.connectivity.get(id)?;
            let name = text::Which::Connectivity(*id);
            Some((name, state.as_str().to_owned(), false))
        });
        let device_name = self.device_name.clone();
        let device_name = device_name.map(|value| (text::Which::DeviceName, value, false));
        let archive = has.archive.then(|| {
            let days = self.archive_days;
            (
                text::Which::ArchiveDays,
                days.to_string(),
                days == ARCHIVE_DAYS,
            )
        });
        let advanced = if self.advanced { "on" } else { "off" }.to_owned();
        let advanced = (text::Which::Advanced, advanced, !self.advanced);
        connectivity
            .chain(device_name)
            .chain(archive)
            .chain([advanced])
            .map(|(name, value, default)| text::Entry {
                name,
                value,
                default,
            })
            .collect()
    }

    /// The number a change names.
    pub(crate) const fn revision(&self) -> u64 {
        self.revision
    }

    /// Whether the first-run setup is answered.
    #[must_use]
    pub const fn is_answered(&self) -> bool {
        self.answered
    }

    /// Refuses to make or join a folder before the setup is answered.
    ///
    /// # Errors
    /// `setup-unanswered`.
    pub fn check_answered(&self) -> Answer<()> {
        if self.answered {
            Ok(())
        } else {
            Err(ErrorCode::SetupUnanswered.into())
        }
    }

    /// This device's name, on a computer of that name.
    #[must_use]
    pub fn device_name<'a>(&'a self, computer: &'a str) -> &'a str {
        self.device_name.as_deref().unwrap_or(computer)
    }

    fn state(&self, id: SettingId) -> SettingState {
        let state = self.connectivity.get(&id).copied();
        state.unwrap_or(SettingState::Unconfirmed)
    }

    /// What a wrong settings file turned off, until it is right.
    pub(crate) fn closed(&self) -> impl Iterator<Item = SettingId> {
        self.closed.iter().copied()
    }

    /// What a connectivity setting does now; nothing while it is unconfirmed.
    #[must_use]
    pub fn effective(&self, id: SettingId) -> SettingLevel {
        if self.closed.contains(&id) {
            return SettingLevel::Off;
        }
        level(self.state(id), id.recommended())
    }
}

/// How much a level allows, the most private first.
fn rank(id: SettingId, level: SettingLevel) -> Option<usize> {
    id.levels().iter().position(|known| *known == level)
}

fn level(state: SettingState, default: SettingLevel) -> SettingLevel {
    match state {
        // A level this version does not know could allow more than it says.
        SettingState::Unconfirmed | SettingState::At(SettingLevel::Other) => SettingLevel::Off,
        SettingState::Default => default,
        SettingState::At(level) => level,
    }
}

/// Whether applying a setting interrupts connections: all but finding devices
/// on the internet, which makes none by itself. Without LAN discovery, a
/// folder without direct connections loses those it has.
const fn restarts(id: SettingId) -> bool {
    !matches!(id, SettingId::InternetDiscovery)
}

/// What a person can change of a folder, as every backend keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FolderBook {
    /// Its name on this device, if the person typed one.
    pub name: Option<String>,
    /// Whether the person paused it.
    pub paused: bool,
    revision: u64,
    /// The switches that are not at default.
    switches: BTreeMap<SettingId, SettingState>,
    brake: Brake,
    /// `None` is the device's setting.
    archive_days: Option<u32>,
}

impl Default for FolderBook {
    fn default() -> Self {
        Self {
            name: None,
            paused: false,
            revision: 1,
            switches: BTreeMap::new(),
            brake: Brake {
                on: true,
                percent: BRAKE_PERCENT,
                files: BRAKE_FILES,
            },
            archive_days: None,
        }
    }
}

impl FolderBook {
    /// A new folder's, with the name the person typed, if any, and the
    /// switches they changed from default.
    ///
    /// # Errors
    /// `bad-setting`.
    pub fn new(
        name: Option<&str>,
        switches: Option<&Vec<SettingChange>>,
        has: &Has,
    ) -> Answer<Self> {
        has.check(switches)?;
        let mut book = Self {
            name: name.map(checked_name).transpose()?,
            ..Self::default()
        };
        let switches = switches.map(Vec::as_slice).unwrap_or_default();
        check_changes(switches, true)?;
        book.set_switches(switches);
        Ok(book)
    }

    /// The folder's name on this device: the one the person typed, else that
    /// of its directory.
    #[must_use]
    pub fn shown_name(&self, path: &Path) -> String {
        self.name.clone().unwrap_or_else(|| name_of(path))
    }

    fn set_switches(&mut self, changes: &[SettingChange]) {
        for change in changes {
            if change.state == SettingState::Default {
                self.switches.remove(&change.id);
            } else {
                self.switches.insert(change.id, change.state);
            }
        }
    }

    /// The book with a change applied, wholly or not at all.
    ///
    /// # Errors
    /// `changed-elsewhere` or `bad-setting`.
    pub fn changed(&self, change: &ChangeFolder, has: &Has) -> Answer<Self> {
        check_revision(change.revision, self.revision)?;
        change.check_values()?;
        has.check(change.switches.as_ref())?;
        let mut new = self.clone();
        if let Some(name) = &change.name {
            new.name = Some(checked_name(name)?);
        }
        new.set_switches(change.switches.as_deref().unwrap_or_default());
        if let Some(brake) = &change.brake {
            if !has.brake {
                return Err(ErrorCode::BadSetting.into());
            }
            new.brake = Brake {
                on: brake.on,
                percent: brake.percent,
                files: brake.files,
            };
        }
        if let Some(days) = change.archive_days {
            new.archive_days = Some(has.archive_days(days)?);
        }
        new.revision += 1;
        Ok(new)
    }

    /// Everything the API shows of the folder, `folder` being what its list
    /// does.
    #[must_use]
    pub fn detail(
        &self,
        folder: Folder,
        path: String,
        folder_id: String,
        device: &Book,
        has: &Has,
    ) -> FolderDetail {
        FolderDetail {
            folder,
            revision: self.revision,
            path,
            folder_id,
            switches: self.switches(device, has),
            brake: has.brake.then(|| self.brake.clone()),
            archive_days: has.archive.then(|| NumberSetting {
                value: self.archive_days.unwrap_or(device.archive_days),
                default: device.archive_days,
            }),
        }
    }

    /// The switches as the API shows them: a folder's default is the device's
    /// setting.
    fn switches(&self, device: &Book, has: &Has) -> Vec<ConnectivitySetting> {
        has.connectivity
            .iter()
            .filter(|id| id.is_folder_switch())
            .map(|id| {
                let state = self.switches.get(id).copied();
                let state = state.unwrap_or(SettingState::Default);
                let default = device.effective(*id);
                ConnectivitySetting {
                    id: *id,
                    state,
                    default,
                    effective: level(state, default),
                    restarts: restarts(*id),
                    in_file: None,
                }
            })
            .collect()
    }

    /// Whether one of the folder's switches is on, by itself or as the
    /// device's setting.
    #[must_use]
    pub fn is_on(&self, id: SettingId, device: &Book) -> bool {
        let state = self.switches.get(&id).copied();
        level(state.unwrap_or(SettingState::Default), device.effective(id)) != SettingLevel::Off
    }

    /// Sets one switch to default (`POST /settings/{setting}/apply-to-folders`).
    /// `false` when it was there already.
    pub fn reset_switch(&mut self, id: SettingId) -> bool {
        let changed = self.switches.remove(&id).is_some();
        if changed {
            self.revision += 1;
        }
        changed
    }
}

/// What setting a switch to default in every folder does: a consequence for
/// each folder where it turns on. Each folder comes with its name.
#[must_use]
pub fn turns_on<'a>(
    device: &Book,
    id: SettingId,
    folders: impl IntoIterator<Item = (FolderRef, String, &'a FolderBook)>,
) -> Vec<Consequence> {
    let new = device.effective(id);
    folders
        .into_iter()
        .filter(|(_, _, folder)| {
            let state = folder.switches.get(&id).copied();
            let now = level(state.unwrap_or(SettingState::Default), new);
            rank(id, new) > rank(id, now)
        })
        .map(|(number, name, _)| Consequence {
            kind: ConsequenceKind::SettingTurnsOn,
            message: format!("This turns on for \"{name}\"."),
            r#ref: Some(number),
            setting: Some(id),
            files: None,
        })
        .collect()
}

/// What unlinking a folder does; `files` is how many it has, where that is
/// known.
#[must_use]
pub fn unlinks(number: FolderRef, name: &str, files: Option<u64>) -> Vec<Consequence> {
    vec![Consequence {
        kind: ConsequenceKind::FolderUnlinked,
        message: format!("\"{name}\" stops syncing on this device. Its files stay."),
        r#ref: Some(number),
        setting: None,
        files,
    }]
}

/// A directory's name as a folder's, made to fit where it does not.
fn name_of(path: &Path) -> String {
    let fit = |name: &OsStr| {
        let name = name.to_string_lossy();
        let letters = name.chars().filter(|letter| !letter.is_control());
        let name: String = letters.take(MAX_NAME).collect();
        name.trim().to_owned()
    };
    let name = path.file_name().map(fit).unwrap_or_default();
    if name.is_empty() {
        fit(path.as_os_str())
    } else {
        name
    }
}

/// A name for a device or a folder, without the spaces around it.
///
/// # Errors
/// `bad-setting` when it is empty, longer than 64 characters or holds a
/// control character.
fn checked_name(name: &str) -> Answer<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(ErrorCode::BadSetting.into());
    }
    Ok(name.to_owned())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use licketysync_api::folders::{Brake, ChangeFolder};
    use serde_json::json;

    use super::*;

    const ALL: Has = Has {
        connectivity: SettingId::ALL,
        archive: true,
        brake: true,
    };

    fn change(change: &serde_json::Value) -> ChangeFolder {
        // As a request comes: from text.
        serde_json::from_str(&change.to_string()).unwrap()
    }

    fn code<T: std::fmt::Debug>(answer: Answer<T>) -> ErrorCode {
        answer.unwrap_err().code
    }

    #[test]
    fn a_name_is_one_line_of_at_most_64_characters() {
        assert_eq!(checked_name("  Photos ").unwrap(), "Photos");
        assert!(checked_name(&"ä".repeat(64)).is_ok());
        for name in ["", "   ", "two\nlines", &"a".repeat(65)] {
            assert_eq!(code(checked_name(name)), ErrorCode::BadSetting, "{name:?}");
        }
    }

    #[test]
    fn the_name_of_a_directory_is_the_folders_until_one_is_typed() {
        let long = "x".repeat(100);
        let mut book = FolderBook::new(None, None, &ALL).unwrap();
        for (path, name) in [
            ("/home/me/Photos", "Photos"),
            ("/home/me/two\nlines ", "twolines"),
            ("/home/me/ ", "/home/me/"),
            ("/", "/"),
            (long.as_str(), &long[..MAX_NAME]),
        ] {
            assert_eq!(book.shown_name(Path::new(path)), name);
        }
        book.name = Some("Holiday".to_owned());
        assert_eq!(book.shown_name(Path::new("/home/me/Photos")), "Holiday");
    }

    #[test]
    fn a_folders_change_applies_wholly_or_not_at_all() {
        let book = FolderBook::new(Some("Photos"), None, &ALL).unwrap();
        let brake = |percent| json!({ "on": false, "percent": percent, "files": 5 });
        let good = change(&json!({
            "revision": 1, "name": "Pictures", "brake": brake(100), "archive_days": 3650,
        }));
        let new = book.changed(&good, &ALL).unwrap();
        assert_eq!((new.name.as_deref(), new.revision), (Some("Pictures"), 2));
        assert_eq!(new.archive_days, Some(3650));
        assert_eq!(
            new.brake,
            Brake {
                on: false,
                percent: 100,
                files: 5
            }
        );
        assert_eq!(code(new.changed(&good, &ALL)), ErrorCode::ChangedElsewhere);
        for bad in [
            json!({ "revision": 1, "brake": brake(101) }),
            json!({ "revision": 1, "archive_days": 3651 }),
            json!({ "revision": 1, "name": "" }),
        ] {
            assert_eq!(
                code(book.changed(&change(&bad), &ALL)),
                ErrorCode::BadSetting
            );
        }
    }

    #[test]
    fn a_new_folder_has_the_change_brake_on() {
        let brake = FolderBook::default().brake;
        assert!(brake.on);
        assert_eq!(brake.percent, 20);
        assert_eq!(brake.files, 1000);
    }

    #[test]
    fn tm_25_a_stored_level_this_version_does_not_know_is_off() {
        let id = SettingId::HolePunching;
        let unknown = json!({ "hole-punching": "folder-peers" });
        let book = json!({ "connectivity": unknown });
        let book: Book = serde_json::from_str(&book.to_string()).unwrap();
        assert_eq!(book.effective(id), SettingLevel::Off);
        let folder = json!({ "switches": unknown });
        let folder: FolderBook = serde_json::from_str(&folder.to_string()).unwrap();
        let on = json!({ "connectivity": { "hole-punching": "on" } });
        let on: Book = serde_json::from_str(&on.to_string()).unwrap();
        assert_eq!(on.effective(id), SettingLevel::On);
        assert!(!folder.is_on(id, &on));
    }

    #[test]
    fn a_switch_turns_on_only_where_it_is_off() {
        let id = SettingId::HolePunching;
        let folder = |state: &str| {
            let switch = json!([{ "id": "hole-punching", "state": state }]);
            let switch = serde_json::from_str(&switch.to_string()).unwrap();
            FolderBook::new(None, Some(&switch), &ALL).unwrap()
        };
        let folders = ["off", "on", "default"].map(folder);
        let turned_on = |device: &str| {
            let book = json!({ "connectivity": { "hole-punching": device } });
            let book: Book = serde_json::from_str(&book.to_string()).unwrap();
            let numbers = (1..).filter_map(FolderRef::new);
            let named = numbers
                .zip(&folders)
                .map(|(n, book)| (n, String::new(), book));
            let what = turns_on(&book, id, named);
            what.iter()
                .filter_map(|what| what.r#ref.map(FolderRef::get))
                .collect::<Vec<_>>()
        };
        assert_eq!(turned_on("off"), [] as [u64; 0]);
        assert_eq!(turned_on("on"), [1]);
    }
}
