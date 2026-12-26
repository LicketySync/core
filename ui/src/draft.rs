// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Staged changes (`local-api.md` 7.2): what the person changed on a settings
//! screen and has not applied. The service never sees them before Apply.

use std::collections::BTreeMap;

use licketysync_api::folders::{Brake, ChangeFolder, FolderDetail, SetBrake};
use licketysync_api::settings::{
    ChangeSettings, ConnectivitySetting, SettingChange, SettingId, SettingState, Settings,
};

/// Staged states of connectivity settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Switches(BTreeMap<SettingId, SettingState>);

impl Switches {
    /// Stages `state` for the setting, or takes the change back when that is
    /// what it has.
    pub fn set(&mut self, now: &ConnectivitySetting, state: SettingState) {
        if state == now.state {
            self.0.remove(&now.id);
        } else {
            self.0.insert(now.id, state);
        }
    }

    /// The state the screen shows.
    #[must_use]
    pub fn state(&self, now: &ConnectivitySetting) -> SettingState {
        self.0.get(&now.id).copied().unwrap_or(now.state)
    }

    /// Whether it is changed.
    #[must_use]
    pub fn has(&self, id: SettingId) -> bool {
        self.0.contains_key(&id)
    }

    /// The changes as a request carries them; `None` when there are none.
    #[must_use]
    pub fn changes(&self) -> Option<Vec<SettingChange>> {
        let changes = self
            .0
            .iter()
            .map(|(&id, &state)| SettingChange { id, state });
        (!self.0.is_empty()).then(|| changes.collect())
    }

    /// Takes back what was `sent` and is applied now, and what is as it is
    /// `now` anyway.
    fn settle(&mut self, sent: &Self, now: &[ConnectivitySetting]) {
        self.0.retain(|id, state| sent.0.get(id) != Some(state));
        self.tidy(now);
    }

    /// Takes back what is as it is `now` anyway.
    fn tidy(&mut self, now: &[ConnectivitySetting]) {
        self.0
            .retain(|id, state| !now.iter().any(|s| s.id == *id && s.state == *state));
    }

    fn restarts(&self, settings: &[ConnectivitySetting]) -> bool {
        settings.iter().any(|s| s.restarts && self.has(s.id))
    }
}

/// What a settings screen shows as it is now: the device's, or a folder's.
pub trait Screen {
    /// What only this screen has.
    type Own: Clone + PartialEq;
    /// The revision.
    fn revision(&self) -> u64;
    /// The device's or the folder's name.
    fn name(&self) -> &str;
    /// How long the archive keeps files, where there is one.
    fn archive_days(&self) -> Option<u32>;
    /// The connectivity settings.
    fn switches(&self) -> &[ConnectivitySetting];
    /// What only this screen has.
    fn own(&self) -> &Self::Own;
}

/// The device's settings, whose own is whether advanced details show.
impl Screen for Settings {
    type Own = bool;
    fn revision(&self) -> u64 {
        self.revision
    }
    fn name(&self) -> &str {
        &self.device_name.value
    }
    fn archive_days(&self) -> Option<u32> {
        self.archive_days.as_ref().map(|days| days.value)
    }
    fn switches(&self) -> &[ConnectivitySetting] {
        &self.connectivity
    }
    fn own(&self) -> &bool {
        &self.advanced.value
    }
}

/// A folder, whose own is the change brake, where there is one.
impl Screen for FolderDetail {
    type Own = Option<Brake>;
    fn revision(&self) -> u64 {
        self.revision
    }
    fn name(&self) -> &str {
        &self.folder.name
    }
    fn archive_days(&self) -> Option<u32> {
        self.archive_days.as_ref().map(|days| days.value)
    }
    fn switches(&self) -> &[ConnectivitySetting] {
        &self.switches
    }
    fn own(&self) -> &Option<Brake> {
        &self.brake
    }
}

/// Staged changes to a settings screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft<O> {
    /// The revision the first change was made from.
    revision: Option<u64>,
    switches: Switches,
    name: Option<String>,
    archive_days: Option<u32>,
    own: Option<O>,
    /// While Apply is under way: "as it is now" may change with the answer,
    /// so going back to it is a change to keep, too.
    applying: bool,
}

/// Staged changes to the device's settings.
pub type SettingsDraft = Draft<bool>;
/// Staged changes to a folder.
pub type FolderDraft = Draft<Option<Brake>>;

impl<O> Default for Draft<O> {
    fn default() -> Self {
        Self {
            revision: None,
            switches: Switches::default(),
            name: None,
            archive_days: None,
            own: None,
            applying: false,
        }
    }
}

/// A change to anything but a connectivity setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit<O> {
    /// The device's or the folder's name.
    Name(String),
    /// How long the archive keeps files; `None` while what is typed is no
    /// such number, which takes the change back.
    ArchiveDays(Option<u32>),
    /// What only this screen has.
    Own(O),
}

impl<O: Clone + PartialEq> Draft<O> {
    /// Stages a connectivity setting.
    pub fn switch(
        &mut self,
        now: &impl Screen<Own = O>,
        setting: &ConnectivitySetting,
        state: SettingState,
    ) {
        if self.applying {
            self.switches.0.insert(setting.id, state);
        } else {
            self.switches.set(setting, state);
        }
        self.touched(now.revision());
    }

    /// Stages anything else, or nothing when it is the value now and no Apply
    /// is under way.
    pub fn edit(&mut self, now: &impl Screen<Own = O>, edit: Edit<O>) {
        match edit {
            Edit::Name(name) => self.name = Some(name),
            Edit::ArchiveDays(days) => self.archive_days = days,
            Edit::Own(own) => self.own = Some(own),
        }
        if !self.applying {
            self.tidy(now);
        }
        self.touched(now.revision());
    }

    /// Takes back what is as it is `now` anyway.
    fn tidy(&mut self, now: &impl Screen<Own = O>) {
        self.switches.tidy(now.switches());
        self.name.take_if(|name| *name == now.name());
        self.archive_days
            .take_if(|days| Some(*days) == now.archive_days());
        self.own.take_if(|own| own == now.own());
    }

    fn touched(&mut self, revision: u64) {
        if self.count() == 0 {
            self.revision = None;
        } else {
            self.revision.get_or_insert(revision);
        }
    }

    /// The staged connectivity settings.
    #[must_use]
    pub const fn switches(&self) -> &Switches {
        &self.switches
    }

    /// The name on the screen.
    #[must_use]
    pub fn name(&self, now: &impl Screen<Own = O>) -> String {
        self.name.as_deref().unwrap_or(now.name()).to_owned()
    }

    /// The archive's days on the screen, where there is an archive.
    #[must_use]
    pub fn archive_days(&self, now: &impl Screen<Own = O>) -> Option<u32> {
        self.archive_days.or(now.archive_days())
    }

    /// What only this screen has, as it is on it.
    #[must_use]
    pub fn own(&self, now: &impl Screen<Own = O>) -> O {
        self.own.as_ref().unwrap_or(now.own()).clone()
    }

    /// How many settings are changed.
    #[must_use]
    pub fn count(&self) -> usize {
        self.switches.0.len()
            + usize::from(self.name.is_some())
            + usize::from(self.archive_days.is_some())
            + usize::from(self.own.is_some())
    }

    /// Whether applying interrupts connections.
    #[must_use]
    pub fn restarts(&self, now: &impl Screen<Own = O>) -> bool {
        self.switches.restarts(now.switches())
    }

    /// Takes the settings as they are now for what the changes are made from:
    /// the person has been told that they changed elsewhere.
    pub fn rebase(&mut self, now: &impl Screen<Own = O>) {
        self.revision = Some(now.revision());
    }

    /// Apply begins: what is staged is being sent.
    pub const fn applying(&mut self) {
        self.applying = true;
    }

    /// Apply failed, and the settings are as they are `now`.
    pub fn not_applied(&mut self, now: &impl Screen<Own = O>) {
        self.applying = false;
        self.tidy(now);
        self.touched(now.revision());
    }

    /// `sent` was applied, and `now` is what came of it. What was changed
    /// since it was sent stays staged.
    pub fn settle(&mut self, sent: &Self, now: &impl Screen<Own = O>) {
        self.switches.settle(&sent.switches, now.switches());
        if self.name == sent.name {
            self.name = None;
        }
        if self.archive_days == sent.archive_days {
            self.archive_days = None;
        }
        if self.own == sent.own {
            self.own = None;
        }
        self.applying = false;
        self.tidy(now);
        self.revision = None;
        self.touched(now.revision());
    }
}

/// The settings the setup asks about.
pub fn asked(settings: &Settings) -> impl Iterator<Item = &ConnectivitySetting> {
    let all = settings.connectivity.iter();
    all.filter(|now| settings.setup.ask.contains(&now.id))
}

impl SettingsDraft {
    /// Every setting the setup asks about, at its default: what "Yes" to the
    /// setup's question sends.
    #[must_use]
    pub fn setup(settings: &Settings) -> Self {
        let mut draft = Self::default();
        for now in asked(settings) {
            draft.switch(settings, now, SettingState::Default);
        }
        draft
    }

    /// Every setting the setup asks about, as the settings file has it;
    /// `None` when it lacks one.
    #[must_use]
    pub fn from_file(settings: &Settings) -> Option<Self> {
        let mut draft = Self::default();
        for now in asked(settings) {
            draft.switch(settings, now, now.in_file?);
        }
        Some(draft)
    }

    /// Stages what the settings file says, or else the default, for every
    /// setting the setup asks about, but where the person has staged something
    /// already.
    pub fn answer_setup(&mut self, settings: &Settings) {
        for now in asked(settings) {
            if !self.switches.has(now.id) {
                let state = now.in_file.unwrap_or(SettingState::Default);
                self.switch(settings, now, state);
            }
        }
    }

    /// Stages the default for every connectivity setting (TM-25).
    pub fn reset(&mut self, settings: &Settings) {
        for now in &settings.connectivity {
            self.switch(settings, now, SettingState::Default);
        }
    }

    /// The request that applies everything; `None` when nothing is staged.
    #[must_use]
    pub fn request(&self) -> Option<ChangeSettings> {
        Some(ChangeSettings {
            revision: self.revision?,
            connectivity: self.switches.changes(),
            device_name: self.name.clone(),
            archive_days: self.archive_days,
            advanced: self.own,
        })
    }
}

impl FolderDraft {
    /// The request that applies everything; `None` when nothing is staged.
    #[must_use]
    pub fn request(&self) -> Option<ChangeFolder> {
        Some(ChangeFolder {
            revision: self.revision?,
            name: self.name.clone(),
            switches: self.switches.changes(),
            brake: self
                .own
                .as_ref()
                .and_then(Option::as_ref)
                .map(|brake| SetBrake {
                    on: brake.on,
                    percent: brake.percent,
                    files: brake.files,
                }),
            archive_days: self.archive_days,
        })
    }
}

#[cfg(test)]
pub mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "test code"
    )]

    use super::*;
    use licketysync_api::settings::{
        NumberSetting, SettingLevel, SettingsFile, Setup, SwitchSetting, TextSetting,
    };

    fn setting(id: SettingId, state: SettingState, restarts: bool) -> ConnectivitySetting {
        ConnectivitySetting {
            id,
            state,
            default: id.recommended(),
            effective: SettingLevel::Off,
            restarts,
            in_file: None,
        }
    }

    /// Unconfirmed settings, in a file that says nothing of them.
    pub fn filed() -> Settings {
        let mut now = settings(SettingState::Unconfirmed);
        now.file = Some(SettingsFile {
            path: "/c/settings.ini".into(),
            managed: false,
            problem: None,
            changed: Vec::new(),
        });
        now
    }

    fn settings(state: SettingState) -> Settings {
        Settings {
            revision: 4,
            setup: Setup {
                answered: false,
                ask: vec![SettingId::LanDiscovery, SettingId::PortMapping],
            },
            connectivity: vec![
                setting(SettingId::LanDiscovery, state, true),
                setting(SettingId::PortMapping, state, false),
                setting(SettingId::InternetDirectory, SettingState::Default, false),
            ],
            device_name: TextSetting {
                value: "Desk".into(),
                default: "desk".into(),
            },
            archive_days: Some(NumberSetting {
                value: 30,
                default: 30,
            }),
            advanced: SwitchSetting {
                value: false,
                default: false,
            },
            file: None,
        }
    }

    #[test]
    fn what_the_file_says_is_staged_only_where_it_is_asked_for() {
        let mut now = settings(SettingState::Unconfirmed);
        assert_eq!(SettingsDraft::from_file(&now), None);
        let off = SettingState::At(SettingLevel::Off);
        now.connectivity[0].in_file = Some(off);
        now.connectivity[2].in_file = Some(off);
        // One line is missing.
        assert_eq!(SettingsDraft::from_file(&now), None);
        let states = |draft: SettingsDraft| -> Vec<_> {
            let changes = draft.request().unwrap().connectivity.unwrap();
            changes.iter().map(|c| (c.id, c.state)).collect()
        };
        // "No, let me choose" starts from the file, "Yes" never does.
        let mut draft = SettingsDraft::default();
        draft.answer_setup(&now);
        let (first, second) = (SettingId::LanDiscovery, SettingId::PortMapping);
        assert_eq!(
            states(draft),
            [(first, off), (second, SettingState::Default)]
        );
        let default = SettingState::Default;
        assert_eq!(
            states(SettingsDraft::setup(&now)),
            [(first, default), (second, default)]
        );
        let on = SettingState::At(SettingLevel::On);
        now.connectivity[1].in_file = Some(on);
        let file = SettingsDraft::from_file(&now).unwrap();
        assert_eq!(states(file), [(first, off), (second, on)]);
    }

    #[test]
    fn saying_no_to_the_setup_stages_every_setting_it_asked_about() {
        let now = settings(SettingState::Unconfirmed);
        let draft = SettingsDraft::setup(&now);
        assert_eq!(draft.count(), 2);
        let request = draft.request().unwrap();
        let changes = request.connectivity.unwrap();
        let ids: Vec<_> = changes.iter().map(|c| c.id).collect();
        assert_eq!(ids, [SettingId::LanDiscovery, SettingId::PortMapping]);
        assert!(changes.iter().all(|c| c.state == SettingState::Default));
    }

    #[test]
    fn a_change_taken_back_is_no_change() {
        let now = settings(SettingState::Default);
        let mut draft = SettingsDraft::default();
        let lan = &now.connectivity[0];
        draft.switch(&now, lan, SettingState::At(SettingLevel::Off));
        draft.edit(&now, Edit::Name("Den".into()));
        draft.edit(&now, Edit::ArchiveDays(Some(7)));
        draft.edit(&now, Edit::Own(true));
        assert_eq!(draft.count(), 4);
        assert!(draft.restarts(&now));
        assert_eq!(draft.name(&now), "Den");
        draft.switch(&now, lan, SettingState::Default);
        draft.edit(&now, Edit::Name("Desk".into()));
        draft.edit(&now, Edit::ArchiveDays(Some(30)));
        draft.edit(&now, Edit::Own(false));
        assert_eq!(draft, SettingsDraft::default());
        assert!(draft.request().is_none());
    }

    #[test]
    fn changes_name_the_revision_they_were_made_from() {
        let mut now = settings(SettingState::Default);
        let mut draft = SettingsDraft::default();
        draft.edit(&now, Edit::ArchiveDays(Some(7)));
        now.revision = 5;
        draft.edit(&now, Edit::Own(true));
        assert_eq!(draft.request().unwrap().revision, 4);
        draft.rebase(&now);
        assert_eq!(draft.request().unwrap().revision, 5);
    }

    #[test]
    fn only_a_changed_setting_that_restarts_warns() {
        let now = settings(SettingState::Default);
        let mut draft = SettingsDraft::default();
        draft.switch(
            &now,
            &now.connectivity[1],
            SettingState::At(SettingLevel::On),
        );
        assert!(!draft.restarts(&now));
    }

    #[test]
    fn resetting_stages_the_default_for_every_connectivity_setting() {
        let now = settings(SettingState::At(SettingLevel::Off));
        let mut draft = SettingsDraft::default();
        draft.edit(&now, Edit::Name("Den".into()));
        draft.switch(
            &now,
            &now.connectivity[2],
            SettingState::At(SettingLevel::On),
        );
        draft.reset(&now);
        let request = draft.request().unwrap();
        let changes = request.connectivity.unwrap();
        // The directory is at its default already.
        assert_eq!(changes.len(), 2);
        assert!(changes.iter().all(|c| c.state == SettingState::Default));
        assert_eq!(request.device_name.as_deref(), Some("Den"));
    }

    #[test]
    fn the_setup_leaves_other_staged_changes_alone() {
        let now = settings(SettingState::Unconfirmed);
        let mut draft = SettingsDraft::default();
        draft.edit(&now, Edit::Name("Den".into()));
        draft.answer_setup(&now);
        let request = draft.request().unwrap();
        assert_eq!(request.device_name.as_deref(), Some("Den"));
        assert_eq!(request.connectivity.unwrap().len(), 2);
    }

    #[test]
    fn a_number_that_is_none_stages_nothing() {
        let now = settings(SettingState::Default);
        let mut draft = SettingsDraft::default();
        draft.edit(&now, Edit::ArchiveDays(Some(3)));
        draft.edit(&now, Edit::ArchiveDays(None));
        assert_eq!(draft, SettingsDraft::default());
    }

    #[test]
    fn a_change_made_while_apply_is_under_way_stays_staged() {
        let mut now = settings(SettingState::Default);
        let mut draft = SettingsDraft::default();
        draft.edit(&now, Edit::Name("Den".into()));
        draft.edit(&now, Edit::Own(true));
        let sent = draft.clone();
        draft.edit(&now, Edit::Name("Attic".into()));
        draft.edit(&now, Edit::ArchiveDays(Some(7)));
        now.revision = 5;
        now.device_name.value = "Den".into();
        now.advanced.value = true;
        draft.settle(&sent, &now);
        let request = draft.request().unwrap();
        assert_eq!(request.revision, 5);
        assert_eq!(request.device_name.as_deref(), Some("Attic"));
        assert_eq!(request.archive_days, Some(7));
        assert_eq!(request.advanced, None);
        let sent = draft.clone();
        now.device_name.value = "Attic".into();
        now.archive_days.as_mut().unwrap().value = 7;
        draft.settle(&sent, &now);
        assert_eq!(draft, SettingsDraft::default());
    }

    #[test]
    fn a_change_taken_back_while_apply_is_under_way_stays_staged() {
        let (off, on) = (
            SettingState::At(SettingLevel::Off),
            SettingState::At(SettingLevel::On),
        );
        let before = settings(off);
        let mut draft = SettingsDraft::default();
        draft.switch(&before, &before.connectivity[0], on);
        draft.switch(&before, &before.connectivity[1], on);
        draft.edit(&before, Edit::Name("Den".into()));
        draft.edit(&before, Edit::ArchiveDays(Some(7)));
        draft.edit(&before, Edit::Own(true));
        let sent = draft.clone();
        draft.applying();
        // Taken back, and the second one after all not.
        draft.switch(&before, &before.connectivity[0], off);
        draft.switch(&before, &before.connectivity[1], off);
        draft.edit(&before, Edit::Name("Desk".into()));
        draft.edit(&before, Edit::ArchiveDays(Some(30)));
        draft.edit(&before, Edit::Own(false));
        let mut now = settings(on);
        now.revision = 5;
        now.device_name.value = "Den".into();
        now.archive_days.as_mut().unwrap().value = 7;
        now.advanced.value = true;
        // The page may hear of the change before it has the answer.
        assert_eq!(draft.switches().state(&now.connectivity[0]), off);
        draft.switch(&now, &now.connectivity[1], on);
        draft.settle(&sent, &now);
        let request = draft.request().unwrap();
        assert_eq!(request.revision, 5);
        let changes = request.connectivity.unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(
            (changes[0].id, changes[0].state),
            (SettingId::LanDiscovery, off)
        );
        assert_eq!(request.device_name.as_deref(), Some("Desk"));
        assert_eq!(request.archive_days, Some(30));
        assert_eq!(request.advanced, Some(false));
    }

    #[test]
    fn a_change_taken_back_while_apply_fails_is_no_change() {
        let now = settings(SettingState::Default);
        let mut draft = SettingsDraft::default();
        draft.edit(&now, Edit::Name("Den".into()));
        draft.edit(&now, Edit::Own(true));
        draft.applying();
        draft.edit(&now, Edit::Name("Desk".into()));
        draft.not_applied(&now);
        let request = draft.request().unwrap();
        assert_eq!((request.device_name, request.advanced), (None, Some(true)));
        draft.edit(&now, Edit::Own(false));
        assert_eq!(draft, SettingsDraft::default());
    }

    #[test]
    fn the_setups_no_keeps_what_was_chosen_before_it() {
        let now = settings(SettingState::Unconfirmed);
        let mut draft = SettingsDraft::default();
        let off = SettingState::At(SettingLevel::Off);
        draft.switch(&now, &now.connectivity[0], off);
        draft.answer_setup(&now);
        assert_eq!(draft.switches().state(&now.connectivity[0]), off);
        let default = SettingState::Default;
        assert_eq!(draft.switches().state(&now.connectivity[1]), default);
    }

    fn folder() -> FolderDetail {
        serde_json::from_value(serde_json::json!({
            "folder": {
                "ref": 7, "name": "Photos", "tier": "write", "state": "up-to-date", "size": 10,
                "files": 2, "bytes_needed": 0, "peers_connected": 1, "waiting": 0, "issues": 0,
            },
            "revision": 3, "path": "/a", "folder_id": "x",
            "switches": [{
                "id": "lan-discovery", "state": "default", "default": "on", "effective": "on",
                "restarts": true,
            }],
            "brake": { "on": true, "percent": 20, "files": 1000 },
            "archive_days": { "value": 30, "default": 30 },
        }))
        .unwrap()
    }

    #[test]
    fn a_folder_s_changes_are_sent_together_and_only_they() {
        let now = folder();
        let mut draft = FolderDraft::default();
        assert!(draft.request().is_none());
        draft.edit(&now, Edit::Name("Pictures".into()));
        draft.edit(
            &now,
            Edit::Own(now.brake.clone().map(|brake| Brake { files: 50, ..brake })),
        );
        let switch = &now.switches[0];
        draft.switch(&now, switch, SettingState::At(SettingLevel::Off));
        assert_eq!(draft.count(), 3);
        assert_eq!(draft.own(&now).unwrap().files, 50);
        assert_eq!(draft.name(&now), "Pictures");
        assert!(draft.restarts(&now));
        let request = draft.request().unwrap();
        assert_eq!(request.revision, now.revision);
        assert_eq!(request.name.as_deref(), Some("Pictures"));
        assert_eq!(request.brake.unwrap().files, 50);
        assert_eq!(request.switches.unwrap().len(), 1);
        assert_eq!(request.archive_days, None);
        draft.edit(&now, Edit::Own(now.brake.clone()));
        draft.edit(&now, Edit::Name(now.folder.name.clone()));
        draft.switch(&now, switch, switch.state);
        assert_eq!(draft, FolderDraft::default());
    }
}
