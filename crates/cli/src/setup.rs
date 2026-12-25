// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The settings and the first-run setup (`spec/local-api.md` section 7.2,
//! TM-25). No answer sends nothing.

use licketysync_api::folders::Confirm;
use licketysync_api::route::{ApplySettings, ApplyToFolders, GetSettings};
use licketysync_api::settings::{
    ChangeSettings, ConnectivitySetting, SettingChange, SettingId, SettingLevel, SettingState,
    Settings,
};
use licketysync_api::texts::{
    ADVANCED_NAME, ARCHIVE_NAME, DEVICE_NAME, SETUP_PROMISE, SETUP_QUESTION,
};

use crate::app::App;
use crate::args::levels;
use crate::client::{Answer, Dial};
use crate::console::Console;
use crate::failure::Failure;
use crate::text::{count, table};

impl<D: Dial, C: Console> App<D, C> {
    /// `setup`.
    pub(crate) async fn setup(&mut self, recommended: bool) -> Result<(), Failure> {
        let answer = self.answer_setup(recommended).await?;
        if self.json {
            self.print_json(&answer.raw)?;
        }
        Ok(())
    }

    /// Explains each setting not answered yet, asks once, and sends the
    /// answer. Gives the settings after it.
    pub(crate) async fn answer_setup(
        &mut self,
        recommended: bool,
    ) -> Result<Answer<Settings>, Failure> {
        let answer = self.client.call::<GetSettings>(&[], &()).await?;
        let settings = &answer.value;
        let ask: Vec<ConnectivitySetting> = settings
            .connectivity
            .iter()
            .filter(|setting| settings.setup.ask.contains(&setting.id))
            .cloned()
            .collect();
        if ask.is_empty() {
            self.say("The setup is answered. \"licketysync settings list\" shows your settings.")?;
            return Ok(answer);
        }
        for setting in &ask {
            let text = setting.id.text();
            self.say("")?;
            self.say(&format!(
                "{} (recommended: {})",
                text.name,
                setting.default.label()
            ))?;
            self.say(&format!("  {}", text.gives))?;
            self.say(&format!("  {}", text.shows))?;
        }
        self.say("")?;
        self.say(SETUP_PROMISE)?;
        if !recommended && !self.console.can_ask() {
            self.say("Nothing is set yet. These commands answer the setup:")?;
            self.say("  licketysync setup --recommended")?;
            self.show_commands(&ask)?;
            return Err(Failure::said("The setup is not answered yet."));
        }
        let changes = if recommended || self.agrees(SETUP_QUESTION)? {
            ask.iter()
                .map(|setting| change(setting.id, SettingState::Default))
                .collect()
        } else if let Some(changes) = self.pick(&ask)? {
            changes
        } else {
            self.say("Nothing was set. You can answer later, or with these commands:")?;
            self.show_commands(&ask)?;
            return Err(Failure::said("The setup is not answered yet."));
        };
        let done = self.apply(settings.revision, changes).await?;
        self.show_settings(&done.value, |id| ask.iter().any(|setting| setting.id == id))?;
        self.say("Your settings are saved. You can add a folder now.")?;
        Ok(done)
    }

    /// Asks for each setting by itself. `None` when the person does not
    /// confirm the whole.
    fn pick(&mut self, ask: &[ConnectivitySetting]) -> Result<Option<Vec<SettingChange>>, Failure> {
        self.say("Choose each setting yourself. Nothing is set before you confirm at the end.")?;
        let mut changes = Vec::new();
        for setting in ask {
            let words = levels(setting.id);
            self.say("")?;
            self.explain_levels(setting)?;
            let question = format!(
                "{} [{}; Enter for the recommended {}]",
                setting.id.text().name,
                words,
                setting.default
            );
            loop {
                let Some(word) = self.console.ask(&question)? else {
                    return Ok(None);
                };
                let word = word.to_lowercase();
                if word.is_empty() || word == SettingState::Default.as_str() {
                    changes.push(change(setting.id, SettingState::Default));
                    break;
                }
                if setting.id.levels().iter().any(|l| l.as_str() == word) {
                    changes.push(change(setting.id, SettingState::from_word(&word)));
                    break;
                }
                self.say(&format!("Please type one of: {words}."))?;
            }
        }
        self.say("")?;
        for (setting, change) in ask.iter().zip(&changes) {
            let label = match change.state {
                SettingState::Default => setting.default.label(),
                state => state.label(),
            };
            self.say(&format!("{}: {label}", setting.id.text().name))?;
        }
        Ok(self.agrees("Use these settings?")?.then_some(changes))
    }

    /// The command that sets each setting.
    fn show_commands(&mut self, settings: &[ConnectivitySetting]) -> Result<(), Failure> {
        for setting in settings {
            self.say(&format!(
                "  licketysync settings set {}=VALUE   ({}, or default, which is {})",
                setting.id,
                levels(setting.id),
                setting.default
            ))?;
            self.explain_levels(setting)?;
        }
        Ok(())
    }

    /// Says what each level of a setting means, if it is more than on or off
    /// (TM-25).
    fn explain_levels(&mut self, setting: &ConnectivitySetting) -> Result<(), Failure> {
        let levels = setting.id.levels();
        if levels.contains(&SettingLevel::On) {
            return Ok(());
        }
        for level in levels {
            self.say(&format!("    {level}: {}", level.label()))?;
        }
        Ok(())
    }

    async fn apply(
        &self,
        revision: u64,
        changes: Vec<SettingChange>,
    ) -> Result<Answer<Settings>, Failure> {
        let request = ChangeSettings {
            revision,
            connectivity: Some(changes),
            device_name: None,
            archive_days: None,
            advanced: None,
        };
        self.client.call::<ApplySettings>(&[], &request).await
    }

    /// `settings list`.
    pub(crate) async fn settings_list(&mut self) -> Result<(), Failure> {
        let answer = self.client.call::<GetSettings>(&[], &()).await?;
        if self.json {
            return self.print_json(&answer.raw);
        }
        self.show_settings(&answer.value, |_| true)?;
        self.say("")?;
        let settings = &answer.value;
        let mut rows = vec![
            vec![
                "OTHER SETTINGS".to_owned(),
                "NAME".to_owned(),
                "VALUE".to_owned(),
            ],
            vec![
                DEVICE_NAME.to_owned(),
                "device-name".to_owned(),
                settings.device_name.value.clone(),
            ],
        ];
        if let Some(days) = &settings.archive_days {
            rows.push(vec![
                ARCHIVE_NAME.to_owned(),
                "archive-days".to_owned(),
                count(u64::from(days.value), "day", "days"),
            ]);
        }
        rows.push(vec![
            ADVANCED_NAME.to_owned(),
            "advanced".to_owned(),
            if settings.advanced.value { "on" } else { "off" }.to_owned(),
        ]);
        self.show_table(&rows)?;
        self.show_unanswered(settings)
    }

    /// `settings set`.
    pub(crate) async fn settings_set(&mut self, mut change: ChangeSettings) -> Result<(), Failure> {
        let before = self.client.call::<GetSettings>(&[], &()).await?;
        if change.archive_days.is_some() && before.value.archive_days.is_none() {
            return Err(Failure::said(
                "This version keeps no replaced or deleted files yet, so it has no archive-days. \
                 Nothing was changed.",
            ));
        }
        change.revision = before.value.revision;
        let answer = self.client.call::<ApplySettings>(&[], &change).await?;
        if self.json {
            return self.print_json(&answer.raw);
        }
        let changed = change.connectivity.unwrap_or_default();
        if !changed.is_empty() {
            self.show_settings(&answer.value, |id| changed.iter().any(|c| c.id == id))?;
        }
        self.say("Your settings are saved.")?;
        self.show_unanswered(&answer.value)
    }

    /// `settings reset`: every connectivity setting at its default, which
    /// answers the setup too (TM-25).
    pub(crate) async fn settings_reset(&mut self) -> Result<(), Failure> {
        let now = self.client.call::<GetSettings>(&[], &()).await?.value;
        let ids = now.connectivity.iter().map(|setting| setting.id);
        let changes = ids.map(|id| change(id, SettingState::Default)).collect();
        let answer = self.apply(now.revision, changes).await?;
        if self.json {
            return self.print_json(&answer.raw);
        }
        self.show_settings(&answer.value, |_| true)?;
        self.say("Your settings are saved.")
    }

    /// `settings apply`.
    pub(crate) async fn settings_apply(&mut self, id: SettingId) -> Result<(), Failure> {
        let make = |confirm| Confirm { confirm };
        let answer = self
            .confirmed::<ApplyToFolders>(&[id.as_str()], make)
            .await?;
        let words = format!("Every folder now follows this device: {}.", id.text().name);
        self.finish(&answer, &words)
    }

    /// The connectivity settings that `shown` picks, each with what it does
    /// now.
    fn show_settings(
        &mut self,
        settings: &Settings,
        shown: impl Fn(SettingId) -> bool,
    ) -> Result<(), Failure> {
        let mut rows = vec![
            ["CONNECTIONS", "NAME", "CHOSEN", "NOW"]
                .map(str::to_owned)
                .to_vec(),
        ];
        for setting in settings
            .connectivity
            .iter()
            .filter(|setting| shown(setting.id))
        {
            rows.push(vec![
                setting.id.text().name.to_owned(),
                setting.id.to_string(),
                setting.state.label().to_owned(),
                setting.effective.label().to_owned(),
            ]);
        }
        self.show_table(&rows)
    }

    /// Prints a table.
    pub(crate) fn show_table(&mut self, rows: &[Vec<String>]) -> Result<(), Failure> {
        table(rows).iter().try_for_each(|line| self.say(line))
    }

    /// Names each setting nobody has answered yet, which acts as off, with the
    /// command that sets it.
    fn show_unanswered(&mut self, settings: &Settings) -> Result<(), Failure> {
        let open: Vec<ConnectivitySetting> = settings
            .connectivity
            .iter()
            .filter(|setting| setting.state == SettingState::Unconfirmed)
            .cloned()
            .collect();
        if open.is_empty() {
            return Ok(());
        }
        self.say("")?;
        self.say(
            "Not answered yet, so off for now. \"licketysync setup\" explains each and asks:",
        )?;
        self.show_commands(&open)
    }
}

fn change(id: SettingId, state: SettingState) -> SettingChange {
    SettingChange { id, state }
}
