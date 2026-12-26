// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The settings and the first-run setup (`spec/local-api.md` section 7.2,
//! TM-25). No answer sends nothing.

use licketysync_api::Empty;
use licketysync_api::folders::Confirm;
use licketysync_api::route::{
    ApplySettings, ApplyToFolders, GetSettings, PutSettingsBack, ReloadSettings, SawSettings,
};
use licketysync_api::settings::{
    ChangeSettings, ChangedSetting, ConnectivitySetting, NumberSetting, PutBack, PutBackSettings,
    SeenSettings, SettingChange, SettingId, SettingLevel, SettingState, Settings, SettingsFile,
};
use licketysync_api::texts::{
    ADVANCED_NAME, ARCHIVE_NAME, ARCHIVE_OFF, CHANGED_OUTSIDE, DEVICE_NAME, ONLY_READ, OPENS_AGAIN,
    SETUP_PROMISE, SETUP_QUESTION,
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
        // What the settings file says now is what is asked about.
        let answer = self.client.call::<ReloadSettings>(&[], &Empty {}).await?;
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
        if self.show_problem(settings)? {
            return Err(Failure::said(
                "The setup can be answered once the settings file is right.",
            ));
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
        if !recommended && let Some(done) = self.answer_from_file(settings, &ask).await? {
            return Ok(done);
        }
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
        self.say("Your settings are saved.")?;
        self.ask_sign_in_start(!recommended).await?;
        self.say("You can add a folder now.")?;
        Ok(done)
    }

    /// Asks whether to use what the settings file says of these, if it says
    /// something of each. `None` when the setup goes on without it, which it
    /// cannot where another program keeps the file.
    async fn answer_from_file(
        &mut self,
        settings: &Settings,
        ask: &[ConnectivitySetting],
    ) -> Result<Option<Answer<Settings>>, Failure> {
        let Some(file) = &settings.file else {
            return Ok(None);
        };
        let Some(changes) = in_file(ask) else {
            if !file.managed {
                if ask.iter().any(|setting| setting.in_file.is_some()) {
                    self.say("")?;
                    self.show_in_file(file, ask)?;
                    if self.console.can_ask() {
                        self.say("\"Yes\" sets the recommended settings instead.")?;
                    }
                }
                return Ok(None);
            }
            self.say("")?;
            self.show_missing(file, ask)?;
            return Err(Failure::said("The setup is not answered yet."));
        };
        self.say("")?;
        self.show_in_file(file, ask)?;
        if self.console.can_ask() && self.agrees("Use these settings?")? {
            let done = self.apply(settings.revision, changes).await?;
            self.say("Your settings are confirmed.")?;
            self.ask_sign_in_start(true).await?;
            self.say("You can add a folder now.")?;
            return Ok(Some(done));
        }
        if file.managed || !self.console.can_ask() {
            self.say("To accept them, run \"licketysync settings confirm\".")?;
        }
        if file.managed {
            return Err(Failure::said("The setup is not answered yet."));
        }
        Ok(None)
    }

    /// What the settings file says of these.
    fn show_in_file(
        &mut self,
        file: &SettingsFile,
        settings: &[ConnectivitySetting],
    ) -> Result<(), Failure> {
        self.say(&format!("Your settings file, {}, says:", file.path))?;
        for setting in settings {
            if let Some(state) = setting.in_file {
                let label = match state {
                    SettingState::Default => {
                        format!("{}, {}", state.label(), setting.default.label())
                    }
                    state => state.label().to_owned(),
                };
                self.say(&format!("  {}: {label}", setting.id.text().name))?;
            }
        }
        Ok(())
    }

    /// Names the lines that the settings file lacks, or that do not count.
    fn show_missing(
        &mut self,
        file: &SettingsFile,
        ask: &[ConnectivitySetting],
    ) -> Result<(), Failure> {
        self.say(&format!(
            "Your settings file, {}, has no line that counts for these. Add or correct one for \
             each, such as:",
            file.path
        ))?;
        for setting in ask.iter().filter(|setting| setting.in_file.is_none()) {
            self.say(&format!("  {} = default", setting.id))?;
        }
        self.say("Then run \"licketysync settings reload\".")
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
            // The file may be from another computer: it only comes first.
            let first = setting.in_file.unwrap_or(SettingState::Default);
            let enter = match first {
                SettingState::Default => format!("the recommended {}", setting.default),
                state => format!("{}, as in your settings file", state.as_str()),
            };
            let name = setting.id.text().name;
            let question = format!("{name} [{words}; Enter for {enter}]");
            loop {
                let Some(word) = self.console.ask(&question)? else {
                    return Ok(None);
                };
                let word = word.to_lowercase();
                if word.is_empty() {
                    changes.push(change(setting.id, first));
                    break;
                }
                if word == SettingState::Default.as_str() {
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
        self.warn_of_no_archive(settings.archive_days.as_ref())?;
        self.list_sign_in_start().await?;
        if let Some(file) = &settings.file {
            self.say("")?;
            self.show_place(file)?;
        }
        self.show_settings_file(settings)?;
        self.show_unanswered(settings)
    }

    /// Where the settings are, and who keeps them.
    pub(crate) fn show_place(&mut self, file: &SettingsFile) -> Result<(), Failure> {
        if file.managed {
            self.say(&format!(
                "LicketySync's settings are managed in {}. {ONLY_READ} Change them there, then run \
                 \"licketysync settings reload\".",
                file.path
            ))
        } else {
            self.say(&format!("LicketySync's settings are in {}.", file.path))
        }
    }

    /// Says what the person should know of the settings file: that it is not
    /// used, and what was changed in it. Whether it is not used.
    pub(crate) fn show_settings_file(&mut self, settings: &Settings) -> Result<bool, Failure> {
        self.show_changes(settings)?;
        self.show_problem(settings)
    }

    fn show_changes(&mut self, settings: &Settings) -> Result<(), Failure> {
        let changed = settings.file.iter().flat_map(|file| &file.changed);
        let changed: Vec<_> = changed.map(ChangedSetting::words).collect();
        if !changed.is_empty() {
            self.say("")?;
            self.say(CHANGED_OUTSIDE)?;
            for words in changed {
                self.say(&format!("  {words}"))?;
            }
        }
        Ok(())
    }

    fn show_problem(&mut self, settings: &Settings) -> Result<bool, Failure> {
        let (Some(file), Some(problem)) = (&settings.file, settings.file_problem()) else {
            return Ok(false);
        };
        self.say("")?;
        self.say(&problem.message)?;
        if let Some(text) = &problem.text {
            self.say(&format!("  The line says: \"{text}\""))?;
        }
        self.say(&format!("  What to do: {}", problem.fix))?;
        self.say(&format!("  {}", problem.effect()))?;
        self.say(&format!("  The file: {}", file.path))?;
        self.say("  Once it is fixed: licketysync settings reload")?;
        match problem.put_back {
            Some(PutBack::LastGood) => {
                self.say(
                    "  Put the last good settings back: licketysync settings reset --last-good",
                )?;
            }
            Some(_) => self.say("  Set it aside: licketysync settings reset --last-good")?,
            None => {}
        }
        if problem.opens_again() {
            self.say(&format!("  {OPENS_AGAIN}"))?;
        }
        Ok(true)
    }

    /// `settings reload`. What was changed is shown, so a person at the
    /// terminal has seen it.
    pub(crate) async fn settings_reload(&mut self) -> Result<(), Failure> {
        let answer = self.client.call::<ReloadSettings>(&[], &Empty {}).await?;
        let settings = &answer.value;
        let file = settings.file.as_ref();
        let wrong = settings.file_problem().is_some();
        if self.json {
            self.print_json(&answer.raw)?;
        } else {
            self.show_settings_file(settings)?;
            if !wrong {
                self.say("Nothing is wrong with the settings file.")?;
                self.show_unanswered(settings)?;
            }
            let person = self.console.can_ask() && self.console.is_shown();
            if person && file.is_some_and(|file| !file.changed.is_empty()) {
                let seen = SeenSettings {
                    revision: settings.revision,
                };
                self.client.call::<SawSettings>(&[], &seen).await?;
            }
        }
        if wrong { Err(Failure::Found) } else { Ok(()) }
    }

    /// `settings confirm`: what the settings file says of the connections
    /// nobody has confirmed here (TM-25).
    pub(crate) async fn settings_confirm(&mut self) -> Result<(), Failure> {
        let answer = self.client.call::<ReloadSettings>(&[], &Empty {}).await?;
        let settings = &answer.value;
        let open = unanswered(settings);
        if open.is_empty() {
            return self.finish(&answer, "Every connection is confirmed already.");
        }
        if self.show_problem(settings)? {
            return Err(Failure::said("Nothing was confirmed."));
        }
        let Some(changes) = in_file(&open) else {
            if let Some(file) = &settings.file {
                self.show_missing(file, &open)?;
            }
            return Err(Failure::said(if settings.is_managed() {
                "Nothing was confirmed."
            } else {
                "Nothing was confirmed. \"licketysync setup\" asks about each instead."
            }));
        };
        let done = self.apply(settings.revision, changes).await?;
        if self.json {
            return self.print_json(&done.raw);
        }
        self.show_settings(&done.value, |id| {
            open.iter().any(|setting| setting.id == id)
        })?;
        self.say("Your settings are confirmed.")
    }

    /// Says what no archive means, where its days are 0 (TM-35).
    pub(crate) fn warn_of_no_archive(
        &mut self,
        days: Option<&NumberSetting>,
    ) -> Result<(), Failure> {
        if days.is_some_and(|days| days.value == 0) {
            self.say(ARCHIVE_OFF)?;
        }
        Ok(())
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
        if change.archive_days.is_some() {
            self.warn_of_no_archive(answer.value.archive_days.as_ref())?;
        }
        self.show_unanswered(&answer.value)
    }

    /// `settings reset`: every connectivity setting at its default, which
    /// answers the setup too (TM-25); or the last right settings. Either way
    /// also where the settings file is not used.
    pub(crate) async fn settings_reset(&mut self, last_good: bool) -> Result<(), Failure> {
        let request = PutBackSettings {
            defaults: Some(!last_good),
        };
        let answer = self.client.call::<PutSettingsBack>(&[], &request).await?;
        if self.json {
            return self.print_json(&answer.raw);
        }
        self.show_settings(&answer.value, |_| true)?;
        if !last_good {
            return self.say("Your settings are saved.");
        }
        // The person may have mended it meanwhile, and changed something.
        self.show_changes(&answer.value)?;
        self.say("Nothing is wrong with your settings file now.")?;
        self.show_unanswered(&answer.value)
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
        let open = unanswered(settings);
        if open.is_empty() {
            return Ok(());
        }
        if let (Some(file), Some(_)) = (&settings.file, in_file(&open)) {
            self.say("")?;
            self.say("Nobody confirmed these on this device, so they are off for now.")?;
            self.show_in_file(file, &open)?;
            return self.say(
                "\"licketysync settings confirm\" accepts that. \"licketysync setup\" explains \
                 each and asks.",
            );
        }
        self.say("")?;
        if let Some(file) = settings.file.as_ref().filter(|file| file.managed) {
            self.say("Some settings are not answered yet, so they are off for now.")?;
            return self.show_missing(file, &open);
        }
        self.say(
            "Not answered yet, so off for now. \"licketysync setup\" explains each and asks:",
        )?;
        self.show_commands(&open)
    }
}

/// The connections nobody has confirmed here.
fn unanswered(settings: &Settings) -> Vec<ConnectivitySetting> {
    let open = settings.connectivity.iter();
    open.filter(|setting| setting.state == SettingState::Unconfirmed)
        .cloned()
        .collect()
}

/// What confirms what the settings file says of these; `None` when it lacks
/// one.
fn in_file(settings: &[ConnectivitySetting]) -> Option<Vec<SettingChange>> {
    let changes = settings.iter();
    changes
        .map(|setting| Some(change(setting.id, setting.in_file?)))
        .collect()
}

fn change(id: SettingId, state: SettingState) -> SettingChange {
    SettingChange { id, state }
}
