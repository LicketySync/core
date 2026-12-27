// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Folders and their keys (`spec/local-api.md` sections 5 and 7.3).

use licketysync_api::folders::{
    AddFolder as AddFolderRequest, Confirm, Folder, FolderState, KeyForm, KeyInput, ShowKey, Tier,
};
use licketysync_api::route::{
    AddFolder, ChangePassphrase, GetFolder, GetService, InspectKey, PauseFolder, RaiseFolder,
    ResumeFolder, ShowFolderKey, UnlinkFolder, UnlockKeys,
};
use licketysync_api::service::{KeyStoreLock, KeyStoreState, SetPassphrase, UnlockKeyStore};
use licketysync_api::texts::{ARCHIVE_NAME, BRAKE_NAME, KEY_GONE, NO_SYNC_YET, WORDS_WARNING};
use licketysync_api::{Empty, ErrorCode, Secret};
use zeroize::Zeroizing;

use crate::app::App;
use crate::args::NewFolder;
use crate::client::Dial;
use crate::console::Console;
use crate::failure::Failure;
use crate::text::{count, size};

/// Said before a request that waits for the person to answer the keyring.
const KEYRING_ASKS: &str = "This computer's keyring may ask you now, in a window of its own.";
/// Said when the system's own question reached nobody.
const NOBODY_ASKED: &str =
    "This computer cannot ask you here, so it takes your LicketySync passphrase instead.";

/// Whether a key of the first tier allows more than one of the second.
fn allows_more(tier: Tier, than: Tier) -> bool {
    // From most to least allowed.
    let rank = |tier: Tier| Tier::ALL.iter().position(|t| *t == tier);
    rank(tier)
        .zip(rank(than))
        .is_some_and(|(one, other)| one < other)
}

impl<D: Dial, C: Console> App<D, C> {
    /// `folder list`.
    pub(crate) async fn folder_list(&mut self) -> Result<(), Failure> {
        let (folders, whole) = self.folders().await?;
        if self.json {
            return self.print_value(&whole);
        }
        self.show_folders(&folders)
    }

    /// The folders in a table.
    pub(crate) fn show_folders(&mut self, folders: &[Folder]) -> Result<(), Failure> {
        if folders.is_empty() {
            self.say("There are no folders yet. Add one with \"licketysync folder add\", or")?;
            return self.say("join one that was shared with you with \"licketysync join\".");
        }
        let heading = [
            "NUMBER",
            "FOLDER",
            "STATE",
            "THIS DEVICE",
            "SIZE",
            "TO COME",
            "DEVICES",
            "ISSUES",
        ];
        let mut rows = vec![heading.map(str::to_owned).to_vec()];
        for folder in folders {
            rows.push(vec![
                folder.r#ref.to_string(),
                folder.name.clone(),
                folder.state.label().to_owned(),
                folder.tier.label().to_owned(),
                size(folder.size),
                size(folder.bytes_needed),
                folder.peers_connected.to_string(),
                folder.issues.to_string(),
            ]);
        }
        self.show_table(&rows)
    }

    /// `folder show`.
    pub(crate) async fn folder_show(&mut self, named: &str) -> Result<(), Failure> {
        let number = self.folder(named).await?.r#ref.to_string();
        let answer = self.client.call::<GetFolder>(&[&number], &()).await?;
        if self.json {
            return self.print_json(&answer.raw);
        }
        let detail = &answer.value;
        let folder = &detail.folder;
        let mut state = folder.state.label().to_owned();
        if let Some(issue) = folder.issue {
            state = format!("{state} (issue {issue}, see \"licketysync issues\")");
        }
        let mut rows = vec![
            ("Name", folder.name.clone()),
            ("Number", number),
            ("Place", detail.path.clone()),
            ("State", state),
            ("This device", folder.tier.label().to_owned()),
            (
                "Files",
                format!(
                    "{}, {}",
                    count(folder.files, "file", "files"),
                    size(folder.size)
                ),
            ),
            (
                "Not in sync",
                format!(
                    "{}, {} to come",
                    count(folder.waiting, "file", "files"),
                    size(folder.bytes_needed)
                ),
            ),
            ("Devices connected", folder.peers_connected.to_string()),
        ];
        if let Some(brake) = &detail.brake {
            let brake = if brake.on {
                format!(
                    "On, for more than {}% of the files or more than {} within an hour",
                    brake.percent,
                    count(brake.files, "file", "files")
                )
            } else {
                "Off".to_owned()
            };
            rows.push((BRAKE_NAME, brake));
        }
        if let Some(days) = &detail.archive_days {
            rows.push((ARCHIVE_NAME, count(u64::from(days.value), "day", "days")));
        }
        for switch in &detail.switches {
            let now = format!(
                "{} ({})",
                switch.effective.label(),
                switch.state.folder_label()
            );
            rows.push((switch.id.text().name, now));
        }
        rows.push(("Folder ID", detail.folder_id.clone()));
        let rows: Vec<_> = rows
            .into_iter()
            .map(|(name, value)| vec![format!("{name}:"), value])
            .collect();
        self.show_table(&rows)?;
        self.warn_of_no_archive(detail.archive_days.as_ref())?;
        if folder.state == FolderState::Problem && folder.issue.is_none() {
            return self.say(KEY_GONE);
        }
        Ok(())
    }

    /// `folder pause`.
    pub(crate) async fn folder_pause(&mut self, named: &str) -> Result<(), Failure> {
        let folder = self.folder(named).await?;
        let number = folder.r#ref.to_string();
        let answer = self
            .client
            .call::<PauseFolder>(&[&number], &Empty {})
            .await?;
        self.finish(&answer, &format!("\"{}\" is paused.", folder.name))
    }

    /// `folder resume`.
    pub(crate) async fn folder_resume(&mut self, named: &str) -> Result<(), Failure> {
        let folder = self.folder(named).await?;
        let number = folder.r#ref.to_string();
        let answer = self
            .client
            .call::<ResumeFolder>(&[&number], &Empty {})
            .await?;
        self.finish(
            &answer,
            &format!("\"{}\" is no longer paused by you.", folder.name),
        )
    }

    /// `folder unlink`.
    pub(crate) async fn folder_unlink(&mut self, named: &str) -> Result<(), Failure> {
        let folder = self.folder(named).await?;
        let number = folder.r#ref.to_string();
        let make = |confirm| Confirm { confirm };
        let answer = self.confirmed::<UnlinkFolder>(&[&number], make).await?;
        let words = format!(
            "\"{}\" no longer syncs on this device. Its files are still there.",
            folder.name
        );
        self.finish(&answer, &words)
    }

    /// `folder add` and `join`.
    pub(crate) async fn add(&mut self, folder: &NewFolder, join: bool) -> Result<(), Failure> {
        let key = if join {
            self.check_joining().await?;
            let key = self
                .console
                .secret_key("Folder key (it is not shown as you type):")?;
            if key.expose().is_empty() {
                return Err(Failure::said("No key was given, so nothing was done."));
            }
            if self.raise_instead(&key).await? {
                return Ok(());
            }
            Some(key)
        } else {
            None
        };
        let make = |confirm| AddFolderRequest {
            path: folder.path.clone(),
            name: folder.name.clone(),
            create: Some(folder.create),
            key: key.clone(),
            switches: Some(folder.switches.clone()).filter(|switches| !switches.is_empty()),
            confirm,
        };
        let mut answer = self.confirmed::<AddFolder>(&[], make).await;
        if let Err(Failure::Refused { error, .. }) = &answer
            && error.code == ErrorCode::SetupUnanswered
        {
            self.answer_setup_first().await?;
            answer = self.confirmed::<AddFolder>(&[], make).await;
        }
        let answer = answer?;
        let words = if join {
            format!(
                "You joined the folder. \"licketysync peers\" lists the devices that have it as \
                 they connect. {NO_SYNC_YET}"
            )
        } else {
            format!(
                "The folder is added. To share it, so that others can read it, run \
                 \"licketysync key show {} --tier read\".",
                answer.value.r#ref
            )
        };
        self.finish(&answer, &words)
    }

    /// Asks the setup's questions, which the service needs answered before
    /// there is a folder.
    async fn answer_setup_first(&mut self) -> Result<(), Failure> {
        if !self.console.can_ask() {
            self.console.note(
                "To use the recommended settings, run \"licketysync setup --recommended\". \
                 \"licketysync setup\" explains them.",
            )?;
            return Err(Failure::refused(ErrorCode::SetupUnanswered));
        }
        self.console.note(ErrorCode::SetupUnanswered.message())?;
        self.answer_setup(false).await?;
        Ok(())
    }

    /// Finds out what would refuse a key before the person takes the trouble
    /// to give it.
    async fn check_joining(&mut self) -> Result<(), Failure> {
        let service = self.client.call::<GetService>(&[], &()).await?.value;
        if !service.setup_answered {
            self.answer_setup_first().await?;
        }
        match service.key_store {
            KeyStoreState::Locked => Err(Failure::refused(ErrorCode::KeyStoreLocked)),
            KeyStoreState::Missing => Err(Failure::refused(ErrorCode::KeyStoreMissing)),
            KeyStoreState::Open | KeyStoreState::Other => Ok(()),
        }
    }

    /// Says what a key allows. When its folder is here already and the key
    /// allows more than this device's, offers to use it there; whether it did.
    async fn raise_instead(&mut self, key: &Secret) -> Result<bool, Failure> {
        let input = KeyInput { key: key.clone() };
        let inspected = self.client.call::<InspectKey>(&[], &input).await?.value;
        self.console.note(&format!(
            "{}: {}.",
            inspected.tier.name(),
            inspected.tier.label()
        ))?;
        let Some(folder) = inspected.r#ref else {
            return Ok(false);
        };
        let here = match inspected.held {
            // The service says that the folder is here already.
            Some(held) if !allows_more(inspected.tier, held) => return Ok(false),
            Some(held) => format!(
                "Its folder is on this device already, with a key that allows less. {}: {}.",
                held.name(),
                held.label()
            ),
            None => {
                "Its folder is on this device already, but the folder's key is gone.".to_owned()
            }
        };
        self.console.note(&here)?;
        if !self.yes {
            if !self.console.can_ask() {
                return Err(Failure::said(
                    "Nothing was changed. To use this key for the folder you have, add --yes.",
                ));
            }
            if !self.agrees("Use this key for the folder you have?")? {
                return Err(Failure::said("Nothing was changed."));
            }
        }
        let number = folder.to_string();
        let answer = self.client.call::<RaiseFolder>(&[&number], &input).await?;
        self.finish(&answer, "The folder you have uses this key now.")?;
        Ok(true)
    }

    /// `key show`. The warnings come before the key, and beside it, so that a
    /// script gets the key alone.
    pub(crate) async fn key_show(
        &mut self,
        named: &str,
        tier: Tier,
        form: KeyForm,
        addresses: bool,
    ) -> Result<(), Failure> {
        let folder = self.folder(named).await?;
        let number = folder.r#ref.to_string();
        if allows_more(tier, folder.tier) {
            // Before a passphrase is asked for in vain.
            return Err(Failure::refused(ErrorCode::KeyNotHeld));
        }
        self.console.note(tier.key_warning())?;
        if form == KeyForm::Words {
            self.console.note(WORDS_WARNING)?;
        }
        if addresses {
            self.console.note(
                "The link holds this device's addresses, so whoever sees it can tell where this \
                 device is on the internet.",
            )?;
        }
        let mut request = ShowKey {
            tier,
            form,
            addresses: addresses.then_some(true),
            passphrase: None,
        };
        if tier == Tier::Write {
            let service = self.client.call::<GetService>(&[], &()).await?.value;
            if service.prompt {
                self.console
                    .note("Your computer now asks whether it is you.")?;
            } else if service.key_store_lock == Some(KeyStoreLock::Passphrase) {
                request.passphrase = Some(self.console.secret("Passphrase:")?);
            }
            // With neither, the service's answer says what to do.
        }
        let parts = [number.as_str()];
        let mut answer = self.client.call::<ShowFolderKey>(&parts, &request).await;
        if let Err(Failure::Refused { error, .. }) = &answer
            && error.code == ErrorCode::WrongPassphrase
            && request.passphrase.is_none()
        {
            self.console.note(NOBODY_ASKED)?;
            request.passphrase = Some(self.console.secret("Passphrase:")?);
            answer = self.client.call::<ShowFolderKey>(&parts, &request).await;
        }
        let answer = answer?;
        if self.json {
            return self.print_json(&answer.raw);
        }
        let key = answer.value.key.expose();
        if form == KeyForm::Words && self.console.is_shown() {
            // Numbered, to be copied by hand.
            for (i, word) in key.split_whitespace().enumerate() {
                self.console
                    .key(&Zeroizing::new(format!("{:>2}. {word}", i + 1)))?;
            }
            return Ok(());
        }
        Ok(self.console.key(key)?)
    }

    /// `key passphrase`.
    pub(crate) async fn key_passphrase(&mut self) -> Result<(), Failure> {
        let service = self.client.call::<GetService>(&[], &()).await?.value;
        self.console.note(
            "The passphrase protects the keys of your folders on this device. From now on they \
             are locked each time LicketySync starts, and nothing syncs until you run \
             \"licketysync unlock\" and type it. Nobody can tell you the passphrase if you \
             forget it.",
        )?;
        let old = if service.key_store_lock == Some(KeyStoreLock::Passphrase) {
            Some(self.console.secret("The passphrase until now:")?)
        } else {
            None
        };
        let new = self.console.secret("The new passphrase:")?;
        if !self.console.can_ask() && !self.console.at_end()? {
            // Such as an old one where there is none, which would become the
            // new one.
            return Err(Failure::said(if old.is_some() {
                "Give two lines: the passphrase until now, then the new one. Nothing was changed."
            } else {
                "There is no passphrase yet, so give one line, the new one. Nothing was changed."
            }));
        }
        if new.expose().is_empty() {
            return Err(Failure::said(
                "A passphrase cannot be empty. Nothing was changed.",
            ));
        }
        if self.console.can_ask() && self.console.secret("The new passphrase again:")? != new {
            return Err(Failure::said(
                "The two passphrases are not the same. Nothing was changed.",
            ));
        }
        match service.key_store_lock {
            Some(KeyStoreLock::Keyring) => self.console.note(KEYRING_ASKS)?,
            // The service tries again to delete one it could not before.
            Some(KeyStoreLock::Passphrase) => self
                .console
                .note("If this computer's keyring still has an old key, it may ask you now.")?,
            _ => {}
        }
        let request = SetPassphrase { old, new };
        match self.client.call::<ChangePassphrase>(&[], &request).await {
            Err(Failure::Refused { error, raw }) if error.code == ErrorCode::KeyringEntryLeft => {
                // The passphrase is set, so this is done, with a warning.
                if self.json {
                    self.print_json(&raw)?;
                }
                let warning = Failure::Refused { error, raw };
                Ok(self.console.note(&warning.to_string())?)
            }
            answer => self.finish(&answer?, "Your passphrase is set."),
        }
    }

    /// `unlock`.
    pub(crate) async fn unlock(&mut self) -> Result<(), Failure> {
        let service = self.client.call::<GetService>(&[], &()).await?.value;
        let passphrase = if service.key_store_lock == Some(KeyStoreLock::Passphrase) {
            Some(self.console.secret("Passphrase:")?)
        } else {
            if service.key_store == KeyStoreState::Locked {
                self.console.note(KEYRING_ASKS)?;
            }
            None
        };
        let mut request = UnlockKeyStore { passphrase };
        let mut answer = self.client.call::<UnlockKeys>(&[], &request).await;
        if let Err(Failure::Refused { error, .. }) = &answer
            && error.code == ErrorCode::WrongPassphrase
            && request.passphrase.is_none()
        {
            // One was set since the service was asked.
            request.passphrase = Some(self.console.secret("Passphrase:")?);
            answer = self.client.call::<UnlockKeys>(&[], &request).await;
        }
        self.finish(&answer?, "Your folder keys are unlocked.")
    }
}
