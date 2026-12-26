// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `licketysync forget-this-computer` (`spec/local-api.md` section 7.1.2):
//! offers to show the keys while the service runs, stops it, says exactly what
//! goes and what stays, and erases it once the person agrees.

use licketysync_api::folders::{KeyForm, Tier};
use licketysync_daemon::forget::{Entry, Erased, Found, KEYRING_ENTRY, KnownFolder, Stays};
use serde_json::json;

use crate::app::App;
use crate::client::Dial;
use crate::console::Console;
use crate::failure::Failure;
use crate::text::ago;

const STOPPED: &str = "LicketySync is stopped. Start it again with \"licketysync open\".";

/// A computer that can forget LicketySync's data. No service may run.
pub(crate) trait Forgets {
    /// Finds what there is, and keeps any service from starting until it is
    /// erased or [`Self::leave`] is called; `None` when there is nothing.
    fn find(&mut self) -> Result<Option<Found>, Failure>;
    /// Erases what was found.
    fn erase(&mut self) -> Erased;
    /// Leaves it all as it is.
    fn leave(&mut self);
}

impl<D: Dial, C: Console> App<D, C> {
    /// `forget-this-computer`.
    pub(crate) async fn forget_this_computer(
        &mut self,
        computer: &mut impl Forgets,
    ) -> Result<(), Failure> {
        if !self.yes && (self.json || !self.console.can_ask()) {
            return Err(Failure::said(
                "Nothing was erased. This erases LicketySync's keys and settings for good. To do \
                 it without being asked, add --yes.",
            ));
        }
        if !self.yes && !self.offer_keys().await? {
            return self.say("Nothing was erased.");
        }
        let has_run = self.end_service().await?;
        let found = computer.find();
        if has_run && found.is_err() {
            self.console.note(STOPPED)?;
        }
        let Some(found) = found? else {
            if self.json {
                return self.print_value(&json!({"erased": false, "kept": null, "failed": []}));
            }
            return self.say("There is nothing of LicketySync to erase here.");
        };
        self.tell_found(&found)?;
        if !self.yes && !self.agrees("Erase it for good?")? {
            computer.leave();
            self.say("Nothing was erased.")?;
            if has_run {
                self.say(STOPPED)?;
            }
            return Ok(());
        }
        let erased = computer.erase();
        self.tell_erased(&found, &erased)
    }

    /// While the service runs, offers to show each key that gives full
    /// control, then asks whether to go on. Whether it does.
    async fn offer_keys(&mut self) -> Result<bool, Failure> {
        let folders = match self.folders().await {
            Ok((folders, _)) => folders,
            Err(Failure::NotRunning) => return Ok(true),
            Err(why) => {
                // One that does not work must not keep its data here.
                self.console.note(&why.to_string())?;
                Vec::new()
            }
        };
        let form = if KeyForm::Words.is_offered() {
            KeyForm::Words
        } else {
            KeyForm::String
        };
        for folder in folders.iter().filter(|folder| folder.tier == Tier::Write) {
            self.console.note(&format!(
                "This computer has the key that gives full control of \"{}\". Without a copy of \
                 it, here or on another device, nobody can change that folder's files for the \
                 others again.",
                folder.name
            ))?;
            if !self.console.is_shown() {
                // It would end up in a file here, which nothing erases.
                self.console.note(&format!(
                    "To see it, run \"licketysync key show {} --tier write\" in a terminal.",
                    folder.r#ref
                ))?;
            } else if self.agrees("Show the key now, so that you can keep a copy?")? {
                let number = folder.r#ref.to_string();
                let shown = self.key_show(&number, Tier::Write, form, false).await;
                if shown.is_err() {
                    self.console.note("Nothing was erased.")?;
                }
                shown?;
            }
        }
        self.agrees(
            "LicketySync stops now and looks at what it keeps here. You are asked again before \
             anything is erased. Go on?",
        )
    }

    /// Says what goes and what stays.
    fn tell_found(&mut self, found: &Found) -> Result<(), Failure> {
        let mut lines = vec!["This will be erased, for good:".to_owned()];
        if found.data {
            lines.push(format!(
                "- What LicketySync keeps in {}{}",
                found.data_dir.display(),
                if found.keys {
                    ": the keys to your folders, the list of them, and this device's identity"
                } else {
                    ""
                }
            ));
        }
        if found.keyring.contains(&Entry::Goes) {
            lines.push(
                "- The entry that opens those keys, in this computer's own store of passwords. \
                 Any other copy of that data folder cannot be opened then either"
                    .to_owned(),
            );
        }
        let settings = found.settings.as_ref();
        if let Some(settings) = settings.filter(|settings| settings.stays.is_none()) {
            lines.push(format!(
                "- Your settings: {}, and older copies beside it",
                settings.path.display()
            ));
        }
        if found.start {
            lines.push("- What starts LicketySync when you sign in".to_owned());
        }

        lines.push("This stays:".to_owned());
        lines.push(
            "- All files in your folders, and in each the hidden folder \".licketysync\", where \
             older versions of files are kept"
                .to_owned(),
        );
        for folder in found.folders.iter().flatten() {
            lines.push(format!("  {}: {}", folder.name, folder.path.display()));
        }
        if let Some((path, why)) = settings.and_then(|settings| {
            let why = match settings.stays? {
                Stays::Managed => "another program keeps it, or it is not yours to change",
                Stays::Synced => "it is in a folder that syncs",
                Stays::MaybeSynced => {
                    "it may be in a folder that syncs, as the list of your folders cannot be read"
                }
            };
            Some((&settings.path, why))
        }) {
            lines.push(format!("- {}, because {why}", path.display()));
        }
        for entry in &found.keyring {
            if let Entry::Shared(other) = entry {
                lines.push(format!(
                    "- The entry \"{KEYRING_ENTRY}\" in this computer's own store of passwords, as \
                     it also opens the keys in {}",
                    other.display()
                ));
            }
        }
        if found.keys && found.keyring.is_empty() {
            // Only the locked file would say so.
            lines.push(format!(
                "- Any entry \"{KEYRING_ENTRY}\" in this computer's own store of passwords, as \
                 LicketySync cannot tell whether it is from this data folder. You can remove it \
                 there"
            ));
        }
        if found.data {
            lines.push(
                "- Copies in backups, and what can be recovered from the disk. Before you give \
                 the computer away, erase its whole disk too"
                    .to_owned(),
            );
        }
        lines.push("- LicketySync itself, the program".to_owned());
        if found.keys {
            lines.extend(warnings(found.folders.as_deref(), self.console.now()));
        }
        for line in lines {
            self.console.note(&line)?;
        }
        Ok(())
    }

    fn tell_erased(&mut self, found: &Found, erased: &Erased) -> Result<(), Failure> {
        for why in &erased.failed {
            self.console.note(why)?;
        }
        if self.json {
            let kept = erased.kept.as_ref().map(|dir| dir.display().to_string());
            self.print_value(&json!({
                "erased": !erased.remains, "kept": kept, "failed": erased.failed,
            }))?;
        } else {
            if erased.failed.is_empty() {
                self.say(if found.data {
                    "This computer has forgotten your keys and settings. Your files stay."
                } else {
                    "LicketySync no longer starts when you sign in. Your files stay."
                })?;
            }
            if let Some(dir) = &erased.kept {
                self.say(&format!(
                    "The folder {} is still there. Whatever is in it is not LicketySync's, or \
                     could not be removed.",
                    dir.display()
                ))?;
            }
        }
        if erased.failed.is_empty() {
            Ok(())
        } else {
            // All of it was said.
            Err(Failure::Found)
        }
    }
}

/// What losing the keys means, and what is known of each folder; `None` for a
/// list that cannot be read. The keys themselves cannot be read here, and the
/// list may be older than they are, so it never says that no such key goes.
fn warnings(folders: Option<&[KnownFolder]>, now: u64) -> Vec<String> {
    let mut lines = vec![
        "If this computer has the last key with full control of a folder, nobody can change its \
         files for the others once that key is gone."
            .to_owned(),
    ];
    let full = |folder: &&KnownFolder| folder.full_control;
    for folder in folders.iter().copied().flatten().filter(full) {
        let name = &folder.name;
        lines.push(match folder.other_seen {
            // The clock was changed since.
            Some(seen) if seen > now => format!(
                "- \"{name}\": another device that says it has full control was connected once, but \
                 we can't say when."
            ),
            Some(seen) => format!(
                "- \"{name}\": another device that says it has full control was last connected {}.",
                ago(now, seen)
            ),
            None => format!("- \"{name}\": we don't know of another device with full control."),
        });
    }
    lines.push(
        match folders {
            None => {
                "The list of your folders cannot be read, so LicketySync cannot say which keys go."
            }
            Some(_) if lines.len() == 1 => {
                "In the list of your folders, no key gives full control. The list may be older \
                 than the keys, though."
            }
            Some(_) => {
                "In the list of your folders, no other key gives full control. The list may be \
                 older than the keys, though."
            }
        }
        .to_owned(),
    );
    lines.push(
        "To keep a copy of a key first, answer no. Then run \"licketysync open\" and \"licketysync \
         key show FOLDER --tier write\"."
            .to_owned(),
    );
    lines
}
