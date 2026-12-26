// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What every command shares: the service, the terminal, and asking before
//! something is done.

use licketysync_api::folders::{Consequence, Folder};
use licketysync_api::route::{GetFolder, ListFolders, Query};
use licketysync_api::{Endpoint, ErrorCode, Page};
use serde_json::Value;

use crate::client::{Answer, Client, Dial};
use crate::console::Console;
use crate::failure::Failure;
use crate::text::count;

/// How often a request is asked about again because what it would do changed.
const MAX_ASKED: usize = 10;

/// A command at work.
pub(crate) struct App<D, C> {
    /// The service.
    pub(crate) client: Client<D>,
    /// The terminal.
    pub(crate) console: C,
    /// Print the service's answers as they come.
    pub(crate) json: bool,
    /// Everything is confirmed beforehand.
    pub(crate) yes: bool,
}

impl<D: Dial, C: Console> App<D, C> {
    /// Says something to a person; with `--json`, beside the answer.
    pub(crate) fn say(&mut self, text: &str) -> Result<(), Failure> {
        if self.json {
            self.console.note(text)?;
        } else {
            self.console.line(text)?;
        }
        Ok(())
    }

    /// Ends a command: prints the service's answer with `--json`, or else the
    /// words.
    pub(crate) fn finish<T>(&mut self, answer: &Answer<T>, words: &str) -> Result<(), Failure> {
        if self.json {
            self.print_json(&answer.raw)
        } else {
            self.say(words)
        }
    }

    /// Prints an answer as it came.
    pub(crate) fn print_json(&mut self, raw: &[u8]) -> Result<(), Failure> {
        // It was read as JSON, so it is text.
        let text = std::str::from_utf8(raw).unwrap_or_default();
        Ok(self.console.json(text)?)
    }

    /// Prints JSON put together from several answers.
    pub(crate) fn print_value(&mut self, value: &Value) -> Result<(), Failure> {
        Ok(self.console.json(&value.to_string())?)
    }

    /// Asks a question that is answered with yes or no; anything but yes is
    /// no.
    pub(crate) fn agrees(&mut self, question: &str) -> Result<bool, Failure> {
        let answer = self.console.ask(&format!("{question} [yes/no]"))?;
        let answer = answer.unwrap_or_default().to_lowercase();
        Ok(matches!(answer.as_str(), "y" | "yes"))
    }

    /// Asks a question with yes chosen: Enter is yes too, and an end of the
    /// input is no.
    pub(crate) fn agrees_by_default(&mut self, question: &str) -> Result<bool, Failure> {
        let answer = self
            .console
            .ask(&format!("{question} [Enter for yes, or no]"))?;
        Ok(answer.is_some_and(|answer| matches!(answer.to_lowercase().as_str(), "" | "y" | "yes")))
    }

    /// Sends a request that may need confirming (†): shows what it will do and
    /// asks, unless `--yes` said so already. `make` builds the request with
    /// the value that confirms it.
    pub(crate) async fn confirmed<E: Endpoint>(
        &mut self,
        parts: &[&str],
        make: impl Fn(Option<String>) -> E::Request,
    ) -> Result<Answer<E::Answer>, Failure> {
        let mut confirm = None;
        // More than once only when what it would do changed in between.
        for _ in 0..MAX_ASKED {
            let refused = match self.client.call::<E>(parts, &make(confirm.take())).await {
                Err(Failure::Refused { error, raw }) if error.code == ErrorCode::ConfirmNeeded => {
                    (error, raw)
                }
                done => return done,
            };
            let (mut error, raw) = refused;
            if !self.yes {
                self.explain(error.details.consequences.as_deref().unwrap_or_default())
                    .await?;
            }
            if !self.yes && !self.console.can_ask() {
                if self.json {
                    return Err(Failure::Refused { error, raw });
                }
                return Err(Failure::said(
                    "Nothing was changed. To go on without being asked, add --yes.",
                ));
            }
            if !self.yes && !self.agrees("Go on?")? {
                return Err(Failure::said("Nothing was changed."));
            }
            confirm = error.details.confirm.take();
        }
        Err(Failure::said(
            "What this would do keeps changing, so nothing was done. Try again later.",
        ))
    }

    /// Says what a request will do, and to which folder.
    async fn explain(&mut self, consequences: &[Consequence]) -> Result<(), Failure> {
        let folders = if consequences
            .iter()
            .any(|consequence| consequence.r#ref.is_some())
        {
            self.folders().await?.0
        } else {
            Vec::new()
        };
        self.console.note("This is what will happen:")?;
        for consequence in consequences {
            let folder = folders.iter().find(|f| Some(f.r#ref) == consequence.r#ref);
            let name = folder.map(|folder| format!("\"{}\"", folder.name));
            let files = consequence.files.map(|files| count(files, "file", "files"));
            let about: Vec<String> = name.into_iter().chain(files).collect();
            let about = if about.is_empty() {
                String::new()
            } else {
                format!("{}: ", about.join(", "))
            };
            self.console
                .note(&format!("- {about}{}", consequence.message))?;
        }
        Ok(())
    }

    /// Every folder.
    pub(crate) async fn folders(&self) -> Result<(Vec<Folder>, Value), Failure> {
        let next = |page: &Page<Folder>| page.next;
        let (pages, whole) = self
            .client
            .list::<ListFolders>(&[], Query::default(), next)
            .await?;
        Ok((
            pages.into_iter().flat_map(|page| page.items).collect(),
            whole,
        ))
    }

    /// The folder a person named, by its name or its number.
    pub(crate) async fn folder(&self, named: &str) -> Result<Folder, Failure> {
        let (mut folders, _) = self.folders().await?;
        if let Some(at) = folders.iter().position(|f| f.r#ref.to_string() == named) {
            return Ok(folders.swap_remove(at));
        }
        folders.retain(|folder| folder.name == named);
        if folders.len() > 1 {
            let mut numbers = Vec::new();
            for folder in &folders {
                let number = folder.r#ref.to_string();
                let detail = self.client.call::<GetFolder>(&[&number], &()).await?;
                numbers.push(format!("{number} ({})", detail.value.path));
            }
            return Err(Failure::said(format!(
                "Several folders are called \"{named}\". Use the number of the one you mean: {}.",
                numbers.join(", ")
            )));
        }
        folders.pop().ok_or_else(|| {
            Failure::said(format!(
                "There is no folder called \"{named}\" on this device. \
                 \"licketysync folder list\" shows them all."
            ))
        })
    }
}
