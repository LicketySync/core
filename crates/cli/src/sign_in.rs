// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `licketysync start-at-sign-in`, and the setup's last question
//! (`spec/local-api.md` section 7.1.1).

use licketysync_api::route::{GetSignInStart, SetSignInStart};
use licketysync_api::service::{SetSignInStart as Turn, SignInStart, SignInState};
use licketysync_api::texts::{ONLY_WHEN_OPENED, SIGN_IN_NAME, SIGN_IN_QUESTION};

use crate::app::App;
use crate::client::Dial;
use crate::console::Console;
use crate::failure::Failure;

/// What turns it on.
const TURN_ON: &str = "licketysync start-at-sign-in on";

impl<D: Dial, C: Console> App<D, C> {
    /// `start-at-sign-in`.
    pub(crate) async fn show_sign_in_start(&mut self) -> Result<(), Failure> {
        let answer = self.client.call::<GetSignInStart>(&[], &()).await?;
        if self.json {
            return self.print_json(&answer.raw);
        }
        self.say_sign_in_start(&answer.value)
    }

    /// `start-at-sign-in on` and `off`.
    pub(crate) async fn set_sign_in_start(&mut self, on: bool) -> Result<(), Failure> {
        let request = Turn { on };
        let answer = self.client.call::<SetSignInStart>(&[], &request).await?;
        if self.json {
            return self.print_json(&answer.raw);
        }
        self.say_sign_in_start(&answer.value)
    }

    fn say_sign_in_start(&mut self, now: &SignInStart) -> Result<(), Failure> {
        self.say(&format!("{SIGN_IN_NAME}: {}", now.state.label()))?;
        if let Some(other) = &now.other {
            self.say(&format!("  {other}"))?;
        }
        Ok(())
    }

    /// The line about it in the list of settings. A system that does not
    /// answer spoils no list.
    pub(crate) async fn list_sign_in_start(&mut self) -> Result<(), Failure> {
        self.say("")?;
        match self.client.call::<GetSignInStart>(&[], &()).await {
            Ok(now) => self.say_sign_in_start(&now.value)?,
            Err(why @ Failure::Refused { .. }) => self.say(&why.to_string())?,
            Err(why) => return Err(why),
        }
        self.say("  Change it with \"licketysync start-at-sign-in on\" or \"off\".")
    }

    /// The setup's last question. Its settings are saved already, so what
    /// goes wrong here is said and fails nothing. `ask` is not there for a
    /// setup without questions, which registers nothing.
    pub(crate) async fn ask_sign_in_start(&mut self, ask: bool) -> Result<(), Failure> {
        let now = match self.client.call::<GetSignInStart>(&[], &()).await {
            Ok(now) => now.value,
            Err(why @ Failure::Refused { .. }) => return self.say(&why.to_string()),
            Err(why) => return Err(why),
        };
        match now.state {
            SignInState::Off => {}
            // What the person set up elsewhere is not asked about again.
            SignInState::OffInSystem | SignInState::AnotherCopy => {
                return self.say_sign_in_start(&now);
            }
            _ => return Ok(()),
        }
        if !ask {
            return self.say(&format!(
                "To have LicketySync start when you sign in, run \"{TURN_ON}\"."
            ));
        }
        if !self.agrees_by_default(SIGN_IN_QUESTION)? {
            return self.say(ONLY_WHEN_OPENED);
        }
        match self
            .client
            .call::<SetSignInStart>(&[], &Turn { on: true })
            .await
        {
            Ok(now) => self.say_sign_in_start(&now.value),
            Err(why @ Failure::Refused { .. }) => self.say(&why.to_string()),
            Err(why) => Err(why),
        }
    }
}
