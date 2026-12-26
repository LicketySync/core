// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `licketysync stop` and `licketysync restart` (`spec/local-api.md` section
//! 7.1): each waits until it is so.

use licketysync_api::route::{GetService, RestartService, StopService};
use licketysync_api::service::{ServiceInfo, UpdateState};
use licketysync_api::texts::UNLOCK_AFTERWARDS;
use licketysync_api::{Empty, limits};
use serde_json::json;

use crate::app::App;
use crate::client::{Answer, Dial};
use crate::console::Console;
use crate::failure::Failure;
use crate::open::{LOOK_AGAIN, looks_in};

impl<D: Dial, C: Console> App<D, C> {
    /// `stop`. That none runs is what was asked for.
    pub(crate) async fn stop(&mut self) -> Result<(), Failure> {
        self.end_service().await?;
        if self.json {
            self.print_value(&json!({}))
        } else {
            self.say("LicketySync is stopped. Nothing syncs until you open it again.")
        }
    }

    /// Stops the service and waits until it has ended; `false` when there was
    /// none.
    pub(crate) async fn end_service(&mut self) -> Result<bool, Failure> {
        let ended = tokio::time::timeout(limits::RESTART_WAIT, async {
            let runs = self.ask_to_stop().await?;
            if runs {
                self.until_ended().await?;
            }
            Ok(runs)
        });
        ended.await.unwrap_or_else(|_| {
            Err(Failure::said(
                "LicketySync takes too long to stop. Look with \"licketysync status\".",
            ))
        })
    }

    /// Whether a service was told to stop; `false` when there is none.
    async fn ask_to_stop(&mut self) -> Result<bool, Failure> {
        let mut missed = 0;
        loop {
            match self.client.call::<StopService>(&[], &Empty {}).await {
                Ok(_) => return Ok(true),
                // It may start again, so it is asked until it hears it.
                Err(failure) if failure.is_ending() => {}
                Err(Failure::NotRunning) if self.stays_away(&mut missed)? => return Ok(false),
                Err(Failure::NotRunning) => {}
                Err(failure) => return Err(failure),
            }
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    }

    async fn until_ended(&mut self) -> Result<(), Failure> {
        let mut missed = 0;
        loop {
            match self.client.call::<GetService>(&[], &()).await {
                Ok(_) => {
                    return Err(Failure::said(
                        "LicketySync stopped, and something started it again at once.",
                    ));
                }
                Err(failure) if failure.is_ending() => {}
                Err(Failure::NotRunning) if self.stays_away(&mut missed)? => return Ok(()),
                Err(Failure::NotRunning) => {}
                Err(failure) => return Err(failure),
            }
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    }

    /// Whether the service that was `missed` so often, and now again, is not
    /// only on its way out or back.
    fn stays_away(&mut self, missed: &mut usize) -> Result<bool, Failure> {
        *missed += 1;
        if self.client.has_gone() || *missed > looks_in(limits::GONE_WAIT) {
            return Ok(true);
        }
        if *missed == looks_in(limits::REOPEN_WAIT) {
            self.console
                .note("Waiting to see whether LicketySync starts again...")?;
        }
        Ok(false)
    }

    /// `restart`.
    pub(crate) async fn restart(&mut self) -> Result<(), Failure> {
        let before = self.client.call::<GetService>(&[], &()).await?.value;
        if before.end_locks_keys() {
            self.console.note(UNLOCK_AFTERWARDS)?;
        }
        self.client.call::<RestartService>(&[], &Empty {}).await?;
        let back = tokio::time::timeout(limits::RESTART_WAIT, self.until_back());
        let now = back.await.unwrap_or_else(|_| {
            Err(Failure::said(
                "LicketySync did not start again. Run \"licketysync serve\" in a terminal to see \
                 why.",
            ))
        })?;
        if now.value.update == Some(UpdateState::Failed) {
            self.console.note(UpdateState::Failed.label())?;
        }
        let words = format!("LicketySync {} runs now.", now.value.version);
        self.finish(&now, &words)
    }

    /// Waits for the next service. The one before gives no such answer once
    /// it has agreed to restart.
    async fn until_back(&self) -> Result<Answer<ServiceInfo>, Failure> {
        loop {
            match self.client.call::<GetService>(&[], &()).await {
                Err(Failure::NotRunning) => {}
                Err(failure) if failure.is_ending() => {}
                answer => return answer,
            }
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    }
}
