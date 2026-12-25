// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `licketysync open` (`spec/local-api.md` section 3.1): starts the service if
//! it is not running, gets a code to sign in with, and starts the browser.

use std::time::Duration;

use licketysync_api::route::{GetService, MakeSignInCode};
use licketysync_api::{Empty, Secret, limits};

use crate::app::App;
use crate::client::Dial;
use crate::console::Console;
use crate::failure::Failure;

/// The time between two looks for the service.
pub(crate) const LOOK_AGAIN: Duration = Duration::from_millis(100);

/// How many looks fit in this time.
pub(crate) fn looks_in(time: Duration) -> usize {
    usize::try_from(time.as_millis() / LOOK_AGAIN.as_millis()).unwrap_or(usize::MAX)
}

/// What `open` needs of the computer.
pub(crate) trait Desktop {
    /// Starts the service, which goes on when this program ends.
    fn start_service(&mut self) -> Result<(), Failure>;
    /// Whether the service that was started has ended again, and why.
    fn ended(&mut self) -> Option<Ended>;
    /// Starts the person's browser; whether it started.
    async fn open_browser(&mut self, link: &Secret) -> bool;
    /// Tells the person something where there is no terminal.
    fn tell(&mut self, text: &str);
}

/// Why a service that was started ended at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    /// Another one runs, or is about to.
    OtherRuns,
    /// It could not start.
    Failed,
}

impl<D: Dial, C: Console> App<D, C> {
    /// `open`. What goes wrong is said in a desktop message when nobody sees a
    /// terminal, as when the application menu ran this.
    pub(crate) async fn open<S: Desktop>(
        &mut self,
        desktop: &mut S,
        browser: bool,
    ) -> Result<(), Failure> {
        let done = self.open_page(desktop, browser).await;
        if let Err(failure) = &done
            && !self.console.is_shown()
        {
            desktop.tell(&failure.to_string());
        }
        done
    }

    async fn open_page<S: Desktop>(
        &mut self,
        desktop: &mut S,
        browser: bool,
    ) -> Result<(), Failure> {
        let shown = self.console.is_shown();
        let wait = tokio::time::timeout(limits::OPEN_WAIT, async {
            self.reach(desktop).await?;
            if !browser && !shown {
                return Err(Failure::said(
                    "The link signs in whoever has it, so it is shown in a terminal only. Run \
                     \"licketysync open --no-browser\" in one.",
                ));
            }
            loop {
                match self.client.call::<MakeSignInCode>(&[], &Empty {}).await {
                    // Between the two it began to restart.
                    Err(failure)
                        if failure.is_ending() || matches!(failure, Failure::NotRunning) =>
                    {
                        tokio::time::sleep(LOOK_AGAIN).await;
                        self.reach(desktop).await?;
                    }
                    answer => return answer,
                }
            }
        });
        let answer = wait.await.unwrap_or_else(|_| {
            Err(Failure::said(
                "LicketySync takes too long to start. Try again in a minute.",
            ))
        })?;
        let link = answer.value.link();
        let opened = browser && desktop.open_browser(&link).await;
        // The link signs in whoever has it, so it goes to a terminal only:
        // elsewhere it could end up in the system's journal.
        if !shown {
            return if opened {
                Ok(())
            } else {
                Err(Failure::said(
                    "No browser could be started. Run \"licketysync open\" in a terminal to get \
                     a link you can open yourself.",
                ))
            };
        }
        self.console.line(if opened {
            "LicketySync opens in your browser. If it does not, open this link on this computer:"
        } else {
            "Open this link in a browser on this computer:"
        })?;
        self.console.key(link.expose())?;
        self.console
            .line("It works once, within a minute. Do not give it to anyone.")?;
        Ok(())
    }

    /// Waits until the service answers, and starts it if it is not there.
    async fn reach<S: Desktop>(&self, desktop: &mut S) -> Result<(), Failure> {
        let mut started = false;
        let mut missed = 0;
        let mut ended = None;
        loop {
            match self.client.call::<GetService>(&[], &()).await {
                // Its token says that it may be starting again. Another one
                // could then take the lock before it.
                Err(Failure::NotRunning)
                    if !started
                        && missed < looks_in(limits::REOPEN_WAIT)
                        && !self.client.has_gone() =>
                {
                    missed += 1;
                    tokio::time::sleep(LOOK_AGAIN).await;
                    continue;
                }
                Err(Failure::NotRunning) => {}
                // It stops, or starts again.
                Err(failure) if failure.is_ending() => {
                    tokio::time::sleep(LOOK_AGAIN).await;
                    continue;
                }
                answer => return answer.map(|_| ()),
            }
            if ended == Some(Ended::Failed) {
                return Err(Failure::said(
                    "LicketySync did not start. Run \"licketysync serve\" in a terminal to see why.",
                ));
            }
            if !started {
                desktop.start_service()?;
                started = true;
            } else if ended.is_none() {
                // Looks once more after a failure, and goes on looking when
                // another one was faster and is still starting.
                ended = desktop.ended();
            }
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    }
}
