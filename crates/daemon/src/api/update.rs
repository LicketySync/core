// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Going over to the program that an update put in this one's place
//! (`spec/local-api.md` §7.1).

use std::sync::Arc;
use std::time::Duration;

use licketysync_api::event::Changed;
use licketysync_api::limits::{UPDATE_LOOK, UPDATE_STILL};
use tokio::task::spawn_blocking;

use super::server::{App, Ending};
use crate::program::FileId;

/// Says when an update has come or gone. On Linux it also has the service
/// restart, once the new program has been still for a while and nobody would
/// notice.
pub(super) async fn watch(app: Arc<App>) {
    let mut seen: Option<(FileId, Duration)> = None;
    loop {
        app.clock.wait(UPDATE_LOOK).await;
        let program = app.program.clone();
        // It fails only when the look panicked or the service ends.
        let Ok(now) = spawn_blocking(move || program.update()).await else {
            return;
        };
        if now != seen.map(|(file, _)| file) {
            seen = now.map(|file| (file, app.clock.total()));
            app.changes.mark(Changed::Service, None);
        }
        let is_still =
            seen.is_some_and(|(_, since)| app.clock.total().saturating_sub(since) >= UPDATE_STILL);
        if cfg!(target_os = "linux") && is_still {
            restart_unnoticed(&app).await;
        }
    }
}

async fn restart_unnoticed(app: &Arc<App>) {
    let asked = app.clone();
    // What is wrong with the new program the person hears when they ask for
    // the restart.
    let prepared = spawn_blocking(move || asked.prepare_restart().is_ok());
    if !prepared.await.unwrap_or(false) || !app.is_quiet() {
        return;
    }
    // After that, and quiet still afterwards: so no unlock is missed.
    let asked = app.clone();
    let locks_keys = spawn_blocking(move || {
        let service = asked.backend.service();
        service.map_or(true, |service| service.end_locks_keys())
    });
    if !locks_keys.await.unwrap_or(true) && app.is_quiet() {
        app.browser.end_unused(app, Ending::Restart).await;
    }
}
