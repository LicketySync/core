// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the service does every now and then. It waits for a keyring that opens
//! late (`spec/keys.md` §8.2): a service that starts at sign-in can be there
//! before it, and nobody may ask for the service's state for days. And it
//! writes down when other devices with a write key were last seen
//! (`spec/local-api.md` §7.1.2).

use std::sync::Arc;

use licketysync_api::limits::OWN_LOOK;
use tokio::task::spawn_blocking;

use super::server::App;

/// Has the backend look again and again.
pub(super) async fn watch(app: Arc<App>) {
    loop {
        app.clock.wait(OWN_LOOK).await;
        let backend = app.backend.clone();
        let look = move || {
            backend.look_at_keyring();
            backend.note_devices();
        };
        // It fails only when the look panicked or the service ends.
        if spawn_blocking(look).await.is_err() {
            return;
        }
    }
}
