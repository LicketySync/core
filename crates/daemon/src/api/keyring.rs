// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Waiting for a keyring that opens late (`spec/keys.md` §8.2): a service
//! that starts at sign-in can be there before it, and nobody may ask for the
//! service's state for days.

use std::sync::Arc;

use licketysync_api::limits::KEYRING_LOOK;
use tokio::task::spawn_blocking;

use super::server::App;

/// Has the backend look again and again.
pub(super) async fn watch(app: Arc<App>) {
    loop {
        app.clock.wait(KEYRING_LOOK).await;
        let backend = app.backend.clone();
        // It fails only when the look panicked or the service ends.
        if spawn_blocking(move || backend.look_at_keyring())
            .await
            .is_err()
        {
            return;
        }
    }
}
