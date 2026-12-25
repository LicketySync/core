// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! An update that waits for a restart (`local-api.md` 7.1).

use leptos::prelude::*;
use licketysync_api::service::{ServiceInfo, UpdateState};
use licketysync_api::texts::UNLOCK_AFTERWARDS;

use crate::app::{App, Doing};
use crate::parts::{ActionButton, FailureNote, Icon, Pic};

/// Says what became of an update, if there is one, and offers the restart
/// where that starts it.
#[component]
pub fn UpdateBanner() -> impl IntoView {
    let app = App::get();
    let update = Memo::new(move |_| app.service.with(|s| s.update).flatten());
    let is_ready = move || update.get() == Some(UpdateState::Ready);
    // What the restart locks again.
    let locks = Memo::new(move |_| app.service.with(ServiceInfo::end_locks_keys) == Some(true));
    let doing = Doing::default();
    let restart = move |()| doing.start(app.link.restart(locks.get_untracked()));
    view! {
        <Show when=move || update.get().is_some()>
            <div class="note note-sun note-update">
                <Pic icon=Icon::Arrows/>
                <div class="note-body">
                    <p>
                        <strong>{move || update.get().map(UpdateState::label)}</strong>
                        <Show when=is_ready>
                            " This page closes then, and you open LicketySync again from the applications menu."
                        </Show>
                    </p>
                    <Show when=move || is_ready() && locks.get()>
                        <p>{UNLOCK_AFTERWARDS}</p>
                    </Show>
                    <Show when=is_ready>
                        <div class="form-actions form-actions-start">
                            <ActionButton
                                doing
                                label="Restart LicketySync"
                                class="button button-small"
                                on_click=Callback::new(restart)
                            />
                        </div>
                    </Show>
                    <FailureNote failure=Signal::derive(move || doing.failure())/>
                </div>
            </div>
        </Show>
    }
}
