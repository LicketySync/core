// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The device's settings, applied all at once or not at all.

use leptos::prelude::*;
use licketysync_api::ErrorCode;
use licketysync_api::folders::Confirm;
use licketysync_api::route::{
    ApplySettings, ApplyToFolders, GetSettings, Query, SignOut, SignOutAll,
};
use licketysync_api::settings::{SettingId, SettingState, Settings};
use licketysync_api::texts::{ADVANCED_NAME, DEVICE_NAME};

use crate::app::{App, Doing};
use crate::draft::{Draft, Edit, SettingsDraft};
use crate::parts::{
    ActionButton, ApplyBar, ArchiveField, FailureNote, Heading, Numbers, Piece, Setting, TextField,
    Tick,
};
use crate::view::View;

use super::settings_file::{FileNotes, is_shut};
use super::sign_in_start::{SignInCard, next_step};

#[component]
pub fn SettingsView() -> impl IntoView {
    let app = App::get();
    let draft = app.draft;
    let doing = Doing::default();
    let numbers = Numbers::default();
    let ids = Memo::new(move |_| {
        app.settings
            .with(|s| s.connectivity.iter().map(|c| c.id).collect::<Vec<_>>())
    });
    // Reads the draft against the settings as they are now.
    let shown = move |read: fn(&SettingsDraft, &Settings) -> String| {
        Signal::derive(move || {
            let text = app.settings.with(|s| draft.with(|d| read(d, s)));
            text.unwrap_or_default()
        })
    };
    let edit = move |edit: Edit<bool>| {
        if let Some(now) = app.settings.now() {
            draft.update(|d| d.edit(&now, edit));
        }
    };
    let discard = move |()| {
        draft.set(SettingsDraft::default());
        doing.clear();
    };
    let shut = Memo::new(move |_| app.settings.with(is_shut) == Some(true));
    view! {
        <Heading text="Settings"/>
        <FailureNote failure=Signal::derive(move || app.settings.failure())/>
        <FileNotes/>
        <Show
            when=move || ids.get().is_some()
            fallback=|| view! { <p class="loading">"Looking at your settings…"</p> }
        >
            <section class="card form" aria-labelledby="settings-device">
                <h2 id="settings-device">"This device"</h2>
                <fieldset class="fields" disabled=move || shut.get()>
                <TextField
                    label=DEVICE_NAME
                    hint="The devices you share a folder with see this name."
                    value=shown(Draft::name)
                    on_input=move |name| edit(Edit::Name(name))
                />
                <ArchiveField
                    days=Signal::derive(move || {
                        app.settings.with(|s| draft.with(|d| d.archive_days(s))).flatten()
                    })
                    numbers
                    on_input=move |days| edit(Edit::ArchiveDays(days))
                />
                <Tick
                    label=ADVANCED_NAME
                    value=Signal::derive(move || {
                        app.settings.with(|s| draft.with(|d| d.own(s))) == Some(true)
                    })
                    on_change=move |on| edit(Edit::Own(on))
                />
                </fieldset>
            </section>
            <Connections ids shut/>
            <SignInCard/>
            <Leaving/>
        </Show>
        <ApplyBar
            count=Signal::derive(move || draft.with(SettingsDraft::count))
            restarts=Signal::derive(move || {
                // Before the setup's answer there is nothing to interrupt.
                app.settings.with(|s| s.setup.answered && draft.with(|d| d.restarts(s)))
                    == Some(true)
            })
            numbers
            doing
            on_apply=move |()| apply(doing)
            on_discard=discard
        />
    }
}

/// Sends what is staged.
fn apply(doing: Doing) {
    let app = App::get();
    let (link, draft) = (app.link, app.draft);
    let sent = draft.get_untracked();
    let Some(request) = sent.request() else {
        return;
    };
    if doing.busy_now() {
        return;
    }
    let first = app.settings.now().is_some_and(|s| !s.setup.answered);
    draft.update(Draft::applying);
    doing.start(async move {
        let answer = link
            .call::<ApplySettings>(&[], &Query::default(), &request)
            .await;
        let applied = match answer {
            Ok(applied) => applied,
            Err(failure) => {
                let mut failure = failure;
                if failure.code() == Some(ErrorCode::ChangedElsewhere) {
                    match link.call::<GetSettings>(&[], &Query::default(), &()).await {
                        Ok(now) => {
                            draft.try_update(|d| d.rebase(&now));
                            app.settings.put(now);
                        }
                        Err(why) => failure = why,
                    }
                }
                if let Some(now) = app.settings.now() {
                    draft.try_update(|d| d.not_applied(&now));
                }
                return Err(failure);
            }
        };
        let done = first && applied.setup.answered;
        // What was changed meanwhile stays.
        draft.try_update(|d| d.settle(&sent, &applied));
        let left = !applied.setup.ask.is_empty();
        if done {
            let step = next_step(app.link).await;
            app.finishing.try_set(Some(step));
        }
        app.settings.put(applied);
        app.service.refresh();
        app.say(if left {
            "Applied. The setup’s question is still open."
        } else {
            "Applied."
        });
        if done {
            app.go(View::Folders);
        }
        Ok(())
    });
}

/// The connectivity settings, and the way back to the recommended ones.
#[component]
fn Connections(ids: Memo<Option<Vec<SettingId>>>, shut: Memo<bool>) -> impl IntoView {
    let app = App::get();
    let draft = app.draft;
    let reset = move |_| {
        if let Some(now) = app.settings.now() {
            draft.update(|d| d.reset(&now));
        }
    };
    view! {
        <section class="card form" aria-labelledby="settings-connections">
            <h2 id="settings-connections">"Connections"</h2>
            <p>
                "How this device finds your other devices and connects to them. Each folder can have its own choice for most of these."
            </p>
            <ul class="settings">
                <For
                    each=move || ids.get().unwrap_or_default()
                    key=|id| *id
                    let:id
                >
                    <DeviceSetting id shut/>
                </For>
            </ul>
            <Show when=move || !shut.get()>
                <div class="form-actions form-actions-start">
                    <button type="button" class="button" on:click=reset>
                        "Back to the recommended settings"
                    </button>
                </div>
                <p class="hint">
                    "You see the changes here first. Nothing happens before “Apply”."
                </p>
            </Show>
        </section>
    }
}

/// One connectivity setting of the device.
#[component]
fn DeviceSetting(id: SettingId, shut: Memo<bool>) -> impl IntoView {
    let app = App::get();
    let draft = app.draft;
    let setting = Memo::new(move |_| {
        app.settings
            .with(|s| s.connectivity.iter().find(|c| c.id == id).cloned())
            .flatten()
    });
    let advanced = move || app.settings.with(|s| s.advanced.value) == Some(true);
    move || {
        setting.get().map(|now| {
            let (shown, picked) = (now.clone(), now.clone());
            view! {
                <Setting
                    setting=now
                    state=Signal::derive(move || draft.with(|d| d.switches().state(&shown)))
                    on_pick=move |state| {
                        if let Some(settings) = app.settings.now() {
                            draft.update(|d| d.switch(&settings, &picked, state));
                        }
                    }
                    label=SettingState::label
                    disabled=shut
                />
                <Show when=move || {
                    advanced() && id.is_folder_switch() && !draft.with(|d| d.switches().has(id))
                }>
                    <li class="setting-more">
                        <EveryFolder id/>
                    </li>
                </Show>
            }
        })
    }
}

/// Makes every folder follow this setting.
#[component]
fn EveryFolder(id: SettingId) -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let start = move |()| {
        doing.start(async move {
            let send = |confirm| async move {
                app.link
                    .call::<ApplyToFolders>(&[id.as_str()], &Query::default(), &Confirm { confirm })
                    .await
            };
            let title = vec![Piece::Ours("Use this in every folder?".to_owned())];
            if app.confirmed(title, "Use it", send).await?.is_some() {
                app.say("Every folder now follows this setting.");
            }
            Ok(())
        });
    };
    view! {
        <ActionButton
            doing
            label="Use this in every folder"
            class="button button-small"
            on_click=Callback::new(start)
        />
        <FailureNote failure=Signal::derive(move || doing.failure())/>
    }
}

/// Signing out, here or everywhere.
#[component]
fn Leaving() -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let version = move || app.service.with(|s| s.version.clone());
    // There is none before the device's keys are made.
    let device = move || app.service.with(|s| s.device_id.clone()).flatten();
    let advanced = move || app.settings.with(|s| s.advanced.value) == Some(true);
    view! {
        <section class="card form" aria-labelledby="settings-page">
            <h2 id="settings-page">"This page"</h2>
            <p>
                "Signing out closes this page only. Your folders keep syncing. You open LicketySync again from the applications menu."
            </p>
            <div class="form-actions form-actions-start">
                <ActionButton
                    doing
                    label="Sign out"
                    class="button"
                    on_click=Callback::new(move |()| {
                        doing.start(app.link.sign_out::<SignOut>());
                    })
                />
                <ActionButton
                    doing
                    label="Sign out in every browser"
                    class="button"
                    on_click=Callback::new(move |()| {
                        doing.start(app.link.sign_out::<SignOutAll>());
                    })
                />
            </div>
            <FailureNote failure=Signal::derive(move || doing.failure())/>
            <p>
                "Giving this computer away? "
                <code>"licketysync forget-this-computer"</code>
                " in a terminal erases your keys and settings here. It asks first, and your files stay."
            </p>
            <p class="fine">
                "LicketySync " {version}
                <Show when=move || advanced() && device().is_some()>
                    <br/>
                    "Device ID: "
                    <code>{device}</code>
                </Show>
            </p>
        </section>
    }
}
