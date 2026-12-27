// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Making a folder and joining one.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use licketysync_api::Secret;
use licketysync_api::folders::{
    AddFolder as AddFolderRequest, FolderRef, InspectedKey, KeyForm as Form, KeyInput,
};
use licketysync_api::route::{AddFolder, InspectKey, Query, RaiseFolder};
use licketysync_api::settings::{ConnectivitySetting, SettingState};
use licketysync_api::texts::NO_SYNC_YET;
use zeroize::Zeroizing;

use crate::app::{App, Doing};
use crate::browser;
use crate::draft::Switches;
use crate::pages::places::PlaceField;
use crate::parts::{
    ActionButton, FailureNote, Heading, Icon, Pic, Piece, Setting, TextField, new_id, theirs, tiers,
};
use crate::view::View;

/// The field for a key, and what the key is once it is known.
const KEY: &str = "join-key";
const KNOWN: &str = "join-known";

const BACK: (View, &str) = (View::Folders, "Folders");

/// Making a folder.
#[component]
pub fn Add() -> impl IntoView {
    view! {
        <Heading text="Add folder" back=BACK/>
        <p class="lede">
            "Choose a folder on this device. Next you share it with your other devices."
        </p>
        <PlaceForm key=None/>
    }
}

/// Joining a folder: first its key, then its place here.
#[component]
pub fn Join() -> impl IntoView {
    let known = RwSignal::new(None::<(Secret, InspectedKey)>);
    view! {
        <Heading text="Join a folder" back=BACK/>
        {move || match known.get() {
            None => {
                view! {
                    <p class="lede">
                        "On the device that has the folder, choose “Share”. Then bring what it shows here."
                    </p>
                    <KeyForm on_known=move |key| known.set(Some(key))/>
                }
                    .into_any()
            }
            Some((key, is)) => {
                let again = move |_| {
                    known.set(None);
                    browser::focus_soon(KEY);
                };
                view! {
                    <div class="note note-mint" id=KNOWN tabindex="-1">
                        <Pic icon=Icon::Key/>
                        <p>
                            <strong>{is.tier.name()}</strong>
                            ". "
                            {is.tier.label()}
                            "."
                        </p>
                        <button type="button" class="button button-small" on:click=again>
                            "Use another"
                        </button>
                    </div>
                    {match is.r#ref {
                        Some(folder) => view! { <Here folder key is/> }.into_any(),
                        None => view! { <PlaceForm key=Some(key)/> }.into_any(),
                    }}
                }
                    .into_any()
            }
        }}
    }
}

/// Takes a key and asks the service what it is.
#[component]
fn KeyForm(#[prop(into)] on_known: Callback<(Secret, InspectedKey)>) -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    // Wiped when it goes; the browser's own copy goes with the field.
    let text = RwSignal::new(Zeroizing::new(String::new()));
    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        let key = text.with_untracked(|text| Secret::new(text.trim().to_owned()));
        if key.expose().is_empty() {
            return;
        }
        doing.start(async move {
            let request = KeyInput { key };
            let is = app
                .link
                .call::<InspectKey>(&[], &Query::default(), &request)
                .await?;
            on_known.run((request.key, is));
            // The button that had the keyboard is gone.
            browser::focus_soon(KNOWN);
            Ok(())
        });
    };
    let hint = new_id("key-hint");
    let (label, how) = if Form::Words.is_offered() {
        (
            "Link, key or 24 words",
            "Paste it, or type the words with spaces between them.",
        )
    } else {
        ("Link or key", "Paste it.")
    };
    view! {
        <form class="card form" on:submit=submit>
            <div class="field">
                <label for=KEY>{label}</label>
                <p class="hint" id=hint.clone()>
                    {how}
                </p>
                <textarea
                    id=KEY
                    rows="4"
                    autocomplete="off"
                    autocapitalize="off"
                    spellcheck="false"
                    aria-describedby=hint
                    on:input:target=move |event| {
                        doing.clear();
                        text.set(Zeroizing::new(event.target().value()));
                    }
                ></textarea>
            </div>
            <FailureNote failure=Signal::derive(move || doing.failure())/>
            <div class="form-actions">
                <ActionButton
                    doing
                    label="Continue"
                    submit=true
                    disabled=Signal::derive(move || text.with(|t| t.trim().is_empty()))
                />
            </div>
        </form>
    }
}

/// The key's folder is on this device already: a higher key raises it.
#[component]
fn Here(folder: FolderRef, key: Secret, is: InspectedKey) -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let name = move || {
        app.folders
            .with(|all| {
                all.iter()
                    .find(|f| f.r#ref == folder)
                    .map(|f| f.name.clone())
            })
            .flatten()
    };
    let gone = is.held.is_none();
    // Where what is held is not known, the service decides.
    let higher = is.held.is_none_or(|held| !tiers(held).contains(&is.tier));
    let raise = move |()| {
        let key = key.clone();
        doing.start(async move {
            let part = folder.to_string();
            let request = KeyInput { key };
            app.link
                .call::<RaiseFolder>(&[&part], &Query::default(), &request)
                .await?;
            app.folders.refresh();
            app.say("This device now uses the new key.");
            app.go(View::Folder(folder));
            Ok(())
        });
    };
    view! {
        <section class="card form">
            <h2>"You already have " {move || name().map(|name| theirs(&name))}</h2>
            {if higher {
                view! {
                    <p>
                        {is
                            .held
                            .map(|held| {
                                format!("This device now has the {}. ", held.name().to_lowercase())
                            })}
                        {if gone {
                            "But its key is no longer on this device. This key brings it back. "
                        } else {
                            "This key allows more. "
                        }} "Your files stay as they are."
                    </p>
                    <FailureNote failure=Signal::derive(move || doing.failure())/>
                    <div class="form-actions">
                        <ActionButton
                            doing
                            label="Use this key"
                            on_click=Callback::new(raise.clone())
                        />
                    </div>
                }
                    .into_any()
            } else {
                view! {
                    <p>"This key allows no more than the one this device has, so there is nothing to do."</p>
                    <div class="form-actions">
                        <a class="button button-primary" href=View::Folder(folder).href()>
                            "Open the folder"
                        </a>
                    </div>
                }
                    .into_any()
            }}
        </section>
    }
}

/// Where the folder goes, its name and how it connects.
#[component]
fn PlaceForm(key: Option<Secret>) -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let joins = key.is_some();
    let path = RwSignal::new(String::new());
    let create = RwSignal::new(joins);
    let name = RwSignal::new(String::new());
    let switches = RwSignal::new(Switches::default());
    let filled = move |text: RwSignal<String>| {
        let text = text.get_untracked().trim().to_owned();
        (!text.is_empty()).then_some(text)
    };

    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        let Some(path) = filled(path) else { return };
        let request = AddFolderRequest {
            path,
            name: filled(name),
            create: Some(create.get_untracked()),
            key: key.clone(),
            switches: switches.with_untracked(Switches::changes),
            confirm: None,
        };
        let (title, action) = if joins {
            ("Join with the files already there?", "Join")
        } else {
            ("Share the files already there?", "Add folder")
        };
        doing.start(async move {
            let send = |confirm| {
                let request = AddFolderRequest {
                    confirm,
                    ..request.clone()
                };
                async move {
                    let none = Query::default();
                    app.link.call::<AddFolder>(&[], &none, &request).await
                }
            };
            let added = app
                .confirmed(vec![Piece::Ours(title.to_owned())], action, send)
                .await?;
            if let Some(added) = added {
                app.folders.refresh();
                if joins {
                    app.say(format!(
                        "Joined. Devices nearby that have it will show up here. {NO_SYNC_YET}"
                    ));
                    app.go(View::Folder(added.r#ref));
                } else {
                    app.say("Added. Now share it with your other devices.");
                    app.go(View::Share(added.r#ref));
                }
            }
            Ok(())
        });
    };
    view! {
        <form class="card form" on:submit=submit>
            <PlaceField
                label=if joins { "Where should it go on this device?" } else { "Which folder?" }
                hint=if joins {
                    "An empty or new folder is best."
                } else {
                    "Everything in it is synced, folders inside it too."
                }
                path
                create
            />
            <TextField
                label="Name (if you like)"
                hint="Only you see it, on this device. Without one it is called like the folder itself."
                value=name
                on_input=move |text| name.set(text)
            />
            <FolderConnections switches/>
            <FailureNote failure=Signal::derive(move || doing.failure())/>
            <div class="form-actions">
                <a class="button" href=View::Folders.href()>
                    "Cancel"
                </a>
                <ActionButton
                    doing
                    label=if joins { "Join" } else { "Add folder" }
                    submit=true
                    disabled=Signal::derive(move || path.with(|p| p.trim().is_empty()))
                />
            </div>
        </form>
    }
}

/// The new folder's connectivity switches, which start as the device's.
#[component]
fn FolderConnections(switches: RwSignal<Switches>) -> impl IntoView {
    let app = App::get();
    let list = move || {
        let settings = app.settings.get()?.connectivity;
        let settings = settings.into_iter().filter(|s| s.id.is_folder_switch());
        let folder = settings.map(|device| ConnectivitySetting {
            state: SettingState::Default,
            default: device.effective,
            ..device
        });
        Some(
            folder
                .map(|setting| {
                    let shown = setting.clone();
                    let picked = setting.clone();
                    view! {
                        <Setting
                            setting
                            state=Signal::derive(move || switches.with(|s| s.state(&shown)))
                            on_pick=move |state| switches.update(|s| s.set(&picked, state))
                            label=SettingState::folder_label
                        />
                    }
                })
                .collect_view(),
        )
    };
    view! {
        <details class="more">
            <summary>"How this folder may connect"</summary>
            <p>
                "It starts with this device’s settings. What you change here is for this folder only."
            </p>
            <ul class="settings">{list}</ul>
        </details>
    }
}
