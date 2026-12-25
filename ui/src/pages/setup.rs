// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The first-run setup: one question, with every setting explained
//! (`local-api.md` 7.2, TM-25). It comes first on a new device, and stands
//! where a folder would be added or joined until it is answered.
//! Leaving it sends nothing.

use leptos::prelude::*;
use licketysync_api::route::{ApplySettings, Query};
use licketysync_api::settings::{ConnectivitySetting, SettingId, SettingLevel, Settings};
use licketysync_api::texts::{SETUP_PROMISE, SETUP_QUESTION};

use crate::app::{App, Doing};
use crate::browser;
use crate::draft::SettingsDraft;
use crate::parts::{ActionButton, FailureNote, Heading, Icon, Mood, Pic, Zippy};
use crate::view::View;

#[component]
pub fn Setup() -> impl IntoView {
    let app = App::get();
    move || {
        app.settings.get().map(|settings| {
            if settings.setup.ask.is_empty() {
                view! { <Answered/> }.into_any()
            } else {
                view! { <Asking settings/> }.into_any()
            }
        })
    }
}

#[component]
fn Answered() -> impl IntoView {
    view! {
        <Heading text="All set"/>
        <section class="empty">
            <Zippy mood=Mood::Happy/>
            <p>"The setup is answered. You can change any of it in the settings."</p>
            <div class="empty-actions">
                <a class="button button-primary" href=View::Folders.href()>
                    "Go to your folders"
                </a>
                <a class="button" href=View::Settings.href()>
                    "Settings"
                </a>
            </div>
        </section>
    }
}

#[component]
fn Asking(settings: Settings) -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let first = !settings.setup.answered;
    let asked = settings
        .connectivity
        .iter()
        .filter(|s| settings.setup.ask.contains(&s.id))
        .cloned();
    let (on, off): (Vec<_>, Vec<_>) = asked.partition(|s| s.default != SettingLevel::Off);
    let defaults = SettingsDraft::setup(&settings);
    let choose = {
        let settings = settings.clone();
        move |_| {
            app.draft.update(|draft| draft.answer_setup(&settings));
            app.go(View::Settings);
        }
    };
    let strangers = on.iter().any(|s| shows_strangers(s.id));
    let accept = move |()| {
        let Some(request) = defaults.request() else {
            return;
        };
        let defaults = defaults.clone();
        doing.start(async move {
            let applied = app
                .link
                .call::<ApplySettings>(&[], &Query::default(), &request)
                .await?;
            app.draft.update(|draft| draft.settle(&defaults, &applied));
            app.settings.put(applied);
            app.service.refresh();
            app.say("All set. You can change this in the settings at any time.");
            // In place of the form for a folder, that form is next.
            match app.view.get_untracked() {
                View::Setup => app.go(View::Folders),
                View::Add | View::Join => browser::focus_soon("heading"),
                _ => {}
            }
            Ok(())
        });
    };
    view! {
        <div class="hero">
            <Zippy mood=Mood::Running/>
            <div>
                <Heading text=if first { "Welcome to LicketySync" } else { "New settings" }/>
                <p class="lede">{SETUP_QUESTION}</p>
                <p>
                    {if first {
                        SETUP_PROMISE
                    } else {
                        "They are new in this version, and stay off until you choose."
                    }}
                </p>
                {strangers
                    .then(|| {
                        view! {
                            <p>
                                "With “Yes”, strangers’ computers on the internet see this device’s internet address."
                            </p>
                        }
                    })}
            </div>
        </div>
        <div class="setup-answers">
            <ActionButton
                doing
                label="Yes, use the recommended settings"
                on_click=Callback::new(accept)
            />
            <button type="button" class="button" on:click=choose>
                "No, let me choose"
            </button>
            <a class="setup-later" href=View::Folders.href()>
                "Not now"
            </a>
        </div>
        <FailureNote failure=Signal::derive(move || doing.failure())/>
        {(!on.is_empty())
            .then(|| {
                view! {
                    <section>
                        <h2>"“Yes” turns these on"</h2>
                        <ul class="setup-list">{on.into_iter().map(asked_about).collect_view()}</ul>
                    </section>
                }
            })}
        {(!off.is_empty())
            .then(|| {
                view! {
                    <section>
                        <h2>"These stay off"</h2>
                        <p>"You can turn them on later, in the settings."</p>
                        <ul class="setup-list setup-off">
                            {off.into_iter().map(asked_about).collect_view()}
                        </ul>
                    </section>
                }
            })}
    }
}

/// Whether turning it on shows this device's internet address to computers
/// that share no folder with it.
const fn shows_strangers(id: SettingId) -> bool {
    matches!(
        id,
        SettingId::HolePunching
            | SettingId::InternetDiscovery
            | SettingId::PublicRelays
            | SettingId::PortMapping
            | SettingId::Relaying
            | SettingId::InternetDirectory
    )
}

/// One setting, explained.
fn asked_about(setting: ConnectivitySetting) -> impl IntoView {
    let text = setting.id.text();
    let on = setting.default != SettingLevel::Off;
    let level = (on && setting.default != SettingLevel::On).then(|| setting.default.label());
    view! {
        <li class="card">
            <h3>
                <Pic icon=if on { Icon::Check } else { Icon::Minus }/>
                {text.name}
            </h3>
            {level.map(|level| view! { <p class="pill">{level}</p> })}
            <p>{text.gives}</p>
            <details class="more">
                <summary>"What this shows, and to whom"</summary>
                <p>{text.shows}</p>
            </details>
        </li>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_recommended_settings_are_not_accepted_without_the_word_on_strangers() {
        let on = SettingId::ALL.iter().copied();
        let mut on = on.filter(|id| id.recommended() != SettingLevel::Off);
        assert!(on.any(shows_strangers));
        assert!(!shows_strangers(SettingId::LanDiscovery));
    }
}
