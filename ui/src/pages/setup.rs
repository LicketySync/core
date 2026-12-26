// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The first-run setup: one question, with every setting explained
//! (`local-api.md` 7.2, TM-25). It comes first on a new device, and stands
//! where a folder would be added or joined until it is answered.
//! Leaving it sends nothing.

use leptos::prelude::*;
use licketysync_api::route::{ApplySettings, Query};
use licketysync_api::settings::{
    ConnectivitySetting, SettingId, SettingLevel, SettingState, Settings,
};
use licketysync_api::texts::{SETUP_PROMISE, SETUP_QUESTION};

use crate::app::{App, Doing, Finishing};
use crate::browser;
use crate::draft::{SettingsDraft, asked};
use crate::parts::{ActionButton, FailureNote, Heading, Icon, Mood, Pic, Zippy};
use crate::view::View;

use super::settings_file::FileNotes;
use super::sign_in_start::next_step;

#[component]
pub fn Setup() -> impl IntoView {
    let app = App::get();
    let settings = Memo::new(move |before: Option<&Option<Settings>>| match before {
        Some(before) if app.finishing.get() == Some(Finishing::Sending) => before.clone(),
        _ => app.settings.get(),
    });
    move || {
        settings.get().map(|settings| {
            if settings.setup.ask.is_empty() {
                view! { <Answered/> }.into_any()
            } else if settings.file_problem().is_some() {
                view! { <NotYet settings/> }.into_any()
            } else if settings.is_managed() {
                view! { <AskingManaged settings/> }.into_any()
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
    let (on, off): (Vec<_>, Vec<_>) = asked(&settings)
        .cloned()
        .partition(|s| s.default != SettingLevel::Off);
    let defaults = SettingsDraft::setup(&settings);
    let choose = {
        let settings = settings.clone();
        move |_| {
            app.draft.update(|draft| draft.answer_setup(&settings));
            app.go(View::Settings);
        }
    };
    let strangers = opens_to_strangers(&on, |s| s.default);
    let accept = move |()| send(&app, doing, defaults.clone());
    let answer = SettingsDraft::from_file(&settings);
    let (states, all) = (in_file(&settings), answer.is_some());
    let some = !states.is_empty();
    let from_file = some.then(|| view! { <FromFile states answer doing managed=false/> });
    view! {
        <div class="hero">
            <Zippy mood=Mood::Running/>
            <div>
                <Heading text=title(first)/>
                <p class="lede">{SETUP_QUESTION}</p>
                <p>
                    {if first {
                        SETUP_PROMISE
                    } else if all {
                        "Your settings file has them, but nobody confirmed them on this device. They stay off until you choose."
                    } else if some {
                        "Your settings file has some of them, but nobody confirmed them on this device. They stay off until you choose."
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
        {from_file}
        {(!on.is_empty())
            .then(|| {
                view! {
                    <section>
                        <h2>"“Yes” turns these on"</h2>
                        <ul class="setup-list">{explained(&on, |s| s.default)}</ul>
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
                            {explained(&off, |s| s.default)}
                        </ul>
                    </section>
                }
            })}
    }
}

/// The settings that the setup asks about and the settings file says something
/// of.
#[must_use]
pub fn in_file(settings: &Settings) -> Vec<ConnectivitySetting> {
    let settings = asked(settings).filter(|now| now.in_file.is_some());
    settings.cloned().collect()
}

const fn title(first: bool) -> &'static str {
    if first {
        "Welcome to LicketySync"
    } else {
        "New settings"
    }
}

/// Answers the setup.
fn send(app: &App, doing: Doing, answer: SettingsDraft) {
    let app = *app;
    let Some(request) = answer.request() else {
        return;
    };
    // Before it is sent: news of the change may come before the answer.
    let first = app.settings.now().is_some_and(|s| !s.setup.answered);
    doing.start(async move {
        if first {
            app.finishing.try_set(Some(Finishing::Sending));
        }
        let applied = app
            .link
            .call::<ApplySettings>(&[], &Query::default(), &request)
            .await
            .inspect_err(|_| {
                app.finishing.try_set(None);
            })?;
        if first {
            let step = next_step(app.link).await;
            app.finishing.try_set(Some(step));
        }
        app.draft.update(|draft| draft.settle(&answer, &applied));
        let managed = applied.is_managed();
        app.settings.put(applied);
        app.service.refresh();
        app.say(if managed {
            "Saved."
        } else {
            "Saved. You can change this in the settings at any time."
        });
        // In place of the form for a folder, that form is next.
        match app.view.get_untracked() {
            View::Setup => app.go(View::Folders),
            View::Add | View::Join => browser::focus_soon("heading"),
            _ => {}
        }
        Ok(())
    });
}

/// While the settings file is wrong, no answer can be written.
#[component]
fn NotYet(settings: Settings) -> impl IntoView {
    view! {
        <Heading text=title(!settings.setup.answered)/>
        <p>"First, your settings file needs a look. The setup’s question comes after it."</p>
        <FileNotes/>
    }
}

/// The setup where another program keeps the settings file: only what the
/// file says can be confirmed.
#[component]
fn AskingManaged(settings: Settings) -> impl IntoView {
    let doing = Doing::default();
    let first = !settings.setup.answered;
    let answer = SettingsDraft::from_file(&settings);
    let states: Vec<_> = asked(&settings).cloned().collect();
    let missing: Vec<_> = states.iter().filter(|s| s.in_file.is_none()).collect();
    let missing = missing.into_iter().map(|setting| {
        view! {
            <li>
                <code>{format!("{} = default", setting.id)}</code>
                " (" {setting.id.text().name} ")"
            </li>
        }
    });
    let missing = missing.collect_view();
    view! {
        <div class="hero">
            <Zippy mood=Mood::Running/>
            <div>
                <Heading text=title(first)/>
                <p class="lede">"How may LicketySync connect to your devices?"</p>
                <p>{SETUP_PROMISE}</p>
            </div>
        </div>
        {match answer {
            Some(answer) => {
                let explain = states.clone();
                view! {
                    <FromFile states answer=Some(answer) doing managed=true/>
                    <FailureNote failure=Signal::derive(move || doing.failure())/>
                    <FileNotes/>
                    <section>
                        <h2>"What each of them does"</h2>
                        <ul class="setup-list">{explained(&explain, level)}</ul>
                    </section>
                }
                    .into_any()
            }
            None => {
                view! {
                    <section class="card">
                        <h2>"Your settings file has no line that counts for these"</h2>
                        <p>"Add or correct one for each, such as:"</p>
                        <ul class="points">{missing}</ul>
                    </section>
                    <FileNotes/>
                    <section>
                        <h2>"What each of them does"</h2>
                        <ul class="setup-list">{explained(&states, level)}</ul>
                    </section>
                }
                    .into_any()
            }
        }}
        <a class="setup-later" href=View::Folders.href()>
            "Not now"
        </a>
    }
}

/// What the settings file says of the settings the setup asks about, and the
/// button that confirms it, if it says something of each.
#[component]
fn FromFile(
    states: Vec<ConnectivitySetting>,
    answer: Option<SettingsDraft>,
    doing: Doing,
    managed: bool,
) -> impl IntoView {
    let app = App::get();
    let strangers = opens_to_strangers(&states, level);
    let rows = states.into_iter().map(|setting| {
        view! {
            <li>
                <strong>{setting.id.text().name}</strong>
                ": "
                {level(&setting).label()}
            </li>
        }
    });
    view! {
        <section class="card form">
            <h2>"Your settings file says"</h2>
            <ul class="points">{rows.collect_view()}</ul>
            {strangers
                .then(|| {
                    view! {
                        <p>
                            "With these, strangers’ computers on the internet see this device’s internet address."
                        </p>
                    }
                })}
            {match answer {
                Some(answer) => {
                    view! {
                        <div class="form-actions form-actions-start">
                            <ActionButton
                                doing
                                label="Use these settings"
                                class=if managed { "button button-primary" } else { "button" }
                                on_click=Callback::new(move |()| send(&app, doing, answer.clone()))
                            />
                        </div>
                    }
                        .into_any()
                }
                None => {
                    view! {
                        <p>"“Yes” sets the recommended settings instead. “No, let me choose” starts from these."</p>
                    }
                        .into_any()
                }
            }}
        </section>
    }
}

/// What the setting is once it is confirmed: what the file says, or else the
/// recommended.
fn level(setting: &ConnectivitySetting) -> SettingLevel {
    match setting.in_file {
        Some(SettingState::At(level)) => level,
        _ => setting.default,
    }
}

/// Whether these settings, each at its `level`, show this device's internet
/// address to strangers.
fn opens_to_strangers(
    settings: &[ConnectivitySetting],
    level: fn(&ConnectivitySetting) -> SettingLevel,
) -> bool {
    let mut settings = settings.iter();
    settings.any(|s| shows_strangers(s.id) && level(s) != SettingLevel::Off)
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

/// The settings, each explained at the level that confirming it sets.
fn explained(
    settings: &[ConnectivitySetting],
    level: fn(&ConnectivitySetting) -> SettingLevel,
) -> impl IntoView + use<> {
    let settings = settings.iter();
    settings
        .map(|setting| asked_about(setting.id, level(setting)))
        .collect_view()
}

/// One setting, explained.
fn asked_about(id: SettingId, at: SettingLevel) -> impl IntoView + use<> {
    let text = id.text();
    let on = at != SettingLevel::Off;
    let level = (on && at != SettingLevel::On).then(|| at.label());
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
    use crate::draft::tests::filed;

    #[test]
    fn the_recommended_settings_are_not_accepted_without_the_word_on_strangers() {
        let on = SettingId::ALL.iter().copied();
        let mut on = on.filter(|id| id.recommended() != SettingLevel::Off);
        assert!(on.any(shows_strangers));
        assert!(!shows_strangers(SettingId::LanDiscovery));
    }

    #[test]
    fn the_file_shows_what_it_says_and_what_that_opens() {
        let (on, off) = (SettingLevel::On, SettingLevel::Off);
        let setting = |id, default, in_file| ConnectivitySetting {
            id,
            state: SettingState::Unconfirmed,
            default,
            effective: off,
            restarts: false,
            in_file,
        };
        let relays = SettingId::PublicRelays;
        for (default, in_file, expected) in [
            (on, None, on),
            (on, Some(SettingState::Default), on),
            (on, Some(SettingState::At(off)), off),
            (off, Some(SettingState::At(on)), on),
        ] {
            let setting = setting(relays, default, in_file);
            assert_eq!(level(&setting), expected);
            assert_eq!(opens_to_strangers(&[setting], level), expected == on);
        }
        let lan = setting(SettingId::LanDiscovery, on, None);
        assert!(!opens_to_strangers(&[lan], level));

        // Only of what is asked about.
        let mut now = filed();
        assert_eq!(in_file(&now), []);
        for setting in &mut now.connectivity {
            setting.in_file = Some(SettingState::At(off));
        }
        let said: Vec<_> = in_file(&now).iter().map(|s| s.id).collect();
        assert_eq!(said, now.setup.ask);
    }
}
