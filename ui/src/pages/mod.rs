// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The frame around the views: signing in, the menu, the question and the
//! notice, and what stands in the views' place while there is no session.

pub mod about;
pub mod add;
pub mod folder;
pub mod folders;
pub mod issues;
pub mod places;
pub mod settings;
pub mod settings_file;
pub mod setup;
pub mod share;
pub mod sign_in_start;
pub mod update;

use leptos::prelude::*;
use licketysync_api::folders::Consequence;
use licketysync_api::service::{KeyStoreLock, KeyStoreState};
use licketysync_api::{ApiError, ErrorCode};

use crate::app::{App, Finishing};
use crate::browser;
use crate::format;
use crate::link::Link;
use crate::parts::{Dialog, Icon, Mood, Pic, Zippy, theirs};
use crate::session::{Over, Shown};
use crate::view::View;

/// The whole page.
#[component]
pub fn Page() -> impl IntoView {
    let link = Link::start();
    // The views stay while the connection is checked, and go, with all they
    // hold, when the session is over.
    let views = Memo::new(move |_| matches!(link.shown(), Shown::Views | Shown::Checking));
    let checking = Memo::new(move |_| link.shown() == Shown::Checking);
    view! {
        <Show when=move || views.get()>
            // Hidden and inert, not gone: what is half filled in stays.
            <div class="frame" hidden=move || checking.get() inert=move || checking.get()>
                <Frame link/>
            </div>
        </Show>
        {move || match link.shown() {
            Shown::Views => None,
            Shown::Starting => {
                Some(
                    view! {
                        <Alone
                            mood=Mood::Running
                            title="Opening LicketySync…"
                            text="This takes a moment."
                        />
                    }
                        .into_any(),
                )
            }
            Shown::Checking => {
                Some(
                    view! {
                        <Alone
                            mood=Mood::Waiting
                            title="Checking the connection…"
                            text="Everything you typed is still here."
                        />
                    }
                        .into_any(),
                )
            }
            Shown::Over(why) => Some(view! { <Closed why/> }.into_any()),
        }}
    }
}

/// A page with nothing but Zippy and a few words.
#[component]
fn Alone(
    mood: Mood,
    title: &'static str,
    text: &'static str,
    #[prop(optional)] children: Option<Children>,
) -> impl IntoView {
    Effect::new(move |_| set_title("LicketySync"));
    view! {
        <main class="alone">
            <Zippy mood/>
            <div role="status">
                <h1>{title}</h1>
                <p>{text}</p>
            </div>
            {children.map(|children| children())}
        </main>
    }
}

/// How to open LicketySync again (`local-api.md` 3.4). No link leads there:
/// the address may be someone else's by now.
#[component]
fn Closed(why: Over) -> impl IntoView {
    let (mood, title, text) = match why {
        Over::Elsewhere => (
            Mood::Happy,
            "LicketySync is open in another tab",
            "You can close this one.",
        ),
        Over::SignedOut => (
            Mood::Asleep,
            "You are signed out",
            "Your folders keep syncing. You can close this tab.",
        ),
        Over::Restarted { .. } => (
            Mood::Running,
            "LicketySync starts again",
            "Your folders go on syncing in a moment. This page belongs to the program before, so it is closed.",
        ),
        Over::NotSignedIn => (
            Mood::Waiting,
            "Open LicketySync from the menu",
            "For your safety, this page only works when LicketySync itself opens it.",
        ),
        Over::CodeRefused => (
            Mood::Waiting,
            "This link was used already, or is too old",
            "Each link works once, for one minute. You can get a new one right away.",
        ),
        Over::NoAnswer => (
            Mood::Waiting,
            "LicketySync did not answer",
            "It may have stopped just now. Your files are safe. Open it again to try once more.",
        ),
        Over::Ended => (
            Mood::Asleep,
            "This page is closed",
            "It closes after a while without use, and when LicketySync stops. Your files are safe.",
        ),
    };
    view! {
        <Alone mood title text>
            <div class="card alone-how">
                <h2>
                    {if why == Over::Elsewhere {
                        "To use it here instead"
                    } else {
                        "To open LicketySync again"
                    }}
                </h2>
                <ul>
                    <li>"Choose "<strong>"LicketySync"</strong>" from your applications,"</li>
                    <li>"or run "<code>"licketysync open"</code>" in a terminal."</li>
                </ul>
                {(why == Over::Restarted { locked: true })
                    .then(|| {
                        view! {
                            <p>
                                <strong>"Your folder keys are locked now."</strong>
                                " Open a terminal and type "
                                <code>"licketysync unlock"</code>
                                "."
                            </p>
                        }
                    })}
                <p class="fine">
                    "A bookmark or this tab’s address will not work. If a page like this one ever asks for a folder key without you opening it, close it."
                </p>
            </div>
        </Alone>
    }
}

fn set_title(title: &str) {
    if let Some(document) = browser::window().document() {
        document.set_title(title);
    }
}

fn focus_heading() {
    browser::focus_soon("heading");
    browser::window().scroll_to_with_x_and_y(0.0, 0.0);
}

/// What to do about the folder keys, while they cannot be used. The page
/// never asks for what opens them: only the terminal or the keyring does.
fn keys_shut(state: KeyStoreState, lock: Option<KeyStoreLock>) -> Option<ApiError> {
    match state {
        KeyStoreState::Locked if lock == Some(KeyStoreLock::Keyring) => {
            Some(ApiError::platform_keys_locked())
        }
        KeyStoreState::Locked => Some(ApiError::new(ErrorCode::KeyStoreLocked)),
        KeyStoreState::Missing => Some(ApiError::new(ErrorCode::KeyStoreMissing)),
        KeyStoreState::Open | KeyStoreState::Other => None,
    }
}

/// The menu, the view and what lies over it.
#[component]
fn Frame(link: Link) -> impl IntoView {
    let app = App::new(link);
    provide_context(app);

    let view = Memo::new(move |_| app.view.get());
    let setup = Memo::new(move |before: Option<&Option<bool>>| {
        if let Some(before) = before
            && app.finishing.get() == Some(Finishing::Sending)
        {
            return *before;
        }
        let ask = app
            .settings
            .with(|s| (s.setup.answered, s.setup.ask.is_empty()));
        match ask {
            Some((false, _)) => Some(false),
            Some((true, false)) => Some(true),
            _ => None,
        }
    });
    let wrong = Memo::new(move |_| app.settings.with(|s| s.file_problem().is_some()) == Some(true));
    // They came with the settings file, not with a new version.
    let in_file = Memo::new(move |_| {
        app.settings
            .with(|s| s.setup.answered && !setup::in_file(s).is_empty())
            == Some(true)
    });
    let unanswered = Memo::new(move |_| setup.get() == Some(false));
    let adds = move || matches!(view.get(), View::Add | View::Join);
    // The service makes and joins no folder before the answer. The view comes
    // first, so that no other one is drawn again with the answer.
    let asks = move || adds() && unanswered.get();
    // Its end comes before the folders or the form for one, and leaves the
    // other views alone. It is drawn once: a click would be lost if the way
    // from one of these views to another drew it again.
    let finishing = Memo::new(move |_| {
        let is_next = adds() || matches!(view.get(), View::Folders | View::Setup);
        let step = app.finishing.get().filter(|_| is_next);
        step.filter(|step| *step != Finishing::Sending)
    });
    // Until it is known, a form could be filled in for nothing.
    let known =
        Memo::new(move |_| app.settings.with(|_| ()).is_some() || app.settings.failure().is_some());
    Effect::new(move |_| {
        let shown = if asks() || finishing.get().is_some() {
            View::Setup
        } else {
            view.get()
        };
        set_title(shown.title());
    });
    Effect::new(move |before: Option<View>| {
        let view = view.get();
        if before.is_some_and(|before| before != view) {
            focus_heading();
        }
        view
    });

    let stand_in = move || app.service.with(|s| s.stand_in == Some(true)) == Some(true);
    let keys = Memo::new(move |_| {
        let (state, lock) = app.service.with(|s| (s.key_store, s.key_store_lock))?;
        let error = keys_shut(state, lock)?;
        Some((error.message, error.fix))
    });
    // A new device starts with it, once: "Not now" leads to the folders.
    Effect::new(move |looked: Option<bool>| {
        if looked == Some(true) {
            return true;
        }
        if unanswered.get() && app.view.get_untracked() == View::Folders {
            app.go(View::Setup);
        }
        app.settings.with(|_| ()).is_some()
    });
    view! {
        <a
            class="skip"
            href="#heading"
            on:click=move |event| {
                // The fragment is the view's.
                event.prevent_default();
                focus_heading();
            }
        >
            "Skip to the content"
        </a>
        <Show when=stand_in>
            <p class="ribbon">
                <strong>"Just a demo."</strong>
                " These folders and devices are made up, and nothing is synced."
            </p>
        </Show>
        <header class="top">
            <div class="wrap bar">
                <a class="brand" href=View::Folders.href()>
                    <Logo/>
                    <span>"LicketySync"</span>
                </a>
                <Menu/>
            </div>
        </header>
        <main class="wrap">
            <div role="status">
                {move || {
                    keys.get()
                        .map(|(message, fix)| {
                            view! {
                                <div class="note note-bad note-keys">
                                    <Pic icon=Icon::Lock/>
                                    <p><strong>{message}</strong>" "{fix}</p>
                                </div>
                            }
                        })
                }}
            </div>
            <div role="status">
                <update::UpdateBanner/>
            </div>
            <Show when=move || !asks() && !matches!(view.get(), View::Setup | View::Settings)>
                <div role="status">
                    <settings_file::FileBanner/>
                </div>
            </Show>
            <Show when=move || {
                // A wrong settings file comes first.
                setup.get().is_some() && !wrong.get() && !asks() && !matches!(view.get(), View::Setup | View::Settings)
            }>
                <div class="note note-sun">
                    <Pic icon=Icon::Gear/>
                    <div>
                        <p>
                            {move || {
                                if in_file.get() {
                                    "Nobody confirmed some of the settings in your settings file here. They stay off until somebody does."
                                } else if setup.get() == Some(true) {
                                    "This version has new settings. They stay off until you look at them."
                                } else {
                                    "One question is left before your first folder: how may LicketySync connect to your devices?"
                                }
                            }}
                        </p>
                    </div>
                    <a class="button button-small" href=View::Setup.href()>
                        {move || {
                            if setup.get() == Some(true) { "Look at them" } else { "Answer it" }
                        }}
                    </a>
                </div>
            </Show>
            {move || match finishing.get() {
                Some(step) => view! { <sign_in_start::Finish step/> }.into_any(),
                None => match view.get() {
                    View::Folders => view! { <folders::Folders/> }.into_any(),
                    _ if adds() && !known.get() => {
                        view! { <p class="loading">"Looking at your settings…"</p> }.into_any()
                    }
                    _ if asks() => view! { <setup::Setup/> }.into_any(),
                    View::Add => view! { <add::Add/> }.into_any(),
                    View::Join => view! { <add::Join/> }.into_any(),
                    View::Folder(folder) => view! { <folder::FolderView folder/> }.into_any(),
                    View::Share(folder) => view! { <share::Share folder/> }.into_any(),
                    View::Issues => view! { <issues::Issues/> }.into_any(),
                    View::Settings => view! { <settings::SettingsView/> }.into_any(),
                    View::Setup => view! { <setup::Setup/> }.into_any(),
                    View::About => view! { <about::About/> }.into_any(),
                },
            }}
        </main>
        <Asked/>
        <div class="notice" role="status">
            {move || app.notice().map(|text| view! { <p>{text}</p> })}
        </div>
    }
}

#[component]
fn Logo() -> impl IntoView {
    view! {
        <svg class="logo" viewBox="0 0 512 512" aria-hidden="true" focusable="false">
            <rect class="logo-sky" width="512" height="512" rx="116"/>
            <g transform="translate(257 261) scale(1.1) translate(-257 -261)">
                <path class="logo-line logo-speed" d="M128 212H164M92 262H164M120 312H164"/>
                <g transform="translate(304 261) skewX(-10) translate(-304 -261)">
                    <path
                        class="logo-line logo-coral"
                        d="M226 360A30 30 0 0 1 196 330V186A24 24 0 0 1 220 162H272C284 162 291 167 297 175L306 187C310 193 315 196 323 196H382A30 30 0 0 1 412 226V330A30 30 0 0 1 382 360Z"
                    />
                    <rect class="logo-line logo-sun" x="196" y="232" width="216" height="128" rx="30"/>
                    <path class="logo-eyes" d="M306 284v0M360 284v0"/>
                    <path class="logo-line logo-mouth" d="M312 312Q333 332 354 312"/>
                </g>
            </g>
        </svg>
    }
}

#[component]
fn Menu() -> impl IntoView {
    let app = App::get();
    let issues = move || {
        app.issues
            .with(licketysync_api::issues::Issues::open)
            .unwrap_or(0)
    };
    let tab = move |tab: View, icon: Icon, label: &'static str| {
        view! {
            <a
                href=tab.href()
                aria-current=move || app.view.get().is_under(tab).then_some("page")
            >
                <Pic icon/>
                <span>{label}</span>
                {(tab == View::Issues)
                    .then(|| {
                        view! {
                            <Show when=move || issues() != 0>
                                <span class="badge">{move || format::badge(issues())}</span>
                            </Show>
                        }
                    })}
            </a>
        }
    };
    view! {
        <nav class="menu" aria-label="LicketySync">
            {tab(View::Folders, Icon::Folder, "Folders")}
            {tab(View::Issues, Icon::Alert, "Issues")}
            {tab(View::Settings, Icon::Gear, "Settings")}
        </nav>
    }
}

/// The question a request asks before it does something.
#[component]
fn Asked() -> impl IntoView {
    let app = App::get();
    move || {
        app.question().map(|question| {
            let title = question.title;
            view! {
                <Dialog title on_close=move |()| app.answer(false)>
                    <Consequences list=question.consequences/>
                    <div class="dialog-actions">
                        <button
                            type="button"
                            class="button"
                            on:click=move |_| app.answer(false)
                        >
                            "Cancel"
                        </button>
                        <button
                            type="button"
                            class="button button-primary"
                            on:click=move |_| app.answer(true)
                        >
                            {question.action}
                        </button>
                    </div>
                </Dialog>
            }
        })
    }
}

/// What a request will do, with the folder's name where it names one.
#[component]
fn Consequences(list: Vec<Consequence>) -> impl IntoView {
    let app = App::get();
    let list = list.into_iter().map(|consequence| {
        let folder = consequence.r#ref.and_then(|folder| {
            let folders = app.folders.now()?;
            let found = folders.into_iter().find(|f| f.r#ref == folder)?;
            Some(found.name)
        });
        let files = consequence
            .files
            .map(|n| crate::format::count(n, "file", "files"));
        view! {
            <li>
                {folder.map(|name| view! { <strong>{theirs(&name)}": "</strong> })}
                {files.map(|files| view! { <strong>{files}". "</strong> })}
                {consequence.message}
            </li>
        }
    });
    view! { <ul class="consequences">{list.collect_view()}</ul> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_keys_that_cannot_be_used_are_said_with_what_to_do() {
        let passphrase = Some(KeyStoreLock::Passphrase);
        assert_eq!(
            keys_shut(KeyStoreState::Locked, passphrase),
            Some(ApiError::new(ErrorCode::KeyStoreLocked))
        );
        assert_eq!(
            keys_shut(KeyStoreState::Locked, Some(KeyStoreLock::Keyring)),
            Some(ApiError::platform_keys_locked())
        );
        assert_eq!(
            keys_shut(KeyStoreState::Missing, None),
            Some(ApiError::new(ErrorCode::KeyStoreMissing))
        );
        assert_eq!(keys_shut(KeyStoreState::Open, passphrase), None);
    }
}
