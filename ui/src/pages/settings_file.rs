// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the person should know of the settings file (`local-api.md` 7.2,
//! `settings-file.md`): that it is not used and why, what was changed in it,
//! and that another program keeps it.

use leptos::prelude::*;
use licketysync_api::Empty;
use licketysync_api::route::{PutSettingsBack, Query, ReloadSettings, SawSettings};
use licketysync_api::settings::{
    ChangedSetting, FileProblem, PutBackSettings, SeenSettings, Settings, SettingsFile,
};
use licketysync_api::texts::{CHANGED_OUTSIDE, ONLY_READ, OPENS_AGAIN};

use crate::app::{App, Doing};
use crate::browser;
use crate::parts::{ActionButton, FailureNote, Icon, Pic, theirs};
use crate::view::View;

/// The settings file, once it is known.
pub fn file() -> Memo<Option<SettingsFile>> {
    let app = App::get();
    Memo::new(move |_| app.settings.with(|s| s.file.clone()).flatten())
}

/// Whether the settings can only be changed in their file, or not at all
/// before it is right.
#[must_use]
pub fn is_shut(settings: &Settings) -> bool {
    settings.is_managed() || settings.file_problem().is_some()
}

/// Takes the settings an answer brought. The note the button was in may be
/// gone with them.
fn take(app: &App, now: Settings) {
    app.settings.put(now);
    browser::focus_soon("heading");
}

/// The notes on the settings file, where there is something to say.
#[component]
pub fn FileNotes() -> impl IntoView {
    let app = App::get();
    let file = file();
    let problem = Memo::new(move |_| {
        file.with(|file| {
            let file = file.as_ref()?;
            Some((file.path.clone(), file.problem.clone()?))
        })
    });
    // With the number of the settings that it is on the page for.
    let changed = Memo::new(move |_| {
        let changed = app.settings.with(|s| {
            let changed = s.file.iter().flat_map(|file| &file.changed);
            let changed: Vec<_> = changed.map(ChangedSetting::words).collect();
            (!changed.is_empty()).then_some((s.revision, changed))
        });
        changed.flatten()
    });
    let managed = Memo::new(move |_| {
        file.with(|file| {
            let file = file.as_ref().filter(|file| file.managed);
            file.map(|file| file.path.clone())
        })
    });
    view! {
        <div role="status" class="notes">
            {move || {
                problem.get().map(|(path, problem)| view! { <Problem path problem/> })
            }}
            {move || {
                changed.get().map(|(revision, changed)| view! { <Changes revision changed/> })
            }}
            {move || managed.get().map(|path| view! { <Managed path/> })}
        </div>
    }
}

/// Why the file is not used, and the ways out.
#[component]
fn Problem(path: String, problem: FileProblem) -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let effect = problem.effect();
    let opens = problem.opens_again();
    let restore = move |()| {
        doing.start(async move {
            let last = PutBackSettings { defaults: None };
            let now = app
                .link
                .call::<PutSettingsBack>(&[], &Query::default(), &last)
                .await?;
            take(&app, now);
            app.say("Done.");
            Ok(())
        });
    };
    view! {
        <div class="note note-bad">
            <Pic icon=Icon::Alert/>
            <div class="note-body">
                <p>
                    <strong>{theirs(&problem.message)}</strong>
                </p>
                {problem
                    .text
                    .map(|text| view! { <p class="path">"The line says: " <code>{theirs(&text)}</code></p> })}
                <p>{theirs(&problem.fix)}</p>
                <p>{effect}</p>
                <p class="path">"The file: " {theirs(&path)}</p>
                <div class="form-actions form-actions-start">
                    <CheckAgain doing/>
                    {problem
                        .put_back
                        .map(|what| {
                            view! {
                                <ActionButton
                                    doing
                                    label=what.label()
                                    class="button button-small"
                                    on_click=Callback::new(restore)
                                />
                            }
                        })}
                </div>
                {problem
                    .put_back
                    .map(|_| {
                        view! {
                            <p class="fine">
                                "If there is a file there now, it is kept beside it, with “.wrong” after its name."
                                {opens
                                    .then_some(
                                        format!(" {OPENS_AGAIN}"),
                                    )}
                            </p>
                        }
                    })}
                <FailureNote failure=Signal::derive(move || doing.failure())/>
            </div>
        </div>
    }
}

/// What was changed in the file, until the person says it was seen.
#[component]
fn Changes(revision: u64, changed: Vec<String>) -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let seen = move |()| {
        doing.start(async move {
            let seen = SeenSettings { revision };
            let now = app
                .link
                .call::<SawSettings>(&[], &Query::default(), &seen)
                .await?;
            take(&app, now);
            Ok(())
        });
    };
    let changed = changed.into_iter();
    let changed = changed.map(|words| view! { <li>{theirs(&words)}</li> });
    view! {
        <div class="note note-sun">
            <Pic icon=Icon::Pencil/>
            <div class="note-body">
                <p>
                    <strong>{CHANGED_OUTSIDE}</strong>
                </p>
                <ul class="points">{changed.collect_view()}</ul>
                <div class="form-actions form-actions-start">
                    <ActionButton
                        doing
                        label="OK, I have seen it"
                        class="button button-small"
                        on_click=Callback::new(seen)
                    />
                </div>
                <FailureNote failure=Signal::derive(move || doing.failure())/>
            </div>
        </div>
    }
}

/// That another program keeps the file.
#[component]
fn Managed(path: String) -> impl IntoView {
    let doing = Doing::default();
    view! {
        <div class="note">
            <Pic icon=Icon::Lock/>
            <div class="note-body">
                <p>
                    <strong>"Your settings are managed in " {theirs(&path)} "."</strong>
                </p>
                <p>
                    {ONLY_READ} " Change them there, then choose “Check again”."
                </p>
                <div class="form-actions form-actions-start">
                    <CheckAgain doing/>
                </div>
                <FailureNote failure=Signal::derive(move || doing.failure())/>
            </div>
        </div>
    }
}

/// Reads the file again.
#[component]
fn CheckAgain(doing: Doing) -> impl IntoView {
    let app = App::get();
    let check = move |()| {
        doing.start(async move {
            let now = app
                .link
                .call::<ReloadSettings>(&[], &Query::default(), &Empty {})
                .await?;
            let wrong = now.file_problem().is_some();
            if wrong {
                app.settings.put(now);
                app.say("Checked. The settings file is still not right.");
            } else {
                take(&app, now);
                app.say("Checked. Nothing is wrong with the settings file.");
            }
            Ok(())
        });
    };
    view! {
        <ActionButton
            doing
            label="Check again"
            class="button button-small"
            on_click=Callback::new(check)
        />
    }
}

/// On the other views: that the settings have something to say of their
/// file.
#[component]
pub fn FileBanner() -> impl IntoView {
    let file = file();
    let what = Memo::new(move |_| {
        file.with(|file| {
            let file = file.as_ref()?;
            if let Some(problem) = &file.problem {
                Some((true, problem.message.clone()))
            } else {
                (!file.changed.is_empty()).then(|| {
                    (
                        false,
                        "Settings were changed outside LicketySync.".to_owned(),
                    )
                })
            }
        })
    });
    move || {
        what.get().map(|(wrong, message)| {
            let (class, icon, label) = if wrong {
                ("note note-bad", Icon::Alert, "See what to do")
            } else {
                ("note note-sun", Icon::Pencil, "See what changed")
            };
            view! {
                <div class=class>
                    <Pic icon/>
                    <p>{theirs(&message)}</p>
                    <a class="button button-small" href=View::Settings.href()>
                        {label}
                    </a>
                </div>
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;
    use crate::draft::tests::filed;

    #[test]
    fn the_settings_are_locked_while_their_file_is_wrong_or_managed() {
        let mut now = filed();
        assert!(!is_shut(&now));
        now.file.as_mut().unwrap().managed = true;
        assert!(is_shut(&now));
        let file = now.file.as_mut().unwrap();
        file.managed = false;
        file.problem = Some(FileProblem {
            line: None,
            text: None,
            message: String::new(),
            fix: String::new(),
            off: Vec::new(),
            put_back: None,
        });
        assert!(is_shut(&now));
        now.file = None;
        assert!(!is_shut(&now));
    }
}
