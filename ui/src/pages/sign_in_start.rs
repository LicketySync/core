// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Starting when the person signs in (`local-api.md` 7.1.1): the setup's last
//! question and its last screen, and the switch in the settings. Nothing is
//! registered before a click.

use leptos::prelude::*;
use licketysync_api::event::Changed;
use licketysync_api::route::{GetSignInStart, Query, SetSignInStart};
use licketysync_api::service::{SetSignInStart as Turn, SignInStart, SignInState};
use licketysync_api::texts::{KEEPS_WORKING, ONLY_WHEN_OPENED, SIGN_IN_NAME, SIGN_IN_QUESTION};

use crate::app::{App, Doing, Feed, Finishing};
use crate::browser;
use crate::link::{Failure, Link};
use crate::parts::{ActionButton, FailureNote, Heading, Mood, Zippy};
use crate::view::View;

/// What comes after the settings of a new device are answered.
pub async fn next_step(link: Link) -> Finishing {
    let now = link
        .call::<GetSignInStart>(&[], &Query::default(), &())
        .await;
    match now {
        Ok(now) => after(now.state),
        Err(_) => Finishing::Done { starts: None },
    }
}

const fn after(state: SignInState) -> Finishing {
    match state {
        SignInState::Off => Finishing::Asking,
        state => Finishing::Done {
            starts: Some(matches!(state, SignInState::On | SignInState::AnotherCopy)),
        },
    }
}

async fn turn(link: Link, on: bool) -> Result<SignInStart, Failure> {
    link.call::<SetSignInStart>(&[], &Query::default(), &Turn { on })
        .await
}

/// The setup's end, in place of the view the person goes to.
#[component]
pub fn Finish(step: Finishing) -> impl IntoView {
    match step {
        Finishing::Sending => ().into_any(),
        Finishing::Asking => view! { <Question/> }.into_any(),
        Finishing::Done { starts } => view! { <LastScreen starts/> }.into_any(),
    }
}

#[component]
fn Question() -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let done = move |starts| {
        app.finishing.set(Some(Finishing::Done {
            starts: Some(starts),
        }));
        browser::focus_soon("heading");
    };
    let accept = move |()| {
        doing.start(async move {
            let now = turn(app.link, true).await?;
            done(now.state == SignInState::On);
            Ok(())
        });
    };
    view! {
        <div class="hero">
            <Zippy mood=Mood::Running/>
            <div>
                <Heading text="One more thing"/>
                <p class="lede">{SIGN_IN_QUESTION}</p>
                <p>
                    "Then your folders keep syncing without you thinking of it. You can change this in the settings."
                </p>
            </div>
        </div>
        <div class="setup-answers">
            <ActionButton
                doing
                label="Yes, start it for me"
                on_click=Callback::new(accept)
            />
            <button
                type="button"
                class="button"
                disabled=move || doing.busy()
                on:click=move |_| done(false)
            >
                "No, I open it myself"
            </button>
        </div>
        <FailureNote failure=Signal::derive(move || doing.failure())/>
    }
}

/// What the last screen says of the time after a restart.
const fn what_starts(starts: Option<bool>) -> Option<&'static str> {
    match starts {
        Some(true) => None,
        Some(false) => Some(ONLY_WHEN_OPENED),
        None => Some(
            "LicketySync could not find out whether it starts when you sign in. The settings say why.",
        ),
    }
}

#[component]
fn LastScreen(starts: Option<bool>) -> impl IntoView {
    let app = App::get();
    // In place of the form for a folder, that form is next.
    let to_form = move || matches!(app.view.get(), View::Add | View::Join);
    let leave = move |()| {
        app.finishing.set(None);
        browser::focus_soon("heading");
    };
    view! {
        <Heading text="All set"/>
        <section class="empty">
            <Zippy mood=Mood::Happy/>
            <p>{KEEPS_WORKING}</p>
            {what_starts(starts).map(|text| view! { <p>{text}</p> })}
            <div class="empty-actions">
                <button
                    type="button"
                    class="button button-primary"
                    on:click=move |_| leave(())
                >
                    {move || if to_form() { "Go on to your folder" } else { "Go to your folders" }}
                </button>
            </div>
        </section>
    }
}

/// The switch in the settings. It acts at once and is no setting that waits
/// for Apply: what it changes is the system's.
#[component]
pub fn SignInCard() -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let start = Feed::new(move || async move {
        app.link
            .call::<GetSignInStart>(&[], &Query::default(), &())
            .await
    });
    start.refresh();
    app.link.listen(move |news| {
        if matches!(news, None | Some((Changed::Service | Changed::Other, _))) {
            start.refresh();
        }
    });
    let state = Memo::new(move |_| start.with(|s| s.state));
    let other = move || start.with(|s| s.other.clone()).flatten();
    let set = move |on| {
        doing.start(async move {
            start.put(turn(app.link, on).await?);
            Ok(())
        });
    };
    view! {
        <section class="card form" aria-labelledby="settings-start">
            <h2 id="settings-start">{SIGN_IN_NAME}</h2>
            <p role="status">
                {move || state.get().map_or("Looking…", SignInState::label)}
                {move || other().map(|other| view! { <br/><code>{other}</code> })}
            </p>
            <div class="form-actions form-actions-start">
                <Show when=move || state.get().is_some_and(can_turn_on)>
                    <ActionButton
                        doing
                        label="Start LicketySync when I sign in"
                        class="button"
                        on_click=Callback::new(move |()| set(true))
                    />
                </Show>
                <Show when=move || state.get().is_some_and(can_turn_off)>
                    <ActionButton
                        doing
                        label="Do not start it when I sign in"
                        class="button"
                        on_click=Callback::new(move |()| set(false))
                    />
                </Show>
            </div>
            <FailureNote failure=Signal::derive(move || doing.failure().or_else(|| start.failure()))/>
        </section>
    }
}

const fn can_turn_on(state: SignInState) -> bool {
    matches!(
        state,
        SignInState::Off | SignInState::OffInSystem | SignInState::AnotherCopy
    )
}

const fn can_turn_off(state: SignInState) -> bool {
    matches!(state, SignInState::On | SignInState::AnotherCopy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_start_that_nobody_decided_on_is_asked_about() {
        for state in SignInState::ALL {
            let asks = after(*state) == Finishing::Asking;
            assert_eq!(asks, *state == SignInState::Off, "{state}");
        }
        let off = after(SignInState::OffInSystem);
        let done = |starts| Finishing::Done { starts };
        assert_eq!(off, done(Some(false)));
        assert_eq!(after(SignInState::On), done(Some(true)));
        assert_eq!(what_starts(Some(true)), None);
        assert_eq!(what_starts(Some(false)), Some(ONLY_WHEN_OPENED));
        assert!(what_starts(None).is_some_and(|text| text.contains("The settings say why")));
    }

    #[test]
    fn the_switch_offers_what_can_be_done() {
        let offers: Vec<_> = SignInState::ALL
            .iter()
            .map(|state| (can_turn_on(*state), can_turn_off(*state)))
            .collect();
        let expected = [
            (false, true),
            (true, false),
            (true, false),
            (true, true),
            (false, false),
        ];
        assert_eq!(offers, expected);
    }
}
