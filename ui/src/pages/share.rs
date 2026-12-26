// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sharing a folder: showing one of its keys, on the person's click and for
//! a while (`local-api.md` 5; TM-39, TM-42).

use std::fmt::Write as _;
use std::time::Duration;

use leptos::html;
use leptos::prelude::*;
use licketysync_api::Secret;
use licketysync_api::folders::{Folder, FolderRef, KeyForm, ShowKey, Tier};
use licketysync_api::limits::{KEY_ON_SHOW, WORDS_ON_SHOW};
use licketysync_api::route::{Query, ShowFolderKey};
use licketysync_api::texts::{CLIPBOARD_WARNING, WORDS_WARNING};
use qrcodegen::{QrCode, QrCodeEcc, QrSegment};
use zeroize::Zeroizing;

use crate::app::{App, Doing};
use crate::browser::{self, Abort};
use crate::format;
use crate::link::Failure;
use crate::parts::{
    ActionButton, Choice, CopyButton, FailureNote, Heading, Icon, Pic, new_id, theirs, tiers,
};
use crate::view::View;

/// The ways to hand a key over. A link joins them once licketysync.app
/// has the page that it opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    Code,
    Key,
    Words,
}

impl Way {
    const fn form(self) -> KeyForm {
        match self {
            Self::Code | Self::Key => KeyForm::String,
            Self::Words => KeyForm::Words,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Code => "QR code",
            Self::Key => "Key",
            Self::Words => "24 words",
        }
    }

    const fn hint(self) -> &'static str {
        match self {
            Self::Code => {
                "A phone’s camera can read it as text. That text is the key: copy it, but never search the web for it or share it from the camera, which would give the key away."
            }
            Self::Key => "Copy it, then paste it on the other device under “Join a folder”.",
            Self::Words => "Write them down, for a device you cannot reach any other way.",
        }
    }

    const fn time(self) -> Duration {
        match self {
            Self::Words => WORDS_ON_SHOW,
            _ => KEY_ON_SHOW,
        }
    }
}

/// Whom a key is for.
const fn whom(tier: Tier) -> &'static str {
    match tier {
        Tier::Write => "For your own devices, and people you trust with every file.",
        Tier::Read => "For people who should see the files but not change them.",
        Tier::Sealed => "For a storage device, such as a home server, that keeps a locked copy.",
        Tier::Other => "",
    }
}

#[component]
pub fn Share(folder: FolderRef) -> impl IntoView {
    let app = App::get();
    let found = Memo::new(move |_| {
        app.folders
            .with(|all| all.iter().find(|f| f.r#ref == folder).cloned())
    });
    let held = Memo::new(move |_| found.get().map(|f| f.map(|f: Folder| f.tier)));
    let name = move || found.get().flatten().map(|f| f.name).unwrap_or_default();
    view! {
        <Heading text="Share" back=(View::Folder(folder), "Back to the folder")/>
        <p class="lede">
            "Whoever gets a key to " <strong>{move || theirs(&name())}</strong>
            " can join it. Choose what they may do."
        </p>
        // Drawn again only when the key held changes, never for progress.
        {move || match held.get() {
            None => ().into_any(),
            Some(Some(held)) => view! { <Keys folder held/> }.into_any(),
            Some(None) => view! { <p>"This folder is not here any more."</p> }.into_any(),
        }}
    }
}

#[component]
fn Keys(folder: FolderRef, held: Tier) -> impl IntoView {
    let tier = RwSignal::new(tiers(held).first().copied().unwrap_or(held));
    let way = RwSignal::new(Way::Key);
    let options = tiers(held).iter().map(|&option| {
        view! {
            <label class="card tier">
                <input
                    type="radio"
                    name="tier"
                    prop:checked=move || tier.get() == option
                    on:change=move |_| {
                        if option != Tier::Write && way.get_untracked() == Way::Words {
                            way.set(Way::Key);
                        }
                        tier.set(option);
                    }
                />
                <TierPic tier=option/>
                <strong>{option.name()}</strong>
                <span>{option.label()}</span>
                <span class="fine">{whom(option)}</span>
            </label>
        }
    });
    let ways = move || {
        let mut ways = vec![Way::Key, Way::Code];
        if tier.get() == Tier::Write && KeyForm::Words.is_offered() {
            ways.push(Way::Words);
        }
        let options: Vec<_> = ways
            .into_iter()
            .map(|w| (w, w.label().to_owned()))
            .collect();
        view! {
            <Choice
                name="way"
                legend="How to hand it over"
                options
                value=Signal::derive(move || Some(way.get()))
                on_pick=move |picked| way.set(picked)
            />
        }
    };
    view! {
        <fieldset class="tiers">
            <legend class="unseen">"What they may do"</legend>
            {options.collect_view()}
        </fieldset>
        <section class="card form">
            <h2>"How to hand it over"</h2>
            {ways}
            <p>{move || way.get().hint()}</p>
            // Anything else chosen takes the key off the page.
            {move || {
                let (tier, way) = (tier.get(), way.get());
                view! { <OneKey folder tier way/> }
            }}
        </section>
    }
}

/// The key's picture: a pencil, an eye or a lock.
#[component]
fn TierPic(tier: Tier) -> impl IntoView {
    let (icon, class) = match tier {
        Tier::Write => (Icon::Pencil, "tier-pic tier-write"),
        Tier::Read => (Icon::Eye, "tier-pic tier-read"),
        _ => (Icon::Lock, "tier-pic tier-sealed"),
    };
    view! {
        <span class=class>
            <Pic icon/>
        </span>
    }
}

/// One key in one form: a button, then the key until its time is up.
#[component]
fn OneKey(folder: FolderRef, tier: Tier, way: Way) -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let key = RwSignal::new(None::<Secret>);
    // When it was shown.
    let since = StoredValue::new(0);
    let left = RwSignal::new(0);
    let part = StoredValue::new(new_id("key"));
    let button = move || format!("{}-show", part.get_value());
    // Ends the request, and with it the question this device may be asking.
    let call = StoredValue::new_local(None::<web_sys::AbortController>);
    let hide = move || {
        let held = browser::has_focus(&part.get_value());
        key.set(None);
        if held {
            browser::focus_soon(button());
        }
    };
    let show = move |()| {
        doing.start(async move {
            let request = ShowKey {
                tier,
                form: way.form(),
                addresses: None,
                passphrase: None,
            };
            let folder = folder.to_string();
            let abort = Abort::new().ok_or(Failure::NotNow)?;
            call.try_set_value(Some(abort.controller()));
            let shown = app
                .link
                .call_until::<ShowFolderKey>(&abort, &[&folder], &Query::default(), &request)
                .await?;
            let now = browser::now();
            since.try_set_value(now);
            left.try_set(time_left(now, way.time(), now));
            if key.try_set(Some(shown.key)).is_none()
                && let Some(part) = part.try_get_value()
            {
                browser::focus_soon(part);
            }
            Ok(())
        });
    };
    // Against the clock, not by counting, so that sleep counts too.
    let tick = set_interval_with_handle(
        move || {
            if key.with_untracked(Option::is_some) {
                left.set(time_left(since.get_value(), way.time(), browser::now()));
                if left.get_untracked() == 0 {
                    hide();
                }
            }
        },
        Duration::from_secs(1),
    );
    on_cleanup(move || {
        if let Ok(tick) = tick {
            tick.clear();
        }
        if let Some(call) = call.try_update_value(Option::take).flatten() {
            call.abort();
        }
        key.try_set(None);
    });
    let prompt = move || doing.busy() && tier == Tier::Write;
    view! {
        <div class="note note-sun">
            <Pic icon=Icon::Key/>
            <p>{tier.key_warning()}</p>
        </div>
        {move || match key.get() {
            None => {
                view! {
                    <Show when=prompt>
                        <p role="status">
                            "This device now asks whether it is you. Answer there to go on."
                        </p>
                    </Show>
                    <FailureNote failure=Signal::derive(move || doing.failure())/>
                    <div class="form-actions form-actions-start">
                        <ActionButton
                            doing
                            id=button()
                            icon=Icon::Eye
                            label=match way {
                                Way::Code => "Show the QR code",
                                Way::Key => "Show the key",
                                Way::Words => "Show the words",
                            }
                            on_click=Callback::new(show)
                        />
                    </div>
                }
                    .into_any()
            }
            Some(secret) => {
                view! {
                    <div class="key-shown" id=part.get_value() tabindex="-1">
                    <Shown secret way/>
                    <div class="key-end">
                        <p class="fine">
                            "Goes away by itself in " {move || format::clock(left.get())}
                        </p>
                        <button
                            type="button"
                            class="button button-small"
                            on:click=move |_| hide()
                        >
                            "Hide it now"
                        </button>
                    </div>
                    </div>
                }
                    .into_any()
            }
        }}
    }
}

/// How many seconds a key stays on the page, shown at `since` for `time`: none
/// too when the clock was set back, since then nothing tells how long it was.
fn time_left(since: u64, time: Duration, now: u64) -> u64 {
    let Some(gone) = now.checked_sub(since) else {
        return 0;
    };
    let time = u64::try_from(time.as_millis()).unwrap_or(0);
    time.saturating_sub(gone).div_ceil(1000)
}

/// Shows a key. Its text goes to the browser from the [`Secret`], not through
/// a view, which would keep a copy that is not wiped.
#[component]
fn Shown(secret: Secret, way: Way) -> impl IntoView {
    match way {
        Way::Code => view! { <Qr secret/> }.into_any(),
        Way::Words => {
            let list = NodeRef::<html::Ol>::new();
            Effect::new(move |_| {
                let Some(list) = list.get() else { return };
                let Some(document) = browser::window().document() else {
                    return;
                };
                list.set_text_content(None);
                for word in secret.expose().split_whitespace() {
                    if let Ok(item) = document.create_element("li") {
                        item.set_text_content(Some(word));
                        let _ = list.append_child(&item);
                    }
                }
            });
            view! {
                <p>{WORDS_WARNING}</p>
                <ol class="words" node_ref=list></ol>
            }
            .into_any()
        }
        Way::Key => {
            let line = NodeRef::<html::P>::new();
            let text = secret.clone();
            Effect::new(move |_| {
                if let Some(line) = line.get() {
                    line.set_text_content(Some(text.expose()));
                }
            });
            view! {
            <p class="key-text" node_ref=line></p>
            <div class="form-actions form-actions-start">
                <CopyButton text=move || secret.expose().to_owned() label="Copy"/>
            </div>
            <p class="hint">{CLIPBOARD_WARNING}</p>
            }
            .into_any()
        }
    }
}

/// The modules of a key's QR code as a path of one-unit squares, and its
/// width with the quiet zone (`keys.md` 6.1: upper case, level M). `None`
/// for a text too long for one. The library's own copies are not wiped.
fn qr_path(text: &str) -> Option<(Zeroizing<String>, i32)> {
    const QUIET: i32 = 4;
    /// The longest piece, for three-digit places.
    const PIECE: usize = "M100 100h1v1h-1z".len();
    let text = Zeroizing::new(text.to_ascii_uppercase());
    let segments = QrSegment::make_segments(&text);
    let code = QrCode::encode_segments(&segments, QrCodeEcc::Medium).ok()?;
    let size = usize::try_from(code.size()).ok()?;
    // Room for all of it: a string that grows leaves copies behind.
    let mut path = Zeroizing::new(String::with_capacity(size * size * PIECE));
    for y in 0..code.size() {
        for x in (0..code.size()).filter(|&x| code.get_module(x, y)) {
            // Writing to a string does not fail.
            let _ = write!(*path, "M{} {}h1v1h-1z", x + QUIET, y + QUIET);
        }
    }
    Some((path, code.size() + 2 * QUIET))
}

#[component]
fn Qr(secret: Secret) -> impl IntoView {
    qr_path(secret.expose()).map(|(path, size)| {
        let ink = NodeRef::<leptos::svg::Path>::new();
        Effect::new(move |_| {
            if let Some(ink) = ink.get() {
                let _ = ink.set_attribute("d", &path);
            }
        });
        view! {
            <svg
                class="qr"
                viewBox=format!("0 0 {size} {size}")
                role="img"
                aria-label="The key as a QR code"
                shape-rendering="crispEdges"
            >
                <rect class="qr-paper" width=size height=size/>
                <path class="qr-ink" node_ref=ink/>
            </svg>
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "test code"
    )]

    use super::*;

    #[test]
    fn keys_fit_the_small_codes_the_key_format_promises() {
        // keys.md 6.1: 65 characters fit version 4 (33 modules), 116 fit
        // version 5 (37), with four quiet modules on each side.
        for (length, modules) in [(65, 33), (116, 37)] {
            let (path, size) = qr_path(&"q".repeat(length)).unwrap();
            assert_eq!(size, modules + 8);
            // The first module of the top left finder pattern.
            assert!(path.starts_with("M4 4h1"));
        }
    }

    #[test]
    fn a_key_goes_when_its_time_is_up_or_the_clock_was_set_back() {
        let time = Way::Key.time();
        let end = 5000 + time.as_secs() * 1000;
        assert_eq!(time_left(5000, time, 5000), time.as_secs());
        assert_eq!(time_left(5000, time, end - 1), 1);
        assert_eq!(time_left(5000, time, end), 0);
        assert_eq!(time_left(5000, time, 4999), 0);
        assert!(time_left(5000, Way::Words.time(), end) > 0);
    }

    #[test]
    fn nothing_scans_a_code_yet_so_none_is_promised_to() {
        assert!(!Way::Code.hint().contains("Scan"));
        assert!(!Way::Code.hint().contains("other device"));
    }

    #[test]
    fn a_code_s_text_is_not_to_be_searched_for() {
        // Some camera apps offer it, which sends the key to a search engine.
        assert!(Way::Code.hint().contains("never search the web for it"));
    }
}
