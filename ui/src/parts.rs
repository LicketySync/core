// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the views are made of.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use leptos::ev;
use leptos::html;
use leptos::prelude::*;
use licketysync_api::folders::{Folder, FolderState, PausedBy, Tier};
use licketysync_api::limits::{FIRST_ENTRIES, MAX_ARCHIVE_DAYS, PAGE_ENTRIES};
use licketysync_api::peers::PeerName;
use licketysync_api::settings::{ConnectivitySetting, SettingState};
use licketysync_api::texts::{ARCHIVE_NAME, ARCHIVE_OFF, test_version_warning};
use licketysync_api::{ApiError, ErrorCode};

use crate::app::{App, Doing};
use crate::browser;
use crate::format;
use crate::link::Failure;
use crate::view::View;

/// An ID for an element that another one names.
pub fn new_id(name: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("{name}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// A small picture beside words, which say the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Check,
    Arrows,
    Search,
    Pause,
    Play,
    Clock,
    Lock,
    Alert,
    Plus,
    Minus,
    Join,
    Share,
    Folder,
    Gear,
    Copy,
    Back,
    Up,
    Eye,
    Pencil,
    Key,
}

impl Icon {
    const fn path(self) -> &'static str {
        match self {
            Self::Check => "M4.5 12.5l5 5L19.5 7",
            Self::Arrows => {
                "M4 12a8 8 0 0 1 13.8-5.5L20 8.7M20 4v4.7h-4.7M20 12a8 8 0 0 1-13.8 5.5L4 15.3M4 20v-4.7h4.7"
            }
            Self::Search => "M10.5 17a6.5 6.5 0 1 0 0-13a6.5 6.5 0 0 0 0 13zM15.5 15.5L20.5 20.5",
            Self::Minus => "M5.5 12h13",
            Self::Pause => "M8.5 5.5v13M15.5 5.5v13",
            Self::Play => "M8 5.2v13.6L18.8 12z",
            Self::Clock => "M12 20.5a8.5 8.5 0 1 0 0-17a8.5 8.5 0 0 0 0 17zM12 7.5V12l3 2",
            Self::Lock => {
                "M6.5 11h11a1.5 1.5 0 0 1 1.5 1.5v6a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 5 18.5v-6A1.5 1.5 0 0 1 6.5 11zM8 11V8a4 4 0 0 1 8 0v3"
            }
            Self::Alert => "M12 4L21 19.5H3zM12 10v4.2M12 16.9v.1",
            Self::Plus => "M12 5v14M5 12h14",
            Self::Join => {
                "M13 4.5h5A1.5 1.5 0 0 1 19.5 6v12a1.5 1.5 0 0 1-1.5 1.5h-5M4 12h10.5M10.5 8l4 4l-4 4"
            }
            Self::Share => {
                "M17.5 8.5a2.7 2.7 0 1 0 0-5.4a2.7 2.7 0 0 0 0 5.4zM6.5 14.7a2.7 2.7 0 1 0 0-5.4a2.7 2.7 0 0 0 0 5.4zM17.5 20.9a2.7 2.7 0 1 0 0-5.4a2.7 2.7 0 0 0 0 5.4zM8.9 10.7l6.2-3.5M8.9 13.3l6.2 3.5"
            }
            Self::Folder => {
                "M4 17.5v-11A1.5 1.5 0 0 1 5.5 5h4l2.3 2.8h6.7A1.5 1.5 0 0 1 20 9.3v8.2a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 4 17.5z"
            }
            Self::Gear => {
                "M4 7h9M17 7h3M4 17h3M11 17h9M15 9.2a2.2 2.2 0 1 0 0-4.4a2.2 2.2 0 0 0 0 4.4zM9 19.2a2.2 2.2 0 1 0 0-4.4a2.2 2.2 0 0 0 0 4.4z"
            }
            Self::Copy => {
                "M9.5 8.5h9A1.5 1.5 0 0 1 20 10v9a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 8 19v-9a1.5 1.5 0 0 1 1.5-1.5zM15.5 8.5V5A1.5 1.5 0 0 0 14 3.5H5.5A1.5 1.5 0 0 0 4 5v8.5A1.5 1.5 0 0 0 5.5 15H8"
            }
            Self::Back => "M14.5 5.5L8 12l6.5 6.5",
            Self::Up => "M12 19V5.5M6 11l6-6l6 6",
            Self::Eye => {
                "M2.5 12S6 5.5 12 5.5S21.5 12 21.5 12S18 18.5 12 18.5S2.5 12 2.5 12zM12 14.8a2.8 2.8 0 1 0 0-5.6a2.8 2.8 0 0 0 0 5.6z"
            }
            Self::Pencil => "M4.5 19.5l1-4.2L16 4.8l3.2 3.2L8.7 18.5zM13.8 7l3.2 3.2",
            Self::Key => "M8 15.5a4 4 0 1 0 0-8a4 4 0 0 0 0 8zM12 11.5h8.5V15M17 11.5v2.5",
        }
    }
}

/// Draws an icon.
#[component]
pub fn Pic(icon: Icon) -> impl IntoView {
    view! {
        <svg class="icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
            <path d=icon.path()/>
        </svg>
    }
}

/// How Zippy, the folder of the logo, feels. As a folder of the list it is
/// grey asleep, red worried and yellow otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mood {
    Happy,
    Running,
    Asleep,
    Waiting,
    Worried,
}

/// Draws Zippy. Its words are beside it.
#[component]
pub fn Zippy(#[prop(into)] mood: Signal<Mood>) -> impl IntoView {
    const BACK: &str = "M226 360A30 30 0 0 1 196 330V186A24 24 0 0 1 220 162H272C284 162 291 167 297 175L306 187C310 193 315 196 323 196H382A30 30 0 0 1 412 226V330A30 30 0 0 1 382 360Z";
    let eyes = move || match mood.get() {
        Mood::Asleep => "M290 286Q306 298 322 286M344 286Q360 298 376 286",
        Mood::Waiting => "M306 278v0M360 278v0",
        _ => "M306 284v0M360 284v0",
    };
    let mouth = move || match mood.get() {
        Mood::Happy | Mood::Running => "M310 314Q333 336 356 314",
        Mood::Worried => "M312 330Q333 310 354 330",
        Mood::Asleep | Mood::Waiting => "M320 322H346",
    };
    let class = move || match mood.get() {
        Mood::Happy => "zippy",
        Mood::Running => "zippy zippy-running",
        Mood::Asleep => "zippy zippy-asleep",
        Mood::Waiting => "zippy zippy-waiting",
        Mood::Worried => "zippy zippy-worried",
    };
    view! {
        <svg class=class viewBox="70 136 372 250" aria-hidden="true" focusable="false">
            <path class="zippy-speed" d="M128 212H164M92 262H164M120 312H164"/>
            <g class="zippy-body">
                <g transform="translate(304 261) skewX(-10) translate(-304 -261)">
                    <path class="zippy-back" d=BACK/>
                    <rect class="zippy-front" x="196" y="232" width="216" height="128" rx="30"/>
                    <path class="zippy-line" d=BACK/>
                    <path
                        class=move || {
                            if mood.get() == Mood::Asleep { "zippy-lids" } else { "zippy-eyes" }
                        }
                        d=eyes
                    />
                    <path class="zippy-mouth" d=mouth/>
                </g>
            </g>
        </svg>
    }
}

/// A folder's state as the page shows it.
pub struct StateShown {
    pub text: String,
    pub icon: Icon,
    /// The colour's class; the words and the icon say the same.
    pub class: &'static str,
    pub mood: Mood,
}

/// Puts a folder's state in words.
#[must_use]
pub fn state(folder: &Folder) -> StateShown {
    let label = folder.state.label();
    let (icon, class, mood) = match folder.state {
        FolderState::UpToDate => (Icon::Check, "good", Mood::Happy),
        FolderState::Syncing => (Icon::Arrows, "busy", Mood::Running),
        FolderState::Checking => (Icon::Search, "busy", Mood::Happy),
        FolderState::Paused if folder.by == Some(PausedBy::Issue) => {
            (Icon::Alert, "bad", Mood::Worried)
        }
        FolderState::Paused => (Icon::Pause, "quiet", Mood::Asleep),
        FolderState::WaitingForPeers => (Icon::Clock, "quiet", Mood::Waiting),
        FolderState::Connected => (Icon::Check, "quiet", Mood::Waiting),
        FolderState::Locked => (Icon::Lock, "bad", Mood::Worried),
        FolderState::Problem | FolderState::Other => (Icon::Alert, "bad", Mood::Worried),
    };
    let text = if folder.state == FolderState::Syncing {
        let percent = format::percent(folder.size, folder.bytes_needed);
        format!("{label} {percent}%")
    } else {
        label.to_owned()
    };
    StateShown {
        text,
        icon,
        class,
        mood,
    }
}

/// Text from elsewhere (a file's, folder's or device's name, a path), kept
/// from turning the words around it (TM-20). `<bdi>` alone does not hold a
/// U+2069 in the text, which ends the isolation, so the characters that
/// turn text or end an isolation are shown as a mark instead.
#[must_use]
pub fn theirs(text: &str) -> impl IntoView + use<> {
    let text = tame(text);
    view! { <bdi>{text}</bdi> }
}

fn tame(text: &str) -> String {
    text.replace(
        |c| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'),
        "\u{fffd}",
    )
}

/// A piece of a sentence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    /// LicketySync's words.
    Ours(String),
    /// Text from elsewhere, for [`theirs`].
    Theirs(String),
}

/// Cuts the first `name` out of a sentence that quotes it; `None` when it
/// does not.
#[must_use]
pub fn quoted(sentence: &str, name: &str) -> Option<Vec<Piece>> {
    if name.is_empty() {
        return None;
    }
    let (before, after) = sentence.split_once(name)?;
    Some(vec![
        Piece::Ours(before.to_owned()),
        Piece::Theirs(name.to_owned()),
        Piece::Ours(after.to_owned()),
    ])
}

/// Draws a sentence.
#[must_use]
pub fn sentence(pieces: Vec<Piece>) -> impl IntoView {
    let pieces = pieces.into_iter().map(|piece| match piece {
        // Ours may still quote more than the one name that was cut out.
        Piece::Ours(text) => tame(&text).into_any(),
        Piece::Theirs(text) => theirs(&text).into_any(),
    });
    pieces.collect_view()
}

/// The keys a device with a key can hand out: its own and every lower one.
#[must_use]
pub const fn tiers(held: Tier) -> &'static [Tier] {
    match held {
        Tier::Write => &[Tier::Write, Tier::Read, Tier::Sealed],
        Tier::Read => &[Tier::Read, Tier::Sealed],
        Tier::Sealed => &[Tier::Sealed],
        Tier::Other => &[],
    }
}

/// A device's name, kept from turning the text around it (TM-20), or the
/// start of its ID when it has not said one.
#[component]
pub fn DeviceName(name: Option<String>, device: String) -> impl IntoView {
    let text = name
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| {
            let start: String = device.chars().take(8).collect();
            format!("Device {start}")
        });
    theirs(&text)
}

/// Several devices' names.
#[component]
pub fn DeviceNames(devices: Vec<PeerName>) -> impl IntoView {
    const NAMED: usize = 3;
    let more = devices.len().saturating_sub(NAMED);
    let names =
        devices
            .into_iter()
            .take(NAMED)
            .enumerate()
            .map(|(i, PeerName { device, name })| {
                view! {
                    {(i > 0).then_some(", ")}
                    <DeviceName name device/>
                }
            });
    view! {
        {names.collect_view()}
        {(more != 0).then(|| format!(" and {more} more"))}
    }
}

/// The entries of a list to show: all, or the first few, `sooner` ones first.
pub fn shown<T>(mut list: Vec<T>, all: bool, sooner: impl Fn(&T) -> bool) -> Vec<T> {
    list.sort_by_key(|entry| !sooner(entry));
    if !all {
        list.truncate(FIRST_ENTRIES);
    }
    list
}

/// What a list the service cut leaves out, and the button that asks for more
/// of it, up to a page.
#[component]
pub fn More(
    /// How many are left out.
    more: Signal<u64>,
    /// How many are asked for.
    shown: RwSignal<usize>,
    /// What they are: one, and many.
    words: (&'static str, &'static str),
    /// Said of those past a page, which come up as others go if missing.
    #[prop(optional)]
    last: Option<&'static str>,
    /// Reads the list again.
    #[prop(into)]
    on_more: Callback<()>,
) -> impl IntoView {
    let text = move || {
        let left = format::count(more.get(), words.0, words.1);
        if shown.get() == PAGE_ENTRIES {
            match last {
                Some(last) => format!("{left} not shown. {last}"),
                None => format!("{left}, shown as these go."),
            }
        } else {
            format!("{left} not shown.")
        }
    };
    let ask = move |_| {
        shown.update(|n| *n = (*n + FIRST_ENTRIES).min(PAGE_ENTRIES));
        on_more.run(());
    };
    view! {
        <Show when=move || more.get() != 0>
            <p class="fine">{text}</p>
            <Show when=move || shown.get() != PAGE_ENTRIES>
                <button type="button" class="button" on:click=ask>
                    "Show more"
                </button>
            </Show>
        </Show>
    }
}

/// The button that shows every device of a list cut by [`shown`], and cuts
/// it again.
#[component]
pub fn AllDevices(count: Signal<usize>, all: RwSignal<bool>) -> impl IntoView {
    view! {
        <Show when=move || count.get().gt(&FIRST_ENTRIES)>
            <button type="button" class="button" on:click=move |_| all.update(|all| *all = !*all)>
                {move || {
                    if all.get() {
                        "Show fewer".to_owned()
                    } else {
                        format!("Show all {} devices", count.get())
                    }
                }}
            </button>
        </Show>
    }
}

/// What a failure says: what happened and what to do.
#[must_use]
pub fn failure_words(failure: &Failure) -> (String, String) {
    let own = |message: &str, fix: &str| (message.to_owned(), fix.to_owned());
    match failure {
        Failure::Refused(error) if error.code == ErrorCode::ChangedElsewhere => (
            error.message.clone(),
            // They stay on the screen, made from the settings as they are now.
            "Your changes are still here. Look at them again, then choose “Apply”.".to_owned(),
        ),
        Failure::Refused(error) => {
            let message = format!("{}{}", error.message, key_detail(error));
            (message, error.fix.clone())
        }
        Failure::Broken => own(
            "The connection to LicketySync broke just now.",
            "Check whether it was done before you try again.",
        ),
        Failure::NotNow => own(
            "LicketySync was not ready for that.",
            "Wait a moment, then try again.",
        ),
    }
}

fn key_detail(error: &ApiError) -> String {
    match (error.details.words, error.details.word) {
        (Some(words), _) => format!(" You entered {}.", format::number(words)),
        (_, Some(word)) => format!(" It is word number {word}."),
        _ => String::new(),
    }
}

/// Says why something failed, and what to do.
#[component]
pub fn FailureNote(#[prop(into)] failure: Signal<Option<Failure>>) -> impl IntoView {
    view! {
        <div role="alert">
            {move || {
                failure
                    .get()
                    .map(|failure| {
                        let (message, fix) = failure_words(&failure);
                        let error = match failure {
                            Failure::Refused(error) => Some(error),
                            _ => None,
                        };
                        let command = error.as_ref().and_then(|e| e.details.command.clone());
                        let folder = error
                            .as_ref()
                            .and_then(|e| e.details.r#ref)
                            .map(|folder| View::Folder(folder).href());
                        let setup = error
                            .as_ref()
                            .is_some_and(|e| e.code == ErrorCode::SetupUnanswered);
                        view! {
                            <div class="note note-bad">
                                <Pic icon=Icon::Alert/>
                                <div>
                                    <p><strong>{message}</strong>" "{fix}</p>
                                    {command.map(|command| view! { <Command command/> })}
                                    {folder
                                        .map(|href| view! { <p><a href=href>"Open that folder"</a></p> })}
                                    {setup
                                        .then(|| {
                                            view! {
                                                <p><a href=View::Setup.href()>"Answer the setup"</a></p>
                                            }
                                        })}
                                </div>
                            </div>
                        }
                    })
            }}
        </div>
    }
}

/// A command to run in a terminal, and a button that copies it.
#[component]
pub fn Command(command: String) -> impl IntoView {
    view! {
        <div class="command">
            <code>{command.clone()}</code>
            <CopyButton text=move || command.clone() label="Copy"/>
        </div>
    }
}

/// Copies text, and says whether that worked.
#[component]
pub fn CopyButton(text: impl Fn() -> String + 'static, label: &'static str) -> impl IntoView {
    let app = App::get();
    let copy = move |_| {
        let text = zeroize::Zeroizing::new(text());
        leptos::task::spawn_local(async move {
            app.say(if browser::copy(&text).await {
                "Copied."
            } else {
                "The browser did not allow copying. Select the text and copy it yourself."
            });
        });
    };
    view! {
        <button type="button" class="button button-small" on:click=copy>
            <Pic icon=Icon::Copy/>
            {label}
        </button>
    }
}

/// The button that sends a form or starts something, which waits while it is
/// still at it.
#[component]
pub fn ActionButton(
    doing: Doing,
    #[prop(into)] label: Signal<&'static str>,
    #[prop(optional)] submit: bool,
    #[prop(optional, into)] class: Option<&'static str>,
    #[prop(optional, into)] disabled: Signal<bool>,
    #[prop(optional)] icon: Option<Icon>,
    #[prop(optional, into)] id: Option<String>,
    #[prop(optional, into)] on_click: Option<Callback<()>>,
) -> impl IntoView {
    view! {
        <button
            id=id
            type=if submit { "submit" } else { "button" }
            class=class.unwrap_or("button button-primary")
            // Not `disabled`, which would throw the keyboard's place away.
            aria-disabled=move || (doing.busy() || disabled.get()).then_some("true")
            aria-busy=move || doing.busy().then_some("true")
            on:click=move |event: ev::MouseEvent| {
                if doing.busy() || disabled.get() {
                    event.prevent_default();
                } else if let Some(on_click) = on_click {
                    on_click.run(());
                }
            }
        >
            {icon.map(|icon| view! { <Pic icon/> })}
            {label}
        </button>
    }
}

/// One choice out of a few, all in sight.
#[component]
pub fn Choice<T>(
    /// The group's name, no other's on the page. It stays the same when the
    /// choice is drawn again: renamed one by one, the browser's radio buttons
    /// would turn each other off.
    name: &'static str,
    /// What is chosen, for those who cannot see where it stands.
    #[prop(into)]
    legend: String,
    options: Vec<(T, String)>,
    #[prop(into)] value: Signal<Option<T>>,
    #[prop(optional, into)] disabled: Signal<bool>,
    #[prop(into)] on_pick: Callback<T>,
) -> impl IntoView
where
    T: Copy + PartialEq + Send + Sync + 'static,
{
    let options = options.into_iter().map(|(option, label)| {
        view! {
            <label class="choice-option">
                <input
                    type="radio"
                    name=name
                    prop:checked=move || value.get() == Some(option)
                    on:change=move |_| on_pick.run(option)
                />
                <span>{label}</span>
            </label>
        }
    });
    view! {
        <fieldset class="choice" disabled=move || disabled.get()>
            <legend class="unseen">{legend}</legend>
            {options.collect_view()}
        </fieldset>
    }
}

/// A connectivity setting: its name, what it gives, what it shows and to
/// whom, and the choice.
#[component]
pub fn Setting(
    setting: ConnectivitySetting,
    /// The state on the screen, staged or not.
    #[prop(into)]
    state: Signal<SettingState>,
    #[prop(into)] on_pick: Callback<SettingState>,
    /// The words for a state: [`SettingState::label`], or
    /// [`SettingState::folder_label`] in a folder.
    label: fn(SettingState) -> &'static str,
    #[prop(optional, into)] disabled: Signal<bool>,
) -> impl IntoView {
    let text = setting.id.text();
    let default = format!(
        "{}: {}",
        label(SettingState::Default),
        lower(setting.default.label())
    );
    let levels = setting.id.levels().iter();
    let options: Vec<_> = std::iter::once((SettingState::Default, default))
        .chain(levels.map(|&level| {
            let state = SettingState::At(level);
            (state, label(state).to_owned())
        }))
        .collect();
    view! {
        <li class="setting">
            <h3>{text.name}</h3>
            <p>{text.gives}</p>
            <details class="more">
                <summary>"What this shows, and to whom"</summary>
                <p>{text.shows}</p>
            </details>
            <Choice
                name=setting.id.as_str()
                legend=text.name
                options
                value=Signal::derive(move || Some(state.get()))
                disabled
                on_pick
            />
            <Show when=move || state.get() == SettingState::Unconfirmed>
                <p class="fine">{label(SettingState::Unconfirmed)}</p>
            </Show>
        </li>
    }
}

/// A label that goes on after a colon.
fn lower(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_lowercase().chain(chars).collect()
    })
}

/// A line of text to fill in, with its name and what it is for.
#[component]
pub fn TextField(
    label: &'static str,
    #[prop(optional, into)] hint: Option<String>,
    #[prop(into)] value: Signal<String>,
    #[prop(into)] on_input: Callback<String>,
    /// What Enter does, where it must not send the form the field is in.
    #[prop(optional, into)]
    on_enter: Option<Callback<()>>,
    #[prop(optional)] children: Option<Children>,
) -> impl IntoView {
    let id = new_id("field");
    let hint_id = hint.is_some().then(|| format!("{id}-hint"));
    view! {
        <div class="field">
            <label for=id.clone()>{label}</label>
            {hint.map(|hint| view! { <p class="hint" id=hint_id.clone()>{hint}</p> })}
            <div class="field-row">
                <input
                    type="text"
                    id=id
                    autocomplete="off"
                    autocapitalize="off"
                    spellcheck="false"
                    aria-describedby=hint_id
                    prop:value=value
                    on:input:target=move |event| on_input.run(event.target().value())
                    on:keydown=move |event| {
                        if let Some(on_enter) = on_enter
                            && event.key() == "Enter"
                            // An input method's own Enter ends a word;
                            // Safari only tells it by 229.
                            && !event.is_composing()
                            && event.key_code() != 229
                        {
                            event.prevent_default();
                            on_enter.run(());
                        }
                    }
                />
                {children.map(|children| children())}
            </div>
        </div>
    }
}

/// The number fields of a settings screen: which of them hold no number, and
/// the way back.
#[derive(Clone, Copy, Default)]
pub struct Numbers {
    wrong: RwSignal<BTreeSet<String>>,
    /// Counts the times all of them went back.
    reset: RwSignal<usize>,
}

impl Numbers {
    /// Whether all of them hold a number that fits.
    #[must_use]
    pub fn right(self) -> bool {
        self.wrong.with(BTreeSet::is_empty)
    }

    /// Takes back what was typed.
    pub fn reset(self) {
        self.reset.update(|n| *n += 1);
    }
}

/// What a number field says when what is typed is not from 0 to `max`.
fn number_words(max: u32) -> String {
    format!(
        "Type a whole number from 0 to {}.",
        format::number(max.into())
    )
}

/// A whole number to fill in. While what is typed is not one, or too large,
/// `on_input` gets `None`, `numbers` holds back Apply, and the field says
/// why.
#[component]
pub fn NumberField(
    label: &'static str,
    #[prop(optional, into)] hint: Option<String>,
    unit: &'static str,
    max: u32,
    numbers: Numbers,
    #[prop(into)] value: Signal<u32>,
    #[prop(into)] on_input: Callback<Option<u32>>,
) -> impl IntoView {
    let id = new_id("number");
    let hint_id = hint.is_some().then(|| format!("{id}-hint"));
    let wrong_id = format!("{id}-wrong");
    let described_by = [hint_id.clone(), Some(wrong_id.clone())];
    let described_by: Vec<_> = described_by.into_iter().flatten().collect();
    // What is being typed; the number itself when nothing is.
    let typed = RwSignal::new(None::<String>);
    let shown = move || {
        let number = format::number(value.get().into());
        typed.get().unwrap_or(number)
    };
    let wrong = Memo::new(move |_| {
        typed.with(|t| {
            t.as_ref()
                .is_some_and(|t| format::read_number(t, max).is_none())
        })
    });
    let (field, gone) = (id.clone(), id.clone());
    let mark = move |wrong: bool, field: &str| {
        numbers.wrong.try_update(|all| {
            if wrong {
                all.insert(field.to_owned());
            } else {
                all.remove(field);
            }
        });
    };
    on_cleanup(move || mark(false, &gone));
    Effect::new(move |before: Option<usize>| {
        let now = numbers.reset.get();
        if before.is_some_and(|before| before != now) {
            typed.set(None);
            mark(false, &field);
        }
        now
    });
    let marked = id.clone();
    view! {
        <div class="field">
            <label for=id.clone()>{label}</label>
            {hint.map(|hint| view! { <p class="hint" id=hint_id.clone()>{hint}</p> })}
            <div class="field-row field-number">
                <input
                    type="text"
                    id=id
                    autocomplete="off"
                    inputmode="numeric"
                    aria-describedby=described_by.join(" ")
                    aria-invalid=move || wrong.get().then_some("true")
                    prop:value=shown
                    on:input:target=move |event| {
                        let text = event.target().value();
                        let number = format::read_number(&text, max);
                        mark(number.is_none(), &marked);
                        typed.set(Some(text));
                        on_input.run(number);
                    }
                    on:blur=move |_| {
                        if !wrong.get_untracked() {
                            typed.set(None);
                        }
                    }
                />
                <span>{unit}</span>
            </div>
            <p class="field-wrong" id=wrong_id role="status">
                {move || {
                    wrong.get().then(|| view! { <Pic icon=Icon::Alert/> {number_words(max)} })
                }}
            </p>
        </div>
    }
}

/// A box to tick.
#[component]
pub fn Tick(
    #[prop(into)] label: String,
    #[prop(into)] value: Signal<bool>,
    #[prop(into)] on_change: Callback<bool>,
) -> impl IntoView {
    view! {
        <label class="tick">
            <input
                type="checkbox"
                prop:checked=value
                on:change:target=move |event| on_change.run(event.target().checked())
            />
            <span>{label}</span>
        </label>
    }
}

/// The bar that applies or discards staged changes, while there are any.
#[component]
pub fn ApplyBar(
    #[prop(into)] count: Signal<usize>,
    #[prop(into)] restarts: Signal<bool>,
    numbers: Numbers,
    doing: Doing,
    #[prop(into)] on_apply: Callback<()>,
    #[prop(into)] on_discard: Callback<()>,
) -> impl IntoView {
    view! {
        <Show when=move || count.get() != 0>
            <section class="apply" aria-label="Changes not applied yet">
                <div class="apply-text">
                    <p role="status">
                        <strong>
                            {move || {
                                let n = u64::try_from(count.get()).unwrap_or(u64::MAX);
                                format::count(n, "change", "changes")
                            }}
                        </strong>
                        " not applied yet."
                    </p>
                    <Show when=move || !numbers.right()>
                        <p class="fine">"First put right the number that is marked."</p>
                    </Show>
                    <Show when=move || restarts.get()>
                        <p class="fine">"Applying them interrupts syncing for a moment."</p>
                    </Show>
                </div>
                // Not while they are being applied: it would be too late.
                <ActionButton
                    doing
                    label="Discard"
                    class="button"
                    on_click=Callback::new(move |()| {
                        numbers.reset();
                        on_discard.run(());
                    })
                />
                <ActionButton
                    doing
                    label="Apply"
                    disabled=Signal::derive(move || !numbers.right())
                    on_click=on_apply
                />
                <FailureNote failure=Signal::derive(move || doing.failure())/>
            </section>
        </Show>
    }
}

/// How long replaced and deleted files are kept, where they are.
#[component]
pub fn ArchiveField(
    /// `None` where nothing is kept.
    #[prop(into)]
    days: Signal<Option<u32>>,
    numbers: Numbers,
    #[prop(into)] on_input: Callback<Option<u32>>,
) -> impl IntoView {
    let kept = Memo::new(move |_| days.get().is_some());
    let hint = format!(
        "Files that other devices change or delete go to an archive here, so that you can get them \
         back. What you delete here, only your other devices can keep. {ARCHIVE_OFF}"
    );
    view! {
        <Show when=move || kept.get()>
            <NumberField
                label=ARCHIVE_NAME
                hint=hint.clone()
                unit="days"
                max=MAX_ARCHIVE_DAYS
                numbers
                value=Signal::derive(move || days.get().unwrap_or_default())
                on_input
            />
        </Show>
    }
}

/// A window over the page. The browser keeps the keyboard inside it and
/// closes it with Escape.
#[component]
pub fn Dialog(
    title: Vec<Piece>,
    #[prop(into)] on_close: Callback<()>,
    children: Children,
) -> impl IntoView {
    let dialog = NodeRef::<html::Dialog>::new();
    let id = new_id("dialog");
    let named_by = id.clone();
    Effect::new(move |_| {
        if let Some(dialog) = dialog.get()
            && !dialog.open()
        {
            let _ = dialog.show_modal();
        }
    });
    view! {
        <dialog
            node_ref=dialog
            aria-labelledby=named_by
            on:cancel=move |event: web_sys::Event| {
                // Closed by taking it off the page, as every other way is.
                event.prevent_default();
                on_close.run(());
            }
        >
            <h2 id=id>{sentence(title)}</h2>
            {children()}
        </dialog>
    }
}

/// Says that this is a test version, while it is one. The page is always of
/// the same version as the service, which carries it.
#[component]
pub fn TestVersionNote() -> impl IntoView {
    test_version_warning(env!("CARGO_PKG_VERSION")).map(|warning| {
        view! {
            <p class="note note-sun">
                <Pic icon=Icon::Alert/>
                <strong>{warning}</strong>
            </p>
        }
    })
}

/// The heading of a view, which takes the keyboard's place when the view
/// opens, so that a screen reader reads it first.
#[component]
pub fn Heading(
    #[prop(into)] text: Signal<String>,
    /// The way back, for a view beneath another.
    #[prop(optional)]
    back: Option<(View, &'static str)>,
    #[prop(optional)] children: Option<Children>,
) -> impl IntoView {
    view! {
        <div class="heading">
            <div>
                {back
                    .map(|(view, label)| {
                        view! {
                            <a class="back" href=view.href()>
                                <Pic icon=Icon::Back/>
                                {label}
                            </a>
                        }
                    })}
                <h1 id="heading" tabindex="-1">
                    {move || theirs(&text.get())}
                </h1>
            </div>
            {children.map(|children| view! { <div class="heading-actions">{children()}</div> })}
        </div>
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;

    #[test]
    fn a_file_name_cannot_turn_the_sentence_that_quotes_it() {
        let path = "a\u{202e}gpj.exe\u{2069}b";
        let message = format!("“{path}” changed on two devices.");
        let pieces = quoted(&message, path).unwrap();
        let ours = |text: &str| Piece::Ours(text.to_owned());
        assert_eq!(
            pieces,
            [
                ours("“"),
                Piece::Theirs(path.to_owned()),
                ours("” changed on two devices."),
            ]
        );
        assert_eq!(tame(path), "a\u{fffd}gpj.exe\u{fffd}b");
        assert_eq!(tame("שלום.txt"), "שלום.txt");
    }

    #[test]
    fn a_sentence_that_does_not_name_the_file_is_left_whole() {
        assert_eq!(quoted("The disk is full.", "a.txt"), None);
        assert_eq!(quoted("The disk is full.", ""), None);
    }

    #[test]
    fn a_device_hands_out_its_own_key_and_lower_ones() {
        assert_eq!(tiers(Tier::Read), [Tier::Read, Tier::Sealed]);
        assert_eq!(tiers(Tier::Sealed), [Tier::Sealed]);
        assert_eq!(tiers(Tier::Write).len(), 3);
    }

    /// Red is for a folder that has stopped or waits for the person, not for
    /// one that only has an issue.
    #[test]
    fn only_a_folder_that_stopped_looks_worried() {
        let folder = |state: &str, by: Option<&str>| -> Folder {
            serde_json::from_value(serde_json::json!({
                "ref": 1, "name": "Photos", "tier": "write", "state": state, "by": by, "size": 10,
                "files": 2, "bytes_needed": 0, "peers_connected": 0, "waiting": 3, "issues": 1,
            }))
            .unwrap()
        };
        for (name, by, mood) in [
            ("up-to-date", None, Mood::Happy),
            ("syncing", None, Mood::Running),
            ("checking", None, Mood::Happy),
            ("waiting-for-peers", None, Mood::Waiting),
            ("connected", None, Mood::Waiting),
            ("paused", Some("person"), Mood::Asleep),
            ("paused", Some("issue"), Mood::Worried),
            ("problem", None, Mood::Worried),
            ("locked", None, Mood::Worried),
        ] {
            assert_eq!(state(&folder(name, by)).mood, mood, "{name} {by:?}");
        }
    }

    #[test]
    fn a_long_list_is_cut_after_those_that_come_first() {
        let list: Vec<usize> = (0..30).collect();
        let cut = shown(list.clone(), false, |n| *n >= 25);
        assert_eq!(cut.len(), FIRST_ENTRIES);
        assert!(cut.starts_with(&[25, 26, 27, 28, 29, 0]));
        assert_eq!(shown(list, true, |n| *n >= 25).len(), 30);
    }

    #[test]
    fn changes_kept_after_a_conflict_are_not_asked_for_again() {
        let failure = Failure::Refused(ErrorCode::ChangedElsewhere.into());
        assert!(failure_words(&failure).1.contains("still here"));
    }
}
