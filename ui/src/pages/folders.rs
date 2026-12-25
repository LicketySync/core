// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The list of folders, and the devices they sync with.

use leptos::prelude::*;
use licketysync_api::folders::{Folder, FolderRef, FolderState, PausedBy};
use licketysync_api::peers::Peer;
use licketysync_api::route::{PauseFolder, Query, ResumeFolder};
use licketysync_api::{Empty, issues::IssueId};

use crate::app::{App, Doing};
use crate::format;
use crate::parts::{
    ActionButton, AllDevices, DeviceName, FailureNote, Heading, Icon, Mood, Pic, Zippy, shown,
    state, theirs,
};
use crate::view::View;

/// The first view.
#[component]
pub fn Folders() -> impl IntoView {
    let app = App::get();
    let count = Memo::new(move |_| app.folders.with(Vec::len));
    view! {
        <Heading text="Folders">
            <Show when=move || count.get().is_some_and(|n| n != 0)>
                <a class="button" href=View::Join.href()>
                    <Pic icon=Icon::Join/>
                    "Join a folder"
                </a>
                <a class="button button-primary" href=View::Add.href()>
                    <Pic icon=Icon::Plus/>
                    "Add folder"
                </a>
            </Show>
        </Heading>
        <FailureNote failure=Signal::derive(move || app.folders.failure())/>
        {move || match count.get() {
            None => view! { <p class="loading">"Looking for your folders…"</p> }.into_any(),
            Some(0) => view! { <NoFolders/> }.into_any(),
            Some(_) => {
                view! {
                    <ul class="folders">
                        <For
                            each=move || app.folders.get().unwrap_or_default()
                            key=|folder| folder.r#ref
                            let:folder
                        >
                            <FolderRow folder=folder.r#ref/>
                        </For>
                    </ul>
                }
                    .into_any()
            }
        }}
        <Devices/>
    }
}

/// What stands where the folders will be.
#[component]
fn NoFolders() -> impl IntoView {
    view! {
        <section class="empty">
            <Zippy mood=Mood::Happy/>
            <h2>"No folders yet. Let’s change that!"</h2>
            <p>
                "Pick a folder on this device to share with your other devices, or join one that is already on another device."
            </p>
            <div class="empty-actions">
                <a class="button button-primary" href=View::Add.href()>
                    <Pic icon=Icon::Plus/>
                    "Add folder"
                </a>
                <a class="button" href=View::Join.href()>
                    <Pic icon=Icon::Join/>
                    "Join a folder"
                </a>
            </div>
        </section>
    }
}

/// A folder of the list, which follows the list.
#[component]
fn FolderRow(folder: FolderRef) -> impl IntoView {
    let app = App::get();
    let found = Memo::new(move |_| {
        app.folders
            .with(|all| all.iter().find(|f| f.r#ref == folder).cloned())
            .flatten()
    });
    // Drawn again only when what it shows changes; the buttons stay.
    let mood = Signal::derive(move || found.get().map_or(Mood::Happy, |f| state(&f).mood));
    let name = move || found.get().map(|f| f.name).unwrap_or_default();
    view! {
        <li class="card folder">
            <Zippy mood/>
            <div class="folder-text">
                <h2>
                    <a href=View::Folder(folder).href()>
                        {move || theirs(&name())}
                    </a>
                </h2>
                {move || found.get().map(|folder| view! { <StateLine folder/> })}
                {move || found.get().map(|folder| view! { <Facts folder/> })}
            </div>
            <div class="folder-actions">
                <a class="button button-small" href=View::Share(folder).href()>
                    <Pic icon=Icon::Share/>
                    "Share"
                    <span class="unseen">" " {move || theirs(&name())}</span>
                </a>
                <PauseButton folder=Signal::derive(move || found.get())/>
            </div>
        </li>
    }
}

/// The folder's state: an icon, words and, while it syncs, how far it is.
#[component]
pub fn StateLine(folder: Folder) -> impl IntoView {
    let shown = state(&folder);
    let class = format!("state state-{}", shown.class);
    let percent = (folder.state == FolderState::Syncing)
        .then(|| format::percent(folder.size, folder.bytes_needed));
    let by_issue = folder.by == Some(PausedBy::Issue);
    view! {
        <p class=class>
            <Pic icon=shown.icon/>
            <span>{shown.text}</span>
            {(folder.issue.is_some() || folder.issues != 0)
                .then(|| view! { <IssueLink count=folder.issues issue=folder.issue by_issue/> })}
        </p>
        {percent
            .map(|percent| {
                view! {
                    <progress max="100" value=percent aria-label="How much is here"></progress>
                }
            })}
    }
}

#[component]
fn IssueLink(count: u64, issue: Option<IssueId>, by_issue: bool) -> impl IntoView {
    let text = match (issue, by_issue) {
        (Some(_), true) => "See why".to_owned(),
        _ => format::count(count.max(1), "issue", "issues"),
    };
    view! {
        <a class="state-issue" href=View::Issues.href()>
            {text}
        </a>
    }
}

/// Size, files and devices, in a line.
#[component]
pub fn Facts(folder: Folder) -> impl IntoView {
    let devices = match folder.peers_connected {
        0 => "no device connected".to_owned(),
        n => format!("{} connected", format::count(n, "device", "devices")),
    };
    let coming = (folder.bytes_needed != 0)
        .then(|| format!("{} to come", format::size(folder.bytes_needed)));
    let facts = [
        Some(format::size(folder.size)),
        Some(format::count(folder.files, "file", "files")),
        coming,
        Some(devices),
    ];
    view! { <p class="facts">{facts.into_iter().flatten().collect::<Vec<_>>().join(" · ")}</p> }
}

/// Pauses or resumes, at once.
#[component]
pub fn PauseButton(#[prop(into)] folder: Signal<Option<Folder>>) -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let paused = Memo::new(move |_| folder.get().is_some_and(|f| f.state == FolderState::Paused));
    // A pause by an issue ends with the issue.
    let by_issue = Memo::new(move |_| folder.get().is_some_and(|f| f.by == Some(PausedBy::Issue)));
    let click = move |()| {
        let Some(folder) = folder.get_untracked() else {
            return;
        };
        let (paused, part) = (paused.get_untracked(), folder.r#ref.to_string());
        doing.start(async move {
            let (none, empty, parts) = (Query::default(), Empty::default(), [part.as_str()]);
            if paused {
                app.link.call::<ResumeFolder>(&parts, &none, &empty).await?;
            } else {
                app.link.call::<PauseFolder>(&parts, &none, &empty).await?;
            }
            app.folders.refresh();
            Ok(())
        });
    };
    view! {
        <Show when=move || !by_issue.get()>
            {move || {
                let (icon, label) = if paused.get() {
                    (Icon::Play, "Resume")
                } else {
                    (Icon::Pause, "Pause")
                };
                view! {
                    <ActionButton
                        doing
                        label
                        icon
                        class="button button-small"
                        on_click=Callback::new(click)
                    />
                }
            }}
        </Show>
        <FailureNote failure=Signal::derive(move || doing.failure())/>
    }
}

/// The devices seen in any folder, a dot for each that is connected.
#[component]
fn Devices() -> impl IntoView {
    let app = App::get();
    let all = RwSignal::new(false);
    let count = Signal::derive(move || app.peers.with(Vec::len).unwrap_or(0));
    let some = Memo::new(move |_| count.get() != 0);
    view! {
        <Show when=move || some.get()>
            <section class="devices">
                <h2>"Devices"</h2>
                <ul class="device-strip">
                    <li class="device">
                        <span class="dot dot-on" aria-hidden="true"></span>
                        <div>
                            <strong>
                                {move || app.service.with(|s| theirs(&s.device_name))}
                            </strong>
                            <span class="fine">"This device"</span>
                        </div>
                    </li>
                    {move || {
                        let clock = app.clock.get();
                        let peers = app.peers.get().unwrap_or_default();
                        shown(peers, all.get(), |peer| peer.connected)
                            .into_iter()
                            .map(|peer| view! { <Device peer clock/> })
                            .collect_view()
                    }}
                </ul>
                <AllDevices count all/>
            </section>
        </Show>
    }
}

/// Where a device stands, in words.
pub fn whereabouts(
    connected: bool,
    via: Option<licketysync_api::peers::Connection>,
    last_seen: Option<u64>,
    clock: u64,
) -> String {
    match (connected, via, last_seen) {
        (true, Some(via), _) => via.label().to_owned(),
        (true, None, _) => "Connected".to_owned(),
        (false, _, Some(seen)) => format!("Last seen {}", format::ago(clock, seen)),
        (false, _, None) => "Not seen yet".to_owned(),
    }
}

#[component]
fn Device(peer: Peer, clock: u64) -> impl IntoView {
    let place = whereabouts(peer.connected, peer.via, peer.last_seen, clock);
    let dot = if peer.connected { "dot dot-on" } else { "dot" };
    view! {
        <li class="device">
            <span class=dot aria-hidden="true"></span>
            <div>
                <strong>
                    <DeviceName name=peer.name device=peer.device/>
                </strong>
                <span class="fine">{place}</span>
            </div>
        </li>
    }
}
