// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One folder: how it stands, its devices, why files wait, its settings.

use leptos::prelude::*;
use licketysync_api::ErrorCode;
use licketysync_api::event::Changed;
use licketysync_api::folders::{
    Brake, Confirm, ConsequenceKind, FolderDetail, FolderRef, FolderState, Tier,
};
use licketysync_api::limits::FIRST_ENTRIES;
use licketysync_api::peers::{FolderPeer, HeldBy, PathStatus, Reason, WaitingFiles, WaitingTotal};
use licketysync_api::route::{
    ChangeFolder, GetFolder, ListFolderPeers, ListWaiting, Query, UnlinkFolder,
};
use licketysync_api::settings::SettingState;
use licketysync_api::texts::{BRAKE_NAME, KEEP_OUT, KEY_GONE};

use crate::app::{App, Doing, Feed, all, first};
use crate::draft::{Edit, FolderDraft};
use crate::format;
use crate::pages::folders::{Facts, PauseButton, StateLine, whereabouts};
use crate::parts::{
    ActionButton, AllDevices, ApplyBar, ArchiveField, DeviceName, DeviceNames, FailureNote,
    Heading, Icon, More, NumberField, Numbers, Pic, Piece, Setting, TextField, Tick, Zippy, shown,
    state, theirs,
};
use crate::view::View;

#[component]
pub fn FolderView(folder: FolderRef) -> impl IntoView {
    let app = App::get();
    let link = app.link;
    let detail: Feed<FolderDetail> = Feed::new(move || async move {
        let part = folder.to_string();
        link.call::<GetFolder>(&[&part], &Query::default(), &())
            .await
    });
    let peers: Feed<Vec<FolderPeer>> =
        Feed::new(
            move || async move { all::<ListFolderPeers, _>(link, &[&folder.to_string()]).await },
        );
    let waiting_shown = RwSignal::new(FIRST_ENTRIES);
    let waiting: Feed<WaitingFiles> = Feed::new(move || async move {
        let part = folder.to_string();
        let top = waiting_shown.try_get_untracked().unwrap_or(FIRST_ENTRIES);
        link.call::<ListWaiting>(&[&part], &first(top), &()).await
    });
    let refresh = move || {
        detail.refresh();
        peers.refresh();
        waiting.refresh();
    };
    refresh();
    link.listen(move |news| match news {
        None | Some((Changed::Other | Changed::Folders | Changed::Settings, _)) => refresh(),
        Some((what, Some(changed))) if changed == folder => match what {
            Changed::Peers => peers.refresh(),
            Changed::Waiting => waiting.refresh(),
            _ => detail.refresh(),
        },
        _ => {}
    });

    let gone = move || {
        let code = detail.failure().and_then(|failure| failure.code());
        code == Some(ErrorCode::NotFound)
    };
    let here = Memo::new(move |_| detail.with(|_| ()).is_some() && !gone());
    let name = move || detail.with(|d| d.folder.name.clone()).unwrap_or_default();
    let now = Signal::derive(move || detail.get().map(|d| d.folder));
    view! {
        <Heading
            text=Signal::derive(move || if gone() { "Folder".to_owned() } else { name() })
            back=(View::Folders, "Folders")
        >
            <Show when=move || here.get()>
                <PauseButton folder=now/>
                <a class="button button-primary" href=View::Share(folder).href()>
                    <Pic icon=Icon::Share/>
                    "Share"
                </a>
            </Show>
        </Heading>
        <FailureNote failure=Signal::derive(move || detail.failure())/>
        <Show when=move || here.get()>
            <Standing detail/>
            <WaitingList waiting shown=waiting_shown/>
            <Devices peers/>
            <FolderSettings folder detail/>
        </Show>
    }
}

/// How the folder stands, where it is, and what this device may do.
#[component]
fn Standing(detail: Feed<FolderDetail>) -> impl IntoView {
    let app = App::get();
    let advanced = move || app.settings.with(|s| s.advanced.value) == Some(true);
    let draw = move |detail: FolderDetail| {
        let FolderDetail {
            folder,
            path,
            folder_id,
            ..
        } = detail;
        let mood = state(&folder).mood;
        let tier = folder.tier;
        let id = advanced().then_some(folder_id);
        let key_gone = folder.state == FolderState::Problem && folder.issue.is_none();
        view! {
            <section class="card standing" aria-label="How it stands">
                <Zippy mood/>
                <div class="folder-text">
                    <StateLine folder=folder.clone()/>
                    {key_gone
                        .then(|| {
                            view! {
                                <p>{KEY_GONE}</p>
                                <p>
                                    <a href=View::Join.href()>"Join it again"</a>
                                </p>
                            }
                        })}
                    <Facts folder/>
                    <dl class="about">
                        <dt>"Place"</dt>
                        <dd>
                            {theirs(&path)}
                        </dd>
                        <dt>"This device"</dt>
                        <dd>
                            {format!("{} ({}). ", tier.label(), tier.name().to_lowercase())}
                            {(tier != Tier::Write)
                                .then(|| {
                                    view! {
                                        <a href=View::Join.href()>"Use a key that allows more"</a>
                                    }
                                })}
                        </dd>
                        {id
                            .map(|id| {
                                view! {
                                    <dt>"Folder ID"</dt>
                                    <dd>
                                        <code>{id}</code>
                                    </dd>
                                }
                            })}
                    </dl>
                </div>
            </section>
        }
    };
    move || detail.get().map(draw)
}

/// The files that are not in sync, each with its reason.
#[component]
fn WaitingList(waiting: Feed<WaitingFiles>, shown: RwSignal<usize>) -> impl IntoView {
    let app = App::get();
    let some = Memo::new(move |_| {
        waiting.with(|w| !w.items.is_empty() || w.totals.as_ref().is_some_and(|t| !t.is_empty()))
            == Some(true)
    });
    // A sealed folder's totals already say how many.
    let more = Signal::derive(move || {
        let more = waiting.with(|w| match w.totals {
            Some(_) => 0,
            None => w.count.saturating_sub(w.items.len() as u64),
        });
        more.unwrap_or(0)
    });
    let list = move || {
        let clock = app.clock.get();
        let WaitingFiles { items, totals, .. } = waiting.get()?;
        let files = items
            .into_iter()
            .map(|file| view! { <WaitingFile file clock/> });
        Some(view! {
            {totals.map(|totals| view! { <Totals totals/> })}
            <ul class="waiting">{files.collect_view()}</ul>
        })
    };
    view! {
        <Show when=move || some.get()>
            <section class="card form">
                <h2>"Files that are waiting"</h2>
                {list}
                <More
                    more
                    shown
                    words=("more file", "more files")
                    on_more=move |()| waiting.refresh()
                />
            </section>
        </Show>
    }
}

#[component]
fn Totals(totals: Vec<WaitingTotal>) -> impl IntoView {
    let totals = totals.into_iter().map(|total| {
        let files = format::count(total.files, "file", "files");
        view! {
            <li>
                <strong>{files}</strong>
                {format!(" ({}): {}", format::size(total.bytes), total.reason.label())}
            </li>
        }
    });
    view! {
        <p>"This device stores the folder's files encrypted and cannot open them, so it knows no names."</p>
        <ul>{totals.collect_view()}</ul>
    }
}

#[component]
fn WaitingFile(file: PathStatus, clock: u64) -> impl IntoView {
    let why = file
        .by
        .map(HeldBy::label)
        .or_else(|| file.reason.map(Reason::label));
    let facts = [
        why.map(str::to_owned),
        file.place
            .map(|n| format!("number {} in line", format::number(n))),
        file.rate
            .map(|rate| format!("{} a second", format::size(rate))),
        file.retry_at
            .map(|then| format!("tried again {}", format::until(clock, then))),
    ];
    let facts: Vec<_> = facts.into_iter().flatten().collect();
    let path = match file.path {
        Some(path) => theirs(&path).into_any(),
        None => "A file this device cannot read".into_any(),
    };
    view! {
        <li>
            <strong class="path">{path}</strong>
            <span>
                {facts.join(" · ")}
                {(!file.peers.is_empty())
                    .then(|| view! { " · " <DeviceNames devices=file.peers/> })}
                {file
                    .issue
                    .map(|_| view! { " · " <a href=View::Issues.href()>"See the issue"</a> })}
            </span>
        </li>
    }
}

/// The devices that have the folder.
#[component]
fn Devices(peers: Feed<Vec<FolderPeer>>) -> impl IntoView {
    let app = App::get();
    let every = RwSignal::new(false);
    let list = move || {
        let clock = app.clock.get();
        let advanced = app.settings.with(|s| s.advanced.value) == Some(true);
        let peers = peers.get()?;
        if peers.is_empty() {
            return Some(
                view! { <p>"Only this one so far. Choose “Share” to bring in another."</p> }
                    .into_any(),
            );
        }
        let peers = shown(peers, every.get(), |peer| peer.connected)
            .into_iter()
            .map(|peer| view! { <PeerRow peer clock advanced/> });
        Some(view! { <ul class="peers">{peers.collect_view()}</ul> }.into_any())
    };
    let count = Signal::derive(move || peers.with(Vec::len).unwrap_or(0));
    view! {
        <section class="card form">
            <h2>"Devices with this folder"</h2>
            {list}
            <AllDevices count all=every/>
        </section>
    }
}

#[component]
fn PeerRow(peer: FolderPeer, clock: u64, advanced: bool) -> impl IntoView {
    let dot = if peer.connected { "dot dot-on" } else { "dot" };
    let place = whereabouts(peer.connected, peer.via, peer.last_seen, clock);
    let has = match (peer.bytes_held, peer.bytes_needed) {
        (_, Some(0)) => Some("Has everything".to_owned()),
        (Some(held), Some(needed)) => Some(format!(
            "Has {}%, needs {}",
            format::percent(held.saturating_add(needed), needed),
            format::size(needed)
        )),
        _ => None,
    };
    let rate = |bytes: u64, way: &str| {
        (bytes != 0).then(|| format!("{way} {} a second", format::size(bytes)))
    };
    let facts = [
        Some(place),
        has,
        peer.paused.then(|| "Paused there".to_owned()),
        rate(peer.rate_down, "Sending you"),
        rate(peer.rate_up, "Getting"),
    ];
    let more = [
        Some(format!("Device ID {}", peer.device)),
        peer.free_disk
            .map(|free| format!("{} free", format::size(free))),
        peer.protocol.map(|version| format!("Protocol {version}")),
    ];
    let line = |facts: &[Option<String>]| {
        let facts: Vec<_> = facts.iter().flatten().map(String::as_str).collect();
        facts.join(" · ")
    };
    view! {
        <li class="device">
            <span class=dot aria-hidden="true"></span>
            <div>
                <strong>
                    <DeviceName name=peer.name device=peer.device/>
                </strong>
                {peer.tier.map(|tier| view! { <span class="pill">{tier.label()}</span> })}
                <span class="fine">{line(&facts)}</span>
                {advanced.then(|| view! { <span class="fine path">{line(&more)}</span> })}
            </div>
        </li>
    }
}

/// The folder's settings, applied all at once or not at all.
#[component]
fn FolderSettings(folder: FolderRef, detail: Feed<FolderDetail>) -> impl IntoView {
    let app = App::get();
    // The page keeps it, so that it is still there when the person comes back.
    let drafts = app.folder_drafts;
    let draft =
        Memo::new(move |_| drafts.with(|all| all.get(&folder).cloned().unwrap_or_default()));
    let change = move |change: &dyn Fn(&mut FolderDraft)| {
        drafts.try_update(|all| {
            let draft = all.entry(folder).or_default();
            change(draft);
            if *draft == FolderDraft::default() {
                all.remove(&folder);
            }
        });
    };
    let doing = Doing::default();
    let numbers = Numbers::default();
    let brakes = Memo::new(move |_| {
        detail.with(|d| d.folder.tier == Tier::Write && d.brake.is_some()) == Some(true)
    });
    let brake = Signal::derive(move || {
        let brake = detail.with(|now| draft.with(|d| d.own(now))).flatten();
        brake.unwrap_or(Brake {
            on: false,
            percent: 0,
            files: 0,
        })
    });
    let edit = move |edit: Edit<Option<Brake>>| {
        if let Some(now) = detail.now() {
            change(&|d| d.edit(&now, edit.clone()));
        }
    };
    let apply = move |()| {
        let sent = draft.get_untracked();
        let Some(request) = sent.request() else {
            return;
        };
        if doing.busy_now() {
            return;
        }
        change(&FolderDraft::applying);
        doing.start(async move {
            let part = folder.to_string();
            let answer = app
                .link
                .call::<ChangeFolder>(&[&part], &Query::default(), &request)
                .await;
            let applied = match answer {
                Ok(applied) => applied,
                Err(failure) => {
                    let mut failure = failure;
                    if failure.code() == Some(ErrorCode::ChangedElsewhere) {
                        let now = app
                            .link
                            .call::<GetFolder>(&[&part], &Query::default(), &())
                            .await;
                        match now {
                            Ok(now) => {
                                change(&|d| d.rebase(&now));
                                detail.put(now);
                            }
                            Err(why) => failure = why,
                        }
                    }
                    if let Some(now) = detail.now() {
                        change(&|d| d.not_applied(&now));
                    }
                    return Err(failure);
                }
            };
            // What was changed meanwhile stays.
            change(&|d| d.settle(&sent, &applied));
            detail.put(applied);
            app.folders.refresh();
            app.say("Applied.");
            Ok(())
        });
    };
    // Drawn again only when the switches change, not with every bit of
    // progress, which would take the keyboard's place away.
    let now = Memo::new(move |_| detail.with(|d| d.switches.clone()).unwrap_or_default());
    let switches = move || {
        let switches = now.get().into_iter().map(|now| {
            let (shown, picked) = (now.clone(), now.clone());
            view! {
                <Setting
                    setting=now
                    state=Signal::derive(move || draft.with(|d| d.switches().state(&shown)))
                    on_pick=move |state| {
                        if let Some(now) = detail.now() {
                            change(&|d| d.switch(&now, &picked, state));
                        }
                    }
                    label=SettingState::folder_label
                />
            }
        });
        switches.collect_view()
    };
    view! {
        <section class="card form">
            <h2>"This folder’s settings"</h2>
            <TextField
                label="Name"
                hint="Only this device shows this name."
                value=Signal::derive(move || {
                    detail.with(|now| draft.with(|d| d.name(now))).unwrap_or_default()
                })
                on_input=move |name| edit(Edit::Name(name))
            />
            <ArchiveField
                days=Signal::derive(move || {
                    detail.with(|now| draft.with(|d| d.archive_days(now))).flatten()
                })
                numbers
                on_input=move |days| edit(Edit::ArchiveDays(days))
            />
            // Only a write key's changes go out, so only they can be held back.
            <Show when=move || brakes.get()>
                <BrakeFields detail brake numbers on_edit=move |brake| edit(Edit::Own(Some(brake)))/>
            </Show>
            <details class="more">
                <summary>"How this folder may connect"</summary>
                <ul class="settings">{switches}</ul>
            </details>
        </section>
        <Unlink folder detail/>
        <ApplyBar
            count=Signal::derive(move || draft.with(FolderDraft::count))
            restarts=Signal::derive(move || {
                detail.with(|now| draft.with(|d| d.restarts(now))) == Some(true)
            })
            numbers
            doing
            on_apply=apply
            on_discard=move |()| {
                change(&|d| *d = FolderDraft::default());
                doing.clear();
            }
        />
    }
}

/// The change brake (TM-35), as the screen has it.
#[component]
fn BrakeFields(
    detail: Feed<FolderDetail>,
    brake: Signal<Brake>,
    numbers: Numbers,
    #[prop(into)] on_edit: Callback<Brake>,
) -> impl IntoView {
    // A field that holds no number stages what the brake is now.
    let now = move || detail.now().and_then(|d| d.brake);
    let percent_typed = move |percent: Option<u32>| {
        if let Some(percent) = percent.or_else(|| Some(now()?.percent)) {
            on_edit.run(Brake {
                percent,
                ..brake.get_untracked()
            });
        }
    };
    let files_typed = move |files: Option<u32>| {
        let files = files.map(u64::from);
        if let Some(files) = files.or_else(|| Some(now()?.files)) {
            on_edit.run(Brake {
                files,
                ..brake.get_untracked()
            });
        }
    };
    view! {
        <Tick
            label=BRAKE_NAME
            value=Signal::derive(move || brake.get().on)
            on_change=move |on| on_edit.run(Brake { on, ..brake.get_untracked() })
        />
        <p class="hint">
            "If a program goes wild and changes or deletes many files here, your other devices keep theirs until you say so."
        </p>
        <Show when=move || brake.get().on>
            <div class="pair">
                <NumberField
                    label="More than this share of the files"
                    unit="%"
                    max=100
                    numbers
                    value=Signal::derive(move || brake.get().percent)
                    on_input=percent_typed
                />
                <NumberField
                    label="or more than this many"
                    unit="files, within an hour"
                    max=1_000_000
                    numbers
                    value=Signal::derive(move || {
                        u32::try_from(brake.get().files).unwrap_or(u32::MAX)
                    })
                    on_input=files_typed
                />
            </div>
        </Show>
    }
}

/// Unlinking, and what it does not do (TM-42).
#[component]
fn Unlink(folder: FolderRef, detail: Feed<FolderDetail>) -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let start = move |()| {
        let name = detail.now().map(|d| d.folder.name).unwrap_or_default();
        doing.start(async move {
            let part = folder.to_string();
            let send = |confirm| {
                let part = part.clone();
                async move {
                    app.link
                        .call::<UnlinkFolder>(&[&part], &Query::default(), &Confirm { confirm })
                        .await
                }
            };
            let title = vec![
                Piece::Ours("Unlink ".to_owned()),
                Piece::Theirs(name),
                Piece::Ours("?".to_owned()),
            ];
            if app.confirmed(title, "Unlink", send).await?.is_some() {
                app.folder_drafts.try_update(|all| all.remove(&folder));
                app.folders.refresh();
                app.say("Unlinked. The files are still where they were.");
                app.go(View::Folders);
            }
            Ok(())
        });
    };
    view! {
        <section class="card form">
            <h2>"Stop syncing it here"</h2>
            <p>
                {ConsequenceKind::FolderUnlinked.message()}
            </p>
            <details class="more">
                <summary>"To keep someone out from now on"</summary>
                <p>{KEEP_OUT}</p>
            </details>
            <FailureNote failure=Signal::derive(move || doing.failure())/>
            <div class="form-actions form-actions-start">
                <ActionButton
                    doing
                    label="Unlink folder"
                    class="button"
                    on_click=Callback::new(start)
                />
            </div>
        </section>
    }
}
