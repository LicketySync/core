// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What needs attention, each with what to do about it.

use leptos::prelude::*;
use licketysync_api::Empty;
use licketysync_api::event::Changed;
use licketysync_api::folders::{Folder, FolderDetail, FolderRef, Tier};
use licketysync_api::issues::{
    Action, ConflictVersion, Issue, IssueCode, IssueId, LargeChange, PutBackCounts, PutBackState,
    RunAction as Run, TakenFile, TakenFiles,
};
use licketysync_api::limits::FIRST_ENTRIES;
use licketysync_api::peers::PeerName;
use licketysync_api::route::{GetFolder, ListTaken, Query, RunAction, RunChecks};
use licketysync_api::texts::{
    DISMISSED_NOTE, FOLDERS_NOT_CHECKED, PUT_BACK_ANYWAY, PUT_BACK_ANYWAY_NOTE, PUTTING_BACK,
    in_quotes, keep_note,
};

use crate::app::{App, Doing, Feed};
use crate::browser;
use crate::format;
use crate::parts::{
    ActionButton, DeviceName, FailureNote, Heading, Icon, Mood, More, Pic, Piece, Zippy, quoted,
    sentence, theirs,
};
use crate::view::View;

#[component]
pub fn Issues() -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let check = move |()| {
        doing.start(async move {
            let (none, empty) = (Query::default(), Empty::default());
            app.link.call::<RunChecks>(&[], &none, &empty).await?;
            app.issues.refresh();
            app.say(format!("Checked. {FOLDERS_NOT_CHECKED}"));
            Ok(())
        });
    };
    // Elsewhere only the count matters.
    on_cleanup(move || {
        let shown = app.issues_shown.try_get_untracked();
        if shown.is_some_and(|shown| shown != FIRST_ENTRIES) {
            app.issues_shown.try_set(FIRST_ENTRIES);
            app.issues.refresh();
        }
    });
    let count = Memo::new(move |_| app.issues.with(|issues| issues.count));
    // The list itself follows the issues one by one.
    let some = Memo::new(move |_| count.get().map(|n| n != 0));
    let more = move || {
        let shown = app.issues.with(|issues| issues.items.len()).unwrap_or(0);
        count.get().unwrap_or(0).saturating_sub(shown as u64)
    };
    view! {
        <Heading text="Issues">
            <ActionButton
                doing
                label="Check now"
                icon=Icon::Search
                class="button"
                on_click=Callback::new(check)
            />
        </Heading>
        <FailureNote failure=Signal::derive(move || {
            doing.failure().or_else(|| app.issues.failure())
        })/>
        {move || match some.get() {
            None => view! { <p class="loading">"Looking for issues…"</p> }.into_any(),
            Some(false) => {
                view! {
                    <section class="empty">
                        <Zippy mood=Mood::Happy/>
                        <h2>"All is well"</h2>
                        <p>"When something needs you, it shows up here with what to do."</p>
                    </section>
                }
                    .into_any()
            }
            Some(true) => {
                view! {
                    <ul class="issues">
                        <For
                            each=move || app.issues.get().map(|issues| issues.items).unwrap_or_default()
                            key=|issue| issue.id
                            let:issue
                        >
                            <IssueRow id=issue.id/>
                        </For>
                    </ul>
                    <More
                        more=Signal::derive(more)
                        shown=app.issues_shown
                        words=("more issue", "more issues")
                        on_more=move |()| app.issues.refresh()
                    />
                }
                    .into_any()
            }
        }}
    }
}

/// An issue of the list, which follows the list. What the person ticked
/// stays while it does.
#[component]
fn IssueRow(id: IssueId) -> impl IntoView {
    let app = App::get();
    let issue = Memo::new(move |_| {
        app.issues
            .with(|all| all.items.iter().find(|i| i.id == id).cloned())
            .flatten()
    });
    let doing = Doing::default();
    let chosen = RwSignal::new(Vec::<u64>::new());
    Effect::new(move |_| {
        issue.with(|issue| {
            let versions = issue.as_ref().and_then(|i| i.versions.as_deref());
            let versions = versions.unwrap_or_default();
            if chosen.with_untracked(|c| !all_there(c, versions)) {
                chosen.update(|c| c.retain(|number| there(*number, versions)));
            }
        });
    });
    let of = move |issue: &Issue| issue.changes.clone().unwrap_or_default();
    let changes = Memo::new(move |_| {
        issue
            .with(|issue| issue.as_ref().map(of))
            .unwrap_or_default()
    });
    let actions = Memo::new(move |_| {
        issue
            .with(|issue| issue.as_ref().map(|i| i.actions.clone()))
            .unwrap_or_default()
    });
    // Apart from what is drawn by itself below, so that files coming back do
    // not draw the rest again, which would take the keyboard's place away.
    let text = Memo::new(move |_| {
        issue.get().map(|issue| Issue {
            changes: None,
            actions: Vec::new(),
            ..issue
        })
    });
    // A sealed folder has no paths to list.
    let sealed = Memo::new(move |_| {
        let place = issue.with(|issue| issue.as_ref().and_then(|issue| issue.r#ref));
        let sealed = |all: &[Folder]| {
            let folder = all.iter().find(|folder| Some(folder.r#ref) == place);
            folder.is_some_and(|folder| folder.tier == Tier::Sealed)
        };
        app.folders.with(|all| sealed(all)) == Some(true)
    });
    let buttons = move || {
        let actions = actions.get().into_iter().enumerate();
        let actions = actions.map(|(i, action)| {
            view! { <IssueAction id action first=i == 0 doing chosen changes/> }
        });
        actions.collect_view()
    };
    view! {
        <li class="card issue">
            {move || text.get().map(|issue| view! { <IssueText issue chosen/> })}
            <Show when=move || changes.with(|changes| !changes.is_empty())>
                <ul class="changes">
                    <For
                        each=move || changes.get()
                        key=|change| change.number
                        let:change
                    >
                        <ChangeRow id number=change.number changes sealed/>
                    </For>
                </ul>
            </Show>
            <p class="hint">
                {move || {
                    issue.with(|issue| issue.as_ref().and_then(|i| i.older_changes(sealed.get())))
                }}
            </p>
            <div class="form-actions form-actions-start">{buttons}</div>
            <FailureNote failure=Signal::derive(move || doing.failure())/>
        </li>
    }
}

fn there(number: u64, versions: &[ConflictVersion]) -> bool {
    versions.iter().any(|v| v.number == number)
}

/// Whether every ticked version is still one of the conflict's.
fn all_there(chosen: &[u64], versions: &[ConflictVersion]) -> bool {
    chosen.iter().all(|number| there(*number, versions))
}

/// Ticks a version, after those ticked before it, or takes the tick away.
fn tick(chosen: &mut Vec<u64>, number: u64, on: bool) {
    chosen.retain(|other| *other != number);
    if on {
        chosen.push(number);
    }
}

/// What is asked before an action, and the button that goes on.
const fn question(action: Action) -> (&'static str, &'static str) {
    match action {
        Action::Retry => ("Try again now?", "Try again"),
        Action::PutBack => ("Put the files back?", "Put them back"),
        Action::DeleteKept => ("Delete the kept files for good?", "Delete them"),
        Action::Keep => ("Keep the chosen versions?", "Keep them"),
        Action::KeepAll => ("Keep all versions?", "Keep them all"),
        Action::Dismiss => ("Take this off the list?", "Take it off"),
        Action::Other => ("Go on with this?", "Go on"),
    }
}

#[component]
fn IssueText(issue: Issue, chosen: RwSignal<Vec<u64>>) -> impl IntoView {
    let app = App::get();
    let place = issue.r#ref;
    let folder = place.map(|folder| {
        let name = move || {
            app.folders
                .with(|all| {
                    let found = all.iter().find(|f| f.r#ref == folder);
                    found.map(|f| f.name.clone())
                })
                .flatten()
        };
        view! {
            <a href=View::Folder(folder).href()>
                {move || name().map(|name| theirs(&name))}
            </a>
            " · "
        }
    });
    // Large changes are listed one by one.
    let many = issue.count > 1 && issue.code != IssueCode::ManyFilesChanged;
    let (count, last_seen) = (issue.count, issue.last_seen);
    let when = move || {
        let ago = format::ago(app.clock.get(), last_seen);
        if many {
            format!("{} times, last {ago}", format::number(count))
        } else {
            ago
        }
    };
    let icon = if issue.code == IssueCode::Conflict {
        Icon::Copy
    } else {
        Icon::Alert
    };
    // Most messages name the file themselves, or the device.
    let path_named = issue.path.as_ref();
    let path_named = path_named.and_then(|path| quoted(&issue.message, path));
    let path = issue.path.filter(|_| path_named.is_none());
    let named = path_named.or_else(|| device_named(&issue.message, issue.peer.as_ref()));
    let message = named.unwrap_or_else(|| vec![Piece::Ours(issue.message)]);
    view! {
        <div class="issue-head">
            <Pic icon/>
            <div>
                <h2>{sentence(message)}</h2>
                {path
                    .map(|path| {
                        view! {
                            <p class="path">
                                {theirs(&path)}
                            </p>
                        }
                    })}
                <p class="fine">
                    {folder}
                    {issue
                        .peer
                        .map(|PeerName { name, device }| {
                            view! { <DeviceName name device/> " · " }
                        })} {when}
                </p>
            </div>
        </div>
        <p>{issue.fix}</p>
        {(issue.dismissed == Some(true)).then(|| view! { <p class="hint">{DISMISSED_NOTE}</p> })}
        {issue.versions.map(|versions| view! { <Versions versions folder=place chosen/> })}
    }
}

/// A conflict's versions, to tick the ones to keep.
#[component]
fn Versions(
    versions: Vec<ConflictVersion>,
    folder: Option<FolderRef>,
    chosen: RwSignal<Vec<u64>>,
) -> impl IntoView {
    let versions = versions.into_iter().map(|version| {
        let number = version.number;
        let PeerName { name, device } = version.device;
        let facts = format!(
            "{} · {}",
            browser::date(version.time),
            format::size(version.size)
        );
        view! {
            <label class="version">
                <input
                    type="checkbox"
                    prop:checked=move || chosen.with(|c| c.contains(&number))
                    on:change:target=move |event| {
                        let on = event.target().checked();
                        chosen.update(|c| tick(c, number, on));
                    }
                />
                <span>
                    <strong>"From " <DeviceName name device/></strong>
                    <span class="fine">{facts}</span>
                    // With one there is nothing to tell apart.
                    <Show when=move || {
                        chosen.with(|c| c.len() > 1 && c.first() == Some(&number))
                    }>
                        <span class="pill">"Keeps the file’s name"</span>
                    </Show>
                </span>
            </label>
        }
    });
    view! {
        <fieldset class="versions">
            <legend>
                "Tick the versions to keep. The first one you tick keeps the file’s name."
            </legend>
            {versions.collect_view()}
        </fieldset>
        {folder.map(|folder| view! { <Kept folder/> })}
    }
}

/// What happens to the versions that are not kept, which is the folder's
/// setting.
#[component]
fn Kept(folder: FolderRef) -> impl IntoView {
    let link = App::get().link;
    let detail: Feed<FolderDetail> = Feed::new(move || async move {
        link.call::<GetFolder>(&[&folder.to_string()], &Query::default(), &())
            .await
    });
    detail.refresh();
    link.listen(move |news| match news {
        None | Some((Changed::Other | Changed::Folders | Changed::Settings, _)) => {
            detail.refresh();
        }
        Some((Changed::Folder, changed)) if changed == Some(folder) => detail.refresh(),
        _ => {}
    });
    view! {
        <FailureNote failure=Signal::derive(move || detail.failure())/>
        <p class="hint kept">{move || detail.with(|d| keep_note(d.archive_days.as_ref().map(|days| days.value)))}</p>
    }
}

/// Runs an action, asked about first where the service wants that, and says
/// `done` after it.
fn run(app: &App, doing: Doing, id: IssueId, action: Action, request: Run, done: &'static str) {
    let app = *app;
    doing.start(async move {
        let part = id.to_string();
        let send = |confirm| {
            let part = part.clone();
            let request = Run {
                confirm,
                ..request.clone()
            };
            async move {
                let parts = [part.as_str(), action.as_str()];
                app.link
                    .call::<RunAction>(&parts, &Query::default(), &request)
                    .await
            }
        };
        let (title, button) = question(action);
        let title = vec![Piece::Ours(title.to_owned())];
        let ran = app.confirmed(title, button, send).await;
        // It leaves the list when the problem is gone.
        app.issues.refresh();
        if ran?.is_some() {
            app.say(done);
        }
        Ok(())
    });
}

/// A button that does something about an issue.
#[component]
fn IssueAction(
    id: IssueId,
    action: Action,
    first: bool,
    doing: Doing,
    chosen: RwSignal<Vec<u64>>,
    changes: Memo<Vec<LargeChange>>,
) -> impl IntoView {
    let app = App::get();
    let start = move |()| {
        let newest = changes.with_untracked(|all| all.iter().map(|change| change.number).max());
        let request = Run {
            versions: (action == Action::Keep).then(|| chosen.get_untracked()),
            // One that came since was not seen.
            change: newest.filter(|_| action == Action::Dismiss),
            ..Run::default()
        };
        let done = if action == Action::Retry {
            "Tried again. If it helped, the issue is gone."
        } else {
            "Done."
        };
        run(&app, doing, id, action, request, done);
    };
    let none_chosen = Signal::derive(move || action == Action::Keep && chosen.with(Vec::is_empty));
    (action != Action::Other).then(|| {
        view! {
            <ActionButton
                doing
                label=action.label()
                class=if first && action != Action::Dismiss {
                    "button button-primary"
                } else {
                    "button"
                }
                disabled=none_chosen
                on_click=Callback::new(start)
            />
        }
    })
}

/// A large change of the list, which follows the list: what it took, and the
/// ways back.
#[component]
fn ChangeRow(
    id: IssueId,
    number: u64,
    changes: Memo<Vec<LargeChange>>,
    sealed: Memo<bool>,
) -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let change = Memo::new(move |_| {
        changes.with(|all| all.iter().find(|change| change.number == number).cloned())
    });
    let words = move |words: &dyn Fn(&LargeChange) -> String| {
        change
            .with(|change| change.as_ref().map(words))
            .unwrap_or_default()
    };
    let when = move || words(&|c| c.when(&format::ago(app.clock.get(), c.began)));
    let progress = Memo::new(move |_| {
        words(&|c| {
            c.put_back
                .as_ref()
                .map(PutBackCounts::words)
                .unwrap_or_default()
        })
    });
    let offers = move |action| {
        Signal::derive(move || {
            change.with(|c| c.as_ref().is_some_and(|c| c.actions.contains(&action)))
        })
    };
    let puts_back = offers(Action::PutBack);
    let deletes = offers(Action::DeleteKept);
    let left_alone = Memo::new(move |_| {
        change.with(|change| {
            let counts = change.as_ref().and_then(|c| c.put_back.as_ref());
            counts.is_some_and(|counts| counts.changed_since != 0)
        })
    });
    let put_back = move |anyway: bool, paths: Option<Vec<String>>| {
        let request = Run {
            change: Some(number),
            paths,
            anyway: anyway.then_some(true),
            ..Run::default()
        };
        run(&app, doing, id, Action::PutBack, request, PUTTING_BACK);
    };
    let delete = move |()| {
        let request = Run {
            change: Some(number),
            ..Run::default()
        };
        run(&app, doing, id, Action::DeleteKept, request, "Deleted.");
    };
    let open = RwSignal::new(false);
    view! {
        <li class="change">
            <p><strong>{move || words(&LargeChange::message)}</strong></p>
            <p class="fine">{when}</p>
            <p>{move || words(&|change| change.keeps(app.clock.get()))}</p>
            <p role="status">{progress}</p>
            <Show when=move || puts_back.get() && left_alone.get()>
                <p class="hint">{PUT_BACK_ANYWAY_NOTE}</p>
            </Show>
            <div class="form-actions form-actions-start">
                <Show when=move || puts_back.get()>
                    <ActionButton
                        doing
                        label=Action::PutBack.label()
                        on_click=Callback::new(move |()| put_back(false, None))
                    />
                </Show>
                <Show when=move || puts_back.get() && left_alone.get()>
                    <ActionButton
                        doing
                        label=PUT_BACK_ANYWAY
                        class="button"
                        on_click=Callback::new(move |()| put_back(true, None))
                    />
                </Show>
                <Show when=move || !sealed.get()>
                <button
                    type="button"
                    class="button"
                    aria-expanded=move || open.get().to_string()
                    on:click=move |_| open.update(|open| *open = !*open)
                >
                    {move || if open.get() { "Hide the files" } else { "Show the files" }}
                </button>
                </Show>
                <Show when=move || deletes.get()>
                    <ActionButton
                        doing
                        label=Action::DeleteKept.label()
                        class="button"
                        on_click=Callback::new(delete)
                    />
                </Show>
            </div>
            <FailureNote failure=Signal::derive(move || doing.failure())/>
            <Show when=move || open.get()>
                <Taken
                    id
                    change
                    number
                    doing
                    puts_back
                    on_put_back=Callback::new(move |(anyway, path)| {
                        put_back(anyway, Some(vec![path]));
                    })
                />
            </Show>
        </li>
    }
}

/// The files that a large change took, which follow how far it is.
#[component]
fn Taken(
    id: IssueId,
    change: Memo<Option<LargeChange>>,
    number: u64,
    doing: Doing,
    puts_back: Signal<bool>,
    /// Puts one file back: whether also if it changed again since, and its
    /// path.
    on_put_back: Callback<(bool, String)>,
) -> impl IntoView {
    let link = App::get().link;
    let shown = RwSignal::new(FIRST_ENTRIES);
    let files: Feed<TakenFiles> = Feed::new(move || async move {
        let query = Query {
            change: Some(number),
            top: shown.try_get_untracked(),
            ..Query::default()
        };
        link.call::<ListTaken>(&[&id.to_string()], &query, &())
            .await
    });
    Effect::new(move |_| {
        change.track();
        files.refresh();
    });
    let more = move || {
        let left = files.with(|files| files.count.saturating_sub(files.items.len() as u64));
        left.unwrap_or(0)
    };
    view! {
        <FailureNote failure=Signal::derive(move || files.failure())/>
        <ul class="taken">
            <For
                each=move || files.get().map(|files| files.items).unwrap_or_default()
                key=|file| (file.path.clone(), file.put_back)
                let:file
            >
                <TakenRow file doing puts_back on_put_back/>
            </For>
        </ul>
        <More
            more=Signal::derive(more)
            shown
            words=("more file", "more files")
            last="\"licketysync issues files\" lists every one."
            on_more=move |()| files.refresh()
        />
    }
}

#[component]
fn TakenRow(
    file: TakenFile,
    doing: Doing,
    puts_back: Signal<bool>,
    on_put_back: Callback<(bool, String)>,
) -> impl IntoView {
    let state = file.put_back;
    let facts = format!(
        "{}. Before: {} · {}",
        file.what(),
        format::size(file.size),
        browser::date(file.time)
    );
    let waits = state == Some(PutBackState::Waiting);
    let anyway = state == Some(PutBackState::ChangedSince);
    let label = match state {
        Some(PutBackState::ChangedSince) => "Put back anyway",
        // It may have been spoiled again.
        Some(PutBackState::Back) => "Put back again",
        _ => "Put back",
    };
    let path = file.path.clone();
    view! {
        <li>
            <div>
                <p class="path">{theirs(&file.path)}</p>
                <p class="fine">{facts}</p>
                {state.map(|state| view! { <p class="fine">{state.label()}</p> })}
            </div>
            <Show when=move || puts_back.get() && !waits>
                <ActionButton
                    doing
                    label=label
                    class="button"
                    on_click={
                        let path = path.clone();
                        Callback::new(move |()| on_put_back.run((anyway, path.clone())))
                    }
                />
            </Show>
        </li>
    }
}

/// An issue's message with the name of the device that it quotes cut out.
fn device_named(message: &str, peer: Option<&PeerName>) -> Option<Vec<Piece>> {
    let name = in_quotes(peer?.name.as_deref()?);
    // With its marks first: a device may be called "device", as in "This device".
    let marked = message.split_once(&format!("\"{name}\""));
    let marked = marked.filter(|_| !name.is_empty()).map(|(before, after)| {
        vec![
            Piece::Ours(format!("{before}\"")),
            Piece::Theirs(name.clone()),
            Piece::Ours(format!("\"{after}")),
        ]
    });
    marked.or_else(|| quoted(message, &name))
}

#[cfg(test)]
mod tests {
    use licketysync_api::texts::update_needed;

    use super::*;

    #[test]
    fn a_devices_name_is_cut_out_as_the_message_quotes_it() {
        for (name, shown) in [("tower\" is \"old", "tower' is 'old"), ("device", "device")] {
            let peer = PeerName {
                device: "d".to_owned(),
                name: Some(name.to_owned()),
            };
            let pieces = device_named(&update_needed(Some(name)), Some(&peer));
            let expected = [
                Piece::Ours("This device and \"".to_owned()),
                Piece::Theirs(shown.to_owned()),
            ];
            assert!(pieces.is_some_and(|pieces| pieces.starts_with(&expected)));
        }
    }

    #[test]
    fn a_question_names_the_action_and_is_not_answered_yes_or_no() {
        for action in Action::ALL.iter().copied() {
            let (title, button) = question(action);
            assert!(title.ends_with('?'));
            assert_ne!(title, "Are you sure?");
            for word in button.split(' ') {
                assert!(!["Yes", "Yes,", "No", "No,", "OK"].contains(&word));
            }
        }
    }

    #[test]
    fn the_version_ticked_first_goes_first() {
        let mut chosen = Vec::new();
        for (number, on) in [(3, true), (1, true), (2, true), (3, false), (3, true)] {
            tick(&mut chosen, number, on);
        }
        assert_eq!(chosen, [1, 2, 3]);
    }

    #[test]
    fn a_tick_for_a_version_that_is_gone_is_noticed() {
        let version = |number| ConflictVersion {
            number,
            device: PeerName {
                device: "d".to_owned(),
                name: None,
            },
            time: 0,
            size: 0,
        };
        assert!(all_there(&[2], &[version(1), version(2)]));
        assert!(!all_there(&[2, 3], &[version(1), version(2)]));
    }
}
