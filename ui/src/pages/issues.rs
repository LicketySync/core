// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What needs attention, each with what to do about it.

use leptos::prelude::*;
use licketysync_api::Empty;
use licketysync_api::event::Changed;
use licketysync_api::folders::{FolderDetail, FolderRef};
use licketysync_api::issues::{
    Action, ConflictVersion, Issue, IssueCode, IssueId, RunAction as Run,
};
use licketysync_api::limits::FIRST_ENTRIES;
use licketysync_api::peers::PeerName;
use licketysync_api::route::{GetFolder, Query, RunAction, RunChecks};
use licketysync_api::texts::{FOLDERS_NOT_CHECKED, in_quotes, keep_note};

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
    view! {
        <li class="card issue">
            {move || issue.get().map(|issue| view! { <IssueText issue doing chosen/> })}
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
        Action::Confirm => ("Send these changes?", "Send them"),
        Action::Undo => ("Bring the files back?", "Bring them back"),
        Action::Keep => ("Keep the chosen versions?", "Keep them"),
        Action::KeepAll => ("Keep all versions?", "Keep them all"),
        Action::Dismiss => ("Take this off the list?", "Take it off"),
        Action::Other => ("Go on with this?", "Go on"),
    }
}

#[component]
fn IssueText(issue: Issue, doing: Doing, chosen: RwSignal<Vec<u64>>) -> impl IntoView {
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
    // The brake's message counts its files itself.
    let many = issue.count > 1 && issue.code != IssueCode::ManyChangesHeld;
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
    let id = issue.id;
    let actions = issue.actions.into_iter().enumerate();
    let actions = actions.map(|(i, action)| {
        view! { <IssueAction id action first=i == 0 doing chosen/> }
    });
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
        {issue.versions.map(|versions| view! { <Versions versions folder=place chosen/> })}
        <div class="form-actions form-actions-start">{actions.collect_view()}</div>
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

/// A button that does something about an issue.
#[component]
fn IssueAction(
    id: IssueId,
    action: Action,
    first: bool,
    doing: Doing,
    chosen: RwSignal<Vec<u64>>,
) -> impl IntoView {
    let app = App::get();
    let run = move |()| {
        let versions = (action == Action::Keep).then(|| chosen.get_untracked());
        doing.start(async move {
            let part = id.to_string();
            let send = |confirm| {
                let part = part.clone();
                let request = Run {
                    versions: versions.clone(),
                    paths: None,
                    confirm,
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
            let done = app.confirmed(title, button, send).await;
            // It leaves the list when the problem is gone.
            app.issues.refresh();
            if done?.is_some() {
                app.say(if action == Action::Retry {
                    "Tried again. If it helped, the issue is gone."
                } else {
                    "Done."
                });
            }
            Ok(())
        });
    };
    let none_chosen = Signal::derive(move || action == Action::Keep && chosen.with(Vec::is_empty));
    (action != Action::Other).then(|| {
        view! {
            <ActionButton
                doing
                label=action.label()
                class=if first { "button button-primary" } else { "button" }
                disabled=none_chosen
                on_click=Callback::new(run)
            />
        }
    })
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
