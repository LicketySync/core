// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Choosing a place on this device. A browser never tells a page where a
//! file is, so the service lists the directories (`local-api.md` 7.3).

use std::collections::BTreeMap;

use leptos::prelude::*;
use licketysync_api::folders::{Directories, Directory, DirectoryRefusal, ListDirectories};
use licketysync_api::route::{BrowseDirectories, Query};

use crate::app::{App, Doing};
use crate::format;
use crate::parts::{Dialog, FailureNote, Icon, Pic, Piece, TextField, Tick, theirs};

/// The field for a place, with a window to choose one in.
#[component]
pub fn PlaceField(
    label: &'static str,
    hint: &'static str,
    path: RwSignal<String>,
    /// Whether to make the directory when it is missing.
    create: RwSignal<bool>,
) -> impl IntoView {
    let open = RwSignal::new(false);
    view! {
        <TextField label hint value=path on_input=move |text| path.set(text)>
            <button type="button" class="button" on:click=move |_| open.set(true)>
                <Pic icon=Icon::Folder/>
                "Choose…"
            </button>
        </TextField>
        <Tick
            label="Make this place if it is not there yet"
            value=create
            on_change=move |on| create.set(on)
        />
        <Show when=move || open.get()>
            <Chooser path create on_close=move |()| open.set(false)/>
        </Show>
    }
}

/// Puts a name after a path, as this device writes paths.
fn beneath(path: &str, name: &str, windows: bool) -> String {
    let separator = if windows { '\\' } else { '/' };
    if path.ends_with(separator) {
        format!("{path}{name}")
    } else {
        format!("{path}{separator}{name}")
    }
}

#[component]
fn Chooser(
    path: RwSignal<String>,
    create: RwSignal<bool>,
    #[prop(into)] on_close: Callback<()>,
) -> impl IntoView {
    let app = App::get();
    let doing = Doing::default();
    let here = RwSignal::new(None::<Directories>);
    let new_name = RwSignal::new(String::new());
    // Why the places seen in the lists cannot be chosen.
    let refusals = StoredValue::new(BTreeMap::<String, DirectoryRefusal>::new());
    let refused = Memo::new(move |_| {
        let place = here.with(|h| h.as_ref()?.path.clone())?;
        refusals.with_value(|all| all.get(&place).copied())
    });
    let show = move |path: Option<String>| {
        doing.start(async move {
            let request = ListDirectories { path };
            let list = app
                .link
                .call::<BrowseDirectories>(&[], &Query::default(), &request)
                .await?;
            refusals.try_update_value(|all| {
                all.extend(
                    list.entries
                        .iter()
                        .filter_map(|e| Some((e.path.clone(), e.refused?))),
                );
            });
            here.try_set(Some(list));
            new_name.try_set(String::new());
            Ok(())
        });
    };
    show(None);

    let choose = move |chosen: String, make: bool| {
        path.set(chosen);
        create.set(make);
        on_close.run(());
    };
    let title = vec![Piece::Ours("Choose a place".to_owned())];
    let place = move || here.get().and_then(|h| h.path);
    let use_new = move || {
        let name = new_name.get_untracked().trim().to_owned();
        if let Some(place) = here.get_untracked().and_then(|h| h.path)
            && !name.is_empty()
        {
            let windows = app.service.now().is_some_and(|s| s.platform == "windows");
            choose(beneath(&place, &name, windows), true);
        }
    };
    view! {
        <Dialog title on_close>
            <div class="chooser">
                <div class="chooser-here">
                    <button
                        type="button"
                        class="button button-small"
                        aria-disabled=move || place().is_none().then_some("true")
                        on:click=move |_| {
                            if let Some(now) = here.get_untracked()
                                && now.path.is_some()
                            {
                                show(now.parent);
                            }
                        }
                    >
                        <Pic icon=Icon::Up/>
                        "Up"
                    </button>
                    <p role="status">
                        {move || {
                            place()
                                .map_or_else(
                                    || view! { <span>"Where to start?"</span> }.into_any(),
                                    |path| theirs(&path).into_any(),
                                )
                        }}
                    </p>
                </div>
                <FailureNote failure=Signal::derive(move || doing.failure())/>
                <ul class="chooser-list" aria-busy=move || doing.busy().then_some("true")>
                    {move || {
                        // Before the first answer, or after a failure, nothing is known.
                        let entries = here.get()?.entries;
                        if entries.is_empty() {
                            return Some(view! { <li class="fine">"No folders in here."</li> }.into_any());
                        }
                        let entries = entries
                            .into_iter()
                            .map(|entry| view! { <Entry entry on_open=move |p| show(Some(p))/> });
                        Some(entries.collect_view().into_any())
                    }}
                </ul>
                <Show when=move || here.get().is_some_and(|h| h.cut)>
                    <p class="fine">
                        {format!(
                            "There are more than {}. Type the place yourself if it is not in the list.",
                            format::count(
                                licketysync_api::limits::DIRECTORY_ENTRIES as u64,
                                "folder",
                                "folders",
                            ),
                        )}
                    </p>
                </Show>
                <Show when=move || place().is_some()>
                    // Not a form: this one lies inside the view's.
                    <div class="chooser-new">
                        <TextField
                            label="Or make a new folder here"
                            value=new_name
                            on_input=move |text| new_name.set(text)
                            on_enter=move |()| use_new()
                        >
                            <button type="button" class="button" on:click=move |_| use_new()>
                                <Pic icon=Icon::Plus/>
                                "Use it"
                            </button>
                        </TextField>
                    </div>
                </Show>
            </div>
            {move || refused.get().map(|why| view! { <p class="fine">{why.label()}</p> })}
            <div class="dialog-actions">
                <button type="button" class="button" on:click=move |_| on_close.run(())>
                    "Cancel"
                </button>
                <button
                    type="button"
                    class="button button-primary"
                    aria-disabled=move || {
                        (place().is_none() || refused.get().is_some()).then_some("true")
                    }
                    on:click=move |_| {
                        if refused.get_untracked().is_none()
                            && let Some(path) = here.get_untracked().and_then(|h| h.path) {
                            choose(path, false);
                        }
                    }
                >
                    "Use this place"
                </button>
            </div>
        </Dialog>
    }
}

/// A directory to look into. One that cannot be a folder may still hold one
/// that can, so only what cannot be opened is closed off.
#[component]
fn Entry(entry: Directory, #[prop(into)] on_open: Callback<String>) -> impl IntoView {
    use DirectoryRefusal::{CannotOpen, Link, OwnData};
    let Directory {
        name,
        path,
        refused,
    } = entry;
    let shut = matches!(refused, Some(Link | CannotOpen | OwnData));
    view! {
        <li>
            <button
                type="button"
                class="entry"
                aria-disabled=shut.then_some("true")
                on:click=move |_| {
                    if !shut {
                        on_open.run(path.clone());
                    }
                }
            >
                <Pic icon=if shut { Icon::Lock } else { Icon::Folder }/>
                {theirs(&name)}
                {refused.map(|why| view! { <span class="fine">{why.label()}</span> })}
            </button>
        </li>
    }
}

#[cfg(test)]
mod tests {
    use super::beneath;

    #[test]
    fn a_new_folder_is_named_beneath_its_place() {
        assert_eq!(beneath("/home/a", "Photos", false), "/home/a/Photos");
        assert_eq!(beneath("/", "Photos", false), "/Photos");
        assert_eq!(beneath("D:\\", "Photos", true), "D:\\Photos");
        assert_eq!(beneath("D:\\a", "Photos", true), "D:\\a\\Photos");
    }
}
