// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the views share: the lists they show, kept fresh by the event
//! stream, the question a request may ask first, and the notice at the
//! bottom.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::time::Duration;

use leptos::prelude::*;
use leptos::task::spawn_local;
use licketysync_api::error::ErrorCode;
use licketysync_api::event::Changed;
use licketysync_api::folders::{Consequence, Folder, FolderRef};
use licketysync_api::issues::Issues;
use licketysync_api::limits::FIRST_ENTRIES;
use licketysync_api::peers::Peer;
use licketysync_api::route::{
    Endpoint, GetService, GetSettings, ListFolders, ListIssues, ListPeers, Query,
};
use licketysync_api::service::ServiceInfo;
use licketysync_api::settings::Settings;
use licketysync_api::{Page, Wire};
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::JsFuture;

use crate::browser;
use crate::draft::{FolderDraft, SettingsDraft};
use crate::link::{Failure, Link};
use crate::parts::Piece;
use crate::view::View;

type Loading<T> = Pin<Box<dyn Future<Output = Result<T, Failure>>>>;
type Load<T> = Rc<dyn Fn() -> Loading<T>>;

/// Something read from the service, and read again when it changes. While it
/// is read again the last value stays.
pub struct Feed<T: Send + Sync + 'static> {
    value: RwSignal<Option<T>>,
    failure: RwSignal<Option<Failure>>,
    busy: StoredValue<bool>,
    again: StoredValue<bool>,
    load: StoredValue<Load<T>, LocalStorage>,
}

impl<T: Send + Sync + 'static> Clone for Feed<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: Send + Sync + 'static> Copy for Feed<T> {}

impl<T: Clone + PartialEq + Send + Sync + 'static> Feed<T> {
    /// Nothing is read before the first [`Feed::refresh`].
    pub fn new<F>(load: impl Fn() -> F + 'static) -> Self
    where
        F: Future<Output = Result<T, Failure>> + 'static,
    {
        let load: Load<T> = Rc::new(move || Box::pin(load()));
        Self {
            value: RwSignal::new(None),
            failure: RwSignal::new(None),
            busy: StoredValue::new(false),
            again: StoredValue::new(false),
            load: StoredValue::new_local(load),
        }
    }

    /// Reads it, once more after a read under way that may be too old.
    pub fn refresh(self) {
        if self.busy.try_get_value() != Some(false) {
            self.again.try_set_value(true);
            return;
        }
        self.busy.set_value(true);
        spawn_local(async move {
            // `None` once the view it belonged to is gone.
            while let Some(load) = self.load.try_get_value() {
                self.again.try_set_value(false);
                let read = load().await;
                match read {
                    Ok(value) => self.put(value),
                    // Read again when the stream opens again.
                    Err(Failure::NotNow | Failure::Broken) => {}
                    Err(failure) => {
                        self.failure.try_set(Some(failure));
                    }
                }
                if self.again.try_get_value() != Some(true) {
                    break;
                }
            }
            self.busy.try_set_value(false);
        });
    }

    /// Takes a value an answer brought.
    pub fn put(self, value: T) {
        self.failure.try_set(None);
        if self
            .value
            .try_get_untracked()
            .is_some_and(|now| now.as_ref() != Some(&value))
        {
            self.value.try_set(Some(value));
        }
    }

    /// The value, once there is one.
    #[must_use]
    pub fn get(self) -> Option<T> {
        self.value.get()
    }

    /// The value, without following it.
    #[must_use]
    pub fn now(self) -> Option<T> {
        self.value.get_untracked()
    }

    /// Something of the value.
    pub fn with<R>(self, read: impl FnOnce(&T) -> R) -> Option<R> {
        self.value.with(|value| value.as_ref().map(read))
    }

    /// Why the last read failed.
    #[must_use]
    pub fn failure(self) -> Option<Failure> {
        self.failure.get()
    }
}

/// What asks for the first `top` entries of a list that can be long.
#[must_use]
pub fn first(top: usize) -> Query {
    Query {
        top: Some(top),
        ..Query::default()
    }
}

/// Reads every page of a list.
///
/// # Errors
/// When any page of it cannot be read.
pub async fn all<E, T>(link: Link, parts: &[&str]) -> Result<Vec<T>, Failure>
where
    E: Endpoint<Request = (), Answer = Page<T>>,
    T: Wire,
{
    let mut items = Vec::new();
    let mut query = Query::default();
    loop {
        let page = link.call::<E>(parts, &query, &()).await?;
        items.extend(page.items);
        if page.next.is_none() || page.next == query.after {
            return Ok(items);
        }
        query.after = page.next;
    }
}

/// What a person is asked before something is done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    /// What is asked: it names the action.
    pub title: Vec<Piece>,
    /// What will happen.
    pub consequences: Vec<Consequence>,
    /// What the button that goes on says.
    pub action: &'static str,
}

/// Where the setup of a new device is once its settings are answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finishing {
    /// The answer is on its way. Until what follows is known the question
    /// stays, although the settings may say already that it is answered.
    Sending,
    /// At its last question: whether to start at sign-in.
    Asking,
    /// At its last screen, which says what happens from now on.
    Done {
        /// Whether something starts it at sign-in; `None` when the system
        /// did not say.
        starts: Option<bool>,
    },
}

/// What the views share.
#[derive(Clone, Copy)]
pub struct App {
    /// The connection.
    pub link: Link,
    /// The view on show.
    pub view: RwSignal<View>,
    /// The service and this device.
    pub service: Feed<ServiceInfo>,
    /// The device's settings.
    pub settings: Feed<Settings>,
    /// The folders.
    pub folders: Feed<Vec<Folder>>,
    /// The devices.
    pub peers: Feed<Vec<Peer>>,
    /// What needs attention.
    pub issues: Feed<Issues>,
    /// How many issues are asked for.
    pub issues_shown: RwSignal<usize>,
    /// Changes to the settings not applied yet, kept across views.
    pub draft: RwSignal<SettingsDraft>,
    /// Changes to folders not applied yet, kept across views.
    pub folder_drafts: RwSignal<BTreeMap<FolderRef, FolderDraft>>,
    /// The end of the setup, while the person is at it.
    pub finishing: RwSignal<Option<Finishing>>,
    /// The time, for "5 minutes ago".
    pub clock: RwSignal<u64>,
    question: RwSignal<Option<Question>>,
    answer: StoredValue<Option<js_sys::Function>, LocalStorage>,
    /// Numbered, so that a notice's end does not end the same one said again.
    notice: RwSignal<Option<(u64, String)>>,
    notices: StoredValue<u64>,
}

impl App {
    /// Makes it for the views, which own it, reads everything and keeps it
    /// fresh.
    #[must_use]
    pub fn new(link: Link) -> Self {
        let none = Query::default;
        let issues_shown = RwSignal::new(FIRST_ENTRIES);
        let app = Self {
            link,
            view: RwSignal::new(View::from_fragment(&browser::fragment())),
            service: Feed::new(
                move || async move { link.call::<GetService>(&[], &none(), &()).await },
            ),
            settings: Feed::new(move || async move {
                link.call::<GetSettings>(&[], &none(), &()).await
            }),
            folders: Feed::new(move || all::<ListFolders, _>(link, &[])),
            peers: Feed::new(move || all::<ListPeers, _>(link, &[])),
            issues: Feed::new(move || async move {
                let query = first(issues_shown.try_get_untracked().unwrap_or(FIRST_ENTRIES));
                link.call::<ListIssues>(&[], &query, &()).await
            }),
            issues_shown,
            draft: RwSignal::default(),
            folder_drafts: RwSignal::default(),
            finishing: RwSignal::new(None),
            clock: RwSignal::new(browser::now()),
            question: RwSignal::new(None),
            answer: StoredValue::new_local(None),
            notice: RwSignal::new(None),
            notices: StoredValue::new(0),
        };
        app.refresh();
        link.listen(move |news| match news {
            Some((Changed::Folders | Changed::Folder | Changed::Waiting, _)) => {
                app.folders.refresh();
            }
            Some((Changed::Peers, _)) => {
                app.peers.refresh();
                app.folders.refresh();
            }
            Some((Changed::Issues, _)) => {
                app.issues.refresh();
                app.folders.refresh();
            }
            Some((Changed::Settings, _)) => {
                app.settings.refresh();
                app.service.refresh();
            }
            Some((Changed::Service, _)) => app.service.refresh(),
            // All of it, or something this version does not know: look.
            None | Some((Changed::Other, _)) => app.refresh(),
        });

        let moved = window_event_listener(leptos::ev::hashchange, move |_| {
            let view = View::from_fragment(&browser::fragment());
            if view != app.view.get_untracked() {
                // A question belongs to the view that asked it.
                app.answer(false);
                app.view.set(view);
            }
        });
        on_cleanup(move || {
            moved.remove();
            app.answer(false);
        });
        let tick = set_interval_with_handle(
            move || app.clock.set(browser::now()),
            Duration::from_secs(20),
        );
        on_cleanup(move || {
            if let Ok(tick) = tick {
                tick.clear();
            }
        });
        app
    }

    /// The one the views were given.
    ///
    /// # Panics
    ///
    /// Outside the views.
    #[must_use]
    pub fn get() -> Self {
        expect_context()
    }

    fn refresh(self) {
        self.service.refresh();
        self.settings.refresh();
        self.folders.refresh();
        self.peers.refresh();
        self.issues.refresh();
    }

    /// Goes to a view, as a click on its link would.
    pub fn go(self, view: View) {
        let _ = browser::window().location().set_hash(&view.href());
    }

    /// Says briefly that something was done.
    pub fn say(self, text: impl Into<String>) {
        const TIME: Duration = Duration::from_secs(5);
        let Some(number) = self.notices.try_update_value(|n| {
            *n += 1;
            *n
        }) else {
            return;
        };
        self.notice.try_set(Some((number, text.into())));
        set_timeout(
            move || {
                let now = self.notice.try_get_untracked().flatten();
                if now.is_some_and(|(now, _)| now == number) {
                    self.notice.try_set(None);
                }
            },
            TIME,
        );
    }

    /// The notice on show.
    #[must_use]
    pub fn notice(self) -> Option<String> {
        self.notice.get().map(|(_, text)| text)
    }

    /// The question on show.
    #[must_use]
    pub fn question(self) -> Option<Question> {
        self.question.get()
    }

    /// The person's answer to the question on show.
    pub fn answer(self, yes: bool) {
        self.question.try_set(None);
        if let Some(resolve) = self.answer.try_update_value(Option::take).flatten() {
            let _ = resolve.call1(&JsValue::NULL, &JsValue::from_bool(yes));
        }
    }

    /// Asks the person, and waits for the answer.
    pub async fn ask(self, question: Question) -> bool {
        // One at a time: a new one answers the one before with no.
        self.answer(false);
        let answered = js_sys::Promise::new(&mut |resolve, _| {
            self.answer.set_value(Some(resolve));
        });
        self.question.set(Some(question));
        let answer = JsFuture::from(answered).await;
        answer.is_ok_and(|yes| yes.as_bool() == Some(true))
    }

    /// Sends a request that may need confirming (`local-api.md` 4): `send`
    /// is given the `confirm` value, at first none. `None` when the person
    /// said no, or went elsewhere before the question came.
    ///
    /// # Errors
    /// As `send`'s.
    pub async fn confirmed<T, F>(
        self,
        title: Vec<Piece>,
        action: &'static str,
        send: impl Fn(Option<String>) -> F,
    ) -> Result<Option<T>, Failure>
    where
        F: Future<Output = Result<T, Failure>>,
    {
        let view = self.view.try_get_untracked();
        let mut confirm = None;
        loop {
            match send(confirm.take()).await {
                Err(Failure::Refused(error)) if error.code == ErrorCode::ConfirmNeeded => {
                    if self.view.try_get_untracked() != view {
                        return Ok(None);
                    }
                    let question = Question {
                        title: title.clone(),
                        consequences: error.details.consequences.unwrap_or_default(),
                        action,
                    };
                    if !self.ask(question).await {
                        return Ok(None);
                    }
                    confirm = error.details.confirm;
                }
                answer => return answer.map(Some),
            }
        }
    }
}

/// Something a button started: whether it is still at it, and how it failed.
#[derive(Clone, Copy, Default)]
pub struct Doing {
    busy: RwSignal<bool>,
    failure: RwSignal<Option<Failure>>,
}

impl Doing {
    /// Starts it, unless it is still at it.
    pub fn start(self, work: impl Future<Output = Result<(), Failure>> + 'static) {
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        self.failure.set(None);
        spawn_local(async move {
            let done = work.await;
            // The view may be gone by now.
            self.failure.try_set(done.err());
            self.busy.try_set(false);
        });
    }

    /// Whether it is still at it.
    #[must_use]
    pub fn busy(self) -> bool {
        self.busy.get()
    }

    /// The same, without following it.
    #[must_use]
    pub fn busy_now(self) -> bool {
        self.busy.get_untracked()
    }

    /// How it failed.
    #[must_use]
    pub fn failure(self) -> Option<Failure> {
        self.failure.get()
    }

    /// Takes the failure off the page.
    pub fn clear(self) {
        self.failure.set(None);
    }
}
