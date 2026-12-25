// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The page's connection to the service: it runs the session's [`Machine`]
//! against the browser, and sends the views' requests with its token.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use leptos::prelude::*;
use leptos::task::spawn_local;
use licketysync_api::body;
use licketysync_api::event::Changed;
use licketysync_api::folders::FolderRef;
use licketysync_api::limits::{ALIVE_INTERVAL, ALIVE_MISSED, PROOF_RETRY};
use licketysync_api::route::{
    Credential, Endpoint, ProveSession, Query, RestartService, SignIn as SignInRoute, StreamEvents,
};
use licketysync_api::session::SignIn;
use licketysync_api::{ApiError, Empty, ErrorCode, Event, Secret, Wire};
use web_sys::{AbortController, Response};

use crate::browser::{self, Abort, Reader};
use crate::session::{Ask, Fault, Input, Lines, Machine, Shown, code_in};

/// How long one try for a proof, or for a stream's first line, may take: a
/// program that took the port could hold the connection without a word.
const TRY_TIME: Duration = Duration::from_secs(5);

/// Why a request of the views gave no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The service refused it, and says why.
    Refused(ApiError),
    /// The connection broke: whether it was done is not known.
    Broken,
    /// The session is being checked or is over; nothing was sent.
    NotNow,
}

impl Failure {
    /// The service's code, when it gave one.
    #[must_use]
    pub const fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Refused(error) => Some(error.code),
            _ => None,
        }
    }
}

/// What a listener hears: one thing that changed, or `None` when everything
/// may have, as each time a stream opens.
pub type News = Option<(Changed, Option<FolderRef>)>;
type Listener = Rc<dyn Fn(News)>;

struct Inner {
    machine: RefCell<Machine>,
    /// Counts the sign-ins of this page: what belongs to an earlier one
    /// changes nothing.
    era: Cell<u64>,
    /// Ends each request of the views that is under way.
    calls: RefCell<Vec<(u64, AbortController)>>,
    next_call: Cell<u64>,
    /// Ends the stream that is open.
    stream: RefCell<Option<AbortController>>,
    listeners: RefCell<Vec<(u64, Listener)>>,
    next_listener: Cell<u64>,
}

/// The connection. Every copy is the same one.
#[derive(Clone, Copy)]
pub struct Link {
    inner: StoredValue<Rc<Inner>, LocalStorage>,
    shown: RwSignal<Shown>,
}

impl Link {
    /// Takes the code out of the address before anything else, and starts. A
    /// code that comes later, in a new link opened in this tab, starts over.
    /// It belongs to the page, not to a view.
    #[must_use]
    pub fn start() -> Self {
        let code = take_code();
        let machine = Machine::new(code, browser::kept_session(), browser::random);
        let link = Self {
            shown: RwSignal::new(machine.shown()),
            inner: StoredValue::new_local(Rc::new(Inner {
                machine: RefCell::new(machine),
                era: Cell::new(0),
                calls: RefCell::default(),
                next_call: Cell::new(0),
                stream: RefCell::default(),
                listeners: RefCell::default(),
                next_listener: Cell::new(0),
            })),
        };
        spawn_local(link.run(0));
        let moved = window_event_listener(leptos::ev::hashchange, move |_| {
            if let Some(code) = take_code() {
                link.start_over(code);
            }
        });
        on_cleanup(move || moved.remove());
        link
    }

    fn start_over(self, code: Secret) {
        let (era, shown) = self.inner.with_value(|inner| {
            let machine = Machine::new(Some(code), None, browser::random);
            let shown = machine.shown();
            inner.machine.replace(machine);
            inner.era.set(inner.era.get() + 1);
            (inner.era.get(), shown)
        });
        browser::keep_session(None);
        self.close_stream();
        self.end_calls();
        // The views go, with what they hold.
        self.shown.set(shown);
        spawn_local(self.run(era));
    }

    fn era(self) -> u64 {
        self.inner.with_value(|inner| inner.era.get())
    }

    /// What the page shows.
    #[must_use]
    pub fn shown(self) -> Shown {
        self.shown.get()
    }

    /// Hears what changes, for as long as the owner lives.
    pub fn listen(self, listener: impl Fn(News) + 'static) {
        let inner = self.inner.get_value();
        let id = inner.next_listener.replace(inner.next_listener.get() + 1);
        inner.listeners.borrow_mut().push((id, Rc::new(listener)));
        on_cleanup(move || {
            if let Some(inner) = self.inner.try_get_value() {
                inner
                    .listeners
                    .borrow_mut()
                    .retain(|(other, _)| *other != id);
            }
        });
    }

    fn tell(self, news: News) {
        // Copied first: a listener may add or remove one.
        let listeners: Vec<_> = self.inner.with_value(|inner| {
            let listeners = inner.listeners.borrow();
            listeners.iter().map(|(_, hear)| hear.clone()).collect()
        });
        for hear in listeners {
            hear(news);
        }
    }

    /// Takes in what happened to the session of `era`.
    fn feed(self, era: u64, input: Input) {
        if era != self.era() {
            return;
        }
        let shown = self.inner.with_value(|inner| {
            let mut machine = inner.machine.borrow_mut();
            let before = machine.session().is_some();
            machine.feed(input);
            if before != machine.session().is_some() {
                browser::keep_session(machine.session());
            }
            machine.shown()
        });
        if shown != Shown::Views {
            self.end_calls();
        }
        if self.shown.get_untracked() != shown {
            self.shown.set(shown);
            if shown == Shown::Views {
                self.tell(None);
            }
        }
        if matches!(shown, Shown::Over(_)) {
            // Also when it was over before the first request.
            browser::keep_session(None);
            self.close_stream();
        }
    }

    fn close_stream(self) {
        let stream = self.inner.with_value(|inner| inner.stream.take());
        if let Some(stream) = stream {
            stream.abort();
        }
    }

    /// Ends the views' requests under way: past a stream's end only the
    /// proof request may go out.
    fn end_calls(self) {
        let calls = self.inner.with_value(|inner| inner.calls.take());
        for (_, call) in calls {
            call.abort();
        }
    }

    async fn run(self, era: u64) {
        if matches!(self.shown.get_untracked(), Shown::Over(_)) {
            browser::keep_session(None);
        }
        while era == self.era() {
            let ask = self.inner.with_value(|inner| inner.machine.borrow().ask());
            let input = match ask {
                Ask::SignIn(code) => {
                    Input::SignedIn(without_token::<SignInRoute>(&SignIn { code }).await)
                }
                Ask::Proof(request) => Input::Proved(without_token::<ProveSession>(&request).await),
                Ask::Stream(challenge) => {
                    let query = Query {
                        challenge: Some(challenge.expose().to_owned()),
                        ..Query::default()
                    };
                    let fault = self.stream(era, &query).await.err();
                    Input::StreamEnded(fault.unwrap_or(Fault::NoConnection))
                }
                Ask::Wait => {
                    browser::sleep(PROOF_RETRY).await;
                    Input::Waited
                }
                Ask::Stop => return,
            };
            self.feed(era, input);
        }
    }

    /// Reads the event stream until it ends, breaks or falls silent.
    async fn stream(self, era: u64, query: &Query) -> Result<(), Fault> {
        let token = self.inner.with_value(|inner| {
            let machine = inner.machine.borrow();
            machine.session().map(|session| session.token.clone())
        });
        let token = token.ok_or(Fault::WrongAnswer)?;
        let abort = Abort::new().ok_or(Fault::WrongAnswer)?;
        self.inner
            .with_value(|inner| inner.stream.replace(Some(abort.controller())));

        let mut silence = Silence::after(&abort, TRY_TIME);
        let route = StreamEvents::ROUTE;
        let path = address(&route, &[], query).ok_or(Fault::WrongAnswer)?;
        let signal = abort.signal();
        let answer = browser::send(
            route.method,
            &path,
            Some(token.expose()),
            None,
            Some(&signal),
        )
        .await
        .ok_or(Fault::NoConnection)?;
        if answer.status() != 200 {
            return Err(Fault::WrongAnswer);
        }
        let reader = Reader::new(&answer).ok_or(Fault::WrongAnswer)?;
        let mut lines = Lines::default();
        while let Some(bytes) = reader.next().await {
            if era != self.era() {
                break;
            }
            for event in lines.push(&bytes).ok_or(Fault::WrongAnswer)? {
                // The first line may be all that comes for a while.
                silence = Silence::after(&abort, ALIVE_INTERVAL * ALIVE_MISSED);
                let news = match event {
                    Event::Changed { what, r#ref } => Some((what, r#ref)),
                    _ => None,
                };
                self.feed(era, Input::Line(event));
                if news.is_some() {
                    self.tell(news);
                }
            }
        }
        drop(silence);
        Ok(())
    }

    /// Sends a request of the views. It ends with the stream.
    ///
    /// # Errors
    /// What the service refused, or that there was no answer.
    pub async fn call<E: Endpoint>(
        self,
        parts: &[&str],
        query: &Query,
        request: &E::Request,
    ) -> Result<E::Answer, Failure> {
        let abort = Abort::new().ok_or(Failure::NotNow)?;
        self.call_until::<E>(&abort, parts, query, request).await
    }

    /// Sends a request of the views that `abort` can end, too.
    ///
    /// # Errors
    /// What the service refused, or that there was no answer.
    pub async fn call_until<E: Endpoint>(
        self,
        abort: &Abort,
        parts: &[&str],
        query: &Query,
        request: &E::Request,
    ) -> Result<E::Answer, Failure> {
        let (era, token) = self.token()?;
        let id = self.inner.with_value(|inner| {
            let id = inner.next_call.replace(inner.next_call.get() + 1);
            inner.calls.borrow_mut().push((id, abort.controller()));
            id
        });
        let answer = exchange::<E>(parts, query, request, Some(token.expose()), abort).await;
        self.inner
            .with_value(|inner| inner.calls.borrow_mut().retain(|(other, _)| *other != id));
        if let Err(Failure::Refused(error)) = &answer
            && error.code == ErrorCode::SignedOut
        {
            self.feed(era, Input::Refused);
        }
        answer
    }

    /// The token for a request of the views, and the sign-in it is of.
    fn token(self) -> Result<(u64, Secret), Failure> {
        let token = self.inner.try_with_value(|inner| {
            let machine = inner.machine.borrow();
            Some((inner.era.get(), machine.token().cloned()?))
        });
        token.flatten().ok_or(Failure::NotNow)
    }

    /// Signs out with `E`, and forgets the session here. The stream may end
    /// before the answer comes, which does not end this request.
    ///
    /// # Errors
    /// What the service refused, or that there was no answer.
    pub async fn sign_out<E: Endpoint<Request = ()>>(self) -> Result<(), Failure> {
        self.last::<E>(&(), Input::SignedOut).await
    }

    /// Has the service start again, which ends the session. `locked` says
    /// whether the person must then unlock the keys.
    ///
    /// # Errors
    /// What the service refused, or that there was no answer.
    pub async fn restart(self, locked: bool) -> Result<(), Failure> {
        self.last::<RestartService>(&Empty {}, Input::Restarted { locked })
            .await
    }

    /// Sends the request that ends the session, which `input` then says.
    async fn last<E: Endpoint>(self, request: &E::Request, input: Input) -> Result<(), Failure> {
        let (era, token) = self.token()?;
        let abort = Abort::new().ok_or(Failure::NotNow)?;
        exchange::<E>(
            &[],
            &Query::default(),
            request,
            Some(token.expose()),
            &abort,
        )
        .await?;
        self.feed(era, input);
        Ok(())
    }
}

/// The sign-in code in the address, which it takes out of it.
fn take_code() -> Option<Secret> {
    let code = code_in(&browser::fragment())?;
    browser::replace_address("/");
    Some(code)
}

/// Aborts a request that stays silent too long. The count starts again with
/// each new one; dropping it stops the count.
struct Silence(Option<leptos::leptos_dom::helpers::TimeoutHandle>);

impl Silence {
    fn after(abort: &Abort, time: Duration) -> Self {
        let controller = abort.controller();
        Self(set_timeout_with_handle(move || controller.abort(), time).ok())
    }
}

impl Drop for Silence {
    fn drop(&mut self) {
        if let Some(timer) = self.0 {
            timer.clear();
        }
    }
}

/// A route's address.
fn address(route: &licketysync_api::Route, parts: &[&str], query: &Query) -> Option<String> {
    let mut path = route.path(parts)?;
    let query = query.to_string();
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query);
    }
    Some(path)
}

/// Sends the code or the proof request, which must not carry a token.
async fn without_token<E: Endpoint>(request: &E::Request) -> Result<E::Answer, Fault> {
    debug_assert_ne!(E::ROUTE.credential, Credential::Token);
    let abort = Abort::new().ok_or(Fault::WrongAnswer)?;
    let silence = Silence::after(&abort, TRY_TIME);
    let answer = exchange::<E>(&[], &Query::default(), request, None, &abort).await;
    drop(silence);
    answer.map_err(|failure| match failure {
        Failure::Broken => Fault::NoConnection,
        _ => Fault::WrongAnswer,
    })
}

async fn exchange<E: Endpoint>(
    parts: &[&str],
    query: &Query,
    request: &E::Request,
    token: Option<&str>,
    abort: &Abort,
) -> Result<E::Answer, Failure> {
    let refused = || Failure::Refused(ErrorCode::BadRequest.into());
    let path = address(&E::ROUTE, parts, query).ok_or_else(refused)?;
    let body = if <E::Request as Wire>::NOTHING {
        None
    } else {
        Some(body::write(request).map_err(|_| refused())?)
    };
    let answer = browser::send(
        E::ROUTE.method,
        &path,
        token,
        body.as_ref()
            .and_then(|bytes| std::str::from_utf8(bytes).ok()),
        Some(&abort.signal()),
    )
    .await
    .ok_or(Failure::Broken)?;
    read::<E::Answer>(&answer).await
}

async fn read<T: serde::de::DeserializeOwned>(answer: &Response) -> Result<T, Failure> {
    let text = browser::text(answer).await.ok_or(Failure::Broken)?;
    let text = zeroize::Zeroizing::new(text);
    if answer.status() == 200
        && let Ok(value) = body::read(text.as_bytes())
    {
        return Ok(value);
    }
    let error = body::read(text.as_bytes()).unwrap_or_else(|_| {
        // Not one of the service's errors, but 401 always means the same.
        let signed_out = answer.status() == ErrorCode::SignedOut.status();
        ApiError::new(if signed_out {
            ErrorCode::SignedOut
        } else {
            ErrorCode::Internal
        })
    });
    Err(Failure::Refused(error))
}
