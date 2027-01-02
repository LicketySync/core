// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One request: what it must pass, in the order of `spec/local-api.md` §3.2,
//! and what then answers it. Which routes there are, on which listener and
//! with which credential comes from the `api` crate's table alone.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use hyper::body::{Body, Incoming};
use hyper::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue, ORIGIN,
};
use hyper::{Method, Request};
use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::event::Event;
use licketysync_api::folders::FolderRef;
use licketysync_api::issues::{self, Action, IssueId};
use licketysync_api::limits::{BODY_TIME, MAX_BODY, MAX_CONNECTIONS, MAX_REQUESTS};
use licketysync_api::route::{self, Credential, Endpoint, Listener, Query, Route};
use licketysync_api::service::{Done, ServiceInfo};
use licketysync_api::session::{SessionProof, SignInCode};
use licketysync_api::settings::SettingId;
use licketysync_api::{Secret, body, openapi};
use serde::de::DeserializeOwned;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use zeroize::Zeroizing;

use super::answer::{Reply, failure, json, lines, whole};
use super::connection::LAST_WORDS;
use super::events::{End, Registered};
use super::server::{App, Ending, LogLine};
use super::sessions::SessionNumber;
use crate::clock::Clock;
use crate::service::{Answer, Backend, Caller, Confirmable, Confirming};

const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// What a listener's connections share.
pub(super) struct Door {
    listener: Listener,
    /// The browser listener's `ADDRESS:PORT`.
    host: Option<String>,
    app: Arc<App>,
    requests: Arc<Semaphore>,
    pub(super) connections: Arc<Semaphore>,
}

/// Who a request's token stands for.
#[derive(Clone, Copy, Debug)]
pub(super) enum Bearer {
    /// The private listener's token.
    Api,
    /// A browser session's.
    Session(SessionNumber),
    /// None was needed.
    Nobody,
}

impl Door {
    pub(super) fn private(app: Arc<App>) -> Self {
        Self::new(Listener::Private, None, app)
    }

    pub(super) fn browser(app: Arc<App>, host: String) -> Self {
        Self::new(Listener::Browser, Some(host), app)
    }

    fn new(listener: Listener, host: Option<String>, app: Arc<App>) -> Self {
        Self {
            listener,
            host,
            app,
            requests: Arc::new(Semaphore::new(MAX_REQUESTS)),
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        }
    }

    pub(super) fn clock(&self) -> Arc<dyn Clock> {
        self.app.clock.clone()
    }

    /// Answers a request, and logs its method, its route, its status and the
    /// time it took, and nothing else of it.
    pub(super) async fn answer(self: &Arc<Self>, request: Request<Incoming>) -> Reply {
        let start = self.app.clock.total();
        let route = route::find(request.method().as_str(), request.uri().path())
            .ok()
            .map(|(route, _)| route.pattern);
        let method = known_method(request.method());
        let reply = match self.handle(request).await {
            Ok(reply) => reply,
            Err(error) => failure(&error),
        };
        self.app.log.log(&LogLine {
            listener: self.listener,
            method,
            route,
            status: reply.status().as_u16(),
            time: self.app.clock.total().saturating_sub(start),
        });
        reply
    }

    async fn handle(self: &Arc<Self>, request: Request<Incoming>) -> Answer<Reply> {
        self.check_origin(&request)?;
        let path = request.uri().path();
        let is_api = path == "/api" || path.starts_with("/api/");
        if self.listener == Listener::Browser && !is_api {
            return self.page_file(request.method(), path);
        }
        let found = route::find(request.method().as_str(), path);
        let bearer = self.check_credential(request.headers(), found.as_ref().ok())?;
        let signed_out = match bearer {
            Bearer::Session(own) => {
                let ended = self.app.sessions.ended(own);
                Some(ended.ok_or(ErrorCode::SignedOut)?)
            }
            Bearer::Api | Bearer::Nobody => None,
        };
        if self.app.stopping.load(Ordering::Acquire) {
            return Err(ErrorCode::Stopping.into());
        }
        let (route, parts) = found?;
        if !route.is_on(self.listener) {
            return Err(ErrorCode::NotAllowedHere.into());
        }
        let query = Query::parse(route, request.uri().query().unwrap_or_default())?;
        let parts: Vec<_> = parts.into_iter().map(str::to_owned).collect();
        let address = path.to_owned();
        if route.stream {
            no_body(request.body())?;
            return self.stream(bearer, &query);
        }
        let permit = self
            .requests
            .clone()
            .try_acquire_owned()
            .map_err(|_| ErrorCode::TooMany)?;
        let permit = (permit, self.app.at_work.clone());
        let body = self.read_body(route, request).await?;
        let call = Call {
            route,
            parts,
            query,
            address,
            body,
            caller: Caller::new(self.listener, signed_out),
            app: self.app.clone(),
        };
        self.run(call, bearer, permit).await
    }

    /// Host, then Origin, then Sec-Fetch-Site (§3.2, items 2 and 3); on the
    /// private listener, that no browser sent it (§2).
    fn check_origin<B>(&self, request: &Request<B>) -> Answer<()> {
        let headers = request.headers();
        let every = |name: &HeaderName, fits: &dyn Fn(&[u8]) -> bool| {
            headers
                .get_all(name)
                .iter()
                .all(|value| fits(value.as_bytes()))
        };
        let Some(host) = &self.host else {
            return if headers.contains_key(ORIGIN) {
                Err(ErrorCode::WrongOrigin.into())
            } else {
                Ok(())
            };
        };
        // An address with a host of its own would outrank the header.
        let host_fits = request.uri().authority().is_none()
            && headers.get_all(HOST).iter().count() == 1
            && every(&HOST, &|value| value == host.as_bytes());
        let origin = format!("http://{host}");
        let origin_fits = every(&ORIGIN, &|value| value == origin.as_bytes())
            && (headers.contains_key(ORIGIN) || request.method() == Method::GET);
        let site_fits = every(&SEC_FETCH_SITE, &|value| {
            value == b"same-origin" || value == b"none"
        });
        if host_fits && origin_fits && site_fits {
            Ok(())
        } else {
            Err(ErrorCode::WrongOrigin.into())
        }
    }

    /// The token (§3.2, item 4), asked for before anything is said of the
    /// route, so that nothing without one learns even which exist.
    fn check_credential(
        &self,
        headers: &HeaderMap,
        found: Option<&(&'static Route, Vec<&str>)>,
    ) -> Answer<Bearer> {
        let without_token = found.is_some_and(|(route, _)| {
            route.is_on(self.listener) && route.credential != Credential::Token
        });
        if without_token {
            return if headers.contains_key(AUTHORIZATION) {
                Err(ErrorCode::BadRequest.into())
            } else {
                Ok(Bearer::Nobody)
            };
        }
        let mut given = headers.get_all(AUTHORIZATION).iter();
        let token = match (given.next(), given.next()) {
            (Some(value), None) => value.to_str().ok(),
            _ => None,
        }
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(|token| Secret::new(token.to_owned()))
        .ok_or(ErrorCode::SignedOut)?;
        match self.listener {
            Listener::Private => (token == self.app.token).then_some(Bearer::Api),
            Listener::Browser => self.app.sessions.check(&token).map(Bearer::Session),
        }
        .ok_or_else(|| ErrorCode::SignedOut.into())
    }

    /// The page's own files, all there is outside `/api/`.
    fn page_file(&self, method: &Method, path: &str) -> Answer<Reply> {
        let file = self.app.page.get(path).ok_or(ErrorCode::NotFound)?;
        if method != Method::GET {
            return Err(ErrorCode::WrongMethod.into());
        }
        let mut reply = whole(200, file.content_type, file.body.clone());
        if file.is_gzip {
            // Unasked, since every browser that can run the page takes it.
            let gzip = HeaderValue::from_static("gzip");
            reply.headers_mut().insert(CONTENT_ENCODING, gzip);
        }
        Ok(reply)
    }

    /// The request's body, all of it, within the limits of size and time.
    async fn read_body(
        &self,
        route: &Route,
        request: Request<Incoming>,
    ) -> Answer<Zeroizing<Vec<u8>>> {
        if route.request.is_none() {
            no_body(request.body())?;
            // What `()` reads from.
            return Ok(Zeroizing::new(b"null".to_vec()));
        }
        let mut types = request.headers().get_all(CONTENT_TYPE).iter();
        let is_json = types.next().is_some_and(|value| {
            let value = value.as_bytes();
            let essence = value.split(|b| *b == b';').next().unwrap_or(value);
            essence
                .trim_ascii()
                .eq_ignore_ascii_case(b"application/json")
        }) && types.next().is_none();
        if !is_json {
            return Err(ErrorCode::BadRequest.into());
        }
        tokio::select! {
            body = collect(request.into_body()) => body,
            () = self.app.clock.wait(BODY_TIME) => Err(ErrorCode::TooSlow.into()),
        }
    }

    /// Answers what the server answers itself, and has the backend do the
    /// rest.
    async fn run(
        self: &Arc<Self>,
        call: Call,
        bearer: Bearer,
        permit: (OwnedSemaphorePermit, Arc<()>),
    ) -> Answer<Reply> {
        let sessions = &self.app.sessions;
        if call.is::<route::MakeSignInCode>() {
            call.request::<route::MakeSignInCode>()?;
            let (address, code) = self.app.browser.make_code(&self.app).await?;
            return Ok(json(&SignInCode {
                address: address.ip().to_string(),
                port: address.port(),
                code,
            }));
        }
        if call.is::<route::SignIn>() {
            let request = call.request::<route::SignIn>()?;
            return Ok(json(&sessions.sign_in(&request.code)?));
        }
        if call.is::<route::ProveSession>() {
            let request = call.request::<route::ProveSession>()?;
            let challenge = request.challenge.to_bytes().ok_or(ErrorCode::BadRequest)?;
            let proof = sessions
                .prove(&request.session, &challenge)
                .ok_or(ErrorCode::SignedOut)?;
            return Ok(json(&SessionProof { proof }));
        }
        if call.is::<route::SignOut>() {
            if let Bearer::Session(own) = bearer {
                sessions.sign_out(own);
            }
            return Ok(json(&Done {}));
        }
        if call.is::<route::SignOutAll>() {
            sessions.sign_out_all();
            return Ok(json(&Done {}));
        }
        if call.is::<route::StopService>() {
            call.request::<route::StopService>()?;
            self.app.end(Ending::Stop)?;
            return Ok(json(&Done {}));
        }
        if call.is::<route::RestartService>() {
            call.request::<route::RestartService>()?;
            // Checked first: what cannot start again is not stopped.
            let app = self.app.clone();
            tokio::task::spawn_blocking(move || app.prepare_restart())
                .await
                .map_err(|_| ErrorCode::Internal)??;
            self.app.end(Ending::Restart)?;
            return Ok(json(&Done {}));
        }
        if call.is::<route::DescribeApi>() {
            return Ok(json(&openapi::describe(env!("CARGO_PKG_VERSION"))));
        }

        // The permit goes with the work: a client that hangs up frees no
        // place before its request is done.
        let gone = Gone(call.caller.clone());
        let done = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            call.ask_backend()
        })
        .await;
        drop(gone);
        done.unwrap_or_else(|_| Err(ErrorCode::Internal.into()))
    }

    /// Opens an event stream (§6).
    fn stream(self: &Arc<Self>, bearer: Bearer, query: &Query) -> Answer<Reply> {
        let app = &self.app;
        let challenge = match &query.challenge {
            None => None,
            Some(text) => Some(
                Secret::new(text.clone())
                    .to_bytes()
                    .ok_or(ErrorCode::BadRequest)?,
            ),
        };
        let mut proof = None;
        let registered = app
            .changes
            .open(app.clock.as_ref(), self.listener)
            .ok_or(ErrorCode::TooMany)?;
        if let Bearer::Session(own) = bearer {
            if let Some(challenge) = challenge {
                proof = Some(
                    app.sessions
                        .prove_own(own, &challenge)
                        .ok_or(ErrorCode::SignedOut)?,
                );
            }
            if !app.sessions.open_stream(own, &registered.stream) {
                return Err(ErrorCode::SignedOut.into());
            }
        } else if challenge.is_some() {
            // No proof key stands behind the private listener's token.
            return Err(ErrorCode::BadRequest.into());
        }
        let (sender, receiver) = mpsc::channel(1);
        // The first line, once the stream is registered. There is room.
        sender
            .try_send(line(&Event::Open { proof })?)
            .map_err(|_| ErrorCode::Internal)?;
        tokio::spawn(feed(app.clone(), registered, bearer, sender));
        Ok(lines(receiver))
    }
}

/// Sends a stream's events until it ends or the client is gone. The next
/// event is chosen only when there is room for it.
pub(super) async fn feed(
    app: Arc<App>,
    registered: Registered,
    bearer: Bearer,
    sender: mpsc::Sender<Bytes>,
) {
    let stream = &registered.stream;
    let end = loop {
        let room = tokio::select! {
            room = sender.reserve() => room,
            end = stream.ended() => break Some(end),
        };
        let Ok(room) = room else { break None };
        let next = tokio::select! {
            next = stream.next(app.clock.as_ref()) => next,
            () = sender.closed() => break None,
        };
        match next {
            Ok(event) => match line(&event) {
                Ok(line) => room.send(line),
                Err(_) => break None,
            },
            Err(end) => break Some(end),
        }
    };
    if end == Some(End::Replaced)
        && let Ok(line) = line(&Event::Replaced)
    {
        // Nobody may be there to be told, or nobody who reads: the session
        // knows this stream no longer, so its end would not end it.
        tokio::select! {
            _ = sender.send(line) => {}
            () = app.clock.wait(LAST_WORDS) => {}
        }
    }
    if let Bearer::Session(own) = bearer {
        app.sessions.close_stream(own, stream);
    }
}

fn line(event: &Event) -> Answer<Bytes> {
    let mut line = body::write(event)?;
    line.push(b'\n');
    Ok(Bytes::from_owner(line))
}

/// Tells the backend, when dropped, that nobody waits for its answer.
struct Gone(Caller);

impl Drop for Gone {
    fn drop(&mut self) {
        self.0.leave();
    }
}

/// The method as the log may name it: a client can make one up.
fn known_method(method: &Method) -> &'static str {
    ["GET", "POST", "PATCH", "DELETE", "PUT", "HEAD", "OPTIONS"]
        .into_iter()
        .find(|known| *known == method.as_str())
        .unwrap_or("other")
}

fn no_body(body: &Incoming) -> Answer<()> {
    if body.is_end_stream() {
        Ok(())
    } else {
        Err(ErrorCode::BadRequest.into())
    }
}

/// Takes a body whole. Its size is checked before anything is set aside for
/// it, and as it comes when it names none.
async fn collect(mut body: Incoming) -> Answer<Zeroizing<Vec<u8>>> {
    let named = usize::try_from(body.size_hint().lower()).unwrap_or(usize::MAX);
    if named > MAX_BODY {
        return Err(ErrorCode::TooLarge.into());
    }
    // Room for all of it at once: a buffer that grows leaves copies.
    let room = if body.size_hint().exact().is_some() {
        named
    } else {
        MAX_BODY
    };
    let mut all = Zeroizing::new(Vec::with_capacity(room));
    loop {
        let mut body = std::pin::Pin::new(&mut body);
        let frame = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await;
        let Some(frame) = frame else { return Ok(all) };
        let frame = frame.map_err(|_| ErrorCode::BadRequest)?;
        if let Some(data) = frame.data_ref() {
            if data.len() > MAX_BODY - all.len() {
                return Err(ErrorCode::TooLarge.into());
            }
            all.extend_from_slice(data);
        }
    }
}

/// A request that has passed everything, for the backend.
struct Call {
    route: &'static Route,
    parts: Vec<String>,
    query: Query,
    address: String,
    body: Zeroizing<Vec<u8>>,
    caller: Caller,
    app: Arc<App>,
}

/// Has the backend's method for the call's route answer it, with the types
/// the route table gives that route.
macro_rules! by_route {
    ($call:expr, { $($name:ident => $answer:expr,)+ }) => {
        $(if $call.is::<route::$name>() {
            let answer: Answer<<route::$name as Endpoint>::Answer> =
                $answer($call.request::<route::$name>()?);
            return answer.map(|answer| json(&answer));
        })+
    };
}

impl Call {
    fn is<E: Endpoint>(&self) -> bool {
        self.route.name == E::ROUTE.name
    }

    fn request<E: Endpoint<Request: DeserializeOwned>>(&self) -> Answer<E::Request> {
        Ok(body::read(&self.body)?)
    }

    /// A varying part of the address, by its place.
    fn part(&self, at: usize) -> Answer<&str> {
        self.parts
            .get(at)
            .map(String::as_str)
            .ok_or_else(|| ErrorCode::Internal.into())
    }

    fn folder(&self) -> Answer<FolderRef> {
        FolderRef::new(route::number(self.part(0)?)?).ok_or_else(|| ErrorCode::BadRequest.into())
    }

    fn setting(&self) -> Answer<SettingId> {
        match SettingId::from_word(self.part(0)?) {
            SettingId::Other => Err(ErrorCode::NotFound.into()),
            id => Ok(id),
        }
    }

    fn action(&self) -> Answer<Action> {
        match Action::from_word(self.part(1)?) {
            Action::Other => Err(ErrorCode::NotFound.into()),
            action => Ok(action),
        }
    }

    /// Takes a request's `confirm` value, and binds it to the rest.
    fn confirming(
        &self,
        request: &mut (impl Confirmable + serde::Serialize),
    ) -> Answer<Confirming> {
        let given = request.take_confirm();
        let body = body::write(request)?;
        Ok(Confirming::new(
            &self.app.confirming,
            self.route.method.as_str(),
            &self.address,
            &body,
            given,
        ))
    }

    /// One request at a time may carry a passphrase, and none from a browser.
    fn passphrase_turn(&self) -> Answer<OwnedSemaphorePermit> {
        if self.caller.is_browser() {
            return Err(ErrorCode::NeedsCommandLine.into());
        }
        self.app
            .passphrases
            .clone()
            .try_acquire_owned()
            .map_err(|_| ErrorCode::TooMany.into())
    }

    fn ask_backend(&self) -> Answer<Reply> {
        let backend: &dyn Backend = self.app.backend.as_ref();
        let after = self.query.after;
        by_route!(self, {
            GetService => |()| backend.service().map(|service| ServiceInfo {
                update: self.app.program.state(),
                ..service
            }),
            GetSignInStart => |()| backend.sign_in_start(),
            SetSignInStart => |request| backend.set_sign_in_start(&request),
            UnlockKeys => |request| {
                let _turn = self.passphrase_turn()?;
                backend.unlock_keys(&request)
            },
            ChangePassphrase => |request| {
                let _turn = self.passphrase_turn()?;
                backend.change_passphrase(&request)
            },
            GetSettings => |()| backend.settings(),
            ApplySettings => |request| backend.apply_settings(&request),
            ReloadSettings => |_| backend.reload_settings(),
            PutSettingsBack => |request| backend.put_settings_back(&request),
            SawSettings => |request| backend.saw_settings(&request),
            ApplyToFolders => |mut request| {
                backend.apply_to_folders(self.setting()?, &self.confirming(&mut request)?)
            },
            ListFolders => |()| backend.folders(after),
            AddFolder => |mut request| {
                let confirming = self.confirming(&mut request)?;
                backend.add_folder(&request, &self.caller, &confirming)
            },
            GetFolder => |()| backend.folder(self.folder()?),
            ChangeFolder => |request| backend.change_folder(self.folder()?, &request),
            PauseFolder => |_| backend.pause(self.folder()?),
            ResumeFolder => |_| backend.resume(self.folder()?),
            RaiseFolder => |request| backend.raise(self.folder()?, &request),
            UnlinkFolder => |mut request| {
                backend.unlink(self.folder()?, &self.confirming(&mut request)?)
            },
            ShowFolderKey => |request: licketysync_api::folders::ShowKey| {
                let _turn = match request.passphrase {
                    Some(_) => Some(self.passphrase_turn()?),
                    None => None,
                };
                backend.show_key(self.folder()?, &request, &self.caller)
            },
            InspectKey => |request| backend.inspect_key(&request),
            BrowseDirectories => |request| backend.directories(&request, &self.caller),
            ListPeers => |()| backend.peers(after),
            ListFolderPeers => |()| backend.folder_peers(self.folder()?, after),
            ListWaiting => |()| backend.waiting(self.folder()?, &self.query),
            GetPathStatus => |request| backend.path_status(self.folder()?, &request),
            ListIssues => |()| backend.issues(&self.query),
            ListTaken => |()| {
                let issue = IssueId(route::number(self.part(0)?)?);
                backend.taken(issue, &self.query)
            },
            RunAction => |mut request: issues::RunAction| {
                let issue = IssueId(route::number(self.part(0)?)?);
                let action = self.action()?;
                request.check(action)?;
                let confirming = self.confirming(&mut request)?;
                backend.run_action(issue, action, &request, &confirming)
            },
            RunChecks => |_| backend.run_checks(),
        });
        // A route the table has and nothing above answers: a test asks every
        // one.
        Err(ApiError::new(ErrorCode::Internal))
    }
}
