// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The server over real sockets, on loopback and in a directory of its own,
//! with a clock, randomness and an owner lookup that do as they are told.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::format_push_string,
    clippy::unchecked_time_subtraction,
    clippy::unnecessary_wraps,
    clippy::wildcard_imports,
    reason = "test code"
)]

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::FutureExt as _;
use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::event::{Changed, Event};
use licketysync_api::folders::{Consequence, ConsequenceKind, FolderRef, Tier};
use licketysync_api::limits::*;
use licketysync_api::route::{Credential, Endpoint, Listener, ROUTES, Route, ShowFolderKey};
use licketysync_api::service::{KeyStoreLock, KeyStoreState, SetPassphrase};
use licketysync_api::session::{Session, SessionProof, SignInCode};
use licketysync_api::{Secret, session_proof};
use licketysync_engine::config::MAX_FOLDERS;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

use super::answer::HEADERS;
use super::connection::{LAST_WORDS, Socket};
use super::events::{self, End};
use super::owner::linux::{Found, find};
use super::request::{Bearer, feed};
use super::{Changes, Ending, Log, LogLine, Owner, OwnerLookup, Parts, Server};
use crate::autostart::NoAutostart;
use crate::clock::testing::{CountingRandom, ManualClock};
use crate::keystore::tests::FakePlatform;
use crate::keystore::{KeyStore, NoPlatformKeys, PlatformKeys};
use crate::page::{Page, PageFile};
use crate::places::Places;
use crate::program::{CannotStart, FileId, Program};
use crate::prompt::testing::FakePrompt;
use crate::prompt::{Guard, NoPrompt, Outcome, Prompt};
use crate::registry::{self, HAS, LOOK_AGAIN, Record, Registry};
use crate::run::{RunDir, check_run_dir, socket_path, token_path};
use crate::serve::ServeError;
use crate::service::{Backend, Confirming, check_room, random_secret};
use crate::settings::FolderBook;
use crate::stand_in::{PASSPHRASE, Scene, StandIn};
use crate::syncing::NotSyncing;

/// A directory that goes away with the test.
pub(crate) struct TestDir(pub(crate) PathBuf);

impl TestDir {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("ls-api-{}-{number}", std::process::id());
        // Short, since a socket's path must be; made new, and the person's alone.
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o700)).unwrap();
        Self(dir)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Says that every connection is from this user, or from nobody known.
#[derive(Default)]
struct Told(AtomicU32);

const UNKNOWN: u32 = u32::MAX;

impl OwnerLookup for Arc<Told> {
    fn owner(&self, _: SocketAddr, _: SocketAddr) -> Option<Owner> {
        Some(self.0.load(Ordering::Relaxed)).filter(|owner| *owner != UNKNOWN)
    }
}

#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Vec<LogLine>>>);

impl Log for Kept {
    fn log(&self, line: &LogLine) {
        self.0.lock().unwrap().push(line.clone());
    }
}

/// What lies in the program's place: an update with this number, unless it is
/// 0, and whether it is safe to start.
#[derive(Clone, Default)]
struct FakeProgram(Arc<(AtomicU64, AtomicBool)>);

impl FakeProgram {
    fn update_to(&self, number: u64) {
        self.0.0.store(number, Ordering::Relaxed);
    }

    fn set_exposed(&self, exposed: bool) {
        self.0.1.store(exposed, Ordering::Relaxed);
    }
}

impl Program for FakeProgram {
    fn path(&self) -> &Path {
        Path::new("/opt/bin/licketysync")
    }

    fn update(&self) -> Option<FileId> {
        let number = self.0.0.load(Ordering::Relaxed);
        (number != 0).then(|| FileId::numbered(number))
    }

    fn prepare(&self) -> Result<(), CannotStart> {
        if self.0.1.load(Ordering::Relaxed) {
            return Err(CannotStart::Exposed("/opt/bin".into()));
        }
        Ok(())
    }
}

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

struct Rig {
    clock: ManualClock,
    owner: Arc<Told>,
    log: Kept,
    changes: Changes,
    token: Secret,
    program: FakeProgram,
    server: Option<Server>,
    // The directory goes last.
    run: Option<RunDir>,
    dir: TestDir,
}

/// A page of two files, one packed.
pub(crate) fn small_page() -> Page {
    let file = |path, body: &'static str, is_gzip| PageFile {
        path,
        content_type: "text/html; charset=utf-8",
        body: body.into(),
        is_gzip,
    };
    Page::new(vec![
        file("/", "<p>page", false),
        file("/assets/ui.js", "js", true),
    ])
}

impl Rig {
    fn new() -> Self {
        Self::with(Scene::Busy)
    }

    fn with(scene: Scene) -> Self {
        Self::around(TestDir::new(), |clock, changes, _| {
            Arc::new(StandIn::new(
                scene,
                Arc::new(clock.clone()),
                changes.clone(),
            ))
        })
    }

    /// The service as it is, for a person whose home is `home` in the test's
    /// directory.
    fn real() -> Self {
        Self::real_in(TestDir::new())
    }

    fn real_in(dir: TestDir) -> Self {
        Self::around(dir, |_, changes, dir| Arc::new(registry(dir, changes)))
    }

    /// The same, with a prompt that does as it is told.
    fn asking(prompt: &FakePrompt) -> Self {
        let prompt = prompt.clone();
        Self::around(TestDir::new(), |clock, changes, dir| {
            Arc::new(registry_with(dir, changes, NoPlatformKeys, prompt, clock))
        })
    }

    fn around(
        dir: TestDir,
        backend: impl FnOnce(&ManualClock, &Changes, &Path) -> Arc<dyn Backend>,
    ) -> Self {
        Self::showing(small_page(), dir, backend)
    }

    fn showing(
        page: Page,
        dir: TestDir,
        backend: impl FnOnce(&ManualClock, &Changes, &Path) -> Arc<dyn Backend>,
    ) -> Self {
        let run = RunDir::open(&dir.0).unwrap();
        let clock = ManualClock::new();
        let random = Arc::new(CountingRandom::default());
        let token = random_secret(random.as_ref()).unwrap();
        run.write_token(&token).unwrap();
        let changes = Changes::new();
        let owner = Arc::new(Told(me().into()));
        let log = Kept::default();
        let program = FakeProgram::default();
        let parts = Parts {
            program: Arc::new(program.clone()),
            backend: backend(&clock, &changes, &dir.0),
            changes: changes.clone(),
            page,
            clock: Arc::new(clock.clone()),
            random,
            owners: Some(Box::new(owner.clone())),
            log: Box::new(log.clone()),
        };
        let server = Server::start(parts, token.clone(), run.listen().unwrap()).unwrap();
        Self {
            clock,
            owner,
            log,
            changes,
            token,
            program,
            server: Some(server),
            run: Some(run),
            dir,
        }
    }

    /// The command line's side.
    async fn private(&self) -> Client {
        let stream = UnixStream::connect(socket_path(&self.dir.0)).await.unwrap();
        Client::new(stream, Some(self.token.clone()), None)
    }

    async fn code(&self) -> SignInCode {
        let mut client = self.private().await;
        client.post("/api/v1/sign-in-codes", json!({})).await.ok()
    }

    /// A page that has signed in.
    async fn page(&self) -> Tab {
        let code = self.code().await;
        let at = SocketAddr::new(code.address.parse().unwrap(), code.port);
        let mut client = Client::browser(at, None).await;
        let answer = client
            .post("/api/v1/session", json!({ "code": code.code }))
            .await;
        Tab {
            at,
            session: answer.ok(),
        }
    }

    async fn is_stopping(&self) -> bool {
        self.private().await.get("/api/v1/service").await.status == 503
    }

    /// How the service was asked to end, if it was.
    fn ending(&self) -> Option<Ending> {
        self.server.as_ref().unwrap().asked().now_or_never()
    }

    /// Lets the service look for an update once, and act on it.
    async fn look(&self) {
        self.clock.until_waited_for(UPDATE_LOOK).await;
        self.clock.advance(UPDATE_LOOK);
        self.clock.until_waited_for(UPDATE_LOOK).await;
    }

    async fn stop(&mut self) {
        self.server.take().unwrap().stop(async {}).await;
        self.run.take();
    }
}

pub(crate) fn registry(dir: &Path, changes: &Changes) -> Registry {
    registry_with(dir, changes, NoPlatformKeys, NoPrompt, &ManualClock::new())
}

/// One whose key store has the help of `platform`, and whose write keys are
/// behind `prompt`.
fn registry_with(
    dir: &Path,
    changes: &Changes,
    platform: impl PlatformKeys,
    prompt: impl Prompt,
    clock: &ManualClock,
) -> Registry {
    let home = dir.join("home");
    let mut places = Places::new(
        dir.join("data"),
        Some(home.clone()),
        Some(home.join("settings")),
    );
    places.set_program(dir.join("opt/bin/licketysync"));
    // As the run directory's check leaves it: the person's alone.
    let mut data = std::fs::DirBuilder::new();
    data.recursive(true).mode(0o700);
    data.create(dir.join("data")).unwrap();
    let random = Arc::new(CountingRandom::default());
    let keys = KeyStore::open(&dir.join("data"), Box::new(platform), random.clone()).unwrap();
    let parts = registry::Parts {
        changes: changes.clone(),
        computer: "tower".to_owned(),
        places,
        settings_file: dir.join("data/settings.ini"),
        autostart: Box::new(NoAutostart),
        keys,
        clock: Arc::new(clock.clone()),
        guard: Guard::new(Box::new(prompt), Arc::new(clock.clone())),
        random,
        syncing: Box::new(NotSyncing),
    };
    Registry::open(&dir.join("data"), parts).unwrap()
}

/// Sets the key store's passphrase to `p`, which makes the store.
async fn make_key_store(client: &mut Client) {
    let set = "/api/v1/key-store/passphrase";
    client.post(set, json!({ "new": "p" })).await.ok::<Value>();
}

/// Asks for a folder. If it can be made, it is unlinked again.
async fn try_folder(client: &mut Client, ask: Value) -> Option<ErrorCode> {
    let got = client.post("/api/v1/folders", ask).await;
    if got.status != 200 {
        let code = got.error().code;
        // Nothing is asked about a place that is refused.
        return (code != ErrorCode::ConfirmNeeded).then_some(code);
    }
    let added: Value = got.ok();
    let unlink = format!("/api/v1/folders/{}/unlink", added["ref"]);
    let error = client.post(&unlink, json!({})).await.error();
    let confirm = json!({ "confirm": error.details.confirm });
    client.post(&unlink, confirm).await.ok::<Value>();
    None
}

struct Tab {
    at: SocketAddr,
    session: Session,
}

impl Tab {
    async fn client(&self) -> Client {
        Client::browser(self.at, Some(self.session.token.clone())).await
    }

    async fn is_live(&self) -> bool {
        let Ok(stream) = TcpStream::connect(self.at).await else {
            return false;
        };
        let mut client = Client::new(stream, Some(self.session.token.clone()), Some(self.at));
        let ask = json!({ "session": self.session.session, "challenge": challenge(1) });
        client.token = None;
        client.post("/api/v1/session/proof", ask).await.status == 200
    }
}

fn challenge(byte: u8) -> Secret {
    Secret::from_bytes(&[byte; 32])
}

/// One connection, spoken to in plain bytes.
struct Client {
    stream: Box<dyn Socket>,
    token: Option<Secret>,
    /// For a browser: where it believes it is.
    at: Option<SocketAddr>,
    read: Vec<u8>,
}

#[derive(Debug)]
struct Got {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Got {
    #[track_caller]
    fn ok<T: DeserializeOwned>(&self) -> T {
        assert_eq!(self.status, 200, "{}", String::from_utf8_lossy(&self.body));
        serde_json::from_slice(&self.body).unwrap()
    }

    #[track_caller]
    fn error(&self) -> ApiError {
        assert_ne!(self.status, 200, "{self:?}");
        serde_json::from_slice(&self.body).unwrap()
    }

    #[track_caller]
    fn is(&self, status: u16, code: ErrorCode) {
        assert_eq!((self.status, self.error().code), (status, code));
    }

    fn header(&self, name: &str) -> Vec<&str> {
        self.head
            .lines()
            .filter_map(|line| line.split_once(": "))
            .filter(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
            .collect()
    }
}

impl Client {
    fn new(stream: impl Socket + 'static, token: Option<Secret>, at: Option<SocketAddr>) -> Self {
        Self {
            stream: Box::new(stream),
            token,
            at,
            read: Vec::new(),
        }
    }

    async fn browser(at: SocketAddr, token: Option<Secret>) -> Self {
        Self::new(TcpStream::connect(at).await.unwrap(), token, Some(at))
    }

    async fn get(&mut self, path: &str) -> Got {
        self.ask("GET", path, None).await
    }

    async fn post(&mut self, path: &str, body: Value) -> Got {
        self.ask("POST", path, Some(body)).await
    }

    async fn ask(&mut self, method: &str, path: &str, body: Option<Value>) -> Got {
        let mut headers = vec![("host", self.at.map_or("x".into(), |at| at.to_string()))];
        if let Some(at) = self.at {
            headers.push(("origin", format!("http://{at}")));
            headers.push(("sec-fetch-site", "same-origin".into()));
        }
        self.ask_with(method, path, &headers, body).await
    }

    async fn ask_with(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: Option<Value>,
    ) -> Got {
        let mut text = format!("{method} {path} HTTP/1.1\r\n");
        for (name, value) in headers {
            text += &format!("{name}: {value}\r\n");
        }
        if let Some(token) = &self.token {
            text += &format!("authorization: Bearer {}\r\n", token.expose());
        }
        let body = body.map(|body| body.to_string()).unwrap_or_default();
        if !body.is_empty() {
            text += &format!(
                "content-type: application/json\r\ncontent-length: {}\r\n",
                body.len()
            );
        }
        self.send(&format!("{text}\r\n{body}")).await;
        self.answer(method == "HEAD").await
    }

    async fn send(&mut self, text: &str) {
        self.stream.write_all(text.as_bytes()).await.unwrap();
    }

    /// Reads up to and past `end`; what came before the connection's end when
    /// it comes first.
    async fn until(&mut self, end: &[u8]) -> Option<Vec<u8>> {
        loop {
            if let Some(at) = self.read.windows(end.len()).position(|w| w == end) {
                let rest = self.read.split_off(at + end.len());
                return Some(std::mem::replace(&mut self.read, rest));
            }
            if self.stream.read_buf(&mut self.read).await.unwrap_or(0) == 0 {
                return None;
            }
        }
    }

    async fn head(&mut self) -> Got {
        let head = self.until(b"\r\n\r\n").await.expect("an answer");
        let head = String::from_utf8(head).unwrap();
        Got {
            status: head[9..12].parse().unwrap(),
            head,
            body: Vec::new(),
        }
    }

    async fn answer(&mut self, no_body: bool) -> Got {
        let mut got = self.head().await;
        let len = got
            .header("content-length")
            .first()
            .map(|len| len.parse().unwrap());
        let len: usize = if no_body { 0 } else { len.unwrap() };
        while self.read.len() < len {
            assert_ne!(self.stream.read_buf(&mut self.read).await.unwrap(), 0);
        }
        let rest = self.read.split_off(len);
        got.body = std::mem::replace(&mut self.read, rest);
        got
    }

    /// Opens an event stream.
    async fn stream(&mut self, query: &str) -> Got {
        let mut text = format!("GET /api/v1/events{query} HTTP/1.1\r\n");
        text += &format!(
            "host: {}\r\n",
            self.at.map_or("x".into(), |at| at.to_string())
        );
        let token = self.token.as_ref().unwrap();
        text += &format!("authorization: Bearer {}\r\n\r\n", token.expose());
        self.send(&text).await;
        self.head().await
    }

    /// The next event; `None` at the stream's end.
    async fn event(&mut self) -> Option<Event> {
        loop {
            let line = self.until(b"\r\n").await?;
            if line == b"0\r\n" {
                // The empty line that ends the last chunk.
                self.until(b"\r\n").await?;
                return None;
            }
            if line.starts_with(b"{") {
                return Some(serde_json::from_slice(&line).unwrap());
            }
        }
    }

    /// Whether the server has closed the connection, after nothing more.
    async fn is_closed(&mut self) -> bool {
        self.read.is_empty() && matches!(self.stream.read_buf(&mut self.read).await, Ok(0) | Err(_))
    }
}

fn changed(what: Changed, folder: Option<u64>) -> Option<Event> {
    Some(Event::Changed {
        what,
        r#ref: folder.and_then(FolderRef::new),
    })
}

/// A path of the route, with something in each varying part.
fn a_path(route: &Route) -> String {
    let parts = route.pattern.matches('{').count();
    route.path(&["1", "retry"][..parts]).unwrap()
}

/// A body that fits no route: enough for whatever comes before it is read.
fn a_body(route: &Route) -> Option<Value> {
    route.request.map(|_| json!({}))
}

#[tokio::test]
async fn every_route_of_the_table_is_answered() {
    for route in ROUTES.iter().filter(|route| !route.stream) {
        for browser in [false, true] {
            // A service for each: some of them end it.
            let rig = Rig::new();
            let mut client = if browser {
                rig.page().await.client().await
            } else {
                rig.private().await
            };
            let path = a_path(route);
            let got = client
                .ask(route.method.as_str(), &path, a_body(route))
                .await;
            assert_ne!(got.status, 500, "{} {path}", route.method);
            let listener = if browser {
                Listener::Browser
            } else {
                Listener::Private
            };
            if !route.is_on(listener) {
                got.is(403, ErrorCode::NotAllowedHere);
            }
        }
    }
}

/// Asks with other headers than a page sends; every one has a valid token.
async fn refused_with(tab: &Tab, method: &str, headers: &[(&str, &str)]) {
    let headers: Vec<_> = headers.iter().map(|(n, v)| (*n, (*v).to_owned())).collect();
    let mut client = tab.client().await;
    let body = (method == "POST").then(|| json!({}));
    let path = if method == "GET" {
        "/api/v1/service"
    } else {
        "/api/v1/checks"
    };
    let got = client.ask_with(method, path, &headers, body).await;
    assert_eq!(got.status, 403, "{method} {headers:?}");
    got.is(403, ErrorCode::WrongOrigin);
}

#[tokio::test]
async fn tm_21_host() {
    let rig = Rig::new();
    let tab = rig.page().await;
    let port = tab.at.port();
    let here = tab.at.to_string();
    let origin = format!("http://{here}");
    for host in [
        "rebound.example".to_owned(),
        format!("rebound.example:{port}"),
        format!("localhost:{port}"),
        format!("127.0.0.1:{port}"),
        format!("{}:{}", tab.at.ip(), port ^ 1),
        tab.at.ip().to_string(),
        format!("{here}."),
        String::new(),
    ] {
        refused_with(&tab, "GET", &[("host", &host)]).await;
        refused_with(&tab, "POST", &[("host", &host), ("origin", &origin)]).await;
    }
    refused_with(&tab, "GET", &[]).await;
    refused_with(&tab, "GET", &[("host", &here), ("host", "rebound.example")]).await;
    // An address that names its host itself.
    let mut client = tab.client().await;
    let path = format!("http://rebound.example/{}", "api/v1/service");
    let got = client
        .ask_with("GET", &path, &[("host", here.clone())], None)
        .await;
    got.is(403, ErrorCode::WrongOrigin);
    // The page's own files too.
    let got = client
        .ask_with("GET", "/", &[("host", "localhost".into())], None)
        .await;
    got.is(403, ErrorCode::WrongOrigin);
    let got = client
        .ask_with("GET", "/api/v1/service", &[("host", here)], None)
        .await;
    assert_eq!(got.status, 200);
}

#[tokio::test]
async fn tm_21_origin() {
    let rig = Rig::new();
    let tab = rig.page().await;
    let here = tab.at.to_string();
    let port = tab.at.port();
    for origin in [
        "null".to_owned(),
        "https://site.example".to_owned(),
        format!("http://localhost:{port}"),
        format!("http://127.0.0.1:{port}"),
        format!("http://{}:{}", tab.at.ip(), port ^ 1),
        format!("https://{here}"),
        format!("http://{here}/"),
        String::new(),
    ] {
        for method in ["GET", "POST", "PATCH", "DELETE", "OPTIONS"] {
            refused_with(&tab, method, &[("host", &here), ("origin", &origin)]).await;
        }
    }
    let own = format!("http://{here}");
    refused_with(&tab, "POST", &[("host", &here)]).await;
    refused_with(&tab, "DELETE", &[("host", &here)]).await;
    let both = [
        ("host", here.as_str()),
        ("origin", &own),
        ("origin", "null"),
    ];
    refused_with(&tab, "POST", &both).await;

    // No browser belongs on the private listener.
    let mut client = rig.private().await;
    let headers = [("host", "x".to_owned()), ("origin", own)];
    let got = client
        .ask_with("GET", "/api/v1/service", &headers, None)
        .await;
    got.is(403, ErrorCode::WrongOrigin);
}

#[tokio::test]
async fn tm_21_fetch_site() {
    let rig = Rig::new();
    let tab = rig.page().await;
    let here = tab.at.to_string();
    let own = format!("http://{here}");
    for site in ["cross-site", "same-site", "", "None"] {
        refused_with(&tab, "GET", &[("host", &here), ("sec-fetch-site", site)]).await;
        let headers = [
            ("host", here.as_str()),
            ("origin", &own),
            ("sec-fetch-site", site),
        ];
        refused_with(&tab, "POST", &headers).await;
    }
    let mut client = tab.client().await;
    let headers = [("host", here), ("sec-fetch-site", "none".to_owned())];
    assert_eq!(
        client.ask_with("GET", "/", &headers, None).await.status,
        200
    );
}

#[tokio::test]
async fn options_is_refused() {
    let rig = Rig::new();
    let tab = rig.page().await;
    let mut client = tab.client().await;
    for path in ["/api/v1/service", "/"] {
        let got = client.ask("OPTIONS", path, None).await;
        got.is(405, ErrorCode::WrongMethod);
    }
}

#[tokio::test]
async fn tm_21_token_on_every_route() {
    let rig = Rig::new();
    let tab = rig.page().await;
    let ended = rig.page().await;
    let mut client = ended.client().await;
    assert_eq!(
        client.ask("DELETE", "/api/v1/session", None).await.status,
        200
    );

    let tokens = [
        None,
        Some(Secret::new(String::new())),
        Some(challenge(7)),
        Some(ended.session.token.clone()),
    ];
    for route in ROUTES {
        let path = a_path(route);
        for token in &tokens {
            for browser in [true, false] {
                let exempt = browser
                    && route.is_on(Listener::Browser)
                    && route.credential != Credential::Token;
                if exempt {
                    continue;
                }
                let mut client = if browser {
                    tab.client().await
                } else {
                    rig.private().await
                };
                // The other listener's in place of a session's that ended.
                client.token = match token {
                    Some(token) if *token == ended.session.token && !browser => {
                        Some(tab.session.token.clone())
                    }
                    Some(token) if *token == challenge(7) && browser => Some(rig.token.clone()),
                    token => token.clone(),
                };
                let got = client
                    .ask(route.method.as_str(), &path, a_body(route))
                    .await;
                got.is(401, ErrorCode::SignedOut);
            }
        }
    }
    // What there is no route for tells nothing either.
    let mut client = Client::browser(tab.at, None).await;
    client
        .get("/api/v1/nothing")
        .await
        .is(401, ErrorCode::SignedOut);
    client
        .get("/api/v2/service")
        .await
        .is(401, ErrorCode::SignedOut);
}

#[tokio::test]
async fn tm_21_another_user_is_dropped() {
    let rig = Rig::new();
    let tab = rig.page().await;
    for owner in [me() + 1, UNKNOWN, 0] {
        if owner == me() {
            continue;
        }
        rig.owner.0.store(owner, Ordering::Relaxed);
        let mut stream = TcpStream::connect(tab.at).await.unwrap();
        let _ = stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
        let mut read = Vec::new();
        let _ = stream.read_to_end(&mut read).await;
        assert_eq!(read, b"", "owner {owner}");
    }
    rig.owner.0.store(me(), Ordering::Relaxed);
    assert!(tab.is_live().await);
}

/// `/proc/net/tcp` as this machine's kernel would print it.
fn table(rows: &[(&str, &str, &str, u32)]) -> String {
    let mut table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n".to_owned();
    let address = |text: &str| {
        let (v6, text) = text
            .strip_prefix('+')
            .map_or((false, text), |text| (true, text));
        let at: SocketAddr = text.parse().unwrap();
        let SocketAddr::V4(at) = at else {
            panic!("an IPv4 address")
        };
        let word = |bytes| format!("{:08X}", u32::from_ne_bytes(bytes));
        let start = if v6 {
            "0".repeat(16) + &word([0, 0, 255, 255])
        } else {
            String::new()
        };
        format!("{start}{}:{:04X}", word(at.ip().octets()), at.port())
    };
    for (n, (local, remote, state, uid)) in rows.iter().enumerate() {
        table += &format!(
            "{n:4}: {} {} {state} 00000000:00000000 00:00000000 00000000 {uid:5}        0 4242 1 0 20 4 30 10 -1\n",
            address(local),
            address(remote),
        );
    }
    table
}

#[test]
fn tm_21_another_user_is_dropped_by_the_clients_own_row() {
    let (client, listener) = ("127.0.0.1:40000", "127.9.8.7:5000");
    let look = |rows: &[(&str, &str, &str, u32)]| {
        find(
            table(rows).as_bytes(),
            client.parse().unwrap(),
            listener.parse().unwrap(),
        )
    };
    let theirs = (client, listener, "01", 1001);
    let ours = (listener, client, "01", 1000);
    assert_eq!(look(&[theirs, ours]), Found::Owner(1001));
    assert_eq!(look(&[ours, theirs]), Found::Owner(1001));
    assert_eq!(look(&[ours]), Found::Nothing);
    assert_eq!(look(&[]), Found::Nothing);
    for state in ["06", "04", "08", "02", "0A", "07"] {
        assert_eq!(look(&[(client, listener, state, 0)]), Found::NotEstablished);
    }
    // An IPv6 socket that talks IPv4.
    let mapped = [("+127.0.0.1:40000", "+127.9.8.7:5000", "01", 1002)];
    assert_eq!(look(&mapped), Found::Owner(1002));
    // Others that share a port or an address.
    let near = [
        ("127.0.0.1:40001", listener, "01", 1),
        ("127.0.0.2:40000", listener, "01", 2),
        (client, "127.9.8.7:5001", "01", 3),
        (client, "127.9.8.6:5000", "01", 4),
    ];
    assert_eq!(look(&near), Found::Nothing);
}

#[tokio::test]
async fn the_systems_table_shows_who_connected() {
    let lookup = super::system_owners().expect("Linux has one");
    let listener = tokio::net::TcpListener::bind("127.8.7.6:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let client = TcpStream::connect(at).await.unwrap();
    let (_server, from) = listener.accept().await.unwrap();
    assert_eq!(lookup.owner(from, at), Some(me()));
    drop(client);
    assert_eq!(lookup.owner(from, at), None);
}

#[tokio::test]
async fn tm_21_code_works_once_and_expires() {
    let rig = Rig::new();
    let code = rig.code().await;
    let at: SocketAddr = format!("{}:{}", code.address, code.port).parse().unwrap();
    let sign_in = async |code: &Secret| {
        let mut client = Client::browser(at, None).await;
        client
            .post("/api/v1/session", json!({ "code": code }))
            .await
    };
    assert_eq!(sign_in(&challenge(9)).await.status, 401);
    assert_eq!(sign_in(&code.code).await.status, 200);
    sign_in(&code.code).await.is(401, ErrorCode::SignedOut);

    let code = rig.code().await;
    rig.clock.advance(SIGN_IN_CODE_LIFE);
    sign_in(&code.code).await.is(401, ErrorCode::SignedOut);
    let code = rig.code().await;
    rig.clock
        .advance(SIGN_IN_CODE_LIFE - Duration::from_millis(1));
    assert_eq!(sign_in(&code.code).await.status, 200);

    // One more than there may be, and none is lost to it.
    let codes = [
        rig.code().await,
        rig.code().await,
        rig.code().await,
        rig.code().await,
    ];
    let mut client = rig.private().await;
    let got = client.post("/api/v1/sign-in-codes", json!({})).await;
    got.is(429, ErrorCode::TooMany);
    assert_eq!(sign_in(&codes[0].code).await.status, 200);

    // A token beside the code is refused, and does not spend it.
    let mut client = Client::browser(at, Some(challenge(1))).await;
    let ask = json!({ "code": codes[1].code });
    client
        .post("/api/v1/session", ask)
        .await
        .is(400, ErrorCode::BadRequest);
    assert_eq!(sign_in(&codes[1].code).await.status, 200);
}

#[tokio::test]
async fn tm_21_sessions_end() {
    let rig = Rig::new();
    // Something to keep the listener open throughout.
    let mut keeper = rig.page().await.client().await;
    keeper.stream("").await;

    let tab = rig.page().await;
    tab.client()
        .await
        .get("/api/v1/service")
        .await
        .ok::<Value>();
    rig.clock.advance(SESSION_IDLE - Duration::from_secs(1));
    // Asking for a proof is no use of it.
    assert!(tab.is_live().await);
    rig.clock.advance(Duration::from_secs(1));
    assert!(!tab.is_live().await, "idle");

    // Sleep is not idle time, but counts towards the greatest age.
    let tab = rig.page().await;
    rig.clock.suspend(SESSION_LIFE - Duration::from_secs(1));
    assert!(tab.is_live().await);
    rig.clock.suspend(Duration::from_secs(1));
    assert!(!tab.is_live().await, "age");

    let tab = rig.page().await;
    let other = rig.page().await;
    let mut client = tab.client().await;
    assert_eq!(
        client.ask("DELETE", "/api/v1/session", None).await.status,
        200
    );
    assert!(!tab.is_live().await, "sign-out");
    assert!(other.is_live().await);
    let mut client = rig.private().await;
    assert_eq!(
        client.ask("DELETE", "/api/v1/sessions", None).await.status,
        200
    );
    assert!(!other.is_live().await, "every sign-out");
}

#[tokio::test]
async fn tm_21_sessions_end_when_there_is_one_too_many() {
    let rig = Rig::new();
    let first = rig.page().await;
    // An open stream is a use of it.
    let mut stream = first.client().await;
    stream.stream("").await;
    let tabs = [rig.page().await, rig.page().await, rig.page().await];
    tabs[0]
        .client()
        .await
        .get("/api/v1/service")
        .await
        .ok::<Value>();
    let _more = rig.page().await;
    assert!(first.is_live().await);
    assert!(tabs[0].is_live().await);
    assert!(!tabs[1].is_live().await, "used least recently");
    assert!(tabs[2].is_live().await);
}

#[tokio::test]
async fn an_open_stream_keeps_a_session_from_being_idle() {
    let rig = Rig::new();
    let tab = rig.page().await;
    let mut stream = tab.client().await;
    stream.stream("").await;
    assert_eq!(stream.event().await, Some(Event::Open { proof: None }));
    rig.clock.advance(SESSION_IDLE * 2);
    assert_eq!(stream.event().await, Some(Event::Alive));
    assert!(tab.is_live().await);
    // From its end on, the hour counts again.
    drop(stream);
    rig.clock.until_waited_for(SESSION_IDLE).await;
    rig.clock.advance(SESSION_IDLE);
    assert!(!tab.is_live().await);
}

#[tokio::test]
async fn tm_21_sessions_end_when_the_service_stops() {
    let mut rig = Rig::new();
    let tab = rig.page().await;
    let mut stream = tab.client().await;
    stream.stream("").await;
    stream.event().await;
    let mut private = rig.private().await;
    private.stream("").await;
    private.event().await;
    // Taken while the port is still the service's own: whoever listens there
    // next comes after the streams' end.
    let at = tab.at;
    let watch = tokio::spawn(async move {
        let ended = stream.event().await;
        (ended, stream.is_closed().await)
    });
    rig.stop().await;
    assert_eq!(watch.await.unwrap(), (None, true));
    assert_eq!(private.event().await, None);
    assert!(TcpStream::connect(at).await.is_err());
    assert!(!socket_path(&rig.dir.0).exists());
    assert!(!token_path(&rig.dir.0).exists());
}

#[tokio::test]
async fn tm_21_listener_closes_with_the_last_session() {
    let rig = Rig::new();
    let code = rig.code().await;
    let at: SocketAddr = format!("{}:{}", code.address, code.port).parse().unwrap();
    let is_open = async || TcpStream::connect(at).await.is_ok();
    assert!(is_open().await);
    // An idle connection, which the closing ends.
    let mut idle = TcpStream::connect(at).await.unwrap();
    rig.clock.until_waited_for(SIGN_IN_CODE_LIFE).await;
    rig.clock.advance(SIGN_IN_CODE_LIFE);
    let _ = idle.read_to_end(&mut Vec::new()).await;
    assert!(!is_open().await, "the last code expired");

    let tab = rig.page().await;
    let mut other = tab.client().await;
    other.get("/").await;
    let mut client = tab.client().await;
    // The sign-out itself is answered.
    assert_eq!(
        client.ask("DELETE", "/api/v1/session", None).await.status,
        200
    );
    assert!(client.is_closed().await);
    assert!(other.is_closed().await);
    assert!(TcpStream::connect(tab.at).await.is_err());
}

#[tokio::test]
async fn a_closed_listener_takes_no_connection_while_a_request_finishes() {
    let rig = Rig::new();
    let tab = rig.page().await;
    let mut slow = tab.client().await;
    let (at, token) = (tab.at, tab.session.token.expose());
    slow.send(&format!(
        "POST /api/v1/checks HTTP/1.1\r\nhost: {at}\r\norigin: http://{at}\r\n\
         authorization: Bearer {token}\r\ncontent-type: application/json\r\n\
         content-length: 2\r\nexpect: 100-continue\r\n\r\n"
    ))
    .await;
    assert_eq!(slow.head().await.status, 100);

    let mut client = tab.client().await;
    let got = client.ask("DELETE", "/api/v1/session", None).await;
    assert_eq!(got.status, 200);
    // Told to end, as every connection is once the port is given up.
    assert!(client.is_closed().await);
    assert!(TcpStream::connect(at).await.is_err());

    slow.send("{}").await;
    assert_eq!(slow.answer(false).await.status, 200);
}

#[tokio::test]
async fn tm_21_sessions_end_their_streams() {
    let rig = Rig::new();
    // Keeps the listener open, whose closing would end the streams too.
    let mut keeper = rig.page().await.client().await;
    keeper.stream("").await;
    keeper.event().await;

    let tab = rig.page().await;
    let mut stream = tab.client().await;
    stream.stream("").await;
    assert_eq!(stream.event().await, Some(Event::Open { proof: None }));
    let mut client = tab.client().await;
    let got = client.ask("DELETE", "/api/v1/session", None).await;
    assert_eq!(got.status, 200);
    assert_eq!(stream.event().await, None);
    rig.changes.mark(Changed::Issues, None);
    assert_eq!(keeper.event().await, changed(Changed::Issues, None));
}

#[tokio::test]
async fn tm_21_each_opening_has_a_new_address() {
    let rig = Rig::new();
    let mut seen = BTreeSet::new();
    for _ in 0..8 {
        let tab = rig.page().await;
        assert!(seen.insert(tab.at.ip()), "{} again", tab.at.ip());
        let std::net::IpAddr::V4(ip) = tab.at.ip() else {
            panic!("IPv4")
        };
        let [first, rest @ ..] = ip.octets();
        assert_eq!(first, 127);
        assert!(rest.iter().all(|byte| (1..=254).contains(byte)));
        // While it is open, it stays where it is.
        assert_eq!(rig.page().await.at, tab.at);
        let mut client = rig.private().await;
        let mut waiting = TcpStream::connect(tab.at).await.unwrap();
        client.ask("DELETE", "/api/v1/sessions", None).await;
        let _ = waiting.read_to_end(&mut Vec::new()).await;
    }
}

#[tokio::test]
async fn tm_21_proof() {
    let rig = Rig::new();
    let tab = rig.page().await;
    let key = tab.session.proof_key.to_bytes().unwrap();
    let ask = |session: &str, byte| json!({ "session": session, "challenge": challenge(byte) });
    let mut client = Client::browser(tab.at, None).await;
    let path = "/api/v1/session/proof";
    let one: SessionProof = client.post(path, ask(&tab.session.session, 1)).await.ok();
    assert_eq!(one.proof, session_proof(&key, &[1; 32]));
    // Another challenge has another proof, so one seen before is no use.
    let two: SessionProof = client.post(path, ask(&tab.session.session, 2)).await.ok();
    assert_ne!(one.proof, two.proof);
    assert_eq!(two.proof, session_proof(&key, &[2; 32]));

    client
        .post(path, ask("unknown", 1))
        .await
        .is(401, ErrorCode::SignedOut);
    let short = json!({ "session": tab.session.session, "challenge": "AAAA" });
    client
        .post(path, short)
        .await
        .is(400, ErrorCode::BadRequest);
    let mut with_token = tab.client().await;
    let got = with_token.post(path, ask(&tab.session.session, 1)).await;
    got.is(400, ErrorCode::BadRequest);

    // The stream's first line carries the proof for its own challenge.
    let mut stream = tab.client().await;
    stream
        .stream(&format!("?challenge={}", challenge(3).expose()))
        .await;
    let proof = Some(session_proof(&key, &[3; 32]));
    assert_eq!(stream.event().await, Some(Event::Open { proof }));

    let keeper = rig.page().await;
    with_token = tab.client().await;
    with_token.ask("DELETE", "/api/v1/session", None).await;
    client
        .post(path, ask(&tab.session.session, 1))
        .await
        .is(401, ErrorCode::SignedOut);
    drop(keeper);
}

#[tokio::test]
async fn a_second_stream_replaces_the_sessions_first() {
    let rig = Rig::new();
    let tab = rig.page().await;
    let other = rig.page().await;
    let mut others = other.client().await;
    others.stream("").await;
    others.event().await;
    let mut first = tab.client().await;
    first.stream("").await;
    first.event().await;
    let mut second = tab.client().await;
    second.stream("").await;
    second.event().await;
    assert_eq!(first.event().await, Some(Event::Replaced));
    assert_eq!(first.event().await, None);
    assert!(first.is_closed().await);
    rig.changes.mark(Changed::Issues, None);
    assert_eq!(second.event().await, changed(Changed::Issues, None));
    assert_eq!(others.event().await, changed(Changed::Issues, None));
}

#[tokio::test]
async fn events_keep_one_mark_for_each_thing_and_a_pace() {
    let rig = Rig::new();
    let mut client = rig.private().await;
    let got = client.stream("").await;
    assert_eq!(got.header("content-type"), ["application/x-ndjson"]);
    assert_eq!(client.event().await, Some(Event::Open { proof: None }));
    let folder = |n| FolderRef::new(n);
    rig.changes.mark(Changed::Folder, folder(1));
    assert_eq!(client.event().await, changed(Changed::Folder, Some(1)));
    // Again and again within the quarter second: once after it.
    for _ in 0..100 {
        rig.changes.mark(Changed::Folder, folder(1));
    }
    // Something else need not wait.
    rig.changes.mark(Changed::Folder, folder(2));
    assert_eq!(client.event().await, changed(Changed::Folder, Some(2)));
    let gap = Duration::from_millis(250);
    rig.clock.until_waited_for(gap).await;
    rig.clock.advance(gap);
    assert_eq!(client.event().await, changed(Changed::Folder, Some(1)));
    rig.clock.until_waited_for(ALIVE_INTERVAL - gap).await;
    rig.clock.advance(ALIVE_INTERVAL - gap);
    assert_eq!(client.event().await, Some(Event::Alive));
    rig.clock.until_waited_for(ALIVE_INTERVAL).await;
}

/// What a stream says next, in order. Each kind of event waits its turn, so
/// the clock goes on first.
async fn told(rig: &Rig, stream: &mut Client, expected: &[(Changed, Option<u64>)]) {
    for (what, folder) in expected {
        assert_eq!(stream.event().await, changed(*what, *folder));
    }
    rig.clock.advance(Duration::from_millis(250));
}

#[tokio::test]
async fn every_change_of_the_service_is_told() {
    let dir = TestDir::new();
    let first = registry(&dir.0, &Changes::new());
    let record = Record {
        path: dir.0.join("home/Photos"),
        folder_id: "id".to_owned(),
        tier: Tier::Read,
        addresses: Vec::new(),
        full_control_seen: None,
        book: FolderBook::new(Some("Photos"), None, &HAS).unwrap(),
        own: None,
    };
    first.insert(FolderRef::new(77).unwrap(), record).unwrap();
    drop(first);
    let rig = Rig::real_in(dir);
    let mut stream = rig.private().await;
    stream.stream("").await;
    stream.event().await;
    let mut client = rig.private().await;
    let one = Some(77);

    answer_setup(&mut client).await;
    let settings = [
        (Changed::Settings, None),
        (Changed::Service, None),
        (Changed::Folder, one),
    ];
    told(&rig, &mut stream, &settings).await;
    let change = json!({
        "revision": 1,
        "name": "Pictures",
        "switches": [{ "id": "lan-discovery", "state": "off" }],
    });
    let got = client
        .ask("PATCH", "/api/v1/folders/77", Some(change))
        .await;
    got.ok::<Value>();
    let renamed = [(Changed::Folder, one), (Changed::Folders, None)];
    told(&rig, &mut stream, &renamed).await;
    for route in ["pause", "resume"] {
        let path = format!("/api/v1/folders/77/{route}");
        client.post(&path, json!({})).await.ok::<Value>();
        told(&rig, &mut stream, &[(Changed::Folder, one)]).await;
    }
    let all = "/api/v1/settings/lan-discovery/apply-to-folders";
    confirmed(&mut client, all, json!({})).await;
    told(&rig, &mut stream, &[(Changed::Folder, one)]).await;
    confirmed(&mut client, "/api/v1/folders/77/unlink", json!({})).await;
    told(&rig, &mut stream, &[(Changed::Folders, None)]).await;
}

/// Asks, and asks again with the value that confirms it.
async fn confirmed(client: &mut Client, path: &str, mut body: Value) {
    let error = client.post(path, body.clone()).await.error();
    assert_eq!(error.code, ErrorCode::ConfirmNeeded);
    body["confirm"] = json!(error.details.confirm);
    client.post(path, body).await.ok::<Value>();
}

#[tokio::test]
async fn every_change_of_the_stand_in_is_told() {
    let rig = Rig::new();
    let mut stream = rig.private().await;
    stream.stream("").await;
    stream.event().await;
    let mut client = rig.private().await;
    let folders = [1_822, 4_201, 5_518, 6_640, 7_304, 9_055];
    let of_each = |first: &[Changed]| -> Vec<_> {
        let first = first.iter().map(|what| (*what, None));
        first
            .chain(folders.map(|folder| (Changed::Folder, Some(folder))))
            .collect()
    };

    let settings: Value = client.get("/api/v1/settings").await.ok();
    let change = json!({ "revision": settings["revision"], "advanced": true });
    let got = client.ask("PATCH", "/api/v1/settings", Some(change)).await;
    got.ok::<Value>();
    let settings = of_each(&[Changed::Settings, Changed::Service]);
    told(&rig, &mut stream, &settings).await;
    let new = json!({ "new": "p" });
    let got = client.post("/api/v1/key-store/passphrase", new).await;
    got.ok::<Value>();
    told(&rig, &mut stream, &[(Changed::Service, None)]).await;
    let pass = json!({ "passphrase": "p" });
    let got = client.post("/api/v1/key-store/unlock", pass).await;
    got.ok::<Value>();
    told(&rig, &mut stream, &of_each(&[Changed::Service])).await;
    let got = client.post("/api/v1/folders/4201/pause", json!({})).await;
    got.ok::<Value>();
    told(&rig, &mut stream, &[(Changed::Folder, Some(4_201))]).await;
    let new = json!({ "path": "/home/robin/New", "create": true });
    client.post("/api/v1/folders", new).await.ok::<Value>();
    told(&rig, &mut stream, &[(Changed::Folders, None)]).await;
    let change = json!({ "change": 2 });
    confirmed(&mut client, "/api/v1/issues/2/actions/delete-kept", change).await;
    let deleted = [(Changed::Issues, None), (Changed::Folder, Some(1_822))];
    told(&rig, &mut stream, &deleted).await;
    confirmed(&mut client, "/api/v1/folders/9055/unlink", json!({})).await;
    let unlinked = [(Changed::Folders, None), (Changed::Issues, None)];
    told(&rig, &mut stream, &unlinked).await;
}

#[tokio::test]
async fn a_replaced_stream_nobody_reads_ends() {
    let rig = Rig::new();
    let app = rig.server.as_ref().unwrap().app.clone();
    let open = app.changes.open(&rig.clock, Listener::Browser).unwrap();
    open.stream.end(End::Replaced);
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    // The place for the last line is taken by one that nobody reads.
    sender.try_send("unread".into()).unwrap();
    let feeding = tokio::spawn(feed(app, open, Bearer::Nobody, sender));
    rig.clock.until_waited_for(LAST_WORDS).await;
    rig.clock.advance(LAST_WORDS);
    feeding.await.unwrap();
    assert_eq!(receiver.recv().await.unwrap(), "unread");
    assert!(receiver.recv().await.is_none());
}

#[tokio::test]
async fn the_private_listener_has_so_many_streams() {
    let rig = Rig::new();
    let mut streams = Vec::new();
    for _ in 0..MAX_PRIVATE_STREAMS {
        let mut client = rig.private().await;
        assert_eq!(client.stream("").await.status, 200);
        streams.push(client);
    }
    let mut client = rig.private().await;
    client
        .get("/api/v1/events")
        .await
        .is(429, ErrorCode::TooMany);
    // A browser's has its own place.
    assert_eq!(rig.page().await.client().await.stream("").await.status, 200);
}

#[test]
fn tm_21_run_directory() {
    let dir = TestDir::new();
    let run = dir.0.join("run");
    let set = |mode| std::fs::set_permissions(&run, PermissionsExt::from_mode(mode)).unwrap();
    let mode = |path: &PathBuf| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

    let missing = check_run_dir(&dir.0);
    assert!(matches!(missing, Err(ServeError::Io(e)) if e.kind() == ErrorKind::NotFound));
    let open = RunDir::open(&dir.0).unwrap();
    check_run_dir(&dir.0).unwrap();
    assert_eq!(mode(&run), 0o700);
    open.write_token(&challenge(5)).unwrap();
    let token = token_path(&dir.0);
    assert_eq!(
        std::fs::read_to_string(&token).unwrap(),
        challenge(5).expose()
    );
    assert_eq!(mode(&token), 0o600);
    // A second service stops.
    assert!(matches!(
        RunDir::open(&dir.0),
        Err(ServeError::AlreadyRunning)
    ));
    drop(open);

    for loose in [0o710, 0o701, 0o770, 0o705, 0o704, 0o720] {
        set(loose);
        assert!(
            matches!(RunDir::open(&dir.0), Err(ServeError::Exposed(_))),
            "{loose:o}"
        );
        assert!(
            matches!(check_run_dir(&dir.0), Err(ServeError::Exposed(_))),
            "{loose:o}"
        );
    }
    set(0o700);
    drop(RunDir::open(&dir.0).unwrap());

    std::fs::remove_dir_all(&run).unwrap();
    let elsewhere = dir.0.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, PermissionsExt::from_mode(0o700)).unwrap();
    symlink(&elsewhere, &run).unwrap();
    assert!(matches!(
        RunDir::open(&dir.0),
        Err(ServeError::NotADirectory(_))
    ));
    assert!(matches!(
        check_run_dir(&dir.0),
        Err(ServeError::NotADirectory(_))
    ));
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);

    let long = dir.0.join("d".repeat(100));
    assert!(matches!(
        RunDir::open(&long),
        Err(ServeError::PathTooLong(_))
    ));
    // Root's own directory, for whoever is not root.
    if me() != 0 {
        assert!(matches!(
            RunDir::open(std::path::Path::new("/usr")),
            Err(ServeError::NotOwned(at)) if at == std::path::Path::new("/usr")
        ));
    }
}

#[test]
fn tm_21_missing_data_directory() {
    let dir = TestDir::new();
    let above = dir.0.join("above");
    std::fs::create_dir(&above).unwrap();
    let set = |mode| std::fs::set_permissions(&above, PermissionsExt::from_mode(mode)).unwrap();
    let mode = |path: &PathBuf| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    let missing = above.join("share");
    let data = missing.join("data");

    // Regression: it was made before anything looked at the one above.
    // Others could rename what is made here: nothing is, and the directory
    // at fault is the one named.
    for loose in [0o777, 0o770, 0o702] {
        set(loose);
        let refused = RunDir::open(&data);
        assert!(
            matches!(&refused, Err(ServeError::ExposedAbove(at)) if *at == above),
            "{loose:o}: {refused:?}"
        );
        assert!(!missing.exists(), "{loose:o}");
    }
    // Sticky, as /tmp is, they could not.
    set(0o1777);
    drop(RunDir::open(&data).unwrap());
    assert_eq!((mode(&missing), mode(&data)), (0o700, 0o700));

    // The data directory itself may not be open to them, sticky or not.
    set(0o700);
    std::fs::set_permissions(&data, PermissionsExt::from_mode(0o1777)).unwrap();
    let refused = RunDir::open(&data);
    assert!(
        matches!(&refused, Err(ServeError::Exposed(at)) if *at == data),
        "{refused:?}"
    );

    // Something else in the way is named and left alone, with a slash after
    // it too.
    let link = above.join("link");
    symlink(above.join("nowhere"), &link).unwrap();
    let file = above.join("file");
    std::fs::write(&file, "kept").unwrap();
    for other in [&link, &file] {
        for path in [other.clone(), other.join(""), other.join("a/data")] {
            let refused = RunDir::open(&path);
            assert!(
                matches!(&refused, Err(ServeError::NotADirectory(at)) if at == other),
                "{path:?}: {refused:?}"
            );
        }
    }
    assert!(!above.join("nowhere").exists());
    assert_eq!(std::fs::read(&file).unwrap(), b"kept");

    // Any other failure names the directory too. Root is refused nothing.
    if me() != 0 {
        set(0o500);
        let refused = RunDir::open(&above.join("new/data"));
        let why = refused.unwrap_err().to_string();
        assert!(
            why.contains(&format!("{}: ", above.join("new").display())),
            "{why}"
        );
        set(0o700);
    }
}

#[test]
fn a_restart_leaves_the_token_and_a_stop_leaves_nothing() {
    let dir = TestDir::new();
    let token = Secret::from_bytes(&[1; 32]);
    for restarts in [true, false] {
        // Which also shows that the one before gave up the lock.
        let run = RunDir::open(&dir.0).unwrap();
        run.write_token(&token).unwrap();
        let _socket = run.listen().unwrap();
        if restarts {
            run.hand_over();
        } else {
            drop(run);
        }
        assert_eq!(token_path(&dir.0).exists(), restarts);
        assert!(!socket_path(&dir.0).exists());
    }
}

#[tokio::test]
async fn a_socket_left_by_a_crash_is_replaced() {
    let dir = TestDir::new();
    let run = RunDir::open(&dir.0).unwrap();
    let left = run.listen().unwrap();
    drop(left);
    assert!(socket_path(&dir.0).exists());
    let _again = run.listen().unwrap();
    UnixStream::connect(socket_path(&dir.0)).await.unwrap();
}

#[track_caller]
fn has_every_header(got: &Got) {
    for (name, value) in HEADERS {
        assert_eq!(got.header(name), [value], "{name} in {}", got.head);
    }
    let head = got.head.to_ascii_lowercase();
    assert!(!head.contains("access-control-"), "{head}");
    assert!(!head.contains("set-cookie"), "{head}");
}

#[tokio::test]
async fn tm_21_headers() {
    let rig = Rig::new();
    let tab = rig.page().await;
    let policy = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; \
        img-src 'self'; connect-src 'self'; worker-src 'none'; base-uri 'none'; \
        form-action 'none'; frame-ancestors 'none'";
    let mut client = tab.client().await;
    let got = client.get("/").await;
    assert_eq!(got.header("content-security-policy"), [policy]);
    assert_eq!(got.body, b"<p>page");
    has_every_header(&got);
    for (method, path, status) in [
        ("GET", "/assets/ui.js", 200),
        ("GET", "/api/v1/service", 200),
        ("GET", "/api/v1/openapi.json", 200),
        ("GET", "/app", 404),
        ("GET", "/assets/", 404),
        ("GET", "/api/v1/nothing", 404),
        ("GET", "/api/v1/checks", 405),
        ("HEAD", "/", 405),
        ("OPTIONS", "/api/v1/service", 405),
        ("BREW", "/", 405),
    ] {
        let got = client.ask(method, path, None).await;
        assert_eq!(got.status, status, "{method} {path}");
        has_every_header(&got);
    }
    client.token = None;
    has_every_header(&client.get("/api/v1/service").await);
    client.token = Some(tab.session.token.clone());
    has_every_header(&client.stream("").await);

    // Those hyper answers by itself.
    let here = format!("host: {}\r\n", tab.at);
    let long = "a".repeat(MAX_HEADERS);
    for (request, status, code) in [
        ("nonsense\r\n\r\n".to_owned(), 400, ErrorCode::BadRequest),
        (
            format!("GET / HTTP/9.9\r\n{here}\r\n"),
            400,
            ErrorCode::BadRequest,
        ),
        (
            format!("GET / HTTP/1.1\r\nbad name: x\r\n{here}\r\n"),
            400,
            ErrorCode::BadRequest,
        ),
        (
            format!("GET / HTTP/1.1\r\n{here}x: {long}\r\n\r\n"),
            431,
            ErrorCode::TooLarge,
        ),
        (
            format!("GET / HTTP/1.1\r\n{here}{}\r\n", "x: y\r\n".repeat(200)),
            431,
            ErrorCode::TooLarge,
        ),
    ] {
        // Alone, and after an answer of the service's own on one connection.
        for before in [false, true] {
            let mut client = tab.client().await;
            if before {
                assert_eq!(client.get("/").await.status, 200);
            }
            client.send(&request).await;
            let got = client.answer(false).await;
            has_every_header(&got);
            got.is(status, code);
            assert!(client.is_closed().await);
        }
    }
    // Both in one piece, so that one write may hold the two answers.
    let mut client = tab.client().await;
    client
        .send(&format!("GET / HTTP/1.1\r\n{here}\r\nnonsense\r\n\r\n"))
        .await;
    let got = client.answer(false).await;
    assert_eq!(
        (got.status, got.body.as_slice()),
        (200, b"<p>page".as_slice())
    );
    let got = client.answer(false).await;
    has_every_header(&got);
    got.is(400, ErrorCode::BadRequest);
}

#[tokio::test]
async fn a_client_that_waits_for_continue_gets_it() {
    let rig = Rig::new();
    let mut client = rig.private().await;
    let token = rig.token.expose();
    client
        .send(&format!(
            "POST /api/v1/checks HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\n\
             content-type: application/json\r\ncontent-length: 2\r\nexpect: 100-continue\r\n\r\n"
        ))
        .await;
    assert_eq!(client.head().await.status, 100);
    client.send("{}").await;
    let got = client.answer(false).await;
    assert_eq!(got.status, 200);
    has_every_header(&got);
    assert_eq!(client.get("/api/v1/service").await.status, 200);
}

#[tokio::test]
async fn tm_21_nothing_secret_in_logs() {
    let rig = Rig::new();
    let tab = rig.page().await;
    let mut client = tab.client().await;
    let key = format!("lsw1{}", "q".repeat(61));
    client
        .post("/api/v1/keys/inspect", json!({ "key": key }))
        .await
        .ok::<Value>();
    let path = json!({ "path": "/home/robin/Recipes/secret plan" });
    client.post("/api/v1/directories", path.clone()).await;
    client
        .post("/api/v1/folders/4201/path-status", path)
        .await
        .ok::<Value>();
    client.get("/api/v1/folders/4201").await.ok::<Value>();
    client
        .ask("SECRETMETHOD", "/api/v1/secret-place", None)
        .await;
    let mut stream = tab.client().await;
    stream
        .stream(&format!("?challenge={}", challenge(3).expose()))
        .await;
    client.ask("DELETE", "/api/v1/session", None).await;

    let lines = rig.log.0.lock().unwrap();
    let log: Vec<_> = lines.iter().map(ToString::to_string).collect();
    let log = log.join("\n");
    assert!(
        log.contains("browser GET /api/v1/folders/{ref} 200 0ms"),
        "{log}"
    );
    assert!(log.contains("browser other - 404 0ms"), "{log}");
    assert!(
        log.contains("private POST /api/v1/sign-in-codes 200 0ms"),
        "{log}"
    );
    for secret in [
        tab.session.token.expose(),
        tab.session.proof_key.expose(),
        &tab.session.session,
        rig.token.expose(),
        challenge(3).expose(),
        &key,
        "secret",
        "4201",
        "robin",
        "SECRET",
        "127.",
    ] {
        assert!(!log.contains(secret), "{secret} in {log}");
    }
}

/// A session with a real folder and all its keys, over every route.
#[tokio::test]
async fn tm_39_no_other_answer_has_a_real_folders_key() {
    let prompt = FakePrompt::new(Some(Outcome::Passed));
    let rig = Rig::asking(&prompt);
    let mut client = rig.private().await;
    answer_setup(&mut client).await;
    make_key_store(&mut client).await;
    let place = rig.dir.0.join("home/Zanzibar");
    std::fs::create_dir_all(&place).unwrap();
    let ask = json!({ "path": place });
    let added: Value = client.post("/api/v1/folders", ask.clone()).await.ok();
    let one = format!("/api/v1/folders/{}", added["ref"]);
    let folder: Value = client.get(&one).await.ok();

    let mut page = rig.page().await.client().await;
    let mut keys = Vec::new();
    for (tier, form) in [
        ("write", "string"),
        ("write", "link"),
        ("read", "string"),
        ("read", "link"),
        ("sealed", "string"),
        ("sealed", "link"),
    ] {
        let ask = json!({ "tier": tier, "form": form });
        let shown: Value = page.post(&format!("{one}/show-key"), ask).await.ok();
        keys.push(shown["key"].as_str().unwrap().to_owned());
    }
    assert_eq!(prompt.asked(), 2);

    let mut answers = Vec::new();
    for route in ROUTES {
        // What ends the session or the folder comes last, by itself.
        if route.stream
            || route.name == ShowFolderKey::ROUTE.name
            || route.method.as_str() == "DELETE"
        {
            continue;
        }
        let path = route.pattern.replace("{ref}", &added["ref"].to_string());
        let path = path
            .replace("{setting}", "lan-discovery")
            .replace("{id}", "1")
            .replace("{action}", "retry");
        let body = match route.method.as_str() {
            "GET" => None,
            _ if path.ends_with("/inspect") || path.ends_with("/raise") => {
                Some(json!({ "key": keys[0] }))
            }
            _ if path.ends_with("/folders") => Some(json!({ "path": place, "key": keys[0] })),
            _ if path.ends_with("/directories") => Some(json!({ "path": rig.dir.0 })),
            _ => Some(json!({})),
        };
        for client in [&mut client, &mut page] {
            let got = client.ask(route.method.as_str(), &path, body.clone()).await;
            answers.push(format!("{path}: {}", String::from_utf8_lossy(&got.body)));
        }
    }
    assert!(
        answers
            .iter()
            .any(|answer| answer.contains("folder-exists"))
    );
    for key in &keys {
        for answer in &answers {
            assert!(!answer.contains(key.as_str()), "{key} in {answer}");
        }
    }

    // Nor does the log say any of it (TM-21).
    let lines = rig.log.0.lock().unwrap();
    let log: Vec<_> = lines.iter().map(ToString::to_string).collect();
    let log = log.join("\n");
    assert!(log.contains("show-key 200"), "{log}");
    let id = folder["folder_id"].as_str().unwrap();
    let number = added["ref"].to_string();
    for secret in keys
        .iter()
        .map(String::as_str)
        .chain(["Zanzibar", id, &number])
    {
        assert!(!log.contains(secret), "{secret} in {log}");
    }
}

#[tokio::test]
async fn tm_39_a_prompt_ends_with_its_connection() {
    let prompt = FakePrompt::new(None);
    let rig = Rig::asking(&prompt);
    let mut client = rig.private().await;
    answer_setup(&mut client).await;
    make_key_store(&mut client).await;
    let place = rig.dir.0.join("home/Photos");
    std::fs::create_dir_all(&place).unwrap();
    let ask = json!({ "path": place });
    let added: Value = client.post("/api/v1/folders", ask).await.ok();
    let show = format!("/api/v1/folders/{}/show-key", added["ref"]);
    let ask = json!({ "tier": "write", "form": "string" });

    let mut leaves = rig.private().await;
    tokio::select! {
        got = leaves.post(&show, ask.clone()) => panic!("{got:?}"),
        () = async {
            while prompt.asked() == 0 {
                tokio::task::yield_now().await;
            }
        } => {}
    }
    client
        .post(&show, ask.clone())
        .await
        .is(409, ErrorCode::PromptOpen);
    drop(leaves);
    // Nothing but the connection's end can end this prompt.
    let after = loop {
        let code = client.post(&show, ask.clone()).await.error().code;
        if code != ErrorCode::PromptOpen {
            break code;
        }
    };
    assert_eq!(after, ErrorCode::TooMany);
    assert_eq!(prompt.asked(), 1);
}

#[tokio::test]
async fn tm_39_no_passphrase_from_a_browser() {
    let rig = Rig::new();
    let tab = rig.page().await;
    let mut client = tab.client().await;
    let ask = json!({ "tier": "read", "form": "string", "passphrase": "p" });
    let got = client
        .post("/api/v1/folders/4201/show-key", ask.clone())
        .await;
    got.is(403, ErrorCode::NeedsCommandLine);
    let unlock = json!({ "passphrase": "p" });
    let got = client.post("/api/v1/key-store/unlock", unlock).await;
    got.is(403, ErrorCode::NotAllowedHere);
    let got = client
        .post("/api/v1/key-store/passphrase", json!({ "new": "p" }))
        .await;
    got.is(403, ErrorCode::NotAllowedHere);
    let mut client = rig.private().await;
    client
        .post("/api/v1/folders/4201/show-key", ask)
        .await
        .ok::<Value>();
}

#[tokio::test]
async fn tm_39_only_show_key_returns_a_key() {
    let holds_key = |got: &Got| {
        let text = String::from_utf8_lossy(&got.body);
        ["lsw1", "lsr1", "lss1"]
            .iter()
            .any(|start| text.contains(start))
    };
    let rig = Rig::new();
    let mut client = rig.private().await;
    let show = |tier: &str| json!({ "tier": tier, "form": "string" });
    let got = client
        .post("/api/v1/folders/4201/show-key", show("read"))
        .await;
    assert!(got.status == 200 && holds_key(&got));
    // The write key takes more, and a browser never gets it.
    let got = client
        .post("/api/v1/folders/4201/show-key", show("write"))
        .await;
    got.is(403, ErrorCode::NeedsProtection);
    let mut page = rig.page().await.client().await;
    let got = page
        .post("/api/v1/folders/4201/show-key", show("write"))
        .await;
    got.is(403, ErrorCode::NeedsCommandLine);

    // No other route's answer has one, not even of a key it was just given.
    let key = format!("lsw1{}", "q".repeat(61));
    let shown = &ShowFolderKey::ROUTE.name;
    for route in ROUTES
        .iter()
        .filter(|route| !route.stream && route.name != *shown)
    {
        let varying = ["4201", "retry"];
        let parts = route.pattern.matches('{').count();
        let path = route.path(&varying[..parts]).unwrap();
        for body in [
            json!({}),
            json!({ "key": key }),
            json!({ "path": "/home/robin/New", "create": true, "key": key }),
        ] {
            // One of its own for a request that ends it.
            let ends = ["StopService", "RestartService"].contains(&route.name);
            let own = ends.then(Rig::new);
            let mut client = own.as_ref().unwrap_or(&rig).private().await;
            let body = route.request.map(|_| body);
            let got = client.ask(route.method.as_str(), &path, body).await;
            assert!(!holds_key(&got), "{} {path}", route.method);
        }
    }
    let folders: Value = client.get("/api/v1/folders").await.ok();
    let added = folders["items"].as_array().unwrap();
    assert!(added.iter().any(|folder| folder["name"] == "New"));
}

#[tokio::test]
async fn a_request_must_fit_the_api() {
    let rig = Rig::new();
    let mut client = rig.private().await;
    let settings: Value = client.get("/api/v1/settings").await.ok();
    let unknown = json!({ "revision": settings["revision"], "unknown": true });
    let got = client.ask("PATCH", "/api/v1/settings", Some(unknown)).await;
    got.is(400, ErrorCode::BadRequest);
    client
        .get("/api/v1/folders?before=1")
        .await
        .is(400, ErrorCode::BadRequest);
    client
        .get("/api/v1/events?challenge=x")
        .await
        .is(400, ErrorCode::BadRequest);
    let path = "/api/v1/folders/9007199254740992";
    client.get(path).await.is(400, ErrorCode::BadRequest);
    // A body where none belongs, and one that does not say what it is.
    let got = client.ask("GET", "/api/v1/service", Some(json!({}))).await;
    got.is(400, ErrorCode::BadRequest);
    let mut client = rig.private().await;
    let token = rig.token.expose();
    for content_type in ["", "content-type: text/plain\r\n"] {
        client
            .send(&format!(
                "POST /api/v1/checks HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\n\
                 {content_type}content-length: 2\r\n\r\n{{}}"
            ))
            .await;
        client.answer(false).await.is(400, ErrorCode::BadRequest);
        client = rig.private().await;
    }
}

#[tokio::test]
async fn a_stale_revision_changes_nothing() {
    let rig = Rig::new();
    let mut client = rig.private().await;
    let revision = client.get("/api/v1/settings").await.ok::<Value>()["revision"].clone();
    let change = json!({ "revision": revision, "archive_days": 7 });
    client
        .ask("PATCH", "/api/v1/settings", Some(change))
        .await
        .ok::<Value>();
    let late = json!({ "revision": revision, "archive_days": 9 });
    let got = client.ask("PATCH", "/api/v1/settings", Some(late)).await;
    got.is(409, ErrorCode::ChangedElsewhere);
    let settings: Value = client.get("/api/v1/settings").await.ok();
    assert_eq!(settings["archive_days"]["value"], 7);
}

#[tokio::test]
async fn the_settings_file_is_read_again_seen_and_put_back() {
    let rig = Rig::real();
    let mut client = rig.private().await;
    let revision = client.get("/api/v1/settings").await.ok::<Value>()["revision"].clone();
    let change = json!({ "revision": revision, "connectivity": [
        { "id": "lan-discovery", "state": "default" },
        { "id": "direct-connections", "state": "default" },
    ]});
    let got = client.ask("PATCH", "/api/v1/settings", Some(change)).await;
    got.ok::<Value>();
    let path = rig.dir.0.join("data/settings.ini");
    let text = std::fs::read_to_string(&path).unwrap();

    let edited = text.replace("lan-discovery = default", "lan-discovery = off");
    std::fs::write(&path, &edited).unwrap();
    let now: Value = client.post("/api/v1/settings/reload", json!({})).await.ok();
    assert_eq!(now["connectivity"][0]["state"], "off");
    assert_eq!(now["file"]["changed"][0]["name"], "lan-discovery");
    let seen = json!({ "revision": now["revision"] });
    let now: Value = client.post("/api/v1/settings/seen", seen).await.ok();
    assert_eq!(now["file"]["changed"], json!([]));

    std::fs::write(&path, "bogus\n").unwrap();
    let now: Value = client
        .post("/api/v1/settings/put-back", json!({}))
        .await
        .ok();
    assert!(now["file"].get("problem").is_none_or(Value::is_null));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    let all = json!({ "defaults": true });
    let now: Value = client.post("/api/v1/settings/put-back", all).await.ok();
    assert_eq!(now["connectivity"][0]["state"], "default");
}

#[tokio::test]
async fn a_confirm_value_is_for_one_request() {
    let rig = Rig::new();
    let mut client = rig.private().await;
    let unlink = "/api/v1/folders/4201/unlink";
    let got = client.post(unlink, json!({})).await;
    got.is(409, ErrorCode::ConfirmNeeded);
    let details = got.error().details;
    assert_eq!(
        details.consequences.unwrap()[0].kind,
        ConsequenceKind::FolderUnlinked
    );
    let confirm = json!({ "confirm": details.confirm.unwrap() });
    // Another folder, another route.
    let other = client
        .post("/api/v1/folders/5518/unlink", confirm.clone())
        .await;
    other.is(409, ErrorCode::ConfirmNeeded);
    let other = client
        .post(
            "/api/v1/issues/2/actions/delete-kept",
            json!({ "change": 2, "confirm": confirm["confirm"] }),
        )
        .await;
    other.is(409, ErrorCode::ConfirmNeeded);
    // Another body.
    let add = |name: &str, confirm: Option<String>| json!({ "path": "/home/robin/Downloads", "name": name, "confirm": confirm });
    let mut first = add("One", None);
    first.as_object_mut().unwrap().remove("confirm");
    let got = client.post("/api/v1/folders", first).await;
    let value = got.error().details.confirm;
    let got = client
        .post("/api/v1/folders", add("Two", value.clone()))
        .await;
    got.is(409, ErrorCode::ConfirmNeeded);
    client
        .post("/api/v1/folders", add("One", value))
        .await
        .ok::<Value>();

    client.post(unlink, confirm).await.ok::<Value>();
    client
        .get("/api/v1/folders/4201")
        .await
        .is(404, ErrorCode::NotFound);
}

#[test]
fn a_list_that_grows_is_confirmed_as_it_was() {
    let state = std::hash::RandomState::new();
    let ask = |given| {
        Confirming::new(
            &state,
            "POST",
            "/issues/2/actions/delete-kept",
            b"{}",
            given,
        )
    };
    let consequence = |files, folder| {
        vec![Consequence {
            kind: ConsequenceKind::KeptDeleted,
            message: format!("{files} files"),
            r#ref: FolderRef::new(folder),
            setting: None,
            files: Some(files),
        }]
    };
    let error = ask(None).require(consequence(10, 1), 10).unwrap_err();
    let value = error.details.confirm;
    // The count may change; what is acted on is what was there.
    assert_eq!(ask(value.clone()).require(consequence(15, 1), 15), Ok(10));
    // Not the folder, and not the mark.
    assert!(ask(value.clone()).require(consequence(10, 2), 10).is_err());
    let forged = value.map(|value| value.replacen("a-", "f-", 1));
    assert!(ask(forged).require(consequence(15, 1), 15).is_err());
}

#[test]
fn a_list_that_changes_between_pages_gives_each_entry_once() {
    let first = crate::service::page((0..1200).map(|n| (n * 2, n * 2)), None);
    assert_eq!(first.items.len(), PAGE_ENTRIES);
    // Some of the first page go, others come in on both sides.
    let now = (100..1200).map(|n| n * 2).chain([1, 7, 1501]);
    let mut seen = first.items;
    let mut next = first.next;
    while let Some(after) = next {
        let page = crate::service::page(now.clone().map(|n| (n, n)), Some(after));
        seen.extend(page.items);
        next = page.next;
    }
    let there_throughout = (100..1200).map(|n| n * 2);
    for entry in there_throughout {
        assert_eq!(seen.iter().filter(|n| **n == entry).count(), 1, "{entry}");
    }
    let full = crate::service::page((0..PAGE_ENTRIES as u64).map(|n| (n, n)), None);
    assert_eq!(full.next, None);
}

#[tokio::test]
async fn a_body_past_its_size_is_refused() {
    let rig = Rig::new();
    let token = rig.token.expose();
    let head = |length: &str| {
        format!(
            "POST /api/v1/checks HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\n\
             content-type: application/json\r\n{length}\r\n\r\n"
        )
    };
    // By the size it names, before any of it is there.
    let mut client = rig.private().await;
    client
        .send(&head(&format!("content-length: {}", MAX_BODY + 1)))
        .await;
    client.answer(false).await.is(413, ErrorCode::TooLarge);
    // By what comes, when it names none.
    let chunk = |len: usize| format!("{len:x}\r\n{}\r\n", " ".repeat(len));
    let mut client = rig.private().await;
    client.send(&head("transfer-encoding: chunked")).await;
    client.send(&chunk(MAX_BODY)).await;
    client.send(&chunk(1)).await;
    client.answer(false).await.is(413, ErrorCode::TooLarge);
    // Exactly as much as there may be.
    let mut client = rig.private().await;
    client
        .send(&head(&format!("content-length: {MAX_BODY}")))
        .await;
    client
        .send(&format!("{}{{}}", " ".repeat(MAX_BODY - 2)))
        .await;
    assert_eq!(client.answer(false).await.status, 200);
}

#[tokio::test]
async fn a_request_that_comes_too_slowly_is_refused() {
    let rig = Rig::new();
    let mut client = rig.private().await;
    client.send("GET /api/v1/service HT").await;
    rig.clock.until_waited_for(HEADERS_TIME).await;
    rig.clock.advance(HEADERS_TIME);
    let got = client.answer(false).await;
    got.is(408, ErrorCode::TooSlow);
    has_every_header(&got);
    assert!(client.is_closed().await);

    let mut client = rig.private().await;
    let token = rig.token.expose();
    client
        .send(&format!(
            "POST /api/v1/checks HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\n\
             content-type: application/json\r\ncontent-length: 2\r\n\r\n{{"
        ))
        .await;
    rig.clock.until_waited_for(BODY_TIME).await;
    rig.clock.advance(BODY_TIME);
    client.answer(false).await.is(408, ErrorCode::TooSlow);

    // Nothing at all, before a request and after one.
    let mut client = rig.private().await;
    for _ in 0..2 {
        client.get("/api/v1/service").await.ok::<Value>();
        rig.clock.until_waited_for(CONNECTION_IDLE).await;
        rig.clock.advance(CONNECTION_IDLE - Duration::from_secs(1));
    }
    rig.clock.until_waited_for(Duration::from_secs(1)).await;
    rig.clock.advance(Duration::from_secs(1));
    assert!(client.is_closed().await);
}

#[tokio::test]
async fn an_answer_nobody_reads_ends_its_connection() {
    const TIMES: usize = 200;
    let rig = Rig::new();
    let mut client = rig.private().await;
    let one = client.get("/api/v1/openapi.json").await.body.len();
    // More than the system holds for a client that does not read.
    let request = format!(
        "GET /api/v1/openapi.json HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {}\r\n\r\n",
        rig.token.expose()
    );
    client.send(&request.repeat(TIMES)).await;
    rig.clock.until_waited_for(UNREAD_TIME).await;
    rig.clock.advance(UNREAD_TIME);
    let mut all = Vec::new();
    let _ = client.stream.read_to_end(&mut all).await;
    assert!(all.len() < one * TIMES, "{} of {}", all.len(), one * TIMES);
}

#[tokio::test]
async fn a_request_sent_ahead_has_its_own_time() {
    const AHEAD: usize = 20;
    let rig = Rig::new();
    let mut client = rig.private().await;
    let token = rig.token.expose();
    let head = format!("HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\n\r\n");
    // So much before the stream that some of it still waits to be read when
    // the stream begins.
    let ahead = format!("GET /api/v1/openapi.json {head}").repeat(AHEAD);
    client
        .send(&format!("{ahead}GET /api/v1/events {head}"))
        .await;
    for _ in 0..AHEAD {
        assert_eq!(client.answer(false).await.status, 200);
    }
    assert_eq!(client.head().await.status, 200);
    client.event().await;
    for _ in 0..3 {
        rig.clock.until_waited_for(ALIVE_INTERVAL).await;
        rig.clock.advance(ALIVE_INTERVAL);
        assert_eq!(client.event().await, Some(Event::Alive));
    }
}

#[tokio::test]
async fn one_request_at_a_time_carries_a_passphrase() {
    let mut stand_in = None;
    let rig = Rig::around(TestDir::new(), |clock, changes, _| {
        let clock = Arc::new(clock.clone());
        let made = Arc::new(StandIn::new(Scene::Locked, clock, changes.clone()));
        stand_in = Some(made.clone());
        made
    });
    let stand_in = stand_in.unwrap();
    let app = rig.server.as_ref().unwrap().app.clone();
    let unlock = "/api/v1/key-store/unlock";
    let pass = json!({ "passphrase": PASSPHRASE });
    let mut first = rig.private().await;
    let mut second = rig.private().await;
    let mut client = rig.private().await;
    let show = json!({ "tier": "read", "form": "string" });
    let read = "/api/v1/folders/4201/show-key";
    client
        .post(read, show.clone())
        .await
        .is(409, ErrorCode::KeyStoreLocked);

    let held = stand_in.hold();
    let asking = {
        let pass = pass.clone();
        tokio::spawn(async move { first.post(unlock, pass).await })
    };
    // Until the backend has it.
    while app.passphrases.available_permits() > 0 {
        tokio::task::yield_now().await;
    }
    let got = second.post(unlock, pass.clone()).await;
    got.is(429, ErrorCode::TooMany);
    let new = json!({ "old": PASSPHRASE, "new": "p" });
    let got = second.post("/api/v1/key-store/passphrase", new).await;
    got.is(429, ErrorCode::TooMany);
    drop(held);
    asking.await.unwrap().ok::<Value>();
    second.post(unlock, pass).await.ok::<Value>();
    client.post(read, show).await.ok::<Value>();
}

/// Section 7.5: what became of each file of a large change, and that only
/// those asked for are put back.
#[tokio::test]
async fn files_of_a_large_change_are_listed_and_put_back() {
    let mut stand_in = None;
    let rig = Rig::around(TestDir::new(), |clock, changes, _| {
        let made = StandIn::new(Scene::Busy, Arc::new(clock.clone()), changes.clone());
        stand_in.insert(Arc::new(made)).clone()
    });
    let stand_in = stand_in.unwrap();
    let mut client = rig.private().await;
    let put_back = "/api/v1/issues/2/actions/put-back";
    let taken = "/api/v1/issues/2/taken?change=2";
    let first: Value = client.get(&format!("{taken}&top=3")).await.ok();
    assert_eq!(first["count"], 1_204);
    assert_eq!(first["items"].as_array().unwrap().len(), 3);
    assert_eq!(first["items"][0].get("put_back"), None);
    for (body, status, code) in [
        (json!({}), 400, ErrorCode::BadRequest),
        (json!({ "change": 9 }), 404, ErrorCode::NotFound),
        (
            json!({ "change": 2, "paths": ["not on the list"] }),
            404,
            ErrorCode::NotFound,
        ),
    ] {
        client.post(put_back, body).await.is(status, code);
    }
    for (path, status, code) in [
        ("/api/v1/issues/2/taken", 400, ErrorCode::BadRequest),
        ("/api/v1/issues/2/taken?change=9", 404, ErrorCode::NotFound),
        ("/api/v1/issues/1/taken?change=2", 404, ErrorCode::NotFound),
    ] {
        client.get(path).await.is(status, code);
    }

    // The first three: what cannot go back, what changed since, and a note.
    let paths = ["letters.odt", "budget.ods", "note 3.txt"].map(|n| format!("Archive/2019/{n}"));
    let some = json!({ "change": 2, "paths": paths });
    client.post(put_back, some).await.ok::<Value>();
    let counts = |issues: &Value| {
        let put_back = &issues["items"][1]["changes"][0]["put_back"];
        ["back", "waiting", "changed_since", "stuck"].map(|name| put_back[name].as_u64().unwrap())
    };
    let issues: Value = client.get("/api/v1/issues").await.ok();
    assert_eq!(counts(&issues), [0, 1, 1, 1]);
    // Asked for anyway, it stays on its way when it is asked for again.
    let over = |path: &str| json!({ "change": 2, "paths": [path], "anyway": true });
    client.post(put_back, over(&paths[1])).await.ok::<Value>();
    let again = json!({ "change": 2, "paths": paths });
    client.post(put_back, again).await.ok::<Value>();
    let issues: Value = client.get("/api/v1/issues").await.ok();
    assert_eq!(counts(&issues), [0, 2, 0, 1]);
    stand_in.step();
    let issues: Value = client.get("/api/v1/issues").await.ok();
    assert_eq!(counts(&issues), [2, 0, 0, 1]);
    // What was put back may be spoiled again: it can be asked for again.
    let note = json!({ "change": 2, "paths": [paths[2]] });
    client.post(put_back, note).await.ok::<Value>();
    let issues: Value = client.get("/api/v1/issues").await.ok();
    assert_eq!(counts(&issues), [1, 1, 0, 1]);
    let first: Value = client.get(&format!("{taken}&top=1")).await.ok();
    assert_eq!(first["items"][0]["put_back"], "blocked");
}

/// Nothing is passed over that would make an action do more than was asked.
#[tokio::test]
async fn an_action_takes_only_what_it_acts_on() {
    let rig = Rig::new();
    let mut client = rig.private().await;
    let (version, path) = (json!([1]), json!(["Archive/2019/note 3.txt"]));
    for (action, body) in [
        ("delete-kept", json!({ "change": 2, "paths": path })),
        ("delete-kept", json!({ "change": 2, "anyway": true })),
        ("delete-kept", json!({})),
        ("put-back", json!({ "change": 2, "versions": version })),
        ("put-back", json!({ "change": 2, "paths": [] })),
        ("dismiss", json!({ "paths": path })),
        ("keep-all", json!({ "versions": version })),
        ("retry", json!({ "change": 2 })),
    ] {
        let to = format!("/api/v1/issues/2/actions/{action}");
        client.post(&to, body).await.is(400, ErrorCode::BadRequest);
    }
}

/// What is still to come may have its only copy here.
#[tokio::test]
async fn deleting_what_is_kept_says_that_files_are_still_on_their_way_back() {
    let rig = Rig::new();
    let mut client = rig.private().await;
    let delete = "/api/v1/issues/2/actions/delete-kept";
    let body = json!({ "change": 2 });
    let kinds = |error: &ApiError| {
        let consequences = error.details.consequences.iter().flatten();
        let all = consequences.map(|c| (c.kind, c.files));
        all.collect::<Vec<_>>()
    };
    let before = client.post(delete, body.clone()).await;
    before.is(409, ErrorCode::ConfirmNeeded);
    let before = before.error();
    let kept = (ConsequenceKind::KeptDeleted, Some(1_204));
    assert_eq!(kinds(&before), [kept]);
    let back = "/api/v1/issues/2/actions/put-back";
    client.post(back, body.clone()).await.ok::<Value>();
    // What was agreed to before is not enough any more.
    let agreed = json!({ "change": 2, "confirm": before.details.confirm });
    let after = client.post(delete, agreed).await;
    after.is(409, ErrorCode::ConfirmNeeded);
    let after = after.error();
    assert_eq!(
        kinds(&after),
        [kept, (ConsequenceKind::PutBackEnds, Some(1_202))]
    );
}

/// Without an archive nothing would be left of the newer versions. Of a whole
/// change only those go that the person was told of.
#[tokio::test]
async fn putting_back_over_newer_versions_asks_first_when_the_archive_is_off() {
    let rig = Rig::new();
    let mut client = rig.private().await;
    let back = "/api/v1/issues/2/actions/put-back";
    let anyway = json!({ "change": 2, "anyway": true });
    client.post(back, anyway.clone()).await.ok::<Value>();
    let issues: Value = client.get("/api/v1/issues").await.ok();
    assert_eq!(
        issues["items"][1]["changes"][0]["put_back"]["changed_since"],
        1
    );

    let folder: Value = client.get("/api/v1/folders/1822").await.ok();
    let off = json!({ "revision": folder["revision"], "archive_days": 0 });
    let changed = client.ask("PATCH", "/api/v1/folders/1822", Some(off)).await;
    changed.ok::<Value>();
    let error = client.post(back, anyway.clone()).await;
    error.is(409, ErrorCode::ConfirmNeeded);
    let error = error.error();
    let kind = error.details.consequences.iter().flatten().map(|c| c.kind);
    assert!(kind.eq([ConsequenceKind::NewerReplaced]));
    let agreed = json!({ "change": 2, "anyway": true, "confirm": error.details.confirm });
    client.post(back, agreed).await.ok::<Value>();
    let issues: Value = client.get("/api/v1/issues").await.ok();
    assert_eq!(
        issues["items"][1]["changes"][0]["put_back"]["changed_since"],
        0
    );
}

/// `protocol.md` 4.7 item 9: seen or not, it stays listed until nothing of it
/// is kept, and stops nothing.
#[tokio::test]
async fn a_dismissed_large_change_stays_listed_until_what_it_kept_is_deleted() {
    let rig = Rig::new();
    let mut client = rig.private().await;
    let folder: Value = client.get("/api/v1/folders/1822").await.ok();
    assert_ne!(folder["folder"]["state"], "problem");
    assert_eq!(folder["folder"]["issues"], 1);
    let dismiss = "/api/v1/issues/2/actions/dismiss";
    // Seen with the older one alone on show.
    let older = json!({ "change": 1 });
    client.post(dismiss, older).await.ok::<Value>();
    let issues: Value = client.get("/api/v1/issues").await.ok();
    assert_eq!(issues.get("dismissed"), None);
    client.post(dismiss, json!({})).await.ok::<Value>();
    let issues: Value = client.get("/api/v1/issues").await.ok();
    assert_eq!(
        (&issues["count"], &issues["dismissed"]),
        (&json!(3), &json!(1))
    );
    assert_eq!(issues["items"][1]["dismissed"], true);
    assert_eq!(issues["items"][1]["changes"].as_array().unwrap().len(), 2);
    let folder: Value = client.get("/api/v1/folders/1822").await.ok();
    assert_eq!(folder["folder"]["issues"], 0);

    let delete = "/api/v1/issues/2/actions/delete-kept";
    // This device kept nothing of the older one.
    let none = client.post(delete, json!({ "change": 1 })).await;
    none.is(409, ErrorCode::NotOffered);
    confirmed(&mut client, delete, json!({ "change": 2 })).await;
    let issues: Value = client.get("/api/v1/issues").await.ok();
    let left = issues["items"][1]["changes"].as_array().unwrap();
    assert_eq!((left.len(), &left[0]["number"]), (1, &json!(1)));
}

/// With the folder's notices off a large change is listed as if it was seen.
#[tokio::test]
async fn a_folder_that_does_not_tell_of_large_changes_still_lists_them() {
    let rig = Rig::new();
    let mut client = rig.private().await;
    let folder = "/api/v1/folders/1822";
    let detail: Value = client.get(folder).await.ok();
    assert_eq!(detail["tell_large_changes"], true);
    let off = json!({ "revision": detail["revision"], "tell_large_changes": false });
    client.ask("PATCH", folder, Some(off)).await.ok::<Value>();
    let issues: Value = client.get("/api/v1/issues").await.ok();
    assert_eq!(
        (&issues["count"], &issues["dismissed"]),
        (&json!(3), &json!(1))
    );
}

/// Section 4: `top` reaches the backend, through the whole request.
#[tokio::test]
async fn the_first_few_of_a_long_list_come_with_the_count_of_all() {
    let rig = Rig::new();
    let mut client = rig.private().await;
    let waiting = "/api/v1/folders/7304/waiting";
    let first: Value = client.get(&format!("{waiting}?top=4")).await.ok();
    let paths = |answer: &Value| -> Vec<String> {
        let items = answer["items"].as_array().unwrap().iter();
        items
            .map(|i| i["path"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        paths(&first),
        [
            "2026 Lisbon/tram ride.mp4",
            "2024 Alps/summit.mp4",
            "2024 Alps/cable car.mp4",
            "2026 Lisbon/harbour.mp4",
        ]
    );
    assert_eq!(first.get("next"), None);
    let page: Value = client.get(waiting).await.ok();
    assert_eq!(paths(&page).len(), PAGE_ENTRIES);
    assert_eq!(page["count"], first["count"]);
    assert!(first["count"].as_u64().unwrap() > PAGE_ENTRIES as u64);
    let issues: Value = client.get("/api/v1/issues?top=1").await.ok();
    assert_eq!(issues["items"].as_array().unwrap().len(), 1);
    assert_ne!(issues["items"][0]["code"], "conflict");
    assert_eq!(issues["count"], 3);
    for wrong in ["top=0", "top=501", "top=1&after=1"] {
        let got = client.get(&format!("{waiting}?{wrong}")).await;
        got.is(400, ErrorCode::BadRequest);
    }
}

#[tokio::test]
async fn a_connection_too_many_is_closed() {
    let rig = Rig::new();
    let mut clients = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let mut client = rig.private().await;
        client.get("/api/v1/service").await.ok::<Value>();
        clients.push(client);
    }
    let mut client = rig.private().await;
    assert!(client.is_closed().await);
    // Another's end makes room.
    clients.pop();
    loop {
        let mut client = rig.private().await;
        let _ = client.stream.write_all(b"nonsense\r\n\r\n").await;
        if client.until(b"\r\n\r\n").await.is_some() {
            break;
        }
    }
}

#[tokio::test]
async fn the_thirty_third_request_at_work_is_refused() {
    let rig = Rig::new();
    let token = rig.token.expose();
    let head = format!(
        "POST /api/v1/checks HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\n\
         content-type: application/json\r\ncontent-length: 2\r\nexpect: 100-continue\r\n\r\n"
    );
    let mut clients = Vec::new();
    for _ in 0..MAX_REQUESTS {
        let mut client = rig.private().await;
        client.send(&head).await;
        // It is at work once its body is asked for.
        assert_eq!(client.head().await.status, 100);
        clients.push(client);
    }
    let mut client = rig.private().await;
    client
        .get("/api/v1/service")
        .await
        .is(429, ErrorCode::TooMany);
    // Streams have their own places.
    assert_eq!(rig.private().await.stream("").await.status, 200);
    let mut done = clients.pop().unwrap();
    done.send("{}").await;
    assert_eq!(done.answer(false).await.status, 200);
    client.get("/api/v1/service").await.ok::<Value>();
}

#[tokio::test]
async fn without_an_owner_lookup_there_is_no_browser_listener() {
    let dir = TestDir::new();
    let run = RunDir::open(&dir.0).unwrap();
    let clock = Arc::new(ManualClock::new());
    let changes = Changes::new();
    let token = challenge(1);
    let parts = Parts {
        backend: Arc::new(StandIn::new(Scene::Fresh, clock.clone(), changes.clone())),
        changes,
        program: Arc::new(FakeProgram::default()),
        // Nor is there one: what the system cannot do is said first.
        page: Page::default(),
        clock,
        random: Arc::new(CountingRandom::default()),
        owners: None,
        log: Box::new(Kept::default()),
    };
    let _server = Server::start(parts, token.clone(), run.listen().unwrap()).unwrap();
    let stream = UnixStream::connect(socket_path(&dir.0)).await.unwrap();
    let mut client = Client::new(stream, Some(token), None);
    let got = client.post("/api/v1/sign-in-codes", json!({})).await;
    got.is(501, ErrorCode::NotSupported);
}

#[tokio::test]
async fn tm_21_page_missing_gives_no_code() {
    let rig = Rig::showing(Page::default(), TestDir::new(), |_, changes, dir| {
        Arc::new(registry(dir, changes))
    });
    let mut client = rig.private().await;
    let got = client.post("/api/v1/sign-in-codes", json!({})).await;
    got.is(501, ErrorCode::NoPage);
    assert!(!rig.server.as_ref().unwrap().app.browser.is_open().await);
}

#[tokio::test]
async fn a_packed_file_of_the_page_is_said_to_be() {
    let rig = Rig::new();
    let mut client = rig.page().await.client().await;
    let packed = client.get("/assets/ui.js").await;
    assert_eq!(packed.header("content-encoding"), ["gzip"]);
    assert_eq!(packed.body, b"js");
    let plain = client.get("/").await;
    assert_eq!(plain.header("content-encoding"), [""; 0]);
}

/// Answers the setup with "Yes".
async fn answer_setup(client: &mut Client) {
    let settings: Value = client.get("/api/v1/settings").await.ok();
    let shown = settings["connectivity"].as_array().unwrap();
    let all: Vec<_> = shown
        .iter()
        .map(|setting| json!({ "id": setting["id"], "state": "default" }))
        .collect();
    let change = json!({ "revision": settings["revision"], "connectivity": all });
    let settings: Value = client
        .ask("PATCH", "/api/v1/settings", Some(change))
        .await
        .ok();
    assert_eq!(settings["setup"], json!({ "answered": true, "ask": [] }));
}

#[tokio::test]
async fn tm_25_no_answer_makes_no_folder() {
    for rig in [Rig::real(), Rig::with(Scene::Fresh)] {
        let mut client = rig.private().await;
        let settings: Value = client.get("/api/v1/settings").await.ok();
        for setting in settings["connectivity"].as_array().unwrap() {
            assert_eq!(setting["state"], "unconfirmed");
            assert_eq!(setting["effective"], "off");
        }
        let ids = |list: &Value| -> Vec<Value> {
            let list = list.as_array().unwrap().iter();
            list.map(|entry| entry.get("id").unwrap_or(entry).clone())
                .collect()
        };
        assert_eq!(
            ids(&settings["connectivity"]),
            ids(&settings["setup"]["ask"])
        );
        let key = format!("lsr1{}", "q".repeat(112));
        let add = json!({ "path": "/nowhere", "create": true });
        let join = json!({ "path": "/nowhere", "create": true, "key": key });
        let mut page = rig.page().await.client().await;
        for body in [&add, &join] {
            let got = client.post("/api/v1/folders", body.clone()).await;
            got.is(409, ErrorCode::SetupUnanswered);
            let got = page.post("/api/v1/folders", body.clone()).await;
            got.is(409, ErrorCode::SetupUnanswered);
        }
        // Neither "unconfirmed" nor a part of the settings is an answer.
        let change =
            |changes: Value| json!({ "revision": settings["revision"], "connectivity": changes });
        let unconfirmed = change(json!([{ "id": "lan-discovery", "state": "unconfirmed" }]));
        let got = client
            .ask("PATCH", "/api/v1/settings", Some(unconfirmed))
            .await;
        got.is(400, ErrorCode::BadSetting);
        let some = change(json!([{ "id": "lan-discovery", "state": "off" }]));
        let after: Value = client
            .ask("PATCH", "/api/v1/settings", Some(some))
            .await
            .ok();
        assert_eq!(after["setup"]["answered"], false);
        let got = client.post("/api/v1/folders", add.clone()).await;
        got.is(409, ErrorCode::SetupUnanswered);
        answer_setup(&mut client).await;
        let got = client
            .post("/api/v1/folders", json!({ "path": "relative" }))
            .await;
        got.is(400, ErrorCode::BadPath);
    }
}

#[tokio::test]
async fn tm_21_browser_folder_places() {
    let rig = Rig::real();
    let dir = &rig.dir.0;
    let home = dir.join("home");
    for name in [
        "Photos",
        "Photos/2026",
        ".ssh/keys",
        "settings/program",
        "Library/Mail",
        "AppData/Local",
        "Photos/.hidden/deep",
    ] {
        std::fs::create_dir_all(home.join(name)).unwrap();
    }
    symlink(home.join(".ssh"), home.join("innocent")).unwrap();
    symlink(home.join("Photos"), home.join("album")).unwrap();
    std::fs::create_dir_all(dir.join("data/sub")).unwrap();
    std::fs::write(home.join("file"), "").unwrap();

    let mut private = rig.private().await;
    answer_setup(&mut private).await;
    let mut page = rig.page().await.client().await;
    let base = dir.to_str().unwrap();
    make_key_store(&mut private).await;
    // What each listener says.
    let fine = None;
    let only_cli = Some(ErrorCode::NeedsCommandLine);
    let bad = Some(ErrorCode::BadPath);
    for (place, create, by_browser, by_cli) in [
        ("home/Photos", false, fine, fine),
        ("home/Photos/2026", false, fine, fine),
        ("home/new", true, fine, fine),
        ("home/new", false, bad, bad),
        ("home/new/newer", true, bad, bad),
        ("home", false, only_cli, fine),
        ("home/.ssh", false, only_cli, fine),
        ("home/.ssh/keys", false, only_cli, fine),
        ("home/Photos/.hidden/deep", false, only_cli, fine),
        ("home/.new", true, only_cli, fine),
        ("home/settings", false, only_cli, fine),
        ("home/settings/program", false, only_cli, fine),
        ("home/settings/new", true, only_cli, fine),
        ("home/Library/Mail", false, only_cli, fine),
        ("home/AppData/Local", false, only_cli, fine),
        // Through a link.
        ("home/innocent/keys", false, only_cli, fine),
        ("home/innocent/new", true, only_cli, fine),
        ("home/album/2026", false, fine, fine),
        // Its own last part may not be one.
        ("home/album", false, bad, bad),
        ("home/album", true, bad, bad),
        ("home/file", false, bad, bad),
        ("home/Photos/../.ssh", false, bad, bad),
        // The service's own data: it, in it, around it.
        ("data", false, bad, bad),
        ("data/sub", false, bad, bad),
        ("data/new", true, bad, bad),
        ("", false, bad, bad),
    ] {
        let path = format!("{base}/{place}");
        let ask = json!({ "path": path, "create": create });
        let got = try_folder(&mut page, ask.clone()).await;
        assert_eq!(got, by_browser, "{place} from a browser");
        let got = try_folder(&mut private, ask).await;
        assert_eq!(got, by_cli, "{place} from the command line");
        if create && fine == by_cli {
            std::fs::remove_dir(&path).unwrap();
        }
    }
}

#[test]
fn tm_21_browser_folder_places_settings_outside_the_home_directory() {
    let dir = TestDir::new();
    let base = &dir.0;
    for name in [
        "home/Photos",
        "service",
        "disk/there/program",
        "disk/other",
        "real",
    ] {
        std::fs::create_dir_all(base.join(name)).unwrap();
    }
    symlink(base.join("disk/there"), base.join("link")).unwrap();
    symlink(base.join("real"), base.join("way")).unwrap();
    symlink(base.join("disk/gone"), base.join("dangling")).unwrap();
    std::fs::write(base.join("file"), "").unwrap();
    let ask = |config: &str, place: &str, browser| {
        let config = Some(base.join(config));
        let places = Places::new(base.join("service"), Some(base.join("home")), config);
        let answer = places.check(&base.join(place), true, browser, []);
        answer
            .map(|chosen| chosen.path().to_owned())
            .map_err(|error| error.code)
    };
    for (config, place, fits) in [
        // It, in it, around it, beside it.
        ("disk/there", "disk/there", false),
        ("disk/there", "disk/there/program", false),
        ("disk/there", "disk", false),
        ("disk/there", "disk/other", true),
        // Reached through a link.
        ("link", "disk/there", false),
        ("link", "disk/there/new", false),
        ("link", "disk", false),
        ("link", "disk/other", true),
        // Not there yet, above it a link or not.
        ("disk/new/deep", "disk", false),
        ("disk/new/deep", "disk/new", false),
        ("disk/new", "disk/new", false),
        ("disk/new", "disk/NEW", false),
        ("disk/new", "disk/other", true),
        ("way/new", "real/new", false),
        ("way/new", "real", false),
        ("way/new", "real/other", true),
        // Where these lead cannot be told, so nothing fits.
        ("dangling", "disk/other", false),
        ("dangling/deep", "disk/other", false),
        ("file", "disk/other", false),
    ] {
        let expected = if fits {
            Ok(base.join(place))
        } else {
            Err(ErrorCode::NeedsCommandLine)
        };
        assert_eq!(ask(config, place, true), expected, "{place} with {config}");
        assert_eq!(ask(config, place, false), Ok(base.join(place)), "{place}");
    }
}

#[test]
fn tm_21_browser_folder_places_a_linked_config_directory() {
    let dir = TestDir::new();
    let home = dir.0.join("home");
    std::fs::create_dir_all(home.join("dotfiles/config")).unwrap();
    std::fs::create_dir_all(dir.0.join("service")).unwrap();
    symlink(home.join("dotfiles/config"), home.join(".config")).unwrap();
    let places = Places::new(dir.0.join("service"), Some(home.clone()), None);
    for (name, fits) in [
        ("dotfiles/config", false),
        ("dotfiles", false),
        ("new", true),
    ] {
        let answer = places.check(&home.join(name), true, true, []);
        assert_eq!(answer.is_ok(), fits, "{name}");
    }
    // Without a home directory nothing is known to be safe.
    let places = Places::new(dir.0.join("service"), None, None);
    let answer = places.check(&home.join("new"), true, true, []);
    assert_eq!(answer.unwrap_err().code, ErrorCode::NeedsCommandLine);
}

/// The key store's routes, from a new device to the start after next.
#[tokio::test]
async fn a_passphrase_makes_the_key_store_and_unlocks_it_after_each_start() {
    let mut rig = Rig::real();
    let mut client = rig.private().await;
    let service: Value = client.get("/api/v1/service").await.ok();
    assert_eq!(service["key_store"], "missing");
    assert_eq!(service.get("device_id"), None);
    let unlock = "/api/v1/key-store/unlock";
    let got = client.post(unlock, json!({ "passphrase": "p" })).await;
    got.is(409, ErrorCode::KeyStoreMissing);
    let set = "/api/v1/key-store/passphrase";
    assert_eq!(service.get("key_store_lock"), None);
    client.post(set, json!({ "new": "p" })).await.ok::<Value>();
    let service: Value = client.get("/api/v1/service").await.ok();
    assert_eq!(service["key_store"], "open");
    assert_eq!(service["key_store_lock"], "passphrase");
    let device = service["device_id"].clone();
    assert_eq!(device.as_str().unwrap().len(), 64);
    let got = client.post(set, json!({ "new": "q" })).await;
    got.is(403, ErrorCode::WrongPassphrase);

    answer_setup(&mut client).await;
    let photos = rig.dir.0.join("home/Photos");
    std::fs::create_dir_all(&photos).unwrap();
    let ask = json!({ "path": photos });
    let added: Value = client.post("/api/v1/folders", ask).await.ok();
    let one = format!("/api/v1/folders/{}", added["ref"]);

    rig.stop().await;
    let dir = std::mem::replace(&mut rig.dir, TestDir::new());
    drop((rig, client));
    let rig = Rig::real_in(dir);
    let mut client = rig.private().await;
    let service: Value = client.get("/api/v1/service").await.ok();
    assert_eq!(service["key_store"], "locked");
    let folder: Value = client.get(&one).await.ok();
    assert_eq!(folder["folder"]["state"], "locked");
    let got = client.post(unlock, json!({ "passphrase": "q" })).await;
    got.is(403, ErrorCode::WrongPassphrase);
    let got = client.post(unlock, json!({})).await;
    got.is(403, ErrorCode::WrongPassphrase);
    let right = json!({ "passphrase": "p" });
    client.post(unlock, right).await.ok::<Value>();
    let service: Value = client.get("/api/v1/service").await.ok();
    assert_eq!(service["key_store"], "open");
    assert_eq!(service["device_id"], device);
    let folder: Value = client.get(&one).await.ok();
    assert_eq!(folder["folder"]["state"], "waiting-for-peers");
}

/// What `stream` has to say now.
async fn said(stream: &events::Stream, clock: &ManualClock) -> Vec<(Changed, Option<FolderRef>)> {
    let mut said = Vec::new();
    loop {
        tokio::select! {
            biased;
            event = stream.next(clock) => {
                if let Event::Changed { what, r#ref } = event.unwrap() {
                    said.push((what, r#ref));
                }
            }
            () = std::future::ready(()) => return said,
        }
    }
}

/// Nobody has to restart or unlock anything after the keyring opens, and
/// nobody is asked.
#[tokio::test]
async fn a_keyring_that_opens_later_is_noticed_and_said() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    platform.set(|items| items.locked = true);
    let (changes, clock) = (Changes::new(), ManualClock::new());
    let registry = registry_with(&dir.0, &changes, platform.clone(), NoPrompt, &clock);
    let state = || {
        let service = registry.service().unwrap();
        (service.key_store, service.key_store_lock)
    };
    let keyring = Some(KeyStoreLock::Keyring);
    assert_eq!(state(), (KeyStoreState::Locked, keyring));
    let stream = changes.open(&clock, Listener::Private).unwrap();
    platform.set(|items| items.locked = false);
    // It is not looked at again at every question.
    assert_eq!(state(), (KeyStoreState::Locked, keyring));
    assert_eq!(said(&stream.stream, &clock).await, []);
    clock.advance(LOOK_AGAIN);
    registry.folders(None).unwrap();
    let heard = said(&stream.stream, &clock).await;
    assert_eq!(heard, [(Changed::Service, None), (Changed::Folders, None)]);
    assert_eq!(state(), (KeyStoreState::Open, keyring));
    assert_eq!(platform.asked(), 0);
}

/// Regression: only a question for the service's state had the keyring looked
/// at, so a service that started at sign-in stayed locked until somebody
/// opened the page.
#[tokio::test]
async fn a_keyring_that_opens_after_the_sign_in_needs_nobody_to_ask() {
    let platform = FakePlatform::default();
    platform.set(|items| items.locked = true);
    let given = platform.clone();
    let rig = Rig::around(TestDir::new(), |clock, changes, dir| {
        Arc::new(registry_with(dir, changes, given, NoPrompt, clock))
    });
    let stream = rig.changes.open(&rig.clock, Listener::Private).unwrap();
    let look = async || {
        rig.clock.until_waited_for(OWN_LOOK).await;
        rig.clock.advance(OWN_LOOK);
        rig.clock.until_waited_for(OWN_LOOK).await;
        said(&stream.stream, &rig.clock).await
    };
    assert_eq!(look().await, []);
    platform.set(|items| items.locked = false);
    let heard = [(Changed::Service, None), (Changed::Folders, None)];
    assert_eq!(look().await, heard);
    assert_eq!(look().await, []);
    assert_eq!(platform.asked(), 0);
}

#[tokio::test]
async fn a_device_with_full_control_is_written_down_without_being_asked() {
    let theirs = registry::tests::Rig::new();
    let registry = Arc::new(theirs.open());
    let folder = theirs.add(&registry, &theirs.ask("Photos", None)).unwrap();
    let backend = registry.clone();
    let rig = Rig::around(TestDir::new(), |_, _, _| backend);
    rig.clock.until_waited_for(OWN_LOOK).await;
    assert_eq!(registry::tests::noted(&registry, folder), None);
    theirs.sees_full_control(folder);
    rig.clock.advance(OWN_LOOK);
    rig.clock.until_waited_for(OWN_LOOK).await;
    assert!(registry::tests::noted(&registry, folder).is_some());
}

#[tokio::test]
async fn tm_21_a_page_turns_the_start_at_sign_in_on_and_names_no_program() {
    const START: &str = "/api/v1/service/sign-in-start";
    let rig = Rig::new();
    let mut client = rig.page().await.client().await;
    let now: Value = client.get(START).await.ok();
    assert_eq!(now, json!({ "state": "off" }));
    let stream = rig.changes.open(&rig.clock, Listener::Private).unwrap();
    for more in ["program", "data_dir", "path"] {
        let got = client
            .post(START, json!({ "on": true, more: "/tmp/x" }))
            .await;
        got.is(400, ErrorCode::BadRequest);
    }
    client
        .post(START, json!({}))
        .await
        .is(400, ErrorCode::BadRequest);
    assert_eq!(said(&stream.stream, &rig.clock).await, []);
    let now: Value = client.post(START, json!({ "on": true })).await.ok();
    assert_eq!(now, json!({ "state": "on" }));
    let heard = said(&stream.stream, &rig.clock).await;
    assert_eq!(heard, [(Changed::Service, None)]);

    // A system that starts nothing says so.
    let rig = Rig::real();
    let mut client = rig.private().await;
    let now: Value = client.get(START).await.ok();
    assert_eq!(now, json!({ "state": "unavailable" }));
    let got = client.post(START, json!({ "on": true })).await;
    got.is(501, ErrorCode::NotSupported);
    client
        .post(START, json!({ "on": false }))
        .await
        .ok::<Value>();
}

/// The passphrase is set although the answer is an error, so that is said.
#[tokio::test]
async fn a_change_of_the_key_store_is_said_also_with_an_error() {
    let dir = TestDir::new();
    let platform = FakePlatform::default();
    let (changes, clock) = (Changes::new(), ManualClock::new());
    let registry = registry_with(&dir.0, &changes, platform.clone(), NoPrompt, &clock);
    platform.set(|items| items.locked = true);
    let stream = changes.open(&clock, Listener::Private).unwrap();
    let request = SetPassphrase {
        old: None,
        new: Secret::new("mine".to_owned()),
    };
    let error = registry.change_passphrase(&request).unwrap_err();
    assert_eq!(error.code, ErrorCode::KeyringEntryLeft);
    assert_eq!(
        said(&stream.stream, &clock).await,
        [(Changed::Service, None)]
    );
    let service = registry.service().unwrap();
    assert_eq!(service.key_store_lock, Some(KeyStoreLock::Passphrase));
}

#[tokio::test]
async fn settings_and_folders_outlive_the_service() {
    let dir = TestDir::new();
    let number = FolderRef::new(77).unwrap();
    let photos = dir.0.join("home/Photos");
    std::fs::create_dir_all(&photos).unwrap();
    let first = registry(&dir.0, &Changes::new());
    let record = Record {
        path: photos.clone(),
        folder_id: "id".to_owned(),
        tier: Tier::Read,
        addresses: Vec::new(),
        full_control_seen: None,
        book: FolderBook::new(Some("Photos"), None, &HAS).unwrap(),
        own: None,
    };
    first.insert(number, record).unwrap();
    drop(first);

    let mut rig = Rig::real_in(dir);
    let mut client = rig.private().await;
    answer_setup(&mut client).await;
    let one = "/api/v1/folders/77";
    let folder: Value = client.get(one).await.ok();
    assert_eq!(folder["folder"]["name"], "Photos");
    // The device's setting is the folder's default.
    assert_eq!(folder["switches"][0]["effective"], "on");
    let change = json!({
        "revision": folder["revision"],
        "name": "Pictures",
        "switches": [{ "id": "lan-discovery", "state": "off" }],
    });
    client
        .ask("PATCH", one, Some(change.clone()))
        .await
        .ok::<Value>();
    let got = client.ask("PATCH", one, Some(change)).await;
    got.is(409, ErrorCode::ChangedElsewhere);
    client
        .post("/api/v1/folders/77/pause", json!({}))
        .await
        .ok::<Value>();
    let ask = json!({ "path": photos });
    client
        .post("/api/v1/folders", ask)
        .await
        .is(409, ErrorCode::PathInUse);

    rig.stop().await;
    let dir = std::mem::replace(&mut rig.dir, TestDir::new());
    drop((rig, client));
    let rig = Rig::real_in(dir);
    let mut client = rig.private().await;
    let settings: Value = client.get("/api/v1/settings").await.ok();
    assert_eq!(settings["setup"]["answered"], true);
    let folder: Value = client.get(one).await.ok();
    assert_eq!(folder["folder"]["name"], "Pictures");
    assert_eq!(folder["folder"]["state"], "paused");
    assert_eq!(folder["switches"][0]["effective"], "off");

    // Back to default everywhere, which says first where it turns on.
    let all = "/api/v1/settings/lan-discovery/apply-to-folders";
    let error = client.post(all, json!({})).await.error();
    assert_eq!(error.code, ErrorCode::ConfirmNeeded);
    let consequences = error.details.consequences.unwrap();
    assert_eq!(consequences.len(), 1);
    assert_eq!(consequences[0].r#ref, Some(number));
    let confirm = json!({ "confirm": error.details.confirm });
    client.post(all, confirm).await.ok::<Value>();
    let folder: Value = client.get(one).await.ok();
    assert_eq!(folder["switches"][0]["state"], "default");

    let unlink = "/api/v1/folders/77/unlink";
    let error = client.post(unlink, json!({})).await.error();
    let confirm = json!({ "confirm": error.details.confirm });
    client.post(unlink, confirm).await.ok::<Value>();
    client.get(one).await.is(404, ErrorCode::NotFound);
}

#[tokio::test]
async fn the_stand_ins_downloads_move_with_the_clock() {
    let clock = Arc::new(ManualClock::new());
    let changes = Changes::new();
    let stand_in = StandIn::new(Scene::Busy, clock.clone(), changes.clone());
    let open = changes.open(&*clock, Listener::Private).unwrap();
    let videos = FolderRef::new(7_304).unwrap();
    let needed = || stand_in.folder(videos).unwrap().folder.bytes_needed;
    let before = needed();
    clock.advance(Duration::from_secs(10));
    stand_in.step();
    assert_eq!(before - needed(), 120_000_000);
    for what in [Changed::Folder, Changed::Waiting, Changed::Peers] {
        let r#ref = Some(videos);
        let next = open.stream.next(&*clock).await;
        assert_eq!(next, Ok(Event::Changed { what, r#ref }));
    }
    clock.advance(Duration::from_secs(3600));
    stand_in.step();
    assert_eq!(needed(), 0);
}

#[test]
fn a_folder_too_many_is_not_told_to_wait() {
    assert!(check_room(MAX_FOLDERS - 1).is_ok());
    let error = check_room(MAX_FOLDERS).unwrap_err();
    assert_eq!(error.code, ErrorCode::TooMany);
    assert!(error.fix.contains("Unlink"), "{}", error.fix);
}

const STOP: &str = "/api/v1/service/stop";
const RESTART: &str = "/api/v1/service/restart";

#[tokio::test]
async fn stop_and_restart_end_the_service_after_their_answer() {
    for (route, ending) in [(STOP, Ending::Stop), (RESTART, Ending::Restart)] {
        let mut rig = Rig::new();
        let mut client = rig.private().await;
        assert_eq!(rig.ending(), None);
        client.post(route, json!({})).await.ok::<Value>();
        assert_eq!(rig.ending(), Some(ending));
        // Before it has begun to end: whatever answers now is the next one.
        for (method, route) in [
            ("GET", "/api/v1/service"),
            ("POST", STOP),
            ("POST", RESTART),
        ] {
            let mut client = rig.private().await;
            let body = (method == "POST").then(|| json!({}));
            client
                .ask(method, route, body)
                .await
                .is(503, ErrorCode::Stopping);
        }
        assert_eq!(rig.ending(), Some(ending), "the first one counts");
        rig.stop().await;
    }
}

#[tokio::test]
async fn a_client_hears_that_the_service_stops_until_nearly_the_end() {
    let mut rig = Rig::new();
    let server = rig.server.take().unwrap();
    let (done, others) = tokio::sync::oneshot::channel::<()>();
    // The network, say, which takes its time.
    let stop = tokio::spawn(server.stop(async {
        let _ = others.await;
    }));
    while !rig.is_stopping().await {}
    for _ in 0..3 {
        assert!(rig.is_stopping().await);
    }
    done.send(()).unwrap();
    stop.await.unwrap();
    assert!(UnixStream::connect(socket_path(&rig.dir.0)).await.is_err());
}

#[tokio::test]
async fn tm_21_a_browser_restarts_the_service_and_cannot_stop_it() {
    let rig = Rig::new();
    let mut client = rig.page().await.client().await;
    let got = client.post(STOP, json!({})).await;
    got.is(403, ErrorCode::NotAllowedHere);
    let got = client.post(RESTART, json!({ "program": "/tmp/x" })).await;
    got.is(400, ErrorCode::BadRequest);
    assert_eq!(rig.ending(), None);
    client.post(RESTART, json!({})).await.ok::<Value>();
    assert_eq!(rig.ending(), Some(Ending::Restart));
}

#[tokio::test]
async fn tm_29_a_restart_that_is_not_safe_stops_nothing() {
    let rig = Rig::new();
    rig.program.set_exposed(true);
    let mut client = rig.private().await;
    let got = client.post(RESTART, json!({})).await;
    got.is(409, ErrorCode::CannotRestart);
    assert!(got.error().message.contains("/opt/bin"));
    assert_eq!(rig.ending(), None);
    client.get("/api/v1/service").await.ok::<Value>();
    // Stopping starts nothing.
    client.post(STOP, json!({})).await.ok::<Value>();
}

#[tokio::test]
async fn tm_29_a_program_in_a_folder_that_syncs_is_not_started() {
    let dir = TestDir::new();
    let home = dir.0.join("home");
    for made in ["Apps/bin", "Apps/bin/data", "Photos", "service"] {
        std::fs::create_dir_all(home.join(made)).unwrap();
    }
    let mut places = Places::new(home.join("service"), Some(home.clone()), None);
    places.set_program(home.join("Apps/bin/licketysync"));
    for (name, fits) in [
        ("Apps", false),
        ("Apps/bin", false),
        // As on a stick, which has the program and the folders side by side.
        ("Apps/bin/data", true),
        ("Photos", true),
    ] {
        let path = home.join(name);
        for browser in [false, true] {
            let answer = places.check(&path, false, browser, []);
            let code = answer.err().map(|error| error.code);
            assert_eq!(code, (!fits).then_some(ErrorCode::BadPath), "{name}");
        }
        // One that was a folder before the program was started from there.
        assert_eq!(places.shares_program([path.as_path()]), !fits, "{name}");
    }

    // Nor is anything started, or added, when it cannot be told where it is.
    std::fs::write(home.join("file"), "").unwrap();
    places.set_program(home.join("file/bin/licketysync"));
    assert!(places.shares_program([home.join("Photos").as_path()]));
    let answer = places.check(&home.join("Photos"), false, false, []);
    assert_eq!(answer.unwrap_err().code, ErrorCode::BadPath);

    // Where `registry_with` says that the program is.
    for (folder, status) in [("opt", 409), ("home", 200)] {
        let dir = TestDir::new();
        let path = dir.0.join(folder);
        std::fs::create_dir_all(dir.0.join("opt/bin")).unwrap();
        std::fs::create_dir_all(dir.0.join("home")).unwrap();
        let record = Record {
            path,
            folder_id: "id".to_owned(),
            tier: Tier::Read,
            addresses: Vec::new(),
            full_control_seen: None,
            book: FolderBook::new(Some(folder), None, &HAS).unwrap(),
            own: None,
        };
        let first = registry(&dir.0, &Changes::new());
        first.insert(FolderRef::new(77).unwrap(), record).unwrap();
        drop(first);
        let rig = Rig::real_in(dir);
        let mut client = rig.private().await;
        let got = client.post(RESTART, json!({})).await;
        assert_eq!(got.status, status, "{folder}");
        assert_eq!(rig.ending().is_some(), status == 200);
        if status == 409 {
            // What it brought is there still.
            let unlink = "/api/v1/folders/77/unlink";
            let error = client.post(unlink, json!({})).await.error();
            let confirm = json!({ "confirm": error.details.confirm });
            client.post(unlink, confirm).await.ok::<Value>();
            assert_eq!(client.post(RESTART, json!({})).await.status, 409);
        }
    }
}

#[tokio::test]
async fn an_update_is_told() {
    let rig = Rig::new();
    let mut stream = rig.private().await;
    stream.stream("").await;
    stream.event().await;
    let mut client = rig.private().await;
    let mut ready = async || {
        let service: Value = client.get("/api/v1/service").await.ok();
        service.get("update").cloned()
    };
    rig.look().await;
    assert_eq!(ready().await, None);
    for (update, answer) in [(1, Some(json!("ready"))), (0, None)] {
        rig.program.update_to(update);
        assert_eq!(ready().await, answer);
        rig.look().await;
        let mut told = stream.event().await;
        while told == Some(Event::Alive) {
            told = stream.event().await;
        }
        assert_eq!(told, changed(Changed::Service, None));
    }
}

#[tokio::test]
async fn an_update_nobody_would_notice_restarts_the_service() {
    let rig = Rig::real();
    rig.program.update_to(1);
    rig.look().await;
    rig.look().await;
    // Still being installed: the wait begins again.
    rig.program.update_to(2);
    rig.look().await;
    rig.look().await;
    assert_eq!(rig.ending(), None, "still for 15 seconds");
    rig.look().await;
    assert_eq!(rig.ending(), Some(Ending::Restart));
}

#[tokio::test]
async fn an_open_event_stream_holds_no_restart_back() {
    let rig = Rig::new();
    let app = rig.server.as_ref().unwrap().app.clone();
    assert!(app.is_quiet());
    let mut stream = rig.private().await;
    stream.stream("").await;
    assert_eq!(stream.event().await, Some(Event::Open { proof: None }));
    assert!(app.is_quiet());
}

/// A service whose update has been ready for a while.
async fn with_update(rig: Rig) -> Rig {
    rig.program.set_exposed(true);
    rig.program.update_to(1);
    for _ in 0..3 {
        rig.look().await;
    }
    rig.program.set_exposed(false);
    rig
}

#[tokio::test]
async fn an_update_waits_while_someone_would_notice_the_restart() {
    // Not safe to start, until it is.
    let rig = with_update(Rig::real()).await;
    assert_eq!(rig.ending(), None);
    rig.look().await;
    assert_eq!(rig.ending(), Some(Ending::Restart));

    // Somebody signs in, then is signed in, then has signed out.
    let rig = with_update(Rig::real()).await;
    let _code = rig.code().await;
    rig.look().await;
    assert_eq!(rig.ending(), None, "a code");
    let tab = rig.page().await;
    rig.clock.advance(SIGN_IN_CODE_LIFE - UPDATE_LOOK);
    rig.look().await;
    assert_eq!(rig.ending(), None, "a session");
    let mut client = tab.client().await;
    client.ask("DELETE", "/api/v1/session", None).await;
    assert!(client.is_closed().await);
    rig.look().await;
    assert_eq!(rig.ending(), Some(Ending::Restart));

    // A request at work: one whose body is still to come.
    let rig = with_update(Rig::real()).await;
    let mut client = rig.private().await;
    let token = rig.token.expose();
    let head = format!(
        "POST /api/v1/checks HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\n\
         content-type: application/json\r\ncontent-length: 2\r\nexpect: 100-continue\r\n\r\n"
    );
    client.send(&head).await;
    assert_eq!(client.head().await.status, 100);
    rig.look().await;
    assert_eq!(rig.ending(), None, "a request");
    client.send("{}").await;
    assert_ne!(client.answer(false).await.status, 503);
    rig.look().await;
    assert_eq!(rig.ending(), Some(Ending::Restart));

    // Keys that a passphrase opened.
    let rig = with_update(Rig::real()).await;
    make_key_store(&mut rig.private().await).await;
    rig.look().await;
    assert_eq!(rig.ending(), None, "keys");
    // Locked again, they are none to lock.
    let mut rig = rig;
    rig.stop().await;
    let dir = std::mem::replace(&mut rig.dir, TestDir::new());
    drop(rig);
    let rig = with_update(Rig::real_in(dir)).await;
    rig.look().await;
    assert_eq!(rig.ending(), Some(Ending::Restart));
}
