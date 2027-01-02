// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The commands against a small service that answers from a script, over an
//! in-memory pipe, and a terminal that is a list of lines.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::unused_async_trait_impl,
    reason = "test code"
)]

use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::io;
use std::sync::{Arc, Mutex};

use hyper::body::{Body as _, Bytes, Incoming};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, ORIGIN};
use hyper::service::service_fn;
use hyper::{Request, Response};
use licketysync_api::error::KeyProblem;
use licketysync_api::folders::{
    Consequence, ConsequenceKind, Folder, FolderDetail, FolderRef, FolderState, KeyForm, PausedBy,
    Tier,
};
use licketysync_api::issues::PutBackState;
use licketysync_api::peers::Reason;
use licketysync_api::service::{SignInState, UpdateState};
use licketysync_api::settings::{
    ChangedSetting, ConnectivitySetting, FileProblem, NumberSetting, PutBack, SettingId,
    SettingLevel, SettingState, Settings, SettingsFile, Setup, SwitchSetting, TextSetting,
};
use licketysync_api::texts::{
    ADVANCED_NAME, ARCHIVE_NAME, ARCHIVE_OFF, DEVICE_NAME, FOLDERS_NOT_CHECKED, ONLY_WHEN_OPENED,
    OPENS_AGAIN, SIGN_IN_NAME, SIGN_IN_QUESTION, keep_note, test_version_warning,
};
use licketysync_api::{ApiError, ErrorCode, Secret, limits, texts};
use serde_json::{Value, json};
use tokio::io::DuplexStream;

use crate::app::App;
use crate::args;
use crate::client::{Client, Dial};
use crate::console::Console;
use crate::failure::Failure;
use crate::firewall::{Firewall, Walled};
use crate::forget::Forgets;
use crate::open::{Desktop, Ended};
use crate::text::plain;
use licketysync_daemon::forget::{
    Entry, Erased, Found, FoundSettings, KEYRING_ENTRY, KnownFolder, Stays,
};
use licketysync_daemon::hyper_io::{HyperIo, OneBody};

/// In place of a status: the connection ends without an answer.
const GONE: u16 = 0;

/// A request the service saw.
#[derive(Clone, Debug)]
struct Seen {
    /// `METHOD /path?query`, without `/api/v1`.
    route: String,
    token: String,
    body: Value,
}

#[derive(Default)]
struct Script {
    seen: Vec<Seen>,
    /// What each route answers, in turn; the last stays.
    replies: HashMap<String, VecDeque<(u16, Value)>>,
    /// How often nobody is there yet.
    absent: usize,
    /// Whether one that is absent took its token with it.
    gone: bool,
    /// After so many requests, how often nobody is there.
    leaves: Option<(usize, usize)>,
    /// The token file's content, in turn; the last stays.
    tokens: VecDeque<u8>,
}

/// The service.
#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Script>>);

impl Fake {
    fn on(self, route: &str, reply: Value) -> Self {
        self.with(route, 200, reply)
    }

    /// The settings, whether they are asked for or read again.
    fn with_settings(self, settings: Value) -> Self {
        self.on("GET /settings", settings.clone())
            .on("POST /settings/reload", settings)
    }

    fn fail(self, route: &str, code: ErrorCode) -> Self {
        self.with(route, code.status(), json!(ApiError::new(code)))
    }

    fn with(self, route: &str, status: u16, reply: Value) -> Self {
        let mut script = self.0.lock().unwrap();
        let replies = script.replies.entry(route.to_owned()).or_default();
        replies.push_back((status, reply));
        drop(script);
        self
    }

    fn seen(&self) -> Vec<Seen> {
        self.0.lock().unwrap().seen.clone()
    }

    /// The bodies `route` was sent.
    fn bodies(&self, route: &str) -> Vec<Value> {
        let seen = self.seen().into_iter().filter(|seen| seen.route == route);
        seen.map(|seen| seen.body).collect()
    }

    fn reply(&self, seen: Seen) -> (u16, Value) {
        let mut script = self.0.lock().unwrap();
        let replies = script.replies.get_mut(&seen.route);
        let reply = replies.and_then(|replies| {
            if replies.len() > 1 {
                replies.pop_front()
            } else {
                replies.front().cloned()
            }
        });
        script.seen.push(seen);
        reply.unwrap_or_else(|| (404, json!(ApiError::new(ErrorCode::NotFound))))
    }
}

async fn answer(fake: Fake, request: Request<Incoming>) -> io::Result<Response<OneBody>> {
    let header = |name| {
        request
            .headers()
            .get(name)
            .map(|value| value.to_str().unwrap())
    };
    assert_eq!(header(CONTENT_TYPE), Some("application/json"));
    assert_eq!(header(ORIGIN), None);
    let token = header(AUTHORIZATION).unwrap().to_owned();
    let path = request.uri().to_string();
    let path = path.strip_prefix("/api/v1").unwrap();
    let route = format!("{} {path}", request.method());
    let mut body = request.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) =
        std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await
    {
        bytes.extend_from_slice(frame.unwrap().data_ref().unwrap());
    }
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let (status, reply) = fake.reply(Seen { route, token, body });
    if status == GONE {
        return Err(io::ErrorKind::ConnectionReset.into());
    }
    let reply = match reply {
        Value::String(text) => text.into_bytes(),
        reply => serde_json::to_vec(&reply).unwrap(),
    };
    let response = Response::builder().status(status);
    Ok(response.body(OneBody::new(Bytes::from(reply))).unwrap())
}

impl Dial for Fake {
    type Stream = DuplexStream;

    async fn dial(&self) -> Result<DuplexStream, Failure> {
        {
            let mut script = self.0.lock().unwrap();
            let seen = script.seen.len();
            if let Some((_, absent)) = script.leaves.take_if(|(at, _)| *at == seen) {
                script.absent = absent;
            }
            if script.absent > 0 {
                script.absent -= 1;
                return Err(Failure::NotRunning);
            }
        }
        let (ours, theirs) = tokio::io::duplex(1024);
        let fake = self.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request| answer(fake.clone(), request));
            let http = hyper::server::conn::http1::Builder::new();
            let _ = http.serve_connection(HyperIo::new(theirs), service).await;
        });
        Ok(ours)
    }

    fn token(&self) -> Result<Secret, Failure> {
        let mut script = self.0.lock().unwrap();
        if script.gone {
            return Err(Failure::NotRunning);
        }
        let byte = if script.tokens.len() > 1 {
            script.tokens.pop_front()
        } else {
            script.tokens.front().copied()
        };
        Ok(Secret::from_bytes(&[byte.unwrap_or(1); 32]))
    }
}

/// The terminal.
#[derive(Default)]
struct Lines {
    out: Vec<String>,
    notes: Vec<String>,
    /// What is typed, if anyone is there.
    typed: Option<VecDeque<String>>,
    /// What standard input holds.
    piped: VecDeque<String>,
    shown: bool,
}

impl Lines {
    fn typing(words: &[&str]) -> Self {
        Self {
            typed: Some(words.iter().map(|word| (*word).to_owned()).collect()),
            shown: true,
            ..Self::default()
        }
    }

    fn piped(words: &[&str]) -> Self {
        Self {
            piped: words.iter().map(|word| (*word).to_owned()).collect(),
            ..Self::default()
        }
    }

    fn out(&self) -> String {
        self.out.join("\n")
    }

    fn notes(&self) -> String {
        self.notes.join("\n")
    }
}

impl Console for Lines {
    fn print(&mut self, text: &str) -> io::Result<()> {
        self.out.push(text.to_owned());
        Ok(())
    }

    fn print_note(&mut self, text: &str) -> io::Result<()> {
        self.notes.push(text.to_owned());
        Ok(())
    }

    fn can_ask(&self) -> bool {
        self.typed.is_some()
    }

    fn is_shown(&self) -> bool {
        self.shown
    }

    fn read_answer(&mut self, question: &str) -> io::Result<Option<String>> {
        self.print_note(question)?;
        Ok(self.typed.as_mut().and_then(VecDeque::pop_front))
    }

    fn read_secret(&mut self, question: &str) -> io::Result<Secret> {
        self.print_note(question)?;
        let from = self.typed.as_mut().unwrap_or(&mut self.piped);
        Ok(Secret::new(from.pop_front().unwrap_or_default()))
    }

    fn read_key(&mut self, question: &str) -> io::Result<Secret> {
        self.read_secret(question)
    }

    fn at_end(&mut self) -> io::Result<bool> {
        Ok(self.piped.is_empty())
    }

    fn now(&self) -> u64 {
        10 * 60_000
    }
}

/// The computer.
#[derive(Default)]
struct Desk {
    started: usize,
    /// The service ends at once.
    ended: Option<Ended>,
    /// The browser works.
    browser: bool,
    links: Vec<String>,
    told: Vec<String>,
    firewall: Option<Firewall>,
    /// What there is to erase, or why that cannot be told.
    there: Option<Found>,
    refuses: bool,
    /// How erasing it goes.
    erased: Erased,
    /// What was done with it, in turn.
    done: Vec<&'static str>,
}

impl Desktop for Desk {
    fn start_service(&mut self) -> Result<(), Failure> {
        self.started += 1;
        Ok(())
    }

    fn ended(&mut self) -> Option<Ended> {
        self.ended
    }

    async fn open_browser(&mut self, link: &Secret) -> bool {
        self.links.push(link.expose().to_owned());
        self.browser
    }

    fn tell(&mut self, text: &str) {
        self.told.push(text.to_owned());
    }
}

impl Walled for Desk {
    fn firewall(&self) -> Option<Firewall> {
        self.firewall
    }
}

impl Forgets for Desk {
    fn find(&mut self) -> Result<Option<Found>, Failure> {
        self.done.push("find");
        if self.refuses {
            return Err(Failure::said("not LicketySync's"));
        }
        Ok(self.there.clone())
    }

    fn erase(&mut self) -> Erased {
        self.done.push("erase");
        self.erased.clone()
    }

    fn leave(&mut self) {
        self.done.push("leave");
    }
}

/// What a command left behind.
struct Ran {
    result: Result<(), Failure>,
    console: Lines,
    desk: Desk,
}

impl Ran {
    fn code(&self) -> u8 {
        self.result.as_ref().map_or_else(Failure::code, |()| 0)
    }

    fn why(&self) -> String {
        self.result.as_ref().unwrap_err().to_string()
    }
}

async fn run_on(fake: &Fake, console: Lines, mut desk: Desk, line: &[&str]) -> Ran {
    let line = std::iter::once("licketysync").chain(line.iter().copied());
    let options = args::parse(&line.map(OsString::from).collect::<Vec<_>>()).unwrap();
    let mut app = App {
        client: Client::new(fake.clone()),
        console,
        json: options.json,
        yes: options.yes,
    };
    let result = crate::command_with(&mut app, options.command, &mut desk).await;
    let console = app.console;
    Ran {
        result,
        console,
        desk,
    }
}

async fn run(fake: &Fake, console: Lines, line: &[&str]) -> Ran {
    run_on(fake, console, Desk::default(), line).await
}

fn folder(number: u64, name: &str) -> Folder {
    Folder {
        r#ref: FolderRef::new(number).unwrap(),
        name: name.to_owned(),
        tier: Tier::Write,
        state: FolderState::Paused,
        by: Some(PausedBy::Person),
        issue: None,
        size: 2_500_000,
        files: 3,
        bytes_needed: 0,
        peers_connected: 2,
        waiting: 1,
        issues: 0,
    }
}

fn connectivity(id: SettingId, state: SettingState) -> ConnectivitySetting {
    let default = id.recommended();
    ConnectivitySetting {
        id,
        state,
        default,
        effective: match state {
            SettingState::Unconfirmed => SettingLevel::Off,
            SettingState::Default => default,
            SettingState::At(level) => level,
        },
        restarts: false,
        in_file: None,
    }
}

/// The settings with two connections, both at `state`.
fn settings(state: SettingState) -> Settings {
    let ids = [SettingId::LanDiscovery, SettingId::HolePunching];
    let answered = state != SettingState::Unconfirmed;
    Settings {
        revision: 5,
        setup: Setup {
            answered,
            ask: if answered { Vec::new() } else { ids.to_vec() },
        },
        connectivity: ids.map(|id| connectivity(id, state)).to_vec(),
        device_name: TextSetting {
            value: "Desk".to_owned(),
            default: "desk".to_owned(),
        },
        archive_days: Some(NumberSetting {
            value: 30,
            default: 30,
        }),
        advanced: SwitchSetting {
            value: false,
            default: false,
        },
        file: None,
    }
}

/// A new device: the setup is not answered, and answering works.
fn new_device() -> Fake {
    Fake::default()
        .with_settings(json!(settings(SettingState::Unconfirmed)))
        .on("PATCH /settings", json!(settings(SettingState::Default)))
}

/// A device with one folder.
fn with_folder() -> Fake {
    Fake::default().on("GET /folders", json!({ "items": [folder(7, "Photos")] }))
}

/// The settings with a file that is right.
fn filed(state: SettingState) -> Settings {
    let mut settings = settings(state);
    settings.file = Some(SettingsFile {
        path: "/c/settings.ini".to_owned(),
        managed: false,
        problem: None,
        changed: Vec::new(),
    });
    settings
}

/// The same, whose file has a wrong line.
fn wrong_file(state: SettingState) -> Settings {
    let mut settings = filed(state);
    let file = settings.file.as_mut().unwrap();
    file.problem = Some(FileProblem {
        line: Some(7),
        text: Some("lan-discovery = of".to_owned()),
        message: "Line 7 of settings.ini is not right.".to_owned(),
        fix: "Use off, on or default.".to_owned(),
        off: vec![SettingId::LanDiscovery],
        put_back: Some(PutBack::LastGood),
    });
    settings
}

/// The same, whose file somebody changed.
fn changed_file() -> Settings {
    let mut settings = filed(SettingState::Default);
    let file = settings.file.as_mut().unwrap();
    file.changed = vec![ChangedSetting {
        name: "lan-discovery".to_owned(),
        before: "off".to_owned(),
        after: "default".to_owned(),
    }];
    settings
}

/// What nobody confirmed, with what the file says of each.
fn unconfirmed(in_file: [Option<SettingState>; 2], managed: bool) -> Settings {
    let mut settings = filed(SettingState::Unconfirmed);
    for (setting, said) in settings.connectivity.iter_mut().zip(in_file) {
        setting.in_file = said;
    }
    settings.file.as_mut().unwrap().managed = managed;
    settings
}

/// Whether `out` has every part.
fn has_all(out: &str, parts: &[&str]) {
    for part in parts {
        assert!(out.contains(part), "{part} in {out}");
    }
}

/// What tells of [`wrong_file`].
const WRONG: [&str; 7] = [
    "Line 7 of settings.ini is not right.",
    "  The line says: \"lan-discovery = of\"",
    "Use off, on or default.",
    "Until this is fixed, \"Find devices on my network\" is off",
    "/c/settings.ini",
    "settings reset --last-good",
    OPENS_AGAIN,
];
const CHANGED: [&str; 2] = [
    "changed outside LicketySync",
    "Find devices on my network: was Off, now Recommended",
];

fn service(prompt: bool, key_store: &str) -> Value {
    json!({
        "version": "1.2.3", "platform": "linux", "device_name": "Desk", "device_id": "id",
        "key_store": key_store, "prompt": prompt,
        "setup_answered": true,
    })
}

/// A service without a prompt, whose key store this opens.
fn opened_by(lock: &str, key_store: &str) -> Value {
    let mut service = service(false, key_store);
    service["key_store_lock"] = lock.into();
    service
}

/// A service with a passphrase and no prompt.
fn with_passphrase(key_store: &str) -> Value {
    opened_by("passphrase", key_store)
}

/// What confirming does, to the folder 7 and its 3 files.
fn confirm_needed(value: &str, message: &str) -> Value {
    let consequence = Consequence {
        kind: ConsequenceKind::FolderUnlinked,
        message: message.to_owned(),
        r#ref: FolderRef::new(7),
        setting: None,
        files: Some(3),
    };
    json!(ApiError::confirm_needed(
        vec![consequence],
        value.to_owned()
    ))
}

#[tokio::test]
async fn the_token_is_read_once_more_when_the_service_started_again() {
    let fake = with_folder().with_settings(json!(settings(SettingState::Default)));
    fake.0.lock().unwrap().tokens = VecDeque::from([1, 2]);
    let fake = fake
        .fail("POST /checks", ErrorCode::SignedOut)
        .on("POST /checks", json!({}));
    let fake = fake.on("GET /issues?top=20", json!({ "items": [], "count": 0 }));
    assert_eq!(run(&fake, Lines::default(), &["doctor"]).await.code(), 0);
    let tokens: Vec<_> = fake
        .seen()
        .into_iter()
        .take(2)
        .map(|seen| seen.token)
        .collect();
    let bearer = |byte| format!("Bearer {}", Secret::from_bytes(&[byte; 32]).expose());
    assert_eq!(tokens, [bearer(1), bearer(2)]);

    let fake = Fake::default().fail("POST /checks", ErrorCode::SignedOut);
    assert_eq!(run(&fake, Lines::default(), &["doctor"]).await.code(), 1);
    assert_eq!(fake.seen().len(), 2);
}

#[tokio::test]
async fn a_list_is_read_to_its_last_page() {
    let odd = json!({ "ref": 9, "new-field": 1 });
    let mut second = json!(folder(9, "Music"));
    second["new-field"] = odd["new-field"].clone();
    let fake = Fake::default()
        .on(
            "GET /folders",
            json!({ "items": [folder(7, "Photos")], "next": 4 }),
        )
        .on("GET /folders?after=4", json!({ "items": [second] }));
    let ran = run(&fake, Lines::default(), &["folder", "list"]).await;
    let out = ran.console.out();
    assert!(
        out.contains("Photos") && out.contains("Music") && out.contains("2.5 MB"),
        "{out}"
    );

    // As JSON, one list, with what this version does not know.
    let ran = run(&fake, Lines::default(), &["folder", "list", "--json"]).await;
    let list: Value = serde_json::from_str(&ran.console.out()).unwrap();
    assert_eq!(list["items"][0]["name"], "Photos");
    assert_eq!(list["items"][1]["new-field"], 1);
    assert_eq!(list.get("next"), None);
}

#[tokio::test]
async fn tm_20_names_from_elsewhere_reach_the_terminal_without_control_characters() {
    let name = "\u{1b}]0;x\u{7}Pho\ntos";
    let fake = Fake::default().on("GET /folders", json!({ "items": [folder(7, name)] }));
    for line in [vec!["folder", "list"], vec!["folder", "list", "--json"]] {
        let ran = run(&fake, Lines::default(), &line).await;
        assert!(
            !ran.console
                .out
                .iter()
                .any(|line| line.contains(char::is_control))
        );
        assert!(ran.console.out().contains("tos"));
    }

    // Beside the answer, in a question and in an error too.
    let fake = fake.with("POST /folders/7/unlink", 409, confirm_needed("c", name));
    let line = ["folder", "unlink", "7"];
    let ran = run(&fake, Lines::typing(&["no"]), &line).await;
    let mut console = ran.console;
    console.line(name).unwrap();
    console.ask(name).unwrap();
    console.secret(name).unwrap();
    console.secret_key(name).unwrap();
    console.key(name).unwrap();
    crate::report(&mut console, &Failure::said(name), false);
    let all = [console.out, console.notes].concat();
    assert!(all.len() > 7 && all.iter().any(|line| line.contains("tos")));
    assert!(
        !all.iter().any(|line| line.contains(char::is_control)),
        "{all:?}"
    );
}

#[test]
fn tm_20_what_was_typed_is_repeated_without_control_characters() {
    let name = "b\u{1b}]0;x\u{7}\u{1b}[31mred";
    let dashes = format!("--{name}");
    let setting = format!("{name}=on");
    for line in [
        &["waiting", "Photos", "a", name][..],
        &["waiting", "Photos", &dashes],
        &["settings", "set", &setting],
        &[name],
    ] {
        let line = std::iter::once("licketysync").chain(line.iter().copied());
        let error = args::parse(&line.map(OsString::from).collect::<Vec<_>>()).unwrap_err();
        let mut console = Lines::default();
        assert_eq!(crate::explain(&mut console, &error), 2);
        assert!(console.out.is_empty() && console.notes().contains("[31mred"));
        let clean = |line: &String| !line.contains(char::is_control);
        assert!(console.notes.iter().all(clean), "{:?}", console.notes);
    }
    // Help was asked for, so it is the answer.
    let error = args::parse(&["licketysync", "--help"].map(OsString::from)).unwrap_err();
    let mut console = Lines::default();
    assert_eq!(crate::explain(&mut console, &error), 0);
    assert!(console.notes.is_empty() && console.out().contains("Exit codes"));
}

#[cfg(unix)]
#[test]
fn a_program_without_a_page_says_so() {
    use licketysync_daemon::page::Page;
    let mut console = Lines::default();
    assert!(crate::page_to_show(&mut console, None).is_empty());
    assert_eq!(
        console.notes(),
        "This build of LicketySync has no web page."
    );
    let mut console = Lines::default();
    let page = Page::built_in([b"page"; 6]);
    assert!(!crate::page_to_show(&mut console, Some(page)).is_empty());
    assert_eq!(console.notes(), "");
}

#[test]
fn nobody_left_to_read_is_nothing_to_report() {
    let mut console = Lines::default();
    let gone = Failure::from(io::Error::from(io::ErrorKind::BrokenPipe));
    crate::report(&mut console, &gone, false);
    assert_eq!(console.notes(), "");
    let full = Failure::from(io::Error::from(io::ErrorKind::StorageFull));
    crate::report(&mut console, &full, false);
    assert_eq!(console.notes.len(), 1);
}

/// A folder with everything there is to say about it.
fn detail(number: u64, place: &str) -> FolderDetail {
    FolderDetail {
        folder: folder(number, "Photos"),
        revision: 1,
        path: place.to_owned(),
        folder_id: "abc".to_owned(),
        switches: vec![connectivity(SettingId::HolePunching, SettingState::Default)],
        tell_large_changes: Some(true),
        archive_days: Some(NumberSetting {
            value: 30,
            default: 30,
        }),
    }
}

#[tokio::test]
async fn a_folder_is_found_by_name_or_number() {
    let two = [folder(7, "Photos"), folder(8, "Photos"), folder(9, "Music")];
    let fake = Fake::default()
        .on("GET /folders", json!({ "items": two }))
        .on("GET /folders/7", json!(detail(7, "/a/Photos")))
        .on("GET /folders/8", json!(detail(8, "/b/Photos")))
        .on("POST /folders/8/pause", json!({}))
        .on("POST /folders/9/resume", json!({}));
    let ran = run(&fake, Lines::default(), &["folder", "pause", "Photos"]).await;
    assert!(ran.why().contains("7 (/a/Photos), 8 (/b/Photos)"));
    assert_eq!(
        run(&fake, Lines::default(), &["folder", "pause", "8"])
            .await
            .code(),
        0
    );
    assert_eq!(
        run(&fake, Lines::default(), &["folder", "resume", "Music"])
            .await
            .code(),
        0
    );
    let ran = run(&fake, Lines::default(), &["folder", "pause", "Films"]).await;
    assert!(ran.why().contains("no folder called \"Films\""));
}

#[tokio::test]
async fn a_folder_is_shown_with_everything() {
    let fake = with_folder().on("GET /folders/7", json!(detail(7, "/home/me/Photos")));
    let ran = run(&fake, Lines::default(), &["folder", "show", "Photos"]).await;
    let out = ran.console.out();
    for part in [
        "/home/me/Photos",
        "3 files, 2.5 MB",
        "You are told",
        "As on this device",
        "30 days",
        "abc",
    ] {
        assert!(out.contains(part), "{part} in {out}");
    }
    assert!(!out.contains("join the folder"));

    // Its key is gone, which no issue tells.
    let mut gone = detail(7, "/home/me/Photos");
    gone.folder.state = FolderState::Problem;
    let fake = with_folder().on("GET /folders/7", json!(gone));
    let ran = run(&fake, Lines::default(), &["folder", "show", "Photos"]).await;
    let out = ran.console.out().replace('\n', " ");
    assert!(out.contains("join the folder again with its key"), "{out}");
}

#[tokio::test]
async fn unlinking_says_what_it_does_and_asks() {
    let route = "POST /folders/7/unlink";
    let fake = || {
        with_folder()
            .with(route, 409, confirm_needed("c1", "It stops syncing here."))
            .on(route, json!({}))
    };
    let line = ["folder", "unlink", "Photos"];

    let agreed = fake();
    let ran = run(&agreed, Lines::typing(&["yes"]), &line).await;
    assert_eq!(ran.code(), 0);
    assert!(
        ran.console
            .notes()
            .contains("- \"Photos\", 3 files: It stops syncing here.")
    );
    assert_eq!(
        agreed.bodies(route),
        [json!({}), json!({ "confirm": "c1" })]
    );

    for typed in [&["no"][..], &["what"], &[""], &[]] {
        let refused = fake();
        let ran = run(&refused, Lines::typing(typed), &line).await;
        assert_eq!(
            (ran.code(), ran.why()),
            (1, "Nothing was changed.".to_owned())
        );
        assert_eq!(refused.bodies(route).len(), 1);
    }

    // In a script it shows the same and needs --yes.
    let script = fake();
    let ran = run(&script, Lines::default(), &line).await;
    assert_eq!(ran.code(), 1);
    assert!(ran.why().contains("--yes"));
    assert_eq!(script.bodies(route).len(), 1);
    let script = fake();
    let ran = run(
        &script,
        Lines::default(),
        &["folder", "unlink", "Photos", "--yes"],
    )
    .await;
    assert_eq!(ran.code(), 0);
    assert_eq!(script.bodies(route).len(), 2);
}

#[tokio::test]
async fn a_request_whose_consequences_changed_is_asked_about_again() {
    let route = "POST /folders/7/unlink";
    let fake = with_folder()
        .with(route, 409, confirm_needed("c1", "One thing."))
        .with(route, 409, confirm_needed("c2", "Another thing."));
    let ran = run(
        &fake,
        Lines::typing(&["yes", "no"]),
        &["folder", "unlink", "7"],
    )
    .await;
    assert_eq!(ran.code(), 1);
    assert!(ran.console.notes().contains("Another thing."));
    // One that never settles ends.
    let ran = run(&fake, Lines::default(), &["folder", "unlink", "7", "--yes"]).await;
    assert!(ran.why().contains("keeps changing"));
}

#[tokio::test]
async fn tm_25_yes_sets_every_shown_setting_to_default() {
    let expected = json!({ "revision": 5, "connectivity": [
        { "id": "lan-discovery", "state": "default" },
        { "id": "hole-punching", "state": "default" },
    ]});
    let fake = new_device();
    let ran = run(&fake, Lines::typing(&["yes"]), &["setup"]).await;
    assert_eq!(ran.code(), 0);
    assert_eq!(
        fake.bodies("PATCH /settings"),
        std::slice::from_ref(&expected)
    );
    let out = ran.console.out();
    for id in [SettingId::LanDiscovery, SettingId::HolePunching] {
        let text = id.text();
        for part in [text.name, text.gives, text.shows, id.recommended().label()] {
            assert!(out.contains(&plain(part)), "{part}");
        }
    }

    let fake = new_device();
    let ran = run(
        &fake,
        Lines::default(),
        &["setup", "--recommended", "--json"],
    )
    .await;
    assert_eq!(fake.bodies("PATCH /settings"), [expected]);
    let answer: Value = serde_json::from_str(&ran.console.out()).unwrap();
    assert_eq!(answer["setup"]["answered"], true);
}

#[tokio::test]
async fn a_test_version_says_so_before_the_setup_asks() {
    let Some(warning) = test_version_warning(env!("CARGO_PKG_VERSION")) else {
        return;
    };
    // With an answer, without one, and where nothing can be asked.
    for typed in [&["yes"][..], &["no"], &[]] {
        let ran = run(&new_device(), Lines::typing(typed), &["setup"]).await;
        let out = ran.console.out();
        let first = plain(SettingId::LanDiscovery.text().name);
        assert!(out.find(warning).unwrap() < out.find(&first).unwrap());
    }
    // Also when the settings file has to be put right first.
    let fake = Fake::default().with_settings(json!(wrong_file(SettingState::Unconfirmed)));
    let ran = run(&fake, Lines::default(), &["setup"]).await;
    assert!(ran.console.out().contains(warning));
    // With --json it stays out of the answer.
    let ran = run(
        &new_device(),
        Lines::default(),
        &["setup", "--recommended", "--json"],
    )
    .await;
    assert!(ran.console.notes().contains(warning));
    assert!(!ran.console.out().contains(warning));
}

#[tokio::test]
async fn tm_25_no_answer_sends_nothing() {
    let typed: [&[&str]; 6] = [
        &[],
        &["no"],
        &["no", "on"],
        &["no", "on", "off"],
        &["no", "on", "off", "no"],
        &["no", "maybe", "on"],
    ];
    for typed in typed {
        let fake = new_device();
        let ran = run(&fake, Lines::typing(typed), &["setup"]).await;
        assert_eq!(ran.code(), 1, "{typed:?}");
        assert!(
            ran.console
                .out()
                .contains("settings set lan-discovery=VALUE")
        );
        assert_eq!(fake.bodies("PATCH /settings").len(), 0, "{typed:?}");
    }
    let fake = new_device();
    let ran = run(&fake, Lines::default(), &["setup"]).await;
    assert_eq!(ran.code(), 1);
    assert!(ran.console.out().contains("setup --recommended"));
    assert!(ran.console.out().contains("hole-punching=VALUE   (off, on"));
    assert_eq!(fake.bodies("PATCH /settings").len(), 0);
}

#[tokio::test]
async fn tm_25_after_no_only_what_the_person_picked_is_sent() {
    let fake = new_device();
    let typed = ["no", "sometimes", "OFF", "", "yes"];
    let ran = run(&fake, Lines::typing(&typed), &["setup"]).await;
    assert_eq!(ran.code(), 0);
    let expected = json!({ "revision": 5, "connectivity": [
        { "id": "lan-discovery", "state": "off" },
        { "id": "hole-punching", "state": "default" },
    ]});
    assert_eq!(fake.bodies("PATCH /settings"), [expected]);
}

const SIGN_IN_START: &str = "/service/sign-in-start";

/// A new device whose system answers so about the start at sign-in.
fn new_device_that_starts(state: SignInState) -> Fake {
    new_device()
        .on(&format!("GET {SIGN_IN_START}"), json!({ "state": state }))
        .on(&format!("POST {SIGN_IN_START}"), json!({ "state": "on" }))
}

#[tokio::test]
async fn the_setup_asks_last_about_the_start_at_sign_in() {
    let turned = |fake: &Fake| fake.bodies(&format!("POST {SIGN_IN_START}"));
    // Yes is chosen, so Enter is enough; an end of the input is no answer.
    for (typed, on) in [
        (&["yes", ""][..], true),
        (&["yes", "YES"], true),
        (&["yes", "no"], false),
        (&["yes", "maybe"], false),
        (&["yes"], false),
    ] {
        let fake = new_device_that_starts(SignInState::Off);
        let ran = run(&fake, Lines::typing(typed), &["setup"]).await;
        assert_eq!(ran.code(), 0, "{typed:?}");
        assert_eq!(turned(&fake).len(), usize::from(on), "{typed:?}");
        assert_eq!(ran.console.out().contains(ONLY_WHEN_OPENED), !on);
        if on {
            assert_eq!(turned(&fake), [json!({ "on": true })]);
            // The settings first.
            let seen = fake.seen();
            let at = |method: &str| seen.iter().position(|seen| seen.route.starts_with(method));
            assert!(at("PATCH") < at(&format!("POST {SIGN_IN_START}")));
        }
        assert!(ran.console.notes().contains(SIGN_IN_QUESTION));
    }
    // Nothing is asked about what is decided already, or cannot be.
    for state in SignInState::ALL.iter().filter(|s| **s != SignInState::Off) {
        let fake = new_device_that_starts(*state);
        let ran = run(&fake, Lines::typing(&["yes", "yes"]), &["setup"]).await;
        assert_eq!((ran.code(), turned(&fake).len()), (0, 0), "{state}");
        assert!(!ran.console.notes().contains(SIGN_IN_QUESTION));
    }
    // A setup without questions registers nothing, and says what does.
    let fake = new_device_that_starts(SignInState::Off);
    let line = ["setup", "--recommended"];
    let ran = run(&fake, Lines::typing(&["yes"]), &line).await;
    assert_eq!((ran.code(), turned(&fake).len()), (0, 0));
    assert!(
        ran.console
            .out()
            .contains("licketysync start-at-sign-in on")
    );

    // What goes wrong is said, and the setup is answered all the same.
    let fake = new_device()
        .on(&format!("GET {SIGN_IN_START}"), json!({ "state": "off" }))
        .fail(
            &format!("POST {SIGN_IN_START}"),
            ErrorCode::CannotStartAtSignIn,
        );
    let ran = run(&fake, Lines::typing(&["yes", ""]), &["setup"]).await;
    assert_eq!(ran.code(), 0);
    let said = ran.console.out();
    assert!(
        said.contains(ErrorCode::CannotStartAtSignIn.message()),
        "{said}"
    );
}

#[tokio::test]
async fn the_start_at_sign_in_is_shown_and_changed() {
    let now = json!({ "state": "another-copy", "other": "/old/licketysync" });
    let fake = Fake::default().on(&format!("GET {SIGN_IN_START}"), now.clone());
    let ran = run(&fake, Lines::default(), &["start-at-sign-in"]).await;
    assert_eq!(ran.code(), 0);
    let label = SignInState::AnotherCopy.label();
    has_all(&ran.console.out(), &[label, "/old/licketysync"]);
    let line = ["start-at-sign-in", "--json"];
    let ran = run(&fake, Lines::default(), &line).await;
    let shown: Value = serde_json::from_str(&ran.console.out()).unwrap();
    assert_eq!(shown, now);
    assert!(
        fake.seen()
            .iter()
            .all(|seen| !seen.route.starts_with("POST"))
    );

    for on in [true, false] {
        let word = if on { "on" } else { "off" };
        let route = format!("POST {SIGN_IN_START}");
        let fake = Fake::default().on(&route, json!({ "state": word }));
        let ran = run(&fake, Lines::default(), &["start-at-sign-in", word]).await;
        assert_eq!(ran.code(), 0);
        assert_eq!(fake.bodies(&route), [json!({ "on": on })]);
        let line = format!("{SIGN_IN_NAME}: {}", SignInState::from_word(word).label());
        assert_eq!(ran.console.out, [line]);
        let fake = Fake::default().fail(&route, ErrorCode::CannotStartAtSignIn);
        let ran = run(&fake, Lines::default(), &["start-at-sign-in", word]).await;
        assert_eq!(ran.code(), 1);
    }

    // The settings' list has it, whatever the system says.
    let list = ["settings", "list"];
    let settings = || Fake::default().with_settings(json!(settings(SettingState::Default)));
    let route = format!("GET {SIGN_IN_START}");
    let fake = settings().on(&route, json!({ "state": "off-in-system" }));
    let out = run(&fake, Lines::default(), &list).await.console.out();
    assert!(out.contains(SignInState::OffInSystem.label()), "{out}");
    let fake = settings().fail(&route, ErrorCode::CannotStartAtSignIn);
    let ran = run(&fake, Lines::default(), &list).await;
    assert_eq!(ran.code(), 0);
}

#[tokio::test]
async fn an_answered_setup_asks_nothing() {
    let fake = Fake::default().with_settings(json!(settings(SettingState::Default)));
    let ran = run(&fake, Lines::typing(&[]), &["setup"]).await;
    assert_eq!(ran.code(), 0);
    assert_eq!(fake.seen().len(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn tm_25_no_answer_makes_no_folder() {
    let line = ["folder", "add", "/data/x"];
    let fake = new_device().fail("POST /folders", ErrorCode::SetupUnanswered);
    let ran = run(&fake, Lines::typing(&["no"]), &line).await;
    assert_eq!(ran.code(), 1);
    assert_eq!(fake.bodies("POST /folders").len(), 1);

    let fake = fake.on("POST /folders", json!({ "ref": 7 }));
    let ran = run(&fake, Lines::default(), &line).await;
    assert_eq!(ran.code(), 1);
    assert!(
        ran.console
            .notes()
            .contains("licketysync setup --recommended")
    );

    // At a terminal the setup comes first, then the folder.
    let fake = new_device()
        .fail("POST /folders", ErrorCode::SetupUnanswered)
        .on("POST /folders", json!({ "ref": 7 }));
    let json = ["folder", "add", "/data/x", "--create", "--json"];
    let ran = run(&fake, Lines::typing(&["yes"]), &json).await;
    assert_eq!(ran.code(), 0);
    assert_eq!(ran.console.out, ["{\"ref\":7}"]);
    let body = json!({ "path": "/data/x", "create": true });
    assert_eq!(fake.bodies("POST /folders"), [body.clone(), body]);
}

#[tokio::test]
async fn settings_are_listed_with_what_is_not_answered() {
    let fake = new_device();
    let ran = run(&fake, Lines::default(), &["settings", "list"]).await;
    let out = ran.console.out();
    assert!(out.contains("settings set hole-punching=VALUE"), "{out}");
    assert!(
        out.contains("Desk") && out.contains("archive-days"),
        "{out}"
    );

    let line = ["settings", "set", "lan-discovery=default", "advanced=on"];
    let ran = run(&fake, Lines::default(), &line).await;
    assert_eq!(ran.code(), 0);
    let sent = json!({
        "revision": 5, "advanced": true,
        "connectivity": [{ "id": "lan-discovery", "state": "default" }],
    });
    assert_eq!(fake.bodies("PATCH /settings"), [sent]);
    let out = ran.console.out();
    assert!(
        out.contains("lan-discovery") && !out.contains("hole-punching"),
        "{out}"
    );
}

#[tokio::test]
async fn the_settings_are_listed_with_what_their_file_needs() {
    let off = SettingState::At(SettingLevel::Off);
    let mut aside = wrong_file(SettingState::Default);
    let file = aside.file.as_mut().unwrap();
    file.problem.as_mut().unwrap().put_back = Some(PutBack::Nothing);
    let all = [
        "Nobody confirmed these on this device",
        "/c/settings.ini, says:\n  Find devices on my network: Off",
        "settings confirm",
    ];
    for (settings, parts, not) in [
        (
            wrong_file(SettingState::Default),
            &WRONG[..],
            "Set it aside",
        ),
        (aside, &["Set it aside: "], OPENS_AGAIN),
        (changed_file(), &CHANGED[..], "What to do"),
        (
            unconfirmed([Some(off), Some(SettingState::Default)], false),
            &all[..],
            "=VALUE",
        ),
        (
            unconfirmed([Some(off), None], false),
            &["=VALUE"][..],
            "says:",
        ),
        // What the service would refuse is not suggested.
        (
            unconfirmed([Some(off), None], true),
            &["not answered yet", "hole-punching = default"][..],
            "=VALUE",
        ),
    ] {
        let fake = Fake::default().with_settings(json!(settings));
        let ran = run(&fake, Lines::default(), &["settings", "list"]).await;
        let out = ran.console.out();
        has_all(&out, parts);
        has_all(&out, &["LicketySync's settings are "]);
        assert!(!out.contains(not), "{not} in {out}");
    }

    // They are named after a reload and a reset too.
    let open = json!(unconfirmed([None, None], false));
    let fake = Fake::default()
        .on("POST /settings/reload", open.clone())
        .on("POST /settings/put-back", open);
    for line in [
        &["settings", "reload"][..],
        &["settings", "reset", "--last-good"],
    ] {
        let ran = run(&fake, Lines::default(), line).await;
        has_all(&ran.console.out(), &["Not answered yet", "=VALUE"]);
    }
}

#[tokio::test]
async fn what_the_service_does_not_have_yet_is_not_listed() {
    let mut now = settings(SettingState::Default);
    now.archive_days = None;
    let mut folder = detail(7, "/a/Photos");
    (folder.archive_days, folder.tell_large_changes) = (None, None);
    let without = with_folder()
        .with_settings(json!(now))
        .on("GET /folders/7", json!(folder));
    let line = ["settings", "set", "archive-days=9", "advanced=on"];
    let ran = run(&without, Lines::default(), &line).await;
    assert_eq!(ran.code(), 1);
    let said = format!("{:?}", ran.result);
    assert!(said.contains("no archive-days"), "{said}");
    assert_eq!(without.bodies("PATCH /settings"), [] as [Value; 0]);
    let with = with_folder()
        .with_settings(json!(settings(SettingState::Default)))
        .on("GET /folders/7", json!(detail(7, "/a/Photos")));
    for (fake, shown) in [(without, false), (with, true)] {
        let ran = run(&fake, Lines::default(), &["settings", "list"]).await;
        let out = ran.console.out();
        assert_eq!(out.contains(ARCHIVE_NAME), shown, "{out}");
        assert!(out.contains(DEVICE_NAME) && out.contains(ADVANCED_NAME));
        let ran = run(&fake, Lines::default(), &["folder", "show", "7"]).await;
        let out = ran.console.out();
        assert_eq!(out.contains(ARCHIVE_NAME), shown, "{out}");
        assert_eq!(out.contains("Large changes:"), shown, "{out}");
    }
}

#[tokio::test]
async fn tm_35_an_archive_of_no_days_says_what_that_means() {
    for (days, warned) in [(0, true), (1, false)] {
        let mut now = settings(SettingState::Default);
        now.archive_days.as_mut().unwrap().value = days;
        let mut folder = detail(7, "/a/Photos");
        folder.archive_days.as_mut().unwrap().value = days;
        let fake = with_folder()
            .with_settings(json!(now))
            .on("PATCH /settings", json!(now))
            .on("GET /folders/7", json!(folder));
        let set = format!("archive-days={days}");
        for line in [
            &["settings", "set", &set][..],
            &["settings", "list"],
            &["folder", "show", "7"],
        ] {
            let ran = run(&fake, Lines::default(), line).await;
            assert_eq!(ran.code(), 0, "{line:?}");
            let out = ran.console.out();
            assert_eq!(out.contains(ARCHIVE_OFF), warned, "{line:?}: {out}");
        }
    }
}

#[tokio::test]
async fn tm_25_reset_sets_every_setting_to_default() {
    let fake = Fake::default().on(
        "POST /settings/put-back",
        json!(settings(SettingState::Default)),
    );
    let ran = run(&fake, Lines::default(), &["settings", "reset"]).await;
    assert_eq!(ran.code(), 0);
    let sent = json!({ "defaults": true });
    assert_eq!(fake.bodies("POST /settings/put-back"), [sent]);
    let out = ran.console.out();
    assert!(
        out.contains("lan-discovery") && out.contains("hole-punching"),
        "{out}"
    );
    let line = ["settings", "reset", "--last-good"];
    let ran = run(&fake, Lines::default(), &line).await;
    assert_eq!(ran.code(), 0);
    assert!(
        ran.console
            .out()
            .contains("Nothing is wrong with your settings file now.")
    );
    // The file was right already, but for an edit.
    let edited = Fake::default().on("POST /settings/put-back", json!(changed_file()));
    let ran = run(&edited, Lines::default(), &line).await;
    has_all(&ran.console.out(), &CHANGED);
    let sent = &fake.bodies("POST /settings/put-back")[1];
    assert_ne!(sent["defaults"], true);
}

#[tokio::test]
async fn a_reload_says_what_is_wrong_and_what_was_changed() {
    let reload = |settings: Settings| {
        Fake::default()
            .on("POST /settings/reload", json!(settings))
            .on("POST /settings/seen", json!(filed(SettingState::Default)))
    };
    let line = ["settings", "reload"];
    let fake = reload(wrong_file(SettingState::Default));
    let ran = run(&fake, Lines::typing(&[]), &line).await;
    assert_eq!(ran.code(), 1);
    has_all(&ran.console.out(), &WRONG);
    assert!(!ran.console.out().contains("Nothing is wrong"));
    let ran = run(&fake, Lines::default(), &["settings", "reload", "--json"]).await;
    assert_eq!(ran.code(), 1);
    let answer: Value = serde_json::from_str(&ran.console.out()).unwrap();
    assert_eq!(answer["file"]["problem"]["line"], 7);

    // Only a person has seen what was changed.
    let to_a_file = Lines {
        shown: false,
        ..Lines::typing(&[])
    };
    for (console, json, seen) in [
        (to_a_file, false, 0),
        (Lines::typing(&[]), false, 1),
        (Lines::default(), false, 0),
        (Lines::typing(&[]), true, 0),
    ] {
        let fake = reload(changed_file());
        let line = ["settings", "reload", "--json"];
        let ran = run(&fake, console, &line[..if json { 3 } else { 2 }]).await;
        assert_eq!(ran.code(), 0);
        if !json {
            has_all(&ran.console.out(), &CHANGED);
        }
        let sent = fake.bodies("POST /settings/seen");
        assert_eq!(sent, vec![json!({ "revision": 5 }); seen]);
    }
    let fake = reload(filed(SettingState::Default));
    let out = run(&fake, Lines::typing(&[]), &line).await.console.out();
    assert_eq!(out, "Nothing is wrong with the settings file.");
    assert_eq!(fake.bodies("POST /settings/seen").len(), 0);
}

#[tokio::test]
async fn tm_25_confirm_accepts_only_what_the_file_says() {
    let (off, default) = (SettingState::At(SettingLevel::Off), SettingState::Default);
    let line = ["settings", "confirm"];
    let device = |settings: Settings| {
        Fake::default()
            .with_settings(json!(settings))
            .on("PATCH /settings", json!(filed(default)))
    };
    let fake = device(unconfirmed([Some(off), Some(default)], true));
    let ran = run(&fake, Lines::default(), &line).await;
    assert_eq!(ran.code(), 0);
    let sent = json!({ "revision": 5, "connectivity": [
        { "id": "lan-discovery", "state": "off" },
        { "id": "hole-punching", "state": "default" },
    ]});
    assert_eq!(fake.bodies("PATCH /settings"), [sent]);

    // An edit since the last look is what counts.
    let fake = Fake::default()
        .on(
            "GET /settings",
            json!(unconfirmed([Some(default), Some(default)], false)),
        )
        .on(
            "POST /settings/reload",
            json!(unconfirmed([Some(off), Some(off)], false)),
        )
        .on("PATCH /settings", json!(filed(default)));
    assert_eq!(run(&fake, Lines::default(), &line).await.code(), 0);
    let sent = &fake.bodies("PATCH /settings")[0]["connectivity"];
    assert_eq!(
        (&sent[0]["state"], &sent[1]["state"]),
        (&json!("off"), &json!("off"))
    );

    // A missing line stands for nothing.
    let fake = device(unconfirmed([Some(off), None], true));
    let ran = run(&fake, Lines::default(), &line).await;
    assert_eq!(ran.code(), 1);
    let out = ran.console.out();
    has_all(&out, &["hole-punching = default", "settings reload"]);
    assert!(!out.contains("lan-discovery ="), "{out}");
    assert_eq!(fake.bodies("PATCH /settings").len(), 0);
    // The setup asks only where the file can be changed.
    for managed in [true, false] {
        let fake = device(unconfirmed([Some(off), None], managed));
        let said = format!("{:?}", run(&fake, Lines::default(), &line).await.result);
        assert_eq!(said.contains("licketysync setup"), !managed, "{said}");
    }

    let fake = device(unconfirmed([Some(off), Some(default)], false));
    let line_json = ["settings", "confirm", "--json"];
    let ran = run(&fake, Lines::default(), &line_json).await;
    serde_json::from_str::<Value>(&ran.console.out()).unwrap();

    let fake = device(wrong_file(SettingState::Unconfirmed));
    let ran = run(&fake, Lines::default(), &line).await;
    assert_eq!(ran.code(), 1);
    has_all(&ran.console.out(), &WRONG);
    assert_eq!(fake.bodies("PATCH /settings").len(), 0);

    let fake = device(filed(default));
    let ran = run(&fake, Lines::default(), &line).await;
    assert_eq!(ran.code(), 0);
    assert!(ran.console.out().contains("confirmed already"));
    assert_eq!(fake.bodies("PATCH /settings").len(), 0);
}

#[tokio::test]
async fn the_setup_offers_what_the_settings_file_says() {
    let (off, default) = (SettingState::At(SettingLevel::Off), SettingState::Default);
    let from_file = json!({ "revision": 5, "connectivity": [
        { "id": "lan-discovery", "state": "off" },
        { "id": "hole-punching", "state": "default" },
    ]});
    let recommended = json!({ "revision": 5, "connectivity": [
        { "id": "lan-discovery", "state": "default" },
        { "id": "hole-punching", "state": "default" },
    ]});
    let both = [Some(off), Some(default)];
    let cases: [(_, bool, &[&str], Option<&Value>); 8] = [
        (both, false, &["yes"], Some(&from_file)),
        // The usual question comes after a no.
        (both, false, &["no", "yes"], Some(&recommended)),
        // Enter takes what the file says there too.
        (both, false, &["no", "no", "", "", "yes"], Some(&from_file)),
        // The word is what is typed, whatever the file says.
        (
            both,
            false,
            &["no", "no", "default", "", "yes"],
            Some(&recommended),
        ),
        (both, true, &["yes"], Some(&from_file)),
        // Nothing else can be chosen here.
        (both, true, &["no", "yes"], None),
        ([Some(off), None], true, &["yes"], None),
        ([Some(off), None], false, &["yes"], Some(&recommended)),
    ];
    for (in_file, managed, typed, expected) in cases {
        let fake = Fake::default()
            .with_settings(json!(unconfirmed(in_file, managed)))
            .on("PATCH /settings", json!(filed(default)));
        let ran = run(&fake, Lines::typing(typed), &["setup"]).await;
        let sent = fake.bodies("PATCH /settings");
        assert_eq!(
            sent.iter().collect::<Vec<_>>(),
            expected.into_iter().collect::<Vec<_>>()
        );
        assert_eq!(ran.code(), u8::from(expected.is_none()));
        let out = ran.console.out();
        if in_file[1].is_some() {
            has_all(
                &out,
                &["/c/settings.ini, says:", ": Off", ": Recommended, "],
            );
        } else {
            assert_eq!(out.contains("hole-punching = default"), managed, "{out}");
            // What it does say is no secret, though "yes" is about something else.
            assert_eq!(
                out.contains("recommended settings instead"),
                !managed,
                "{out}"
            );
            assert_eq!(out.contains("says:\n  Find devices"), !managed, "{out}");
        }
        if typed.len() > 2 {
            has_all(
                &ran.console.notes(),
                &["Enter for off, as in your settings file"],
            );
        }
    }

    // Who asks for the recommended ones is not asked about the file.
    let fake = Fake::default()
        .with_settings(json!(unconfirmed(both, false)))
        .on("PATCH /settings", json!(filed(default)));
    let line = ["setup", "--recommended"];
    let ran = run(&fake, Lines::typing(&["yes"]), &line).await;
    assert_eq!(ran.code(), 0);
    assert_eq!(
        fake.bodies("PATCH /settings"),
        std::slice::from_ref(&recommended)
    );
    assert!(!ran.console.out().contains("says:"));

    // No answer is spoken of where there is no question.
    let fake = Fake::default().with_settings(json!(unconfirmed([Some(off), None], false)));
    let out = run(&fake, Lines::default(), &["setup"]).await.console.out();
    assert!(out.contains("says:") && !out.contains("\"Yes\""), "{out}");

    // Nobody to ask: the command that accepts it is named.
    let fake = Fake::default().with_settings(json!(unconfirmed(both, false)));
    let ran = run(&fake, Lines::default(), &["setup"]).await;
    assert_eq!(ran.code(), 1);
    assert!(ran.console.out().contains("settings confirm"));

    // A wrong file comes first, whatever is asked for.
    let fake = Fake::default().with_settings(json!(wrong_file(SettingState::Unconfirmed)));
    for line in [&["setup"][..], &["setup", "--recommended"]] {
        let ran = run(&fake, Lines::typing(&["yes"]), line).await;
        assert_eq!(ran.code(), 1);
        has_all(&ran.console.out(), &WRONG);
        assert_eq!(fake.bodies("PATCH /settings").len(), 0);
    }
}

#[tokio::test]
async fn status_says_what_to_do_about_the_settings_file() {
    let status = |settings: Settings| async move {
        let none = json!({ "items": [], "count": 0 });
        let fake = with_folder()
            .on("GET /service", service(false, "open"))
            .with_settings(json!(settings))
            .on("GET /issues?top=1", none);
        run(&fake, Lines::default(), &["status"])
            .await
            .console
            .out()
    };
    let out = status(filed(SettingState::Default)).await;
    assert!(
        out.contains("LicketySync's settings are in /c/settings.ini."),
        "{out}"
    );
    assert!(!out.contains("reload"), "{out}");
    let out = status(changed_file()).await;
    has_all(&out, &CHANGED);
    assert!(out.contains("settings reload"), "{out}");
    let mut managed = filed(SettingState::Default);
    managed.file.as_mut().unwrap().managed = true;
    let out = status(managed).await;
    has_all(&out, &["managed in /c/settings.ini", "settings reload"]);
}

/// What `doctor` says when all is well, as far as it looks.
fn nothing_found() -> String {
    format!("No issues found.\n{FOLDERS_NOT_CHECKED}")
}

#[tokio::test]
async fn doctor_tells_of_the_settings_file() {
    let none = || json!({ "items": [], "count": 0 });
    let wrong = || json!(wrong_file(SettingState::Default));
    let looks = |settings| {
        Fake::default()
            .on("POST /checks", json!({}))
            .on("GET /issues?top=20", none())
            .on("GET /issues", none())
            .with_settings(settings)
    };
    let fake = looks(wrong());
    let ran = run(&fake, Lines::default(), &["doctor"]).await;
    assert_eq!(ran.code(), 1);
    has_all(&ran.console.out(), &WRONG);
    // The look at the file comes first.
    assert_eq!(fake.seen()[0].route, "POST /checks");
    let ran = run(&fake, Lines::default(), &["doctor", "--json"]).await;
    assert_eq!(ran.code(), 1);
    let answer: Value = serde_json::from_str(&ran.console.out()).unwrap();
    assert_eq!(answer["settings_file"]["problem"]["line"], 7);
    let mut managed = filed(SettingState::Default);
    managed.file.as_mut().unwrap().managed = true;
    for (settings, parts) in [
        (changed_file(), &CHANGED[..]),
        (managed, &["managed in /c/settings.ini"]),
    ] {
        let ran = run(&looks(json!(settings)), Lines::default(), &["doctor"]).await;
        assert_eq!(ran.code(), 0);
        has_all(&ran.console.out(), parts);
    }
    // It does not say that all is well where nothing looked.
    let well = looks(json!(filed(SettingState::Default)));
    let ran = run(&well, Lines::default(), &["doctor"]).await;
    assert_eq!(ran.code(), 0);
    assert_eq!(ran.console.out(), nothing_found());
    let fails = Fake::default()
        .fail("POST /checks", ErrorCode::Internal)
        .with_settings(wrong());
    let ran = run(&fails, Lines::default(), &["doctor"]).await;
    assert!(ran.why().contains(ErrorCode::Internal.message()));
}

/// Only the person can know whether it lets the others in already, so it is no
/// issue; and with the finding off it stops nothing.
#[tokio::test]
async fn doctor_names_the_firewall_and_what_opens_it() {
    let service = |settings: Settings| {
        let none = || json!({ "items": [], "count": 0 });
        Fake::default()
            .on("POST /checks", json!({}))
            .on("GET /issues?top=20", none())
            .on("GET /issues", none())
            .with_settings(json!(settings))
    };
    for firewall in [Firewall::Ufw, Firewall::Firewalld] {
        let desk = || Desk {
            firewall: Some(firewall),
            ..Desk::default()
        };
        let fake = service(settings(SettingState::Default));
        let ran = run_on(&fake, Lines::default(), desk(), &["doctor"]).await;
        assert_eq!(ran.code(), 0);
        let command = format!("\n  {}\n", firewall.command());
        has_all(&ran.console.out(), &[firewall.name(), &command]);
        let ran = run_on(&fake, Lines::default(), desk(), &["doctor", "--json"]).await;
        assert_eq!(ran.code(), 0);
        let answer: Value = serde_json::from_str(&ran.console.out()).unwrap();
        assert_eq!(answer["firewall"]["name"], firewall.name());
        assert_eq!(answer["firewall"]["command"], firewall.command());
        for off in [
            SettingState::Unconfirmed,
            SettingState::At(SettingLevel::Off),
        ] {
            let fake = service(settings(off));
            let ran = run_on(&fake, Lines::default(), desk(), &["doctor"]).await;
            assert_eq!(ran.console.out(), nothing_found());
        }
        // Only the finding decides, not what else may connect.
        let mut others = settings(SettingState::Default);
        let off = SettingState::At(SettingLevel::Off);
        others.connectivity[0] = connectivity(SettingId::LanDiscovery, off);
        let fake = service(others);
        let ran = run_on(&fake, Lines::default(), desk(), &["doctor"]).await;
        assert_eq!(ran.console.out(), nothing_found());
    }
}

#[tokio::test]
async fn a_setting_is_applied_to_every_folder_once_confirmed() {
    let route = "POST /settings/hole-punching/apply-to-folders";
    let fake = with_folder()
        .with(route, 409, confirm_needed("c", "This turns on."))
        .on(route, json!({}));
    let ran = run(
        &fake,
        Lines::typing(&["y"]),
        &["settings", "apply", "hole-punching"],
    )
    .await;
    assert_eq!(ran.code(), 0);
    assert_eq!(fake.bodies(route).len(), 2);
}

/// Made up; no service checks it here.
const KEY: &str = "lsr1madeup";

#[cfg(unix)]
#[tokio::test]
async fn joining_reads_the_key_from_the_terminal_or_input() {
    for console in [Lines::typing(&[KEY]), Lines::piped(&[KEY])] {
        let fake = Fake::default()
            .on("GET /service", service(false, "open"))
            .on(
                "POST /keys/inspect",
                json!({ "tier": "read", "addresses": false }),
            )
            .on("POST /folders", json!({ "ref": 7 }));
        let ran = run(&fake, console, &["join", "/data/x", "--name", "X"]).await;
        assert_eq!(ran.code(), 0);
        let sent = json!({ "path": "/data/x", "name": "X", "create": false, "key": KEY });
        assert_eq!(fake.bodies("POST /folders"), [sent]);
        assert!(!format!("{}{}", ran.console.out(), ran.console.notes()).contains(KEY));
    }
    let fake = Fake::default().on("GET /service", service(false, "open"));
    let ran = run(&fake, Lines::piped(&[]), &["join", "/data/x"]).await;
    assert_eq!((ran.code(), fake.seen().len()), (1, 1));
}

#[cfg(unix)]
#[tokio::test]
async fn joining_asks_for_no_key_that_could_not_be_used() {
    let line = ["join", "/data/x"];
    let asked = |ran: &Ran| ran.console.notes().contains("Folder key");
    let away = Fake::default();
    away.0.lock().unwrap().absent = 1;
    let ran = run(&away, Lines::typing(&[KEY]), &line).await;
    assert_eq!((ran.code(), asked(&ran)), (3, false));

    for (state, code) in [
        ("locked", ErrorCode::KeyStoreLocked),
        ("missing", ErrorCode::KeyStoreMissing),
    ] {
        let fake = Fake::default().on("GET /service", service(false, state));
        let ran = run(&fake, Lines::typing(&[KEY]), &line).await;
        assert!(
            ran.why().contains(code.message()) && !asked(&ran),
            "{state}"
        );
    }

    let mut unanswered = service(false, "open");
    unanswered["setup_answered"] = false.into();
    let fake = new_device().on("GET /service", unanswered);
    let ran = run(&fake, Lines::piped(&[KEY]), &line).await;
    assert!(ran.why().contains(ErrorCode::SetupUnanswered.message()) && !asked(&ran));
    let ran = run(&fake, Lines::typing(&["yes", KEY]), &line).await;
    assert!(asked(&ran));
    assert_eq!(fake.bodies("PATCH /settings").len(), 1);
    assert_eq!(fake.bodies("POST /keys/inspect"), [json!({ "key": KEY })]);
}

#[cfg(unix)]
#[tokio::test]
async fn joining_with_a_higher_key_offers_it_to_the_folder_already_here() {
    // An empty `held` stands for none.
    let inspected = |held: &str| {
        let held = Some(held).filter(|held| !held.is_empty());
        json!({ "tier": "read", "addresses": false, "ref": 7, "held": held })
    };
    let raise = "POST /folders/7/raise";
    let fake = |held| {
        Fake::default()
            .on("GET /service", service(false, "open"))
            .on("POST /keys/inspect", inspected(held))
            .on(raise, json!({}))
            .fail("POST /folders", ErrorCode::FolderExists)
    };
    let higher = fake("sealed");
    let ran = run(&higher, Lines::typing(&[KEY, "yes"]), &["join", "/data/x"]).await;
    assert_eq!(ran.code(), 0);
    assert_eq!(higher.bodies(raise), [json!({ "key": KEY })]);

    for console in [Lines::typing(&[KEY, "no"]), Lines::piped(&[KEY])] {
        let higher = fake("sealed");
        assert_eq!(run(&higher, console, &["join", "/data/x"]).await.code(), 1);
        assert_eq!(higher.bodies(raise).len(), 0);
        assert_eq!(higher.bodies("POST /folders").len(), 0);
    }
    // The folder is here without any key.
    let gone = fake("");
    let ran = run(&gone, Lines::typing(&[KEY, "yes"]), &["join", "/data/x"]).await;
    assert_eq!(ran.code(), 0);
    let notes = ran.console.notes().replace('\n', " ");
    assert!(notes.contains("the folder's key is gone"), "{notes}");
    assert_eq!(gone.bodies(raise), [json!({ "key": KEY })]);

    for held in ["read", "write"] {
        let same = fake(held);
        let ran = run(&same, Lines::typing(&[KEY]), &["join", "/data/x"]).await;
        assert!(ran.why().contains("already on this device"));
        assert_eq!(same.bodies(raise).len(), 0);
    }
}

#[tokio::test]
async fn tm_39_tm_42_a_key_is_shown_after_its_warnings_and_apart_from_them() {
    let show = "POST /folders/7/show-key";
    let fake = with_folder().on(show, json!({ "key": KEY }));
    let line = ["key", "show", "Photos", "--tier", "read"];
    let ran = run(&fake, Lines::default(), &line).await;
    assert_eq!(ran.console.out, [KEY]);
    assert!(
        ran.console
            .notes()
            .contains(&plain(Tier::Read.key_warning()))
    );
    assert_eq!(
        fake.bodies(show),
        [json!({ "tier": "read", "form": "string" })]
    );

    // Addresses only when asked for, and then said (TM-37).
    let line = [&line[..], &["--form", "link", "--addresses"]].concat();
    let ran = run(&fake, Lines::default(), &line).await;
    assert!(ran.console.notes().contains("addresses"));
    let sent = json!({ "tier": "read", "form": "link", "addresses": true });
    assert_eq!(fake.bodies(show)[1], sent);
}

#[tokio::test]
async fn tm_39_a_write_key_needs_the_prompt_or_the_passphrase() {
    let show = "POST /folders/7/show-key";
    let key = json!({ "key": "lsw1madeup" });
    let line = ["key", "show", "7", "--tier", "write"];

    let prompt = with_folder()
        .on("GET /service", service(true, "open"))
        .on(show, key.clone());
    let ran = run(&prompt, Lines::typing(&[]), &line).await;
    assert_eq!(ran.console.out, ["lsw1madeup"]);
    let sent = json!({ "tier": "write", "form": KeyForm::String });
    assert_eq!(prompt.bodies(show), [sent]);

    let headless = with_folder()
        .on("GET /service", with_passphrase("open"))
        .on(show, key.clone());
    let ran = run(&headless, Lines::piped(&["my secret"]), &line).await;
    assert_eq!(ran.console.out, ["lsw1madeup"]);
    assert_eq!(headless.bodies(show)[0]["passphrase"], "my secret");
    assert!(!ran.console.notes().contains("my secret"));

    // There seemed to be a prompt, but nothing that could show it.
    let over_ssh = with_folder()
        .on("GET /service", service(true, "open"))
        .fail(show, ErrorCode::WrongPassphrase)
        .on(show, key);
    let ran = run(&over_ssh, Lines::typing(&["my secret"]), &line).await;
    assert_eq!(ran.code(), 0);
    assert_eq!(over_ssh.bodies(show)[1]["passphrase"], "my secret");
    assert!(ran.console.notes().contains("cannot ask you here"));
    // Whoever was asked and refused is not asked for a passphrase.
    let refused = with_folder()
        .on("GET /service", service(true, "open"))
        .fail(show, ErrorCode::PromptRefused);
    let ran = run(&refused, Lines::typing(&["my secret"]), &line).await;
    assert_eq!((ran.code(), refused.bodies(show).len()), (1, 1));
    assert!(!ran.console.notes().contains("cannot ask you here"));
    // A wrong passphrase is not asked for twice.
    let wrong = with_folder()
        .on("GET /service", with_passphrase("open"))
        .fail(show, ErrorCode::WrongPassphrase);
    let ran = run(&wrong, Lines::typing(&["a", "b"]), &line).await;
    assert_eq!((ran.code(), wrong.bodies(show).len()), (1, 1));
}

/// No test version offers them (`suites.md` 1.1), so no line asks for them.
#[tokio::test]
async fn words_are_numbered_to_be_copied_by_hand() {
    let fake = with_folder().on("GET /service", service(true, "open")).on(
        "POST /folders/7/show-key",
        json!({ "key": "abandon ability able" }),
    );
    let mut app = App {
        client: Client::new(fake),
        console: Lines::typing(&[]),
        json: false,
        yes: false,
    };
    app.key_show("7", Tier::Write, KeyForm::Words, false)
        .await
        .unwrap();
    assert_eq!(app.console.out, [" 1. abandon", " 2. ability", " 3. able"]);
    assert!(app.console.notes().contains("cryptocurrency"));
}

#[tokio::test]
async fn a_passphrase_is_not_asked_for_in_vain() {
    let show = "POST /folders/7/show-key";
    let line = ["key", "show", "7", "--tier", "write"];
    let none = with_folder()
        .on("GET /service", service(false, "open"))
        .fail(show, ErrorCode::NeedsProtection);
    let ran = run(&none, Lines::typing(&["x"]), &line).await;
    assert!(ran.why().contains(ErrorCode::NeedsProtection.message()));
    assert!(!ran.console.notes().contains("Passphrase:"));

    let mut reads = folder(7, "Photos");
    reads.tier = Tier::Read;
    let reads = Fake::default()
        .on("GET /folders", json!({ "items": [reads] }))
        .on("GET /service", with_passphrase("open"));
    let ran = run(&reads, Lines::typing(&["x"]), &line).await;
    assert!(ran.why().contains(ErrorCode::KeyNotHeld.message()));
    assert_eq!((ran.console.notes.len(), reads.seen().len()), (0, 1));
}

#[tokio::test]
async fn a_passphrase_is_typed_twice_and_never_shown() {
    let route = "POST /key-store/passphrase";
    let fake = |state| {
        let service = if state == "missing" {
            service(false, state)
        } else {
            with_passphrase(state)
        };
        Fake::default()
            .on("GET /service", service)
            .on(route, json!({}))
    };
    let line = ["key", "passphrase"];

    let new = fake("missing");
    assert_eq!(
        run(&new, Lines::typing(&["new", "new"]), &line)
            .await
            .code(),
        0
    );
    assert_eq!(new.bodies(route), [json!({ "new": "new" })]);

    let change = fake("open");
    let ran = run(&change, Lines::piped(&["old", "new"]), &line).await;
    assert_eq!(ran.code(), 0);
    assert_eq!(
        change.bodies(route),
        [json!({ "old": "old", "new": "new" })]
    );
    assert!(
        ran.console
            .notes()
            .contains("locked each time LicketySync starts")
    );
    assert!(ran.console.notes().contains("still has an old key"));

    // A line too many or too few in a script, where an old passphrase could
    // become the new one.
    for (state, lines) in [
        ("missing", &["old", "new"][..]),
        ("open", &["old", "new", "more"]),
        ("open", &["old"]),
    ] {
        let wrong = fake(state);
        assert_eq!(run(&wrong, Lines::piped(lines), &line).await.code(), 1);
        assert_eq!(wrong.bodies(route).len(), 0);
    }

    for typed in [&["new", "other"][..], &[""]] {
        let wrong = fake("missing");
        assert_eq!(run(&wrong, Lines::typing(typed), &line).await.code(), 1);
        assert_eq!(wrong.bodies(route).len(), 0);
    }
}

#[tokio::test]
async fn a_passphrase_in_place_of_the_keyring_is_set_also_when_its_old_key_is_left() {
    let route = "POST /key-store/passphrase";
    let fake = || {
        Fake::default()
            .on("GET /service", opened_by("keyring", "open"))
            .fail(route, ErrorCode::KeyringEntryLeft)
    };
    let set = fake();
    let line = ["key", "passphrase"];
    let ran = run(&set, Lines::typing(&["new", "new"]), &line).await;
    assert_eq!(ran.code(), 0);
    // There is no old one to ask for.
    assert_eq!(set.bodies(route), [json!({ "new": "new" })]);
    let notes = ran.console.notes();
    for part in [
        ErrorCode::KeyringEntryLeft.message(),
        ErrorCode::KeyringEntryLeft.fix(),
        "keyring may ask you",
    ] {
        assert!(notes.contains(part), "{part} in {notes}");
    }
    assert_eq!(ran.console.out(), "");

    let line = ["key", "passphrase", "--json"];
    let ran = run(&fake(), Lines::piped(&["new"]), &line).await;
    assert_eq!(ran.code(), 0);
    let answer: Value = serde_json::from_str(&ran.console.out()).unwrap();
    assert_eq!(answer, json!(ApiError::new(ErrorCode::KeyringEntryLeft)));
    let notes = ran.console.notes();
    assert!(notes.contains(ErrorCode::KeyringEntryLeft.message()));

    // Any other refusal is one.
    let wrong = Fake::default()
        .on("GET /service", opened_by("keyring", "open"))
        .fail(route, ErrorCode::StoreFailed);
    let ran = run(&wrong, Lines::piped(&["new"]), &line).await;
    assert_eq!(ran.code(), 1);
}

#[test]
fn a_wrong_key_is_explained() {
    let mut error = ApiError::bad_key(KeyProblem::WordCount);
    error.details.words = Some(23);
    let raw = Vec::new().into();
    let error = Box::new(error);
    let text = Failure::Refused { error, raw }.to_string();
    let parts = [
        KeyProblem::WordCount.message(),
        "You gave 23.",
        KeyProblem::WordCount.fix(),
    ];
    for part in parts {
        assert!(text.contains(part), "{part} in {text}");
    }
}

#[tokio::test]
async fn unlocking_sends_the_passphrase() {
    let route = "POST /key-store/unlock";
    let fake = Fake::default()
        .on("GET /service", with_passphrase("locked"))
        .on("GET /service", with_passphrase("locked"))
        .fail(route, ErrorCode::WrongPassphrase)
        .on(route, json!({}));
    let ran = run(&fake, Lines::typing(&["pass"]), &["unlock"]).await;
    assert_eq!(
        (ran.code(), ran.why()),
        (1, "That passphrase is not right. Try again.".to_owned())
    );
    assert_eq!(
        run(&fake, Lines::typing(&["pass"]), &["unlock"])
            .await
            .code(),
        0
    );
    assert_eq!(fake.bodies(route)[1], json!({ "passphrase": "pass" }));
}

#[tokio::test]
async fn unlocking_asks_for_a_passphrase_set_in_the_meantime() {
    let route = "POST /key-store/unlock";
    let fake = Fake::default()
        .on("GET /service", opened_by("keyring", "locked"))
        .fail(route, ErrorCode::WrongPassphrase)
        .on(route, json!({}));
    let ran = run(&fake, Lines::typing(&["pass"]), &["unlock"]).await;
    assert_eq!(ran.code(), 0);
    let sent = [json!({}), json!({ "passphrase": "pass" })];
    assert_eq!(fake.bodies(route), sent);
}

#[tokio::test]
async fn unlocking_a_keyring_asks_for_no_passphrase() {
    let route = "POST /key-store/unlock";
    let locked = || Fake::default().on("GET /service", opened_by("keyring", "locked"));
    let fake = locked().on(route, json!({}));
    let ran = run(&fake, Lines::default(), &["unlock"]).await;
    assert_eq!(ran.code(), 0);
    assert_eq!(fake.bodies(route), [json!({})]);
    assert!(ran.console.notes().contains("keyring may ask you"));

    // Still locked: the service's words say why.
    let refusal = ApiError::platform_keys_locked();
    let fake = locked().with(route, 409, json!(refusal));
    let ran = run(&fake, Lines::default(), &["unlock"]).await;
    assert_eq!(ran.code(), 1);
    assert!(ran.why().contains(&refusal.message));

    // Nothing asks when there is nothing to unlock, or no key store yet.
    for (service, code) in [
        (opened_by("keyring", "open"), 0),
        (service(false, "missing"), 1),
    ] {
        let fake = Fake::default().on("GET /service", service);
        let fake = match code {
            0 => fake.on(route, json!({})),
            _ => fake.fail(route, ErrorCode::KeyStoreMissing),
        };
        let ran = run(&fake, Lines::default(), &["unlock"]).await;
        assert_eq!((ran.code(), ran.console.notes()), (code, String::new()));
    }
}

fn issue() -> Value {
    json!({
        "id": 3, "code": "conflict", "message": "Two versions.", "fix": "Pick one.",
        "page": "conflict", "count": 2, "last_seen": 0, "ref": 7, "path": "a.txt",
        "peer": { "device": "id1", "name": "Laptop" },
        "actions": ["keep", "keep-all", "from-the-future"],
        "versions": [{ "number": 1, "device": { "device": "id2" }, "time": 0, "size": 5 }],
    })
}

#[tokio::test]
async fn doctor_checks_first_and_its_exit_code_says_what_it_found() {
    let fake = with_folder()
        .with_settings(json!(settings(SettingState::Default)))
        .on("GET /folders/7", json!(detail(7, "/a/Photos")))
        .on("POST /checks", json!({}))
        .on("GET /issues", json!({ "items": [issue()], "count": 1 }))
        .on(
            "GET /issues?top=20",
            json!({ "items": [issue()], "count": 1 }),
        );
    let ran = run(&fake, Lines::default(), &["doctor"]).await;
    assert_eq!(ran.code(), 1);
    assert_eq!(fake.seen()[0].route, "POST /checks");
    let out = ran.console.out();
    let parts = [
        "Issue 3: Two versions.",
        "Pick one.",
        "Photos",
        "a.txt",
        "Laptop",
        "2 times, last 10 minutes ago",
        "Version 1: from id2, 5 bytes",
        "licketysync issues run 3 keep --versions NUMBER",
        "licketysync issues run 3 keep-all",
        keep_note(Some(30)),
    ];
    for part in parts {
        assert!(out.contains(part), "{part} in {out}");
    }
    assert!(!out.contains("other"));
    // It is no part of the last issue.
    assert!(
        out.ends_with(&format!("\n\n{FOLDERS_NOT_CHECKED}")),
        "{out}"
    );

    let ran = run(&fake, Lines::default(), &["doctor", "--json"]).await;
    assert_eq!(ran.code(), 1);
    let answer: Value = serde_json::from_str(&ran.console.out()).unwrap();
    assert_eq!(answer["items"], json!([issue()]));
    assert_eq!(answer["folders_checked"], json!(false));

    // Where nothing is archived, a version left out is gone.
    let mut without = detail(7, "/a/Photos");
    without.archive_days.as_mut().unwrap().value = 0;
    let gone = with_folder().on("GET /folders/7", json!(without)).on(
        "GET /issues?top=20",
        json!({ "items": [issue()], "count": 1 }),
    );
    let out = run(&gone, Lines::default(), &["issues"])
        .await
        .console
        .out();
    assert!(
        out.contains(keep_note(Some(0))) && !out.contains(keep_note(Some(30))),
        "{out}"
    );

    // Only looking is no failure, nor is a device without issues.
    assert_eq!(run(&fake, Lines::default(), &["issues"]).await.code(), 0);
    let well = Fake::default()
        .with_settings(json!(settings(SettingState::Default)))
        .on("POST /checks", json!({}))
        .on("GET /issues?top=20", json!({ "items": [], "count": 0 }));
    let ran = run(&well, Lines::default(), &["doctor"]).await;
    assert_eq!((ran.code(), ran.console.out()), (0, nothing_found()));
}

#[tokio::test]
async fn an_issues_action_runs_with_its_choices() {
    let fake = Fake::default().on("POST /issues/3/actions/keep", json!({}));
    let line = ["issues", "run", "3", "keep", "--versions", "2,1"];
    assert_eq!(run(&fake, Lines::default(), &line).await.code(), 0);
    assert_eq!(fake.seen()[0].body, json!({ "versions": [2, 1] }));

    let put_back = "POST /issues/3/actions/put-back";
    let fake = Fake::default().on(put_back, json!({}));
    let line = [
        "issues", "run", "3", "put-back", "--change", "2", "--path", "a", "--path", "b", "--anyway",
    ];
    let ran = run(&fake, Lines::default(), &line).await;
    assert_eq!(
        (ran.code(), ran.console.out().as_str()),
        (0, texts::PUTTING_BACK)
    );
    assert_eq!(
        fake.bodies(put_back),
        [json!({ "change": 2, "paths": ["a", "b"], "anyway": true })]
    );

    let delete = "POST /issues/3/actions/delete-kept";
    let fake = Fake::default()
        .with(delete, 409, confirm_needed("c", "x"))
        .on(delete, json!({}));
    let line = [
        "issues",
        "run",
        "3",
        "delete-kept",
        "--change",
        "2",
        "--yes",
    ];
    assert_eq!(run(&fake, Lines::default(), &line).await.code(), 0);
    assert_eq!(
        fake.bodies(delete)[1],
        json!({ "change": 2, "confirm": "c" })
    );
}

fn large_change_issue() -> Value {
    json!({
        "id": 5, "code": "many-files-changed", "message": "Many files went.", "fix": "Look.",
        "page": "many-files-changed", "count": 1, "last_seen": 0, "ref": 7,
        "actions": ["dismiss"],
        "changes": [{
            "number": 2, "began": 0, "ongoing": true, "deleted": 1200, "changed": 0,
            "here": false, "elsewhere": true, "away": false,
            "kept_until": 600_000 + 29 * 86_400_000_u64, "kept": 1200,
            "put_back": { "back": 7, "waiting": 0, "changed_since": 1, "stuck": 0 },
            "actions": ["put-back", "delete-kept", "from-the-future"],
        }],
    })
}

#[tokio::test]
async fn a_large_change_is_shown_with_what_can_be_done() {
    let list = json!({ "items": [large_change_issue()], "count": 1 });
    let fake = with_folder().on("GET /issues?top=20", list);
    let out = run(&fake, Lines::default(), &["issues"])
        .await
        .console
        .out();
    for part in [
        "Large change 2: 1,200 files were deleted on other devices. Began 10 minutes ago, and \
         still going on.",
        "as they were before for 29 more days.",
        "7 files were put back, 1 file changed again since",
        "licketysync issues files 5 --change 2",
        "Put them back: licketysync issues run 5 put-back --change 2\n",
        "licketysync issues run 5 put-back --change 2 --anyway",
        "licketysync issues run 5 delete-kept --change 2",
        texts::PUT_BACK_ANYWAY_NOTE,
        // One that comes after this list was not seen.
        "licketysync issues run 5 dismiss --change 2",
    ] {
        assert!(out.contains(part), "{part} in {out}");
    }
    assert!(!out.contains("run 5 other"), "{out}");
    assert!(!out.contains("Seen:"), "{out}");
}

/// A sealed folder has no paths, so no command that lists them is named.
#[tokio::test]
async fn a_large_change_of_a_sealed_folder_offers_no_list_of_files() {
    let mut issue = large_change_issue();
    issue["count"] = json!(3);
    for (tier, listed) in [(Tier::Write, true), (Tier::Sealed, false)] {
        let mut folder = folder(7, "Photos");
        folder.tier = tier;
        let fake = Fake::default()
            .on("GET /folders", json!({ "items": [folder] }))
            .on(
                "GET /issues?top=20",
                json!({ "items": [issue], "count": 1 }),
            );
        let out = run(&fake, Lines::default(), &["issues"])
            .await
            .console
            .out();
        assert!(
            out.contains("2 older large changes are not shown, with numbers below 2."),
            "{out}"
        );
        assert_eq!(out.contains("issues files"), listed, "{out}");
    }
}

#[tokio::test]
async fn the_files_of_a_large_change_say_what_became_of_them() {
    let file = |path: &str, deleted: bool| json!({ "path": path, "deleted": deleted, "kept": true, "time": 0, "size": 2000 });
    let mut stuck = file("b.txt", false);
    stuck["put_back"] = json!("blocked");
    let mut gone = file("a.txt", true);
    gone["kept"] = json!(false);
    let first = json!({ "items": [stuck, gone], "count": 1_500 });
    let fake = Fake::default().on("GET /issues/5/taken?change=2&top=20", first);
    let line = ["issues", "files", "5", "--change", "2"];
    let ran = run(&fake, Lines::default(), &line).await;
    let blocked = format!(
        "  Changed. Before: 2.0 kB, saved 10 minutes ago. {}",
        PutBackState::Blocked.label()
    );
    assert_eq!(
        ran.console.out,
        [
            "b.txt",
            blocked.as_str(),
            "a.txt",
            "  Deleted, and not kept on this device. Before: 2.0 kB, saved 10 minutes ago",
            "1,498 more files. Add --all to list every one.",
        ]
    );
    let fake = Fake::default()
        .on(
            "GET /issues/5/taken?change=2",
            json!({ "items": [file("a", true)], "count": 2, "next": 1 }),
        )
        .on(
            "GET /issues/5/taken?after=1&change=2",
            json!({ "items": [file("b", true)], "count": 2 }),
        );
    let line = ["issues", "files", "5", "--change", "2", "--all"];
    let out = run(&fake, Lines::default(), &line).await.console.out();
    assert!(out.starts_with("a\n") && out.contains("\nb\n"), "{out}");
    assert!(!out.contains("more file"), "{out}");
}

/// What the person has seen is listed, and no reason to call for help.
#[tokio::test]
async fn a_dismissed_issue_is_listed_and_not_counted() {
    let mut seen = large_change_issue();
    seen["dismissed"] = json!(true);
    seen["actions"] = json!([]);
    let list = json!({ "items": [seen], "count": 1, "dismissed": 1 });
    let fake = with_folder()
        .with_settings(json!(settings(SettingState::Default)))
        .on("POST /checks", json!({}))
        .on("GET /issues?top=1", list.clone())
        .on("GET /issues?top=20", list.clone())
        .on("GET /issues", list);
    for line in [&["doctor"][..], &["doctor", "--json"]] {
        let ran = run(&fake, Lines::default(), line).await;
        assert_eq!(ran.code(), 0, "{line:?}");
        assert!(ran.console.out().contains("Many files went."), "{line:?}");
    }
    let out = run(&fake, Lines::default(), &["doctor"])
        .await
        .console
        .out();
    let apart = format!("{}\n\n{FOLDERS_NOT_CHECKED}", texts::DISMISSED_NOTE);
    assert!(out.contains(&apart), "{out}");
    let out = run(&fake, Lines::default(), &["issues"])
        .await
        .console
        .out();
    assert!(out.contains(texts::DISMISSED_NOTE), "{out}");
    assert!(!out.contains("more issue"), "{out}");
    let out = run(&fake, Lines::default(), &["status"])
        .await
        .console
        .out();
    assert!(!out.contains("licketysync issues"), "{out}");
}

#[tokio::test]
async fn a_retry_says_whether_it_helped() {
    let line = ["issues", "run", "3", "retry"];
    let mut other = issue();
    other["id"] = json!(4);
    for (left, code, words) in [
        (issue(), 1, "Tried again, but the issue is still there."),
        (other, 0, "Done."),
    ] {
        let fake = Fake::default()
            .on("POST /issues/3/actions/retry", json!({}))
            .on("GET /issues", json!({ "items": [left], "count": 1 }));
        let ran = run(&fake, Lines::default(), &line).await;
        assert_eq!((ran.code(), ran.console.out()), (code, words.to_owned()));
    }
}

#[tokio::test]
async fn devices_are_listed_with_their_folders() {
    let peers = json!({ "items": [
        { "device": "id1", "name": "Laptop", "connected": true, "via": "lan", "folders": [7] },
        { "device": "id2", "connected": false, "last_seen": 0, "folders": [] },
    ]});
    let fake = with_folder().on("GET /peers", peers);
    let out = run(&fake, Lines::default(), &["peers"]).await.console.out();
    assert!(out.contains("Laptop") && out.contains("Photos"), "{out}");
    assert!(out.contains("No, last seen 10 minutes ago"), "{out}");

    let peers = json!({ "items": [{
        "device": "id1", "connected": true, "tier": "sealed", "bytes_needed": 1000,
        "rate_down": 0, "rate_up": 2000, "paused": true,
    }]});
    let fake = with_folder().on("GET /folders/7/peers", peers);
    let out = run(&fake, Lines::default(), &["peers", "Photos"])
        .await
        .console
        .out();
    for part in [
        "id1",
        "paused there",
        Tier::Sealed.label(),
        "1.0 kB",
        "2.0 kB/s",
        "not known",
    ] {
        assert!(out.contains(part), "{part} in {out}");
    }
    let fake = with_folder().on("GET /peers", json!({ "items": [] }));
    assert!(
        run(&fake, Lines::default(), &["peers"])
            .await
            .console
            .out()
            .contains("No other device")
    );
}

#[tokio::test]
async fn waiting_files_say_why() {
    let file = json!({
        "path": "a.txt", "reason": "held", "by": "ignore-rule", "issue": 3, "place": 2, "rate": 1000,
        "peers": [{ "device": "id1", "name": "Laptop" }], "retry_at": 720_000,
    });
    let hidden = json!({ "reason": "cannot-read", "peers": [] });
    let fake = with_folder()
        .on(
            "GET /folders/7/waiting?issue=3&top=20",
            json!({ "items": [file, hidden], "count": 2 }),
        )
        .on(
            "POST /folders/7/path-status",
            json!({ "path": "b.txt", "peers": [] }),
        );
    let ran = run(
        &fake,
        Lines::default(),
        &["waiting", "Photos", "--issue", "3"],
    )
    .await;
    let out = ran.console.out();
    let details = "(Laptop; number 2 in the queue; 1.0 kB/s; next try in 2 minutes; issue 3)";
    assert!(out.contains("a.txt") && out.contains(details), "{out}");
    assert!(out.contains(Reason::CannotRead.label()), "{out}");
    let ran = run(&fake, Lines::default(), &["waiting", "Photos", "b.txt"]).await;
    assert_eq!(ran.console.out, ["b.txt", "  In sync."]);
    assert_eq!(
        fake.bodies("POST /folders/7/path-status"),
        [json!({ "path": "b.txt" })]
    );

    let totals = json!({ "items": [], "count": 2, "totals": [{ "reason": "queued", "files": 2, "bytes": 1 }] });
    let sealed = with_folder().on("GET /folders/7/waiting?top=20", totals);
    let out = run(&sealed, Lines::default(), &["waiting", "Photos"])
        .await
        .console
        .out();
    assert_eq!(out, format!("2 files, 1 byte: {}", Reason::Queued.label()));
    let none = with_folder().on(
        "GET /folders/7/waiting?top=20",
        json!({ "items": [], "count": 0 }),
    );
    let out = run(&none, Lines::default(), &["waiting", "Photos"])
        .await
        .console
        .out();
    assert_eq!(out, "Everything is in sync.");
    // Others may wait for another reason.
    let none = with_folder().on(
        "GET /folders/7/waiting?issue=3&top=20",
        json!({ "items": [], "count": 0 }),
    );
    let line = ["waiting", "Photos", "--issue", "3"];
    let out = run(&none, Lines::default(), &line).await.console.out();
    assert_eq!(out, "No files wait because of this issue.");
}

/// Without `--all` one short answer is asked for, never the whole list.
#[tokio::test]
async fn many_waiting_files_are_cut_unless_all_are_asked_for() {
    let file = |path: &str| json!({ "path": path, "reason": "queued", "peers": [] });
    let fake = with_folder()
        .on(
            "GET /folders/7/waiting?top=20",
            json!({ "items": [file("a.txt")], "count": 4_981 }),
        )
        .on(
            "GET /folders/7/waiting",
            json!({ "items": [file("a.txt")], "next": 1, "count": 3 }),
        )
        .on(
            "GET /folders/7/waiting?after=1",
            json!({ "items": [file("b.txt")], "count": 2 }),
        );
    let out = async |line: &[&str]| run(&fake, Lines::default(), line).await.console.out();
    let short = out(&["waiting", "Photos"]).await;
    assert!(
        short.contains("a.txt") && !short.contains("b.txt"),
        "{short}"
    );
    assert!(
        short.contains("4,980 more files wait. Add --all"),
        "{short}"
    );
    let every = out(&["waiting", "Photos", "--all"]).await;
    assert!(
        every.contains("b.txt") && !every.contains("more file"),
        "{every}"
    );
    let json: Value = serde_json::from_str(&out(&["waiting", "Photos", "--json"]).await).unwrap();
    assert_eq!(json["items"].as_array().unwrap().len(), 2);
    assert_eq!(json["count"], 2, "the last page's");
}

/// A folder with many conflicts is looked up once, and only the first come.
#[tokio::test]
async fn many_issues_are_cut_unless_all_are_asked_for() {
    let fake = with_folder()
        .with_settings(json!(settings(SettingState::Default)))
        .on("GET /folders/7", json!(detail(7, "/a/Photos")))
        .on("POST /checks", json!({}))
        .on(
            "GET /issues?top=20",
            json!({ "items": [issue(), issue()], "count": 5_000 }),
        )
        .on(
            "GET /issues",
            json!({ "items": [issue()], "next": 3, "count": 2 }),
        )
        .on(
            "GET /issues?after=3",
            json!({ "items": [issue()], "count": 2 }),
        );
    for line in ["issues", "doctor"] {
        let out = run(&fake, Lines::default(), &[line]).await.console.out();
        assert!(
            out.contains("4,998 more issues. \"licketysync issues --all\""),
            "{out}"
        );
    }
    assert_eq!(fake.bodies("GET /folders/7").len(), 2, "once each time");
    let every = run(&fake, Lines::default(), &["issues", "--all"])
        .await
        .console
        .out();
    assert_eq!(every.matches("Issue 3: ").count(), 2, "{every}");
    assert!(!every.contains("more issue"), "{every}");
}

#[tokio::test]
async fn the_status_brings_everything_together() {
    let mut info = service(false, "locked");
    info["setup_answered"] = false.into();
    info["stand_in"] = true.into();
    let one = json!({ "items": [issue()], "count": 1 });
    let fake = with_folder()
        .on("GET /service", info)
        .with_settings(json!(wrong_file(SettingState::Default)))
        .on("GET /issues?top=1", one.clone())
        .on("GET /issues", one);
    let out = run(&fake, Lines::default(), &["status"])
        .await
        .console
        .out();
    for part in [
        "1.2.3",
        "Desk",
        "licketysync setup",
        "Photos",
        "There is 1 issue",
        "made up",
    ] {
        assert!(out.contains(part), "{part} in {out}");
    }
    has_all(&out, &WRONG);
    let ran = run(&fake, Lines::default(), &["status", "--json"]).await;
    let status: Value = serde_json::from_str(&ran.console.out()).unwrap();
    assert_eq!(status["service"]["version"], "1.2.3");
    assert_eq!(status["folders"][0]["ref"], 7);
    assert_eq!(status["issues"][0]["id"], 3);
    assert_eq!(status["settings_file"]["problem"]["line"], 7);
}

#[tokio::test]
async fn exit_codes_and_errors_say_what_happened() {
    let fake = Fake::default();
    fake.0.lock().unwrap().absent = 1;
    let ran = run(&fake, Lines::default(), &["status"]).await;
    assert_eq!(ran.code(), 3);
    assert!(ran.why().contains("licketysync open"));

    // With --json the service's error is the answer.
    let fake = Fake::default().fail("GET /service", ErrorCode::StoreFailed);
    let ran = run(&fake, Lines::default(), &["status", "--json"]).await;
    let failure = ran.result.unwrap_err();
    let mut console = Lines::default();
    crate::report(&mut console, &failure, true);
    let error: ApiError = serde_json::from_str(&console.out()).unwrap();
    assert_eq!(error.code, ErrorCode::StoreFailed);
    crate::report(&mut console, &failure, false);
    assert!(console.notes().contains(ErrorCode::StoreFailed.message()));

    // An error or answer that is none is not repeated.
    let strange = Fake::default().with("GET /service", 500, json!("secret soup"));
    let failure = run(&strange, Lines::default(), &["status"])
        .await
        .result
        .unwrap_err();
    let mut console = Lines::default();
    crate::report(&mut console, &failure, true);
    assert!(console.out().contains("internal") && !console.out().contains("soup"));
    let strange = Fake::default().on("GET /service", json!("secret soup"));
    let ran = run(&strange, Lines::default(), &["status"]).await;
    assert_eq!(ran.code(), 1);
    assert!(!ran.why().contains("soup"));
}

fn sign_in() -> Fake {
    sign_in_after(Fake::default())
}

/// The same, once `fake` has given its other answers.
fn sign_in_after(fake: Fake) -> Fake {
    let code = json!({ "address": "127.9.8.7", "port": 4321, "code": "abc" });
    fake.on("GET /service", service(false, "open"))
        .on("POST /sign-in-codes", code)
}

const LINK: &str = "http://127.9.8.7:4321/#code=abc";

fn desk(browser: bool) -> Desk {
    Desk {
        browser,
        ..Desk::default()
    }
}

#[tokio::test(start_paused = true)]
async fn open_starts_the_service_once_and_waits_for_it() {
    let fake = sign_in();
    fake.0.lock().unwrap().absent = 50;
    let ran = run_on(&fake, Lines::typing(&[]), desk(true), &["open"]).await;
    assert_eq!(ran.code(), 0);
    assert_eq!(
        (ran.desk.started, ran.desk.links),
        (1, vec![LINK.to_owned()])
    );

    let ran = run_on(&sign_in(), Lines::typing(&[]), desk(true), &["open"]).await;
    assert_eq!((ran.code(), ran.desk.started), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn open_gives_up_when_the_service_does_not_start() {
    let fake = sign_in();
    fake.0.lock().unwrap().absent = usize::MAX;
    let begun = tokio::time::Instant::now();
    let ran = run_on(&fake, Lines::default(), desk(true), &["open"]).await;
    assert!(ran.why().contains("too long"));
    assert_eq!(begun.elapsed(), limits::OPEN_WAIT);
    // Nobody sees a terminal, so the desktop says it.
    assert_eq!(ran.desk.told, [ran.why()]);

    fake.0.lock().unwrap().absent = usize::MAX;
    let failing = Desk {
        ended: Some(Ended::Failed),
        ..Desk::default()
    };
    let ran = run_on(&fake, Lines::typing(&[]), failing, &["open"]).await;
    assert!(ran.why().contains("licketysync serve"));
    assert_eq!(ran.desk.told.len(), 0);
}

#[tokio::test(start_paused = true)]
async fn open_waits_for_a_service_that_another_open_starts() {
    let slower = || Desk {
        ended: Some(Ended::OtherRuns),
        browser: true,
        ..Desk::default()
    };
    let fake = sign_in();
    fake.0.lock().unwrap().absent = 100;
    let ran = run_on(&fake, Lines::typing(&[]), slower(), &["open"]).await;
    assert_eq!((ran.code(), ran.desk.started), (0, 1));

    fake.0.lock().unwrap().absent = usize::MAX;
    let ran = run_on(&fake, Lines::typing(&[]), slower(), &["open"]).await;
    assert!(ran.why().contains("too long"));
}

#[tokio::test(start_paused = true)]
async fn open_waits_for_a_service_that_is_restarting() {
    // As it looks for it, and as it asks for the link.
    for route in ["GET /service", "POST /sign-in-codes"] {
        let ends = Fake::default().fail(route, ErrorCode::Stopping);
        let ends = ends.with(route, GONE, Value::Null);
        let fake = sign_in_after(ends);
        let ran = run_on(&fake, Lines::typing(&[]), desk(true), &["open"]).await;
        assert_eq!((ran.code(), ran.desk.started), (0, 0), "{route}");
    }
    // While there is nothing but its token, before and between the two.
    for leaves in [0, 1] {
        let fake = sign_in();
        fake.0.lock().unwrap().leaves = Some((leaves, 5));
        let ran = run_on(&fake, Lines::typing(&[]), desk(true), &["open"]).await;
        assert_eq!((ran.code(), ran.desk.started), (0, 0), "after {leaves}");
    }
    // Without one, nothing is waited for.
    let fake = Fake::default();
    fake.0.lock().unwrap().absent = usize::MAX;
    fake.0.lock().unwrap().gone = true;
    let failing = Desk {
        ended: Some(Ended::Failed),
        ..Desk::default()
    };
    let begun = tokio::time::Instant::now();
    let ran = run_on(&fake, Lines::typing(&[]), failing, &["open"]).await;
    assert_eq!(ran.desk.started, 1);
    assert!(begun.elapsed() < limits::REOPEN_WAIT);
}

#[tokio::test(start_paused = true)]
async fn a_service_that_never_answers_is_not_waited_for_forever() {
    /// It takes the request and says nothing.
    struct Silent;

    impl Dial for Silent {
        type Stream = DuplexStream;

        async fn dial(&self) -> Result<DuplexStream, Failure> {
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let _theirs = theirs;
                std::future::pending::<()>().await;
            });
            Ok(ours)
        }

        fn token(&self) -> Result<Secret, Failure> {
            Ok(Secret::from_bytes(&[1; 32]))
        }
    }

    let options = ["licketysync", "status"].map(OsString::from);
    let options = args::parse(&options).unwrap();
    let mut app = App {
        client: Client::new(Silent),
        console: Lines::default(),
        json: false,
        yes: false,
    };
    let begun = tokio::time::Instant::now();
    let done = crate::command_with(&mut app, options.command, &mut Desk::default()).await;
    assert!(
        done.unwrap_err()
            .to_string()
            .contains("did not answer in time")
    );
    // The keyring may ask the person twice, for 90 seconds each.
    assert!(begun.elapsed() > std::time::Duration::from_secs(180));
    let begun = tokio::time::Instant::now();
    let done = app.open(&mut Desk::default(), true).await;
    assert!(done.is_err());
    assert_eq!(begun.elapsed(), limits::OPEN_WAIT);
}

#[tokio::test]
async fn tm_21_the_link_is_printed_only_to_a_terminal() {
    for works in [true, false] {
        let ran = run_on(&sign_in(), Lines::typing(&[]), desk(works), &["open"]).await;
        assert!(ran.console.out.contains(&LINK.to_owned()));

        for line in [&["open"][..], &["open", "--json"]] {
            let ran = run_on(&sign_in(), Lines::default(), desk(works), line).await;
            assert_eq!(ran.code(), u8::from(!works));
            let all = [
                ran.console.out(),
                ran.console.notes(),
                ran.desk.told.join(""),
            ]
            .concat();
            assert!(!all.contains("abc"), "{all}");
            assert_eq!(ran.desk.told.len(), usize::from(!works));
        }
    }
    let ran = run_on(
        &sign_in(),
        Lines::typing(&[]),
        desk(true),
        &["open", "--no-browser"],
    )
    .await;
    assert!(ran.desk.links.is_empty() && ran.console.out.contains(&LINK.to_owned()));

    // Without a terminal there is no code, and nobody blames a browser.
    let fake = sign_in();
    let line = ["open", "--no-browser"];
    let ran = run_on(&fake, Lines::default(), desk(true), &line).await;
    assert!(ran.why().contains("in a terminal only"));
    assert_eq!(fake.bodies("POST /sign-in-codes").len(), 0);
}

fn stopping(fake: Fake, route: &str) -> Fake {
    fake.fail(route, ErrorCode::Stopping)
}

#[tokio::test(start_paused = true)]
async fn stop_waits_until_the_service_has_ended() {
    let fake = Fake::default().on("POST /service/stop", json!({}));
    let fake = stopping(fake, "GET /service").with("GET /service", GONE, Value::Null);
    fake.0.lock().unwrap().leaves = Some((3, usize::MAX));
    let ran = run(&fake, Lines::default(), &["stop"]).await;
    assert_eq!(ran.code(), 0);
    assert!(ran.console.out().contains("LicketySync is stopped."));
    let routes: Vec<_> = fake.seen().into_iter().map(|seen| seen.route).collect();
    assert_eq!(
        routes,
        ["POST /service/stop", "GET /service", "GET /service"]
    );

    // Somebody has started another one.
    let fake = Fake::default().on("POST /service/stop", json!({}));
    let fake = fake.on("GET /service", service(false, "open"));
    let ran = run(&fake, Lines::default(), &["stop"]).await;
    assert!(ran.why().contains("started it again"));

    // None runs, which was asked for.
    let fake = Fake::default();
    fake.0.lock().unwrap().absent = usize::MAX;
    fake.0.lock().unwrap().gone = true;
    let begun = tokio::time::Instant::now();
    let ran = run(&fake, Lines::default(), &["stop", "--json"]).await;
    assert_eq!((ran.code(), ran.console.out().trim()), (0, "{}"));
    assert_eq!(begun.elapsed(), std::time::Duration::ZERO, "at once");
    // One that was killed looks for a while as if it started again.
    fake.0.lock().unwrap().gone = false;
    assert_eq!(run(&fake, Lines::default(), &["stop"]).await.code(), 0);
    assert_eq!(begun.elapsed(), limits::GONE_WAIT);

    // It never ends.
    let fake = Fake::default().on("POST /service/stop", json!({}));
    let begun = tokio::time::Instant::now();
    let ran = run(&stopping(fake, "GET /service"), Lines::default(), &["stop"]).await;
    assert!(ran.why().contains("too long"));
    assert_eq!(begun.elapsed(), limits::RESTART_WAIT);
}

#[tokio::test(start_paused = true)]
async fn stop_also_stops_a_service_that_is_starting_again() {
    let route = "POST /service/stop";
    let fake = stopping(Fake::default(), route).on(route, json!({}));
    fake.0.lock().unwrap().leaves = Some((2, usize::MAX));
    assert_eq!(run(&fake, Lines::default(), &["stop"]).await.code(), 0);
    assert_eq!(fake.bodies(route).len(), 2);

    // Met while there is nothing but its token.
    let fake = Fake::default().on(route, json!({}));
    fake.0.lock().unwrap().absent = 10;
    fake.0.lock().unwrap().leaves = Some((1, usize::MAX));
    assert_eq!(run(&fake, Lines::default(), &["stop"]).await.code(), 0);
    assert_eq!(fake.bodies(route).len(), 1);

    // One that was only ending does not come back.
    let fake = stopping(Fake::default(), route);
    fake.0.lock().unwrap().leaves = Some((1, usize::MAX));
    assert_eq!(run(&fake, Lines::default(), &["stop"]).await.code(), 0);
}

#[tokio::test(start_paused = true)]
async fn restart_waits_until_the_next_service_answers() {
    let get = "GET /service";
    let next = |lock: &str, state: &str| {
        let mut next = opened_by(lock, state);
        next["version"] = "1.3.0".into();
        next
    };
    let fake = |lock: &str, after: &str| {
        let fake = Fake::default().on(get, opened_by(lock, "open"));
        let fake = stopping(fake, get).with(get, GONE, Value::Null);
        let fake = fake.on(get, next(lock, after));
        let fake = fake.on("POST /service/restart", json!({}));
        fake.0.lock().unwrap().leaves = Some((4, 10));
        fake
    };
    let keyring = fake("keyring", "open");
    let ran = run(&keyring, Lines::default(), &["restart"]).await;
    assert_eq!(ran.code(), 0);
    assert!(ran.console.out().contains("LicketySync 1.3.0 runs now."));
    assert_eq!(ran.console.notes(), "");

    // The system could not run the new one.
    let failed = Fake::default().on(get, service(false, "open"));
    let mut old = service(false, "open");
    old["update"] = "failed".into();
    let failed = failed.on(get, old).on("POST /service/restart", json!({}));
    let ran = run(&failed, Lines::default(), &["restart"]).await;
    assert!(ran.console.notes().contains(UpdateState::Failed.label()));

    // Nothing is locked that was open.
    let still = fake("passphrase", "locked");
    let first = opened_by("passphrase", "locked");
    let replies = |fake: &Fake| fake.0.lock().unwrap().replies.get(get).cloned().unwrap();
    let mut changed = replies(&still);
    changed[0] = (200, first);
    still
        .0
        .lock()
        .unwrap()
        .replies
        .insert(get.to_owned(), changed);
    let ran = run(&still, Lines::default(), &["restart"]).await;
    assert_eq!((ran.code(), ran.console.notes().as_str()), (0, ""));

    // The passphrase is needed again, which is said before it is too late.
    let passphrase = fake("passphrase", "locked");
    let ran = run(&passphrase, Lines::default(), &["restart", "--json"]).await;
    assert!(ran.console.notes().contains("licketysync unlock"));
    let answer: Value = serde_json::from_str(&ran.console.out()).unwrap();
    assert_eq!(answer["version"], "1.3.0");
}

#[tokio::test(start_paused = true)]
async fn a_restart_that_fails_says_why() {
    let route = "POST /service/restart";
    let running = || Fake::default().on("GET /service", service(false, "open"));
    let fake = running().fail(route, ErrorCode::CannotRestart);
    let ran = run(&fake, Lines::default(), &["restart"]).await;
    assert!(ran.why().contains("was not stopped"));

    let fake = running().on(route, json!({}));
    fake.0.lock().unwrap().leaves = Some((2, usize::MAX));
    let ran = run(&fake, Lines::default(), &["restart"]).await;
    assert!(ran.why().contains("licketysync serve"));

    fake.0.lock().unwrap().absent = usize::MAX;
    let ran = run(&fake, Lines::default(), &["restart"]).await;
    assert_eq!(ran.code(), 3);
}

#[tokio::test]
async fn status_says_what_became_of_an_update() {
    let all = UpdateState::ALL.iter().copied().map(Some);
    for update in all.chain([None]) {
        let mut info = service(false, "open");
        if let Some(update) = update {
            info["update"] = json!(update);
        }
        let fake = with_folder().with_settings(json!(settings(SettingState::Default)));
        fake.0.lock().unwrap().replies.remove("GET /service");
        let fake = fake
            .on("GET /service", info)
            .on("GET /issues?top=1", json!({ "items": [], "count": 0 }));
        let ran = run(&fake, Lines::default(), &["status"]).await;
        assert_eq!(ran.code(), 0, "{:?}", ran.result);
        let out = ran.console.out();
        assert_eq!(out.contains("pdate"), update.is_some());
        assert!(update.is_none_or(|update| out.contains(update.label())));
        let restart = out.contains("licketysync restart");
        assert_eq!(restart, update == Some(UpdateState::Ready));
    }
}

/// A computer with a folder of each kind.
fn used_computer() -> Desk {
    let folder = |name: &str, full_control, other_seen| KnownFolder {
        name: name.to_owned(),
        path: format!("/home/me/{name}").into(),
        full_control,
        other_seen,
    };
    Desk {
        there: Some(Found {
            data_dir: "/data".into(),
            data: true,
            start: true,
            keys: true,
            keyring: vec![Entry::Goes],
            folders: Some(vec![
                folder("Photos", true, None),
                folder("Music", true, Some(4 * 60_000)),
                folder("Films", false, None),
            ]),
            settings: Some(FoundSettings {
                path: "/config/settings.ini".into(),
                stays: None,
            }),
        }),
        ..Desk::default()
    }
}

/// No service, for certain.
fn nobody() -> Fake {
    let fake = Fake::default();
    fake.0.lock().unwrap().absent = usize::MAX;
    fake.0.lock().unwrap().gone = true;
    fake
}

const FORGET: &[&str] = &["forget-this-computer"];

#[tokio::test(start_paused = true)]
async fn forgetting_says_what_goes_and_what_stays_and_asks() {
    let ran = run_on(&nobody(), Lines::typing(&["yes"]), used_computer(), FORGET).await;
    assert_eq!(ran.code(), 0);
    assert_eq!(ran.desk.done, ["find", "erase"]);
    assert!(ran.console.out().contains("has forgotten"));
    let notes = ran.console.notes();
    let (goes, stays) = notes.split_once("This stays:").unwrap();
    has_all(
        goes,
        &[
            "/data",
            "the keys",
            "store of passwords",
            "/config/settings.ini",
            "sign in",
        ],
    );
    has_all(
        stays,
        &[
            "All files",
            ".licketysync",
            "/home/me/Photos",
            "/home/me/Films",
            "nobody can change",
            "\"Photos\": we don't know of another device",
            "\"Music\": another device that says it has full control was last connected 6 minutes ago",
            "no other key",
            "licketysync key show",
            "erase its whole disk",
            "LicketySync itself",
        ],
    );
    assert!(
        !stays.contains("\"Films\":"),
        "its key gives no full control"
    );
    assert!(!stays.contains(KEYRING_ENTRY));
    // All of it before the question.
    assert!(notes.ends_with("Erase it for good? [yes/no]"));

    // Anything but yes erases nothing.
    for answer in ["no", "", "y es"] {
        let ran = run_on(&nobody(), Lines::typing(&[answer]), used_computer(), FORGET).await;
        assert_eq!(
            (ran.code(), &ran.desk.done[..]),
            (0, &["find", "leave"][..])
        );
        assert_eq!(ran.console.out(), "Nothing was erased.");
    }
}

#[tokio::test(start_paused = true)]
async fn forgetting_warns_as_much_as_it_can_tell() {
    let notes = async |change: fn(&mut Found)| {
        let mut desk = used_computer();
        change(desk.there.as_mut().unwrap());
        let ran = run_on(&nobody(), Lines::typing(&["no"]), desk, FORGET).await;
        ran.console.notes()
    };
    // Whichever keys there are, they may be the last.
    let unknown = notes(|found| found.folders = None).await;
    has_all(&unknown, &["cannot be read", "nobody can change"]);
    let only_read = notes(|found| {
        found
            .folders
            .as_mut()
            .unwrap()
            .retain(|folder| !folder.full_control);
    });
    // The list may be older than the keys.
    let only_read = only_read.await;
    has_all(
        &only_read,
        &["nobody can change", "no key gives full control"],
    );
    // The keys went when it was cut short before.
    let rest = notes(|found| (found.keys, found.keyring) = (false, Vec::new())).await;
    assert!(!rest.contains("nobody can change") && !rest.contains("the keys"));
    let off = notes(|found| found.start = false).await;
    assert!(!off.contains("when you sign in"));
    // And all but the start.
    let start = notes(|found| {
        (found.data, found.keys, found.keyring) = (false, false, Vec::new());
        found.settings = None;
    });
    let start = start.await;
    let (goes, _) = start.split_once("This stays:").unwrap();
    assert!(goes.contains("sign in") && !goes.contains("/data"));

    // The clock was ahead when it was seen, or is behind now.
    let ahead = notes(|found| found.folders.as_mut().unwrap()[0].other_seen = Some(u64::MAX));
    has_all(
        &ahead.await,
        &["\"Photos\": another device", "can't say when"],
    );

    let passphrase = notes(|found| found.keyring = Vec::new()).await;
    let shared = notes(|found| found.keyring = vec![Entry::Shared("/usual".into())]).await;
    for (notes, says) in [(passphrase, "cannot tell"), (shared, "/usual")] {
        let (goes, stays) = notes.split_once("This stays:").unwrap();
        assert!(!goes.contains("store of passwords"));
        has_all(stays, &[KEYRING_ENTRY, says]);
    }

    for (stays, why) in [
        (Stays::Managed, "another program"),
        (Stays::Synced, "in a folder that syncs"),
        (Stays::MaybeSynced, "may be in a folder"),
    ] {
        let mut desk = used_computer();
        let there = desk.there.as_mut().unwrap();
        there.settings.as_mut().unwrap().stays = Some(stays);
        let ran = run_on(&nobody(), Lines::typing(&["no"]), desk, FORGET).await;
        let notes = ran.console.notes();
        let (goes, stay) = notes.split_once("This stays:").unwrap();
        assert!(!goes.contains("settings.ini"));
        has_all(stay, &["/config/settings.ini", why]);
    }
}

#[tokio::test(start_paused = true)]
async fn forgetting_without_a_person_takes_yes() {
    // Neither a script nor one that wants JSON is asked, and nothing stops.
    let fake = with_folder();
    for (console, line) in [
        (Lines::piped(&["yes"]), &["forget-this-computer"][..]),
        (Lines::typing(&["yes"]), &["forget-this-computer", "--json"]),
    ] {
        let ran = run_on(&fake, console, used_computer(), line).await;
        assert_eq!(ran.code(), 1);
        has_all(&ran.why(), &["Nothing was erased", "--yes"]);
        assert_eq!(ran.desk.done, Vec::<&str>::new());
    }
    assert_eq!(fake.seen().len(), 0);

    let line = &["forget-this-computer", "--yes", "--json"];
    let mut desk = used_computer();
    desk.erased.kept = Some("/data".into());
    let ran = run_on(&nobody(), Lines::default(), desk, line).await;
    assert_eq!(
        (ran.code(), &ran.desk.done[..]),
        (0, &["find", "erase"][..])
    );
    // The warnings all the same, beside the answer.
    has_all(&ran.console.notes(), &["\"Photos\": we don't know"]);
    let said: Value = serde_json::from_str(&ran.console.out()).unwrap();
    assert_eq!(
        said,
        json!({ "erased": true, "kept": "/data", "failed": [] })
    );

    let ran = run_on(&nobody(), Lines::default(), Desk::default(), line).await;
    let said: Value = serde_json::from_str(&ran.console.out()).unwrap();
    assert_eq!(said, json!({ "erased": false, "kept": null, "failed": [] }));

    // A script must not take keys that are still there for gone.
    let mut desk = used_computer();
    desk.there.as_mut().unwrap().data = false;
    let ran = run_on(&nobody(), Lines::typing(&["yes"]), desk, FORGET).await;
    assert!(
        ran.console
            .out()
            .starts_with("LicketySync no longer starts")
    );
    let mut desk = used_computer();
    desk.erased.remains = true;
    desk.erased.failed = vec!["The keys stay.".to_owned()];
    let ran = run_on(&nobody(), Lines::default(), desk, line).await;
    let said: Value = serde_json::from_str(&ran.console.out()).unwrap();
    assert_eq!((ran.code(), &said["erased"]), (1, &json!(false)));
}

#[tokio::test(start_paused = true)]
async fn forgetting_offers_the_keys_and_stops_the_service_first() {
    let show = "POST /folders/7/show-key";
    let stop = "POST /service/stop";
    let running = |leaves: usize| {
        let mut read = folder(8, "Films");
        read.tier = Tier::Read;
        let fake = Fake::default()
            .on(
                "GET /folders",
                json!({ "items": [folder(7, "Photos"), read] }),
            )
            .on("GET /service", service(true, "open"))
            .on(show, json!({ "key": KEY }))
            .on(stop, json!({}));
        fake.0.lock().unwrap().leaves = Some((leaves, usize::MAX));
        fake
    };
    let fake = running(5);
    let typed = Lines::typing(&["yes", "yes", "yes"]);
    let ran = run_on(&fake, typed, used_computer(), FORGET).await;
    assert_eq!(ran.code(), 0);
    assert_eq!(ran.console.out[0], KEY);
    let form = if KeyForm::Words.is_offered() {
        KeyForm::Words
    } else {
        KeyForm::String
    };
    assert_eq!(
        fake.bodies(show),
        [json!({ "tier": "write", "form": form })]
    );
    assert_eq!(fake.bodies(stop).len(), 1);
    assert_eq!(ran.desk.done, ["find", "erase"]);
    let notes = ran.console.notes();
    assert!(notes.contains("full control of \"Photos\"") && !notes.contains("of \"Films\""));

    // A no before the stop leaves it running.
    let fake = running(9);
    let ran = run_on(&fake, Lines::typing(&["no", "no"]), used_computer(), FORGET).await;
    assert_eq!(
        (ran.code(), ran.console.out()),
        (0, "Nothing was erased.".to_owned())
    );
    assert_eq!((fake.bodies(show).len(), fake.bodies(stop).len()), (0, 0));
    assert_eq!(ran.desk.done, Vec::<&str>::new());

    // One after it says that it no longer runs.
    let fake = running(2);
    let typed = Lines::typing(&["no", "yes", "no"]);
    let ran = run_on(&fake, typed, used_computer(), FORGET).await;
    assert_eq!(ran.desk.done, ["find", "leave"]);
    has_all(&ran.console.out(), &["Nothing was erased.", "is stopped"]);

    // A key that cannot be shown stops it all: the person wanted a copy.
    let fake = Fake::default()
        .on("GET /folders", json!({ "items": [folder(7, "Photos")] }))
        .on("GET /service", service(true, "open"))
        .fail(show, ErrorCode::NeedsProtection);
    let ran = run_on(
        &fake,
        Lines::typing(&["yes", "yes", "yes"]),
        used_computer(),
        FORGET,
    )
    .await;
    assert_eq!(ran.code(), 1);
    assert!(ran.console.notes().ends_with("Nothing was erased."));
    assert_eq!((fake.bodies(stop).len(), ran.desk.done.len()), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn forgetting_says_what_went_wrong() {
    let mut desk = used_computer();
    desk.erased.kept = Some("/data".into());
    let ran = run_on(&nobody(), Lines::typing(&["yes"]), desk, FORGET).await;
    assert_eq!(ran.code(), 0);
    has_all(
        &ran.console.out(),
        &["has forgotten", "/data is still there"],
    );

    let mut desk = used_computer();
    desk.erased.failed = vec!["The entry stays.".to_owned()];
    let ran = run_on(&nobody(), Lines::typing(&["yes"]), desk, FORGET).await;
    assert_eq!(ran.code(), 1);
    assert!(ran.console.notes().ends_with("The entry stays."));
    assert!(!ran.console.out().contains("has forgotten"));

    let mut desk = used_computer();
    desk.refuses = true;
    let ran = run_on(&nobody(), Lines::typing(&["yes"]), desk, FORGET).await;
    assert_eq!(
        (ran.why().as_str(), &ran.desk.done[..]),
        ("not LicketySync's", &["find"][..])
    );

    let ran = run_on(&nobody(), Lines::typing(&[]), Desk::default(), FORGET).await;
    assert_eq!(ran.code(), 0);
    assert!(ran.console.out().contains("nothing of LicketySync"));

    // A service that answers with nothing but errors can be forgotten too.
    let fake = Fake::default()
        .fail("GET /folders", ErrorCode::StoreFailed)
        .on("POST /service/stop", json!({}));
    fake.0.lock().unwrap().leaves = Some((2, usize::MAX));
    let ran = run_on(
        &fake,
        Lines::typing(&["yes", "yes"]),
        used_computer(),
        FORGET,
    )
    .await;
    assert_eq!(
        (ran.code(), &ran.desk.done[..]),
        (0, &["find", "erase"][..])
    );
    let why = Failure::refused(ErrorCode::StoreFailed).to_string();
    assert!(ran.console.notes().starts_with(&why));

    // One that was stopped for nothing is said to be.
    let fake = Fake::default().on("POST /service/stop", json!({}));
    fake.0.lock().unwrap().leaves = Some((2, usize::MAX));
    let mut desk = used_computer();
    desk.refuses = true;
    let ran = run_on(&fake, Lines::typing(&["yes"]), desk, FORGET).await;
    assert_eq!(ran.why(), "not LicketySync's");
    assert!(ran.console.notes().ends_with("\"licketysync open\"."));
}

/// A key must not end up in a file on a computer that is given away.
#[tokio::test(start_paused = true)]
async fn tm_39_forgetting_offers_no_key_where_nobody_sees_it() {
    let fake = with_folder().on("GET /service", service(true, "open"));
    let mut console = Lines::typing(&["no"]);
    console.shown = false;
    let ran = run_on(&fake, console, used_computer(), FORGET).await;
    assert_eq!(ran.code(), 0);
    let notes = ran.console.notes();
    assert!(!notes.contains("Show the key now"));
    has_all(
        &notes,
        &["full control of", "licketysync key show 7 --tier write"],
    );
}
