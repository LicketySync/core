// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The route table. The service matches requests against it, the command line
//! and the GUI build theirs from it, and `openapi.json` describes it.

use std::fmt;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::ErrorCode;
use crate::event::Event;
use crate::folders::{
    AddFolder as AddFolderRequest, AddedFolder, ChangeFolder as ChangeFolderRequest, Confirm,
    Directories, Folder, FolderDetail, InspectedKey, KeyInput, ListDirectories, ShowKey, ShownKey,
};
use crate::issues::{IssueId, Issues, RunAction as RunActionRequest, TakenFiles};
use crate::limits::{MAX_NUMBER, PAGE_ENTRIES};
use crate::peers::{AskPath, FolderPeer, PathStatus, Peer, WaitingFiles};
use crate::service::{
    Done, ServiceInfo, SetPassphrase, SetSignInStart as SetSignInStartRequest, SignInStart,
    UnlockKeyStore,
};
use crate::session::{ProofRequest, Session, SessionProof, SignIn as SignInRequest, SignInCode};
use crate::settings::{ChangeSettings, PutBackSettings, SeenSettings, Settings};
use crate::wire::{Empty, Page, Types, Wire};

/// An HTTP method the API uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// Reads.
    Get,
    /// Acts.
    Post,
    /// Applies staged changes.
    Patch,
    /// Ends.
    Delete,
}

impl Method {
    /// The method's name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// One of the two listeners (section 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listener {
    /// The Unix socket or named pipe.
    Private,
    /// The loopback address a browser uses.
    Browser,
}

/// What a request must show (section 3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Credential {
    /// The listener's token: the API token or a session's.
    Token,
    /// The sign-in code in the body, and no token.
    Code,
    /// Nothing, and a token is refused: the proof request.
    Refused,
}

/// A schema, added to the types it uses.
pub type Schema = fn(&mut Types) -> Value;

/// One route.
#[derive(Clone, Copy, Debug)]
pub struct Route {
    /// The endpoint's name.
    pub name: &'static str,
    /// The method.
    pub method: Method,
    /// The path, with a name in braces for each part that varies. What the
    /// logs show of an address.
    pub pattern: &'static str,
    /// One sentence on what it does.
    pub summary: &'static str,
    /// The one listener it is served on; both when `None`.
    pub only_on: Option<Listener>,
    /// What a request must show.
    pub credential: Credential,
    /// Whether it may answer `confirm-needed` first (†).
    pub confirm: bool,
    /// What may follow `?` in the address.
    pub query: &'static [&'static str],
    /// Whether the answer is a stream of lines, one JSON object each.
    pub stream: bool,
    /// The body of a request; `None` when it has none.
    pub request: Option<Schema>,
    /// The body of an answer with status 200.
    pub answer: Schema,
}

impl Route {
    const fn new<E: Endpoint>(
        name: &'static str,
        method: Method,
        pattern: &'static str,
        summary: &'static str,
    ) -> Self {
        Self {
            name,
            method,
            pattern,
            summary,
            only_on: None,
            credential: Credential::Token,
            confirm: false,
            query: &[],
            stream: false,
            request: if E::Request::NOTHING {
                None
            } else {
                Some(E::Request::schema)
            },
            answer: E::Answer::schema,
        }
    }

    const fn only_on(mut self, listener: Listener) -> Self {
        self.only_on = Some(listener);
        self
    }

    const fn credential(mut self, credential: Credential) -> Self {
        self.credential = credential;
        self
    }

    const fn confirm(mut self) -> Self {
        self.confirm = true;
        self
    }

    const fn query(mut self, names: &'static [&'static str]) -> Self {
        self.query = names;
        self
    }

    const fn stream(mut self) -> Self {
        self.stream = true;
        self
    }

    /// Whether `listener` serves it.
    #[must_use]
    pub fn is_on(&self, listener: Listener) -> bool {
        self.only_on.is_none_or(|only| only == listener)
    }

    /// The path with its varying parts filled in, in order; `None` when there
    /// are too few or too many, or one would change the path's shape.
    #[must_use]
    pub fn path(&self, parts: &[&str]) -> Option<String> {
        let mut parts = parts.iter();
        let mut path = String::new();
        for segment in self.pattern.split('/').skip(1) {
            path.push('/');
            path.push_str(if segment.starts_with('{') {
                parts.next().filter(|part| is_plain(part))?
            } else {
                segment
            });
        }
        parts.next().is_none().then_some(path)
    }

    /// The varying parts of `path`, in order, when it is this route's.
    #[must_use]
    pub fn matches<'p>(&self, path: &'p str) -> Option<Vec<&'p str>> {
        let mut parts = Vec::new();
        let mut given = path.split('/');
        for segment in self.pattern.split('/') {
            let part = given.next()?;
            if segment.starts_with('{') {
                parts.push(Some(part).filter(|part| is_plain(part))?);
            } else if part != segment {
                return None;
            }
        }
        given.next().is_none().then_some(parts)
    }
}

/// Whether a part of a path is a number or a word of the API's: no part needs
/// percent-encoding, so none is decoded.
fn is_plain(part: &str) -> bool {
    !part.is_empty()
        && part
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Finds the route for a request, and the varying parts of its path. `method`
/// is the request's own, whatever it is; `path` has no query.
///
/// # Errors
///
/// `not-found`, or `wrong-method` when the path takes only others.
pub fn find<'p>(method: &str, path: &'p str) -> Result<(&'static Route, Vec<&'p str>), ErrorCode> {
    let mut error = ErrorCode::NotFound;
    for route in ROUTES {
        if let Some(parts) = route.matches(path) {
            if route.method.as_str() == method {
                return Ok((route, parts));
            }
            error = ErrorCode::WrongMethod;
        }
    }
    Err(error)
}

/// What an address has after `?`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    /// Where the page of a list starts: the last page's `next`.
    pub after: Option<u64>,
    /// Only what is behind this issue.
    pub issue: Option<IssueId>,
    /// The large change, by its number in the folder.
    pub change: Option<u64>,
    /// Only this many, those that matter most first, in place of a page.
    pub top: Option<usize>,
    /// 32 fresh random bytes as base64url, for the stream's `proof`.
    pub challenge: Option<String>,
}

impl Query {
    /// Reads the text after `?` for `route`.
    ///
    /// # Errors
    ///
    /// `bad-request` for a name the route does not take, one that comes
    /// twice, a value that does not fit, or `top` together with `after`.
    pub fn parse(route: &Route, text: &str) -> Result<Self, ErrorCode> {
        let mut query = Self::default();
        for pair in text.split('&').filter(|pair| !pair.is_empty()) {
            let (name, value) = pair.split_once('=').ok_or(ErrorCode::BadRequest)?;
            if !route.query.contains(&name) {
                return Err(ErrorCode::BadRequest);
            }
            let fresh = match name {
                "after" => query.after.replace(number(value)?).is_none(),
                "issue" => query.issue.replace(IssueId(number(value)?)).is_none(),
                "change" => query.change.replace(number(value)?).is_none(),
                "top" => query.top.replace(top(value)?).is_none(),
                "challenge" => query.challenge.replace(value.to_owned()).is_none(),
                _ => false,
            };
            if !fresh {
                return Err(ErrorCode::BadRequest);
            }
        }
        if query.top.is_some() && query.after.is_some() {
            return Err(ErrorCode::BadRequest);
        }
        Ok(query)
    }
}

/// The text after `?`, without it; empty when there is nothing to say.
impl fmt::Display for Query {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pairs = [
            ("after", self.after.map(|n| n.to_string())),
            ("issue", self.issue.map(|id| id.to_string())),
            ("change", self.change.map(|n| n.to_string())),
            ("top", self.top.map(|n| n.to_string())),
            ("challenge", self.challenge.clone()),
        ];
        let mut separator = "";
        for (name, value) in pairs {
            if let Some(value) = value {
                write!(f, "{separator}{name}={value}")?;
                separator = "&";
            }
        }
        Ok(())
    }
}

/// How many entries `top` asks for: from 1 to a page's.
fn top(text: &str) -> Result<usize, ErrorCode> {
    usize::try_from(number(text)?)
        .ok()
        .filter(|n| (1..=PAGE_ENTRIES).contains(n))
        .ok_or(ErrorCode::BadRequest)
}

/// A number in an address: digits alone, at most [`MAX_NUMBER`].
///
/// # Errors
///
/// `bad-request`.
pub fn number(text: &str) -> Result<u64, ErrorCode> {
    text.parse()
        .ok()
        .filter(|n| *n <= MAX_NUMBER && text.bytes().all(|b| b.is_ascii_digit()))
        .ok_or(ErrorCode::BadRequest)
}

/// A route with the types of its bodies, so that a client cannot send one
/// route's request to another.
pub trait Endpoint {
    /// The route.
    const ROUTE: Route;
    /// The body of a request; `()` when it has none.
    type Request: Wire + Serialize;
    /// The body of an answer, or one line of a stream.
    type Answer: Wire + DeserializeOwned;
}

macro_rules! routes {
    ($(
        $(#[doc = $doc:expr])*
        $name:ident: $method:ident $path:literal, $request:ty => $answer:ty
            $(, $with:ident $args:tt)*;
    )+) => {
        $(
            $(#[doc = $doc])*
            #[derive(Clone, Copy, Debug)]
            pub struct $name;

            impl Endpoint for $name {
                const ROUTE: Route = Route::new::<Self>(
                    stringify!($name),
                    Method::$method,
                    concat!("/api/v1", $path),
                    concat!($($doc),*).trim_ascii(),
                )$(.$with $args)*;
                type Request = $request;
                type Answer = $answer;
            }
        )+

        /// Every route of the API.
        pub const ROUTES: &[Route] = &[$($name::ROUTE),+];
    };
}

routes! {
    /// Opens the browser listener and gives a code to sign in with.
    MakeSignInCode: Post "/sign-in-codes", Empty => SignInCode, only_on(Listener::Private);
    /// Signs in: spends a code for a session.
    SignIn: Post "/session", SignInRequest => Session,
        only_on(Listener::Browser), credential(Credential::Code);
    /// Proves that this is still the service the page signed in to.
    ProveSession: Post "/session/proof", ProofRequest => SessionProof,
        only_on(Listener::Browser), credential(Credential::Refused);
    /// Signs out.
    SignOut: Delete "/session", () => Done, only_on(Listener::Browser);
    /// Signs out every browser.
    SignOutAll: Delete "/sessions", () => Done;
    /// Streams what changes, one JSON object a line.
    StreamEvents: Get "/events", () => Event, query(&["challenge"]), stream();
    /// Describes this API.
    DescribeApi: Get "/openapi.json", () => Value;

    /// Tells about the service and this device.
    GetService: Get "/service", () => ServiceInfo;
    /// Stops the service.
    StopService: Post "/service/stop", Empty => Done, only_on(Listener::Private);
    /// Starts the service again, as the program that is installed now.
    RestartService: Post "/service/restart", Empty => Done;
    /// Says whether the service starts when the person signs in.
    GetSignInStart: Get "/service/sign-in-start", () => SignInStart;
    /// Turns the start at sign-in on or off.
    SetSignInStart: Post "/service/sign-in-start", SetSignInStartRequest => SignInStart;
    /// Unlocks the key store.
    UnlockKeys: Post "/key-store/unlock", UnlockKeyStore => Done, only_on(Listener::Private);
    /// Sets the key store's passphrase.
    ChangePassphrase: Post "/key-store/passphrase", SetPassphrase => Done,
        only_on(Listener::Private);

    /// Lists the settings.
    GetSettings: Get "/settings", () => Settings;
    /// Applies changed settings.
    ApplySettings: Patch "/settings", ChangeSettings => Settings;
    /// Reads the settings file again.
    ReloadSettings: Post "/settings/reload", Empty => Settings;
    /// Puts right settings in the place of a file that is not used.
    PutSettingsBack: Post "/settings/put-back", PutBackSettings => Settings;
    /// Says that the person has seen what changed in the settings file.
    SawSettings: Post "/settings/seen", SeenSettings => Settings;
    /// Sets one switch to default in every folder.
    ApplyToFolders: Post "/settings/{setting}/apply-to-folders", Confirm => Done, confirm();

    /// Lists the folders.
    ListFolders: Get "/folders", () => Page<Folder>, query(&["after"]);
    /// Makes a folder, or joins one.
    AddFolder: Post "/folders", AddFolderRequest => AddedFolder, confirm();
    /// Shows one folder.
    GetFolder: Get "/folders/{ref}", () => FolderDetail;
    /// Applies changes to a folder.
    ChangeFolder: Patch "/folders/{ref}", ChangeFolderRequest => FolderDetail;
    /// Pauses a folder.
    PauseFolder: Post "/folders/{ref}/pause", Empty => Done;
    /// Resumes a folder.
    ResumeFolder: Post "/folders/{ref}/resume", Empty => Done;
    /// Takes a higher key for a folder.
    RaiseFolder: Post "/folders/{ref}/raise", KeyInput => Done;
    /// Unlinks a folder; its files stay.
    UnlinkFolder: Post "/folders/{ref}/unlink", Confirm => Done, confirm();
    /// Shows a folder's key.
    ShowFolderKey: Post "/folders/{ref}/show-key", ShowKey => ShownKey;
    /// Says what a key is.
    InspectKey: Post "/keys/inspect", KeyInput => InspectedKey;
    /// Lists the directories in a place.
    BrowseDirectories: Post "/directories", ListDirectories => Directories;

    /// Lists the devices seen in any folder.
    ListPeers: Get "/peers", () => Page<Peer>, query(&["after"]);
    /// Lists the devices of a folder.
    ListFolderPeers: Get "/folders/{ref}/peers", () => Page<FolderPeer>, query(&["after"]);
    /// Lists a folder's files that are not in sync.
    ListWaiting: Get "/folders/{ref}/waiting", () => WaitingFiles,
        query(&["after", "issue", "top"]);
    /// Says where one path stands.
    GetPathStatus: Post "/folders/{ref}/path-status", AskPath => PathStatus;

    /// Lists the issues.
    ListIssues: Get "/issues", () => Issues, query(&["after", "top"]);
    /// Lists the files that a large change took.
    ListTaken: Get "/issues/{id}/taken", () => TakenFiles,
        query(&["after", "change", "top"]);
    /// Runs an issue's action.
    RunAction: Post "/issues/{id}/actions/{action}", RunActionRequest => Done, confirm();
    /// Looks for problems now, and answers when it has finished.
    RunChecks: Post "/checks", Empty => Done;
}
