// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the page asks of the browser: requests, the kept session, time,
//! randomness, the address and the clipboard.

use std::time::Duration;

use js_sys::{Array, Promise, Reflect, Uint8Array};
use leptos::prelude::set_timeout_with_handle;
use licketysync_api::body;
use licketysync_api::route::Method;
use licketysync_api::session::Session;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    AbortController, AbortSignal, Headers, ReadableStreamDefaultReader, ReferrerPolicy,
    RequestCache, RequestCredentials, RequestInit, RequestMode, RequestRedirect, Response, Storage,
    Window,
};
use zeroize::Zeroizing;

/// Where the session is kept. Nothing else is (`local-api.md` 8).
const SESSION: &str = "session";

/// The window the page runs in.
///
/// # Panics
///
/// Outside a page, where none of this can run.
#[must_use]
pub fn window() -> Window {
    leptos::prelude::window()
}

/// 32 bytes nobody can guess.
///
/// # Panics
///
/// When the browser has no random numbers, without which no proof means
/// anything.
#[must_use]
#[allow(clippy::expect_used)] // Stopping is the safe answer.
pub fn random() -> [u8; 32] {
    let mut bytes = [0; 32];
    window()
        .crypto()
        .and_then(|crypto| crypto.get_random_values_with_u8_array(&mut bytes))
        .expect("the browser gives random numbers");
    bytes
}

/// Milliseconds since 1970.
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn now() -> u64 {
    js_sys::Date::now().max(0.0) as u64
}

/// A time as this browser writes it, for a moment that matters.
#[must_use]
#[allow(clippy::cast_precision_loss)] // Below 2^53, as every number is.
pub fn date(ms: u64) -> String {
    js_sys::Date::new(&JsValue::from_f64(ms as f64))
        .to_locale_string("default", &JsValue::UNDEFINED)
        .into()
}

/// Waits.
pub async fn sleep(time: Duration) {
    let promise = Promise::new(&mut |resolve, _| {
        // Without a timer there is nothing to wait for.
        let _ = set_timeout_with_handle(
            move || {
                let _ = resolve.call0(&JsValue::NULL);
            },
            time,
        );
    });
    let _ = JsFuture::from(promise).await;
}

/// The address's fragment, which may hold a sign-in code.
#[must_use]
pub fn fragment() -> Zeroizing<String> {
    Zeroizing::new(window().location().hash().unwrap_or_default())
}

/// Replaces the address, and with it what the fragment held, in the history.
pub fn replace_address(address: &str) {
    if let Ok(history) = window().history() {
        let _ = history.replace_state_with_url(&JsValue::NULL, "", Some(address));
    }
}

fn storage() -> Option<Storage> {
    window().session_storage().ok()?
}

/// The session this tab kept.
#[must_use]
pub fn kept_session() -> Option<Session> {
    let text = Zeroizing::new(storage()?.get_item(SESSION).ok()??);
    serde_json::from_str(&text).ok()
}

/// Keeps the session for this tab, or forgets it.
pub fn keep_session(session: Option<&Session>) {
    let Some(storage) = storage() else { return };
    // As request bodies are written, in one buffer that is wiped.
    let text = session.and_then(|session| body::write(session).ok());
    let text = text
        .as_ref()
        .and_then(|bytes| std::str::from_utf8(bytes).ok());
    let _ = match text {
        Some(text) => storage.set_item(SESSION, text),
        None => storage.remove_item(SESSION),
    };
}

/// Copies text; whether that worked.
pub async fn copy(text: &str) -> bool {
    let clipboard = window().navigator().clipboard();
    JsFuture::from(clipboard.write_text(text)).await.is_ok()
}

/// Ends a request when it is dropped, or from elsewhere by its `abort`.
pub struct Abort(AbortController);

impl Abort {
    /// `None` when the browser has no such thing.
    #[must_use]
    pub fn new() -> Option<Self> {
        AbortController::new().ok().map(Self)
    }

    /// The signal a request listens to.
    #[must_use]
    pub fn signal(&self) -> AbortSignal {
        self.0.signal()
    }

    /// Another handle to the same thing.
    #[must_use]
    pub fn controller(&self) -> AbortController {
        self.0.clone()
    }
}

impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Sends a request to the service, and nowhere else: `path` begins with `/`.
/// `None` when nothing answered.
pub async fn send(
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
    signal: Option<&AbortSignal>,
) -> Option<Response> {
    let init = RequestInit::new();
    init.set_method(method.as_str());
    // Not `same-origin`: some browsers then send `Origin: null` (section 8).
    init.set_mode(RequestMode::Cors);
    init.set_credentials(RequestCredentials::Omit);
    init.set_cache(RequestCache::NoStore);
    init.set_redirect(RequestRedirect::Error);
    init.set_referrer_policy(ReferrerPolicy::NoReferrer);
    init.set_signal(signal);
    let headers = Headers::new().ok()?;
    if let Some(token) = token {
        let mut value = Zeroizing::new(String::with_capacity(7 + token.len()));
        value.push_str("Bearer ");
        value.push_str(token);
        headers.set("Authorization", &value).ok()?;
    }
    if let Some(body) = body {
        headers.set("Content-Type", "application/json").ok()?;
        init.set_body(&JsValue::from_str(body));
    }
    init.set_headers(&headers);
    let answer = JsFuture::from(window().fetch_with_str_and_init(path, &init)).await;
    answer.ok()?.dyn_into().ok()
}

/// The whole body of an answer.
pub async fn text(answer: &Response) -> Option<String> {
    let text = JsFuture::from(answer.text().ok()?).await;
    text.ok()?.as_string()
}

/// Reads an answer's body as it comes.
pub struct Reader(ReadableStreamDefaultReader);

impl Reader {
    /// Starts reading.
    #[must_use]
    pub fn new(answer: &Response) -> Option<Self> {
        answer.body()?.get_reader().dyn_into().ok().map(Self)
    }

    /// The next bytes; `None` at the end, whatever ended it.
    pub async fn next(&self) -> Option<Vec<u8>> {
        let chunk = JsFuture::from(self.0.read()).await.ok()?;
        let value = Reflect::get(&chunk, &"value".into()).ok()?;
        value.dyn_into::<Uint8Array>().ok().map(|b| b.to_vec())
    }
}

/// Puts the keyboard on the element with this ID, once what is being drawn is
/// on the page.
pub fn focus_soon(id: impl Into<String>) {
    let id = id.into();
    leptos::prelude::request_animation_frame(move || {
        let document = window().document();
        let element = document.and_then(|d| d.get_element_by_id(&id));
        if let Some(element) = element.and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok()) {
            let _ = element.focus();
        }
    });
}

/// Whether the keyboard is on something inside the element with this ID.
#[must_use]
pub fn has_focus(id: &str) -> bool {
    let Some(document) = window().document() else {
        return false;
    };
    document
        .get_element_by_id(id)
        .is_some_and(|element| element.contains(document.active_element().as_deref()))
}

/// Says in the console and on the page that the page has stopped, since
/// nothing on it answers any more after a panic, and takes everything else off
/// it: no timer would hide a key any more.
pub fn watch_for_panics() {
    const NOTICE: &str = "stopped";
    std::panic::set_hook(Box::new(|info| {
        let place = info.location().map(ToString::to_string).unwrap_or_default();
        // The place alone: the message could quote what the page holds.
        web_sys::console::error(&Array::of1(&format!("stopped at {place}").into()));
        let Some(body) = window().document().and_then(|d| d.body()) else {
            return;
        };
        while let Some(child) = body.last_element_child().filter(|e| e.id() != NOTICE) {
            child.remove();
        }
        while let Some(child) = body.first_element_child().filter(|e| e.id() != NOTICE) {
            child.remove();
        }
        if let Some(notice) = body.first_element_child() {
            let _ = notice.remove_attribute("hidden");
        }
    }));
}
