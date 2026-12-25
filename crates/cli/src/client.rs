// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The client of the private listener: requests built from the `api` crate's
//! route table, and the answers read back.

use std::future::{Future as _, poll_fn};
use std::pin::{Pin, pin};
use std::time::Duration;

use hyper::body::{Body as _, Bytes, Incoming};
use hyper::client::conn::http1;
use hyper::header::{AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST, HeaderValue};
use hyper::{Request, Response, StatusCode};
use licketysync_api::route::Query;
use licketysync_api::{Endpoint, ErrorCode, Secret, Wire as _, body, limits};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

use crate::failure::Failure;
use licketysync_daemon::hyper_io::{HyperIo, OneBody};

/// The largest answer read: many times a full page of a list.
const MAX_ANSWER: usize = 64 * 1024 * 1024;
/// Pages read of one list; at 500 entries each, more than any list has.
const MAX_PAGES: usize = 100_000;

/// How long an answer may take: the longest is a person's, to the keyring,
/// which may ask twice for 90 seconds each when a passphrase is set.
const ANSWER_TIME: Duration = limits::PROMPT_TIME.saturating_mul(4);

/// A way to reach the service.
pub(crate) trait Dial {
    /// The connection.
    type Stream: AsyncRead + AsyncWrite + Unpin;

    /// Connects, once it is sure who will read what is sent.
    async fn dial(&self) -> Result<Self::Stream, Failure>;

    /// Reads the API token.
    fn token(&self) -> Result<Secret, Failure>;
}

/// An answer, as its type and as it came.
#[derive(Debug)]
pub(crate) struct Answer<T> {
    /// What it says.
    pub(crate) value: T,
    /// The same as it came, which may hold more than this version knows.
    pub(crate) raw: Zeroizing<Vec<u8>>,
}

/// The client.
pub(crate) struct Client<D> {
    dial: D,
}

impl<D: Dial> Client<D> {
    /// Whether the service has gone for good. One that starts again leaves
    /// its token there, and so does one that was killed.
    pub(crate) fn has_gone(&self) -> bool {
        matches!(self.dial.token(), Err(Failure::NotRunning))
    }

    /// A client that reaches the service through `dial`.
    pub(crate) fn new(dial: D) -> Self {
        Self { dial }
    }

    /// Sends one request to `E`, with the varying parts of its path.
    pub(crate) async fn call<E: Endpoint>(
        &self,
        parts: &[&str],
        request: &E::Request,
    ) -> Result<Answer<E::Answer>, Failure> {
        self.call_with::<E>(parts, &Query::default(), request).await
    }

    /// The same, with what goes after `?`.
    async fn call_with<E: Endpoint>(
        &self,
        parts: &[&str],
        query: &Query,
        request: &E::Request,
    ) -> Result<Answer<E::Answer>, Failure> {
        let mut address = E::ROUTE.path(parts).ok_or_else(unreadable)?;
        let query = query.to_string();
        if !query.is_empty() {
            address = format!("{address}?{query}");
        }
        let (mut status, mut raw) = self.send::<E>(&address, request).await?;
        if status == StatusCode::UNAUTHORIZED {
            // The service started again since the token was read.
            (status, raw) = self.send::<E>(&address, request).await?;
        }
        if status == StatusCode::OK {
            let value = body::read(&raw).map_err(|_| unreadable())?;
            return Ok(Answer { value, raw });
        }
        // Without an error of the API's, one that says as little is as true.
        Err(match body::read(&raw) {
            Ok(error) => Failure::Refused {
                error: Box::new(error),
                raw,
            },
            Err(_) => Failure::refused(ErrorCode::Internal),
        })
    }

    /// Reads every page of a list. `next` finds where the next one starts.
    /// The second value is the whole list as it came.
    pub(crate) async fn list<E: Endpoint<Request = ()>>(
        &self,
        parts: &[&str],
        mut query: Query,
        next: impl Fn(&E::Answer) -> Option<u64>,
    ) -> Result<(Vec<E::Answer>, Value), Failure> {
        let mut pages = Vec::new();
        let mut whole = Value::Null;
        for _ in 0..MAX_PAGES {
            let Answer { value, raw } = self.call_with::<E>(parts, &query, &()).await?;
            query.after = next(&value);
            pages.push(value);
            append(&mut whole, body::read(&raw).map_err(|_| unreadable())?);
            if query.after.is_none() {
                return Ok((pages, whole));
            }
        }
        Err(unreadable())
    }

    async fn send<E: Endpoint>(
        &self,
        address: &str,
        request: &E::Request,
    ) -> Result<(StatusCode, Zeroizing<Vec<u8>>), Failure> {
        let answer = self.exchange::<E>(address, request);
        let answer = tokio::time::timeout(ANSWER_TIME, answer).await;
        answer.unwrap_or_else(|_| {
            Err(Failure::said(
                "LicketySync did not answer in time. It may still be at work on this. Look with \
                 \"licketysync status\", and restart LicketySync if that does not answer either.",
            ))
        })
    }

    async fn exchange<E: Endpoint>(
        &self,
        address: &str,
        request: &E::Request,
    ) -> Result<(StatusCode, Zeroizing<Vec<u8>>), Failure> {
        let body = if E::Request::NOTHING {
            Zeroizing::default()
        } else {
            body::write(request).map_err(|_| unreadable())?
        };
        let token = self.dial.token()?;
        let bearer = Zeroizing::new(format!("Bearer {}", token.expose()));
        let mut bearer = HeaderValue::from_str(&bearer).map_err(|_| unreadable())?;
        bearer.set_sensitive(true);
        let request = Request::builder()
            .method(E::ROUTE.method.as_str())
            .uri(address)
            .header(HOST, "licketysync")
            .header(AUTHORIZATION, bearer)
            .header(CONNECTION, "close")
            .header(CONTENT_TYPE, "application/json")
            .body(OneBody::new(Bytes::from_owner(body)))
            .map_err(|_| unreadable())?;

        let stream = HyperIo::new(self.dial.dial().await?);
        let (mut sender, connection) = http1::handshake(stream)
            .await
            .map_err(|_| Failure::Broken)?;
        let mut exchange = pin!(async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| Failure::Broken)?;
            Ok((response.status(), read(response).await?))
        });
        let mut connection = pin!(connection);
        let mut open = true;
        poll_fn(|cx| {
            // The connection does the reading and writing, so it goes first;
            // once it has ended, all there is has reached the exchange.
            if open && connection.as_mut().poll(cx).is_ready() {
                open = false;
            }
            exchange.as_mut().poll(cx)
        })
        .await
    }
}

/// Reads an answer's body into memory that is wiped.
async fn read(response: Response<Incoming>) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let mut body = response.into_body();
    // Room for all of it at once: a buffer that grows leaves copies.
    let expected = usize::try_from(body.size_hint().lower()).unwrap_or(usize::MAX);
    let mut bytes = Zeroizing::new(Vec::with_capacity(expected.min(MAX_ANSWER)));
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        if let Ok(data) = frame.map_err(|_| Failure::Broken)?.into_data() {
            if bytes.len() + data.len() > MAX_ANSWER {
                return Err(unreadable());
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok(bytes)
}

/// Adds the items of a page to the list so far, whose count is the last one
/// that came.
fn append(whole: &mut Value, mut page: Value) {
    if let Some(page) = page.as_object_mut() {
        page.remove("next");
    }
    if let (Some(count), Some(now)) = (whole.get_mut("count"), page.get("count")) {
        *count = now.clone();
    }
    let items = whole.get_mut("items").and_then(Value::as_array_mut);
    match (items, page.get_mut("items").and_then(Value::as_array_mut)) {
        (Some(items), Some(more)) => items.append(more),
        _ => *whole = page,
    }
}

/// The two programs do not understand each other.
fn unreadable() -> Failure {
    Failure::said(
        "LicketySync's answer could not be understood. Restart LicketySync, so that the service \
         and this command are the same version.",
    )
}
