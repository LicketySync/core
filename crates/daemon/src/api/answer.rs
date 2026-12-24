// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Answers: their headers (`spec/local-api.md` §3.3) and bodies.

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use hyper::header::{CONNECTION, CONTENT_TYPE, HeaderName, HeaderValue};
use hyper::{Response, StatusCode};
use licketysync_api::body;
use licketysync_api::error::{ApiError, ErrorCode, HEADERS_TOO_LARGE};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::hyper_io::OneBody;

/// The headers of every answer, whatever it says and on either listener.
pub(super) const HEADERS: [(&str, &str); 7] = [
    ("cache-control", "no-store"),
    ("referrer-policy", "no-referrer"),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    (
        "content-security-policy",
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; \
         img-src 'self'; connect-src 'self'; worker-src 'none'; base-uri 'none'; \
         form-action 'none'; frame-ancestors 'none'",
    ),
];

const JSON: &str = "application/json";

/// What an answer holds.
#[derive(Debug)]
pub(super) enum AnswerBody {
    /// All of it at once.
    Whole(OneBody),
    /// Lines as they come, until the sender is gone.
    Lines(mpsc::Receiver<Bytes>),
}

impl Body for AnswerBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.get_mut() {
            Self::Whole(body) => Pin::new(body).poll_frame(cx),
            Self::Lines(lines) => lines
                .poll_recv(cx)
                .map(|line| line.map(|line| Ok(Frame::data(line)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Whole(body) => body.is_end_stream(),
            Self::Lines(_) => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Whole(body) => body.size_hint(),
            Self::Lines(_) => SizeHint::default(),
        }
    }
}

pub(super) type Reply = Response<AnswerBody>;

/// An answer with every header it must have.
pub(super) fn reply(status: u16, content_type: &'static str, body: AnswerBody) -> Reply {
    let mut reply = Response::new(body);
    *reply.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let headers = reply.headers_mut();
    for (name, value) in HEADERS {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    reply
}

/// An answer in one piece.
pub(super) fn whole(status: u16, content_type: &'static str, body: Bytes) -> Reply {
    reply(status, content_type, AnswerBody::Whole(OneBody::new(body)))
}

/// A value as JSON, in a buffer that is wiped once it is sent.
pub(super) fn json(value: &impl serde::Serialize) -> Reply {
    match body::write(value) {
        Ok(body) => whole(200, JSON, Bytes::from_owner(body)),
        Err(code) => failure(&code.into()),
    }
}

fn error_body(error: &ApiError) -> Zeroizing<Vec<u8>> {
    // An error's own JSON cannot fail; an empty body keeps its status if it
    // ever does.
    body::write(error).unwrap_or_default()
}

/// An error.
pub(super) fn failure(error: &ApiError) -> Reply {
    let body = Bytes::from_owner(error_body(error));
    whole(error.code.status(), JSON, body)
}

/// A stream of lines, after which the connection closes.
pub(super) fn lines(lines: mpsc::Receiver<Bytes>) -> Reply {
    let mut reply = reply(200, "application/x-ndjson", AnswerBody::Lines(lines));
    reply
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    reply
}

/// A whole error answer as it goes over the wire, for a request that hyper
/// refuses before anyone sees it, or that never arrives whole. The connection
/// closes after it.
pub(super) fn raw_failure(code: ErrorCode, of_headers: bool) -> Vec<u8> {
    let status = if of_headers && code == ErrorCode::TooLarge {
        HEADERS_TOO_LARGE
    } else {
        code.status()
    };
    let reason = StatusCode::from_u16(status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or_default();
    let body = error_body(&ApiError::new(code));
    let mut answer = format!("HTTP/1.1 {status} {reason}\r\n");
    for (name, value) in HEADERS {
        answer.push_str(name);
        answer.push_str(": ");
        answer.push_str(value);
        answer.push_str("\r\n");
    }
    answer.push_str("content-type: application/json\r\nconnection: close\r\ncontent-length: ");
    answer.push_str(&body.len().to_string());
    answer.push_str("\r\n\r\n");
    let mut answer = answer.into_bytes();
    answer.extend_from_slice(&body);
    answer
}
