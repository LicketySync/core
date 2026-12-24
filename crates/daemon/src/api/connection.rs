// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One connection: HTTP/1.1 by hyper, with this crate's limits of time
//! (`spec/local-api.md` §9) and with this crate's words in the answers hyper
//! gives by itself.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use hyper::Method;
use hyper::body::Body;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use licketysync_api::error::ErrorCode;
use licketysync_api::limits::{CONNECTION_IDLE, HEADERS_TIME, MAX_HEADERS, UNREAD_TIME};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, watch};

use super::answer::raw_failure;
use super::events::lock;
use super::request::Door;
use crate::clock::Clock;
use crate::hyper_io::HyperIo;

/// A connection's stream.
pub(super) trait Socket: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Socket for T {}

/// How long the answer to a request that came too slowly may take to leave.
pub(super) const LAST_WORDS: Duration = Duration::from_secs(1);

/// Serves a connection until it ends. Once `stop` is true it takes no further
/// request, and ends after the one under way.
pub(super) async fn serve(
    socket: Box<dyn Socket>,
    door: Arc<Door>,
    mut stop: watch::Receiver<bool>,
) {
    let clock = door.clock();
    let progress = Arc::new(Progress::new(clock.clone()));
    let service = service_fn(|request: hyper::Request<hyper::body::Incoming>| {
        let (door, progress) = (door.clone(), progress.clone());
        async move {
            progress.request_came();
            let no_body = request.method() == Method::HEAD;
            let reply = door.answer(request).await;
            let len = if no_body {
                Some(0)
            } else {
                reply.body().size_hint().exact()
            };
            progress.reply_follows(len);
            Ok::<_, Infallible>(reply)
        }
    });
    let mut connection = http1::Builder::new()
        .max_buf_size(MAX_HEADERS)
        .header_read_timeout(None)
        .auto_date_header(false)
        .serve_connection(
            HyperIo::new(Tracked {
                socket,
                progress: progress.clone(),
                writing: Writing::Between,
            }),
            service,
        );
    let mut stopping = false;
    let late = loop {
        tokio::select! {
            // Its error says only how the connection ended.
            _ = &mut connection => return,
            late = progress.too_late() => break late,
            _ = stop.wait_for(|stop| *stop), if !stopping => {
                stopping = true;
                Pin::new(&mut connection).graceful_shutdown();
            }
        }
    };
    if late == Late::Headers {
        let mut socket = connection.into_parts().io.into_inner().socket;
        let words = raw_failure(ErrorCode::TooSlow, true);
        tokio::select! {
            _ = socket.write_all(&words) => {}
            () = clock.wait(LAST_WORDS) => {}
        }
    }
}

/// What ran out of time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Late {
    /// The next request, of which nothing came.
    Request,
    /// The rest of a request's headers.
    Headers,
    /// The client's reading of an answer.
    Answer,
}

/// Where a connection stands, as its stream and the service see it.
struct Progress {
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
    changed: Notify,
}

struct State {
    phase: Phase,
    /// The answers the service has given that are not on their way yet: the
    /// length of each one's body, `None` for one that ends with the
    /// connection.
    replies: VecDeque<Option<u64>>,
    /// The requests whose answers have not left: a client may send the next
    /// one while an answer is on its way.
    open: usize,
    /// Since when the client has taken nothing of what waits for it.
    unread: Option<Duration>,
}

#[derive(Clone, Copy, Debug)]
enum Phase {
    /// Between requests, since then.
    Idle(Duration),
    /// The headers are coming, since then.
    Headers(Duration),
    /// A request is under way.
    Working,
}

impl Progress {
    fn new(clock: Arc<dyn Clock>) -> Self {
        let now = clock.total();
        Self {
            clock,
            state: Mutex::new(State {
                phase: Phase::Idle(now),
                replies: VecDeque::new(),
                open: 0,
                unread: None,
            }),
            changed: Notify::new(),
        }
    }

    fn enter(&self, phase: Phase) {
        lock(&self.state).phase = phase;
        self.changed.notify_one();
    }

    fn bytes_came(&self) {
        let idle = matches!(lock(&self.state).phase, Phase::Idle(_));
        if idle {
            self.enter(Phase::Headers(self.clock.total()));
        }
    }

    fn request_came(&self) {
        lock(&self.state).open += 1;
        self.enter(Phase::Working);
    }

    fn reply_follows(&self, len: Option<u64>) {
        lock(&self.state).replies.push_back(len);
    }

    fn reply_sent(&self) {
        let mut state = lock(&self.state);
        state.open = state.open.saturating_sub(1);
        let is_idle = state.open == 0;
        drop(state);
        if is_idle {
            self.enter(Phase::Idle(self.clock.total()));
        }
    }

    /// A write went out, or has to wait for the client to read.
    fn wrote(&self, waits: bool) {
        let mut state = lock(&self.state);
        if state.unread.is_some() != waits {
            state.unread = waits.then(|| self.clock.total());
            drop(state);
            self.changed.notify_one();
        }
    }

    /// Waits until the client has taken too long.
    async fn too_late(&self) -> Late {
        loop {
            let (phase, unread) = {
                let state = lock(&self.state);
                (state.phase, state.unread)
            };
            let request = match phase {
                Phase::Idle(since) => Some((since + CONNECTION_IDLE, Late::Request)),
                Phase::Headers(since) => Some((since + HEADERS_TIME, Late::Headers)),
                Phase::Working => None,
            };
            let answer = unread.map(|since| (since + UNREAD_TIME, Late::Answer));
            let next = request.into_iter().chain(answer);
            let Some((end, late)) = next.min_by_key(|(end, _)| *end) else {
                self.changed.notified().await;
                continue;
            };
            let left = end.saturating_sub(self.clock.total());
            if left.is_zero() {
                return late;
            }
            tokio::select! {
                () = self.changed.notified() => {}
                () = self.clock.wait(left) => {}
            }
        }
    }
}

/// A connection's stream, which follows the answers hyper writes to it. An
/// answer that is not the service's is hyper's own, to a request it could not
/// read; it goes out in this crate's words, with the headers every answer
/// has.
struct Tracked {
    socket: Box<dyn Socket>,
    progress: Arc<Progress>,
    writing: Writing,
}

/// What of an answer has been written.
#[derive(Debug)]
enum Writing {
    /// The next byte is the first of an answer.
    Between,
    /// Its head, of whose last four bytes this many have matched.
    Head { matched: usize, then: After },
    /// This much of its body is left; `None` is until the connection ends.
    Body(Option<u64>),
    /// hyper's own, and what goes out in its place.
    Replaced { words: Vec<u8>, sent: usize },
}

/// What follows a head.
#[derive(Clone, Copy, Debug)]
enum After {
    Body(Option<u64>),
    /// The answer itself: this was `100 Continue`.
    Answer,
}

const HEAD_END: &[u8; 4] = b"\r\n\r\n";

impl Tracked {
    /// How much of `bytes` belongs to what is being written now.
    fn part_of(&mut self, bytes: &[u8]) -> usize {
        if matches!(self.writing, Writing::Between) {
            self.writing = if is_continue(bytes) {
                Writing::Head {
                    matched: 0,
                    then: After::Answer,
                }
            } else if let Some(len) = lock(&self.progress.state).replies.pop_front() {
                Writing::Head {
                    matched: 0,
                    then: After::Body(len),
                }
            } else {
                Writing::Replaced {
                    words: raw_failure(code_of(bytes), true),
                    sent: 0,
                }
            };
        }
        match self.writing {
            Writing::Head { mut matched, .. } => {
                for (at, byte) in bytes.iter().enumerate() {
                    matched = match_end(matched, *byte);
                    if matched == HEAD_END.len() {
                        return at + 1;
                    }
                }
                bytes.len()
            }
            Writing::Body(Some(left)) => {
                usize::try_from(left).map_or(bytes.len(), |left| left.min(bytes.len()))
            }
            Writing::Between | Writing::Body(None) | Writing::Replaced { .. } => bytes.len(),
        }
    }

    /// `bytes`, all part of what is being written now, are written.
    fn written(&mut self, bytes: &[u8]) {
        match &mut self.writing {
            Writing::Head { matched, then } => {
                *matched = bytes.iter().fold(*matched, |n, byte| match_end(n, *byte));
                if *matched == HEAD_END.len() {
                    self.writing = match *then {
                        After::Body(len) => Writing::Body(len),
                        After::Answer => Writing::Between,
                    };
                }
            }
            Writing::Body(Some(left)) => *left = left.saturating_sub(bytes.len() as u64),
            Writing::Between | Writing::Body(None) | Writing::Replaced { .. } => {}
        }
        if matches!(self.writing, Writing::Body(Some(0))) {
            self.writing = Writing::Between;
            self.progress.reply_sent();
        }
    }

    /// Sends what goes out in place of hyper's own answer.
    fn poll_words(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Writing::Replaced { words, sent } = &mut self.writing {
            while let Some(rest) = words.get(*sent..).filter(|rest| !rest.is_empty()) {
                let wrote = Pin::new(&mut self.socket).poll_write(cx, rest);
                self.progress.wrote(wrote.is_pending());
                let len = ready!(wrote)?;
                if len == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                *sent += len;
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// How many bytes of [`HEAD_END`] match after `byte`, when `matched` did.
fn match_end(matched: usize, byte: u8) -> usize {
    if HEAD_END.get(matched) == Some(&byte) {
        matched + 1
    } else {
        usize::from(byte == b'\r')
    }
}

fn is_continue(bytes: &[u8]) -> bool {
    bytes.starts_with(b"HTTP/1.1 100 ")
}

/// What an answer of hyper's own means. It has one for headers and one for an
/// address that are too long, and one for everything it cannot read.
fn code_of(answer: &[u8]) -> ErrorCode {
    match answer.get(9..12) {
        Some(b"431" | b"414") => ErrorCode::TooLarge,
        _ => ErrorCode::BadRequest,
    }
}

impl AsyncRead for Tracked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.socket).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            self.progress.bytes_came();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tracked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let part = self.part_of(bytes);
        if matches!(self.writing, Writing::Replaced { .. }) {
            return Poll::Ready(Ok(bytes.len()));
        }
        let part = bytes.get(..part).unwrap_or(bytes);
        let wrote = Pin::new(&mut self.socket).poll_write(cx, part);
        self.progress.wrote(wrote.is_pending());
        let len = ready!(wrote)?;
        self.written(part.get(..len).unwrap_or(part));
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_words(cx))?;
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_words(cx))?;
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }

    // Has hyper hand over a body's own buffer, which is wiped once sent,
    // instead of a copy that is not. The default `poll_write_vectored` writes
    // the first piece.
    fn is_write_vectored(&self) -> bool {
        true
    }
}
