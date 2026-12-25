// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! TM-22's residuals (c) and (i): yamux's window and its close on TCP, through `net`'s adapter
//! ([`licketysync_net::muxer`]), against a remote that writes yamux frames by
//! hand over an in-memory pipe and answers yamux's ping late, so that yamux
//! measures a long round trip and, left to auto-tune, grows the window.
//!
//! - `a_stream_window_stays_256_kib_however_late_the_pings_are`: the credit
//!   the node grants never exceeds 256 KiB.
//! - `unread_one_byte_frames_hold_at_most_the_stated_bound`: one-byte frames
//!   on a stream the node stops reading hold at most [`MEMORY_BOUND`]. It
//!   measures the whole process's resident memory, so it holds only in a
//!   process of its own, as nextest runs each test; it is not one of
//!   `ci/repeat-races.sh`'s tests, which share one process.
//! - `a_close_*`: closing ends at the limit it was given when the remote stops
//!   reading, or reads slowly, and at once when it reads. On tokio's paused
//!   clock.
//!
//! Each runs as a process of its own under nextest, so the resident memory
//! the second measures is its own.

#![allow(
    unused_crate_dependencies,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests link every dev-dependency; test code"
)]

use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use libp2p_core::muxing::StreamMuxerExt as _;
use libp2p_core::upgrade::InboundConnectionUpgrade as _;
use licketysync_net::muxer::{self, Muxer, STREAM_WINDOW};

/// Every wait's bound: a deadline, never a sleep.
const DEADLINE: Duration = Duration::from_secs(90);

async fn within<T>(what: &str, fut: impl core::future::Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, fut)
        .await
        .unwrap_or_else(|elapsed| panic!("{what}: not done within {DEADLINE:?} ({elapsed})"))
}

// An in-memory pipe ---------------------------------------------------------

/// What one direction of the pipe holds: at most [`PIPE`] bytes, so that a
/// writer waits for its reader as on a socket.
#[derive(Default)]
struct Direction {
    bytes: VecDeque<u8>,
    closed: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

const PIPE: usize = 64 * 1024;

/// One end of a pipe: reads from one direction, writes to the other.
struct End {
    read: Arc<Mutex<Direction>>,
    write: Arc<Mutex<Direction>>,
}

fn pipe() -> (End, End) {
    let a = Arc::new(Mutex::new(Direction::default()));
    let b = Arc::new(Mutex::new(Direction::default()));
    (
        End {
            read: a.clone(),
            write: b.clone(),
        },
        End { read: b, write: a },
    )
}

impl AsyncRead for End {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut d = self.read.lock().unwrap();
        if d.bytes.is_empty() {
            if d.closed {
                return Poll::Ready(Ok(0));
            }
            d.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.len().min(d.bytes.len());
        for (slot, byte) in buf.iter_mut().zip(d.bytes.drain(..n)) {
            *slot = byte;
        }
        if let Some(w) = d.writer.take() {
            w.wake();
        }
        Poll::Ready(Ok(n))
    }
}

impl AsyncWrite for End {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut d = self.write.lock().unwrap();
        if d.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let room = PIPE - d.bytes.len();
        if room == 0 {
            d.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.len().min(room);
        d.bytes.extend(buf.iter().take(n));
        if let Some(w) = d.reader.take() {
            w.wake();
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut d = self.write.lock().unwrap();
        d.closed = true;
        if let Some(w) = d.reader.take() {
            w.wake();
        }
        Poll::Ready(Ok(()))
    }
}

// The remote: yamux frames by hand -------------------------------------------

const DATA: u8 = 0;
const WINDOW_UPDATE: u8 = 1;
const PING: u8 = 2;
const GO_AWAY: u8 = 3;
const SYN: u16 = 1;
const ACK: u16 = 2;
/// The stream the remote opens (a client's ids are odd).
const STREAM: u32 = 1;

/// A yamux header: version 0, type, flags, stream, length, big-endian.
fn header(kind: u8, flags: u16, stream: u32, length: u32) -> Vec<u8> {
    let mut h = vec![0, kind];
    h.extend(flags.to_be_bytes());
    h.extend(stream.to_be_bytes());
    h.extend(length.to_be_bytes());
    h
}

/// A frame the node sent, as the remote reads it.
struct Frame {
    kind: u8,
    flags: u16,
    stream: u32,
    length: u32,
}

/// The remote's side of one connection.
struct Remote {
    io: End,
    /// Bytes the node allows on [`STREAM`] that the remote has not sent.
    credit: u64,
    /// The most `credit` has been.
    most_credit: u64,
    /// The node's ping, held unanswered.
    held_ping: Option<u32>,
    /// Bytes sent on [`STREAM`].
    sent: u64,
    opened: bool,
}

impl Remote {
    fn new(io: End) -> Self {
        let window = u64::try_from(STREAM_WINDOW).unwrap();
        Self {
            io,
            credit: window,
            most_credit: window,
            held_ping: None,
            sent: 0,
            opened: false,
        }
    }

    async fn read_frame(&mut self) -> Frame {
        let mut h = [0u8; 12];
        within("a frame from the node", self.io.read_exact(&mut h))
            .await
            .unwrap();
        let [_, kind, f0, f1, s0, s1, s2, s3, l0, l1, l2, l3] = h;
        let frame = Frame {
            kind,
            flags: u16::from_be_bytes([f0, f1]),
            stream: u32::from_be_bytes([s0, s1, s2, s3]),
            length: u32::from_be_bytes([l0, l1, l2, l3]),
        };
        assert_ne!(frame.kind, DATA, "the node sends no data");
        if frame.kind == WINDOW_UPDATE && frame.stream == STREAM {
            self.credit += u64::from(frame.length);
            self.most_credit = self.most_credit.max(self.credit);
        }
        if frame.kind == PING && frame.flags & ACK == 0 {
            self.held_ping = Some(frame.length);
        }
        frame
    }

    /// Answers the node's ping, once it has sent one.
    async fn answer_ping(&mut self) {
        while self.held_ping.is_none() {
            self.read_frame().await;
        }
        let id = self.held_ping.take().unwrap();
        self.io.write_all(&header(PING, ACK, 0, id)).await.unwrap();
    }

    /// Sends `frames` data frames of `size` bytes each on [`STREAM`], each
    /// within the credit, reading the node's frames whenever it has none.
    async fn send(&mut self, frames: u64, size: u32) {
        let payload = vec![0x5a; usize::try_from(size).unwrap()];
        for _ in 0..frames {
            while self.credit < u64::from(size) {
                self.read_frame().await;
            }
            let flags = if self.opened { 0 } else { SYN };
            self.opened = true;
            self.io
                .write_all(&header(DATA, flags, STREAM, size))
                .await
                .unwrap();
            self.io.write_all(&payload).await.unwrap();
            self.credit -= u64::from(size);
            self.sent += u64::from(size);
        }
    }

    /// Pings the node and waits for its answer: yamux handles frames in
    /// order, so every frame sent before has then been taken in.
    async fn sync(&mut self) {
        const ID: u32 = 0x00ab_cdef;
        self.io.write_all(&header(PING, SYN, 0, ID)).await.unwrap();
        loop {
            let f = self.read_frame().await;
            if f.kind == PING && f.flags & ACK != 0 && f.length == ID {
                return;
            }
        }
    }
}

// The node --------------------------------------------------------------------

/// The node's side: `net`'s adapter with the default 4 streams, as a
/// listener. Runs until the test ends, reading the first stream the remote
/// opens up to `read_up_to` bytes and then holding it unread.
fn node(io: End, read_up_to: u64) {
    let config = muxer::Config::new(4, Duration::from_secs(2)).unwrap();
    let mut muxer: Muxer<End> =
        futures::executor::block_on(config.upgrade_inbound(io, muxer::PROTOCOL)).unwrap();
    tokio::spawn(async move {
        let mut stream = core::future::poll_fn(|cx| muxer.poll_inbound_unpin(cx))
            .await
            .unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            let mut read = 0u64;
            while read < read_up_to {
                let want = usize::try_from((read_up_to - read).min(64 * 1024)).unwrap();
                match stream.read(buf.get_mut(..want).unwrap()).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => read += u64::try_from(n).unwrap(),
                }
            }
            // Held, unread, until the test ends.
            core::future::pending::<()>().await;
            drop(stream);
        });
        // Drives the connection: yamux reads only while asked for streams.
        loop {
            if core::future::poll_fn(|cx| muxer.poll_unpin(cx))
                .await
                .is_err()
            {
                return;
            }
        }
    });
}

/// Bytes sent before the remote answers the node's first ping: yamux then
/// measures a round trip as long as moving these, many times the time it
/// takes the node to read half a window, which is when it grows a window
/// left to auto-tune.
const PONG_AFTER: u64 = 8 << 20;

/// Opens a stream, moves [`PONG_AFTER`] bytes before answering the node's
/// ping, then `after` more, in 16 KiB frames.
async fn grow(remote: &mut Remote, after: u64) {
    const FRAME: u32 = 16 * 1024;
    remote.send(PONG_AFTER / u64::from(FRAME), FRAME).await;
    remote.answer_ping().await;
    remote.send(after / u64::from(FRAME), FRAME).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_window_stays_256_kib_however_late_the_pings_are() {
    let (node_end, remote_end) = pipe();
    node(node_end, u64::MAX);
    let mut remote = Remote::new(remote_end);
    within("the transfer", grow(&mut remote, 24 << 20)).await;
    assert_eq!(remote.sent, 32 << 20);
    assert_eq!(
        remote.most_credit,
        u64::try_from(STREAM_WINDOW).unwrap(),
        "the node granted more than one stream window"
    );
}

/// The bound this test states for the node's resident memory: what one
/// stream's unread one-byte frames may add. The window is 256 KiB, and yamux
/// keeps each frame as an allocation of its own, about 64 bytes for one
/// byte, so about 16 MiB (measured: TM-22's residual (c)); a window grown
/// even to 512 KiB would pass it.
const MEMORY_BOUND: usize = 24 << 20;

/// One-byte frames the remote tries to send: four windows' worth, which it
/// can send only if the node grows the window.
const SMALL_FRAMES: u64 = 4 * 256 * 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unread_one_byte_frames_hold_at_most_the_stated_bound() {
    let (node_end, remote_end) = pipe();
    // The node reads everything [`grow`] sends, then stops.
    node(node_end, PONG_AFTER + (8 << 20));
    let mut remote = Remote::new(remote_end);
    within("the transfer", grow(&mut remote, 8 << 20)).await;
    remote.sync().await;
    let before = memory_stats::memory_stats().unwrap().physical_mem;

    // As many one-byte frames as the credit allows, up to SMALL_FRAMES.
    let mut sent = 0;
    within("the small frames", async {
        while sent < SMALL_FRAMES {
            if remote.credit == 0 {
                // The node may still grant more: ask, and see.
                remote.sync().await;
                if remote.credit == 0 {
                    break;
                }
            }
            remote.send(1, 1).await;
            sent += 1;
        }
    })
    .await;
    remote.sync().await;
    let grown = memory_stats::memory_stats()
        .unwrap()
        .physical_mem
        .saturating_sub(before);
    assert!(
        sent <= u64::try_from(STREAM_WINDOW).unwrap(),
        "the remote sent {sent} unread bytes, more than one stream window"
    );
    assert!(
        grown < MEMORY_BOUND,
        "{sent} unread one-byte frames added {grown} bytes, over the bound of {MEMORY_BOUND}"
    );
}

// Closing ---------------------------------------------------------------------

/// Pings the remote sends without reading an answer: their answers, 12 bytes
/// each, are more than the pipe holds, and the pings the node then leaves
/// unread fit in the pipe's other direction.
const PINGS: u32 = 8 * 1024;

/// A connection, closed within `limit`, on which the node has answers waiting
/// that the pipe has no room for, and its remote.
async fn backlogged(limit: Duration) -> (Muxer<End>, Remote) {
    let (node_end, remote_end) = pipe();
    let config = muxer::Config::new(4, limit).unwrap();
    let mut muxer = config
        .upgrade_inbound(node_end, muxer::PROTOCOL)
        .await
        .unwrap();
    let mut remote = Remote::new(remote_end);
    let pings: Vec<u8> = (0..PINGS).flat_map(|id| header(PING, SYN, 0, id)).collect();
    let mut driven = core::future::poll_fn(|cx| muxer.poll_unpin(cx));
    tokio::select! {
        sent = within("the pings", remote.io.write_all(&pings)) => sent.unwrap(),
        _ = &mut driven => panic!("the connection ended"),
    }
    // Whatever the node can still do without its remote.
    assert!(
        tokio::time::timeout(Duration::from_secs(1), driven)
            .await
            .is_err(),
        "the connection ended"
    );
    assert_eq!(
        remote.io.read.lock().unwrap().bytes.len(),
        PIPE,
        "the pipe to the remote is not full"
    );
    (muxer, remote)
}

/// Closes `muxer`: the error it ended with, if any, and how long it took.
async fn close(muxer: &mut Muxer<End>) -> (Option<io::ErrorKind>, Duration) {
    let started = tokio::time::Instant::now();
    let closed = within(
        "the close",
        core::future::poll_fn(|cx| muxer.poll_close_unpin(cx)),
    )
    .await;
    let error = closed.err().map(|e| io::Error::from(e).kind());
    (error, started.elapsed())
}

/// Asserts that `took` is `limit`, but for the timer's millisecond.
fn assert_took(took: Duration, limit: Duration) {
    let slack = Duration::from_millis(2);
    assert!(
        took >= limit && took <= limit + slack,
        "{took:?}, not {limit:?}"
    );
}

/// The limit counts from the close, not from the connection's start, which is
/// more than a second earlier.
#[tokio::test(start_paused = true)]
async fn a_close_ends_at_its_limit_when_the_remote_does_not_read() {
    for limit in [Duration::from_millis(500), Duration::from_secs(2)] {
        let (mut muxer, _remote) = backlogged(limit).await;
        let (error, took) = close(&mut muxer).await;
        assert_eq!(error, Some(io::ErrorKind::TimedOut));
        assert_took(took, limit);
    }
}

/// A remote that keeps reading a little does not put the end off. A byte
/// every half second makes room for the node's writes, but not for the 20
/// bytes it still has to send, before the limit.
#[tokio::test(start_paused = true)]
async fn a_close_ends_at_its_limit_when_the_remote_reads_slowly() {
    let limit = Duration::from_secs(2);
    let (mut muxer, mut remote) = backlogged(limit).await;
    let reads = async {
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tick.tick().await;
            remote.io.read_exact(&mut [0]).await.unwrap();
        }
    };
    let (error, took) = tokio::select! {
        closed = close(&mut muxer) => closed,
        () = reads => unreachable!(),
    };
    assert_eq!(error, Some(io::ErrorKind::TimedOut));
    assert_took(took, limit);
}

/// A remote that reads gets everything that was waiting and yamux's last
/// frame, and the close ends well, without waiting for the limit.
#[tokio::test(start_paused = true)]
async fn a_close_sends_what_waits_when_the_remote_reads() {
    let (mut muxer, mut remote) = backlogged(Duration::from_secs(2)).await;
    let reads = async {
        let mut answers = 0;
        loop {
            match remote.read_frame().await.kind {
                PING => answers += 1,
                GO_AWAY => return answers,
                _ => {}
            }
        }
    };
    let ((error, took), answers) = tokio::join!(close(&mut muxer), reads);
    assert_eq!((error, took), (None, Duration::ZERO));
    assert!(answers > PIPE / 12, "{answers} answers, only the pipe's");
}
