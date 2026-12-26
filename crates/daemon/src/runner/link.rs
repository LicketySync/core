// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One connection's bytes, between its stream and the engine.

use std::fmt;
use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use licketysync_engine::runtime::{PeerChannel, PeerId};
use licketysync_net::pieces::{Delivery, Pieces};
use licketysync_protocol::limits::CLOSE_FLUSH;
use tokio::sync::{mpsc, oneshot};

use super::Event;
use super::host::Conn;
use crate::clock::Clock;

/// A connection of the engine's.
pub struct Link {
    peer: PeerId,
    channel: PeerChannel,
    events: mpsc::Sender<Event>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Link")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl Link {
    pub(super) fn new(
        peer: PeerId,
        channel: PeerChannel,
        events: mpsc::Sender<Event>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            peer,
            channel,
            events,
            clock,
        }
    }

    /// Carries the bytes until the stream ends, the engine hangs up or there is
    /// no engine any more; the connection is then of no more use. Dropped
    /// before, the engine hears of the end at its next handler.
    pub async fn run<S: AsyncRead + AsyncWrite + Unpin>(self, stream: S) {
        let Self {
            peer,
            channel,
            events,
            clock,
        } = self;
        let (out, sent) = mpsc::unbounded_channel();
        let (hang_up, mut closed) = oneshot::channel();
        let written = Arc::new(AtomicU64::new(0));
        let mut whole = Whole::default();
        let conn = Conn {
            channel,
            out,
            written: written.clone(),
            dropped: whole.dropped.clone(),
            hang_up,
        };
        if events.send(Event::Connected(peer, conn)).await.is_err() {
            return;
        }
        let (reader, writer) = stream.split();
        let mut write = pin!(write(writer, sent, &written));
        let ended = tokio::select! {
            biased;
            told = &mut closed => Some(told),
            // The engine let go of it, or the stream failed.
            _ = &mut write => None,
            () = read(reader, &events, peer) => None,
        };
        if ended.is_none() {
            // It fails when the engine's thread is gone, which needs no telling.
            let _ = events.send(Event::Ended(peer)).await;
        }
        whole.told = true;
        // Let go without a word, what was sent has a moment to leave.
        if ended.is_some_and(|told| told.is_err()) {
            tokio::select! {
                _ = write => {}
                () = clock.wait(CLOSE_FLUSH) => {}
            }
        }
    }
}

/// Says so if [`Link::run`] was dropped before the engine knew of the end.
#[derive(Default)]
struct Whole {
    told: bool,
    dropped: Arc<AtomicBool>,
}

impl Drop for Whole {
    fn drop(&mut self) {
        if !self.told {
            self.dropped.store(true, Ordering::Relaxed);
        }
    }
}

/// Brings the engine what the peer sends, and no more while it is behind.
async fn read(reader: impl AsyncRead + Unpin, events: &mpsc::Sender<Event>, peer: PeerId) {
    let mut pieces = Pieces::new(reader);
    while let Delivery::Bytes(bytes) = pieces.next().await {
        let bytes = Event::Bytes(peer, bytes.to_vec());
        if events.send(bytes).await.is_err() {
            return;
        }
    }
}

/// Writes what the engine sends, until it lets go of the connection and all has
/// left.
async fn write(
    mut writer: impl AsyncWrite + Unpin,
    mut sent: mpsc::UnboundedReceiver<Vec<u8>>,
    written: &AtomicU64,
) -> io::Result<()> {
    while let Some(bytes) = sent.recv().await {
        let mut left = bytes.as_slice();
        while !left.is_empty() {
            let some = writer.write(left).await?;
            if some == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            written.fetch_add(some as u64, Ordering::Relaxed);
            left = left.get(some..).unwrap_or_default();
        }
        if sent.is_empty() {
            writer.flush().await?;
        }
    }
    writer.close().await
}
