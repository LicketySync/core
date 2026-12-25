// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Parts of this file are adapted from libp2p-yamux 0.48.0's src/lib.rs, which
// is under this notice:
//
// Copyright 2018 Parity Technologies (UK) Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

//! yamux on TCP, configured by `net` (TM-22's residual (c)).
//!
//! `libp2p-yamux` 0.48 sets only yamux's stream count, so yamux's connection
//! receive window stays at its 1 GiB ceiling and each stream's window
//! auto-tunes from the round trip yamux measures with its pings: a remote that
//! answers them late inflates the estimate and can grow what it may send
//! unread toward that ceiling. This adapter, written for `net` on yamux 0.14,
//! is the same glue between yamux and `libp2p-core`'s [`StreamMuxer`], with the
//! connection window fixed at the stream count times yamux's 256 KiB initial
//! stream window ([`window_for`]). yamux grows a stream's window only out of
//! what the connection window has left beyond 256 KiB a stream, which is then
//! nothing: every stream keeps 256 KiB, whatever the remote's pings say.
//!
//! Closing is bounded too. yamux's close first sends what is queued, then its
//! last frame, which for a remote that stops reading never ends, and the swarm
//! counts a connection until its close has. So a close ends with an error after
//! [`crate::limits::Limits::close_timeout`], however much was sent meanwhile,
//! and the swarm then drops the connection.
//!
//! yamux keeps each data frame as an allocation of its own, so one-byte frames
//! hold many times their bytes. The layer beneath yamux bounds how many of a
//! stream wait to be read, [`MAX_UNREAD_FRAMES`], and how long one may be.

use core::fmt;
use core::future::Future as _;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::iter;

use futures::{AsyncRead, AsyncWrite, future};
use libp2p_core::muxing::{StreamMuxer, StreamMuxerEvent};
use libp2p_core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade, UpgradeInfo};
use tokio::time::Sleep;

use crate::frames::{Frames, Ledger};

pub use crate::frames::MAX_UNREAD_FRAMES;

/// The protocol name multistream-select negotiates.
pub const PROTOCOL: &str = "/yamux/1.0.0";

/// yamux's window for one stream, fixed here: the 256 KiB a stream starts
/// with (the yamux specification's initial window).
pub const STREAM_WINDOW: usize = yamux::DEFAULT_CREDIT as usize;

/// The connection receive window for `streams` streams: 256 KiB each, so
/// that no stream's window grows past its first. `None` when it overflows
/// `usize`, which [`crate::limits::Limits::check`] rules out.
#[must_use]
pub fn window_for(streams: usize) -> Option<usize> {
    streams.checked_mul(STREAM_WINDOW)
}

/// The adapter's configuration: yamux's, with the stream count and the fixed
/// window set together, and how long a close may take.
#[derive(Clone, Debug)]
pub struct Config {
    yamux: yamux::Config,
    streams: usize,
    close_timeout: Duration,
}

impl Config {
    /// yamux with at most `streams` streams open at once and a connection
    /// window of 256 KiB each, whose close takes at most `close_timeout`;
    /// `None` when `streams` is 0 or the window overflows.
    #[must_use]
    pub fn new(streams: usize, close_timeout: Duration) -> Option<Self> {
        if streams == 0 {
            return None;
        }
        let window = window_for(streams)?;
        let mut config = yamux::Config::default();
        // The count first: yamux's setters panic unless the window holds 256
        // KiB a stream, and the default 1 GiB holds any count up to 4 096,
        // but not every smaller window holds the default 512 streams.
        if window <= 1 << 30 {
            config.set_max_num_streams(streams);
            config.set_max_connection_receive_window(Some(window));
        } else {
            config.set_max_connection_receive_window(Some(window));
            config.set_max_num_streams(streams);
        }
        Some(Self {
            yamux: config,
            streams,
            close_timeout,
        })
    }
}

impl UpgradeInfo for Config {
    type Info = &'static str;
    type InfoIter = iter::Once<Self::Info>;

    fn protocol_info(&self) -> Self::InfoIter {
        iter::once(PROTOCOL)
    }
}

impl<C> InboundConnectionUpgrade<C> for Config
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = Muxer<C>;
    type Error = io::Error;
    type Future = future::Ready<Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, io: C, _: Self::Info) -> Self::Future {
        future::ready(Ok(Muxer::new(io, self, yamux::Mode::Server)))
    }
}

impl<C> OutboundConnectionUpgrade<C> for Config
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = Muxer<C>;
    type Error = io::Error;
    type Future = future::Ready<Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, io: C, _: Self::Info) -> Self::Future {
        future::ready(Ok(Muxer::new(io, self, yamux::Mode::Client)))
    }
}

/// Inbound streams yamux hands over while the swarm is not asking for one,
/// kept until it does; past this many, a new one is dropped (reset), and the
/// remote sees its stream end. yamux ends the connection at a stream past
/// [`crate::limits::Limits::max_streams_per_connection`] (4 by default, at most
/// 4096), so this cap drops streams only when that limit is set above 256.
const MAX_WAITING_INBOUND: usize = 256;

/// A yamux connection as a [`StreamMuxer`].
#[derive(Debug)]
pub struct Muxer<C> {
    connection: yamux::Connection<Frames<C>>,
    ledger: Ledger,
    /// Inbound streams that arrived during [`StreamMuxer::poll`]: yamux makes
    /// progress only while asked for its next inbound stream.
    waiting: VecDeque<Stream>,
    /// Woken when a stream is put in `waiting`.
    inbound_waker: Option<Waker>,
    close_timeout: Duration,
    /// Runs from the first [`StreamMuxer::poll_close`] on and never starts
    /// again, or a remote that reads a byte now and then would hold the
    /// connection.
    close_limit: Option<Pin<Box<Sleep>>>,
}

impl<C> Muxer<C>
where
    C: AsyncRead + AsyncWrite + Unpin + 'static,
{
    fn new(io: C, config: Config, mode: yamux::Mode) -> Self {
        let ledger = Ledger::new(config.streams);
        let io = Frames::new(io, ledger.clone());
        Self {
            connection: yamux::Connection::new(io, config.yamux, mode),
            ledger,
            waiting: VecDeque::new(),
            inbound_waker: None,
            close_timeout: config.close_timeout,
            close_limit: None,
        }
    }

    fn poll_next_inbound(&mut self, cx: &mut Context<'_>) -> Poll<Result<Stream, Error>> {
        match self.connection.poll_next_inbound(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(Error(yamux::ConnectionError::Closed))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(Error(e))),
            Poll::Ready(Some(Ok(stream))) => Poll::Ready(Ok(self.stream(stream))),
        }
    }

    fn stream(&self, yamux: yamux::Stream) -> Stream {
        Stream {
            yamux,
            ledger: self.ledger.clone(),
        }
    }
}

impl<C> StreamMuxer for Muxer<C>
where
    C: AsyncRead + AsyncWrite + Unpin + 'static,
{
    type Substream = Stream;
    type Error = Error;

    fn poll_inbound(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        let this = self.get_mut();
        if let Some(stream) = this.waiting.pop_front() {
            return Poll::Ready(Ok(stream));
        }
        if let Poll::Ready(next) = this.poll_next_inbound(cx) {
            return Poll::Ready(next);
        }
        this.inbound_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_outbound(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        let this = self.get_mut();
        this.connection.poll_new_outbound(cx).map(|opened| {
            let stream = opened.map_err(Error)?;
            this.ledger.opened(stream.id().val());
            Ok(this.stream(stream))
        })
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        if let Poll::Ready(closed) = this.connection.poll_close(cx) {
            return Poll::Ready(closed.map_err(Error));
        }
        let limit = this.close_timeout;
        let running = this
            .close_limit
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        running.as_mut().poll(cx).map(|()| {
            Err(Error(yamux::ConnectionError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("not closed within {limit:?}"),
            ))))
        })
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<StreamMuxerEvent, Self::Error>> {
        let this = self.get_mut();
        let stream = match this.poll_next_inbound(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(stream)) => stream,
        };
        if this.waiting.len() < MAX_WAITING_INBOUND {
            this.waiting.push_back(stream);
            if let Some(waker) = this.inbound_waker.take() {
                waker.wake();
            }
        }
        // Run again at once, so that yamux goes on reading.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// A yamux stream.
#[derive(Debug)]
pub struct Stream {
    yamux: yamux::Stream,
    ledger: Ledger,
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.ledger.dropped(self.yamux.id().val());
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let read = Pin::new(&mut this.yamux).poll_read(cx, buf);
        if let Poll::Ready(Ok(n)) = read {
            this.ledger.read(this.yamux.id().val(), n);
        }
        read
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().yamux).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().yamux).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().yamux).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().yamux).poll_close(cx)
    }
}

/// A yamux connection's error.
#[derive(Debug)]
pub struct Error(yamux::ConnectionError);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        match e.0 {
            yamux::ConnectionError::Io(e) => e,
            other => io::Error::other(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLOSE: Duration = Duration::from_secs(2);

    #[test]
    fn the_window_is_256_kib_a_stream() {
        assert_eq!(STREAM_WINDOW, 256 * 1024);
        assert_eq!(window_for(4), Some(1 << 20));
        assert_eq!(window_for(usize::MAX), None);
    }

    /// yamux's setters panic on a window below 256 KiB a stream; every count
    /// the limits allow, and the extremes around yamux's default 512 and
    /// 1 GiB, builds.
    #[test]
    fn every_stream_count_up_to_yamux_max_builds_without_a_panic() {
        for streams in [1, 2, 4, 511, 512, 513, 4_095, 4_096, 4_097] {
            assert!(Config::new(streams, CLOSE).is_some(), "{streams}");
        }
        assert!(Config::new(0, CLOSE).is_none());
    }

    #[test]
    fn it_negotiates_yamux_1_0_0() {
        let config = Config::new(4, CLOSE).map(|c| c.protocol_info().collect::<Vec<_>>());
        assert_eq!(config, Some(vec!["/yamux/1.0.0"]));
    }
}
