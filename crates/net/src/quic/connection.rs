// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Parts of this file are adapted from libp2p-quic 0.14.0's src/connection.rs
// and src/connection/, which are under this notice:
//
// Copyright 2017-2020 Parity Technologies (UK) Ltd.
// Copyright 2022 Protocol Labs.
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

//! A QUIC connection, from its handshake on, as the swarm's muxer.

use core::pin::Pin;
use core::task::{Context, Poll, ready};
use core::time::Duration;
use std::io;

use futures::future::BoxFuture;
use futures::{AsyncRead, AsyncWrite, FutureExt as _};
use libp2p_core::muxing::{StreamMuxer, StreamMuxerEvent};
use libp2p_identity::PeerId;
use licketysync_protocol::channel::Channel;
use quinn::rustls::pki_types::CertificateDer;

use super::Error;
use crate::tls;

type Opening =
    BoxFuture<'static, Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>>;

/// Finishes the handshake that `start` begins, within `limit`, and reads the
/// peer's identity from the certificate it proved, and the channel binding.
pub(super) async fn handshake(
    start: impl FnOnce() -> Result<quinn::Connecting, Error>,
    limit: Duration,
) -> Result<(PeerId, Connection), Error> {
    let connection = tokio::time::timeout(limit, async { Ok::<_, Error>(start()?.await?) })
        .await
        .map_err(|_| Error::HandshakeTimedOut)??;
    let peer = remote_peer_id(&connection)?;
    let export = |out: &mut [u8], label: &[u8], context: &[u8]| {
        connection.export_keying_material(out, label, context)
    };
    let channel = tls::channel(export).map_err(|_| Error::NoBinding)?;
    Ok((peer, Connection::new(connection, channel)))
}

/// The peer ID in the certificate, which TLS has verified.
fn remote_peer_id(connection: &quinn::Connection) -> Result<PeerId, Error> {
    let certificates = connection
        .peer_identity()
        .and_then(|identity| identity.downcast::<Vec<CertificateDer<'_>>>().ok())
        .ok_or(Error::NoIdentity)?;
    tls::peer_id(&certificates).ok_or(Error::NoIdentity)
}

/// An established connection as a [`StreamMuxer`].
pub struct Connection {
    quinn: quinn::Connection,
    channel: Channel,
    /// The next stream the peer opens.
    inbound: Option<Opening>,
    /// The stream this side is opening.
    outbound: Option<Opening>,
    /// The end of the connection this side closed.
    closing: Option<BoxFuture<'static, quinn::ConnectionError>>,
}

impl core::fmt::Debug for Connection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

impl Connection {
    fn new(quinn: quinn::Connection, channel: Channel) -> Self {
        Self {
            quinn,
            channel,
            inbound: None,
            outbound: None,
            closing: None,
        }
    }

    /// The channel this connection is, with its binding (`protocol.md` 3.3).
    #[must_use]
    pub fn channel(&self) -> Channel {
        self.channel
    }
}

/// Polls the future in `slot`, made by `make` when there is none, and empties
/// the slot once it is done.
fn poll_stream(
    slot: &mut Option<Opening>,
    make: impl FnOnce() -> Opening,
    cx: &mut Context<'_>,
) -> Poll<Result<Stream, Error>> {
    let opened = ready!(slot.get_or_insert_with(make).poll_unpin(cx));
    *slot = None;
    let (send, recv) = opened?;
    Poll::Ready(Ok(Stream {
        send,
        recv,
        closed: None,
    }))
}

impl StreamMuxer for Connection {
    type Substream = Stream;
    type Error = Error;

    fn poll_inbound(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        let this = self.get_mut();
        let connection = &this.quinn;
        let accept = || {
            let connection = connection.clone();
            async move { connection.accept_bi().await }.boxed()
        };
        poll_stream(&mut this.inbound, accept, cx)
    }

    fn poll_outbound(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        let this = self.get_mut();
        let connection = &this.quinn;
        let open = || {
            let connection = connection.clone();
            async move { connection.open_bi().await }.boxed()
        };
        poll_stream(&mut this.outbound, open, cx)
    }

    /// Nothing to drive (quinn's own task does) and nothing to report: the
    /// peer's address cannot change, since migration is off.
    fn poll(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<StreamMuxerEvent, Self::Error>> {
        Poll::Pending
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        let connection = &this.quinn;
        let closing = this.closing.get_or_insert_with(|| {
            connection.close(0_u32.into(), &[]);
            let connection = connection.clone();
            async move { connection.closed().await }.boxed()
        });
        match ready!(closing.poll_unpin(cx)) {
            quinn::ConnectionError::LocallyClosed => Poll::Ready(Ok(())),
            error => Poll::Ready(Err(error.into())),
        }
    }
}

/// One stream of a [`Connection`].
#[derive(Debug)]
pub struct Stream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    /// How closing went, once it is done: it may be asked again.
    closed: Option<Result<(), io::ErrorKind>>,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(Err(_)) = self.closed {
            return Poll::Ready(Ok(0));
        }
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(closed) = self.closed {
            return Poll::Ready(closed.map_err(Into::into));
        }
        let closed = ready!(AsyncWrite::poll_close(Pin::new(&mut self.send), cx));
        self.closed = Some(closed.as_ref().map_err(io::Error::kind).copied());
        Poll::Ready(closed)
    }
}
