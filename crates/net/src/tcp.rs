// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A TCP connection's socket, which bounds what its drop leaves behind
//! (TM-22's residual (i)).
//!
//! A system goes on sending what a closed socket still holds. To a peer that
//! answers but does not read, Linux does so for minutes, and the megabytes it
//! holds meanwhile count in none of `net`'s limits. So:
//!
//! - A socket dropped while the last write to it had to wait is reset, and
//!   what it held is dropped with it. A peer that reads too slowly to take
//!   everything before the drop loses the rest: what has to arrive must be
//!   acknowledged by the protocol before the close.
//! - From any other, the system delivers what was written. Linux and Android
//!   give up at their first look after the peer has taken nothing for the time
//!   [`Socket::new`] is given. They look within seconds, or up to about 2
//!   minutes later once the peer has long stopped reading. An outage of that
//!   time just after the drop loses the data too.
//!
//! What this does not bound: a peer that takes a little now and then puts that
//! time off, and macOS and Windows keep to their own.

use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::io::{self, IoSlice, IoSliceMut};

use futures::{AsyncRead, AsyncWrite};
use libp2p_tcp::tokio::TcpStream;

/// `libp2p-tcp`'s stream, which leaves little behind when it is dropped.
#[derive(Debug)]
pub(crate) struct Socket {
    stream: TcpStream,
    /// The last write had to wait.
    waiting: bool,
    /// How long after the drop the peer may take nothing.
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android")),
        expect(dead_code, reason = "no such option there")
    )]
    linger: Duration,
}

impl Socket {
    /// `stream`, whose peer may take nothing for `linger` once it is dropped.
    pub(crate) fn new(stream: TcpStream, linger: Duration) -> Self {
        Self {
            stream,
            waiting: false,
            linger,
        }
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        // Refused, the system closes the socket as it closes any other.
        if self.waiting {
            let _set = self.stream.0.set_zero_linger();
        }
        // Not before the drop: a live peer may pause for longer.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if !self.waiting {
            let _set =
                socket2::SockRef::from(&self.stream.0).set_tcp_user_timeout(Some(self.linger));
        }
    }
}

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }

    fn poll_read_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_read_vectored(cx, bufs)
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let wrote = Pin::new(&mut this.stream).poll_write(cx, buf);
        this.waiting = wrote.is_pending();
        wrote
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let wrote = Pin::new(&mut this.stream).poll_write_vectored(cx, bufs);
        this.waiting = wrote.is_pending();
        wrote
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_close(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use std::net::Ipv4Addr;

    use futures::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream as Tokio};

    use super::*;

    /// Every wait's bound: a deadline, never a sleep.
    const DEADLINE: Duration = Duration::from_secs(90);

    /// A connection on loopback: `net`'s end and its peer's.
    async fn pair(linger: Duration) -> (Socket, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let to = listener.local_addr().unwrap();
        let (peer, accepted) = tokio::join!(Tokio::connect(to), listener.accept());
        let (ours, _) = accepted.unwrap();
        (
            Socket::new(TcpStream(ours), linger),
            TcpStream(peer.unwrap()),
        )
    }

    /// Writes until a write has to wait, and returns the bytes written.
    fn fill(socket: &mut Socket, vectored: bool) -> usize {
        let chunk = vec![0x5a; 64 * 1024];
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        let mut written = 0;
        loop {
            let wrote = if vectored {
                Pin::new(&mut *socket).poll_write_vectored(&mut cx, &[IoSlice::new(&chunk)])
            } else {
                Pin::new(&mut *socket).poll_write(&mut cx, &chunk)
            };
            match wrote {
                Poll::Ready(n) => written += n.unwrap(),
                Poll::Pending => return written,
            }
        }
    }

    /// What the peer reads to the connection's end, and how that ends.
    async fn rest(peer: &mut TcpStream) -> (usize, io::Result<()>) {
        let mut buf = vec![0; 64 * 1024];
        let mut read = 0;
        let end = async {
            loop {
                match peer.read(&mut buf).await {
                    Ok(0) => return Ok(()),
                    Ok(n) => read += n,
                    Err(e) => return Err(e),
                }
            }
        };
        let end = tokio::time::timeout(DEADLINE, end).await.unwrap();
        (read, end)
    }

    #[tokio::test]
    async fn a_socket_dropped_with_a_write_waiting_is_reset() {
        for vectored in [false, true] {
            let (mut ours, mut peer) = pair(DEADLINE).await;
            fill(&mut ours, vectored);
            drop(ours);
            let (_, end) = rest(&mut peer).await;
            let kind = end.map_err(|e| e.kind());
            assert_eq!(kind, Err(io::ErrorKind::ConnectionReset), "{vectored}");
        }
    }

    /// Once the peer has made room and a write went through, the drop is an
    /// ordinary one: the peer reads every byte, then the end.
    #[tokio::test]
    async fn a_socket_dropped_with_nothing_waiting_delivers_what_was_written() {
        for vectored in [false, true] {
            let (mut ours, mut peer) = pair(DEADLINE).await;
            let written = fill(&mut ours, vectored);
            let mut taken = vec![0; written];
            let last = [IoSlice::new(b"last")];
            let (took, wrote) = tokio::join!(peer.read_exact(&mut taken), async {
                if vectored {
                    ours.write_vectored(&last).await
                } else {
                    ours.write(b"last").await
                }
            });
            took.unwrap();
            assert_eq!(wrote.unwrap(), 4);
            drop(ours);
            let (read, end) = rest(&mut peer).await;
            assert_eq!((read, end.is_ok()), (4, true), "{vectored}");
        }
    }
}
