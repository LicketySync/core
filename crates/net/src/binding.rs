// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Brings each connection's channel, with its binding, from the transport to
//! the streams on it (`protocol.md` 3.3, TM-33).
//!
//! The transport knows the binding once the TLS handshake is done, and the
//! `sync` handler has to report it with every stream, but the swarm between
//! them boxes the connection and passes nothing else on. Two connections of
//! one peer may even have the same addresses, so no table of them would do.
//! What the two do share is their task: the swarm runs each established
//! connection, its muxer and its handler, as one task of its own. So
//! [`Executor`] gives every task a [`Slot`], [`Bound`] puts its channel there
//! whenever the swarm asks it for something, which is before any stream
//! exists, and the handler takes it from there ([`current`]).
//!
//! Should a later `libp2p-swarm` run them otherwise, no stream is handed over:
//! a slot nothing was put in, or two different channels, gives none.

use core::cell::Cell;
use core::pin::Pin;
use core::task::{Context, Poll};

use libp2p_core::muxing::{StreamMuxer, StreamMuxerEvent};
use licketysync_protocol::channel::Channel;

/// The channels seen in one task.
#[derive(Clone, Copy)]
enum Slot {
    Empty,
    One(Channel),
    /// More than one, so that none can be told from another.
    Several,
}

tokio::task_local! {
    static SLOT: Cell<Slot>;
}

/// `future` with a slot of its own.
fn with_slot<F: Future>(future: F) -> impl Future<Output = F::Output> {
    SLOT.scope(Cell::new(Slot::Empty), future)
}

/// Runs the swarm's tasks on Tokio, each with a slot of its own.
pub(crate) struct Executor;

impl libp2p_swarm::Executor for Executor {
    fn exec(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::spawn(with_slot(future));
    }
}

/// The channel of the connection whose task this is, if there is exactly one.
pub(crate) fn current() -> Option<Channel> {
    SLOT.try_with(|slot| match slot.get() {
        Slot::One(channel) => Some(channel),
        Slot::Empty | Slot::Several => None,
    })
    .ok()
    .flatten()
}

/// A connection that says on which channel it runs.
pub(crate) struct Bound<M> {
    muxer: M,
    channel: Channel,
}

impl<M> Bound<M> {
    pub(crate) fn new(muxer: M, channel: Channel) -> Self {
        Self { muxer, channel }
    }
}

impl<M: Unpin> Bound<M> {
    /// The connection, once its channel is in this task's slot.
    fn say(self: Pin<&mut Self>) -> Pin<&mut M> {
        let this = self.get_mut();
        // Without a slot there is nowhere to say it, and no stream comes of it.
        let _said = SLOT.try_with(|slot| {
            slot.set(match slot.get() {
                Slot::Empty => Slot::One(this.channel),
                Slot::One(channel) if channel == this.channel => Slot::One(channel),
                Slot::One(_) | Slot::Several => Slot::Several,
            });
        });
        Pin::new(&mut this.muxer)
    }
}

impl<M: StreamMuxer + Unpin> StreamMuxer for Bound<M> {
    type Substream = M::Substream;
    type Error = M::Error;

    fn poll_inbound(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        self.say().poll_inbound(cx)
    }

    fn poll_outbound(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        self.say().poll_outbound(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.say().poll_close(cx)
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<StreamMuxerEvent, Self::Error>> {
        self.say().poll(cx)
    }
}

#[cfg(test)]
mod tests {
    use core::convert::Infallible;

    use super::*;

    /// A connection on which nothing happens.
    struct Quiet;

    impl StreamMuxer for Quiet {
        type Substream = futures::io::Cursor<Vec<u8>>;
        type Error = Infallible;

        fn poll_inbound(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Result<Self::Substream, Infallible>> {
            Poll::Pending
        }

        fn poll_outbound(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Result<Self::Substream, Infallible>> {
            Poll::Pending
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Pending
        }

        fn poll(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Result<StreamMuxerEvent, Infallible>> {
            Poll::Pending
        }
    }

    /// Polls a quiet connection on `channel` once.
    fn poll(channel: Channel) {
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        let mut connection = Bound::new(Quiet, channel);
        assert!(Pin::new(&mut connection).poll(&mut cx).is_pending());
    }

    /// What `act` returns in a task whose one connection runs on `channel`.
    fn on<T>(channel: Channel, act: impl FnOnce() -> T) -> T {
        futures::executor::block_on(with_slot(async {
            poll(channel);
            act()
        }))
    }

    #[test]
    fn a_task_knows_the_channel_of_its_own_connection_only() {
        let (one, two) = (Channel::TlsExporter([1; 32]), Channel::TlsExporter([2; 32]));
        assert_eq!(current(), None, "no slot");
        poll(one);
        assert_eq!(current(), None, "still none");
        futures::executor::block_on(with_slot(async {
            assert_eq!(current(), None, "an empty slot");
            poll(one);
            poll(one);
            assert_eq!(current(), Some(one));
            assert_eq!(on_another_task(two).await, Some(two));
            assert_eq!(current(), Some(one), "unchanged by another task");
        }));
    }

    async fn on_another_task(channel: Channel) -> Option<Channel> {
        with_slot(async {
            poll(channel);
            current()
        })
        .await
    }

    /// Never the wrong one: with two connections in one task there is none,
    /// whichever is polled last.
    #[test]
    fn two_connections_in_one_task_give_no_channel() {
        let (one, two) = (Channel::TlsExporter([1; 32]), Channel::TlsExporter([2; 32]));
        on(one, || {
            poll(two);
            assert_eq!(current(), None);
            poll(two);
            assert_eq!(current(), None);
        });
    }
}
