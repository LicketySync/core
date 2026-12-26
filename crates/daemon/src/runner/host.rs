// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the engine's handlers reach: its [`Context`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use licketysync_engine::disk::{Disk, Request, Ticket};
use licketysync_engine::runtime::{
    self, BootId, Context, Entry, Instant, MAX_SEND_QUEUE, PeerChannel, PeerId, Randomness,
    SendError, Storage, StorageError, TimerId, Timers, Transport,
};
use tokio::sync::{mpsc, oneshot};

use super::Parts;
use crate::clock::{Clock, NoRandomness};

/// The engine's end of a connection. Dropped, it lets what was sent leave for a
/// moment (`link`).
pub(super) struct Conn {
    pub(super) channel: PeerChannel,
    /// Where the bytes go, and how many of them the network has.
    pub(super) out: mpsc::UnboundedSender<Vec<u8>>,
    pub(super) written: Arc<AtomicU64>,
    /// Nobody carries the bytes any more, and nobody will say so.
    pub(super) dropped: Arc<AtomicBool>,
    /// Ends the connection at once.
    pub(super) hang_up: oneshot::Sender<()>,
}

struct Open {
    conn: Conn,
    /// The bytes the engine sent, and those that had left when the handler began.
    sent: u64,
    left: u64,
    /// The engine hung up, in this handler.
    closed: bool,
    /// Too much waited, or nobody carries it: it ends as if the network had cut it.
    cut: bool,
}

impl Open {
    fn unsent(&self) -> usize {
        usize::try_from(self.sent.saturating_sub(self.left)).unwrap_or(usize::MAX)
    }
}

/// The store, which takes nothing made without random bytes.
struct Guarded {
    store: Box<dyn Storage + Send>,
    no_random: bool,
}

impl Storage for Guarded {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.store.get(key)
    }

    fn scan_from(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        max: usize,
    ) -> Result<Vec<Entry>, StorageError> {
        self.store.scan_from(prefix, after, max)
    }

    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.store.put(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StorageError> {
        self.store.delete(key)
    }

    fn commit(&mut self) -> Result<(), StorageError> {
        if self.no_random {
            return Err(StorageError::Io(NoRandomness.to_string()));
        }
        self.store.commit()
    }

    fn rollback(&mut self) {
        self.store.rollback();
    }
}

/// What a handler asked for that others carry out, in the order asked.
#[derive(Default)]
pub(super) struct Done {
    pub(super) asked: Vec<(Ticket, Request)>,
    /// The connections that are over, of which the engine has yet to hear.
    pub(super) hung_up: Vec<PeerId>,
}

pub(super) struct Host {
    parts: Parts,
    store: Guarded,
    timers: BTreeMap<TimerId, Instant>,
    conns: BTreeMap<PeerId, Open>,
    /// What this handler sent and asked of the disks.
    sent: Vec<(PeerId, Vec<u8>)>,
    asked: Vec<(Ticket, Request)>,
}

fn instant(time: Duration) -> Instant {
    Instant::ZERO.saturating_add(time)
}

impl Host {
    pub(super) fn new(parts: Parts, store: Box<dyn Storage + Send>) -> Self {
        Self {
            parts,
            store: Guarded {
                store,
                no_random: false,
            },
            timers: BTreeMap::new(),
            conns: BTreeMap::new(),
            sent: Vec::new(),
            asked: Vec::new(),
        }
    }

    pub(super) fn clock(&self) -> Arc<dyn Clock> {
        self.parts.clock.clone()
    }

    pub(super) fn log(&self, what: &str) {
        (self.parts.log)(what);
    }

    pub(super) fn store(&self) -> &dyn Storage {
        &self.store
    }

    /// The timer that has been due the longest, which is then no longer set.
    pub(super) fn take_due(&mut self) -> Option<TimerId> {
        let now = runtime::Clock::now(self);
        let (at, timer) = self.earliest()?;
        (at <= now).then(|| self.timers.remove(&timer))?;
        Some(timer)
    }

    /// When the next timer is due, by [`Clock::total`].
    pub(super) fn next_timer(&self) -> Option<Duration> {
        let (at, _) = self.earliest()?;
        Some(Duration::from_nanos(at.as_nanos()))
    }

    fn earliest(&self) -> Option<(Instant, TimerId)> {
        self.timers.iter().map(|(timer, at)| (*at, *timer)).min()
    }

    pub(super) fn connected(&mut self, peer: PeerId, conn: Conn) {
        let open = Open {
            conn,
            sent: 0,
            left: 0,
            closed: false,
            cut: false,
        };
        self.conns.insert(peer, open);
    }

    pub(super) fn is_connected(&self, peer: PeerId) -> bool {
        self.conns.contains_key(&peer)
    }

    /// The connection is over; `false` if the engine knows of none.
    pub(super) fn disconnected(&mut self, peer: PeerId) -> bool {
        self.conns.remove(&peer).is_some()
    }

    /// A handler begins: what has left meanwhile is seen now, and stays so until
    /// it ends.
    pub(super) fn begin(&mut self) {
        for open in self.conns.values_mut() {
            open.left = open.conn.written.load(Ordering::Relaxed);
            open.cut |= open.conn.dropped.load(Ordering::Relaxed);
        }
    }

    /// The handler has ended: what it sent goes out.
    pub(super) fn finish(&mut self) -> Result<Done, NoRandomness> {
        if self.store.no_random {
            return Err(NoRandomness);
        }
        for (peer, bytes) in self.sent.drain(..) {
            if let Some(open) = self.conns.get(&peer) {
                // It fails once the connection has ended: that is told soon, or
                // seen in `begin`.
                let _ = open.conn.out.send(bytes);
            }
        }
        let over = |open: &Open| open.closed || open.cut;
        let ended = self.conns.iter().filter(|(_, open)| over(open));
        let hung_up: Vec<PeerId> = ended.map(|(peer, _)| *peer).collect();
        for peer in &hung_up {
            self.hang_up(*peer);
        }
        Ok(Done {
            asked: std::mem::take(&mut self.asked),
            hung_up,
        })
    }

    /// Ends the connection at once. The engine may still have to hear of it.
    fn hang_up(&mut self, peer: PeerId) {
        if let Some(open) = self.conns.get_mut(&peer) {
            let (ended, _) = oneshot::channel();
            // It fails for a connection that ended by itself.
            let _ = std::mem::replace(&mut open.conn.hang_up, ended).send(());
        }
    }

    /// Forgets the engine there was: its timers and connections, and what it
    /// left staged. After a handler without random bytes the connections end at
    /// once, with nothing of it sent.
    pub(super) fn clear(&mut self) {
        if std::mem::take(&mut self.store.no_random) {
            let all: Vec<PeerId> = self.conns.keys().copied().collect();
            for peer in all {
                self.hang_up(peer);
            }
        }
        self.store.rollback();
        self.timers.clear();
        self.conns.clear();
        self.sent.clear();
        self.asked.clear();
    }
}

impl runtime::Clock for Host {
    fn now(&self) -> Instant {
        instant(self.parts.clock.total())
    }

    fn wall_time(&self) -> u64 {
        self.parts.clock.wall() / 1_000
    }

    fn wall_time_us(&self) -> u64 {
        self.parts.clock.wall().saturating_mul(1_000)
    }

    fn boot(&self) -> Option<BootId> {
        self.parts.boot
    }
}

impl Timers for Host {
    fn set_timer(&mut self, id: TimerId, at: Instant) {
        self.timers.insert(id, at);
    }

    fn cancel_timer(&mut self, id: TimerId) {
        self.timers.remove(&id);
    }
}

impl Transport for Host {
    fn local_id(&self) -> PeerId {
        // The connections count from 1.
        PeerId::new(0)
    }

    fn send(&mut self, to: PeerId, bytes: Vec<u8>) -> Result<(), SendError> {
        let open = self.conns.get_mut(&to).filter(|open| !open.closed);
        let open = open.ok_or(SendError::NotConnected)?;
        if open.unsent().saturating_add(bytes.len()) > MAX_SEND_QUEUE {
            open.cut = true;
        }
        if !open.cut {
            open.sent = open.sent.saturating_add(bytes.len() as u64);
            self.sent.push((to, bytes));
        }
        Ok(())
    }

    fn unsent(&self, to: PeerId) -> usize {
        let open = self.conns.get(&to).filter(|open| !open.closed);
        open.map_or(0, Open::unsent)
    }

    fn channel(&self, peer: PeerId) -> Option<PeerChannel> {
        let open = self.conns.get(&peer).filter(|open| !open.closed);
        open.map(|open| open.conn.channel)
    }

    fn close(&mut self, to: PeerId) {
        if let Some(open) = self.conns.get_mut(&to) {
            open.closed = true;
        }
    }
}

impl Randomness for Host {
    fn fill_random(&mut self, buf: &mut [u8]) {
        self.store.no_random |= self.parts.random.fill(buf).is_err();
    }
}

impl Disk for Host {
    fn ask(&mut self, ticket: Ticket, request: Request) {
        self.asked.push((ticket, request));
    }
}

impl Context for Host {
    fn storage(&mut self) -> &mut dyn Storage {
        &mut self.store
    }

    fn disk(&mut self) -> &mut dyn Disk {
        self
    }
}
