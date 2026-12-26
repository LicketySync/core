// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One connection's conversation (`protocol.md` §3): both devices prove who
//! they are and which folders they hold a key to, and keep the folders open.
//! No record and no chunk is asked for or answered: nothing here reads or
//! writes a folder's files.

use std::collections::{BTreeMap, VecDeque};
use std::future::{pending, poll_fn};
use std::pin::Pin;
use std::sync::Arc;

use futures::{AsyncRead, AsyncReadExt as _, AsyncWrite};
use libp2p_swarm::ConnectionId;
use licketysync_keys::{DeviceId, FolderId, RandomFill, Tier};
use licketysync_net::pieces::{Delivery, Pieces};
use licketysync_protocol::channel::Channel;
use licketysync_protocol::connection::{Config, Connection, Event, Keys, Output, Side, Tick};
use licketysync_protocol::limits::MIN_MESSAGE_SIZE;
use licketysync_protocol::messages::CloseReason;
use tokio::sync::{mpsc, watch};

use super::wanted::{Device, Wanted};
use crate::clock::{Clock, NoRandomness, Random};
use crate::keystore::drawn;

/// What a session tells the node.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Report {
    /// The peer, this device, proved a key to a folder that is open now.
    Opened {
        /// The peer.
        device: DeviceId,
        /// The folder.
        folder: FolderId,
        /// The tier it reported.
        tier: Tier,
    },
    /// What the peer calls itself: untrusted text.
    Named {
        /// The peer.
        device: DeviceId,
        /// The name.
        name: String,
    },
    /// The peer, which proved its device key, does not talk to this version.
    UpdateNeeded,
    /// The conversation is over; the connection is of no more use.
    Ended,
}

/// What a session is started with.
pub(super) struct Start {
    pub(super) connection: ConnectionId,
    /// Whether the peer's address is on-link, which decides the folders that
    /// may open (§3.7, "Which folders open").
    pub(super) on_link: bool,
    pub(super) channel: Channel,
    /// The libp2p identity key the transport authenticated.
    pub(super) peer: [u8; 32],
    /// The folders to prove first.
    pub(super) prove: Vec<FolderId>,
    pub(super) device: Arc<Device>,
    pub(super) wanted: watch::Receiver<Arc<Wanted>>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) random: Arc<dyn Random>,
    pub(super) reports: mpsc::Sender<(ConnectionId, Report)>,
}

/// Holds the conversation on `stream` until it ends. `more` brings folders to
/// prove later; the node drops it to end the session at once.
pub(super) async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    start: Start,
    mut more: mpsc::Receiver<Vec<FolderId>>,
) {
    let (connection, reports) = (start.connection, start.reports.clone());
    if let Some(session) = Session::new(start) {
        // Without randomness there is nothing safe left to say.
        let _ = session.talk(stream, &mut more).await;
    }
    // Fails only when the node is gone.
    let _ = reports.send((connection, Report::Ended)).await;
}

struct Session {
    start: Start,
    /// What was wanted when it was last looked at.
    wanted: Arc<Wanted>,
    connection: Connection,
    peer: Option<DeviceId>,
    /// The folders proven or open here, with the tier of the key used.
    used: BTreeMap<FolderId, Tier>,
    /// Whether a folder ever opened.
    has_opened: bool,
    /// What waits to be written, and how much of it is.
    out: Vec<u8>,
    written: usize,
    wake_at: Option<std::time::Duration>,
    /// Whether the connection is to be closed now.
    over: bool,
    reports: Vec<Report>,
}

fn keys<'a>(device: &'a Device, wanted: &'a Wanted, on_link: bool) -> Keys<'a> {
    Keys {
        device: &device.key,
        folders: wanted.allowed(on_link),
    }
}

impl Session {
    fn new(mut start: Start) -> Option<Self> {
        let wanted = start.wanted.borrow_and_update().clone();
        // It may have changed since the node looked. Without a folder that may
        // open here, not even a Hello goes out.
        if !wanted.is_device(&start.device) || wanted.allowed(start.on_link).is_empty() {
            return None;
        }
        let identity = start.device.identity.public_key();
        let mut config = Config::new(identity, start.channel);
        config.transport_identity = Some(start.peer);
        config.device_name.clone_from(&wanted.name);
        // No record or chunk comes that would need more (TM-22).
        config.max_message_size = MIN_MESSAGE_SIZE;
        let tick = Tick::at(start.clock.total());
        let made = drawn(start.random.as_ref(), |random| {
            Connection::new(&start.device.key, config, random, tick)
        });
        let (connection, output) = made.ok()?.ok()?;
        let mut session = Self {
            start,
            wanted,
            connection,
            peer: None,
            used: BTreeMap::new(),
            has_opened: false,
            out: Vec::new(),
            written: 0,
            wake_at: None,
            over: false,
            reports: Vec::new(),
        };
        session.take(output);
        Some(session)
    }

    async fn talk<S: AsyncRead + AsyncWrite + Unpin>(
        mut self,
        stream: S,
        more: &mut mpsc::Receiver<Vec<FolderId>>,
    ) -> Result<(), NoRandomness> {
        let (reader, mut writer) = stream.split();
        let mut pieces = Pieces::new(reader);
        let mut unflushed = true;
        let prove = std::mem::take(&mut self.start.prove);
        self.prove(prove)?;
        let clock = self.start.clock.clone();
        let mut wanted = self.start.wanted.clone();
        loop {
            // Also what came with the end.
            for report in std::mem::take(&mut self.reports) {
                let report = (self.start.connection, report);
                if self.start.reports.send(report).await.is_err() {
                    return Ok(());
                }
            }
            if self.over {
                return Ok(());
            }
            let wake_at = self.wake_at;
            let wait = async {
                match wake_at {
                    Some(at) => clock.wait(at.saturating_sub(clock.total())).await,
                    None => pending().await,
                }
            };
            let left = self.out.get(self.written..).unwrap_or_default();
            let write = poll_fn(|cx| {
                if left.is_empty() {
                    let flushed = Pin::new(&mut writer).poll_flush(cx);
                    flushed.map_ok(|()| 0)
                } else {
                    Pin::new(&mut writer).poll_write(cx, left)
                }
            });
            tokio::select! {
                // What is wanted comes first: a folder just added is not
                // proven, nor its proof taken, before it is known here.
                // Reading comes last, so no flood holds up the rest.
                biased;
                changed = wanted.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    self.follow();
                }
                folders = more.recv() => match folders {
                    Some(folders) => self.prove(folders)?,
                    None => return Ok(()),
                },
                () = wait => {
                    let output = self.connection.wake(self.tick());
                    self.take(output);
                }
                done = write, if unflushed || !left.is_empty() => {
                    let was_left = !self.out.is_empty();
                    match done {
                        Ok(0) if was_left => return Ok(()),
                        Ok(some) => self.wrote(some),
                        Err(_) => return Ok(()),
                    }
                    unflushed = was_left;
                }
                delivery = pieces.next() => match delivery {
                    Delivery::Bytes(bytes) => self.receive(bytes)?,
                    Delivery::Ended(_) => return Ok(()),
                },
            }
        }
    }

    fn tick(&self) -> Tick {
        Tick {
            now: self.start.clock.total(),
            unsent: self.out.len().saturating_sub(self.written),
        }
    }

    /// `some` more bytes were written.
    fn wrote(&mut self, some: usize) {
        self.written = self.written.saturating_add(some);
        if self.written >= self.out.len() {
            self.out.clear();
            self.written = 0;
        }
    }

    /// Calls the connection with this device's keys.
    fn with_keys<T>(
        &mut self,
        act: impl FnOnce(&mut Connection, &Keys<'_>, &mut RandomFill<'_>, Tick) -> T,
    ) -> Result<T, NoRandomness> {
        let tick = self.tick();
        let keys = keys(&self.start.device, &self.wanted, self.start.on_link);
        drawn(self.start.random.as_ref(), |random| {
            act(&mut self.connection, &keys, random, tick)
        })
    }

    fn receive(&mut self, bytes: &[u8]) -> Result<(), NoRandomness> {
        let output = self.with_keys(|connection, keys, random, tick| {
            connection.receive(keys, random, tick, bytes)
        })?;
        self.take(output);
        Ok(())
    }

    /// Proves the folders that may open here.
    fn prove(&mut self, folders: Vec<FolderId>) -> Result<(), NoRandomness> {
        for folder in folders {
            let Some(tier) = self.wanted.tier(&folder, self.start.on_link) else {
                continue;
            };
            let proved = self.with_keys(|connection, keys, random, tick| {
                connection.prove(keys, random, tick, folder)
            })?;
            // It fails once the connection is closed or has proven as many as
            // it may; the folder then opens on another.
            if let Ok(output) = proved {
                self.used.insert(folder, tier);
                self.take(output);
            }
        }
        Ok(())
    }

    /// Follows a change of the folders, their keys or this device's name. A
    /// folder in use here that may not be any more, or whose key is another
    /// now, ends the connection as a pause does (§3.5); the rest opens again
    /// on the next.
    fn follow(&mut self) {
        self.wanted = self.start.wanted.borrow_and_update().clone();
        let (wanted, on_link) = (self.wanted.clone(), self.start.on_link);
        let mut used = self.used.iter();
        let same = used.all(|(folder, tier)| wanted.tier(folder, on_link) == Some(*tier));
        if !(same && wanted.is_device(&self.start.device) && !wanted.allowed(on_link).is_empty()) {
            return self.close();
        }
        self.connection.refresh_folders();
        // A name that is refused is not sent; `Wanted` makes none.
        if self.connection.set_device_name(wanted.name.clone()).is_ok() {
            self.say_name();
        }
    }

    fn close(&mut self) {
        let output = self.connection.close(self.tick(), CloseReason::Shutdown);
        self.take(output);
    }

    /// Sends a Status, which brings the name if it is new and shows that this
    /// device is still there. It names no folder: nothing is counted yet.
    fn say_name(&mut self) {
        // Refused before a folder is open, and with a full queue; the next is
        // due soon.
        if let Ok(output) = self.connection.send_status(self.tick(), &[]) {
            self.take(output);
        }
    }

    /// Takes what a call produced, and what that leads to.
    fn take(&mut self, output: Output) {
        let mut events = VecDeque::new();
        self.queue(output, &mut events);
        while let Some(event) = events.pop_front() {
            if let Some(output) = self.on_event(event) {
                self.queue(output, &mut events);
            }
        }
    }

    fn queue(&mut self, output: Output, events: &mut VecDeque<Event>) {
        for frame in output.frames {
            self.out.extend(frame);
        }
        self.wake_at = output.wake_at;
        self.over |= output.close;
        events.extend(output.events);
    }

    fn on_event(&mut self, event: Event) -> Option<Output> {
        match event {
            Event::Authenticated { device_id, .. } => self.peer = Some(device_id),
            Event::FolderOpened { folder, peer_tier } => {
                let device = self.peer?;
                let Some(tier) = self.wanted.tier(&folder, self.start.on_link) else {
                    return Some(self.connection.close(self.tick(), CloseReason::Shutdown));
                };
                self.used.insert(folder, tier);
                self.has_opened = true;
                self.reports.push(Report::Opened {
                    device,
                    folder,
                    tier: peer_tier,
                });
            }
            Event::StatusDue => return self.connection.send_status(self.tick(), &[]).ok(),
            Event::PeerNamed { device_name } => {
                let device = self.peer?;
                // Only the last of many that came at once.
                self.reports
                    .retain(|report| !matches!(report, Report::Named { .. }));
                self.reports.push(Report::Named {
                    device,
                    name: device_name,
                });
            }
            // Only from a peer that proved its device key (`protocol.md` §1),
            // and with which no folder opened: one that opened speaks this
            // version.
            Event::Closed {
                reason: CloseReason::UpdateNeeded,
                by: Side::Peer,
                ..
            } if self.peer.is_some() && !self.has_opened => {
                self.reports.push(Report::UpdateNeeded);
            }
            // Advisory, answered by nothing (no round of this side's starts
            // and no index store takes a folder's verification key), or the
            // end, which `Output::close` follows.
            Event::ProofRejected { .. }
            | Event::FolderKey { .. }
            | Event::RequestDue { .. }
            | Event::Room
            | Event::ChunksAllowed
            | Event::PassAllowed { .. }
            | Event::PeerStatus { .. }
            | Event::PeerUnsupported { .. }
            | Event::Ignored { .. }
            | Event::Closed { .. } => {}
            // The peer syncs files, which this device does not yet.
            _ => return Some(self.connection.close(self.tick(), CloseReason::Shutdown)),
        }
        None
    }
}
