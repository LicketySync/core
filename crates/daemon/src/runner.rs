// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Runs the engine: one thread for it, one for each folder's disk, and its
//! connections, timers, clocks and store, as `licketysync_engine::runtime` and
//! `licketysync_engine::disk` promise them to it (TM-22, TM-35).
//!
//! Nothing in the service starts this yet, so no folder of a person's syncs.
//!
//! **One thing at a time.** The engine's thread takes what the connections and
//! the disks bring from one queue of 64 places, one timer that is due between any
//! two of them. Whoever finds the queue full waits in line, so that a peer that
//! floods it neither fills the memory nor keeps the others and the disks out:
//! they wait for at most what is in the queue and the line. What a handler sends,
//! asks of a disk and hangs up on takes effect once it has returned.
//!
//! **A disk that hangs** holds up its own folder alone. Whoever opens the same
//! directory again waits, on the new thread, until the old one has let it go.
//!
//! A scan runs whole, and between any two of them the thread turns to the engine's
//! requests; scans that wait are kept once each. If the thread panics, the folder
//! is reported gone.
//!
//! **Sleep** shows as the difference between two clocks, which only Linux and
//! Android have (`crate::clock`): elsewhere the engine is never told of it, and
//! the time asleep is not counted.
//!
//! **Changes on a disk** are found by scans: of what the watcher names (`watching`;
//! only Linux and Android have one here yet), and by the clock (`timetable`).
//!
//! **Another list of folders** ends this engine in order and starts the next on
//! the same store: the connections close and are made anew, and every folder is
//! opened again. (Syncthing, too, closes its connections when its folders change,
//! but goes on with the folders that did not.)
//!
//! **Without random bytes** nothing is stored, sent or changed on a disk: the
//! handler's work is thrown away and the engine ends as in a crash, since a nonce
//! or key made then would be known (TM-12).
//!
//! **Each connection is a peer of its own** to the engine, with a number that
//! is never used again, also where two lead to one device: `protocol.md` 4.6,
//! "Several connections", divides the requests between them. To keep one alone,
//! both devices would have to choose the same.

mod boot;
mod disks;
mod host;
mod link;
#[cfg(test)]
mod tests;
mod timetable;
mod watching;

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use licketysync_engine::disk::{DiskEvent, Trouble};
use licketysync_engine::runtime::{BootId, Peer, PeerChannel, PeerId, Storage};
use licketysync_engine::{ConfigError, Engine, EngineConfig};
use licketysync_fs::scan::Area;
use licketysync_keys::FolderId;
use tokio::sync::{mpsc, oneshot};

use crate::clock::{Clock, Random};
pub use boot::this_boot;
use disks::{Disks, no_disk};
pub use disks::{Files, Folder};
use host::{Conn, Host};
pub use link::Link;
use timetable::{Report, Scan, Timetable};
use watching::Watching;

/// What the connections and the disks brought and the engine has not taken yet:
/// at most 64 KiB each from a connection, and 4 MiB from a disk, of which each
/// folder has one at a time under way (`licketysync_engine::disk`).
const QUEUE: usize = 64;

/// The longest the thread waits before it looks whether the computer slept.
const LOOK: Duration = Duration::from_secs(60);
/// The least difference between the clocks that count sleep and do not that
/// is one: they are read one after the other.
const SLEPT: Duration = Duration::from_secs(1);

/// How long the disks have to finish what they are at when the service stops.
/// One that is cut off then is put right at the next start.
const STOPPING: Duration = Duration::from_secs(2);

/// What the engine's thread stands on.
pub struct Parts {
    /// Time.
    pub clock: Arc<dyn Clock>,
    /// Randomness.
    pub random: Arc<dyn Random>,
    /// Which boot of the system this is ([`this_boot`]).
    pub boot: Option<BootId>,
    /// Told what goes wrong, in words that name no folder, path or device (TM-6).
    pub log: Box<dyn Fn(&str) + Send>,
}

/// What a connection or a disk brings.
enum Event {
    /// A connection is open.
    Connected(PeerId, Conn),
    /// Its next bytes.
    Bytes(PeerId, Vec<u8>),
    /// It is over.
    Ended(PeerId),
    /// A disk of the engine of this number says something.
    Disk(u64, DiskEvent),
    /// The disk of a folder of the engine of this number tells of its scans.
    Scans(u64, FolderId, Report),
    /// A disk's thread panicked.
    Broken,
}

/// `None`: there is none to run, and the one before goes on.
type Make<P> = Box<dyn FnOnce() -> Option<P> + Send>;
type Look<P> = Box<dyn FnOnce(Option<(&P, &dyn Storage)>) + Send>;

/// What the service wants. It never waits behind the connections.
enum Order<P> {
    Open(Make<P>, Vec<Folder>),
    Scan(FolderId, Area),
    Look(Look<P>),
}

/// The engine, on its thread. Dropped, it stops by itself in its own time.
pub struct Runner<P = Engine> {
    orders: mpsc::UnboundedSender<Order<P>>,
    events: mpsc::Sender<Event>,
    clock: Arc<dyn Clock>,
    connections: AtomicU64,
    /// Closed once the thread has let go of the store, in order or by a panic.
    ended: mpsc::Sender<()>,
    thread: JoinHandle<()>,
}

impl<P> fmt::Debug for Runner<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Runner").finish_non_exhaustive()
    }
}

impl Runner {
    /// Runs an engine with this configuration on these folders, in place of the
    /// one that runs. A folder of the configuration that is not among them has no
    /// files here. A connection made after this returns is the new engine's.
    ///
    /// # Errors
    /// When the engine refuses the configuration, or its thread panicked. The one
    /// that runs then goes on.
    pub async fn open(&self, config: EngineConfig, folders: Vec<Folder>) -> Result<(), OpenError> {
        let (answer, opened) = oneshot::channel();
        let make = move || {
            let (engine, said) = match Engine::new(config) {
                Ok(engine) => (Some(engine), Ok(())),
                Err(e) => (None, Err(OpenError::Config(e))),
            };
            // Whoever asked may have stopped waiting.
            let _ = answer.send(said);
            engine
        };
        self.run(make, folders);
        opened.await.unwrap_or(Err(OpenError::Failed))
    }
}

/// Why no engine was started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The engine refused its configuration.
    Config(ConfigError),
    /// [`Runner::failed`].
    Failed,
}

impl fmt::Display for OpenError {
    /// Names no folder, so that a log may have it (TM-6).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(ConfigError::DuplicateFolder(_)) => f.write_str("two keys for one folder"),
            Self::Config(e) => e.fmt(f),
            Self::Failed => f.write_str("the engine's thread failed"),
        }
    }
}

impl std::error::Error for OpenError {}

impl<P: Peer + 'static> Runner<P> {
    /// A thread with no engine yet, whose engines keep their state in `store`.
    ///
    /// # Errors
    /// When the system gives no thread.
    pub fn start(parts: Parts, store: Box<dyn Storage + Send>) -> io::Result<Self> {
        let watching = Watching::start(&parts.clock)?;
        Self::start_with(parts, store, watching)
    }

    fn start_with(
        parts: Parts,
        store: Box<dyn Storage + Send>,
        watching: Option<Watching>,
    ) -> io::Result<Self> {
        let (orders, wanted) = mpsc::unbounded_channel();
        let (events, told) = mpsc::channel(QUEUE);
        let (ended, held) = mpsc::channel(1);
        let clock = parts.clock.clone();
        let tell = events.clone();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let thread = thread::Builder::new()
            .name("engine".to_owned())
            .spawn(move || {
                let running = Running::new(parts, store, tell, watching);
                runtime.block_on(running.run(wanted, told));
                // The store is closed by now, also when a panic comes past here.
                drop(held);
            })?;
        Ok(Self {
            orders,
            events,
            clock,
            connections: AtomicU64::new(1),
            ended,
            thread,
        })
    }

    fn run(&self, make: impl FnOnce() -> Option<P> + Send + 'static, on: Vec<Folder>) {
        self.order(Order::Open(Box::new(make), on));
    }

    /// Looks for changes in `area` of `folder`.
    pub fn scan(&self, folder: FolderId, area: Area) {
        self.order(Order::Scan(folder, area));
    }

    /// What `look` finds in the engine and its store; `None` while there is no
    /// engine. It runs on the engine's thread, between two handlers.
    pub async fn look<R: Send + 'static>(
        &self,
        look: impl FnOnce(&P, &dyn Storage) -> R + Send + 'static,
    ) -> Option<R> {
        let (answer, found) = oneshot::channel();
        self.order(Order::Look(Box::new(move |engine| {
            // Whoever asked may have stopped waiting.
            let _ = answer.send(engine.map(|(engine, store)| look(engine, store)));
        })));
        found.await.ok().flatten()
    }

    /// A connection for the engine, on a channel the transport reported:
    /// [`Link::run`] carries its bytes. Without an engine it ends at once.
    pub fn connect(&self, channel: PeerChannel) -> Link {
        let number = self.connections.fetch_add(1, Ordering::Relaxed);
        Link::new(
            PeerId::new(number),
            channel,
            self.events.clone(),
            self.clock.clone(),
        )
    }

    /// Returns if the engine's thread panicked, after which this runner does
    /// nothing more. The store is closed then.
    pub async fn failed(&self) {
        self.ended.closed().await;
    }

    /// Ends the engine in order. Its store is closed when this returns; a disk
    /// that hangs is left behind. What it says to its peers as it goes leaves
    /// with [`Link::run`], which is to be waited for after this.
    pub async fn stop(self) {
        drop(self.orders);
        self.ended.closed().await;
        // It fails if the thread panicked, which the panic's message tells.
        let _ = self.thread.join();
    }

    fn order(&self, order: Order<P>) {
        // It fails only if the thread panicked.
        let _ = self.orders.send(order);
    }
}

/// How long the computer has slept.
fn asleep(clock: &dyn Clock) -> Duration {
    loop {
        let awake = clock.awake();
        let slept = clock.total().saturating_sub(awake);
        // Had the thread waited for its turn in between, that would count too.
        if clock.awake().saturating_sub(awake) < SLEPT / 2 {
            return slept;
        }
    }
}

/// What the thread works with.
struct Running<P> {
    engine: Option<P>,
    host: Host,
    disks: Disks,
    timetable: Timetable,
    /// Which engine this is; what a disk said to another is not for it.
    number: u64,
    /// Answers for which there is no disk.
    late: VecDeque<DiskEvent>,
    /// How long the computer has slept, when last looked.
    slept: Duration,
}

impl<P: Peer> Running<P> {
    fn new(
        parts: Parts,
        store: Box<dyn Storage + Send>,
        tell: mpsc::Sender<Event>,
        watching: Option<Watching>,
    ) -> Self {
        Self {
            engine: None,
            disks: Disks::new(tell, Arc::clone(&parts.clock), watching),
            host: Host::new(parts, store),
            timetable: Timetable::default(),
            number: 0,
            late: VecDeque::new(),
            slept: Duration::ZERO,
        }
    }

    /// Runs until nobody holds the [`Runner`] any more.
    async fn run(
        mut self,
        mut orders: mpsc::UnboundedReceiver<Order<P>>,
        mut events: mpsc::Receiver<Event>,
    ) {
        let clock = self.host.clock();
        loop {
            self.look_for_sleep();
            if let Some(timer) = self.host.take_due() {
                self.handle(|engine, host| engine.on_timer(host, timer));
            }
            if let Some(event) = self.late.pop_front() {
                self.handle(|engine, host| engine.on_disk(host, event));
            }
            let next = self.order_scans(clock.total());
            let next = self.host.next_timer().into_iter().chain(next).min();
            let late = !self.late.is_empty();
            let has_engine = self.engine.is_some();
            let wait = async {
                if late {
                    return;
                }
                if !has_engine {
                    return std::future::pending().await;
                }
                let left = next.map_or(LOOK, |at| at.saturating_sub(clock.total()));
                clock.wait(left.min(LOOK)).await;
            };
            tokio::select! {
                biased;
                order = orders.recv() => match order {
                    Some(order) => self.obey(order),
                    None => break,
                },
                // `disks` holds a sender too.
                Some(event) = events.recv() => {
                    // Ordered before the event was sent, and after the orders
                    // were looked at.
                    while let Ok(order) = orders.try_recv() {
                        self.obey(order);
                    }
                    self.take(event);
                }
                () = wait => {}
            }
        }
        self.end();
        // A disk waiting for a place in the queue goes on, and ends.
        drop(events);
        tokio::select! {
            () = self.disks.gone() => {}
            () = clock.wait(STOPPING) => {}
        }
    }

    fn obey(&mut self, order: Order<P>) {
        match order {
            Order::Open(make, folders) => {
                if let Some(engine) = make() {
                    self.end();
                    self.start(engine, folders);
                }
            }
            Order::Scan(folder, area) => self.disks.scan(&folder, area),
            Order::Look(look) => {
                look(
                    self.engine
                        .as_ref()
                        .map(|engine| (engine, self.host.store())),
                );
            }
        }
    }

    fn take(&mut self, event: Event) {
        match event {
            Event::Connected(peer, conn) => {
                if self.engine.is_some() {
                    self.host.connected(peer, conn);
                    self.handle(|engine, host| engine.on_connected(host, peer));
                }
            }
            // The rest of a connection that this side ended is nobody's.
            Event::Bytes(peer, bytes) => {
                if self.host.is_connected(peer) {
                    self.handle(|engine, host| engine.on_message(host, peer, &bytes));
                }
            }
            Event::Ended(peer) => self.disconnected(peer),
            Event::Disk(number, event) => {
                if number == self.number {
                    self.handle(|engine, host| engine.on_disk(host, event));
                }
            }
            Event::Scans(number, folder, report) => {
                if number == self.number {
                    let now = self.host.clock().total();
                    self.timetable.told(folder, report, now);
                }
            }
            Event::Broken => self
                .host
                .log("a folder stopped syncing: its disk's thread failed"),
        }
    }

    fn start(&mut self, engine: P, folders: Vec<Folder>) {
        self.engine = Some(engine);
        self.slept = asleep(&*self.host.clock());
        for folder in folders {
            let id = folder.id;
            if let Err(e) = self.disks.start(self.number, folder) {
                self.host.log(&format!("a folder cannot be opened: {e}"));
                self.late.push_back(DiskEvent::Folder {
                    folder: id,
                    trouble: Some(Trouble::Gone),
                    tag: None,
                });
            }
        }
        self.handle(|engine, host| engine.on_start(host));
    }

    /// Stops the engine there is, if any, in order.
    fn end(&mut self) {
        if let Some(mut engine) = self.engine.take() {
            self.host.begin();
            engine.on_stop(&mut self.host);
            // What it still asks of the disks nobody would answer.
            let _ = self.host.finish();
        }
        self.clear();
    }

    /// Leaves nothing for the next engine but the store.
    fn clear(&mut self) {
        self.host.clear();
        self.disks.stop();
        self.timetable = Timetable::default();
        self.late.clear();
        self.number = self.number.saturating_add(1);
    }

    /// Calls one handler and carries out what it asked for, and those that this
    /// leads to.
    fn handle(&mut self, call: impl FnOnce(&mut P, &mut Host)) {
        let Some(engine) = &mut self.engine else {
            return;
        };
        self.host.begin();
        call(engine, &mut self.host);
        let Ok(done) = self.host.finish() else {
            self.host
                .log("syncing stopped: the system gave no random bytes");
            self.engine = None;
            return self.clear();
        };
        for (ticket, request) in done.asked {
            if self.disks.ask(ticket, request).is_err() {
                self.late.push_back(no_disk(ticket));
            }
        }
        for peer in done.hung_up {
            self.disconnected(peer);
        }
    }

    /// The engine hears of the end of a connection once.
    fn disconnected(&mut self, peer: PeerId) {
        if self.host.disconnected(peer) {
            self.handle(|engine, host| engine.on_disconnected(host, peer));
        }
    }

    /// Orders the scans that are due by the clock; when the next one is.
    fn order_scans(&mut self, now: Duration) -> Option<Duration> {
        let blind = self.disks.is_blind();
        for (folder, scan) in self.timetable.due(now, blind) {
            match scan {
                Scan::Walk => self.disks.walk(&folder),
                Scan::These(areas) => {
                    for area in areas {
                        self.disks.scan(&folder, area);
                    }
                }
            }
        }
        self.timetable.next(blind)
    }

    fn look_for_sleep(&mut self) {
        let slept = asleep(&*self.host.clock());
        if slept.saturating_sub(self.slept) >= SLEPT {
            self.slept = slept;
            self.timetable.woke();
            self.handle(|engine, host| engine.on_resumed(host));
        }
    }
}
