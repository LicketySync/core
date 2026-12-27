// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Finds the devices nearby that have a folder of this one, and connects to
//! them (`protocol.md` §3; TM-25, TM-31).
//!
//! While at least one folder that is not paused has LAN discovery on, the
//! node listens for connections, announces those folders and dials the devices
//! whose announcements name one. With the last such folder it closes its
//! sockets, once no folder that allows direct connections is open any more.
//!
//! On each connection both devices prove a key to every folder they share
//! (`session`). Nothing syncs yet: the folders stay open and show who is
//! connected, and no file is read or written.
//!
//! What still lacks: a read or sealed key without the folder's verification
//! key cannot be proven, so its folder is not announced; a folder's link
//! addresses are not dialed; and nothing listens on IPv6.

mod devices;
mod session;
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests;
mod trouble;
mod wanted;

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures::StreamExt as _;
use libp2p_core::Multiaddr;
use libp2p_core::multiaddr::Protocol;
use libp2p_core::transport::ListenerId;
use libp2p_identity::PeerId;
use libp2p_swarm::{ConnectionId, Stream, SwarmEvent};
use licketysync_api::event::Changed;
use licketysync_api::folders::FolderRef;
use licketysync_api::issues::IssueCode;
use licketysync_api::peers::Connection;
use licketysync_keys::FolderId;
use licketysync_net::identity::peer_key;
use licketysync_net::interfaces::{Interface, Interfaces, System, Watch, link_prefixes};
use licketysync_net::lan;
use licketysync_net::limits::Limits;
use licketysync_net::node::{self, Swarm};
use licketysync_net::sync;
use licketysync_protocol::channel::Channel;
use licketysync_protocol::lan::{DialEnd, Ports, SPARE_SYNC_PORTS, SYNC_PORT, Standing};
use licketysync_protocol::limits::MAX_OPEN_FOLDERS_PER_CONNECTION;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

use crate::api::Changes;
use crate::clock::{Clock, Random};
use crate::syncing::{OpenFolders, Problem, SeenDevice, Syncing, UpdateNeeded};
use devices::Devices;
use session::{Report, Start};
use trouble::{SETTLING, Trouble};
use wanted::{Device, Wanted};

/// How long this process's own last sockets may take to free the port, and
/// how often it is tried meanwhile.
const FREEING: Duration = Duration::from_secs(1);
const TRY_AGAIN: Duration = Duration::from_millis(50);
/// How often it is looked whether a port that a firewall's rules can name is
/// free, while this device listens on another.
const PORTS_AGAIN: Duration = Duration::from_secs(5 * 60);
/// How long discovery has to reach no network before that is a problem: two
/// rounds of announcements, since the first may come as the network changes.
const CUT_OFF: Duration = Duration::from_secs(60);
/// How late the time for that may come before the device must have slept.
const SLEPT: Duration = Duration::from_secs(5);
/// How long the connections have to end when the service stops: the time a
/// `Close` has to leave, and some.
const STOPPING: Duration = Duration::from_secs(2);
/// How long discovery has to take its names back.
const GOODBYE: Duration = Duration::from_millis(500);
/// The reports, and the folders to prove on one connection, that wait at once.
const REPORTS: usize = 64;
const PROVE: usize = 16;

/// What the network stands on.
pub struct Parts {
    /// Told which folders' devices change.
    pub changes: Changes,
    /// Time.
    pub clock: Arc<dyn Clock>,
    /// Randomness.
    pub random: Arc<dyn Random>,
    /// Told what goes wrong, in words that name no address, folder or device
    /// (TM-6).
    pub log: Box<dyn Fn(&str) + Send + Sync>,
}

/// The network. Clones are the same one.
#[derive(Clone)]
pub struct Network(Arc<Shared>);

struct Shared {
    parts: Parts,
    wanted: watch::Sender<Arc<Wanted>>,
    devices: Mutex<Devices>,
    /// Never locked by who holds `devices`.
    trouble: Mutex<Trouble>,
    /// Somebody new waits for what is wrong to be tried again.
    again: Notify,
    listen: Box<Listen>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Network").finish_non_exhaustive()
    }
}

impl Network {
    /// A network with nothing to do yet, which opens no socket. Must be called
    /// inside a Tokio runtime.
    #[must_use]
    pub fn start(parts: Parts) -> Self {
        Self::start_with(parts, Box::new(listen))
    }

    /// The same, listening with `listen`.
    fn start_with(parts: Parts, listen: Box<Listen>) -> Self {
        let shared = Arc::new(Shared {
            parts,
            wanted: watch::Sender::default(),
            devices: Mutex::default(),
            trouble: Mutex::default(),
            again: Notify::new(),
            listen,
            task: Mutex::default(),
        });
        let task = tokio::spawn(run(shared.clone()));
        *lock(&shared.task) = Some(task);
        Self(shared)
    }

    /// Ends every connection, telling the devices, and closes the sockets.
    pub async fn stop(&self) {
        self.0.wanted.send_replace(Arc::new(Wanted::stopped()));
        let task = lock(&self.0.task).take();
        if let Some(mut task) = task
            && tokio::time::timeout(STOPPING, &mut task).await.is_err()
        {
            task.abort();
        }
    }
}

impl Syncing for Network {
    fn open(&self, folders: OpenFolders) {
        let known: BTreeSet<FolderRef> = folders.folders.iter().map(|f| f.number).collect();
        let before = self.0.wanted.borrow().clone();
        let new = match Wanted::new(folders, &before) {
            Ok(new) => Arc::new(new),
            Err(e) => {
                (self.0.parts.log)(&format!("this device's key cannot be used: {e}"));
                Arc::default()
            }
        };
        // Held over both, so that no folder just gone is put back (`on_report`).
        let mut devices = self.0.devices();
        self.0.wanted.send_if_modified(|wanted| {
            // A request may still end while the service stops.
            if !wanted.stopped {
                *wanted = new;
            }
            !wanted.stopped
        });
        let (now, total) = (self.0.parts.clock.wall(), self.0.parts.clock.total());
        let folders = |devices: &Devices| -> Vec<_> {
            let updates = devices.updates_needed(total).into_iter();
            updates.map(|update| update.folder).collect()
        };
        let before = folders(&devices);
        let forgotten = devices.keep(&known, now);
        let after = folders(&devices);
        drop(devices);
        if before != after {
            let mut both = before;
            both.extend(after);
            both.retain(|folder| known.contains(folder));
            self.0.issues_changed(both);
        }
        for folder in forgotten {
            self.0.parts.changes.mark(Changed::Peers, Some(folder));
        }
    }

    fn seen(&self) -> Vec<SeenDevice> {
        let now = self.0.parts.clock.wall();
        self.0.devices().seen(now)
    }

    fn updates_needed(&self) -> Vec<UpdateNeeded> {
        let now = self.0.parts.clock.total();
        self.0.devices().updates_needed(now)
    }

    fn dismiss_update(&self, number: u64) -> bool {
        let now = self.0.parts.clock.total();
        self.0.devices().dismiss_update(number, now)
    }

    fn problems(&self) -> Vec<Problem> {
        lock(&self.0.trouble).problems()
    }

    fn look_again(&self) -> Receiver<()> {
        let mut trouble = lock(&self.0.trouble);
        let hears = trouble.wait_for_retry();
        if trouble.is_waited_for() {
            self.0.again.notify_one();
        }
        hears
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn devices(&self) -> MutexGuard<'_, Devices> {
        lock(&self.devices)
    }

    /// The versions of this device and `peer`, found through `folders`, cannot
    /// talk to each other.
    fn update_needed<'a>(&self, peer: &PeerId, folders: impl Iterator<Item = &'a FolderId>) {
        let clock = &self.parts.clock;
        let (now, wall) = (clock.total(), clock.wall());
        // Held while the folders are looked up, so that none just unlinked gets
        // an issue ([`Syncing::open`]).
        let mut devices = self.devices();
        let wanted = self.wanted.borrow().clone();
        let folder = folders.filter_map(|id| wanted.folders.get(id)).min();
        let told = devices.update_needed(peer, folder.copied(), now, wall);
        drop(devices);
        if told.is_some() {
            self.issues_changed(told);
        }
    }

    /// Forgets the updates that were not needed for a day.
    fn forget_over(&self) {
        let over = self.devices().forget_over(self.parts.clock.total());
        if !over.is_empty() {
            self.issues_changed(over);
        }
    }

    /// The network failed. Gives how long to leave it alone.
    fn failed(&self) -> Duration {
        let clock = &self.parts.clock;
        let number = || self.devices().issue_number();
        let pause = lock(&self.trouble).failed(number, clock.total(), clock.wall());
        self.issues_changed(None);
        pause
    }

    /// Until somebody waits for the network to be tried again.
    async fn asked_again(&self) {
        self.until_asked(Trouble::is_waited_for).await;
    }

    /// The same, for a network that runs. Who waits for one that failed hears
    /// when it has settled ([`Self::settle`]).
    async fn asked_while_it_runs(&self) {
        self.until_asked(|trouble| trouble.problem().is_none() && trouble.is_waited_for())
            .await;
    }

    async fn until_asked(&self, asked: impl Fn(&Trouble) -> bool) {
        // One wake-up may be left from a request that the last try answered.
        while !asked(&lock(&self.trouble)) {
            self.again.notified().await;
        }
    }

    /// A node listens, which is all that whoever asked for another port waits
    /// for; once, however the ports are found next time. Who waits for a network
    /// that failed goes on waiting.
    fn moved(&self) {
        let mut trouble = lock(&self.trouble);
        if trouble.problem().is_none() {
            trouble.answer();
        }
    }

    /// Listens on the first port that is free of those a firewall's rules can
    /// name.
    fn listen_named(&self, device: &Device) -> Option<Listening> {
        named_ports().find_map(|port| (self.listen)(device, port).ok())
    }

    /// `code` is wrong with the network that runs. Whether that is news.
    fn found(&self, code: IssueCode) -> bool {
        let number = || self.devices().issue_number();
        let is_news = lock(&self.trouble).found(code, number, self.parts.clock.wall());
        self.issues_changed(None);
        is_news
    }

    /// `code` is not wrong any more.
    fn over(&self, code: IssueCode) {
        let was_wrong = lock(&self.trouble).over(code);
        if was_wrong {
            self.issues_changed(None);
        }
    }

    /// Until `at` by the clock's total, or for ever.
    async fn until(&self, at: Option<Duration>) {
        let clock = &self.parts.clock;
        match at {
            Some(at) => clock.wait(at.saturating_sub(clock.total())).await,
            None => std::future::pending().await,
        }
    }

    /// What comes of `run`, a network that counts as working once it has gone on
    /// for a while.
    async fn settle(&self, run: impl Future<Output = Result<(), String>>) -> Result<(), String> {
        let mut run = pin!(run);
        tokio::select! {
            ended = &mut run => return ended,
            () = self.parts.clock.wait(SETTLING) => self.works(),
        }
        run.await
    }

    /// The network works.
    fn works(&self) {
        let is_news = lock(&self.trouble).works(self.parts.clock.total());
        if is_news {
            self.issues_changed(None);
        }
    }

    /// Nothing needs the network.
    fn not_needed(&self) {
        let is_news = lock(&self.trouble).not_needed();
        if is_news {
            self.issues_changed(None);
        }
    }

    /// Says that the issues changed, and those of these folders.
    fn issues_changed(&self, folders: impl IntoIterator<Item = FolderRef>) {
        self.parts.changes.mark(Changed::Issues, None);
        for folder in folders {
            self.parts.changes.mark(Changed::Folder, Some(folder));
        }
    }

    /// Says that the devices of these folders changed.
    fn changed(&self, folders: &[FolderRef]) {
        for folder in folders {
            self.parts.changes.mark(Changed::Peers, Some(*folder));
            self.parts.changes.mark(Changed::Folder, Some(*folder));
        }
    }
}

/// What the last node left listening, if it was for `device`: a listener shows
/// the keys that it was made with.
fn left_for(device: &Arc<Device>, left: Option<(Arc<Device>, Listening)>) -> Option<Listening> {
    let (of, listening) = left?;
    Arc::ptr_eq(&of, device).then_some(listening)
}

/// Runs a node while a folder is to be announced, until the service stops.
async fn run(shared: Arc<Shared>) {
    let mut wanted = shared.wanted.subscribe();
    let mut said = None;
    let mut ran = false;
    // What the last node left for the next one to run, and for which device.
    let mut next: Option<(Arc<Device>, Listening)> = None;
    loop {
        let now = wanted.borrow_and_update().clone();
        if now.stopped {
            return shared.not_needed();
        }
        let device = now.device.clone().filter(|_| !now.announced.is_empty());
        let Some(device) = device else {
            shared.not_needed();
            // Nothing listens for a device that looks for nobody.
            next = None;
            // The sender lasts as long as `shared`.
            let _ = wanted.changed().await;
            continue;
        };
        let node = match left_for(&device, next.take()) {
            Some(listening) => Ok(Node::on(&shared, device, wanted.clone(), listening, None)),
            None => Node::start(&shared, device, wanted.clone(), ran).await,
        };
        let trouble = match node {
            Ok(mut node) => {
                ran = true;
                let ended = shared.settle(node.run()).await;
                next = node.next.take().map(|new| (node.device.clone(), new));
                node.leave(ended.is_ok()).await;
                match ended {
                    Ok(()) => {
                        said = None;
                        continue;
                    }
                    Err(trouble) => trouble,
                }
            }
            Err(trouble) => trouble,
        };
        // Once for each issue, which sends the person to the log, and each cause.
        let is_new = lock(&shared.trouble).problem().is_none();
        if is_new || said.as_ref() != Some(&trouble) {
            (shared.parts.log)(&format!("no devices can be found: {trouble}"));
            said = Some(trouble);
        }
        let pause = shared.failed();
        tokio::select! {
            () = shared.parts.clock.wait(pause) => lock(&shared.trouble).waited(true),
            () = shared.asked_again() => lock(&shared.trouble).waited(false),
            _ = wanted.changed() => {
                lock(&shared.trouble).waited(false);
                wanted.mark_changed();
            }
        }
    }
}

/// A connection.
#[allow(
    clippy::struct_field_names,
    reason = "on-link is the network's own word"
)]
struct Link {
    peer: PeerId,
    /// Whether the peer's address is on a network of this device's.
    on_link: bool,
    /// Whether this device dialed it, and so opens its one stream.
    dialed: bool,
    /// The folders to prove first, once discovery named them.
    prove: Option<Vec<FolderId>>,
    session: Option<Talking>,
}

/// A session under way.
struct Talking {
    on_link: bool,
    /// Brings it more folders to prove.
    prove: mpsc::Sender<Vec<FolderId>>,
    /// The folders whose proof went either way, and those that are open.
    proved: BTreeSet<FolderId>,
    open: BTreeSet<FolderId>,
}

struct Node<'a> {
    shared: &'a Shared,
    swarm: Swarm,
    device: Arc<Device>,
    wanted: watch::Receiver<Arc<Wanted>>,
    /// What was wanted when it was last looked at.
    now: Arc<Wanted>,
    listeners: Listeners,
    /// When to look for a free port again, while it listens on one that no
    /// firewall's rule can name.
    ports_at: Option<Duration>,
    /// What listens on a better port, for the next node.
    next: Option<Listening>,
    /// Since when discovery reaches no network, and whether that was told of.
    cut_off: Option<(Duration, bool)>,
    /// Whether discovery was asked to try again and has not said what came of it.
    asked: bool,
    /// Whether discovery ran and has not said that it stopped.
    finding: bool,
    /// Whether this system has nothing to discover with.
    no_carrier: bool,
    /// The interfaces, and when they are to be read next, while discovery does
    /// not read them.
    watch: Watch,
    read_at: Duration,
    links: HashMap<ConnectionId, Link>,
    /// Where the sessions report, and what they said.
    tell: mpsc::Sender<(ConnectionId, Report)>,
    told: mpsc::Receiver<(ConnectionId, Report)>,
    /// Set when discovery was given no random bytes.
    no_random: Arc<AtomicBool>,
}

/// The QUIC and the TCP listener, each with its port once known.
type Listeners = [(ListenerId, u16); 2];

/// [`listen`], or a test's own.
type Listen = dyn Fn(&Device, u16) -> Result<Listening, String> + Send + Sync;

/// A swarm that listens, for a node to run.
type Listening = (Swarm, Listeners);

/// A swarm that listens on `port`, or on ports the system picks when it is 0.
fn listen(device: &Device, port: u16) -> Result<Listening, String> {
    let mut swarm = node::build(&device.identity, &Limits::default()).map_err(|e| e.to_string())?;
    let every = Multiaddr::from(IpAddr::from(Ipv4Addr::UNSPECIFIED));
    let quic = every.clone().with(Protocol::Udp(port));
    let quic = swarm
        .listen_on(quic.with(Protocol::QuicV1))
        .map_err(|e| e.to_string())?;
    // Without it the QUIC socket goes too, with the swarm.
    let tcp = swarm
        .listen_on(every.with(Protocol::Tcp(port)))
        .map_err(|e| e.to_string())?;
    Ok((swarm, [(quic, 0), (tcp, 0)]))
}

/// The ports that a firewall's rules can name, in the order they are tried.
fn named_ports() -> impl Iterator<Item = u16> {
    std::iter::once(SYNC_PORT).chain(SPARE_SYNC_PORTS)
}

/// The IP address in `address`.
fn ip_of(address: &Multiaddr) -> Option<IpAddr> {
    match address.iter().next()? {
        Protocol::Ip4(ip) => Some(ip.into()),
        Protocol::Ip6(ip) => Some(ip.into()),
        _ => None,
    }
}

/// The system's interfaces, for discovery: no IPv6 address counts as one to
/// give out, since the node listens on IPv4 alone.
struct Listened;

impl Interfaces for Listened {
    fn list(&mut self) -> std::io::Result<Vec<Interface>> {
        System.list().map(without_ipv6)
    }
}

fn without_ipv6(mut interfaces: Vec<Interface>) -> Vec<Interface> {
    for address in interfaces.iter_mut().flat_map(|i| &mut i.addresses) {
        // Only temporary ones are ever given out (`protocol.md` §3.7).
        address.temporary = false;
    }
    interfaces
}

/// Whether `ip` is another device's address on a network of this one's
/// interfaces that carry announcements (`protocol.md` §3.7, "Interfaces").
fn is_on_link(interfaces: &[Interface], ip: IpAddr) -> bool {
    let mut addresses = interfaces.iter().flat_map(|i| &i.addresses);
    let own = addresses.any(|address| address.ip == ip);
    let mut prefixes = link_prefixes(interfaces).into_iter();
    !own && !ip.is_loopback() && prefixes.any(|prefix| prefix.contains(ip))
}

impl<'a> Node<'a> {
    /// Listens. `ran` is whether a node of this process did before.
    async fn start(
        shared: &'a Shared,
        device: Arc<Device>,
        wanted: watch::Receiver<Arc<Wanted>>,
        ran: bool,
    ) -> Result<Self, String> {
        let clock = &shared.parts.clock;
        let end = clock.total().saturating_add(FREEING);
        let usual = loop {
            match (shared.listen)(&device, SYNC_PORT) {
                Ok(listening) => break Some(listening),
                // The connections of the last node may still hold the port.
                Err(_) if ran && clock.total() < end => clock.wait(TRY_AGAIN).await,
                // Another program has it.
                Err(_) => break None,
            }
        };
        if let Some(listening) = usual.or_else(|| shared.listen_named(&device)) {
            return Ok(Self::on(shared, device, wanted, listening, None));
        }
        let listening = (shared.listen)(&device, 0)?;
        if shared.found(IssueCode::PortsTaken) {
            (shared.parts.log)("other programs use all of this program's usual ports");
        }
        let again = clock.total().saturating_add(PORTS_AGAIN);
        Ok(Self::on(shared, device, wanted, listening, Some(again)))
    }

    /// Runs on what listens already; `ports_at` is when to look for a better
    /// port, if there is any.
    fn on(
        shared: &'a Shared,
        device: Arc<Device>,
        mut wanted: watch::Receiver<Arc<Wanted>>,
        (swarm, listeners): Listening,
        ports_at: Option<Duration>,
    ) -> Self {
        if ports_at.is_none() {
            shared.over(IssueCode::PortsTaken);
        }
        shared.moved();
        let now = wanted.borrow_and_update().clone();
        let (tell, told) = mpsc::channel(REPORTS);
        Self {
            shared,
            swarm,
            device,
            wanted,
            now,
            listeners,
            ports_at,
            next: None,
            cut_off: None,
            asked: false,
            finding: false,
            no_carrier: false,
            watch: Watch::new(),
            read_at: Duration::ZERO,
            links: HashMap::new(),
            tell,
            told,
            no_random: Arc::default(),
        }
    }

    /// Runs until no folder needs it any more, until it can move to a better
    /// port, or until something fails.
    async fn run(&mut self) -> Result<(), String> {
        self.follow();
        let clock = self.shared.parts.clock.clone();
        while self.is_needed() {
            if !self.finding && clock.total() >= self.read_at {
                self.read_interfaces(&mut System);
            }
            let read_at = (!self.finding).then_some(self.read_at);
            // While no node runs an open page keeps what is over until it asks
            // again.
            let next_over = self.shared.devices().next_over();
            let untold = self.cut_off.filter(|(_, told)| !told);
            let tell_at = untold.map(|(since, _)| since.saturating_add(CUT_OFF));
            let shared = self.shared;
            tokio::select! {
                () = shared.until(read_at) => {}
                () = shared.until(next_over) => shared.forget_over(),
                () = shared.until(self.ports_at) => {
                    if self.can_move() {
                        return Ok(());
                    }
                }
                () = shared.until(tell_at) => self.tell_cut_off(),
                () = shared.asked_while_it_runs(), if !self.asked => {
                    if self.can_move() {
                        return Ok(());
                    }
                    self.find_again();
                }
                event = self.swarm.select_next_some() => self.on_swarm(event)?,
                Some((connection, report)) = self.told.recv() => {
                    self.on_report(connection, report);
                }
                // The sender lasts as long as `shared`.
                _ = self.wanted.changed() => self.follow(),
            }
            if self.no_random.load(Ordering::Relaxed) {
                return Err("the system gave no random bytes".to_owned());
            }
        }
        Ok(())
    }

    /// Whether this node, if it has no port that a firewall's rules can name, got
    /// one for the next to run on. It is taken before anything is given up, so
    /// that nobody else can take it in between and have the connections end for
    /// nothing.
    fn can_move(&mut self) -> bool {
        if self.ports_at.is_none() {
            return false;
        }
        // With no folder to announce no other node will run.
        if !self.announced().is_empty() {
            self.next = self.shared.listen_named(&self.device);
            if self.next.is_some() {
                return true;
            }
            self.shared.found(IssueCode::PortsTaken);
        }
        let now = self.shared.parts.clock.total();
        self.ports_at = Some(now.saturating_add(PORTS_AGAIN));
        false
    }

    /// Has discovery try again if it reaches no network, and lets go of who
    /// waits once that is over.
    fn find_again(&mut self) {
        let cut_off = self.cut_off.is_some();
        if let Some(lan) = self.swarm.behaviour_mut().lan().filter(|_| cut_off) {
            lan.try_again();
            self.asked = true;
        } else {
            lock(&self.shared.trouble).answer();
        }
    }

    /// Discovery says whether it reaches no network.
    fn on_cut_off(&mut self, cut_off: bool) {
        if cut_off {
            let now = self.shared.parts.clock.total();
            let (_, told) = *self.cut_off.get_or_insert((now, false));
            // Tried again, and in vain.
            if told {
                self.tell_cut_off();
            }
        } else {
            self.cut_off = None;
            self.shared.over(IssueCode::DiscoveryFailed);
        }
        if std::mem::take(&mut self.asked) {
            lock(&self.shared.trouble).answer();
        }
    }

    /// Tells of it, unless the device slept: then its minute begins anew.
    fn tell_cut_off(&mut self) {
        let now = self.shared.parts.clock.total();
        if let Some((since, told)) = &mut self.cut_off {
            if !*told && now > since.saturating_add(CUT_OFF + SLEPT) {
                *since = now;
                return;
            }
            *told = true;
            self.shared.found(IssueCode::DiscoveryFailed);
        }
    }

    /// Reads what networks this device is on, by which connections are let in
    /// (TM-22 (b)). While discovery runs it does this itself, sooner.
    fn read_interfaces(&mut self, source: &mut impl Interfaces) {
        let node = self.swarm.behaviour_mut();
        // Unreadable, they stay as they were until the next reading.
        let _ = node.follow_interfaces(&mut self.watch, source);
        let now = self.shared.parts.clock.total();
        self.read_at = now.saturating_add(lan::INTERFACE_INTERVAL);
    }

    /// Shows every device as gone, since nothing more is heard of them, and
    /// after a run without trouble lets discovery take its names back.
    async fn leave(mut self, well: bool) {
        let connections: Vec<_> = self.links.keys().copied().collect();
        for connection in connections {
            self.ended(connection);
        }
        self.on_cut_off(false);
        if let Some(lan) = self.swarm.behaviour_mut().lan().filter(|_| well) {
            lan.set_folders(BTreeSet::new());
            let goodbye = async {
                while self.finding {
                    let event = self.swarm.select_next_some().await;
                    if let SwarmEvent::Behaviour(node::Event::Lan(lan::Event::Stopped)) = event {
                        self.finding = false;
                    }
                }
            };
            let clock = &self.shared.parts.clock;
            tokio::select! {
                () = goodbye => {}
                () = clock.wait(GOODBYE) => {}
            }
        }
    }

    /// The folders to announce, as long as this device's keys are the ones
    /// this node was made with.
    fn announced(&self) -> BTreeSet<FolderId> {
        if self.now.is_device(&self.device) {
            self.now.announced.clone()
        } else {
            BTreeSet::new()
        }
    }

    /// Whether a folder is to be announced, or still open.
    fn is_needed(&self) -> bool {
        let mut talking = self.links.values().filter_map(|link| link.session.as_ref());
        !self.announced().is_empty() || talking.any(|session| !session.open.is_empty())
    }

    /// Follows a change of the folders; the sessions follow it themselves.
    fn follow(&mut self) {
        self.now = self.wanted.borrow_and_update().clone();
        let announced = self.announced();
        if let Some(lan) = self.swarm.behaviour_mut().lan() {
            self.finding |= !announced.is_empty() && !self.no_carrier;
            lan.set_folders(announced);
        }
        let peers: BTreeSet<PeerId> = self.links.values().map(|link| link.peer).collect();
        for peer in peers {
            self.stand(&peer);
        }
    }

    /// Starts discovery, once both ports to announce are known.
    fn enable_lan(&mut self) {
        let [(_, quic), (_, tcp)] = self.listeners;
        if quic == 0 || tcp == 0 || self.swarm.behaviour_mut().lan().is_some() {
            return;
        }
        let Some(ports) = Ports::new(quic, tcp) else {
            return;
        };
        let (random, failed) = (self.shared.parts.random.clone(), self.no_random.clone());
        let fill = Box::new(move |out: &mut [u8]| {
            if random.fill(out).is_err() {
                failed.store(true, Ordering::Relaxed);
            }
        });
        let identity = self.device.identity.public_key();
        let system = lan::Parts {
            interfaces: Box::new(Listened),
            ..lan::Parts::system(fill)
        };
        let mut lan = lan::Behaviour::new(identity, ports, Vec::new(), system);
        let announced = self.announced();
        self.finding = !announced.is_empty();
        lan.set_folders(announced);
        // It is on already only if this ran before, which it did not.
        let _enabled = self.swarm.behaviour_mut().enable_lan(lan);
    }

    fn on_swarm(&mut self, event: SwarmEvent<node::Event>) -> Result<(), String> {
        match event {
            SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } => {
                let port = address.iter().find_map(|part| match part {
                    Protocol::Udp(port) | Protocol::Tcp(port) => Some(port),
                    _ => None,
                });
                for (listener, known) in &mut self.listeners {
                    if *listener == listener_id {
                        *known = port.unwrap_or(*known);
                    }
                }
                self.enable_lan();
            }
            SwarmEvent::ListenerClosed { listener_id, .. } => {
                if self.listeners.iter().any(|(ours, _)| *ours == listener_id) {
                    return Err("this device stopped listening".to_owned());
                }
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } => {
                let Some(ip) = ip_of(endpoint.get_remote_address()) else {
                    self.close(connection_id);
                    return Ok(());
                };
                let dialed = endpoint.is_dialer();
                // Every address discovery dials is on-link. Unreadable
                // interfaces have no networks.
                let on_link = dialed || is_on_link(&System.list().unwrap_or_default(), ip);
                // It would hold a place that another device may need.
                if self.now.allowed(on_link).is_empty() {
                    self.close(connection_id);
                }
                let link = Link {
                    peer: peer_id,
                    on_link,
                    dialed,
                    prove: None,
                    session: None,
                };
                self.links.insert(connection_id, link);
            }
            SwarmEvent::ConnectionClosed { connection_id, .. } => {
                self.ended(connection_id);
                self.links.remove(&connection_id);
            }
            SwarmEvent::Behaviour(node::Event::Lan(event)) => self.on_lan(event),
            SwarmEvent::Behaviour(node::Event::Sync(event)) => self.on_stream(event),
            _ => {}
        }
        Ok(())
    }

    fn on_lan(&mut self, event: lan::Event) {
        match event {
            lan::Event::Connected {
                connection,
                peer,
                folders,
                ..
            } => match self.links.get_mut(&connection) {
                Some(link) if !folders.is_empty() => {
                    link.prove = Some(folders);
                    self.swarm.behaviour_mut().sync().open(peer, connection);
                }
                _ => self.close(connection),
            },
            lan::Event::Prove { peer, folders } => self.prove(&peer, &folders),
            lan::Event::Trouble { what, error } => {
                (self.shared.parts.log)(&format!("finding devices: {what:?}: {error}"));
                // It never runs, so it neither reads the interfaces nor stops.
                if what == lan::Trouble::Open && error.kind() == io::ErrorKind::Unsupported {
                    self.no_carrier = true;
                    self.finding = false;
                }
            }
            lan::Event::CutOff(cut_off) => self.on_cut_off(cut_off),
            // A folder may want it again by now.
            lan::Event::Stopped => {
                self.on_cut_off(false);
                self.finding = !self.announced().is_empty();
                // It took its reading along.
                self.watch = Watch::new();
                self.read_at = Duration::ZERO;
            }
            _ => {}
        }
    }

    /// Proves folders on a connection there is with the peer.
    fn prove(&mut self, key: &[u8; 32], folders: &[FolderId]) {
        let theirs = |link: &&mut Link| peer_key(&link.peer).is_ok_and(|peer| peer == *key);
        for link in self.links.values_mut().filter(theirs) {
            let Some(session) = link.session.as_mut().filter(|session| session.on_link) else {
                continue;
            };
            let new = folders.iter().copied();
            let new: Vec<_> = new.filter(|id| !session.proved.contains(id)).collect();
            // With no room, the peer's next announcement asks again.
            if !new.is_empty() && session.prove.try_send(new.clone()).is_ok() {
                session.proved.extend(new);
                let peer = link.peer;
                return self.stand(&peer);
            }
        }
    }

    fn on_stream(&mut self, event: sync::Event) {
        match event {
            sync::Event::Opened {
                connection,
                channel,
                stream,
                ..
            } => {
                let link = self.links.get_mut(&connection);
                let prove = link.and_then(|link| link.prove.take());
                self.talk(connection, stream, channel, prove.unwrap_or_default());
            }
            sync::Event::Accepted {
                connection,
                channel,
                stream,
                ..
            } => {
                let link = self.links.get(&connection);
                // The side that dialed opens the stream, and only one.
                if link.is_none_or(|link| link.dialed || link.session.is_some()) {
                    return self.close(connection);
                }
                self.talk(connection, stream, channel, Vec::new());
            }
            sync::Event::OpenFailed {
                connection, error, ..
            } => {
                // No protocol of this device's is one of the peer's.
                if matches!(error, sync::OpenError::Unsupported) {
                    self.update_needed(connection);
                }
                self.close(connection);
            }
        }
    }

    /// Starts the conversation on a stream, whose proofs are bound to its
    /// channel (`protocol.md` §3.3). It ends itself if no folder may open there
    /// any more.
    fn talk(
        &mut self,
        connection: ConnectionId,
        stream: Stream,
        channel: Channel,
        prove: Vec<FolderId>,
    ) {
        let link = self.links.get_mut(&connection);
        let started = link.and_then(|link| {
            let on_link = link.on_link;
            let peer = peer_key(&link.peer).ok()?;
            let (more, folders) = mpsc::channel(PROVE);
            link.session = Some(Talking {
                on_link,
                prove: more,
                proved: prove.iter().copied().collect(),
                open: BTreeSet::new(),
            });
            let start = Start {
                connection,
                on_link,
                channel,
                peer,
                prove,
                device: self.device.clone(),
                wanted: self.wanted.clone(),
                clock: self.shared.parts.clock.clone(),
                random: self.shared.parts.random.clone(),
                reports: self.tell.clone(),
            };
            tokio::spawn(session::run(stream, start, folders));
            Some(link.peer)
        });
        match started {
            Some(peer) => self.stand(&peer),
            None => self.close(connection),
        }
    }

    fn on_report(&mut self, connection: ConnectionId, report: Report) {
        let shared = self.shared;
        match report {
            Report::Opened {
                device,
                folder,
                tier,
            } => {
                let Some(link) = self.links.get_mut(&connection) else {
                    return;
                };
                let (peer, Some(session)) = (link.peer, link.session.as_mut()) else {
                    return;
                };
                session.proved.insert(folder);
                session.open.insert(folder);
                let via = if session.on_link {
                    Connection::Lan
                } else {
                    Connection::Direct
                };
                // Unlinked meanwhile, it is not shown; its session ends. The
                // node may not have looked yet, so the latest list decides.
                let mut devices = shared.devices();
                let number = shared.wanted.borrow().folders.get(&folder).copied();
                if let Some(number) = number {
                    let updated = devices.opened(device, peer, (connection, via), (number, tier));
                    drop(devices);
                    if !updated.is_empty() {
                        shared.issues_changed(updated);
                    }
                    shared.changed(&[number]);
                }
                let node = self.swarm.behaviour_mut();
                // `false` from the second folder on, and for an own dial.
                let _first = node.proved(connection);
                if let Some(lan) = node.lan() {
                    lan.dial_ended(connection, DialEnd::Opened);
                }
                self.stand(&peer);
            }
            Report::Named { device, name } => {
                let folders = shared.devices().named(&device, name);
                shared.changed(&folders);
            }
            Report::UpdateNeeded => self.update_needed(connection),
            Report::Ended => {
                self.ended(connection);
                self.close(connection);
            }
        }
    }

    /// The versions of this device and the one at the end of `connection`
    /// cannot talk to each other, which the person is told (`protocol.md` §1).
    fn update_needed(&mut self, connection: ConnectionId) {
        let Some(link) = self.links.get(&connection) else {
            return;
        };
        let asked = link.prove.iter().flatten();
        let proved = link.session.iter().flat_map(|session| &session.proved);
        self.shared.update_needed(&link.peer, asked.chain(proved));
    }

    /// The conversation on `connection` is over.
    fn ended(&mut self, connection: ConnectionId) {
        let now = self.shared.parts.clock.wall();
        let folders = self.shared.devices().closed(connection, now);
        self.shared.changed(&folders);
        let link = self.links.get_mut(&connection);
        if let Some(link) = link.filter(|link| link.session.is_some()) {
            link.session = None;
            let peer = link.peer;
            self.stand(&peer);
        }
    }

    /// A dial whose connection closes before a folder opened has failed, which
    /// discovery sees by itself.
    fn close(&mut self, connection: ConnectionId) {
        // `false` for one that is gone already.
        let _known = self.swarm.close_connection(connection);
    }

    /// Tells discovery where each folder stands with `peer`, which it asks for
    /// when the peer announces the folder (`protocol.md` §3.7, step 7).
    fn stand(&mut self, peer: &PeerId) {
        let links = self.links.values().filter(|link| link.peer == *peer);
        let sessions = links.filter_map(|link| link.session.as_ref());
        let sessions: Vec<_> = sessions.filter(|session| session.on_link).collect();
        let Some(lan) = self.swarm.behaviour_mut().lan() else {
            return;
        };
        for folder in &self.now.announced {
            let standing = if sessions.iter().any(|s| s.open.contains(folder)) {
                Standing::Open
            } else if sessions.iter().any(|s| {
                !s.proved.contains(folder) && s.proved.len() < MAX_OPEN_FOLDERS_PER_CONNECTION
            }) {
                Standing::Provable
            } else {
                Standing::Unreached
            };
            lan.set_standing(peer, *folder, standing);
        }
    }
}
