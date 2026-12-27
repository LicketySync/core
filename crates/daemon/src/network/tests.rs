// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Conversations over a pipe, on a clock that moves when told; and two
//! devices on a cable of their own, in two network namespaces, who find each
//! other as on a real network.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    reason = "test code"
)]

use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Command;
use std::sync::mpsc as threads;
use std::sync::mpsc::{RecvTimeoutError, TryRecvError};
use std::task::{Context, Poll, ready};

use futures::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use licketysync_api::issues::IssueCode;
use licketysync_keys::device::Libp2pIdentity;
use licketysync_keys::secret::DeviceSeed;
use licketysync_keys::{FolderKey, Suite, Tier, WriteKey, WriteSecret};
use licketysync_net::interfaces::{Address, Kind};
use licketysync_protocol::connection::{
    Config, Connection as Conversation, Event, Keys, Output, Tick,
};
use licketysync_protocol::lan::Dropped;
use licketysync_protocol::limits::{
    CLOSE_FLUSH, HELLO_TIMEOUT, IDLE_TIMEOUT, PROOF_TIMEOUT, STATUS_INTERVAL,
};
use licketysync_protocol::messages::{CloseReason, IndexRequest, Message};
use nix::sched::{CloneFlags, unshare};
use nix::unistd::gettid;
use tokio::io::{AsyncRead as _, AsyncWrite as _, DuplexStream, ReadBuf, duplex};

use super::*;
use crate::clock::testing::{CountingRandom, ManualClock};
use crate::clock::{NoRandomness, SystemClock, SystemRandom};
use crate::syncing::OpenFolder;

/// One end of a pipe.
pub(crate) struct Pipe(DuplexStream);

impl Pipe {
    /// Both ends of one that holds `size` bytes each way.
    pub(crate) fn pair(size: usize) -> (Self, Self) {
        let (one, two) = duplex(size);
        (Self(one), Self(two))
    }
}

impl AsyncRead for Pipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        into: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut into = ReadBuf::new(into);
        ready!(Pin::new(&mut self.0).poll_read(cx, &mut into))?;
        Poll::Ready(Ok(into.filled().len()))
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// The key to folder `byte`.
fn key(byte: u8, tier: Tier) -> FolderKey {
    let secret = WriteSecret::from_bytes([byte; 32]);
    let key = FolderKey::from(WriteKey::from_secret(Suite::FOLDER, secret).unwrap());
    key.lowered(tier).unwrap()
}

/// Folder `byte`, with both switches on.
fn folder(byte: u8, tier: Tier) -> OpenFolder {
    OpenFolder {
        number: number(byte),
        path: PathBuf::from("/nowhere"),
        key: key(byte, tier),
        paused: false,
        lan: true,
        direct: true,
        addresses: Vec::new(),
    }
}

fn number(byte: u8) -> FolderRef {
    FolderRef::new(byte.into()).unwrap()
}

fn id(byte: u8) -> FolderId {
    key(byte, Tier::Write).folder_id()
}

fn open(device: u8, name: &str, folders: Vec<OpenFolder>) -> OpenFolders {
    OpenFolders {
        device: DeviceSeed::from_bytes([device; 32]),
        name: name.to_owned(),
        folders,
    }
}

/// The channel both ends of a pipe have.
const CHANNEL: Channel = Channel::TlsExporter([9; 32]);

/// A device at one end of a pipe.
struct End {
    wanted: watch::Sender<Arc<Wanted>>,
    more: mpsc::Sender<Vec<FolderId>>,
    reports: mpsc::Receiver<(ConnectionId, Report)>,
}

impl End {
    /// The device whose seed is `device`, talking to `peer` over `pipe`.
    fn talk(
        clock: &ManualClock,
        pipe: Pipe,
        (device, peer): (u8, u8),
        on_link: bool,
        folders: Vec<OpenFolder>,
        prove: Vec<FolderId>,
    ) -> Self {
        let name = format!("device {device}");
        let wanted = Wanted::new(open(device, &name, folders), &Wanted::default()).unwrap();
        let mine = wanted.device.clone().unwrap();
        let wanted = watch::Sender::new(Arc::new(wanted));
        let (tell, reports) = mpsc::channel(REPORTS);
        let (more, folders) = mpsc::channel(PROVE);
        let start = Start {
            connection: ConnectionId::new_unchecked(device.into()),
            on_link,
            channel: CHANNEL,
            peer: identity(peer),
            prove,
            device: mine,
            wanted: wanted.subscribe(),
            clock: Arc::new(clock.clone()),
            random: Arc::new(CountingRandom::default()),
            reports: tell,
        };
        tokio::spawn(session::run(pipe, start, folders));
        Self {
            wanted,
            more,
            reports,
        }
    }

    /// The next report. A mistake that leaves none fails instead of hanging.
    async fn report(&mut self) -> Report {
        let report = tokio::time::timeout(DEADLINE, self.reports.recv());
        report.await.unwrap().unwrap().1
    }

    /// Waits until its conversation is over, letting go by whatever time it
    /// still gives the other end.
    async fn end(&mut self, clock: &ManualClock) {
        let report = loop {
            tokio::select! {
                biased;
                report = self.report() => break report,
                () = tokio::task::yield_now() => clock.advance(CLOSE_FLUSH),
            }
        };
        assert_eq!(report, Report::Ended);
    }

    /// Its device has these folders from now on.
    fn change(&self, folders: OpenFolders) {
        let before = self.wanted.borrow().clone();
        let new = Wanted::new(folders, &before).unwrap();
        self.wanted.send_replace(Arc::new(new));
    }
}

fn identity(device: u8) -> [u8; 32] {
    let seed = DeviceSeed::from_bytes([device; 32]);
    Libp2pIdentity::from_device_seed(&seed).public_key()
}

fn device_id(device: u8) -> licketysync_keys::DeviceId {
    let made = Wanted::new(open(device, "", Vec::new()), &Wanted::default()).unwrap();
    made.device.unwrap().key.public().device_id()
}

fn pipe() -> (Pipe, Pipe) {
    Pipe::pair(64 * 1024)
}

fn opened(device: u8, folder: u8, tier: Tier) -> Report {
    Report::Opened {
        device: device_id(device),
        folder: id(folder),
        tier,
    }
}

fn named(device: u8, name: &str) -> Report {
    Report::Named {
        device: device_id(device),
        name: name.to_owned(),
    }
}

/// Two devices with folder 1 open between them.
async fn connected(clock: &ManualClock, two: Vec<OpenFolder>) -> (End, End) {
    let (here, there) = pipe();
    let one = vec![folder(1, Tier::Write)];
    let mut one = End::talk(clock, here, (1, 2), true, one, vec![id(1)]);
    let mut two = End::talk(clock, there, (2, 1), true, two, Vec::new());
    assert!(matches!(one.report().await, Report::Opened { .. }));
    assert_eq!(one.report().await, named(2, "device 2"));
    assert_eq!(two.report().await, opened(1, 1, Tier::Write));
    assert_eq!(two.report().await, named(1, "device 1"));
    (one, two)
}

#[tokio::test]
async fn both_devices_prove_a_key_and_say_their_names() {
    let clock = ManualClock::new();
    let (here, there) = pipe();
    let folders = vec![folder(1, Tier::Write), folder(3, Tier::Write)];
    let mut one = End::talk(&clock, here, (1, 2), true, folders, vec![id(1), id(3)]);
    let folders = vec![folder(1, Tier::Sealed), folder(2, Tier::Write)];
    let mut two = End::talk(&clock, there, (2, 1), true, folders, Vec::new());
    // Not with folder 3, which only one of them has.
    assert_eq!(one.report().await, opened(2, 1, Tier::Sealed));
    assert_eq!(one.report().await, named(2, "device 2"));
    assert_eq!(two.report().await, opened(1, 1, Tier::Write));
    assert_eq!(two.report().await, named(1, "device 1"));

    one.change(open(1, "desk\u{7}top", vec![folder(1, Tier::Write)]));
    // Folder 3 was proven, so its loss ends the connection.
    assert_eq!(two.report().await, Report::Ended);
    assert_eq!(one.report().await, Report::Ended);
}

#[tokio::test]
async fn a_new_name_and_a_new_folder_come_over_the_same_connection() {
    let clock = ManualClock::new();
    let (mut one, mut two) = connected(&clock, vec![folder(1, Tier::Read)]).await;
    let both = || vec![folder(1, Tier::Write), folder(2, Tier::Write)];
    one.change(open(1, "desk\u{7}top", both()));
    assert_eq!(two.report().await, named(1, "desktop"));
    let theirs = vec![folder(1, Tier::Read), folder(2, Tier::Read)];
    two.change(open(2, "device 2", theirs));
    // Both are waiting when the conversation looks: the change comes first, or
    // the folder would never be proven.
    two.more.send(vec![id(2)]).await.unwrap();
    assert_eq!(one.report().await, opened(2, 2, Tier::Read));
    assert_eq!(two.report().await, opened(1, 2, Tier::Write));
}

#[tokio::test]
async fn a_quiet_connection_stays_and_still_carries_a_new_name() {
    let clock = ManualClock::new();
    let (mut one, mut two) = connected(&clock, vec![folder(1, Tier::Read)]).await;
    let mut quiet = Duration::ZERO;
    while quiet < IDLE_TIMEOUT * 2 {
        // A Status goes out at each end, and comes in at the other.
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        clock.advance(STATUS_INTERVAL);
        quiet += STATUS_INTERVAL;
    }
    assert!(one.reports.is_empty() && two.reports.is_empty());
    one.change(open(1, "desktop", vec![folder(1, Tier::Write)]));
    assert_eq!(two.report().await, named(1, "desktop"));
    two.change(open(2, "laptop", vec![folder(1, Tier::Read)]));
    assert_eq!(one.report().await, named(2, "laptop"));
}

#[tokio::test]
async fn nothing_is_said_where_no_folder_may_open() {
    let clock = ManualClock::new();
    let (here, there) = pipe();
    let mut lan_only = folder(1, Tier::Write);
    lan_only.direct = false;
    let mut one = End::talk(&clock, here, (1, 2), false, vec![lan_only], vec![id(1)]);
    let folders = vec![folder(1, Tier::Write)];
    let mut two = End::talk(&clock, there, (2, 1), true, folders, vec![id(1)]);
    // With no time gone by.
    assert_eq!(two.report().await, Report::Ended);
    one.end(&clock).await;
}

/// `change` ends the connection of device 1, whose folder 1 is open.
async fn ends(change: impl FnOnce(&mut OpenFolders)) {
    let clock = ManualClock::new();
    let (mut one, mut two) = connected(&clock, vec![folder(1, Tier::Read)]).await;
    let mut now = open(1, "device 1", vec![folder(1, Tier::Write)]);
    change(&mut now);
    one.change(now);
    // Told by a Close, with no time gone by.
    assert_eq!(two.report().await, Report::Ended);
    assert_eq!(one.report().await, Report::Ended);
}

#[tokio::test]
async fn a_folder_that_may_not_be_open_any_more_ends_the_connection() {
    ends(|now| now.folders[0].paused = true).await;
    ends(|now| now.folders.clear()).await;
    ends(|now| now.folders[0].key = key(1, Tier::Read)).await;
    ends(|now| {
        now.folders[0].lan = false;
        now.folders[0].direct = false;
    })
    .await;
    ends(|now| now.device = DeviceSeed::from_bytes([9; 32])).await;
}

#[tokio::test]
async fn either_switch_keeps_a_folder_open_on_the_same_network() {
    let clock = ManualClock::new();
    let (one, mut two) = connected(&clock, vec![folder(1, Tier::Read)]).await;
    for (name, lan, direct) in [("a", false, true), ("b", true, false)] {
        let mut now = folder(1, Tier::Write);
        (now.lan, now.direct) = (lan, direct);
        one.change(open(1, name, vec![now]));
        assert_eq!(two.report().await, named(1, name));
    }
}

/// Nothing opens between device 1 with these folders, on such a connection,
/// and device 2, which has folder 1 and may open it.
async fn nothing_opens(on_link: bool, folders: Vec<OpenFolder>, prove: Vec<FolderId>) {
    let clock = ManualClock::new();
    let (here, there) = pipe();
    let mut one = End::talk(&clock, here, (1, 2), on_link, folders, prove);
    let folders = vec![folder(1, Tier::Write)];
    let mut two = End::talk(&clock, there, (2, 1), true, folders, vec![id(1)]);
    // Both are done but for the wait for a folder to open.
    clock.until_waited_for(PROOF_TIMEOUT).await;
    tokio::task::yield_now().await;
    assert!(one.reports.is_empty() && two.reports.is_empty());
    clock.advance(PROOF_TIMEOUT);
    one.end(&clock).await;
    two.end(&clock).await;
}

#[tokio::test]
async fn a_device_without_the_key_is_told_nothing_and_let_go() {
    nothing_opens(true, vec![folder(2, Tier::Write)], vec![id(2)]).await;
}

#[tokio::test]
async fn from_another_network_a_folder_needs_direct_connections() {
    let mut lan_only = folder(1, Tier::Write);
    lan_only.direct = false;
    // Folder 2 lets the conversation start.
    let folders = vec![lan_only, folder(2, Tier::Write)];
    nothing_opens(false, folders, vec![id(1)]).await;
}

/// Speaks the protocol for device 2 with no regard for what device 1 is.
struct Raw {
    connection: Conversation,
    folders: Vec<licketysync_protocol::proof::FolderCredential>,
    device: licketysync_keys::device::DeviceKey,
    pipe: Pipe,
}

impl Raw {
    async fn start(pipe: Pipe) -> Self {
        let seed = DeviceSeed::from_bytes([2; 32]);
        let signing = licketysync_keys::sig::Signing::Hedged;
        let device = licketysync_keys::device::DeviceKey::from_device_seed(&seed, signing).unwrap();
        let mut config = Config::new(identity(2), CHANNEL);
        config.transport_identity = Some(identity(1));
        let mut random = |out: &mut [u8]| out.fill(7);
        let (connection, output) =
            Conversation::new(&device, config, &mut random, Tick::default()).unwrap();
        let key = key(1, Tier::Write);
        let folders = vec![licketysync_protocol::proof::FolderCredential::new(&key)];
        let mut raw = Self {
            connection,
            folders,
            device,
            pipe,
        };
        raw.send(output).await;
        raw
    }

    async fn send(&mut self, output: Output) -> Vec<Event> {
        for frame in output.frames {
            self.pipe.write_all(&frame).await.unwrap();
        }
        output.events
    }

    /// The events of the next bytes, `None` at the end.
    async fn next(&mut self) -> Option<Vec<Event>> {
        let mut bytes = [0; 4096];
        let some = futures::AsyncReadExt::read(&mut self.pipe, &mut bytes);
        let some = some.await.unwrap();
        if some == 0 {
            return None;
        }
        let keys = Keys {
            device: &self.device,
            folders: &self.folders,
        };
        let mut random = |out: &mut [u8]| out.fill(8);
        let (bytes, tick) = (&bytes[..some], Tick::default());
        let output = self.connection.receive(&keys, &mut random, tick, bytes);
        Some(self.send(output).await)
    }
}

#[tokio::test]
async fn a_device_that_asks_for_records_is_let_go() {
    let clock = ManualClock::new();
    let (here, there) = pipe();
    let folders = vec![folder(1, Tier::Write)];
    let mut one = End::talk(&clock, here, (1, 2), true, folders, vec![id(1)]);
    let mut raw = Raw::start(there).await;
    let is_open = |events: &[Event]| {
        let mut events = events.iter();
        events.any(|event| matches!(event, Event::FolderOpened { .. }))
    };
    while !is_open(&raw.next().await.unwrap()) {}
    let asked = Message::IndexRequest(IndexRequest {
        folder_id: id(1).0.to_vec(),
        max_records: 0,
        request_id: 1,
        epoch: 1,
        since: 0,
    });
    let asked = asked.to_frame().unwrap().encode();
    raw.pipe.write_all(&asked).await.unwrap();
    assert_eq!(one.report().await, opened(2, 1, Tier::Write));
    let is_closed = |events: &[Event]| {
        let mut events = events.iter();
        events.any(|event| matches!(event, Event::Closed { .. }))
    };
    while !is_closed(&raw.next().await.unwrap()) {}
    // A device that never hangs up is not waited for.
    clock.until_waited_for(CLOSE_FLUSH).await;
    clock.advance(CLOSE_FLUSH);
    assert_eq!(one.report().await, Report::Ended);
}

#[tokio::test]
async fn a_peer_that_asks_for_an_update_is_believed_once_it_proved_its_device_key() {
    let clock = ManualClock::new();
    // The side that dialed has a folder to prove at once.
    for (proved, prove) in [
        (false, Vec::new()),
        (true, Vec::new()),
        (false, vec![id(1)]),
        (true, vec![id(1)]),
    ] {
        let (here, there) = pipe();
        let folders = vec![folder(1, Tier::Write)];
        let mut one = End::talk(&clock, here, (1, 2), true, folders, prove);
        let mut raw = Raw::start(there).await;
        if proved {
            let is_proved = |events: &[Event]| {
                let mut events = events.iter();
                events.any(|event| matches!(event, Event::Authenticated { .. }))
            };
            while !is_proved(&raw.next().await.unwrap()) {}
        }
        let tick = Tick::default();
        let output = raw.connection.close(tick, CloseReason::UpdateNeeded);
        raw.send(output).await;
        if proved {
            assert_eq!(one.report().await, Report::UpdateNeeded);
        }
        assert_eq!(one.report().await, Report::Ended);
    }
}

#[tokio::test]
async fn a_peer_that_opened_a_folder_and_asks_for_an_update_is_not_believed() {
    let clock = ManualClock::new();
    let (here, there) = pipe();
    let folders = vec![folder(1, Tier::Write)];
    let mut one = End::talk(&clock, here, (1, 2), true, folders, vec![id(1)]);
    let mut raw = Raw::start(there).await;
    let is_open = |events: &[Event]| {
        let mut events = events.iter();
        events.any(|event| matches!(event, Event::FolderOpened { .. }))
    };
    while !is_open(&raw.next().await.unwrap()) {}
    assert_eq!(one.report().await, opened(2, 1, Tier::Write));
    let output = raw
        .connection
        .close(Tick::default(), CloseReason::UpdateNeeded);
    raw.send(output).await;
    assert_eq!(one.report().await, Report::Ended);
}

#[tokio::test]
async fn a_device_that_says_nothing_or_hangs_up_is_let_go() {
    let clock = ManualClock::new();
    let (here, _there) = pipe();
    let folders = || vec![folder(1, Tier::Write)];
    let mut one = End::talk(&clock, here, (1, 2), true, folders(), vec![id(1)]);
    clock.until_waited_for(HELLO_TIMEOUT).await;
    clock.advance(HELLO_TIMEOUT);
    clock.until_waited_for(CLOSE_FLUSH).await;
    clock.advance(CLOSE_FLUSH);
    assert_eq!(one.report().await, Report::Ended);

    let (here, there) = pipe();
    drop(there);
    let mut one = End::talk(&clock, here, (1, 2), true, folders(), vec![id(1)]);
    assert_eq!(one.report().await, Report::Ended);
}

#[test]
fn a_folder_is_announced_while_it_syncs_with_lan_discovery_on() {
    let before = Wanted::default();
    let mut paused = folder(1, Tier::Write);
    paused.paused = true;
    let mut direct = folder(2, Tier::Write);
    direct.lan = false;
    let mut off = folder(3, Tier::Write);
    (off.lan, off.direct) = (false, false);
    // As a read key's string gives it, without the verification key: it is
    // announced and proven, or no peer could ever send that key.
    let mut waiting = folder(4, Tier::Read);
    waiting.key = FolderKey::from_key_string(&waiting.key.to_key_string()).unwrap();
    let mut lan = folder(5, Tier::Read);
    lan.direct = false;
    let folders = vec![paused, direct, off, waiting, lan];
    let wanted = Wanted::new(open(1, "", folders), &before).unwrap();
    assert_eq!(wanted.announced, [id(4), id(5)].into());
    assert_eq!(wanted.folders.len(), 5);
    let may = |on_link| -> Vec<u8> {
        let here = (1..=5).filter(|byte| wanted.tier(&id(*byte), on_link).is_some());
        here.collect()
    };
    assert_eq!(may(true), [2, 4, 5]);
    assert_eq!(may(false), [2, 4]);
    assert_eq!(wanted.tier(&id(5), true), Some(Tier::Read));
}

#[test]
fn a_name_is_cut_between_letters_to_what_the_protocol_allows() {
    let name = |name: &str| {
        let made = Wanted::new(open(1, name, Vec::new()), &Wanted::default());
        made.unwrap().name
    };
    assert_eq!(name("tower"), "tower");
    assert_eq!(name("to\nwer\u{85}"), "tower");
    assert_eq!(name(&"ä".repeat(64)), "ä".repeat(32));
    assert_eq!(name(&format!("a{}", "ä".repeat(64))).len(), 63);
}

#[test]
fn only_other_devices_on_networks_that_carry_announcements_are_on_link() {
    let interface = |index, kind, ip: [u8; 4]| Interface {
        index,
        up: true,
        kind,
        addresses: vec![Address {
            ip: ip.into(),
            prefix_len: 24,
            temporary: false,
        }],
    };
    let ethernet = Kind::Link {
        broadcast: true,
        multicast: true,
    };
    let interfaces = [
        interface(1, Kind::Loopback, [127, 0, 0, 1]),
        interface(2, ethernet, [192, 0, 2, 1]),
        interface(3, Kind::PointToPoint, [198, 51, 100, 1]),
    ];
    let on_link = |ip: [u8; 4]| is_on_link(&interfaces, ip.into());
    assert!(on_link([192, 0, 2, 9]));
    // This device, another network, a tunnel, and this computer.
    assert!(!on_link([192, 0, 2, 1]));
    assert!(!on_link([192, 0, 3, 9]));
    assert!(!on_link([198, 51, 100, 9]));
    assert!(!on_link([127, 0, 0, 1]));
}

#[test]
fn no_ipv6_address_is_given_out() {
    let address = |ip: IpAddr, temporary| Address {
        ip,
        prefix_len: 64,
        temporary,
    };
    let (v4, v6) = (
        [192, 0, 2, 1].into(),
        [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1].into(),
    );
    let interface = |temporary| Interface {
        index: 1,
        up: true,
        kind: Kind::Loopback,
        addresses: vec![address(v4, false), address(v6, temporary)],
    };
    // It stays, to tell what is on the link.
    assert_eq!(without_ipv6(vec![interface(true)]), [interface(false)]);
}

#[tokio::test]
async fn an_unlinked_folder_takes_its_devices_along_and_the_page_is_told() {
    let changes = Changes::new();
    let network = Network::start(Parts {
        changes: changes.clone(),
        clock: Arc::new(ManualClock::new()),
        random: Arc::new(CountingRandom::default()),
        log: Box::new(|_| ()),
    });
    network.open(open(1, "", vec![paused(1), paused(2)]));
    let link = (ConnectionId::new_unchecked(1), Connection::Lan);
    let of = (number(1), Tier::Write);
    let peer = Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([2; 32]));
    let peer = licketysync_net::identity::peer_id(&peer).unwrap();
    network.0.devices().opened(device_id(2), peer, link, of);
    let told = changes.during(|| network.open(open(1, "", vec![paused(2)])));
    assert_eq!(network.seen().len(), 0);
    assert_eq!(told, [(Changed::Peers, Some(number(1)))]);
    network.stop().await;
}

/// A network that fails as long as it is told to, and never opens a socket.
/// Gives what it logged too.
fn failing_network(
    clock: &ManualClock,
    changes: &Changes,
) -> (Network, Arc<AtomicBool>, Arc<Mutex<Vec<String>>>) {
    let fails = Arc::new(AtomicBool::new(true));
    let logged = Arc::new(Mutex::new(Vec::new()));
    let (is_failing, log) = (fails.clone(), logged.clone());
    let parts = Parts {
        changes: changes.clone(),
        clock: Arc::new(clock.clone()),
        random: Arc::new(CountingRandom::default()),
        log: Box::new(move |line| log.lock().unwrap().push(line.to_owned())),
    };
    let listen = move |device: &Device, _| {
        if is_failing.load(Ordering::Relaxed) {
            return Err("no sockets".to_owned());
        }
        Ok((
            swarm(device),
            [(ListenerId::next(), 0), (ListenerId::next(), 0)],
        ))
    };
    let network = Network::start_with(parts, Box::new(listen));
    (network, fails, logged)
}

/// One that listens nowhere.
fn swarm(device: &Device) -> Swarm {
    node::build(&device.identity, &Limits::default()).unwrap()
}

/// What `test` gives, unless something never comes.
async fn in_time<T>(test: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, test).await.unwrap()
}

/// Until whoever looks for problems is told that it is over.
async fn over(looked: Receiver<()>) {
    let told = tokio::task::spawn_blocking(move || looked.recv_timeout(DEADLINE));
    assert_eq!(told.await.unwrap(), Err(RecvTimeoutError::Disconnected));
}

/// How often the network failed, as its issue says.
fn failures(network: &Network) -> Option<u64> {
    let problems = network.problems();
    assert!(problems.len() <= 1);
    problems.first().map(|problem| {
        assert_eq!(
            (problem.number, problem.code),
            (1, IssueCode::NetworkFailed)
        );
        problem.count
    })
}

#[tokio::test]
async fn a_network_that_fails_is_one_issue_until_it_works() {
    let (clock, changes) = (ManualClock::new(), Changes::new());
    let (network, fails, logged) = failing_network(&clock, &changes);
    let seconds = Duration::from_secs;
    assert_eq!(failures(&network), None);
    network.open(open(1, "", vec![folder(1, Tier::Write)]));
    in_time(clock.until_waited_for(seconds(10))).await;
    assert_eq!(failures(&network), Some(1));
    clock.advance(seconds(10));
    in_time(clock.until_waited_for(seconds(20))).await;
    assert_eq!(failures(&network), Some(2));

    // Asked to look, it does not wait, and says when it has looked.
    // However many ask at once, it looks once, and then waits no longer than
    // at first.
    let looks = [network.look_again(), network.look_again()];
    in_time(clock.until_waited_for(seconds(10))).await;
    for looked in looks {
        assert_eq!(looked.try_recv(), Err(TryRecvError::Disconnected));
    }
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(failures(&network), Some(3));
    assert_eq!(
        *logged.lock().unwrap(),
        ["no devices can be found: no sockets"]
    );

    // That it starts is not enough: it has to go on.
    fails.store(false, Ordering::Relaxed);
    let looked = network.look_again();
    in_time(clock.until_waited_for(SETTLING)).await;
    assert_eq!(looked.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(failures(&network), Some(3));
    clock.advance(SETTLING);
    over(looked).await;
    assert_eq!(failures(&network), None);
    // With nothing wrong there is nothing to wait for.
    let looked = network.look_again();
    assert_eq!(looked.try_recv(), Err(TryRecvError::Disconnected));
    network.stop().await;
}

/// The bug: each change of a setting made the next pause twice as long.
#[tokio::test]
async fn changes_of_the_folders_do_not_make_the_network_wait_longer() {
    let (clock, changes) = (ManualClock::new(), Changes::new());
    let (network, ..) = failing_network(&clock, &changes);
    for change in 1..=5 {
        network.open(open(1, "", vec![folder(1, Tier::Write)]));
        in_time(async {
            while failures(&network) != Some(change) {
                tokio::task::yield_now().await;
            }
        })
        .await;
        in_time(clock.until_waited_for(Duration::from_secs(10))).await;
    }
    network.stop().await;
}

/// The bug: a request answered while the network settled had the next failure
/// tried again at once.
#[tokio::test]
async fn a_request_that_was_answered_is_not_answered_again() {
    let (clock, changes) = (ManualClock::new(), Changes::new());
    let (network, _, _) = failing_network(&clock, &changes);
    // Its own task finds that no folder needs the network, and rests.
    tokio::task::yield_now().await;
    network.0.failed();
    let looked = network.look_again();
    network.0.failed();
    assert_eq!(looked.try_recv(), Err(TryRecvError::Disconnected));
    let again = tokio::time::timeout(Duration::ZERO, network.0.asked_again());
    assert!(again.await.is_err());
    let _looked = network.look_again();
    in_time(network.0.asked_again()).await;
    network.stop().await;
}

#[tokio::test]
async fn a_network_that_no_folder_needs_has_no_issue() {
    let (clock, changes) = (ManualClock::new(), Changes::new());
    let (network, _, logged) = failing_network(&clock, &changes);
    network.open(open(1, "", vec![folder(1, Tier::Write)]));
    in_time(clock.until_waited_for(Duration::from_secs(10))).await;
    assert_eq!(failures(&network), Some(1));
    let looked = network.look_again();
    network.open(open(1, "", vec![paused(1)]));
    over(looked).await;
    // The look may have been over before the pause was seen.
    in_time(async {
        while failures(&network).is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    // Another issue sends the person to the log again, where the same cause
    // may be long gone.
    assert_eq!(logged.lock().unwrap().len(), 1);
    network.open(open(1, "", vec![folder(1, Tier::Write)]));
    in_time(async {
        while network.problems().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(logged.lock().unwrap().len(), 2);
    network.stop().await;
}

/// The bug: that it started ended the issue, so each try made a new one.
#[tokio::test]
async fn a_network_that_starts_and_then_fails_keeps_its_one_issue() {
    let clock = ManualClock::new();
    let parts = Parts {
        changes: Changes::new(),
        clock: Arc::new(clock.clone()),
        random: Arc::new(CountingRandom::default()),
        log: Box::new(|_| ()),
    };
    let listen = |device: &Device, _| {
        let mut swarm = swarm(device);
        let loopback = Multiaddr::from(IpAddr::from(Ipv4Addr::LOCALHOST));
        let listener = swarm.listen_on(loopback.with(Protocol::Tcp(0))).unwrap();
        swarm.remove_listener(listener);
        Ok((swarm, [(listener, 0), (listener, 0)]))
    };
    let network = Network::start_with(parts, Box::new(listen));
    network.open(open(1, "", vec![folder(1, Tier::Write)]));
    for (count, pause) in [(1, 10), (2, 20), (3, 40)] {
        let pause = Duration::from_secs(pause);
        in_time(clock.until_waited_for(pause)).await;
        assert_eq!(failures(&network), Some(count));
        clock.advance(pause);
    }
    network.stop().await;
}

#[tokio::test]
async fn a_network_that_fails_after_it_worked_is_told_of() {
    assert_eq!(SETTLING, Duration::from_secs(1), "local-api.md §7.5");
    let clock = ManualClock::new();
    let (network, ..) = failing_network(&clock, &Changes::new());
    tokio::task::yield_now().await;
    network.0.failed();
    let (fail, failure) = tokio::sync::oneshot::channel();
    let run = network.0.settle(async { failure.await.unwrap() });
    let later = async {
        clock.until_waited_for(SETTLING).await;
        clock.advance(SETTLING);
        while failures(&network).is_some() {
            tokio::task::yield_now().await;
        }
        fail.send(Err("gone".to_owned())).unwrap();
    };
    let (ended, ()) = in_time(async { tokio::join!(run, later) }).await;
    assert_eq!(ended, Err("gone".to_owned()));
    network.stop().await;
}

/// Time asleep counts, as it does for the pauses.
#[tokio::test]
async fn a_network_that_worked_for_five_minutes_starts_anew() {
    let clock = ManualClock::new();
    let (network, ..) = failing_network(&clock, &Changes::new());
    tokio::task::yield_now().await;
    let second = Duration::from_secs(1);
    clock.suspend(300 * second);
    for (worked, pause) in [(299, 20), (300, 10)] {
        network.0.failed();
        lock(&network.0.trouble).waited(true);
        network.0.works();
        clock.suspend(worked * second);
        assert_eq!(network.0.failed(), pause * second, "local-api.md §7.5");
        network.0.not_needed();
    }
    network.stop().await;
}

/// Else the request would keep its place while the service stops.
#[tokio::test]
async fn a_service_that_stops_lets_go_of_who_waits_for_the_network() {
    let clock = ManualClock::new();
    let (network, fails, _) = failing_network(&clock, &Changes::new());
    network.open(open(1, "", vec![folder(1, Tier::Write)]));
    in_time(clock.until_waited_for(Duration::from_secs(10))).await;
    fails.store(false, Ordering::Relaxed);
    let looked = network.look_again();
    in_time(clock.until_waited_for(SETTLING)).await;
    assert_eq!(looked.try_recv(), Err(TryRecvError::Empty));
    network.stop().await;
    assert_eq!(looked.try_recv(), Err(TryRecvError::Disconnected));
}

/// The page asks for the issues again only when it is told to.
#[tokio::test]
async fn the_page_is_told_when_the_network_fails_and_when_it_works() {
    let changes = Changes::new();
    let (network, ..) = failing_network(&ManualClock::new(), &changes);
    let issues = [(Changed::Issues, None)];
    assert_eq!(
        changes.during(|| {
            network.0.failed();
        }),
        issues
    );
    assert_eq!(
        changes.during(|| {
            network.0.failed();
        }),
        issues
    );
    assert_eq!(changes.during(|| network.0.works()), issues);
    assert_eq!(changes.during(|| network.0.works()), []);
    for code in [IssueCode::PortsTaken, IssueCode::DiscoveryFailed] {
        for _ in 0..2 {
            let told = changes.during(|| {
                network.0.found(code);
            });
            assert_eq!(told, issues);
        }
        assert_eq!(changes.during(|| network.0.over(code)), issues);
        assert_eq!(changes.during(|| network.0.over(code)), []);
    }
    network.0.failed();
    assert_eq!(changes.during(|| network.0.not_needed()), issues);
    assert_eq!(changes.during(|| network.0.not_needed()), []);
    network.stop().await;
}

/// An issue is asked for by its number alone.
#[tokio::test]
async fn no_two_issues_have_the_same_number() {
    let (network, ..) = failing_network(&ManualClock::new(), &Changes::new());
    network.open(open(1, "", vec![paused(1)]));
    let there = Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([2; 32]));
    let there = licketysync_net::identity::peer_id(&there).unwrap();
    network.0.update_needed(&there, [id(1)].iter());
    network.0.failed();
    assert_eq!(network.updates_needed()[0].number, 1);
    assert_eq!(network.problems()[0].number, 2);
    network.stop().await;
}

/// The bug: the folder was looked up in what the node had last seen of the
/// folders, so that one unlinked a moment before got an issue. That the latest
/// list is read under the devices' lock, no test shows.
#[tokio::test]
async fn no_update_is_needed_for_a_folder_just_unlinked() {
    let changes = Changes::new();
    let network = Network::start(Parts {
        changes: changes.clone(),
        clock: Arc::new(ManualClock::new()),
        random: Arc::new(CountingRandom::default()),
        log: Box::new(|_| ()),
    });
    network.open(open(1, "", vec![paused(1), paused(2)]));
    let there = Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([2; 32]));
    let there = licketysync_net::identity::peer_id(&there).unwrap();
    let found = || network.0.update_needed(&there, [id(1)].iter());
    let told = changes.during(found);
    assert_eq!(
        told,
        [(Changed::Folder, Some(number(1))), (Changed::Issues, None)]
    );
    assert_eq!(network.updates_needed().len(), 1);
    network.open(open(1, "", vec![paused(2)]));
    assert_eq!(network.updates_needed().len(), 0);
    assert_eq!(changes.during(found), []);
    assert_eq!(network.updates_needed().len(), 0);
    network.stop().await;
}

/// The bug: the folder the update was found through stays, but was not told
/// that its issue went with the device, which another folder had made known.
#[tokio::test]
async fn a_folder_whose_issue_goes_with_a_forgotten_device_is_told() {
    let changes = Changes::new();
    let network = Network::start(Parts {
        changes: changes.clone(),
        clock: Arc::new(ManualClock::new()),
        random: Arc::new(CountingRandom::default()),
        log: Box::new(|_| ()),
    });
    network.open(open(1, "", vec![paused(1), paused(2)]));
    let link = (ConnectionId::new_unchecked(1), Connection::Lan);
    let there = Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([2; 32]));
    let there = licketysync_net::identity::peer_id(&there).unwrap();
    let of = (number(1), Tier::Write);
    network.0.devices().opened(device_id(2), there, link, of);
    network.0.update_needed(&there, [id(2)].iter());
    let told = changes.during(|| network.open(open(1, "", vec![paused(2)])));
    let gone = [
        (Changed::Folder, Some(number(2))),
        (Changed::Peers, Some(number(1))),
        (Changed::Issues, None),
    ];
    assert_eq!(told, gone);
    network.stop().await;
}

/// For a test that hangs. Two devices hear each other within three rounds of
/// announcements.
const DEADLINE: Duration = Duration::from_secs(120);
/// Marks the child process that [`in_namespace`] starts.
const CHILD: &str = "LICKETYSYNC_DAEMON_TEST_IN_NAMESPACE";
/// Makes a skipped test a failure.
const REQUIRE_NS: &str = "LICKETYSYNC_REQUIRE_NS";

/// Whether this process is the child, in a network namespace of its own.
/// Otherwise runs `test` in one and asserts that it passed, or skips it.
fn in_namespace(test: &str) -> bool {
    run_in_namespace(&format!("network::tests::{test}"))
}

/// The same for any test of this crate, by its whole name. The user is root
/// there, and only there.
pub(crate) fn run_in_namespace(test: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let mut probe = Command::new("unshare");
    let probe = probe.args(["-Urn", "ip", "link", "add", "a0", "type", "veth"]);
    let refused = match probe.output() {
        Ok(out) if out.status.success() => None,
        Ok(out) => Some(String::from_utf8_lossy(&out.stderr).into_owned()),
        Err(e) => Some(e.to_string()),
    };
    if let Some(why) = refused {
        let required = std::env::var_os(REQUIRE_NS).is_some_and(|v| !v.is_empty());
        assert!(
            !required,
            "{test} cannot run, and {REQUIRE_NS} is set: {why}"
        );
        eprintln!("skipped {test}: no network namespaces here: {why}");
        return false;
    }
    // It only names this test's own binary, to start it again.
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let exe = std::env::current_exe().unwrap();
    let out = Command::new("unshare")
        .args(["-Urn", "--"])
        .arg(exe)
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let passed = out.status.success() && stdout.contains("1 passed");
    assert!(passed, "{test} in a namespace:\n{stdout}\n{stderr}");
    false
}

/// Runs `ip` in the calling thread's namespace.
fn ip(args: &str) {
    let out = Command::new("ip").args(args.split_whitespace()).output();
    let out = out.unwrap();
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "ip {args}: {why}");
}

/// What one end of a cable tells the other, and hears from it.
struct Other {
    tell: mpsc::UnboundedSender<()>,
    told: mpsc::UnboundedReceiver<()>,
}

impl Other {
    fn go(&self) {
        self.tell.send(()).unwrap();
    }

    async fn went(&mut self) {
        self.told.recv().await.unwrap();
    }
}

/// Runs `here` and `there`, each in a namespace of its own, at the ends of a
/// cable, with the addresses 192.0.2.1 and `far`/24. Whether it did
/// ([`in_namespace`]).
fn on_a_cable<H: Future<Output = ()>, T: Future<Output = ()>>(
    test: &str,
    far: &'static str,
    here: impl FnOnce(Other) -> H,
    there: impl FnOnce(Other) -> T + Send + 'static,
) -> bool {
    if !in_namespace(test) {
        return false;
    }
    let bring_up = |end: &str, address: &str| {
        ip(&format!("addr add {address}/24 broadcast + dev {end}"));
        ip(&format!("link set {end} up"));
        ip("link set lo up");
        for network in ["192.0.2.0/24", "198.51.100.0/24"] {
            ip(&format!("route replace {network} dev {end}"));
        }
    };
    let ((one, from_two), (two, from_one)) = (mpsc::unbounded_channel(), mpsc::unbounded_channel());
    let (mine, theirs) = (
        Other {
            tell: one,
            told: from_one,
        },
        Other {
            tell: two,
            told: from_two,
        },
    );
    let (ready, wait) = threads::channel();
    let (tell_id, far_id) = threads::channel();
    let thread = std::thread::spawn(move || {
        unshare(CloneFlags::CLONE_NEWNET).unwrap();
        tell_id.send(gettid()).unwrap();
        wait.recv().unwrap();
        bring_up("there", far);
        on_this_thread(async { there(theirs).await });
    });
    let id = far_id.recv().unwrap();
    ip("link add here type veth peer name there");
    ip(&format!("link set there netns {id}"));
    bring_up("here", "192.0.2.1");
    ready.send(()).unwrap();
    on_this_thread(async { here(mine).await });
    thread.join().unwrap();
    true
}

/// Runs `test` on a runtime of this thread, whose sockets are in the thread's
/// namespace.
fn on_this_thread(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let within = async { tokio::time::timeout(DEADLINE, test).await };
    runtime.unwrap().block_on(within).unwrap();
}

/// The system's random bytes, until there are none.
#[derive(Clone, Default)]
struct Failing(Arc<AtomicBool>);

impl Random for Failing {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), NoRandomness> {
        if self.0.load(Ordering::Relaxed) {
            return Err(NoRandomness);
        }
        SystemRandom.fill(bytes)
    }
}

fn network(name: &'static str, changes: &Changes, random: Failing) -> Network {
    Network::start(Parts {
        changes: changes.clone(),
        clock: Arc::new(SystemClock),
        random: Arc::new(random),
        log: Box::new(move |line| eprintln!("{name}: {line}")),
    })
}

/// How often a test looks: too often to miss a short disconnection.
const LOOK: Duration = Duration::from_millis(5);

/// Waits until what `network` has seen is `as_wanted`.
async fn until(network: &Network, as_wanted: impl Fn(&[SeenDevice]) -> bool) {
    while !as_wanted(&network.seen()) {
        SystemClock.wait(LOOK).await;
    }
}

/// How a device is connected for folder `byte`.
fn via(seen: &[SeenDevice], byte: u8) -> Option<Connection> {
    let mut folders = seen.iter().flat_map(|device| &device.folders);
    let found = folders.find(|folder| folder.folder == number(byte));
    found.and_then(|folder| folder.via)
}

fn is_connected(seen: &[SeenDevice]) -> bool {
    via(seen, 1) == Some(Connection::Lan)
}

/// Whether this thread's namespace has the port that devices listen on free,
/// over both transports.
fn port_is_free() -> bool {
    let every = (Ipv4Addr::UNSPECIFIED, SYNC_PORT);
    std::net::UdpSocket::bind(every).is_ok() && std::net::TcpListener::bind(every).is_ok()
}

/// The socket stays a moment, for the goodbye to who was connected.
async fn until_port_is_free() {
    while !port_is_free() {
        SystemClock.wait(LOOK).await;
    }
}

/// Folder `byte`, paused.
fn paused(byte: u8) -> OpenFolder {
    let mut folder = folder(byte, Tier::Write);
    folder.paused = true;
    folder
}

#[test]
fn tm_25_services_follow_their_folders_and_devices_find_each_other() {
    let changes = Changes::new();
    let here = |mut far: Other| {
        let changes = changes.clone();
        async move {
            let random = Failing::default();
            let network = network("here", &changes, random.clone());
            let active = || {
                let folders = vec![folder(1, Tier::Write), folder(2, Tier::Write)];
                open(1, "tower", folders)
            };
            let idle = || open(1, "tower", vec![paused(1)]);
            network.open(idle());
            // Nothing listens for a paused folder.
            SystemClock.wait(TRY_AGAIN).await;
            assert!(port_is_free());
            let mut holder = None;
            for round in 1..=5 {
                network.open(active());
                until(&network, is_connected).await;
                let laptop = |seen: &[SeenDevice]| seen[0].name.as_deref() == Some("laptop");
                until(&network, laptop).await;
                let seen = network.seen();
                assert_eq!(seen.len(), 1);
                assert_eq!(seen[0].device, device_id(2).to_string());
                assert_eq!(seen[0].folders.len(), 1);
                assert_eq!(seen[0].folders[0].folder, number(1));
                assert_eq!(seen[0].folders[0].tier, Tier::Read);
                assert!(!port_is_free());
                far.went().await;
                match round {
                    // At once: the second round gets the usual port all the
                    // same, though the first may still hold it.
                    1 => network.open(idle()),
                    // Another program takes the port, and other ones do.
                    2 => {
                        network.open(idle());
                        until_port_is_free().await;
                        let every = (Ipv4Addr::UNSPECIFIED, SYNC_PORT);
                        holder = Some(std::net::TcpListener::bind(every).unwrap());
                    }
                    3 => {
                        assert!(
                            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, SYNC_PORT)).is_ok()
                        );
                        network.open(idle());
                        drop(holder.take());
                    }
                    // Something new to announce, and no salt for it.
                    4 => {
                        random.0.store(true, Ordering::Relaxed);
                        let mut more = active();
                        more.folders.push(folder(3, Tier::Write));
                        network.open(more);
                    }
                    _ => break,
                }
                until(&network, |seen| !is_connected(seen)).await;
                random.0.store(false, Ordering::Relaxed);
            }
            network.stop().await;
            until_port_is_free().await;
            // A request that ends late starts nothing.
            network.open(active());
            SystemClock.wait(TRY_AGAIN).await;
            assert!(port_is_free());
        }
    };
    let there = |far: Other| async move {
        let network = network("there", &Changes::new(), Failing::default());
        network.open(open(2, "laptop", vec![folder(1, Tier::Read)]));
        for _ in 0..5 {
            until(&network, is_connected).await;
            until(&network, |seen| seen[0].name.as_deref() == Some("tower")).await;
            let seen = network.seen();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].device, device_id(1).to_string());
            assert_eq!(seen[0].folders[0].tier, Tier::Write);
            far.go();
            until(&network, |seen| !is_connected(seen)).await;
        }
        assert_eq!(network.seen().len(), 1);
        network.stop().await;
    };
    let mut ran = false;
    let told = changes.during(|| {
        let test = "tm_25_services_follow_their_folders_and_devices_find_each_other";
        ran = on_a_cable(test, "192.0.2.2", here, there);
    });
    if ran {
        for what in [Changed::Peers, Changed::Folder] {
            assert!(told.contains(&(what, Some(number(1)))), "{told:?}");
        }
    }
}

#[test]
fn a_folder_added_later_opens_on_the_connection_there_is() {
    let folders = |device, both: bool| {
        let mut folders = vec![folder(1, Tier::Write)];
        folders.extend(both.then(|| folder(2, Tier::Write)));
        open(device, "", folders)
    };
    let changes = Changes::new();
    let end = move |device: u8, changes: Changes| {
        move |mut other: Other| async move {
            let network = network("end", &changes, Failing::default());
            network.open(folders(device, false));
            until(&network, is_connected).await;
            other.go();
            other.went().await;
            network.open(folders(device, true));
            until(&network, |seen| {
                assert!(is_connected(seen), "the connection ended");
                via(seen, 2).is_some()
            })
            .await;
            other.go();
            other.went().await;
        }
    };
    let mut ran = false;
    let told = changes.during(|| {
        let test = "a_folder_added_later_opens_on_the_connection_there_is";
        let (here, there) = (end(1, changes.clone()), end(2, Changes::new()));
        ran = on_a_cable(test, "192.0.2.2", here, there);
    });
    // Of connecting alone, as neither end stops.
    assert!(
        !ran || told.contains(&(Changed::Peers, Some(number(2)))),
        "{told:?}"
    );
}

/// A swarm that listens on the usual port, for device `device`.
fn raw(device: u8) -> (Arc<Device>, Swarm) {
    let made = Wanted::new(open(device, "", Vec::new()), &Wanted::default()).unwrap();
    let device = made.device.unwrap();
    let (swarm, _) = listen(&device, SYNC_PORT).unwrap();
    (device, swarm)
}

#[test]
fn tm_25_what_is_announced_follows_the_folders_and_the_device() {
    let here = |mut far: Other| async move {
        let network = network("here", &Changes::new(), Failing::default());
        network.open(open(
            1,
            "",
            vec![folder(1, Tier::Write), folder(2, Tier::Write)],
        ));
        far.went().await;
        network.open(open(1, "", vec![paused(1), folder(2, Tier::Write)]));
        far.go();
        far.went().await;
        network.open(open(9, "", vec![folder(1, Tier::Write)]));
        far.went().await;
        network.stop().await;
    };
    // Hears what is announced, for folder 1, and speaks no protocol.
    let there = |mut far: Other| async move {
        let (device, mut swarm) = raw(2);
        let ports = Ports::new(SYNC_PORT, SYNC_PORT).unwrap();
        let fill = Box::new(|out: &mut [u8]| SystemRandom.fill(out).unwrap());
        let system = lan::Parts::system(fill);
        let key = device.identity.public_key();
        let mut lan = lan::Behaviour::new(key, ports, Vec::new(), system);
        lan.set_folders([id(1)].into());
        assert!(swarm.behaviour_mut().enable_lan(lan));
        meet(&mut swarm, 1).await;
        let mut other_folders = || {
            swarm
                .behaviour_mut()
                .lan()
                .unwrap()
                .dropped(Dropped::NoFolder)
        };
        assert_eq!(other_folders(), 0);
        far.go();
        far.went().await;
        while swarm
            .behaviour_mut()
            .lan()
            .unwrap()
            .dropped(Dropped::NoFolder)
            == 0
        {
            tokio::select! {
                _ = swarm.select_next_some() => {}
                () = SystemClock.wait(LOOK) => {}
            }
        }
        far.go();
        // The device has another key now, and is another one to others.
        meet(&mut swarm, 9).await;
        far.go();
    };
    let test = "tm_25_what_is_announced_follows_the_folders_and_the_device";
    on_a_cable(test, "192.0.2.2", here, there);
}

#[test]
fn a_device_found_through_a_folder_that_speaks_another_version_needs_an_update() {
    let changes = Changes::new();
    let here = |changes: Changes| {
        move |mut far: Other| async move {
            let network = network("here", &changes, Failing::default());
            network.open(open(1, "", vec![folder(1, Tier::Write)]));
            while network.updates_needed().is_empty() {
                SystemClock.wait(LOOK).await;
            }
            let needed = network.updates_needed();
            assert_eq!((needed.len(), needed[0].folder), (1, number(1)));
            assert_eq!(needed[0].device, None);
            assert!(network.dismiss_update(needed[0].number));
            assert_eq!(network.updates_needed().len(), 0);
            far.go();
            far.went().await;
        }
    };
    // Announces folder 1, and refuses every protocol it is offered.
    let there = |mut far: Other| async move {
        let made = Wanted::new(open(2, "", Vec::new()), &Wanted::default()).unwrap();
        let device = made.device.unwrap();
        let limits = Limits {
            max_inbound_sync_streams: 0,
            ..Limits::default()
        };
        let mut swarm = node::build(&device.identity, &limits).unwrap();
        for address in ["udp/PORT/quic-v1", "tcp/PORT"] {
            let address = address.replace("PORT", &SYNC_PORT.to_string());
            let address = format!("/ip4/0.0.0.0/{address}").parse().unwrap();
            swarm.listen_on(address).unwrap();
        }
        let ports = Ports::new(SYNC_PORT, SYNC_PORT).unwrap();
        let fill = Box::new(|out: &mut [u8]| SystemRandom.fill(out).unwrap());
        let key = device.identity.public_key();
        let mut lan = lan::Behaviour::new(key, ports, Vec::new(), lan::Parts::system(fill));
        lan.set_folders([id(1)].into());
        assert!(swarm.behaviour_mut().enable_lan(lan));
        let mut done = false;
        while !done {
            tokio::select! {
                _ = swarm.select_next_some() => {}
                () = far.went() => done = true,
            }
        }
        far.go();
    };
    let test = "a_device_found_through_a_folder_that_speaks_another_version_needs_an_update";
    let mut ran = false;
    let told = changes.during(|| {
        ran = on_a_cable(test, "192.0.2.2", here(changes.clone()), there);
    });
    assert!(!ran || told.contains(&(Changed::Issues, None)), "{told:?}");
}

/// Waits for a connection with device `device`.
async fn meet(swarm: &mut Swarm, device: u8) {
    loop {
        if let SwarmEvent::ConnectionEstablished { peer_id, .. } = swarm.select_next_some().await
            && peer_key(&peer_id).unwrap() == identity(device)
        {
            return;
        }
    }
}

/// The other ends of what a session follows and reports.
type Session = (
    watch::Sender<Arc<Wanted>>,
    mpsc::Sender<Vec<FolderId>>,
    mpsc::Receiver<(ConnectionId, Report)>,
);

/// Dials the device at the other end, and talks as device 2 with folder 1.
/// Gives what keeps the session going if the folder opens.
async fn attempt(device: &Arc<Device>, swarm: &mut Swarm) -> Option<Session> {
    let address = format!("/ip4/192.0.2.1/udp/{SYNC_PORT}/quic-v1");
    let address = address.parse::<Multiaddr>().unwrap();
    let there = Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([1; 32]));
    let there = licketysync_net::identity::peer_id(&there).unwrap();
    swarm.dial(address.with(Protocol::P2p(there))).unwrap();
    let wanted = open(2, "", vec![folder(1, Tier::Write)]);
    let mut wanted = Wanted::new(wanted, &Wanted::default()).unwrap();
    wanted.device = Some(device.clone());
    let (kept, wanted) = watch::channel(Arc::new(wanted));
    let (tell, mut reports) = mpsc::channel(REPORTS);
    let (more, folders) = mpsc::channel(PROVE);
    let mut folders = Some(folders);
    loop {
        tokio::select! {
            event = swarm.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { peer_id, connection_id, .. } => {
                    swarm.behaviour_mut().sync().open(peer_id, connection_id);
                }
                SwarmEvent::Behaviour(node::Event::Sync(sync::Event::Opened {
                    connection, channel, stream, ..
                })) => {
                    let start = Start {
                        connection,
                        on_link: true,
                        channel,
                        peer: identity(1),
                        prove: vec![id(1)],
                        device: device.clone(),
                        wanted: wanted.clone(),
                        clock: Arc::new(SystemClock),
                        random: Arc::new(SystemRandom),
                        reports: tell.clone(),
                    };
                    tokio::spawn(session::run(stream, start, folders.take().unwrap()));
                }
                SwarmEvent::ConnectionClosed { .. } => return None,
                event => {
                    let failed = matches!(event, SwarmEvent::OutgoingConnectionError { .. });
                    assert!(!failed, "{event:?}");
                }
            },
            report = reports.recv() => {
                let (_, Report::Opened { .. }) = report.unwrap() else {
                    return None;
                };
                return Some((kept, more, reports));
            }
        }
    }
}

#[test]
fn tm_25_from_another_network_only_direct_connections_open_a_folder() {
    let here = |mut far: Other| async move {
        let network = network("here", &Changes::new(), Failing::default());
        let mut lan_only = folder(1, Tier::Write);
        lan_only.direct = false;
        network.open(open(1, "", vec![lan_only]));
        while port_is_free() {
            SystemClock.wait(LOOK).await;
        }
        far.go();
        far.went().await;
        assert_eq!(network.seen().len(), 0);
        network.open(open(1, "", vec![folder(1, Tier::Write)]));
        SystemClock.wait(TRY_AGAIN).await;
        far.go();
        until(&network, |seen| via(seen, 1) == Some(Connection::Direct)).await;
        far.go();
        // The other end hangs up.
        until(&network, |seen| via(seen, 1).is_none()).await;
        network.stop().await;
    };
    let there = |mut far: Other| async move {
        let (device, mut swarm) = raw(2);
        far.went().await;
        assert!(attempt(&device, &mut swarm).await.is_none());
        far.go();
        far.went().await;
        let _session = attempt(&device, &mut swarm).await.unwrap();
        while far.told.is_empty() {
            tokio::select! {
                _ = swarm.select_next_some() => {}
                () = SystemClock.wait(LOOK) => {}
            }
        }
    };
    let test = "tm_25_from_another_network_only_direct_connections_open_a_folder";
    on_a_cable(test, "198.51.100.2", here, there);
}

#[test]
fn a_node_that_can_no_longer_listen_ends_to_start_again() {
    if !in_namespace("a_node_that_can_no_longer_listen_ends_to_start_again") {
        return;
    }
    on_this_thread(async {
        let network = network("here", &Changes::new(), Failing::default());
        let shared = &network.0;
        let wanted = open(1, "", vec![folder(1, Tier::Write)]);
        let wanted = Wanted::new(wanted, &Wanted::default()).unwrap();
        let device = wanted.device.clone().unwrap();
        let (_kept, wanted) = watch::channel(Arc::new(wanted));
        for listener in 0..2 {
            let node = Node::start(shared, device.clone(), wanted.clone(), true);
            let mut node = node.await.unwrap();
            node.swarm.remove_listener(node.listeners[listener].0);
            assert!(node.run().await.is_err());
        }
    });
}

/// A network with `clock` whose own task starts no node, and what a node that a
/// test starts needs.
async fn network_at_rest(
    clock: &ManualClock,
    changes: &Changes,
) -> (Network, Arc<Device>, watch::Sender<Arc<Wanted>>) {
    let network = Network::start(Parts {
        changes: changes.clone(),
        clock: Arc::new(clock.clone()),
        random: Arc::new(CountingRandom::default()),
        log: Box::new(|line| eprintln!("{line}")),
    });
    network.open(open(1, "", vec![paused(1)]));
    // Until its task has seen that nothing needs it, and so that nothing is wrong.
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    let wanted = open(1, "", vec![folder(1, Tier::Write)]);
    let wanted = Wanted::new(wanted, &Wanted::default()).unwrap();
    let device = wanted.device.clone().unwrap();
    (network, device, watch::Sender::new(Arc::new(wanted)))
}

/// What is wrong, and how often it was found.
fn wrong(network: &Network) -> Vec<(IssueCode, u64)> {
    let problems = network.problems().into_iter();
    problems.map(|p| (p.code, p.count)).collect()
}

/// The ports that the listeners of `node` have.
async fn ports_of(node: &mut Node<'_>) -> [u16; 2] {
    // A listener has no port to tell of without an address.
    ip("link set lo up");
    while node.listeners.iter().any(|(_, port)| *port == 0) {
        let event = node.swarm.select_next_some().await;
        node.on_swarm(event).unwrap();
    }
    node.listeners.map(|(_, port)| port)
}

#[test]
fn a_taken_port_gives_way_to_the_next_one_that_a_firewall_can_name() {
    if !in_namespace("a_taken_port_gives_way_to_the_next_one_that_a_firewall_can_name") {
        return;
    }
    on_this_thread(async {
        let (network, device, wanted) = network_at_rest(&ManualClock::new(), &Changes::new()).await;
        let every = Ipv4Addr::UNSPECIFIED;
        // Either transport's is enough.
        let _tcp = std::net::TcpListener::bind((every, SYNC_PORT)).unwrap();
        let _udp = std::net::UdpSocket::bind((every, 17_964)).unwrap();
        let node = Node::start(&network.0, device, wanted.subscribe(), false);
        let mut node = node.await.unwrap();
        assert_eq!(ports_of(&mut node).await, [17_965; 2]);
        assert_eq!((wrong(&network), node.ports_at), (vec![], None));
    });
}

#[test]
fn a_device_with_no_port_that_a_firewall_can_name_says_so_and_takes_one_that_is_let_go() {
    let test =
        "a_device_with_no_port_that_a_firewall_can_name_says_so_and_takes_one_that_is_let_go";
    if !in_namespace(test) {
        return;
    }
    on_this_thread(async {
        for asked in [false, true] {
            let (clock, changes) = (ManualClock::new(), Changes::new());
            let (network, device, wanted) = network_at_rest(&clock, &changes).await;
            // Either transport's is enough. One round lets the usual port go, the
            // other the last.
            let every = |port| (Ipv4Addr::UNSPECIFIED, port);
            let udp = |port| std::net::UdpSocket::bind(every(port)).unwrap();
            let tcp = |port| std::net::TcpListener::bind(every(port)).unwrap();
            let mut udp: Vec<_> = named_ports().filter(|p| p % 2 == 1).map(udp).collect();
            let mut tcp: Vec<_> = named_ports().filter(|p| p % 2 == 0).map(tcp).collect();
            let node = Node::start(&network.0, device.clone(), wanted.subscribe(), false);
            let mut node = node.await.unwrap();
            let ports = ports_of(&mut node).await;
            assert!(
                named_ports().all(|port| !ports.contains(&port)),
                "{ports:?}"
            );
            assert_eq!(wrong(&network), [(IssueCode::PortsTaken, 1)]);

            node.find_again();
            assert!(!node.asked, "discovery works");
            let later = Duration::from_secs(300);
            let before_long = async |node: &mut Node<'_>| {
                if asked {
                    let looked = network.look_again();
                    run_until(node, over(looked)).await;
                } else {
                    run_until(node, clock.until_waited_for(later)).await;
                    clock.advance(later);
                    run_until(node, clock.until_waited_for(later)).await;
                }
            };
            before_long(&mut node).await;
            assert_eq!(wrong(&network), [(IssueCode::PortsTaken, 2)]);

            // One that is free is enough.
            let free = if asked {
                udp.pop().unwrap().local_addr().unwrap().port()
            } else {
                tcp.remove(0).local_addr().unwrap().port()
            };
            // The last try's own socket goes when its task next runs.
            while std::net::UdpSocket::bind(every(free)).is_err() {
                tokio::task::yield_now().await;
            }
            let looked = asked.then(|| network.look_again());
            clock.advance(if asked { Duration::ZERO } else { later });
            node.run().await.unwrap();
            // The port is this device's before the connections end.
            assert!(std::net::UdpSocket::bind(every(free)).is_err());
            let next = node.next.take().unwrap();
            node.leave(true).await;
            let mut node = Node::on(&network.0, device, wanted.subscribe(), next, None);
            assert_eq!(ports_of(&mut node).await, [free; 2]);
            assert_eq!(wrong(&network), []);
            if let Some(looked) = looked {
                assert_eq!(looked.try_recv(), Err(TryRecvError::Disconnected));
            }
        }
    });
}

/// The whole way, with no node of the test's own.
#[test]
fn a_service_moves_to_a_port_that_is_let_go() {
    if !in_namespace("a_service_moves_to_a_port_that_is_let_go") {
        return;
    }
    on_this_thread(async {
        ip("link set lo up");
        let bind = |port| std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port));
        let mut taken: Vec<_> = named_ports().map(|port| bind(port).unwrap()).collect();
        let network = network("here", &Changes::new(), Failing::default());
        network.open(open(1, "", vec![folder(1, Tier::Write)]));
        while wrong(&network).is_empty() {
            SystemClock.wait(LOOK).await;
        }
        let port = taken.pop().unwrap().local_addr().unwrap().port();
        over(network.look_again()).await;
        assert_eq!(wrong(&network), []);
        assert!(bind(port).is_err());
        network.stop().await;
    });
}

/// Else another program could take it in between. The network's clock stands
/// still, and a node that looks for its port anew would wait for it.
#[test]
fn the_next_node_gets_the_port_that_the_last_one_took_for_it() {
    if !in_namespace("the_next_node_gets_the_port_that_the_last_one_took_for_it") {
        return;
    }
    on_this_thread(async {
        ip("link set lo up");
        let bind = |port| std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port));
        let mut taken: Vec<_> = named_ports().map(|port| bind(port).unwrap()).collect();
        let (network, device, _wanted) =
            network_at_rest(&ManualClock::new(), &Changes::new()).await;
        network.open(open(1, "", vec![folder(1, Tier::Write)]));
        while wrong(&network).is_empty() {
            SystemClock.wait(LOOK).await;
        }
        let port = taken.pop().unwrap().local_addr().unwrap().port();
        over(network.look_again()).await;
        assert_eq!(wrong(&network), []);
        assert!(bind(port).is_err());

        // Another device is not to show this one's keys.
        let other = Wanted::new(open(2, "", vec![]), &Wanted::default()).unwrap();
        let other = other.device.clone().unwrap();
        for (now, stays) in [(&device, true), (&other, false)] {
            let listening = (network.0.listen)(&device, 0).unwrap();
            let left = left_for(now, Some((device.clone(), listening)));
            assert_eq!(left.is_some(), stays);
        }
        network.stop().await;
    });
}

#[test]
fn a_port_taken_for_the_next_node_is_let_go_when_no_folder_is_left() {
    if !in_namespace("a_port_taken_for_the_next_node_is_let_go_when_no_folder_is_left") {
        return;
    }
    on_this_thread(async {
        let bind = |port| std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port));
        let mut taken: Vec<_> = named_ports().map(|port| bind(port).unwrap()).collect();

        // A node that only its open sessions keep takes none.
        let (network, device, wanted) = network_at_rest(&ManualClock::new(), &Changes::new()).await;
        let node = Node::start(&network.0, device, wanted.subscribe(), false);
        let mut node = node.await.unwrap();
        let last = taken.pop().unwrap();
        let port = last.local_addr().unwrap().port();
        drop(last);
        let before = node.ports_at.take();
        node.ports_at = Some(Duration::ZERO);
        node.now = Arc::default();
        assert!(!node.can_move());
        assert_eq!((node.ports_at, node.next.is_none()), (before, true));
        node.leave(true).await;
        taken.push(bind(port).unwrap());

        // Which of the two a node hears of first is chance, so more than once.
        let network = self::network("here", &Changes::new(), Failing::default());
        for _ in 0..6 {
            network.open(open(1, "", vec![folder(1, Tier::Write)]));
            while wrong(&network).is_empty() {
                SystemClock.wait(LOOK).await;
            }
            drop(taken.pop());
            let _looked = network.look_again();
            network.open(open(1, "", vec![]));
            while !wrong(&network).is_empty() {
                SystemClock.wait(LOOK).await;
            }
            // A socket goes when its task next runs.
            for _ in 0..10 {
                if bind(port).is_ok() {
                    break;
                }
                SystemClock.wait(LOOK).await;
            }
            taken.push(bind(port).unwrap());
        }
        network.stop().await;
    });
}

/// Else a node would start over and over for one request.
#[tokio::test]
async fn whoever_asked_for_a_port_is_answered_by_the_next_node_whatever_it_got() {
    let clock = ManualClock::new();
    let (network, fails, _) = failing_network(&clock, &Changes::new());
    tokio::task::yield_now().await;
    fails.store(false, Ordering::Relaxed);
    let wanted = open(1, "", vec![folder(1, Tier::Write)]);
    let wanted = Wanted::new(wanted, &Wanted::default()).unwrap();
    let device = wanted.device.clone().unwrap();
    let wanted = watch::Sender::new(Arc::new(wanted));
    let start = || Node::start(&network.0, device.clone(), wanted.subscribe(), false);
    network.0.found(IssueCode::PortsTaken);
    let looked = network.look_again();
    let _node = start().await.unwrap();
    assert_eq!(looked.try_recv(), Err(TryRecvError::Disconnected));
    // One that waits for a network that failed hears when it has settled.
    network.0.failed();
    let looked = network.look_again();
    let _node = start().await.unwrap();
    assert_eq!(looked.try_recv(), Err(TryRecvError::Empty));
    network.stop().await;
}

#[test]
fn discovery_that_reaches_no_network_for_a_minute_is_an_issue_until_it_does() {
    if !in_namespace("discovery_that_reaches_no_network_for_a_minute_is_an_issue_until_it_does") {
        return;
    }
    on_this_thread(async {
        assert_eq!(CUT_OFF, Duration::from_secs(60), "local-api.md §7.5");
        let (clock, changes) = (ManualClock::new(), Changes::new());
        let (network, device, wanted) = network_at_rest(&clock, &changes).await;
        let node = Node::start(&network.0, device, wanted.subscribe(), false);
        let mut node = node.await.unwrap();
        ports_of(&mut node).await;
        let failed = |count| vec![(IssueCode::DiscoveryFailed, count)];

        // A moment is none.
        node.on_lan(lan::Event::CutOff(true));
        run_until(&mut node, clock.until_waited_for(CUT_OFF)).await;
        assert_eq!(wrong(&network), []);
        node.on_lan(lan::Event::CutOff(false));
        clock.advance(CUT_OFF);

        node.on_lan(lan::Event::CutOff(true));
        run_until(&mut node, clock.until_waited_for(CUT_OFF)).await;
        clock.advance(CUT_OFF);
        run_until(&mut node, async {
            while wrong(&network).is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert_eq!(wrong(&network), failed(1));

        // Tried again in vain, who asked hears of it.
        let looked = network.look_again();
        node.find_again();
        assert!(node.asked);
        assert_eq!(looked.try_recv(), Err(TryRecvError::Empty));
        node.on_lan(lan::Event::CutOff(true));
        assert_eq!(looked.try_recv(), Err(TryRecvError::Disconnected));
        assert_eq!(wrong(&network), failed(2));

        // Discovery itself looks, and finds no network here to fail on.
        let looked = network.look_again();
        run_until(&mut node, over(looked)).await;
        assert_eq!(wrong(&network), []);

        // While it looks nobody has it start over.
        node.on_lan(lan::Event::CutOff(true));
        node.tell_cut_off();
        let looked = network.look_again();
        node.asked = true;
        run_until(&mut node, async {
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert_eq!(looked.try_recv(), Err(TryRecvError::Empty));
        node.asked = false;
        run_until(&mut node, over(looked)).await;

        // The minute begins anew after a sleep.
        node.on_lan(lan::Event::CutOff(true));
        clock.advance(CUT_OFF + SLEPT + Duration::from_secs(1));
        node.tell_cut_off();
        assert_eq!(wrong(&network), []);
        run_until(&mut node, clock.until_waited_for(CUT_OFF)).await;
        node.on_lan(lan::Event::CutOff(false));

        // Nor is anything wrong once no folder wants it, or the node ends.
        for ends in [true, false] {
            node.on_lan(lan::Event::CutOff(true));
            node.tell_cut_off();
            assert_eq!(wrong(&network), failed(1));
            if ends {
                node.on_lan(lan::Event::Stopped);
                assert_eq!(wrong(&network), []);
            }
        }
        node.leave(false).await;
        assert_eq!(wrong(&network), []);
    });
}

#[test]
fn the_issue_names_the_ports() {
    let message = IssueCode::PortsTaken.message();
    let (first, last) = SPARE_SYNC_PORTS.into_inner();
    let ports = format!("({SYNC_PORT} and {first} to {last})");
    assert!(message.contains(&ports), "{message}");
}

/// Runs `node` until `done`.
async fn run_until<T>(node: &mut Node<'_>, done: impl Future<Output = T>) -> T {
    tokio::select! {
        done = done => done,
        ended = node.run() => panic!("the node ended: {ended:?}"),
    }
}

/// TM-22 (b): a node that does not look for devices, for a folder with LAN
/// discovery off is still open, reads the interfaces itself; at once, when
/// discovery stops, and when time goes by.
#[test]
fn tm_22_the_interfaces_are_read_while_discovery_is_off() {
    if !in_namespace("tm_22_the_interfaces_are_read_while_discovery_is_off") {
        return;
    }
    on_this_thread(async {
        ip("link add here type veth peer name there");
        ip("link set there up");
        ip("link set here up");
        ip("addr add 192.0.2.1/24 dev here");
        let clock = ManualClock::new();
        let network = Network::start(Parts {
            changes: Changes::new(),
            clock: Arc::new(clock.clone()),
            random: Arc::new(CountingRandom::default()),
            log: Box::new(|_| ()),
        });
        let mut quiet = folder(1, Tier::Write);
        quiet.lan = false;
        let wanted = Wanted::new(open(1, "", vec![quiet]), &Wanted::default()).unwrap();
        let device = wanted.device.clone().unwrap();
        let (wants, wanted) = watch::channel(Arc::new(wanted));
        let node = Node::start(&network.0, device, wanted, false);
        let mut node = node.await.unwrap();
        let there = Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([2; 32]));
        let (prove, _folders) = mpsc::channel(PROVE);
        let session = Talking {
            on_link: true,
            prove,
            proved: BTreeSet::new(),
            open: [id(1)].into(),
        };
        let link = Link {
            peer: licketysync_net::identity::peer_id(&there).unwrap(),
            on_link: true,
            dialed: false,
            prove: None,
            session: Some(session),
        };
        node.links.insert(ConnectionId::new_unchecked(1), link);
        let (first, second) = ([192, 0, 2, 9], [198, 51, 100, 9]);
        // By what admission counts as the LAN.
        let on = |node: &Node<'_>, address: [u8; 4]| {
            let prefixes = node.swarm.behaviour().link_prefixes().iter();
            let address = IpAddr::from(address);
            prefixes.filter(|prefix| prefix.contains(address)).count() == 1
        };
        // A wait for the next reading follows each.
        let interval = lan::INTERFACE_INTERVAL;
        run_until(&mut node, clock.until_waited_for(interval)).await;
        assert!(on(&node, first) && !on(&node, second));

        ip("addr add 198.51.100.1/24 dev here");
        run_until(&mut node, async {
            clock.advance(interval);
            clock.until_waited_for(interval).await;
        })
        .await;
        assert!(on(&node, first) && on(&node, second));

        // Discovery took the prefixes with it: all are news again.
        node.swarm.behaviour_mut().set_link_prefixes(Vec::new());
        node.on_lan(lan::Event::Stopped);
        clock.advance(Duration::from_millis(1));
        run_until(&mut node, clock.until_waited_for(interval)).await;
        assert!(on(&node, first));

        // Discovery is there once both listeners have their ports.
        while node.swarm.behaviour_mut().lan().is_none() {
            let event = node.swarm.select_next_some().await;
            node.on_swarm(event).unwrap();
        }
        // Where discovery has nothing to run on it is never waited for, only
        // where opening it failed for now.
        node.finding = true;
        for (error, finding) in [
            (io::ErrorKind::AddrInUse, true),
            (io::ErrorKind::Unsupported, false),
        ] {
            node.on_lan(lan::Event::Trouble {
                what: lan::Trouble::Open,
                error: error.into(),
            });
            assert_eq!(node.finding, finding);
        }
        // Nor when the folders to announce change afterwards.
        let announced = open(1, "", vec![folder(1, Tier::Write)]);
        let announced = Wanted::new(announced, &node.now).unwrap();
        wants.send_replace(Arc::new(announced));
        node.follow();
        assert!(!node.announced().is_empty() && !node.finding);
    });
}

/// A peer that this device dialed for folder 1 lets it go with
/// `UPDATE_NEEDED`, and is updated.
#[test]
fn a_device_that_asks_for_an_update_is_an_issue_of_the_folder_until_it_opens_one() {
    if !in_namespace(
        "a_device_that_asks_for_an_update_is_an_issue_of_the_folder_until_it_opens_one",
    ) {
        return;
    }
    on_this_thread(async {
        let changes = Changes::new();
        let network = network("here", &changes, Failing::default());
        // Not on, so that the network starts no node of its own.
        network.open(open(1, "", vec![paused(1)]));
        let wanted = open(1, "", vec![folder(1, Tier::Write)]);
        let wanted = Wanted::new(wanted, &Wanted::default()).unwrap();
        let device = wanted.device.clone().unwrap();
        let (_kept, wanted) = watch::channel(Arc::new(wanted));
        let node = Node::start(&network.0, device, wanted, true);
        let mut node = node.await.unwrap();
        let there = Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([2; 32]));
        let (prove, _folders) = mpsc::channel(PROVE);
        let session = Talking {
            on_link: true,
            prove,
            proved: [id(1)].into(),
            open: BTreeSet::new(),
        };
        let link = Link {
            peer: licketysync_net::identity::peer_id(&there).unwrap(),
            on_link: true,
            dialed: true,
            prove: None,
            session: Some(session),
        };
        let connection = ConnectionId::new_unchecked(1);
        node.links.insert(connection, link);
        let issue = [(Changed::Folder, Some(number(1))), (Changed::Issues, None)];

        let told = changes.during(|| node.on_report(connection, Report::UpdateNeeded));
        assert_eq!(told, issue);
        let needed = network.updates_needed();
        assert_eq!((needed.len(), needed[0].folder), (1, number(1)));

        let told = changes.during(|| node.on_report(connection, opened(2, 1, Tier::Write)));
        assert!(issue.iter().all(|change| told.contains(change)), "{told:?}");
        assert_eq!(network.updates_needed().len(), 0);
    });
}

#[test]
fn the_page_is_told_when_an_update_was_not_needed_for_a_day() {
    if !in_namespace("the_page_is_told_when_an_update_was_not_needed_for_a_day") {
        return;
    }
    on_this_thread(async {
        let (clock, changes) = (ManualClock::new(), Changes::new());
        let network = Network::start(Parts {
            changes: changes.clone(),
            clock: Arc::new(clock.clone()),
            random: Arc::new(CountingRandom::default()),
            log: Box::new(|_| ()),
        });
        // Not on, so that the network starts no node of its own.
        network.open(open(1, "", vec![paused(1)]));
        let there = Libp2pIdentity::from_device_seed(&DeviceSeed::from_bytes([2; 32]));
        let there = licketysync_net::identity::peer_id(&there).unwrap();
        network.0.update_needed(&there, [id(1)].iter());

        let wanted = open(1, "", vec![folder(1, Tier::Write)]);
        let wanted = Wanted::new(wanted, &Wanted::default()).unwrap();
        let device = wanted.device.clone().unwrap();
        let (_kept, wanted) = watch::channel(Arc::new(wanted));
        let node = Node::start(&network.0, device, wanted, true);
        let mut node = node.await.unwrap();
        let day = Duration::from_secs(24 * 60 * 60);
        run_until(&mut node, clock.until_waited_for(day)).await;
        assert_eq!(network.updates_needed().len(), 1);
        clock.advance(day);
        run_until(&mut node, async {
            while network.0.devices().next_over().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await;

        network.0.update_needed(&there, [id(1)].iter());
        clock.advance(day);
        let told = changes.during(|| network.0.forget_over());
        assert_eq!(
            told,
            [(Changed::Folder, Some(number(1))), (Changed::Issues, None)]
        );
    });
}

/// TM-22 (i): a device that proves a key gives its place among strangers back.
#[test]
fn tm_22_a_device_that_proves_a_key_counts_as_no_stranger() {
    let here = |far: Other| async move {
        let network = network("here", &Changes::new(), Failing::default());
        let wanted = || {
            let wanted = open(1, "", vec![folder(1, Tier::Write)]);
            Wanted::new(wanted, &Wanted::default()).unwrap()
        };
        // Where a report looks for the folder; no node of its own starts.
        let mut folders = wanted();
        folders.device = None;
        network.0.wanted.send_replace(Arc::new(folders));
        let wanted = wanted();
        let device = wanted.device.clone().unwrap();
        let (_kept, wanted) = watch::channel(Arc::new(wanted));
        let node = Node::start(&network.0, device, wanted, false);
        let mut node = node.await.unwrap();
        far.go();
        run_until(&mut node, until(&network, is_connected)).await;
        let [connection] = node.links.keys().copied().collect::<Vec<_>>()[..] else {
            panic!("not one connection");
        };
        assert!(!node.links[&connection].dialed);
        assert!(!node.swarm.behaviour_mut().proved(connection));
        far.go();
    };
    let there = |mut far: Other| async move {
        let (device, mut swarm) = raw(2);
        far.went().await;
        let _session = attempt(&device, &mut swarm).await.unwrap();
        while far.told.is_empty() {
            tokio::select! {
                _ = swarm.select_next_some() => {}
                () = SystemClock.wait(LOOK) => {}
            }
        }
    };
    let test = "tm_22_a_device_that_proves_a_key_counts_as_no_stranger";
    on_a_cable(test, "192.0.2.2", here, there);
}
