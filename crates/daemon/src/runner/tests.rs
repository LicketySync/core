// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The promises of `engine::runtime` and `engine::disk` to a peer that does as
//! it is told, on a clock that moves when told; and whole engines that sync
//! directories made for the test.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]
#![cfg(target_os = "linux")]

/// No root for the watcher, and no trouble, in [`Files`].
macro_rules! nothing_to_watch {
    () => {
        fn root(&self) -> Option<&Arc<Root>> {
            None
        }

        fn has_trouble(&self) -> bool {
            false
        }
    };
}

mod watched;

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::mpsc as threads;
use std::task::{self, Poll};

use futures::{AsyncRead, AsyncReadExt as _, AsyncWrite};
use licketysync_engine::disk::{Action, Delay, Disk, Outcome, Request, Seen, Ticket};
use licketysync_engine::runtime::{Context, Instant, MAX_SEND_QUEUE, SendError, TimerId};
use licketysync_engine::{FolderState, IssueKind};
use licketysync_fs::disk::FolderDisk;
use licketysync_fs::name::NamePolicy;
use licketysync_fs::resolver::{Marker, ResolveError, Root};
use licketysync_fs::scan::Scan;
use licketysync_fs::watch::hint::Watcher;
use licketysync_keys::secret::DeviceSeed;
use licketysync_keys::{FolderKey, Suite, Tier, WriteKey, WriteSecret};
use licketysync_protocol::channel::Channel;
use licketysync_protocol::limits::CLOSE_FLUSH;
use tokio::sync::mpsc::UnboundedReceiver;

use super::*;
use crate::api::tests::TestDir;
use crate::clock::testing::{CountingRandom, ManualClock};
use crate::clock::{NoRandomness, SystemClock, SystemRandom, Wait};
use crate::network::tests::Pipe;
use crate::store::SqliteStorage;

#[derive(Clone, Debug, PartialEq)]
enum Call {
    Start,
    Message(PeerId, Vec<u8>),
    Timer(TimerId),
    Resumed,
    Connected(PeerId),
    Disconnected(PeerId),
    Disk(DiskEvent),
    Stop,
}

type Act = Box<dyn FnMut(&Call, &mut dyn Context) + Send>;

/// Does what it is given on each call, and then tells of the call.
struct Script {
    act: Act,
    calls: mpsc::UnboundedSender<Call>,
}

impl Script {
    fn call(&mut self, cx: &mut dyn Context, call: Call) {
        (self.act)(&call, cx);
        let _ = self.calls.send(call);
    }
}

impl Peer for Script {
    fn on_start(&mut self, cx: &mut dyn Context) {
        self.call(cx, Call::Start);
    }
    fn on_message(&mut self, cx: &mut dyn Context, from: PeerId, bytes: &[u8]) {
        self.call(cx, Call::Message(from, bytes.to_vec()));
    }
    fn on_timer(&mut self, cx: &mut dyn Context, id: TimerId) {
        self.call(cx, Call::Timer(id));
    }
    fn on_resumed(&mut self, cx: &mut dyn Context) {
        self.call(cx, Call::Resumed);
    }
    fn on_connected(&mut self, cx: &mut dyn Context, peer: PeerId) {
        self.call(cx, Call::Connected(peer));
    }
    fn on_disconnected(&mut self, cx: &mut dyn Context, peer: PeerId) {
        self.call(cx, Call::Disconnected(peer));
    }
    fn on_disk(&mut self, cx: &mut dyn Context, event: DiskEvent) {
        self.call(cx, Call::Disk(event));
    }
    fn on_stop(&mut self, cx: &mut dyn Context) {
        self.call(cx, Call::Stop);
    }
}

/// Fails once told to.
#[derive(Default)]
struct Failing {
    random: CountingRandom,
    fails: std::sync::atomic::AtomicBool,
}

impl Random for Failing {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), NoRandomness> {
        if self.fails.load(Ordering::Relaxed) {
            return Err(NoRandomness);
        }
        self.random.fill(bytes)
    }
}

/// Ends the tests if one hangs: some wait for a thread, which no timer of the
/// test's runtime cuts off.
struct Watch {
    _held: threads::Sender<()>,
}

impl Watch {
    fn new() -> Self {
        let (held, over) = threads::channel::<()>();
        thread::spawn(move || {
            let waited = over.recv_timeout(Duration::from_secs(120));
            if waited == Err(threads::RecvTimeoutError::Timeout) {
                let _ = io::Write::write_all(&mut io::stderr(), b"a test of the runner hangs\n");
                std::process::abort();
            }
        });
        Self { _held: held }
    }
}

/// What a thread tells, while the tasks of the test go on.
async fn told<T>(from: &threads::Receiver<T>) -> T {
    loop {
        if let Ok(what) = from.try_recv() {
            return what;
        }
        tokio::task::yield_now().await;
    }
}

/// A runner of scripts.
struct Bench {
    clock: ManualClock,
    random: Arc<Failing>,
    log: Arc<Mutex<Vec<String>>>,
    runner: Runner<Script>,
    _watch: Watch,
}

/// The channel both ends of a pipe have, but for the peer's identity.
fn channel(peer: u8) -> PeerChannel {
    let seed = DeviceSeed::from_bytes([peer; 32]);
    PeerChannel {
        channel: Channel::TlsExporter([9; 32]),
        identity: Some(
            licketysync_keys::device::Libp2pIdentity::from_device_seed(&seed).public_key(),
        ),
    }
}

impl Bench {
    fn new() -> Self {
        Self::with(Runner::start)
    }

    /// With the watcher that `make` gives.
    fn watched<W: Watcher>(make: impl FnOnce() -> W + Send + 'static) -> Self {
        Self::with(|parts, store| {
            let watching = Watching::with(&parts.clock, make)?;
            Runner::start_with(parts, store, Some(watching))
        })
    }

    fn with(
        start: impl FnOnce(Parts, Box<dyn Storage + Send>) -> io::Result<Runner<Script>>,
    ) -> Self {
        let clock = ManualClock::new();
        let random = Arc::new(Failing::default());
        let log = Arc::new(Mutex::new(Vec::new()));
        let logged = log.clone();
        let parts = Parts {
            clock: Arc::new(clock.clone()),
            random: random.clone(),
            boot: Some(BootId([3; 16])),
            log: Box::new(move |line| logged.lock().unwrap().push(line.to_owned())),
        };
        let store = licketysync_sim::SimStorage::new();
        Self {
            clock,
            random,
            log,
            runner: start(parts, Box::new(store)).unwrap(),
            _watch: Watch::new(),
        }
    }

    /// Runs a peer that does `act`; what it was called with, `Start` taken.
    async fn script(
        &self,
        folders: Vec<Folder>,
        act: impl FnMut(&Call, &mut dyn Context) + Send + 'static,
    ) -> UnboundedReceiver<Call> {
        let (calls, mut called) = mpsc::unbounded_channel();
        let script = Script {
            act: Box::new(act),
            calls,
        };
        self.runner.run(move || Some(script), folders);
        assert_eq!(called.recv().await, Some(Call::Start));
        called
    }

    /// A connection, and the other end of its pipe, of `size` bytes.
    fn connect(&self, size: usize) -> (Pipe, tokio::task::JoinHandle<()>) {
        let (ours, theirs) = Pipe::pair(size);
        (
            theirs,
            tokio::spawn(self.runner.connect(channel(1)).run(ours)),
        )
    }

    /// Until the engine's thread has done all it had to do.
    async fn settled(&self) {
        self.runner.look(|_, _| ()).await;
    }
}

fn millis(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[tokio::test]
async fn a_timer_fires_once_when_it_is_due_and_not_when_cancelled_or_set_later() {
    let bench = Bench::new();
    let [a, b, c, d] = [1, 2, 3, 4].map(TimerId::new);
    let mut calls = bench
        .script(vec![], move |call, cx| {
            if *call == Call::Start {
                assert_eq!(cx.now(), Instant::ZERO);
                cx.set_timer(a, Instant::from_millis(20));
                cx.set_timer(b, Instant::from_millis(10));
                cx.set_timer(c, Instant::from_millis(10));
                cx.cancel_timer(c);
                cx.set_timer(d, Instant::from_millis(10));
                cx.set_timer(d, Instant::from_millis(30));
            }
        })
        .await;
    bench.clock.until_waited_for(millis(10)).await;
    assert!(calls.is_empty(), "none before its time");
    bench.clock.advance(millis(10));
    assert_eq!(calls.recv().await, Some(Call::Timer(b)));
    bench.clock.until_waited_for(millis(10)).await;
    assert!(calls.is_empty());
    // Both are due now: the one due first comes first.
    bench.clock.advance(millis(20));
    assert_eq!(calls.recv().await, Some(Call::Timer(a)));
    assert_eq!(calls.recv().await, Some(Call::Timer(d)));
    bench.clock.until_waited_for(LOOK).await;
    assert!(calls.is_empty(), "each once");
}

#[tokio::test]
async fn a_timer_set_for_now_again_and_again_holds_nothing_up() {
    let bench = Bench::new();
    let timer = TimerId::new(1);
    let mut calls = bench
        .script(vec![], move |call, cx| {
            if matches!(call, Call::Start | Call::Timer(_)) {
                cx.set_timer(timer, cx.now());
            }
        })
        .await;
    let (_theirs, _link) = bench.connect(64);
    while !matches!(calls.recv().await.unwrap(), Call::Connected(_)) {}
    bench.runner.stop().await;
}

#[tokio::test]
async fn the_engine_hears_that_the_computer_slept() {
    let bench = Bench::new();
    bench.settled().await;
    // Before there was an engine.
    bench.clock.suspend(LOOK);
    let far = |call: &Call, cx: &mut dyn Context| {
        if *call == Call::Start {
            cx.set_timer(TimerId::new(1), Instant::from_secs(1 << 20));
        }
    };
    let mut calls = bench.script(vec![], far).await;
    bench.clock.until_waited_for(LOOK).await;
    bench.clock.advance(LOOK);
    bench.clock.until_waited_for(LOOK).await;
    assert!(calls.is_empty(), "it was awake");
    bench.clock.suspend(LOOK);
    assert_eq!(calls.recv().await, Some(Call::Resumed));
    bench.clock.until_waited_for(LOOK).await;
    assert!(calls.is_empty(), "once for each sleep");
}

#[tokio::test]
async fn the_clocks_are_the_services() {
    let bench = Bench::new();
    let (tell, told) = threads::channel();
    bench.clock.advance(millis(1_500));
    bench
        .script(vec![], move |_, cx| {
            let _ = tell.send((cx.now(), cx.wall_time(), cx.wall_time_us(), cx.boot()));
        })
        .await;
    let expected = (
        Instant::from_millis(1_500),
        1_800_000_001,
        1_800_000_001_500_000,
        Some(BootId([3; 16])),
    );
    assert_eq!(told.recv().unwrap(), expected);
}

#[tokio::test]
async fn bytes_go_both_ways_in_order_and_what_waits_is_counted() {
    let bench = Bench::new();
    let (tell, told) = threads::channel();
    let mut calls = bench
        .script(vec![], move |call, cx| match call {
            Call::Connected(peer) => {
                assert_eq!(cx.channel(*peer), Some(channel(1)));
                cx.send(*peer, vec![1; 100]).unwrap();
                cx.send(*peer, vec![2; 50]).unwrap();
                tell.send(cx.unsent(*peer)).unwrap();
            }
            Call::Message(peer, _) => tell.send(cx.unsent(*peer)).unwrap(),
            _ => {}
        })
        .await;
    let (mut theirs, link) = bench.connect(64);
    let peer = PeerId::new(1);
    assert_eq!(calls.recv().await, Some(Call::Connected(peer)));
    assert_eq!(told.recv().unwrap(), 150);
    let mut got = [0; 150];
    theirs.read_exact(&mut got[..90]).await.unwrap();
    // 64 more fit into the pipe, so all have left once the rest is there.
    theirs.read_exact(&mut got[90..]).await.unwrap();
    assert!(got[..100].iter().all(|byte| *byte == 1));
    assert!(got[100..].iter().all(|byte| *byte == 2));
    futures::AsyncWriteExt::write_all(&mut theirs, b"hello")
        .await
        .unwrap();
    let mut heard = Vec::new();
    while heard.len() < 5 {
        let Some(Call::Message(from, bytes)) = calls.recv().await else {
            panic!("no message");
        };
        assert_eq!(from, peer);
        heard.extend(bytes);
        assert_eq!(told.recv().unwrap(), 0, "all have left");
    }
    assert_eq!(heard, b"hello");
    drop(theirs);
    assert_eq!(calls.recv().await, Some(Call::Disconnected(peer)));
    link.await.unwrap();
}

#[tokio::test]
async fn what_leaves_while_a_handler_runs_still_counts_in_it() {
    let bench = Bench::new();
    let (go, wait) = threads::channel::<()>();
    let (tell, seen) = threads::channel();
    let mut calls = bench
        .script(vec![], move |call, cx| match call {
            Call::Connected(peer) => cx.send(*peer, vec![1; 10]).unwrap(),
            Call::Message(peer, _) => {
                tell.send(cx.unsent(*peer)).unwrap();
                wait.recv().unwrap();
                tell.send(cx.unsent(*peer)).unwrap();
            }
            _ => {}
        })
        .await;
    let (mut theirs, _link) = bench.connect(4);
    calls.recv().await.unwrap();
    futures::AsyncWriteExt::write_all(&mut theirs, b"?")
        .await
        .unwrap();
    let before = told(&seen).await;
    assert!(before >= 6, "four fit into the pipe");
    // All ten leave while the handler runs.
    let mut got = [0; 10];
    theirs.read_exact(&mut got).await.unwrap();
    go.send(()).unwrap();
    assert_eq!(told(&seen).await, before);
}

#[tokio::test]
async fn what_was_under_way_when_the_engine_hung_up_is_nobodys() {
    let bench = Bench::new();
    let (go, wait) = threads::channel::<()>();
    let (tell, seen) = threads::channel();
    let mut calls = bench
        .script(vec![], move |call, cx| {
            if let Call::Message(peer, _) = call {
                tell.send(()).unwrap();
                wait.recv().unwrap();
                cx.close(*peer);
            }
        })
        .await;
    let (mut theirs, _link) = bench.connect(64);
    futures::AsyncWriteExt::write_all(&mut theirs, b"one")
        .await
        .unwrap();
    told(&seen).await;
    futures::AsyncWriteExt::write_all(&mut theirs, b"two")
        .await
        .unwrap();
    drop(theirs);
    // More bytes and the end wait for the engine.
    while bench.runner.events.capacity() > QUEUE - 2 {
        tokio::task::yield_now().await;
    }
    go.send(()).unwrap();
    let (_theirs, _link) = bench.connect(64);
    let (one, two) = (PeerId::new(1), PeerId::new(2));
    let expected = [
        Call::Connected(one),
        Call::Message(one, b"one".to_vec()),
        Call::Disconnected(one),
        Call::Connected(two),
    ];
    for call in expected {
        assert_eq!(calls.recv().await, Some(call));
    }
}

#[tokio::test]
async fn the_end_of_a_connection_comes_after_what_its_handler_asked_for() {
    let bench = Bench::new();
    let mut calls = bench
        .script(vec![], |call, cx| match call {
            Call::Connected(peer) => {
                cx.close(*peer);
                look_at(cx, 1);
            }
            Call::Disconnected(_) => look_at(cx, 2),
            _ => {}
        })
        .await;
    let (_theirs, _link) = bench.connect(64);
    let (peer, gone) = (PeerId::new(1), Outcome::Later(Delay::Gone));
    let expected = [
        Call::Connected(peer),
        Call::Disconnected(peer),
        Call::Disk(answer(Ticket(1), gone.clone())),
        Call::Disk(answer(Ticket(2), gone)),
    ];
    for call in expected {
        assert_eq!(calls.recv().await, Some(call));
    }
}

#[tokio::test]
async fn an_engine_that_hangs_up_hears_the_end_once_and_nothing_more_of_it() {
    let bench = Bench::new();
    let mut calls = bench
        .script(vec![], |call, cx| {
            if let Call::Message(peer, _) = call {
                let peer = *peer;
                cx.close(peer);
                assert_eq!(cx.send(peer, vec![1]), Err(SendError::NotConnected));
                assert_eq!((cx.unsent(peer), cx.channel(peer)), (0, None));
                cx.close(peer);
            }
            if let Call::Disconnected(peer) = call {
                assert_eq!(cx.send(*peer, vec![1]), Err(SendError::NotConnected));
            }
        })
        .await;
    let (mut theirs, link) = bench.connect(1024);
    calls.recv().await.unwrap();
    futures::AsyncWriteExt::write_all(&mut theirs, b"x")
        .await
        .unwrap();
    assert!(matches!(calls.recv().await, Some(Call::Message(..))));
    assert_eq!(calls.recv().await, Some(Call::Disconnected(PeerId::new(1))));
    link.await.unwrap();
    assert_eq!(theirs.read(&mut [0; 8]).await.unwrap(), 0, "it is closed");
    // The next has a number of its own.
    let (_theirs, _link) = bench.connect(64);
    assert_eq!(calls.recv().await, Some(Call::Connected(PeerId::new(2))));
    assert!(calls.is_empty());
}

#[tokio::test]
async fn a_connection_with_too_much_waiting_is_cut() {
    let bench = Bench::new();
    let (tell, told) = threads::channel();
    let mut calls = bench
        .script(vec![], move |call, cx| {
            if let Call::Connected(peer) = call {
                cx.send(*peer, vec![0; MAX_SEND_QUEUE]).unwrap();
                tell.send(cx.unsent(*peer)).unwrap();
                // Accepted, and lost.
                cx.send(*peer, vec![0; 1]).unwrap();
            }
        })
        .await;
    let (_theirs, link) = bench.connect(64);
    let peer = PeerId::new(1);
    assert_eq!(calls.recv().await, Some(Call::Connected(peer)));
    assert_eq!(
        told.recv().unwrap(),
        MAX_SEND_QUEUE,
        "as much as there may be"
    );
    assert_eq!(calls.recv().await, Some(Call::Disconnected(peer)));
    link.await.unwrap();
}

#[tokio::test]
async fn a_peer_that_floods_the_engine_waits_and_holds_up_no_other() {
    let bench = Bench::new();
    let (go, wait) = threads::channel::<()>();
    let mut calls = bench
        .script(vec![], move |call, _| {
            if matches!(call, Call::Message(..)) {
                // Goes on by itself once the test lets go.
                let _ = wait.recv();
            }
        })
        .await;
    let (mut flood, _one) = bench.connect(1 << 20);
    calls.recv().await.unwrap();
    // Far more than the queue holds.
    let mut taken = 0;
    let bytes = vec![0; 1 << 20];
    let most = (QUEUE + 3) * (64 << 10) + (1 << 20);
    loop {
        let write = futures::AsyncWriteExt::write(&mut flood, &bytes);
        // The link's task and this one take turns until nothing moves.
        let mut write = std::pin::pin!(write);
        let mut idle = 0;
        let some = std::future::poll_fn(|cx| match write.as_mut().poll(cx) {
            Poll::Ready(some) => Poll::Ready(Some(some.unwrap())),
            Poll::Pending if idle > 1_000 => Poll::Ready(None),
            Poll::Pending => {
                idle += 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        });
        let Some(some) = some.await else { break };
        taken += some;
        assert!(taken <= most, "{taken} bytes were taken in");
    }
    let (_other, _two) = bench.connect(64);
    drop(go);
    let other = Call::Connected(PeerId::new(2));
    while calls.recv().await.unwrap() != other {}
}

#[tokio::test]
async fn without_random_bytes_nothing_is_stored_or_sent_and_the_engine_ends() {
    let bench = Bench::new();
    let (tell, refused) = threads::channel();
    let (told_disk, disk) = threads::channel();
    let folder = || slow_with(1, None, Some(told_disk.clone()));
    let mut calls = bench
        .script(vec![folder()], move |call, cx| match call {
            Call::Connected(peer) => {
                // More than the pipe holds.
                cx.send(*peer, vec![1; 1000]).unwrap();
                cx.storage().put(b"kept", b"1").unwrap();
                cx.storage().commit().unwrap();
            }
            Call::Message(peer, _) => {
                cx.fill_random(&mut [0; 8]);
                cx.storage().put(b"made", b"1").unwrap();
                tell.send(cx.storage().commit().is_err()).unwrap();
                cx.send(*peer, b"made".to_vec()).unwrap();
                look_at(cx, 1);
            }
            _ => {}
        })
        .await;
    let (mut theirs, link) = bench.connect(64);
    calls.recv().await.unwrap();
    bench.random.fails.store(true, Ordering::Relaxed);
    futures::AsyncWriteExt::write_all(&mut theirs, b"x")
        .await
        .unwrap();
    // At once, though the peer has not read what was sent before.
    link.await.unwrap();
    let mut got = Vec::new();
    theirs.read_to_end(&mut got).await.unwrap();
    assert!(got.iter().all(|byte| *byte == 1));
    assert!(matches!(calls.recv().await, Some(Call::Message(..))));
    assert!(refused.recv().unwrap(), "the commit fails");
    assert_eq!(calls.recv().await, None, "not even told to stop");
    assert_eq!(bench.runner.look(|_, _| ()).await, None);
    let said = "syncing stopped: the system gave no random bytes";
    assert_eq!(*bench.log.lock().unwrap(), [said]);

    // The next one works again, on what was stored before.
    bench.random.fails.store(false, Ordering::Relaxed);
    let ask = |call: &Call, cx: &mut dyn Context| {
        if *call == Call::Start {
            look_at(cx, 1);
        }
    };
    let mut calls = bench.script(vec![folder()], ask).await;
    assert!(matches!(calls.recv().await, Some(Call::Disk(_))));
    // The request made without random bytes reached no disk, then or now.
    assert_eq!(disk.recv().unwrap(), Told::Gone);
    assert_eq!(disk.recv().unwrap(), Told::Asked(Ticket(1)));
    assert!(disk.try_recv().is_err());
    let look = |_: &Script, store: &dyn Storage| {
        ["kept", "made"].map(|key| store.get(key.as_bytes()).unwrap().is_some())
    };
    assert_eq!(bench.runner.look(look).await, Some([true, false]));
}

type Did = Arc<Mutex<Vec<&'static str>>>;

/// A pipe that remembers what was done to its writing side.
struct Recorded(Pipe, Did);

impl Recorded {
    /// The pipe, for a call of this name.
    fn call(&mut self, name: &'static str) -> Pin<&mut Pipe> {
        self.1.lock().unwrap().push(name);
        Pin::new(&mut self.0)
    }
}

impl AsyncRead for Recorded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        into: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_read(cx, into)
    }
}

impl AsyncWrite for Recorded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.call("write").poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        self.call("flush").poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        self.call("close").poll_close(cx)
    }
}

#[tokio::test]
async fn a_stopping_engine_says_goodbye_and_its_connections_end() {
    let bench = Bench::new();
    let goodbye = |call: &Call, cx: &mut dyn Context| {
        if *call == Call::Stop {
            cx.send(PeerId::new(1), b"goodbye".to_vec()).unwrap();
            cx.set_timer(TimerId::new(1), Instant::ZERO);
            cx.storage().put(b"left", b"staged").unwrap();
        }
    };
    let mut calls = bench.script(vec![], goodbye).await;
    let (ours, mut theirs) = Pipe::pair(64);
    let did = Did::default();
    let ours = Recorded(ours, did.clone());
    let link = tokio::spawn(bench.runner.connect(channel(1)).run(ours));
    calls.recv().await.unwrap();
    // Another takes its place, and hears of none of it.
    let mut next = bench.script(vec![], |_, _| {}).await;
    assert_eq!(calls.recv().await, Some(Call::Stop));
    assert_eq!(calls.recv().await, None);
    let mut got = Vec::new();
    theirs.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"goodbye");
    link.await.unwrap();
    assert_eq!(*did.lock().unwrap(), ["write", "flush", "close"]);
    bench.clock.until_waited_for(LOOK).await;
    assert!(next.is_empty());
    let left = bench.runner.look(|_, store| store.get(b"left").unwrap());
    assert_eq!(left.await, Some(None));
    let Bench { runner, .. } = bench;
    runner.stop().await;
    assert_eq!(next.recv().await, Some(Call::Stop));
}

#[tokio::test]
async fn a_peer_that_does_not_read_delays_a_stop_for_a_second_at_most() {
    let bench = Bench::new();
    let mut calls = bench
        .script(vec![], |call, cx| {
            if *call == Call::Stop {
                cx.send(PeerId::new(1), vec![0; 1000]).unwrap();
            }
        })
        .await;
    let (_theirs, link) = bench.connect(64);
    calls.recv().await.unwrap();
    let Bench { runner, clock, .. } = bench;
    runner.stop().await;
    clock.until_waited_for(CLOSE_FLUSH).await;
    clock.advance(CLOSE_FLUSH);
    link.await.unwrap();
}

#[tokio::test]
async fn an_engine_that_is_refused_leaves_the_one_before_running() {
    let device = Device::new(1);
    device.open(&[1], Tier::Write).await;
    let keys = vec![key(2, Tier::Write), key(2, Tier::Read)];
    let config = EngineConfig::new(DeviceSeed::from_bytes([1; 32]), keys);
    let refused = device.runner.open(config, vec![]).await.unwrap_err();
    let twice = ConfigError::DuplicateFolder(id(2));
    assert_eq!(refused, OpenError::Config(twice));
    assert_eq!(
        refused.to_string(),
        "two keys for one folder",
        "and not which"
    );
    assert!(device.state(1).await.is_some());
}

#[tokio::test]
async fn a_connection_ends_at_once_where_there_is_no_engine() {
    let bench = Bench::new();
    let (mut theirs, link) = bench.connect(64);
    link.await.unwrap();
    assert_eq!(theirs.read(&mut [0; 8]).await.unwrap(), 0);
}

#[tokio::test]
async fn a_connection_made_after_an_open_is_the_new_engines() {
    let bench = Bench::new();
    for n in 1..=2_000 {
        let (calls, mut called) = mpsc::unbounded_channel();
        let act = Box::new(|_: &Call, _: &mut dyn Context| {});
        bench
            .runner
            .run(move || Some(Script { act, calls }), vec![]);
        let (_theirs, _link) = bench.connect(64);
        assert_eq!(called.recv().await, Some(Call::Start));
        assert_eq!(called.recv().await, Some(Call::Connected(PeerId::new(n))));
    }
}

#[tokio::test]
async fn a_connection_that_is_dropped_ends_at_the_next_handler() {
    let bench = Bench::new();
    let mut calls = bench.script(vec![], |_, _| {}).await;
    let (_theirs, link) = bench.connect(64);
    let peer = PeerId::new(1);
    assert_eq!(calls.recv().await, Some(Call::Connected(peer)));
    link.abort();
    assert!(link.await.is_err());
    let (_theirs, _link) = bench.connect(64);
    assert_eq!(calls.recv().await, Some(Call::Connected(PeerId::new(2))));
    assert_eq!(calls.recv().await, Some(Call::Disconnected(peer)));
}

/// Says that it is dropped, and is gone only when let go.
struct Lingers(threads::Sender<()>, threads::Receiver<()>);

impl Drop for Lingers {
    fn drop(&mut self) {
        let _ = self.0.send(());
        let _ = self.1.recv();
    }
}

#[tokio::test]
async fn an_engine_that_panics_is_told_of_once_its_thread_has_let_all_go() {
    let mut bench = Bench::new();
    let (tell, dropped) = threads::channel();
    let (go, wait) = threads::channel();
    let lingers = Mutex::new(Lingers(tell, wait));
    let parts = Parts {
        // The thread has it beside the store.
        log: Box::new(move |_| drop(lingers.lock())),
        ..Device::parts()
    };
    let store = licketysync_sim::SimStorage::new();
    bench.runner = Runner::start(parts, Box::new(store)).unwrap();
    let _calls = bench
        .script(vec![], |call, _| assert!(*call == Call::Start, "a bug"))
        .await;
    let (_theirs, _link) = bench.connect(64);
    told(&dropped).await;
    let mut failed = std::pin::pin!(bench.runner.failed());
    assert!(
        futures::poll!(&mut failed).is_pending(),
        "it holds the store"
    );
    go.send(()).unwrap();
    failed.await;
    assert_eq!(bench.runner.look(|_, _| ()).await, None);
}

#[derive(Debug, PartialEq)]
enum Told {
    Asked(Ticket),
    Waits,
    Gone,
}

/// Files that answer when they are let.
struct Slow {
    asked: VecDeque<Ticket>,
    let_go: Option<threads::Receiver<()>>,
    /// Told of requests, when the thread waits, and when it is done with these
    /// files.
    tell: Option<threads::Sender<Told>>,
}

impl Slow {
    fn tell(&self, what: Told) {
        if let Some(tell) = &self.tell {
            let _ = tell.send(what);
        }
    }
}

impl Disk for Slow {
    fn ask(&mut self, ticket: Ticket, _: Request) {
        self.asked.push_back(ticket);
        self.tell(Told::Asked(ticket));
    }
}

impl Files for Slow {
    fn poll(&mut self) -> Option<DiskEvent> {
        let ticket = self.asked.pop_front()?;
        if let Some(let_go) = &self.let_go {
            self.tell(Told::Waits);
            let _ = let_go.recv();
        }
        Some(answer(ticket, Outcome::Seen(Seen::Absent)))
    }

    fn scan(&mut self, _: &Area) -> Result<Scan, ResolveError> {
        self.asked.push_back(Ticket(100));
        Err(ResolveError::NotFound)
    }

    nothing_to_watch!();

    fn doubts(&self) -> Option<Vec<Area>> {
        Some(Vec::new())
    }
}

impl Drop for Slow {
    fn drop(&mut self) {
        self.tell(Told::Gone);
    }
}

fn answer(ticket: Ticket, outcome: Outcome) -> DiskEvent {
    DiskEvent::Answer { ticket, outcome }
}

fn slow(n: u8, let_go: Option<threads::Receiver<()>>) -> Folder {
    slow_with(n, let_go, None)
}

fn slow_with(
    n: u8,
    let_go: Option<threads::Receiver<()>>,
    tell: Option<threads::Sender<Told>>,
) -> Folder {
    Folder {
        id: FolderId([n; 32]),
        path: format!("/nowhere/{n}").into(),
        files: Box::new(Slow {
            asked: VecDeque::new(),
            let_go,
            tell,
        }),
    }
}

/// Asks folder `n` for a look, with `n` as the ticket.
fn look_at(cx: &mut dyn Context, n: u8) {
    look_with(cx, n, Ticket(n.into()));
}

fn look_with(cx: &mut dyn Context, n: u8, ticket: Ticket) {
    let request = Request {
        folder: FolderId([n; 32]),
        action: Action::Look { path: "a".into() },
    };
    cx.disk().ask(ticket, request);
}

#[tokio::test]
async fn a_disk_that_hangs_holds_up_its_own_folder_alone() {
    let bench = Bench::new();
    let (go, wait) = threads::channel();
    let mut calls = bench
        .script(vec![slow(1, Some(wait)), slow(2, None)], |call, cx| {
            if *call == Call::Start {
                look_at(cx, 1);
                look_at(cx, 2);
                // One there is no disk for is answered too.
                look_at(cx, 3);
            }
        })
        .await;
    let absent = |n| Call::Disk(answer(Ticket(n), Outcome::Seen(Seen::Absent)));
    let none = Call::Disk(answer(Ticket(3), Outcome::Later(Delay::Gone)));
    let mut two = [calls.recv().await.unwrap(), calls.recv().await.unwrap()];
    if two[0] != none {
        two.reverse();
    }
    assert_eq!(two, [none, absent(2)]);
    go.send(()).unwrap();
    assert_eq!(calls.recv().await, Some(absent(1)));
    bench.runner.scan(FolderId([2; 32]), Area::WHOLE);
    assert_eq!(calls.recv().await, Some(absent(100)));
}

#[tokio::test]
async fn a_directory_opens_again_once_the_last_thread_has_let_it_go() {
    let bench = Bench::new();
    let (go, wait) = threads::channel();
    let (tell, told) = threads::channel();
    let (first, old) = (Ticket(51), Ticket(52));
    let mut calls = bench
        .script(
            vec![slow_with(1, Some(wait), Some(tell)), slow(2, None)],
            move |call, cx| {
                if *call == Call::Start {
                    look_with(cx, 1, old);
                    look_with(cx, 2, first);
                }
            },
        )
        .await;
    let absent = |ticket| Call::Disk(answer(ticket, Outcome::Seen(Seen::Absent)));
    assert_eq!(calls.recv().await, Some(absent(first)));
    assert_eq!(told.recv().unwrap(), Told::Asked(old));
    assert_eq!(told.recv().unwrap(), Told::Waits);
    // One without it in between: it is still waited for.
    drop(bench.script(vec![], |_, _| {}).await);
    let mut second = bench
        .script(vec![slow(1, None), slow(2, None)], |call, cx| {
            if *call == Call::Start {
                look_at(cx, 1);
                look_at(cx, 2);
            }
        })
        .await;
    assert_eq!(second.recv().await, Some(absent(Ticket(2))), "it goes on");
    assert!(told.try_recv().is_err(), "the first still has it");
    go.send(()).unwrap();
    // The first disk's answer was in the queue before this one, and was for an
    // engine that is gone.
    assert_eq!(second.recv().await, Some(absent(Ticket(1))));
    assert_eq!(told.try_recv(), Ok(Told::Gone), "the first was done before");
}

#[tokio::test]
async fn a_stop_leaves_a_disk_that_hangs_behind() {
    let bench = Bench::new();
    let (_go, wait) = threads::channel();
    let (tell, told) = threads::channel();
    let _calls = bench
        .script(vec![slow_with(1, Some(wait), Some(tell))], |call, cx| {
            if *call == Call::Start {
                look_at(cx, 1);
            }
        })
        .await;
    assert_eq!(told.recv().unwrap(), Told::Asked(Ticket(1)));
    assert_eq!(told.recv().unwrap(), Told::Waits);
    let Bench { runner, clock, .. } = bench;
    let stop = tokio::spawn(runner.stop());
    clock.until_waited_for(STOPPING).await;
    clock.advance(STOPPING);
    stop.await.unwrap();
}

/// Files whose scans last until they are let.
struct Scans {
    began: threads::Sender<Area>,
    let_go: threads::Receiver<()>,
    asked: VecDeque<Ticket>,
}

impl Disk for Scans {
    fn ask(&mut self, ticket: Ticket, _: Request) {
        self.asked.push_back(ticket);
    }
}

impl Files for Scans {
    fn poll(&mut self) -> Option<DiskEvent> {
        let ticket = self.asked.pop_front()?;
        Some(answer(ticket, Outcome::Seen(Seen::Absent)))
    }

    fn scan(&mut self, area: &Area) -> Result<Scan, ResolveError> {
        let _ = self.began.send(area.clone());
        let _ = self.let_go.recv();
        Err(ResolveError::NotFound)
    }

    nothing_to_watch!();

    fn doubts(&self) -> Option<Vec<Area>> {
        Some(Vec::new())
    }
}

/// Folder 1 on such files; what is scanned, and what lets a scan end.
fn scans() -> (Folder, threads::Receiver<Area>, threads::Sender<()>) {
    let (began, begins) = threads::channel();
    let (go, let_go) = threads::channel();
    let asked = VecDeque::new();
    let mut folder = slow(1, None);
    folder.files = Box::new(Scans {
        began,
        let_go,
        asked,
    });
    (folder, begins, go)
}

fn listing(n: usize) -> Area {
    Area::listing(Some(
        NamePolicy::native().index_path(&n.to_string()).unwrap(),
    ))
}

#[tokio::test]
async fn requests_are_answered_between_two_scans() {
    let bench = Bench::new();
    let (folder, begins, go) = scans();
    let mut calls = bench
        .script(vec![folder], |call, cx| {
            if *call == Call::Resumed {
                look_at(cx, 1);
            }
        })
        .await;
    for n in 0..3 {
        bench.runner.scan(FolderId([1; 32]), listing(n));
    }
    assert_eq!(begins.recv().unwrap(), listing(0));
    bench.settled().await;
    bench.clock.until_waited_for(LOOK).await;
    bench.clock.suspend(LOOK);
    assert_eq!(calls.recv().await, Some(Call::Resumed));
    bench.settled().await;
    go.send(()).unwrap();
    // The second scan, which may be the one after sleep, does not end before the
    // answer is there.
    begins.recv().unwrap();
    let absent = Call::Disk(answer(Ticket(1), Outcome::Seen(Seen::Absent)));
    assert_eq!(calls.recv().await, Some(absent));
}

#[tokio::test]
async fn scans_that_wait_are_done_once_each_and_not_after_a_stop() {
    let bench = Bench::new();
    let (folder, begins, go) = scans();
    let _calls = bench.script(vec![folder], |_, _| {}).await;
    let scan = |area| bench.runner.scan(FolderId([1; 32]), area);
    scan(listing(0));
    assert_eq!(begins.recv().unwrap(), listing(0));
    for area in [listing(1), listing(0), listing(1), listing(2)] {
        scan(area);
    }
    bench.settled().await;
    for n in [1, 0, 2] {
        go.send(()).unwrap();
        assert_eq!(begins.recv().unwrap(), listing(n));
    }
    // The whole folder has the rest in it.
    for area in [listing(1), Area::WHOLE, listing(2)] {
        scan(area);
    }
    bench.settled().await;
    go.send(()).unwrap();
    assert_eq!(begins.recv().unwrap(), Area::WHOLE);
    scan(listing(3));
    bench.settled().await;
    go.send(()).unwrap();
    assert_eq!(
        begins.recv().unwrap(),
        listing(3),
        "and nothing of the rest"
    );
    // More than are kept apart.
    for n in 0..=disks::MAX_AREAS {
        scan(listing(n));
    }
    bench.settled().await;
    go.send(()).unwrap();
    assert_eq!(begins.recv().unwrap(), Area::WHOLE);
    scan(listing(1));
    let mut next = bench.script(vec![], |_, _| {}).await;
    go.send(()).unwrap();
    assert!(begins.recv().is_err(), "stopped");
    assert!(next.try_recv().is_err());
}

/// Files that answer one request and have a bug in the next.
#[derive(Default)]
struct Bug {
    asked: VecDeque<Ticket>,
    answered: bool,
}

impl Disk for Bug {
    fn ask(&mut self, ticket: Ticket, _: Request) {
        self.asked.push_back(ticket);
    }
}

impl Files for Bug {
    fn poll(&mut self) -> Option<DiskEvent> {
        let ticket = self.asked.pop_front()?;
        assert!(!self.answered, "a bug");
        self.answered = true;
        Some(answer(ticket, Outcome::Seen(Seen::Absent)))
    }

    fn scan(&mut self, _: &Area) -> Result<Scan, ResolveError> {
        Err(ResolveError::NotFound)
    }

    nothing_to_watch!();

    fn doubts(&self) -> Option<Vec<Area>> {
        Some(Vec::new())
    }
}

#[tokio::test]
async fn a_disk_whose_thread_panics_is_gone_and_answers_each_request_once() {
    let bench = Bench::new();
    let mut folder = slow(1, None);
    folder.files = Box::<Bug>::default();
    let absent = |n| answer(Ticket(n), Outcome::Seen(Seen::Absent));
    let later = |n| answer(Ticket(n), Outcome::Later(Delay::Gone));
    let mut calls = bench
        .script(vec![folder, slow(2, None)], move |call, cx| {
            // One request at a time, on the folder with the bug and then on the other.
            match call {
                Call::Start => look_with(cx, 1, Ticket(1)),
                Call::Disk(event) if *event == absent(1) => look_with(cx, 1, Ticket(2)),
                Call::Disk(event) if *event == later(2) => look_with(cx, 1, Ticket(3)),
                Call::Disk(event) if *event == later(3) => look_with(cx, 2, Ticket(4)),
                _ => {}
            }
        })
        .await;
    let gone = DiskEvent::Folder {
        folder: FolderId([1; 32]),
        trouble: Some(Trouble::Gone),
        tag: None,
    };
    for event in [absent(1), gone, later(2), later(3), absent(4)] {
        assert_eq!(calls.recv().await, Some(Call::Disk(event)));
    }
    let said = "a folder stopped syncing: its disk's thread failed";
    assert_eq!(*bench.log.lock().unwrap(), [said]);
}

/// The system's time, four times as fast: the engine looks at a file that is
/// still being written again after five seconds.
struct Fast;

const FASTER: u32 = 4;

impl Clock for Fast {
    fn wall(&self) -> u64 {
        SystemClock.wall()
    }
    fn total(&self) -> Duration {
        SystemClock.total() * FASTER
    }
    fn awake(&self) -> Duration {
        // The two clocks are never read at one time.
        self.total()
    }
    fn wait(&self, time: Duration) -> Wait<'_> {
        SystemClock.wait(time / FASTER)
    }
}

/// A whole device: a directory of the test's and a store on the disk.
struct Device {
    seed: u8,
    root: TestDir,
    state: TestDir,
    runner: Runner,
    _watch: Watch,
}

fn key(folder: u8, tier: Tier) -> FolderKey {
    let secret = WriteSecret::from_bytes([folder; 32]);
    let key = FolderKey::from(WriteKey::from_secret(Suite::FOLDER, secret).unwrap());
    key.lowered(tier).unwrap()
}

fn id(folder: u8) -> FolderId {
    key(folder, Tier::Write).folder_id()
}

impl Device {
    fn new(seed: u8) -> Self {
        let (root, state) = (TestDir::new(), TestDir::new());
        for folder in 1..=2 {
            let path = root.0.join(folder.to_string());
            std::fs::create_dir(&path).unwrap();
            FolderDisk::mark(&marker(folder), &path, NamePolicy::native()).unwrap();
        }
        let runner = Self::start(&state.0);
        Self {
            seed,
            root,
            state,
            runner,
            _watch: Watch::new(),
        }
    }

    fn parts() -> Parts {
        Parts {
            clock: Arc::new(Fast),
            random: Arc::new(SystemRandom),
            boot: this_boot(),
            log: Box::new(|line| panic!("{line}")),
        }
    }

    fn start(state: &Path) -> Runner {
        let store = SqliteStorage::open(&state.join("engine.db")).unwrap();
        Runner::start(Self::parts(), Box::new(store)).unwrap()
    }

    async fn open(&self, folders: &[u8], tier: Tier) {
        let keys = folders.iter().map(|folder| key(*folder, tier)).collect();
        let config = EngineConfig::new(DeviceSeed::from_bytes([self.seed; 32]), keys);
        let on_disk =
            |n: &u8| Folder::on_disk(id(*n), [7; 16], [*n; 16], self.path(&n.to_string()));
        let opened = self
            .runner
            .open(config, folders.iter().map(on_disk).collect());
        opened.await.unwrap();
        // Until it runs: a peer that is connected sooner hangs up when a busy
        // disk holds the start up for longer than `HELLO_TIMEOUT` of `Fast`, and
        // no test connects again.
        self.runner.look(|_, _| ()).await.unwrap();
    }

    fn path(&self, file: &str) -> PathBuf {
        self.root.0.join(file)
    }

    /// Until a file holds this.
    async fn holds(&self, file: &str, content: &str) {
        until(async || std::fs::read_to_string(self.path(file)).is_ok_and(|now| now == content))
            .await;
    }

    async fn state(&self, folder: u8) -> Option<FolderState> {
        let state = move |engine: &Engine, _: &dyn Storage| engine.folder(&id(folder));
        self.runner
            .look(state)
            .await
            .flatten()
            .map(|view| view.state)
    }
}

fn marker(folder: u8) -> Marker {
    Marker::new(id(folder), [7; 16], [folder; 16])
}

/// Looks again and again; the test's own time limit ends it.
async fn until(mut done: impl AsyncFnMut() -> bool) {
    let long = async {
        while !done().await {
            SystemClock.wait(millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(120), long)
        .await
        .unwrap();
}

/// Connects two devices; the ends of the connection.
fn join(a: &Device, b: &Device) -> [tokio::task::JoinHandle<()>; 2] {
    let (one, two) = Pipe::pair(1 << 16);
    [
        tokio::spawn(a.runner.connect(channel(b.seed)).run(one)),
        tokio::spawn(b.runner.connect(channel(a.seed)).run(two)),
    ]
}

/// Does `work` with the two devices connected, and again if the connection ends, as the
/// service would: on a busy computer the fast clock passes a time limit now and then.
async fn joined(
    a: &Device,
    b: &Device,
    work: impl Future<Output = ()>,
) -> [tokio::task::JoinHandle<()>; 2] {
    let mut work = std::pin::pin!(work);
    loop {
        let ends = join(a, b);
        tokio::select! {
            () = &mut work => return ends,
            () = until(async || ends.iter().all(tokio::task::JoinHandle::is_finished)) => {}
        }
        for end in ends {
            end.await.unwrap();
        }
    }
}

#[tokio::test]
async fn two_devices_sync_their_directories_and_go_on_after_a_restart() {
    let (a, mut b) = (Device::new(1), Device::new(2));
    std::fs::write(a.path("1/one.txt"), "one").unwrap();
    a.open(&[1], Tier::Write).await;
    b.open(&[1], Tier::Write).await;
    let ends = joined(&a, &b, async {
        b.holds("1/one.txt", "one").await;

        // Changed while it runs, and found by a scan.
        std::fs::write(b.path("1/two.txt"), "two").unwrap();
        b.runner.scan(id(1), Area::WHOLE);
        a.holds("1/two.txt", "two").await;
    })
    .await;
    // Stopped in order: the other hears of it, and the store can be opened again.
    let Device { runner, .. } = b;
    runner.stop().await;
    for end in ends {
        end.await.unwrap();
    }
    std::fs::write(b.root.0.join("1/one.txt"), "changed").unwrap();
    b.runner = Device::start(&b.state.0);
    b.open(&[1], Tier::Write).await;
    joined(&a, &b, async {
        a.holds("1/one.txt", "changed").await;
        until(async || {
            let up_to_date = Some(FolderState::UpToDate);
            a.state(1).await == up_to_date && b.state(1).await == up_to_date
        })
        .await;
    })
    .await;
    for device in [&a, &b] {
        let bugs = |engine: &Engine, _: &dyn Storage| engine.counters().internal_errors;
        assert_eq!(device.runner.look(bugs).await, Some(0));
        let bad = |engine: &Engine, _: &dyn Storage| {
            let issues = engine.issues().list();
            issues
                .iter()
                .map(|issue| issue.kind)
                .any(|kind| matches!(kind, IssueKind::PeerFault(_)))
        };
        assert_eq!(device.runner.look(bad).await, Some(false));
    }
}

#[tokio::test]
async fn a_folder_opened_while_the_engine_runs_syncs_beside_the_first() {
    let (a, b) = (Device::new(1), Device::new(2));
    std::fs::write(a.path("1/one.txt"), "one").unwrap();
    std::fs::write(a.path("2/new.txt"), "new").unwrap();
    a.open(&[1, 2], Tier::Write).await;
    b.open(&[1], Tier::Write).await;
    let ends = joined(&a, &b, b.holds("1/one.txt", "one")).await;
    assert!(!b.path("2/new.txt").exists());
    b.open(&[1, 2], Tier::Read).await;
    for end in ends {
        end.await.unwrap();
    }
    joined(&a, &b, async {
        b.holds("2/new.txt", "new").await;
        std::fs::write(a.path("1/one.txt"), "one more").unwrap();
        a.runner.scan(id(1), Area::WHOLE);
        b.holds("1/one.txt", "one more").await;
    })
    .await;
}

#[tokio::test]
async fn two_connections_between_the_same_devices_do_no_harm() {
    let (a, b) = (Device::new(1), Device::new(2));
    a.open(&[1], Tier::Write).await;
    b.open(&[1], Tier::Write).await;
    let (one, cut) = Pipe::pair(1 << 16);
    let first = tokio::spawn(a.runner.connect(channel(2)).run(one));
    let (two, end) = Pipe::pair(1 << 16);
    let other = tokio::spawn(b.runner.connect(channel(1)).run(two));
    let between = tokio::spawn(async move {
        let ((from_a, to_a), (from_b, to_b)) = (cut.split(), end.split());
        futures::future::join(
            futures::io::copy(from_a, &mut { to_b }),
            futures::io::copy(from_b, &mut { to_a }),
        )
        .await
    });
    std::fs::write(a.path("1/one.txt"), "one").unwrap();
    a.runner.scan(id(1), Area::WHOLE);
    let ends = joined(&a, &b, b.holds("1/one.txt", "one")).await;
    // The other goes on when one ends.
    between.abort();
    first.await.unwrap();
    other.await.unwrap();
    std::fs::write(b.path("1/two.txt"), "two").unwrap();
    b.runner.scan(id(1), Area::WHOLE);
    a.holds("1/two.txt", "two").await;
    assert!(ends.iter().all(|end| !end.is_finished()));
}
