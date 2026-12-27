// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The service on fake sockets, interfaces and routes, with tokio's paused
//! time; and its dials between real nodes on loopback, with real TLS. Nothing
//! here sends on a LAN. The real sockets, links and routes send and answer in
//! `tests/lan_namespace.rs`; the modules' own tests only open and judge.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

mod dials;
mod mdns;
mod service;

use core::convert::Infallible;
use std::net::Ipv4Addr;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::Waker;

use core::future::poll_fn;
use futures::future::BoxFuture;
use licketysync_protocol::lan::{BEACON_PORT, Beacon, Broadcast, Transport, Via};

use super::carrier::Received;
use super::links::Seen;
use super::route::{Query, Refused};
use super::*;
use crate::interfaces::Kind;

const MINUTE: Duration = Duration::from_secs(60);
const UNIX: u64 = 1_800_000_000;
/// The broadcast interface of every test, [`OURS`] and its prefix of 24 bits.
const LAN: u32 = 2;
const OURS: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 7);
const THEIRS: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 9);
const EVERYONE: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 255);
/// The identity keys of the service and of a peer with no node: any bytes.
const ME: [u8; 32] = [1; 32];
const PEER: [u8; 32] = [2; 32];

fn folder(n: u8) -> FolderId {
    FolderId([n; 32])
}

fn folders(all: &[u8]) -> BTreeSet<FolderId> {
    all.iter().map(|n| folder(*n)).collect()
}

/// Bytes that differ at every call, the same in every run.
fn random(mut state: u64) -> Random {
    Box::new(move |out| {
        for byte in out {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = state.to_be_bytes()[0];
        }
    })
}

fn interface(index: u32, kind: Kind, ip: Ipv4Addr) -> Interface {
    Interface {
        index,
        up: true,
        kind,
        addresses: vec![Address {
            ip: ip.into(),
            prefix_len: 24,
            temporary: false,
        }],
    }
}

fn lan_at(ip: Ipv4Addr) -> Interface {
    let kind = Kind::Link {
        broadcast: true,
        multicast: false,
    };
    interface(LAN, kind, ip)
}

type Output = ToSwarm<Event, Infallible>;

/// What the socket gives: a datagram and its payload, one dropped, or an error.
type Arrival = io::Result<Option<(Received, Vec<u8>)>>;

/// What the fakes do and what was asked of them.
#[derive(Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches of a fake"
)]
struct World {
    /// The errors the next openings give, `None` for one that works.
    openings: VecDeque<Option<io::ErrorKind>>,
    opened: usize,
    open: usize,
    arriving: VecDeque<Arrival>,
    /// Datagrams that come one by one, each only once the task has given way.
    trickling: usize,
    /// How long it takes to read one datagram.
    reading_takes: Duration,
    given_way: bool,
    received: usize,
    waker: Option<Waker>,
    sending_fails: bool,
    /// An address from which sending fails.
    refused_from: Option<Ipv4Addr>,
    sent: Vec<(u32, Broadcast, Vec<u8>)>,
    /// The addresses whose groups cannot be joined.
    unjoinable: Vec<IpAddr>,
    /// Every call to join; and the groups the open sockets are in.
    joins: Vec<(u32, Vec<IpAddr>)>,
    joined: BTreeMap<u32, Vec<IpAddr>>,
    multicast: Vec<(u32, IpAddr, Vec<u8>)>,
    interfaces: Vec<Interface>,
    listing_fails: bool,
    /// How long the next listing takes, and the next question for the counts.
    listing_takes: Duration,
    asking_takes: Duration,
    listed: usize,
    links_fail: bool,
    links_opened: usize,
    links_open: usize,
    seen: VecDeque<io::Result<Seen>>,
    /// The links' waker, and whether their counts were asked for.
    links_waker: Option<Waker>,
    asked: bool,
    /// Whether the counts asked for never come.
    counts_silent: bool,
    counts: BTreeMap<u32, u32>,
    asleep: Duration,
    /// The answers to the next checks; past them, every route passes.
    routes: VecDeque<Refused>,
    routes_silent: bool,
    checked: Vec<Query>,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<World>>);

impl Fake {
    fn new() -> Self {
        let fake = Self::default();
        fake.world(|w| w.interfaces = vec![lan_at(OURS)]);
        fake
    }

    fn world<T>(&self, look: impl FnOnce(&mut World) -> T) -> T {
        look(&mut self.0.lock().unwrap())
    }

    fn parts(&self) -> Parts {
        Parts {
            carrier: Box::new(self.clone()),
            interfaces: Box::new(self.clone()),
            links: Box::new(self.clone()),
            asleep: Box::new({
                let fake = self.clone();
                move || fake.world(|w| w.asleep)
            }),
            routes: Box::new(self.clone()),
            unix_seconds: Box::new(|| UNIX),
            random: random(7),
        }
    }

    /// The service of [`ME`], stopped.
    fn service(&self) -> Behaviour {
        let ports = Ports::new(4_000, 4_001).unwrap();
        Behaviour::new(ME, ports, Vec::new(), self.parts())
    }

    /// `payload` arrives from `source`, broadcast on the LAN.
    fn arrives(&self, source: Ipv4Addr, payload: Vec<u8>) {
        let received = Received {
            via: Via::Broadcast,
            interface: LAN,
            source: source.into(),
            destination: EVERYONE.into(),
            hop_limit: 255,
            len: payload.len(),
        };
        self.fetches(Ok(Some((received, payload))));
    }

    fn fetches(&self, what: Arrival) {
        self.world(|w| {
            w.arriving.push_back(what);
            if let Some(waker) = w.waker.take() {
                waker.wake();
            }
        });
    }
}

impl Fake {
    /// The links report `what`.
    fn reports(&self, what: io::Result<Seen>) {
        self.world(|w| {
            w.seen.push_back(what);
            if let Some(waker) = w.links_waker.take() {
                waker.wake();
            }
        });
    }
}

struct FakeLinks(Fake);

impl Drop for FakeLinks {
    fn drop(&mut self) {
        self.0.world(|w| w.links_open -= 1);
    }
}

impl OpenLinks for Fake {
    fn open(&mut self) -> io::Result<Box<dyn Links>> {
        self.world(|w| {
            w.links_opened += 1;
            if w.links_fail {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            w.links_open += 1;
            Ok(())
        })?;
        Ok(Box::new(FakeLinks(self.clone())))
    }
}

impl Links for FakeLinks {
    fn ask(&mut self) -> bool {
        self.0.world(|w| w.asked = true);
        true
    }

    fn poll_seen(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Seen>> {
        self.0.world(|w| {
            if let Some(seen) = w.seen.pop_front() {
                return Poll::Ready(seen);
            }
            if w.asked {
                pass(core::mem::take(&mut w.asking_takes));
            }
            if !w.counts_silent && core::mem::take(&mut w.asked) {
                return Poll::Ready(Ok(Seen::Counts(w.counts.clone())));
            }
            w.links_waker = Some(cx.waker().clone());
            Poll::Pending
        })
    }
}

/// Moves the clock on by `time`, without giving way.
fn pass(time: Duration) {
    if !time.is_zero() {
        // Its first poll moves the clock.
        let passing = pin!(tokio::time::advance(time));
        let _ = passing.poll(&mut Context::from_waker(Waker::noop()));
    }
}

struct FakeCarrier(Fake);

impl Drop for FakeCarrier {
    fn drop(&mut self) {
        self.0.world(|w| {
            w.open -= 1;
            w.joined.clear();
            // What waits in a socket goes with it.
            w.arriving.clear();
        });
    }
}

impl OpenCarrier for Fake {
    fn open(&mut self) -> io::Result<Box<dyn Carrier>> {
        let fails = self.world(|w| {
            w.opened += 1;
            w.openings.pop_front().flatten()
        });
        if let Some(kind) = fails {
            return Err(kind.into());
        }
        self.world(|w| w.open += 1);
        Ok(Box::new(FakeCarrier(self.clone())))
    }
}

impl Carrier for FakeCarrier {
    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<Option<Received>>> {
        self.0.world(|w| {
            if w.trickling > 0 {
                w.given_way = !w.given_way;
                if w.given_way {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                w.trickling -= 1;
                w.arriving.push_back(Ok(None));
            }
            let Some(next) = w.arriving.pop_front() else {
                w.waker = Some(cx.waker().clone());
                return Poll::Pending;
            };
            w.received += 1;
            pass(w.reading_takes);
            Poll::Ready(next.map(|datagram| {
                datagram.map(|(received, payload)| {
                    buffer[..payload.len()].copy_from_slice(&payload);
                    received
                })
            }))
        })
    }

    fn send(&mut self, interface: u32, broadcast: &Broadcast, payload: &[u8]) -> io::Result<()> {
        self.0.world(|w| {
            if w.sending_fails || w.refused_from == Some(broadcast.from) {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            w.sent.push((interface, *broadcast, payload.to_vec()));
            Ok(())
        })
    }

    fn join(&mut self, interface: u32, from: &[IpAddr]) -> io::Result<()> {
        self.0.world(|w| {
            w.joins.push((interface, from.to_vec()));
            let can = |ip: &IpAddr| !w.unjoinable.contains(ip);
            let joined: Vec<IpAddr> = from.iter().copied().filter(can).collect();
            let all = joined.len() == from.len();
            w.joined.insert(interface, joined);
            all.then_some(()).ok_or(io::ErrorKind::AddrInUse.into())
        })
    }

    fn multicast(&mut self, interface: u32, from: IpAddr, payload: &[u8]) -> io::Result<()> {
        self.0.world(|w| {
            if !w.joined.get(&interface).is_some_and(|j| j.contains(&from)) {
                return Err(io::Error::from(io::ErrorKind::NotConnected));
            }
            w.multicast.push((interface, from, payload.to_vec()));
            Ok(())
        })
    }
}

impl Interfaces for Fake {
    fn list(&mut self) -> io::Result<Vec<Interface>> {
        self.world(|w| {
            w.listed += 1;
            pass(core::mem::take(&mut w.listing_takes));
            if w.listing_fails {
                return Err(io::ErrorKind::OutOfMemory.into());
            }
            Ok(w.interfaces.clone())
        })
    }
}

impl Routes for Fake {
    fn check(&mut self, query: Query) -> BoxFuture<'static, Result<(), Refused>> {
        let (answer, silent) = self.world(|w| {
            w.checked.push(query);
            let answer = w.routes.pop_front().map_or(Ok(()), Err);
            (answer, w.routes_silent)
        });
        if silent {
            return Box::pin(core::future::pending());
        }
        Box::pin(core::future::ready(answer))
    }
}

/// The beacon a device `identity` that listens on `ports` sends for `named`,
/// its salt drawn from `seed`.
fn beacon(identity: [u8; 32], ports: (u16, u16), named: &[u8], seed: u64) -> Vec<u8> {
    let now = |seconds| Now {
        monotonic: Duration::from_secs(seconds),
        unix_seconds: UNIX,
    };
    let mut random = random(seed);
    let ports = Ports::new(ports.0, ports.1).unwrap();
    let mut theirs = Discovery::new(identity, ports);
    theirs.set_folders(now(0), folders(named), &mut *random);
    let address = LinkAddress::new(THEIRS.into(), 24).unwrap();
    let link = Link {
        addresses: vec![address],
        broadcast: true,
        multicast: false,
    };
    theirs.link_changed(now(0), 1, link, &mut *random);
    let actions = theirs.poll(now(2), &mut *random);
    actions.announce[0].beacon.encode()
}

/// The service's next output.
async fn next(service: &mut Behaviour) -> Output {
    poll_fn(|cx| service.poll(cx)).await
}

/// The service's outputs over the next `time`.
async fn during(service: &mut Behaviour, time: Duration) -> Vec<Output> {
    let mut out = Vec::new();
    let end = Instant::now() + time;
    while let Ok(output) = tokio::time::timeout_at(end, next(service)).await {
        out.push(output);
    }
    out
}

/// The events among `outputs`, in a word or two each.
fn told(outputs: &[Output]) -> Vec<String> {
    let told = outputs.iter().map(|output| match output {
        ToSwarm::GenerateEvent(event) => match event {
            Event::Started => "started".to_owned(),
            Event::Stopped => "stopped".to_owned(),
            Event::Announced { interface } => format!("announced {interface}"),
            Event::Multicast { interface } => format!("multicast {interface}"),
            Event::Heard { source, .. } => format!("heard {source}"),
            Event::Dialing {
                transport, port, ..
            } => format!("dialing {transport:?} {port}"),
            Event::DialFailed { transport, why, .. } => format!("failed {transport:?} {why:?}"),
            Event::Connected { transport, .. } => format!("connected {transport:?}"),
            Event::Prove { .. } => "prove".to_owned(),
            Event::CutOff(cut_off) => format!("cut off {cut_off}"),
            Event::Trouble { what, error } => format!("trouble {what:?} {:?}", error.kind()),
        },
        ToSwarm::Dial { .. } => "dial".to_owned(),
        other => panic!("{other:?}"),
    });
    told.collect()
}
