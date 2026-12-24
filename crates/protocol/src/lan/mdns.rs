// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The mDNS carrier (`protocol.md` 3.7, "mDNS carrier"): on each interface the
//! names a device publishes its beacons under, when it probes, announces,
//! answers, asks and says goodbye; and the beacon a response holds.

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use licketysync_keys::RandomFill;

use super::beacon::Beacon;
use super::dns::{self, Data, Header, Message, Name, Question, Record};
use super::link::{Link, Links, is_v6_link_local};
use super::listen::Dropped;
use super::{below, draw};

/// The port of multicast DNS.
pub const MDNS_PORT: u16 = 5353;
/// The IPv4 group of multicast DNS.
pub const MDNS_GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// The IPv6 group of multicast DNS, on each link.
pub const MDNS_GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
/// The bytes of the longest mDNS packet, its IP and UDP headers included
/// (RFC 6762 section 17).
pub const MAX_MDNS_PACKET: usize = 9_000;

/// The seconds a record may be kept.
const TTL: u32 = 120;
/// The least time between two sendings of a record on an interface, and
/// between the two announcements of a beacon.
const RECORD_SPACING: Duration = Duration::from_secs(1);
/// The probes sent for new names, and the time after each.
const PROBES: u8 = 3;
const PROBE_SPACING: Duration = Duration::from_millis(250);
/// How long a probe conflict delays the probes for the next names.
const CONFLICT_DELAY: Duration = Duration::from_secs(1);
/// The delay of an answer that others may give too, and of the first query.
const SHARED_DELAY: Duration = Duration::from_millis(20);
const SHARED_SPREAD: Duration = Duration::from_millis(100);
/// The time from each query to the next.
const QUERY_GAPS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];
/// The strings of the longest beacon.
const MAX_STRINGS: usize = 5;

/// A DNS message to multicast on one interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Multicast {
    /// The interface.
    pub interface: u32,
    /// The interface's addresses to send from, in this order: an IPv4 one to
    /// [`MDNS_GROUP_V4`], an IPv6 one to [`MDNS_GROUP_V6`], from and to
    /// [`MDNS_PORT`], with IP TTL or hop limit [`HOP_LIMIT`](super::HOP_LIMIT).
    pub from: Vec<IpAddr>,
    /// The message.
    pub payload: Vec<u8>,
}

/// Whether a datagram from `port` to `destination` with a payload of `len`
/// bytes is one of multicast DNS that the listener reads.
pub(super) fn is_multicast(port: u16, destination: IpAddr, len: usize) -> bool {
    let (group, headers) = match destination {
        IpAddr::V4(ip) => (ip == MDNS_GROUP_V4, 28),
        IpAddr::V6(ip) => (ip == MDNS_GROUP_V6, 48),
    };
    group && port == MDNS_PORT && len.saturating_add(headers) <= MAX_MDNS_PACKET
}

/// The beacon the response `message` holds and its dial addresses for
/// `interface`: its A record and two of its AAAA records, those on-link and
/// not link-local.
pub(super) fn beacon(
    message: &Message<'_>,
    links: &Links,
    interface: u32,
) -> Result<(Beacon, Vec<IpAddr>), Dropped> {
    let live = || message.records().filter(|record| record.ttl > 0);
    let mut texts = live().filter_map(|record| match record.data {
        Data::Txt(strings) if record.name.is_instance() => Some((&record.name, strings)),
        _ => None,
    });
    let (instance, text) = texts.next().ok_or(Dropped::NoBeacon)?;
    if texts.next().is_some() {
        return Err(Dropped::Form);
    }
    let strings = dns::strings(text, MAX_STRINGS).ok_or(Dropped::Form)?;
    let beacon = Beacon::from_txt_strings(&strings).map_err(|_| Dropped::Form)?;
    let host = live().find_map(|record| match &record.data {
        Data::Srv { host, .. } if record.name == *instance => Some(host),
        _ => None,
    });
    let addresses = live().filter(|record| Some(&record.name) == host);
    let addresses = addresses.filter_map(|record| match record.data {
        Data::A(ip) => Some(IpAddr::V4(ip)),
        Data::Aaaa(ip) => Some(IpAddr::V6(ip)),
        _ => None,
    });
    let usable = |ip: &IpAddr| links.on_link(interface, *ip) && !is_v6_link_local(*ip);
    let (v4, v6): (Vec<IpAddr>, Vec<IpAddr>) = addresses.filter(usable).partition(IpAddr::is_ipv4);
    let named = v4.into_iter().take(1).chain(v6.into_iter().take(2));
    Ok((beacon, named.collect()))
}

/// The instance and the host published on one interface.
#[derive(Clone, Debug)]
struct Names {
    instance: Name,
    host: Name,
}

impl Names {
    fn draw(rng: &mut RandomFill<'_>) -> Self {
        let mut label = || -> Vec<u8> {
            let mut character = || {
                let drawn = usize::try_from(below(36, rng)).unwrap_or_default();
                (b'a'..=b'z').chain(b'0'..=b'9').nth(drawn)
            };
            (0..16).filter_map(|_| character()).collect()
        };
        Self {
            instance: Name::instance(&label()),
            host: Name::host(&label()),
        }
    }

    /// The records of these names, for a device that takes QUIC on `port`.
    fn records<'a>(
        &self,
        ttl: u32,
        port: u16,
        strings: &'a [u8],
        addresses: &[IpAddr],
    ) -> Vec<Record<'a>> {
        let record = |name: &Name, data| Record {
            name: name.clone(),
            ttl,
            data,
        };
        let host = self.host.clone();
        let mut out = vec![
            record(&Name::service(), Data::Ptr(self.instance.clone())),
            record(&self.instance, Data::Srv { port, host }),
            record(&self.instance, Data::Txt(strings)),
        ];
        out.extend(addresses.iter().map(|ip| {
            let data = match ip {
                IpAddr::V4(ip) => Data::A(*ip),
                IpAddr::V6(ip) => Data::Aaaa(*ip),
            };
            record(&self.host, data)
        }));
        out
    }
}

/// The beacon published.
#[derive(Clone, Debug)]
struct Published {
    /// The data of its TXT record.
    strings: Vec<u8>,
    quic: u16,
    /// When it is announced next, and whether that is the last time.
    announce: Option<(Duration, bool)>,
}

/// What a device says by mDNS on one interface.
#[derive(Clone, Debug)]
struct Publisher {
    /// The addresses it sends from.
    from: Vec<IpAddr>,
    /// The addresses its host has. With none it publishes nothing.
    addresses: Vec<IpAddr>,
    /// The networks the interface is in.
    networks: BTreeSet<(IpAddr, u8)>,
    names: Names,
    /// When it probes next and the probes sent; after the last, when the names
    /// are its own.
    probe: (Duration, u8),
    beacon: Option<Published>,
    /// When an answer is due, and the records asked for, by position.
    answer: Option<(Duration, BTreeSet<usize>)>,
    /// When the records went last.
    sent: Option<Duration>,
    /// When it asks next, and the queries sent.
    query: Option<(Duration, usize)>,
}

impl Publisher {
    fn new(now: Duration, link: &Link, rng: &mut RandomFill<'_>) -> Option<Self> {
        let from = link.mdns_sources();
        if from.is_empty() {
            return None;
        }
        let addresses = link.listed();
        let names = Names::draw(rng);
        let probe = now.saturating_add(draw(PROBE_SPACING, rng));
        Some(Self {
            from,
            probe: (probe, 0),
            addresses,
            networks: link.networks(),
            names,
            beacon: None,
            answer: None,
            sent: None,
            query: Some((shared_delay(now, rng), 0)),
        })
    }

    /// Whether nobody took the names while they were probed.
    fn is_live(&self, now: Duration) -> bool {
        self.probe.1 == PROBES && self.probe.0 <= now
    }

    /// The earliest time the records may go: once the names are its own, and
    /// then spaced.
    fn spaced(&self) -> Duration {
        let spaced = self.sent.map(|sent| sent.saturating_add(RECORD_SPACING));
        self.probe.0.max(spaced.unwrap_or_default())
    }

    fn records(&self) -> Vec<Record<'_>> {
        let Some(beacon) = &self.beacon else {
            return Vec::new();
        };
        self.names
            .records(TTL, beacon.quic, &beacon.strings, &self.addresses)
    }

    /// The response that takes the names back, if they were announced. Its TXT
    /// record is empty, so that it repeats no beacon.
    fn goodbye(&self) -> Option<Vec<u8>> {
        self.sent?;
        let records = self.names.records(0, 0, &[0], &self.addresses);
        Some(dns::response(&records.iter().collect::<Vec<_>>(), &[]))
    }

    /// The device's names are another's: new ones.
    fn conflict(&mut self, now: Duration, rng: &mut RandomFill<'_>) {
        self.names = Names::draw(rng);
        self.probe = (now.saturating_add(CONFLICT_DELAY), 0);
    }

    /// `message` asks: an answer is due if it asks for a record here. One asked
    /// for before the first announcement goes with that.
    fn asked(&mut self, now: Duration, message: &Message<'_>, rng: &mut RandomFill<'_>) {
        let known = |record: &Record<'_>| {
            message.answers.iter().any(|known| {
                known.ttl >= TTL / 2 && known.name == record.name && known.data == record.data
            })
        };
        let asked = |record: &Record<'_>| {
            message.questions.iter().any(|q| {
                q.name == record.name && (q.kind == record.data.kind() || q.kind == dns::ANY)
            })
        };
        let records = self.records();
        let wanted: BTreeSet<usize> = (0..)
            .zip(&records)
            .filter(|(_, record)| asked(record) && !known(record))
            .map(|(position, _)| position)
            .collect();
        if wanted.is_empty() {
            return;
        }
        // The PTR, the one record whose name others share, is the first.
        let due = if wanted.contains(&0) {
            shared_delay(now, rng)
        } else {
            now
        };
        let (at, all) = self.answer.get_or_insert((due, BTreeSet::new()));
        *at = due.min(*at);
        all.extend(wanted);
    }

    /// When it next has a message to send, or to go on without one.
    fn next_wake(&self) -> Option<Duration> {
        let query = self.query.map(|(at, _)| at);
        let publishing = if self.addresses.is_empty() {
            None
        } else if self.probe.1 < PROBES {
            Some(self.probe.0)
        } else {
            let announce = self.beacon.as_ref().and_then(|b| b.announce);
            let answer = self.answer.as_ref().map(|(at, _)| *at);
            let due = announce.map(|(at, _)| at).into_iter().chain(answer).min();
            due.map(|at| at.max(self.spaced()))
        };
        query.into_iter().chain(publishing).min()
    }

    /// The messages due at `now`.
    fn poll(&mut self, now: Duration) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if let Some((at, sent)) = self.query
            && at <= now
        {
            let service = Name::service();
            out.push(dns::query(&[question(&service, dns::PTR)]));
            let gap = QUERY_GAPS.get(sent);
            self.query = gap.map(|gap| (now.saturating_add(*gap), sent.saturating_add(1)));
        }
        if self.addresses.is_empty() {
            return out;
        }
        let (at, sent) = self.probe;
        if sent < PROBES && at <= now {
            let Names { instance, host } = &self.names;
            let questions = [question(instance, dns::ANY), question(host, dns::ANY)];
            out.push(dns::query(&questions));
            self.probe = (now.saturating_add(PROBE_SPACING), sent.saturating_add(1));
        }
        // Not before the last probe's wait is over.
        if self.spaced() <= now {
            out.extend(self.response(now));
        }
        out
    }

    /// The announcement or the answer due at `now`. Either holds every record,
    /// so an announcement answers what was asked.
    fn response(&mut self, now: Duration) -> Option<Vec<u8>> {
        let announce = self.beacon.as_ref().and_then(|b| b.announce);
        let announce = announce.filter(|(at, _)| *at <= now);
        let answer = self.answer.as_ref().filter(|(at, _)| *at <= now);
        if announce.is_none() && answer.is_none() {
            return None;
        }
        let records = self.records();
        let (answers, additional): (Vec<_>, Vec<_>) = (0..).zip(&records).partition(|(i, _)| {
            announce.is_some() || answer.is_some_and(|(_, asked)| asked.contains(i))
        });
        let section = |of: Vec<(usize, _)>| of.into_iter().map(|(_, r)| r).collect::<Vec<_>>();
        let payload = dns::response(&section(answers), &section(additional));
        self.answer = None;
        self.sent = Some(now);
        if let (Some((_, last)), Some(beacon)) = (announce, &mut self.beacon) {
            beacon.announce = (!last).then(|| (now.saturating_add(RECORD_SPACING), true));
        }
        Some(payload)
    }
}

fn question(name: &Name, kind: u16) -> Question {
    Question {
        name: name.clone(),
        kind,
    }
}

/// 20 to 120 ms after `now`.
fn shared_delay(now: Duration, rng: &mut RandomFill<'_>) -> Duration {
    now.saturating_add(SHARED_DELAY)
        .saturating_add(draw(SHARED_SPREAD, rng))
}

/// The mDNS carrier of every beacon interface that has one.
#[derive(Clone, Debug, Default)]
pub(super) struct Publishers {
    publishers: BTreeMap<u32, Publisher>,
    /// The goodbyes to send.
    goodbyes: Vec<Multicast>,
}

impl Publishers {
    /// The service starts, on `links`.
    pub(super) fn start(&mut self, now: Duration, links: &Links, rng: &mut RandomFill<'_>) {
        let new = links.all().filter_map(|(interface, link)| {
            Publisher::new(now, link, rng).map(|publisher| (interface, publisher))
        });
        self.publishers = new.collect();
    }

    /// The service stops: a goodbye on every interface.
    pub(super) fn stop(&mut self) {
        for (interface, publisher) in core::mem::take(&mut self.publishers) {
            let from = publisher.from.clone();
            self.say_goodbye(interface, from, &publisher);
        }
    }

    fn say_goodbye(&mut self, interface: u32, from: Vec<IpAddr>, publisher: &Publisher) {
        if let Some(payload) = publisher.goodbye() {
            self.goodbyes.push(Multicast {
                interface,
                from,
                payload,
            });
        }
    }

    /// `interface` came up as `link`, or its addresses changed to those: new
    /// names, and a goodbye for the old ones if it is still in every network it
    /// was in.
    pub(super) fn link_changed(
        &mut self,
        now: Duration,
        interface: u32,
        link: &Link,
        rng: &mut RandomFill<'_>,
    ) {
        let old = self.publishers.remove(&interface);
        let new = Publisher::new(now, link, rng);
        let stayed = |old: &Publisher, new: &Publisher| {
            !old.networks.is_empty() && old.networks.is_subset(&new.networks)
        };
        match (&old, &new) {
            (Some(old), Some(new)) if stayed(old, new) => {
                self.say_goodbye(interface, new.from.clone(), old);
            }
            // Nor one still to go.
            _ => self.link_down(interface),
        }
        if let Some(new) = new {
            self.publishers.insert(interface, new);
        }
    }

    /// `interface` went down: nothing more on it.
    pub(super) fn link_down(&mut self, interface: u32) {
        self.publishers.remove(&interface);
        self.goodbyes
            .retain(|goodbye| goodbye.interface != interface);
    }

    /// Any network may be another by now: no goodbye still to go is sent.
    pub(super) fn forget_goodbyes(&mut self) {
        self.goodbyes.clear();
    }

    /// The folders or the ports changed: the beacons published are out of date,
    /// and are sent no more.
    pub(super) fn forget_beacons(&mut self) {
        for publisher in self.publishers.values_mut() {
            publisher.beacon = None;
            publisher.answer = None;
        }
    }

    /// `beacon`, made at `now`, is the one to publish on `interface`.
    pub(super) fn publish(&mut self, now: Duration, interface: u32, beacon: &Beacon) {
        if let Some(publisher) = self.publishers.get_mut(&interface) {
            publisher.beacon = Some(Published {
                strings: dns::txt_data(&beacon.txt_strings()),
                quic: beacon.ports().quic(),
                announce: Some((now, false)),
            });
        }
    }

    /// An on-link device sent `message` on `interface`.
    pub(super) fn hear(
        &mut self,
        now: Duration,
        interface: u32,
        header: &Header,
        message: &Message<'_>,
        rng: &mut RandomFill<'_>,
    ) {
        let Some(publisher) = self.publishers.get_mut(&interface) else {
            return;
        };
        if !header.response {
            publisher.asked(now, message, rng);
            return;
        }
        let Names { instance, host } = &publisher.names;
        let ours = |record: &Record<'_>| record.name == *instance || record.name == *host;
        if !publisher.is_live(now) && message.records().any(ours) {
            publisher.conflict(now, rng);
        }
    }

    /// The messages to send at `now`.
    pub(super) fn poll(&mut self, now: Duration) -> Vec<Multicast> {
        let mut out = core::mem::take(&mut self.goodbyes);
        for (interface, publisher) in &mut self.publishers {
            out.extend(publisher.poll(now).into_iter().map(|payload| Multicast {
                interface: *interface,
                from: publisher.from.clone(),
                payload,
            }));
        }
        out
    }

    /// When [`Publishers::poll`] next has something to do.
    pub(super) fn next_wake(&self) -> Option<Duration> {
        if !self.goodbyes.is_empty() {
            return Some(Duration::ZERO);
        }
        let wakes = self.publishers.values().filter_map(Publisher::next_wake);
        wakes.min()
    }
}
