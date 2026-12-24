// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The DNS messages of the mDNS carrier (`protocol.md` 3.7, "mDNS carrier";
//! RFC 1035, 6762 and 6763): a decoder of bounded cost, which reads what LAN
//! discovery uses and skips the rest (TM-3, TM-22), and an encoder.

use std::net::{Ipv4Addr, Ipv6Addr};

/// The service type's name.
const SERVICE: &[u8] = b"\x0c_licketysync\x04_udp\x05local\0";
/// The domain a host's name is in.
const LOCAL: &[u8] = b"\x05local\0";

/// The entries of a message's four sections together.
pub(super) const MAX_ENTRIES: usize = 64;
/// The bytes of a name, its lengths and its end included.
const MAX_NAME: usize = 255;
/// The compression pointers followed for one name, and for one message.
const MAX_NAME_POINTERS: usize = 16;
const MAX_POINTERS: usize = 256;
/// The bytes of all names of one message, written out: a pointer of two bytes
/// can stand for a whole name.
const MAX_NAMES: usize = 4_096;

pub(super) const A: u16 = 1;
pub(super) const PTR: u16 = 12;
pub(super) const TXT: u16 = 16;
pub(super) const AAAA: u16 = 28;
pub(super) const SRV: u16 = 33;
/// The question for records of every type, and for those of every class.
pub(super) const ANY: u16 = 255;
/// The class of the Internet.
const IN: u16 = 1;
/// The top bit of a class: in a record "flush the cache", in a question "answer
/// by unicast".
const TOP_BIT: u16 = 0x8000;
/// The two top bits, which mark a pointer to a name written before.
const POINTER: u16 = 0xc000;
/// The flags of a response: QR and AA.
const RESPONSE: u16 = 0x8400;

/// Bytes that are no DNS message, or one past the bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Malformed;

/// A domain name: its labels, each after its length, in lower case, since names
/// are compared so, and the empty label that ends it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Name(Vec<u8>);

impl Name {
    /// The name of the service type.
    pub(super) fn service() -> Self {
        Self(SERVICE.to_vec())
    }

    /// The service instance `label`, at most 63 bytes in lower case.
    pub(super) fn instance(label: &[u8]) -> Self {
        Self::beneath(label, SERVICE)
    }

    /// The host `label`, at most 63 bytes in lower case.
    pub(super) fn host(label: &[u8]) -> Self {
        Self::beneath(label, LOCAL)
    }

    fn beneath(label: &[u8], parent: &[u8]) -> Self {
        let len = u8::try_from(label.len()).unwrap_or(u8::MAX);
        Self([&[len], label, parent].concat())
    }

    /// Whether this is an instance of the service type.
    pub(super) fn is_instance(&self) -> bool {
        let label = self.0.first().map_or(0, |len| usize::from(*len));
        label > 0 && self.0.get(label.saturating_add(1)..) == Some(SERVICE)
    }
}

/// What a record says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Data<'a> {
    /// The name of an instance.
    Ptr(Name),
    /// The port and the host of an instance.
    Srv { port: u16, host: Name },
    /// The strings of an instance, each after its length.
    Txt(&'a [u8]),
    /// An IPv4 address of a host.
    A(Ipv4Addr),
    /// An IPv6 address of a host.
    Aaaa(Ipv6Addr),
    /// Of another type or class: skipped.
    Other,
}

impl Data<'_> {
    /// The record's type; [`ANY`] for one skipped.
    pub(super) fn kind(&self) -> u16 {
        match self {
            Self::Ptr(_) => PTR,
            Self::Srv { .. } => SRV,
            Self::Txt(_) => TXT,
            Self::A(_) => A,
            Self::Aaaa(_) => AAAA,
            Self::Other => ANY,
        }
    }
}

/// A resource record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Record<'a> {
    pub(super) name: Name,
    /// The seconds it may be kept; 0 takes it back.
    pub(super) ttl: u32,
    pub(super) data: Data<'a>,
}

/// A question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Question {
    pub(super) name: Name,
    pub(super) kind: u16,
}

/// The start of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Header {
    /// Whether it is a response, not a query.
    pub(super) response: bool,
    /// The entries of each section.
    counts: [u16; 4],
}

impl Header {
    /// The header of `message`, or `None` where there is none, for an opcode or
    /// a response code other than 0 and for more than [`MAX_ENTRIES`] entries.
    pub(super) fn decode(message: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(message);
        let _id = reader.u16().ok()?;
        let flags = reader.u16().ok()?;
        let mut counts = [0; 4];
        for count in &mut counts {
            *count = reader.u16().ok()?;
        }
        let entries: usize = counts.iter().map(|count| usize::from(*count)).sum();
        // The opcode and the response code.
        let plain = flags & 0x780f == 0;
        (plain && entries <= MAX_ENTRIES).then_some(Self {
            response: flags & 0x8000 != 0,
            counts,
        })
    }
}

/// A decoded message. Its Authority section is read over: nothing here uses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Message<'a> {
    pub(super) questions: Vec<Question>,
    pub(super) answers: Vec<Record<'a>>,
    pub(super) additional: Vec<Record<'a>>,
}

impl<'a> Message<'a> {
    /// The message `bytes` hold after `header`, theirs.
    pub(super) fn decode(header: &Header, bytes: &'a [u8]) -> Result<Self, Malformed> {
        let mut reader = Reader::new(bytes);
        reader.take(12)?;
        let [questions, answers, authority, additional] = header.counts;
        let questions = (0..questions)
            .filter_map(|_| reader.question().transpose())
            .collect::<Result<_, _>>()?;
        let mut section = |count| {
            (0..count)
                .map(|_| reader.record())
                .collect::<Result<_, _>>()
        };
        let answers = section(answers)?;
        let _skipped: Vec<_> = section(authority)?;
        let additional = section(additional)?;
        if reader.at != bytes.len() {
            return Err(Malformed);
        }
        Ok(Self {
            questions,
            answers,
            additional,
        })
    }

    /// The records of its Answer and Additional sections.
    pub(super) fn records(&self) -> impl Iterator<Item = &Record<'a>> {
        self.answers.iter().chain(&self.additional)
    }
}

/// The strings a TXT record's `data` holds, or `None` when the last is cut
/// short or there are more than `most`.
pub(super) fn strings(data: &[u8], most: usize) -> Option<Vec<&[u8]>> {
    let mut reader = Reader::new(data);
    let mut out = Vec::new();
    while reader.at < data.len() {
        if out.len() == most {
            return None;
        }
        let len = reader.u8().ok()?;
        out.push(reader.take(usize::from(len)).ok()?);
    }
    Some(out)
}

/// `strings`, each at most 255 bytes, as a TXT record's data.
pub(super) fn txt_data(strings: &[Vec<u8>]) -> Vec<u8> {
    let with_length = |s: &Vec<u8>| [&[u8::try_from(s.len()).unwrap_or(u8::MAX)], &s[..]].concat();
    strings.iter().flat_map(with_length).collect()
}

/// Reads a message from its start.
struct Reader<'a> {
    message: &'a [u8],
    at: usize,
    /// The pointers it may still follow.
    pointers: usize,
    /// The bytes of names it may still read.
    names: usize,
}

impl<'a> Reader<'a> {
    fn new(message: &'a [u8]) -> Self {
        Self {
            message,
            at: 0,
            pointers: MAX_POINTERS,
            names: MAX_NAMES,
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Malformed> {
        let end = self.at.checked_add(len).ok_or(Malformed)?;
        let taken = self.message.get(self.at..end).ok_or(Malformed)?;
        self.at = end;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        self.take(N)?.try_into().map_err(|_| Malformed)
    }

    fn u8(&mut self) -> Result<u8, Malformed> {
        self.array().map(u8::from_be_bytes)
    }

    fn u16(&mut self) -> Result<u16, Malformed> {
        self.array().map(u16::from_be_bytes)
    }

    /// The name here. Each pointer leads to before the labels it follows, so
    /// that none leads in a circle.
    fn name(&mut self) -> Result<Name, Malformed> {
        let mut name = Vec::new();
        let mut start = self.at;
        let mut after = None;
        let mut followed = 0_usize;
        loop {
            let len = self.u8()?;
            match len >> 6 {
                0 => {
                    let label = self.take(usize::from(len))?;
                    name.push(len);
                    name.extend(label.iter().map(u8::to_ascii_lowercase));
                    let written = label.len().saturating_add(1);
                    self.names = self.names.checked_sub(written).ok_or(Malformed)?;
                    if name.len() > MAX_NAME {
                        return Err(Malformed);
                    }
                    if len == 0 {
                        break;
                    }
                }
                3 => {
                    let to = usize::from(u16::from_be_bytes([len & 0x3f, self.u8()?]));
                    after.get_or_insert(self.at);
                    followed = followed.saturating_add(1);
                    if to >= start || followed > MAX_NAME_POINTERS {
                        return Err(Malformed);
                    }
                    self.pointers = self.pointers.checked_sub(1).ok_or(Malformed)?;
                    self.at = to;
                    start = to;
                }
                _ => return Err(Malformed),
            }
        }
        self.at = after.unwrap_or(self.at);
        Ok(Name(name))
    }

    /// The question here, or `None` for one of another class.
    fn question(&mut self) -> Result<Option<Question>, Malformed> {
        let name = self.name()?;
        let kind = self.u16()?;
        let class = self.u16()? & !TOP_BIT;
        Ok(matches!(class, IN | ANY).then_some(Question { name, kind }))
    }

    fn record(&mut self) -> Result<Record<'a>, Malformed> {
        let name = self.name()?;
        let kind = self.u16()?;
        let class = self.u16()? & !TOP_BIT;
        let ttl = self.array().map(u32::from_be_bytes)?;
        let len = usize::from(self.u16()?);
        let end = self.at.checked_add(len).ok_or(Malformed)?;
        let data = match kind {
            _ if class != IN => Data::Other,
            PTR => Data::Ptr(self.name()?),
            SRV => {
                let _priority_and_weight: [u8; 4] = self.array()?;
                Data::Srv {
                    port: self.u16()?,
                    host: self.name()?,
                }
            }
            TXT => Data::Txt(self.take(len)?),
            A => Data::A(self.array::<4>()?.into()),
            AAAA => Data::Aaaa(self.array::<16>()?.into()),
            _ => Data::Other,
        };
        if data == Data::Other {
            self.take(len)?;
        }
        if self.at != end {
            return Err(Malformed);
        }
        Ok(Record { name, ttl, data })
    }
}

/// A query for `questions`, which asks for no unicast answer.
pub(super) fn query(questions: &[Question]) -> Vec<u8> {
    let mut writer = Writer::new(0, [questions.len(), 0, 0, 0]);
    for question in questions {
        writer.name(&question.name);
        writer.u16(question.kind);
        writer.u16(IN);
    }
    writer.bytes
}

/// A response of these sections, the cache-flush bit set on every record but
/// the PTR, whose name others share.
pub(super) fn response(answers: &[&Record<'_>], additional: &[&Record<'_>]) -> Vec<u8> {
    let mut writer = Writer::new(RESPONSE, [0, answers.len(), 0, additional.len()]);
    for record in answers.iter().chain(additional) {
        writer.record(record);
    }
    writer.bytes
}

/// Writes a message, each name's end that it already holds as a pointer.
struct Writer {
    bytes: Vec<u8>,
    /// The ends of the names written, and where.
    written: Vec<(Vec<u8>, u16)>,
}

impl Writer {
    fn new(flags: u16, counts: [usize; 4]) -> Self {
        let mut writer = Self {
            bytes: Vec::new(),
            written: Vec::new(),
        };
        writer.u16(0);
        writer.u16(flags);
        for count in counts {
            writer.u16(u16::try_from(count).unwrap_or(u16::MAX));
        }
        writer
    }

    fn u16(&mut self, value: u16) {
        self.bytes.extend(value.to_be_bytes());
    }

    fn name(&mut self, name: &Name) {
        let mut rest = &name.0[..];
        while let Some((len, after)) = rest.split_first()
            && *len > 0
        {
            if let Some((_, at)) = self.written.iter().find(|(end, _)| end == rest) {
                return self.u16(at.saturating_add(POINTER));
            }
            // A pointer has 14 bits; a message here is far shorter.
            if let Ok(at) = u16::try_from(self.bytes.len())
                && at & POINTER == 0
            {
                self.written.push((rest.to_vec(), at));
            }
            let (label, next) = after.split_at(after.len().min(usize::from(*len)));
            self.bytes.push(*len);
            self.bytes.extend(label);
            rest = next;
        }
        self.bytes.push(0);
    }

    fn record(&mut self, record: &Record<'_>) {
        let kind = record.data.kind();
        self.name(&record.name);
        self.u16(kind);
        self.u16(if kind == PTR {
            IN
        } else {
            IN.saturating_add(TOP_BIT)
        });
        self.bytes.extend(record.ttl.to_be_bytes());
        let len_at = self.bytes.len();
        self.u16(0);
        let start = self.bytes.len();
        match &record.data {
            Data::Ptr(name) => self.name(name),
            Data::Srv { port, host } => {
                // Priority and weight.
                self.bytes.extend([0; 4]);
                self.u16(*port);
                self.name(host);
            }
            Data::Txt(strings) => self.bytes.extend(*strings),
            Data::A(ip) => self.bytes.extend(ip.octets()),
            Data::Aaaa(ip) => self.bytes.extend(ip.octets()),
            Data::Other => {}
        }
        let len = self.bytes.len().saturating_sub(start);
        let len = u16::try_from(len).unwrap_or(u16::MAX);
        for (to, byte) in self.bytes.iter_mut().skip(len_at).zip(len.to_be_bytes()) {
            *to = byte;
        }
    }
}

#[cfg(test)]
mod tests;
