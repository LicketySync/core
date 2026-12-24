// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A small blocking D-Bus client, for the two services the key store and the
//! prompt before a write key need: the Secret Service and polkit. It makes
//! calls, reads their replies and waits for one signal, and nothing else. A
//! crate for this would bring some twenty others and a runtime of its own.
//!
//! Connecting, every read and every write have the connection's deadline. A service is called by
//! the unique name of whoever owned its well-known name when it was looked
//! up, and only that connection's replies count: the bus writes the sender
//! into each message.

use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use rustix::net::sockopt::{Timeout, set_socket_timeout, socket_peercred};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use rustix::process::Uid;
use zeroize::Zeroizing;

#[cfg(test)]
pub(crate) mod tests;
mod wire;

pub(crate) use wire::{Reader, Writer};

/// The bus's own name and interface.
const BUS: &str = "org.freedesktop.DBus";
/// The system bus, never one the environment names: polkit must be the
/// system's.
const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";

/// How often a wait for the person looks whether anybody still waits.
const LOOK: Duration = Duration::from_millis(250);

const CALL: u8 = 1;
const REPLY: u8 = 2;
const ERROR: u8 = 3;
const SIGNAL: u8 = 4;

// The header's fields, by their codes.
const PATH: usize = 1;
const INTERFACE: usize = 2;
const MEMBER: usize = 3;
const ERROR_NAME: usize = 4;
const REPLY_TO: usize = 5;
const TARGET: usize = 6;
const SENDER: usize = 7;
const SIGNATURE: usize = 8;

/// Why a call has no answer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BusError {
    /// No bus is there.
    NoBus,
    /// The connection failed or ended.
    Gone,
    /// The deadline has passed.
    TooLate,
    /// The other end said something D-Bus does not allow, or something else
    /// than was asked for.
    Malformed,
    /// Whoever answers is not who should.
    Stranger,
    /// The service refused, with this error's name.
    Refused(String),
}

impl fmt::Display for BusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no answer from the bus: {self:?}")
    }
}

impl std::error::Error for BusError {}

impl From<io::Error> for BusError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Self::TooLate,
            // Only connecting says these.
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => Self::NoBus,
            _ => Self::Gone,
        }
    }
}

type Result<T> = std::result::Result<T, BusError>;

/// An object of a service.
#[derive(Clone, Copy)]
pub(crate) struct Target<'a> {
    /// A unique name, or the bus's own.
    pub(crate) name: &'a str,
    pub(crate) path: &'a str,
    pub(crate) interface: &'a str,
}

/// A message as it came.
pub(crate) struct Message {
    kind: u8,
    reply_to: Option<u32>,
    /// The header's texts, by their codes.
    fields: [String; 9],
    body: Zeroizing<Vec<u8>>,
}

impl Message {
    /// Reads the body, if it is of this signature.
    pub(crate) fn read<'a, T>(
        &'a self,
        signature: &str,
        read: impl FnOnce(&mut Reader<'a>) -> Result<T>,
    ) -> Result<T> {
        if !self.has(SIGNATURE, signature) {
            return Err(BusError::Malformed);
        }
        read(&mut Reader::new(&self.body))
    }

    fn has(&self, field: usize, text: &str) -> bool {
        self.fields.get(field).is_some_and(|is| is == text)
    }

    fn is_from(&self, target: Target<'_>, member: &str) -> bool {
        self.kind == SIGNAL
            && self.has(SENDER, target.name)
            && self.has(PATH, target.path)
            && self.has(INTERFACE, target.interface)
            && self.has(MEMBER, member)
    }

    /// Reads a header from its fields' length on.
    fn read_fields(&mut self, head: &[u8]) -> Result<()> {
        let mut reader = Reader::new(head);
        // The first twelve bytes were read already.
        for _ in 0..3 {
            reader.u32()?;
        }
        reader.array(8, |r| {
            r.align(8)?;
            let code = usize::from(r.byte()?);
            let kind = r.signature()?;
            let text = match kind {
                "s" | "o" => r.text()?,
                "g" => r.signature()?,
                "u" => {
                    let number = r.u32()?;
                    self.reply_to = self.reply_to.or((code == REPLY_TO).then_some(number));
                    return Ok(());
                }
                _ => return Err(BusError::Malformed),
            };
            // What a later D-Bus adds means nothing here.
            if let Some(field) = self.fields.get_mut(code) {
                text.clone_into(field);
            }
            Ok(())
        })
    }
}

/// A connection to a bus.
pub(crate) struct Bus {
    stream: UnixStream,
    deadline: Instant,
    serial: u32,
}

impl Bus {
    /// Connects to the person's session bus, at `address` as
    /// `$DBUS_SESSION_BUS_ADDRESS` has it. Its other end must be a process of
    /// the same user.
    pub(crate) fn session(address: &str, time: Duration) -> Result<Self> {
        Self::session_of(rustix::process::geteuid(), address, time)
    }

    /// Connects to the system bus.
    pub(crate) fn system(time: Duration) -> Result<Self> {
        let deadline = Instant::now() + time;
        let address = SocketAddrUnix::new(SYSTEM_BUS).map_err(io::Error::from)?;
        Self::start(connect(&address, deadline)?, deadline)
    }

    fn session_of(user: Uid, address: &str, time: Duration) -> Result<Self> {
        let deadline = Instant::now() + time;
        let mut addresses = address.split(';').filter_map(read_address);
        let stream = addresses.find_map(|address| connect(&address, deadline).ok());
        let stream = stream.ok_or(BusError::Gone)?;
        let peer = socket_peercred(&stream).map_err(|_| BusError::Gone)?;
        if peer.uid != user {
            return Err(BusError::Stranger);
        }
        Self::start(stream, deadline)
    }

    /// Signs in on a connection that is open.
    fn start(stream: UnixStream, deadline: Instant) -> Result<Self> {
        let mut bus = Self {
            stream,
            deadline,
            serial: 0,
        };
        // The user's number in decimal, each digit in hexadecimal: 0 is 30, 9
        // is 39.
        let mut hello = "\0AUTH EXTERNAL ".to_owned();
        for digit in rustix::process::geteuid().as_raw().to_string().chars() {
            hello.push('3');
            hello.push(digit);
        }
        hello.push_str("\r\n");
        bus.send(hello.as_bytes())?;
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") {
            let mut byte = [0];
            bus.receive(&mut byte)?;
            line.extend_from_slice(&byte);
            if line.len() > 256 {
                return Err(BusError::Malformed);
            }
        }
        if !line.starts_with(b"OK ") {
            return Err(BusError::Stranger);
        }
        bus.send(b"BEGIN\r\n")?;
        bus.ask_bus("Hello", "", |_| {})?;
        Ok(bus)
    }

    /// Sets the deadline `time` from now.
    pub(crate) fn allow(&mut self, time: Duration) {
        self.deadline = Instant::now() + time;
    }

    fn send(&mut self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            let sent = in_time(self.deadline, |left| {
                self.stream.set_write_timeout(Some(left))?;
                self.stream.write(bytes)
            })?;
            bytes = bytes.get(sent..).unwrap_or_default();
        }
        Ok(())
    }

    fn receive(&mut self, bytes: &mut [u8]) -> Result<()> {
        let mut at = 0;
        while let Some(rest) = bytes.get_mut(at..).filter(|rest| !rest.is_empty()) {
            let got = in_time(self.deadline, |left| {
                self.stream.set_read_timeout(Some(left))?;
                self.stream.read(rest)
            })?;
            if got == 0 {
                return Err(BusError::Gone);
            }
            at += got;
        }
        Ok(())
    }

    /// A message's first byte, waited for only while it is `wanted`.
    fn begin(&mut self, wanted: &dyn Fn() -> bool) -> Result<u8> {
        let mut first = [0];
        loop {
            if !wanted() {
                return Err(BusError::TooLate);
            }
            let got = in_time(self.deadline, |left| {
                self.stream.set_read_timeout(Some(left.min(LOOK)))?;
                match self.stream.read(&mut first) {
                    // Nothing yet: time to look again.
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        Ok(None)
                    }
                    read => read.map(Some),
                }
            })?;
            match got {
                None => {}
                Some(0) => return Err(BusError::Gone),
                Some(_) => {
                    let [byte] = first;
                    return Ok(byte);
                }
            }
        }
    }

    /// The next message, whatever it is.
    fn next(&mut self, wanted: &dyn Fn() -> bool) -> Result<Message> {
        let mut start = [0; 16];
        let (first, rest) = start.split_at_mut(1);
        first.fill(self.begin(wanted)?);
        self.receive(rest)?;
        let [order, kind, _, version, ..] = start;
        let mut reader = Reader::new(&start);
        reader.u32()?;
        let body = reader.u32()?;
        reader.u32()?;
        let fields = reader.u32()?;
        if (order, version) != (b'l', 1) || body.max(fields) > wire::MAX_MESSAGE {
            return Err(BusError::Malformed);
        }
        let size = |len: u32| usize::try_from(len).map_err(|_| BusError::Malformed);
        // The header is padded to eight.
        let mut head = vec![0; 16 + size(fields)?.next_multiple_of(8)];
        let (front, rest) = head.split_at_mut(16);
        front.copy_from_slice(&start);
        self.receive(rest)?;
        let mut message = Message {
            kind,
            reply_to: None,
            fields: Default::default(),
            body: Zeroizing::new(vec![0; size(body)?]),
        };
        self.receive(&mut message.body)?;
        message.read_fields(&head)?;
        Ok(message)
    }

    /// Calls a method, whose arguments are of `signature`, and waits for its
    /// reply.
    pub(crate) fn call(
        &mut self,
        target: Target<'_>,
        member: &str,
        signature: &str,
        arguments: impl FnOnce(&mut Writer),
    ) -> Result<Message> {
        self.call_while(target, member, signature, arguments, &|| true)
    }

    /// The same, which gives up once the reply is not `wanted` any more.
    pub(crate) fn call_while(
        &mut self,
        target: Target<'_>,
        member: &str,
        signature: &str,
        arguments: impl FnOnce(&mut Writer),
        wanted: &dyn Fn() -> bool,
    ) -> Result<Message> {
        self.start_call(target, member, signature, arguments)?;
        self.finish_call(target, wanted, |_| {})
    }

    fn start_call(
        &mut self,
        target: Target<'_>,
        member: &str,
        signature: &str,
        arguments: impl FnOnce(&mut Writer),
    ) -> Result<()> {
        self.serial = self.serial.checked_add(1).ok_or(BusError::Malformed)?;
        let mut body = Writer::new();
        arguments(&mut body);
        let body = body.finish()?;
        let head = head(self.serial, target, member, signature, body.len())?;
        self.send(&head)?;
        self.send(&body)
    }

    /// Waits for the reply to the last call, showing `see` whatever comes
    /// before it.
    fn finish_call(
        &mut self,
        target: Target<'_>,
        wanted: &dyn Fn() -> bool,
        mut see: impl FnMut(Message),
    ) -> Result<Message> {
        loop {
            let message = self.next(wanted)?;
            let answers = message.reply_to == Some(self.serial);
            let from_target = message.has(SENDER, target.name);
            match message.kind {
                REPLY if answers && from_target => return Ok(message),
                // The bus itself says when nobody is there.
                ERROR if answers && (from_target || message.has(SENDER, BUS)) => {
                    let mut fields = message.fields;
                    let name = fields.get_mut(ERROR_NAME).map(std::mem::take);
                    return Err(BusError::Refused(name.unwrap_or_default()));
                }
                _ => see(message),
            }
        }
    }

    /// Calls a method of the bus itself.
    fn ask_bus(
        &mut self,
        member: &str,
        signature: &str,
        arguments: impl FnOnce(&mut Writer),
    ) -> Result<Message> {
        let target = Target {
            name: BUS,
            path: "/org/freedesktop/DBus",
            interface: BUS,
        };
        self.call(target, member, signature, arguments)
    }

    /// Answers the unique name of a service's owner and that one's user. The
    /// service is started if nobody owns its name; one that runs need not be
    /// one the bus can start.
    pub(crate) fn find(&mut self, name: &str) -> Result<(String, u32)> {
        let owner = match self.owner(name) {
            Err(BusError::Refused(_)) => {
                self.ask_bus("StartServiceByName", "su", |w| {
                    w.text(name);
                    w.u32(0);
                })?;
                self.owner(name)?
            }
            owner => owner?,
        };
        let user = self
            .ask_bus("GetConnectionUnixUser", "s", |w| w.text(&owner))?
            .read("u", Reader::u32)?;
        Ok((owner, user))
    }

    fn owner(&mut self, name: &str) -> Result<String> {
        self.ask_bus("GetNameOwner", "s", |w| w.text(name))?
            .read("s", |r| Ok(r.text()?.to_owned()))
    }

    /// Calls a method without a result and waits for the signal that tells
    /// how it ended, which may come before the reply.
    pub(crate) fn call_and_wait(
        &mut self,
        target: Target<'_>,
        member: &str,
        signature: &str,
        arguments: impl FnOnce(&mut Writer),
        signal: &str,
    ) -> Result<Message> {
        let Target {
            name, interface, ..
        } = target;
        // The path, which the service chose, is checked here and not there.
        let rule =
            format!("type='signal',sender='{name}',interface='{interface}',member='{signal}'");
        self.ask_bus("AddMatch", "s", |w| w.text(&rule))?;
        let mut came = None;
        self.start_call(target, member, signature, arguments)?;
        self.finish_call(target, &|| true, |message| {
            if message.is_from(target, signal) {
                came = Some(message);
            }
        })?;
        loop {
            if let Some(message) = came {
                return Ok(message);
            }
            came = Some(self.next(&|| true)?).filter(|message| message.is_from(target, signal));
        }
    }
}

/// Does one thing with the time left, which is never zero: a socket's own
/// limit takes no zero. It is done again when a signal to the process ended
/// its wait early.
fn in_time<T>(deadline: Instant, mut act: impl FnMut(Duration) -> io::Result<T>) -> Result<T> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(BusError::TooLate);
        }
        match act(left) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            done => return Ok(done?),
        }
    }
}

/// Reads one address, of the kinds in use.
fn read_address(address: &str) -> Option<SocketAddrUnix> {
    let (key, value) = address
        .strip_prefix("unix:")?
        .split(',')
        .next()?
        .split_once('=')?;
    match key {
        // Escaped bytes are in no address a system makes.
        _ if value.contains('%') => None,
        "path" => SocketAddrUnix::new(value).ok(),
        "abstract" => SocketAddrUnix::new_abstract_name(value.as_bytes()).ok(),
        _ => None,
    }
}

/// Connects. Where the other end's queue is full the kernel waits for as long
/// as the socket's limit on writing says, so that is set first.
fn connect(address: &SocketAddrUnix, deadline: Instant) -> Result<UnixStream> {
    let (family, kind) = (AddressFamily::UNIX, SocketType::STREAM);
    let socket = rustix::net::socket_with(family, kind, SocketFlags::CLOEXEC, None)
        .map_err(io::Error::from)?;
    in_time(deadline, |left| {
        set_socket_timeout(&socket, Timeout::Send, Some(left))?;
        Ok(rustix::net::connect(&socket, address)?)
    })?;
    Ok(socket.into())
}

/// A call's header, padded for the body.
fn head(
    serial: u32,
    target: Target<'_>,
    member: &str,
    signature: &str,
    body: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut w = Writer::new();
    for byte in [b'l', CALL, 0, 1] {
        w.byte(byte);
    }
    w.u32(u32::try_from(body).map_err(|_| BusError::Malformed)?);
    w.u32(serial);
    w.array(8, |w| {
        for (code, kind, text) in [
            (PATH, "o", target.path),
            (INTERFACE, "s", target.interface),
            (MEMBER, "s", member),
            (TARGET, "s", target.name),
            (SIGNATURE, "g", signature),
        ] {
            w.align(8);
            w.byte(u8::try_from(code).unwrap_or(0));
            w.signature(kind);
            if kind == "g" {
                w.signature(text);
            } else {
                w.text(text);
            }
        }
    });
    w.align(8);
    w.finish()
}
