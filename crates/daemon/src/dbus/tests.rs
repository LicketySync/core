// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The D-Bus client against a bus made up in this process, on a socket pair:
//! no test reaches a real one.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::sync::mpsc;

use proptest::prelude::*;

use super::*;

/// Longer than any test takes; one that gets here is stuck.
const LONG: Duration = Duration::from_secs(60);
/// The made-up service's unique name.
pub(crate) const OWNER: &str = ":1.7";

/// A call as the other end sees it.
pub(crate) struct Call {
    pub(crate) message: Message,
    serial: u32,
}

impl Call {
    pub(crate) fn path(&self) -> &str {
        &self.message.fields[PATH]
    }

    pub(crate) fn member(&self) -> &str {
        &self.message.fields[MEMBER]
    }

    pub(crate) fn is_to(&self, interface: &str) -> bool {
        self.message.has(INTERFACE, interface)
    }

    /// The reply, from `sender`.
    pub(crate) fn reply_from(
        &self,
        sender: &str,
        signature: &str,
        body: impl FnOnce(&mut Writer),
    ) -> Vec<u8> {
        let fields = [(SENDER, "s", sender), (SIGNATURE, "g", signature)];
        message(REPLY, Some(self.serial), &fields, body)
    }

    pub(crate) fn reply(&self, signature: &str, body: impl FnOnce(&mut Writer)) -> Vec<u8> {
        self.reply_from(OWNER, signature, body)
    }

    pub(crate) fn error(&self, sender: &str, name: &str) -> Vec<u8> {
        let fields = [(SENDER, "s", sender), (ERROR_NAME, "s", name)];
        message(ERROR, Some(self.serial), &fields, |_| {})
    }
}

pub(crate) fn signal(
    sender: &str,
    path: &str,
    interface: &str,
    member: &str,
    signature: &str,
    body: impl FnOnce(&mut Writer),
) -> Vec<u8> {
    let fields = [
        (PATH, "o", path),
        (INTERFACE, "s", interface),
        (MEMBER, "s", member),
        (SENDER, "s", sender),
        (SIGNATURE, "g", signature),
    ];
    message(SIGNAL, None, &fields, body)
}

fn message(
    kind: u8,
    reply_to: Option<u32>,
    fields: &[(usize, &str, &str)],
    body: impl FnOnce(&mut Writer),
) -> Vec<u8> {
    let mut content = Writer::new();
    body(&mut content);
    let content = content.finish().unwrap();
    let mut w = Writer::new();
    for byte in [b'l', kind, 0, 1] {
        w.byte(byte);
    }
    w.u32(u32::try_from(content.len()).unwrap());
    w.u32(1);
    w.array(8, |w| {
        if let Some(serial) = reply_to {
            w.align(8);
            w.byte(5);
            w.signature("u");
            w.u32(serial);
        }
        for (code, kind, text) in fields {
            w.align(8);
            w.byte(u8::try_from(*code).unwrap());
            w.signature(kind);
            if *kind == "g" {
                w.signature(text);
            } else {
                w.text(text);
            }
        }
    });
    w.align(8);
    [w.finish().unwrap().as_slice(), &content].concat()
}

/// A bus with one service, owned by `user`; `answer` gives the messages that
/// follow each call to the service. It ends with the connection.
pub(crate) fn bus_with(
    time: Duration,
    user: u32,
    answer: impl FnMut(&Call) -> Vec<Vec<u8>> + Send + 'static,
) -> Result<Bus> {
    bus_that(
        time,
        move |call, started| as_bus(call, user, started),
        answer,
    )
}

/// A bus where nobody has any name, and which refuses to start a service with
/// this error.
pub(crate) fn bus_without(time: Duration, error: &'static str) -> Result<Bus> {
    let as_bus = move |call: &Call, _| match call.member() {
        "GetNameOwner" => call.error(BUS, "org.freedesktop.DBus.Error.NameHasNoOwner"),
        "StartServiceByName" => call.error(BUS, error),
        _ => as_bus(call, 0, false),
    };
    bus_that(time, as_bus, |_| Vec::new())
}

fn bus_that(
    time: Duration,
    mut as_bus: impl FnMut(&Call, bool) -> Vec<u8> + Send + 'static,
    mut answer: impl FnMut(&Call) -> Vec<Vec<u8>> + Send + 'static,
) -> Result<Bus> {
    let (ours, theirs) = UnixStream::pair().unwrap();
    std::thread::spawn(move || {
        let mut end = Bus {
            stream: theirs,
            deadline: Instant::now() + LONG,
            serial: 0,
        };
        let _ = sign_in(&mut end);
        let (mut started, mut listens) = (false, false);
        while let Ok(message) = end.next(&|| true) {
            end.serial += 1;
            let call = Call {
                message,
                serial: end.serial,
            };
            let messages = if call.message.has(TARGET, BUS) {
                started |= call.member() == "StartServiceByName";
                listens |= call.member() == "AddMatch";
                vec![as_bus(&call, started)]
            } else {
                answer(&call)
            };
            for message in messages {
                // A bus passes on only the signals that were asked for.
                if message[1] == SIGNAL && !listens {
                    continue;
                }
                if end.send(&message).is_err() {
                    return;
                }
            }
        }
    });
    Bus::start(ours, Instant::now() + time)
}

fn sign_in(end: &mut Bus) -> Result<()> {
    let mut line = Vec::new();
    while !line.ends_with(b"BEGIN\r\n") {
        let mut byte = [0];
        end.receive(&mut byte)?;
        line.extend_from_slice(&byte);
        if line.ends_with(b"\r\n") && !line.ends_with(b"BEGIN\r\n") {
            assert!(line.starts_with(b"\0AUTH EXTERNAL 3"));
            end.send(b"OK 0123456789abcdef0123456789abcdef\r\n")?;
        }
    }
    Ok(())
}

/// A service that runs only once it is started. Any other runs, and the bus
/// cannot start it.
const ASLEEP: &str = "org.example.Asleep";

fn as_bus(call: &Call, user: u32, started: bool) -> Vec<u8> {
    let is_for = |name: &str| {
        let first = |r: &mut Reader<'_>| Ok(r.text()? == name);
        call.message.read("s", first) == Ok(true) || call.message.read("su", first) == Ok(true)
    };
    match call.member() {
        "GetNameOwner" if is_for(ASLEEP) && !started => {
            call.error(BUS, "org.freedesktop.DBus.Error.NameHasNoOwner")
        }
        "StartServiceByName" if !is_for(ASLEEP) => {
            call.error(BUS, "org.freedesktop.DBus.Error.ServiceUnknown")
        }
        "Hello" => call.reply_from(BUS, "s", |w| w.text(":1.99")),
        "GetNameOwner" => call.reply_from(BUS, "s", |w| w.text(OWNER)),
        "GetConnectionUnixUser" => call.reply_from(BUS, "u", |w| w.u32(user)),
        "StartServiceByName" => call.reply_from(BUS, "u", |w| w.u32(2)),
        _ => call.reply_from(BUS, "", |_| {}),
    }
}

const TARGET_OF_TESTS: Target<'static> = Target {
    name: OWNER,
    path: "/a",
    interface: "org.example.A",
};

fn ask(bus: &mut Bus) -> Result<u32> {
    bus.call(TARGET_OF_TESTS, "Ask", "", |_| {})?
        .read("u", Reader::u32)
}

/// The bytes of a call, written out by hand from the D-Bus specification.
#[test]
fn a_call_has_the_specified_bytes() {
    let target = Target {
        name: "a.b",
        path: "/c",
        interface: "d.e",
    };
    let mut expected = vec![b'l', 1, 0, 1, 4, 0, 0, 0, 9, 0, 0, 0, 77, 0, 0, 0];
    expected.extend_from_slice(b"\x01\x01o\0\x02\0\0\0/c\0\0\0\0\0\0");
    expected.extend_from_slice(b"\x02\x01s\0\x03\0\0\0d.e\0\0\0\0\0");
    expected.extend_from_slice(b"\x03\x01s\0\x01\0\0\0F\0\0\0\0\0\0\0");
    expected.extend_from_slice(b"\x06\x01s\0\x03\0\0\0a.b\0\0\0\0\0");
    expected.extend_from_slice(b"\x08\x01g\0\x01u\0");
    let fields = expected.len() - 16;
    expected[12] = u8::try_from(fields).unwrap();
    expected.resize(expected.len().next_multiple_of(8), 0);
    assert_eq!(*head(9, target, "F", "u", 4).unwrap(), expected);
}

#[test]
fn a_call_gets_its_own_reply() {
    let mut bus = bus_with(LONG, 1, |call| {
        // The reply to the call before.
        let stale = Call {
            message: Message {
                kind: CALL,
                reply_to: None,
                fields: Default::default(),
                body: Zeroizing::default(),
            },
            serial: call.serial - 1,
        };
        vec![
            stale.reply("u", |w| w.u32(1)),
            call.reply_from(":1.66", "u", |w| w.u32(2)),
            call.error(":1.66", "org.example.No"),
            call.reply("u", |w| w.u32(3)),
        ]
    })
    .unwrap();
    assert_eq!(ask(&mut bus), Ok(3));
}

#[test]
fn a_refusal_names_the_error_and_a_wrong_answer_is_malformed() {
    let mut turn = 0;
    let mut bus = bus_with(LONG, 1, move |call| {
        turn += 1;
        vec![match turn {
            1 => call.error(OWNER, "org.example.No"),
            2 => call.error(BUS, "org.example.Nobody"),
            3 => call.reply("s", |w| w.text("three")),
            _ => call.reply("u", |_| {}),
        }]
    })
    .unwrap();
    let refused = |name: &str| Err(BusError::Refused(name.to_owned()));
    assert_eq!(ask(&mut bus), refused("org.example.No"));
    assert_eq!(ask(&mut bus), refused("org.example.Nobody"));
    assert_eq!(ask(&mut bus), Err(BusError::Malformed));
    assert_eq!(ask(&mut bus), Err(BusError::Malformed));
}

#[test]
fn a_signal_counts_from_its_sender_before_and_after_the_reply() {
    let done = |sender: &str, path: &str, value| {
        signal(sender, path, "org.example.A", "Done", "b", |w| w.u32(value))
    };
    for early in [true, false] {
        let mut bus = bus_with(LONG, 1, move |call| {
            let mut messages = vec![
                done(":1.66", "/a", 0),
                done(OWNER, "/b", 0),
                call.reply("", |_| {}),
            ];
            messages.insert(if early { 2 } else { 3 }, done(OWNER, "/a", 1));
            messages
        })
        .unwrap();
        let done = bus.call_and_wait(TARGET_OF_TESTS, "Do", "", |_| {}, "Done");
        assert_eq!(done.unwrap().read("b", Reader::bool), Ok(true));
    }
}

#[test]
fn the_owner_of_a_name_is_found_with_its_user() {
    let mut bus = bus_with(LONG, 1234, |_| Vec::new()).unwrap();
    assert_eq!(bus.find("org.example"), Ok((OWNER.to_owned(), 1234)));
    assert_eq!(bus.find(ASLEEP), Ok((OWNER.to_owned(), 1234)));
}

/// An end that takes everything and says nothing.
#[test]
fn a_silent_end_is_left_at_the_deadline() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let (ended, wait) = mpsc::channel::<()>();
    let started = std::thread::scope(|scope| {
        // Without the limit this end goes in the end, so that the test fails
        // and does not hang.
        scope.spawn(move || {
            let _ = wait.recv_timeout(LONG);
            drop(theirs);
        });
        let started = Bus::start(ours, Instant::now() + Duration::from_millis(20));
        drop(ended);
        started
    });
    assert_eq!(started.err(), Some(BusError::TooLate));
}

#[test]
fn a_wait_that_a_signal_ends_early_goes_on() {
    let mut tries = 0;
    let mut act = |_| {
        tries += 1;
        if tries == 1 {
            Err(io::ErrorKind::Interrupted.into())
        } else {
            Ok(tries)
        }
    };
    assert_eq!(in_time(Instant::now() + LONG, &mut act), Ok(2));
    // Only while there is time.
    assert_eq!(in_time(Instant::now(), act), Err(BusError::TooLate));
}

#[test]
fn a_bus_that_accepts_nobody_is_left_at_the_deadline() {
    let dir = crate::api::tests::TestDir::new();
    let address = SocketAddrUnix::new(dir.0.join("bus")).unwrap();
    let (family, kind) = (AddressFamily::UNIX, SocketType::STREAM);
    let socket = rustix::net::socket_with(family, kind, SocketFlags::CLOEXEC, None).unwrap();
    rustix::net::bind(&socket, &address).unwrap();
    rustix::net::listen(&socket, 0).unwrap();
    // Its queue takes one.
    let _first = connect(&address, Instant::now() + LONG).unwrap();
    let soon = Instant::now() + Duration::from_millis(20);
    assert_eq!(connect(&address, soon).err(), Some(BusError::TooLate));
}

#[test]
fn a_bus_of_another_user_is_no_session_bus() {
    let dir = crate::api::tests::TestDir::new();
    let path = dir.0.join("bus");
    let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let address = format!("{}={}", "unix:path", path.display());
    let other = Uid::from_raw(rustix::process::geteuid().as_raw() + 1);
    let refused = Bus::session_of(other, &address, LONG);
    assert_eq!(refused.err(), Some(BusError::Stranger));
}

#[test]
fn a_deadline_that_has_passed_ends_a_call() {
    let late = bus_with(Duration::ZERO, 1, |_| Vec::new());
    assert_eq!(late.err(), Some(BusError::TooLate));
    let mut bus = bus_with(LONG, 1, |_| Vec::new()).unwrap();
    bus.allow(Duration::ZERO);
    assert_eq!(ask(&mut bus), Err(BusError::TooLate));
    // A socket's own limit says the same.
    let limit = io::Error::from(io::ErrorKind::WouldBlock);
    assert_eq!(BusError::from(limit), BusError::TooLate);
}

#[test]
fn a_reply_nobody_waits_for_any_more_is_given_up() {
    let mut bus = bus_with(LONG, 1, |_| Vec::new()).unwrap();
    let looks = std::cell::Cell::new(0);
    let wanted = || {
        looks.set(looks.get() + 1);
        looks.get() < 3
    };
    let given_up = bus.call_while(TARGET_OF_TESTS, "Ask", "", |_| {}, &wanted);
    assert_eq!(given_up.err(), Some(BusError::TooLate));
    assert_eq!(looks.get(), 3);
}

#[test]
fn an_end_that_goes_or_refuses_is_no_bus() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    drop(theirs);
    assert_eq!(
        Bus::start(ours, Instant::now() + LONG).err(),
        Some(BusError::Gone)
    );
    for (answer, error) in [
        ("REJECTED EXTERNAL\r\n".to_owned(), BusError::Stranger),
        ("O".repeat(300), BusError::Malformed),
    ] {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        theirs.write_all(answer.as_bytes()).unwrap();
        assert_eq!(Bus::start(ours, Instant::now() + LONG).err(), Some(error));
    }
}

#[test]
fn an_address_leads_to_the_first_bus_that_is_there() {
    let dir = crate::api::tests::TestDir::new();
    let path = dir.0.join("bus");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let path = path.display();
    let key = "unix:path";
    let good = format!("tcp:host=a;{key}=/nowhere/at/all;{key}={path},guid=1");
    let there = |address: &str| {
        let mut all = address.split(';').filter_map(read_address);
        all.any(|address| connect(&address, Instant::now() + LONG).is_ok())
    };
    assert!(there(&good));
    for bad in ["", "unix:", key, &format!("{key}=/a%20b"), "unix:dir=/tmp"] {
        assert!(!there(bad), "{bad}");
        assert_eq!(Bus::session(bad, LONG).err(), Some(BusError::Gone));
    }
    drop(listener);
}

/// A message's start with these lengths, and nothing after it.
fn start_with(order: u8, version: u8, body: u32, fields: u32) -> Vec<u8> {
    let mut start = vec![order, REPLY, 0, version];
    for number in [body, 1, fields] {
        start.extend_from_slice(&number.to_le_bytes());
    }
    start
}

fn next_of(bytes: &[u8]) -> Result<Message> {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    // Kept apart, so that no test waits for room in the socket.
    let bytes = bytes.to_vec();
    let sent = std::thread::spawn(move || {
        let _ = theirs.write_all(&bytes);
    });
    let mut bus = Bus {
        stream: ours,
        deadline: Instant::now() + LONG,
        serial: 0,
    };
    let message = bus.next(&|| true);
    drop(bus);
    sent.join().unwrap();
    message
}

#[test]
fn a_length_past_the_limit_is_refused_before_anything_is_kept() {
    let most = wire::MAX_MESSAGE;
    for start in [
        start_with(b'l', 1, most + 1, 0),
        start_with(b'l', 1, 0, most + 1),
        start_with(b'l', 1, u32::MAX, u32::MAX),
        start_with(b'B', 1, 0, 0),
        start_with(b'l', 2, 0, 0),
    ] {
        assert_eq!(next_of(&start).err(), Some(BusError::Malformed));
    }
    // One at the limit is waited for, and the end is gone.
    let start = start_with(b'l', 1, most, 0);
    assert_eq!(next_of(&start).err(), Some(BusError::Gone));
}

#[test]
fn what_does_not_fit_a_message_is_not_sent() {
    let mut bus = bus_with(LONG, 1, |_| Vec::new()).unwrap();
    let long = "x".repeat(9000);
    let sent = bus.call(TARGET_OF_TESTS, "Ask", "s", |w| w.text(&long));
    assert_eq!(sent.err(), Some(BusError::Malformed));
    let sent = bus.call(TARGET_OF_TESTS, &long, "", |_| {});
    assert_eq!(sent.err(), Some(BusError::Malformed));
}

#[test]
fn values_that_break_the_rules_are_malformed() {
    fn read<'a, T>(bytes: &'a [u8], read: impl FnOnce(&mut Reader<'a>) -> Result<T>) -> bool {
        read(&mut Reader::new(bytes)).is_ok()
    }
    assert!(read(&[1, 0, 0, 0, b'a', 0], |r| r.text().map(drop)));
    for bad in [
        &[1, 0, 0, 0, b'a', 1][..],
        &[1, 0, 0, 0, 0, 0],
        &[1, 0, 0, 0, 0xff, 0],
        &[2, 0, 0, 0, b'a', 0],
        &[255, 255, 255, 255, b'a', 0],
        &[1, 0, 0],
    ] {
        assert!(!read(bad, |r| r.text().map(drop)), "{bad:?}");
    }
    assert!(!read(&[2, 0, 0, 0], Reader::bool));
    // Padding is zero.
    assert!(!read(&[1, 1, 0, 0, 1, 0, 0, 0], |r| {
        r.byte()?;
        r.u32()
    }));
    // An element ends within its array, and takes something.
    let two = [5, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0];
    assert!(!read(&two, |r| r.array(4, |r| r.u32().map(drop))));
    assert!(!read(&two, |r| r.array(4, |_| Ok(()))));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn what_is_written_reads_back(
        byte: u8,
        number: u32,
        text in "[^\0]{0,40}",
        kind in "[a-z]{0,20}",
        bytes in proptest::collection::vec(any::<u8>(), 0..60),
        texts in proptest::collection::vec("[^\0]{0,9}", 0..9),
    ) {
        let mut w = Writer::new();
        w.byte(byte);
        w.u32(number);
        w.text(&text);
        w.signature(&kind);
        w.bytes(&bytes);
        w.array(8, |w| for text in &texts {
            w.align(8);
            w.text(text);
        });
        let written = w.finish().unwrap();
        let mut r = Reader::new(&written);
        prop_assert_eq!(r.byte().unwrap(), byte);
        prop_assert_eq!(r.u32().unwrap(), number);
        prop_assert_eq!(r.text().unwrap(), text);
        prop_assert_eq!(r.signature().unwrap(), kind);
        prop_assert_eq!(r.bytes().unwrap(), bytes);
        let mut read = Vec::new();
        r.array(8, |r| {
            r.align(8)?;
            read.push(r.text()?.to_owned());
            Ok(())
        }).unwrap();
        prop_assert_eq!(read, texts);
        prop_assert!(r.is_done());
    }

    #[test]
    fn no_bytes_break_the_reader(
        noise in proptest::collection::vec(any::<u8>(), 0..200),
        at in 0..200_usize,
        byte: u8,
    ) {
        let _ = next_of(&noise);
        let fields = u32::try_from(noise.len()).unwrap();
        let mut whole = start_with(b'l', 1, 0, fields);
        whole.extend_from_slice(&noise);
        whole.resize(whole.len().next_multiple_of(8), 0);
        let _ = next_of(&whole);
        // A real message with one byte changed.
        let mut near = signal(OWNER, "/a", "org.example.A", "Done", "s", |w| w.text("x"));
        let at = at % near.len();
        near[at] = byte;
        if let Ok(message) = next_of(&near) {
            let _ = message.read("s", |r| r.text().map(drop));
        }
    }
}
