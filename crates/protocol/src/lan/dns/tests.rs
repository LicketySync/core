// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The DNS messages, against bytes written by hand (`protocol.md` 8, item 16,
//! "mDNS decoder").

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "test code"
)]

use proptest::prelude::*;

use super::*;

/// A header with these flags and counts.
fn header(flags: u16, counts: [u16; 4]) -> Vec<u8> {
    let words = [0, flags].into_iter().chain(counts);
    words.flat_map(u16::to_be_bytes).collect()
}

/// A response of `answers` answers, `body` after its header.
fn answers(answers: u16, body: &[u8]) -> Vec<u8> {
    [&header(0x8400, [0, answers, 0, 0]), body].concat()
}

/// What follows the name of a record of class IN.
fn rest(kind: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let len = data.len() as u16;
    [
        &kind.to_be_bytes()[..],
        &[0, 1],
        &ttl.to_be_bytes(),
        &len.to_be_bytes(),
        data,
    ]
    .concat()
}

fn decode(bytes: &[u8]) -> Result<Message<'_>, Malformed> {
    Message::decode(&Header::decode(bytes).unwrap(), bytes)
}

fn a(name: &[u8]) -> Vec<u8> {
    [name, &rest(A, 120, &[10, 0, 0, 1])].concat()
}

fn pointer(to: usize) -> [u8; 2] {
    (0xc000 | to as u16).to_be_bytes()
}

#[test]
fn a_header_with_an_opcode_a_response_code_or_65_entries_is_refused() {
    for (flags, counts, response) in [
        (0x8400, [16, 16, 16, 16], Some(true)),
        (0x0000, [64, 0, 0, 0], Some(false)),
        // AA, TC, RD, RA and the three bits after it say nothing here.
        (0x87f0, [0; 4], Some(true)),
        (0x8c00, [0; 4], None),
        (0xc000, [0; 4], None),
        (0x8401, [0; 4], None),
        (0x8408, [0; 4], None),
        (0x8400, [16, 16, 16, 17], None),
        (0x8400, [65, 0, 0, 0], None),
        (0x8400, [0xffff; 4], None),
    ] {
        let bytes = header(flags, counts);
        let decoded = Header::decode(&bytes);
        assert_eq!(
            decoded.map(|h| h.response),
            response,
            "{flags:x} {counts:?}"
        );
        assert_eq!(Header::decode(&bytes[..11]), None);
    }
}

#[test]
fn a_response_encodes_to_the_bytes_of_rfc_1035_each_name_written_once() {
    let (instance, host) = (Name::instance(b"inst"), Name::host(b"host"));
    let record = |name: &Name, data| Record {
        name: name.clone(),
        ttl: 120,
        data,
    };
    let records = [
        record(&Name::service(), Data::Ptr(instance.clone())),
        record(
            &instance,
            Data::Srv {
                port: 0x1234,
                host: host.clone(),
            },
        ),
        record(&instance, Data::Txt(b"\x03b0=")),
        record(&host, Data::A(Ipv4Addr::new(10, 0, 0, 1))),
        record(&host, Data::Aaaa(Ipv6Addr::LOCALHOST)),
    ];
    let [ptr, srv, txt, v4, v6] = &records;
    let bytes = response(&[ptr, srv], &[txt, v4, v6]);
    let expected = [
        &header(0x8400, [0, 2, 0, 3])[..],
        // The PTR, whose name others share: no cache flush.
        b"\x0c_licketysync\x04_udp\x05local\0",
        &[0, 12, 0, 1, 0, 0, 0, 120, 0, 7],
        b"\x04inst\xc0\x0c",
        // The SRV of the instance, at byte 47; its host, whose "local" is at 30.
        &[0xc0, 47, 0, 33, 0x80, 1, 0, 0, 0, 120, 0, 13],
        &[0, 0, 0, 0, 0x12, 0x34],
        b"\x04host\xc0\x1e",
        &[0xc0, 47, 0, 16, 0x80, 1, 0, 0, 0, 120, 0, 4],
        b"\x03b0=",
        &[0xc0, 72, 0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 10, 0, 0, 1],
        &[0xc0, 72, 0, 28, 0x80, 1, 0, 0, 0, 120, 0, 16],
        &[0; 15],
        &[1],
    ]
    .concat();
    assert_eq!(bytes, expected);
    let message = decode(&bytes).unwrap();
    assert_eq!(message.answers, records[..2]);
    assert_eq!(message.additional, records[2..]);
    assert!(message.records().eq(&records));
}

#[test]
fn a_query_asks_for_no_unicast_answer() {
    let asked = [
        Question {
            name: Name::service(),
            kind: PTR,
        },
        Question {
            name: Name::host(b"host"),
            kind: ANY,
        },
    ];
    let bytes = query(&asked);
    let expected = [
        &header(0, [2, 0, 0, 0])[..],
        b"\x0c_licketysync\x04_udp\x05local\0",
        &[0, 12, 0, 1],
        b"\x04host\xc0\x1e",
        &[0, 255, 0, 1],
    ]
    .concat();
    assert_eq!(bytes, expected);
    assert_eq!(decode(&bytes).unwrap().questions, asked);
}

#[test]
fn a_question_of_another_class_is_skipped_and_the_unicast_bit_is_read_over() {
    let body = |class: u16| [SERVICE, &[0, 12], &class.to_be_bytes()].concat();
    for (class, kept) in [(1, 1), (0x8001, 1), (255, 1), (3, 0), (0x8003, 0)] {
        let bytes = [header(0, [1, 0, 0, 0]), body(class)].concat();
        assert_eq!(decode(&bytes).unwrap().questions.len(), kept, "{class:x}");
    }
}

#[test]
fn names_are_compared_in_lower_case() {
    let bytes = answers(1, &a(b"\x04HoSt\x05LOCAL\0"));
    assert_eq!(decode(&bytes).unwrap().answers[0].name, Name::host(b"host"));
}

#[test]
fn an_instance_is_one_label_beneath_the_service() {
    assert!(Name::instance(b"x").is_instance());
    assert!(!Name::service().is_instance());
    assert!(!Name::host(b"x").is_instance());
    assert!(!Name(vec![0]).is_instance());
    assert!(!Name([b"\x01a\x01b", SERVICE].concat()).is_instance());
    // The empty label ends a name; it is no instance's.
    assert!(!Name([b"\0", SERVICE].concat()).is_instance());
}

#[test]
fn a_compression_pointer_that_does_not_lead_backwards_is_refused() {
    // The first name is at byte 12.
    for to in [12, 13, 14, 40] {
        let bytes = answers(1, &a(&pointer(to)));
        assert_eq!(decode(&bytes), Err(Malformed), "{to}");
    }
    // A loop: "a", then a pointer to that "a".
    let bytes = answers(1, &a(&[&b"\x01a"[..], &pointer(12)].concat()));
    assert_eq!(decode(&bytes), Err(Malformed));
    // Backwards: the second record's name is the first's.
    let first = a(b"\x04host\x05local\0");
    let bytes = answers(2, &[first, a(&pointer(12))].concat());
    let message = decode(&bytes).unwrap();
    assert_eq!(message.answers[1], message.answers[0]);
    // The two other kinds of length are refused.
    for len in [0x40, 0x80] {
        assert_eq!(decode(&answers(1, &a(&[len, 0]))), Err(Malformed));
    }
}

/// A response whose first record holds a chain of `hops` pointers behind the
/// name "a", and then `names` records whose name takes them all.
fn chained(hops: usize, names: u16) -> Vec<u8> {
    // After the header, the record's name (1 byte) and its 10 bytes.
    let start = 12 + 1 + 10;
    let mut chain = b"\x01a\0".to_vec();
    let mut to = start;
    for _ in 1..hops {
        let here = start + chain.len();
        chain.extend(pointer(to));
        to = here;
    }
    let opaque = [&[0][..], &rest(99, 0, &chain)].concat();
    let last = a(&pointer(to));
    let body = [&opaque[..], &last.repeat(usize::from(names))].concat();
    answers(names + 1, &body)
}

#[test]
fn a_name_takes_16_pointers_and_a_message_256() {
    let last = |bytes: &[u8]| decode(bytes).map(|m| m.answers.last().unwrap().name.clone());
    let name = Name(b"\x01a\0".to_vec());
    assert_eq!(last(&chained(16, 1)), Ok(name.clone()));
    assert_eq!(last(&chained(17, 1)), Err(Malformed));
    assert_eq!(last(&chained(16, 16)), Ok(name));
    assert_eq!(last(&chained(16, 17)), Err(Malformed));
}

/// TM-22: two bytes that stand for a long name cost what the name does.
#[test]
fn tm_22_the_names_of_a_message_have_at_most_4096_bytes() {
    // One name of 255 bytes, 15 pointers to it and one name more.
    let long = [&b"\x01a".repeat(127)[..], &[0]].concat();
    let last = |end: &[u8]| [&b"\x01b".repeat(6)[..], end, &[0]].concat();
    let message = |end| {
        let first = a(&long);
        let others = a(&pointer(12)).repeat(15);
        answers(17, &[&first[..], &others, &a(&last(end))].concat())
    };
    // 16 names of 255 bytes leave 16: six labels of 2, one of 3 and the end.
    let whole = message(b"\x02bb");
    assert_eq!(decode(&whole).unwrap().answers.len(), 17);
    assert_eq!(decode(&message(b"\x03bbb")), Err(Malformed));
}

#[test]
fn a_name_has_at_most_255_bytes() {
    // Three labels of 63 bytes, one of `last` and the end.
    let name = |last: u8| {
        let label = [&[63][..], &[b'x'; 63]].concat();
        let last = [&[last][..], &vec![b'y'; last.into()], &[0]].concat();
        [&label.repeat(3)[..], &last].concat()
    };
    assert_eq!(name(61).len(), 255);
    let bytes = answers(1, &a(&name(61)));
    assert_eq!(decode(&bytes).unwrap().answers[0].name.0, name(61));
    assert_eq!(decode(&answers(1, &a(&name(62)))), Err(Malformed));
}

#[test]
fn a_record_whose_data_is_not_its_length_is_refused() {
    let host = b"\x04host\x05local\0";
    let srv = [&[0; 6][..], host].concat();
    for (kind, data) in [
        (A, &[10, 0, 0, 1][..]),
        (AAAA, &[1; 16]),
        (PTR, host),
        (SRV, &srv),
    ] {
        let one = |data: &[u8]| answers(1, &[&[0][..], &rest(kind, 9, data)].concat());
        let bytes = one(data);
        let message = decode(&bytes).unwrap();
        assert_eq!(message.answers[0].data.kind(), kind);
        assert_eq!(message.answers[0].ttl, 9);
        assert_eq!(decode(&one(&[data, &[0]].concat())), Err(Malformed));
        assert_eq!(decode(&one(&data[..data.len() - 1])), Err(Malformed));
        assert_eq!(decode(&bytes[..bytes.len() - 1]), Err(Malformed));
        assert_eq!(decode(&[&bytes[..], &[0]].concat()), Err(Malformed));
    }
}

#[test]
fn records_of_other_types_and_classes_are_skipped_and_authorities_read_over() {
    let other = [&[0][..], &rest(47, 1, b"whatever")].concat();
    let mut chaos = a(b"\0");
    // The class.
    chaos[4] = 3;
    let mut flush = a(b"\0");
    flush[3] = 0x80;
    let body = [&other[..], &chaos, &a(b"\0"), &flush].concat();
    let bytes = [&header(0x8400, [0, 2, 1, 1]), &body[..]].concat();
    let message = decode(&bytes).unwrap();
    let kinds: Vec<u16> = message.answers.iter().map(|r| r.data.kind()).collect();
    assert_eq!(kinds, [ANY, ANY]);
    assert_eq!(message.answers[0].data, Data::Other);
    assert_eq!(message.additional.len(), 1);
    assert_eq!(message.additional[0].data.kind(), A);
}

#[test]
fn txt_strings_are_split_up_to_the_most_wanted() {
    let two = txt_data(&[b"ab".to_vec(), vec![]]);
    assert_eq!(two, b"\x02ab\0");
    assert_eq!(strings(&two, 2), Some(vec![&b"ab"[..], b""]));
    assert_eq!(strings(&two, 1), None);
    assert_eq!(strings(b"\x03ab", 2), None);
    assert_eq!(strings(b"", 0), Some(vec![]));
}

proptest! {
    #![proptest_config(crate::testkit::proptest_config(256))]

    #[test]
    fn any_bytes_decode_or_are_refused_within_the_bounds(
        flags in prop::sample::select(vec![0u16, 0x8400]),
        counts in prop::array::uniform4(0u16..5),
        body in prop::collection::vec(prop_oneof![Just(0u8), Just(1), Just(0xc0), Just(12), any::<u8>()], 0..200),
    ) {
        let bytes = [header(flags, counts), body].concat();
        if let Ok(message) = decode(&bytes) {
            prop_assert_eq!(message.answers.len(), usize::from(counts[1]));
            prop_assert!(message.records().all(|r| r.name.0.len() <= MAX_NAME));
        }
    }
}
