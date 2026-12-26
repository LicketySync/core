// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The folder's verification key on a connection (`protocol.md` 3.5, "The
//! folder's verification key"; TM-9): asked for by the proof, sent before any
//! record, taken once and only if it hashes to the folder ID, and nothing of
//! the folder's records before it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::similar_names,
    reason = "test code"
)]

use licketysync_keys::Tier;
use licketysync_keys::folder::FolderKey as Key;

use crate::connection::{Event, SendError, Side as By, State};
use crate::frame::MessageType;
use crate::messages::{CloseReason, FolderKey, IndexRecords, Message};
use crate::parse::Parse as _;
use crate::rules::Cause;
use crate::testkit::{Pair, Side, bare, folder, s, signed};

/// The folder's key at `tier`, knowing the verification key.
fn holder(tier: Tier) -> Key {
    Key::from(folder(0x10)).lowered(tier).unwrap()
}

/// The folder's key at `tier` as its key string gives it.
fn waiting(tier: Tier) -> Key {
    bare(&holder(tier))
}

/// The two connected with A's folder proven, everything delivered.
fn opened(a: &Key, b: &Key) -> Pair {
    let mut p = Pair::new(
        0xa0,
        0xb0,
        core::slice::from_ref(a),
        core::slice::from_ref(b),
    );
    p.settle();
    p.a.prove_all(p.now);
    p.settle();
    assert!(p.a.conn.is_open(&p.a.folder_id()) && p.b.conn.is_open(&p.b.folder_id()));
    p
}

/// As [`opened`], B, a write holder, then scripted by hand: what it had to
/// send after the folder opened never reached A, which waits for the key.
fn unanswered() -> Pair {
    let mut p = Pair::new(0xa0, 0xb0, &[waiting(Tier::Read)], &[holder(Tier::Write)]);
    p.settle();
    p.b.prove_all(p.now);
    let proof = core::mem::take(&mut p.b.outbox);
    p.a.receive(p.now, &proof);
    let answers = core::mem::take(&mut p.a.outbox);
    let before = p.b.sent.len();
    p.b.auto = false;
    p.b.receive(p.now, &answers);
    p.b.outbox.clear();
    let kept: Vec<u8> = p.b.sent[before..]
        .iter()
        .filter(|(_, f)| kind(f) == MessageType::ProofResult.as_u16())
        .flat_map(|(_, f)| f.clone())
        .collect();
    p.a.receive(p.now, &kept);
    assert!(p.a.conn.is_open(&p.a.folder_id()));
    p
}

fn kind(frame: &[u8]) -> u16 {
    u16::from_be_bytes([frame[4], frame[5]])
}

/// The kinds of the frames `side` sent, in order.
fn kinds(side: &Side) -> Vec<u16> {
    side.sent.iter().map(|(_, f)| kind(f)).collect()
}

fn count(side: &Side, t: MessageType) -> usize {
    kinds(side).iter().filter(|k| **k == t.as_u16()).count()
}

fn keys_sent(side: &Side) -> usize {
    count(side, MessageType::FolderKey)
}

/// The requests a side's rounds sent.
fn asked(side: &Side) -> usize {
    count(side, MessageType::IndexRequest) + count(side, MessageType::ReconcileRequest)
}

fn keys_taken(side: &Side) -> usize {
    let taken = |e: &&Event| matches!(e, Event::FolderKey { .. });
    side.events.iter().filter(taken).count()
}

fn closed(side: &Side) -> Option<(CloseReason, Option<Cause>)> {
    side.events.iter().find_map(|e| match e {
        Event::Closed {
            reason,
            by: By::Local,
            cause,
            ..
        } => Some((*reason, *cause)),
        _ => None,
    })
}

fn frame(m: &Message) -> Vec<u8> {
    m.to_frame().unwrap().encode()
}

/// The folder's `FolderKey`, changed by `change`.
fn key_frame(change: impl FnOnce(&mut FolderKey)) -> Vec<u8> {
    let write = folder(0x10);
    let mut m = FolderKey {
        folder_id: write.verifier().folder_id().0.to_vec(),
        folder_vk: write.verifier().verifying_key().to_vec(),
    };
    change(&mut m);
    frame(&Message::FolderKey(m))
}

/// A push of one record of the folder, or of none.
fn push_frame(records: usize) -> Vec<u8> {
    let write = folder(0x10);
    frame(&Message::IndexRecords(IndexRecords {
        folder_id: write.verifier().folder_id().0.to_vec(),
        records: vec![signed(&write, 3, 1, 1).to_bytes(); records],
        more: false,
        request_id: 0,
        epoch: 7,
        through: 0,
        reset: false,
    }))
}

#[test]
fn a_holder_of_any_tier_sends_the_key_before_the_records() {
    let write = folder(0x10);
    for has in Tier::ALL {
        for lacks in [Tier::Read, Tier::Sealed] {
            for first in [true, false] {
                let mut p = Pair::new(0xa0, 0xb0, &[waiting(lacks)], &[holder(has)]);
                for i in 1..=3 {
                    let r = signed(&write, 3, i, 1);
                    p.b.store.insert_signed(&r, write.verifier());
                }
                p.settle();
                if first {
                    p.a.prove_all(p.now);
                } else {
                    p.b.prove_all(p.now);
                }
                p.settle();
                assert_eq!(p.a.store.all(), p.b.store.all(), "{has:?} to {lacks:?}");
                assert_eq!(p.a.store.len(), 3);
                assert_eq!((keys_sent(&p.b), keys_sent(&p.a)), (1, 0));
                assert_eq!((keys_taken(&p.a), keys_taken(&p.b)), (1, 0));
                let sent = kinds(&p.b);
                let at = |t: MessageType| sent.iter().position(|k| *k == t.as_u16()).unwrap();
                assert!(at(MessageType::FolderKey) < at(MessageType::ReconcileRequest));
                assert!(at(MessageType::FolderKey) < at(MessageType::IndexRecords));
                assert!(p.a.saw(|e| matches!(
                    e,
                    Event::RoundCompleted {
                        caught_up: true,
                        ..
                    }
                )));
            }
        }
    }
}

#[test]
fn no_key_goes_to_a_peer_that_holds_it() {
    for (a, b) in [(Tier::Write, Tier::Read), (Tier::Sealed, Tier::Sealed)] {
        let p = opened(&holder(a), &holder(b));
        assert_eq!((keys_sent(&p.a), keys_sent(&p.b)), (0, 0));
    }
}

/// Two holders that both lack the key hold nothing as far as either can tell:
/// no key, no round, no record, and no close; a pause that ends, a watermark
/// that moves, a round owed and an empty push start none either. Then one of
/// them gets the key from a third, and passes it on.
#[test]
fn two_that_lack_the_key_wait_and_one_that_learns_it_passes_it_on() {
    let mut p = opened(&waiting(Tier::Read), &waiting(Tier::Sealed));
    let id = p.a.folder_id();
    let now = p.now;
    for paused in [true, false] {
        let tick = p.a.tick(now);
        let out = p.a.conn.set_paused(tick, id, paused);
        p.a.apply(now, out);
    }
    let tick = p.a.tick(now);
    let out = p.a.conn.owe_round(tick, id);
    p.a.apply(now, out);
    let out = p.a.conn.watermark_moved(tick, id);
    p.a.apply(now, out);
    p.a.receive(now, &push_frame(0));
    p.settle();
    p.advance(s(200));
    for side in [&p.a, &p.b] {
        assert_eq!(side.conn.state(), State::Established);
        assert_eq!((keys_sent(side), asked(side)), (0, 0));
        assert!(!side.saw(|e| matches!(e, Event::RequestDue { .. })));
    }
    // A learns the key elsewhere, and holds a record by the time B asks.
    let write = folder(0x10);
    p.a.store
        .insert_signed(&signed(&write, 3, 1, 1), write.verifier());
    p.a.learn(p.now, write.verifier());
    p.a.pump(p.now);
    p.settle();
    assert_eq!(p.b.store.all(), p.a.store.all());
    assert_eq!(p.b.store.len(), 1);
    // Each said it needs the key, so each gets it, once.
    assert_eq!((keys_sent(&p.a), keys_sent(&p.b)), (1, 1));
    assert!(asked(&p.a) > 0 && asked(&p.b) > 0);
    // Learning it again says nothing.
    let before = p.a.sent.len();
    p.a.learn(p.now, write.verifier());
    assert_eq!(p.a.sent.len(), before);
}

/// The key came from another connection after this side's proof asked for it
/// here and before the folder opened here: this side starts its round, and the
/// peer still sends the key, first.
#[test]
fn a_key_learned_between_the_proof_and_the_opening_counts() {
    let write = folder(0x10);
    let mut p = Pair::new(0xa0, 0xb0, &[waiting(Tier::Read)], &[waiting(Tier::Read)]);
    p.settle();
    p.a.prove_all(p.now);
    p.a.learn(p.now, write.verifier());
    assert_eq!(keys_sent(&p.a), 0, "the folder is not open here");
    p.a.store
        .insert_signed(&signed(&write, 3, 1, 1), write.verifier());
    p.settle();
    assert_eq!(p.b.store.all(), p.a.store.all());
    assert_eq!((keys_sent(&p.a), keys_sent(&p.b)), (1, 1));
    assert_eq!(closed(&p.a), None);
}

#[test]
fn a_key_that_does_not_hash_to_the_folder_id_closes_as_forged() {
    for byte in [0, 1_000, 1_951] {
        let mut p = unanswered();
        let events = p.a.receive(p.now, &key_frame(|m| m.folder_vk[byte] ^= 1));
        assert_eq!(
            closed(&p.a),
            Some((CloseReason::VerificationFailed, Some(Cause::Forged)))
        );
        assert!(events.iter().all(|e| matches!(e, Event::Closed { .. })));
    }
    // The right one is taken from another peer.
    let p = opened(&waiting(Tier::Read), &holder(Tier::Read));
    assert_eq!(keys_taken(&p.a), 1);
}

#[test]
fn a_key_nobody_asked_for_and_a_record_before_the_key_close() {
    let malformed = Some((CloseReason::ProtocolError, Some(Cause::Malformed)));
    let other = folder(0x20);
    let long = key_frame(|m| m.folder_vk.push(0));
    let short = key_frame(|m| m.folder_vk.truncate(1_951));
    let not_open = key_frame(|m| {
        m.folder_id = other.verifier().folder_id().0.to_vec();
        m.folder_vk = other.verifier().verifying_key().to_vec();
    });
    let twice = [key_frame(|_| {}), key_frame(|_| {})].concat();
    for bytes in [long, short, not_open, push_frame(1), twice] {
        let mut p = unanswered();
        p.a.receive(p.now, &bytes);
        assert_eq!(closed(&p.a), malformed);
        assert_eq!(p.a.store.len(), 0);
    }
    // This side's proof asked for the key, and the folder is not open yet.
    let mut p = Pair::new(0xa0, 0xb0, &[waiting(Tier::Read)], &[holder(Tier::Write)]);
    p.settle();
    p.a.prove_all(p.now);
    p.a.receive(p.now, &key_frame(|_| {}));
    assert_eq!((closed(&p.a), keys_taken(&p.a)), (malformed, 0));
    // One that holds the key asked for none.
    let mut p = Pair::open();
    p.a.receive(p.now, &key_frame(|_| {}));
    assert_eq!(closed(&p.a), malformed);
    assert_eq!(keys_taken(&p.a), 0);
}

/// A key held by now, from another connection, does not make a record fit to
/// come before the peer's own `FolderKey` here; after it, both do.
#[test]
fn the_key_must_come_on_the_connection_that_asked() {
    let write = folder(0x10);
    let mut p = unanswered();
    p.a.learn(p.now, write.verifier());
    p.a.receive(p.now, &push_frame(1));
    assert_eq!(
        closed(&p.a),
        Some((CloseReason::ProtocolError, Some(Cause::Malformed)))
    );
    let mut p = unanswered();
    p.a.learn(p.now, write.verifier());
    let both = [key_frame(|_| {}), push_frame(1)].concat();
    let events = p.a.receive(p.now, &both);
    let at = |f: fn(&Event) -> bool| events.iter().position(f).unwrap();
    assert!(
        at(|e| matches!(e, Event::FolderKey { .. })) < at(|e| matches!(e, Event::Records { .. }))
    );
    assert_eq!((closed(&p.a), p.a.store.len()), (None, 1));
}

/// The engine learns the key from elsewhere just after this connection closed.
#[test]
fn a_closed_connection_sends_nothing_when_the_key_is_learned() {
    let mut p = opened(&waiting(Tier::Read), &waiting(Tier::Sealed));
    p.a.receive(p.now, &key_frame(|m| m.folder_vk[0] ^= 1));
    assert!(closed(&p.a).is_some());
    let before = p.a.sent.len();
    p.a.learn(p.now, folder(0x10).verifier());
    assert_eq!(p.a.sent.len(), before);
}

/// A side without the key answers requests as one that holds nothing, and
/// can send no record.
#[test]
fn a_side_without_the_key_can_send_no_record() {
    let mut p = unanswered();
    let write = folder(0x10);
    let tick = p.a.tick(p.now);
    let mut page = IndexRecords::parse(&push_frame(1)[6..]).unwrap();
    page.folder_id = write.verifier().folder_id().0.to_vec();
    assert_eq!(p.a.conn.push(tick, &page).err(), Some(SendError::Malformed));
    page.request_id = 1;
    assert_eq!(
        p.a.conn.send_page(tick, &page).err(),
        Some(SendError::Malformed)
    );
    page.records.clear();
    assert_eq!(
        p.a.conn.send_page(tick, &page).err(),
        Some(SendError::UnknownRequest)
    );
}
