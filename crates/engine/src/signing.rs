// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the engine does when the cryptography library cannot sign
//! (`suites.md` 2.2, `protocol.md` section 5, "Library failure"), and when
//! the transport reports no channel for a connection, or no identity on one
//! (3.1): nothing half done, no peer blamed, a count that names the cause.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use core::time::Duration;

use licketysync_keys::Signing;
use licketysync_protocol::Cause;
use licketysync_protocol::limits::{TOMBSTONE_HORIZON, WATERMARK_CHECK_INTERVAL};
use licketysync_protocol::messages::CloseReason;

use crate::config::EngineConfig;
use crate::issues::{IssueKind, Subject};
use crate::rules::{crafted, plant_and_restart};
use crate::runtime::{Channel, Peer as _, PeerChannel, PeerId};
use crate::testkit::{Net, config, folder_key};
use crate::tests::{folder, write};
use crate::{FolderState, WriteFailure};

/// Node `i` with the write key, whose device key and folder key each fail at
/// their signature number `n`.
fn failing(i: u8, n: u32) -> EngineConfig {
    let mut c = config(i, vec![folder_key(1, 1)]);
    c.signing = Signing::FailingAt(n);
    c
}

/// Node 0's signing failures, internal errors and issues raised.
fn counts(net: &Net) -> (u64, u64, usize) {
    let e = &net.nodes[0].engine;
    let c = e.counters();
    (
        c.signing_failures,
        c.internal_errors,
        e.issues().list().len(),
    )
}

/// The records node `i` holds.
fn held(net: &Net, i: usize) -> Vec<licketysync_keys::RecordHash> {
    let view = net.nodes[i].engine.folder(&folder()).unwrap();
    let mut held: Vec<_> = view.records.iter().map(|r| r.hash).collect();
    held.sort_unstable();
    held
}

#[test]
fn a_rename_whose_signing_fails_partway_commits_nothing() {
    // The rename signs a version and a tombstone; the file's own version was
    // the folder key's signature 0. Whichever fails, the write says so and
    // neither record is stored, sent or left in the index.
    for n in [1, 2] {
        let mut net = Net::new(vec![failing(0, n), config(1, vec![folder_key(1, 1)])]);
        net.connect(0, 1);
        net.advance(Duration::from_secs(2));
        write(&mut net, 0, "a.txt", b"a").unwrap();
        net.advance(Duration::from_secs(2));
        let (held_before, stored) = (held(&net, 0), net.nodes[0].cx.storage.committed.clone());
        let f = folder();
        let renamed = net.with(0, |e, cx| e.rename(cx, f, "a.txt", "b.txt", 0));
        assert_eq!(renamed, Err(WriteFailure::Signing), "signature {n}");
        assert_eq!(held(&net, 0), held_before, "signature {n}");
        assert_eq!(net.nodes[0].cx.storage.committed, stored, "signature {n}");
        assert_eq!(held(&net, 1), held_before, "signature {n}");
        assert_eq!(counts(&net), (1, 0, 0), "signature {n}");
        // The library works again: so does the write.
        net.with(0, |e, cx| e.rename(cx, f, "a.txt", "b.txt", 0))
            .unwrap();
        net.advance(Duration::from_secs(5));
        assert_ne!(held(&net, 0), held_before);
        assert_eq!(held(&net, 0), held(&net, 1), "signature {n}");
        let state = net.nodes[0].engine.folder(&f).unwrap().state;
        assert_eq!(state, FolderState::UpToDate);
    }
}

#[test]
fn a_device_proof_that_cannot_be_signed_closes_with_a_logged_cause_and_blames_no_one() {
    let mut net = Net::new(vec![failing(0, 0), config(1, vec![folder_key(1, 1)])]);
    net.connect(0, 1);
    let c = net.nodes[0].engine.counters();
    assert_eq!(c.of(Cause::LibraryFailed), 1);
    assert_eq!(c.closes_sent.of(CloseReason::Unspecified), 1);
    assert_eq!(counts(&net), (0, 0, 0));
    assert_eq!(net.nodes[1].engine.issues().list().len(), 0);
}

#[test]
fn a_rounds_cleanup_that_cannot_be_signed_is_counted_and_signed_at_the_next_round() {
    // Node 0 holds a record of `p` that covers node 1's, which node 1 still
    // holds and sends: a stale copy, for node 0 to name at the round's end.
    // Node 0's first DeviceProof fails too, so it connects twice.
    let mut net = Net::new(vec![failing(0, 0), config(1, vec![folder_key(1, 1)])]);
    let ours = crafted("p", 0x99, 9, &[(0x77, 5)], Some(0x42));
    plant_and_restart(&mut net, 0, &[ours], failing(0, 0));
    let stale = crafted("p", 0x77, 5, &[], Some(0x41));
    let stale_hash = stale.hash();
    plant_and_restart(&mut net, 1, &[stale], config(1, vec![folder_key(1, 1)]));
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    net.disconnect(0, 1);
    net.connect(0, 1);
    net.advance(Duration::from_secs(1));
    assert_eq!(counts(&net), (1, 0, 0));
    let cleanups = |net: &Net| {
        let view = net.nodes[0].engine.folder(&folder()).unwrap();
        view.records.iter().filter(|r| r.cleanup).count()
    };
    assert_eq!(cleanups(&net), 0);
    net.disconnect(0, 1);
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    assert_eq!(cleanups(&net), 1, "the note was kept");
    assert_eq!(counts(&net), (1, 0, 0));
    assert!(!held(&net, 1).contains(&stale_hash));
}

#[test]
fn a_watermark_that_cannot_be_signed_is_counted_and_signed_at_a_later_check() {
    let mut net = Net::new(vec![failing(0, 2)]);
    let f = folder();
    write(&mut net, 0, "f.txt", b"f").unwrap();
    net.with(0, |e, cx| e.delete(cx, f, "f.txt", 0)).unwrap();
    net.nodes[0].cx.wall += TOMBSTONE_HORIZON / 1_000_000 + 86_400;
    let before = held(&net, 0);
    net.with(0, |e, cx| e.on_resumed(cx));
    assert_eq!(counts(&net), (1, 0, 0));
    assert_eq!(held(&net, 0), before);
    net.advance(WATERMARK_CHECK_INTERVAL + Duration::from_secs(1));
    assert_eq!(net.nodes[0].engine.counters().watermarks_signed, 1);
    assert_eq!(counts(&net), (1, 0, 0));
}

#[test]
fn a_connection_with_no_channel_or_no_authenticated_identity_sends_no_hello_and_ends() {
    let unnamed = PeerChannel {
        channel: Channel::TlsExporter([1; 32]),
        identity: None,
    };
    for channel in [None, Some(unnamed)] {
        let mut net = Net::new(vec![config(0, vec![folder_key(1, 1)])]);
        let peer = PeerId::new(1);
        let n = &mut net.nodes[0];
        n.cx.no_channel = channel.is_none();
        n.cx.channel = channel;
        n.cx.connected.insert(peer);
        n.engine.on_connected(&mut n.cx, peer);
        assert_eq!(n.cx.outbox.len(), 0, "{channel:?}: bytes sent");
        assert_eq!(n.cx.closed, [peer], "{channel:?}");
        assert_eq!(n.engine.connections().count(), 0, "{channel:?}");
        assert_eq!(counts(&net), (0, 1, 0), "{channel:?}");
    }
}

#[test]
fn a_hello_with_another_identity_than_the_transport_authenticated_closes() {
    let one = |i| config(i, vec![folder_key(1, 1)]);
    let mut net = Net::new(vec![one(0), one(1)]);
    net.nodes[0].cx.channel = Some(PeerChannel {
        channel: Channel::Simulator,
        identity: Some([9; 32]),
    });
    net.connect(0, 1);
    let e = &net.nodes[0].engine;
    assert_eq!(e.counters().closes_sent.of(CloseReason::ProtocolError), 1);
    let issues = e.issues().list();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].kind, IssueKind::PeerFault(Cause::Malformed));
    assert!(matches!(issues[0].subject, Subject::Peer { .. }));
}
