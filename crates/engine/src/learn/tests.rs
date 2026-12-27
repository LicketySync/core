// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "test code"
)]

use core::time::Duration;
use std::collections::BTreeMap;

use licketysync_index::RecordState;
use licketysync_keys::{FolderKey, SetDigest};
use licketysync_protocol::CloseReason;
use licketysync_protocol::connection::{IndexServe, ReconcileServe};
use licketysync_protocol::exchange::Prefix;
use licketysync_protocol::frame::{FrameDecoder, MessageType};
use licketysync_protocol::limits::MAX_MESSAGE_SIZE;

use crate::config::EngineConfig;
use crate::disk::{Delay, DiskEvent, Outcome, Seen, Trouble};
use crate::folder::FolderState;
use crate::issues::{IssueKind, StoreFailureCause};
use crate::runtime::{MAX_SEND_QUEUE, Peer as _, PeerId};
use crate::store::{RECORDS, chunk_key, entry_key, meta_key, prefix, trust_key, verifying_key};
use crate::sync::Serving;
use crate::testkit::{Net, Upset, config, folder_key};
use crate::tests::{folder, state, write};
use crate::write::WriteFailure;

/// Folder 1's key at `tier` as its key string gives it.
fn bare(tier: u8) -> FolderKey {
    let known = folder_key(1, tier);
    FolderKey::from_payload(known.tier(), &known.payload()).unwrap()
}

fn with(n: u8, key: FolderKey) -> EngineConfig {
    config(n, vec![key])
}

/// Device 0, a write holder with two files, and device 1 with `key`, not
/// connected.
fn writer_and(key: FolderKey) -> Net {
    let mut net = Net::new(vec![with(0, folder_key(1, 1)), with(1, key)]);
    write(&mut net, 0, "a.txt", b"a").unwrap();
    write(&mut net, 0, "b.txt", b"b").unwrap();
    net
}

fn connect(net: &mut Net, a: usize, b: usize) {
    net.connect(a, b);
    net.advance(Duration::from_secs(3));
}

/// Device `i` holds what device 0 holds, all of it up to date, and has the
/// key in its store.
fn caught_up(net: &Net, i: usize) {
    let view = |n: usize| net.nodes[n].engine.folder(&folder()).unwrap();
    let hashes = |n: usize| {
        let mut all: Vec<_> = view(n).records.iter().map(|r| r.hash).collect();
        all.sort_unstable();
        all
    };
    assert_eq!(hashes(i), hashes(0));
    assert_eq!(view(i).stored_chunks, view(0).stored_chunks);
    assert_eq!(state(net, i), FolderState::UpToDate);
    assert_eq!(stored_key(net, i), Some(vk()));
    honest(net);
}

/// No device counted a bug or a blaming close.
fn honest(net: &Net) {
    for n in &net.nodes {
        let c = n.engine.counters();
        assert_eq!((c.internal_errors, c.blaming_closes()), (0, 0));
    }
}

fn vk() -> Vec<u8> {
    let key = folder_key(1, 1);
    key.verifier().unwrap().verifying_key().to_vec()
}

fn stored_key(net: &Net, i: usize) -> Option<Vec<u8>> {
    let store = &net.nodes[i].cx.storage.committed;
    store.get(&verifying_key(&folder())).cloned()
}

fn issues(net: &Net, i: usize) -> Vec<IssueKind> {
    let list = net.nodes[i].engine.issues().list();
    list.iter().map(|i| i.kind).collect()
}

/// Holds the key device 0 sends to 1, and every record after it.
fn hold_key(net: &mut Net) {
    for t in [MessageType::FolderKey, MessageType::IndexRecords] {
        net.gate.rules.push((0, 1, t, None));
    }
}

/// Device 1's store as a wait is to leave it: untouched, but that it says so
/// (`crate::entries`).
fn store_that_waited(net: &Net) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut store = net.nodes[1].cx.storage.committed.clone();
    store.insert(trust_key(&folder()), [&[0; 8][..], &[0x33]].concat());
    store
}

/// The index epoch device `i` stored.
fn epoch(net: &Net, i: usize) -> u64 {
    let meta = &net.nodes[i].cx.storage.committed[&meta_key(&folder())];
    u64::from_be_bytes(meta[16..24].try_into().unwrap())
}

/// How many frames of `kind` went from `from` to `to`.
fn frames(net: &Net, from: usize, to: usize, kind: MessageType) -> usize {
    let bytes = net.streams.get(&(from, to)).cloned().unwrap_or_default();
    let mut decoder = FrameDecoder::new(MAX_MESSAGE_SIZE);
    let mut input = bytes.as_slice();
    let mut n = 0;
    while let Ok(Some(frame)) = decoder.next_frame(&mut input) {
        n += usize::from(frame.type_number() == kind.as_u16());
    }
    n
}

/// `protocol.md` 3.5: a read and a sealed holder that joined with a key string
/// get the key, then every record, from a holder at any tier, and need no peer
/// for the key at the next start.
#[test]
fn a_new_holder_learns_the_key_syncs_and_keeps_it() {
    for tier in [2, 3] {
        for from in [1, 2, 3] {
            let mut net = Net::new(vec![
                with(0, folder_key(1, 1)),
                with(1, bare(tier)),
                with(2, folder_key(1, from)),
            ]);
            write(&mut net, 0, "a.txt", b"a").unwrap();
            connect(&mut net, 0, 2);
            assert_eq!(state(&net, 1), FolderState::WaitingForKey);
            assert_eq!(issues(&net, 1), [], "a new holder lost nothing");
            assert_eq!(stored_key(&net, 1), None);
            connect(&mut net, 2, 1);
            caught_up(&net, 1);
            assert_eq!(frames(&net, 2, 1, MessageType::FolderKey), 1);
            // A write key's holder derives it, and keeps no copy.
            assert_eq!(stored_key(&net, 0), None);
            assert_eq!(net.nodes[0].engine.counters().folder_keys_restored, 0);
            let engine = &net.nodes[1].engine;
            let held = engine.verification_key(&folder()).unwrap();
            assert_eq!(held.verifying_key().as_slice(), vk());
            let opaque = if tier == 2 {
                RecordState::Applied
            } else {
                RecordState::Sealed
            };
            let view = engine.folder(&folder()).unwrap();
            assert!(view.records.iter().all(|r| r.state == opaque));
            let words: Vec<_> = view.transitions.iter().map(|(_, s)| *s).collect();
            assert_eq!(
                words[..2],
                [FolderState::Checking, FolderState::WaitingForKey]
            );
            let before = epoch(&net, 1);
            net.restart(1, with(1, bare(tier)));
            assert_ne!(state(&net, 1), FolderState::WaitingForKey);
            assert_eq!(epoch(&net, 1), before, "nothing was lost");
            assert_eq!(net.nodes[1].engine.counters().folder_keys_restored, 0);
            connect(&mut net, 2, 1);
            caught_up(&net, 1);
            assert_eq!(frames(&net, 2, 1, MessageType::FolderKey), 1, "no other");
        }
    }
}

/// Two holders that lack the key wait side by side, and a third passes it to
/// one, which passes it on. Until then each holds nothing, asks its disk for
/// nothing and writes nothing.
#[test]
fn two_that_wait_get_the_key_from_a_third_through_one_of_them() {
    let mut net = Net::new(vec![
        with(0, folder_key(1, 1)),
        with(1, bare(2)),
        with(2, bare(3)),
    ]);
    write(&mut net, 0, "a.txt", b"a").unwrap();
    connect(&mut net, 1, 2);
    net.advance(Duration::from_secs(120));
    for i in [1, 2] {
        assert_eq!(state(&net, i), FolderState::WaitingForKey);
        let n = &net.nodes[i];
        assert_eq!(n.engine.folder_ids().collect::<Vec<_>>(), [folder()]);
        assert!(n.engine.folder(&folder()).unwrap().credentialed);
        assert_eq!(n.engine.verification_key(&folder()), None);
        let entries = n.engine.status_entries(PeerId::new(3 - i as u64));
        assert_eq!(entries.len(), 1, "the folder is open");
        assert_eq!((entries[0].index_records, entries[0].paused), (0, false));
        assert!(n.cx.storage.committed.is_empty() && n.cx.files.asked.is_empty());
    }
    let drawn = |i: usize| net.nodes[i].engine.waiting[&folder()].epoch;
    assert_ne!(drawn(1), drawn(2));
    assert_eq!(
        write(&mut net, 1, "c.txt", b"c"),
        Err(WriteFailure::NotWriteKey)
    );
    let n = &mut net.nodes[1];
    let (path, seen) = ("a.txt".to_owned(), Seen::Absent);
    let report = DiskEvent::Report {
        folder: folder(),
        path,
        seen,
        named: false,
    };
    n.engine.on_disk(&mut n.cx, report);
    assert!(n.cx.files.asked.is_empty() && n.cx.storage.committed.is_empty());
    assert!(n.engine.local_changes_pending(), "looked at once it opens");
    connect(&mut net, 0, 1);
    caught_up(&net, 1);
    caught_up(&net, 2);
}

/// The disk of device 1 says `event`, and all that follows is done.
fn disk_says(net: &mut Net, event: DiskEvent) {
    net.with(1, |e, cx| e.disk_event(cx, event));
    net.advance(Duration::from_secs(6));
}

/// The disk of device 1 reports what is at `path`.
fn reports(net: &mut Net, path: &str) {
    let event = DiskEvent::Report {
        folder: folder(),
        path: path.to_owned(),
        seen: net.nodes[1].cx.files.seen(&(folder(), path.to_owned())),
        named: false,
    };
    disk_says(net, event);
}

fn stands(net: &mut Net, trouble: Option<Trouble>) {
    net.stands(1, folder(), trouble);
    net.advance(Duration::from_secs(6));
}

/// The bug: what the disk reports of a folder while it waits for its key was
/// dropped, and the disk reports it once. A directory of the person's was then
/// taken for one the engine had made, and went with the last file in it.
#[test]
fn a_persons_directory_reported_while_the_key_was_awaited_went_with_its_file() {
    for key in [folder_key(1, 2), bare(2)] {
        let mut net = Net::new(vec![with(0, folder_key(1, 1)), with(1, key)]);
        net.nodes[1].cx.files.edited = true;
        net.nodes[1].cx.files.edit(folder(), "docs", Some(None));
        reports(&mut net, "docs");
        write(&mut net, 0, "docs/a.txt", b"a").unwrap();
        write(&mut net, 0, "made/b.txt", b"b").unwrap();
        connect(&mut net, 0, 1);
        net.advance(Duration::from_secs(6));
        let there = net.nodes[1].cx.files.paths(&folder());
        assert_eq!(there, ["docs", "docs/a.txt", "made", "made/b.txt"]);
        for path in ["docs/a.txt", "made/b.txt"] {
            net.with(0, |e, cx| e.delete(cx, folder(), path, 1))
                .unwrap();
        }
        net.advance(Duration::from_secs(6));
        assert_eq!(net.nodes[1].cx.files.paths(&folder()), ["docs"]);
        honest(&net);
    }
}

/// The other way round: a directory the engine made before the restart is still
/// its own when it is reported during the wait.
#[test]
fn a_directory_the_engine_made_and_reported_during_the_wait_is_still_its_own() {
    for key in [folder_key(1, 2), bare(2)] {
        let mut net = writer_and(folder_key(1, 2));
        net.nodes[1].cx.files.edited = true;
        write(&mut net, 0, "made/deep/c.txt", b"c").unwrap();
        connect(&mut net, 0, 1);
        net.advance(Duration::from_secs(6));
        net.disconnect(0, 1);
        net.nodes[1].cx.storage.flip(&verifying_key(&folder()));
        net.restart(1, with(1, key));
        for path in net.nodes[1].cx.files.paths(&folder()) {
            reports(&mut net, &path);
        }
        connect(&mut net, 0, 1);
        net.with(0, |e, cx| e.delete(cx, folder(), "made/deep/c.txt", 1))
            .unwrap();
        net.advance(Duration::from_secs(6));
        let there = net.nodes[1].cx.files.paths(&folder());
        assert_eq!(there, ["a.txt", "b.txt"]);
        honest(&net);
    }
}

/// The bug's other half: a drive that is gone while the key is awaited is told
/// of at once, and asked for nothing until it is back.
#[test]
fn a_drive_gone_while_the_key_was_awaited_was_forgotten() {
    for key in [folder_key(1, 2), bare(2)] {
        let mut net = writer_and(key);
        net.nodes[1].cx.files.edited = true;
        stands(&mut net, Some(Trouble::Gone));
        let gone = [IssueKind::DiskTrouble(Trouble::Gone)];
        assert_eq!(issues(&net, 1), gone);
        connect(&mut net, 0, 1);
        net.advance(Duration::from_secs(6));
        assert_eq!(issues(&net, 1), gone);
        assert_eq!(net.nodes[1].cx.files.paths(&folder()), [""; 0]);
        assert!(net.nodes[1].engine.verification_key(&folder()).is_some());
        stands(&mut net, None);
        let there = net.nodes[1].cx.files.paths(&folder());
        assert_eq!(there, ["a.txt", "b.txt"]);
        honest(&net);
    }
}

/// The bug: a link that took a file's place while the key was awaited, and went
/// with it, was not remembered. The file was taken for deleted: it stayed away,
/// and was deleted everywhere once the device had the write key.
#[test]
fn a_file_a_link_hid_while_the_key_was_awaited_was_deleted_later() {
    let cases = [
        (folder_key(1, 2), false),
        (bare(2), false),
        // The store does not take down that the folder waited.
        (bare(2), true),
    ];
    for (key, refused) in cases {
        let mut net = writer_and(folder_key(1, 2));
        net.nodes[1].cx.files.edited = true;
        connect(&mut net, 0, 1);
        net.advance(Duration::from_secs(6));
        net.disconnect(0, 1);
        net.nodes[1].cx.storage.flip(&verifying_key(&folder()));
        net.nodes[1].cx.storage.nth_fails = refused.then_some(1);
        net.restart(1, with(1, key));
        assert_eq!(net.nodes[1].cx.storage.staged.len(), 0);
        let row = &net.nodes[1].cx.storage.committed[&trust_key(&folder())];
        assert!(!refused || row[8] != 0x33);
        let failures = net.nodes[1].engine.counters().store_failures;
        assert_eq!(failures, u64::from(refused));
        net.nodes[1].cx.files.link(folder(), "a.txt");
        reports(&mut net, "a.txt");
        net.nodes[1].cx.files.edit(folder(), "a.txt", None);
        reports(&mut net, "a.txt");
        connect(&mut net, 0, 1);
        net.advance(Duration::from_secs(6));
        let there = net.nodes[1].cx.files.paths(&folder());
        assert_eq!(there, ["a.txt", "b.txt"]);
        caught_up(&net, 1);
        net.disconnect(0, 1);
        net.restart(1, with(1, folder_key(1, 1)));
        connect(&mut net, 0, 1);
        net.advance(Duration::from_secs(6));
        let there = net.nodes[1].cx.files.paths(&folder());
        assert_eq!(there, ["a.txt", "b.txt"]);
        honest(&net);
    }
}

/// The bug outlived a restart: one that brought the key, or found it, believed
/// the entries from before the wait.
#[test]
fn a_file_hidden_during_a_wait_that_a_restart_ended_was_deleted_everywhere() {
    // The key store's copy, and then the write key; or the write key at once.
    for later in [&[2, 1][..], &[1]] {
        // The key cannot be read, or is damaged.
        for unread in [true, false] {
            let mut net = writer_and(folder_key(1, 2));
            net.nodes[1].cx.files.edited = true;
            connect(&mut net, 0, 1);
            net.advance(Duration::from_secs(6));
            net.disconnect(0, 1);
            if !unread {
                net.nodes[1].cx.storage.flip(&verifying_key(&folder()));
            }
            let storage = &mut net.nodes[1].cx.storage;
            (storage.get_fails, storage.reads_spoil) = (unread, true);
            net.restart(1, with(1, bare(2)));
            net.nodes[1].cx.storage.get_fails = false;
            assert_eq!(state(&net, 1), FolderState::WaitingForKey);
            net.nodes[1].cx.files.link(folder(), "a.txt");
            reports(&mut net, "a.txt");
            net.nodes[1].cx.files.edit(folder(), "a.txt", None);
            reports(&mut net, "a.txt");
            for tier in later {
                net.restart(1, with(1, folder_key(1, *tier)));
            }
            connect(&mut net, 0, 1);
            net.advance(Duration::from_secs(12));
            for i in [0, 1] {
                let f = net.nodes[i].engine.folder(&folder()).unwrap();
                assert_eq!(f.records.len(), 2);
            }
            let there = net.nodes[1].cx.files.paths(&folder());
            assert_eq!(there, ["a.txt", "b.txt"]);
            // The wait is over: what is deleted now is.
            net.nodes[1].cx.files.edit(folder(), "a.txt", None);
            net.restart(1, with(1, folder_key(1, 1)));
            net.advance(Duration::from_secs(12));
            assert_eq!(net.nodes[1].cx.files.paths(&folder()), ["b.txt"]);
        }
    }
}

/// When the key comes, no stamp from before is believed, and the drive counts
/// as in use once it is there.
#[test]
fn what_was_known_of_the_files_before_the_wait_is_not_believed() {
    let gone = Some(Trouble::Gone);
    let cases: [(&[Option<Trouble>], bool); 4] = [
        (&[], false),
        (&[None], true),
        (&[gone], false),
        (&[gone, None], true),
    ];
    for (says, used) in cases {
        let mut net = synced(2);
        net.nodes[1].cx.storage.flip(&verifying_key(&folder()));
        net.nodes[1].cx.files.quiet = says.is_empty();
        let disk = |net: &Net| {
            let disk = &net.nodes[1].engine.folders[&folder()].disk;
            (disk.trust.generation, disk.used)
        };
        let before = disk(&net).0;
        net.restart(1, with(1, bare(2)));
        for trouble in says {
            stands(&mut net, *trouble);
        }
        let all = net.nodes[1].engine.issues().list();
        let told = all
            .iter()
            .any(|i| i.kind == IssueKind::DiskTrouble(Trouble::Gone));
        assert_eq!(told, says.last() == Some(&gone), "{says:?}");
        connect(&mut net, 0, 1);
        let (after, uses) = disk(&net);
        assert_ne!(after, before, "{says:?}");
        assert_eq!(uses, used, "{says:?}");
    }
}

/// The key comes from two peers: the second one's changes nothing.
#[test]
fn a_key_from_a_second_peer_changes_nothing() {
    let mut net = Net::new(vec![
        with(0, folder_key(1, 1)),
        with(1, bare(2)),
        with(2, folder_key(1, 2)),
    ]);
    write(&mut net, 0, "a.txt", b"a").unwrap();
    net.gate.rules.push((2, 1, MessageType::FolderKey, None));
    connect(&mut net, 0, 2);
    // Device 2 sends nothing with a record to 1 before its key: hold both.
    let records = MessageType::IndexRecords;
    net.gate.rules.push((2, 1, records, None));
    net.gate
        .rules
        .push((2, 1, MessageType::ReconcileReply, None));
    connect(&mut net, 2, 1);
    assert_eq!(state(&net, 1), FolderState::WaitingForKey);
    connect(&mut net, 0, 1);
    assert_eq!(stored_key(&net, 1), Some(vk()));
    let (first, commits) = (epoch(&net, 1), net.nodes[1].cx.storage.commits);
    net.gate.rules.clear();
    assert_eq!(
        net.deliver(2, 1, |f| f.type_number() == MessageType::FolderKey.as_u16()),
        1
    );
    assert_eq!(epoch(&net, 1), first);
    assert_eq!(net.nodes[1].cx.storage.commits, commits, "nothing stored");
    net.deliver(2, 1, |_| true);
    net.advance(Duration::from_secs(3));
    caught_up(&net, 1);
}

/// `protocol.md` section 5, "Store failure": a key the store cannot take
/// pauses the folder and stays in memory, and goes in with the first commit
/// once the store takes changes again; the peer does not send it twice.
#[test]
fn a_key_the_store_cannot_take_is_kept_and_stored_at_the_resume() {
    let mut net = writer_and(bare(2));
    net.nodes[1].cx.storage.full = true;
    connect(&mut net, 0, 1);
    assert_eq!(state(&net, 1), FolderState::Paused(StoreFailureCause::Full));
    assert_eq!(
        issues(&net, 1),
        [IssueKind::StoreFailure(StoreFailureCause::Full)]
    );
    assert!(net.nodes[1].cx.storage.committed.is_empty());
    assert!(net.nodes[1].engine.verification_key(&folder()).is_some());
    // The probe's commit passes, the one that carries the key fails.
    net.nodes[1].cx.storage.full = false;
    net.nodes[1].cx.storage.fail_prefix = Some((verifying_key(&folder()), 1));
    net.advance(Duration::from_secs(1));
    assert_eq!(stored_key(&net, 1), None);
    net.advance(Duration::from_secs(60));
    caught_up(&net, 1);
    let log = &net.nodes[1].cx.storage.commit_log;
    let first = |start: &[u8]| {
        let has = |c: &std::collections::BTreeSet<Vec<u8>>| c.iter().any(|k| k.starts_with(start));
        log.iter().position(has).unwrap()
    };
    assert!(first(b"e/k/") <= first(b"e/m/") && first(b"e/k/") <= first(b"e/r/"));
    let with_key = log.iter().filter(|c| c.contains(&verifying_key(&folder())));
    assert_eq!(with_key.count(), 1, "written once");
    assert_eq!(frames(&net, 0, 1, MessageType::FolderKey), 1);
}

/// A device 1 with `tier`'s key that synced and stopped.
fn synced(tier: u8) -> Net {
    let mut net = writer_and(folder_key(1, tier));
    connect(&mut net, 0, 1);
    caught_up(&net, 1);
    net.disconnect(0, 1);
    net
}

/// `protocol.md` section 5, "Stored verification key missing or failing its
/// check": one good copy replaces the other, with no issue.
#[test]
fn the_key_stores_copy_replaces_a_bad_one_in_the_index_store() {
    let id = folder();
    for tier in [2, 3] {
        let mut net = synced(tier);
        assert_eq!(net.nodes[1].engine.counters().folder_keys_restored, 1);
        let before = epoch(&net, 1);
        let damage: [fn(&mut Net); 4] = [
            |n| n.nodes[1].cx.storage.flip(&verifying_key(&folder())),
            |n| {
                let all = &mut n.nodes[1].cx.storage.committed;
                all.get_mut(&verifying_key(&folder())).unwrap().pop();
            },
            |n| {
                let all = &mut n.nodes[1].cx.storage.committed;
                all.remove(&verifying_key(&folder()));
            },
            // Another folder's key, whole.
            |n| {
                let other = folder_key(2, 1);
                let vk = other.verifier().unwrap().verifying_key().to_vec();
                let all = &mut n.nodes[1].cx.storage.committed;
                all.insert(verifying_key(&folder()), vk);
            },
        ];
        for spoil in damage {
            spoil(&mut net);
            // The store refuses the repair: the folder opens from memory,
            // and the next start tries again.
            for fails in [true, false] {
                net.nodes[1].cx.storage.fail_prefix = fails.then(|| (verifying_key(&id), u64::MAX));
                net.restart(1, with(1, folder_key(1, tier)));
                assert!(matches!(state(&net, 1), FolderState::Syncing { .. }));
                assert_eq!(net.nodes[1].engine.folder(&id).unwrap().records.len(), 2);
                assert_eq!(issues(&net, 1), []);
                assert_eq!(stored_key(&net, 1) == Some(vk()), !fails);
                let c = net.nodes[1].engine.counters();
                assert_eq!(
                    (c.folder_keys_restored, c.store_failures),
                    (u64::from(!fails), u64::from(fails))
                );
            }
        }
        assert_eq!(epoch(&net, 1), before);
        connect(&mut net, 0, 1);
        caught_up(&net, 1);
    }
}

/// A repair whose commit fails leaves nothing of it staged for the next.
#[test]
fn a_repair_whose_commit_fails_is_rolled_back() {
    let mut net = synced(2);
    net.nodes[1].cx.storage.flip(&verifying_key(&folder()));
    net.nodes[1].cx.storage.nth_fails = Some(1);
    net.restart(1, with(1, folder_key(1, 2)));
    assert_ne!(stored_key(&net, 1), Some(vk()));
    assert_eq!(net.nodes[1].cx.storage.staged.len(), 0);
    assert!(matches!(state(&net, 1), FolderState::Syncing { .. }));
    assert_eq!(issues(&net, 1), []);
}

/// A peer that asks a waiting side for what it came to hold: one empty page for
/// a cursor of its own epoch, as `Index::since_plan` has it, and a reset for
/// any other.
#[test]
fn a_waiting_side_answers_as_one_that_holds_nothing() {
    let net = writer_and(bare(2));
    let w = &net.nodes[1].engine.waiting[&folder()];
    let own = w.reconcile(&ReconcileServe {
        request_id: 1,
        prefix: Prefix::ROOT,
        digest: SetDigest::EMPTY,
    });
    let epoch = own.0.epoch;
    assert_ne!(epoch, 0);
    assert_eq!(own.1, None, "equal: no page follows");
    let ask = |epoch, since| {
        w.index(&IndexServe {
            request_id: 7,
            epoch,
            since,
            page_limit: 1,
            redraw_allowed: true,
        })
    };
    let Serving::Empty(page) = ask(epoch, 0) else {
        panic!("no page");
    };
    assert_eq!((page.epoch, page.request_id), (epoch, 7));
    assert_eq!((page.through, page.more, page.reset), (0, false, false));
    assert_eq!(page.records.len(), 0);
    for (epoch, since) in [(epoch, 1), (epoch ^ 1, 0)] {
        let reset = ask(epoch, since);
        let redrew = matches!(
            reset,
            Serving::Reset {
                request_id: 7,
                redrew: true
            }
        );
        assert!(matches!(reset, Serving::Reset { .. }) && !redrew);
    }
}

/// The other way round: a device whose key store lost its copy opens with the
/// index store's.
#[test]
fn the_index_stores_copy_opens_the_folder_alone() {
    let mut net = synced(3);
    net.restart(1, with(1, bare(3)));
    assert!(matches!(state(&net, 1), FolderState::Syncing { .. }));
    assert!(net.nodes[1].engine.verification_key(&folder()).is_some());
    assert_eq!(net.nodes[1].engine.counters().folder_keys_restored, 0);
}

/// Neither copy good (4.4, "Opening a folder"): no record is dropped or
/// opened, one issue tells of it until a peer sends the key, and the records
/// then open under a new epoch, so that no peer keeps a cursor from before.
/// The peer, which has one, is answered as by a side that holds nothing.
#[test]
fn with_both_copies_bad_the_records_wait_for_a_peer_to_send_the_key() {
    for tier in [2, 3] {
        for missing in [false, true] {
            let mut net = synced(tier);
            let before = epoch(&net, 1);
            if missing {
                let all = &mut net.nodes[1].cx.storage.committed;
                all.remove(&verifying_key(&folder()));
            } else {
                net.nodes[1].cx.storage.flip(&verifying_key(&folder()));
            }
            let store = store_that_waited(&net);
            net.restart(1, with(1, bare(tier)));
            assert_eq!(state(&net, 1), FolderState::WaitingForKey);
            assert_eq!(issues(&net, 1), [IssueKind::FolderKeyLost]);
            hold_key(&mut net);
            let replies = frames(&net, 1, 0, MessageType::ReconcileReply);
            connect(&mut net, 0, 1);
            assert_eq!(net.nodes[1].cx.storage.committed, store, "untouched");
            assert_eq!(state(&net, 1), FolderState::WaitingForKey);
            // Device 0's round, from its cursor, ended with a side that holds
            // nothing.
            assert_eq!(frames(&net, 0, 1, MessageType::IndexRequest), 1);
            assert_eq!(state(&net, 0), FolderState::UpToDate);
            assert_eq!(frames(&net, 1, 0, MessageType::ReconcileReply), replies + 1);
            let answered = net.nodes[1].engine.waiting[&folder()].epoch;
            assert!(answered != before && answered != 0);
            net.gate.rules.clear();
            net.deliver(0, 1, |_| true);
            assert_eq!(issues(&net, 1), [], "cleared");
            assert_eq!(
                net.nodes[1].engine.folder(&folder()).unwrap().records.len(),
                2
            );
            let now = epoch(&net, 1);
            assert!(now != before && now != answered, "a new epoch");
            net.advance(Duration::from_secs(3));
            caught_up(&net, 1);
            // Records written from here on go both ways as ever.
            write(&mut net, 0, "c.txt", b"c").unwrap();
            net.advance(Duration::from_secs(3));
            caught_up(&net, 1);
        }
    }
}

/// While the queue to the peer is full, the answers of a side that waits for
/// the key wait too: none is lost.
#[test]
fn an_answer_of_a_waiting_side_waits_for_room() {
    let mut net = synced(2);
    net.nodes[1].cx.storage.flip(&verifying_key(&folder()));
    net.restart(1, with(1, bare(2)));
    hold_key(&mut net);
    let requests = [MessageType::IndexRequest, MessageType::ReconcileRequest];
    for t in requests {
        net.gate.rules.push((0, 1, t, None));
    }
    connect(&mut net, 0, 1);
    let to = PeerId::new(0);
    for t in requests {
        // The peer's request comes while there is no room.
        net.nodes[1].cx.extra_unsent.insert(to, MAX_SEND_QUEUE);
        assert_eq!(net.deliver(0, 1, |f| f.type_number() == t.as_u16()), 1);
        net.advance(Duration::from_secs(2));
        assert!(net.nodes[1].engine.conns[&to].sync.serving().is_some());
        net.nodes[1].cx.extra_unsent.clear();
        net.advance(Duration::from_secs(1));
        assert_eq!(net.nodes[1].engine.conns[&to].sync.serving(), None);
    }
    net.gate.rules.clear();
    net.deliver(0, 1, |_| true);
    net.advance(Duration::from_secs(3));
    caught_up(&net, 1);
}

/// The bug: a store that could not be read was taken for an empty one, so the
/// folder waited for a peer and no issue told of the disk. The key's read, the
/// records' or both may fail; a key from a peer opens the folder once the
/// store can be read, and clears the issue.
#[test]
fn an_unreadable_store_was_shown_as_only_waiting_for_the_key() {
    for (get_fails, scan_fails) in [(true, false), (false, true), (true, true)] {
        let mut net = synced(2);
        if !get_fails {
            let all = &mut net.nodes[1].cx.storage.committed;
            all.remove(&verifying_key(&folder()));
        }
        let storage = &mut net.nodes[1].cx.storage;
        (storage.get_fails, storage.scan_fails) = (get_fails, scan_fails);
        net.restart(1, with(1, bare(2)));
        assert_eq!(state(&net, 1), FolderState::WaitingForKey);
        assert_eq!(issues(&net, 1), [IssueKind::Unreadable]);
        let storage = &mut net.nodes[1].cx.storage;
        (storage.get_fails, storage.scan_fails) = (false, false);
        connect(&mut net, 0, 1);
        caught_up(&net, 1);
        assert_eq!(issues(&net, 1), []);
    }
}

/// The key comes between a waiting side's reply and the page that follows it:
/// the page, which holds nothing, still goes, and the exchange ends.
#[test]
fn the_page_of_a_waiting_sides_reply_goes_after_the_key_came() {
    let mut net = synced(2);
    net.nodes[1].cx.storage.flip(&verifying_key(&folder()));
    net.restart(1, with(1, bare(2)));
    hold_key(&mut net);
    let request = MessageType::ReconcileRequest;
    net.gate.rules.push((0, 1, request, None));
    connect(&mut net, 0, 1);
    let to = PeerId::new(0);
    // Room for the reply, and none for its page.
    let budget = net.nodes[1].engine.settings.send_budget;
    net.nodes[1].cx.extra_unsent.insert(to, budget);
    let held = |net: &mut Net| {
        let reply = net.nodes[1].engine.conns.get_mut(&to).unwrap();
        let reply = reply.sync.reply(&folder());
        reply.is_some_and(|r| matches!(r.serving, Serving::Empty(_)))
    };
    assert_eq!(
        net.deliver(0, 1, |f| f.type_number() == request.as_u16()),
        1
    );
    assert!(held(&mut net));
    net.gate.rules.clear();
    net.deliver(0, 1, |_| true);
    assert!(net.nodes[1].engine.waiting.is_empty() && held(&mut net));
    net.nodes[1].cx.extra_unsent.clear();
    net.advance(Duration::from_secs(5));
    assert_eq!(net.nodes[1].engine.conns[&to].sync.serving(), None);
    caught_up(&net, 1);
}

/// The key comes, and no stored record passes its check: the folder is
/// Misconfigured, nothing in its store changes, the key included, and the next
/// start waits for the key again.
#[test]
fn a_store_whose_records_all_fail_when_the_key_comes_is_left_as_it_is() {
    let mut net = synced(2);
    net.nodes[1].cx.storage.flip(&verifying_key(&folder()));
    let start = prefix(RECORDS, &folder());
    for (key, value) in &mut net.nodes[1].cx.storage.committed {
        if key.starts_with(&start) {
            *value.last_mut().unwrap() ^= 1;
        }
    }
    let store = store_that_waited(&net);
    net.restart(1, with(1, bare(2)));
    connect(&mut net, 0, 1);
    assert!(matches!(state(&net, 1), FolderState::Misconfigured { .. }));
    assert!(issues(&net, 1).contains(&IssueKind::Misconfigured));
    assert!(!issues(&net, 1).contains(&IssueKind::FolderKeyLost));
    assert_eq!(net.nodes[1].cx.storage.committed, store);
    net.restart(1, with(1, bare(2)));
    assert_eq!(state(&net, 1), FolderState::WaitingForKey);
    assert_eq!(issues(&net, 1), [IssueKind::FolderKeyLost]);
}

/// Chunks that were lost with the key are fetched once it comes, over the
/// connection that was open all along.
#[test]
fn chunks_lost_with_the_key_are_fetched_when_it_comes() {
    let mut net = synced(2);
    net.nodes[1].cx.storage.flip(&verifying_key(&folder()));
    let chunks = net.nodes[0].engine.folder(&folder()).unwrap().stored_chunks;
    for hash in &chunks {
        let lost = net.nodes[1]
            .cx
            .storage
            .committed
            .remove(&chunk_key(&folder(), hash));
        assert!(lost.is_some());
    }
    net.restart(1, with(1, bare(2)));
    connect(&mut net, 0, 1);
    caught_up(&net, 1);
    // The markers of stored chunks were there all along.
    for hash in &chunks {
        let committed = &net.nodes[1].cx.storage.committed;
        assert!(committed.contains_key(&chunk_key(&folder(), hash)));
    }
}

/// The store cannot be read when the key arrives: the folder is Unreadable,
/// is proven to no new peer, and takes nothing.
#[test]
fn a_store_that_cannot_be_read_when_the_key_comes_leaves_the_folder_unreadable() {
    let mut net = writer_and(bare(2));
    net.nodes[1].cx.storage.scan_fails = true;
    connect(&mut net, 0, 1);
    assert_eq!(state(&net, 1), FolderState::Unreadable);
    assert_eq!(issues(&net, 1), [IssueKind::Unreadable]);
    assert!(net.nodes[1].engine.credentials.is_empty());
    let entries = net.nodes[1].engine.status_entries(PeerId::new(0));
    assert!(entries[0].paused, "still open here, and takes nothing");
    assert_eq!(frames(&net, 1, 0, MessageType::ReconcileRequest), 0);
    assert!(net.nodes[1].cx.storage.committed.is_empty());
    honest(&net);
}

/// A peer that sends another key than the folder's loses its connection and
/// is named; the folder still waits, and takes the key from another peer.
#[test]
fn a_forged_key_closes_the_connection_and_the_folder_still_waits() {
    let mut net = Net::new(vec![
        with(0, folder_key(1, 1)),
        with(1, bare(2)),
        with(2, folder_key(1, 3)),
    ]);
    write(&mut net, 0, "a.txt", b"a").unwrap();
    connect(&mut net, 0, 2);
    hold_key(&mut net);
    connect(&mut net, 0, 1);
    let mut frame = net.gate.held[&(0, 1)][0].encode();
    *frame.last_mut().unwrap() ^= 1;
    let n = &mut net.nodes[1];
    n.engine.on_message(&mut n.cx, PeerId::new(0), &frame);
    let sent = &n.engine.counters().closes_sent;
    assert_eq!(sent.of(CloseReason::VerificationFailed), 1);
    assert_eq!(state(&net, 1), FolderState::WaitingForKey);
    assert_eq!(net.nodes[1].engine.issues().list().len(), 1);
    assert_eq!(net.nodes[1].cx.storage.committed.len(), 0);
    net.disconnect(0, 1);
    connect(&mut net, 2, 1);
    assert_eq!(frames(&net, 2, 1, MessageType::FolderKey), 1);
    assert_eq!(state(&net, 1), FolderState::UpToDate);
    assert_eq!(stored_key(&net, 1), Some(vk()));
}

#[test]
fn what_went_during_the_wait_is_put_back_however_much_was_told() {
    // Told of none, of some, or of more than is kept; and the write key comes
    // with a restart instead of the verification key from a peer, or right
    // after it.
    for told in [0, 3, crate::local::MAX_WAITING + 50] {
        for (learns, restarts) in [(true, false), (false, true), (true, true)] {
            let mut net = writer_and(folder_key(1, 2));
            net.nodes[1].cx.files.edited = true;
            let files: Vec<String> = (0..12).map(|n| format!("d/f{n:02}")).collect();
            for path in &files {
                write(&mut net, 0, path, path.as_bytes()).unwrap();
            }
            connect(&mut net, 0, 1);
            net.advance(Duration::from_secs(20));
            let all = net.nodes[1].cx.files.paths(&folder());
            assert!(all.len() >= 14, "all came");
            net.disconnect(0, 1);
            net.nodes[1].cx.storage.flip(&verifying_key(&folder()));
            net.restart(1, with(1, bare(2)));
            let disk = &mut net.nodes[1].cx.files;
            disk.log.clear();
            for path in files.iter().map(String::as_str).chain(["d", "a.txt"]) {
                disk.edit(folder(), path, None);
            }
            for n in 0..told {
                let other = format!("z{n}");
                reports(&mut net, files.get(n).unwrap_or(&other));
            }
            net.advance(Duration::from_secs(30));
            assert!(net.nodes[1].cx.files.log.is_empty(), "asks for nothing");
            if learns {
                // The disk has answered nothing when it stops.
                net.nodes[1].cx.files.by_hand = restarts;
                connect(&mut net, 0, 1);
                assert_ne!(state(&net, 1), FolderState::WaitingForKey);
            }
            if restarts {
                net.disconnect(0, 1);
                net.nodes[1].cx.files.by_hand = false;
                net.restart(1, with(1, folder_key(1, 1)));
                connect(&mut net, 0, 1);
            }
            net.advance(Duration::from_secs(60));
            let case = format!("{told} {learns} {restarts}");
            assert_eq!(net.nodes[1].cx.files.paths(&folder()), all, "{case}");
            for node in &net.nodes {
                let view = node.engine.folder(&folder()).unwrap();
                assert_eq!(view.records.len(), 14, "{case}");
            }
            honest(&net);
        }
    }
}

/// What the store says of the files is not believed once the key was lost: an
/// entry of a file that no version names goes when the key comes.
#[test]
fn an_entry_of_no_file_goes_when_the_key_comes_again() {
    let mut net = synced(2);
    let store = &mut net.nodes[1].cx.storage.committed;
    let entry = store[&entry_key(&folder(), "a.txt")].clone();
    let stale = entry_key(&folder(), "gone.txt");
    store.insert(stale.clone(), entry);
    net.nodes[1].cx.storage.flip(&verifying_key(&folder()));
    net.restart(1, with(1, bare(2)));
    assert_eq!(state(&net, 1), FolderState::WaitingForKey);
    connect(&mut net, 0, 1);
    caught_up(&net, 1);
    let store = &net.nodes[1].cx.storage.committed;
    assert!(!store.contains_key(&stale));
    assert!(store.contains_key(&entry_key(&folder(), "a.txt")));
}

/// Nothing says whether a key was stored: the issue is that the store cannot be
/// read, though it holds no record.
#[test]
fn a_key_that_cannot_be_read_is_an_unreadable_store_though_it_holds_no_record() {
    let mut net = writer_and(bare(2));
    net.nodes[1].cx.storage.get_fails = true;
    net.restart(1, with(1, bare(2)));
    assert_eq!(issues(&net, 1), [IssueKind::Unreadable]);
    net.nodes[1].cx.storage.get_fails = false;
    connect(&mut net, 0, 1);
    caught_up(&net, 1);
    assert_eq!(issues(&net, 1), []);
}

/// The disk told of the engine's directories while the key was awaited. They
/// are no person's for that, and go with their last file before any walk.
#[test]
fn a_directory_told_of_during_the_wait_goes_with_its_last_file() {
    let mut net = writer_and(folder_key(1, 2));
    net.nodes[1].cx.files.edited = true;
    write(&mut net, 0, "made/deep/c.txt", b"c").unwrap();
    connect(&mut net, 0, 1);
    net.disconnect(0, 1);
    net.nodes[1].cx.storage.flip(&verifying_key(&folder()));
    net.restart(1, with(1, bare(2)));
    let all = net.nodes[1].cx.files.paths(&folder());
    assert_eq!(all.len(), 5, "{all:?}");
    for path in &all {
        reports(&mut net, path);
    }
    net.with(0, |e, cx| e.delete(cx, folder(), "made/deep/c.txt", 1))
        .unwrap();
    // The walk that follows has to wait.
    let (made, outcome) = (false, Outcome::Later(Delay::Busy));
    net.nodes[1].cx.files.upset = Some(("list", Upset::Says { made, outcome }));
    connect(&mut net, 0, 1);
    let left = net.nodes[1].cx.files.paths(&folder());
    assert_eq!(left, ["a.txt", "b.txt"]);
    honest(&net);
}
