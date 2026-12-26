// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Regression tests, each named after the bug it pins: bugs of the engine that
//! the latest-only index has not made impossible. Each fails without its fix.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    reason = "test code"
)]

use core::time::Duration;
use std::collections::BTreeSet;

use licketysync_index::PeerState;
use licketysync_keys::chunk::{SealedChunk, seal_chunk};
use licketysync_keys::records::SignedRecord;
use licketysync_keys::{CipherHash, DeviceId, FolderId, RecordHash};
use licketysync_protocol::connection::Timing;
use licketysync_protocol::frame::{Frame, FrameKind, MessageType};
use licketysync_protocol::limits::MAX_PATH_BYTES;
use licketysync_protocol::record::Kind;

use crate::config::EngineConfig;
use crate::disk::{Delay, DiskEvent, Outcome, Seen};
use crate::inspect::Place;
use crate::issues::{IssueClass, IssueKind, StoreFailureCause, Subject};
use crate::place::FULL_RETRY;
use crate::rules::{conflict, conflict_at, conflict_in, file, heads};
use crate::runtime::{Instant, Peer, PeerId, Storage};
use crate::store::{chunk_key, held_key};
use crate::sync::disk::copy_name;
use crate::testkit::{Hold, Net, Upset, chunk_hash, config, folder_key, write_key};
use crate::tests::{folder, pair, state, write};
use crate::timers::Purpose;
use crate::{FolderState, WriteFailure};

pub(crate) fn key_config(n: u8) -> EngineConfig {
    config(n, vec![folder_key(1, 1)])
}

/// The first chunk `record` names, as node `i` holds the record.
pub(crate) fn first_chunk(net: &Net, i: usize, record: RecordHash) -> CipherHash {
    let view = net.nodes[i].engine.folder(&folder()).unwrap();
    let r = view.records.iter().find(|r| r.hash == record).unwrap();
    r.chunks[0].cipher_hash
}

/// Whether node `i` raised an issue naming a record, or a peer.
fn blames_anyone(net: &Net, i: usize) -> bool {
    net.nodes[i]
        .engine
        .issues()
        .list()
        .iter()
        .any(crate::issues::Issue::blames)
}

/// Whether node `i` raised the local issue naming `chunk`.
fn named_changed_at_rest(net: &Net, i: usize, chunk: CipherHash) -> bool {
    net.nodes[i]
        .engine
        .issues()
        .list()
        .iter()
        .any(|x| x.kind == IssueKind::LocalChunkCorrupt && x.subject == Subject::Chunk(chunk))
}

pub(crate) fn read(
    net: &Net,
    i: usize,
    record: RecordHash,
) -> Result<Vec<u8>, crate::inspect::ReadError> {
    let n = &net.nodes[i];
    n.engine.read_file(&n.cx.storage, &folder(), &record)
}

/// Node `from` sends node `to` a frame of a critical type nobody knows: a
/// fault only the sender can be blamed for.
fn misbehave(net: &mut Net, from: usize, to: usize) {
    let unknown_critical = Frame::new(0xfff0, vec![]).unwrap().encode();
    net.nodes[from]
        .cx
        .outbox
        .entry(PeerId::new(to as u64))
        .or_default()
        .extend(unknown_critical);
    net.settle();
}

#[test]
fn a_blob_changed_at_rest_is_fetched_again_after_a_restart_and_blames_no_record() {
    // E1, the restart path: a stored chunk is read again after a restart, and a
    // blob that changed in this device's storage is no record's fault.
    let mut net = pair();
    let content = vec![5u8; 2500];
    let hash = write(&mut net, 0, "a.bin", &content).unwrap();
    net.advance(Duration::from_secs(3));
    let chunk = first_chunk(&net, 1, hash);
    net.nodes[1].cx.storage.flip(&chunk_key(&folder(), &chunk));
    net.restart(1, key_config(1));
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    assert_eq!(read(&net, 1, hash), Ok(content), "the peer's copy came");
    assert!(
        !blames_anyone(&net, 1),
        "{:?}",
        net.nodes[1].engine.issues()
    );
    assert!(named_changed_at_rest(&net, 1, chunk));
    assert_eq!(state(&net, 1), FolderState::UpToDate);
}

/// Node 1 holds a file from node 0 and is cut from it; the file's first
/// chunk at node 1 is flipped at rest (or its reads fail), and node 2,
/// connected to node 1 alone, asks node 1 for it. Returns the record, the
/// chunk and node 1's commits before node 2 asked.
fn serve_a_bad_blob(net: &mut Net, flip: bool) -> (RecordHash, CipherHash, u64) {
    net.connect(0, 1);
    net.advance(Duration::from_secs(2));
    let hash = write(net, 0, "b.bin", &[6u8; 1500]).unwrap();
    net.advance(Duration::from_secs(3));
    net.disconnect(0, 1);
    let chunk = first_chunk(net, 1, hash);
    if flip {
        net.nodes[1].cx.storage.flip(&chunk_key(&folder(), &chunk));
    } else {
        net.nodes[1].cx.storage.get_fails = true;
    }
    let commits = net.nodes[1].cx.storage.commits;
    net.connect(1, 2);
    net.advance(Duration::from_secs(2));
    net.nodes[1].cx.storage.get_fails = false;
    (hash, chunk, commits)
}

fn three() -> Net {
    Net::new(vec![key_config(0), key_config(1), key_config(2)])
}

#[test]
fn a_blob_changed_at_rest_while_serving_is_deleted_with_its_marker_and_fetched_again() {
    // E1, the serving path (TM-10): answered not found, forgotten, lacking,
    // deleted with its marker at node 1's next commit, and fetched again;
    // no record blamed.
    let mut net = three();
    let (hash, chunk, _) = serve_a_bad_blob(&mut net, true);
    let view = net.nodes[1].engine.folder(&folder()).unwrap();
    assert!(view.lacking.contains(&chunk) && !view.stored_chunks.contains(&chunk));
    assert!(named_changed_at_rest(&net, 1, chunk));
    assert!(read(&net, 2, hash).is_err(), "nobody had a good copy yet");
    write(&mut net, 1, "other.txt", b"other").unwrap();
    let s = &net.nodes[1].cx.storage;
    assert_eq!(s.get(&chunk_key(&folder(), &chunk)), Ok(None));
    assert_eq!(s.get(&held_key(&folder(), &chunk)), Ok(None), "the marker");
    net.connect(0, 1);
    net.advance(Duration::from_secs(10));
    for i in [1, 2] {
        assert_eq!(read(&net, i, hash), Ok(vec![6u8; 1500]), "node {i}");
        assert!(!blames_anyone(&net, i), "node {i}");
    }
}

#[test]
fn deleting_a_blob_changed_at_rest_takes_no_commit_of_its_own() {
    // At most one commit per handler: the deletion
    // rides the next commit node 1 makes anyway.
    let mut net = three();
    let (_, chunk, _) = serve_a_bad_blob(&mut net, true);
    write(&mut net, 1, "other.txt", b"other").unwrap();
    let s = &net.nodes[1].cx.storage;
    assert!(!s.committed.contains_key(&chunk_key(&folder(), &chunk)));
    assert!(!s.committed.contains_key(&held_key(&folder(), &chunk)));
    let carried = s
        .commit_log
        .iter()
        .find(|keys| keys.contains(&chunk_key(&folder(), &chunk)))
        .unwrap();
    assert!(
        carried.len() > 2,
        "the deletion rode a commit made anyway, not one of its own"
    );
}

#[test]
fn a_storage_read_error_while_serving_never_deletes_the_blob_or_raises_an_issue() {
    // A failed read is no sign the blob changed.
    let mut net = three();
    let (hash, chunk, _) = serve_a_bad_blob(&mut net, false);
    assert!(net.nodes[1].engine.counters().read_errors >= 1);
    assert!(!named_changed_at_rest(&net, 1, chunk));
    let view = net.nodes[1].engine.folder(&folder()).unwrap();
    assert!(
        view.lacking.contains(&chunk) && !view.stored_chunks.contains(&chunk),
        "forgotten as stored until it is read again"
    );
    write(&mut net, 1, "other.txt", b"other").unwrap();
    let s = &net.nodes[1].cx.storage;
    assert!(s.committed.contains_key(&chunk_key(&folder(), &chunk)));
    assert!(s.committed.contains_key(&held_key(&folder(), &chunk)));
    net.connect(0, 1);
    net.advance(Duration::from_secs(10));
    for i in [1, 2] {
        assert_eq!(read(&net, i, hash), Ok(vec![6u8; 1500]), "node {i}");
        assert!(net.nodes[i].engine.issues().list().is_empty(), "node {i}");
    }
}

#[test]
fn a_storage_read_error_during_a_rewrite_raises_no_issue() {
    // The write path: the blob is staged again, counted, no issue.
    let mut net = Net::new(vec![key_config(0)]);
    let content = vec![9u8; 1500];
    let first = write(&mut net, 0, "a.bin", &content).unwrap();
    net.nodes[0].cx.storage.get_fail_prefix = Some(b"e/c/".to_vec());
    let second = write(&mut net, 0, "b.bin", &content).unwrap();
    net.nodes[0].cx.storage.get_fail_prefix = None;
    // Two for the write's chunks, and the refresh after it reads them too.
    assert!(net.nodes[0].engine.counters().read_errors >= 2);
    assert!(net.nodes[0].engine.issues().list().is_empty());
    for record in [first, second] {
        assert_eq!(read(&net, 0, record), Ok(content.clone()));
    }
}

#[test]
fn a_failed_refetch_commit_never_counts_a_blob_changed_at_rest_as_stored_and_good() {
    // Node 0 finds its blob changed at rest after a
    // restart and asks node 1 again; only the handler that stages the good
    // copy fails its commit. The rollback leaves the bad blob and its
    // marker on disk, and undoing what the handler marked must leave it
    // lacking, though its positions are still verified.
    let mut net = pair();
    let content = vec![4u8; 2500];
    let hash = write(&mut net, 1, "r.bin", &content).unwrap();
    net.advance(Duration::from_secs(3));
    let chunk = first_chunk(&net, 0, hash);
    net.nodes[0].cx.storage.flip(&chunk_key(&folder(), &chunk));
    net.restart(0, key_config(0));
    net.advance(crate::engine::CHECK_SLOW);
    assert!(named_changed_at_rest(&net, 0, chunk));
    net.hold = Some(Hold::new(1, 0, MessageType::ChunkReply));
    net.connect(0, 1);
    net.nodes[0].cx.storage.commit_fails = true;
    net.release();
    assert!(matches!(state(&net, 0), FolderState::Paused(_)));
    let view = net.nodes[0].engine.folder(&folder()).unwrap();
    assert!(
        !view.stored_chunks.contains(&chunk) && view.lacking.contains(&chunk),
        "the bad blob is counted as stored"
    );
    net.nodes[0].cx.storage.commit_fails = false;
    net.advance(Duration::from_secs(15));
    assert_eq!(read(&net, 0, hash), Ok(content));
    assert_eq!(state(&net, 0), FolderState::UpToDate);
}

#[test]
fn a_rewrite_of_the_same_content_stages_a_blob_changed_at_rest_again() {
    // E1, the local-rewrite path: the book still counts the blob as stored,
    // and a new record naming it must not name a blob that changed.
    let mut net = Net::new(vec![key_config(0)]);
    let content = vec![7u8; 1500];
    let first = write(&mut net, 0, "a.bin", &content).unwrap();
    let chunk = first_chunk(&net, 0, first);
    net.nodes[0].cx.storage.flip(&chunk_key(&folder(), &chunk));
    let second = write(&mut net, 0, "b.bin", &content).unwrap();
    for record in [first, second] {
        assert_eq!(read(&net, 0, record), Ok(content.clone()));
    }
    assert!(named_changed_at_rest(&net, 0, chunk));
}

#[test]
fn a_chunk_that_arrives_for_a_hash_stored_already_is_dropped_and_counted() {
    // E2: once the chunk patience lets a second connection ask, the slower
    // answer finds the hash stored.
    let mut net = Net::new(vec![key_config(0)]);
    let hash = write(&mut net, 0, "c.bin", &[8u8; 500]).unwrap();
    let chunk = first_chunk(&net, 0, hash);
    let n = &mut net.nodes[0];
    let blob =
        n.cx.storage
            .get(&chunk_key(&folder(), &chunk))
            .unwrap()
            .unwrap();
    let commits = n.cx.storage.commits;
    let f = folder();
    n.engine.run(&mut n.cx, |e, cx, w| {
        e.on_chunk(cx, w, f, PeerId::new(9), chunk, &blob);
    });
    assert_eq!(n.engine.counters().late_chunks, 1);
    assert_eq!(n.cx.storage.commits, commits, "nothing staged");
}

#[test]
fn outsiders_with_fresh_device_keys_never_evict_an_issue_naming_a_key_holder() {
    // E4 (TM-22): a device ID is anyone's to mint, so a peer that proved no
    // key of a folder this device holds counts in the unproven class.
    let mut configs = vec![key_config(0), key_config(1)];
    for n in 2..19 {
        configs.push(config(n, vec![folder_key(2, 1)]));
    }
    let mut net = Net::new(configs);
    net.connect(0, 1);
    net.advance(Duration::from_secs(2));
    misbehave(&mut net, 1, 0);
    for n in 2..19 {
        net.connect(0, n);
        misbehave(&mut net, n, 0);
    }
    let issues = net.nodes[0].engine.issues();
    let proven = issues.of(IssueClass::ProvenPeer);
    assert_eq!(proven.len(), 1, "{issues:?}");
    assert!(matches!(
        proven[0].issue.subject,
        Subject::Peer { peer, holder: true, device: Some(_) } if peer == PeerId::new(1)
    ));
    let unproven = issues.of(IssueClass::UnprovenPeer);
    assert_eq!(unproven.len(), 1);
    assert_eq!(unproven[0].count, 17);
    assert_eq!(issues.overflow_total(), 0);
}

/// `n` directories written on node `i`.
fn mkdirs(net: &mut Net, i: usize, from: usize, n: usize) {
    let f = folder();
    for d in from..from + n {
        net.with(i, |e, cx| e.mkdir(cx, f, &format!("d{d}"), 0))
            .unwrap();
    }
}

/// Node 1 met node 0 (and `others`), so each holds the other's cursor, and
/// is cut from them; node 0 then writes `n` directories, which `others`
/// take. Node 0 (and every other) paces its replies one page per send poll;
/// node 1 asks for pages of 64 and probes its store every `probe`. When node
/// 1 reconnects, its round's Since reply brings the `n` records in pages.
fn met_then_apart(n: usize, others: &[usize], probe: Duration) -> Net {
    let mut configs = Vec::new();
    for i in 0..=others.iter().copied().max().unwrap_or(1).max(1) {
        let mut c = key_config(i as u8);
        if i == 1 {
            c.max_records = 64;
            c.resume_probe = probe;
        } else {
            c.send_budget = 1;
        }
        configs.push(c);
    }
    let mut net = Net::new(configs);
    mkdirs(&mut net, 0, 0, 1);
    net.connect(0, 1);
    for &o in others {
        net.connect(1, o);
        net.connect(0, o);
    }
    net.advance(Duration::from_secs(15));
    assert_eq!(state(&net, 1), FolderState::UpToDate);
    net.disconnect(0, 1);
    for &o in others {
        net.disconnect(1, o);
    }
    mkdirs(&mut net, 0, 1, n);
    net.advance(Duration::from_secs(15));
    net
}

#[test]
fn a_pause_that_ends_during_a_reply_voids_the_reply_and_blames_nobody() {
    // On the new exchange: 200 records in a Since reply of
    // pages of 64, one page every send poll; the first page fails to store,
    // the pause ends 75 ms later, mid-reply. The reply's later pages are
    // reported skipped, unjudged, up to its last, and the round owed brings
    // them; nobody is blamed.
    let mut net = met_then_apart(200, &[], Duration::from_millis(75));
    net.nodes[1].cx.storage.fail_prefix = Some((b"e/r/".to_vec(), 1));
    net.connect(0, 1);
    net.advance(Duration::from_secs(30));
    for i in [0, 1] {
        let e = &net.nodes[i].engine;
        assert_eq!(e.counters().blaming_closes(), 0, "node {i}");
        assert!(!blames_anyone(&net, i), "node {i}: {:?}", e.issues());
    }
    let e = &net.nodes[1].engine;
    assert!(
        e.counters().void_reply_pages >= 1,
        "a page came after the resume: {:?}",
        e.counters()
    );
    assert_eq!(e.folder(&folder()).unwrap().records.len(), 201);
    assert_eq!(state(&net, 1), FolderState::UpToDate);
}

#[test]
fn void_pages_after_a_resume_never_keep_another_connections_owed_round_from_counting() {
    // Two peers, on the new exchange: node 1 comes back to
    // node 2 and node 0 at once; node 0's Since reply is paced and its first
    // page fails to store; the pause ends 75 ms later and the round owed to
    // node 2 begins, held by node 2 a second (INDEX_REQUEST_MIN_INTERVAL)
    // while node 0's void pages arrive. A void page moves nothing: node 2's
    // round ends caught up, and the folder is Up to date.
    let mut net = met_then_apart(200, &[2], Duration::from_millis(75));
    net.nodes[1].cx.storage.fail_prefix = Some((b"e/r/".to_vec(), 1));
    net.connect(1, 2);
    net.connect(0, 1);
    net.advance(Duration::from_secs(30));
    let e = &net.nodes[1].engine;
    assert!(e.counters().void_reply_pages >= 1, "{:?}", e.counters());
    assert_eq!(e.folder(&folder()).unwrap().records.len(), 201);
    assert_eq!(state(&net, 1), FolderState::UpToDate);
}

#[test]
fn void_pages_from_one_server_never_keep_the_folder_syncing_with_three_nodes() {
    // Three nodes, on the new exchange: nodes 0 and 2 hold
    // the same 300 new records, and node 1 comes back to both, in Since
    // pages of 64 paced one per send poll; its first put fails and the pause
    // ends mid-reply.
    let mut net = met_then_apart(300, &[2], Duration::from_millis(75));
    assert_eq!(state(&net, 2), FolderState::UpToDate);
    net.nodes[1].cx.storage.fail_prefix = Some((b"e/r/".to_vec(), 1));
    net.connect(0, 1);
    net.connect(1, 2);
    net.advance(Duration::from_secs(60));
    for i in 0..3 {
        let e = &net.nodes[i].engine;
        assert_eq!(e.counters().blaming_closes(), 0, "node {i}");
        assert_eq!(e.folder(&folder()).unwrap().records.len(), 301, "node {i}");
        assert_eq!(state(&net, i), FolderState::UpToDate, "node {i}");
    }
    assert!(net.nodes[1].engine.counters().void_reply_pages >= 1);
}

#[test]
fn a_failed_handler_owes_a_round_to_every_folder_whose_records_it_skipped() {
    // E6: one handler brings pages of two folders; the first page's put
    // fails, so the other folder's page is not judged. That folder staged
    // nothing and is not paused, so nothing else would bring its records
    // back.
    let keys = || vec![folder_key(1, 1), folder_key(2, 1)];
    let (fa, fb) = (folder_key(1, 1).folder_id(), folder_key(2, 1).folder_id());
    let mut net = Net::new(vec![config(0, keys()), config(1, keys())]);
    for f in [fa, fb] {
        for i in 0..3 {
            net.with(0, |e, cx| e.mkdir(cx, f, &format!("d{i}"), 0))
                .unwrap();
        }
    }
    net.nodes[1].cx.storage.fail_prefix = Some((b"e/r/".to_vec(), 1));
    net.connect(0, 1);
    let view = |net: &Net, f: &FolderId| net.nodes[1].engine.folder(f).unwrap();
    let paused: Vec<FolderId> = [fa, fb]
        .into_iter()
        .filter(|f| matches!(view(&net, f).state, FolderState::Paused(_)))
        .collect();
    assert_eq!(paused.len(), 1, "both pages came in one handler");
    let other = if paused[0] == fa { fb } else { fa };
    assert!(
        view(&net, &other).records.is_empty(),
        "its page was skipped"
    );
    assert!(
        matches!(view(&net, &other).state, FolderState::Syncing { .. }),
        "not caught up: {:?}",
        view(&net, &other).state
    );
    assert_eq!(
        net.nodes[1].engine.counters().rounds_owed,
        1,
        "a round owed to the skipped folder, before any resume"
    );
    net.advance(Duration::from_secs(15));
    for f in [fa, fb] {
        let v = view(&net, &f);
        assert_eq!((v.records.len(), v.state), (3, FolderState::UpToDate));
    }
}

#[test]
fn a_pause_clears_caught_up_so_a_resumed_folder_reads_syncing_until_its_owed_round() {
    // E6: Up to date only once a round that began after the pause completes.
    let mut net = pair();
    assert_eq!(state(&net, 1), FolderState::UpToDate);
    net.nodes[1].cx.storage.full = true;
    write(&mut net, 0, "p.txt", b"p").unwrap();
    assert_eq!(state(&net, 1), FolderState::Paused(StoreFailureCause::Full));
    net.nodes[1].cx.storage.full = false;
    // The probe resumes the folder; nothing is delivered yet, so the round
    // owed has not completed.
    let n = &mut net.nodes[1];
    n.engine.run(&mut n.cx, |e, cx, w| e.probe(cx, w));
    assert!(
        matches!(
            state(&net, 1),
            FolderState::Syncing {
                rounds_pending: 1,
                ..
            }
        ),
        "{:?}",
        state(&net, 1)
    );
    net.advance(Duration::from_secs(15));
    assert_eq!(state(&net, 1), FolderState::UpToDate);
}

#[test]
fn a_round_that_completes_while_paused_does_not_count_as_caught_up() {
    // On the new exchange: a Since reply that began before the
    // pause and ends during it brought pages the folder did not judge; its
    // round is never caught up (the connection's rule for a round that
    // skipped a record), and the resumed folder reads Syncing until the
    // round owed ends caught up.
    let mut net = met_then_apart(200, &[], Duration::from_secs(5));
    net.nodes[1].cx.storage.fail_prefix = Some((b"e/r/".to_vec(), 1));
    net.connect(0, 1);
    net.advance(Duration::from_secs(1));
    assert!(matches!(state(&net, 1), FolderState::Paused(_)));
    assert_eq!(
        net.nodes[1].engine.counters().void_reply_pages,
        3,
        "the three pages after the one whose put failed"
    );
    // The probe resumes the folder; nothing is delivered yet.
    let n = &mut net.nodes[1];
    n.engine.run(&mut n.cx, |e, cx, w| e.probe(cx, w));
    assert!(
        matches!(
            state(&net, 1),
            FolderState::Syncing {
                rounds_pending: 1,
                ..
            }
        ),
        "{:?}",
        state(&net, 1)
    );
    net.advance(Duration::from_secs(20));
    assert_eq!(state(&net, 1), FolderState::UpToDate);
    assert_eq!(
        net.nodes[1].engine.folder(&folder()).unwrap().records.len(),
        201
    );
}

#[test]
fn a_commit_that_fails_after_its_puts_leaves_no_record_in_memory_ahead_of_disk() {
    // E8: after a failed commit, memory holds nothing the disk lost (the
    // index's transaction is dropped, which undoes it).
    let mut net = pair();
    net.nodes[1].cx.storage.commit_fails = true;
    let hash = write(&mut net, 0, "x.txt", b"x").unwrap();
    let held = |net: &Net| {
        net.nodes[1]
            .engine
            .folder(&folder())
            .unwrap()
            .records
            .iter()
            .any(|r| r.hash == hash)
    };
    assert!(
        matches!(state(&net, 1), FolderState::Paused(StoreFailureCause::Io)),
        "{:?}",
        state(&net, 1)
    );
    assert!(!held(&net), "memory dropped what the failed commit lost");
    net.nodes[1].cx.storage.commit_fails = false;
    net.advance(Duration::from_secs(15));
    assert!(held(&net), "the round owed brought it back");
    net.restart(1, key_config(1));
    assert!(held(&net), "and this time it is on disk");
}

#[test]
fn a_folder_past_the_open_limit_of_a_connection_is_counted_and_named() {
    // A peer refuses a proof once 64 folders are open on the
    // connection (protocol.md 3.5 step 6), so a device sharing 65 folders
    // with one peer syncs 64 of them with it; the 65th must not go unseen.
    let keys = || -> Vec<_> { (1..=65u8).map(|n| folder_key(n, 1)).collect() };
    let mut net = Net::new(vec![config(0, keys()), config(1, keys())]);
    net.connect(0, 1);
    net.advance(Duration::from_secs(2));
    for i in [0, 1] {
        let e = &net.nodes[i].engine;
        assert_eq!(e.counters().open_limit_refusals, 1, "node {i}");
        let named: Vec<FolderId> = e
            .issues()
            .list()
            .iter()
            .filter(|x| x.kind == IssueKind::OpenLimit)
            .filter_map(|x| x.folder)
            .collect();
        assert_eq!(named.len(), 1, "node {i}");
        let left_out = e.folder(&named[0]).unwrap().state;
        assert!(
            matches!(left_out, FolderState::Syncing { open_on: 0, .. }),
            "{left_out:?}"
        );
        let up_to_date = e
            .folder_ids()
            .filter(|f| e.folder(f).unwrap().state == FolderState::UpToDate)
            .count();
        assert_eq!(up_to_date, 64, "node {i}");
    }
}

/// What runs at a chunk request's patience deadline besides its timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AtDeadline {
    /// Nothing: the patience timer alone.
    Alone,
    /// The Status ticks of the connections node 2 opened as it asked, which
    /// fall on that instant. The test net fires the timers due at one
    /// instant in node order, so node 1's Status reaches node 2 before any
    /// of node 2's own timers fires.
    StatusTick,
    /// A handler with nothing to do, this many nanoseconds after the
    /// deadline, before the timer fires (late, as a runtime may fire it).
    Idle(u64),
    /// Node 0's second frame of an unknown non-critical type, which is only
    /// counted (protocol.md 5), this many nanoseconds after the deadline.
    Frame(u64),
}

/// A frame of a type nobody knows that a receiver may ignore.
fn unknown_non_critical() -> Vec<u8> {
    Frame::new(0x7ff0, vec![]).unwrap().encode()
}

/// The deadline node `i`'s timer for `purpose` is armed at, if it is.
fn armed_at(net: &Net, i: usize, purpose: Purpose) -> Option<u64> {
    let n = &net.nodes[i];
    let id = n.engine.timers.id_of(purpose)?;
    n.cx.timers.get(&id).map(|at| at.as_nanos())
}

/// Fires node `i`'s timers due at `at`, where the net's clock is, lowest id
/// first, settling after each: what `Net::advance` does at that instant
/// for node `i` before any node after it.
fn fire_due(net: &mut Net, i: usize, at: u64) {
    loop {
        let n = &mut net.nodes[i];
        let due = n.cx.timers.iter().filter(|(_, t)| t.as_nanos() == at);
        let Some(id) = due.map(|(id, _)| *id).min() else {
            return;
        };
        n.cx.timers.remove(&id);
        n.engine.on_timer(&mut n.cx, id);
        net.settle();
    }
}

/// Nodes 0 and 1 hold the one chunk of a file, and node 2 has asked node 0
/// for it; node 0's answer, and all it sends node 2 after it, is held back
/// for good, and node 2 may not ask node 1 yet. For
/// [`AtDeadline::StatusTick`] node 2 asked as it met node 0; otherwise the
/// three met 2 s before node 0 wrote the file, so that no other timer falls
/// on the deadline. Returns the net, the record, its content and the
/// deadline.
fn asked_of_a_silent_peer(case: AtDeadline) -> (Net, RecordHash, Vec<u8>, u64) {
    let mut net = three();
    let content = vec![5u8; 500];
    net.connect(0, 1);
    let record = if case == AtDeadline::StatusTick {
        net.advance(Duration::from_secs(2));
        let record = write(&mut net, 0, "p.bin", &content).unwrap();
        net.advance(Duration::from_secs(3));
        net.hold = Some(Hold::new(0, 2, MessageType::ChunkReply));
        net.connect(0, 2);
        net.connect(1, 2);
        record
    } else {
        net.connect(0, 2);
        net.connect(1, 2);
        net.advance(Duration::from_secs(2));
        net.hold = Some(Hold::new(0, 2, MessageType::ChunkReply));
        write(&mut net, 0, "p.bin", &content).unwrap()
    };
    assert_eq!(
        read(&net, 1, record),
        Ok(content.clone()),
        "node 1 holds it"
    );
    assert!(read(&net, 2, record).is_err(), "node 1 is not asked yet");
    let asked = Instant::from_nanos(net.now);
    let wait = crate::inflight::patience(&Timing::SPEC);
    assert_eq!(wait, Duration::from_secs(60));
    let deadline = asked.saturating_add(wait);
    // A deadline past the clock's end would make the test wait it out.
    assert_eq!(deadline.as_nanos(), net.now + 60_000_000_000);
    assert_eq!(
        net.nodes[2].engine.in_flight.next_expiry(wait, asked),
        Some(deadline),
        "node 2 asked node 0 now"
    );
    (net, record, content, deadline.as_nanos())
}

#[test]
fn a_chunk_whose_patience_runs_out_while_another_handler_runs_is_offered_elsewhere() {
    // Node 0 takes node 2's request and never answers while it stays
    // connected, so once the request's patience runs out node 2 must ask
    // node 1 (`inflight`; TM-22). The patience timer was disarmed, the
    // passes never driven, whenever a handler other than its own ran at or
    // after the deadline before it fired: `InFlight::next_expiry` leaves out
    // an expiry at `now`, and `settle_states` cancelled the timer. So a
    // peer that never answers could keep the hash from the others by
    // sending frames that cost it nothing. `Alone` shows the timer is armed
    // at all.
    let cases = [
        AtDeadline::Alone,
        AtDeadline::StatusTick,
        AtDeadline::Idle(0),
        AtDeadline::Idle(1_000_000),
        AtDeadline::Frame(0),
        AtDeadline::Frame(1_000_000),
    ];
    let fetched: Vec<(AtDeadline, bool)> = cases
        .into_iter()
        .map(|case| {
            let (mut net, record, content, deadline) = asked_of_a_silent_peer(case);
            let from_0 = PeerId::new(0);
            if let AtDeadline::Frame(_) = case {
                // The first is answered Unsupported.
                let n = &mut net.nodes[2];
                n.engine
                    .on_message(&mut n.cx, from_0, &unknown_non_critical());
                net.settle();
            }
            net.advance(Duration::from_nanos(deadline - 1 - net.now));
            assert_eq!(
                armed_at(&net, 2, Purpose::ChunkPatience),
                Some(deadline),
                "{case:?}"
            );
            let due: usize = net
                .nodes
                .iter()
                .map(|n| {
                    n.cx.timers
                        .values()
                        .filter(|at| at.as_nanos() == deadline)
                        .count()
                })
                .sum();
            if case == AtDeadline::StatusTick {
                let own = |net: &Net| {
                    [PeerId::new(0), PeerId::new(1)].map(|p| armed_at(net, 2, Purpose::Wake(p)))
                };
                assert_eq!(own(&net), [Some(deadline); 2], "node 2's Status ticks");
                let heard = net.statuses(1, 2).len();
                net.now = deadline;
                for n in &mut net.nodes {
                    n.cx.now = deadline;
                }
                fire_due(&mut net, 0, deadline);
                fire_due(&mut net, 1, deadline);
                assert_eq!(
                    net.statuses(1, 2).len(),
                    heard + 1,
                    "node 1's Status reached node 2"
                );
                assert_eq!(
                    own(&net),
                    [Some(deadline); 2],
                    "before node 2's own timers fired"
                );
            } else {
                assert_eq!(due, 1, "{case:?}: the patience timer alone is due");
            }
            if let AtDeadline::Idle(late) | AtDeadline::Frame(late) = case {
                net.now = deadline + late;
                for n in &mut net.nodes {
                    n.cx.now = deadline + late;
                }
                let n = &mut net.nodes[2];
                let counted = n.engine.counters().unsupported;
                if let AtDeadline::Frame(_) = case {
                    n.engine
                        .on_message(&mut n.cx, from_0, &unknown_non_critical());
                    assert_eq!(n.engine.counters().unsupported, counted + 1, "{case:?}");
                } else {
                    n.engine.run(&mut n.cx, |_, _, _| ());
                }
                net.settle();
            }
            net.advance(Duration::from_secs(65));
            assert!(net.nodes[2].cx.connected.contains(&from_0), "{case:?}");
            assert!(
                !net.nodes[2].engine.timers.is_armed(Purpose::ChunkPatience),
                "{case:?}: nothing is left to wait for"
            );
            (case, read(&net, 2, record) == Ok(content))
        })
        .collect();
    assert!(fetched.iter().all(|(_, ok)| *ok), "{fetched:?}");
}

/// What node 1 of [`withheld_by_two`], which lacks the chunk, does a second
/// after each minute to be asked for it again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rejoin {
    /// Nothing: after its refusal its pass waits for a trigger.
    Nothing,
    /// It reconnects, which starts its pass afresh.
    Reconnect,
    /// It reports one more chunk stored in its next Status, a count a peer
    /// may raise at will, which triggers its next pass.
    MoreStored,
}

/// The hashes node `from` asked node `to` for, across every connection
/// between them, in order.
pub(crate) fn requested(net: &Net, from: usize, to: usize) -> Vec<CipherHash> {
    use licketysync_protocol::frame::FrameDecoder;
    let bytes = net.streams.get(&(from, to)).cloned().unwrap_or_default();
    let mut decoder = FrameDecoder::new(licketysync_protocol::limits::MAX_MESSAGE_SIZE);
    let mut input = bytes.as_slice();
    let mut out = Vec::new();
    while let Ok(Some(frame)) = decoder.next_frame(&mut input) {
        if frame.kind() == FrameKind::Known(MessageType::ChunkRequest) {
            out.extend(chunk_hash(&frame));
        }
    }
    out
}

/// The chunk requests node `from` sent node `to`, across every connection
/// between them.
fn chunk_requests(net: &Net, from: usize, to: usize) -> usize {
    requested(net, from, to).len()
}

/// Node 0 holds the one chunk of a file and never answers node 2's request
/// for it; node 1 lacks it and answers `CHUNK_NOT_FOUND`; node 3 holds it
/// and is honest. Node 2 meets them in that order, so node 1 is offered the
/// hash before node 3 whenever both may ask. Node 1 does `rejoin` a second
/// after each minute since node 2 asked node 0, for five minutes. Returns
/// whether node 2 held the file a second after the patience first ran out
/// and at the end, and the chunk requests it sent node 1 and node 3.
fn withheld_by_two(rejoin: Rejoin) -> (bool, bool, usize, usize) {
    let mut net = Net::new((0..4).map(key_config).collect());
    let content = vec![5u8; 500];
    net.connect(0, 3);
    for i in [0, 1, 3] {
        net.connect(i, 2);
    }
    net.advance(Duration::from_secs(2));
    net.hold = Some(Hold::new(0, 2, MessageType::ChunkReply));
    let record = write(&mut net, 0, "p.bin", &content).unwrap();
    assert_eq!(
        read(&net, 3, record),
        Ok(content.clone()),
        "node 3 holds it"
    );
    assert!(read(&net, 1, record).is_err(), "node 1 lacks it");
    assert!(chunk_requests(&net, 1, 2) > 0, "node 2 refused node 1");
    assert_eq!(
        net.nodes[1].engine.in_flight.entries(),
        (0, 1),
        "a request refused goes once its handler ends; the hash, still lacking, keeps its place"
    );
    let asked = net.now;
    let wait = crate::inflight::patience(&Timing::SPEC);
    assert_eq!(
        net.nodes[2]
            .engine
            .in_flight
            .next_expiry(wait, Instant::from_nanos(asked)),
        Some(Instant::from_nanos(asked).saturating_add(wait)),
        "node 2 asked node 0 now"
    );
    let mut first = false;
    for minute in 1..=5 {
        let at = asked + minute * wait.as_nanos() as u64 + 1_000_000_000;
        net.advance(Duration::from_nanos(at - net.now));
        if minute == 1 {
            first = read(&net, 2, record) == Ok(content.clone());
        }
        match rejoin {
            Rejoin::Nothing => {}
            Rejoin::Reconnect => {
                net.disconnect(1, 2);
                net.connect(1, 2);
            }
            Rejoin::MoreStored => {
                net.with(1, |e, cx| {
                    e.run(cx, |e, cx, w| e.notify_stored(cx, w, folder(), 1))
                });
            }
        }
    }
    assert!(
        net.nodes[2].cx.connected.contains(&PeerId::new(0)),
        "node 0 stayed connected"
    );
    let last = read(&net, 2, record) == Ok(content);
    (
        first,
        last,
        chunk_requests(&net, 2, 1),
        chunk_requests(&net, 2, 3),
    )
}

#[test]
fn a_chunk_one_peer_withholds_is_asked_of_an_honest_holder_once_another_refuses_it() {
    // The control for the two below: node 1 refuses once and does nothing
    // more. Its refusal dropped its request but left its ask time as the
    // whole hash's (`inflight`), so node 3 was asked only a second patience
    // later.
    let (first, last, to_1, to_3) = withheld_by_two(Rejoin::Nothing);
    assert!(
        first,
        "fetched as node 1 refused; at the end {last}; asked node 1 {to_1}, node 3 {to_3}"
    );
    assert_eq!((to_1, to_3), (1, 1));
}

#[test]
fn two_peers_never_keep_a_chunk_from_an_honest_holder_by_reconnecting() {
    // Node 0 takes the request and stays silent; node 1, which sorts before
    // node 3, is asked first at each expiry, refuses, and reconnects so that
    // its pass may ask again before node 3's. Each ask of node 1 restarted
    // the patience for every connection (`inflight`), so node 3 was never
    // asked: two key holders of any tier kept the hash from an
    // honest holder for as long as they liked.
    let (first, last, to_1, to_3) = withheld_by_two(Rejoin::Reconnect);
    assert!(first && last, "fetched; asked node 1 {to_1}, node 3 {to_3}");
    assert_eq!((to_1, to_3), (1, 1), "node 3 asked as node 1 refused");
}

#[test]
fn two_peers_never_keep_a_chunk_from_an_honest_holder_by_raising_chunks_stored() {
    // As above, but node 1 stays connected and triggers its next pass with
    // a Status that reports one more chunk stored (`protocol.md` 4.6,
    // "Passes").
    let (first, last, to_1, to_3) = withheld_by_two(Rejoin::MoreStored);
    assert!(first && last, "fetched; asked node 1 {to_1}, node 3 {to_3}");
    assert_eq!((to_1, to_3), (1, 1), "node 3 asked as node 1 refused");
}

/// How each of nodes 0 and 1 of [`taking_turns`] ends its turn holding the
/// hash, so that the other is asked next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EndTurn {
    /// It reconnects, which drops its request and starts its pass afresh.
    Reconnect,
    /// It answers `CHUNK_NOT_FOUND`, then reports one more chunk stored so
    /// that its pass may ask again.
    Refuse,
}

/// Node 3 writes a file of one chunk; nodes 0 and 1 lack it and take turns
/// holding node 2's request for it without answering, each ending its turn
/// (`end`) every 30 s, before its patience runs out, so that the other is
/// asked next. Node 2 met them in the order 0, 1, 3. Returns the turn after
/// which node 2 first held the file, if it did within five minutes, and the
/// chunk requests it sent each of nodes 0, 1 and 3.
fn taking_turns(end: EndTurn) -> (Option<u32>, [usize; 3]) {
    let mut net = Net::new((0..4).map(key_config).collect());
    let content = vec![6u8; 500];
    for i in [0, 1, 3] {
        net.connect(i, 2);
    }
    net.advance(Duration::from_secs(2));
    net.hold = Some(Hold::new(0, 2, MessageType::ChunkReply));
    let record = write(&mut net, 3, "q.bin", &content).unwrap();
    let asked = |net: &Net| [0, 1, 3].map(|to| chunk_requests(net, 2, to));
    assert_eq!(asked(&net), [1, 0, 0], "node 0 asked first");
    let mut held = None;
    for turn in 1..=10 {
        net.advance(Duration::from_secs(30));
        let (holder, other) = if turn % 2 == 1 { (0, 1) } else { (1, 0) };
        match end {
            EndTurn::Reconnect => {
                net.hold = Some(Hold::new(other, 2, MessageType::ChunkReply));
                net.disconnect(holder, 2);
                net.connect(holder, 2);
            }
            EndTurn::Refuse => {
                net.release_unsettled();
                net.hold = Some(Hold::new(other, 2, MessageType::ChunkReply));
                net.settle();
                net.with(holder, |e, cx| {
                    e.run(cx, |e, cx, w| e.notify_stored(cx, w, folder(), 1))
                });
            }
        }
        if held.is_none() && read(&net, 2, record) == Ok(content.clone()) {
            held = Some(turn);
        }
    }
    (held, asked(&net))
}

#[test]
fn two_peers_never_keep_a_chunk_from_an_honest_holder_by_taking_turns_reconnecting() {
    // Nodes 0 and 1, which node 2 met before node 3, hand the request back
    // and forth by reconnecting, each before its patience runs out: the
    // hash went to the first connection free to ask whenever the other's
    // request ended, so node 3 was never asked.
    let (held, asked) = taking_turns(EndTurn::Reconnect);
    assert_eq!(held, Some(2), "node 3 asked at the second turn: {asked:?}");
    assert_eq!(asked[2], 1, "{asked:?}");
}

#[test]
fn two_peers_never_keep_a_chunk_from_an_honest_holder_by_taking_turns_refusing() {
    // As above, each ending its turn with `CHUNK_NOT_FOUND` and a Status
    // that triggers its next pass.
    let (held, asked) = taking_turns(EndTurn::Refuse);
    assert_eq!(held, Some(2), "node 3 asked at the second turn: {asked:?}");
    assert_eq!(asked[2], 1, "{asked:?}");
}

/// What node `i` lacks of the folder.
fn lacking(net: &Net, i: usize) -> usize {
    net.nodes[i].engine.folder(&folder()).unwrap().lacking.len()
}

/// Node 3 writes a file of eight chunks, which node 1 fetches; then node 2
/// meets nodes 0, 1 and 3, in that order. Node 0 takes every request and
/// never answers. Node 1 advertises `max_requests_in_flight` 1 and, when
/// `slow`, answers each request 59 s after it was asked, inside the
/// patience. Returns, at 60 s and every 59 s after, until 296 s: the
/// seconds since node 2 met them, the chunk requests it sent nodes 0, 1 and
/// 3, and what it lacks.
fn one_slot_ahead(slow: bool) -> Vec<(u64, [usize; 3], usize)> {
    let mut configs: Vec<EngineConfig> = (0..4).map(key_config).collect();
    configs[1].max_requests_in_flight = 1;
    let mut net = Net::new(configs);
    net.connect(1, 3);
    net.advance(Duration::from_secs(2));
    let eight: Vec<u8> = (0..8 * 1024usize)
        .map(|i| (i.wrapping_mul(7) + i / 1024) as u8)
        .collect();
    write(&mut net, 3, "eight.bin", &eight).unwrap();
    net.advance(Duration::from_secs(2));
    assert_eq!(lacking(&net, 1), 0, "node 1 holds it");
    net.gate.rules.push((0, 2, MessageType::ChunkReply, None));
    if slow {
        net.gate.rules.push((1, 2, MessageType::ChunkReply, None));
    }
    for i in [0, 1, 3] {
        net.connect(i, 2);
    }
    let start = net.now;
    let step = |net: &Net| {
        let asked = [0, 1, 3].map(|to| chunk_requests(net, 2, to));
        ((net.now - start) / 1_000_000_000, asked, lacking(net, 2))
    };
    assert_eq!(step(&net), (0, [8, 0, 0], 8), "node 0 holds them all");
    net.advance(Duration::from_secs(60));
    let mut log = vec![step(&net)];
    for _ in 0..4 {
        net.advance(Duration::from_secs(59));
        net.deliver(1, 2, |_| true);
        log.push(step(&net));
    }
    assert_eq!(net.nodes[2].engine.counters().internal_errors, 0);
    log
}

#[test]
fn a_one_slot_peer_that_serves_slowly_keeps_no_batch_from_the_honest_holder() {
    // Once node 0's patience ran out, node 1 was first in line for all eight
    // hashes. Counted as able to ask while its one slot was taken, it kept the
    // turn at the seven it could not ask for: node 3 was never asked, and node
    // 2 got one chunk every 59 s.
    let log = one_slot_ahead(true);
    assert!(log[0].1[2] > 0, "node 3 asked at 60 s: {log:?}");
    assert_eq!((log[1].0, log[1].2), (119, 0), "all held by 119 s: {log:?}");
}

#[test]
fn a_one_slot_peer_next_in_line_leaves_the_rest_of_a_batch_to_the_honest_holder() {
    // As above with node 1 answering at once. It took the hashes one at a time
    // while node 3, with room for all, was asked for none.
    let log = one_slot_ahead(false);
    assert!(log[0].1[2] > 0, "node 3 asked at 60 s: {log:?}");
    assert_eq!((log[0].0, log[0].2), (60, 0), "all held at 60 s: {log:?}");
}

#[test]
fn a_turn_passes_on_when_a_pass_past_the_hash_comes_to_wait() {
    // Node 1's passes in folder one were driven while node 3, first in line
    // for h, still counted as able to ask; its pass, past h after an earlier
    // `CHUNK_NOT_FOUND`, came to wait without asking for it, and nothing drove
    // the passes again, so node 4, the honest holder after it, was never
    // asked. Node 3's pass got past h because folder two's passes ran first in
    // the handler that brought its refusal and filled its room, and later
    // handlers drove folder two alone.
    let ids = [1u8, 2].map(|s| folder_key(s, 1).folder_id());
    let (s1, s2) = if ids[0] > ids[1] { (1u8, 2u8) } else { (2, 1) };
    let (f1, f2) = (folder_key(s1, 1).folder_id(), folder_key(s2, 1).folder_id());
    assert!(f2 < f1, "folder two's passes run first");
    // Three one-chunk files of folder one, by cipher hash: h < j < p.
    let keys = write_key(s1).chunk_keys();
    let hash = |c: &Vec<u8>| seal_chunk(&keys, c).unwrap().cipher_hash;
    let mut contents: Vec<Vec<u8>> = (0u8..12).map(|i| vec![i; 600]).collect();
    contents.sort_by_key(hash);
    let (hc, jc, pc) = (
        contents[0].clone(),
        contents[1].clone(),
        contents[2].clone(),
    );
    let (h, j, p) = (hash(&hc), hash(&jc), hash(&pc));
    // The writer, the requester, a holder that never answers it, a peer
    // that lacks j, and an honest holder.
    let (writer, asker, silent, partial, honest) = (0, 1, 2, 3, 4);
    let both = |n: u8| config(n, vec![folder_key(s1, 1), folder_key(s2, 1)]);
    let mut configs = vec![
        config(0, vec![folder_key(s1, 1)]),
        both(1),
        config(2, vec![folder_key(s1, 1)]),
        both(3),
        config(4, vec![folder_key(s1, 1)]),
    ];
    configs[silent].max_requests_in_flight = 1;
    configs[partial].max_requests_in_flight = 2;
    let mut net = Net::new(configs);
    let write_in = |net: &mut Net, i: usize, f: FolderId, path: &str, content: &[u8]| {
        net.with(i, |eng, cx| eng.write_file(cx, f, path, content, 0))
            .unwrap();
    };
    let holds = |net: &Net, i: usize, f: FolderId, c: CipherHash| {
        let view = net.nodes[i].engine.folder(&f).unwrap();
        view.stored_chunks.contains(&c)
    };
    for i in [silent, partial, honest] {
        net.connect(writer, i);
    }
    net.advance(Duration::from_secs(2));
    write_in(&mut net, writer, f1, "h.bin", &hc);
    write_in(&mut net, writer, f1, "p.bin", &pc);
    net.advance(Duration::from_secs(5));
    net.disconnect(writer, partial);
    write_in(&mut net, writer, f1, "j.bin", &jc);
    net.advance(Duration::from_secs(5));
    net.disconnect(writer, silent);
    net.disconnect(writer, honest);
    assert!(
        holds(&net, partial, f1, h) && holds(&net, partial, f1, p) && !holds(&net, partial, f1, j)
    );
    assert!(
        [h, j, p]
            .iter()
            .all(|c| holds(&net, silent, f1, *c) && holds(&net, honest, f1, *c))
    );
    // Node 2 never answers node 1; node 3's chunk replies to node 1 wait,
    // and its chunk requests never arrive.
    net.gate.rules.extend([
        (silent, asker, MessageType::ChunkReply, None),
        (partial, asker, MessageType::ChunkReply, None),
        (partial, asker, MessageType::ChunkRequest, None),
    ]);
    net.connect(asker, silent);
    let t0 = net.now;
    assert_eq!(requested(&net, asker, silent), vec![h], "node 2 holds h");
    net.connect(asker, partial);
    assert_eq!(
        requested(&net, asker, partial),
        vec![j, p],
        "node 3 holds j and p"
    );
    net.connect(asker, honest);
    assert!(
        requested(&net, asker, honest).is_empty(),
        "nothing free for node 4"
    );
    // Node 3 writes eight chunks in folder two; its push of the records
    // waits too.
    net.gate
        .rules
        .push((partial, asker, MessageType::IndexRecords, None));
    let eight: Vec<u8> = (0..8 * 1024usize).map(|b| (b * 7 % 251) as u8).collect();
    write_in(&mut net, partial, f2, "q.bin", &eight);
    // Its `CHUNK_NOT_FOUND` for j and the records, in one message: folder
    // two's passes run first and fill its room.
    let refusal_and_records = |f: &Frame| {
        f.kind() == FrameKind::Known(MessageType::IndexRecords) || chunk_hash(f) == Some(j)
    };
    assert!(net.deliver(partial, asker, refusal_and_records) >= 2);
    net.gate.rules.retain(|r| r.2 != MessageType::IndexRecords);
    // Its other answers, as they come: each drives one folder's passes.
    for _ in 0..20 {
        let is_reply = |f: &Frame| f.kind() == FrameKind::Known(MessageType::ChunkReply);
        if net.deliver(partial, asker, is_reply) == 0 {
            break;
        }
    }
    // From here node 3 answers as it is asked.
    net.gate
        .rules
        .retain(|r| (r.0, r.2) != (partial, MessageType::ChunkReply));
    assert!(!holds(&net, asker, f1, h));
    let wait = crate::inflight::patience(&Timing::SPEC);
    let deadline = t0 + wait.as_nanos() as u64 + 1_000_000_000;
    net.advance(Duration::from_nanos(deadline - net.now));
    assert!(
        holds(&net, asker, f1, h),
        "fetched a second after the patience; asked node 4 for {:?}",
        requested(&net, asker, honest)
    );
    assert_eq!(net.nodes[asker].engine.counters().internal_errors, 0);
}

/// What [`behind_a_waiting_pass`] set up.
struct Behind {
    net: Net,
    x_record: RecordHash,
    x_content: Vec<u8>,
    x: CipherHash,
    y: CipherHash,
    /// A second after node 2's request to node 1 for x ran out of
    /// patience.
    deadline: u64,
}

impl Behind {
    /// Whether node 2 holds x.bin.
    fn fetched(&self) -> bool {
        read(&self.net, 2, self.x_record) == Ok(self.x_content.clone())
    }

    /// The requests for `chunk` node 2 sent node `to`.
    fn asked(&self, to: usize, chunk: CipherHash) -> usize {
        requested(&self.net, 2, to)
            .iter()
            .filter(|c| **c == chunk)
            .count()
    }
}

/// Node 3 writes x.bin, and node 2, which met node 1 first, asks node 1 for
/// its chunk; node 1, a read holder, never answers for it when `silent`
/// and answers everything else. Node 0 then writes y.bin and goes before
/// anyone fetched its chunk, so nodes 1 and 3, asked for y, refuse it, and
/// node 3's pass, which skipped x for node 1's request, waits for a trigger.
fn behind_a_waiting_pass(silent: bool) -> Behind {
    let (x_content, y_content) = (vec![7u8; 500], vec![8u8; 500]);
    let x = seal_chunk(&write_key(1).chunk_keys(), &x_content)
        .unwrap()
        .cipher_hash;
    let tier = |n: u8, t: u8| config(n, vec![folder_key(1, t)]);
    let mut net = Net::new(vec![tier(0, 1), tier(1, 2), tier(2, 1), tier(3, 1)]);
    if silent {
        net.gate
            .rules
            .push((1, 2, MessageType::ChunkReply, Some(x)));
    }
    net.connect(1, 2);
    net.connect(3, 2);
    net.advance(Duration::from_secs(2));
    let x_record = write(&mut net, 3, "x.bin", &x_content).unwrap();
    let x_asked = net.now;
    assert_eq!(first_chunk(&net, 3, x_record), x);
    net.advance(Duration::from_secs(10));
    net.gate.rules.extend([
        (0, 2, MessageType::ChunkReply, None),
        (0, 3, MessageType::ChunkReply, None),
    ]);
    net.connect(0, 2);
    net.connect(0, 3);
    net.advance(Duration::from_secs(2));
    let y_record = write(&mut net, 0, "y.bin", &y_content).unwrap();
    net.advance(Duration::from_secs(1));
    net.disconnect(0, 2);
    net.disconnect(0, 3);
    assert!(read(&net, 2, y_record).is_err() && read(&net, 3, y_record).is_err());
    let y = first_chunk(&net, 2, y_record);
    assert_waits(&net, 3, silent);
    let wait = crate::inflight::patience(&Timing::SPEC);
    let deadline = x_asked + wait.as_nanos() as u64 + 1_000_000_000;
    Behind {
        net,
        x_record,
        x_content,
        x,
        y,
        deadline,
    }
}

/// Node 2's pass to node `to` waits for a trigger, and skipped a hash for
/// another connection's request or turn when `skipped`.
fn assert_waits(net: &Net, to: u64, skipped: bool) {
    let n = &net.nodes[2];
    let c = &n.engine.conns[&PeerId::new(to)].protocol;
    let t = crate::engine::tick(&n.cx, PeerId::new(to));
    assert_eq!(
        c.chunk_position(t, &folder()),
        Err(licketysync_protocol::connection::SendError::PassWaiting),
        "node {to}'s pass waits"
    );
    assert_eq!(c.skipped(&folder()), skipped, "node {to}");
}

#[test]
fn a_chunk_comes_from_an_honest_holder_whose_pass_waits_when_nobody_withholds_it() {
    // The control for the tests below.
    let mut b = behind_a_waiting_pass(false);
    b.net.advance(Duration::from_nanos(b.deadline - b.net.now));
    assert!(b.fetched());
}

#[test]
fn one_silent_peer_never_keeps_a_chunk_from_an_honest_holder_whose_pass_waits() {
    // Node 3's pass waited for a trigger after its `CHUNK_NOT_FOUND` for y,
    // which nothing in a quiet folder brings, so node 2 never asked it for x
    // (not once in an hour) while node 1 held the request. The freed-hash
    // trigger gives node 3 its turn when node 1's patience runs out, its
    // pass having skipped x.
    let mut b = behind_a_waiting_pass(true);
    b.net.advance(Duration::from_nanos(b.deadline - b.net.now));
    assert!(b.fetched());
    assert_eq!((b.asked(1, b.x), b.asked(3, b.x)), (1, 1));
}

#[test]
fn two_peers_that_both_lack_a_chunk_never_trigger_each_others_passes_for_it() {
    // Nobody has y; nodes 1 and 3 refused it. With the freed-hash trigger
    // for any waiting connection first in line, each refusal left the other
    // first in line for y, and each was asked for it again every 30 s for
    // good, which also spent node 3's trigger window when x came free. Only
    // a pass that skipped a hash for another connection is owed the trigger,
    // and a connection is never owed it for a hash it refused last.
    let mut b = behind_a_waiting_pass(true);
    // Node 1 fetches nothing, so no Status of its with more chunks stored
    // (a trigger of another kind) restarts its pass.
    b.net
        .gate
        .rules
        .push((1, 2, MessageType::ChunkRequest, None));
    // Node 1 refused y, then node 3; node 0, asked last, never answered and
    // went, so y went round once more: to node 3 alone, whose pass waits
    // having skipped x (node 1's skipped nothing).
    let refused = (b.asked(1, b.y), b.asked(3, b.y));
    assert_eq!(refused, (1, 2), "each refused it once a round");
    b.net.advance(Duration::from_nanos(b.deadline - b.net.now));
    assert!(b.fetched(), "x at its deadline still");
    // The pass x's trigger started asked node 3 for y once more.
    assert_eq!((b.asked(1, b.y), b.asked(3, b.y)), (1, 3));
    b.net.advance(Duration::from_secs(300));
    assert_eq!((b.asked(1, b.y), b.asked(3, b.y)), (1, 3), "never again");
    assert_waits(&b.net, 1, false);
    assert_waits(&b.net, 3, false);
}

/// How node 0 of [`skipped_holder`] lets go of the hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LetGo {
    /// Its `CHUNK_NOT_FOUND`, held 59 s, inside the patience, then one more
    /// chunk reported stored, so that its pass may ask again.
    Refuse,
    /// A disconnect, 30 s in.
    Disconnect,
}

/// Node 3 writes h.bin, and node 2, which met node 0 first, asks node 0, which
/// has room for one request and never answers on its own. Node 1, which only
/// node 3 meets and which never answers, writes y.bin, so node 2 asks node 3
/// for y: node 3, whose pass skipped h for node 0's request, refuses it and
/// waits for a trigger. Node 0 then lets go of h (`let_go`). Returns the
/// seconds after node 0 was asked when node 2 first held h.bin, within five
/// minutes, and the requests for h node 2 sent node 3.
fn skipped_holder(let_go: LetGo) -> (Option<u64>, usize) {
    let mut configs: Vec<EngineConfig> = (0..4).map(key_config).collect();
    configs[0].max_requests_in_flight = 1;
    let mut net = Net::new(configs);
    net.gate.rules.extend([
        (0, 2, MessageType::ChunkReply, None),
        (1, 3, MessageType::ChunkReply, None),
    ]);
    net.connect(0, 2);
    net.connect(3, 2);
    net.advance(Duration::from_secs(2));
    let content = vec![9u8; 500];
    let record = write(&mut net, 3, "h.bin", &content).unwrap();
    let h = first_chunk(&net, 3, record);
    assert_eq!(requested(&net, 2, 0), vec![h], "node 0 holds it");
    let start = net.now;
    net.connect(1, 3);
    net.advance(Duration::from_secs(2));
    let y_record = write(&mut net, 1, "y.bin", &[4u8; 500]).unwrap();
    net.advance(Duration::from_secs(2));
    let y = first_chunk(&net, 2, y_record);
    assert!(requested(&net, 2, 3).contains(&y), "node 3 refused y");
    assert_waits(&net, 3, true);
    for second in 1..=300 {
        let at = start + second * 1_000_000_000;
        net.advance(Duration::from_nanos(at.saturating_sub(net.now)));
        match (let_go, second) {
            (LetGo::Refuse, 59) => {
                assert!(net.deliver(0, 2, |_| true) > 0);
                net.with(0, |e, cx| {
                    e.run(cx, |e, cx, w| e.notify_stored(cx, w, folder(), 1))
                });
            }
            (LetGo::Disconnect, 30) => net.disconnect(0, 2),
            _ => {}
        }
        if read(&net, 2, record) == Ok(content.clone()) {
            let asked = requested(&net, 2, 3).iter().filter(|c| **c == h).count();
            return (Some(second), asked);
        }
    }
    let asked = requested(&net, 2, 3).iter().filter(|c| **c == h).count();
    (None, asked)
}

#[test]
fn a_peer_that_refuses_a_chunk_it_held_and_asks_again_never_keeps_it_from_a_waiting_holder() {
    // Node 0 held h 59 s, inside its patience, refused it and asked again
    // once its pass was allowed: with only a held hash's patience or a
    // disconnect freeing it for a waiting connection, node 3, whose pass
    // waited, was never asked. A refusal frees it too.
    assert_eq!(skipped_holder(LetGo::Refuse), (Some(59), 1));
}

#[test]
fn a_peer_that_holds_a_chunk_and_disconnects_frees_it_to_a_waiting_holder() {
    assert_eq!(skipped_holder(LetGo::Disconnect), (Some(30), 1));
}

/// The bases on node `i`'s disk at `path`, and the records it holds.
fn disk_and_records(
    net: &Net,
    i: usize,
    path: &str,
) -> (Vec<(Place, RecordHash)>, Vec<RecordHash>) {
    let n = &net.nodes[i].engine;
    let bases = file(net, i, path).map(|v| v.bases).unwrap_or_default();
    let records = n
        .folder(&folder())
        .unwrap()
        .records
        .iter()
        .map(|r| r.hash)
        .collect();
    (bases, records)
}

#[test]
fn a_rename_of_a_path_to_itself_counts_no_engine_bug() {
    // Engine mutants batch 1 reviews, the bug: a rename onto its own path
    // built a version and a tombstone at that one path, which the index
    // refuses as one path twice in a batch (`WriteError::DuplicatePath`), so
    // the caller's mistake came back as `Internal` and counted an engine bug.
    // It is refused up front, as the caller's, and writes nothing.
    let mut net = Net::new(vec![key_config(0)]);
    let f = folder();
    let a = write(&mut net, 0, "a.txt", b"a").unwrap();
    let before = disk_and_records(&net, 0, "a.txt");
    assert_eq!(before.0, vec![(Place::Path, a)]);
    assert_eq!(
        net.with(0, |e, cx| e.rename(cx, f, "a.txt", "a.txt", 1)),
        Err(WriteFailure::RenameOntoItself)
    );
    assert_eq!(net.nodes[0].engine.counters().internal_errors, 0);
    assert_eq!(
        disk_and_records(&net, 0, "a.txt"),
        before,
        "nothing written"
    );
}

#[test]
fn a_rename_between_a_path_and_one_of_its_conflict_copies_counts_no_engine_bug() {
    // The same bug, found by reading. A rename writes each of its paths over
    // the heads on the disk there, so it first writes each conflict copy
    // beside either path as a version at the copy's name (4.4, "What becomes
    // of a conflict copy"). Renamed onto one of its copies' names, the path's
    // version and the copy's met at that name; a file written at a copy's
    // name and renamed onto the copy's path met the copy's version with its
    // tombstone. Each was `Internal`, an engine bug counted; each is refused
    // up front, as the caller's, and writes nothing.
    let (mut net, _, _) = conflict();
    let f = folder();
    let copy = file(&net, 0, "f.txt").unwrap().conflict_copies[0];
    let name = copy_name("f.txt", &copy).unwrap();
    let before = disk_and_records(&net, 0, "f.txt");
    assert!(
        before.0.contains(&(Place::Copy(name.clone()), copy)),
        "the copy is on node 0's disk"
    );
    assert_eq!(
        net.with(0, |e, cx| e.rename(cx, f, "f.txt", &name, 9)),
        Err(WriteFailure::RenameOntoItself),
        "onto the copy's name"
    );
    assert_eq!(
        disk_and_records(&net, 0, "f.txt"),
        before,
        "nothing written"
    );
    assert_eq!(
        net.with(0, |e, cx| e.rename(cx, f, &name, "f.txt", 9)),
        Err(WriteFailure::RenameOntoItself),
        "from the copy's name onto its path, with nothing written at the name: checked before \
         NoSuchPath, since the copy is no file of its own until a write over the path"
    );
    assert_eq!(
        disk_and_records(&net, 0, "f.txt"),
        before,
        "nothing written"
    );
    write(&mut net, 0, &name, b"named as the copy").unwrap();
    let before = disk_and_records(&net, 0, "f.txt");
    assert_eq!(
        net.with(0, |e, cx| e.rename(cx, f, &name, "f.txt", 9)),
        Err(WriteFailure::RenameOntoItself),
        "from the copy's name onto its path"
    );
    assert_eq!(
        disk_and_records(&net, 0, "f.txt"),
        before,
        "nothing written"
    );
    assert_eq!(net.nodes[0].engine.counters().internal_errors, 0);
}

#[test]
fn a_rename_between_two_paths_whose_conflict_copies_share_a_name_counts_no_engine_bug() {
    // A rename first writes each conflict copy beside either of its paths as a
    // version at the copy's name, so a copy beside each path under one name
    // met at that name (`WriteError::DuplicatePath`): `Internal`, an engine
    // bug counted. Two paths' copies share a name only if their record hashes
    // collide in 128 bits (`copy_name`), so the slot beside `g.txt` is
    // planted.
    let (mut net, _, _) = conflict();
    let f = folder();
    let copy = file(&net, 0, "f.txt").unwrap().conflict_copies[0];
    let name = copy_name("f.txt", &copy).unwrap();
    let g = write(&mut net, 0, "g.txt", b"g").unwrap();
    let index = &mut net.nodes[0].engine.folders.get_mut(&f).unwrap().index;
    let mut txn = index.begin();
    txn.set_base("g.txt", Place::Copy(name.clone()), Some(g))
        .unwrap();
    let (_, pending) = txn.finish();
    pending.commit();
    let before = [
        disk_and_records(&net, 0, "f.txt"),
        disk_and_records(&net, 0, "g.txt"),
    ];
    assert!(before[0].0.contains(&(Place::Copy(name.clone()), copy)));
    assert!(
        before[1].0.contains(&(Place::Copy(name), g)),
        "the planted slot"
    );
    assert_eq!(
        net.with(0, |e, cx| e.rename(cx, f, "f.txt", "g.txt", 9)),
        Err(WriteFailure::RenameOntoItself)
    );
    assert_eq!(net.nodes[0].engine.counters().internal_errors, 0);
    let after = [
        disk_and_records(&net, 0, "f.txt"),
        disk_and_records(&net, 0, "g.txt"),
    ];
    assert_eq!(after, before, "nothing written");
}

/// A path of `len` bytes: one directory of `d`s, then `name`.
fn long_path(len: usize, name: &str) -> String {
    format!("{}/{name}", "d".repeat(len - name.len() - 1))
}

/// What a shortened name of a conflict copy of `record` ends in:
/// ` (conflict `, the first 16 bytes of the record hash in lowercase hex,
/// `)`.
fn long_copy_tag(record: &RecordHash) -> String {
    use core::fmt::Write as _;
    let mut hex = String::new();
    for x in record.0.iter().take(16) {
        write!(hex, "{x:02x}").unwrap();
    }
    format!(" (conflict {hex})")
}

#[test]
fn a_conflict_at_a_path_of_4077_bytes_or_more_is_resolved_by_a_write() {
    // The bug: a conflict copy's name was its path with 20 bytes added, so
    // at a path of 4 077 bytes or more it passed the 4 096-byte limit, and
    // every write, delete, rename and mkdir of the path was refused with
    // `WriteFailure::Path(TooLong)` on every device that held the copy. The
    // name is now shortened to fit, its stem cut, its extension kept and 16
    // bytes of its record hash shown, and a write over the conflict turns
    // the copy into an ordinary file there (4.4, "What becomes of a conflict
    // copy"). The copy's own writer writes: a copy of its own that has a name
    // never refuses a write.
    let name = format!("{}.txt", "r".repeat(96));
    for len in [4_077, 4_096] {
        let path = long_path(len, &name);
        let (mut net, v2, _) = conflict_at(&path);
        let copy = file(&net, 0, &path).unwrap().conflict_copies[0];
        let (author, content) = if copy == v2 {
            (0, [2u8; 2000])
        } else {
            (1, [3u8; 2000])
        };
        let written = write(&mut net, author, &path, &[4u8; 2000]);
        assert!(written.is_ok(), "{len} bytes: {written:?}");
        let v4 = written.unwrap();
        net.advance(Duration::from_secs(5));
        let dir = path.strip_suffix(name.as_str()).unwrap();
        let copy_path = format!("{dir}{}.txt{}", "r".repeat(51), long_copy_tag(&copy));
        assert_eq!(copy_path.len(), len - 1, "{len} bytes");
        for i in 0..2 {
            assert_eq!(
                heads(&file(&net, i, &path).unwrap()),
                vec![v4],
                "{len} bytes, node {i}: the conflict is resolved"
            );
            let c = file(&net, i, &copy_path).unwrap();
            assert_eq!(c.heads.len(), 1, "{len} bytes, node {i}: an ordinary file");
            assert_eq!(read(&net, i, c.heads[0].hash), Ok(content.to_vec()));
            assert_eq!(net.nodes[i].engine.counters().internal_errors, 0);
        }
    }
}

#[test]
fn a_conflict_copy_that_no_name_fits_is_never_replaced_unseen() {
    // Where not one character of a copy's last component fits beside its
    // directories, the copy has no place on the disk, and it is counted.
    // Another device's write over the conflict is not refused: it covers
    // what is on its disk and leaves the copy a head, a conflict. The
    // copy's own writer refuses every write of the path: its record would
    // carry that device's later dot, by which any record built on it would
    // cover the copy unseen (4.4, "Coverage"; "Why it is safe" 3). Once the
    // other device deletes the path, the copy sits there on every disk, and
    // its writer's next write covers it.
    let path = long_path(MAX_PATH_BYTES, "f.txt");
    let (mut net, v2, mine) = conflict_at(&path);
    let copy = file(&net, 0, &path).unwrap().conflict_copies[0];
    let (author, other, shown) = if copy == v2 { (0, 1, mine) } else { (1, 0, v2) };
    for i in 0..2 {
        let f = file(&net, i, &path).unwrap();
        assert_eq!(
            f.bases,
            vec![(Place::Path, shown)],
            "node {i}: no copy slot"
        );
        assert!(
            net.nodes[i].engine.counters().copies_unplaced > 0,
            "node {i}"
        );
    }
    let f = folder();
    let refused = [
        net.with(author, |e, cx| e.write_file(cx, f, &path, b"x", 9)),
        net.with(author, |e, cx| e.mkdir(cx, f, &path, 9)),
        net.with(author, |e, cx| e.rename(cx, f, &path, "short", 9)),
        net.with(author, |e, cx| e.rename(cx, f, "short", &path, 9)),
    ];
    for r in refused {
        assert_eq!(r, Err(crate::WriteFailure::OwnVersionNotOnDisk));
    }
    // Later than both heads by its time, so first in display order.
    let v4 = net
        .with(other, |e, cx| e.write_file(cx, f, &path, &[4u8; 2000], 10))
        .unwrap();
    net.advance(Duration::from_secs(5));
    let mut both = vec![v4, copy];
    both.sort_unstable();
    for i in 0..2 {
        let v = file(&net, i, &path).unwrap();
        assert_eq!(heads(&v), both, "node {i}: the copy stays a head");
        assert_eq!(v.conflict_copies, vec![copy], "node {i}: a conflict");
        assert_eq!(net.nodes[i].engine.counters().internal_errors, 0);
    }
    net.with(other, |e, cx| e.delete(cx, f, &path, 11)).unwrap();
    net.advance(Duration::from_secs(5));
    for i in 0..2 {
        let v = file(&net, i, &path).unwrap();
        assert_eq!(v.current, Some(copy), "node {i}: the copy at the path");
        assert_eq!(v.bases, vec![(Place::Path, copy)], "node {i}: on the disk");
    }
    let v6 = write(&mut net, author, &path, &[6u8; 10]).unwrap();
    net.advance(Duration::from_secs(5));
    for i in 0..2 {
        let v = file(&net, i, &path).unwrap();
        assert_eq!(v.current, Some(v6), "node {i}");
        assert!(v.conflict_copies.is_empty(), "node {i}: resolved");
    }
}

/// A person deletes what is at `path` on node `n`'s disk, which reports it.
fn person_deletes(net: &mut Net, n: usize, path: &str) {
    net.nodes[n].cx.files.edit(folder(), path, None);
    let report = DiskEvent::Report {
        folder: folder(),
        path: path.to_owned(),
        seen: Seen::Absent,
        named: false,
    };
    net.with(n, |e, cx| e.disk_event(cx, report));
    net.advance(Duration::from_secs(10));
}

#[test]
fn a_file_deleted_over_a_version_of_this_devices_with_no_name_is_deleted_everywhere() {
    // The deletion was refused, and waited for ever: the file was gone here
    // and stayed on the other device. Now it is a tree delete of the file's
    // path, whose dot goes into no later write there, and the copy comes.
    let path = long_path(MAX_PATH_BYTES, "f.txt");
    let (mut net, v2, _) = conflict_at(&path);
    let copy = file(&net, 0, &path).unwrap().conflict_copies[0];
    let author = usize::from(copy != v2);
    person_deletes(&mut net, author, &path);
    for i in 0..2 {
        let v = file(&net, i, &path).unwrap();
        assert_eq!(v.bases, vec![(Place::Path, copy)], "node {i}: on the disk");
        assert!(v.conflict_copies.is_empty(), "node {i}");
        assert!(!net.nodes[i].engine.local_changes_pending(), "node {i}");
    }
    // Its writer has it on the disk again, and may write.
    let v4 = write(&mut net, author, &path, b"next").unwrap();
    net.advance(Duration::from_secs(5));
    for i in 0..2 {
        assert_eq!(heads(&file(&net, i, &path).unwrap()), [v4], "node {i}");
    }
}

/// Two nodes, a directory `d` of node 1's on both, and, on both, a file record
/// at `path` under node 0's ID whose content nobody has.
fn withheld_under_own_id(path: &str) -> Net {
    let own = crafted_file_with_no_chunk(path, device_of(0), PLANTED + 1, 0, b"none");
    let mut net = Net::new(vec![key_config(0), key_config(1)]);
    for i in 0..2 {
        plant_files(&mut net, i, core::slice::from_ref(&own), &[]);
    }
    net.connect(0, 1);
    net.advance(Duration::from_secs(3));
    for dir in BTreeSet::from(["d", path]) {
        net.with(1, |e, cx| e.mkdir(cx, folder(), dir, 1)).unwrap();
    }
    net.advance(Duration::from_secs(3));
    net
}

#[test]
fn a_refused_path_deleted_takes_no_file_beneath_it_that_was_still_to_come() {
    // A tree delete of the refused `d/p` had node 1's later record of `d/p`
    // itself in its vector, and covered `d/p/x`, whose content had not come.
    // Once `d/p/x` came or was deleted too, nothing refused the deletion of
    // `d/p` any more, yet it waited for the next start.
    for arrives in [true, false] {
        let mut net = withheld_under_own_id("d/p");
        let full = Upset::Says {
            made: false,
            outcome: Outcome::Later(Delay::Full),
        };
        net.nodes[0].cx.files.upset = Some(("fill", full));
        write(&mut net, 1, "d/p/x", b"late").unwrap();
        net.advance(Duration::from_secs(5));
        net.with(1, |e, cx| e.mkdir(cx, folder(), "d/p", 2))
            .unwrap();
        net.advance(Duration::from_secs(5));
        let x = file(&net, 0, "d/p/x").unwrap();
        assert!(x.bases.is_empty(), "still to come");
        let p = file(&net, 0, "d/p").unwrap();
        assert_eq!(p.bases.len(), 1, "the later record is on the disk");
        person_deletes(&mut net, 0, "d");
        assert!(net.nodes[0].engine.local_changes_pending(), "refused");
        if !arrives {
            net.with(1, |e, cx| e.delete(cx, folder(), "d/p/x", 3))
                .unwrap();
        }
        net.advance(FULL_RETRY.saturating_mul(2));
        for i in 0..2 {
            let x = file(&net, i, "d/p/x");
            let here = x.is_some_and(|v| v.current.is_some());
            assert_eq!(here, arrives, "node {i}");
            // The withheld version, and the directory while `d/p/x` needs it.
            let p = heads(&file(&net, i, "d/p").unwrap());
            assert_eq!(p.len(), 1 + usize::from(arrives), "node {i}");
        }
        assert!(!net.nodes[0].engine.local_changes_pending(), "{arrives}");
    }
}

#[test]
fn what_was_in_a_directory_whose_own_deletion_is_refused_is_deleted() {
    // The refusal, for node 0's later record of `d/b`, stopped before anything
    // beneath was looked at.
    let mut net = withheld_under_own_id("d");
    write(&mut net, 0, "d/b", b"b").unwrap();
    write(&mut net, 1, "d/a", b"a").unwrap();
    net.advance(Duration::from_secs(70));
    assert_eq!(file(&net, 0, "d/a").unwrap().bases.len(), 1, "on the disk");
    person_deletes(&mut net, 0, "d");
    for i in 0..2 {
        for path in ["d/a", "d/b"] {
            let v = file(&net, i, path);
            assert!(v.is_none_or(|v| v.current.is_none()), "node {i}: {path}");
        }
        let d = file(&net, i, "d").unwrap();
        assert_eq!(heads(&d).len(), 2, "node {i}: refused");
    }
}

#[test]
fn a_file_deleted_after_a_restored_backup_takes_no_earlier_version_still_to_come() {
    // Node 0 wrote `x/a`, was restored from a backup, and wrote it again: the
    // later record knows nothing of the earlier one, and a tree delete that
    // joins the later one's dot covers the earlier one.
    let own = device_of(0);
    let lost = crafted_file_with_no_chunk("x/a", own, PLANTED + 1, 0, b"lost");
    let (new, chunk) = crafted_file("x/a", own, PLANTED + 2, 1, b"new");
    let mut net = Net::new(vec![key_config(0), key_config(1)]);
    let records = [lost.clone(), new.clone()];
    for i in 0..2 {
        plant_files(&mut net, i, &records, core::slice::from_ref(&chunk));
    }
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    let a = file(&net, 0, "x/a").unwrap();
    assert_eq!(a.bases, vec![(Place::Path, new.hash())], "on the disk");
    person_deletes(&mut net, 0, "x/a");
    for i in 0..2 {
        let a = file(&net, i, "x/a").unwrap();
        assert!(heads(&a).contains(&lost.hash()), "node {i}: not taken");
    }
}

#[test]
fn a_directory_deleted_above_a_copy_with_no_name_never_takes_it() {
    // 4.4, "What becomes of a conflict copy", and "Why it is safe" 8a: a tree
    // delete of a directory above the path covers a copy that no name fits
    // once its join reaches a later record of the copy's writer beneath that
    // directory, and no device had the copy on its disk. So none is written:
    // the copy comes to the path on every device, later record or not, and
    // whoever deletes: the copy's writer, whose tombstone at the path is
    // refused, once kept the other version for ever, gone from its disk alone.
    for (later, by_author) in [(false, false), (true, false), (false, true), (true, true)] {
        let dir = "d".repeat(4_085);
        let path = format!("{dir}/f.txt");
        let f = folder();
        let mut net = pair();
        net.with(0, |e, cx| e.mkdir(cx, f, &dir, 0)).unwrap();
        net.advance(Duration::from_secs(3));
        let (mut net, v2, _) = conflict_in(net, &path);
        let copy = file(&net, 0, &path).unwrap().conflict_copies[0];
        assert_eq!(copy_name(&path, &copy), None, "no name fits");
        let author = usize::from(copy != v2);
        let deleter = if by_author { author } else { 1 - author };
        if later {
            write(&mut net, author, &format!("{dir}/g.txt"), b"later").unwrap();
            net.advance(Duration::from_secs(3));
        }
        person_deletes(&mut net, deleter, &dir);
        for i in 0..2 {
            let v = file(&net, i, &path).unwrap();
            assert!(
                v.conflict_copies.is_empty(),
                "node {i}: {later} {by_author}"
            );
            assert_eq!(v.current, Some(copy), "node {i}: the copy at the path");
            assert_eq!(v.bases, vec![(Place::Path, copy)], "node {i}: on the disk");
            let g = file(&net, i, &format!("{dir}/g.txt"));
            assert!(g.is_none_or(|v| v.current.is_none()), "node {i}: deleted");
            assert!(!net.nodes[i].engine.local_changes_pending(), "node {i}");
        }
    }
}

#[test]
fn a_directory_deleted_above_a_refused_path_never_takes_its_own_file_through_a_later_record() {
    // 4.4, "A tree delete" and "Why it is safe" 8a: node 0's file at `d/p` is
    // a copy that no name fits, a directory of node 1's being at the path, and
    // node 0 wrote in that directory later. A tree delete of `d/p` would join
    // that later record, and so cover the file, which no disk has. So none is
    // written: what is in the directory goes, and the file stays a version.
    let dir = "d".repeat(4_085);
    let path = format!("{dir}/p.txt");
    let inside = format!("{path}/x");
    let f = folder();
    let mut net = pair();
    net.with(0, |e, cx| e.mkdir(cx, f, &dir, 0)).unwrap();
    net.advance(Duration::from_secs(3));
    net.disconnect(0, 1);
    let own = write(&mut net, 0, &path, &[1u8; 2000]).unwrap();
    net.with(1, |e, cx| e.mkdir(cx, f, &path, 1)).unwrap();
    net.connect(0, 1);
    net.advance(Duration::from_secs(30));
    assert_eq!(copy_name(&path, &own), None, "no name fits");
    for i in 0..2 {
        let v = file(&net, i, &path).unwrap();
        assert_eq!(
            v.conflict_copies,
            vec![own],
            "node {i}: the directory shown"
        );
    }
    write(&mut net, 0, &inside, b"later").unwrap();
    net.advance(Duration::from_secs(3));
    person_deletes(&mut net, 0, &dir);
    for i in 0..2 {
        let v = file(&net, i, &path).unwrap();
        assert!(heads(&v).contains(&own), "node {i}: the file is a version");
        let x = file(&net, i, &inside);
        assert!(x.is_none_or(|v| v.current.is_none()), "node {i}: deleted");
        assert_eq!(net.nodes[i].engine.counters().internal_errors, 0);
    }
}

/// Node `n`'s device ID, from its config's device seed.
fn device_of(n: u8) -> DeviceId {
    let c = config(n, vec![]);
    licketysync_keys::device::DeviceKey::from_device_seed(&c.device_seed, c.signing)
        .unwrap()
        .device_id()
}

/// A file record of folder 1 at `path` by `device`, concurrent with every
/// other (an empty vector), whose one chunk is sealed from `content`; and
/// that sealed chunk.
fn crafted_file(
    path: &str,
    device: DeviceId,
    counter: u64,
    mtime_ns: i64,
    content: &[u8],
) -> (SignedRecord, SealedChunk) {
    let sealed = seal_chunk(&write_key(1).chunk_keys(), content).unwrap();
    let size = content.len() as u64;
    let record = signed_file(
        path,
        (device, counter),
        mtime_ns,
        size,
        &sealed,
        sealed.cipher_hash,
    );
    (record, sealed)
}

/// [`crafted_file`]'s record, its content claimed but its one chunk named
/// by a hash that no blob has.
fn crafted_file_with_no_chunk(
    path: &str,
    device: DeviceId,
    counter: u64,
    mtime_ns: i64,
    content: &[u8],
) -> SignedRecord {
    let sealed = seal_chunk(&write_key(1).chunk_keys(), content).unwrap();
    let size = content.len() as u64;
    signed_file(
        path,
        (device, counter),
        mtime_ns,
        size,
        &sealed,
        CipherHash([0xee; 32]),
    )
}

/// The signed file record of [`crafted_file`], of `size` bytes, by the
/// device and counter of `dot`, its chunk named `cipher_hash`.
fn signed_file(
    path: &str,
    dot: (DeviceId, u64),
    mtime_ns: i64,
    size: u64,
    sealed: &SealedChunk,
    cipher_hash: CipherHash,
) -> SignedRecord {
    use licketysync_protocol::record::{Chunk, Dot, IndexDraft, Kind, Meta, Vector};
    let key = write_key(1);
    IndexDraft {
        meta: Meta {
            path: path.to_owned(),
            kind: Kind::File,
            size,
            mtime_ns,
            mode: 0,
            plain_hashes: vec![sealed.plain_hash],
            written_at: 0,
            dot: Dot {
                device: dot.0,
                counter: dot.1,
            },
            vector: Vector::from_sorted(Vec::new()).unwrap(),
            deleted: false,
            tree: false,
        },
        chunks: vec![Chunk {
            cipher_hash,
            stored_len: u32::try_from(sealed.stored.len()).unwrap(),
        }],
        replaces: Vec::new(),
    }
    .sign(&key, &key.record_keys(), &mut |b: &mut [u8]| b.fill(0x5a))
    .unwrap()
}

/// Puts `records` and the blobs of `chunks` in node `i`'s committed store, as
/// held there in folder 1, and restarts it as a write holder, its paths
/// applied.
fn plant_files(net: &mut Net, i: usize, records: &[SignedRecord], chunks: &[SealedChunk]) {
    let f = folder();
    let committed = &mut net.nodes[i].cx.storage.committed;
    for (seq, r) in (1u64..).zip(records) {
        let mut value = seq.to_be_bytes().to_vec();
        value.extend_from_slice(&r.to_bytes());
        committed.insert(crate::store::record_key(&f, &r.hash()), value);
    }
    for c in chunks {
        committed.insert(chunk_key(&f, &c.cipher_hash), c.stored.clone());
        committed.insert(held_key(&f, &c.cipher_hash), Vec::new());
    }
    net.restart(i, key_config(u8::try_from(i).unwrap()));
    // The open leaves every path to the folder's next transaction, which a
    // write elsewhere runs.
    write(net, i, "elsewhere", b"e").unwrap();
}

/// The counters of the planted records: 2026-01-01, in microseconds.
const PLANTED: u64 = 1_767_225_600_000_000;
/// The modification times of node 0's copy and another device's of
/// `s.txt`, found by trying times until the two records' hashes shared
/// their first four bytes, and so their copy name. The other device's is the
/// later, and so its copy the first in display order.
const OWN_MTIME: i64 = 42_053;
const OTHER_MTIME: i64 = 67_153;

/// Finds the two times above, which change with the folder key's suite:
/// `cargo test -p licketysync-engine --lib times_that_give -- --ignored --nocapture`.
#[test]
#[ignore = "a search, run when the folder key's suite changes"]
#[expect(clippy::print_stderr, reason = "what it finds")]
fn times_that_give_two_copies_one_name() {
    use std::collections::HashMap;
    use std::sync::atomic::Ordering::Relaxed;
    let own = |time| crafted_file("s.txt", device_of(0), PLANTED + 2, time, b"one");
    let other = |time| crafted_file("s.txt", DeviceId([0x77; 32]), PLANTED + 3, time, b"two");
    let start = |(record, _): (SignedRecord, SealedChunk)| record.hash().0[..4].to_vec();
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    // By the first four bytes: node 0's time, and the other device's.
    let found = std::sync::Mutex::new((HashMap::new(), HashMap::new()));
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|threads| {
        for worker in 0..workers {
            let (found, done) = (&found, &done);
            threads.spawn(move || {
                for time in (0..1 << 20).skip(worker).step_by(workers) {
                    if done.load(Relaxed) {
                        return;
                    }
                    let (of_own, of_other) = (start(own(time)), start(other(time)));
                    let mut found = found.lock().unwrap();
                    found.0.insert(of_own.clone(), time);
                    found.1.insert(of_other.clone(), time);
                    for name in [of_own, of_other] {
                        if let (Some(own), Some(other)) = (found.0.get(&name), found.1.get(&name))
                            && own < other
                        {
                            eprintln!("OWN_MTIME = {own}, OTHER_MTIME = {other}");
                            done.store(true, Relaxed);
                        }
                    }
                }
            });
        }
    });
    assert!(done.into_inner(), "no two times below 2^20 give one name");
}

/// Nodes 0 and 1, apart, node 0 holding at `s.txt` a first version by a
/// third device and two conflict copies whose names are one: another
/// device's, first in display order of the two, and node 0's own. Returns
/// the net, the first version, the other's copy and node 0's.
fn copies_sharing_a_name() -> (Net, RecordHash, RecordHash, RecordHash) {
    let (first, a) = crafted_file(
        "s.txt",
        DeviceId([0x55; 32]),
        PLANTED + 1,
        1 << 30,
        b"first",
    );
    let (own, b) = crafted_file("s.txt", device_of(0), PLANTED + 2, OWN_MTIME, b"one");
    let (other, c) = crafted_file(
        "s.txt",
        DeviceId([0x77; 32]),
        PLANTED + 3,
        OTHER_MTIME,
        b"two",
    );
    assert_eq!(
        own.hash().0[..4],
        other.hash().0[..4],
        "the times give one name"
    );
    const { assert!(OWN_MTIME < OTHER_MTIME, "the other's copy is the first") };
    let mut net = Net::new(vec![key_config(0), key_config(1)]);
    let hashes = (first.hash(), other.hash(), own.hash());
    plant_files(&mut net, 0, &[first, own, other], &[a, b, c]);
    (net, hashes.0, hashes.1, hashes.2)
}

#[test]
fn a_copy_of_this_devices_that_shares_its_name_with_an_earlier_copy_is_never_replaced_unseen() {
    // The bug: two conflict copies of one path whose record hashes share
    // their first four bytes share one name, and so one slot, which went to
    // each in turn as the path was applied again. A write by the device that
    // wrote one of them was refused only when its copy had no name: while
    // the other held the slot it covered the first version and that copy,
    // and left its own copy a head beside its new dot, by which any record
    // built on that write could cover the copy unseen. The first copy in
    // display order now has the slot, and a device whose own copy holds no
    // slot refuses to write the path.
    let (mut net, first, other, own) = copies_sharing_a_name();
    assert_eq!(
        write(&mut net, 0, "s.txt", b"x"),
        Err(WriteFailure::OwnVersionNotOnDisk)
    );
    let name = copy_name("s.txt", &own).unwrap();
    let v = file(&net, 0, "s.txt").unwrap();
    assert_eq!(v.conflict_copies, vec![other, own]);
    assert_eq!(
        v.bases,
        vec![(Place::Path, first), (Place::Copy(name), other)]
    );
    assert!(net.nodes[0].engine.counters().copies_unplaced > 0);
    assert_eq!(net.nodes[0].engine.counters().internal_errors, 0);
}

#[test]
fn every_device_gives_a_shared_copy_name_to_the_first_copy_in_display_order() {
    // The same bug, across devices: each device's slot depended on how often
    // it had applied the path, so two devices that held the same records
    // could keep different disks there (the oracle's (b′)). Node 1, which
    // wrote neither copy, may write the path: its write turns the slot's copy
    // into a file and leaves node 0's a head.
    let (mut net, first, other, own) = copies_sharing_a_name();
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    let name = copy_name("s.txt", &own).unwrap();
    for i in 0..2 {
        let v = file(&net, i, "s.txt").unwrap();
        assert_eq!(
            v.bases,
            vec![(Place::Path, first), (Place::Copy(name.clone()), other)],
            "node {i}"
        );
    }
    let written = write(&mut net, 1, "s.txt", b"x").unwrap();
    net.advance(Duration::from_secs(5));
    for i in 0..2 {
        let at = heads(&file(&net, i, "s.txt").unwrap());
        assert!(
            at.contains(&own) && at.contains(&written),
            "node {i}: {at:?}"
        );
        let c = file(&net, i, &name).unwrap();
        assert_eq!(c.heads.len(), 1, "node {i}: the other's copy, a file");
        assert_eq!(
            read(&net, i, c.heads[0].hash),
            Ok(b"two".to_vec()),
            "node {i}"
        );
    }
}

#[test]
fn a_copy_of_this_devices_whose_content_is_not_on_the_disk_is_never_replaced_unseen() {
    // The same bug, for a copy of this device's whose chunk is not stored
    // here (one its store lost, coming back from a peer): it had a name but
    // no slot, and a write here was not refused.
    let (first, a) = crafted_file(
        "t.txt",
        DeviceId([0x55; 32]),
        PLANTED + 1,
        1 << 30,
        b"first",
    );
    let (own, _) = crafted_file("t.txt", device_of(0), PLANTED + 2, 0, b"one");
    let mut net = Net::new(vec![key_config(0)]);
    let (first, own) = {
        let hashes = (first.hash(), own.hash());
        plant_files(&mut net, 0, &[first, own], &[a]);
        hashes
    };
    let v = file(&net, 0, "t.txt").unwrap();
    assert_eq!(v.conflict_copies, vec![own]);
    assert_eq!(
        v.bases,
        vec![(Place::Path, first)],
        "its chunk not stored: no slot"
    );
    assert_eq!(
        write(&mut net, 0, "t.txt", b"x"),
        Err(WriteFailure::OwnVersionNotOnDisk)
    );
}

#[test]
fn a_version_of_this_devices_shown_at_the_path_but_not_on_its_disk_is_never_replaced_unseen() {
    // The bug: the refusal looked only at conflict copies. Node 0's V0
    // conflicts with node 1's V1, shown first; node 0 loses V0's chunk, and
    // node 2, which never had V0 on its disk, deletes the path, so V0 is
    // shown first on node 0 with its content on no disk there. Node 0's next
    // write went through: it covered the old base and left V0 a head beside
    // its new dot, and node 2's next write, built on node 0's, covered V0
    // unseen on every device. Node 0 now refuses while a version of its own
    // is a head at the path that is not on its disk, and V0 is kept.
    let f = folder();
    let mut net = Net::new(vec![key_config(0), key_config(1), key_config(2)]);
    let v0 = net
        .with(0, |e, cx| e.write_file(cx, f, "p.txt", &[1u8; 2000], 1))
        .unwrap();
    net.with(1, |e, cx| e.write_file(cx, f, "p.txt", &[2u8; 2000], 2))
        .unwrap();
    net.connect(0, 1);
    net.advance(Duration::from_secs(70));
    assert_eq!(file(&net, 0, "p.txt").unwrap().conflict_copies, vec![v0]);
    // Node 0 loses V0's chunk at rest, and node 1, its one other holder, is
    // gone.
    net.disconnect(0, 1);
    let chunk = first_chunk(&net, 0, v0);
    let committed = &mut net.nodes[0].cx.storage.committed;
    committed.remove(&chunk_key(&f, &chunk));
    committed.remove(&held_key(&f, &chunk));
    net.restart(0, key_config(0));
    net.connect(0, 2);
    net.advance(Duration::from_secs(70));
    net.with(2, |e, cx| e.delete(cx, f, "p.txt", 3)).unwrap();
    net.advance(Duration::from_secs(5));
    let v = file(&net, 0, "p.txt").unwrap();
    assert_eq!(v.current, Some(v0), "V0 shown on node 0");
    assert!(v.bases.iter().all(|(_, r)| *r != v0), "and not on its disk");
    assert_eq!(
        write(&mut net, 0, "p.txt", b"x"),
        Err(WriteFailure::OwnVersionNotOnDisk)
    );
    write(&mut net, 2, "p.txt", b"y").unwrap();
    net.advance(Duration::from_secs(5));
    for i in [0, 2] {
        let at = heads(&file(&net, i, "p.txt").unwrap());
        assert!(at.contains(&v0), "node {i}: V0 kept, {at:?}");
    }
}

#[test]
fn a_version_of_this_devices_shown_first_and_off_its_disk_is_never_replaced_unseen() {
    // The same bug, planted: node 0's own version is first in display order
    // and its chunk is not stored here (its store lost, the version coming
    // back from a peer).
    let (other, a) = crafted_file("u.txt", DeviceId([0x55; 32]), PLANTED + 1, 0, b"other");
    let (own, _) = crafted_file("u.txt", device_of(0), PLANTED + 2, 1 << 30, b"one");
    let mut net = Net::new(vec![key_config(0)]);
    let own = {
        let hash = own.hash();
        plant_files(&mut net, 0, &[other, own], &[a]);
        hash
    };
    let v = file(&net, 0, "u.txt").unwrap();
    assert_eq!(v.current, Some(own));
    assert!(
        v.bases.iter().all(|(_, r)| *r != own),
        "its chunk not stored"
    );
    assert_eq!(
        write(&mut net, 0, "u.txt", b"x"),
        Err(WriteFailure::OwnVersionNotOnDisk)
    );
}

#[test]
fn a_file_that_replaces_a_directory_takes_no_version_that_is_not_on_the_disk() {
    // As above, beneath a directory whose place a file takes: no tombstone goes
    // with the file's record to a path where this device's own version is on no
    // disk here (`protocol.md` 4.4, "A tree delete").
    let (other, a) = crafted_file("d/u.txt", DeviceId([0x55; 32]), PLANTED + 1, 0, b"other");
    let (own, _) = crafted_file("d/u.txt", device_of(0), PLANTED + 2, 1 << 30, b"one");
    let mut net = Net::new(vec![key_config(0)]);
    plant_files(&mut net, 0, &[other], &[a]);
    net.advance(Duration::from_secs(5));
    plant_files(&mut net, 0, &[own], &[]);
    write(&mut net, 0, "d/v.txt", b"on the disk").unwrap();
    net.advance(Duration::from_secs(5));
    let u = file(&net, 0, "d/u.txt").unwrap();
    let before = heads(&u);
    assert_eq!(before.len(), 2);
    assert!(u.bases.iter().any(|(place, _)| *place == Place::Path));
    let f = net.nodes[0].engine.folders.get_mut(&folder()).unwrap();
    f.disk.replaced = Some("d".to_owned());
    f.disk.unseen.insert("d/u.txt".to_owned());
    write(&mut net, 0, "d", b"file").unwrap();
    assert!(file(&net, 0, "d/v.txt").unwrap().deleted);
    assert_eq!(heads(&file(&net, 0, "d/u.txt").unwrap()), before);
    // It is not wanted back beneath the file.
    assert!(
        !net.nodes[0].engine.folders[&folder()]
            .disk
            .is_unseen("d/u.txt")
    );
}

#[test]
fn a_save_while_a_newer_version_downloads_is_not_refused() {
    // The bug: only copy slots counted as a version's place on the disk.
    // Node 1's V, later by its time, reaches node 0 without its chunk; node
    // 0's save W is then a conflict copy whose place is the path's own base,
    // and every later save there was refused until V's content arrived,
    // which a peer that withholds it can put off without end (TM-22).
    let f = folder();
    let mut net = pair();
    net.hold = Some(Hold::new(1, 0, MessageType::ChunkReply));
    let v = net
        .with(1, |e, cx| e.write_file(cx, f, "w.txt", b"newer", 9))
        .unwrap();
    net.advance(Duration::from_secs(3));
    assert_eq!(heads(&file(&net, 0, "w.txt").unwrap()), vec![v]);
    let w = net
        .with(0, |e, cx| e.write_file(cx, f, "w.txt", b"mine", 0))
        .unwrap();
    let x = file(&net, 0, "w.txt").unwrap();
    assert_eq!(x.conflict_copies, vec![w], "V shown, W a copy");
    assert!(x.bases.contains(&(Place::Path, w)), "W on the disk: {x:?}");
    let again = net.with(0, |e, cx| e.write_file(cx, f, "w.txt", b"again", 1));
    assert!(again.is_ok(), "{again:?}");
}

#[test]
fn a_version_of_this_devices_identical_to_the_one_shown_does_not_refuse_a_write() {
    // A version of this device's with the content of the version shown is
    // its twin: that content is on the disk with the shown version's base,
    // and a write covers the twin with that base (4.4, "Bases"). It is no
    // reason to refuse, though it is the record of no base.
    let f = folder();
    let mut net = Net::new(vec![key_config(0), key_config(1)]);
    let mine = net
        .with(0, |e, cx| e.write_file(cx, f, "t.txt", b"same", 1))
        .unwrap();
    let shown = net
        .with(1, |e, cx| e.write_file(cx, f, "t.txt", b"same", 2))
        .unwrap();
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    let v = file(&net, 0, "t.txt").unwrap();
    assert_eq!(
        (v.current, v.conflict_copies.clone()),
        (Some(shown), vec![])
    );
    assert!(
        v.bases.iter().all(|(_, r)| *r != mine),
        "the twin has no base"
    );
    let written = write(&mut net, 0, "t.txt", b"new").unwrap();
    net.advance(Duration::from_secs(5));
    for i in 0..2 {
        assert_eq!(
            heads(&file(&net, i, "t.txt").unwrap()),
            vec![written],
            "node {i}"
        );
    }
}

#[test]
fn a_twin_of_this_devices_on_its_disk_does_not_refuse_a_write_before_the_shown_one_is() {
    // The bug: a version of this device's that is no conflict copy was
    // judged by the version shown alone. Two devices write the same bytes
    // apart, and the other's is later by its time, so it is shown; until it
    // was on node 0's disk, node 0's own version, still the path's base and
    // so on the disk, was taken for one off it, and node 0's write was
    // refused.
    let f = folder();
    let mut net = Net::new(vec![key_config(0), key_config(1)]);
    let mine = net
        .with(0, |e, cx| e.write_file(cx, f, "t.txt", b"same", 1))
        .unwrap();
    let shown = net
        .with(1, |e, cx| e.write_file(cx, f, "t.txt", b"same", 2))
        .unwrap();
    net.nodes[0].cx.files.by_hand = true;
    net.connect(0, 1);
    let v = file(&net, 0, "t.txt").unwrap();
    assert_eq!(v.current, Some(shown), "the other's version shown");
    assert_eq!(
        v.bases,
        vec![(Place::Path, mine)],
        "not yet on node 0's disk"
    );
    let written = write(&mut net, 0, "t.txt", b"new");
    assert!(written.is_ok(), "{written:?}");
}

#[test]
fn a_version_that_claims_this_devices_content_with_no_chunk_does_not_refuse_its_writes() {
    // The same bug, by a write holder, under its own device ID: a version
    // that claims node 0's content, later by its time, with a chunk that no
    // blob has, is shown and is on no disk. Node 0's own version, the path's
    // base, was taken for one off the disk, and node 0 was refused at the
    // path for good.
    let mut net = Net::new(vec![key_config(0), key_config(1)]);
    let mine = write(&mut net, 0, "t.txt", b"same").unwrap();
    let forged =
        crafted_file_with_no_chunk("t.txt", DeviceId([0x66; 32]), PLANTED, 1 << 30, b"same");
    let shown = forged.hash();
    plant_files(&mut net, 1, &[forged], &[]);
    net.connect(0, 1);
    net.advance(Duration::from_secs(70));
    let v = file(&net, 0, "t.txt").unwrap();
    assert_eq!(v.current, Some(shown));
    assert_eq!(v.bases, vec![(Place::Path, mine)]);
    let written = write(&mut net, 0, "t.txt", b"new");
    assert!(written.is_ok(), "{written:?}");
}

#[test]
fn a_version_of_this_devices_whose_content_no_device_has_keeps_its_writes_refused() {
    // A record under node 0's ID, its content withheld (here a chunk that no
    // blob has): no device has that content, so no other device's write,
    // later or earlier, nor its delete, covers the version, and node 0 stays
    // refused at the path (4.4, "What becomes of a conflict copy"; TM-40).
    let f = folder();
    let mut net = Net::new(vec![key_config(0), key_config(1)]);
    let forged = crafted_file_with_no_chunk("z.txt", device_of(0), PLANTED, 5, b"one");
    plant_files(&mut net, 1, &[forged], &[]);
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    let refused = |net: &mut Net, after: &str| {
        assert_eq!(
            write(net, 0, "z.txt", b"x"),
            Err(WriteFailure::OwnVersionNotOnDisk),
            "{after}"
        );
    };
    refused(&mut net, "at first");
    for (content, mtime) in [(&b"later"[..], 10), (&b"earlier"[..], 1)] {
        net.with(1, |e, cx| e.write_file(cx, f, "z.txt", content, mtime))
            .unwrap();
        net.advance(Duration::from_secs(5));
        refused(&mut net, "after another device's write");
    }
    net.with(1, |e, cx| e.delete(cx, f, "z.txt", 2)).unwrap();
    net.advance(Duration::from_secs(5));
    refused(&mut net, "after another device's delete");
}

/// Reports a file of `len` bytes at `path` on node 0's disk.
fn found_on_disk(net: &mut Net, path: &str, len: usize) -> Option<crate::LocalChange> {
    let found = crate::disk::Found {
        kind: Kind::File,
        size: len as u64,
        mtime_ns: 7,
        mode: None,
        stamp: crate::disk::Stamp([len as u8; crate::disk::STAMP_LEN]),
        id: None,
    };
    let event = crate::disk::DiskEvent::Report {
        folder: folder(),
        path: path.to_owned(),
        seen: crate::disk::Seen::Here(found),
        named: false,
    };
    net.with(0, |e, cx| e.disk_event(cx, event))
}

/// Answers node 0's read with `bytes`.
fn hand_over(net: &mut Net, bytes: &[u8]) -> Option<crate::LocalChange> {
    let (ticket, request) = net.nodes[0].cx.files.asked.pop_front().unwrap();
    assert!(matches!(request.action, crate::disk::Action::Read { .. }));
    let event = crate::disk::DiskEvent::Answer {
        ticket,
        outcome: crate::disk::Outcome::Bytes(bytes.to_vec()),
    };
    net.with(0, |e, cx| e.disk_event(cx, event))
}

#[test]
fn a_forged_version_of_this_devices_makes_it_look_at_no_file_again_and_again() {
    // The bug: a head under this device's ID whose content never came refused
    // even a file that had not changed, and each such path was looked at every
    // five seconds for ever, one record of a write holder's a path (TM-22,
    // TM-40).
    let (other, a) = crafted_file(
        "t.txt",
        DeviceId([0x55; 32]),
        PLANTED + 1,
        1 << 30,
        b"first",
    );
    let (own, b) = crafted_file("t.txt", device_of(0), PLANTED + 2, 0, b"one");
    let mut net = Net::new(vec![key_config(0), key_config(1)]);
    let records = [other, own];
    plant_files(&mut net, 0, &records, core::slice::from_ref(&a));
    plant_files(&mut net, 1, &records, &[a, b]);
    net.advance(Duration::ZERO);
    net.nodes[0].cx.files.by_hand = true;
    // The file as it is: no record, no refusal, nothing left to do.
    assert_eq!(found_on_disk(&mut net, "t.txt", 5), None);
    assert_eq!(hand_over(&mut net, b"first"), None);
    assert!(!net.nodes[0].engine.local_changes_pending());
    // One the person changed waits, and asks for nothing meanwhile.
    assert_eq!(found_on_disk(&mut net, "t.txt", 4), None);
    let refused = hand_over(&mut net, b"mine").unwrap();
    assert_eq!(refused.result, Err(WriteFailure::OwnVersionNotOnDisk));
    net.advance(Duration::from_secs(600));
    assert!(net.nodes[0].cx.files.asked.is_empty(), "no polling");
    assert!(net.nodes[0].engine.local_changes_pending());
    // Its content comes after all, and the change is taken up at once.
    net.connect(0, 1);
    net.advance(Duration::from_secs(70));
    let asked: Vec<&str> = net.nodes[0]
        .cx
        .files
        .asked
        .iter()
        .map(|(_, r)| r.action.name())
        .collect();
    assert_eq!(asked, ["look"]);
}

#[test]
fn an_unchanged_file_is_not_sealed_and_its_stored_chunks_are_not_read() {
    // The bug: every start sealed each file and read its stored chunks back;
    // one found changed at rest was reported and then left as it was.
    let mut net = Net::new(vec![key_config(0)]);
    // The walk after the start.
    net.advance(Duration::ZERO);
    net.nodes[0].cx.files.by_hand = true;
    let content = [5u8; 900];
    let r = write(&mut net, 0, "a.bin", &content).unwrap();
    let chunk = first_chunk(&net, 0, r);
    net.nodes[0].cx.storage.flip(&chunk_key(&folder(), &chunk));
    assert_eq!(found_on_disk(&mut net, "a.bin", content.len()), None);
    assert_eq!(hand_over(&mut net, &content), None);
    assert!(!named_changed_at_rest(&net, 0, chunk));
    // A record that names the chunk finds it changed and stores it again.
    assert_eq!(found_on_disk(&mut net, "b.bin", content.len()), None);
    let written = hand_over(&mut net, &content).unwrap().result.unwrap();
    assert!(named_changed_at_rest(&net, 0, chunk));
    let n = &net.nodes[0];
    let read = n.engine.read_file(&n.cx.storage, &folder(), &written);
    assert_eq!(read.unwrap(), content);
}

#[test]
fn more_changes_that_wait_for_this_devices_own_versions_than_are_kept_are_all_written() {
    // The bug: every such path was kept, however many a peer's forged records
    // made wait (TM-22), and all were checked again at every change.
    let paths = ["t0", "t1", "t2", "t3"];
    assert!(paths.len() > crate::local::MAX_BLOCKED);
    let mut net = Net::new(vec![key_config(0), key_config(1)]);
    let (mut records, mut here, mut there) = (Vec::new(), Vec::new(), Vec::new());
    for (n, path) in (0u64..).zip(paths) {
        let of = |s: &str| format!("{s} of {path}").into_bytes();
        let other = DeviceId([0x55; 32]);
        // By turns, the one shown and the conflict copy.
        let (one, two) = if n % 2 == 0 {
            (1 << 30, 0)
        } else {
            (0, 1 << 30)
        };
        let (r, c) = crafted_file(path, other, PLANTED + 10 * n, one, &of("first"));
        let (own, d) = crafted_file(path, device_of(0), PLANTED + 10 * n + 1, two, &of("own"));
        records.extend([r, own]);
        here.push(c.clone());
        there.extend([c, d]);
    }
    plant_files(&mut net, 0, &records, &here);
    plant_files(&mut net, 1, &records, &there);
    net.advance(Duration::ZERO);
    net.nodes[0].cx.files.by_hand = true;
    for path in paths {
        assert_eq!(found_on_disk(&mut net, path, 4), None);
        let refused = hand_over(&mut net, b"mine").unwrap();
        assert_eq!(refused.result, Err(WriteFailure::OwnVersionNotOnDisk));
    }
    net.advance(Duration::from_secs(600));
    assert!(net.nodes[0].cx.files.asked.is_empty(), "no polling");
    net.connect(0, 1);
    net.advance(Duration::from_secs(70));
    let mut written = std::collections::BTreeSet::new();
    let mut copies = std::collections::BTreeSet::new();
    let mut turns = 0;
    loop {
        let Some((ticket, request)) = net.nodes[0].cx.files.asked.pop_front() else {
            if !net.nodes[0].engine.local_changes_pending() {
                break;
            }
            // This disk keeps no file but the four: the others are found gone.
            turns += 1;
            assert!(turns < 9, "it comes to an end");
            net.advance(crate::local::LOCAL_RETRY);
            continue;
        };
        if let crate::disk::Action::Place { path, new, .. } = &request.action {
            copies.insert(path.clone());
            if let crate::disk::New::File { mode, .. } = new
                && path.contains("(conflict")
            {
                assert_eq!(*mode, Some(0o600), "nobody knows its own");
            }
        }
        let found = crate::disk::Found {
            kind: Kind::File,
            size: 4,
            mtime_ns: 7,
            mode: None,
            stamp: crate::disk::Stamp([1; crate::disk::STAMP_LEN]),
            id: None,
        };
        let outcome = match request.action {
            crate::disk::Action::Look { path } if paths.contains(&path.as_str()) => {
                crate::disk::Outcome::Seen(crate::disk::Seen::Here(found))
            }
            crate::disk::Action::Look { .. } => {
                crate::disk::Outcome::Seen(crate::disk::Seen::Absent)
            }
            crate::disk::Action::Place { .. } => crate::disk::Outcome::Done(Some(found.stamp)),
            crate::disk::Action::Read { .. } => crate::disk::Outcome::Bytes(b"mine".to_vec()),
            crate::disk::Action::List { .. } => {
                let found = paths.map(|path| (path.to_owned(), found)).to_vec();
                crate::disk::Outcome::Listed(crate::disk::Page {
                    found,
                    ..Default::default()
                })
            }
            _ => crate::disk::Outcome::Done(None),
        };
        let event = crate::disk::DiskEvent::Answer { ticket, outcome };
        if let Some(change) = net.with(0, |e, cx| e.disk_event(cx, event)) {
            // The content that came gets a copy name first.
            if change.result == Err(WriteFailure::OwnVersionNotOnDisk) {
                continue;
            }
            assert!(change.result.is_ok());
            if paths.contains(&change.path.as_str()) {
                written.insert(change.path);
            }
        }
    }
    assert!(written.iter().eq(paths.iter()), "{written:?}");
    // This device's own versions are at their copy names, not the person's
    // files replaced.
    for path in paths {
        let copy = format!("{path} (conflict");
        assert!(copies.iter().any(|c| c.starts_with(&copy)), "{copies:?}");
    }
}

#[test]
fn a_scan_that_fails_after_a_failed_commit_forgets_no_stored_chunk() {
    // The bug: after a failed commit the stored chunks were read again from
    // the storage, and an error of that read was taken for "nothing stored":
    // until a restart the device answered "not found" for chunks it held, and
    // a sole holder could serve none. A failing disk fails both calls.
    let mut net = three();
    net.connect(0, 1);
    let content = vec![7u8; 2500];
    let hash = write(&mut net, 0, "a.bin", &content).unwrap();
    net.advance(Duration::from_secs(3));
    net.disconnect(0, 1);
    let held = |net: &Net| net.nodes[1].engine.folder(&folder()).unwrap().stored_chunks;
    let before = held(&net);
    assert!(!before.is_empty());
    net.nodes[1].cx.storage.commit_fails = true;
    net.nodes[1].cx.storage.scan_fails = true;
    assert!(write(&mut net, 1, "b.bin", &[8u8; 1500]).is_err());
    assert_eq!(
        held(&net),
        before,
        "what is stored, and nothing rolled back"
    );
    net.nodes[1].cx.storage.commit_fails = false;
    net.nodes[1].cx.storage.scan_fails = false;
    net.advance(Duration::from_secs(15));
    // Node 1 is node 2's only source.
    net.connect(1, 2);
    net.advance(Duration::from_secs(5));
    assert_eq!(read(&net, 2, hash), Ok(content));
    assert_eq!(state(&net, 1), FolderState::UpToDate);
    assert_eq!(state(&net, 2), FolderState::UpToDate);
}

/// The two folders of [`two_folders`], in the order one handler's
/// transactions run.
fn first_and_later() -> (FolderId, FolderId) {
    let (a, b) = (folder_key(1, 1).folder_id(), folder_key(2, 1).folder_id());
    (a.min(b), a.max(b))
}

fn two_folders(n: u8) -> EngineConfig {
    config(n, vec![folder_key(1, 1), folder_key(2, 1)])
}

/// What node 1 keeps of node 0 in `f`.
fn of_peer(net: &Net, f: &FolderId) -> PeerState {
    let peer = net.nodes[0].engine.device_id();
    let folder = net.nodes[1].engine.folders.get(f).unwrap();
    *folder.index.peer(&peer).unwrap()
}

/// The next put of a record of `f` at node `i` fails, and nothing else.
fn fail_a_record_of(net: &mut Net, i: usize, f: &FolderId) {
    let mut key = crate::store::record_key(f, &RecordHash([0; 32]));
    key.truncate(key.len() - 32);
    net.nodes[i].cx.storage.fail_prefix = Some((key, 1));
}

#[test]
fn a_cursor_waiting_in_one_folder_survives_a_failed_commit_of_another() {
    // The bug: a handler's transactions stop at the first that fails, and the
    // index work queued for the folders after it was dropped, though they are
    // neither paused nor owed a round. Here a counted push raised the cursor
    // of the later folder, which waits for the next commit; that handler is a
    // write in the first folder, whose put fails.
    let (first, later) = first_and_later();
    let mut net = Net::new(vec![two_folders(0), two_folders(1)]);
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    let before = of_peer(&net, &later);
    // Putting `d` in place would commit too.
    net.nodes[1].cx.files.by_hand = true;
    net.with(0, |e, cx| e.mkdir(cx, later, "d", 0)).unwrap();
    assert_eq!(of_peer(&net, &later).cursor, before.cursor, "it waits");
    fail_a_record_of(&mut net, 1, &first);
    let written = net.with(1, |e, cx| e.mkdir(cx, first, "x", 0));
    assert_eq!(written, Err(WriteFailure::Store(StoreFailureCause::Full)));
    let state = |net: &Net, f| net.nodes[1].engine.folder(f).unwrap().state;
    assert!(matches!(state(&net, &first), FolderState::Paused(_)));
    assert_eq!(state(&net, &later), FolderState::UpToDate);
    net.advance(Duration::ZERO);
    assert_eq!(of_peer(&net, &later).cursor, before.cursor + 1);
    net.advance(Duration::from_secs(15));
    assert_eq!(state(&net, &first), FolderState::UpToDate);
}

#[test]
fn a_rounds_end_waiting_in_one_folder_survives_a_failed_commit_of_another() {
    // The same, for the end of a round, which the per-peer state, the
    // cleanups and the chunk frees due wait for.
    let (first, later) = first_and_later();
    let mut net = Net::new(vec![two_folders(0), two_folders(1)]);
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    let before = of_peer(&net, &later);
    let op = crate::sync::Op::RoundEnded {
        peer: PeerId::new(0),
        device: net.nodes[0].engine.device_id(),
        caught_up: true,
        cursor: Some((before.epoch, before.cursor)),
    };
    net.nodes[1].engine.defer_op(later, op);
    fail_a_record_of(&mut net, 1, &first);
    let written = net.with(1, |e, cx| e.mkdir(cx, first, "x", 0));
    assert_eq!(written, Err(WriteFailure::Store(StoreFailureCause::Full)));
    net.advance(Duration::ZERO);
    assert!(of_peer(&net, &later).round_ended_us > before.round_ended_us);
}

#[test]
fn an_epoch_due_in_one_folder_is_not_claimed_after_a_failed_commit_of_another() {
    // The same, for a reset that draws an epoch: it was sent claiming a new
    // epoch that was never drawn, which spent the connection's one redraw.
    // Node 0 comes back from an older copy of its store, so it answers both
    // folders' requests with such resets, in one handler.
    let (first, later) = first_and_later();
    let mut net = Net::new(vec![two_folders(0), two_folders(1)]);
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    let snapshot = net.nodes[0].cx.storage.clone();
    for f in [first, later] {
        for path in ["a", "b"] {
            net.with(1, |e, cx| e.mkdir(cx, f, path, 0)).unwrap();
        }
    }
    net.advance(Duration::from_secs(5));
    // One more round, so that node 1's cursors pass the records node 0 loses.
    net.disconnect(0, 1);
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    net.disconnect(0, 1);
    net.nodes[0].cx.storage = snapshot;
    net.nodes[0].cx.files = crate::testkit::Files::default();
    net.restart(0, two_folders(0));
    let epoch = |net: &Net| {
        net.nodes[0]
            .engine
            .folders
            .get(&later)
            .unwrap()
            .index
            .epoch()
    };
    let old = epoch(&net);
    net.nodes[0].cx.storage.fail_prefix = Some((crate::store::meta_key(&first), 1));
    net.connect(0, 1);
    let state = |net: &Net, f| net.nodes[0].engine.folder(f).unwrap().state;
    assert!(matches!(state(&net, &first), FolderState::Paused(_)));
    assert!(!matches!(state(&net, &later), FolderState::Paused(_)));
    let reset = net.nodes[0].engine.resets_log.iter().find(|r| r.0 == later);
    assert_eq!(reset, Some(&(later, false)), "no epoch was drawn");
    net.advance(Duration::from_secs(15));
    assert_eq!(epoch(&net), old, "nor drawn later, unclaimed");
    for f in [first, later] {
        let v = net.nodes[0].engine.folder(&f).unwrap();
        assert_eq!((v.records.len(), v.state), (2, FolderState::UpToDate));
    }
}

#[test]
fn work_waiting_in_one_folder_survives_a_chunk_of_another_that_could_not_be_stored() {
    // The same, when phase A's put fails, so that no transaction runs at all.
    let (first, later) = first_and_later();
    let mut net = Net::new(vec![two_folders(0), two_folders(1)]);
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    let before = of_peer(&net, &later);
    net.hold = Some(Hold::new(0, 1, MessageType::ChunkReply));
    net.with(0, |e, cx| e.write_file(cx, first, "a", b"a", 0))
        .unwrap();
    net.advance(Duration::from_secs(1));
    // A cursor of `later` waits when the chunk of `first` comes.
    let op = crate::sync::Op::CursorAdvanced {
        device: net.nodes[0].engine.device_id(),
        epoch: before.epoch,
        through: before.cursor + 1,
    };
    net.nodes[1].engine.defer_op(later, op);
    net.nodes[1].cx.storage.fail_prefix = Some((b"e/c/".to_vec(), 1));
    net.release();
    let state = |net: &Net, f| net.nodes[1].engine.folder(f).unwrap().state;
    assert!(matches!(state(&net, &first), FolderState::Paused(_)));
    assert_eq!(state(&net, &later), FolderState::UpToDate);
    net.advance(Duration::ZERO);
    assert_eq!(of_peer(&net, &later).cursor, before.cursor + 1);
}

#[test]
fn work_that_waits_ends_on_a_disk_that_keeps_failing() {
    // Work kept for the next commit must not keep a failing device busy: each
    // failure pauses a folder, whose waiting work goes, until only the resume
    // probe tries the store.
    const FOLDERS: u8 = 4;
    let keys = || (1..=FOLDERS).map(|i| folder_key(i, 1)).collect();
    let mut net = Net::new(vec![config(0, keys()), config(1, keys())]);
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    let device = net.nodes[0].engine.device_id();
    for i in 1..=FOLDERS {
        let f = folder_key(i, 1).folder_id();
        let PeerState { epoch, cursor, .. } = of_peer(&net, &f);
        let through = cursor + 1;
        let op = crate::sync::Op::CursorAdvanced {
            device,
            epoch,
            through,
        };
        net.nodes[1].engine.defer_op(f, op);
    }
    let failures = |net: &Net| net.nodes[1].engine.counters().store_failures;
    let before = failures(&net);
    net.nodes[1].cx.storage.fail_prefix = Some((b"e/".to_vec(), u64::MAX));
    let n = &mut net.nodes[1];
    n.engine.run(&mut n.cx, |_, _, _| ());
    net.advance(Duration::ZERO);
    assert_eq!(failures(&net) - before, u64::from(FOLDERS), "one a folder");
    net.nodes[1].cx.storage.fail_prefix = None;
    net.advance(Duration::from_secs(15));
    assert!(net.nodes[1].engine.deferred.is_empty());
    for i in 1..=FOLDERS {
        let v = net.nodes[1].engine.folder(&folder_key(i, 1).folder_id());
        assert_eq!(v.unwrap().state, FolderState::UpToDate);
    }
}

#[test]
fn a_resumed_folders_commit_still_comes_after_another_folders_failed() {
    // A folder that resumed asks for a commit by an entry with no work in it,
    // which a failed commit of another folder must not lose.
    let (first, later) = first_and_later();
    let mut net = Net::new(vec![two_folders(0)]);
    net.advance(Duration::from_secs(5));
    net.nodes[0].engine.deferred.entry(later).or_default();
    fail_a_record_of(&mut net, 0, &first);
    let written = net.with(0, |e, cx| e.mkdir(cx, first, "x", 0));
    assert!(written.is_err());
    assert!(net.nodes[0].engine.deferred.contains_key(&later));
}

#[test]
fn a_chunk_read_again_is_announced_though_another_folders_commit_failed() {
    // The bug: a chunk that could not be read is read again on the free tick
    // and announced, but a failed commit in that handler dropped the
    // announcement, so a peer told "not found" never asked its only holder
    // again. Here the commit frees a chunk of a folder node 1 does not have.
    let (alone, shared) = (folder(), folder_key(2, 1).folder_id());
    let mut net = Net::new(vec![two_folders(0), config(1, vec![folder_key(2, 1)])]);
    for content in [b"a", b"b"] {
        net.with(0, |e, cx| e.write_file(cx, alone, "a", content, 0))
            .unwrap();
    }
    net.with(0, |e, cx| e.write_file(cx, shared, "b", b"kept", 0))
        .unwrap();
    net.nodes[0].cx.storage.get_fail_prefix = Some(b"e/c/".to_vec());
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    let lacking = |net: &Net| net.nodes[1].engine.folder(&shared).unwrap().lacking.len();
    assert_eq!(lacking(&net), 1, "its only holder cannot read it");
    net.nodes[0].cx.storage.get_fail_prefix = None;
    net.nodes[0].cx.storage.commit_fails = true;
    net.advance(Duration::from_secs(61));
    let state = |net: &Net, f| net.nodes[0].engine.folder(f).unwrap().state;
    assert!(matches!(state(&net, &alone), FolderState::Paused(_)));
    assert_eq!(state(&net, &shared), FolderState::UpToDate);
    net.nodes[0].cx.storage.commit_fails = false;
    net.advance(Duration::from_secs(5));
    assert_eq!(lacking(&net), 0);
}

#[test]
fn a_blob_stored_again_is_not_deleted_when_it_cannot_be_read_back() {
    // The bug: a blob found changed at rest is deleted with the next commit
    // unless that commit stores it again, which was told by reading it back,
    // and an error of that read deleted the good copy, still counted as
    // stored. Fetched from a peer, then written again on this device.
    for fetched in [true, false] {
        let mut net = pair();
        let hash = write(&mut net, 0, "a.bin", &[5u8; 900]).unwrap();
        net.advance(Duration::from_secs(3));
        let key = chunk_key(&folder(), &first_chunk(&net, 1, hash));
        let good = net.nodes[1].cx.storage.committed[&key].clone();
        net.nodes[1].cx.storage.flip(&key);
        net.restart(1, key_config(1));
        net.nodes[1].cx.storage.get_fail_prefix = Some(key.clone());
        if fetched {
            net.connect(0, 1);
            net.advance(Duration::from_secs(5));
        } else {
            write(&mut net, 1, "b.bin", &[5u8; 900]).unwrap();
        }
        let committed = &net.nodes[1].cx.storage.committed;
        assert_eq!(committed.get(&key), Some(&good), "fetched: {fetched}");
    }
}

#[test]
fn a_version_is_in_place_once_its_chunk_reads_again_though_another_folders_commit_failed() {
    // The bug: a chunk read again was judged for the versions naming it only
    // after that handler's commit, so one that came while it could not be read
    // was not put in place until some later commit. `c` shares its chunk with
    // `b`. It is seen to at once, though the transaction of a folder before it
    // fails.
    let (first, later) = first_and_later();
    for fails in [false, true] {
        let mut net = Net::new(vec![two_folders(0), two_folders(1)]);
        net.connect(0, 1);
        net.with(0, |e, cx| e.write_file(cx, later, "b", b"kept", 0))
            .unwrap();
        net.advance(Duration::from_secs(5));
        net.nodes[1].cx.storage.get_fail_prefix = Some(b"e/c/".to_vec());
        net.hold = Some(Hold::new(0, 1, MessageType::ChunkReply));
        net.with(0, |e, cx| e.write_file(cx, later, "c", b"kept", 0))
            .unwrap();
        net.advance(Duration::from_secs(5));
        let placed = |net: &Net| {
            let files = net.nodes[1].engine.files(&later);
            let c = files.iter().find(|f| f.path == "c").unwrap();
            !c.bases.is_empty()
        };
        assert!(!placed(&net), "its chunk cannot be read");
        net.nodes[1].cx.storage.get_fail_prefix = None;
        if fails {
            net.nodes[1].cx.storage.fail_prefix = Some((b"e/p/".to_vec(), 1));
        }
        let PeerState { epoch, cursor, .. } = of_peer(&net, &first);
        let op = crate::sync::Op::CursorAdvanced {
            device: net.nodes[0].engine.device_id(),
            epoch,
            through: cursor + 1,
        };
        let n = &mut net.nodes[1];
        n.engine.run(&mut n.cx, |e, cx, w| {
            w.sync.queue(first, op);
            e.reread_blobs(cx, w);
        });
        let asked = net.nodes[1].cx.files.asked.front().map(|(_, r)| &r.action);
        let look = crate::disk::Action::Look { path: "c".into() };
        assert_eq!(asked, Some(&look), "at once, failing: {fails}");
        net.advance(Duration::ZERO);
        assert!(placed(&net), "failing: {fails}");
    }
}
