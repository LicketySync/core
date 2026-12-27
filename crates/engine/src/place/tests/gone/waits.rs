// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What waits, for how long, and what is not asked for again meanwhile.

use super::*;
use crate::disk::{Found, STAMP_LEN, Stamp};
use crate::entries::Sight;
use crate::local::{MAX_LOCAL_FILE, MAX_WAITING};
use crate::write::WriteFailure;
use licketysync_keys::RecordHash;
use licketysync_protocol::record::Kind;

/// As many reports as are kept by name lose none: no walk has to find it.
#[test]
fn as_many_reports_as_are_kept_bring_no_walk() {
    let mut net = pair(1);
    send(&mut net, "sent", b"one");
    files(&mut net).by_hand = true;
    let all: Vec<String> = (0..=MAX_WAITING).map(|n| format!("f{n:03}")).collect();
    for path in &all {
        edit(&mut net, path, file(b"mine"));
        // The first is looked at, and the others wait.
        says_of(&mut net, path, false);
    }
    assert!(!seeks(&mut net));
    // One more is too many.
    edit(&mut net, "g", file(b"mine"));
    says_of(&mut net, "g", false);
    assert!(seeks(&mut net));
    files(&mut net).by_hand = false;
    net.advance(LOCAL_RETRY * 2);
    assert_eq!(paths(&net, 0).len(), all.len() + 2);
    settled(&net);
}

#[test]
fn a_change_the_store_could_not_take_is_still_pending() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    net.nodes[1].cx.storage.commit_fails = true;
    edit(&mut net, "a", file(b"mine"));
    says_of(&mut net, "a", false);
    net.settle();
    assert!(net.nodes[1].engine.local_changes_pending());
    net.nodes[1].cx.storage.commit_fails = false;
    net.advance(Duration::from_secs(60));
    assert_eq!(content(&net, 0, "a"), b"mine");
    settled(&net);
}

#[test]
fn a_change_prints_its_result_and_not_its_path() {
    let mut net = pair(2);
    edit(&mut net, "private", file(b"mine"));
    let change = report(&mut net, "private").unwrap();
    assert_eq!(change.result, Err(WriteFailure::NotWriteKey));
    let text = format!("{change:?}");
    assert!(text.contains("LocalChange") && text.contains("NotWriteKey"));
    assert!(!text.contains("private"), "{text}");
}

/// Node 1 is back from a backup of its folder and its store, and node 0 sends
/// the version that node 1 wrote after that, its content late. A person changed
/// the file meanwhile, and nobody told.
#[test]
fn a_persons_change_and_a_version_from_before_a_restore_whose_content_is_late_both_stay() {
    let mut net = pair(1);
    edit(&mut net, "a", file(b"old"));
    report(&mut net, "a");
    let node = &net.nodes[1];
    let backup = (node.cx.files.clone(), node.cx.storage.clone());
    edit(&mut net, "a", file(b"later"));
    report(&mut net, "a");
    assert_eq!(content(&net, 0, "a"), b"later");
    net.disconnect(0, 1);
    let node = &mut net.nodes[1];
    (node.cx.files, node.cx.storage) = backup;
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    net.settle();
    net.gate.rules.push((0, 1, MessageType::ChunkReply, None));
    net.connect(0, 1);
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "a"), file(b"old"), "it is on its way");
    edit(&mut net, "a", file(b"mine"));
    net.gate.rules.clear();
    assert!(net.deliver(0, 1, |_| true) > 0);
    net.advance(LOCAL_RETRY * 2);
    let mut held = live(&net);
    held.sort_unstable();
    assert_eq!(held, [&b"later"[..], b"mine"]);
    assert_eq!(versions(&net, 0), [("a".to_owned(), 2)]);
    settled(&net);
}

/// It is fetched again first, and nothing can come while no device is there.
#[test]
fn a_lost_chunk_of_a_file_put_back_brings_no_second_look_at_once() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    net.disconnect(0, 1);
    let storage = &mut net.nodes[1].cx.storage;
    let key = storage.committed.keys().find(|k| k.starts_with(b"e/c/"));
    let key = key.unwrap().clone();
    storage.flip(&key);
    files(&mut net).link(folder(), "a");
    says_of(&mut net, "a", false);
    net.settle();
    edit(&mut net, "a", None);
    files(&mut net).log.clear();
    says_of(&mut net, "a", false);
    net.settle();
    assert_eq!(times(&net, "look"), 1, "{:?}", files(&mut net).log);
    assert_eq!(on_disk(&net, "a"), None);
    net.connect(0, 1);
    net.advance(LOCAL_RETRY * 2);
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    settled(&net);
}

#[test]
fn a_full_disk_is_tried_again_after_a_minute_and_not_before() {
    let mut net = pair(1);
    says(&mut net, "fill", Outcome::Later(Delay::Full));
    write(&mut net, 0, "a", b"one").unwrap();
    net.settle();
    assert_eq!(issues(&net), [IssueKind::DiskFull]);
    let before = Duration::from_millis(1);
    net.advance(FULL_RETRY.saturating_sub(before));
    assert_eq!(on_disk(&net, "a"), None);
    net.advance(before);
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    settled(&net);
}

/// A file the engine left, of a record no longer held, is read to tell whether
/// it holds the next version already, unless it is too long to be.
#[test]
fn only_a_file_short_enough_to_read_is_read_before_it_is_replaced() {
    for (size, reads) in [
        (3, true),
        (MAX_LOCAL_FILE, true),
        (MAX_LOCAL_FILE + 1, false),
    ] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        files(&mut net).by_hand = true;
        let node = &mut net.nodes[1];
        let stamp = Stamp([9; STAMP_LEN]);
        let sight = Sight {
            record: RecordHash([9; 32]),
            stamp: Some(stamp),
        };
        let disk = &mut node.engine.folders.get_mut(&folder()).unwrap().disk;
        disk.holds("a", sight);
        let at = (folder(), "a".to_owned());
        let mut target = node.engine.target(&at).unwrap();
        target.now.as_mut().unwrap().size = size;
        let found = Found {
            kind: Kind::File,
            size,
            mtime_ns: 0,
            mode: None,
            stamp,
            id: None,
        };
        node.engine.file_at(&mut node.cx, at, found, target);
        let asked = node.cx.files.asked.front().map(|(_, r)| r.action.name());
        assert_eq!(asked, Some(if reads { "read" } else { "fill" }), "{size}");
    }
}

/// The disk said that the file went, which was not so, and the store failed to
/// note it.
#[test]
fn a_file_the_engine_wrote_that_is_still_there_is_not_taken_for_a_persons() {
    for bytes in [&b"one"[..], b""] {
        let mut net = pair(1);
        send(&mut net, "a", bytes);
        files(&mut net).by_hand = true;
        net.with(0, |e, cx| e.delete(cx, folder(), "a", 1)).unwrap();
        net.settle();
        step(&mut net);
        says(&mut net, "archive", Outcome::Done(None));
        net.nodes[1].cx.storage.commit_fails = true;
        step(&mut net);
        assert!(files(&mut net).upset.is_none(), "it was asked to go");
        assert_eq!(on_disk(&net, "a"), file(bytes));
        net.nodes[1].cx.storage.commit_fails = false;
        files(&mut net).by_hand = false;
        net.advance(Duration::from_secs(60));
        assert_eq!(on_disk(&net, "a"), None);
        assert_eq!(paths(&net, 0), [""; 0]);
        settled(&net);
    }
}
