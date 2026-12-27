// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Node 1's first write after a start (`crate::first_write`), and when it goes
//! on under a new writer ID (`protocol.md` 4.4, "Writer IDs"): both nodes have
//! the write key.

use licketysync_keys::WriterId;
use licketysync_protocol::limits::FIRST_WRITE_WAIT;

use super::*;
use crate::WriteFailure;
use crate::disk::{TAG_LEN, Tag};
use crate::local::MAX_WAITING;
use crate::runtime::{Instant, PeerId};
use crate::sync::Op;
use crate::testkit::FakeStorage;

/// One second short of the wait.
const NEARLY: Duration = FIRST_WRITE_WAIT.saturating_sub(Duration::from_secs(1));

/// Node 1 starts again, and waits before its first write.
fn restart(net: &mut Net) {
    let mut config = config(1, vec![folder_key(1, 1)]);
    config.timing.first_write = FIRST_WRITE_WAIT;
    net.restart(1, config);
    net.settle();
}

/// Node 1 with files `a`, `b`, `same` and `d/x`, stopped; then a person changes
/// `a`, deletes `b` and `d`, and makes `new`, and it starts again.
fn changed_while_off() -> Net {
    let mut net = pair(1);
    for path in ["a", "b", "same", "d/x"] {
        send(&mut net, path, b"old");
    }
    net.disconnect(0, 1);
    edit(&mut net, "a", file(b"mine"));
    edit(&mut net, "b", None);
    edit(&mut net, "d", None);
    edit(&mut net, "new", file(b"new"));
    restart(&mut net);
    net
}

fn names(paths: &[&str]) -> Vec<(String, usize)> {
    paths.iter().map(|p| ((*p).to_owned(), 1)).collect()
}

/// Whether node 1 still waits.
fn waits(net: &Net) -> bool {
    net.nodes[1].engine.folders[&folder()]
        .writing
        .from
        .is_some()
}

/// Every record node 1 holds.
fn records(net: &Net) -> usize {
    let view = net.nodes[1].engine.folder(&folder()).unwrap();
    view.records.len()
}

fn writer(net: &Net) -> WriterId {
    net.nodes[1].engine.writer_id(&folder()).unwrap()
}

/// What node 1 had when it started is written.
fn is_written(net: &mut Net) {
    assert!(!waits(net));
    net.advance(LOCAL_RETRY.saturating_mul(8));
    assert_eq!(versions(net, 1), names(&["a", "new", "same"]));
    assert!(!net.nodes[1].engine.local_changes_pending());
    assert_eq!(net.nodes[1].engine.counters().internal_errors, 0);
}

#[test]
fn a_device_alone_writes_what_changed_a_minute_after_its_start_and_not_before() {
    let mut net = changed_while_off();
    let before = records(&net);
    net.advance(FIRST_WRITE_WAIT / 2);
    assert!(net.nodes[1].engine.local_changes_pending());
    // What waits is not asked about again and again.
    files(&mut net).log.clear();
    net.advance((FIRST_WRITE_WAIT / 2).saturating_sub(Duration::from_secs(1)));
    assert_eq!(files(&mut net).log, Vec::<&str>::new());
    assert!(waits(&net));
    assert_eq!(records(&net), before);
    net.advance(Duration::from_secs(1));
    is_written(&mut net);
}

#[test]
fn what_changed_is_written_once_a_round_ends_caught_up() {
    let mut net = changed_while_off();
    net.advance(Duration::from_secs(5));
    assert!(waits(&net));
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    is_written(&mut net);
    settled(&net);
}

#[test]
fn a_round_that_ends_not_caught_up_or_never_ends_leaves_the_wait_as_it_is() {
    let mut net = changed_while_off();
    let before = records(&net);
    net.hold = Some(Hold::new(0, 1, MessageType::IndexRecords));
    net.connect(0, 1);
    net.advance(Duration::from_secs(5));
    let round = Op::RoundEnded {
        peer: PeerId::new(0),
        device: net.nodes[0].engine.device_id(),
        caught_up: false,
        cursor: None,
    };
    net.nodes[1].engine.defer_op(folder(), round);
    net.advance(NEARLY.saturating_sub(Duration::from_secs(5)));
    assert!(waits(&net));
    assert_eq!(records(&net), before);
    net.advance(Duration::from_secs(1));
    is_written(&mut net);
}

/// Else a failure at the end of the round would let it write before it had
/// what the round brought.
#[test]
fn a_round_whose_commit_fails_does_not_end_the_wait() {
    let mut net = changed_while_off();
    let round = Op::RoundEnded {
        peer: PeerId::new(0),
        device: net.nodes[0].engine.device_id(),
        caught_up: true,
        cursor: None,
    };
    net.nodes[1].engine.defer_op(folder(), round);
    net.nodes[1].cx.storage.commit_fails = true;
    let node = &mut net.nodes[1];
    node.engine.run(&mut node.cx, |_, _, _| ());
    assert!(waits(&net));
}

#[test]
fn a_peers_version_is_not_put_where_a_persons_change_waits() {
    let mut net = changed_while_off();
    net.connect(0, 1);
    net.advance(Duration::from_secs(1));
    net.advance(LOCAL_RETRY.saturating_mul(8));
    settled(&net);
    // The wait again, now with a connection that passes records on.
    waits_again(&mut net);
    edit(&mut net, "a", file(b"mine again"));
    edit(&mut net, "new", None);
    for path in ["a", "new", "same"] {
        send(&mut net, path, b"of node 0");
    }
    for path in ["a", "new"] {
        report(&mut net, path);
    }
    assert_eq!(on_disk(&net, "a"), file(b"mine again"));
    assert_eq!(on_disk(&net, "new"), None);
    assert_eq!(on_disk(&net, "same"), file(b"of node 0"));
    may_write(&mut net);
    let found = live(&net);
    for bytes in [&b"mine again"[..], b"of node 0"] {
        assert!(found.iter().any(|f| f == bytes));
    }
    assert_eq!(versions(&net, 0)[0], ("a".to_owned(), 2));
    // The deletion and the version it did not know of: the version stays.
    assert_eq!(on_disk(&net, "new"), file(b"of node 0"));
    settled(&net);
}

#[test]
fn a_folder_just_added_is_written_at_once_and_one_from_before_refuses_a_call() {
    let mut one = config(1, vec![folder_key(1, 1)]);
    one.timing.first_write = FIRST_WRITE_WAIT;
    let mut net = Net::new(vec![config(0, vec![folder_key(1, 1)]), one]);
    write(&mut net, 1, "a", b"a").unwrap();
    net.advance(LOCAL_RETRY);
    restart(&mut net);
    let f = folder();
    let starting = Err(WriteFailure::Starting);
    assert_eq!(write(&mut net, 1, "a", b"b"), starting);
    let made = [
        net.with(1, |e, cx| e.mkdir(cx, f, "d", 1)),
        net.with(1, |e, cx| e.delete(cx, f, "a", 1)),
        net.with(1, |e, cx| e.rename(cx, f, "a", "c", 1)),
    ];
    assert_eq!(made, [starting; 3]);
    net.advance(FIRST_WRITE_WAIT);
    write(&mut net, 1, "a", b"b").unwrap();
}

#[test]
fn a_read_holder_waits_for_nothing() {
    let mut net = pair(2);
    send(&mut net, "a", b"one");
    let mut config = config(1, vec![folder_key(1, 2)]);
    config.timing.first_write = FIRST_WRITE_WAIT;
    net.restart(1, config);
    assert!(!waits(&net));
}

/// The check for a watermark that a start owes signs nothing yet, and keeps the
/// engine no busier for it.
#[test]
fn no_check_for_a_watermark_is_made_before_the_first_write() {
    let mut net = changed_while_off();
    let due = |net: &Net| net.nodes[1].engine.folders[&folder()].check_due;
    net.advance(NEARLY);
    assert!(due(&net));
    net.advance(Duration::from_secs(2));
    assert!(!due(&net));
}

/// More changes than are kept by name are found by the next walk.
#[test]
fn more_changes_than_are_kept_by_name_are_all_written_after_the_wait() {
    let mut net = pair(1);
    send(&mut net, "a", b"old");
    net.disconnect(0, 1);
    for n in 0..MAX_WAITING + 20 {
        edit(&mut net, &format!("n{n:04}"), file(b"new"));
    }
    restart(&mut net);
    net.advance(FIRST_WRITE_WAIT / 2);
    let pending = &net.nodes[1].engine.local.folders[&folder()];
    assert!(pending.holds("n0000") && pending.names() <= MAX_WAITING);
    for _ in 0..40 {
        net.advance(LOCAL_RETRY);
    }
    assert_eq!(versions(&net, 1).len(), MAX_WAITING + 21);
    assert!(!net.nodes[1].engine.local_changes_pending());
}

/// Node 1's next write after a start is a minute away again.
fn waits_again(net: &mut Net) {
    let until = Instant::from_nanos(net.nodes[1].cx.now).saturating_add(FIRST_WRITE_WAIT);
    let f = net.nodes[1].engine.folders.get_mut(&folder()).unwrap();
    f.writing.from = Some(until);
}

/// It is over.
fn may_write(net: &mut Net) {
    let node = &mut net.nodes[1];
    let f = node.engine.folders.get_mut(&folder()).unwrap();
    f.writing.from = Some(Instant::from_nanos(node.cx.now));
    node.engine.first_writes_due(&mut node.cx);
    node.engine.run(&mut node.cx, |_, _, _| ());
    net.advance(LOCAL_RETRY.saturating_mul(8));
    assert!(!waits(net));
}

#[test]
fn a_commit_before_the_first_write_signs_no_watermark() {
    let mut net = pair(1);
    write(&mut net, 1, "gone", b"g").unwrap();
    net.with(1, |e, cx| e.delete(cx, folder(), "gone", 0))
        .unwrap();
    net.advance(LOCAL_RETRY);
    waits_again(&mut net);
    // It is owed, and more than a year has passed.
    net.nodes[1].cx.wall += 400 * 86_400;
    net.nodes[1]
        .engine
        .folders
        .get_mut(&folder())
        .unwrap()
        .check_due = true;
    let signed = |net: &Net| net.nodes[1].engine.counters().watermarks_signed;
    let before = signed(&net);
    let held = records(&net);
    write(&mut net, 0, "b", b"b").unwrap();
    net.advance(Duration::from_secs(1));
    assert_eq!(records(&net), held + 1, "a commit with a peer's record");
    assert_eq!(signed(&net), before);
    may_write(&mut net);
    assert_eq!(signed(&net), before + 1);
}

/// Node 0 still holds what a record of node 1's replaced, and sends it: a round's
/// end names it in a cleanup.
#[test]
fn a_round_before_the_first_write_signs_no_cleanup() {
    use crate::rules::{crafted, plant_and_restart};
    use crate::testkit::write_key;
    use licketysync_protocol::connection::Page;
    use licketysync_protocol::record::Record;
    let mut net = pair(1);
    let newer = crafted("p", 0x99, 9, &[(0x77, 5)], Some(0x42));
    let mut one = config(1, vec![folder_key(1, 1)]);
    one.timing.first_write = FIRST_WRITE_WAIT;
    plant_and_restart(&mut net, 1, &[newer], one);
    let stale = crafted("p", 0x77, 5, &[], Some(0x41));
    plant_and_restart(
        &mut net,
        0,
        std::slice::from_ref(&stale),
        config(0, vec![folder_key(1, 1)]),
    );
    let cleanups = |net: &Net| {
        let view = net.nodes[1].engine.folder(&folder()).unwrap();
        view.records.iter().filter(|r| r.cleanup).count()
    };
    let ends = |net: &mut Net, caught_up| {
        let round = Op::RoundEnded {
            peer: PeerId::new(0),
            device: net.nodes[0].engine.device_id(),
            caught_up,
            cursor: None,
        };
        net.nodes[1].engine.defer_op(folder(), round);
        let node = &mut net.nodes[1];
        node.engine.run(&mut node.cx, |_, _, _| ());
    };
    // The record comes, and the round goes on.
    net.hold = Some(Hold::new(0, 1, MessageType::IndexRecords));
    net.connect(0, 1);
    net.advance(Duration::from_secs(1));
    let sent = Record::parse(stale, write_key(1).verifier()).unwrap();
    let page = Op::Records {
        peer: PeerId::new(0),
        page: Page::Push { push: 0 },
        records: vec![sent],
    };
    net.nodes[1].engine.defer_op(folder(), page);
    ends(&mut net, false);
    assert!(waits(&net));
    assert_eq!(cleanups(&net), 0);
    ends(&mut net, true);
    assert!(!waits(&net));
    assert_eq!(cleanups(&net), 1);
}

/// Each folder has its own wait, and one timer serves all.
#[test]
fn a_folder_that_opened_later_writes_later() {
    let second = folder_key(2, 1).folder_id();
    let mut net = Net::new(vec![config(0, vec![folder_key(1, 1), folder_key(2, 1)])]);
    let node = &mut net.nodes[0];
    let now = Instant::from_nanos(node.cx.now);
    for (folder, wait) in [(folder(), 2), (second, 1)] {
        let f = node.engine.folders.get_mut(&folder).unwrap();
        f.writing.from = Some(now.saturating_add(FIRST_WRITE_WAIT.saturating_mul(wait)));
    }
    node.engine.arm_first_writes(&mut node.cx);
    let waits = |net: &Net| {
        let of = |f| net.nodes[0].engine.folders[&f].writing.from.is_some();
        (of(folder()), of(second))
    };
    net.advance(NEARLY);
    assert_eq!(waits(&net), (true, true));
    net.advance(Duration::from_secs(2));
    assert_eq!(waits(&net), (true, false));
    net.advance(FIRST_WRITE_WAIT);
    assert_eq!(waits(&net), (false, false));
}

/// Node 1's files and store as they are.
fn image(net: &Net) -> (Files, FakeStorage) {
    let node = &net.nodes[1];
    (node.cx.files.clone(), node.cx.storage.clone())
}

/// The whole computer was set back: files and store.
fn set_back(net: &mut Net, (files, storage): (Files, FakeStorage)) {
    let node = &mut net.nodes[1];
    (node.cx.files, node.cx.storage) = (files, storage);
}

#[test]
fn a_computer_set_back_writes_beside_what_it_lost_under_a_new_id() {
    // Saved after the start, deleted, or in a directory that was deleted.
    for change in [file(b"mine"), None] {
        let mut net = pair(1);
        write(&mut net, 1, "d/a", b"one").unwrap();
        net.advance(LOCAL_RETRY);
        let before = image(&net);
        edit(&mut net, "d/a", file(b"lost here"));
        report(&mut net, "d/a");
        let old = writer(&net);
        net.disconnect(0, 1);
        set_back(&mut net, before);
        edit(
            &mut net,
            if change.is_some() { "d/a" } else { "d" },
            change.clone(),
        );
        restart(&mut net);
        assert_eq!(writer(&net), old, "nothing shows it yet");
        net.connect(0, 1);
        net.advance(LOCAL_RETRY.saturating_mul(8));
        assert_ne!(writer(&net), old);
        let found = live(&net);
        assert!(found.iter().any(|f| f == b"lost here"));
        let copies = 1 + usize::from(change.is_some());
        assert_eq!(found.len(), copies);
        settled(&net);
        assert!(versions(&net, 0).contains(&("d/a".to_owned(), copies)));
        assert!(!issues(&net).contains(&IssueKind::StoreFailure(
            crate::issues::StoreFailureCause::Io
        )));
        // It is another computer from now on, and the new ID stays.
        let new = writer(&net);
        restart(&mut net);
        assert_eq!(writer(&net), new);
    }
}

/// The bug: a copy of this device's own private file got the system's default
/// permissions once a new writer ID no longer said whose version it was.
#[test]
fn the_copy_of_a_private_file_from_before_a_restore_is_private() {
    for store_lost in [true, false] {
        let mut copies = 0;
        for i in 0..20u8 {
            let mut net = pair(1);
            write(&mut net, 1, "a", b"first").unwrap();
            net.advance(LOCAL_RETRY);
            let before = image(&net);
            edit(&mut net, "a", file(b"lost here"));
            *files(&mut net).mode(folder(), "a") = Some(0o600);
            report(&mut net, "a");
            net.disconnect(0, 1);
            if store_lost {
                net.nodes[1].cx.storage = FakeStorage::default();
            } else {
                set_back(&mut net, before);
            }
            edit(&mut net, "a", file(&[b'm', i]));
            *files(&mut net).mode(folder(), "a") = Some(0o600);
            restart(&mut net);
            net.advance(FIRST_WRITE_WAIT);
            let new = writer(&net);
            // The record comes, and its content only after another start.
            net.hold = Some(Hold::new(0, 1, MessageType::ChunkReply));
            net.connect(0, 1);
            net.advance(Duration::from_secs(5));
            assert!(store_lost || writer(&net) != new);
            net.disconnect(0, 1);
            net.hold = None;
            restart(&mut net);
            net.connect(0, 1);
            net.advance(LOCAL_RETRY.saturating_mul(8));
            let paths = net.nodes[1].cx.files.paths(&folder());
            let copy = paths.into_iter().find(|p| p.starts_with("a "));
            let copy = copy.unwrap();
            if on_disk(&net, &copy) == file(b"lost here") {
                copies += 1;
                assert_eq!(*files(&mut net).mode(folder(), &copy), Some(0o600));
            }
        }
        assert!(copies > 0, "it never gave way");
    }
}

/// Node 1's folder has the tag of another, and a file `a` of a backup, where its
/// store knows of a deletion.
fn with_another_tag() -> Net {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    delete(&mut net, "a");
    net.disconnect(0, 1);
    edit(&mut net, "a", file(b"one"));
    let tag = Tag([0xee; TAG_LEN]);
    files(&mut net).tags.insert(folder(), tag);
    net
}

#[test]
fn a_store_that_goes_on_with_another_folder_takes_a_new_id_and_keeps_no_base() {
    let mut net = with_another_tag();
    let old = writer(&net);
    files(&mut net).marks_by_hand = true;
    restart(&mut net);
    let new = writer(&net);
    assert_ne!(new, old);
    assert_eq!(net.nodes[1].engine.bases(&folder(), "a"), []);
    // Its own tag from now on: the same at every start.
    files(&mut net).marks_by_hand = false;
    for _ in 0..2 {
        restart(&mut net);
        net.advance(LOCAL_RETRY);
        assert_eq!(writer(&net), new);
    }
    net.connect(0, 1);
    net.advance(LOCAL_RETRY.saturating_mul(8));
    assert_eq!(versions(&net, 0), names(&["a"]));
    settled(&net);
}

/// A store that is not of now, and has lost what it kept of the tag, cannot tell
/// whether the folder is its own.
#[test]
fn a_store_from_before_without_a_tag_takes_a_new_id() {
    let mut net = with_another_tag();
    let old = writer(&net);
    let key = crate::store::tags_key(&folder());
    assert!(net.nodes[1].cx.storage.committed.remove(&key).is_some());
    restart(&mut net);
    assert_ne!(writer(&net), old);
}

/// A crash before the commit leaves both as they were, one after it neither.
#[test]
fn the_new_id_and_the_tag_come_in_one_commit() {
    let mut net = with_another_tag();
    let old = writer(&net);
    let key = crate::store::meta_key(&folder());
    let meta = |net: &Net| net.nodes[1].cx.storage.committed[&key].clone();
    let tags = |net: &Net| {
        let key = crate::store::tags_key(&folder());
        net.nodes[1].cx.storage.committed[&key].clone()
    };
    let before = (meta(&net), tags(&net));
    files(&mut net).marks_by_hand = true;
    net.nodes[1].cx.storage.commit_fails = true;
    restart(&mut net);
    assert_eq!((meta(&net), tags(&net)), before);
    assert_eq!(writer(&net), old, "in memory too");
    net.nodes[1].cx.storage.commit_fails = false;
    net.advance(LOCAL_RETRY);
    assert_ne!(meta(&net), before.0);
    assert_ne!(tags(&net), before.1);
    let new = writer(&net);
    assert_ne!(new, old);
    // The process ends here.
    restart(&mut net);
    assert_eq!(writer(&net), new);
}

/// The bug: what an open left to store was stored after the new ID, whose place
/// the ID the open drew then took.
#[test]
fn an_id_drawn_for_another_tag_is_not_replaced_by_the_opens() {
    let mut net = with_another_tag();
    write(&mut net, 0, "b", b"b").unwrap();
    let records = net.nodes[1].engine.folder(&folder()).unwrap().records;
    let key = crate::store::record_key(&folder(), &records[0].hash);
    net.nodes[1].cx.storage.flip(&key);
    restart(&mut net);
    let new = writer(&net);
    net.connect(0, 1);
    net.advance(LOCAL_RETRY.saturating_mul(8));
    assert_eq!(writer(&net), new);
    restart(&mut net);
    assert_eq!(writer(&net), new);
}

#[test]
fn a_cursor_above_the_last_record_takes_a_new_id_once_an_opening() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    let claims = |net: &mut Net| {
        let node = &mut net.nodes[1];
        node.engine
            .run(&mut node.cx, |_, _, w| w.sync.queue(folder(), Op::Redraw));
    };
    let first = writer(&net);
    // One that is not stored was not drawn.
    net.nodes[1].cx.storage.commit_fails = true;
    claims(&mut net);
    assert_eq!(writer(&net), first);
    net.nodes[1].cx.storage.commit_fails = false;
    net.advance(Duration::from_secs(30));
    claims(&mut net);
    let second = writer(&net);
    assert_ne!(second, first);
    claims(&mut net);
    assert_eq!(writer(&net), second);
    restart(&mut net);
    assert_eq!(writer(&net), second);
    claims(&mut net);
    assert_ne!(writer(&net), second);
}

/// The bug: a file of another device's that waited beneath a directory that a
/// person deleted was forgotten where more waited than are kept, and the folder
/// said that it was up to date.
#[test]
fn files_that_wait_beneath_a_deletion_that_waits_all_come() {
    let mut net = pair(1);
    send(&mut net, "d/x", b"old");
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    net.advance(LOCAL_RETRY);
    waits_again(&mut net);
    edit(&mut net, "d", None);
    report(&mut net, "d");
    net.advance(LOCAL_RETRY);
    let paths: Vec<_> = (0..MAX_WAITING + 40).map(|i| format!("d/{i:04}")).collect();
    for path in &paths {
        write(&mut net, 0, path, b"theirs").unwrap();
    }
    net.advance(Duration::from_secs(5));
    assert!(waits(&net));
    assert!(paths.iter().all(|p| on_disk(&net, p).is_none()));
    may_write(&mut net);
    net.advance(LOCAL_RETRY.saturating_mul(200));
    let missing = paths.iter().filter(|p| on_disk(&net, p).is_none());
    assert_eq!(missing.count(), 0);
    settled(&net);
}

/// The stated loss (4.4, "Why it is safe" 8c): it takes a write at the path between
/// the backup and the restore, and one between the restore and the notice.
#[test]
fn a_restore_that_nothing_shows_before_the_first_write_can_cost_a_version() {
    for (after_backup, before_notice) in [(true, true), (true, false), (false, true)] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        let before = image(&net);
        if after_backup {
            edit(&mut net, "a", file(b"V"));
            report(&mut net, "a");
        }
        net.disconnect(0, 1);
        set_back(&mut net, before);
        restart(&mut net);
        // Nobody is there for the whole wait.
        net.advance(FIRST_WRITE_WAIT.saturating_mul(2));
        assert!(!waits(&net));
        if before_notice {
            for bytes in [&b"N1"[..], b"N2"] {
                edit(&mut net, "a", file(bytes));
                report(&mut net, "a");
            }
        }
        let old = writer(&net);
        net.connect(0, 1);
        net.advance(LOCAL_RETRY.saturating_mul(8));
        let lost = after_backup && before_notice;
        // N2 seems to follow V, which so shows nothing when it comes.
        assert_eq!(writer(&net) != old, after_backup && !lost);
        let left: &[u8] = match (after_backup, before_notice) {
            (_, true) => b"N2",
            _ => b"V",
        };
        assert_eq!(live(&net), [left]);
        assert_eq!(versions(&net, 0), names(&["a"]));
        settled(&net);
    }
}

/// Which directory without a record is the engine's goes by the writer ID of what
/// is in it.
#[test]
fn a_directory_without_a_record_is_taken_for_a_persons_by_an_own_file_in_it() {
    let mut net = pair(1);
    send(&mut net, "theirs/x", b"x");
    write(&mut net, 1, "ours/x", b"x").unwrap();
    net.advance(LOCAL_RETRY);
    let of = net.nodes[1].engine.files(&folder());
    assert!(
        of.iter().all(|f| f.path.contains('/')),
        "no record names them"
    );
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    let made = &net.nodes[1].engine.local.folders[&folder()].made;
    assert!(made.contains("theirs") && !made.contains("ours"));
}

/// What waits beneath the deletion is one name each, and so is what a person saves
/// just as the wait ends.
#[test]
fn files_that_waited_come_though_many_reports_follow() {
    let (theirs, reports) = (200, 100);
    let mut net = pair(1);
    send(&mut net, "d/x", b"old");
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    net.advance(LOCAL_RETRY);
    waits_again(&mut net);
    edit(&mut net, "d", None);
    report(&mut net, "d");
    net.advance(LOCAL_RETRY);
    let paths: Vec<_> = (0..theirs).map(|i| format!("d/{i:04}")).collect();
    for path in &paths {
        write(&mut net, 0, path, b"theirs").unwrap();
    }
    net.advance(Duration::from_secs(5));
    assert!(waits(&net));
    let new: Vec<_> = (0..reports).map(|i| format!("a{i:04}")).collect();
    for path in &new {
        edit(&mut net, path, file(b"mine"));
    }
    let node = &mut net.nodes[1];
    node.engine.folders.get_mut(&folder()).unwrap().writing.from =
        Some(Instant::from_nanos(node.cx.now));
    node.engine.first_writes_due(&mut node.cx);
    node.engine.run(&mut node.cx, |_, _, _| ());
    for path in &new {
        let seen = node.cx.files.seen(&(folder(), path.clone()));
        let event = DiskEvent::Report {
            folder: folder(),
            path: path.clone(),
            seen,
            named: false,
        };
        node.engine.disk_event(&mut node.cx, event);
    }
    net.advance(LOCAL_RETRY.saturating_mul(400));
    assert!(!waits(&net));
    assert!(!net.nodes[1].engine.local_changes_pending());
    assert!(
        new.iter()
            .all(|p| versions(&net, 0).contains(&(p.clone(), 1)))
    );
    assert!(paths.iter().all(|p| on_disk(&net, p) == file(b"theirs")));
}

#[test]
fn what_waits_beneath_a_deletion_that_waits_is_not_asked_about_again_and_again() {
    let mut net = pair(1);
    send(&mut net, "d/x", b"old");
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    net.advance(LOCAL_RETRY);
    waits_again(&mut net);
    edit(&mut net, "d", None);
    report(&mut net, "d");
    write(&mut net, 0, "d/new", b"theirs").unwrap();
    net.advance(LOCAL_RETRY.saturating_mul(4));
    let pending = &net.nodes[1].engine.local.folders[&folder()];
    assert!(pending.holds("d") && pending.holds("d/new"));
    files(&mut net).log.clear();
    net.advance(LOCAL_RETRY.saturating_mul(4));
    assert!(waits(&net));
    assert_eq!(files(&mut net).log, Vec::<&str>::new());
    may_write(&mut net);
    assert_eq!(on_disk(&net, "d/new"), file(b"theirs"));
    settled(&net);
}
