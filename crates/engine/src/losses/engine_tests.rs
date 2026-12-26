// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The losses in a whole engine: what a commit, an open, a crash and a damaged
//! store make of them, and what is kept read back.

use core::time::Duration;

use licketysync_keys::records::SignedRecord;
use licketysync_keys::{CipherHash, FolderId, RecordHash};

use super::rows::lost_file;
use crate::FolderState;
use crate::inspect::{LossView, ReadError};
use crate::issues::{IssueKind, Subject};
use crate::runtime::Storage;
use crate::store::{LOSSES, chunk_key, key_of, lost_key, record_key};
use crate::testkit::{Hold, Net, config, folder_key};
use crate::tests::{folder, pair, state, write};
use licketysync_protocol::frame::MessageType;

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;

fn wait(net: &mut Net, seconds: u64) {
    net.advance(Duration::from_secs(seconds));
}

fn lost(net: &Net, i: usize) -> Vec<LossView> {
    let mut all = net.nodes[i].engine.folder(&folder()).unwrap().losses;
    all.sort_by_key(|l| l.lost_us);
    all
}

fn stored(net: &Net, i: usize, chunk: &CipherHash) -> bool {
    let view = net.nodes[i].engine.folder(&folder()).unwrap();
    view.stored_chunks.contains(chunk)
}

fn read(net: &Net, i: usize, record: &RecordHash) -> Result<Vec<u8>, ReadError> {
    let n = &net.nodes[i];
    n.engine.read_kept(&n.cx.storage, &folder(), record)
}

fn delete(net: &mut Net, i: usize, path: &str) -> RecordHash {
    net.with(i, |e, cx| e.delete(cx, folder(), path, 0))
        .unwrap()
}

fn restart(net: &mut Net, i: usize) {
    net.restart(i, config(u8::try_from(i).unwrap(), vec![folder_key(1, 1)]));
}

/// Node `i` is off for `seconds`, and connects again.
fn off(net: &mut Net, i: usize, seconds: u64) {
    net.disconnect(0, 1);
    net.now += seconds * 1_000_000_000;
    for n in &mut net.nodes {
        n.cx.now = net.now;
    }
    restart(net, i);
    wait(net, 5);
    net.connect(0, 1);
    wait(net, 5);
}

/// The first chunk of the version `record`, which node 0 has or had.
fn chunk(net: &Net, record: &RecordHash) -> CipherHash {
    crate::regressions::first_chunk(net, 0, *record)
}

#[test]
fn every_file_deleted_or_overwritten_is_listed_where_it_was_done_and_where_it_arrives() {
    let mut net = pair();
    for n in 0..12u8 {
        write(&mut net, 0, &format!("full{n}"), &[n + 1; 3_000]).unwrap();
        write(&mut net, 0, &format!("empty{n}"), &[]).unwrap();
    }
    wait(&mut net, 2 * HOUR);
    for n in 0..12 {
        delete(&mut net, 0, &format!("empty{n}"));
        delete(&mut net, 0, &format!("full{n}"));
    }
    wait(&mut net, 5);
    for i in 0..2 {
        let all = lost(&net, i);
        assert_eq!(all.len(), 24, "{i}");
        assert_eq!(all.iter().filter(|l| l.counts).count(), 12, "{i}");
        assert!(all.iter().all(|l| l.change == Some(1)), "{i}");
        let bytes = all.iter().map(|l| read(&net, i, &l.record).unwrap().len());
        assert_eq!(bytes.sum::<usize>(), 12 * 3_000, "{i}");
    }
}

/// The time its last chunk came was not saved yet.
#[test]
fn a_crash_makes_content_no_younger() {
    let mut net = pair();
    write(&mut net, 0, "a", &[1; 3_000]).unwrap();
    wait(&mut net, 3);
    off(&mut net, 1, 3 * HOUR);
    write(&mut net, 0, "a", &[2; 3_000]).unwrap();
    wait(&mut net, 5);
    assert!(lost(&net, 1)[0].counts);
}

/// By when its last chunk came, not by its record.
#[test]
fn content_that_came_long_after_its_record_is_young() {
    let mut net = pair();
    net.hold = Some(Hold::new(0, 1, MessageType::ChunkReply));
    write(&mut net, 0, "a", &[1; 3_000]).unwrap();
    wait(&mut net, 5);
    net.disconnect(0, 1);
    net.hold = None;
    wait(&mut net, 2 * HOUR);
    net.connect(0, 1);
    wait(&mut net, 30 * MINUTE);
    write(&mut net, 0, "a", &[2; 3_000]).unwrap();
    wait(&mut net, 5);
    assert!(lost(&net, 0)[0].counts);
    let there = lost(&net, 1);
    assert_eq!(there.len(), 1);
    assert!(!there[0].counts, "half an hour");
}

#[test]
fn a_deletion_the_store_refuses_lists_nothing_and_is_listed_once_it_is_made() {
    let mut net = pair();
    write(&mut net, 0, "a", &[1; 3_000]).unwrap();
    write(&mut net, 0, "b", &[2; 3_000]).unwrap();
    wait(&mut net, 2 * HOUR);
    net.nodes[0].cx.storage.commit_fails = true;
    let refused = net.with(0, |e, cx| e.delete(cx, folder(), "a", 0));
    assert!(refused.is_err());
    assert_eq!(lost(&net, 0), []);
    net.nodes[0].cx.storage.commit_fails = false;
    wait(&mut net, 2 * MINUTE);
    delete(&mut net, 0, "a");
    let listed = lost(&net, 0);
    assert!(listed.len() == 1 && listed[0].counts);
    // It is stored: a crash right then forgets nothing.
    restart(&mut net, 0);
    assert_eq!(lost(&net, 0), listed);
    assert_eq!(read(&net, 0, &listed[0].record), Ok(vec![1; 3_000]));
}

/// Or the next commit would free what the list keeps.
#[test]
fn a_folder_whose_losses_cannot_be_read_does_not_open() {
    let mut net = pair();
    write(&mut net, 0, "a", &[1; 3_000]).unwrap();
    wait(&mut net, 5);
    let row = crate::store::ran_key(&folder());
    net.nodes[0].cx.storage.get_fail_prefix = Some(row);
    restart(&mut net, 0);
    assert_eq!(state(&net, 0), FolderState::Unreadable);
    let issues = net.nodes[0].engine.issues();
    assert!(
        issues
            .list()
            .iter()
            .any(|i| i.kind == IssueKind::Unreadable)
    );
}

#[test]
fn what_is_kept_reads_back_and_nothing_else_does() {
    let mut net = pair();
    let a = write(&mut net, 0, "a", &[1; 3_000]).unwrap();
    let b = write(&mut net, 0, "b", &[2; 3_000]).unwrap();
    wait(&mut net, 5);
    let c = chunk(&net, &a);
    let gone = delete(&mut net, 0, "a");
    wait(&mut net, 5);
    assert_eq!(read(&net, 1, &a), Ok(vec![1; 3_000]));
    assert_eq!(read(&net, 1, &b), Err(ReadError::NotAFile), "it is no loss");
    let other = folder_key(2, 1).folder_id();
    let n = &net.nodes[1];
    let unknown = n.engine.read_kept(&n.cx.storage, &other, &a);
    assert_eq!(unknown, Err(ReadError::UnknownFolder));

    // What the store holds is not trusted (TM-9).
    let key = lost_key(&folder(), &a);
    let good = n.cx.storage.committed[&key].clone();
    let with = |change: &dyn Fn(&mut crate::testkit::FakeStorage)| {
        let mut storage = n.cx.storage.clone();
        change(&mut storage);
        n.engine.read_kept(&storage, &folder(), &a)
    };
    let row = |hash: &RecordHash| {
        let record = net.nodes[0].engine.folders[&folder()].index.signed(hash);
        record.unwrap().to_bytes()
    };
    for bad in [row(&b), row(&gone), vec![1, 2]] {
        let read = with(&|s| {
            s.committed.insert(key.clone(), bad.clone());
        });
        assert_eq!(read, Err(ReadError::NotAFile));
    }
    let forged = |hash: &RecordHash, envelope: Vec<u8>| {
        let mut storage = n.cx.storage.clone();
        storage
            .committed
            .insert(lost_key(&folder(), hash), envelope);
        n.engine.read_kept(&storage, &folder(), hash)
    };
    assert_eq!(forged(&b, row(&b)), Ok(vec![2; 3_000]), "it is a file's");
    assert_eq!(
        forged(&gone, row(&gone)),
        Err(ReadError::NotAFile),
        "a deletion"
    );
    let signed = SignedRecord::from_bytes(&good).unwrap();
    let unsigned = crate::testkit::with_signature(
        &signed,
        &[7; licketysync_keys::suite::sizes::ML_DSA_65_SIG],
    );
    assert_eq!(unsigned.hash(), a);
    assert_eq!(forged(&a, unsigned.to_bytes()), Err(ReadError::NotAFile));
    let keys = folder_key(1, 1);
    let opened = lost_file(
        &unsigned.to_bytes(),
        a.as_bytes(),
        n.engine.folders[&folder()].index.verifier(),
        &keys.record_keys().unwrap(),
    );
    assert!(opened.is_some(), "only the signature is wrong");
    let blob = chunk_key(&folder(), &c);
    let missing = with(&|s| {
        s.committed.remove(&blob);
    });
    assert_eq!(missing, Err(ReadError::Missing(c)));
    let corrupt = with(&|s| s.flip(&blob));
    assert!(corrupt.is_err());
    assert_eq!(with(&|s| s.get_fails = true), Err(ReadError::Storage));
}

#[test]
fn a_sealed_holder_reads_nothing_and_lists_nothing() {
    let mut net = Net::new(vec![
        config(0, vec![folder_key(1, 1)]),
        config(1, vec![folder_key(1, 3)]),
    ]);
    net.connect(0, 1);
    wait(&mut net, 2);
    let a = write(&mut net, 0, "a", &[1; 3_000]).unwrap();
    wait(&mut net, 5);
    delete(&mut net, 0, "a");
    wait(&mut net, 5);
    assert_eq!(lost(&net, 0).len(), 1);
    assert_eq!(lost(&net, 1), []);
    assert_eq!(read(&net, 1, &a), Err(ReadError::Sealed));
}

/// What the issue of an open says: the records dropped and those not decoded.
fn told_open(net: &Net, i: usize) -> Option<(u64, u64)> {
    let issues = net.nodes[i].engine.issues();
    let all = issues.list();
    let open = all.iter().find(|i| i.kind == IssueKind::OpenReport)?;
    let Subject::Open {
        dropped,
        undecodable,
        ..
    } = &open.subject
    else {
        return None;
    };
    Some((*dropped, *undecodable))
}

/// Nothing says any more what the chunks of a loss without its record were. They
/// go, unless a live record is damaged too, which may be one that names them.
#[test]
fn a_loss_whose_record_is_damaged_or_gone_is_told_of_and_leaves_no_chunk_for_ever() {
    for (gone, alone, other) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let mut net = pair();
        let a = write(&mut net, 0, "a", &[1; 3_000]).unwrap();
        let b = write(&mut net, 0, "b", &[2; 3_000]).unwrap();
        wait(&mut net, 5);
        let [one, two] = [a, b].map(|h| chunk(&net, &h));
        delete(&mut net, 0, "a");
        delete(&mut net, 0, "b");
        let live = write(&mut net, 0, "c", &[3; 3_000]).unwrap();
        wait(&mut net, 2 * MINUTE);
        let three = chunk(&net, &live);
        // An open settles what waited to be freed.
        restart(&mut net, 1);
        let view = net.nodes[1].engine.folder(&folder()).unwrap();
        assert!(view.pending_free.is_empty() && stored(&net, 1, &one));
        let store = &mut net.nodes[1].cx.storage.committed;
        if gone {
            assert!(store.remove(&lost_key(&folder(), &a)).is_some());
        } else {
            store.insert(lost_key(&folder(), &a), vec![1, 2]);
        }
        if alone {
            assert!(store.remove(&loss_key(&folder(), &a)).is_some());
        }
        if other {
            store.insert(record_key(&folder(), &live), vec![1, 2]);
        }
        restart(&mut net, 1);
        assert_eq!(told_open(&net, 1), Some((0, 1 + u64::from(other))));
        wait(&mut net, 2 * MINUTE);
        let view = net.nodes[1].engine.folder(&folder()).unwrap();
        let kept = view.kept_chunks;
        assert!(
            kept.contains(&two) && !kept.contains(&one),
            "of what is listed"
        );
        assert_eq!(stored(&net, 1, &one), other, "gone {gone}, alone {alone}");
        assert!(stored(&net, 1, &two) && stored(&net, 1, &three));
        assert_eq!(lost(&net, 1).len(), 1);
        for key in [lost_key, loss_key] {
            let row = net.nodes[1].cx.storage.get(&key(&folder(), &a));
            assert_eq!(row, Ok(None));
        }
        restart(&mut net, 1);
        // A row that is no record at all stays.
        assert_eq!(told_open(&net, 1), other.then_some((0, 1)));
    }
}

fn loss_key(folder: &FolderId, hash: &RecordHash) -> Vec<u8> {
    key_of(LOSSES, folder, hash.as_bytes())
}
