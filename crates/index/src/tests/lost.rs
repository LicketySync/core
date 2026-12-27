// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a transaction says it dropped and brought of files' versions
//! (`protocol.md` 4.7 item 9).

use std::collections::BTreeSet;

use licketysync_keys::chunk::PlainHash;
use licketysync_keys::{CipherHash, RecordHash, Tier};
use licketysync_protocol::record::{Kind, Record};

use super::kit::{Dev, T0, dir, file, tag, tombstone};
use crate::{Arrival, Change, FileChanges, Gone, Written};

/// What `changes`, written by `d` and kept, brought and dropped.
fn written(d: &mut Dev, changes: &[Change]) -> FileChanges {
    let mut txn = d.ix.begin();
    txn.write(changes, T0, &mut |b: &mut [u8]| b.fill(3))
        .unwrap();
    let out = txn.file_changes();
    let (_, pending) = txn.finish();
    pending.commit();
    out
}

/// What taking `hashes` of `from`, in one transaction, brought and dropped.
fn taken(d: &mut Dev, from: &Dev, hashes: &[RecordHash]) -> FileChanges {
    let mut txn = d.ix.begin();
    for h in hashes {
        let record = Record::parse(from.signed(h).clone(), txn.index().verifier()).unwrap();
        let mut rng = |b: &mut [u8]| b.fill(3);
        let mut arrival = Arrival {
            peer: from.id(),
            notes: &mut d.notes,
            clock_us: T0,
            rng: &mut rng,
        };
        txn.accept(record, &mut arrival).unwrap();
    }
    let out = txn.file_changes();
    let (_, pending) = txn.finish();
    pending.commit();
    out
}

fn one(changes: FileChanges) -> Gone {
    assert_eq!(changes.gone.len(), 1, "{changes:?}");
    changes.gone.into_iter().next().unwrap()
}

#[test]
fn a_new_version_a_deletion_and_a_tree_delete_each_say_what_they_dropped() {
    let mut d = Dev::writer(0xd0);
    let first = written(&mut d, &[Change::Put(file("dir/a", 1, 1))]);
    assert!(first.gone.is_empty());
    let came = &first.came[0];
    assert_eq!(
        (came.tag, &came.content.chunks()[..]),
        (tag("dir/a"), &[CipherHash([1; 32])][..])
    );
    let second = written(&mut d, &[Change::Put(file("dir/a", 2, 2))]);
    let now = second.came[0].hash;
    let gone = one(second);
    assert_eq!(gone.record.hash(), came.hash);
    assert_eq!((gone.tag, &gone.content), (came.tag, &came.content));
    assert_eq!((gone.by, gone.deleted, gone.same), (Some(now), false, None));
    let deletion = tombstone("dir/a", Kind::File, 3);
    let third = written(&mut d, &[Change::Put(deletion)]);
    assert!(third.came.is_empty(), "a tombstone is no version");
    let gone = one(third);
    assert_eq!(gone.record.hash(), now);
    assert_eq!(gone.by, Some(d.heads("dir/a")[0]));
    assert!(gone.deleted);
    d.put("dir/b", 4);
    let tree = Change::TreeDelete {
        path: "dir".into(),
        mtime_ns: 9,
    };
    let gone = one(written(&mut d, &[tree]));
    assert!(gone.deleted);
    assert_eq!(gone.by, Some(d.ix.path("dir").unwrap().trees[0]));
}

#[test]
fn a_directory_an_opaque_record_and_a_sealed_holders_records_are_no_versions_of_files() {
    let mut d = Dev::writer(0xd0);
    let made = written(&mut d, &[Change::Put(dir("dir", 1))]);
    assert_eq!(made, FileChanges::default());
    let one = d.put("a", 1);
    let mut s = Dev::new(Tier::Sealed, 0xd1);
    assert_eq!(taken(&mut s, &d, &[one]), FileChanges::default());
    let two = d.put("a", 2);
    assert_eq!(taken(&mut s, &d, &[two]), FileChanges::default());
    assert!(!s.holds(&one), "though it dropped one");
}

#[test]
fn a_version_that_came_and_went_in_one_transaction_is_neither() {
    let mut a = Dev::writer(0xa0);
    let mut b = Dev::reader(0xb0);
    let first = a.put("f", 1);
    let r1 = a.signed(&first).clone();
    let second = a.put("f", 2);
    assert_eq!(r1.hash(), first);
    let out = taken(&mut b, &a, &[first, second]);
    assert!(out.gone.is_empty());
    assert_eq!(
        out.came.iter().map(|c| c.hash).collect::<Vec<_>>(),
        [second]
    );
}

#[test]
fn a_new_time_of_the_same_content_is_named_with_it() {
    let mut d = Dev::writer(0xd0);
    d.put("f", 1);
    let out = written(&mut d, &[Change::Put(file("f", 1, 9))]);
    let now = out.came[0].hash;
    assert_eq!(one(out).same, Some(now));
}

#[test]
fn the_same_chunks_with_another_hash_length_or_size_beneath_the_seal_are_other_content() {
    let mut d = Dev::writer(0xd0);
    let good = file("f", 1, 1);
    let mut others = [good.clone(), good.clone(), good.clone()];
    others[0].plain_hashes = vec![PlainHash([9; 32])];
    others[1].chunks[0].stored_len += 1;
    others[2].size = 2;
    for (n, other) in others.into_iter().enumerate() {
        written(&mut d, &[Change::Put(good.clone())]);
        let gone = one(written(&mut d, &[Change::Put(other)]));
        assert_eq!(gone.same, None, "{n}");
        assert!(gone.by.is_some());
    }
}

#[test]
fn a_file_still_on_the_disk_says_so() {
    let mut a = Dev::writer(0xa0);
    let mut b = Dev::writer(0xb0);
    let old = a.put("f", 1);
    b.take(&a, &[old]);
    b.apply("f");
    // Both change it, one deletes it: the two arrive together.
    let mut c = Dev::writer(0xc0);
    c.take(&a, &[old]);
    c.apply("f");
    let edit = c.put("f", 2);
    let deletion = a.delete("f");
    a.take(&c, &[edit]);
    let gone = one(taken(&mut b, &a, &[deletion, edit]));
    assert!(gone.on_disk, "nothing was put there yet");
    let by = gone.by.unwrap();
    assert!([edit, deletion].contains(&by));
    assert_eq!(gone.deleted, by == deletion);
    // One that was never put there.
    let mut reader = Dev::reader(0xe0);
    reader.take(&c, &[edit]);
    let last = c.put("f", 3);
    assert!(!one(taken(&mut reader, &c, &[last])).on_disk);
}

#[test]
fn a_version_that_went_and_came_back_in_one_transaction_is_neither() {
    let mut a = Dev::writer(0xa0);
    let mut b = Dev::writer(0xb0);
    let one = a.put("f", 1);
    b.take(&a, &[one]);
    let mut txn = b.ix.begin();
    let held = txn.ix.s.held.get(&one).unwrap().clone();
    txn.ix.s.unhold(&one, Some(&mut txn.undo));
    txn.ix.s.hold(held, Some(&mut txn.undo));
    assert_eq!(txn.file_changes(), FileChanges::default());
}

/// A name of a later record can take the place of a version without that record.
#[test]
fn a_version_with_nothing_in_its_place_says_so() {
    let mut a = Dev::writer(0xa0);
    let one = a.put("f", 1);
    let mut txn = a.ix.begin();
    txn.ix.s.unhold(&one, Some(&mut txn.undo));
    let out = txn.file_changes();
    let gone = &out.gone[0];
    assert_eq!((gone.by, gone.deleted, gone.same), (None, true, None));
    assert_eq!((out.gone.len(), out.came.len()), (1, 0));
}

/// TM-22: a writer may give one path any number of concurrent versions, and one
/// that covers them all.
#[test]
fn what_a_change_dropped_costs_the_same_however_many_versions_its_path_has() {
    let mut d = Dev::writer(0xd0);
    for n in 0..100u8 {
        let mut other = Dev::writer(n);
        let hash = other.put("f", n);
        d.take(&other, &[hash]);
    }
    d.apply("f");
    assert_eq!(d.heads("f").len(), 100);
    // One stays: the path is crowded still when the others are looked at.
    let mut last = Dev::writer(0xe0);
    let mut all = d.heads("f");
    all.truncate(40);
    last.take(&d, &all);
    last.apply("f");
    let end = last.put("f", 200);
    let record = Record::parse(last.signed(&end).clone(), d.ix.verifier()).unwrap();
    let mut txn = d.ix.begin();
    let mut rng = |b: &mut [u8]| b.fill(3);
    let mut arrival = Arrival {
        peer: last.id(),
        notes: &mut d.notes,
        clock_us: T0,
        rng: &mut rng,
    };
    txn.accept(record, &mut arrival).unwrap();
    txn.ix.s.tag_read.take();
    let out = txn.file_changes();
    let read = txn.ix.s.tag_read.take();
    assert!(!out.gone.is_empty() && out.gone.iter().all(|g| g.by == Some(end)));
    let heads = txn.index().path("f").unwrap().heads.len();
    assert_eq!(out.gone.len(), 101 - heads);
    assert!(out.gone.len() > 20 && heads > 40, "{heads}");
    assert_eq!(read, 0, "found by search");
}

/// The files kept as bases that `d`, taking `hashes` in one transaction, hears are
/// deleted, and how many files it looked up.
fn told(d: &mut Dev, from: &Dev, hashes: &[RecordHash]) -> (BTreeSet<String>, usize) {
    let mut txn = d.ix.begin();
    txn.index().s.base_files.visited.set(0);
    for h in hashes {
        let record = Record::parse(from.signed(h).clone(), txn.index().verifier()).unwrap();
        let mut rng = |b: &mut [u8]| b.fill(3);
        let mut arrival = Arrival {
            peer: from.id(),
            notes: &mut d.notes,
            clock_us: T0,
            rng: &mut rng,
        };
        txn.accept(record, &mut arrival).unwrap();
    }
    let files = txn.kept_files_deleted();
    (files, txn.index().s.base_files.visited.get())
}

/// Bug: each tree delete walked every file beneath it that was kept as a base, and
/// so did each at an open, where every file is one until its record is read.
#[test]
fn a_tree_delete_looks_up_the_kept_files_it_covers_and_walks_none_otherwise() {
    let mut d = Dev::writer(0xb1);
    let mut r = Dev::reader(0xb2);
    let put = |d: &mut Dev, dir: &str, k: u8| -> Vec<RecordHash> {
        let all = (0..200).map(|i| d.put(&format!("{dir}/{i}"), k));
        all.collect()
    };
    let hashes = |w: &Written| -> Vec<RecordHash> { w.records.iter().map(|r| r.0).collect() };
    for k in [1, 2] {
        r.apply_all();
        d.apply_all();
        for dir in ["t", "u"] {
            let all = put(&mut d, dir, k);
            r.take(&d, &all);
        }
    }
    assert_eq!(r.ix.s.base_only.len(), 400);
    // Another device's, which knew none of them.
    let mut e = Dev::writer(0xb3);
    e.put("t/x", 1);
    e.apply_all();
    let nothing = hashes(&e.tree_delete("t"));
    d.apply_all();
    let all = hashes(&d.tree_delete("t"));
    for _ in 0..2 {
        assert_eq!(told(&mut r, &e, &nothing), (BTreeSet::new(), 0));
        let (files, seen) = told(&mut r, &d, &all);
        let beneath: BTreeSet<String> = (0..200).map(|i| format!("t/{i}")).collect();
        assert_eq!(files, beneath);
        assert!(seen <= 40, "{seen} looked at");
        // An open looks up what is left, and no file whose record is held.
        r.reopen();
    }
    r.take(&d, &all);
    r.apply_all();
    assert_eq!(r.ix.s.base_files.entries().len(), 200, "those of u");
}
