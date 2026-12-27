// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! When a write holder draws a new writer ID, and when it draws none
//! (`protocol.md` 4.4, "Writer IDs"; section 8 item 7).

use licketysync_keys::records::SignedRecord;
use licketysync_keys::{RecordHash, Tier, WriterId};
use licketysync_protocol::Cause;
use licketysync_protocol::connection::Judgement;
use licketysync_protocol::messages::SealedMeta;
use licketysync_protocol::record::{Kind, Record, WriterFault};

use super::kit::{
    Dev, T0, chunk, cleanup, dir, entry, file, flipped_body, forge, forged, sealed_file, tombstone,
    wid,
};
use crate::{Change, ChangeSet, MemoryStore, Place, Store as _, StoredMeta};

/// What was signed under: the writer ID of a record this device holds or once
/// did.
fn under(d: &Dev, hash: &RecordHash) -> WriterId {
    let record = Record::parse(d.signed(hash).clone(), d.ix.verifier()).unwrap();
    let keys = super::kit::write_key().record_keys();
    record.open(&keys).unwrap().dot().writer
}

/// `d` with its store as it was in `backup`, opened again.
fn put_back(d: &mut Dev, backup: MemoryStore) {
    d.store = backup;
    let report = d.reopen();
    assert!(report.dropped.is_empty() && !report.epoch_redrawn);
}

/// Changes the metadata that `d`'s store holds.
fn amend(d: &mut Dev, change: impl FnOnce(StoredMeta) -> StoredMeta) {
    let meta = change(d.store.meta().unwrap());
    d.store.set_meta(meta);
}

/// Whether `d` draws a new writer ID, and with it a new epoch, for `signed`,
/// and whether it raises the issue. The new ID is stored in the same commit.
fn draws_for(d: &mut Dev, signed: &SignedRecord) -> (bool, bool) {
    let (id, epoch) = (d.wid(), d.ix.epoch());
    let accepted = d.accept(signed).unwrap();
    let drew = d.wid() != id;
    assert_eq!(drew, d.ix.epoch() != epoch, "one with the other");
    let stored = d.store.meta().unwrap();
    assert_eq!(
        (stored.writer, stored.epoch),
        (Some(d.wid()), d.ix.epoch()),
        "stored"
    );
    let told = accepted.rows.contains(&Cause::OwnCounterAhead);
    assert_eq!(accepted.own_ahead, told);
    (drew, told)
}

/// A record like a file version at `path` under `writer`, of a kind this
/// release does not know.
fn newer(path: &str, writer: WriterId, counter: u64, deleted: bool) -> SignedRecord {
    let mut m = sealed_file(path, writer, counter);
    m.kind = 9;
    m.deleted = deleted;
    if deleted {
        m.size = 0;
        m.plain_hashes.clear();
        return forge(path, &[], &m, &[]);
    }
    forge(path, &[chunk(9)], &m, &[])
}

/// A version of another writer's at `path`, made from what gave `writer`
/// the counter `given`.
fn made_from(path: &str, writer: WriterId, given: u64, counter: u64) -> SealedMeta {
    let mut m = sealed_file(path, wid(0xc0), counter);
    m.vector = vec![entry(writer, given)];
    m
}

#[test]
fn a_store_has_a_writer_id_only_at_a_write_holder() {
    let d = Dev::writer(0xd0);
    let meta = d.store.meta().unwrap();
    assert_eq!((meta.writer, meta.wrote), (Some(wid(0xd0)), 0));
    for mut d in [Dev::reader(0xd0), Dev::sealed(0xd0)] {
        assert_eq!(d.ix.writer_id(), None);
        assert_eq!(d.store.meta().unwrap().writer, None);
        d.reopen();
        assert_eq!(d.ix.writer_id(), None);
        let mut txn = d.ix.begin();
        txn.draw_writer_id(&mut |b| b.fill(1));
        assert_eq!(txn.index().writer_id(), None);
        assert!(txn.finish().0.is_empty());
    }
}

/// The key raised from read to write: the store has no writer ID, so one is
/// drawn, and kept from then on.
#[test]
fn a_store_with_no_writer_id_gets_one_as_it_opens() {
    let mut d = Dev::writer(0xd0);
    d.put("a", 1);
    amend(&mut d, |m| StoredMeta {
        writer: None,
        wrote: 0,
        ..m
    });
    d.reopen();
    let id = d.wid();
    assert_ne!(id, wid(0xd0));
    assert!(!d.reopen().epoch_redrawn);
    assert_eq!(d.wid(), id, "stored");
}

#[test]
fn the_greatest_counter_written_is_kept_with_the_writer_id() {
    let mut d = Dev::writer(0xd0);
    let e = {
        let mut e = Dev::writer(0xe0);
        e.clock += 1_000;
        e.put("b", 2);
        e
    };
    let wrote = |d: &Dev| d.store.meta().unwrap().wrote;
    let first = d.put("a", 1);
    assert_eq!(wrote(&d), d.counter(&first));
    // Another's raises the high-water mark alone.
    d.take_all(&e);
    assert!(d.ix.hw() > wrote(&d));
    assert_eq!(wrote(&d), d.counter(&first));
    d.reopen();
    assert_eq!(wrote(&d), d.counter(&first));
    // A store that kept the record and not the mark (4.7 item 1) finds it.
    amend(&mut d, |m| StoredMeta { wrote: 0, ..m });
    d.reopen();
    assert_eq!(wrote(&d), d.counter(&first));
    let next = d.put("a", 2);
    assert_eq!(wrote(&d), d.counter(&next));
    assert_eq!(d.wid(), wid(0xd0));
}

/// Likewise from a record kept only as a base, which is no head any more.
#[test]
fn the_greatest_counter_written_is_found_in_a_base_too() {
    let mut d = Dev::writer(0xd0);
    let mut e = Dev::writer(0xe0);
    let v = d.put("a", 1);
    e.take(&d, &[v]);
    e.apply("a");
    let over = e.put("a", 2);
    d.take(&e, &[over]);
    assert!(!d.holds(&v), "a base alone");
    amend(&mut d, |m| StoredMeta { wrote: 0, ..m });
    d.reopen();
    assert_eq!(d.ix.s.meta.wrote, d.counter(&v));
}

#[test]
fn only_the_first_open_to_drop_a_record_draws_a_writer_id() {
    let mut d = Dev::writer(0xd0);
    let mut peer = Dev::writer(0xe0);
    let a = d.put("a", 1);
    d.put("b", 2);
    peer.take_all(&d);
    let bad = flipped_body(d.signed(&a));
    // The deletion of the damaged one fails, so each open finds it again.
    d.store.tamper(&a, bad.clone());
    assert_eq!(d.reopen().dropped, [bad.hash()]);
    let id = d.wid();
    assert_ne!(id, wid(0xd0));
    assert_eq!(d.store.load().unwrap().failed, [bad.hash()], "noted");
    assert_eq!(d.reopen().dropped, [bad.hash()]);
    assert_eq!(d.wid(), id, "the next open that drops it draws none");
}

/// As a store that keeps bytes says it: the entry of the record does not
/// decode, known by the hash it was kept under.
#[test]
fn a_record_that_no_longer_decodes_draws_one_writer_id_until_it_is_held_again() {
    let mut d = Dev::writer(0xd0);
    let mut peer = Dev::writer(0xe0);
    let a = d.put("a", 1);
    peer.take_all(&d);
    let undecodable = |d: &mut Dev| {
        let mut stored = d.store.load().unwrap();
        stored.records.retain(|(r, _)| r.hash() != a);
        stored.bases.retain(|(_, record)| *record != a);
        stored.unreadable = vec![a];
        let mut rng = d.rng.clone();
        let key = super::kit::folder_key(Tier::Write);
        let opened = crate::Index::open(key, stored, d.clock, &mut |b| rng.fill(b));
        let (ix, report) = opened.unwrap();
        (d.ix, d.rng) = (ix, rng);
        d.store.lose(&a);
        d.store.commit(&report.changes).unwrap();
        report
    };
    let report = undecodable(&mut d);
    assert_eq!((report.undecodable, report.epoch_redrawn), (1, true));
    let id = d.wid();
    assert_ne!(id, wid(0xd0));
    undecodable(&mut d);
    assert_eq!(d.wid(), id, "noted by the first");
    // A peer sends it again: the note goes, in memory and in the store.
    assert_eq!(d.take(&peer, &[a]), [Judgement::Held]);
    assert!(d.store.load().unwrap().failed.is_empty());
    undecodable(&mut d);
    assert_ne!(d.wid(), id, "damaged afresh");
}

/// `d`'s store notes `hash` as one that an open dropped.
fn note(d: &mut Dev, hash: RecordHash) {
    let changes = ChangeSet {
        failed: vec![(hash, true)],
        ..ChangeSet::default()
    };
    d.store.commit(&changes).unwrap();
}

/// It would be thought mended while the store has no good copy yet.
#[test]
fn a_note_stays_where_the_good_copy_is_not_committed() {
    let mut peer = Dev::writer(0xe0);
    let a = peer.put("a", 1);
    let mut d = Dev::writer(0xd0);
    note(&mut d, a);
    d.reopen();
    let noted = |d: &Dev| d.ix.s.failed.contains(&a);
    assert!(noted(&d));
    let record = Record::parse(peer.signed(&a).clone(), d.ix.verifier()).unwrap();
    let mut txn = d.ix.begin();
    let mut arrival = crate::Arrival {
        peer: peer.id(),
        notes: &mut d.notes,
        clock_us: T0,
        rng: &mut |b| b.fill(1),
    };
    txn.accept(record, &mut arrival).unwrap();
    drop(txn);
    assert!(noted(&d));
    d.take(&peer, &[a]);
    assert!(!noted(&d));
}

/// A note left by a store that gives the good copy again goes at the open.
#[test]
fn a_record_noted_as_dropped_that_passes_again_is_noted_no_more() {
    let mut d = Dev::writer(0xd0);
    let a = d.put("a", 1);
    note(&mut d, a);
    d.reopen();
    assert!(d.store.load().unwrap().failed.is_empty());
    assert_eq!(d.wid(), wid(0xd0), "nothing dropped");
}

/// The mark says nothing any more of what was written: neither may the
/// greatest counter written, kept in the same place.
#[test]
fn a_corrupt_high_water_mark_draws_a_writer_id() {
    let mut d = Dev::writer(0xd0);
    d.put("a", 1);
    amend(&mut d, |m| StoredMeta { hw: u64::MAX, ..m });
    assert!(d.reopen().hw_corrupt);
    assert_ne!(d.wid(), wid(0xd0));
}

/// It would hide that the store went back from sign 3.
#[test]
fn a_greatest_counter_written_above_the_mark_draws_a_writer_id() {
    let mut d = Dev::writer(0xd0);
    d.put("a", 1);
    let intact = |m: StoredMeta| StoredMeta { wrote: m.hw, ..m };
    amend(&mut d, intact);
    d.reopen();
    assert_eq!(d.wid(), wid(0xd0));
    amend(&mut d, |m| StoredMeta {
        wrote: m.hw + 1,
        ..m
    });
    d.reopen();
    assert_ne!(d.wid(), wid(0xd0));
}

/// 4.4, "Writer IDs" 3: the store went back, and a peer sends what it lost.
#[test]
fn a_version_the_store_lost_draws_a_writer_id_as_it_arrives() {
    let mut d = Dev::writer(0xd0);
    d.put("a", 1);
    let backup = d.store.clone();
    let mut peer = Dev::writer(0xe0);
    let lost = d.put("a", 2);
    peer.take_all(&d);
    put_back(&mut d, backup);
    assert_eq!(draws_for(&mut d, peer.signed(&lost)), (true, true));
    assert_eq!(d.ix.s.meta.wrote, 0, "nothing under the new one yet");
    // What is written now leaves the lost version beside it.
    let saved = d.put("a", 3);
    assert_eq!(under(&d, &saved), d.wid());
    peer.take(&d, &[saved]);
    assert_eq!(peer.heads("a").len(), 2, "beside it, on every device");
    assert!(peer.heads("a").contains(&lost));
}

/// The high-water mark is no witness: another device's record raised it past
/// the counter already.
#[test]
fn a_counter_above_those_written_draws_a_writer_id_whatever_the_high_water_mark() {
    for past in [false, true] {
        let lost = |f: &dyn Fn(&Dev, u64) -> SignedRecord| {
            let mut d = Dev::writer(0xd0);
            d.put("a", 1);
            if past {
                let far = sealed_file("far", wid(0xf0), T0 * 2);
                d.accept(&forge("far", &[chunk(5)], &far, &[])).unwrap();
            }
            let record = f(&d, d.ix.s.meta.wrote + 1);
            draws_for(&mut d, &record)
        };
        let version = lost(&|d, c| {
            let m = sealed_file("b", d.wid(), c);
            forge("b", &[chunk(2)], &m, &[])
        });
        let by_vector = lost(&|d, c| {
            let m = made_from("b", d.wid(), c, T0 + 9);
            forge("b", &[chunk(2)], &m, &[])
        });
        let named = [(None, vec![RecordHash([3; 32])])];
        let a_cleanup = lost(&|d, c| cleanup(d.wid(), c, &named));
        let unknown = lost(&|d, c| newer("b", d.wid(), c, false));
        for (drew, told) in [version, by_vector, a_cleanup, unknown] {
            assert!(drew && told, "past: {past}");
        }
    }
}

/// It wrote elsewhere since, with later counters: only that the record is not
/// held, and that nothing replaces it, tells.
#[test]
fn a_lost_version_below_the_counters_written_since_draws_a_writer_id_and_no_issue() {
    let mut d = Dev::writer(0xd0);
    let backup = d.store.clone();
    let mut peer = Dev::writer(0xe0);
    let lost = d.put("a", 1);
    peer.take_all(&d);
    put_back(&mut d, backup);
    d.clock += 1_000;
    d.put("b", 2);
    assert_eq!(draws_for(&mut d, peer.signed(&lost)), (true, false));
}

#[test]
fn what_says_nothing_of_a_lost_store_draws_no_writer_id() {
    let mut d = Dev::writer(0xd0);
    let mut e = Dev::writer(0xe0);
    let first = d.put("a", 1);
    let second = d.put("a", 2);
    let wrote = d.ix.s.meta.wrote;
    // A duplicate, and one that something held replaces.
    let own = [second, first].map(|h| d.signed(&h).clone());
    for record in own {
        assert_eq!(draws_for(&mut d, &record), (false, false));
    }
    // A vector with a counter it wrote: the last one, or an earlier one of a
    // version it made another over.
    e.take_all(&d);
    e.apply("a");
    let over = e.put("a", 3);
    assert_eq!(draws_for(&mut d, e.signed(&over)), (false, false));
    let m = made_from("c", d.wid(), wrote, T0 + 9);
    let at_the_last = forge("c", &[chunk(2)], &m, &[]);
    assert_eq!(draws_for(&mut d, &at_the_last), (false, false));
    // A forged one closes, and a writer fault's meta says nothing.
    let ahead = sealed_file("x", d.wid(), wrote + 5);
    let signed = forge("x", &[chunk(1)], &ahead, &[]);
    assert_eq!(d.accept(&forged(&signed)).err(), Some(Cause::Forged));
    assert_eq!(d.wid(), wid(0xd0));
    let mut faulty = ahead;
    faulty.tree = true;
    let faulty = forge("x", &[chunk(1)], &faulty, &[]);
    assert_eq!(draws_for(&mut d, &faulty), (false, false));
    // Under an ID it gave up, whatever the counter.
    let old = d.wid();
    let mut txn = d.ix.begin();
    txn.draw_writer_id(&mut |b| b.fill(0x77));
    let (changes, pending) = txn.finish();
    d.store.commit(&changes).unwrap();
    pending.commit();
    let m = sealed_file("y", old, wrote + 50);
    let under_old = forge("y", &[chunk(1)], &m, &[]);
    assert_eq!(draws_for(&mut d, &under_old), (false, false));
}

/// 4.4, "Writer IDs" 2: what the store remembers of the disk is no base of
/// what is there now.
#[test]
fn a_folder_that_goes_on_afresh_keeps_no_base_and_covers_nothing() {
    let mut d = Dev::writer(0xd0);
    d.put("d/a", 1);
    let known = d.put("d/a", 2);
    d.mkdir("d");
    let mut txn = d.ix.begin();
    txn.start_afresh(&mut |b| b.fill(0x77));
    let (changes, pending) = txn.finish();
    d.store.commit(&changes).unwrap();
    pending.commit();
    assert_eq!(d.wid(), wid(0x77));
    assert_eq!(d.ix.live_bases_beneath("").count(), 0);
    d.reopen();
    assert_eq!(d.wid(), wid(0x77));
    assert_eq!(d.ix.live_bases_beneath("").count(), 0);
    let saved = d.put("d/a", 3);
    assert_eq!(under(&d, &saved), wid(0x77));
    assert_eq!(d.heads("d/a").len(), 2);
    assert!(d.heads("d/a").contains(&known), "beside it");
}

/// A transaction dropped keeps the writer ID and the bases.
#[test]
fn a_new_writer_id_that_is_not_committed_leaves_the_old_one() {
    let mut d = Dev::writer(0xd0);
    let a = d.put("a", 1);
    let mut txn = d.ix.begin();
    txn.start_afresh(&mut |b| b.fill(0x77));
    drop(txn);
    assert_eq!(d.wid(), wid(0xd0));
    assert_eq!(d.ix.bases("a"), [(Place::Path, a)]);
    let next = d.put("a", 2);
    assert_eq!(under(&d, &next), wid(0xd0));
    assert_eq!(d.heads("a"), [next]);
}

/// The base of `path` goes, as when its file is lost from the disk.
fn loses_its_base(d: &mut Dev, path: &str) {
    let mut txn = d.ix.begin();
    txn.set_base(path, Place::Path, None).unwrap();
    let (changes, pending) = txn.finish();
    d.store.commit(&changes).unwrap();
    pending.commit();
}

/// 4.4, "Writer IDs" 4: this device's own version is live and not on its
/// disk. A record under the same ID would seem to follow it.
#[test]
fn a_write_that_leaves_out_an_own_version_goes_under_a_new_writer_id() {
    let writes: [(&str, Change); 4] = [
        ("a save", Change::Put(file("d/a", 3, 30))),
        ("a deletion", Change::Put(tombstone("d/a", Kind::File, 30))),
        ("a directory in its place", Change::Put(dir("d/a", 30))),
        (
            "a deletion of the directory above",
            Change::TreeDelete {
                path: "d".into(),
                mtime_ns: 30,
            },
        ),
    ];
    for (what, change) in writes {
        let mut d = Dev::writer(0xd0);
        let mut peer = Dev::writer(0xe0);
        d.mkdir("d");
        let own = d.put("d/a", 1);
        peer.take_all(&d);
        loses_its_base(&mut d, "d/a");
        let written = d.write(&[change]).unwrap();
        assert_ne!(d.wid(), wid(0xd0), "{what}");
        for (h, _) in &written.records {
            assert_eq!(under(&d, h), d.wid(), "{what}: the whole of it");
        }
        assert!(d.heads("d/a").contains(&own), "{what}: still there");
        let all: Vec<RecordHash> = written.records.iter().map(|(h, _)| *h).collect();
        peer.take(&d, &all);
        assert!(peer.heads("d/a").contains(&own), "{what}: on a peer too");
        // Neither does a later record of its own take it.
        d.apply_all();
        let stored = d.store.meta().unwrap();
        assert_eq!(stored.writer, Some(d.wid()), "{what}: stored with it");
    }
}

/// The version live was made from this device's own one by another device: its
/// vector gives this device the counter.
#[test]
fn a_write_that_leaves_out_a_version_made_from_an_own_one_goes_under_a_new_writer_id() {
    let mut d = Dev::writer(0xd0);
    let mut e = Dev::writer(0xe0);
    let first = d.put("a", 1);
    // On the disk is `first`; `second` of its own went, and with it what is
    // made from it.
    let second = d.put("a", 2);
    e.take_all(&d);
    e.apply("a");
    let theirs = e.put("a", 3);
    d.take(&e, &[theirs]);
    assert_eq!(d.heads("a"), [theirs]);
    loses_its_base(&mut d, "a");
    let mine = d.put("a", 4);
    assert_ne!(under(&d, &mine), under(&d, &second));
    assert_eq!(d.heads("a").len(), 2);
    assert!(!d.holds(&first));
}

/// Of a kind this release does not know, at the path or beneath a deleted
/// directory; a deletion of such a kind is no version to leave out.
#[test]
fn a_write_that_leaves_out_an_own_version_of_an_unknown_kind_goes_under_a_new_writer_id() {
    let tree = || Change::TreeDelete {
        path: "d".into(),
        mtime_ns: 30,
    };
    let put = || Change::Put(file("d/a", 3, 30));
    for (change, deleted) in [
        (put(), false),
        (put(), true),
        (tree(), false),
        (tree(), true),
    ] {
        let mut d = Dev::writer(0xd0);
        d.mkdir("d");
        // As a newer release of this device wrote it.
        let counter = d.ix.s.meta.wrote + 1;
        let unknown = newer("d/a", d.wid(), counter, deleted);
        let taken = d.accept(&unknown).unwrap();
        assert!(matches!(taken.writer_fault, Some(WriterFault::Kind(_))));
        // It arrived from a peer, which drew one already: as if it had not.
        let id = d.wid();
        assert_ne!(id, wid(0xd0));
        let mut txn = d.ix.begin();
        txn.set_writer_id(wid(0xd0));
        let (changes, pending) = txn.finish();
        d.store.commit(&changes).unwrap();
        pending.commit();
        d.write(&[change]).unwrap();
        assert_eq!(d.wid() != wid(0xd0), !deleted, "deleted: {deleted}");
    }
}

/// An ordinary conflict: the counter that the arriving version gives this
/// device is that of its version on the disk, which the write names.
#[test]
fn a_write_beside_a_version_made_from_the_one_on_the_disk_keeps_the_writer_id() {
    let mut d = Dev::writer(0xd0);
    let mut e = Dev::writer(0xe0);
    let v1 = d.put("a", 1);
    e.take(&d, &[v1]);
    e.apply("a");
    let theirs = e.put("a", 2);
    d.take(&e, &[theirs]);
    let mine = d.put("a", 3);
    assert_eq!(under(&d, &mine), wid(0xd0));
    assert_eq!(d.heads("a").len(), 2);
}

/// One change of several leaves something out: all of the commit goes under
/// the new ID, and nothing of it under the old one.
#[test]
fn a_batch_is_signed_whole_under_the_new_writer_id() {
    let mut d = Dev::writer(0xd0);
    d.put("a", 1);
    d.put("b", 1);
    loses_its_base(&mut d, "b");
    let batch = [Change::Put(file("a", 2, 9)), Change::Put(file("b", 2, 9))];
    let written = d.write(&batch).unwrap();
    assert_eq!(written.records.len(), 2);
    for (h, _) in &written.records {
        assert_eq!(under(&d, h), d.wid());
    }
    assert_ne!(d.wid(), wid(0xd0));
    assert_eq!((d.heads("a").len(), d.heads("b").len()), (1, 2));
}

/// Two clones of one computer write one path: each moves to an ID of its own
/// once it holds a record of the other's.
#[test]
fn two_clones_of_a_store_part_ways() {
    let mut a = Dev::writer(0xd0);
    a.put("f", 1);
    let mut b = Dev::writer(0xd0);
    b.store = a.store.clone();
    b.rng = super::kit::Rng(99);
    b.reopen();
    let (x, y) = (a.put("f", 2), b.put("f", 3));
    assert_eq!(under(&a, &x), under(&b, &y));
    a.take(&b, &[y]);
    b.take(&a, &[x]);
    assert_ne!(a.wid(), b.wid());
    assert!(a.wid() != wid(0xd0) && b.wid() != wid(0xd0));
    assert_eq!(a.heads("f").len(), 2);
    assert_eq!(a.all(), b.all());
}
