// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The views the engine reads, at every tier: the chunks the folder wants, a
//! file version's content, Status's `extra_versions` (`protocol.md` 8 item
//! 11), a record's writer fault, the bases and their refusals, whether an
//! index holds anything, and what a change reports of itself: the chunk hashes
//! it freed, the paths it touched, whether the folder's wants changed, whether
//! it changed anything the store keeps, and the records kept only as bases it
//! removes.

use licketysync_keys::{CipherHash, RecordHash, Tier};
use licketysync_protocol::record::{Kind, WriterFault};

use super::kit::{Dev, T0, chunk, dev, forge, sealed_file, tombstone, wid};
use crate::{BaseError, Change, Place, Store};

const TIERS: [Tier; 3] = [Tier::Write, Tier::Read, Tier::Sealed];

/// A writer fault the next write at its path names: a tree delete without
/// `deleted` (`TreeWithoutDeleted`), with one chunk, by another device.
fn opaque_at(path: &str, n: u8) -> licketysync_keys::records::SignedRecord {
    let mut m = sealed_file(path, wid(0xe0), T0 + 5);
    m.tree = true;
    forge(path, &[chunk(n)], &m, &[])
}

/// Two concurrent versions of `f` by two devices (a real conflict, contents
/// 1 and 2), and an opaque record at `g`.
fn conflict_and_opaque() -> (
    Dev,
    Dev,
    RecordHash,
    RecordHash,
    licketysync_keys::records::SignedRecord,
) {
    let mut d = Dev::writer(0xd0);
    let mut e = Dev::writer(0xd1);
    let v1 = d.put("f", 1);
    let v2 = e.put("f", 2);
    (d, e, v1, v2, opaque_at("g", 7))
}

#[test]
fn wanted_lists_every_head_and_opaque_record_with_chunks() {
    let (d, e, v1, v2, bad) = conflict_and_opaque();
    for tier in TIERS {
        let mut x = Dev::new(tier, 0xa0);
        x.take(&d, &[v1]);
        x.take(&e, &[v2]);
        x.accept(&bad).unwrap();
        // A directory has no chunks: not wanted.
        let mut w = Dev::writer(0xd2);
        let dir = w.mkdir("h");
        x.take(&w, &[dir]);
        let wanted = x.ix.wanted();
        let records: Vec<RecordHash> = wanted.iter().map(|w| w.record).collect();
        assert_eq!(
            records,
            vec![v1, v2, bad.hash()],
            "{tier:?}: in local-sequence order"
        );
        for want in &wanted {
            assert_eq!(want.chunks.len(), 1);
            assert_eq!(want.chunks[0].stored_len, 46);
        }
        let key = tier != Tier::Sealed;
        assert_eq!(wanted[0].chunks[0].hash, CipherHash([1; 32]));
        assert_eq!(wanted[1].chunks[0].hash, CipherHash([2; 32]));
        assert_eq!(wanted[2].chunks[0].hash, CipherHash([7; 32]));
        let plain = |i: usize| wanted[i].chunks[0].plain.map(|p| p.0);
        assert_eq!(
            plain(0),
            key.then_some([1; 32]),
            "{tier:?}: the plain hash at a key holder only"
        );
        assert_eq!(plain(1), key.then_some([2; 32]));
        assert_eq!(wanted[0].size, key.then_some(1));
        assert_eq!(plain(2), None, "an opaque record's are not trusted");
        assert_eq!(wanted[2].size, None);
        for (h, n) in [(v1, 1u8), (v2, 2), (bad.hash(), 7)] {
            assert!(x.ix.names_chunk(&CipherHash([n; 32])), "{h:?}");
        }
        assert!(!x.ix.names_chunk(&CipherHash([9; 32])));
    }
}

#[test]
fn file_gives_the_content_of_any_applied_file_head() {
    let (d, e, v1, v2, bad) = conflict_and_opaque();
    let mut w = Dev::writer(0xd2);
    let dir = w.mkdir("h");
    let mut t = Dev::writer(0xd3);
    t.put("gone", 4);
    let tomb = t.delete("gone");
    for tier in TIERS {
        let mut x = Dev::new(tier, 0xa0);
        x.take(&d, &[v1]);
        x.take(&e, &[v2]);
        x.accept(&bad).unwrap();
        x.take(&w, &[dir]);
        x.take(&t, &[tomb]);
        if tier == Tier::Sealed {
            assert!(x.ix.file(&v1).is_none(), "a sealed holder reads no content");
            continue;
        }
        for (h, n) in [(v1, 1u8), (v2, 2)] {
            let f = x.ix.file(&h).unwrap();
            assert_eq!(f.chunks, vec![chunk(n)], "{tier:?}: each conflict head");
            let plain: Vec<[u8; 32]> = f.plain_hashes.iter().map(|p| p.0).collect();
            assert_eq!(plain, vec![[n; 32]]);
            assert_eq!(f.size, 1);
        }
        assert!(x.ix.file(&bad.hash()).is_none(), "opaque");
        assert!(x.ix.file(&dir).is_none(), "a directory");
        assert!(x.ix.file(&tomb).is_none(), "a tombstone");
        assert!(x.ix.file(&RecordHash([3; 32])).is_none(), "not held");
    }
}

/// `protocol.md` 8 item 11: a sealed holder with two stale copies and one
/// real conflict counts 3, a read holder with that conflict 1.
#[test]
fn extra_versions_at_a_sealed_and_a_key_holder() {
    let mut d = Dev::writer(0xd0);
    let [a1, _, a3] = [d.put("a", 1), d.put("a", 2), d.put("a", 3)];
    let [b1, _, b3] = [d.put("b", 1), d.put("b", 2), d.put("b", 3)];
    let c1 = d.put("c", 1);
    let mut e = Dev::writer(0xd1);
    let c2 = e.put("c", 2);
    let mut s = Dev::sealed(0xa2);
    let mut r = Dev::reader(0xa1);
    for x in [&mut s, &mut r] {
        // The newest first, then the oldest, which nothing held names.
        x.take(&d, &[a3, a1, b3, b1, c1]);
        x.take(&e, &[c2]);
    }
    assert!(
        s.holds(&a1) && s.holds(&b1),
        "two stale copies at the sealed peer"
    );
    assert_eq!(
        s.ix.extra_versions(),
        3,
        "two stale copies and one conflict"
    );
    assert!(!r.holds(&a1) && !r.holds(&b1), "covered at the read holder");
    assert_eq!(r.heads("c").len(), 2, "a real conflict");
    assert_eq!(r.ix.extra_versions(), 1, "the conflict's extra head");
    let mut w = Dev::writer(0xa3);
    w.take(&d, &[c1]);
    assert_eq!(w.ix.extra_versions(), 0, "one head");
}

#[test]
fn fault_names_the_writer_fault_of_an_opaque_record() {
    let (d, _, v1, _, bad) = conflict_and_opaque();
    for tier in TIERS {
        let mut x = Dev::new(tier, 0xa0);
        x.take(&d, &[v1]);
        x.accept(&bad).unwrap();
        match tier {
            Tier::Sealed => assert_eq!(
                x.ix.fault(&bad.hash()),
                None,
                "a sealed holder opens nothing"
            ),
            _ => assert_eq!(
                x.ix.fault(&bad.hash()),
                Some(&WriterFault::TreeWithoutDeleted),
                "{tier:?}"
            ),
        }
        assert_eq!(x.ix.fault(&v1), None, "applied");
        assert_eq!(x.ix.fault(&RecordHash([3; 32])), None, "not held");
    }
}

/// `Index::bases_beneath` lists the base slots at or beneath a directory in
/// path order, a path's own slot first, from the path-ordered index of the
/// slots, whether or not the path has heads: the engine's oracle checks
/// with it that nothing beneath a held tree delete keeps a base unless it is
/// live, which no other view showed for a slot without a head. The root,
/// `""`, lists every slot; a sealed holder keeps none.
#[test]
fn bases_beneath_lists_the_slots_there_with_heads_or_without() {
    let slots = |d: &Dev, dir: &str| -> Vec<(String, Place, RecordHash)> {
        d.ix.bases_beneath(dir)
            .map(|(p, place, h)| (p.to_string(), place.clone(), *h))
            .collect()
    };
    let at = |p: &str, place: Place, h: RecordHash| (p.to_string(), place, h);
    let mut d = Dev::writer(0xd0);
    let dv = d.mkdir("dir");
    let a = d.put("dir/a", 1);
    let c = d.put("dir/b/c", 2);
    let dash = d.put("dir-x", 3);
    let other = d.put("other", 4);
    let copy = Place::Copy("a (1)".into());
    let mut txn = d.ix.begin();
    txn.set_base("dir/a", copy.clone(), Some(a)).unwrap();
    let (changes, pending) = txn.finish();
    d.store.commit(&changes).unwrap();
    pending.commit();
    let beneath = vec![
        at("dir", Place::Path, dv),
        at("dir/a", Place::Path, a),
        at("dir/a", copy.clone(), a),
        at("dir/b/c", Place::Path, c),
    ];
    assert_eq!(slots(&d, "dir"), beneath, "path order, not dir-x");
    assert_eq!(
        slots(&d, ""),
        vec![
            at("dir", Place::Path, dv),
            at("dir-x", Place::Path, dash),
            at("dir/a", Place::Path, a),
            at("dir/a", copy.clone(), a),
            at("dir/b/c", Place::Path, c),
            at("other", Place::Path, other),
        ],
        "the root: every slot"
    );
    assert_eq!(slots(&d, "dir/a").len(), 2);
    let live = |d: &Dev, dir: &str| d.ix.live_bases_beneath(dir).count();
    assert_eq!(
        (live(&d, "dir"), live(&d, "dir/a"), live(&d, "di")),
        (4, 2, 0)
    );
    assert!(slots(&d, "di").is_empty() && slots(&d, "nothing").is_empty());
    // Another writer's tree delete of `dir`, from what it took and applied:
    // here it drops `dir/a` and `dir/b/c`, whose slots stay, kept only as
    // bases, until the engine clears them; only this view shows them.
    let mut e = Dev::writer(0xe0);
    e.take_all(&d);
    e.apply_all();
    let t = e.tree_delete("dir");
    let hashes: Vec<RecordHash> = t.records.iter().map(|(h, _)| *h).collect();
    d.take(&e, &hashes);
    assert!(
        !d.ix.paths().any(|p| p.starts_with("dir/")),
        "no heads beneath dir"
    );
    let left = slots(&d, "dir");
    for s in &beneath[1..] {
        assert!(left.contains(s), "{s:?} kept as a base, without a head");
    }
    // A sealed holder keeps no bases.
    let mut s = Dev::sealed(0xa2);
    s.take_all(&d);
    assert_eq!(s.ix.bases_beneath("").count(), 0);
}

#[test]
fn paths_with_a_file_are_counted_once_and_directories_not() {
    let mut d = Dev::writer(0xd0);
    let count = |d: &Dev| d.ix.live_files();
    assert_eq!(count(&d), 0);
    d.mkdir("dir");
    d.put("dir/a", 1);
    d.put("b", 2);
    d.put("b", 3);
    assert_eq!(count(&d), 2, "a new version is no new file");
    let mut other = Dev::writer(0xd1);
    let theirs = other.put("b", 4);
    d.take(&other, &[theirs]);
    assert_eq!(count(&d), 2, "a conflict is one path");
    let mut txn = d.ix.begin();
    let gone = Change::Put(tombstone("dir/a", Kind::File, 9_000));
    txn.write(&[gone], T0, &mut |b: &mut [u8]| b.fill(1))
        .unwrap();
    assert_eq!(txn.index().live_files(), 1);
    drop(txn);
    assert_eq!(count(&d), 2, "a dropped transaction counts for nothing");
    d.delete("dir/a");
    assert_eq!(count(&d), 1);
    d.mkdir("dir/a");
    assert_eq!(count(&d), 1, "a directory where a file was deleted");
    let mut sealed = Dev::sealed(0xd2);
    sealed.take_all(&d);
    assert_eq!(count(&sealed), 0, "it reads no kind");
}

#[test]
fn a_directory_lacks_each_version_beneath_it_that_is_no_base_and_no_twin() {
    let lacks = |d: &Dev, dir: &str| d.ix.lacking_beneath(dir).next().is_some();
    let mut a = Dev::writer(0xa0);
    let mut b = Dev::writer(0xb0);
    a.mkdir("dir");
    let one = a.put("dir/a", 1);
    let next_door = a.put("dir-x", 2);
    b.take_all(&a);
    let all = b.ix.lacking_beneath("dir").map(|m| m.path.as_str());
    let all: Vec<&str> = all.collect();
    assert_eq!(all, ["dir", "dir/a"], "nothing is on its disk");
    b.apply("dir");
    assert!(lacks(&b, "dir"), "the file is not");
    b.apply("dir/a");
    assert!(!lacks(&b, "dir"));
    assert!(b.holds(&next_door) && lacks(&b, "dir-x"));
    assert!(lacks(&b, ""), "the root is every path");
    assert!(!lacks(&b, "di") && !lacks(&b, "none"));
    // A newer version, whose predecessor is still the base.
    let two = a.put("dir/a", 3);
    b.take(&a, &[two]);
    assert_eq!(b.heads("dir/a"), [two]);
    assert!(b.ix.bases("dir/a").contains(&(Place::Path, one)));
    assert!(lacks(&b, "dir"));
    b.apply("dir/a");
    // A conflict version, until its copy is a base too.
    let (mine, theirs) = (b.put("dir/a", 4), a.put("dir/a", 5));
    b.take(&a, &[theirs]);
    assert!(b.holds(&mine) && lacks(&b, "dir"));
    let mut txn = b.ix.begin();
    txn.set_base("dir/a", Place::Copy("dir/a (1)".into()), Some(theirs))
        .unwrap();
    let (changes, pending) = txn.finish();
    b.store.commit(&changes).unwrap();
    pending.commit();
    assert!(!lacks(&b, "dir"));
    // The same bytes, saved on both: the later one in display order is on the
    // disk as the other is, on each side.
    let (first, second) = (b.put("dir/same", 7), a.put("dir/same", 7));
    b.take(&a, &[second]);
    a.take(&b, &[first]);
    let shown = b.heads("dir/same")[0];
    let (has_first, other) = if shown == first { (&b, &a) } else { (&a, &b) };
    let there = |d: &Dev| !lacks(d, "dir/same");
    assert!(there(has_first), "a twin");
    assert!(!there(other), "the first head is still to be put there");
    // A deletion is nothing to come.
    a.take_all(&b);
    a.apply_all();
    let gone = a.delete("dir/same");
    b.apply("dir/same");
    b.take(&a, &[gone]);
    assert!(!lacks(&b, "dir/same"));
    // Nor is a record this release cannot read.
    let unread = opaque_at("dir/unread", 9);
    b.accept(&unread).unwrap();
    assert!(b.holds(&unread.hash()) && !lacks(&b, "dir/unread"));
    let mut s = Dev::sealed(0xc0);
    s.take_all(&a);
    assert!(!lacks(&s, "dir"));
}

#[test]
fn a_tree_delete_takes_a_version_unseen_only_through_a_later_record_of_its_device() {
    let takes = |d: &Dev, dir: &str| d.ix.tree_delete_takes_unseen(dir);
    let mut a = Dev::writer(0xa0);
    let mut b = Dev::writer(0xb0);
    a.mkdir("d");
    a.put("d/late", 1);
    b.take_all(&a);
    b.apply("d");
    b.put("d/own", 2);
    assert!(!takes(&b, "d"), "only an earlier record is on its disk");
    // Past the bound of a vector, tombstones go with the tree delete.
    b.ix.bounds.vector = 2;
    assert!(!takes(&b, "d"), "two devices");
    b.ix.bounds.vector = 1;
    assert!(takes(&b, "d"));
    b.ix.bounds = crate::index::Bounds::SPEC;
    a.put("d/later", 3);
    b.take_all(&a);
    b.apply("d/later");
    assert!(takes(&b, "d") && takes(&b, ""));
    assert!(!takes(&b, "d/late") && !takes(&b, "d/later"));
    b.apply("d/late");
    assert!(!takes(&b, "d"), "all is on its disk");
    // Two records under one dot, as a cloned disk image can write.
    for (path, n) in [("e/p", 4), ("e/q", 5)] {
        let meta = sealed_file(path, wid(0xe0), T0 + 5);
        b.accept(&forge(path, &[chunk(n)], &meta, &[])).unwrap();
    }
    b.apply("e/p");
    assert!(takes(&b, "e"));
}

#[test]
fn set_base_refuses_what_it_cannot_name() {
    let (d, _, v1, _, bad) = conflict_and_opaque();
    let mut x = Dev::reader(0xa0);
    x.take(&d, &[v1]);
    x.accept(&bad).unwrap();
    let mut txn = x.ix.begin();
    assert_eq!(
        txn.set_base("f", Place::Path, Some(RecordHash([3; 32]))),
        Err(BaseError::Unknown)
    );
    assert_eq!(
        txn.set_base("g", Place::Path, Some(bad.hash())),
        Err(BaseError::NotApplied)
    );
    assert_eq!(
        txn.set_base("elsewhere", Place::Path, Some(v1)),
        Err(BaseError::OtherPath)
    );
    assert!(txn.finish().0.is_empty(), "every refusal staged nothing");
    let mut txn = x.ix.begin();
    txn.set_base("f", Place::Copy("f (1)".into()), Some(v1))
        .unwrap();
    let (changes, _) = txn.finish();
    assert_eq!(changes.bases.len(), 1, "a copy's slot");
    let mut s = Dev::sealed(0xa2);
    s.take(&d, &[v1]);
    let mut txn = s.ix.begin();
    assert_eq!(
        txn.set_base("f", Place::Path, Some(v1)),
        Err(BaseError::Sealed)
    );
    assert_eq!(txn.set_base("f", Place::Path, None), Err(BaseError::Sealed));
    assert!(txn.finish().0.is_empty());
    for e in [
        BaseError::Sealed,
        BaseError::Unknown,
        BaseError::NotApplied,
        BaseError::OtherPath,
    ] {
        assert!(!e.to_string().is_empty());
    }
}

/// The pending-free input (4.7 item 1, "Chunks"): a change reports the chunk
/// hashes no held record names any more, and only those.
#[test]
fn the_change_set_frees_the_chunks_no_record_names_any_more() {
    // A write replaces a version: its chunk goes, unless another record
    // names it.
    let mut d = Dev::writer(0xd0);
    d.put("f", 1);
    d.put("g", 5);
    d.put("h", 5);
    let mut txn = d.ix.begin();
    let m = 99;
    txn.write(
        &[
            Change::Put(super::kit::file("f", 2, m)),
            Change::Put(super::kit::file("g", 6, m)),
        ],
        d.clock,
        &mut |b| b.fill(3),
    )
    .unwrap();
    let (changes, _) = txn.finish();
    assert_eq!(
        changes.freed,
        vec![CipherHash([1; 32])],
        "f's old chunk; g's is still named at h"
    );
    // A read and a sealed holder accepting a version that replaces another.
    let v1 = d.put("k", 8);
    let v2 = d.put("k", 9);
    for tier in [Tier::Read, Tier::Sealed] {
        let mut x = Dev::new(tier, 0xa0);
        x.take(&d, &[v1]);
        let record =
            licketysync_protocol::record::Record::parse(d.signed(&v2).clone(), d.ix.verifier())
                .unwrap();
        let mut txn = x.ix.begin();
        let mut fill = |b: &mut [u8]| b.fill(1);
        let mut arrival = crate::Arrival {
            peer: dev(0xd0),
            notes: &mut x.notes,
            clock_us: T0,
            rng: &mut fill,
        };
        let a = txn.accept(record, &mut arrival).unwrap();
        assert_eq!(a.dropped, vec![v1]);
        let (changes, _) = txn.finish();
        assert_eq!(changes.freed, vec![CipherHash([8; 32])], "{tier:?}");
    }
}

/// What an accepted record reports for the engine: the paths whose
/// heads changed (key holders) and whether the folder's wants of chunks
/// changed.
#[test]
fn accepted_reports_the_paths_and_chunks_it_changed() {
    let mut d = Dev::writer(0xd0);
    let v1 = d.put("f", 1);
    let v2 = d.put("f", 2);
    let x1 = d.mkdir("dir");
    let x2 = d.mkdir("dir");
    let inner = d.put("d/x", 3);
    d.apply_all();
    let td = d.tree_delete("d").records[0].0;
    for tier in TIERS {
        let key = tier != Tier::Sealed;
        let mut x = Dev::new(tier, 0xa0);
        let a = x.accept_from(d.id(), d.signed(&v1)).unwrap();
        assert_eq!(
            a.paths,
            if key { vec!["f".to_string()] } else { vec![] },
            "{tier:?}"
        );
        assert!(a.chunks_changed, "a version with a chunk");
        let a = x.accept_from(d.id(), d.signed(&v2)).unwrap();
        assert_eq!(key, a.paths.contains(&"f".to_string()));
        assert!(a.chunks_changed);
        x.take(&d, &[x1]);
        let a = x.accept_from(d.id(), d.signed(&x2)).unwrap();
        assert!(
            !a.chunks_changed,
            "a directory replacing a directory: no chunk"
        );
        x.take(&d, &[inner]);
        let a = x.accept_from(d.id(), d.signed(&td)).unwrap();
        if key {
            assert!(a.paths.contains(&"d".to_string()) && a.paths.contains(&"d/x".to_string()));
            assert!(a.chunks_changed, "the file beneath it dropped");
            assert!(a.dropped.contains(&inner));
        } else {
            assert!(!a.chunks_changed, "a sealed peer drops nothing by coverage");
        }
    }
}

/// What a write reports: the paths its records touched, sorted, each
/// once.
#[test]
fn written_reports_the_paths_its_records_touched() {
    let mut d = Dev::writer(0xd0);
    d.put("a", 1);
    let w = d.rename("a", "b");
    assert_eq!(w.paths, vec!["a".to_string(), "b".to_string()]);
    d.put("d/x", 2);
    d.put("d/y", 3);
    d.apply_all();
    let w = d.tree_delete("d");
    for p in ["d", "d/x", "d/y"] {
        assert!(w.paths.contains(&p.to_string()), "{p}: {:?}", w.paths);
    }
    let mut sorted = w.paths.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(w.paths, sorted, "sorted, each once");
}

/// `PathView::trees`: the tree deletes held at a path's tag, by ascending
/// record hash (what the engine puts at a path left with no heads, the
/// greatest of them). Two writers delete `d` apart; a third device holds
/// both, and `d` shows no heads and both tree deletes; a path beneath it,
/// and one with a version, show none.
#[test]
fn a_path_view_lists_the_tree_deletes_held_at_its_tag() {
    let (mut a, mut b) = (Dev::writer(0xd0), Dev::writer(0xd1));
    a.mkdir("d");
    a.put("d/x", 1);
    b.take_all(&a);
    let ta = a.tree_delete("d").records[0].0;
    let tb = b.tree_delete("d").records[0].0;
    let mut r = Dev::reader(0xa1);
    r.take_all(&a);
    r.take_all(&b);
    let v = r.ix.path("d").unwrap();
    assert!(v.heads.is_empty(), "both tree deletes, no version");
    let mut want = vec![ta, tb];
    want.sort_unstable();
    assert_eq!(v.trees, want);
    assert!(r.ix.path("d/x").unwrap().trees.is_empty());
    let mut w = Dev::writer(0xd2);
    w.put("f", 1);
    assert!(w.ix.path("f").unwrap().trees.is_empty());
}

/// Status's `index_records` and its emptiness (4.7): an index holds nothing
/// until it holds a record, at every tier, and a reopen of an empty store
/// holds nothing either.
#[test]
fn an_index_is_empty_until_it_holds_a_record() {
    let mut d = Dev::writer(0xd0);
    assert!(d.ix.is_empty(), "a new index");
    assert_eq!(d.ix.len(), 0);
    let v = d.put("f", 1);
    for tier in TIERS {
        let mut x = Dev::new(tier, 0xa0);
        assert!(x.ix.is_empty(), "{tier:?}: nothing held");
        x.reopen();
        assert!(x.ix.is_empty(), "{tier:?}: nothing stored");
        x.take(&d, &[v]);
        assert!(!x.ix.is_empty(), "{tier:?}: one record held");
        assert_eq!(x.ix.len(), 1, "{tier:?}");
    }
}

/// What the engine commits (4.7 item 1): a change set is empty only when
/// nothing the store keeps changed, so a change of any one part alone (a
/// record put or removed, a record kept only as a base put or removed, a
/// base slot, the metadata, a peer's state) is never taken for none and
/// left uncommitted.
#[test]
fn a_change_set_is_empty_only_when_nothing_it_keeps_changed() {
    use crate::{ChangeSet, PeerState, StoredMeta};
    let mut d = Dev::writer(0xd0);
    let h = d.put("f", 1);
    let signed = d.signed(&h).clone();
    let slot = (super::kit::tag("f"), Place::Path);
    assert!(ChangeSet::default().is_empty());
    let one_part = [
        (
            "put",
            ChangeSet {
                put: vec![(signed.clone(), 1)],
                ..ChangeSet::default()
            },
        ),
        (
            "remove",
            ChangeSet {
                remove: vec![h],
                ..ChangeSet::default()
            },
        ),
        (
            "base_only_put",
            ChangeSet {
                base_only_put: vec![signed],
                ..ChangeSet::default()
            },
        ),
        (
            "base_only_remove",
            ChangeSet {
                base_only_remove: vec![h],
                ..ChangeSet::default()
            },
        ),
        (
            "a base slot set",
            ChangeSet {
                bases: vec![(slot.clone(), Some(h))],
                ..ChangeSet::default()
            },
        ),
        (
            "a base slot cleared",
            ChangeSet {
                bases: vec![(slot, None)],
                ..ChangeSet::default()
            },
        ),
        (
            "meta",
            ChangeSet {
                meta: Some(StoredMeta::default()),
                ..ChangeSet::default()
            },
        ),
        (
            "a peer's state set",
            ChangeSet {
                peers: vec![(dev(1), Some(PeerState::default()))],
                ..ChangeSet::default()
            },
        ),
        (
            "a peer's state dropped",
            ChangeSet {
                peers: vec![(dev(1), None)],
                ..ChangeSet::default()
            },
        ),
    ];
    for (what, changes) in one_part {
        assert!(!changes.is_empty(), "{what} alone is a change");
    }
}

/// A record kept only as a base (4.4, "Bases") leaves the store with the
/// last base slot that holds it: the change that moves the slot on removes
/// it, so the store keeps nothing the index no longer holds, and a reopen
/// has nothing to repair.
#[test]
fn a_record_kept_only_as_a_base_leaves_the_store_with_its_last_slot() {
    let stored_base_only = |x: &Dev| -> Vec<RecordHash> {
        x.store
            .load()
            .unwrap()
            .base_only
            .iter()
            .map(licketysync_keys::records::SignedRecord::hash)
            .collect()
    };
    for tier in [Tier::Write, Tier::Read] {
        let mut e = Dev::writer(0xe0);
        let mut x = Dev::new(tier, 0xa0);
        let v1 = e.put("f", 1);
        x.take(&e, &[v1]);
        x.apply("f");
        let v2 = e.put("f", 2);
        x.take(&e, &[v2]);
        assert!(!x.holds(&v1), "{tier:?}: replaced");
        assert!(
            stored_base_only(&x).contains(&v1),
            "{tier:?}: on the disk, stored only as a base"
        );
        // The engine puts v2 on the disk at the path.
        let mut txn = x.ix.begin();
        txn.set_base("f", Place::Path, Some(v2)).unwrap();
        let (changes, pending) = txn.finish();
        assert_eq!(changes.base_only_remove, vec![v1], "{tier:?}");
        x.store.commit(&changes).unwrap();
        pending.commit();
        assert!(
            !stored_base_only(&x).contains(&v1),
            "{tier:?}: gone from the store"
        );
        let report = x.reopen();
        assert!(report.is_clean(), "{tier:?}: {report:?}");
        assert_eq!(
            report.changes,
            crate::ChangeSet::default(),
            "{tier:?}: nothing left in the store to repair"
        );
    }
}

/// What replaced a base (4.4, "A version whose content is not here"): the heads that
/// cover it or name it, and no other; a tree delete is told apart.
#[test]
fn what_replaced_a_base_is_what_covers_or_names_it() {
    let mut d = Dev::writer(0xd0);
    let mut r = Dev::reader(0xa0);
    d.mkdir("t");
    let b = d.put("t/f", 1);
    d.apply_all();
    r.take_all(&d);
    r.apply_all();
    assert_eq!(r.ix.replaced_by(&b), (vec![], false), "a head");
    // Made without it, and naming nothing.
    let mut e = Dev::writer(0xd1);
    let beside = e.put("t/f", 2);
    r.take(&e, &[beside]);
    assert_eq!(r.ix.replaced_by(&b), (vec![], false));
    // One that names it alone.
    let named = forge(
        "t/f",
        &[chunk(3)],
        &sealed_file("t/f", wid(0xe0), T0 + 5),
        &[b],
    );
    r.accept(&named).unwrap();
    assert_eq!(r.ix.replaced_by(&b), (vec![named.hash()], false));
    let covers = d.put("t/f", 4);
    r.take(&d, &[covers]);
    let mut both = vec![named.hash(), covers];
    both.sort_unstable();
    assert_eq!(r.ix.replaced_by(&b), (both, false));
    assert!(r.ix.is_base(&b) && !r.ix.is_base(&covers));
    d.apply_all();
    let tree = d.tree_delete("t");
    let tree: Vec<RecordHash> = tree.records.iter().map(|r| r.0).collect();
    r.take(&d, &tree);
    assert_eq!(r.ix.replaced_by(&b), (vec![named.hash()], true));
    assert_eq!(r.ix.replaced_by(&RecordHash([7; 32])), (vec![], false));
}

/// The path shows the first head whose content is here; a directory, an empty file
/// and a deletion always are.
#[test]
fn a_version_is_passed_over_for_one_that_is_here_or_needs_no_content() {
    type Make<'a> = &'a dyn Fn(&mut Dev) -> RecordHash;
    let empty = |d: &mut Dev| {
        let mut put = super::kit::file("f", 1, 1);
        (put.size, put.chunks, put.plain_hashes) = (0, vec![], vec![]);
        d.write(&[Change::Put(put)]).unwrap().records[0].0
    };
    let gone = |d: &mut Dev| {
        d.put("f", 9);
        d.apply_all();
        d.delete("f")
    };
    let other: [(&str, Make<'_>, bool); 4] = [
        ("a file", &|d| d.put("f", 2), false),
        ("a directory", &|d| d.mkdir("f"), true),
        ("an empty file", &empty, true),
        ("a deletion", &gone, true),
    ];
    for (what, make, always) in other {
        let (mut d, mut e) = (Dev::writer(0xd0), Dev::writer(0xd1));
        let lost = d.put("f", 1);
        let other = make(&mut e);
        let mut r = Dev::reader(0xa0);
        r.take(&d, &[lost]);
        let passed = |r: &Dev, here: &[RecordHash]| {
            let out = r.ix.passed_over([lost], |h| here.contains(h));
            out.into_iter().collect::<Vec<_>>()
        };
        assert_eq!(passed(&r, &[]), [], "alone");
        r.take(&e, &[other]);
        let nothing_here = r.ix.path_with("f", |_| false).unwrap();
        assert_eq!(nothing_here.shown, always.then_some(other), "{what}");
        let not_here = nothing_here.not_here;
        assert_eq!(not_here.contains(&other), !always, "{what}");
        assert!(not_here.contains(&lost));
        let with = r.ix.path_with("f", |h| *h == other).unwrap();
        assert_eq!((with.shown, with.not_here), (Some(other), vec![lost]));
        assert_eq!(passed(&r, &[]).len(), usize::from(always), "{what}");
        assert_eq!(passed(&r, &[other]), [lost], "{what}");

        // The file of either is on the disk.
        let mut base = |hash: RecordHash| {
            let mut txn = r.ix.begin();
            txn.set_base("f", Place::Path, Some(hash)).unwrap();
            txn.finish().1.commit();
            passed(&r, &[])
        };
        assert_eq!(base(other), [lost], "{what} at the path");
        assert_eq!(base(lost), [], "it is at the path itself");
    }
}
