// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What one record from a peer may cost however much is held at its path
//! (TM-22): work is counted, never timed. Records are held as the index's
//! state holds them, with signatures that verify nowhere, so that thousands
//! are cheap.

use std::collections::BTreeSet;

use licketysync_keys::records::SignedRecord;
use licketysync_keys::{RecordHash, Tier};
use licketysync_protocol::connection::Judgement;
use licketysync_protocol::record::{Dot, Record};
use proptest::prelude::*;

use super::kit::{Dev, T0, dev, entry, folder_key, forge, sealed_file, unsigned, write_key};
use crate::state::{CROWD, Held, State};

fn held(signed: SignedRecord, seq: u64) -> Held {
    let record = Record::parse(signed, write_key().verifier()).unwrap();
    let keys = folder_key(Tier::Read).record_keys();
    Held {
        verdict: keys.map(|k| record.open(&k)),
        record,
        seq,
        arrival: None,
    }
}

/// A version, or a tree delete, of `path` with this dot and vector.
fn version(path: &str, dot: (u8, u64), vector: &[(u8, u64)], tree: bool) -> SignedRecord {
    let mut meta = sealed_file(path, dev(dot.0), dot.1);
    meta.vector = vector.iter().map(|(d, c)| entry(dev(*d), *c)).collect();
    if tree {
        (meta.tree, meta.deleted, meta.kind) = (true, true, 2);
        (meta.size, meta.plain_hashes) = (0, vec![]);
    }
    let chunks = if tree {
        vec![]
    } else {
        vec![super::kit::chunk(1)]
    };
    unsigned(path, &chunks, &meta, &[])
}

proptest! {
    #![proptest_config(super::proptest_config(48))]

    /// Whatever is held and dropped at a path, versions, tree deletes and
    /// opaque records, across the size at which its versions are found by
    /// search, what covers a dot there and what a vector covers there are what
    /// reading each version finds; and once all are dropped the state is as
    /// new.
    #[test]
    fn a_crowd_finds_what_reading_each_version_finds(
        records in proptest::collection::vec(
            ((0u8..4, 50u64..90), proptest::collection::btree_map(4u8..8, 1u64..40, 0..4), 0u8..8),
            CROWD..2 * CROWD,
        ),
        drops in proptest::collection::vec(any::<proptest::sample::Index>(), 0..2 * CROWD),
        probes in proptest::collection::vec(
            ((4u8..8, 1u64..45), proptest::collection::btree_map(0u8..4, 45u64..95, 0..4)),
            1..12,
        ),
    ) {
        let mut state = State::default();
        let empty = format!("{state:?}");
        let mut all: Vec<Held> = Vec::new();
        for (i, (dot, mut vector, kind)) in records.into_iter().enumerate() {
            if kind == 1 {
                // Opaque: its vector covers its own dot.
                vector.insert(dot.0, dot.1);
            }
            let vector: Vec<(u8, u64)> = vector.into_iter().collect();
            let h = held(version("d", dot, &vector, kind == 0), i as u64 + 1);
            prop_assert_eq!(h.meta().is_some(), kind != 1);
            if !all.iter().any(|a| a.record.hash() == h.record.hash()) {
                all.push(h);
            }
        }
        let tag = all[0].record.path_tag().unwrap();
        let mut now: Vec<Held> = Vec::new();
        let check = |state: &State, now: &[Held]| {
            for (dot, over) in &probes {
                let dot = Dot { device: dev(dot.0), counter: dot.1 };
                let over: Vec<(u8, u64)> = over.iter().map(|(d, c)| (*d, *c)).collect();
                let probe = held(version("d", (9, 100), &over, false), 0);
                let meta = probe.meta().unwrap();
                let versions = || {
                    now.iter().filter_map(|h| Some((h.record.hash(), h.meta()?))).filter(|(_, m)| !m.tree)
                };
                let covering: BTreeSet<RecordHash> = versions()
                    .filter(|(_, m)| m.vector.covers(&dot))
                    .map(|(h, _)| h)
                    .collect();
                let got = state.covering_at_tag(&tag, &dot);
                prop_assert_eq!(got.is_some(), !covering.is_empty());
                prop_assert!(got.is_none_or(|h| covering.contains(&h)));
                let covered: BTreeSet<RecordHash> = versions()
                    .filter(|(_, m)| meta.vector.covers(&m.dot))
                    .map(|(h, _)| h)
                    .collect();
                prop_assert_eq!(
                    state.replaces_any(&probe.record, probe.applied()),
                    !covered.is_empty()
                );
                prop_assert_eq!(state.replaced_by(&probe.record, probe.applied()), covered);
            }
            Ok(())
        };
        for h in all {
            now.push(h.clone());
            state.hold(h, None);
            if now.len().abs_diff(CROWD) <= 2 {
                check(&state, &now)?;
            }
        }
        check(&state, &now)?;
        for d in drops {
            if now.is_empty() {
                break;
            }
            let gone = now.swap_remove(d.index(now.len()));
            state.unhold(&gone.record.hash(), None);
            if now.len().abs_diff(CROWD) <= 2 {
                check(&state, &now)?;
            }
        }
        check(&state, &now)?;
        for h in &now {
            state.unhold(&h.record.hash(), None);
        }
        prop_assert_eq!(format!("{state:?}"), empty);
    }
}

/// TM-22: one more record at a path with 300 concurrent versions reads none
/// of them but itself and one it drops, whether it is held, is obsolete or
/// covers one; at a path with as many as are read one by one, it reads each at
/// most four times.
#[test]
fn a_record_costs_the_same_however_many_versions_its_path_has() {
    for (versions, most) in [(CROWD - 1, 4 * CROWD), (300, 2)] {
        let mut d = Dev::reader(0xa1);
        for i in 0..versions as u64 {
            let counter = T0 + i;
            let r = version("f", (0x31, counter), &[(0x32, i + 1)], false);
            d.ix.s.hold(held(r, i + 1), None);
        }
        let signed = |device: u8, counter, over: &[(u8, u64)]| {
            let mut meta = sealed_file("f", dev(device), counter);
            meta.vector = over.iter().map(|(d, c)| entry(dev(*d), *c)).collect();
            forge("f", &[super::kit::chunk(1)], &meta, &[])
        };
        for (what, record, judged, left) in [
            (
                "concurrent",
                signed(0x33, T0, &[]),
                Judgement::Held,
                versions + 1,
            ),
            (
                "obsolete",
                signed(0x32, 1, &[]),
                Judgement::Obsolete,
                versions + 1,
            ),
            // It covers the first version, and is one itself.
            (
                "later",
                signed(0x34, T0 + 9_000, &[(0x31, T0)]),
                Judgement::Held,
                versions + 1,
            ),
        ] {
            d.ix.s.tag_read.take();
            assert_eq!(d.judge(&record).unwrap(), judged, "{what}");
            let read = d.ix.s.tag_read.take();
            assert!(read <= most, "{what}: {read} of {versions} versions read");
            assert_eq!(d.ix.len(), left, "{what}");
        }
    }
}
