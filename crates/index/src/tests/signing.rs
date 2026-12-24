// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A failure to sign, at each signature of each path that signs: the
//! transaction is as it was, so a handler that goes on and commits it stores
//! nothing of what it was told failed, and the same call works afterwards.

use core::time::Duration;

use licketysync_keys::{FolderKey, RecordHash, Signing};
use licketysync_protocol::limits::WATERMARK_INTERVAL;
use licketysync_protocol::record::DraftError;

use super::kit::{DAY, Dev, write_key};
use crate::{Change, Store, Txn, WriteError, Written};

/// Runs `sign` on the device `make` builds, whose signature number `n`
/// fails, for every `n` it asks for: each time nothing is staged, and the
/// second try succeeds. What it wrote with no failure.
fn fails_at_each_signature(
    make: impl Fn() -> Dev,
    sign: impl Fn(&mut Txn<'_>, u64) -> Result<Written, WriteError>,
) -> Written {
    for n in 0.. {
        let mut w = make();
        w.ix.key = FolderKey::from(write_key().with_signing(Signing::FailingAt(n)).unwrap());
        let clock = w.clock;
        let before = (w.ix.root_digest(), w.ix.hw(), w.ix.s.notes.len());
        let mut txn = w.ix.begin();
        match sign(&mut txn, clock) {
            Ok(written) => {
                assert_eq!(n as usize, written.records.len(), "every position failed");
                return written;
            }
            Err(e) => assert!(
                matches!(e, WriteError::Draft(DraftError::Signing(_))),
                "signature {n}: {e}"
            ),
        }
        assert!(!txn.wrote_cleanup(), "signature {n}");
        // The engine's handler goes on after a refusal and commits.
        let (changes, pending) = txn.finish();
        assert!(changes.is_empty(), "signature {n} left something staged");
        w.store.commit(&changes).unwrap();
        pending.commit();
        let after = (w.ix.root_digest(), w.ix.hw(), w.ix.s.notes.len());
        assert_eq!(after, before, "signature {n}");
        let mut txn = w.ix.begin();
        let again = sign(&mut txn, clock).unwrap();
        assert!(!again.records.is_empty(), "signature {n}, tried again");
    }
    unreachable!()
}

#[test]
fn a_write_whose_signing_fails_partway_stages_nothing() {
    let written = fails_at_each_signature(
        || {
            let mut w = Dev::writer(0xb0);
            for p in ["d/a", "d/b", "d/c"] {
                w.put(p, 1);
            }
            w.ix.bounds.cleanup_entries = 1;
            w
        },
        |txn, clock| {
            let delete = Change::TreeDelete {
                path: "d".into(),
                mtime_ns: 9_000,
            };
            let put = Change::Put(super::kit::file("e", 2, 9_000));
            txn.write(&[put, delete], clock, &mut |b| b.fill(7))
        },
    );
    assert!(written.cleanup);
    assert!(written.records.len() >= 4, "records and several cleanups");
}

/// A write holder with a note for each of three stale copies.
fn noted() -> Dev {
    let mut d = Dev::writer(0xd0);
    let mut old = Vec::new();
    let mut new: Vec<RecordHash> = Vec::new();
    for p in ["a", "b", "c"] {
        old.push(d.put(p, 1));
        d.put(p, 2);
        new.push(d.put(p, 3));
    }
    let mut w = Dev::writer(0xb0);
    w.take(&d, &new);
    for h in &old {
        assert!(w.accept(d.signed(h)).unwrap().noted);
    }
    w.ix.bounds.cleanup_entries = 1;
    w
}

#[test]
fn a_rounds_end_whose_signing_fails_partway_stages_nothing() {
    let written =
        fails_at_each_signature(noted, |txn, clock| txn.end_round(clock, &mut |b| b.fill(7)));
    assert!(written.cleanup);
    assert_eq!(written.records.len(), 3, "one cleanup for each note");
}

#[test]
fn a_watermark_whose_signing_fails_stages_nothing() {
    let written = fails_at_each_signature(
        || {
            let mut w = Dev::writer(0xb0);
            w.put("a", 1);
            w.delete("a");
            w.clock += 400 * DAY;
            w
        },
        |txn, clock| {
            txn.check_watermark(clock, None::<Duration>, WATERMARK_INTERVAL, &mut |b| {
                b.fill(7);
            })
        },
    );
    assert!(written.watermark.is_some());
}
