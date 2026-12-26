// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use crate::testkit::FakeStorage;

/// Every file a base says is on the disk has one entry, of a version one of
/// its bases names, and nothing else has one, but for those still to be
/// saved: what [`super::super::testkit::Net`] checks whenever it settles.
pub(crate) fn check(engine: &Engine, storage: &FakeStorage) {
    for (id, f) in &engine.folders {
        if f.record_keys.is_none() || !f.usable() {
            continue;
        }
        let start = entry_key(id, "");
        let kept = storage.committed.range(start.clone()..);
        let kept = kept.take_while(|(k, _)| k.starts_with(&start));
        let kept: BTreeMap<&str, Option<Entry>> = kept
            .map(|(k, v)| {
                (
                    core::str::from_utf8(&k[start.len()..]).unwrap(),
                    Entry::decode(v),
                )
            })
            .collect();
        let based = f.index.live_bases_beneath("");
        let based: BTreeSet<&str> = based.map(|(p, place)| file(p, place)).collect();
        let waits = |path: &&str| f.disk.unsaved.contains(*path);
        for path in based.iter().filter(|p| !waits(p)) {
            let entry = kept.get(path).copied().flatten();
            let entry = entry.unwrap_or_else(|| panic!("no entry of a file with a base"));
            assert!(live(&f.index, &f.disk.copies, path).contains(&entry.record));
            assert_eq!(entry.unseen, f.disk.unseen.contains(*path), "unseen");
        }
        for path in kept.keys().filter(|p| !waits(p)) {
            assert!(based.contains(path), "an entry of a file with no base");
        }
    }
}

#[test]
fn an_entry_is_read_back_and_anything_else_is_none() {
    let stamp = Some((Stamp([7; STAMP_LEN]), 0x0102_0304_0506_0708));
    for (unseen, stamp) in [(false, None), (true, None), (false, stamp), (true, stamp)] {
        let entry = Entry {
            record: RecordHash([9; 32]),
            unseen,
            stamp,
        };
        let bytes = entry.encode();
        assert_eq!(bytes.len(), if stamp.is_some() { 90 } else { 34 });
        assert_eq!(Entry::decode(&bytes), Some(entry));
        for end in 0..bytes.len() {
            assert_eq!(Entry::decode(&bytes[..end]), None, "cut to {end}");
        }
        let mut more = bytes.clone();
        more.push(0);
        assert_eq!(Entry::decode(&more), None);
        // No bit that changes at rest makes a hidden file a seen one.
        for bit in 0..16 {
            let mut other = bytes.clone();
            other[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(Entry::decode(&other), None, "bit {bit}");
        }
    }
}

#[test]
fn the_stamps_are_believed_after_an_orderly_stop_or_in_the_same_boot() {
    let (one, two) = (Some(BootId([1; BOOT_LEN])), Some(BootId([2; BOOT_LEN])));
    for (running, now, holds) in [
        (Running::No, one, true),
        (Running::No, None, true),
        (Running::In(one), one, true),
        (Running::In(one), two, false),
        (Running::In(one), None, false),
        (Running::In(None), one, false),
        (Running::In(None), None, false),
        (Running::Waited, one, false),
        (Running::Waited, None, false),
    ] {
        let trust = Trust {
            generation: 5,
            running,
        };
        assert_eq!(Trust::decode(&trust.encode()), Some(trust));
        assert_eq!(trust.holds_in(now), holds, "{running:?} in {now:?}");
        for bit in 0..8 {
            let mut other = trust.encode();
            other[8] ^= 1 << bit;
            assert_eq!(Trust::decode(&other), None, "bit {bit}");
        }
    }
    for bad in [&[][..], &[0; 8], &[0; 9], &[RUNS; 24], &[RUNS; 26]] {
        assert_eq!(Trust::decode(bad), None);
    }
}

#[test]
fn an_overtaken_answer_shows_nothing_at_or_beneath_the_highest_hidden_path() {
    let all = ["a", "a/b", "a/b/c", "a/b/c/d", "a/bc", "ab", "z"];
    // What was hidden, and what an answer for `a/b/c` cannot show then.
    let cases: [(&[&str], &[&str], bool); 7] = [
        (&[], &[], false),
        (&["z", "ab", "a/bc"], &[], false),
        (&["a/b/c/d"], &[], true),
        (&["a/b/c"], &["a/b/c", "a/b/c/d"], false),
        (
            &["a/b/c", "a/b", "a/b/c"],
            &["a/b", "a/b/c", "a/b/c/d"],
            false,
        ),
        (&["a"], &["a", "a/b", "a/b/c", "a/b/c/d", "a/bc"], false),
        (
            &["a", "a/b", "a/b/c/d"],
            &["a", "a/b", "a/b/c", "a/b/c/d", "a/bc"],
            true,
        ),
    ];
    for (hidden, covered, beneath) in cases {
        let mut overtaken = Overtaken::new("a/b/c");
        for path in hidden {
            overtaken.hides(path);
        }
        let covers = all.into_iter().filter(|path| overtaken.covers(path));
        assert_eq!(covers.collect::<Vec<_>>(), covered, "{hidden:?}");
        assert_eq!(overtaken.beneath, beneath, "{hidden:?}");
        assert_eq!(overtaken.again().is_some(), !covered.is_empty());
    }
}
