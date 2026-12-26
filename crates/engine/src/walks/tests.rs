// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;

const fn at(secs: u64) -> Instant {
    Instant::from_secs(secs)
}

fn names(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|&path| path.to_owned()).collect()
}

#[test]
fn a_page_tells_of_the_paths_up_to_its_last() {
    let mut paths = names(&["a", "b", "b/c", "d"]);
    assert_eq!(reached(&mut paths, Some("b")), names(&["a", "b"]));
    assert_eq!(reached(&mut paths, Some("c")), names(&["b/c"]));
    assert_eq!(paths, names(&["d"]));
    assert_eq!(reached(&mut paths, None), names(&["d"]));
    assert!(paths.is_empty());
}

#[test]
fn only_a_listing_begun_long_enough_after_the_first_ended_proves_a_path_gone() {
    let mut walks = Walks::default();
    let from = at(10);
    let next = from.saturating_add(APART);
    assert!(!walks.misses("a", None, at(9)), "a report");
    assert!(!walks.misses("a", None, at(9)), "a look");
    assert!(!walks.misses("a", Some(at(1)), from), "the first listing");
    let early = Instant::from_nanos(next.as_nanos() - 1);
    assert!(!walks.misses("a", Some(early), at(20)), "begun too soon");
    assert!(walks.doubts("a") && !walks.is_gone("a") && !walks.idle());
    assert!(walks.misses("a", Some(next), at(20)));
    assert!(walks.doubts("a") && walks.is_gone("a") && walks.idle());
    assert!(walks.misses("a", None, at(21)), "proven already");
    walks.forgets("a");
    assert!(!walks.doubts("a") && !walks.is_gone("a"));
    assert!(
        !walks.misses("a", Some(at(30)), at(30)),
        "from the start again"
    );
}

#[test]
fn what_proves_a_directory_gone_proves_it_of_all_beneath() {
    let mut walks = Walks::default();
    for path in ["d", "d-e", "d/a", "d/b/c", "e"] {
        assert!(!walks.misses(path, None, at(0)));
    }
    assert!(!walks.misses("d", Some(at(1)), at(1)));
    assert!(walks.misses("d", Some(at(5)), at(5)));
    let missed: Vec<_> = walks.missed.keys().cloned().collect();
    assert_eq!(missed, ["d-e", "e"]);
    assert_eq!(walks.gone, names(&["d", "d/a", "d/b/c"]));
    assert!(walks.is_gone("d/never-missed") && !walks.is_gone("d-e"));
    assert!(walks.misses("d/x", None, at(6)), "with the directory");
}

#[test]
fn a_round_lists_the_directory_of_the_highest_path_missed() {
    let mut walks = Walks::default();
    for path in ["a", "d", "d/a", "e/a", "e/b", "e/f/g"] {
        walks.misses(path, None, at(0));
    }
    let asks = |walks: &mut Walks| match walks.asks_round(at(1)) {
        Some(Action::List {
            dir, deep: false, ..
        }) => {
            let wanted = core::mem::take(&mut walks.round.as_mut()?.at.as_mut()?.wanted);
            Some((dir.unwrap_or_default(), wanted))
        }
        other => {
            assert_eq!(other, None);
            None
        }
    };
    let round: Vec<_> = core::iter::from_fn(|| asks(&mut walks)).collect();
    let is = |dir: &str, wanted: &[&str]| (dir.to_owned(), names(wanted));
    let expected = [
        is("", &["a", "d"]),
        is("e", &["e/a", "e/b"]),
        is("e/f", &["e/f/g"]),
    ];
    assert_eq!(round, expected);
    assert!(walks.round.is_none());
}

#[test]
fn what_appears_ends_the_proofs_above_it_and_in_what_is_listed() {
    let mut walks = Walks::default();
    for path in ["d", "d/a", "d/b", "e/a"] {
        walks.misses(path, Some(at(1)), at(1));
    }
    walks.misses("d", Some(at(9)), at(9));
    walks.walk = Some(Walk {
        expected: names(&["d", "d/a", "d/b"]),
        after: None,
        began: at(9),
    });
    walks.round = Some(walks.plan());
    assert_eq!(walks.appears("d/a"), ["d"]);
    assert!(!walks.is_gone("d") && !walks.is_gone("d/a"));
    assert!(
        walks.is_gone("d/b"),
        "missed twice itself, with its directory"
    );
    let expected = walks.walk.take().map(|walk| walk.expected);
    assert_eq!(expected, Some(names(&["d/b"])));
    assert_eq!(walks.appears("e/a"), [""; 0], "nothing above it was sought");
    assert!(!walks.doubts("e/a"));
    assert_eq!(
        walks.asks_round(at(10)),
        None,
        "nothing is left to look for"
    );

    walks.misses("e/a", None, at(11));
    assert!(walks.asks_round(at(11)).is_some());
    assert_eq!(walks.appears("e/a"), [""; 0]);
    walks.walk = Some(Walk {
        expected: names(&["d"]),
        after: None,
        began: at(11),
    });
    assert_eq!(walks.appears("d/a"), ["d"], "still ahead of the walk");
    walks.walk = None;
    assert_eq!(walks.asks_round(at(12)), None, "though it was being listed");
}

#[test]
fn a_walk_waits_for_room_and_a_round_for_its_time_and_for_the_walk() {
    let mut walks = Walks::default();
    assert_eq!((walks.next(at(5), true), walks.wakes(at(5))), (None, None));
    walks.misses("a", None, at(5));
    assert_eq!(walks.next(at(5), false), Some(Listing::Round));
    walks.round_at = Some(at(7));
    assert_eq!(walks.next(at(6), true), None);
    assert_eq!(walks.wakes(at(6)), Some(at(7)));
    assert_eq!(walks.next(at(7), true), Some(Listing::Round));
    assert_eq!(walks.wakes(at(7)), None);

    walks.owe();
    assert_eq!(walks.next(at(6), true), Some(Listing::Walk));
    assert_eq!(walks.next(at(6), false), None);
    walks.walk_at = Some(at(8));
    assert_eq!(walks.next(at(6), true), None);
    assert_eq!(walks.wakes(at(6)), Some(at(7)), "the sooner of both");
    assert_eq!(walks.next(at(7), true), Some(Listing::Round));
    assert_eq!(walks.wakes(at(7)), Some(at(8)));
    assert!(walks.asks_round(at(7)).is_some());
    assert_eq!(walks.next(at(9), true), Some(Listing::Round), "to its end");
    assert_eq!(walks.wakes(at(7)), None);
    walks.fails(Listing::Round, at(20));
    assert_eq!(walks.next(at(9), true), Some(Listing::Walk));
    walks.walk = Some(Walk {
        expected: BTreeSet::new(),
        after: None,
        began: at(9),
    });
    walks.owed = false;
    assert_eq!(walks.next(at(30), true), Some(Listing::Walk), "to its end");
    assert_eq!(walks.next(at(19), false), None, "too soon for a round");
    assert_eq!(walks.wakes(at(19)), Some(at(20)));
    assert_eq!(walks.next(at(20), false), Some(Listing::Round), "no room");
    assert!(walks.asks_round(at(20)).is_some());
    assert!(walks.walk.is_none() && walks.owed, "it begins again");
    walks.fails(Listing::Round, at(20));
    walks.walk = Some(Walk {
        expected: BTreeSet::new(),
        after: None,
        began: at(21),
    });
    walks.owed = false;
    walks.fails(Listing::Walk, at(30));
    assert!(walks.owed, "it begins again");
    assert_eq!(walks.next(at(29), true), Some(Listing::Round));
    assert_eq!(walks.next(at(19), true), None);
}
