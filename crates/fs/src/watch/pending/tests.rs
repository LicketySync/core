// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The joining of areas.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

use super::*;
use crate::name::NamePolicy;

fn at(path: &str) -> Option<IndexPath> {
    (!path.is_empty()).then(|| NamePolicy::native().index_path(path).unwrap())
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A folder whose first scan is behind it, the last thing at time 0.
fn opened() -> Pending {
    let mut p = Pending::default();
    p.scanned(&Area::WHOLE, true, ms(0));
    p
}

#[test]
fn a_burst_is_one_area_named_once_it_is_quiet() {
    let mut p = Pending::default();
    assert_eq!(p.wake(), None);
    for t in [0, 100, 200] {
        p.add(Area::listing(at("a")), ms(t));
    }
    assert_eq!(p.wake(), Some(ms(200) + QUIET));
    assert_eq!(p.take(ms(199) + QUIET), []);
    assert_eq!(p.take(ms(200) + QUIET), [Area::listing(at("a"))]);
    assert_eq!(p.wake(), None);
    assert_eq!(p.take(ms(100_000)), []);
}

#[test]
fn a_directory_that_is_never_quiet_is_still_named() {
    let mut p = Pending::default();
    let mut t = ms(0);
    while t < LONGEST {
        p.add(Area::listing(at("a")), t);
        assert_eq!(p.take(t), []);
        t += ms(100);
    }
    assert_eq!(p.wake(), Some(LONGEST));
    assert_eq!(p.take(LONGEST), [Area::listing(at("a"))]);
}

#[test]
fn a_tree_takes_in_the_trees_beneath_it_and_nothing_else() {
    let mut p = Pending::default();
    for path in ["a-b", "a/c", "a/c/d", "a0", "b"] {
        p.add(Area::tree(at(path)), ms(0));
    }
    p.add(Area::tree(at("a")), ms(1000));
    // Inside it, and it itself: nothing new, but it is not quiet yet.
    p.add(Area::tree(at("a/x/y")), ms(1100));
    p.add(Area::tree(at("a")), ms(1100));
    let rest = ["a-b", "a0", "b"].map(|b| Area::tree(at(b)));
    assert_eq!(p.take(ms(1100)), rest);
    for area in &rest {
        p.scanned(area, true, ms(1100));
    }
    assert_eq!(p.wake(), Some(ms(1100) + QUIET));
    // It waits no longer than the first of what it took in.
    p.add(Area::tree(at("a/x")), ms(1950));
    assert_eq!(p.wake(), Some(LONGEST));
    assert_eq!(p.take(LONGEST), [Area::tree(at("a"))]);
}

/// The whole folder takes in the trees; listings are named beside it, first.
#[test]
fn a_listing_is_not_taken_in_by_a_larger_area() {
    let mut p = Pending::default();
    p.add(Area::tree(at("a")), ms(0));
    p.add(Area::listing(at("a/b")), ms(0));
    p.add(Area::WHOLE, ms(0));
    p.add(Area::listing(at("a")), ms(0));
    let named = [
        Area::listing(at("a")),
        Area::listing(at("a/b")),
        Area::WHOLE,
    ];
    assert_eq!(p.take(QUIET), named);
    assert_eq!(p.wake(), None);
}

#[test]
fn too_many_areas_become_the_whole_folder() {
    let mut p = Pending::default();
    for n in 0..MAX_AREAS {
        p.add(Area::listing(at(&format!("d{n}"))), ms(0));
    }
    assert_eq!(p.listings.areas.len(), MAX_AREAS);
    p.add(Area::listing(at("one-more")), ms(1));
    assert_eq!(p.take(LONGEST), [Area::WHOLE]);
}

/// The whole folder is not named again while it is scanned, nor for four
/// times as long as that took.
#[test]
fn the_whole_folder_rests_after_its_scan() {
    let mut p = opened();
    p.add(Area::WHOLE, ms(0));
    assert_eq!(p.take(QUIET), [Area::WHOLE]);
    p.add(Area::WHOLE, ms(1000));
    assert_eq!(p.wake(), Some(QUIET + TIMED_SCAN));
    assert_eq!(p.take(ms(9000)), []);
    p.scanned(&Area::WHOLE, true, QUIET + ms(10_000));
    let end = QUIET + ms(50_000);
    assert_eq!(p.wake(), Some(end));
    assert_eq!(p.take(end.checked_sub(ms(1)).unwrap()), []);
    assert_eq!(p.take(end), [Area::WHOLE]);
    p.scanned(&Area::WHOLE, true, end);
    // A scan nothing asked for changes nothing.
    p.scanned(&Area::WHOLE, true, end + ms(500_000));
    p.add(Area::WHOLE, end);
    assert_eq!(p.wake(), Some(end + SHORTEST_REST));
}

/// The rest after the second scan counts the first too.
#[test]
fn the_second_scan_of_the_whole_folder_follows_the_first_at_once() {
    let mut p = Pending::default();
    p.add(Area::WHOLE, ms(0));
    p.take(QUIET);
    let first = QUIET + ms(10_000);
    p.scanned(&Area::WHOLE, true, first);
    p.add(Area::WHOLE, first);
    let second = first + SHORTEST_REST;
    assert_eq!(p.wake(), Some(second));
    assert_eq!(p.take(second), [Area::WHOLE]);
    p.scanned(&Area::WHOLE, true, second + ms(5000));
    p.add(Area::WHOLE, second + ms(5000));
    assert_eq!(p.wake(), Some(second + ms(5000) + ms(15_000) * REST_FACTOR));
}

/// A first scan that failed rests, and does not count as the first.
#[test]
fn a_failed_first_scan_leaves_the_second_at_once_to_the_next() {
    let mut p = Pending::default();
    p.add(Area::WHOLE, ms(0));
    p.take(QUIET);
    let failed = QUIET + ms(1000);
    p.scanned(&Area::WHOLE, false, failed);
    p.add(Area::WHOLE, failed);
    let again = failed + ms(1000) * REST_FACTOR;
    assert_eq!(p.wake(), Some(again));
    p.take(again);
    p.scanned(&Area::WHOLE, true, again + ms(10_000));
    p.add(Area::WHOLE, again + ms(10_000));
    assert_eq!(p.wake(), Some(again + ms(10_000) + SHORTEST_REST));
}

/// Scanned one after the other: the larger one's time is not the listing's.
#[test]
fn a_listing_is_not_charged_for_the_larger_scan_before_it() {
    for larger in [Area::WHOLE, Area::tree(at("b"))] {
        let mut p = opened();
        let list = Area::listing(at("a"));
        p.add(list.clone(), ms(0));
        p.add(larger.clone(), ms(0));
        assert_eq!(p.take(QUIET), [list.clone(), larger.clone()]);
        p.scanned(&larger, true, ms(60_000));
        p.scanned(&list, true, ms(60_010));
        p.add(list, ms(60_010));
        assert_eq!(p.listings.wake(), Some(ms(60_010) + QUIET));
    }
}

/// Each kind rests for its own scans only, for four times what all of the
/// batch took.
#[test]
fn the_kinds_of_area_are_paced_apart() {
    let mut p = opened();
    let list = Area::listing(at("a"));
    let trees = ["b", "c"].map(|d| Area::tree(at(d)));
    for area in [&list, &trees[0], &trees[1], &Area::WHOLE] {
        p.add(area.clone(), ms(0));
    }
    // The whole takes in the trees that wait, not those that come later.
    assert_eq!(p.take(QUIET), [list.clone(), Area::WHOLE]);
    for area in &trees {
        p.add(area.clone(), QUIET);
    }
    let start = QUIET * 2;
    assert_eq!(p.take(start), trees);
    // Scanned one after the other: a larger one's time is not a smaller's.
    p.scanned(&Area::WHOLE, true, start + ms(10_000));
    p.scanned(&trees[0], true, start + ms(11_000));
    p.scanned(&trees[1], true, start + ms(13_000));
    p.scanned(&list, true, start + ms(13_010));
    let end = start + ms(13_010);
    p.add(list.clone(), end);
    p.add(trees[0].clone(), end);
    p.add(Area::WHOLE, end);
    assert_eq!(p.listings.wake(), Some(end + QUIET));
    assert_eq!(p.trees.wake(), Some(start + ms(13_000 + 12_000)));
    let whole = (start + ms(10_000)).checked_sub(QUIET).unwrap();
    assert_eq!(
        p.whole.wake(),
        Some(start + ms(10_000) + whole * REST_FACTOR)
    );
    assert_eq!(p.wake(), p.listings.wake());
}

#[test]
fn a_batch_rests_as_one_and_no_longer_than_the_timer() {
    for (list, took) in [
        (true, 1000),
        (false, 1000),
        (true, 200_000),
        (false, 40_000_000),
    ] {
        let mut p = opened();
        let kind = if list { Area::listing } else { Area::tree };
        let [a, b, c] = ["a", "b", "c"].map(|d| kind(at(d)));
        p.add(a.clone(), ms(0));
        p.add(b.clone(), ms(0));
        assert_eq!(p.take(QUIET), [a.clone(), b.clone()]);
        let half = QUIET + ms(took / 2);
        p.scanned(&a, true, half);
        p.add(c.clone(), half);
        // One is still out; the other's return shows that the scans go on,
        // and a larger one's does not.
        p.scanned(&Area::WHOLE, true, half + ms(1));
        assert_eq!(p.wake(), Some(half + TIMED_SCAN));
        p.scanned(&Area::WHOLE, true, half);
        p.scanned(&b, true, QUIET + ms(took));
        let end = QUIET + ms(took) + (ms(took) * REST_FACTOR).min(TIMED_SCAN);
        assert_eq!(p.wake(), Some(end));
        assert_eq!(p.take(end.checked_sub(ms(1)).unwrap()), []);
        assert_eq!(p.take(end), [c]);
        // Never handed back, it holds up the next only as long as the timer.
        p.add(a.clone(), end);
        assert_eq!(p.wake(), Some(end + TIMED_SCAN));
        assert_eq!(p.take(end + TIMED_SCAN), [a]);
    }
}

/// More than fit are the whole folder's, also while it rests; the next one
/// alone is not.
#[test]
fn too_many_areas_wait_for_the_whole_folders_rest() {
    let mut p = opened();
    p.add(Area::WHOLE, ms(0));
    p.take(QUIET);
    p.scanned(&Area::WHOLE, true, QUIET + ms(10_000));
    let end = QUIET + ms(50_000);
    let t = ms(11_000);
    for n in 0..MAX_AREAS + 9 {
        let dir = at(&format!("d{n}"));
        let area = if n % 2 == 0 {
            Area::listing(dir)
        } else {
            Area::tree(dir)
        };
        p.add(area, t);
    }
    assert_eq!(p.wake(), Some(end));
    let save = Area::listing(at("a"));
    p.add(save.clone(), t + ms(1));
    assert_eq!(p.take(t + ms(1) + QUIET), [save]);
    assert_eq!(p.take(end), [Area::WHOLE]);
}
