// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#![allow(clippy::unwrap_used, reason = "test code")]

use licketysync_fs::name::NamePolicy;

use super::*;

const F: FolderId = FolderId([1; 32]);

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn dir(name: &str) -> Area {
    Area::listing(NamePolicy::native().index_path(name).ok())
}

fn open(watched: bool) -> Stands {
    Stands {
        open: true,
        watched,
        ..Stands::default()
    }
}

fn walked(stands: Stands, took: Duration) -> Report {
    Report {
        stands,
        walked: Some(Walked {
            took,
            failed: false,
        }),
        spent: Duration::ZERO,
    }
}

fn failed(took: Duration) -> Report {
    Report {
        walked: Some(Walked { took, failed: true }),
        ..walked(open(true), Duration::ZERO)
    }
}

fn doubting(doubts: &[Area], spent: Duration) -> Report {
    Report {
        stands: Stands {
            doubts: Some(doubts.to_vec()),
            ..open(true)
        },
        walked: None,
        spent,
    }
}

/// What is due first, after a look that nothing was before.
fn due(table: &mut Timetable, blind: bool) -> (Duration, Vec<(FolderId, Scan)>) {
    let at = table.next(blind).unwrap();
    if let Some(before) = at.checked_sub(Duration::from_millis(1)) {
        assert_eq!(table.due(before, blind), []);
    }
    (at, table.due(at, blind))
}

#[test]
fn the_whole_folder_is_scanned_as_often_as_it_stands_and_costs() {
    let trouble = Stands {
        trouble: true,
        ..open(true)
    };
    let away = Stands {
        trouble: true,
        ..Stands::default()
    };
    for (stands, blind, took, pause) in [
        (open(true), false, secs(1), secs(3_600)),
        (open(true), false, secs(100), secs(4_900)),
        (open(true), true, secs(1), secs(600)),
        (open(false), false, secs(1), secs(600)),
        (open(false), false, secs(200), secs(800)),
        (trouble, false, secs(1), secs(600)),
        (Stands::default(), false, secs(1), secs(60)),
        (Stands::default(), false, secs(20), secs(80)),
        (away, false, secs(1), secs(60)),
    ] {
        let mut table = Timetable::default();
        assert_eq!(table.next(blind), None);
        table.told(F, walked(stands.clone(), took), secs(500));
        for start in [secs(500), secs(20_000)] {
            let walk = vec![(F, Scan::Walk)];
            assert_eq!(due(&mut table, blind), (start + pause, walk), "{stands:?}");
            // Not again while it lasts, however long.
            assert_eq!(table.next(blind), None);
            assert_eq!(table.due(secs(1_000_000), blind), []);
            table.told(F, walked(stands.clone(), took), secs(20_000));
        }
    }
}

#[test]
fn every_folder_is_scanned_each_by_its_own_time() {
    const G: FolderId = FolderId([2; 32]);
    let mut table = Timetable::default();
    let both = [(F, Scan::Walk), (G, Scan::Walk)];
    let told = |table: &mut Timetable, at| {
        table.told(F, walked(open(true), Duration::ZERO), at);
        table.told(G, walked(open(true), Duration::ZERO), at);
    };
    told(&mut table, secs(0));
    assert_eq!(table.due(secs(3_600), false), both);
    told(&mut table, secs(3_600));
    table.woke();
    assert_eq!(table.due(secs(3_600), false), both);
    told(&mut table, secs(3_600));
    table.told(G, doubting(&[dir("a")], Duration::ZERO), secs(3_600));
    let doubts = vec![(G, Scan::These(vec![dir("a")]))];
    assert_eq!(due(&mut table, false), (secs(3_602), doubts));
}

#[test]
fn a_folder_that_opens_was_scanned_then() {
    let mut table = Timetable::default();
    let told = |stands| Report {
        stands,
        ..Report::default()
    };
    table.told(F, told(Stands::default()), secs(10));
    assert_eq!(table.next(false), Some(secs(70)));
    table.told(F, told(open(true)), secs(30));
    assert_eq!(table.next(false), Some(secs(3_630)));
    // Word of anything else puts nothing off.
    table.told(F, told(open(true)), secs(500));
    assert_eq!(table.next(false), Some(secs(3_630)));
}

#[test]
fn after_sleep_the_whole_folder_is_scanned_at_once_and_after_a_scan_under_way() {
    let mut table = Timetable::default();
    table.told(F, walked(open(true), secs(1)), secs(10));
    table.woke();
    assert_eq!(due(&mut table, false), (secs(14), vec![(F, Scan::Walk)]));
    table.woke();
    assert_eq!(table.due(secs(1_000_000), false), []);
    // It rests for both, however often the computer sleeps.
    table.told(F, walked(open(true), secs(1)), secs(13));
    assert_eq!(due(&mut table, false), (secs(19), vec![(F, Scan::Walk)]));
    table.told(F, walked(open(true), secs(1)), secs(40));
    assert_eq!(table.next(false), Some(secs(3_640)));
}

#[test]
fn doubts_are_scanned_soon_and_more_rarely_while_that_settles_nothing() {
    let mut table = Timetable::default();
    let doubts = [dir("a"), dir("b")];
    let scan = |areas: &[Area]| vec![(F, Scan::These(areas.to_vec()))];
    let mut now = secs(0);
    for pause in [2, 4, 8, 16, 32, 64, 128, 256, 512, 600, 600] {
        table.told(F, doubting(&doubts, Duration::ZERO), now);
        // The same again does not put it off, nor does word of what is not known.
        table.told(F, walked(open(true), Duration::ZERO), now);
        table.told(F, doubting(&doubts, Duration::ZERO), now + secs(1));
        assert_eq!(due(&mut table, false), (now + secs(pause), scan(&doubts)));
        now += secs(pause);
    }
    // One settled meanwhile, and one is new, which does not wait for the other.
    let doubts = [dir("a"), dir("c")];
    table.told(F, doubting(&doubts, Duration::ZERO), now);
    assert_eq!(due(&mut table, false), (now + secs(2), scan(&doubts[1..])));
    table.told(F, doubting(&[], Duration::ZERO), now);
    table.told(F, doubting(&doubts, Duration::ZERO), now);
    assert_eq!(due(&mut table, false).0, now + secs(2), "settled between");
}

#[test]
fn scans_of_what_is_in_doubt_rest_for_what_they_took() {
    for (spent, pause) in [(1, 4), (100, 400), (1_000, 600)] {
        let mut table = Timetable::default();
        // Told before it was known what is in doubt.
        let busy = Report {
            spent: secs(spent),
            ..walked(open(true), Duration::ZERO)
        };
        table.told(F, busy, secs(0));
        table.told(F, doubting(&[dir("a")], Duration::ZERO), secs(0));
        assert_eq!(due(&mut table, false).0, secs(pause));
        // Another in doubt keeps to that rest too.
        table.told(F, doubting(&[], secs(spent)), secs(1_000));
        table.told(F, doubting(&[dir("b")], Duration::ZERO), secs(1_000));
        assert_eq!(due(&mut table, false).0, secs(1_000 + pause));
    }
}

/// Though one is due while the other is scanned.
#[test]
fn tm_22_two_that_stay_in_doubt_rest_after_each_scan() {
    let mut table = Timetable::default();
    let doubts = [dir("a"), dir("b")];
    table.told(F, doubting(&doubts[..1], Duration::ZERO), secs(0));
    table.told(F, doubting(&doubts, Duration::ZERO), secs(1));
    for (began, areas) in [(2, &doubts[..1]), (502, &doubts)] {
        let scan = vec![(F, Scan::These(areas.to_vec()))];
        assert_eq!(due(&mut table, false), (secs(began), scan));
        table.told(F, doubting(&doubts, secs(100)), secs(began + 100));
    }
    assert_eq!(due(&mut table, false).0, secs(1_002));
}

#[test]
fn a_scan_of_the_whole_folder_counts_among_them_if_that_was_in_doubt() {
    let mut table = Timetable::default();
    let doubts = [Area::WHOLE];
    // The hourly one: what it found is looked for again soon.
    table.told(F, walked(open(true), secs(100)), secs(0));
    table.told(F, doubting(&doubts, Duration::ZERO), secs(0));
    assert_eq!(due(&mut table, false).0, secs(2));
    table.told(F, walked(open(true), secs(100)), secs(102));
    table.told(F, doubting(&doubts, Duration::ZERO), secs(102));
    assert_eq!(due(&mut table, false).0, secs(502));
    // Settled, and the hourly one is none of them any more.
    table.told(F, walked(open(true), secs(100)), secs(602));
    table.told(F, doubting(&[], Duration::ZERO), secs(602));
    assert_eq!(due(&mut table, false).1, [(F, Scan::Walk)]);
    table.told(F, walked(open(true), secs(100)), secs(10_000));
    table.told(F, doubting(&[dir("a")], Duration::ZERO), secs(10_000));
    assert_eq!(due(&mut table, false).0, secs(10_002));
}

#[test]
fn a_scan_of_the_whole_folder_that_failed_is_made_again_soon() {
    let mut table = Timetable::default();
    let mut now = secs(0);
    table.told(F, failed(Duration::ZERO), now);
    for pause in [60, 120, 240, 480, 600, 600] {
        assert_eq!(due(&mut table, false).0, now + secs(pause));
        now += secs(pause);
        table.told(F, failed(Duration::ZERO), now);
    }
    table.told(F, failed(secs(200)), now);
    assert_eq!(
        due(&mut table, false).0,
        now + secs(1_000),
        "200 s ended later"
    );
    table.told(F, walked(open(true), secs(1)), now);
    assert_eq!(due(&mut table, false).0, now + secs(3_600));
}

#[test]
fn a_folder_that_closes_is_tried_after_a_minute_however_long_its_scans_took() {
    let mut table = Timetable::default();
    table.told(F, walked(open(true), secs(1_800)), secs(0));
    let closed = Report {
        stands: Stands::default(),
        ..Report::default()
    };
    table.told(F, closed, secs(10_000));
    assert_eq!(table.next(false), Some(secs(10_060)));
}

/// The bug it guards against: with a scan of ten minutes, a folder that somebody
/// closed after each was scanned nearly all the time.
#[test]
fn tm_22_a_folder_that_opens_and_closes_again_and_again_rests_between() {
    let mut table = Timetable::default();
    let took = secs(600);
    let mut now = secs(0);
    let mut scanned = secs(0);
    for _ in 0..20 {
        // Opened, scanned again for the watcher, and closed as that ends.
        for stands in [open(true), Stands::default()] {
            now += took;
            scanned += took;
            table.told(F, walked(stands, took), now);
        }
        (now, _) = due(&mut table, false);
    }
    assert_eq!(scanned * 5, now);
}

/// The bug it guards against: a drive that was back was looked for only after days,
/// if its folder had been scanned for the watcher all day long.
#[test]
fn what_scans_for_the_watcher_took_puts_nothing_off_for_days() {
    let mut table = Timetable::default();
    let took = secs(600);
    let mut now = secs(0);
    for _ in 0..72 {
        now += took * 2;
        table.told(F, walked(open(true), took), now);
    }
    let closed = Report {
        stands: Stands::default(),
        ..Report::default()
    };
    table.told(F, closed, now);
    assert_eq!(table.next(false), Some(now + took * 12));
    // A short one, as of a folder that is not there, ends no rest.
    table.told(F, walked(Stands::default(), Duration::ZERO), now);
    assert_eq!(table.next(false), Some(now + took * 12));
}

#[test]
fn a_folder_that_settles_waits_for_nothing_but_the_hour() {
    let mut table = Timetable::default();
    table.told(F, doubting(&[dir("a")], Duration::ZERO), secs(0));
    table.told(F, doubting(&[], Duration::ZERO), secs(1));
    assert_eq!(table.next(false), Some(secs(3_600)));
}
