// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! When a file that is not there was deleted (`crate::walks`).

use super::*;
use crate::disk::{Ticket, Trouble};
use crate::rules::{crafted, plant_and_restart};
use crate::walks::PAGE;

mod directories;
mod waits;

/// Just before the next listing that a report brings.
const NOT_YET: Duration = APART.saturating_sub(Duration::from_millis(1));

/// Node 1's disk reports what is at `path`, caused by an event that named it if
/// it is `named`; no time passes.
fn says_of(net: &mut Net, path: &str, named: bool) {
    let seen = files(net).seen(&(folder(), path.to_owned()));
    let event = DiskEvent::Report {
        folder: folder(),
        path: path.to_owned(),
        seen,
        named,
    };
    net.with(1, |e, cx| e.disk_event(cx, event));
}

fn paths(net: &Net, i: usize) -> Vec<String> {
    versions(net, i).into_iter().map(|(path, _)| path).collect()
}

/// Whether node 1 looks for something that may be gone, or walks its folder.
fn seeks(net: &mut Net) -> bool {
    !net.nodes[1].engine.local.pending(folder()).walks.idle()
}

#[test]
fn a_file_is_deleted_once_two_listings_apart_and_a_look_missed_it() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    files(&mut net).log.clear();
    edit(&mut net, "a", None);
    says_of(&mut net, "a", false);
    net.settle();
    assert_eq!(files(&mut net).log, ["list"]);
    assert_eq!(paths(&net, 0), ["a"], "missed once");
    net.advance(NOT_YET);
    assert_eq!(times(&net, "list"), 1);
    assert_eq!(paths(&net, 0), ["a"]);
    net.advance(APART);
    assert_eq!(files(&mut net).log, ["list", "list", "look"]);
    assert_eq!(paths(&net, 0), [""; 0]);
    settled(&net);
}

#[test]
fn a_file_saved_by_deleting_the_old_one_first_is_never_deleted_elsewhere() {
    // The bug: one look between the two steps wrote a deletion.
    for waits in [Duration::ZERO, NOT_YET] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        let before = net.nodes[0].engine.folder(&folder()).unwrap().records;
        edit(&mut net, "a", None);
        says_of(&mut net, "a", false);
        net.advance(waits);
        edit(&mut net, "a", file(b"two"));
        says_of(&mut net, "a", false);
        net.advance(LOCAL_RETRY);
        assert_eq!(versions(&net, 0), [("a".to_owned(), 1)]);
        let after = net.nodes[0].engine.folder(&folder()).unwrap().records;
        assert_eq!(after.len(), before.len(), "the new version alone");
        settled(&net);
    }
}

#[test]
fn a_file_that_is_back_before_the_second_listing_starts_the_proof_again() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    edit(&mut net, "a", None);
    says_of(&mut net, "a", false);
    net.advance(NOT_YET);
    // Nobody reports it: the listing finds it.
    edit(&mut net, "a", file(b"one"));
    net.advance(LOCAL_RETRY);
    assert_eq!(paths(&net, 0), ["a"]);
    assert!(!seeks(&mut net));
    settled(&net);
    edit(&mut net, "a", None);
    says_of(&mut net, "a", false);
    net.settle();
    assert_eq!(
        paths(&net, 0),
        ["a"],
        "what was missed before counts no more"
    );
    net.advance(LOCAL_RETRY);
    assert_eq!(paths(&net, 0), [""; 0]);
}

/// Bug: a file was missed once, and then a link hid it and went with all around it. The
/// file waited to be put back until its directory was proven gone, which it could not
/// be with the file hidden in it, and the engine looked at every file around it over
/// and over.
#[test]
fn a_hidden_file_does_not_wait_for_its_directory_to_be_proven_gone() {
    for recorded in [false, true] {
        let mut net = pair(1);
        for dir in ["p", "p/a/x"].iter().take(1 + usize::from(recorded)) {
            net.with(0, |e, cx| e.mkdir(cx, folder(), dir, 1)).unwrap();
        }
        send(&mut net, "p/a/x/f", b"one");
        edit(&mut net, "p/a", None);
        says_of(&mut net, "p/a/x/f", false);
        net.settle();
        let doubts = |net: &mut Net| {
            let pending = net.nodes[1].engine.local.pending(folder());
            pending.walks.doubts("p/a/x/f")
        };
        assert!(doubts(&mut net), "missed once");
        files(&mut net).link(folder(), "p/a");
        says_of(&mut net, "p/a", false);
        net.settle();
        let f = &net.nodes[1].engine.folders[&folder()];
        assert!(f.disk.is_unseen("p/a/x/f"));
        edit(&mut net, "p/a", None);
        files(&mut net).log.clear();
        net.advance(Duration::from_secs(600));
        assert_eq!(on_disk(&net, "p/a/x/f"), file(b"one"));
        assert!(!doubts(&mut net) && !seeks(&mut net));
        let looks = times(&net, "look");
        assert!(looks < 40, "{looks}, recorded {recorded}");
        settled(&net);
    }
}

#[test]
fn a_file_that_the_last_look_finds_is_not_deleted() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    edit(&mut net, "a", None);
    files(&mut net).by_hand = true;
    says_of(&mut net, "a", false);
    for _ in 0..2 {
        step(&mut net);
        net.advance(APART);
    }
    edit(&mut net, "a", file(b"one"));
    files(&mut net).by_hand = false;
    net.advance(LOCAL_RETRY);
    assert_eq!(paths(&net, 0), ["a"]);
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    assert!(!seeks(&mut net));
    settled(&net);
}

#[test]
fn what_went_while_its_directory_was_away_is_noticed_once_that_is_back() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    send(&mut net, "d/a", b"one");
    send(&mut net, "d/b", b"two");
    edit(&mut net, "d", None);
    says_of(&mut net, "d", false);
    net.advance(NOT_YET);
    edit(&mut net, "d/a", file(b"one"));
    // Nobody reports `d/b`.
    net.advance(LOCAL_RETRY * 2);
    assert_eq!(paths(&net, 0), ["d", "d/a"]);
    settled(&net);
}

#[test]
fn a_change_that_a_listing_for_another_file_shows_is_taken_up() {
    // The bug: the disk had told of it, in that listing, and never did again.
    let mut net = pair(1);
    send(&mut net, "d/a", b"one");
    send(&mut net, "d/b", b"two");
    edit(&mut net, "d/a", None);
    edit(&mut net, "d/b", file(b"changed"));
    edit(&mut net, "d/c", file(b"new"));
    says_of(&mut net, "d/a", false);
    net.advance(LOCAL_RETRY);
    assert_eq!(paths(&net, 0), ["d/b", "d/c"]);
    assert_eq!(content(&net, 0, "d/b"), b"changed");
    settled(&net);
}

#[test]
fn a_directory_with_no_record_that_was_proven_gone_keeps_no_file_waiting() {
    // The bug: its mark stayed, and what came for it later waited without end.
    let mut net = pair(1);
    send(&mut net, "x/a", b"one");
    send(&mut net, "x/y/b", b"two");
    edit(&mut net, "x", None);
    for path in ["x/a", "x/y/b"] {
        says_of(&mut net, path, false);
    }
    net.advance(LOCAL_RETRY * 2);
    assert_eq!(paths(&net, 0), [""; 0]);
    send(&mut net, "x/y/c", b"new");
    assert_eq!(on_disk(&net, "x/y/c"), file(b"new"));
    settled(&net);
}

#[test]
fn a_file_from_elsewhere_waits_until_the_deletion_above_it_is_settled() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    send(&mut net, "d/a", b"one");
    edit(&mut net, "d", None);
    says_of(&mut net, "d", false);
    write(&mut net, 0, "d/b", b"two").unwrap();
    net.settle();
    assert_eq!(on_disk(&net, "d"), None, "it would hide that `d` is gone");
    net.advance(LOCAL_RETRY * 3);
    assert_eq!(on_disk(&net, "d/b"), file(b"two"));
    assert_eq!(on_disk(&net, "d/a"), None);
    assert_eq!(paths(&net, 0), ["d/b"]);
    settled(&net);
}

#[test]
fn a_start_walks_the_folder_and_looks_at_nothing_that_did_not_change() {
    let mut net = pair(1);
    let count = 3 * PAGE as usize;
    for n in 0..count {
        send(&mut net, &format!("f{n:02}"), format!("of {n}").as_bytes());
    }
    // Things on the first, the last and a page between.
    for path in ["f00", "f11", "f23"] {
        edit(&mut net, path, None);
    }
    edit(&mut net, "f05", file(b"other"));
    files(&mut net).log.clear();
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    net.settle();
    // The 21 that are left take three pages.
    assert_eq!(times(&net, "list"), 3);
    assert_eq!((times(&net, "look"), times(&net, "read")), (1, 1));
    net.advance(LOCAL_RETRY);
    net.connect(0, 1);
    net.advance(LOCAL_RETRY);
    let left = paths(&net, 0);
    assert_eq!(left.len(), count - 3);
    assert!(
        ["f00", "f11", "f23"]
            .iter()
            .all(|p| !left.contains(&(*p).to_owned()))
    );
    assert_eq!(times(&net, "read"), 1);
    settled(&net);
}

#[test]
fn a_walk_that_the_disk_ended_begins_again() {
    for outcome in [
        Outcome::Cannot(Refusal::NoWalk),
        Outcome::Later(Delay::Busy),
    ] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        net.restart(1, config(1, vec![folder_key(1, 1)]));
        edit(&mut net, "a", None);
        says(&mut net, "list", outcome);
        files(&mut net).log.clear();
        net.settle();
        assert_eq!(files(&mut net).log, ["list"]);
        assert!(net.nodes[1].engine.local_changes_pending());
        net.advance(LOCAL_RETRY + APART);
        assert_eq!(files(&mut net).log, ["list", "list", "list", "look"]);
        net.connect(0, 1);
        assert_eq!(paths(&net, 0), [""; 0]);
        settled(&net);
    }
}

#[test]
fn a_folder_that_is_back_is_walked_afresh() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    send(&mut net, "b", b"two");
    edit(&mut net, "a", None);
    says_of(&mut net, "a", false);
    let stands = |net: &mut Net, trouble| net.stands(1, folder(), trouble);
    stands(&mut net, Some(Trouble::Gone));
    net.advance(LOCAL_RETRY);
    edit(&mut net, "b", None);
    stands(&mut net, None);
    net.settle();
    assert_eq!(paths(&net, 0), ["a", "b"], "missed once since");
    net.advance(LOCAL_RETRY);
    assert_eq!(paths(&net, 0), [""; 0]);
    settled(&net);
}

#[test]
fn a_file_that_an_event_named_is_read_though_its_stamp_is_the_same() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    files(&mut net).edited = true;
    files(&mut net).tear(folder(), "a", b"two");
    files(&mut net).log.clear();
    says_of(&mut net, "a", false);
    net.advance(LOCAL_RETRY);
    assert_eq!(files(&mut net).log, [""; 0], "nothing says that it changed");
    says_of(&mut net, "a", true);
    net.advance(LOCAL_RETRY);
    assert_eq!(files(&mut net).log, ["read"]);
    assert_eq!(content(&net, 0, "a"), b"two");
    settled(&net);
    says_of(&mut net, "a", false);
    net.advance(LOCAL_RETRY);
    assert_eq!(times(&net, "read"), 1, "it is known again");
}

#[test]
fn a_report_of_what_is_known_needs_no_turn_but_one_of_a_missing_file_a_look() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    send(&mut net, "b", b"two");
    files(&mut net).by_hand = true;
    says_of(&mut net, "b", true);
    says_of(&mut net, "a", false);
    assert_eq!(files(&mut net).asked.len(), 1, "the read of the other");
    let pending = net.nodes[1].engine.local.pending(folder());
    assert!(!pending.seeks("a"));
    files(&mut net).by_hand = false;
    net.advance(LOCAL_RETRY);
    edit(&mut net, "a", None);
    says_of(&mut net, "a", false);
    edit(&mut net, "a", file(b"new"));
    files(&mut net).log.clear();
    says_of(&mut net, "a", false);
    // The report may be from before it was missed.
    assert_eq!(files(&mut net).log[..2], ["look", "read"]);
}

#[test]
fn more_files_named_than_are_kept_are_all_read() {
    let mut net = pair(1);
    let count = crate::local::MAX_WAITING + 2;
    for n in 0..count {
        write(&mut net, 0, &format!("{n:03}"), b"one").unwrap();
    }
    net.advance(LOCAL_RETRY);
    files(&mut net).log.clear();
    files(&mut net).by_hand = true;
    for n in 0..count {
        let path = format!("{n:03}");
        files(&mut net).tear(folder(), &path, b"two");
        says_of(&mut net, &path, true);
        let named = &net.nodes[1].engine.local.pending(folder()).named;
        assert!(named.len() <= crate::local::MAX_WAITING);
        // The first has its turn at once.
        assert!(n >= crate::local::MAX_WAITING || named.len() >= n, "{n}");
    }
    files(&mut net).by_hand = false;
    net.advance(LOCAL_RETRY * 2);
    for n in 0..count {
        assert_eq!(content(&net, 0, &format!("{n:03}")), b"two", "{n}");
    }
    settled(&net);
}

#[test]
fn a_device_that_may_write_nothing_down_looks_for_no_missing_file() {
    let mut net = pair(2);
    send(&mut net, "a", b"one");
    edit(&mut net, "a", None);
    files(&mut net).log.clear();
    says_of(&mut net, "a", false);
    net.advance(LOCAL_RETRY);
    assert_eq!(times(&net, "list"), 0);
    assert!(!seeks(&mut net));
    assert_eq!(paths(&net, 0), ["a"]);
}

#[test]
fn a_file_seen_again_after_the_listings_is_not_deleted_by_the_look_under_way() {
    // The bug: only a look that found the file ended the proof, not a report.
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    edit(&mut net, "a", None);
    files(&mut net).by_hand = true;
    says_of(&mut net, "a", false);
    for _ in 0..2 {
        step(&mut net);
        net.advance(APART);
    }
    let (_, last) = files(&mut net).asked.front().unwrap();
    assert_eq!(last.action.name(), "look");
    edit(&mut net, "a", file(b"two"));
    says_of(&mut net, "a", false);
    edit(&mut net, "a", None);
    files(&mut net).by_hand = false;
    net.settle();
    assert_eq!(paths(&net, 0), ["a"]);
    net.advance(LOCAL_RETRY * 2);
    assert_eq!(paths(&net, 0), [""; 0], "gone after all");
    settled(&net);
}

#[test]
fn a_file_seen_again_between_the_listings_starts_the_count_again() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    edit(&mut net, "a", None);
    says_of(&mut net, "a", false);
    net.advance(NOT_YET);
    edit(&mut net, "a", file(b"two"));
    files(&mut net).by_hand = true;
    says_of(&mut net, "a", false);
    edit(&mut net, "a", None);
    files(&mut net).by_hand = false;
    net.settle();
    net.advance(APART);
    assert_eq!(paths(&net, 0), ["a"], "missed once since");
    net.advance(LOCAL_RETRY * 2);
    assert_eq!(paths(&net, 0), [""; 0]);
    settled(&net);
}

#[test]
fn a_look_put_off_since_a_file_is_being_saved_starts_the_count_again() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    edit(&mut net, "a", None);
    says(&mut net, "look", Outcome::Later(Delay::Busy));
    says_of(&mut net, "a", false);
    net.advance(APART);
    assert!(files(&mut net).upset.is_none(), "looked at");
    files(&mut net).log.clear();
    net.advance(LOCAL_RETRY * 3);
    assert_eq!(paths(&net, 0), [""; 0]);
    let log = &files(&mut net).log;
    assert_eq!(log, &["look", "list", "list", "look"], "all of it again");
    settled(&net);
}

#[test]
fn a_folder_hidden_whole_deletes_nothing_at_the_next_start() {
    // The bug: the walk marked nothing in such a folder, and at the next start
    // the disk no longer knew.
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    send(&mut net, "b", b"two");
    edit(&mut net, "a", None);
    for unsure in [true, false] {
        files(&mut net).unsure = unsure;
        net.restart(1, config(1, vec![folder_key(1, 1)]));
        net.settle();
        net.advance(LOCAL_RETRY * 4);
    }
    net.connect(0, 1);
    net.advance(LOCAL_RETRY * 4);
    assert_eq!(paths(&net, 0), ["a", "b"]);
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    settled(&net);
}

#[test]
fn what_was_in_a_directory_that_a_file_nobody_may_read_replaced_is_deleted() {
    // The bug: each listing that found the file started the count again.
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    send(&mut net, "d/a", b"one");
    edit(&mut net, "d", None);
    edit(&mut net, "d", file(b"private"));
    files(&mut net).log.clear();
    for path in ["d", "d/a"] {
        says(&mut net, "read", Outcome::Cannot(Refusal::Denied));
        says_of(&mut net, path, false);
        net.settle();
    }
    for _ in 0..8 {
        says(&mut net, "read", Outcome::Cannot(Refusal::Denied));
        net.advance(APART);
    }
    assert_eq!(paths(&net, 0), ["d"]);
    assert!(!seeks(&mut net));
    assert!(times(&net, "list") <= 6, "{}", times(&net, "list"));
}

#[test]
fn files_that_wait_for_a_deletion_above_them_do_not_stop_the_walk() {
    // The bug: a walk waited for room, and what filled it for the round that
    // was not made during a walk.
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    write(&mut net, 0, "d/a", b"one").unwrap();
    let max = crate::local::MAX_WAITING;
    let other = |n: usize| format!("z{n:04}");
    for n in 0..2 * max {
        write(&mut net, 0, &other(n), b"z").unwrap();
    }
    net.advance(LOCAL_RETRY * 4);
    settled(&net);
    edit(&mut net, "d", None);
    for n in 0..2 * max {
        // Put back from a backup: each has another stamp.
        edit(&mut net, &other(n), file(b"z"));
    }
    files(&mut net).by_hand = true;
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    for n in 0..max {
        write(&mut net, 0, &format!("d/n{n:04}"), b"new").unwrap();
    }
    step(&mut net); // The first page misses `d`.
    net.connect(0, 1);
    net.settle();
    files(&mut net).by_hand = false;
    for _ in 0..40 {
        net.advance(LOCAL_RETRY);
    }
    assert!(!paths(&net, 0).contains(&"d/a".to_owned()));
    assert_eq!(on_disk(&net, "d/n0000"), file(b"new"));
    settled(&net);
}

#[test]
fn a_directory_that_was_back_for_a_moment_is_still_deleted() {
    // The bug: what was seen in it ended the search for it, and the disk had
    // told already that it is gone.
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    net.advance(LOCAL_RETRY);
    edit(&mut net, "d", None);
    says_of(&mut net, "d", false);
    net.advance(NOT_YET);
    edit(&mut net, "d/new", file(b"new"));
    files(&mut net).by_hand = true;
    says_of(&mut net, "d/new", false);
    edit(&mut net, "d", None);
    files(&mut net).by_hand = false;
    net.settle();
    says_of(&mut net, "d/new", false);
    net.advance(LOCAL_RETRY * 2);
    assert_eq!(paths(&net, 0), [""; 0]);
    settled(&net);
}

#[test]
fn a_folder_hidden_whole_hides_nothing_that_the_walk_found() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    send(&mut net, "b", b"two");
    edit(&mut net, "b", None);
    files(&mut net).unsure = true;
    files(&mut net).by_hand = true;
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    step(&mut net);
    assert!(!of(&net).is_unseen("a") && of(&net).is_unseen("b"));
}

#[test]
fn a_directory_that_was_back_before_the_walk_came_to_it_is_still_deleted() {
    let mut net = pair(1);
    for n in 0..=PAGE {
        write(&mut net, 0, &format!("a{n:03}"), b"a").unwrap();
    }
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    net.advance(LOCAL_RETRY);
    edit(&mut net, "d", None);
    files(&mut net).by_hand = true;
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    step(&mut net);
    edit(&mut net, "d/new", file(b"new"));
    says_of(&mut net, "d/new", false);
    edit(&mut net, "d", None);
    files(&mut net).by_hand = false;
    step(&mut net);
    files(&mut net).by_hand = false;
    net.connect(0, 1);
    net.advance(LOCAL_RETRY * 4);
    assert!(!paths(&net, 0).contains(&"d".to_owned()));
    settled(&net);
}

#[test]
fn a_look_that_fails_beneath_a_directory_gone_does_not_end_the_search_for_it() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    net.advance(LOCAL_RETRY);
    edit(&mut net, "d", None);
    files(&mut net).by_hand = true;
    says_of(&mut net, "d", false);
    says_of(&mut net, "d/x", false);
    files(&mut net).by_hand = false;
    says(&mut net, "look", Outcome::Later(Delay::Io));
    net.settle();
    net.advance(LOCAL_RETRY * 4);
    assert!(files(&mut net).upset.is_none());
    assert_eq!(paths(&net, 0), [""; 0]);
    settled(&net);
}

#[test]
fn a_name_this_device_cannot_store_does_not_keep_its_directory() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    net.advance(LOCAL_RETRY);
    says(&mut net, "look", Outcome::Seen(Seen::Unseen));
    send(&mut net, "d/bad", b"one");
    assert!(files(&mut net).upset.is_none());
    assert_eq!(on_disk(&net, "d/bad"), None);
    edit(&mut net, "d", None);
    says(&mut net, "look", Outcome::Seen(Seen::Unseen));
    says_of(&mut net, "d", false);
    net.advance(LOCAL_RETRY * 10);
    assert!(!paths(&net, 0).contains(&"d".to_owned()));
}

#[test]
fn a_walk_begun_too_soon_proves_nothing_however_late_its_page_comes() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    edit(&mut net, "a", None);
    files(&mut net).by_hand = true;
    says_of(&mut net, "a", false);
    net.nodes[1].engine.local.pending(folder()).walks.owe();
    // The round misses it, and the walk is asked for at once.
    step(&mut net);
    let walk = &files(&mut net).asked.front().unwrap().1.action;
    assert!(matches!(walk, Action::List { deep: true, .. }));
    net.advance(APART * 2);
    step(&mut net);
    assert!(
        !net.nodes[1]
            .engine
            .local
            .pending(folder())
            .walks
            .is_gone("a")
    );
}

/// Hands node 1 the answer made before.
fn hand(net: &mut Net, answer: (Ticket, Outcome)) {
    let (ticket, outcome) = answer;
    net.with(1, |e, cx| {
        e.disk_event(cx, DiskEvent::Answer { ticket, outcome })
    });
}

#[test]
fn a_file_that_a_walk_saw_hidden_is_looked_at_and_seen_again() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    files(&mut net).link(folder(), "a");
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    let page = files(&mut net).answer().unwrap();
    edit(&mut net, "a", file(b"one"));
    hand(&mut net, page);
    net.settle();
    net.advance(LOCAL_RETRY * 3);
    assert!(!of(&net).is_unseen("a"));
}

#[test]
fn a_file_of_a_folder_hidden_whole_is_looked_at_and_seen_again() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    edit(&mut net, "a", None);
    files(&mut net).unsure = true;
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    let page = files(&mut net).answer().unwrap();
    files(&mut net).unsure = false;
    hand(&mut net, page);
    net.settle();
    net.advance(LOCAL_RETRY * 3);
    assert_eq!(on_disk(&net, "a"), file(b"one"));
}

#[test]
fn a_file_whose_folder_was_hidden_whole_in_a_round_is_put_back() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    edit(&mut net, "a", None);
    files(&mut net).by_hand = true;
    says_of(&mut net, "a", false);
    files(&mut net).unsure = true;
    // The listing.
    step(&mut net);
    files(&mut net).unsure = false;
    files(&mut net).by_hand = false;
    net.settle();
    net.advance(LOCAL_RETRY * 3);
    assert_eq!(paths(&net, 0), ["a"]);
}

#[test]
fn what_was_in_one_directory_costs_no_listing_for_each_directory_in_it() {
    // The bug: the folder was listed again for each of them, if no record made
    // the one they were in.
    let mut net = pair(1);
    for n in 0..20 {
        write(&mut net, 0, &format!("d/s{n}/t/f"), b"one").unwrap();
    }
    net.advance(LOCAL_RETRY);
    edit(&mut net, "d", None);
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    net.connect(0, 1);
    net.advance(LOCAL_RETRY * 4);
    assert_eq!(paths(&net, 0), [""; 0]);
    let lists = times(&net, "list");
    assert!(lists < 12, "{lists}");
    settled(&net);
}

#[test]
fn the_second_listing_does_not_wait_for_a_long_file_to_be_written() {
    let mut net = pair(1);
    send(&mut net, "gone", b"one");
    edit(&mut net, "gone", None);
    says_of(&mut net, "gone", false);
    net.settle();
    files(&mut net).by_hand = true;
    write(&mut net, 0, "a", &crate::testkit::noise(9, 300_000)).unwrap();
    net.settle();
    let asked = |net: &mut Net| files(net).asked.front().map(|(_, r)| r.action.name());
    for _ in 0..100 {
        if asked(&mut net) == Some("fill") {
            break;
        }
        step(&mut net);
    }
    assert_eq!(asked(&mut net), Some("fill"));
    net.advance(APART);
    step(&mut net);
    assert_eq!(asked(&mut net), Some("list"));
}

#[test]
fn a_file_gone_with_a_directory_that_a_peer_deleted_first_is_deleted_too() {
    // The bug: the look at the directory was to settle the file. The peer's
    // deletion of the directory came before it and did not cover the file,
    // which was then never looked at.
    for until_proven in [true, false] {
        let mut net = pair(1);
        net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
        send(&mut net, "d/a", b"one");
        net.disconnect(0, 1);
        edit(&mut net, "d/b", file(b"two"));
        says_of(&mut net, "d/b", false);
        net.advance(LOCAL_RETRY);
        net.with(0, |e, cx| e.delete(cx, folder(), "d", 0)).unwrap();
        edit(&mut net, "d", None);
        files(&mut net).by_hand = true;
        says_of(&mut net, "d", false);
        let proven = |net: &mut Net| {
            let pending = net.nodes[1].engine.local.pending(folder());
            assert!(pending.walks.doubts("d"));
            pending.walks.is_gone("d")
        };
        for _ in 0..20 {
            if !until_proven || proven(&mut net) {
                break;
            }
            step(&mut net);
            net.advance(APART / 4);
        }
        assert_eq!(proven(&mut net), until_proven);
        net.connect(0, 1);
        files(&mut net).by_hand = false;
        net.advance(LOCAL_RETRY * 4);
        assert_eq!(paths(&net, 0), [""; 0], "{until_proven}");
        assert_eq!(paths(&net, 1), [""; 0], "{until_proven}");
        let kept = &net.nodes[1].engine.folders[&folder()].disk.unsure;
        assert!(kept.is_empty(), "{until_proven}");
        settled(&net);
    }
}

#[test]
fn a_deletion_does_not_cover_the_same_content_put_there_again_elsewhere() {
    // The bug: the version of another device that came during the proof was
    // taken to be on the disk, since it held what the deleted file had held.
    // The deletion then took it from every device. The file is empty, so that
    // its content is here as soon as its record is.
    for (gone, told) in [("d/a", "d/a"), ("d", "d"), ("d", "d/s/f")] {
        let mut net = pair(1);
        for dir in ["d", "d/s"] {
            net.with(0, |e, cx| e.mkdir(cx, folder(), dir, 0)).unwrap();
        }
        send(&mut net, "d/s/f", b"one");
        send(&mut net, "d/a", b"");
        net.disconnect(0, 1);
        write(&mut net, 0, "d/a", b"two").unwrap();
        let last = write(&mut net, 0, "d/a", b"").unwrap();
        edit(&mut net, gone, None);
        says_of(&mut net, told, false);
        // Until what was told is listed for the first time, the directories
        // above it with it.
        net.advance(Duration::ZERO);
        net.connect(0, 1);
        let held = net.nodes[1].engine.files(&folder());
        let came = held.iter().any(|f| f.current == Some(last));
        assert!(came && seeks(&mut net), "{gone} {told}: before the proof");
        net.advance(LOCAL_RETRY * 4);
        assert_eq!(on_disk(&net, "d/a"), file(b""), "{gone} {told}");
        assert!(paths(&net, 0).contains(&"d/a".to_owned()), "{gone} {told}");
        settled(&net);
    }
}

#[test]
fn nothing_is_kept_of_what_was_in_a_directory_that_is_gone() {
    // The bug: each file that was in it was kept as one to be looked at.
    // A round finds the file in its place, or a walk.
    for (now, told, walks) in [
        (None, "d", false),
        (file(b"new"), "d/0", false),
        (file(b"new"), "d", true),
    ] {
        let mut net = pair(1);
        net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
        for n in 0..5 {
            send(&mut net, &format!("d/{n}"), b"one");
        }
        edit(&mut net, "d", None);
        edit(&mut net, "d", now.clone());
        if walks {
            net.nodes[1].engine.local.pending(folder()).walks.owe();
            net.advance(LOCAL_RETRY);
        } else {
            says_of(&mut net, told, false);
        }
        net.advance(LOCAL_RETRY * 2);
        assert_eq!(paths(&net, 0).len(), usize::from(now.is_some()));
        let kept = &net.nodes[1].engine.folders[&folder()].disk.unsure;
        assert!(kept.is_empty(), "{told}, {walks}");
    }
}

#[test]
fn a_file_the_engine_puts_back_is_not_missed_by_the_walk_under_way() {
    let mut net = pair(1);
    let count = 6 * PAGE as usize;
    for n in 0..count {
        send(&mut net, &format!("f{n:02}"), b"one");
    }
    send(&mut net, "z", b"one");
    files(&mut net).link(folder(), "z");
    report(&mut net, "z");
    assert!(of(&net).is_unseen("z"));
    files(&mut net).log.clear();
    files(&mut net).by_hand = true;
    net.nodes[1].engine.local.pending(folder()).walks.owe();
    edit(&mut net, "z", None);
    net.advance(LOCAL_RETRY);
    says_of(&mut net, "z", false);
    for _ in 0..12 {
        if on_disk(&net, "z").is_none() {
            step(&mut net);
        }
    }
    assert_eq!(on_disk(&net, "z"), file(b"one"));
    assert!((1..6).contains(&times(&net, "list")));
    // Gone again, and nobody has told yet.
    edit(&mut net, "z", None);
    files(&mut net).by_hand = false;
    net.settle();
    assert!(times(&net, "list") >= 6);
    assert!(!seeks(&mut net));
}

#[test]
fn what_the_engine_was_to_leave_is_forgotten_once_a_person_has_a_file_there() {
    // Else that file, deleted again, would pass for what the engine left. One of
    // another size is no version it knows, and is written down at once.
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    says(&mut net, "archive", Outcome::Later(Delay::Busy));
    net.with(0, |e, cx| e.delete(cx, folder(), "a", 1)).unwrap();
    net.settle();
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    assert!(of(&net).left.contains_key("a"));
    edit(&mut net, "a", file(b"two"));
    net.nodes[1].cx.storage.commit_fails = true;
    report(&mut net, "a");
    assert!(of(&net).left.is_empty());
    net.nodes[1].cx.storage.commit_fails = false;
    net.advance(LOCAL_RETRY * 2);
    assert_eq!(versions(&net, 0), [("a".to_owned(), 1)]);
    edit(&mut net, "a", None);
    says_of(&mut net, "a", false);
    net.advance(LOCAL_RETRY * 2);
    assert_eq!(on_disk(&net, "a"), None);
    assert_eq!(paths(&net, 0), [""; 0]);
    settled(&net);
}

#[test]
fn what_a_listing_for_another_file_shows_hidden_is_not_deleted() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    send(&mut net, "b", b"two");
    edit(&mut net, "a", None);
    files(&mut net).link(folder(), "b");
    files(&mut net).log.clear();
    says_of(&mut net, "a", false);
    net.settle();
    assert_eq!(times(&net, "list"), 1);
    assert!(of(&net).is_unseen("b"));
    edit(&mut net, "b", None);
    says_of(&mut net, "b", false);
    net.advance(LOCAL_RETRY * 2);
    assert_eq!(on_disk(&net, "b"), file(b"two"));
    assert_eq!(paths(&net, 0), ["b"]);
    settled(&net);
}

#[test]
fn a_directory_that_is_back_starts_the_count_again_for_what_was_in_it() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    send(&mut net, "d/a", b"one");
    edit(&mut net, "d/a", None);
    says_of(&mut net, "d/a", false);
    net.settle();
    edit(&mut net, "d", None);
    says_of(&mut net, "d", false);
    net.advance(APART);
    edit(&mut net, "d", DIRECTORY);
    // One listing finds the directory, and the next misses the file.
    let lists = times(&net, "list");
    net.advance(APART * 2);
    assert!(times(&net, "list") >= lists + 2);
    assert_eq!(paths(&net, 0), ["d", "d/a"], "missed once since");
    net.advance(LOCAL_RETRY * 2);
    assert_eq!(paths(&net, 0), ["d"]);
    settled(&net);
}

#[test]
fn deletions_of_a_directory_sent_over_and_over_do_not_hold_up_a_persons() {
    // The bug: each began the search for the directory again, and had every
    // file that was in it looked at.
    const SENT: u8 = 12;
    let mut configs = vec![
        config(0, vec![folder_key(1, 1)]),
        config(1, vec![folder_key(1, 1)]),
    ];
    configs.extend((2..2 + SENT).map(|n| config(n, vec![folder_key(1, 2)])));
    let mut net = Net::new(configs);
    net.nodes[1].cx.files.edited = true;
    // None covers a file.
    for n in 2..2 + SENT {
        let sent = crafted("d", 0x90 + n, 1_767_225_600_000_000, &[], None);
        let config = config(n, vec![folder_key(1, 2)]);
        plant_and_restart(&mut net, usize::from(n), &[sent], config);
    }
    net.connect(0, 1);
    let files_in = 4;
    for n in 0..files_in {
        send(&mut net, &format!("d/{n}"), b"one");
    }
    assert_eq!(paths(&net, 0).len(), files_in);
    edit(&mut net, "d", None);
    files(&mut net).log.clear();
    says_of(&mut net, "d/0", false);
    for n in 2..2 + usize::from(SENT) {
        net.connect(1, n);
        net.advance(APART / 2);
    }
    assert_eq!(paths(&net, 0), [""; 0]);
    let looks = times(&net, "look");
    assert!(looks <= 3 * files_in, "{looks}");
}

#[test]
fn a_file_seen_again_as_it_was_is_no_longer_unseen() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    // A link was over the file, which has its old stamp again.
    let event = DiskEvent::Report {
        folder: folder(),
        path: "a".to_owned(),
        seen: Seen::Foreign,
        named: false,
    };
    net.with(1, |e, cx| e.disk_event(cx, event));
    net.settle();
    assert!(of(&net).is_unseen("a"));
    says_of(&mut net, "a", false);
    net.advance(LOCAL_RETRY);
    assert!(!of(&net).is_unseen("a"));
    settled(&net);
}

/// What the file at `path` holds on node `i`, by its records.
fn content(net: &Net, i: usize, path: &str) -> Vec<u8> {
    let n = &net.nodes[i];
    let files = n.engine.files(&folder());
    let hash = files.iter().find(|f| f.path == path).unwrap().current;
    let read = n.engine.read_file(&n.cx.storage, &folder(), &hash.unwrap());
    read.unwrap()
}

/// The bug: the directory that the engine had made before a file took its place
/// still passed for its own, so what was in the new one was never written down,
/// and no issue said so.
#[test]
fn a_file_saved_in_a_directory_that_was_a_file_for_a_while_is_sent() {
    for n in 0..64u32 {
        let on = |bit: u32| n & (1 << bit) != 0;
        let mut net = pair(1);
        send(&mut net, "d/a", b"");
        // More than one directory is replaced.
        if on(0) {
            send(&mut net, "d/s/g", b"");
        }
        // Node 0 is away meanwhile.
        if on(1) {
            net.disconnect(0, 1);
        }
        let mut told = net.nodes[1].cx.files.paths(&folder());
        // What is beneath is reported first.
        if on(2) {
            told.reverse();
        }
        edit(&mut net, "d", None);
        edit(&mut net, "d", file(b"file"));
        for path in told {
            report(&mut net, &path);
        }
        // The file is written down before it goes.
        if on(3) {
            net.advance(LOCAL_RETRY * 4);
        }
        edit(&mut net, "d", None);
        // The new file is in a directory of its own.
        let new = if on(4) { "d/s/b" } else { "d/b" };
        edit(&mut net, new, file(b"new"));
        let mut told = net.nodes[1].cx.files.paths(&folder());
        // Again what is beneath first.
        if on(5) {
            told.reverse();
        }
        for path in told {
            report(&mut net, &path);
        }
        if on(1) {
            net.connect(0, 1);
        }
        net.advance(LOCAL_RETRY * 30);
        assert!(paths(&net, 0).iter().any(|p| p == new), "{n:06b}");
        assert_eq!(content(&net, 0, new), b"new", "{n:06b}");
        assert_eq!(versions(&net, 0), versions(&net, 1), "{n:06b}");
        settled(&net);
        let asked = files(&mut net).log.len();
        net.advance(LOCAL_RETRY * 30);
        assert_eq!(files(&mut net).log.len(), asked, "{n:06b}: at rest");
    }
}

/// A report from before the engine made a directory does not make it a person's:
/// it goes with the last file in it.
#[test]
fn an_old_report_of_a_file_leaves_the_directory_that_replaced_it_the_engines() {
    let mut net = pair(1);
    send(&mut net, "d", b"file");
    let seen = files(&mut net).seen(&(folder(), "d".to_owned()));
    net.with(0, |e, cx| e.delete(cx, folder(), "d", 1)).unwrap();
    send(&mut net, "d/a", b"one");
    let event = DiskEvent::Report {
        folder: folder(),
        path: "d".to_owned(),
        seen,
        named: true,
    };
    net.with(1, |e, cx| e.disk_event(cx, event));
    net.advance(LOCAL_RETRY * 4);
    assert_eq!(paths(&net, 0), ["d/a"], "no record of the directory");
    net.with(0, |e, cx| e.delete(cx, folder(), "d/a", 2))
        .unwrap();
    net.advance(LOCAL_RETRY * 4);
    assert_eq!(on_disk(&net, "d"), None);
    settled(&net);
}

/// The bug: a file of another device that came to be in the directory before the
/// disk told of that made it pass for the engine's.
#[test]
fn a_directory_in_a_files_place_is_a_persons_though_a_peers_file_is_in_it() {
    let mut net = pair(1);
    send(&mut net, "d", b"file");
    edit(&mut net, "d", None);
    edit(&mut net, "d/b", file(b"new"));
    write(&mut net, 0, "d/s/b", b"peer").unwrap();
    net.advance(LOCAL_RETRY * 4);
    report(&mut net, "d");
    report(&mut net, "d/b");
    net.advance(LOCAL_RETRY * 30);
    assert_eq!(content(&net, 0, "d/b"), b"new");
    assert_eq!(on_disk(&net, "d/s/b"), file(b"peer"));
    assert_eq!(versions(&net, 0), versions(&net, 1));
    let asked = files(&mut net).log.len();
    net.advance(LOCAL_RETRY * 30);
    assert_eq!(files(&mut net).log.len(), asked, "at rest");
}

/// The bug: a file that the engine put over the directory it had made left that
/// passing for its own once a person made it a directory again.
#[test]
fn a_file_saved_in_a_directory_that_the_engine_put_a_file_over_is_sent() {
    let mut net = pair(1);
    send(&mut net, "d/a", b"one");
    // The person's own file keeps the directory there a while.
    edit(&mut net, "d/k", file(b"mine"));
    net.with(0, |e, cx| e.delete(cx, folder(), "d/a", 1))
        .unwrap();
    net.advance(LOCAL_RETRY * 4);
    send(&mut net, "d", b"two");
    assert_eq!(on_disk(&net, "d"), DIRECTORY);
    edit(&mut net, "d/k", None);
    report(&mut net, "d/k");
    net.advance(LOCAL_RETRY * 4);
    assert_eq!(on_disk(&net, "d"), file(b"two"));
    edit(&mut net, "d", None);
    edit(&mut net, "d/b", file(b"new"));
    report(&mut net, "d");
    report(&mut net, "d/b");
    net.advance(LOCAL_RETRY * 30);
    assert_eq!(content(&net, 0, "d/b"), b"new");
    settled(&net);
}
