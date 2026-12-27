// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What node 1 does with a folder that may be another than the one its store
//! knows (`crate::familiar`, TM-35).

use licketysync_keys::FolderKey;

use super::*;
use crate::disk::{TAG_LEN, Tag, Ticket};
use crate::local::MAX_WAITING;
use crate::store::tags_key;
use crate::testkit::FakeStorage;

const ZEROS: Tag = Tag([0; TAG_LEN]);
/// The tag of no folder here.
const OTHER: Tag = Tag([0xee; TAG_LEN]);

fn restart(net: &mut Net) {
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    net.settle();
}

/// The marker's tag.
fn tag(net: &Net) -> Tag {
    let tags = &net.nodes[1].cx.files.tags;
    tags.get(&folder()).copied().unwrap_or_default()
}

fn set_tag(net: &mut Net, tag: Tag) {
    files(net).tags.insert(folder(), tag);
}

/// The tags node 1's store holds, one after the other.
fn stored(net: &Net) -> Vec<Tag> {
    let kept = net.nodes[1].cx.storage.committed.get(&tags_key(&folder()));
    let kept = kept.map_or(&[][..], |bytes| &bytes[..]);
    assert_eq!(kept.len() % TAG_LEN, 0);
    let tags = kept.chunks(TAG_LEN);
    tags.map(|tag| Tag(tag.try_into().unwrap())).collect()
}

/// How many commits of the folder's tags node 1 made.
fn tag_commits(net: &Net) -> usize {
    let key = tags_key(&folder());
    let log = &net.nodes[1].cx.storage.commit_log;
    log.iter().filter(|keys| keys.contains(&key)).count()
}

/// The disk says that the folder is there.
fn is_there(net: &mut Net) {
    net.stands(1, folder(), None);
    net.advance(LOCAL_RETRY);
}

fn away_and_back(net: &mut Net) {
    net.stands(1, folder(), Some(Trouble::Gone));
    is_there(net);
}

/// Node 1's engine hears `outcome`.
fn answer(net: &mut Net, ticket: Ticket, outcome: Outcome) {
    let answer = DiskEvent::Answer { ticket, outcome };
    net.with(1, |e, cx| e.disk_event(cx, answer));
}

/// Long enough for every retry, walk and second look.
fn wait(net: &mut Net) {
    for _ in 0..8 {
        net.advance(LOCAL_RETRY);
    }
}

fn is_unfamiliar(net: &Net) -> bool {
    issues(net).contains(&IssueKind::Unfamiliar)
}

/// What is on node 1's disk, by path.
fn contents(net: &Net) -> Vec<(String, Option<Content>)> {
    let paths = net.nodes[1].cx.files.paths(&folder());
    let with = |path: String| {
        let content = on_disk(net, &path);
        (path, content)
    };
    paths.into_iter().map(with).collect()
}

/// While the folder is not the right one nothing is asked of it, and nothing in
/// it changes or reaches node 0.
fn is_left_alone(net: &mut Net, case: &str) {
    assert!(is_unfamiliar(net), "{case}: {:?}", issues(net));
    let was = (contents(net), tag(net), versions(net, 0));
    files(net).log.clear();
    let before = tag_commits(net);
    for path in ["a", "b", "gone", "new"] {
        report(net, path);
    }
    write(net, 0, "from node 0", b"later").unwrap();
    wait(net);
    net.with(0, |e, cx| e.delete(cx, folder(), "from node 0", 1))
        .unwrap();
    wait(net);
    assert_eq!(files(net).log, Vec::<&str>::new(), "{case}");
    assert_eq!(tag_commits(net), before, "{case}");
    assert_eq!((contents(net), tag(net), versions(net, 0)), was, "{case}");
    assert!(is_unfamiliar(net), "{case}");
}

/// Files `a`, `b` and `gone`; the folder and the store as a backup has them.
/// Then node 1 starts again, `a` changes, `gone` goes and `new` comes.
fn backed_up() -> (Net, Files, FakeStorage) {
    let mut net = pair(1);
    for path in ["a", "b", "gone"] {
        send(&mut net, path, b"old");
    }
    let node = &net.nodes[1];
    let backup = (node.cx.files.clone(), node.cx.storage.clone());
    restart(&mut net);
    net.connect(0, 1);
    send(&mut net, "a", b"changed");
    delete(&mut net, "gone");
    send(&mut net, "new", b"new");
    settled(&net);
    (net, backup.0, backup.1)
}

#[test]
fn an_older_disk_or_database_deletes_and_changes_nothing_and_the_right_one_goes_on() {
    for (disk, running) in [(true, false), (true, true), (false, false)] {
        let case = format!("older disk {disk}, running {running}");
        let (mut net, old_files, old_storage) = backed_up();
        let node = &mut net.nodes[1];
        let right = (node.cx.files.clone(), node.cx.storage.clone());
        if disk {
            node.cx.files = old_files;
        } else {
            node.cx.storage = old_storage;
        }
        if running {
            is_there(&mut net);
        } else {
            restart(&mut net);
            net.connect(0, 1);
        }
        is_left_alone(&mut net, &case);
        // The folder that the store knows is put there again.
        let node = &mut net.nodes[1];
        if disk {
            node.cx.files = right.0;
            is_there(&mut net);
        } else {
            node.cx.storage = right.1;
            restart(&mut net);
            net.connect(0, 1);
        }
        wait(&mut net);
        assert!(!is_unfamiliar(&net), "{case}");
        let live: Vec<_> = versions(&net, 0).into_iter().map(|v| v.0).collect();
        assert_eq!(live, ["a", "b", "new"], "{case}");
        assert_eq!(on_disk(&net, "a"), file(b"changed"), "{case}");
        settled(&net);
    }
}

#[test]
fn a_marker_made_by_hand_deletes_nothing() {
    // An empty directory with a new marker, though the last tag was zeros too.
    for restarts in [false, true] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        let key = tags_key(&folder());
        if restarts {
            let storage = &mut net.nodes[1].cx.storage;
            storage.committed.insert(key, ZEROS.0.to_vec());
        }
        edit(&mut net, "a", None);
        set_tag(&mut net, ZEROS);
        if restarts {
            restart(&mut net);
            net.connect(0, 1);
        } else {
            is_there(&mut net);
        }
        is_left_alone(&mut net, &format!("restarts {restarts}"));
    }
}

#[test]
fn a_store_whose_tags_are_lost_or_damaged_deletes_nothing() {
    for kept in [None, Some(3), Some(17), Some(48)] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        edit(&mut net, "a", None);
        let storage = &mut net.nodes[1].cx.storage;
        match kept {
            Some(len) => storage
                .committed
                .insert(tags_key(&folder()), vec![0xee; len]),
            None => storage.committed.remove(&tags_key(&folder())),
        };
        set_tag(&mut net, OTHER);
        restart(&mut net);
        net.connect(0, 1);
        is_left_alone(&mut net, &format!("{kept:?}"));
    }
}

#[test]
fn a_folder_with_no_file_on_record_is_taken_with_any_tag() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    delete(&mut net, "a");
    edit(&mut net, "mine", file(b"mine"));
    set_tag(&mut net, OTHER);
    restart(&mut net);
    net.connect(0, 1);
    wait(&mut net);
    assert!(!is_unfamiliar(&net));
    assert_eq!(versions(&net, 0), [("mine".to_owned(), 1)]);
    assert_eq!(stored(&net), [tag(&net)]);
    assert_ne!(tag(&net), OTHER);
    settled(&net);
}

#[test]
fn a_crash_at_any_step_of_a_new_tag_leaves_the_folder_familiar() {
    for step in ["first commit", "asked", "made", "last commit"] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        restart(&mut net);
        let old = tag(&net);
        assert_eq!(stored(&net), [old]);
        files(&mut net).marks_by_hand = true;
        if step == "first commit" {
            net.nodes[1].cx.storage.nth_fails = Some(1);
        }
        restart(&mut net);
        if step == "first commit" {
            assert_eq!(stored(&net), [old]);
            assert!(files(&mut net).marks.is_empty());
        } else {
            assert_eq!(stored(&net).len(), 2);
            assert_eq!(stored(&net)[0], old);
        }
        let new = stored(&net).last().copied().unwrap();
        files(&mut net).marks_by_hand = false;
        if matches!(step, "made" | "last commit") {
            let (ticket, outcome) = files(&mut net).mark().unwrap();
            assert_eq!(tag(&net), new);
            if step == "last commit" {
                net.nodes[1].cx.storage.nth_fails = Some(1);
                answer(&mut net, ticket, outcome);
                assert_eq!(stored(&net), [old, new]);
            }
        }
        // The process ends here.
        restart(&mut net);
        net.connect(0, 1);
        wait(&mut net);
        assert!(!is_unfamiliar(&net), "{step}");
        assert_eq!(stored(&net), [tag(&net)], "{step}");
        assert_ne!(tag(&net), old, "{step}");
        // Nor one that a backup made before the crash can have.
        assert_ne!(tag(&net), new, "{step}");
        assert_eq!(versions(&net, 0), [("a".to_owned(), 1)], "{step}");
        settled(&net);
    }
}

/// A change may have been made when its answer was an error, so no other tag is
/// drawn before it is known to be made.
#[test]
fn the_same_change_is_asked_for_until_it_is_made() {
    for outcome in [
        Outcome::Later(Delay::Io),
        Outcome::Later(Delay::Full),
        Outcome::Later(Delay::Gone),
        Outcome::Cannot(Refusal::ReadOnly),
    ] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        files(&mut net).marks_by_hand = true;
        restart(&mut net);
        let (ticket, first) = files(&mut net).marks.pop_front().unwrap();
        let known = stored(&net);
        answer(&mut net, ticket, outcome);
        // Before the next walk at the latest.
        away_and_back(&mut net);
        let (_, again) = files(&mut net).marks.pop_back().unwrap();
        assert_eq!(again, first);
        assert_eq!(stored(&net), known);
    }
}

#[test]
fn a_disk_that_refuses_a_new_tag_goes_on_with_the_old_one_but_for_zeros() {
    for (outcome, issue) in [
        (Outcome::Later(Delay::Full), Some(IssueKind::DiskFull)),
        (Outcome::Later(Delay::Io), Some(IssueKind::MarkerRefused)),
        (
            Outcome::Cannot(Refusal::Denied),
            Some(IssueKind::MarkerRefused),
        ),
        // The disk says that of the folder itself.
        (Outcome::Cannot(Refusal::ReadOnly), None),
    ] {
        for zeros in [false, true] {
            let case = format!("{outcome:?}, zeros {zeros}");
            let mut net = pair(1);
            if !zeros {
                send(&mut net, "a", b"one");
            }
            files(&mut net).marks_by_hand = true;
            if zeros {
                set_tag(&mut net, ZEROS);
            }
            let node = &mut net.nodes[1];
            if zeros {
                node.cx.storage = FakeStorage::default();
            }
            restart(&mut net);
            edit(&mut net, "mine", file(b"mine"));
            files(&mut net).log.clear();
            let (ticket, _) = files(&mut net).marks.pop_front().unwrap();
            let outcome = outcome.clone();
            answer(&mut net, ticket, outcome);
            let told: Vec<_> = issues(&net);
            assert_eq!(told, issue.into_iter().collect::<Vec<_>>(), "{case}");
            net.advance(LOCAL_RETRY);
            net.connect(0, 1);
            let sent = versions(&net, 0).iter().any(|v| v.0 == "mine");
            assert_eq!(sent, !zeros, "{case}");
            assert_eq!(files(&mut net).log.is_empty(), zeros, "{case}");
            // With zeros it was asked again at once, else it is before the next
            // walk.
            files(&mut net).marks_by_hand = false;
            away_and_back(&mut net);
            wait(&mut net);
            assert_eq!(stored(&net), [tag(&net)], "{case}");
            assert!(!issues(&net).contains(&IssueKind::MarkerRefused), "{case}");
            assert!(versions(&net, 0).iter().any(|v| v.0 == "mine"), "{case}");
            settled(&net);
        }
    }
}

#[test]
fn nothing_is_asked_while_the_store_takes_no_tag() {
    // The first commit of two, then the last.
    for nth in [1, 2] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        let node = &mut net.nodes[1];
        node.cx.files.log.clear();
        node.cx.storage.nth_fails = Some(nth);
        restart(&mut net);
        let log = files(&mut net).log.clone();
        assert_eq!(log, Vec::<&str>::new(), "commit {nth}");
        wait(&mut net);
        assert!(!files(&mut net).log.is_empty(), "commit {nth}");
        assert_eq!(stored(&net), [tag(&net)]);
        net.connect(0, 1);
        settled(&net);
    }
}

#[test]
fn a_new_tag_is_given_at_a_start_after_a_time_away_and_when_names_were_dropped() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    let mut last = tag(&net);
    let mut changes = |net: &Net, case: &str, want: bool| {
        assert_eq!(tag(net) != last, want, "{case}");
        assert_eq!(stored(net), [tag(net)], "{case}");
        last = tag(net);
    };
    restart(&mut net);
    net.connect(0, 1);
    changes(&net, "a start", true);
    // Two rounds of second looks prove that it is gone.
    edit(&mut net, "a", None);
    report(&mut net, "a");
    wait(&mut net);
    assert_eq!(versions(&net, 0), []);
    changes(&net, "a deletion", false);
    is_there(&mut net);
    changes(&net, "the same news again", false);
    net.stands(1, folder(), Some(Trouble::ReadOnly));
    is_there(&mut net);
    changes(&net, "a time read-only", false);
    net.stands(1, folder(), Some(Trouble::Gone));
    changes(&net, "gone", false);
    is_there(&mut net);
    changes(&net, "a time away", true);
    // More names than are kept.
    files(&mut net).by_hand = true;
    let before = tag_commits(&net);
    let dropped = 3;
    for n in 0..=MAX_WAITING + dropped {
        let path = format!("{n:06}");
        edit(&mut net, &path, file(b"many"));
        let seen = files(&mut net).seen(&(folder(), path.clone()));
        let event = DiskEvent::Report {
            folder: folder(),
            path,
            seen,
            named: false,
        };
        let n = &mut net.nodes[1];
        n.engine.disk_event(&mut n.cx, event);
    }
    files(&mut net).by_hand = false;
    net.settle();
    wait(&mut net);
    changes(&net, "names dropped", true);
    assert_eq!(tag_commits(&net) - before, 2, "one new tag for all of them");
}

#[test]
fn a_folder_that_waits_for_its_key_is_judged_when_it_opens() {
    // A read key as its string gives it: node 1 waits until node 0 tells it the
    // verification key.
    let known = folder_key(1, 2);
    let key = FolderKey::from_payload(known.tier(), &known.payload()).unwrap();
    let mut net = Net::new(vec![
        config(0, vec![folder_key(1, 1)]),
        config(1, vec![key]),
    ]);
    files(&mut net).edited = true;
    set_tag(&mut net, OTHER);
    is_there(&mut net);
    assert_eq!(tag(&net), OTHER, "not before the store can note it");
    assert_eq!(stored(&net), []);
    net.connect(0, 1);
    send(&mut net, "a", b"one");
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    assert_ne!(tag(&net), OTHER);
    assert_eq!(stored(&net), [tag(&net)]);
    settled(&net);
}

/// The folder was changed for another while a request was out, and is itself
/// again: nothing that was asked is lost.
#[test]
fn a_folder_that_was_another_for_a_moment_goes_on() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    let own = tag(&net);
    files(&mut net).by_hand = true;
    write(&mut net, 0, "a", b"two").unwrap();
    let (ticket, _) = files(&mut net).asked.pop_front().unwrap();
    set_tag(&mut net, OTHER);
    net.stands(1, folder(), Some(Trouble::Gone));
    is_there(&mut net);
    let outcome = Outcome::Later(Delay::Gone);
    answer(&mut net, ticket, outcome);
    files(&mut net).by_hand = false;
    wait(&mut net);
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    assert!(is_unfamiliar(&net));
    set_tag(&mut net, own);
    is_there(&mut net);
    wait(&mut net);
    assert_eq!(on_disk(&net, "a"), file(b"two"));
    assert!(!is_unfamiliar(&net));
    settled(&net);
}

#[test]
fn no_debug_output_prints_a_tag() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    files(&mut net).marks_by_hand = true;
    restart(&mut net);
    let text = format!("{:?}", net.nodes[1].engine);
    let value = format!("{:?}", tag(&net).0);
    assert!(!text.contains(value.trim_matches(['[', ']'])));
}

/// A disk gave the marker its tag but answered with an error, and that tag was
/// kept for the next start too: a backup made between the two was gone on with.
#[test]
fn a_tag_given_with_an_error_is_changed_at_the_next_start_and_the_next_time_away() {
    for restarts in [false, true] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        files(&mut net).marks_by_hand = true;
        restart(&mut net);
        files(&mut net).marks_by_hand = false;
        let (ticket, done) = files(&mut net).mark().unwrap();
        assert_eq!(done, Outcome::Done(None));
        let outcome = Outcome::Later(Delay::Io);
        answer(&mut net, ticket, outcome);
        net.connect(0, 1);
        send(&mut net, "b", b"two");
        let backup = net.nodes[1].cx.files.clone();
        if restarts {
            restart(&mut net);
            net.connect(0, 1);
        } else {
            // The engine took it that the marker still had the old one.
            net.with(1, |e, _| e.walk_all(folder()));
            wait(&mut net);
        }
        send(&mut net, "later", b"three");
        assert_ne!(tag(&net), backup.tags[&folder()], "restarts {restarts}");
        net.nodes[1].cx.files = backup;
        away_and_back(&mut net);
        wait(&mut net);
        assert!(is_unfamiliar(&net), "restarts {restarts}");
        assert_eq!(versions(&net, 0).len(), 3, "restarts {restarts}");
    }
}

/// A peer that deletes all there is does not make another folder familiar.
#[test]
fn a_peers_deletions_do_not_make_another_folder_familiar() {
    let mut net = pair(1);
    for path in ["a", "d/b"] {
        send(&mut net, path, b"one");
    }
    set_tag(&mut net, OTHER);
    away_and_back(&mut net);
    files(&mut net).log.clear();
    for path in ["a", "d/b"] {
        delete(&mut net, path);
    }
    send(&mut net, "new", b"x");
    away_and_back(&mut net);
    wait(&mut net);
    assert!(is_unfamiliar(&net) && files(&mut net).log.is_empty());
    assert_eq!((tag(&net), on_disk(&net, "a")), (OTHER, file(b"one")));
}

/// The marker had its new tag, but the store failed to note that, and the engine
/// still went on with a folder that had the old one.
#[test]
fn a_backup_of_the_last_run_is_unfamiliar_and_stays_so_though_the_store_failed_to_note_the_new_tag()
{
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    restart(&mut net);
    net.connect(0, 1);
    let backup = net.nodes[1].cx.files.clone();
    send(&mut net, "since", b"two");
    net.nodes[1].cx.storage.nth_fails = Some(2);
    restart(&mut net);
    net.connect(0, 1);
    assert_eq!(stored(&net).len(), 2, "the last commit failed");
    assert_eq!(stored(&net)[1], tag(&net));
    net.nodes[1].cx.files = backup;
    away_and_back(&mut net);
    wait(&mut net);
    assert!(is_unfamiliar(&net));
    assert_eq!(versions(&net, 0).len(), 2);
    // The store notes it once it works, though the folder is not the one.
    assert_eq!(stored(&net).len(), 1);
    restart(&mut net);
    net.connect(0, 1);
    wait(&mut net);
    assert!(is_unfamiliar(&net), "after a restart");
    assert_eq!(versions(&net, 0).len(), 2);
}

#[test]
fn an_unfamiliar_folder_told_of_again_is_still_left_alone() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    edit(&mut net, "a", None);
    set_tag(&mut net, OTHER);
    away_and_back(&mut net);
    is_left_alone(&mut net, "once");
    net.stands(1, folder(), Some(Trouble::ReadOnly));
    is_there(&mut net);
    is_left_alone(&mut net, "again");
}

/// Else it would ask for ever for a change that the disk cannot make.
#[test]
fn a_folder_with_no_file_on_record_is_taken_though_a_change_was_under_way() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    delete(&mut net, "a");
    files(&mut net).marks_by_hand = true;
    restart(&mut net);
    assert_eq!(stored(&net).len(), 2);
    files(&mut net).marks_by_hand = false;
    edit(&mut net, "mine", file(b"mine"));
    set_tag(&mut net, OTHER);
    restart(&mut net);
    net.connect(0, 1);
    wait(&mut net);
    assert_eq!(versions(&net, 0), [("mine".to_owned(), 1)]);
    assert_eq!(stored(&net), [tag(&net)]);
    settled(&net);
}

#[test]
fn a_report_asks_for_nothing_while_the_marker_keeps_zeros() {
    let mut net = pair(1);
    net.connect(0, 1);
    files(&mut net).marks_by_hand = true;
    set_tag(&mut net, ZEROS);
    net.nodes[1].cx.storage = FakeStorage::default();
    restart(&mut net);
    net.connect(0, 1);
    let (ticket, _) = files(&mut net).marks.pop_front().unwrap();
    answer(&mut net, ticket, Outcome::Later(Delay::Full));
    files(&mut net).log.clear();
    edit(&mut net, "mine", file(b"mine"));
    report(&mut net, "mine");
    assert_eq!(files(&mut net).log, Vec::<&str>::new());
    assert_eq!(versions(&net, 0), []);
}

/// Else another folder's commit would carry it.
#[test]
fn a_commit_of_a_tag_that_failed_leaves_nothing_staged() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    net.nodes[1].cx.storage.nth_fails = Some(1);
    restart(&mut net);
    assert!(net.nodes[1].cx.storage.staged.is_empty());
}

/// The bug: what was wrong with a folder was told for ever.
#[test]
fn only_what_is_wrong_with_a_folder_now_is_told() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    let troubles = |net: &Net| {
        let all = issues(net);
        let folders = all.into_iter().filter_map(|kind| match kind {
            IssueKind::DiskTrouble(trouble) => Some(trouble),
            _ => None,
        });
        folders.collect::<Vec<_>>()
    };
    for trouble in [Trouble::InUse, Trouble::Gone, Trouble::ReadOnly] {
        for _ in 0..2 {
            net.stands(1, folder(), Some(trouble));
            assert_eq!(troubles(&net), [trouble]);
        }
    }
    net.stands(1, folder(), None);
    assert_eq!(troubles(&net), []);
}

#[test]
fn a_folder_closed_for_any_reason_is_left_alone() {
    for trouble in [Trouble::InUse, Trouble::IgnoreFile, Trouble::Unchecked] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        edit(&mut net, "a", None);
        net.stands(1, folder(), Some(trouble));
        assert!(issues(&net).contains(&IssueKind::DiskTrouble(trouble)));
        files(&mut net).log.clear();
        report(&mut net, "a");
        wait(&mut net);
        assert_eq!(files(&mut net).log, Vec::<&str>::new(), "{trouble:?}");
        assert_eq!(versions(&net, 0).len(), 1, "{trouble:?}");
        // It goes on by itself, and then the deletion counts.
        net.stands(1, folder(), None);
        wait(&mut net);
        assert!(!issues(&net).contains(&IssueKind::DiskTrouble(trouble)));
        assert_eq!(versions(&net, 0), [], "{trouble:?}");
    }
}

/// Else a crash during the next change would leave the right folder unfamiliar.
#[test]
fn a_tag_not_noted_does_not_replace_the_two_of_the_next_change() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    net.nodes[1].cx.storage.nth_fails = Some(2);
    restart(&mut net);
    files(&mut net).marks_by_hand = true;
    net.stands(1, folder(), Some(Trouble::Gone));
    net.stands(1, folder(), None);
    let two = stored(&net);
    assert_eq!((two.len(), files(&mut net).marks.len()), (2, 1));
    assert_eq!(two[0], tag(&net));
    wait(&mut net);
    assert_eq!(stored(&net), two);
}

/// Else a backup would be familiar after a restart.
#[test]
fn a_tag_is_noted_however_often_the_store_fails() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    net.nodes[1].cx.storage.nth_fails = Some(2);
    restart(&mut net);
    let new = tag(&net);
    set_tag(&mut net, OTHER);
    net.nodes[1].cx.storage.commit_fails = true;
    net.stands(1, folder(), Some(Trouble::Gone));
    net.stands(1, folder(), None);
    wait(&mut net);
    assert_eq!(stored(&net).len(), 2);
    net.nodes[1].cx.storage.commit_fails = false;
    wait(&mut net);
    assert_eq!(stored(&net), [new]);
}

/// Nothing on record names a file, so any folder there is taken, and what is in
/// it is found though nobody tells of it.
#[test]
fn a_folder_changed_for_another_while_running_is_walked() {
    let mut net = pair(1);
    settled(&net);
    edit(&mut net, "mine", file(b"mine"));
    set_tag(&mut net, OTHER);
    is_there(&mut net);
    wait(&mut net);
    assert_eq!(versions(&net, 0), [("mine".to_owned(), 1)]);
    settled(&net);
}

/// The marker got its new tag, and the answer said that it failed: the disk
/// then tells of a tag that is not the last it told of, but no strange one.
#[test]
fn a_folder_told_of_with_the_tag_it_was_to_get_is_not_walked_again() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    files(&mut net).marks_by_hand = true;
    restart(&mut net);
    net.connect(0, 1);
    files(&mut net).marks_by_hand = false;
    let (ticket, done) = files(&mut net).mark().unwrap();
    assert_eq!(done, Outcome::Done(None));
    answer(&mut net, ticket, Outcome::Later(Delay::Io));
    wait(&mut net);
    let commits = tag_commits(&net);
    files(&mut net).log.clear();
    is_there(&mut net);
    wait(&mut net);
    assert_eq!(times(&net, "list"), 0, "{:?}", files(&mut net).log);
    assert_eq!(tag_commits(&net), commits);
    settled(&net);
}

#[test]
fn a_marker_whose_folder_went_meanwhile_is_no_refusal_and_is_tried_again() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    files(&mut net).marks_by_hand = true;
    restart(&mut net);
    let (ticket, first) = files(&mut net).marks.pop_front().unwrap();
    files(&mut net).log.clear();
    answer(&mut net, ticket, Outcome::Later(Delay::Gone));
    net.settle();
    assert_eq!(issues(&net), []);
    assert_eq!(files(&mut net).log, Vec::<&str>::new(), "nothing before it");
    assert!(files(&mut net).marks.is_empty(), "not at once");
    net.advance(LOCAL_RETRY);
    let again = files(&mut net).marks.front().map(|(_, r)| r.action.clone());
    assert_eq!(again, Some(first.action));
    files(&mut net).marks_by_hand = false;
    wait(&mut net);
    net.connect(0, 1);
    wait(&mut net);
    settled(&net);
}

/// A walk is owed once, however many names are dropped before it begins.
#[test]
fn more_names_dropped_before_the_walk_give_the_marker_no_other_tag() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    files(&mut net).by_hand = true;
    let mut told = 0;
    let mut tell = |net: &mut Net, upto: usize| {
        for n in told..upto {
            let path = format!("f{n:03}");
            edit(net, &path, file(b"mine"));
            let seen = files(net).seen(&(folder(), path.clone()));
            let event = DiskEvent::Report {
                folder: folder(),
                path,
                seen,
                named: false,
            };
            net.with(1, |e, cx| e.disk_event(cx, event));
        }
        told = upto;
    };
    tell(&mut net, MAX_WAITING + 10);
    let before = tag(&net);
    // What was asked is answered, and the marker gets its tag.
    step(&mut net);
    net.settle();
    let (new, commits) = (tag(&net), tag_commits(&net));
    assert_ne!(new, before);
    tell(&mut net, MAX_WAITING + 30);
    for _ in 0..4 {
        step(&mut net);
        net.settle();
    }
    assert_eq!((tag(&net), tag_commits(&net)), (new, commits));
    files(&mut net).by_hand = false;
    wait(&mut net);
    assert_eq!(versions(&net, 0).len(), MAX_WAITING + 31);
    settled(&net);
}

/// Each folder's tags are kept apart.
#[test]
fn two_folders_are_both_familiar_after_a_restart() {
    let keys = || vec![folder_key(1, 1), folder_key(2, 1)];
    let ids = keys().iter().map(FolderKey::folder_id).collect::<Vec<_>>();
    let mut net = Net::new(vec![config(0, vec![]), config(1, keys())]);
    for id in &ids {
        net.with(1, |e, cx| e.write_file(cx, *id, "a", b"one", 0))
            .unwrap();
    }
    wait(&mut net);
    for _ in 0..2 {
        net.restart(1, config(1, keys()));
        net.settle();
        wait(&mut net);
        assert_eq!(issues(&net), []);
    }
    let tags = &net.nodes[1].cx.files.tags;
    assert_ne!(tags[&ids[0]], tags[&ids[1]]);
}
