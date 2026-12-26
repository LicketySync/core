// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What is kept of node 1's files over its restarts (`crate::entries`).

use super::*;
use crate::entries::SAVE_AT;
use crate::runtime::Peer;
use crate::store::entry_key;
use crate::testkit::noise;

/// A person puts a link at `path` of node 1, which its disk reports with what
/// was beneath it.
fn link(net: &mut Net, path: &str) {
    let all = net.nodes[1].cx.files.paths(&folder());
    let dir = format!("{path}/");
    files(net).link(folder(), path);
    report(net, path);
    for path in all.iter().filter(|p| p.starts_with(&dir)) {
        report(net, path);
    }
}

/// Node 1's process ends, in order or not, its system starts again if `boots`,
/// and the engine is started; nothing is reported.
fn restart(net: &mut Net, tier: u8, stops: bool, boots: bool) {
    let n = &mut net.nodes[1];
    if stops {
        n.engine.on_stop(&mut n.cx);
    }
    if boots {
        n.cx.boot = n.cx.boot.map(|b| b + 1);
    }
    n.cx.files.log.clear();
    net.restart(1, config(1, vec![folder_key(1, tier)]));
    net.settle();
}

/// The reads node 1's disk was asked for since the last restart.
fn reads(net: &Net) -> usize {
    let log = &net.nodes[1].cx.files.log;
    log.iter().filter(|name| **name == "read").count()
}

/// What stays of both nodes' agreement once they are connected again.
fn joined(net: &mut Net) {
    net.connect(0, 1);
    net.advance(LOCAL_RETRY);
    settled(net);
}

#[test]
fn an_unchanged_file_is_not_read_after_a_restart() {
    let mut net = pair(1);
    send(&mut net, "d/theirs", b"one");
    edit(&mut net, "mine", file(b"two"));
    report(&mut net, "mine");
    edit(&mut net, "off", file(b"old"));
    report(&mut net, "off");
    restart(&mut net, 1, false, false);
    assert_eq!(reads(&net), 0);
    // One changed while the program was off is read and sent.
    edit(&mut net, "off", file(b"new"));
    restart(&mut net, 1, false, false);
    assert_eq!(reads(&net), 1);
    // A new version replaces the old without a look into it.
    net.connect(0, 1);
    files(&mut net).log.clear();
    send(&mut net, "d/theirs", b"three");
    send(&mut net, "mine", b"four");
    assert_eq!(reads(&net), 0);
    assert_eq!(on_disk(&net, "mine"), file(b"four"));
    assert_eq!(on_disk(&net, "off"), file(b"new"));
    settled(&net);
}

#[test]
fn after_a_power_cut_every_file_is_read_once() {
    // By whether the system can tell its boots, whether the engine stopped in
    // order, and whether the system started again.
    for (tells, stops, boots, read) in [
        (true, false, false, 0),
        (true, true, false, 0),
        (true, true, true, 0),
        (true, false, true, 2),
        (false, true, false, 0),
        (false, false, false, 2),
    ] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        send(&mut net, "d/b", b"two");
        // Its first start has to tell what the later ones do.
        net.nodes[1].cx.boot = tells.then_some(1);
        restart(&mut net, 1, true, false);
        restart(&mut net, 1, stops, boots);
        let case = format!("tells {tells}, stops {stops}, boots {boots}");
        assert_eq!(reads(&net), read, "{case}");
        let saved = net.nodes[1].cx.storage.commits;
        restart(&mut net, 1, true, false);
        assert_eq!(reads(&net), 0, "{case}: once");
        assert!(net.nodes[1].cx.storage.commits <= saved + 2, "{case}");
        joined(&mut net);
    }
}

#[test]
fn bytes_a_power_cut_left_under_an_old_stamp_are_not_replaced_unread() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    net.disconnect(0, 1);
    write(&mut net, 0, "a", b"two").unwrap();
    files(&mut net).tear(folder(), "a", b"new");
    restart(&mut net, 1, false, true);
    joined(&mut net);
    let kept = live(&net);
    for bytes in [&b"new"[..], b"two"] {
        assert!(kept.contains(&bytes.to_vec()), "{kept:?}");
    }
}

#[test]
fn a_folder_whose_drive_went_away_in_use_has_its_files_read_again() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    let says = |net: &mut Net, trouble| {
        let folder = folder();
        let event = DiskEvent::Folder {
            folder,
            trouble,
            tag: None,
        };
        net.with(1, |e, cx| e.disk_event(cx, event));
    };
    // Away before anything was seen of it says nothing.
    files(&mut net).by_hand = true;
    restart(&mut net, 1, true, true);
    says(&mut net, Some(Trouble::Gone));
    files(&mut net).asked.clear();
    files(&mut net).by_hand = false;
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    net.settle();
    assert_eq!(reads(&net), 0);
    says(&mut net, Some(Trouble::Gone));
    files(&mut net).tear(folder(), "a", b"new");
    says(&mut net, None);
    net.advance(LOCAL_RETRY);
    assert_eq!(reads(&net), 1);
    joined(&mut net);
    assert_eq!(net.nodes[0].engine.files(&folder()).len(), 1);
    // And if the program ended while it was away.
    says(&mut net, Some(Trouble::Gone));
    restart(&mut net, 1, false, false);
    assert_eq!(reads(&net), 1);
}

/// Regression: a link taken away again deleted what it had hidden, on every
/// device.
#[test]
fn what_a_link_hid_is_put_back_and_not_deleted() {
    for (tier, again) in [(1, false), (1, true), (2, false), (2, true)] {
        let mut net = pair(tier);
        for (path, bytes) in [("f", &b"one"[..]), ("d/a", b"two"), ("d/e/b", b"ten")] {
            send(&mut net, path, bytes);
        }
        net.with(0, |e, cx| e.mkdir(cx, folder(), "g", 1)).unwrap();
        net.advance(LOCAL_RETRY);
        for path in ["f", "d", "g"] {
            link(&mut net, path);
        }
        assert_eq!(live(&net), Vec::<Vec<u8>>::new());
        for path in ["f", "d", "g"] {
            edit(&mut net, path, None);
        }
        if again {
            restart(&mut net, tier, false, false);
            net.connect(0, 1);
        }
        for path in ["d/a", "d", "f", "g", "d/e/b"] {
            report(&mut net, path);
        }
        let case = format!("tier {tier}, again {again}");
        for (path, bytes) in [("f", &b"one"[..]), ("d/a", b"two"), ("d/e/b", b"ten")] {
            assert_eq!(on_disk(&net, path), file(bytes), "{case}: {path}");
        }
        assert_eq!(on_disk(&net, "g"), DIRECTORY, "{case}");
        assert_eq!(versions(&net, 0).len(), 4, "{case}");
        settled(&net);
        // Seen again, so that a person can delete one.
        edit(&mut net, "f", None);
        report(&mut net, "f");
        assert_eq!(versions(&net, 0).len(), if tier == 1 { 3 } else { 4 });
        assert_eq!(on_disk(&net, "f"), None, "{case}");
        restart(&mut net, tier, false, false);
        assert_eq!(on_disk(&net, "f"), None, "{case}: it stays away");
    }
}

#[test]
fn a_file_seen_again_after_a_link_is_deleted_when_a_person_deletes_it() {
    let mut net = pair(1);
    send(&mut net, "d/a", b"one");
    link(&mut net, "d");
    edit(&mut net, "d", None);
    edit(&mut net, "d/a", file(b"one"));
    report(&mut net, "d");
    report(&mut net, "d/a");
    restart(&mut net, 1, false, false);
    edit(&mut net, "d", None);
    report(&mut net, "d");
    report(&mut net, "d/a");
    joined(&mut net);
    assert_eq!(versions(&net, 0), Vec::new());
}

/// A report can come late: the link it tells of hid the file all the same.
#[test]
fn a_link_reported_while_another_request_is_out_hides_its_file() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    send(&mut net, "b", b"two");
    files(&mut net).by_hand = true;
    edit(&mut net, "b", file(b"new"));
    report(&mut net, "b");
    files(&mut net).link(folder(), "a");
    report(&mut net, "a");
    edit(&mut net, "a", None);
    report(&mut net, "a");
    files(&mut net).by_hand = false;
    net.settle();
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    settled(&net);
}

#[test]
fn a_deletion_of_a_directory_takes_nothing_that_was_hidden_in_it() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
    for path in ["d/a", "d/b", "d/e/c"] {
        send(&mut net, path, path.as_bytes());
    }
    link(&mut net, "d/e");
    link(&mut net, "d/a");
    edit(&mut net, "d", None);
    report(&mut net, "d");
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "d/a"), file(b"d/a"));
    assert_eq!(on_disk(&net, "d/e/c"), file(b"d/e/c"));
    let live: Vec<String> = versions(&net, 0).into_iter().map(|v| v.0).collect();
    assert_eq!(live, ["d", "d/a", "d/e/c"], "what was seen is deleted");
    settled(&net);
}

#[test]
fn a_file_in_place_of_a_hidden_directory_deletes_what_was_in_it() {
    let mut net = pair(1);
    send(&mut net, "d/a", b"one");
    link(&mut net, "d");
    edit(&mut net, "d", file(b"mine"));
    report(&mut net, "d");
    net.advance(LOCAL_RETRY);
    assert_eq!(versions(&net, 0), [("d".to_owned(), 1)]);
    settled(&net);
}

#[test]
fn what_peers_did_to_a_hidden_file_follows_once_nothing_hides_it() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    send(&mut net, "b", b"two");
    link(&mut net, "a");
    link(&mut net, "b");
    send(&mut net, "a", b"newer");
    delete(&mut net, "b");
    edit(&mut net, "a", None);
    edit(&mut net, "b", None);
    report(&mut net, "a");
    report(&mut net, "b");
    assert_eq!(on_disk(&net, "a"), file(b"newer"));
    assert_eq!(on_disk(&net, "b"), None);
    settled(&net);
}

#[test]
fn a_file_whose_entry_is_lost_is_read_and_never_deleted() {
    let key = |path: &str| entry_key(&folder(), path);
    for lost in ["missing", "damaged", "of another record"] {
        let mut net = pair(1);
        send(&mut net, "gone", b"one");
        send(&mut net, "here", b"two");
        send(&mut net, "other", b"three");
        for path in ["gone", "here"] {
            let storage = &mut net.nodes[1].cx.storage;
            match lost {
                "missing" => drop(storage.committed.remove(&key(path)).unwrap()),
                "damaged" => storage.flip(&key(path)),
                _ => {
                    let other = storage.committed[&key("other")].clone();
                    storage.committed.insert(key(path), other);
                }
            }
        }
        edit(&mut net, "gone", None);
        restart(&mut net, 1, false, false);
        assert_eq!(reads(&net), 1);
        assert_eq!(on_disk(&net, "gone"), file(b"one"), "put back");
        restart(&mut net, 1, false, false);
        assert_eq!(reads(&net), 0, "there again");
        joined(&mut net);
    }
}

/// A file put back once a chunk of it can be read again has its own time.
#[test]
fn a_file_put_back_after_a_failed_read_keeps_its_time() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.write_file(cx, folder(), "a", b"one", -77))
        .unwrap();
    net.advance(LOCAL_RETRY);
    net.disconnect(0, 1);
    link(&mut net, "a");
    edit(&mut net, "a", None);
    let storage = &mut net.nodes[1].cx.storage;
    let mut chunks = storage.committed.keys().filter(|k| k.starts_with(b"e/c/"));
    let chunk = chunks.next_back().unwrap().clone();
    storage.get_fail_prefix = Some(chunk);
    report(&mut net, "a");
    assert_eq!(on_disk(&net, "a"), None);
    net.nodes[1].cx.storage.get_fail_prefix = None;
    files(&mut net).by_hand = true;
    let mut placed = None;
    for _ in 0..2000 {
        let asked = net.nodes[1].cx.files.asked.front();
        if let Some((_, request)) = asked {
            if let Action::Place {
                new: crate::disk::New::File { mtime_ns, .. },
                ..
            } = &request.action
            {
                placed = Some(*mtime_ns);
                break;
            }
            step(&mut net);
        } else {
            net.advance(Duration::from_secs(1));
        }
    }
    assert_eq!(placed, Some(-77));
}

/// The program's own deletion of a directory spares what is hidden in it.
#[test]
fn a_deletion_by_the_program_takes_nothing_that_is_hidden() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
    for path in ["d/a", "d/b"] {
        send(&mut net, path, path.as_bytes());
    }
    link(&mut net, "d/a");
    net.with(1, |e, cx| e.delete(cx, folder(), "d", 1)).unwrap();
    net.advance(LOCAL_RETRY);
    net.advance(LOCAL_RETRY);
    let live = versions(&net, 0);
    assert!(live.contains(&("d/a".to_owned(), 1)), "{live:?}");
}

/// That a file was hidden is saved though the disk has not answered yet.
#[test]
fn what_is_hidden_while_the_disk_is_busy_is_saved_at_once() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    send(&mut net, "b", b"one");
    files(&mut net).by_hand = true;
    edit(&mut net, "b", file(b"new"));
    overtakes(&mut net, "b");
    files(&mut net).link(folder(), "a");
    overtakes(&mut net, "a");
    // The process dies with the read of `b` still out; the link goes meanwhile.
    edit(&mut net, "a", None);
    files(&mut net).asked.clear();
    files(&mut net).by_hand = false;
    restart(&mut net, 1, false, false);
    net.connect(0, 1);
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "a"), file(b"one"));
}

/// What was seen before the drive went, and is not saved yet, is doubted too.
#[test]
fn what_was_seen_and_not_saved_is_read_again_after_the_drive_went() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    send(&mut net, "b", b"one");
    // `a` is saved again with what it held: read, and not yet in its entry.
    files(&mut net).by_hand = true;
    edit(&mut net, "a", file(b"one"));
    overtakes(&mut net, "a");
    edit(&mut net, "b", file(b"two"));
    overtakes(&mut net, "b");
    step(&mut net);
    assert!(of(&net).sights.contains_key("a"));
    let event = DiskEvent::Folder {
        folder: folder(),
        trouble: Some(Trouble::Gone),
        tag: None,
    };
    net.with(1, |e, cx| e.disk_event(cx, event));
    files(&mut net).asked.clear();
    files(&mut net).tear(folder(), "a", b"new");
    files(&mut net).by_hand = false;
    restart(&mut net, 1, false, false);
    net.connect(0, 1);
    net.advance(LOCAL_RETRY);
    let sent = net.nodes[0].cx.files.content(&folder(), "a").cloned();
    assert_eq!(sent, file(b"new"));
}

#[test]
fn an_entry_that_cannot_be_read_decides_nothing() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    net.nodes[1].cx.storage.get_fail_prefix = Some(b"e/l/".to_vec());
    report(&mut net, "a");
    assert!(net.nodes[1].engine.counters().read_errors > 0);
    net.disconnect(0, 1);
    edit(&mut net, "a", file(b"mine"));
    report(&mut net, "a");
    write(&mut net, 0, "a", b"theirs").unwrap();
    net.nodes[1].cx.storage.get_fail_prefix = None;
    net.connect(0, 1);
    net.advance(LOCAL_RETRY + LOCAL_RETRY);
    net.advance(LOCAL_RETRY);
    assert_eq!(versions(&net, 0), [("a".to_owned(), 2)], "a conflict");
    settled(&net);
}

/// A commit that failed took the record of a person's file with it: the file
/// is not the engine's to replace.
#[test]
fn a_file_whose_record_was_lost_is_still_a_persons() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    net.disconnect(0, 1);
    edit(&mut net, "a", file(b"mine"));
    net.nodes[1].cx.storage.commit_fails = true;
    let refused = {
        let seen = net.nodes[1].cx.files.seen(&(folder(), "a".to_owned()));
        let event = DiskEvent::Report {
            folder: folder(),
            path: "a".to_owned(),
            seen,
            named: false,
        };
        net.with(1, |e, cx| e.disk_event(cx, event));
        of(&net).sights.contains_key("a")
    };
    assert!(!refused, "nothing says whose file it is");
    write(&mut net, 0, "a", b"two").unwrap();
    net.nodes[1].cx.storage.commit_fails = false;
    net.connect(0, 1);
    net.advance(LOCAL_RETRY + LOCAL_RETRY);
    net.advance(LOCAL_RETRY);
    let kept = live(&net);
    for bytes in [&b"mine"[..], b"two"] {
        assert!(kept.contains(&bytes.to_vec()), "{kept:?}");
    }
    settled(&net);
}

/// The entry follows its base to a version of the same content, and to the
/// path that a conflict copy becomes, with what it says.
#[test]
fn an_entry_follows_its_base_to_a_twin_and_to_a_copy_made_a_file() {
    let mut net = pair(1);
    // Both write the same: one of the two versions is shown on both.
    net.disconnect(0, 1);
    write(&mut net, 0, "twin", b"same").unwrap();
    edit(&mut net, "twin", file(b"same"));
    report(&mut net, "twin");
    // Both write another: a conflict, whose copy the next write makes a file.
    write(&mut net, 0, "a", b"theirs").unwrap();
    edit(&mut net, "a", file(b"mine"));
    report(&mut net, "a");
    net.connect(0, 1);
    net.advance(LOCAL_RETRY);
    let copy = || {
        let paths = net.nodes[1].cx.files.paths(&folder());
        paths.into_iter().find(|p| p.contains("(conflict")).unwrap()
    };
    let copy = copy();
    restart(&mut net, 1, false, false);
    assert_eq!(reads(&net), 0);
    net.connect(0, 1);
    edit(&mut net, "a", file(b"both"));
    report(&mut net, "a");
    assert_eq!(versions(&net, 1).len(), 3, "the copy is a file");
    assert_eq!(reads(&net), 1, "of `a` alone");
    restart(&mut net, 1, false, false);
    assert_eq!(reads(&net), 0);
    net.connect(0, 1);
    edit(&mut net, &copy, None);
    report(&mut net, &copy);
    edit(&mut net, "twin", None);
    report(&mut net, "twin");
    assert_eq!(versions(&net, 0), [("a".to_owned(), 1)], "both deleted");
    settled(&net);
}

#[test]
fn a_hidden_conflict_copy_is_put_back_and_a_deleted_one_is_not() {
    for hidden in [true, false] {
        let mut net = pair(1);
        net.disconnect(0, 1);
        write(&mut net, 0, "a", b"theirs").unwrap();
        edit(&mut net, "a", file(b"mine"));
        report(&mut net, "a");
        net.connect(0, 1);
        net.advance(LOCAL_RETRY);
        let paths = net.nodes[1].cx.files.paths(&folder());
        let copy = paths.into_iter().find(|p| p.contains("(conflict")).unwrap();
        let was = on_disk(&net, &copy);
        if hidden {
            link(&mut net, &copy);
        }
        edit(&mut net, &copy, None);
        restart(&mut net, 1, false, false);
        assert_eq!(on_disk(&net, &copy), was.filter(|_| hidden));
        joined(&mut net);
    }
}

#[test]
fn what_was_seen_is_saved_with_the_bases_or_all_at_once() {
    let mut net = pair(1);
    let before = net.nodes[1].cx.storage.commits;
    edit(&mut net, "a", file(b"one"));
    report(&mut net, "a");
    let one = net.nodes[1].cx.storage.commits - before;
    assert_eq!(one, 1, "the record, its base and its entry");
    for n in 0..20 {
        send(&mut net, &format!("d/{n}"), b"two");
    }
    let before = net.nodes[1].cx.storage.commits;
    restart(&mut net, 1, false, true);
    assert_eq!(reads(&net), 21);
    assert_eq!(net.nodes[1].cx.storage.commits - before, 2);
    let before = net.nodes[1].cx.storage.commits;
    report(&mut net, "a");
    report(&mut net, "d/3");
    assert_eq!(net.nodes[1].cx.storage.commits, before, "nothing is new");
}

/// Regression: things in a directory that took a file's place waited for it,
/// and it for them, for good.
#[test]
fn a_directory_in_a_files_place_is_written_down_in_any_order() {
    let paths = ["a", "a/b", "a/c", "a/d"];
    // Every order of the reports, while the disk answers and while it does not.
    let orders = (0..256usize).map(|n| [n & 3, (n >> 2) & 3, (n >> 4) & 3, n >> 6]);
    for order in orders.filter(|o| (0..4).all(|i| o.contains(&i))) {
        for (busy, first) in [(false, "b"), (true, "a/b"), (true, "a/c"), (true, "b")] {
            let mut net = pair(1);
            send(&mut net, "a", b"one");
            send(&mut net, "b", b"one");
            files(&mut net).by_hand = busy;
            overtakes(&mut net, first);
            edit(&mut net, "a", None);
            for path in &paths[1..] {
                edit(&mut net, path, file(path.as_bytes()));
            }
            for i in order {
                overtakes(&mut net, paths[i]);
            }
            files(&mut net).by_hand = false;
            net.settle();
            for _ in 0..4 {
                net.advance(LOCAL_RETRY);
            }
            assert_eq!(versions(&net, 0).len(), 5, "{order:?}, {busy}, {first}");
            settled(&net);
        }
    }
}

/// Regression: after a crash the drive was away, and what had been saved when
/// it went was believed once it was back.
#[test]
fn a_drive_away_at_the_start_after_a_crash_has_its_files_read_again() {
    for (stops, shown) in [(true, false), (false, false), (true, true)] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        let says = |net: &mut Net, trouble| {
            let folder = folder();
            let event = DiskEvent::Folder {
                folder,
                trouble,
                tag: None,
            };
            net.with(1, |e, cx| e.disk_event(cx, event));
        };
        files(&mut net).by_hand = true;
        restart(&mut net, 1, stops, false);
        if shown {
            // It was there, and may have been in use.
            says(&mut net, None);
        }
        says(&mut net, Some(Trouble::Gone));
        let (ticket, _) = files(&mut net).asked.pop_back().unwrap();
        files(&mut net).asked.clear();
        let outcome = Outcome::Later(Delay::Gone);
        net.with(1, |e, cx| {
            e.disk_event(cx, DiskEvent::Answer { ticket, outcome })
        });
        files(&mut net).by_hand = false;
        says(&mut net, None);
        net.advance(LOCAL_RETRY);
        let doubted = !stops || shown;
        assert_eq!(reads(&net), usize::from(doubted), "{stops}, {shown}");
    }
}

/// Regression: a link that took a file's place just after things were seen
/// beneath it left records of the file and of what is in it, and no other
/// device could put both on its disk.
#[test]
fn nothing_is_written_beneath_a_file_before_its_own_change_is() {
    for hidden in [false, true] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        edit(&mut net, "a", None);
        edit(&mut net, "a/b/c", file(b"two"));
        files(&mut net).by_hand = hidden;
        report(&mut net, "a/b/c");
        if hidden {
            // Seen and read; then the link comes.
            step(&mut net);
            step(&mut net);
            files(&mut net).link(folder(), "a");
            files(&mut net).by_hand = false;
            net.settle();
            net.advance(LOCAL_RETRY);
            report(&mut net, "a");
        }
        net.advance(LOCAL_RETRY);
        let live: Vec<String> = versions(&net, 0).into_iter().map(|v| v.0).collect();
        if hidden {
            assert_eq!(live, ["a"]);
        } else {
            assert_eq!(live, ["a", "a/b/c"]);
            assert_eq!(on_disk(&net, "a/b/c"), file(b"two"));
        }
        settled(&net);
    }
}

/// Node 1's disk reports what is at `path`, and answers nothing.
fn overtakes(net: &mut Net, path: &str) {
    let seen = net.nodes[1].cx.files.seen(&(folder(), path.to_owned()));
    let event = DiskEvent::Report {
        folder: folder(),
        path: path.to_owned(),
        seen,
        named: false,
    };
    net.with(1, |e, cx| e.disk_event(cx, event));
}

/// Answers node 1's requests until the oldest is a `name`.
fn until(net: &mut Net, name: &str) {
    for _ in 0..10 {
        if net.nodes[1].cx.files.asked[0].1.action.name() == name {
            return;
        }
        step(net);
    }
    panic!("no {name}");
}

/// What was hidden and is gone by the next look is put back.
fn put_back(net: &mut Net, path: &str) {
    edit(net, path, None);
    files(net).by_hand = false;
    net.settle();
    report(net, path);
    net.advance(LOCAL_RETRY);
    net.advance(LOCAL_RETRY);
}

/// Regression: an answer made before a link came, and overtaken by the report
/// of the link, said that the file was seen again, and the file was deleted on
/// every device once the link went.
#[test]
fn an_answer_from_before_a_link_does_not_show_what_the_link_hides() {
    for (name, above) in ["look", "read", "place"]
        .map(|n| [(n, false), (n, true)])
        .concat()
    {
        let mut net = pair(1);
        send(&mut net, "d/a", b"one");
        files(&mut net).by_hand = true;
        if name == "place" {
            write(&mut net, 0, "d/a", b"two").unwrap();
        } else {
            edit(
                &mut net,
                "d/a",
                file(if name == "look" { b"" } else { b"mine" }),
            );
            overtakes(&mut net, "d/a");
        }
        until(&mut net, name);
        files(&mut net).by_hand = false;
        let (ticket, outcome) = files(&mut net).answer().unwrap();
        files(&mut net).by_hand = true;
        let link = if above { "d" } else { "d/a" };
        files(&mut net).link(folder(), link);
        overtakes(&mut net, link);
        let event = DiskEvent::Answer { ticket, outcome };
        net.with(1, |e, cx| e.disk_event(cx, event));
        assert!(of(&net).is_unseen("d/a"), "{name}, above {above}");
        put_back(&mut net, link);
        assert_eq!(versions(&net, 0), [("d/a".to_owned(), 1)], "{name}");
        settled(&net);
    }
}

/// Regression: such an answer was committed as if the file had been seen, and
/// then once more as hidden; ending between the two, the program deleted the
/// file at its next start.
#[test]
fn no_commit_of_an_overtaken_answer_says_that_the_file_was_seen() {
    for name in ["look", "read", "place"] {
        let mut commits = 1;
        let mut back = 0;
        while back < commits {
            let mut net = pair(1);
            send(&mut net, "a", b"one");
            files(&mut net).by_hand = true;
            if name == "place" {
                write(&mut net, 0, "a", b"two").unwrap();
            } else {
                let bytes: &[u8] = if name == "look" { b"" } else { b"mine" };
                edit(&mut net, "a", file(bytes));
                overtakes(&mut net, "a");
            }
            until(&mut net, name);
            files(&mut net).by_hand = false;
            let (ticket, outcome) = files(&mut net).answer().unwrap();
            files(&mut net).by_hand = true;
            files(&mut net).link(folder(), "a");
            overtakes(&mut net, "a");
            net.nodes[1].cx.storage.history = Some(Vec::new());
            let event = DiskEvent::Answer { ticket, outcome };
            net.with(1, |e, cx| e.disk_event(cx, event));
            let mut history = net.nodes[1].cx.storage.history.take().unwrap();
            commits = history.len();
            if commits > 0 {
                net.nodes[1].cx.storage.committed = history.swap_remove(commits - 1 - back);
            }
            files(&mut net).asked.clear();
            edit(&mut net, "a", None);
            files(&mut net).by_hand = false;
            restart(&mut net, 1, false, false);
            joined(&mut net);
            assert_eq!(versions(&net, 0).len(), 1, "{name}, {back} of {commits}");
            back += 1;
        }
    }
}

/// Regression: the late answer to a read given up said that a link was there,
/// and nobody took note.
#[test]
fn a_link_told_of_by_an_answer_nobody_waits_for_hides_its_file() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    files(&mut net).by_hand = true;
    edit(&mut net, "a", file(b"mine"));
    overtakes(&mut net, "a");
    until(&mut net, "read");
    net.advance(crate::local::OVERDUE);
    files(&mut net).link(folder(), "a");
    step(&mut net);
    assert!(of(&net).is_unseen("a"));
    put_back(&mut net, "a");
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    settled(&net);
}

/// Regression: a version to be put back whose chunk was damaged was tried
/// again and again without a pause.
#[test]
fn a_version_put_back_waits_for_a_chunk_that_is_lost() {
    for unread in [false, true] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        net.disconnect(0, 1);
        let storage = &mut net.nodes[1].cx.storage;
        let key = storage.committed.keys().find(|k| k.starts_with(b"e/c/"));
        let key = key.unwrap().clone();
        if unread {
            storage.get_fail_prefix = Some(key);
        } else {
            storage.flip(&key);
        }
        link(&mut net, "a");
        edit(&mut net, "a", None);
        files(&mut net).log.clear();
        report(&mut net, "a");
        assert!(files(&mut net).log.len() < 20, "{:?}", files(&mut net).log);
        assert_eq!(on_disk(&net, "a"), None);
        net.nodes[1].cx.storage.get_fail_prefix = None;
        net.connect(0, 1);
        net.advance(LOCAL_RETRY);
        net.advance(LOCAL_RETRY);
        assert_eq!(on_disk(&net, "a"), file(b"one"), "unread {unread}");
        settled(&net);
    }
}

/// Regression: a link elsewhere, reported while a file that was back was looked
/// at, left it unseen, and it came back when a person deleted it.
#[test]
fn a_link_elsewhere_does_not_keep_a_file_that_is_back_unseen() {
    // A path that only starts the same is elsewhere too.
    for elsewhere in ["z", "ab"] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        link(&mut net, "a");
        edit(&mut net, "a", file(b"one"));
        files(&mut net).by_hand = true;
        overtakes(&mut net, "a");
        until(&mut net, "look");
        files(&mut net).link(folder(), elsewhere);
        overtakes(&mut net, elsewhere);
        files(&mut net).by_hand = false;
        net.settle();
        net.advance(LOCAL_RETRY);
        assert!(!of(&net).is_unseen("a"));
        edit(&mut net, "a", None);
        report(&mut net, "a");
        net.advance(LOCAL_RETRY);
        assert_eq!(versions(&net, 0), []);
        assert_eq!(on_disk(&net, "a"), None);
    }
}

/// Regression: the answer to a look at a file above which a link had come and
/// gone meanwhile was not used, and the file not looked at again: it stayed
/// unseen, and came back when a person deleted it.
#[test]
fn a_file_whose_look_was_overtaken_is_looked_at_again() {
    let mut net = pair(1);
    send(&mut net, "d/a", b"one");
    edit(&mut net, "d/a", file(b""));
    files(&mut net).by_hand = true;
    overtakes(&mut net, "d/a");
    until(&mut net, "look");
    let event = DiskEvent::Report {
        folder: folder(),
        path: "d".into(),
        seen: Seen::Foreign,
        named: false,
    };
    net.with(1, |e, cx| e.disk_event(cx, event));
    files(&mut net).by_hand = false;
    net.settle();
    net.advance(LOCAL_RETRY);
    assert!(!of(&net).is_unseen("d/a"));
    edit(&mut net, "d/a", None);
    report(&mut net, "d/a");
    net.advance(LOCAL_RETRY);
    assert_eq!(versions(&net, 0), []);
}

/// An answer that a file is where a directory was may be of before a link hid
/// something in that directory: it is looked at again.
#[test]
fn a_file_in_place_of_a_directory_is_looked_at_again_after_a_link_beneath() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
    send(&mut net, "d/a", b"one");
    let was = net.nodes[1].cx.files.seen(&(folder(), "d".to_owned()));
    edit(&mut net, "d/a", None);
    edit(&mut net, "d", file(b""));
    files(&mut net).by_hand = true;
    overtakes(&mut net, "d");
    files(&mut net).by_hand = false;
    let (ticket, outcome) = files(&mut net).answer().unwrap();
    files(&mut net).by_hand = true;
    assert!(
        matches!(outcome, Outcome::Seen(s) if s != was),
        "{outcome:?}"
    );
    edit(&mut net, "d", Some(None));
    edit(&mut net, "d/a", file(b"one"));
    files(&mut net).link(folder(), "d/a");
    overtakes(&mut net, "d/a");
    let event = DiskEvent::Answer { ticket, outcome };
    net.with(1, |e, cx| e.disk_event(cx, event));
    files(&mut net).by_hand = false;
    net.settle();
    put_back(&mut net, "d/a");
    assert_eq!(on_disk(&net, "d/a"), file(b"one"));
    assert_eq!(versions(&net, 0).len(), 2);
    settled(&net);
}

/// Regression: a file to be put back and the directory above it, which never
/// came, had each other looked at without a pause: a directory that is deleted
/// on every device, or one that the disk refuses to make.
#[test]
fn a_file_put_back_does_not_wait_for_a_directory_that_never_comes() {
    for refused in [false, true] {
        let mut net = pair(1);
        net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
        send(&mut net, "d/x", b"one");
        if !refused {
            net.disconnect(0, 1);
            edit(&mut net, "d/x", file(b"mine"));
            report(&mut net, "d/x");
            net.with(0, |e, cx| e.delete(cx, folder(), "d", 1)).unwrap();
            net.connect(0, 1);
            net.advance(LOCAL_RETRY);
        }
        link(&mut net, "d");
        edit(&mut net, "d", None);
        if refused {
            let refusal = Outcome::Cannot(Refusal::Denied);
            says(&mut net, "place", refusal);
        }
        files(&mut net).log.clear();
        for path in ["d", "d/x"] {
            report(&mut net, path);
        }
        for _ in 0..12 {
            net.advance(LOCAL_RETRY);
        }
        assert!(files(&mut net).log.len() < 20, "{:?}", files(&mut net).log);
        // The disk takes it the next time.
        report(&mut net, "d");
        net.advance(LOCAL_RETRY);
        assert!(on_disk(&net, "d/x").is_some(), "refused {refused}");
        settled(&net);
    }
}

/// Regression: every chunk before the one that is lost was written again at
/// each try.
#[test]
fn a_long_version_put_back_is_not_written_until_all_of_it_is_here() {
    let mut net = pair(1);
    let long = noise(3, 200_000);
    send(&mut net, "a", &long);
    net.disconnect(0, 1);
    let index = &net.nodes[1].engine.folders[&folder()].index;
    let record = index.current("a").unwrap().hash;
    let chunks = index.file(&record).unwrap().chunks;
    assert!(chunks.len() > 2);
    let last = chunks.last().unwrap().cipher_hash;
    net.nodes[1].cx.storage.flip(&chunk_key(&folder(), &last));
    link(&mut net, "a");
    edit(&mut net, "a", None);
    files(&mut net).log.clear();
    report(&mut net, "a");
    for _ in 0..12 {
        net.advance(LOCAL_RETRY);
    }
    let fills = files(&mut net).log.iter().filter(|n| **n == "fill").count();
    assert!(fills < chunks.len(), "{fills} of {} chunks", chunks.len());
    net.connect(0, 1);
    net.advance(LOCAL_RETRY);
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "a"), file(&long));
    settled(&net);
}

/// Regression: a private file came back with the system's default permissions,
/// for other accounts to read.
#[test]
fn what_is_put_back_is_for_its_owner_alone() {
    let mut net = pair(1);
    send(&mut net, "theirs", b"one");
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
    send(&mut net, "d/a", b"one");
    edit(&mut net, "mine", file(b"two"));
    *files(&mut net).mode(folder(), "mine") = Some(0o600);
    report(&mut net, "mine");
    for path in ["theirs", "mine", "d"] {
        link(&mut net, path);
        put_back(&mut net, path);
    }
    for path in ["theirs", "mine", "d/a"] {
        assert_eq!(*files(&mut net).mode(folder(), path), Some(0o600), "{path}");
    }
    assert_eq!(*files(&mut net).mode(folder(), "d"), Some(0o700));
    // One that newly comes has the system's default.
    send(&mut net, "new", b"one");
    assert_eq!(*files(&mut net).mode(folder(), "new"), None);
    settled(&net);
}

/// Regression: the directory's deletion took what was hidden in it along, and
/// the write of the file, a commit later, failed. One commit has both now.
#[test]
fn a_write_that_fails_halfway_over_a_hidden_directory_deletes_nothing() {
    for nth in 1..=2 {
        let mut net = pair(1);
        net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
        send(&mut net, "d/a", b"one");
        link(&mut net, "d");
        edit(&mut net, "d", file(b"mine"));
        files(&mut net).by_hand = true;
        overtakes(&mut net, "d");
        while !files(&mut net).asked.is_empty() {
            let last = files(&mut net).asked[0].1.action.name() == "read";
            if last {
                net.nodes[1].cx.storage.nth_fails = Some(nth);
            }
            step(&mut net);
            if last {
                break;
            }
        }
        let reached = net.nodes[1].cx.storage.nth_fails.take().is_none();
        assert_eq!(reached, nth == 1, "one commit has it all");
        if !reached {
            // Regression: a link that came next left `d/a` within a file.
            assert_eq!(versions(&net, 0), [("d".to_owned(), 1)]);
        }
        edit(&mut net, "d", None);
        files(&mut net).by_hand = false;
        net.settle();
        for path in ["d", "d/a"] {
            report(&mut net, path);
        }
        net.advance(LOCAL_RETRY);
        net.advance(LOCAL_RETRY);
        let live = versions(&net, 0);
        if reached {
            assert!(live.contains(&("d/a".to_owned(), 1)), "{nth}: {live:?}");
            assert_eq!(on_disk(&net, "d/a"), file(b"one"));
        } else {
            assert_eq!(live, [], "the file was there, and a person deleted it");
        }
        settled(&net);
    }
}

/// Regression: the same where the write was refused, and the commit went on.
#[test]
fn a_refused_write_over_a_hidden_directory_deletes_nothing() {
    for recorded in [false, true] {
        let mut one = config(1, vec![folder_key(1, 1)]);
        // Its first record is `x`; the next is of `d`.
        one.signing = licketysync_keys::Signing::FailingAt(1);
        let mut net = Net::new(vec![config(0, vec![folder_key(1, 1)]), one]);
        files(&mut net).edited = true;
        net.connect(0, 1);
        if recorded {
            net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
        }
        send(&mut net, "d/a", b"one");
        edit(&mut net, "x", file(b"x"));
        report(&mut net, "x");
        let before = versions(&net, 0);
        link(&mut net, "d");
        edit(&mut net, "d", file(b"mine"));
        files(&mut net).by_hand = true;
        overtakes(&mut net, "d");
        for _ in 0..6 {
            if net.nodes[1].engine.counters().signing_failures == 0 {
                step(&mut net);
            }
        }
        assert_eq!(net.nodes[1].engine.counters().signing_failures, 1);
        assert!(of(&net).is_unseen("d/a"), "recorded {recorded}");
        edit(&mut net, "d", None);
        files(&mut net).by_hand = false;
        net.settle();
        for path in ["d", "d/a"] {
            report(&mut net, path);
        }
        net.advance(LOCAL_RETRY);
        net.advance(LOCAL_RETRY);
        assert_eq!(versions(&net, 0), before, "recorded {recorded}");
        assert_eq!(on_disk(&net, "d/a"), file(b"one"));
    }
}

/// A file in a hidden directory's place deletes what was on the disk beneath it,
/// at any depth, and no version that never came.
#[test]
fn a_file_over_a_hidden_directory_spares_a_version_that_never_came() {
    for (named, inner) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut net = pair(1);
        for (dir, _) in [("d", named), ("d/e", inner)].iter().filter(|(_, is)| *is) {
            net.with(0, |e, cx| e.mkdir(cx, folder(), dir, 1)).unwrap();
        }
        send(&mut net, "d/e/x", b"one");
        send(&mut net, "d/e/y", b"one");
        link(&mut net, "d/e/x");
        write(&mut net, 0, "d/e/x", b"nobody saw this").unwrap();
        write(&mut net, 0, "d/e/y", b"later").unwrap();
        net.advance(LOCAL_RETRY);
        assert_eq!(on_disk(&net, "d/e/y"), file(b"later"));
        link(&mut net, "d");
        edit(&mut net, "d", file(b"file"));
        report(&mut net, "d");
        let mut live: Vec<String> = versions(&net, 0).into_iter().map(|v| v.0).collect();
        // Node 0 has `d/e` for what is in it.
        live.retain(|path| path != "d/e");
        assert_eq!(live, ["d", "d/e/x"], "{named}, {inner}");
        // Once the file is gone there is room for it.
        edit(&mut net, "d", None);
        report(&mut net, "d");
        net.advance(LOCAL_RETRY);
        net.advance(LOCAL_RETRY);
        assert_eq!(on_disk(&net, "d/e/x"), file(b"nobody saw this"));
        settled(&net);
    }
}

/// Regression: a link took the file's place for a moment before what had been
/// hidden in the directory was looked at. Two devices then kept a record of a
/// file and of one within it.
#[test]
fn a_file_over_a_hidden_directory_survives_a_link_for_a_moment() {
    for overtaken in [true, false] {
        let mut net = pair(1);
        net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
        send(&mut net, "d/x", b"one");
        link(&mut net, "d");
        edit(&mut net, "d", file(b"mine"));
        files(&mut net).by_hand = true;
        overtakes(&mut net, "d");
        until(&mut net, "read");
        // It comes back just as it was.
        let kept = files(&mut net).clone();
        files(&mut net).by_hand = false;
        let (ticket, outcome) = files(&mut net).answer().unwrap();
        files(&mut net).by_hand = true;
        files(&mut net).link(folder(), "d");
        if overtaken {
            overtakes(&mut net, "d");
        }
        let answer = DiskEvent::Answer { ticket, outcome };
        net.with(1, |e, cx| e.disk_event(cx, answer));
        if !overtaken {
            overtakes(&mut net, "d");
        }
        let asked = core::mem::take(&mut files(&mut net).asked);
        *files(&mut net) = kept;
        files(&mut net).asked = asked;
        for path in ["d", "d/x"] {
            overtakes(&mut net, path);
        }
        files(&mut net).by_hand = false;
        net.settle();
        net.advance(LOCAL_RETRY);
        net.advance(LOCAL_RETRY);
        assert_eq!(versions(&net, 0), [("d".to_owned(), 1)], "{overtaken}");
        assert_eq!(on_disk(&net, "d"), file(b"mine"));
        assert!(of(&net).unseen.is_empty());
        settled(&net);
    }
}

/// Regression: a person put a file back while it waited for its directory. The
/// next time both had to be put back, the directory did not go first.
#[test]
fn a_file_that_came_back_by_itself_waits_for_its_directory_the_next_time() {
    // At each moment after the file was reported gone.
    for answers in 0..6 {
        let mut net = pair(1);
        net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
        send(&mut net, "d/a", b"one");
        link(&mut net, "d/a");
        edit(&mut net, "d/a", None);
        files(&mut net).by_hand = true;
        overtakes(&mut net, "d/a");
        for _ in 0..answers {
            if !files(&mut net).asked.is_empty() {
                step(&mut net);
            }
        }
        edit(&mut net, "d/a", file(b"one"));
        files(&mut net).by_hand = false;
        net.settle();
        report(&mut net, "d/a");
        net.advance(LOCAL_RETRY);
        net.advance(LOCAL_RETRY);
        assert!(of(&net).waits_above.is_empty(), "after {answers}");
        link(&mut net, "d/a");
        edit(&mut net, "d", None);
        put_back(&mut net, "d/a");
        assert_eq!(on_disk(&net, "d/a"), file(b"one"));
        assert_eq!(*files(&mut net).mode(folder(), "d"), Some(0o700));
        settled(&net);
    }
}

/// Regression: a file reported before the directory above it had that one made
/// with the system's default permissions.
#[test]
fn a_directory_is_put_back_before_what_is_in_it() {
    let mut net = pair(1);
    for dir in ["d", "d/e"] {
        net.with(0, |e, cx| e.mkdir(cx, folder(), dir, 1)).unwrap();
    }
    for path in ["d/e/a", "d/e/b"] {
        send(&mut net, path, b"one");
    }
    link(&mut net, "d");
    edit(&mut net, "d", None);
    files(&mut net).by_hand = true;
    for path in ["d/e/a", "d/e/b", "d/e", "d"] {
        overtakes(&mut net, path);
    }
    files(&mut net).by_hand = false;
    net.settle();
    net.advance(LOCAL_RETRY);
    net.advance(LOCAL_RETRY);
    for (path, mode) in [
        ("d", 0o700),
        ("d/e", 0o700),
        ("d/e/a", 0o600),
        ("d/e/b", 0o600),
    ] {
        assert_eq!(*files(&mut net).mode(folder(), path), Some(mode), "{path}");
    }
    settled(&net);
}

/// As above, where a link hid the file alone and its directory went since.
#[test]
fn a_directory_that_went_with_a_hidden_file_is_put_back_first() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
    send(&mut net, "d/a", b"one");
    link(&mut net, "d/a");
    edit(&mut net, "d/a", None);
    edit(&mut net, "d", None);
    report(&mut net, "d/a");
    net.advance(LOCAL_RETRY);
    net.advance(LOCAL_RETRY);
    assert_eq!(*files(&mut net).mode(folder(), "d"), Some(0o700));
    assert_eq!(*files(&mut net).mode(folder(), "d/a"), Some(0o600));
    settled(&net);
}

/// Regression: what a link hid counted as seen once a file was put there,
/// though the write of that file failed, and was deleted when it went again.
#[test]
fn a_failed_write_over_a_hidden_directory_deletes_nothing() {
    for recorded in [false, true] {
        let mut net = pair(1);
        if recorded {
            net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
        }
        send(&mut net, "d/a", b"one");
        let before = versions(&net, 0);
        link(&mut net, "d");
        edit(&mut net, "d", file(b"mine"));
        net.nodes[1].cx.storage.commit_fails = true;
        overtakes(&mut net, "d");
        edit(&mut net, "d", None);
        net.nodes[1].cx.storage.commit_fails = false;
        for _ in 0..20 {
            net.advance(LOCAL_RETRY);
        }
        report(&mut net, "d");
        report(&mut net, "d/a");
        assert_eq!(versions(&net, 0), before, "recorded {recorded}");
        settled(&net);
    }
}

#[test]
fn a_file_found_hidden_has_the_directories_above_it_looked_at() {
    let mut net = pair(1);
    for path in ["d/e/x", "d/y"] {
        send(&mut net, path, path.as_bytes());
    }
    files(&mut net).link(folder(), "d");
    // Of the link itself the disk says nothing yet.
    report(&mut net, "d/e/x");
    assert!(of(&net).is_unseen("d/y"));
    put_back(&mut net, "d");
    assert_eq!(on_disk(&net, "d/y"), file(b"d/y"));
    assert_eq!(on_disk(&net, "d/e/x"), file(b"d/e/x"));
    settled(&net);
}

/// Regression: an entry the store could not read failed every commit of the
/// folder that touched its file, for good.
#[test]
fn an_entry_the_store_cannot_read_is_written_over() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    send(&mut net, "gone", b"one");
    net.nodes[1].cx.storage.get_fail_prefix = Some(b"e/l/".to_vec());
    edit(&mut net, "a", file(b"mine"));
    report(&mut net, "a");
    edit(&mut net, "gone", None);
    report(&mut net, "gone");
    for _ in 0..40 {
        net.advance(LOCAL_RETRY);
    }
    assert!(!net.nodes[1].engine.folders[&folder()].held_paused());
    assert_eq!(versions(&net, 0), [("a".to_owned(), 1)]);
    settled(&net);
}

/// What was put in place while the store failed is known once it works again,
/// though another commit comes before the one that has its base.
#[test]
fn a_commit_of_other_entries_keeps_what_was_put_in_place() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    send(&mut net, "b", b"one");
    files(&mut net).by_hand = true;
    write(&mut net, 0, "a", b"two").unwrap();
    until(&mut net, "place");
    net.nodes[1].cx.storage.commit_fails = true;
    step(&mut net);
    net.nodes[1].cx.storage.commit_fails = false;
    // At once: that `b` is hidden.
    files(&mut net).link(folder(), "b");
    overtakes(&mut net, "b");
    files(&mut net).by_hand = false;
    files(&mut net).log.clear();
    net.settle();
    net.advance(LOCAL_RETRY);
    net.advance(LOCAL_RETRY);
    report(&mut net, "a");
    assert_eq!(on_disk(&net, "a"), file(b"two"));
    assert_eq!(reads(&net), 0);
    put_back(&mut net, "b");
    settled(&net);
}

/// A file saved again with the bytes it had is read once, and what it holds by
/// its new stamp is kept; a directory has nothing to keep.
#[test]
fn a_file_saved_again_unchanged_is_read_once() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
    send(&mut net, "d/a", b"one");
    edit(&mut net, "d/a", file(b"one"));
    report(&mut net, "d/a");
    let commits = net.nodes[1].cx.storage.commits;
    report(&mut net, "d");
    assert_eq!(net.nodes[1].cx.storage.commits, commits);
    restart(&mut net, 1, false, false);
    assert_eq!(reads(&net), 0);
    joined(&mut net);
}

/// Only what may be hidden is looked for beneath a path or above it.
#[test]
fn nothing_is_looked_at_for_nothing() {
    let looks = |net: &Net| {
        let log = &net.nodes[1].cx.files.log;
        log.iter().filter(|name| **name == "look").count()
    };
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
    for path in ["d/a", "d/b", "d/c"] {
        send(&mut net, path, b"one");
    }
    // A link at a file says nothing of the directory it is in.
    files(&mut net).link(folder(), "d/a");
    files(&mut net).log.clear();
    report(&mut net, "d/a");
    assert_eq!(looks(&net), 0);
    edit(&mut net, "d/a", file(b"one"));
    report(&mut net, "d/a");
    // A deleted directory takes what was seen in it along.
    edit(&mut net, "d", None);
    files(&mut net).log.clear();
    report(&mut net, "d");
    assert_eq!(looks(&net), 1);
    assert_eq!(versions(&net, 0), []);
    settled(&net);
}

/// While the disk is busy entries wait until there are many.
#[test]
fn entries_wait_while_the_disk_is_busy_until_there_are_many() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    files(&mut net).by_hand = true;
    edit(&mut net, "a", file(b"new"));
    overtakes(&mut net, "a");
    for (waiting, saved) in [(SAVE_AT - 1, false), (SAVE_AT, true)] {
        let f = net.nodes[1].engine.folders.get_mut(&folder()).unwrap();
        f.disk.unsaved = (0..waiting).map(|n| format!("none/{n}")).collect();
        net.with(1, |e, cx| e.save_entries(cx));
        assert_eq!(of(&net).unsaved.is_empty(), saved, "{waiting}");
    }
    files(&mut net).by_hand = false;
    net.settle();
    settled(&net);
}

/// Which boot the engine runs in is saved once, not at each commit.
#[test]
fn the_boot_is_saved_once() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    net.nodes[1].cx.storage.commit_log.clear();
    send(&mut net, "b", b"one");
    link(&mut net, "b");
    let log = &net.nodes[1].cx.storage.commit_log;
    let key = crate::store::trust_key(&folder());
    assert_eq!(key, [&b"e/v/"[..], folder().as_bytes()].concat());
    assert!(!log.is_empty() && log.iter().all(|keys| !keys.contains(&key)));
}

/// A person saves a file beside its conflict copy, which becomes a file of its
/// own: what was seen of it is still known.
#[test]
fn a_conflict_copy_that_becomes_a_file_is_not_read_again() {
    let mut net = pair(1);
    net.disconnect(0, 1);
    edit(&mut net, "a", file(b"mine"));
    report(&mut net, "a");
    write(&mut net, 0, "a", b"theirs").unwrap();
    net.connect(0, 1);
    net.advance(LOCAL_RETRY);
    edit(&mut net, "a", file(b"both"));
    files(&mut net).log.clear();
    report(&mut net, "a");
    net.advance(LOCAL_RETRY);
    assert_eq!(versions(&net, 1).len(), 2, "{:?}", versions(&net, 1));
    assert_eq!(reads(&net), 1, "the file saved");
    restart(&mut net, 1, true, false);
    assert_eq!(reads(&net), 0);
    joined(&mut net);
}

/// Regression: a conflict copy came back with the permissions it was first put
/// there with, though a person had made it private since.
#[test]
fn a_conflict_copy_is_put_back_for_its_owner_alone() {
    let mut tried = 0;
    for name in 0..20u8 {
        let mut net = pair(1);
        let path = name.to_string();
        edit(&mut net, &path, file(b"mine"));
        *files(&mut net).mode(folder(), &path) = Some(0o644);
        write(&mut net, 0, &path, b"theirs").unwrap();
        net.advance(LOCAL_RETRY);
        report(&mut net, &path);
        let mut paths = net.nodes[1].cx.files.paths(&folder()).into_iter();
        let copy = paths.find(|p| p.contains("(conflict")).unwrap();
        if on_disk(&net, &copy) != file(b"mine") {
            continue;
        }
        tried += 1;
        assert_eq!(*files(&mut net).mode(folder(), &copy), Some(0o644));
        *files(&mut net).mode(folder(), &copy) = Some(0o600);
        link(&mut net, &copy);
        put_back(&mut net, &copy);
        assert_eq!(on_disk(&net, &copy), file(b"mine"));
        assert_eq!(*files(&mut net).mode(folder(), &copy), Some(0o600));
    }
    assert!(tried > 0, "this device's version never gave way");
}

#[test]
fn a_conflict_copy_is_put_back_with_its_time() {
    let mut net = pair(1);
    net.disconnect(0, 1);
    edit(&mut net, "a", file(b"mine"));
    report(&mut net, "a");
    let theirs = b"theirs";
    net.with(0, |e, cx| e.write_file(cx, folder(), "a", theirs, -77))
        .unwrap();
    net.connect(0, 1);
    net.advance(LOCAL_RETRY);
    let paths = net.nodes[1].cx.files.paths(&folder());
    let copy = paths.into_iter().find(|p| p.contains("(conflict")).unwrap();
    link(&mut net, &copy);
    edit(&mut net, &copy, None);
    files(&mut net).by_hand = true;
    overtakes(&mut net, &copy);
    until(&mut net, "place");
    let Action::Place { new, .. } = &net.nodes[1].cx.files.asked[0].1.action else {
        panic!("no place");
    };
    let crate::disk::New::File { mtime_ns, .. } = new else {
        panic!("no file");
    };
    assert_eq!(on_disk(&net, "a"), file(b"mine"));
    assert_eq!(*mtime_ns, -77);
}

/// An entry with the file's own stamp and another record vouches for nothing,
/// though after a crash it is not written over at once.
#[test]
fn an_entry_of_another_record_under_the_files_stamp_is_not_believed() {
    let mut net = pair(1);
    send(&mut net, "here", b"two");
    send(&mut net, "other", b"three");
    let n = &mut net.nodes[1];
    let key = |path: &str| entry_key(&folder(), path);
    // The record follows the format and the state.
    let record = n.cx.storage.committed[&key("other")][2..34].to_vec();
    let here = n.cx.storage.committed.get_mut(&key("here")).unwrap();
    here[2..34].copy_from_slice(&record);
    restart(&mut net, 1, false, false);
    assert_eq!(reads(&net), 1);
    assert_eq!(on_disk(&net, "here"), file(b"two"));
    joined(&mut net);
}

/// A hidden conflict copy goes with the directory whose place a file takes: it
/// is not wanted back beneath that file.
#[test]
fn a_hidden_conflict_copy_goes_when_a_file_replaces_its_directory() {
    let mut net = pair(1);
    net.disconnect(0, 1);
    edit(&mut net, "d/a", file(b"mine"));
    report(&mut net, "d/a");
    net.with(0, |e, cx| e.write_file(cx, folder(), "d/a", b"theirs", -77))
        .unwrap();
    net.connect(0, 1);
    net.advance(LOCAL_RETRY);
    let paths = net.nodes[1].cx.files.paths(&folder());
    let copy = paths.into_iter().find(|p| p.contains("(conflict")).unwrap();
    link(&mut net, "d");
    assert!(of(&net).is_unseen(&copy));
    edit(&mut net, "d", file(b"file"));
    report(&mut net, "d");
    net.advance(LOCAL_RETRY);
    assert!(!of(&net).is_unseen(&copy), "{:?}", of(&net).unseen);
    assert_eq!(on_disk(&net, "d"), file(b"file"));
    assert_eq!(on_disk(&net, &copy), None);
    settled(&net);
}

/// A directory that the disk refuses to put back is not asked for again and
/// again by the files beneath it.
#[test]
fn a_file_beneath_a_directory_that_stays_refused_waits_with_it() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 1)).unwrap();
    send(&mut net, "d/x", b"one");
    link(&mut net, "d");
    edit(&mut net, "d", None);
    files(&mut net).log.clear();
    for path in ["d", "d/x"] {
        says(&mut net, "place", Outcome::Cannot(Refusal::Denied));
        report(&mut net, path);
    }
    for _ in 0..12 {
        says(&mut net, "place", Outcome::Cannot(Refusal::Denied));
        net.advance(LOCAL_RETRY);
    }
    let log = &files(&mut net).log;
    let asked = log.iter().filter(|name| **name == "place").count();
    assert!(asked <= 2, "{log:?}");
    files(&mut net).upset = None;
    report(&mut net, "d");
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "d/x"), file(b"one"));
    settled(&net);
}
