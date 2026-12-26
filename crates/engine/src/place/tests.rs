// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Node 0 writes; node 1's files are what the engine puts there and what a
//! person does to them, reported or not.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use core::time::Duration;

use licketysync_protocol::frame::MessageType;

use crate::disk::{Action, Delay, DiskEvent, Outcome, Refusal, Seen, Trouble};
use crate::issues::IssueKind;
use crate::local::{LOCAL_RETRY, LocalChange};
use crate::place::FULL_RETRY;
use crate::store::chunk_key;
use crate::sync::disk::{Left, OnDisk, State};
use crate::testkit::{Content, Files, Hold, Net, Upset, config, folder_key, noise};
use crate::tests::{folder, write};
use crate::walks::APART;

mod entries;
mod gone;

/// The paths and bytes of some files.
type Bytes = Vec<(String, Vec<u8>)>;

/// Node 0 with the write key and node 1 with the key of `tier`, connected.
fn pair(tier: u8) -> Net {
    let one = config(1, vec![folder_key(1, tier)]);
    let mut net = Net::new(vec![config(0, vec![folder_key(1, 1)]), one]);
    net.nodes[1].cx.files.edited = true;
    net.connect(0, 1);
    net
}

fn files(net: &mut Net) -> &mut Files {
    &mut net.nodes[1].cx.files
}

/// The bytes at `path` on node 1's disk.
fn on_disk(net: &Net, path: &str) -> Option<Content> {
    net.nodes[1].cx.files.content(&folder(), path).cloned()
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "what is at a path, as `on_disk` says it"
)]
fn file(bytes: &[u8]) -> Option<Content> {
    Some(Some(bytes.to_vec()))
}

const DIRECTORY: Option<Content> = Some(None);

/// Node 0 writes `bytes` at `path`, and all that follows from it is done.
fn send(net: &mut Net, path: &str, bytes: &[u8]) {
    write(net, 0, path, bytes).unwrap();
    net.advance(LOCAL_RETRY);
}

/// Node 0 deletes `path`, and all that follows from it is done.
fn delete(net: &mut Net, path: &str) {
    net.with(0, |e, cx| e.delete(cx, folder(), path, 1))
        .unwrap();
    net.advance(LOCAL_RETRY);
}

/// A person edits node 1's files, unnoticed.
fn edit(net: &mut Net, path: &str, content: Option<Content>) {
    files(net).edit(folder(), path, content);
}

/// Node 1's disk reports what is at `path`, and all that follows is done.
fn report(net: &mut Net, path: &str) -> Option<LocalChange> {
    let seen = net.nodes[1].cx.files.seen(&(folder(), path.to_owned()));
    let event = DiskEvent::Report {
        folder: folder(),
        path: path.to_owned(),
        seen,
        named: false,
    };
    let change = net.with(1, |e, cx| e.disk_event(cx, event));
    net.advance(LOCAL_RETRY);
    change
}

/// Node 1 starts again with the files as they are, all reported.
fn start(net: &mut Net, tier: u8) {
    net.restart(1, config(1, vec![folder_key(1, tier)]));
    files(net).by_hand = false;
    net.settle();
    for path in net.nodes[1].cx.files.paths(&folder()) {
        report(net, &path);
    }
    net.connect(0, 1);
    net.advance(LOCAL_RETRY);
}

/// The paths with a live version on node `i`, and how many versions each has
/// that differ.
fn versions(net: &Net, i: usize) -> Vec<(String, usize)> {
    let files = net.nodes[i].engine.files(&folder());
    let live = files
        .iter()
        .filter(|f| f.heads.iter().any(|h| !h.tombstone));
    live.map(|f| (f.path.clone(), 1 + f.conflict_copies.len()))
        .collect()
}

/// Node 1's disk answers `outcome` to its next request of this name, and does
/// nothing.
fn says(net: &mut Net, name: &'static str, outcome: Outcome) {
    let made = false;
    files(net).upset = Some((name, Upset::Says { made, outcome }));
}

fn issues(net: &Net) -> Vec<IssueKind> {
    let list = net.nodes[1].engine.issues().list();
    list.iter().map(|i| i.kind).collect()
}

/// Nothing is left to do on node 1, no temporary file stays, no fault of the
/// engine's own was counted, and both nodes hold the same versions.
fn settled(net: &Net) {
    let n = &net.nodes[1];
    assert!(n.cx.files.asked.is_empty(), "{:?}", n.cx.files.asked);
    assert!(!n.engine.local_changes_pending());
    assert!(n.cx.files.temps.is_empty(), "a temporary file stays");
    assert_eq!(n.engine.counters().internal_errors, 0);
    assert_eq!(versions(net, 0), versions(net, 1));
}

/// What node 1 keeps in memory of its files.
fn of(net: &Net) -> &OnDisk {
    &net.nodes[1].engine.folders[&folder()].disk
}

/// The bytes of every file on node 1's disk, but for the archive.
fn live(net: &Net) -> Vec<Vec<u8>> {
    let paths = net.nodes[1].cx.files.paths(&folder());
    let all = paths.iter().filter_map(|p| on_disk(net, p));
    all.flatten().collect()
}

#[test]
fn a_new_version_replaces_the_last_one_which_goes_to_the_archive() {
    let long = noise(3, 5_000);
    let mut net = pair(1);
    send(&mut net, "d/a", b"one");
    assert_eq!(on_disk(&net, "d/a"), file(b"one"));
    send(&mut net, "d/a", &long);
    assert_eq!(on_disk(&net, "d/a"), file(&long));
    send(&mut net, "d/a", b"");
    assert_eq!(on_disk(&net, "d/a"), file(b""));
    delete(&mut net, "d/a");
    assert_eq!(net.nodes[1].cx.files.paths(&folder()), Vec::<String>::new());
    let was = [&b"one"[..], &long, b""];
    let was: Bytes = was.iter().map(|b| ("d/a".into(), b.to_vec())).collect();
    assert_eq!(net.nodes[1].cx.files.archive, was);
    settled(&net);
}

#[test]
fn a_change_nobody_reported_yet_is_written_down_before_anything_replaces_it() {
    // By what the version that comes says, and what the person did.
    let mine: [Option<Content>; 4] = [file(b"mine"), file(b""), None, DIRECTORY];
    for (theirs, mine) in [Some(&b"two"[..]), None]
        .into_iter()
        .flat_map(|t| mine.iter().map(move |m| (t, m.clone())))
    {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        edit(&mut net, "a", None);
        if mine.is_some() {
            edit(&mut net, "a", mine.clone());
        }
        match theirs {
            Some(bytes) => send(&mut net, "a", bytes),
            None => delete(&mut net, "a"),
        }
        settled(&net);
        let case = format!("{theirs:?} over {mine:?}");
        let all = live(&net);
        if let Some(Some(mine)) = &mine {
            assert!(all.contains(mine), "{case}: the person's file is lost");
        }
        if let Some(theirs) = theirs {
            assert!(all.iter().any(|b| b == theirs), "{case}");
        }
        // Both nodes' disks hold the same.
        let there = &net.nodes[0].cx.files;
        for path in net.nodes[1].cx.files.paths(&folder()) {
            assert_eq!(
                there.content(&folder(), &path).cloned(),
                on_disk(&net, &path),
                "{case}"
            );
        }
    }
}

#[test]
fn a_file_saved_just_before_the_change_is_never_replaced() {
    for (what, name) in [("two", "place"), ("", "archive")] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        files(&mut net).upset = Some((name, Upset::Edit("a".into(), file(b"mine"))));
        if what.is_empty() {
            delete(&mut net, "a");
        } else {
            send(&mut net, "a", what.as_bytes());
        }
        net.advance(LOCAL_RETRY);
        assert!(net.nodes[1].cx.files.upset.is_none(), "{name} was asked");
        let live = live(&net);
        assert!(live.iter().any(|b| b == b"mine"), "{name}: {live:?}");
        settled(&net);
    }
}

#[test]
fn a_crash_between_a_change_and_its_commit_writes_no_record() {
    for name in ["place", "archive", "remove"] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
        net.advance(LOCAL_RETRY);
        files(&mut net).upset = Some((name, Upset::Dies));
        match name {
            "place" => send(&mut net, "a", b"two"),
            "archive" => delete(&mut net, "a"),
            _ => delete(&mut net, "d"),
        }
        assert!(net.nodes[1].cx.files.upset.is_none(), "{name} was asked");
        let records = net.nodes[0].engine.folder(&folder()).unwrap().records.len();
        start(&mut net, 1);
        settled(&net);
        let now = net.nodes[1].engine.folder(&folder()).unwrap().records.len();
        assert_eq!(now, records, "{name}");
        let want = match name {
            "place" => file(b"two"),
            "archive" => None,
            _ => file(b"one"),
        };
        assert_eq!(on_disk(&net, "a"), want, "{name}");
        assert_eq!(on_disk(&net, "d").is_some(), name != "remove");
    }
}

#[test]
fn a_full_disk_raises_an_issue_and_the_change_is_made_once_there_is_room() {
    for (name, made) in [("fill", false), ("place", false), ("place", true)] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        let outcome = Outcome::Later(Delay::Full);
        files(&mut net).upset = Some((name, Upset::Says { made, outcome }));
        write(&mut net, 0, "a", b"two").unwrap();
        let first = if made { b"two" } else { b"one" };
        assert_eq!(on_disk(&net, "a"), file(first), "{name}, not yet");
        assert_eq!(issues(&net), [IssueKind::DiskFull]);
        assert_eq!(net.nodes[1].cx.files.temps.len(), 0, "room is given back");
        let asked = net.nodes[1].cx.files.log.len();
        net.advance(Duration::from_secs(50));
        let since = &net.nodes[1].cx.files.log[asked..];
        assert!(!since.contains(&"fill"), "not written again at once");
        net.advance(Duration::from_secs(20));
        assert_eq!(on_disk(&net, "a"), file(b"two"));
        assert_eq!(
            net.nodes[1].cx.files.archive,
            [("a".into(), b"one".to_vec())]
        );
        assert_eq!(versions(&net, 1), [("a".to_owned(), 1)], "{name}");
        settled(&net);
    }
}

#[test]
fn a_version_put_there_whose_record_was_replaced_before_its_base_followed_goes() {
    // The bugs: the answer to a change that was made after all was lost, or
    // came after a later record; a deletion then found a base that said nothing
    // was there, and left the file; or the file was taken for a person's.
    let later = || Upset::Says {
        made: true,
        outcome: Outcome::Later(Delay::Io),
    };
    for then in [None, Some(&b"two"[..])] {
        let mut net = pair(1);
        files(&mut net).upset = Some(("place", later()));
        write(&mut net, 0, "d/a", b"one").unwrap();
        assert_eq!(on_disk(&net, "d/a"), file(b"one"));
        match then {
            None => delete(&mut net, "d/a"),
            Some(bytes) => send(&mut net, "d/a", bytes),
        }
        net.advance(LOCAL_RETRY);
        assert_eq!(on_disk(&net, "d/a"), then.and_then(file));
        assert_eq!(
            on_disk(&net, "d").is_some(),
            then.is_some(),
            "its directory"
        );
        assert_eq!(versions(&net, 0).len(), usize::from(then.is_some()));
        settled(&net);
    }
    // A removal whose answer was lost is no deletion of a person's.
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    files(&mut net).upset = Some(("archive", later()));
    net.with(0, |e, cx| e.delete(cx, folder(), "a", 1)).unwrap();
    assert_eq!(on_disk(&net, "a"), None);
    send(&mut net, "a", b"two");
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "a"), file(b"two"));
    assert_eq!(versions(&net, 0), [("a".to_owned(), 1)]);
    settled(&net);
}

#[test]
fn a_path_the_disk_refuses_waits_for_a_report_and_holds_up_no_other() {
    for name in ["look", "place"] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        says(&mut net, name, Outcome::Cannot(Refusal::Denied));
        write(&mut net, 0, "a", b"two").unwrap();
        assert_eq!(issues(&net), [IssueKind::DiskRefused]);
        assert_eq!(net.nodes[1].engine.counters().disk_refusals, 1);
        assert!(files(&mut net).temps.is_empty(), "{name}: it is of no use");
        net.advance(Duration::from_secs(600));
        assert_eq!(on_disk(&net, "a"), file(b"one"), "{name}: no polling");
        // Another file is placed meanwhile.
        send(&mut net, "b", b"other");
        assert_eq!(on_disk(&net, "b"), file(b"other"));
        assert_eq!(report(&mut net, "a"), None);
        assert_eq!(on_disk(&net, "a"), file(b"two"), "{name}");
        settled(&net);
    }
}

#[test]
fn a_refused_write_beside_the_files_is_asked_for_again() {
    // The bug: it waited for a report, but names no path to report.
    let mut net = pair(1);
    says(&mut net, "fill", Outcome::Cannot(Refusal::Denied));
    write(&mut net, 0, "a", b"one").unwrap();
    assert_eq!(on_disk(&net, "a"), None);
    assert_eq!(issues(&net), [IssueKind::DiskRefused]);
    assert_eq!(net.nodes[1].engine.counters().disk_refusals, 1);
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    settled(&net);
    // A file too large for the disk is not written over and over.
    says(&mut net, "fill", Outcome::Cannot(Refusal::TooLarge));
    write(&mut net, 0, "b", b"two").unwrap();
    net.advance(Duration::from_secs(600));
    assert_eq!(on_disk(&net, "b"), None);
}

#[test]
fn nothing_is_placed_in_a_folder_in_trouble_until_that_has_passed() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    let stands = |net: &mut Net, trouble| {
        let event = DiskEvent::Folder {
            folder: folder(),
            trouble,
            tag: None,
        };
        net.with(1, |e, cx| e.disk_event(cx, event));
    };
    stands(&mut net, Some(Trouble::ReadOnly));
    send(&mut net, "a", b"two");
    send(&mut net, "b", b"new");
    net.advance(Duration::from_secs(600));
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    assert_eq!(on_disk(&net, "b"), None);
    assert!(net.nodes[1].cx.files.temps.is_empty(), "nothing was filled");
    stands(&mut net, None);
    assert_eq!(on_disk(&net, "a"), file(b"two"));
    assert_eq!(on_disk(&net, "b"), file(b"new"));
    settled(&net);
}

#[test]
fn a_device_that_cannot_write_archives_what_a_person_did_there() {
    for mine in [&b"mine"[..], b"two", b""] {
        let mut net = pair(2);
        send(&mut net, "a", b"one");
        edit(&mut net, "a", file(mine));
        send(&mut net, "a", b"two");
        assert_eq!(on_disk(&net, "a"), file(b"two"));
        let archived = net.nodes[1].cx.files.archive.iter().any(|(_, b)| b == mine);
        assert_eq!(archived, mine != b"two", "{mine:?}");
        assert_eq!(versions(&net, 1), [("a".to_owned(), 1)]);
        settled(&net);
    }
}

/// Both nodes write `a` apart, and meet: node 1 has the other's version, or
/// its own, as a conflict copy, whose path this returns.
fn in_conflict(net: &mut Net) -> String {
    send(net, "a", b"one");
    net.disconnect(0, 1);
    write(net, 0, "a", b"theirs").unwrap();
    edit(net, "a", file(b"mine"));
    report(net, "a");
    net.connect(0, 1);
    net.advance(LOCAL_RETRY);
    assert_eq!(versions(net, 1), [("a".to_owned(), 2)]);
    settled(net);
    let paths = net.nodes[1].cx.files.paths(&folder());
    assert_eq!(paths.len(), 2, "both are there: {paths:?}");
    let live: Vec<Content> = paths.iter().filter_map(|p| on_disk(net, p)).collect();
    assert!(live.contains(&Some(b"mine".to_vec())) && live.contains(&Some(b"theirs".to_vec())));
    paths[1].clone()
}

#[test]
fn a_conflict_copy_deleted_by_hand_stays_gone_and_one_edited_is_a_file_of_its_own() {
    let mut net = pair(1);
    let copy = in_conflict(&mut net);
    edit(&mut net, &copy, None);
    assert_eq!(
        report(&mut net, &copy),
        None,
        "no change of the path beside"
    );
    assert_eq!(on_disk(&net, &copy), None);
    settled(&net);

    let mut net = pair(1);
    let copy = in_conflict(&mut net);
    edit(&mut net, &copy, file(b"edited"));
    report(&mut net, &copy);
    assert_eq!(on_disk(&net, &copy), file(b"edited"));
    settled(&net);
    // The next write of the path ends the conflict, and the copy stays as the
    // person left it, on every device.
    send(&mut net, "a", b"resolved");
    net.advance(LOCAL_RETRY);
    for node in &net.nodes {
        let content = |path: &str| node.cx.files.content(&folder(), path).cloned();
        assert_eq!(content(&copy), file(b"edited"));
        assert_eq!(content("a"), file(b"resolved"));
    }
    settled(&net);
}

#[test]
fn the_copy_of_a_private_file_is_private_and_is_forgotten_once_gone() {
    let mut net = pair(1);
    // Not the bits a copy gets when those of its file are not known.
    let private = Some(0o640);
    // By turns, until the person's version is the one that gives way.
    for i in 0..20u8 {
        let path = format!("{i}");
        edit(&mut net, &path, file(b"mine"));
        *files(&mut net).mode(folder(), &path) = private;
        write(&mut net, 0, &path, b"theirs").unwrap();
        net.advance(LOCAL_RETRY);
        report(&mut net, &path);
        let of = net.nodes[1].cx.files.paths(&folder());
        let copy = of.into_iter().find(|p| p.starts_with(&format!("{path} ")));
        let copy = copy.unwrap();
        if on_disk(&net, &copy) != file(b"mine") {
            let theirs = *files(&mut net).mode(folder(), &copy);
            assert_eq!(theirs, None, "the system's default");
            continue;
        }
        assert_eq!(*files(&mut net).mode(folder(), &copy), private);
        assert_eq!(*files(&mut net).mode(folder(), &path), private);
        edit(&mut net, &copy, None);
        report(&mut net, &copy);
        send(&mut net, &path, b"resolved");
        let disk = &net.nodes[1].engine.folders[&folder()].disk;
        assert!(!disk.copies.contains_key(&copy) && !disk.modes.contains_key(&copy));
        settled(&net);
        return;
    }
    panic!("the person's version never gave way");
}

#[test]
fn a_chunk_lost_before_its_file_was_written_is_fetched_again() {
    let bytes = noise(5, 3_000);
    let mut net = pair(1);
    files(&mut net).by_hand = true;
    let record = write(&mut net, 0, "a", &bytes).unwrap();
    net.advance(LOCAL_RETRY);
    let view = net.nodes[0].engine.folder(&folder()).unwrap();
    let r = view.records.iter().find(|r| r.hash == record).unwrap();
    let last = r.chunks.last().unwrap().cipher_hash;
    net.nodes[1].cx.storage.flip(&chunk_key(&folder(), &last));
    files(&mut net).by_hand = false;
    net.advance(Duration::from_secs(120));
    assert_eq!(on_disk(&net, "a"), file(&bytes));
    settled(&net);
}

#[test]
fn a_file_whose_version_is_replaced_while_it_is_written_is_written_afresh() {
    let (first, second) = (noise(6, 5_000), noise(7, 4_000));
    let mut net = pair(1);
    files(&mut net).by_hand = true;
    write(&mut net, 0, "a", &first).unwrap();
    // The look, and the first chunk.
    for _ in 0..2 {
        let f = files(&mut net);
        f.by_hand = false;
        let (ticket, outcome) = f.answer().unwrap();
        f.by_hand = true;
        let event = DiskEvent::Answer { ticket, outcome };
        net.with(1, |e, cx| e.disk_event(cx, event));
    }
    assert_eq!(net.nodes[1].cx.files.temps.len(), 1, "being written");
    write(&mut net, 0, "a", &second).unwrap();
    files(&mut net).by_hand = false;
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "a"), file(&second));
    assert_eq!(net.nodes[1].cx.files.archive, [], "never placed");
    settled(&net);
}

#[test]
fn files_back_in_a_directory_that_was_away_are_the_persons() {
    // The bug: what the engine knew of a file that left with its directory was
    // taken to hold for it once it was back, and the person's was archived.
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    send(&mut net, "d/a", b"one");
    let there = net.nodes[1].cx.files.clone();
    edit(&mut net, "d", None);
    report(&mut net, "d");
    assert_eq!(versions(&net, 0), [], "deleted everywhere");
    *files(&mut net) = there;
    report(&mut net, "d/a");
    report(&mut net, "d");
    assert_eq!(on_disk(&net, "d/a"), file(b"one"));
    assert_eq!(net.nodes[1].cx.files.archive, []);
    let want = ["d", "d/a"].map(|p| (p.to_owned(), 1));
    assert_eq!(versions(&net, 0), want);
    settled(&net);
}

#[test]
fn a_directory_made_for_a_file_goes_with_it_and_a_persons_is_recorded_and_stays() {
    for restart in [false, true] {
        let mut net = pair(1);
        send(&mut net, "x/y/a", b"one");
        report(&mut net, "x/y");
        assert_eq!(
            versions(&net, 1),
            [("x/y/a".to_owned(), 1)],
            "not a person's"
        );
        if restart {
            start(&mut net, 1);
            assert_eq!(versions(&net, 1), [("x/y/a".to_owned(), 1)], "nor now");
        }
        delete(&mut net, "x/y/a");
        assert_eq!(net.nodes[1].cx.files.paths(&folder()), Vec::<String>::new());
        settled(&net);
    }
    let mut net = pair(1);
    edit(&mut net, "x", DIRECTORY);
    report(&mut net, "x");
    send(&mut net, "x/a", b"one");
    delete(&mut net, "x/a");
    assert_eq!(on_disk(&net, "x"), DIRECTORY);
    assert_eq!(versions(&net, 0), [("x".to_owned(), 1)]);
    settled(&net);
}

#[test]
fn a_directory_reported_while_its_look_waits_is_a_persons_though_a_file_came() {
    let mut net = pair(1);
    edit(&mut net, "x", DIRECTORY);
    let outcome = Outcome::Later(Delay::Busy);
    files(&mut net).upset = Some((
        "look",
        Upset::Says {
            made: false,
            outcome,
        },
    ));
    let seen = net.nodes[1].cx.files.seen(&(folder(), "x".into()));
    let event = DiskEvent::Report {
        folder: folder(),
        path: "x".into(),
        seen,
        named: false,
    };
    net.with(1, |e, cx| e.disk_event(cx, event));
    write(&mut net, 0, "x/a", b"one").unwrap();
    assert_eq!(on_disk(&net, "x/a"), file(b"one"));
    net.advance(LOCAL_RETRY);
    delete(&mut net, "x/a");
    assert_eq!(versions(&net, 0), [("x".to_owned(), 1)], "recorded");
    assert_eq!(on_disk(&net, "x"), DIRECTORY);
    settled(&net);
}

#[test]
fn a_file_takes_the_place_of_a_directory_once_nothing_is_kept_in_it() {
    let mut net = pair(1);
    send(&mut net, "x/a", b"one");
    // A person's, which node 0 does not know of when it writes `x`.
    edit(&mut net, "x/mine", file(b"mine"));
    delete(&mut net, "x/a");
    assert_eq!(on_disk(&net, "x/mine"), file(b"mine"));
    send(&mut net, "x", b"file");
    assert_eq!(
        on_disk(&net, "x/mine"),
        file(b"mine"),
        "never over what is there"
    );
    assert_ne!(on_disk(&net, "x"), file(b"file"));
    edit(&mut net, "x/mine", None);
    report(&mut net, "x/mine");
    assert_eq!(on_disk(&net, "x"), file(b"file"));
    settled(&net);
}

#[test]
fn a_file_a_person_puts_where_a_directory_was_deletes_what_was_in_it() {
    // The bug: only the directory was replaced, and the files in it stayed on
    // every other device, in the way of the file.
    for recorded in [true, false] {
        let mut net = pair(1);
        if recorded {
            net.with(0, |e, cx| e.mkdir(cx, folder(), "x", 0)).unwrap();
        }
        send(&mut net, "x/a", b"one");
        send(&mut net, "x/y/b", b"two");
        edit(&mut net, "x", None);
        edit(&mut net, "x", file(b"file"));
        report(&mut net, "x");
        assert_eq!(versions(&net, 0), [("x".to_owned(), 1)], "{recorded}");
        let there = net.nodes[0].cx.files.content(&folder(), "x").cloned();
        assert_eq!(there, file(b"file"));
        settled(&net);
    }
}

#[test]
fn a_link_where_a_version_is_to_be_is_left_alone_until_it_goes() {
    for seen in [Seen::Foreign, Seen::Unseen] {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        let outcome = Outcome::Seen(seen);
        files(&mut net).upset = Some((
            "look",
            Upset::Says {
                made: false,
                outcome,
            },
        ));
        send(&mut net, "a", b"two");
        net.advance(Duration::from_secs(600));
        assert_eq!(on_disk(&net, "a"), file(b"one"), "{seen:?}");
        report(&mut net, "a");
        assert_eq!(on_disk(&net, "a"), file(b"two"));
        settled(&net);
    }
}

#[test]
fn what_is_made_again_after_an_unfinished_deletion_is_not_deleted_everywhere() {
    // The bug: the deletion was made, but its base did not follow (the program
    // ended, or the commit failed). The same directory or empty file, made
    // again elsewhere, was taken to be on the disk by that base, and the look
    // that found nothing there then deleted it on every device.
    for (directory, dies) in [(true, true), (true, false), (false, true), (false, false)] {
        let case = format!("directory: {directory}, the program ended: {dies}");
        let make = |net: &mut Net| {
            if directory {
                net.with(0, |e, cx| e.mkdir(cx, folder(), "a", 0)).unwrap();
            } else {
                write(net, 0, "a", b"").unwrap();
            }
        };
        let mut net = pair(1);
        make(&mut net);
        net.advance(LOCAL_RETRY);
        let was = on_disk(&net, "a");
        assert!(was.is_some(), "{case}");
        files(&mut net).by_hand = true;
        delete(&mut net, "a");
        // The look, then the change itself.
        let mut answers = Vec::new();
        for _ in 0..2 {
            let f = files(&mut net);
            f.by_hand = false;
            let (ticket, outcome) = f.answer().unwrap();
            f.by_hand = true;
            let event = DiskEvent::Answer { ticket, outcome };
            if answers.is_empty() {
                net.with(1, |e, cx| e.disk_event(cx, event.clone()));
            }
            answers.push(event);
        }
        assert_eq!(on_disk(&net, "a"), None, "{case}");
        if dies {
            net.restart(1, config(1, vec![folder_key(1, 1)]));
            net.connect(0, 1);
        } else {
            net.nodes[1].cx.storage.commit_fails = true;
            let done = answers.pop().unwrap();
            net.with(1, |e, cx| e.disk_event(cx, done));
            net.nodes[1].cx.storage.commit_fails = false;
        }
        // It is made again before node 1 has looked.
        make(&mut net);
        net.advance(Duration::from_secs(60));
        files(&mut net).by_hand = false;
        net.advance(Duration::from_secs(60));
        assert_eq!(on_disk(&net, "a"), was, "{case}");
        assert_eq!(versions(&net, 0), [("a".to_owned(), 1)], "{case}");
        settled(&net);
    }
}

#[test]
fn a_version_waits_where_it_is_while_its_copy_name_cannot_be_used() {
    // The bug: nothing said why they waited, and a copy name that another
    // file had was never tried again.
    let private = Some(0o640);
    for case in ["look", "place", "taken"] {
        let mut waited = false;
        for i in 0..20u8 {
            let mut net = pair(1);
            send(&mut net, "a", b"one");
            net.disconnect(0, 1);
            let mine = [b'm', i];
            edit(&mut net, "a", file(&mine));
            *files(&mut net).mode(folder(), "a") = private;
            report(&mut net, "a");
            let record = net.nodes[1].engine.bases(&folder(), "a")[0].1;
            let copy = crate::sync::disk::copy_name("a", &record).unwrap();
            if case == "taken" {
                edit(&mut net, &copy, file(b"other"));
                report(&mut net, &copy);
            }
            write(&mut net, 0, "a", &[b't', i]).unwrap();
            files(&mut net).by_hand = true;
            net.connect(0, 1);
            for _ in 0..30 {
                let front = net.nodes[1].cx.files.asked.front();
                let at_copy = front.is_some_and(|(_, r)| match &r.action {
                    Action::Look { path } => case == "look" && *path == copy,
                    Action::Place { path, .. } => case == "place" && *path == copy,
                    _ => false,
                });
                if at_copy {
                    says(&mut net, case, Outcome::Cannot(Refusal::Name));
                }
                step(&mut net);
            }
            files(&mut net).by_hand = false;
            net.advance(Duration::from_secs(60));
            let view = net.nodes[1].engine.files(&folder());
            let shown = view.iter().find(|f| f.path == "a").unwrap().heads[0].hash;
            if shown == record {
                continue;
            }
            waited = true;
            assert_eq!(on_disk(&net, "a"), file(&mine), "{case}");
            assert_eq!(issues(&net), [IssueKind::DiskRefused], "{case}");
            if case == "taken" {
                assert_eq!(on_disk(&net, &copy), file(b"other"));
                delete(&mut net, &copy);
            } else {
                assert_eq!(report(&mut net, &copy), None);
            }
            net.advance(LOCAL_RETRY);
            assert_eq!(on_disk(&net, &copy), file(&mine), "{case}");
            assert_eq!(on_disk(&net, "a"), file(&[b't', i]), "{case}");
            assert_eq!(*files(&mut net).mode(folder(), &copy), private);
            settled(&net);
            break;
        }
        assert!(waited, "{case}: the person's version never gave way");
    }
}

#[test]
fn a_directory_left_while_another_change_beneath_it_waited_goes_too() {
    // The bug: what waited beneath it found nothing to do, and nobody looked
    // at the directory again; after a restart it was taken for a person's.
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "x", 0)).unwrap();
    net.with(0, |e, cx| e.mkdir(cx, folder(), "x/y", 0))
        .unwrap();
    send(&mut net, "x/a", b"one");
    // A person has removed one of the two already.
    edit(&mut net, "x/y", None);
    delete(&mut net, "x");
    net.advance(LOCAL_RETRY);
    assert_eq!(net.nodes[1].cx.files.paths(&folder()), Vec::<String>::new());
    settled(&net);
}

#[test]
fn a_directory_reported_as_its_deletion_came_goes_with_what_is_beneath_it() {
    // The bug: the report was taken for a person's directory that has no
    // record yet, so that it stayed once it was empty, and a restart then
    // recorded it.
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "x", 0)).unwrap();
    send(&mut net, "x/a", b"one");
    files(&mut net).by_hand = true;
    delete(&mut net, "x");
    let seen = net.nodes[1].cx.files.seen(&(folder(), "x".into()));
    let (folder, path) = (folder(), "x".to_owned());
    let event = DiskEvent::Report {
        folder,
        path,
        seen,
        named: false,
    };
    net.with(1, |e, cx| e.disk_event(cx, event));
    files(&mut net).by_hand = false;
    net.advance(LOCAL_RETRY);
    net.advance(LOCAL_RETRY);
    let paths = net.nodes[1].cx.files.paths(&folder);
    assert_eq!(paths, Vec::<String>::new());
    settled(&net);
}

#[test]
fn a_crash_while_a_directory_is_deleted_leaves_none_of_it() {
    // The bug: the directory's base said it was gone while the files in it
    // were still to go, and a crash then left it to be taken for a person's.
    for done in 1..12 {
        let mut net = pair(1);
        net.with(0, |e, cx| e.mkdir(cx, folder(), "x", 0)).unwrap();
        net.with(0, |e, cx| e.mkdir(cx, folder(), "x/y", 0))
            .unwrap();
        send(&mut net, "x/a", b"one");
        send(&mut net, "x/y/b", b"");
        files(&mut net).by_hand = true;
        delete(&mut net, "x");
        for _ in 0..done {
            let f = files(&mut net);
            f.by_hand = false;
            let answer = f.answer();
            f.by_hand = true;
            if let Some((ticket, outcome)) = answer {
                let event = DiskEvent::Answer { ticket, outcome };
                net.with(1, |e, cx| e.disk_event(cx, event));
            }
        }
        start(&mut net, 1);
        net.advance(LOCAL_RETRY);
        let paths = net.nodes[1].cx.files.paths(&folder());
        assert_eq!(paths, Vec::<String>::new(), "after {done} answers");
        settled(&net);
    }
}

#[test]
fn a_crash_while_a_file_replaces_a_directory_makes_no_conflict() {
    // The bug: the directory outlived the last file the engine kept in it, and
    // after a crash nothing said that the engine had made it.
    for done in 0..16 {
        let mut net = pair(1);
        send(&mut net, "x/y/b", b"one");
        files(&mut net).by_hand = true;
        net.with(0, |e, cx| e.delete(cx, folder(), "x/y/b", 1))
            .unwrap();
        write(&mut net, 0, "x", b"two").unwrap();
        net.advance(LOCAL_RETRY);
        for _ in 0..done {
            step(&mut net);
        }
        start(&mut net, 1);
        net.advance(LOCAL_RETRY);
        let case = format!("after {done} answers");
        assert_eq!(versions(&net, 0), [("x".to_owned(), 1)], "{case}");
        assert_eq!(on_disk(&net, "x"), file(b"two"), "{case}");
        settled(&net);
    }
}

#[test]
fn a_file_goes_where_a_directory_was_once_what_kept_it_is_gone() {
    // The bug: a file waited for a directory in its place to go; the last
    // things in that went without a commit, and the file waited on.
    let mut net = pair(1);
    send(&mut net, "x/y/a", b"one");
    send(&mut net, "x/y/b", b"");
    // The disk keeps the directories for a while.
    let busy = Outcome::Later(Delay::Busy);
    files(&mut net).refuse_removals = Some(busy);
    for path in ["x/y/a", "x/y/b"] {
        delete(&mut net, path);
    }
    send(&mut net, "x", b"two");
    assert_eq!(on_disk(&net, "x"), DIRECTORY);
    files(&mut net).refuse_removals = None;
    for _ in 0..4 {
        net.advance(LOCAL_RETRY);
    }
    assert_eq!(on_disk(&net, "x"), file(b"two"));
    settled(&net);
}

/// Node 1's disk answers its oldest request, and nothing more.
fn step(net: &mut Net) {
    let f = files(net);
    f.by_hand = false;
    let answer = f.answer();
    f.by_hand = true;
    if let Some((ticket, outcome)) = answer {
        let event = DiskEvent::Answer { ticket, outcome };
        net.with(1, |e, cx| e.disk_event(cx, event));
    }
}

/// How often node 1's disk was asked for `name`.
fn times(net: &Net, name: &str) -> usize {
    let log = &net.nodes[1].cx.files.log;
    log.iter().filter(|n| **n == name).count()
}

#[test]
fn a_refused_version_goes_in_place_once_what_was_in_the_way_is_gone() {
    // The bug: only a record written near it freed it, and nothing is written
    // when what was in the way had none.
    let mut net = pair(2);
    edit(&mut net, "x", file(b"mine"));
    report(&mut net, "x");
    send(&mut net, "x/a", b"one");
    assert_eq!(on_disk(&net, "x"), file(b"mine"));
    assert_eq!(issues(&net), [IssueKind::DiskRefused]);
    edit(&mut net, "x", None);
    report(&mut net, "x");
    assert_eq!(on_disk(&net, "x/a"), file(b"one"));
    settled(&net);
    // A file where a directory is, freed by a record beneath it.
    let mut net = pair(1);
    send(&mut net, "x/a", b"one");
    send(&mut net, "x", b"file");
    assert_eq!(on_disk(&net, "x"), DIRECTORY);
    assert_eq!(issues(&net), [IssueKind::DiskRefused]);
    delete(&mut net, "x/a");
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "x"), file(b"file"));
    settled(&net);
}

#[test]
fn a_refused_look_is_made_again_once_something_changes_near_it() {
    let mut net = pair(1);
    let refused = Outcome::Cannot(Refusal::Denied);
    says(&mut net, "look", refused);
    send(&mut net, "x/a", b"one");
    net.advance(Duration::from_secs(600));
    assert_eq!(on_disk(&net, "x/a"), None);
    assert_eq!(issues(&net), [IssueKind::DiskRefused]);
    edit(&mut net, "x", DIRECTORY);
    report(&mut net, "x");
    assert_eq!(on_disk(&net, "x/a"), file(b"one"));
    settled(&net);
}

#[test]
fn a_temporary_file_that_is_not_whole_any_more_is_written_afresh() {
    let mut net = pair(1);
    files(&mut net).by_hand = true;
    write(&mut net, 0, "a", b"one").unwrap();
    // The look and the one chunk; then the temporary file is lost.
    step(&mut net);
    step(&mut net);
    files(&mut net).temps.clear();
    files(&mut net).by_hand = false;
    net.advance(Duration::from_secs(20));
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    assert_eq!(times(&net, "fill"), 2);
    settled(&net);
}

#[test]
fn a_persons_change_does_not_wait_for_a_long_file_to_be_written() {
    // The bug: the file held the folder's only request to its end.
    let long = noise(9, 30_000);
    let mut alone = pair(1);
    send(&mut alone, "a", &long);
    let chunks = times(&alone, "fill");
    assert!(chunks > 4, "{chunks}");
    let mut net = pair(1);
    files(&mut net).by_hand = true;
    write(&mut net, 0, "a", &long).unwrap();
    step(&mut net);
    step(&mut net);
    edit(&mut net, "mine", file(b"mine"));
    let seen = net.nodes[1].cx.files.seen(&(folder(), "mine".into()));
    let (folder, path) = (folder(), "mine".to_owned());
    let event = DiskEvent::Report {
        folder,
        path,
        seen,
        named: false,
    };
    net.with(1, |e, cx| e.disk_event(cx, event));
    for _ in 0..4 {
        step(&mut net);
    }
    assert!(
        versions(&net, 1).contains(&("mine".to_owned(), 1)),
        "written down"
    );
    assert!(on_disk(&net, "a").is_none(), "still being written");
    files(&mut net).by_hand = false;
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "a"), file(&long));
    assert_eq!(times(&net, "fill"), chunks, "it went on where it was");
    settled(&net);
}

#[test]
fn what_the_engine_left_stays_while_the_next_version_arrives() {
    let mut net = pair(1);
    let outcome = Outcome::Later(Delay::Io);
    files(&mut net).upset = Some((
        "place",
        Upset::Says {
            made: true,
            outcome,
        },
    ));
    write(&mut net, 0, "a", b"one").unwrap();
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    // Its record is replaced before its base followed, and the content of the
    // next one is not there yet.
    let after = noise(5, 3_000);
    net.hold = Some(Hold::new(0, 1, MessageType::ChunkReply));
    write(&mut net, 0, "a", &after).unwrap();
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    assert_eq!(net.nodes[1].cx.files.archive, []);
    net.release();
    net.advance(Duration::from_secs(40));
    assert_eq!(on_disk(&net, "a"), file(&after));
    assert_eq!(versions(&net, 0), [("a".to_owned(), 1)]);
    settled(&net);
}

#[test]
fn three_versions_made_apart_are_each_in_a_file_of_their_own() {
    let one = config(1, vec![folder_key(1, 1)]);
    let two = config(2, vec![folder_key(1, 1)]);
    let mut net = Net::new(vec![config(0, vec![folder_key(1, 1)]), one, two]);
    net.nodes[1].cx.files.edited = true;
    write(&mut net, 0, "a", b"zero").unwrap();
    write(&mut net, 2, "a", b"two").unwrap();
    edit(&mut net, "a", file(b"one"));
    report(&mut net, "a");
    net.connect(0, 1);
    net.connect(1, 2);
    net.advance(Duration::from_secs(20));
    let mut all = live(&net);
    all.sort();
    assert_eq!(all, [&b"one"[..], b"two", b"zero"]);
    settled(&net);
}

#[test]
fn files_of_one_content_that_came_together_are_all_put_in_place() {
    let mut net = pair(1);
    net.disconnect(0, 1);
    let content = noise(4, 3_000);
    for path in ["a", "b", "c"] {
        write(&mut net, 0, path, &content).unwrap();
    }
    net.connect(0, 1);
    net.advance(Duration::from_secs(20));
    for path in ["a", "b", "c"] {
        assert_eq!(on_disk(&net, path), file(&content), "{path}");
    }
    settled(&net);
}

#[test]
fn what_changed_while_the_program_was_not_running_is_found_without_a_report() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    send(&mut net, "b", b"two");
    edit(&mut net, "a", file(b"mine"));
    edit(&mut net, "b", None);
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    net.settle();
    net.connect(0, 1);
    net.advance(LOCAL_RETRY);
    assert_eq!(versions(&net, 0), [("a".to_owned(), 1)]);
    assert_eq!(on_disk(&net, "a"), file(b"mine"));
    settled(&net);
}

#[test]
fn what_was_to_be_put_in_place_when_the_store_failed_is_once_it_works_again() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    files(&mut net).by_hand = true;
    write(&mut net, 0, "a", b"two").unwrap();
    // The look and the one chunk; the store fails as the change is made.
    step(&mut net);
    step(&mut net);
    net.nodes[1].cx.storage.commit_fails = true;
    step(&mut net);
    net.nodes[1].cx.storage.commit_fails = false;
    files(&mut net).by_hand = false;
    net.advance(Duration::from_secs(60));
    assert_eq!(on_disk(&net, "a"), file(b"two"));
    settled(&net);
    // Its base followed: a deletion elsewhere is no conflict.
    delete(&mut net, "a");
    assert_eq!(on_disk(&net, "a"), None);
    assert_eq!(versions(&net, 0), []);
    settled(&net);
}

#[test]
fn a_version_that_leaves_its_path_is_at_its_copy_name_first() {
    let mut left = false;
    for i in 0..20u8 {
        let mut net = pair(1);
        send(&mut net, "a", b"one");
        net.disconnect(0, 1);
        let mine = [b'm', i];
        edit(&mut net, "a", file(&mine));
        report(&mut net, "a");
        write(&mut net, 0, "a", &[b't', i]).unwrap();
        files(&mut net).by_hand = true;
        net.connect(0, 1);
        for _ in 0..20 {
            step(&mut net);
            assert!(live(&net).contains(&mine.to_vec()), "at neither");
        }
        files(&mut net).by_hand = false;
        net.advance(LOCAL_RETRY);
        left |= on_disk(&net, "a") != file(&mine);
        settled(&net);
    }
    assert!(left, "the person's version never gave way");
}

#[test]
fn a_file_half_written_when_its_drive_went_is_written_from_its_start() {
    // The bug: it went on where it was, though the drive had lost what was
    // written, and was put in place with a hole in it.
    let long = noise(9, 30_000);
    let folder_says = |net: &mut Net, trouble| {
        let folder = folder();
        let event = DiskEvent::Folder {
            folder,
            trouble,
            tag: None,
        };
        net.with(1, |e, cx| e.disk_event(cx, event));
    };
    // The answer to the request under way comes while the drive is away, or
    // once it is back; or a fill fails and nothing is said of the drive.
    for case in ["away", "back", "failed"] {
        for steps in 1..6 {
            let mut net = pair(1);
            files(&mut net).by_hand = true;
            write(&mut net, 0, "a", &long).unwrap();
            for _ in 0..steps {
                step(&mut net);
            }
            let (ticket, _) = files(&mut net).asked.pop_front().unwrap();
            let answer = |net: &mut Net, outcome| {
                let event = DiskEvent::Answer { ticket, outcome };
                net.with(1, |e, cx| e.disk_event(cx, event));
            };
            files(&mut net).temps.clear();
            match case {
                "away" => {
                    folder_says(&mut net, Some(Trouble::Gone));
                    answer(&mut net, Outcome::Later(Delay::Gone));
                    folder_says(&mut net, None);
                }
                "back" => {
                    folder_says(&mut net, Some(Trouble::Gone));
                    folder_says(&mut net, None);
                    answer(&mut net, Outcome::Done(None));
                }
                _ => answer(&mut net, Outcome::Later(Delay::Io)),
            }
            files(&mut net).by_hand = false;
            net.advance(Duration::from_secs(60));
            let same = on_disk(&net, "a") == file(&long);
            assert!(same, "{case} after {steps} answers");
            settled(&net);
        }
    }
}

#[test]
fn a_full_disk_is_not_asked_about_every_file_that_waits_for_room() {
    // The bug: each was looked at every five seconds.
    let mut net = pair(1);
    says(&mut net, "fill", Outcome::Later(Delay::Full));
    for i in 0..20 {
        write(&mut net, 0, &format!("f{i}"), &[i]).unwrap();
    }
    net.advance(Duration::from_secs(50));
    assert!(times(&net, "look") <= 2 * 20, "{}", times(&net, "look"));
    assert_eq!(times(&net, "fill"), 1);
    assert!(net.nodes[1].engine.local_changes_pending());
    // A person's change is written down all the same.
    edit(&mut net, "mine", file(b"mine"));
    report(&mut net, "mine");
    assert!(versions(&net, 0).contains(&("mine".to_owned(), 1)));
    net.advance(Duration::from_secs(30));
    for i in 0..20 {
        assert_eq!(on_disk(&net, &format!("f{i}")), file(&[i]));
    }
    settled(&net);
}

#[test]
fn a_deleted_directory_goes_at_once_and_stays_only_for_what_a_person_put_in_it() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "x", 0)).unwrap();
    net.with(0, |e, cx| e.mkdir(cx, folder(), "x/y", 0))
        .unwrap();
    send(&mut net, "x/y/a", b"one");
    net.with(0, |e, cx| e.delete(cx, folder(), "x", 1)).unwrap();
    let paths = net.nodes[1].cx.files.paths(&folder());
    assert_eq!(paths, Vec::<String>::new(), "without a retry");
    settled(&net);
    // One with a file nobody has reported yet stays, and is not asked for
    // over and over.
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "x", 0)).unwrap();
    send(&mut net, "x/a", b"one");
    edit(&mut net, "x/mine", file(b"mine"));
    delete(&mut net, "x");
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "x/mine"), file(b"mine"));
    assert_eq!(on_disk(&net, "x/a"), None);
    settled(&net);
    report(&mut net, "x/mine");
    assert_eq!(versions(&net, 0), [("x/mine".to_owned(), 1)]);
    settled(&net);
}

/// Node 1 has `x` with `x/a`, `x/y/b` and `x/e` on its disk, and holds the
/// record of `x/late`, for whose content its disk had no room. The record of
/// `x/e` is the later one, so a tree delete of `x` would cover both.
fn with_one_still_to_come() -> Net {
    let mut net = pair(1);
    for dir in ["x", "x/y"] {
        net.with(0, |e, cx| e.mkdir(cx, folder(), dir, 0)).unwrap();
    }
    send(&mut net, "x/a", b"one");
    send(&mut net, "x/y/b", b"two");
    says(&mut net, "fill", Outcome::Later(Delay::Full));
    send(&mut net, "x/late", b"late");
    net.with(0, |e, cx| e.mkdir(cx, folder(), "x/e", 0))
        .unwrap();
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "x/late"), None);
    assert_eq!(on_disk(&net, "x/e"), DIRECTORY);
    net
}

#[test]
fn a_deleted_directory_takes_no_file_that_was_still_to_come() {
    // The bug: the one tree delete of `x` covered `x/late` through the later
    // record of `x/e`, and the file went from every device.
    let mut net = with_one_still_to_come();
    edit(&mut net, "x", None);
    report(&mut net, "x");
    let late = [("x/late".to_owned(), 1)];
    assert_eq!(versions(&net, 0), late, "all else went, at once");
    let there = net.nodes[0].cx.files.content(&folder(), "x/late").cloned();
    assert_eq!(there, file(b"late"));
    // What is whole beneath goes by one tree delete, the rest by tombstones.
    let heads = |path: &str| {
        let files = net.nodes[0].engine.files(&folder());
        let file = files.iter().find(|f| f.path == path);
        file.map_or(0, |f| f.heads.len())
    };
    assert_eq!((heads("x"), heads("x/a"), heads("x/y/b")), (1, 1, 0));
    net.advance(FULL_RETRY + LOCAL_RETRY);
    assert_eq!(on_disk(&net, "x/late"), file(b"late"), "it came");
    assert_eq!(files(&mut net).paths(&folder()), ["x", "x/late"]);
    assert_eq!(versions(&net, 0), late);
    settled(&net);
    // Nothing is still to come now: the directory goes as any other does.
    edit(&mut net, "x", None);
    report(&mut net, "x/late");
    assert_eq!(versions(&net, 0), []);
    assert_eq!(net.nodes[0].cx.files.paths(&folder()), Vec::<String>::new());
    settled(&net);
}

#[test]
fn a_deleted_directory_takes_no_newer_version_of_a_file_that_was_in_it() {
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "x", 0)).unwrap();
    send(&mut net, "x/a", b"one");
    says(&mut net, "fill", Outcome::Later(Delay::Full));
    send(&mut net, "x/a", b"two");
    net.with(0, |e, cx| e.mkdir(cx, folder(), "x/e", 0))
        .unwrap();
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "x/a"), file(b"one"));
    assert_eq!(on_disk(&net, "x/e"), DIRECTORY);
    edit(&mut net, "x", None);
    report(&mut net, "x");
    assert_eq!(versions(&net, 0), [("x/a".to_owned(), 1)]);
    net.advance(FULL_RETRY + LOCAL_RETRY);
    assert_eq!(on_disk(&net, "x/a"), file(b"two"));
    assert_eq!(on_disk(&net, "x/e"), None);
    assert_eq!(versions(&net, 0), [("x/a".to_owned(), 1)]);
    settled(&net);
}

#[test]
fn a_file_put_where_a_directory_was_takes_no_file_that_was_still_to_come() {
    let mut net = with_one_still_to_come();
    edit(&mut net, "x", None);
    edit(&mut net, "x", file(b"file"));
    report(&mut net, "x");
    let both = [("x".to_owned(), 1), ("x/late".to_owned(), 1)];
    assert_eq!(versions(&net, 0), both);
    net.advance(FULL_RETRY + LOCAL_RETRY);
    assert_eq!(on_disk(&net, "x"), file(b"file"), "never over a file");
    // Once the file is gone there is room for the directory.
    edit(&mut net, "x", None);
    report(&mut net, "x");
    net.advance(FULL_RETRY);
    assert_eq!(on_disk(&net, "x/late"), file(b"late"));
    assert_eq!(versions(&net, 0), [("x/late".to_owned(), 1)]);
    settled(&net);
}

#[test]
fn a_directory_deleted_in_part_when_the_program_ends_goes_after_a_start() {
    let mut net = with_one_still_to_come();
    edit(&mut net, "x", None);
    // Nothing is answered past the look at `x`, after two listings.
    files(&mut net).by_hand = true;
    report(&mut net, "x");
    for _ in 0..2 {
        step(&mut net);
        net.advance(APART);
    }
    step(&mut net);
    let left = versions(&net, 1).into_iter().map(|(path, _)| path);
    assert_eq!(
        left.collect::<Vec<_>>(),
        ["x/a", "x/e", "x/late", "x/y", "x/y/b"]
    );
    start(&mut net, 1);
    net.advance(LOCAL_RETRY);
    assert_eq!(versions(&net, 0), [("x/late".to_owned(), 1)]);
    assert_eq!(on_disk(&net, "x/late"), file(b"late"));
    settled(&net);
}

#[test]
fn a_file_put_where_an_emptied_directory_was_is_not_removed_with_it() {
    let mut net = pair(1);
    send(&mut net, "x/a", b"one");
    files(&mut net).by_hand = true;
    net.with(0, |e, cx| e.delete(cx, folder(), "x/a", 1))
        .unwrap();
    // The look and the change itself; then the look at the directory.
    step(&mut net);
    step(&mut net);
    let front = net.nodes[1].cx.files.asked.front();
    let looks = |a: &Action| matches!(a, Action::Look { path } if path == "x");
    assert!(front.is_some_and(|(_, r)| looks(&r.action)));
    edit(&mut net, "x", None);
    edit(&mut net, "x", file(b"mine"));
    step(&mut net);
    files(&mut net).by_hand = false;
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "x"), file(b"mine"));
    assert_eq!(net.nodes[1].cx.files.archive.len(), 1, "the deleted one");
    report(&mut net, "x");
    assert_eq!(versions(&net, 0), [("x".to_owned(), 1)]);
    settled(&net);
}

#[test]
fn a_conflict_copy_that_becomes_a_file_of_its_own_is_looked_at() {
    let mut net = pair(1);
    let copy = in_conflict(&mut net);
    // Nobody has reported that a person deleted it.
    edit(&mut net, &copy, None);
    edit(&mut net, "a", file(b"resolved"));
    report(&mut net, "a");
    assert_eq!(on_disk(&net, "a"), file(b"resolved"));
    assert_eq!(versions(&net, 0), [("a".to_owned(), 1)]);
    settled(&net);
}

#[test]
fn a_base_to_be_moved_prints_no_path() {
    let placed = crate::sync::Placed {
        path: "private".into(),
        place: licketysync_index::Place::Copy("name".into()),
        was: None,
        now: None,
    };
    let out = format!("{placed:?}");
    assert!(out.starts_with("Placed {"), "{out}");
    assert!(!out.contains("private") && !out.contains("name"), "{out}");
}

#[test]
fn what_is_made_again_at_any_moment_of_its_deletion_is_not_deleted_everywhere() {
    // The bug: a look found the deletion made, and before the base followed,
    // while the directory above was looked at and removed, the old base was
    // taken for what is on the disk again.
    let write_it = |net: &mut Net, directory| {
        if directory {
            net.with(0, |e, cx| e.mkdir(cx, folder(), "m/a", 0))
                .unwrap();
        } else {
            write(net, 0, "m/a", b"").unwrap();
        }
    };
    for directory in [false, true] {
        let name = if directory { "remove" } else { "archive" };
        for goes_wrong in ["nothing", "a late answer", "the program ends"] {
            for steps in 0..12 {
                let case = format!("directory: {directory}, {goes_wrong}, {steps} answers");
                let mut net = pair(1);
                write_it(&mut net, directory);
                net.advance(LOCAL_RETRY);
                let was = on_disk(&net, "m/a");
                if goes_wrong != "nothing" {
                    let made = true;
                    let outcome = Outcome::Later(Delay::Io);
                    files(&mut net).upset = Some((name, Upset::Says { made, outcome }));
                }
                if goes_wrong == "the program ends" {
                    delete(&mut net, "m/a");
                    net.restart(1, config(1, vec![folder_key(1, 1)]));
                    files(&mut net).by_hand = true;
                    net.connect(0, 1);
                } else {
                    files(&mut net).by_hand = true;
                    net.with(0, |e, cx| e.delete(cx, folder(), "m/a", 1))
                        .unwrap();
                }
                for _ in 0..steps {
                    if net.nodes[1].cx.files.asked.is_empty() {
                        net.advance(LOCAL_RETRY);
                    }
                    step(&mut net);
                }
                write_it(&mut net, directory);
                files(&mut net).by_hand = false;
                net.advance(Duration::from_secs(60));
                assert_eq!(on_disk(&net, "m/a"), was, "{case}");
                assert_eq!(versions(&net, 0), [("m/a".to_owned(), 1)], "{case}");
                settled(&net);
            }
        }
    }
}

#[test]
fn a_persons_directory_that_no_record_can_name_stays_when_the_last_file_in_it_goes() {
    let mut net = pair(2);
    edit(&mut net, "x", DIRECTORY);
    report(&mut net, "x");
    send(&mut net, "x/a", b"one");
    assert_eq!(on_disk(&net, "x/a"), file(b"one"));
    delete(&mut net, "x/a");
    assert_eq!(on_disk(&net, "x"), DIRECTORY);
    settled(&net);
}

#[test]
fn what_went_while_a_drive_was_away_is_found_without_a_report() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    send(&mut net, "b", b"two");
    for trouble in [Some(Trouble::Gone), None] {
        let folder = folder();
        edit(&mut net, "a", None);
        let event = DiskEvent::Folder {
            folder,
            trouble,
            tag: None,
        };
        net.with(1, |e, cx| e.disk_event(cx, event));
        net.advance(LOCAL_RETRY);
    }
    assert_eq!(versions(&net, 0), [("b".to_owned(), 1)]);
    settled(&net);
}

#[test]
fn a_directory_a_person_makes_where_a_deleted_one_was_is_theirs() {
    // The bug: the engine went on taking the path for its own.
    let mut net = pair(2);
    send(&mut net, "x/a", b"one");
    net.with(0, |e, cx| e.mkdir(cx, folder(), "x", 0)).unwrap();
    net.advance(LOCAL_RETRY);
    delete(&mut net, "x");
    assert_eq!(net.nodes[1].cx.files.paths(&folder()), Vec::<String>::new());
    edit(&mut net, "x", DIRECTORY);
    report(&mut net, "x");
    send(&mut net, "x/b", b"two");
    delete(&mut net, "x/b");
    assert_eq!(on_disk(&net, "x"), DIRECTORY);
    settled(&net);
}

#[test]
fn a_file_that_a_directory_replaces_is_in_the_archive() {
    let mut net = pair(1);
    edit(&mut net, "b", file(b"two"));
    report(&mut net, "b");
    let was = net.nodes[1].cx.files.archive.len();
    files(&mut net).by_hand = true;
    net.with(0, |e, cx| e.delete(cx, folder(), "b", 1)).unwrap();
    net.with(0, |e, cx| e.mkdir(cx, folder(), "b", 2)).unwrap();
    files(&mut net).by_hand = false;
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "b"), DIRECTORY);
    let archive = &net.nodes[1].cx.files.archive[was..];
    assert_eq!(archive, [("b".to_owned(), b"two".to_vec())]);
    settled(&net);
}

#[test]
fn a_file_that_goes_leaves_no_entry() {
    let mut net = pair(1);
    let known = |net: &mut Net| {
        let kept = net.nodes[1].cx.storage.committed.keys();
        let entries = kept.filter(|k| k.starts_with(b"e/l/")).count();
        entries + of(net).sights.len() + of(net).unsaved.len()
    };
    send(&mut net, "a", b"one");
    assert_eq!(known(&mut net), 1);
    delete(&mut net, "a");
    assert_eq!(known(&mut net), 0, "deleted by the engine");
    send(&mut net, "a", b"two");
    edit(&mut net, "a", None);
    report(&mut net, "a");
    assert_eq!(known(&mut net), 0, "and by a person");
    assert!(of(&net).left.is_empty());
    settled(&net);
}

/// A report of a directory that is gone by the time of the look says nothing
/// of one made there later.
#[test]
fn a_directory_gone_before_its_look_is_not_taken_for_a_persons_later() {
    let mut net = pair(1);
    edit(&mut net, "x", DIRECTORY);
    let seen = files(&mut net).seen(&(folder(), "x".to_owned()));
    edit(&mut net, "x", None);
    let event = DiskEvent::Report {
        folder: folder(),
        path: "x".to_owned(),
        seen,
        named: false,
    };
    net.with(1, |e, cx| e.disk_event(cx, event));
    net.advance(LOCAL_RETRY);
    send(&mut net, "x/a", b"one");
    delete(&mut net, "x/a");
    assert_eq!(on_disk(&net, "x"), None);
    settled(&net);
}

/// What a change left at a path is forgotten once a look finds that its base
/// says the same: later it would pass a person's file for the engine's.
#[test]
fn what_a_change_left_is_forgotten_once_its_base_says_so() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    let is = State::File(Vec::new());
    let plain = Left { is, done: true };
    let f = net.nodes[1].engine.folders.get_mut(&folder()).unwrap();
    f.disk.left.insert("a".to_owned(), plain);
    report(&mut net, "a");
    assert!(of(&net).left.is_empty());
    settled(&net);
}

/// Kept, it would give the next version of the path a copy name again.
#[test]
fn a_path_whose_version_is_in_place_has_none_set_aside_any_more() {
    let mut net = pair(1);
    let f = net.nodes[1].engine.folders.get_mut(&folder()).unwrap();
    f.disk.aside.insert("a".to_owned());
    send(&mut net, "a", b"one");
    assert!(of(&net).aside.is_empty());
    settled(&net);
}

/// Regression: a file refused at a directory that was not empty yet was not
/// tried again once the last directory in it went without a commit, its
/// deletion written down before.
#[test]
fn a_file_goes_where_a_directory_was_once_that_is_emptied() {
    let mut net = pair(1);
    for dir in ["d", "d/q"] {
        net.with(0, |e, cx| e.mkdir(cx, folder(), dir, 1)).unwrap();
    }
    send(&mut net, "d/q/x", b"one");
    net.disconnect(0, 1);
    net.with(0, |e, cx| e.delete(cx, folder(), "d", 2)).unwrap();
    write(&mut net, 0, "d", b"two").unwrap();
    says(&mut net, "archive", Outcome::Later(Delay::Io));
    net.connect(0, 1);
    // Its deletion is written down while `d/q/x` keeps it.
    let event = DiskEvent::Report {
        folder: folder(),
        path: "d/q".to_owned(),
        seen: files(&mut net).seen(&(folder(), "d/q".to_owned())),
        named: false,
    };
    net.with(1, |e, cx| e.disk_event(cx, event));
    net.settle();
    says(&mut net, "remove", Outcome::Later(Delay::Io));
    for _ in 0..4 {
        net.advance(LOCAL_RETRY);
    }
    assert_eq!(on_disk(&net, "d"), file(b"two"));
    settled(&net);
}

/// Regression: a directory made for one file stayed, empty, after a person
/// deleted that file. One that a person made stays.
#[test]
fn a_directory_made_for_a_file_goes_once_a_person_deletes_the_file() {
    for theirs in [false, true] {
        let mut net = pair(1);
        if theirs {
            edit(&mut net, "d", DIRECTORY);
            edit(&mut net, "d/e", DIRECTORY);
            report(&mut net, "d");
            report(&mut net, "d/e");
        }
        send(&mut net, "d/e/a", b"one");
        edit(&mut net, "d/e/a", None);
        report(&mut net, "d/e/a");
        let there = if theirs { DIRECTORY } else { None };
        for dir in ["d/e", "d"] {
            assert_eq!(on_disk(&net, dir), there, "{dir}, {theirs}");
        }
        settled(&net);
    }
}

/// The bug: while the store failed, the same bytes that a person put back were
/// taken for what the engine had just taken away, and archived again.
#[test]
fn a_file_put_back_while_the_store_fails_is_kept_though_its_base_names_its_content() {
    for next in [None, Some(b"two")] {
        for again in [false, true] {
            let mut net = pair(1);
            send(&mut net, "a", b"one");
            files(&mut net).by_hand = true;
            match next {
                None => delete(&mut net, "a"),
                Some(bytes) => send(&mut net, "a", bytes),
            }
            while on_disk(&net, "a") == file(b"one") {
                let asked = files(&mut net).asked.front().unwrap().1.action.name();
                net.nodes[1].cx.storage.commit_fails = ["archive", "place"].contains(&asked);
                step(&mut net);
            }
            files(&mut net).by_hand = false;
            assert_eq!(on_disk(&net, "a"), next.map(|b| Some(b.to_vec())));
            edit(&mut net, "a", file(b"one"));
            report(&mut net, "a");
            if again {
                // Looked at more than once before the store works.
                net.advance(LOCAL_RETRY * 2);
            }
            assert_eq!(on_disk(&net, "a"), file(b"one"));
            net.nodes[1].cx.storage.commit_fails = false;
            net.advance(Duration::from_secs(60));
            let paths = files(&mut net).paths(&folder());
            let mut held: Vec<_> = paths.iter().map(|p| on_disk(&net, p).unwrap()).collect();
            held.sort();
            // It does not replace the version that came: both stay.
            let mut both = vec![Some(b"one".to_vec())];
            both.extend(next.map(|b| Some(b.to_vec())));
            assert_eq!(held, both);
            assert_eq!(versions(&net, 0), [("a".to_owned(), both.len())]);
            settled(&net);
        }
    }
}

/// What the engine only asked for says nothing of who put a file there.
#[test]
fn a_file_that_was_in_use_when_it_was_to_go_is_not_taken_for_one_put_back() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    let busy = Outcome::Later(Delay::Busy);
    says(&mut net, "archive", busy);
    net.with(0, |e, cx| e.delete(cx, folder(), "a", 1)).unwrap();
    net.settle();
    assert_eq!(on_disk(&net, "a"), file(b"one"));
    // As if its stamp were not known.
    edit(&mut net, "a", file(b"one"));
    net.advance(LOCAL_RETRY * 2);
    assert_eq!(on_disk(&net, "a"), None);
    assert_eq!(versions(&net, 0), []);
    settled(&net);
}

/// The bug: a large file just saved was not yet known for a whole version, so
/// another device's took its place before its conflict copy was there.
#[test]
fn a_large_file_just_saved_has_its_copy_before_another_version_takes_its_place() {
    let mut net = pair(1);
    send(&mut net, "a", b"one");
    net.disconnect(0, 1);
    let mine = noise(5, 4 << 20);
    edit(&mut net, "a", file(&mine));
    // Theirs comes first: it is the newer one.
    net.with(0, |e, cx| {
        e.write_file(cx, folder(), "a", b"theirs", i64::MAX / 2)
    })
    .unwrap();
    // Its chunks are not read back before the devices connect.
    let event = DiskEvent::Report {
        folder: folder(),
        path: "a".to_owned(),
        seen: files(&mut net).seen(&(folder(), "a".to_owned())),
        named: false,
    };
    net.with(1, |e, cx| e.disk_event(cx, event));
    let record = net.nodes[1].engine.bases(&folder(), "a")[0].1;
    let copy = crate::sync::disk::copy_name("a", &record).unwrap();
    net.connect(0, 1);
    let kept = on_disk(&net, &copy) == file(&mine) || on_disk(&net, "a") == file(&mine);
    assert!(kept, "one of the two holds it");
    net.advance(Duration::from_secs(60));
    assert_eq!(on_disk(&net, "a"), file(b"theirs"));
    assert_eq!(on_disk(&net, &copy), file(&mine));
}
