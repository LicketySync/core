// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which directories go with what was in them, and which the disk is not even
//! asked to take away.

use super::*;

/// The paths node 1's disk is asked to look at until it is asked nothing more.
fn looked_at(net: &mut Net) -> Vec<String> {
    let mut paths = Vec::new();
    for _ in 0..100 {
        match files(net).asked.front().map(|(_, r)| &r.action) {
            None => return paths,
            Some(Action::Look { path }) => paths.push(path.clone()),
            Some(_) => {}
        }
        step(net);
    }
    panic!("it asks for ever");
}

#[test]
fn no_directory_with_a_file_in_it_is_asked_to_go() {
    let mut net = pair(1);
    // The engine makes the directories, which no record names.
    send(&mut net, "d/a", b"one");
    send(&mut net, "d/b", b"two");
    assert_eq!(times(&net, "remove"), 0, "a file came");
    says_of(&mut net, "d", false);
    net.advance(LOCAL_RETRY);
    assert_eq!(times(&net, "remove"), 0, "the directory was reported");
    delete(&mut net, "d/a");
    assert_eq!(times(&net, "remove"), 0, "one of two files went");
    assert_eq!(on_disk(&net, "d/b"), file(b"two"));
    delete(&mut net, "d/b");
    assert_eq!(times(&net, "remove"), 1, "the last one went");
    assert_eq!(on_disk(&net, "d"), None);
    settled(&net);
}

#[test]
fn a_report_of_a_directory_in_use_brings_no_look_at_the_one_above_it() {
    let mut net = pair(1);
    send(&mut net, "x/y/a", b"one");
    let others = ["x/0", "x/1", "x/2", "x/3"];
    for path in others {
        send(&mut net, path, b"one");
    }
    files(&mut net).by_hand = true;
    for path in others {
        write(&mut net, 0, path, b"two").unwrap();
    }
    says_of(&mut net, "x/y", false);
    let looked = looked_at(&mut net);
    assert!(looked.contains(&"x/y".to_owned()), "{looked:?}");
    net.advance(LOCAL_RETRY);
    let later = looked_at(&mut net);
    assert!(![looked, later].concat().contains(&"x".to_owned()));
    files(&mut net).by_hand = false;
    net.advance(LOCAL_RETRY);
    settled(&net);
}

#[test]
fn a_directory_a_person_made_is_theirs_after_a_restart_though_nobody_told_of_it() {
    let mut net = pair(1);
    edit(&mut net, "d/a", file(b"mine"));
    says_of(&mut net, "d/a", false);
    net.settle();
    assert_eq!(paths(&net, 0), ["d/a"]);
    start(&mut net, 1);
    assert_eq!(paths(&net, 0), ["d", "d/a"]);
    delete(&mut net, "d/a");
    assert_eq!(on_disk(&net, "d"), DIRECTORY, "it stays without its file");
    settled(&net);
}

#[test]
fn a_directory_put_back_does_not_begin_a_long_file_again() {
    let long = noise(9, 30_000);
    let mut alone = pair(1);
    send(&mut alone, "a", &long);
    let chunks = times(&alone, "fill");
    let mut net = pair(1);
    net.with(0, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
    net.advance(LOCAL_RETRY);
    files(&mut net).link(folder(), "d");
    says_of(&mut net, "d", false);
    net.advance(LOCAL_RETRY);
    assert!(of(&net).is_unseen("d"));
    files(&mut net).by_hand = true;
    write(&mut net, 0, "a", &long).unwrap();
    for _ in 0..3 {
        step(&mut net);
    }
    let begun = times(&net, "fill");
    assert!((1..chunks).contains(&begun), "{begun}");
    edit(&mut net, "d", None);
    says_of(&mut net, "d", false);
    for _ in 0..chunks {
        if on_disk(&net, "d").is_none() {
            step(&mut net);
        }
    }
    assert_eq!(on_disk(&net, "d"), DIRECTORY);
    assert_eq!(on_disk(&net, "a"), None, "still being written");
    files(&mut net).by_hand = false;
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "a"), file(&long));
    assert_eq!(times(&net, "fill"), chunks, "it went on where it was");
    settled(&net);
}

/// Only a file is known by its entry: a store that cannot be read is no matter.
#[test]
fn a_directory_that_is_seen_has_nothing_read_from_the_store() {
    let mut net = pair(2);
    let before = net.nodes[1].engine.counters().read_errors;
    net.nodes[1].cx.storage.get_fails = true;
    edit(&mut net, "d", DIRECTORY);
    says_of(&mut net, "d", false);
    net.advance(LOCAL_RETRY);
    assert_eq!(net.nodes[1].engine.counters().read_errors, before);
    // A file is looked for there.
    edit(&mut net, "f", file(b"mine"));
    says_of(&mut net, "f", false);
    assert!(net.nodes[1].engine.counters().read_errors > before);
}
