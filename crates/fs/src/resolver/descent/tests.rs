// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! [`Descent`] against [`Root::dir`], and what it costs.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code"
)]

use super::*;
use crate::name::NamePolicy;
use crate::resolver::fault::steps;
#[cfg(unix)]
use crate::resolver::fault::{run_out, run_out_for};
use crate::resolver::scratch::Scratch;
#[cfg(unix)]
use crate::resolver::tests::roots;

fn ip(path: &str) -> IndexPath {
    NamePolicy::native().index_path(path).unwrap()
}

/// The root at `path`, opened in the one way there is.
#[cfg(windows)]
fn roots(path: &std::path::Path) -> [Root; 1] {
    [crate::resolver::scratch::open(path, NamePolicy::native()).unwrap()]
}

/// `n` directories, each in the one before.
fn chain(n: usize) -> String {
    vec!["d"; n].join("/")
}

/// The directory that `descent` finds at `path` is the one there; how many
/// steps that took.
fn reach(descent: &mut Descent<'_>, path: &str) -> usize {
    let path = (!path.is_empty()).then(|| ip(path));
    let before = steps();
    let id = descent.dir(path.as_ref()).unwrap().entry().unwrap().id;
    let took = steps() - before;
    let there = match &path {
        Some(path) => descent.root.dir(path),
        None => descent.root.top(),
    };
    assert_eq!(id, there.unwrap().entry().unwrap().id, "{path:?}");
    took
}

/// However far apart they are, and in whatever order they are asked for.
#[test]
fn each_directory_is_the_one_at_its_path() {
    let s = Scratch::new();
    s.dir(&format!("{}/x/y", chain(40)));
    s.dir(&format!("{}/x/y", chain(3)));
    s.dir("e/d");
    for root in roots(&s.root()) {
        let mut descent = Descent::new(&root);
        for path in [
            "",
            "d",
            "d",
            "",
            &format!("{}/x/y", chain(40)),
            &chain(40),
            &format!("{}/x", chain(40)),
            &format!("{}/x/y", chain(3)),
            "e/d",
            "d/d",
            &chain(39),
            "d",
        ] {
            reach(&mut descent, path);
            assert!(descent.held.len() <= HELD);
        }
    }
}

/// TM-22: down a chain and back up, with a directory beside each on the way.
#[test]
fn tm_22_a_deep_tree_costs_no_step_for_every_level_of_each_directory() {
    const LEVELS: usize = 128;
    let s = Scratch::new();
    for n in 1..=LEVELS {
        s.dir(&format!("{}/e", chain(n)));
    }
    let root = &roots(&s.root())[0];
    let mut descent = Descent::new(root);
    for n in 1..=LEVELS {
        assert_eq!(reach(&mut descent, &chain(n)), 1, "{n}");
    }
    let back: usize = (1..=LEVELS)
        .rev()
        .map(|n| reach(&mut descent, &format!("{}/e", chain(n))))
        .sum();
    // From the root each, it would be 8 384.
    if HELD > 1 {
        assert!(back <= LEVELS * (1 + LEVELS / HELD), "{back}");
    }
}

/// A directory on the way that was replaced since is no reason to refuse what
/// is at the path now.
#[test]
#[cfg(unix)]
fn what_fails_from_a_directory_held_is_tried_from_the_root() {
    let s = Scratch::new();
    s.dir("a/b/old");
    s.dir("new/b/c");
    for root in roots(&s.root()) {
        let mut descent = Descent::new(&root);
        reach(&mut descent, "a/b/old");
        s.rename("a", "was");
        s.rename("new", "a");
        reach(&mut descent, "a/b/c");
        let gone = descent.dir(Some(&ip("a/b/old"))).map(|_| ());
        assert!(matches!(gone, Err(ResolveError::NotFound)));
        // Nor does a refusal spoil what comes after it.
        reach(&mut descent, "a/b/c");
        reach(&mut descent, "was/b/old");
        s.rename("a", "new");
        s.rename("was", "a");
    }
}

/// The root is asked each time, also when nothing on the way is opened anew.
#[test]
#[cfg(unix)]
fn a_root_that_changed_refuses_whatever_is_held() {
    let s = Scratch::new();
    s.dir("a/b");
    for root in roots(&s.root()) {
        let mut descent = Descent::new(&root);
        reach(&mut descent, "a/b");
        s.rename(crate::HIDDEN_DIR, "moved");
        let refused = descent.dir(Some(&ip("a/b"))).map(|_| ());
        assert!(matches!(refused, Err(ResolveError::RootChanged)));
        s.rename("moved", crate::HIDDEN_DIR);
    }
}

/// However it is asked, it holds no more than it may.
#[test]
fn it_never_holds_more_than_its_limit() {
    let s = Scratch::new();
    s.dir(&chain(60));
    for root in roots(&s.root()) {
        let mut descent = Descent::new(&root);
        for _ in 0..=HELD {
            reach(&mut descent, "");
            assert_eq!(descent.held.len(), 1);
        }
        reach(&mut descent, &chain(60));
        assert_eq!(descent.held.len(), HELD);
        reach(&mut descent, "");
        assert_eq!(descent.held.len(), 1);
    }
}

/// With no descriptor left, those held are the first to go.
#[test]
#[cfg(unix)]
fn it_holds_nothing_when_the_system_has_no_descriptor_left() {
    let s = Scratch::new();
    s.dir(&chain(60));
    let root = &roots(&s.root())[0];
    let mut descent = Descent::new(root);
    reach(&mut descent, &chain(60));
    run_out(true);
    let refused = descent.dir(Some(&ip(&chain(59)))).map(|_| ());
    run_out(false);
    assert!(matches!(refused, Err(ResolveError::Io(_))), "{refused:?}");
    assert!(descent.held.is_empty());
    reach(&mut descent, &chain(60));
    // One that was held is enough.
    run_out_for(1);
    reach(&mut descent, &chain(59));
    assert!(
        descent
            .dir(Some(&ip(&format!("{}/none", chain(60)))))
            .is_err()
    );
    assert!(descent.held.is_empty());
}

/// Also when it is the one reached last, and held.
#[test]
#[cfg(unix)]
fn tm_4_the_directory_asked_for_is_always_opened_and_checked_anew() {
    let s = Scratch::new();
    s.dir("a/b");
    s.dir("new");
    for root in roots(&s.root()) {
        let mut descent = Descent::new(&root);
        reach(&mut descent, "a/b");
        assert_eq!(reach(&mut descent, "a/b"), 1);
        s.rename("a/b", "was");
        s.rename("new", "a/b");
        reach(&mut descent, "a/b");
        s.nested_folder("a/b");
        let refused = descent.dir(Some(&ip("a/b"))).map(|_| ());
        assert!(
            matches!(refused, Err(ResolveError::NestedFolder)),
            "{refused:?}"
        );
        Scratch::clear(&s.at("a/b").join(crate::HIDDEN_DIR));
        s.rename("a/b", "new");
        s.rename("was", "a/b");
    }
}

/// A path that another device's names allow is checked by this root's.
#[test]
#[cfg(unix)]
fn a_path_that_this_policy_refuses_is_refused() {
    let s = Scratch::new();
    s.dir("a/NUL");
    let root = crate::resolver::scratch::open(&s.root(), NamePolicy::Windows).unwrap();
    let path = NamePolicy::Linux.index_path("a/NUL").unwrap();
    let refused = Descent::new(&root).dir(Some(&path)).map(|_| ());
    assert!(
        matches!(refused, Err(ResolveError::Unstorable(_))),
        "{refused:?}"
    );
}
