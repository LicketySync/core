// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! [`Paths`] against a map from whole paths, and what it keeps.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use std::cell::Cell;

use proptest::prelude::*;

use super::*;

impl<T> Paths<T> {
    /// How many names are kept.
    pub(crate) fn names(&self) -> usize {
        self.nodes.len() - 1
    }
}

thread_local! {
    static LOOKS: Cell<usize> = const { Cell::new(0) };
}

/// One path was looked at in going through them all.
pub(super) fn looked() {
    LOOKS.set(LOOKS.get() + 1);
}

/// How many paths were, in this thread.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn looks() -> usize {
    LOOKS.get()
}

/// Each name is kept once, and only while it leads to something.
#[test]
fn tm_22_a_name_is_kept_once_however_many_paths_lead_through_it() {
    let mut paths = Paths::default();
    let deep = vec!["d"; 128].join("/");
    for (at, _) in deep.match_indices('/') {
        paths.insert(&deep[..at], ());
    }
    paths.insert(&deep, ());
    paths.insert(&format!("{deep}/a"), ());
    paths.insert(&format!("{deep}/b"), ());
    assert_eq!(paths.names(), 130);
    assert_eq!(paths.take(&deep).len(), 3);
    assert_eq!(paths.names(), 127);
    // What leads to nothing any more goes with the last beneath it.
    paths.insert("x/y/z", ());
    let id = paths.id("x/y/z").unwrap();
    assert_eq!(paths.id("x/y"), None);
    assert_eq!(paths.names(), 130);
    assert_eq!(paths.remove(id), Some(()));
    assert_eq!(paths.names(), 127);
    // It is not that path's again, whatever comes there.
    paths.insert("x/y/z", ());
    assert_eq!((paths.at(id), paths.path(id)), (None, None));
}

/// The order of the names of two paths, which that of their bytes is not.
fn by_name(path: &str) -> Vec<String> {
    names(path).map(str::to_owned).collect()
}

fn a_path() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec!["a", "a-b", "b", "é"]);
    prop::collection::vec(name, 0..4).prop_map(|names| names.join("/"))
}

#[derive(Clone, Debug)]
enum Act {
    Insert(String, u8),
    Remove(String),
    Take(String),
    Set(String, u8),
}

fn an_act() -> impl Strategy<Value = Act> {
    prop_oneof![
        5 => (a_path(), any::<u8>()).prop_map(|(p, v)| Act::Insert(p, v)),
        1 => a_path().prop_map(Act::Remove),
        1 => a_path().prop_map(Act::Take),
        1 => (a_path(), any::<u8>()).prop_map(|(p, v)| Act::Set(p, v)),
    ]
}

fn is_beneath(path: &str, dir: &str) -> bool {
    let rest = path.strip_prefix(dir);
    path != dir && (dir.is_empty() || rest.is_some_and(|rest| rest.starts_with('/')))
}

proptest! {
    #[test]
    fn it_holds_what_a_map_of_whole_paths_holds(
        acts in prop::collection::vec(an_act(), 0..40),
        asked in a_path(),
    ) {
        let mut paths = Paths::default();
        let mut map: BTreeMap<Vec<String>, (String, u8)> = BTreeMap::new();
        for act in acts {
            match act {
                Act::Insert(path, value) => {
                    paths.insert(&path, value);
                    map.insert(by_name(&path), (path, value));
                }
                Act::Remove(path) => {
                    let taken = paths.id(&path).and_then(|id| paths.remove(id));
                    prop_assert_eq!(taken, map.remove(&by_name(&path)).map(|(_, v)| v));
                }
                Act::Take(path) => {
                    let taken = paths.take(&path).into_iter();
                    let mut taken: Vec<u8> = taken.map(|(_, value)| value).collect();
                    let mut gone = Vec::new();
                    map.retain(|_, (at, value)| {
                        let goes = *at == path || is_beneath(at, &path);
                        if goes {
                            gone.push(*value);
                        }
                        !goes
                    });
                    taken.sort_unstable();
                    gone.sort_unstable();
                    prop_assert_eq!(taken, gone);
                }
                Act::Set(path, value) => {
                    if let Some(there) = paths.id(&path).and_then(|id| paths.at_mut(id)) {
                        *there = value;
                    }
                    map.entry(by_name(&path)).and_modify(|(_, there)| *there = value);
                }
            }
        }
        let held = |iter: Iter<'_, u8>| {
            iter.map(|(id, path, value)| {
                assert_eq!(paths.path(id).as_ref(), Some(&path));
                assert_eq!(paths.id(&path), Some(id));
                (path, *value)
            })
            .collect::<Vec<_>>()
        };
        prop_assert_eq!(held(paths.iter()), map.values().cloned().collect::<Vec<_>>());
        let beneath = map.values().filter(|(path, _)| is_beneath(path, &asked));
        prop_assert_eq!(held(paths.beneath(&asked)), beneath.cloned().collect::<Vec<_>>());
        prop_assert_eq!(paths.get(&asked), map.get(&by_name(&asked)).map(|(_, v)| v));
        let covers = map.values().any(|(path, _)| *path == asked || is_beneath(&asked, path));
        prop_assert_eq!(paths.covers(&asked), covers);
        let inside = map.values().filter(|(path, _)| {
            let dir = path.rsplit_once('/').map_or("", |(dir, _)| dir);
            !path.is_empty() && dir == asked
        });
        prop_assert_eq!(held(paths.inside(&asked)), inside.cloned().collect::<Vec<_>>());
        // Some of them, put in order again.
        let all: Vec<_> = paths.iter().map(|(id, path, _)| (id, names(&path).count())).collect();
        let some: Vec<_> = all.iter().copied().step_by(2).collect();
        prop_assert_eq!(paths.in_order(all.iter().rev().map(|(id, _)| *id)), all);
        prop_assert_eq!(paths.in_order(some.iter().rev().map(|(id, _)| *id)), some);
        let mut values: Vec<u8> = paths.clone().values_mut().map(|(_, value)| *value).collect();
        values.sort_unstable();
        let mut expected: Vec<u8> = map.values().map(|(_, value)| *value).collect();
        expected.sort_unstable();
        prop_assert_eq!(&values, &expected);
        // No name is left that leads to nothing.
        let mut on_the_way = std::collections::BTreeSet::new();
        for names in map.keys() {
            on_the_way.extend((1..=names.len()).map(|n| names[..n].to_vec()));
        }
        prop_assert_eq!(paths.names(), on_the_way.len());
    }
}
