// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Tests of the directory that is made for a folder; the rest is tested with the
//! registry.

#![allow(clippy::unwrap_used, reason = "test code")]

use super::*;
use crate::api::tests::TestDir;

/// Another user of the computer, who may write in the directory above, puts
/// something else there before the new one is opened.
#[test]
fn tm_35_what_comes_in_place_of_a_new_directory_is_not_taken_for_it() {
    let above = TestDir::new();
    let at = |name: &str| above.0.join(name);
    std::fs::create_dir(at("new")).unwrap();
    std::fs::create_dir(at("full")).unwrap();
    std::fs::write(at("full/a"), "a").unwrap();
    std::fs::write(at("file"), "a").unwrap();
    std::os::unix::fs::symlink(at("new"), at("link")).unwrap();
    let dir = Dir::open(&above.0, false).unwrap();
    for (name, is_taken) in [
        ("new", true),
        ("full", false),
        ("file", false),
        ("link", false),
    ] {
        assert_eq!(Dir::made(&dir, name.as_ref()).is_ok(), is_taken, "{name}");
    }
}

#[test]
fn tm_35_a_new_directory_is_this_users_or_of_whoever_has_the_one_above() {
    let (me, above, other) = (1, 2, 3);
    assert!(may_have_made(me, above, me));
    assert!(may_have_made(above, above, me));
    assert!(!may_have_made(other, above, me));
    assert!(!may_have_made(other, me, me));
}
