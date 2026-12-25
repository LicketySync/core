#![no_main]
//! An ignore file's text, which other devices write, and a path judged by it
//! (TM-2, TM-3; `docs/ignore-files.md`): the path, a NUL, then the file.
//!
//! - A path beneath an ignored one is ignored, but an ignore file is only
//!   with its directory.
//! - The same file says the same of the same path as the folder's root file,
//!   as the device's own list, and one directory further down.
//! - No input takes longer than `LONGEST`, which is far above what one of
//!   this size may take, and nothing beside what a matcher that goes back to
//!   every star would.
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use licketysync_engine::ignore::{FILE_NAME, IgnoreRules, Rules};
use licketysync_protocol::record::check_path;

const LONGEST: Duration = Duration::from_secs(10);

/// The rules with `rules` as the ignore file of `dir`.
fn folder(dir: &str, rules: &Rules) -> IgnoreRules {
    let mut folder = IgnoreRules::default();
    folder
        .add(dir, rules.clone())
        .expect("one file is within the limits");
    folder
}

fuzz_target!(|data: &[u8]| {
    let Some(at) = data.iter().position(|b| *b == 0) else {
        return;
    };
    let (path, file) = (&data[..at], &data[at + 1..]);
    let began = Instant::now();
    let Ok((rules, bad)) = Rules::parse(file) else {
        return;
    };
    let lines = file.split(|b| *b == b'\n').count();
    assert!(bad.iter().all(|bad| (1..=lines).contains(&bad.line)));
    assert!(bad.is_sorted_by(|one, next| one.line < next.line));
    let Ok(path) = std::str::from_utf8(path) else {
        return;
    };
    if check_path(path).is_err() {
        return;
    }
    let root = folder("", &rules);
    let device = IgnoreRules::new(rules.clone());
    let deeper = folder("a/b", &rules);
    for is_dir in [false, true] {
        let ignored = root.ignores(path, is_dir);
        assert_eq!(device.ignores(path, is_dir), ignored);
        assert_eq!(deeper.ignores(&format!("a/b/{path}"), is_dir), ignored);
        if ignored && is_dir {
            assert!(root.ignores(&format!("{path}/x"), false));
        }
    }
    let ignore_file = format!("{path}/{FILE_NAME}");
    assert_eq!(root.ignores(&ignore_file, false), root.ignores(path, true));
    assert!(!root.ignores(FILE_NAME, false));
    assert!(
        began.elapsed() < LONGEST,
        "an input took {:?}",
        began.elapsed()
    );
});
