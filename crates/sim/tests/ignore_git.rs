// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The engine's ignore matcher against `git check-ignore`, on generated
//! ignore files over one tree of files and directories. It is here and not in
//! `engine`, which may neither start a program nor touch a disk (TM-4). The
//! names are ASCII, and none is an ignore file's: there the rules differ from
//! git's on purpose (`docs/ignore-files.md`).

#![cfg(unix)]
#![allow(
    unused_crate_dependencies,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "integration tests link every dev-dependency; test code"
)]

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use licketysync_engine::ignore::{IgnoreRules, Rules};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed, TestRunner};

/// The names at each level of the tree; those of `DIRS` are directories.
const DIRS: [&str; 4] = ["a", "ab", "b", "-"];
const FILES: [&str; 14] = [
    "aa", "ca", "c", "abc", "a b", "a ", "]", "[", "!", "*", "?", "^", ".a", "#a",
];

/// The directories that have an ignore file.
const RULED: [&str; 3] = ["", "a", "a/ab"];

/// A repository with the tree in it, and its paths.
struct Git {
    root: PathBuf,
    /// Each with whether it is a directory.
    paths: Vec<(String, bool)>,
}

impl Git {
    /// `None` where git is not installed.
    fn new(name: &str) -> Option<Self> {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir_all(&root).unwrap();
        let mut git = Self {
            root,
            paths: Vec::new(),
        };
        let Ok(made) = git.command(&["init", "-q", "--template="]).status() else {
            assert!(std::env::var_os("CI").is_none(), "CI has git");
            eprintln!("git is not installed: nothing compared");
            return None;
        };
        assert!(made.success());
        git.grow("", 3);
        Some(git)
    }

    /// git in the repository, without the person's own settings.
    fn command(&self, args: &[&str]) -> Command {
        let mut git = Command::new("git");
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("GIT_") {
                git.env_remove(name);
            }
        }
        git.args(["-c", "core.ignoreCase=false", "-c", "core.excludesFile="])
            .args(args)
            .current_dir(&self.root)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null");
        git
    }

    fn grow(&mut self, above: &str, levels: u32) {
        for name in FILES {
            self.add(format!("{above}{name}"), false);
        }
        for name in DIRS {
            let path = format!("{above}{name}");
            self.add(path.clone(), levels > 1);
            if levels > 1 {
                self.grow(&format!("{path}/"), levels - 1);
            }
        }
    }

    fn add(&mut self, path: String, is_dir: bool) {
        let at = self.root.join(&path);
        if is_dir {
            fs::create_dir(at).unwrap();
        } else {
            fs::write(at, "").unwrap();
        }
        self.paths.push((path, is_dir));
    }

    /// The paths git ignores with `files` as the ignore files of [`RULED`].
    fn ignored(&self, files: &[String]) -> BTreeSet<String> {
        for (dir, text) in RULED.iter().zip(files) {
            fs::write(self.root.join(dir).join(".gitignore"), text).unwrap();
        }
        let mut child = self
            .command(&["check-ignore", "--no-index", "--stdin", "-z"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut asked = Vec::new();
        for (path, _) in &self.paths {
            asked.extend_from_slice(path.as_bytes());
            asked.push(0);
        }
        // git answers while it reads: written from here, both could wait.
        let mut stdin = child.stdin.take().unwrap();
        let writer = std::thread::spawn(move || stdin.write_all(&asked));
        let answer = child.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        // 1: no path is ignored.
        assert!(matches!(answer.status.code(), Some(0 | 1)), "{answer:?}");
        (answer.stdout.split(|b| *b == 0))
            .filter(|path| !path.is_empty())
            .map(|path| String::from_utf8(path.to_vec()).unwrap())
            .collect()
    }

    /// The paths this project ignores with the same files.
    fn ours(&self, files: &[String]) -> BTreeSet<String> {
        let mut rules = IgnoreRules::default();
        for (dir, text) in RULED.iter().zip(files) {
            let (file, _) = Rules::parse(text.as_bytes()).unwrap();
            rules.add(dir, file).unwrap();
        }
        (self.paths.iter())
            .filter(|(path, is_dir)| rules.ignores(path, *is_dir))
            .map(|(path, _)| path.clone())
            .collect()
    }
}

/// Lines from the characters that mean something, and some that do not.
fn line() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        6 => prop::sample::select(vec!["a", "b", "c", "ab", ".", "-", " "]),
        3 => Just("/"),
        3 => prop::sample::select(vec!["*", "**", "?", "**/", "/**"]),
        2 => prop::sample::select(vec!["[ab]", "[!a]", "[^b-c]", "[a-", "[]", "[[:alpha:]]", "[[:punct:]", "[/", "[:"]),
        1 => prop::sample::select(vec!["\\", "\\/", "\\ ", "!", "#", "[", "]", "^", "\r", "\t"]),
    ];
    let start = prop_oneof![8 => "!?/?", 1 => Just("#".to_owned())];
    (start, prop::collection::vec(piece, 0..6)).prop_map(|(start, pieces)| start + &pieces.concat())
}

fn file() -> impl Strategy<Value = String> {
    let end = prop::sample::select(vec!["\n", "\r\n"]);
    prop::collection::vec((line(), end), 0..5)
        .prop_map(|lines| lines.into_iter().map(|(line, end)| line + end).collect())
}

/// Some older versions of git (2.34.1) let the stars of `a**/b` pass a slash,
/// against its own documentation.
fn stars_pass_a_slash(git: &Git) -> bool {
    let files = ["ab**/c".to_owned(), String::new(), String::new()];
    git.ignored(&files).contains("ab/a/c")
}

/// Whether `line` has two stars after the beginning of a name.
fn has_stars_after_text(line: &str) -> bool {
    let line = line.strip_prefix('!').unwrap_or(line);
    line.match_indices("**").any(|(at, _)| {
        let before = line[..at].trim_end_matches('*');
        !(before.is_empty() || before.ends_with('/'))
    })
}

/// 1 000 cases, or `PROPTEST_CASES`, from a fixed seed, so that the gate is
/// deterministic, or from the one `LICKETYSYNC_PROPTEST_SEED` names (`random`
/// or a number), as the index crate's property tests.
fn config() -> Config {
    let cases = std::env::var("PROPTEST_CASES");
    let seed = match std::env::var("LICKETYSYNC_PROPTEST_SEED") {
        Ok(v) if v == "random" => RngSeed::Random,
        Ok(v) => RngSeed::Fixed(v.parse().unwrap()),
        Err(_) => RngSeed::Fixed(0x6c69_636b_6574_7379),
    };
    Config {
        cases: cases.map_or(1_000, |v| v.parse().unwrap()),
        rng_seed: seed,
        failure_persistence: None,
        ..Config::default()
    }
}

#[test]
fn git_ignores_the_same_paths() {
    let Some(git) = Git::new("ignore-git") else {
        return;
    };
    let old = stars_pass_a_slash(&git);
    let files = [file(), file(), file()];
    TestRunner::new(config())
        .run(&files, |files| {
            let files = files.map(|file| {
                (file.split_inclusive('\n'))
                    .filter(|line| !(old && has_stars_after_text(line)))
                    .collect::<String>()
            });
            prop_assert_eq!(git.ours(&files), git.ignored(&files));
            Ok(())
        })
        .unwrap();
}

/// Every class and a range over every ASCII character a name can be.
#[test]
fn git_has_the_same_characters_in_its_sets() {
    let Some(mut git) = Git::new("ignore-git-sets") else {
        return;
    };
    for dir in &RULED[1..] {
        assert!(git.root.join(dir).is_dir());
    }
    for c in (1..128_u8).map(char::from) {
        let path = format!("b/b/{c}");
        if !matches!(c, '.' | '/') && !git.root.join(&path).exists() {
            git.add(path, false);
        }
    }
    for set in [
        "[:alnum:]",
        "[:alpha:]",
        "[:blank:]",
        "[:cntrl:]",
        "[:digit:]",
        "[:graph:]",
        "[:lower:]",
        "[:print:]",
        "[:punct:]",
        "[:space:]",
        "[:upper:]",
        "[:xdigit:]",
        "[:other:]",
        "[:",
        "[::",
        "]-a",
        "a-",
        "-a",
        "+--",
        "a-c-e",
        "c-a",
        "\\]-a",
        "X-\\]",
        "!-[:digit:]",
        "[:digit:]-z",
        "a\\",
        "a-\\",
    ] {
        for negation in ["", "!", "^"] {
            let files = [
                format!("b/b/[{negation}{set}]"),
                String::new(),
                String::new(),
            ];
            assert_eq!(git.ours(&files), git.ignored(&files), "{files:?}");
        }
    }
}
