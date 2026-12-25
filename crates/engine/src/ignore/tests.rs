// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `docs/ignore-files.md`, "Syntax", "The two lists" and "Limits and safety".
//! `crates/sim/tests/ignore_git.rs` compares the syntax with git itself.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use std::cell::Cell;

use super::*;

thread_local! {
    static STEPS: Cell<usize> = const { Cell::new(0) };
}

/// Counts one round of [`matches`].
pub(super) fn count_step() {
    STEPS.with(|steps| steps.set(steps.get() + 1));
}

fn parse(text: &str) -> Rules {
    Rules::parse(text.as_bytes()).unwrap().0
}

/// The folder's rules from the text of its files, by directory.
fn folder(files: &[(&str, &str)]) -> IgnoreRules {
    let mut rules = IgnoreRules::default();
    for (dir, text) in files {
        rules.add(dir, parse(text)).unwrap();
    }
    rules
}

/// Whether `rules` ignore `path`, a directory if it ends in a slash.
fn ignores(rules: &IgnoreRules, path: &str) -> bool {
    match path.strip_suffix('/') {
        Some(dir) => rules.ignores(dir, true),
        None => rules.ignores(path, false),
    }
}

/// Checks that a root file `text` ignores all of `yes` and none of `no`.
#[track_caller]
fn check(text: &str, yes: &[&str], no: &[&str]) {
    let rules = folder(&[("", text)]);
    for path in yes {
        assert!(ignores(&rules, path), "{text:?} does not ignore {path:?}");
    }
    for path in no {
        assert!(!ignores(&rules, path), "{text:?} ignores {path:?}");
    }
}

#[track_caller]
fn check_bad(line: &str, why: BadPattern) {
    let (rules, bad) = Rules::parse(format!("a\n{line}\nb").as_bytes()).unwrap();
    assert_eq!(bad, [BadLine { line: 2, why }], "{line:?}");
    assert_eq!(rules.list.len(), 2, "{line:?}");
}

#[test]
fn a_pattern_without_a_slash_matches_a_name_at_any_depth() {
    check(
        "foo",
        &["foo", "foo/", "a/foo", "a/b/foo", "foo/x", "a/foo/x/y"],
        &["f", "fooo", "a", "xfoo", "a/xfoo", "Foo"],
    );
}

#[test]
fn a_pattern_with_a_slash_holds_from_its_directory() {
    check("/foo", &["foo", "foo/x"], &["a/foo", "xfoo"]);
    check(
        "a/foo",
        &["a/foo", "a/foo/x"],
        &["foo", "a", "x/a/foo", "a/x/foo"],
    );
    check("a\\/foo", &["a/foo"], &["foo", "x/a/foo"]);
}

#[test]
fn a_trailing_slash_matches_directories_only() {
    check("foo/", &["foo/", "a/foo/", "foo/x"], &["foo", "a/foo"]);
    check("a/foo/", &["a/foo/", "a/foo/x"], &["a/foo", "b/a/foo/"]);
}

#[test]
fn a_star_and_a_question_mark_stay_within_a_name() {
    check(
        "*.txt",
        &[".txt", "a.txt", "d/a.b.txt"],
        &["a.txt.gz", "txt"],
    );
    check(
        "a*b*c",
        &["abc", "axbxc", "abcbc", "aabbcc"],
        &["ab", "acb", "abcx"],
    );
    check("a**b", &["ab", "axxb"], &["a"]);
    check("d/*", &["d/a", "d/a/b"], &["d", "d/", "e/a"]);
    check("d/*/x", &["d/a/x"], &["d/x", "d/a/b/x"]);
    check("a?c", &["abc", "a?c"], &["ac", "abbc", "a/c"]);
    check("*", &["a", "a/b"], &[]);
}

#[test]
fn two_stars_match_any_number_of_directories() {
    check("**/foo", &["foo", "a/foo", "a/b/foo"], &["f", "a/xfoo"]);
    check("a/**", &["a/x", "a/x/y"], &["a", "a/", "b/a/x"]);
    check(
        "a/**/b",
        &["a/b", "a/x/b", "a/x/y/b"],
        &["a", "b", "ab", "x/a/b", "a/x"],
    );
    check("a/***/b", &["a/b", "a/x/y/b"], &["b"]);
    // Before an escaped slash they need a directory there, as in git.
    check("a/**\\/b", &["a/x/b", "a/x/y/b"], &["a/b", "b"]);
    check("**\\/b", &["x/b", "x/y/b"], &["b"]);
    check("a/**/**/b/**", &["a/b/c", "a/x/b/c/d"], &["a/b", "a/b/"]);
    check("**", &["a", "a/b"], &[]);
    check("**/", &["a/", "a/b"], &["a"]);
    check("/**", &["a", "a/b"], &[]);
    // Beside anything else they are ordinary stars.
    check(
        "foo**/bar",
        &["foo/bar", "foox/bar"],
        &["foo/x/bar", "foox/y/bar"],
    );
    check("/a**", &["a", "ab"], &["b/a"]);
}

#[test]
fn a_backslash_escapes() {
    check("\\*", &["*"], &["a"]);
    check("a\\?", &["a?"], &["ab"]);
    check("\\#a", &["#a"], &["a"]);
    check("\\!a", &["!a"], &["a"]);
    check("\\a", &["a"], &["\\a"]);
    check("\\[a]", &["[a]"], &["a"]);
}

#[test]
fn a_set_takes_one_character() {
    check("[abc]", &["a", "b", "c"], &["d", "ab", "[abc]"]);
    check("[a-c]x", &["ax", "bx", "cx"], &["dx", "-x", "x"]);
    check("[!a-c]", &["d", "-", "!"], &["a", "b", "c"]);
    check("[^a]", &["b", "^"], &["a"]);
    check("[]a]", &["]", "a"], &["b"]);
    check("[!]a]", &["b"], &["]", "a"]);
    check("[a-]", &["a", "-"], &["b"]);
    check("[-a]", &["a", "-"], &["b"]);
    check("[c-a]", &["c"], &["a", "b"]);
    // The end of one range does not begin another.
    check("[a-c-e]", &["a", "b", "c", "-", "e"], &["d"]);
    check("[\\]]", &["]"], &["\\"]);
    check("[\\a-c]", &["a", "b", "c"], &["\\", "-"]);
    check("[X-\\]]", &["X", "Z", "]", "["], &["^", "-"]);
    check("[a^!]", &["a", "^", "!"], &["b"]);
}

#[test]
fn a_slash_in_a_set_matches_nothing_but_anchors_the_pattern() {
    check("[a/b]c", &["ac", "bc"], &["d/ac", "a/bc", "c"]);
    check("a[/]b", &[], &["a/b", "ab"]);
}

#[test]
fn a_class_holds_gits_ascii_characters() {
    let ascii = |name: &str| -> String {
        let rules = folder(&[("", &format!("[[:{name}:]]"))]);
        assert!(!rules.ignores("é", false));
        (0..128_u8)
            .map(char::from)
            .filter(|c| *c != '/' && rules.ignores(&c.to_string(), false))
            .collect()
    };
    let digits = "0123456789";
    let upper: String = ('A'..='Z').collect();
    let lower: String = ('a'..='z').collect();
    let control: String = ('\0'..'\x20').chain(['\x7f']).collect();
    let punctuation = "!\"#$%&'()*+,-.:;<=>?@[\\]^_`{|}~";
    assert_eq!(ascii("digit"), digits);
    assert_eq!(ascii("upper"), upper);
    assert_eq!(ascii("lower"), lower);
    assert_eq!(ascii("alpha"), format!("{upper}{lower}"));
    assert_eq!(ascii("alnum"), format!("{digits}{upper}{lower}"));
    assert_eq!(ascii("xdigit"), format!("{digits}ABCDEFabcdef"));
    assert_eq!(ascii("blank"), "\t ");
    assert_eq!(ascii("space"), "\t\n\r ");
    assert_eq!(ascii("cntrl"), control);
    assert_eq!(ascii("punct"), punctuation);
    assert_eq!(ascii("graph").len(), 93);
    assert_eq!(ascii("print").len(), 94);
}

#[test]
fn a_class_stands_beside_other_characters_and_begins_no_range() {
    check("[x[:digit:]-z]", &["x", "5", "-", "z"], &["y", ":"]);
    check("[![:alpha:]]", &["1", "é"], &["a"]);
    // Not a class: `[`, `:` and `a`, then a `]` after the set.
    check("[[:a]", &["[", ":", "a"], &["b"]);
    check("[[:]", &["[", ":"], &["]"]);
}

#[test]
fn braces_are_ordinary_characters() {
    check("{a,b}", &["{a,b}"], &["a", "b"]);
}

#[test]
fn a_line_that_can_match_nothing_is_skipped_and_named() {
    check_bad("a\\", BadPattern::Escape);
    check_bad("a\\/", BadPattern::Escape);
    for open in [
        "secrets[",
        "[",
        "[]",
        "[!]",
        "[!",
        "[a-",
        "[a\\",
        "[a-\\",
        "[a/",
        "[[:alpha:]",
    ] {
        check_bad(open, BadPattern::OpenSet);
    }
    for class in ["[[:ALPHA:]]", "[[::]]"] {
        check_bad(class, BadPattern::UnknownClass);
    }
    for name in [
        "/", "!", "!/", "//", "//a", "a//b", "a//", "./a", "../a", "a/.", "a/..", ".", "..",
        "\\/a", "a\\\\b", "a\0",
    ] {
        check_bad(name, BadPattern::NoName);
    }
    check("...\n.a\n.?b\n", &["...", ".a", ".xb"], &[".b"]);
}

#[test]
fn comments_blank_lines_and_line_ends_are_read_as_in_git() {
    check(
        "\u{feff}a\r\n# b\r\n\r\n   \n#c\nd # e\nf",
        &["a", "d # e", "f"],
        &["b", "c", "d", "# b", "#c", "#", "\r"],
    );
    check("a\r\r\n", &["a\r"], &["a"]);
    let (_, bad) = Rules::parse(b"\n# a\n \nb\n[\n").unwrap();
    assert_eq!(bad[0].line, 5);
}

#[test]
fn spaces_at_the_end_go_unless_escaped() {
    check("a  ", &["a"], &["a "]);
    check("a\\ ", &["a "], &["a", "a\\"]);
    check("a\\   ", &["a "], &["a", "a  "]);
    check(" a b \r\n", &[" a b"], &["a b"]);
    check("a\t", &["a\t"], &["a"]);
    // The backslash escapes itself, not the space.
    check_bad("a\\\\ ", BadPattern::NoName);
}

#[test]
fn a_pattern_is_put_in_nfc_and_a_character_counts_as_one() {
    check("th\u{65}\u{301}", &["th\u{e9}"], &["the"]);
    check("[\u{65}\u{301}]", &["\u{e9}"], &["e"]);
    check("th?", &["th\u{e9}"], &["th"]);
    check("[\u{e0}-\u{ef}]", &["\u{e9}"], &["\u{f0}"]);
}

#[test]
fn the_last_match_wins_but_nothing_comes_back_beneath_an_ignored_directory() {
    check("*.txt\n!keep.txt", &["a.txt"], &["keep.txt", "d/keep.txt"]);
    check("!keep.txt\n*.txt", &["keep.txt"], &[]);
    check("build/\n!build/keep", &["build/keep"], &[]);
    check(
        "build/*\n!build/keep",
        &["build/x"],
        &["build/keep", "build/"],
    );
    check("*\n!*.txt", &["d/a.txt", "a"], &["a.txt"]);
    check("*\n!*/\n!*.txt", &["a", "d/a"], &["a.txt", "d/a.txt", "d/"]);
    check("a\n!a/", &["a"], &["a/", "a/b"]);
}

#[test]
fn a_deeper_file_outranks_one_above_and_reaches_only_its_directory() {
    let rules = folder(&[
        ("", "*.log\n/x"),
        ("d", "!a.log\n/x\ny/z"),
        ("d/e", "a.log"),
    ]);
    for path in ["a.log", "d/b.log", "d/e/a.log", "x", "d/x", "d/y/z"] {
        assert!(ignores(&rules, path), "{path}");
    }
    for path in ["d/a.log", "d/f/a.log", "d/e/x", "y/z", "d/z", "dd/x"] {
        assert!(!ignores(&rules, path), "{path}");
    }
    // One in an ignored directory brings nothing back.
    let rules = folder(&[("", "d/"), ("d", "!*")]);
    assert!(ignores(&rules, "d/a"));
}

#[test]
fn neither_list_undoes_the_other() {
    let mut rules = IgnoreRules::new(parse("private\n!shared"));
    rules.add("", parse("shared\n!private")).unwrap();
    rules.add("d", parse("!private")).unwrap();
    for path in ["private", "d/private", "d/private/x", "shared", "d/shared"] {
        assert!(ignores(&rules, path), "{path}");
    }
    assert!(!ignores(&rules, "other"));
}

#[test]
fn no_rule_matches_an_ignore_file_but_one_on_its_directory() {
    let mut rules = IgnoreRules::new(parse("*ignore"));
    rules.add("", parse("d/\n.*\n.syncignore")).unwrap();
    assert!(!ignores(&rules, ".syncignore"));
    assert!(!ignores(&rules, "a/b/.syncignore"));
    assert!(ignores(&rules, "d/.syncignore"));
    assert!(ignores(&rules, "d/a/.syncignore"));
    assert!(ignores(&rules, ".x/.syncignore"));
    // A directory of that name is no ignore file, nor is another name.
    assert!(ignores(&rules, ".syncignore/"));
    assert!(ignores(&rules, "a/.syncignore/x"));
    assert!(ignores(&rules, ".syncignore2"));
}

#[test]
fn the_root_is_never_ignored() {
    let rules = IgnoreRules::new(parse("*\n**\n/**"));
    assert!(!rules.ignores("", true));
}

#[test]
fn a_file_over_a_limit_or_not_text_cannot_be_used() {
    let unusable = |file: &[u8]| Rules::parse(file).unwrap_err();
    let comment = "#".repeat(MAX_LINE_BYTES);
    let mut full = format!("{comment}\n").repeat(MAX_FILE_BYTES / (MAX_LINE_BYTES + 1));
    full.push_str(&"\n".repeat(MAX_FILE_BYTES - full.len()));
    assert!(Rules::parse(full.as_bytes()).is_ok());
    full.push('\n');
    assert_eq!(unusable(full.as_bytes()), Unusable::TooLarge);

    assert_eq!(
        unusable(format!("a\n{comment}#").as_bytes()),
        Unusable::LongLine { line: 2 }
    );
    assert_eq!(unusable(b"a\xff"), Unusable::NotUtf8);
    assert_eq!(unusable(&[0xff, 0xfe, b'a', 0]), Unusable::NotUtf8);

    // The lines that are skipped count as well.
    let most = "a\n[\n".repeat(MAX_PATTERNS / 2);
    assert_eq!(parse(&most).list.len(), MAX_PATTERNS / 2);
    assert_eq!(
        unusable(format!("{most}[").as_bytes()),
        Unusable::DirectoryFull
    );
    let most = "a\n".repeat(MAX_PATTERNS);
    assert_eq!(parse(&most).list.len(), MAX_PATTERNS);
    assert_eq!(
        unusable(format!("{most}a").as_bytes()),
        Unusable::DirectoryFull
    );
}

#[test]
fn the_deeper_file_is_refused_when_a_directory_has_too_many_patterns() {
    let half = "a\n".repeat(MAX_PATTERNS / 2);
    let mut rules = folder(&[("", "b"), ("d", &half)]);
    let before = format!("{rules:?}");
    assert_eq!(rules.add("d/e", parse(&half)), Err(Unusable::DirectoryFull));
    assert_eq!(format!("{rules:?}"), before);
    rules
        .add("d/f", parse(half.strip_suffix("a\n").unwrap()))
        .unwrap();
    // Beside it, only the root's count.
    rules.add("e", parse(&half)).unwrap();
}

#[test]
fn the_deeper_file_is_refused_when_a_directory_has_too_many_bytes() {
    let line = |len: usize| parse(&"a".repeat(len));
    let mut rules = IgnoreRules::default();
    let lines = format!("{}\n", "a".repeat(MAX_LINE_BYTES)).repeat(63);
    rules.add("", parse(&lines)).unwrap();
    rules.add("d", line(MAX_LINE_BYTES - 1)).unwrap();
    assert_eq!(rules.add("d/e", line(2)), Err(Unusable::DirectoryFull));
    rules.add("d/f", line(1)).unwrap();
}

#[test]
fn the_folder_holds_a_bounded_number_of_patterns() {
    let many = parse(&"a\n".repeat(MAX_PATTERNS));
    let mut rules = IgnoreRules::default();
    for dir in 0..MAX_FOLDER_PATTERNS / MAX_PATTERNS {
        rules.add(&format!("d{dir}"), many.clone()).unwrap();
    }
    assert_eq!(rules.add("e", parse("a")), Err(Unusable::FolderFull));
    // A file without a pattern takes no room.
    rules.add("e", parse("# nothing")).unwrap();
}

#[test]
fn the_folder_holds_a_bounded_number_of_bytes_with_its_directories_names() {
    let long = parse(&format!("{}\n", "a".repeat(MAX_LINE_BYTES)).repeat(63));
    let mut rules = IgnoreRules::default();
    for dir in ["a", "b", "c", "d"] {
        rules.add(dir, long.clone()).unwrap();
    }
    let left = MAX_FOLDER_BYTES - 4 * (63 * MAX_LINE_BYTES + 1);
    let dir = "e".repeat(left - 1);
    assert_eq!(rules.add(&dir, parse("aa")), Err(Unusable::FolderFull));
    rules.add(&dir, parse("a")).unwrap();
    assert_eq!(rules.add("f", parse("a")), Err(Unusable::FolderFull));
}

#[test]
fn files_are_added_in_path_order() {
    let mut rules = folder(&[("b", "x")]);
    for dir in ["", "a", "b"] {
        assert_eq!(rules.add(dir, parse("x")), Err(Unusable::OutOfOrder));
    }
    rules.add("b/c", parse("x")).unwrap();
}

/// The steps a judgement took.
fn steps(rules: &IgnoreRules, path: &str) -> usize {
    STEPS.with(|steps| steps.set(0));
    assert!(!rules.ignores(path, false));
    STEPS.with(Cell::get)
}

#[test]
fn matching_costs_at_most_the_pattern_times_the_path() {
    for (pattern, path) in [
        // A matcher that goes back to every star needs years for this.
        ("*a".repeat(60) + "b", "a".repeat(255)),
        (format!("*{}b", "?".repeat(126)), "a".repeat(255)),
        ("**/a/".repeat(100) + "b", "a/".repeat(500) + "a"),
        (
            "**/*a*a*a*b/".repeat(50) + "b",
            ("a".repeat(30) + "/").repeat(60) + "a",
        ),
    ] {
        let rules = folder(&[("", &pattern)]);
        let (steps, bound) = (steps(&rules, &path), pattern.len() * path.len());
        assert!(steps <= bound, "{steps} steps, over {bound}");
    }
}

#[test]
fn a_name_that_runs_out_ends_the_match() {
    let rules = folder(&[("", &("*".to_owned() + &"?".repeat(4_000)))]);
    assert!(steps(&rules, &"a".repeat(255)) <= 257);
}

#[test]
fn debug_output_and_errors_hold_no_pattern_and_no_path() {
    let mut rules = IgnoreRules::new(parse("secret"));
    rules.add("secret", parse("secret")).unwrap();
    let one = "Rules { patterns: 1, .. }";
    assert_eq!(format!("{:?}", parse("secret")), one);
    let all = format!("IgnoreRules {{ device: {one}, files: 1, patterns: 1, .. }}");
    assert_eq!(format!("{rules:?}"), all);
    for (error, words) in [
        (Unusable::TooLarge, "over 262144 bytes"),
        (Unusable::NotUtf8, "not UTF-8"),
        (Unusable::LongLine { line: 7 }, "line 7 is over 4096 bytes"),
        (Unusable::DirectoryFull, "one directory"),
        (Unusable::FolderFull, "in the folder"),
        (Unusable::OutOfOrder, "path order"),
    ] {
        assert!(error.to_string().contains(words), "{error}");
    }
}
