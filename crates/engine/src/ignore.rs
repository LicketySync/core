// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The ignore rules' matcher (`docs/ignore-files.md`): reads the text of an
//! ignore file and says whether a path is ignored. Nothing asks it yet.
//!
//! The syntax is git's, with the differences that page names. The last rule
//! that matches wins, one in a deeper directory over one above it, and
//! nothing beneath an ignored directory can be brought back. A path is ignored
//! when the folder's [`FILE_NAME`] files ignore it **or** the device's own
//! list does: `!` in one never undoes the other.
//!
//! # Untrusted input
//!
//! The text comes from other devices (TM-2, TM-3). [`Rules::parse`] and
//! [`IgnoreRules::add`] bound what is held, and a judgement costs at most the
//! bytes of the patterns in force times the characters of the path: a pattern
//! is matched name by name in one row of a table, and a `*` within a name
//! goes back only to the last one. Nothing recurses. No pattern and no path
//! appears in a `Debug` output or an error (TM-6).

use core::fmt;
use core::mem;
use core::str::Chars;
use std::collections::BTreeMap;

use unicode_normalization::UnicodeNormalization;

/// The name of a folder's ignore files, in any of its directories. No rule
/// matches a file of this name; beneath an ignored directory it is ignored.
pub const FILE_NAME: &str = ".syncignore";

/// The most bytes an ignore file may have.
pub const MAX_FILE_BYTES: usize = 256 * 1024;

/// The most bytes a line may have, without its line feed.
pub const MAX_LINE_BYTES: usize = 4_096;

/// The most patterns in force for one directory: its own file's and those of
/// the directories above it.
pub const MAX_PATTERNS: usize = 10_000;

/// The most bytes of patterns in force for one directory.
pub const MAX_PATTERN_BYTES: usize = MAX_FILE_BYTES;

/// The most patterns in all the ignore files of a folder.
pub const MAX_FOLDER_PATTERNS: usize = 100_000;

/// The most bytes in all the ignore files of a folder: their patterns, and
/// the paths of the directories they are in. In memory they
/// take some 30 times their text at worst, and about 100 bytes a pattern.
pub const MAX_FOLDER_BYTES: usize = 1024 * 1024;

/// Why an ignore file as a whole cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// Over [`MAX_FILE_BYTES`].
    TooLarge,
    /// Not UTF-8.
    NotUtf8,
    /// A line over [`MAX_LINE_BYTES`].
    LongLine {
        /// Its number, from 1.
        line: usize,
    },
    /// Over [`MAX_PATTERNS`] or [`MAX_PATTERN_BYTES`] for its directory.
    DirectoryFull,
    /// Over [`MAX_FOLDER_PATTERNS`] or [`MAX_FOLDER_BYTES`] for the folder.
    FolderFull,
    /// Added after a file that sorts at or after it ([`IgnoreRules::add`]).
    OutOfOrder,
}

impl fmt::Display for Unusable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "the ignore file is over {MAX_FILE_BYTES} bytes"),
            Self::NotUtf8 => f.write_str("the ignore file is not UTF-8 text"),
            Self::LongLine { line } => {
                write!(f, "line {line} is over {MAX_LINE_BYTES} bytes")
            }
            Self::DirectoryFull => f.write_str("too many ignore patterns for one directory"),
            Self::FolderFull => f.write_str("too many ignore patterns in the folder"),
            Self::OutOfOrder => f.write_str("the ignore files were not added in path order"),
        }
    }
}

impl std::error::Error for Unusable {}

/// Why a line is skipped: no path could ever match it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadPattern {
    /// It ends in a `\` that escapes nothing.
    Escape,
    /// A `[` without its `]`.
    OpenSet,
    /// A `[:name:]` that names no class.
    UnknownClass,
    /// A part between slashes that no name in a folder can be: empty, `.`,
    /// `..`, or with a `\` or a NUL.
    NoName,
}

/// A line that was skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadLine {
    /// Its number, from 1.
    pub line: usize,
    /// What is wrong with it.
    pub why: BadPattern,
}

/// One ignore file, read.
#[derive(Clone, Default)]
pub struct Rules {
    list: Vec<Rule>,
    /// The bytes of the lines behind `list`.
    bytes: usize,
}

impl fmt::Debug for Rules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rules")
            .field("patterns", &self.list.len())
            .finish_non_exhaustive()
    }
}

impl Rules {
    /// Reads an ignore file: its rules, and the lines that were skipped, in
    /// order, since they can match nothing. These count as patterns towards
    /// [`MAX_PATTERNS`] here, so that they are bounded too.
    ///
    /// # Errors
    /// [`Unusable`], when the file as a whole cannot be used.
    pub fn parse(file: &[u8]) -> Result<(Self, Vec<BadLine>), Unusable> {
        if file.len() > MAX_FILE_BYTES {
            return Err(Unusable::TooLarge);
        }
        let text = str::from_utf8(file).map_err(|_| Unusable::NotUtf8)?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let (mut read, mut bad) = (Self::default(), Vec::new());
        for (line, text) in (1..).zip(text.split('\n')) {
            if text.len() > MAX_LINE_BYTES {
                return Err(Unusable::LongLine { line });
            }
            let text = trim(text.strip_suffix('\r').unwrap_or(text));
            if text.is_empty() || text.starts_with('#') {
                continue;
            }
            match Rule::parse(text) {
                Ok(rule) => {
                    read.list.push(rule);
                    read.bytes += text.len();
                }
                Err(why) => bad.push(BadLine { line, why }),
            }
            if read.list.len() + bad.len() > MAX_PATTERNS {
                return Err(Unusable::DirectoryFull);
            }
        }
        Ok((read, bad))
    }

    /// Applies the rules, in order, to the path `names` (from this file's
    /// directory) and to each directory on the way to it: `ignored` holds one
    /// verdict for each, which a rule that matches replaces.
    fn judge(&self, names: &[Vec<char>], is_dir: bool, ignored: &mut [bool]) {
        // Whether a rule's parts so far match the first 0, 1, 2, ... names.
        let mut row = Vec::new();
        for rule in &self.list {
            row.clear();
            row.resize(names.len() + 1, false);
            if let Some(start) = row.first_mut() {
                *start = true;
            }
            for part in &rule.parts {
                part.step(names, &mut row);
            }
            if rule.only_dirs && !is_dir {
                row.pop();
            }
            for (matched, verdict) in row.iter().skip(1).zip(ignored.iter_mut()) {
                if *matched {
                    *verdict = !rule.negated;
                }
            }
        }
    }
}

/// `line` without the spaces at its end, but for one that a `\` escapes.
fn trim(line: &str) -> &str {
    let cut = line.trim_end_matches(' ');
    let escapes = cut.chars().rev().take_while(|c| *c == '\\').count();
    if escapes % 2 == 1 {
        line.get(..=cut.len()).unwrap_or(cut)
    } else {
        cut
    }
}

/// One line.
#[derive(Clone)]
struct Rule {
    /// `!`: brings back what an earlier rule ignored.
    negated: bool,
    /// A trailing `/`: matches directories only.
    only_dirs: bool,
    parts: Box<[Part]>,
}

impl Rule {
    fn parse(line: &str) -> Result<Self, BadPattern> {
        if line.contains('\0') {
            return Err(BadPattern::NoName);
        }
        // Index paths are in NFC (`protocol.md` 4.4).
        let line: String = line.nfc().collect();
        let (negated, line) = strip(line.strip_prefix('!'), &line);
        let (only_dirs, line) = strip(line.strip_suffix('/'), line);
        Ok(Self {
            negated,
            only_dirs,
            parts: parts(line)?,
        })
    }
}

/// Whether there was something to strip, and what is left.
fn strip<'a>(stripped: Option<&'a str>, whole: &'a str) -> (bool, &'a str) {
    (stripped.is_some(), stripped.unwrap_or(whole))
}

/// The parts of a pattern without its `!` and its trailing `/`. As in git, a
/// `/` in a set (`[a/b]`) does not part names, but does anchor the pattern.
fn parts(pattern: &str) -> Result<Box<[Part]>, BadPattern> {
    let anchored = pattern.contains('/');
    let mut parts = Vec::new();
    if !anchored {
        parts.push(Part::AnyDepth);
    }
    let mut tokens = Vec::new();
    let mut chars = pattern.strip_prefix('/').unwrap_or(pattern).chars();
    while let Some(c) = chars.next() {
        // Two stars before an escaped slash need a directory there, as in git.
        let (c, stars) = match c {
            '*' => {
                tokens.push(Token::Star);
                continue;
            }
            '?' => {
                tokens.push(Token::One);
                continue;
            }
            '[' => {
                tokens.push(Token::Set(Box::new(Set::parse(&mut chars)?)));
                continue;
            }
            '\\' => (chars.next().ok_or(BadPattern::Escape)?, Part::Beneath),
            c => (c, Part::AnyDepth),
        };
        if c == '/' {
            parts.push(Part::new(mem::take(&mut tokens), stars)?);
        } else {
            tokens.push(Token::Char(c));
        }
    }
    parts.push(if anchored {
        Part::new(tokens, Part::Beneath)?
    } else {
        Part::name(tokens)?
    });
    Ok(parts.into())
}

/// What stands between two slashes of a pattern.
#[derive(Clone)]
enum Part {
    /// One name.
    Name(Box<[Token]>),
    /// `**` before a slash: any number of names, or none.
    AnyDepth,
    /// `**` at the end, or before a `\/`: one name or more.
    Beneath,
}

impl Part {
    /// The part `tokens` of an anchored pattern, where two stars or more,
    /// alone, are `stars`.
    fn new(tokens: Vec<Token>, stars: Self) -> Result<Self, BadPattern> {
        if tokens.len() > 1 && tokens.iter().all(|t| matches!(t, Token::Star)) {
            Ok(stars)
        } else {
            Self::name(tokens)
        }
    }

    fn name(tokens: Vec<Token>) -> Result<Self, BadPattern> {
        let dots = matches!(
            tokens.as_slice(),
            [] | [Token::Char('.')] | [Token::Char('.'), Token::Char('.')]
        );
        if dots || tokens.iter().any(|t| matches!(t, Token::Char('\\'))) {
            return Err(BadPattern::NoName);
        }
        Ok(Self::Name(tokens.into()))
    }

    /// Takes the row of [`Rules::judge`] past this part.
    fn step(&self, names: &[Vec<char>], row: &mut [bool]) {
        let mut before = false;
        match self {
            Self::Name(tokens) => {
                for (cell, name) in row
                    .iter_mut()
                    .zip([None].into_iter().chain(names.iter().map(Some)))
                {
                    let here = before && name.is_some_and(|name| matches(tokens, name));
                    before = mem::replace(cell, here);
                }
            }
            Self::AnyDepth => {
                for cell in row {
                    before |= *cell;
                    *cell = before;
                }
            }
            Self::Beneath => {
                for cell in row {
                    before |= mem::replace(cell, before);
                }
            }
        }
    }
}

/// What one or more characters of a name have to be.
#[derive(Clone)]
enum Token {
    Char(char),
    /// `?`
    One,
    /// `*`
    Star,
    /// `[...]`
    Set(Box<Set>),
}

impl Token {
    /// Whether the token takes `c` as one character.
    fn takes(&self, c: char) -> bool {
        match self {
            Self::Char(own) => *own == c,
            Self::One => true,
            Self::Star => false,
            Self::Set(set) => set.takes(c),
        }
    }
}

/// Whether `tokens` match the whole of `name`.
fn matches(tokens: &[Token], name: &[char]) -> bool {
    let (mut token, mut at) = (0, 0);
    // The token after the last star, and how much of the name that star and
    // all before it have taken.
    let mut retry = None;
    loop {
        #[cfg(test)]
        tests::count_step();
        match (tokens.get(token), name.get(at)) {
            (Some(Token::Star), _) => {
                token += 1;
                retry = Some((token, at));
            }
            (Some(own), Some(c)) if own.takes(*c) => {
                token += 1;
                at += 1;
            }
            (None, None) => return true,
            // Giving a star more of the name would leave even less for the rest.
            (Some(_), None) => return false,
            (_, Some(_)) => {
                let Some((after_star, from)) = &mut retry else {
                    return false;
                };
                *from += 1;
                token = *after_star;
                at = *from;
            }
        }
    }
}

/// `[...]`: one character of some ranges, or of none of them.
#[derive(Clone)]
struct Set {
    negated: bool,
    /// First and last character of each.
    ranges: Box<[(char, char)]>,
}

impl Set {
    /// Reads a set whose `[` has been taken from `chars`, up to its `]`.
    fn parse(chars: &mut Chars<'_>) -> Result<Self, BadPattern> {
        let mut c = in_set(chars)?;
        let negated = matches!(c, '!' | '^');
        if negated {
            c = in_set(chars)?;
        }
        let mut ranges = Vec::new();
        // The character before, when a `-` after it makes a range.
        let mut start = None;
        // A `]` that comes first is one of the set's characters.
        loop {
            let class = if c == '[' { class(chars)? } else { None };
            if let Some(class) = class {
                ranges.extend_from_slice(class);
                start = None;
            } else if let Some(first) =
                start.take_if(|_| c == '-' && !chars.as_str().starts_with(']'))
            {
                let last = in_set(chars)?;
                ranges.push((first, unescaped(last, chars)?));
            } else {
                let own = unescaped(c, chars)?;
                ranges.push((own, own));
                start = Some(own);
            }
            c = in_set(chars)?;
            if c == ']' {
                return Ok(Self {
                    negated,
                    ranges: ranges.into(),
                });
            }
        }
    }

    fn takes(&self, c: char) -> bool {
        let within = self
            .ranges
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&c));
        within != self.negated
    }
}

/// The next character of a set that has not ended.
fn in_set(chars: &mut Chars<'_>) -> Result<char, BadPattern> {
    chars.next().ok_or(BadPattern::OpenSet)
}

/// `c`, or the character it escapes.
fn unescaped(c: char, chars: &mut Chars<'_>) -> Result<char, BadPattern> {
    if c == '\\' { in_set(chars) } else { Ok(c) }
}

/// The characters of the class `[:name:]` whose first `[` has been taken from
/// `chars`, which moves past it; `None`, and `chars` as it was, when none
/// stands there. As in git, a class holds ASCII characters only.
fn class(chars: &mut Chars<'_>) -> Result<Option<&'static [(char, char)]>, BadPattern> {
    let Some((name, rest)) = (chars.as_str().strip_prefix(':'))
        .and_then(|text| text.split_once(']'))
        .and_then(|(name, rest)| Some((name.strip_suffix(':')?, rest)))
    else {
        return Ok(None);
    };
    *chars = rest.chars();
    Ok(Some(match name {
        "alnum" => &[('0', '9'), ('A', 'Z'), ('a', 'z')],
        "alpha" => &[('A', 'Z'), ('a', 'z')],
        "blank" => &[(' ', ' '), ('\t', '\t')],
        "cntrl" => &[('\0', '\x1f'), ('\x7f', '\x7f')],
        "digit" => &[('0', '9')],
        "graph" => &[('!', '~')],
        "lower" => &[('a', 'z')],
        "print" => &[(' ', '~')],
        "punct" => &[('!', '/'), (':', '@'), ('[', '`'), ('{', '~')],
        // Without the vertical tab and the form feed, as git has it.
        "space" => &[(' ', ' '), ('\t', '\n'), ('\r', '\r')],
        "upper" => &[('A', 'Z')],
        "xdigit" => &[('0', '9'), ('A', 'F'), ('a', 'f')],
        _ => return Err(BadPattern::UnknownClass),
    }))
}

/// All the rules of one folder on this device: those of its [`FILE_NAME`]
/// files, and the device's own list.
#[derive(Clone, Default)]
pub struct IgnoreRules {
    device: Rules,
    /// The folder's files that have a rule, by directory (`""`: the root).
    files: BTreeMap<String, Rules>,
    /// What `files` holds in all ([`MAX_FOLDER_PATTERNS`],
    /// [`MAX_FOLDER_BYTES`]).
    patterns: usize,
    bytes: usize,
}

impl fmt::Debug for IgnoreRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IgnoreRules")
            .field("device", &self.device)
            .field("files", &self.files.len())
            .field("patterns", &self.patterns)
            .finish_non_exhaustive()
    }
}

impl IgnoreRules {
    /// The rules of the device's own list alone, whose patterns are relative
    /// to the folder's root.
    #[must_use]
    pub fn new(device: Rules) -> Self {
        Self {
            device,
            ..Self::default()
        }
    }

    /// Adds the ignore file of the directory `dir` (`""`: the root), an index
    /// path. The files are added in the order of their directories' paths as
    /// strings, so that when the patterns are too many it is the deeper file
    /// of a directory that is refused, and the later one of a folder. What a
    /// refused file was to ignore is not ignored: the caller has to hold it
    /// back.
    ///
    /// # Errors
    /// [`Unusable::DirectoryFull`], [`Unusable::FolderFull`] or
    /// [`Unusable::OutOfOrder`]; the rules are then as they were.
    pub fn add(&mut self, dir: &str, rules: Rules) -> Result<(), Unusable> {
        if (self.files.last_key_value()).is_some_and(|(last, _)| last.as_str() >= dir) {
            return Err(Unusable::OutOfOrder);
        }
        if rules.list.is_empty() {
            return Ok(());
        }
        let (mut patterns, mut bytes) = (rules.list.len(), rules.bytes);
        let folder_patterns = self.patterns + patterns;
        let folder_bytes = self.bytes + bytes + dir.len();
        for above in directories(dir).filter_map(|above| self.files.get(above)) {
            patterns += above.list.len();
            bytes += above.bytes;
        }
        if patterns > MAX_PATTERNS || bytes > MAX_PATTERN_BYTES {
            return Err(Unusable::DirectoryFull);
        }
        if folder_patterns > MAX_FOLDER_PATTERNS || folder_bytes > MAX_FOLDER_BYTES {
            return Err(Unusable::FolderFull);
        }
        self.patterns = folder_patterns;
        self.bytes = folder_bytes;
        self.files.insert(dir.to_owned(), rules);
        Ok(())
    }

    /// Whether the index path `path`, in NFC, is ignored: it, or a directory
    /// above it.
    /// `is_dir` says whether it is a directory itself.
    #[must_use]
    pub fn ignores(&self, path: &str, is_dir: bool) -> bool {
        let (above, name) = path.rsplit_once('/').unwrap_or(("", path));
        // Only a directory above it can make an ignore file ignored.
        let (path, is_dir) = if name == FILE_NAME && !is_dir {
            (above, true)
        } else {
            (path, is_dir)
        };
        if path.is_empty() {
            return false;
        }
        let names: Vec<Vec<char>> = path.split('/').map(|name| name.chars().collect()).collect();
        // One verdict for each directory on the way, and one for the path.
        let mut ignored = vec![false; names.len()];
        self.device.judge(&names, is_dir, &mut ignored);
        if ignored.contains(&true) {
            return true;
        }
        for (depth, dir) in directories(path).enumerate() {
            if let (Some(rules), Some(names), Some(ignored)) = (
                self.files.get(dir),
                names.get(depth..),
                ignored.get_mut(depth..),
            ) {
                rules.judge(names, is_dir, ignored);
            }
        }
        ignored.contains(&true)
    }
}

/// The directories above `path`, from the root (`""`) down.
fn directories(path: &str) -> impl Iterator<Item = &str> {
    let slashes = path.match_indices('/').map(|(at, _)| at);
    [0].into_iter()
        .chain(slashes)
        .filter_map(|at| path.get(..at))
}

#[cfg(test)]
mod tests;
