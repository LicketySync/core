// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What Windows writes into a buffer, read as bytes: a directory's listing,
//! and what a file is.

/// What a file is, as a handle to it says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    /// Its kind.
    pub kind: Kind,
    /// The serial number of its volume.
    pub volume: u64,
    /// Its number on that volume: 128 bits on `ReFS`, 64 on `NTFS`.
    pub id: u128,
    /// Its size in bytes.
    pub size: u64,
    /// When it was made: 100 ns steps since 1601.
    pub created: i64,
    /// When its content last changed: 100 ns steps since 1601.
    pub written: i64,
    /// When its content or its metadata last changed, likewise.
    pub changed: i64,
    /// Its hard links.
    pub links: u32,
    /// Those of its attributes that a file which takes its place gets too:
    /// read-only, hidden, system.
    pub attributes: u32,
    /// It is removed, and goes once its last handle closes.
    pub removed: bool,
}

/// The kinds of file a name can lead to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A reparse point that stands for another name: a symbolic link, a
    /// junction, a volume's mount point, or a link WSL made.
    Link,
    /// Any other reparse point (a socket or a FIFO WSL made, a cloud
    /// provider's file, where Windows shows it as one), or a device.
    Other,
}

/// Read-only, hidden and system.
#[cfg(windows)]
pub(crate) const KEPT_ATTRIBUTES: u32 = READ_ONLY | 0x2 | 0x4;
#[cfg(windows)]
pub(crate) const READ_ONLY: u32 = 0x1;
/// Changed since the last backup, as backup programs read it.
#[cfg(windows)]
pub(crate) const TO_BACK_UP: u32 = 0x20;
const ATTRIBUTE_DIRECTORY: u32 = 0x10;
const ATTRIBUTE_DEVICE: u32 = 0x40;
const ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
/// The bit of a reparse tag that says it stands for another name
/// (`IsReparseTagNameSurrogate`).
const NAME_SURROGATE: u32 = 0x2000_0000;

impl Kind {
    /// The kind of a file with these attributes and, for a reparse point,
    /// this tag.
    #[must_use]
    pub const fn of(attributes: u32, tag: u32) -> Self {
        if attributes & ATTRIBUTE_REPARSE_POINT != 0 {
            if tag & NAME_SURROGATE != 0 {
                Self::Link
            } else {
                Self::Other
            }
        } else if attributes & ATTRIBUTE_DEVICE != 0 {
            Self::Other
        } else if attributes & ATTRIBUTE_DIRECTORY != 0 {
            Self::Directory
        } else {
            Self::File
        }
    }
}

/// Steps of 100 ns in a second.
const STEPS: i64 = 10_000_000;
/// Seconds from 1601 to 1970.
const TO_1970: i64 = 11_644_473_600;

/// A time in 100 ns steps since 1601, as seconds since 1970 and nanoseconds
/// within the second.
#[must_use]
pub fn since_1970(steps: i64) -> (i64, u32) {
    let nanos = steps.rem_euclid(STEPS) * 100;
    (
        steps.div_euclid(STEPS) - TO_1970,
        u32::try_from(nanos).unwrap_or(0),
    )
}

/// A time as [`since_1970`] gives it, in 100 ns steps since 1601; `None` for one
/// that is not after 1601 began or that they cannot count to.
#[must_use]
pub fn since_1601(secs: i64, nanos: u32) -> Option<i64> {
    let steps = secs.checked_add(TO_1970)?.checked_mul(STEPS)?;
    let steps = steps.checked_add(i64::from(nanos / 100))?;
    (steps > 0).then_some(steps)
}

/// The offsets of `FILE_RENAME_INFORMATION`'s fields, which `sys` checks too.
#[cfg(any(windows, test))]
pub(crate) const RENAME_ROOT_AT: usize = size_of::<usize>();
#[cfg(any(windows, test))]
pub(crate) const RENAME_NAME_LENGTH_AT: usize = 2 * size_of::<usize>();
#[cfg(any(windows, test))]
pub(crate) const RENAME_NAME_AT: usize = RENAME_NAME_LENGTH_AT + 4;

/// What moves a file to `name` in the directory whose handle is `root`: a
/// `FILE_RENAME_INFORMATION`. With no `flags` nothing is replaced. `None` for a
/// name too long for one.
#[cfg(any(windows, test))]
pub(crate) fn rename_to(root: usize, name: &str, flags: u32) -> Option<Vec<u8>> {
    let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut whole = flags.to_le_bytes().to_vec();
    whole.resize(RENAME_ROOT_AT, 0);
    whole.extend(root.to_le_bytes());
    whole.extend(u32::try_from(name.len()).ok()?.to_le_bytes());
    whole.extend(name);
    Some(whole)
}

/// Whether `name` has the form of a short name that Windows made: at most
/// eight characters, the last of them `~` and a number, and an extension of at
/// most three.
#[must_use]
pub fn may_be_short(name: &str) -> bool {
    let (stem, extension) = name.split_once('.').unwrap_or((name, ""));
    let numbered = stem.rsplit_once('~').is_some_and(|(_, number)| {
        !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
    });
    numbered
        && stem.chars().count() <= 8
        && extension.chars().count() <= 3
        && !extension.contains('.')
}

/// Whether two names differ in case alone.
#[must_use]
pub fn same_but_for_case(a: &str, b: &str) -> bool {
    // As the system, which knows no letter whose capital is two.
    let capital = |c: char| {
        let mut capitals = c.to_uppercase();
        match (capitals.next(), capitals.next()) {
            (Some(one), None) => one,
            _ => c,
        }
    };
    a.chars().map(capital).eq(b.chars().map(capital))
}

/// The offsets of `FILE_FULL_DIR_INFO`'s fields; `sys` checks them against
/// the declaration.
pub(crate) const NAME_LENGTH_AT: usize = 60;
pub(crate) const NAME_AT: usize = 68;

/// The names in one buffer of a directory's listing (`FILE_FULL_DIR_INFO`
/// entries, each giving the offset of the next), in UTF-16; `None` when the
/// buffer is not such a listing.
#[must_use]
pub fn listed(buffer: &[u8]) -> Option<Vec<Vec<u16>>> {
    let mut names = Vec::new();
    let mut rest = buffer;
    loop {
        let next = usize::try_from(u32_at(rest, 0)?).ok()?;
        names.push(units(rest, NAME_AT, NAME_LENGTH_AT)?);
        if next == 0 {
            return Some(names);
        }
        rest = rest.get(next..)?;
    }
}

/// What happened at a name in a directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// It was made, or moved here from another directory; or something this
    /// program does not know, since this has the most looked at.
    Added,
    /// It was removed, or moved to another directory.
    Removed,
    /// Its content or its metadata changed.
    Modified,
    /// It was renamed, and is not here any more.
    RenamedFrom,
    /// It was renamed to this.
    RenamedTo,
}

/// One change beneath a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// What happened.
    pub action: Action,
    /// Whether at a directory, or a reparse point made of one.
    pub directory: bool,
    /// Whether at a reparse point.
    pub reparse: bool,
    /// Its path beneath the directory, in UTF-16, with `\` between names, each
    /// as the program that made the change wrote it.
    pub path: Vec<u16>,
}

/// The offsets of `FILE_NOTIFY_EXTENDED_INFORMATION`'s fields, which `sys`
/// checks too.
pub(crate) const ACTION_AT: usize = 4;
pub(crate) const CHANGED_ATTRIBUTES_AT: usize = 56;
pub(crate) const PATH_LENGTH_AT: usize = 80;
pub(crate) const PATH_AT: usize = 84;

/// The changes in one buffer (`FILE_NOTIFY_EXTENDED_INFORMATION` entries, each
/// giving the offset of the next); `None` when the buffer does not hold such.
#[must_use]
pub fn changes(buffer: &[u8]) -> Option<Vec<Change>> {
    let mut changes = Vec::new();
    let mut rest = buffer;
    loop {
        let next = usize::try_from(u32_at(rest, 0)?).ok()?;
        let attributes = u32_at(rest, CHANGED_ATTRIBUTES_AT)?;
        let path = units(rest, PATH_AT, PATH_LENGTH_AT)?;
        // Entries that overlap could make far more of the buffer than it holds.
        if next != 0 && next < PATH_AT.saturating_add(size_of_val(path.as_slice())) {
            return None;
        }
        changes.push(Change {
            action: match u32_at(rest, ACTION_AT)? {
                2 => Action::Removed,
                3 => Action::Modified,
                4 => Action::RenamedFrom,
                5 => Action::RenamedTo,
                _ => Action::Added,
            },
            directory: attributes & ATTRIBUTE_DIRECTORY != 0,
            reparse: attributes & ATTRIBUTE_REPARSE_POINT != 0,
            path,
        });
        if next == 0 {
            return Some(changes);
        }
        rest = rest.get(next..)?;
    }
}

/// The UTF-16 text at `at`, whose length in bytes is at `length_at`.
fn units(entry: &[u8], at: usize, length_at: usize) -> Option<Vec<u16>> {
    let length = usize::try_from(u32_at(entry, length_at)?).ok()?;
    let text = entry.get(at..at.checked_add(length)?)?;
    let (units, []) = text.as_chunks() else {
        return None;
    };
    Some(units.iter().map(|unit| u16::from_le_bytes(*unit)).collect())
}

/// Which of the names `listed`, those a directory gave for `name`, is the one
/// that `name` opens: itself, or itself in another case, or, for what may be a
/// short name, the one it stands for.
#[cfg(any(windows, test))]
pub(crate) fn opened_by(listed: Vec<Vec<u16>>, name: &str) -> Option<Vec<u16>> {
    let text = |units: &[u16]| String::from_utf16_lossy(units);
    let at = listed
        .iter()
        .position(|units| text(units) == name)
        .or_else(|| {
            let mut texts = listed.iter().map(|units| text(units));
            texts.position(|listed| same_but_for_case(&listed, name))
        })
        .or_else(|| (may_be_short(name) && !listed.is_empty()).then_some(0));
    listed.into_iter().nth(at?)
}

pub(crate) fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let field = bytes.get(at..at.checked_add(4)?)?;
    field.try_into().ok().map(u32::from_le_bytes)
}

/// Whether `name` is one name, which the system cannot take for a path, for
/// the directory itself or for a stream of a file: not empty, `.` or `..`,
/// and without a separator, a colon or a NUL. Nor for a pattern, which it would
/// match against a directory's names: without `*`, `?`, `<`, `>` and `"`, which
/// no name on Windows holds.
#[must_use]
pub fn is_one_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && !name.contains(['\\', '/', ':', '\0', '*', '?', '<', '>', '"'])
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
mod tests {
    use super::*;

    /// One entry: its name, and the offset of the next (0: the last).
    fn entry(name: &str, last: bool) -> Vec<u8> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut bytes = vec![0xaa; NAME_AT];
        bytes[NAME_LENGTH_AT..NAME_LENGTH_AT + 4]
            .copy_from_slice(&u32::try_from(name.len()).unwrap().to_le_bytes());
        bytes.extend(name);
        bytes.resize(bytes.len().next_multiple_of(8), 0xbb);
        let next = if last { 0 } else { bytes.len() };
        bytes[..4].copy_from_slice(&u32::try_from(next).unwrap().to_le_bytes());
        bytes
    }

    #[test]
    fn a_listing_gives_every_name_whole() {
        let mut buffer = entry(".", false);
        buffer.extend(entry("é😀.txt", false));
        buffer.extend(entry("last", true));
        // What a longer listing left behind the last entry is not read.
        buffer.extend(entry("stale", true));
        let names: Vec<String> = listed(&buffer)
            .unwrap()
            .iter()
            .map(|name| String::from_utf16(name).unwrap())
            .collect();
        assert_eq!(names, [".", "é😀.txt", "last"]);
    }

    #[test]
    fn a_listing_that_points_outside_its_buffer_is_refused() {
        let whole = entry("name", true);
        assert!(listed(&whole).is_some());
        assert!(listed(&whole[..NAME_AT + 2]).is_none());
        assert!(listed(&[]).is_none());
        for (at, value) in [
            (NAME_LENGTH_AT, u32::MAX),
            (NAME_LENGTH_AT, 7),
            (0, u32::MAX),
            (0, 72),
        ] {
            let mut bad = whole.clone();
            bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
            assert!(listed(&bad).is_none(), "{value} at {at}");
        }
    }

    /// One change: its action, its attributes, its path, and the offset of
    /// the next (0: the last).
    fn change(action: u32, attributes: u32, path: &str, last: bool) -> Vec<u8> {
        let path: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut bytes = vec![0xaa; PATH_AT];
        let length = u32::try_from(path.len()).unwrap();
        for (at, value) in [
            (ACTION_AT, action),
            (CHANGED_ATTRIBUTES_AT, attributes),
            (PATH_LENGTH_AT, length),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes.extend(path);
        bytes.resize(bytes.len().next_multiple_of(8), 0xbb);
        let next = if last { 0 } else { bytes.len() };
        bytes[..4].copy_from_slice(&u32::try_from(next).unwrap().to_le_bytes());
        bytes
    }

    #[test]
    fn a_buffer_of_changes_gives_each_with_its_path() {
        const FILE: u32 = 0x20;
        let link = ATTRIBUTE_DIRECTORY | ATTRIBUTE_REPARSE_POINT;
        let told = [
            (1, FILE, "é😀", Action::Added),
            (2, ATTRIBUTE_DIRECTORY, "a\\b", Action::Removed),
            (3, link, "c", Action::Modified),
            (4, FILE, "d", Action::RenamedFrom),
            (5, ATTRIBUTE_DIRECTORY, "e", Action::RenamedTo),
            // A stream's, or one of a later Windows.
            (6, FILE, "f", Action::Added),
            (99, ATTRIBUTE_REPARSE_POINT, "g", Action::Added),
        ];
        let mut buffer = Vec::new();
        for (n, (action, attributes, path, _)) in told.iter().enumerate() {
            buffer.extend(change(*action, *attributes, path, n + 1 == told.len()));
        }
        // What an earlier read left behind the last is not read.
        buffer.extend(change(1, FILE, "stale", true));
        let expect: Vec<Change> = told
            .iter()
            .map(|(_, attributes, path, action)| Change {
                action: *action,
                directory: attributes & ATTRIBUTE_DIRECTORY != 0,
                reparse: attributes & ATTRIBUTE_REPARSE_POINT != 0,
                path: path.encode_utf16().collect(),
            })
            .collect();
        assert_eq!(changes(&buffer).unwrap(), expect);
    }

    #[test]
    fn changes_that_point_outside_their_buffer_are_refused() {
        let whole = change(1, 0, "name", true);
        assert!(changes(&whole).is_some());
        assert!(changes(&whole[..PATH_AT + 2]).is_none());
        assert!(changes(&[]).is_none());
        for (at, value) in [
            (PATH_LENGTH_AT, u32::MAX),
            (PATH_LENGTH_AT, 7),
            (0, u32::MAX),
            (0, 88),
        ] {
            let mut bad = whole.clone();
            bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
            assert!(changes(&bad).is_none(), "{value} at {at}");
        }
        // The second entry would begin within the first.
        let mut overlapping = vec![0; 200];
        overlapping[0] = 8;
        assert!(changes(&overlapping).is_none());
        // Or in its path.
        overlapping[0] = 88;
        overlapping[PATH_LENGTH_AT] = 6;
        assert!(changes(&overlapping).is_none());
        // One that begins where the path ends is no overlap.
        overlapping[PATH_LENGTH_AT] = 4;
        assert_eq!(changes(&overlapping).unwrap().len(), 2);
    }

    #[test]
    fn a_name_opens_itself_before_its_other_case_and_that_before_its_long_one() {
        let opens = |listed: &[&str], name: &str| {
            let listed = listed.iter().map(|n| n.encode_utf16().collect()).collect();
            opened_by(listed, name).map(|units| String::from_utf16(&units).unwrap())
        };
        assert_eq!(opens(&["A", "a"], "a").as_deref(), Some("a"));
        assert_eq!(opens(&["Other", "Dir"], "dir").as_deref(), Some("Dir"));
        assert_eq!(opens(&["long name", "A~1"], "a~1").as_deref(), Some("A~1"));
        assert_eq!(
            opens(&["long name"], "LONGNA~1").as_deref(),
            Some("long name")
        );
        assert_eq!(opens(&["other"], "dir"), None);
        assert_eq!(opens(&[], "LONGNA~1"), None);
    }

    #[test]
    fn a_reparse_point_is_never_a_file_or_a_directory() {
        const SYMLINK: u32 = 0xa000_000c;
        const JUNCTION: u32 = 0xa000_0003;
        const WSL_SYMLINK: u32 = 0xa000_001d;
        const UNIX_SOCKET: u32 = 0x8000_0023;
        const CLOUD: u32 = 0x9000_001a;
        for directory in [0, ATTRIBUTE_DIRECTORY] {
            let attributes = ATTRIBUTE_REPARSE_POINT | directory;
            for tag in [SYMLINK, JUNCTION, WSL_SYMLINK] {
                assert_eq!(Kind::of(attributes, tag), Kind::Link);
            }
            for tag in [UNIX_SOCKET, CLOUD, 0] {
                assert_eq!(Kind::of(attributes, tag), Kind::Other);
            }
        }
        assert_eq!(Kind::of(ATTRIBUTE_DEVICE, 0), Kind::Other);
        assert_eq!(Kind::of(ATTRIBUTE_DIRECTORY, SYMLINK), Kind::Directory);
        assert_eq!(Kind::of(0x20, 0), Kind::File);
    }

    #[test]
    fn times_count_from_1970_with_nanoseconds_forward() {
        let epoch = TO_1970 * STEPS;
        assert_eq!(since_1970(epoch), (0, 0));
        assert_eq!(since_1970(epoch + 15_000_001), (1, 500_000_100));
        assert_eq!(since_1970(epoch - 1), (-1, 999_999_900));
        assert_eq!(since_1970(0), (-TO_1970, 0));
        assert_eq!(since_1970(i64::MIN).1, 522_419_200);
    }

    #[test]
    fn a_time_goes_back_to_the_steps_it_came_from() {
        for steps in [1, 9_999_999, TO_1970 * STEPS, i64::MAX] {
            let (secs, nanos) = since_1970(steps);
            assert_eq!(since_1601(secs, nanos), Some(steps));
        }
        // Below a step, and what the system takes for something else.
        assert_eq!(since_1601(0, 99), Some(TO_1970 * STEPS));
        for (secs, nanos) in [(-TO_1970, 99), (-TO_1970 - 1, 999_999_900), (i64::MIN, 0)] {
            assert_eq!(since_1601(secs, nanos), None, "{secs} {nanos}");
        }
        assert_eq!(since_1601(i64::MAX, 0), None);
        assert_eq!(since_1601(i64::MAX / STEPS, 0), None);
    }

    #[test]
    fn a_move_names_its_directory_and_what_it_may_replace() {
        let replacing = rename_to(0x1234, "é😀", 0x43).unwrap();
        assert_eq!(
            replacing[..RENAME_ROOT_AT],
            [0x43, 0, 0, 0, 0, 0, 0, 0][..RENAME_ROOT_AT]
        );
        let whole = rename_to(0x1234, "é😀", 0).unwrap();
        assert_eq!(whole[RENAME_ROOT_AT..], replacing[RENAME_ROOT_AT..]);
        assert_eq!(whole[..RENAME_ROOT_AT], [0; 8][..RENAME_ROOT_AT]);
        assert_eq!(
            whole[RENAME_ROOT_AT..RENAME_NAME_LENGTH_AT],
            0x1234_usize.to_le_bytes()
        );
        assert_eq!(u32_at(&whole, RENAME_NAME_LENGTH_AT), Some(6));
        let name: Vec<u16> = whole[RENAME_NAME_AT..]
            .as_chunks()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit))
            .collect();
        assert_eq!(String::from_utf16(&name).unwrap(), "é😀");
    }

    #[test]
    fn only_eight_and_three_with_a_number_is_a_short_name() {
        for name in ["PROGRA~1", "a~1.txt", "~1", "A~123456.B", "é~1"] {
            assert!(may_be_short(name), "{name}");
        }
        for name in [
            "PROGRAM~1",
            "a~1.text",
            "a~",
            "a~x",
            "a~1x",
            "~$a",
            "a1",
            "a.b~1",
            "a~1.b.c",
            "",
        ] {
            assert!(!may_be_short(name), "{name}");
        }
    }

    #[test]
    fn names_that_differ_in_case_are_the_same() {
        assert!(same_but_for_case("Aé~1", "aÉ~1"));
        assert!(!same_but_for_case("a~1", "a~10"));
        assert!(!same_but_for_case("ß", "SS"));
        assert!(!same_but_for_case("ß", "S"));
    }

    #[test]
    fn only_one_name_is_one_name() {
        for name in ["a", "a b", "...", ".licketysync", "é"] {
            assert!(is_one_name(name), "{name}");
        }
        for name in [
            "", ".", "..", "a\\b", "\\", "a/b", "f:s", "C:", "a\0", "*", "a?", "<", ">", "\"",
        ] {
            assert!(!is_one_name(name), "{name:?}");
        }
    }
}
