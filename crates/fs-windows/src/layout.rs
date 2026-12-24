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
        let length = usize::try_from(u32_at(rest, NAME_LENGTH_AT)?).ok()?;
        let name = rest.get(NAME_AT..NAME_AT.checked_add(length)?)?;
        let (units, []) = name.as_chunks() else {
            return None;
        };
        names.push(units.iter().map(|unit| u16::from_le_bytes(*unit)).collect());
        if next == 0 {
            return Some(names);
        }
        rest = rest.get(next..)?;
    }
}

pub(crate) fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let field = bytes.get(at..at.checked_add(4)?)?;
    field.try_into().ok().map(u32::from_le_bytes)
}

/// Whether `name` is one name, which the system cannot take for a path, for
/// the directory itself or for a stream of a file: not empty, `.` or `..`,
/// and without a separator, a colon or a NUL.
#[must_use]
pub fn is_one_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.contains(['\\', '/', ':', '\0'])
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
    fn only_one_name_is_one_name() {
        for name in ["a", "a b", "...", ".licketysync", "é"] {
            assert!(is_one_name(name), "{name}");
        }
        for name in ["", ".", "..", "a\\b", "\\", "a/b", "f:s", "C:", "a\0"] {
            assert!(!is_one_name(name), "{name:?}");
        }
    }
}
