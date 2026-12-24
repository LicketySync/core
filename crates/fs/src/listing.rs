// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What is in a directory the person looks at while choosing where a folder
//! goes (`threat-model.md` TM-4; `local-api.md` §7.3). Not the resolver's: no
//! folder is there yet, the path comes from the person, and mounted disks are
//! places to choose too.
//!
//! Nothing here makes, changes or reads a file, and no link among the entries
//! is followed. Links before the last part of the path given are. Unix only,
//! as the resolver is.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use rustix::fs::{Access, AtFlags, Dir, DirEntry, FileType, Mode, OFlags};

use crate::name::HIDDEN_DIR;

/// How deep [`Listing::count_files`] looks. Each level holds a directory open,
/// by two descriptors.
const MAX_DEPTH: usize = 64;

/// Asks as the user files are opened as; Android always does.
#[cfg(not(target_os = "android"))]
const AS_OPENED: AtFlags = AtFlags::EACCESS;
#[cfg(target_os = "android")]
const AS_OPENED: AtFlags = AtFlags::empty();

/// A directory's entry that is a directory, or a link, which may lead to one.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Subdirectory {
    /// Its name.
    pub name: OsString,
    /// Whether it is a link.
    pub link: bool,
    /// Whether this user can look into it; not asked of a link.
    pub opens: bool,
}

/// What [`Listing::subdirectories`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subdirectories {
    /// In the order of their names.
    pub entries: Vec<Subdirectory>,
    /// Whether there was more to read.
    pub cut: bool,
}

/// What [`Listing::count_files`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Files {
    /// Files seen.
    pub count: u64,
    /// Whether there may be more: too many entries, too deep, or a directory
    /// that cannot be read or may be another disk's.
    pub more: bool,
}

fn open(at: BorrowedFd<'_>, path: impl rustix::path::Arg) -> io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(rustix::fs::openat(at, path, flags, Mode::empty())?)
}

/// What an entry is, asked of the disk where the directory does not say.
fn kind(dir: &OwnedFd, entry: &DirEntry) -> FileType {
    match entry.file_type() {
        FileType::Unknown => {
            let stat = rustix::fs::statat(dir, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW);
            stat.map_or(FileType::Unknown, |stat| {
                FileType::from_raw_mode(stat.st_mode)
            })
        }
        known => known,
    }
}

/// A directory's entries but itself and the one above.
fn entries(dir: &OwnedFd) -> io::Result<impl Iterator<Item = io::Result<DirEntry>> + use<>> {
    let all = Dir::read_from(dir)?;
    let own = |name: &[u8]| name == b"." || name == b"..";
    Ok(all
        .map(|entry| entry.map_err(io::Error::from))
        .filter(move |entry| !matches!(entry, Ok(entry) if own(entry.file_name().to_bytes()))))
}

/// A directory to list, held open, so that what is judged of it is what is
/// read.
#[derive(Debug)]
pub struct Listing(OwnedFd);

impl AsFd for Listing {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Listing {
    /// Opens a directory.
    ///
    /// # Errors
    /// When `path` cannot be read, is no directory, or is a link.
    pub fn open(path: &Path) -> io::Result<Self> {
        // Without a slash at its end, after which the system follows a link.
        let path: PathBuf = path.components().collect();
        open(rustix::fs::CWD, path).map(Self)
    }

    /// Its subdirectories and the links in it, of the first `most` entries it
    /// has.
    ///
    /// # Errors
    /// When it cannot be read.
    pub fn subdirectories(&self, most: usize) -> io::Result<Subdirectories> {
        let dir = &self.0;
        let mut found = Vec::new();
        let mut cut = false;
        for (number, entry) in entries(dir)?.enumerate() {
            if number == most {
                cut = true;
                break;
            }
            let entry = entry?;
            let link = match kind(dir, &entry) {
                FileType::Directory => false,
                FileType::Symlink => true,
                _ => continue,
            };
            let name = entry.file_name();
            let look = Access::READ_OK | Access::EXEC_OK;
            let opens = !link && rustix::fs::accessat(dir, name, look, AS_OPENED).is_ok();
            found.push(Subdirectory {
                name: OsString::from_vec(name.to_bytes().to_vec()),
                link,
                opens,
            });
        }
        found.sort_unstable();
        Ok(Subdirectories {
            entries: found,
            cut,
        })
    }

    /// Counts the files a folder here would start with, looking at no more than
    /// `most` entries. What has another device number beneath it is not looked
    /// into, but said to hold more: a folder leaves out a mounted disk, but not
    /// a Btrfs subvolume. As for the folder, nothing counts of what an earlier
    /// LicketySync left in its hidden directory, nor anything that is no regular
    /// file.
    ///
    /// # Errors
    /// When it cannot be read.
    pub fn count_files(&self, most: usize) -> io::Result<Files> {
        let root = self.0.try_clone()?;
        let device = rustix::fs::fstat(&root)?.st_dev;
        let mut files = Files {
            count: 0,
            more: false,
        };
        let mut left = most;
        let mut open_dirs = vec![(entries(&root)?, root)];
        while let Some((entries, dir)) = open_dirs.last_mut() {
            let Some(entry) = entries.next() else {
                open_dirs.pop();
                continue;
            };
            if left == 0 {
                files.more = true;
                break;
            }
            left -= 1;
            let Ok(entry) = entry else {
                files.more = true;
                open_dirs.pop();
                continue;
            };
            match kind(dir, &entry) {
                FileType::RegularFile => files.count += 1,
                FileType::Directory if entry.file_name().to_bytes() != HIDDEN_DIR.as_bytes() => {
                    let below = open(dir.as_fd(), entry.file_name());
                    match below.and_then(|below| Ok((rustix::fs::fstat(&below)?.st_dev, below))) {
                        // A disk mounted here, whose files do not count, or a
                        // Btrfs subvolume, whose files do.
                        Ok((its, _)) if its != device => files.more = true,
                        Ok((_, below)) if open_dirs.len() < MAX_DEPTH => {
                            match self::entries(&below) {
                                Ok(entries) => open_dirs.push((entries, below)),
                                Err(_) => files.more = true,
                            }
                        }
                        _ => files.more = true,
                    }
                }
                _ => {}
            }
        }
        Ok(files)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;
    use crate::resolver::scratch::Scratch;

    fn count_files(path: &Path, most: usize) -> io::Result<Files> {
        Listing::open(path)?.count_files(most)
    }

    fn subdirectories(path: &Path, most: usize) -> io::Result<Subdirectories> {
        Listing::open(path)?.subdirectories(most)
    }

    fn names(found: &Subdirectories) -> Vec<(&str, bool, bool)> {
        let entries = found.entries.iter();
        entries
            .map(|e| (e.name.to_str().unwrap(), e.link, e.opens))
            .collect()
    }

    #[test]
    fn a_listing_has_directories_and_links_and_follows_none() {
        let disk = Scratch::new();
        disk.dir("b/inside");
        disk.dir("a");
        disk.dir(".hidden");
        disk.file("file", b"x");
        disk.special("special");
        disk.link("link", &disk.outside());
        disk.link("nowhere", Path::new("/nowhere/at/all"));
        let found = subdirectories(&disk.root(), 100).unwrap();
        let ours: Vec<_> = names(&found)
            .into_iter()
            .filter(|(name, ..)| *name != HIDDEN_DIR)
            .collect();
        assert_eq!(
            ours,
            [
                (".hidden", false, true),
                ("a", false, true),
                ("b", false, true),
                ("link", true, false),
                ("nowhere", true, false),
            ]
        );
        assert!(!found.cut);
        // The last part of the path is no link either; those before it are
        // followed.
        assert!(subdirectories(&disk.at("link"), 100).is_err());
        assert!(count_files(&disk.at("link"), 100).is_err());
        assert!(subdirectories(&disk.at("link/"), 100).is_err());
        assert!(subdirectories(&disk.at("link/."), 100).is_err());
        disk.link("way", &disk.at("b"));
        let found = subdirectories(&disk.at("way/inside"), 100).unwrap();
        assert_eq!(found.entries, []);
        assert!(subdirectories(&disk.at("file"), 100).is_err());
        assert!(subdirectories(&disk.at("missing"), 100).is_err());
    }

    #[test]
    fn a_listing_stays_with_the_directory_it_opened() {
        let disk = Scratch::new();
        disk.dir("a/first");
        disk.dir("b/second");
        let listing = Listing::open(&disk.at("a")).unwrap();
        disk.rename("a", "moved");
        disk.rename("b", "a");
        let found = listing.subdirectories(100).unwrap();
        assert_eq!(names(&found), [("first", false, true)]);
    }

    #[test]
    fn a_listing_leaves_the_disk_as_it_was() {
        let disk = Scratch::new();
        disk.dir("a/b");
        subdirectories(&disk.at("a"), 100).unwrap();
        subdirectories(&disk.at("a/b"), 100).unwrap();
        count_files(&disk.at("a"), 100).unwrap();
        // No hidden directory, which the resolver makes in what it opens.
        for dir in ["a", "a/b"] {
            let hidden = disk.at(dir).join(HIDDEN_DIR);
            let look = rustix::fs::statat(rustix::fs::CWD, hidden, AtFlags::SYMLINK_NOFOLLOW);
            assert_eq!(look.unwrap_err(), rustix::io::Errno::NOENT);
        }
    }

    #[test]
    fn a_directory_that_cannot_be_read_says_so() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let disk = Scratch::new();
        disk.dir("a/closed");
        disk.file("a/closed/file", b"x");
        disk.chmod("a/closed", 0);
        let found = subdirectories(&disk.at("a"), 100).unwrap();
        assert_eq!(names(&found), [("closed", false, false)]);
        let files = count_files(&disk.at("a"), 100).unwrap();
        assert_eq!((files.count, files.more), (0, true));
        disk.chmod("a/closed", 0o700);
    }

    #[test]
    fn a_long_listing_is_cut_at_the_limit() {
        let disk = Scratch::new();
        for number in 0..5 {
            disk.dir(&format!("a/{number}"));
        }
        for (most, len, cut) in [(4, 4, true), (5, 5, false), (0, 0, true)] {
            let found = subdirectories(&disk.at("a"), most).unwrap();
            assert_eq!((found.entries.len(), found.cut), (len, cut), "{most}");
        }
        // Files count as entries read, though none is listed.
        disk.file("b", b"x");
        for number in 0..5 {
            disk.file(&format!("a/file{number}"), b"x");
        }
        let found = subdirectories(&disk.at("a"), 9).unwrap();
        assert!(found.cut);
    }

    #[test]
    fn files_are_counted_at_every_depth_but_not_what_a_folder_would_not_take() {
        let disk = Scratch::new();
        disk.dir("a/b/c");
        disk.dir("other");
        disk.file("other/not-this", b"x");
        for file in ["a/1", "a/b/2", "a/b/c/3", "a/b/c/.4"] {
            disk.file(file, b"x");
        }
        disk.link("a/link", &disk.at("other"));
        disk.link("a/b/file-link", &disk.at("other/not-this"));
        disk.special("a/b/special");
        disk.nested_folder("a");
        disk.file(&format!("a/{HIDDEN_DIR}/state"), b"x");
        let files = count_files(&disk.at("a"), 100).unwrap();
        assert_eq!((files.count, files.more), (4, false));
        let empty = count_files(&disk.at("a/b/c/.."), 0).unwrap();
        assert_eq!((empty.count, empty.more), (0, true));
    }

    #[test]
    fn a_count_ends_at_its_limits() {
        let disk = Scratch::new();
        disk.dir("few");
        for number in 0..5 {
            disk.file(&format!("few/{number}"), b"x");
        }
        for (most, count, more) in [(5, 5, false), (4, 4, true)] {
            let files = count_files(&disk.at("few"), most).unwrap();
            assert_eq!((files.count, files.more), (count, more), "{most}");
        }
        // The deepest directory that is looked into, and the one below it.
        for (depth, more) in [(MAX_DEPTH - 1, false), (MAX_DEPTH, true)] {
            let top = format!("deep{depth}");
            let path = format!("{top}{}", "/d".repeat(depth));
            disk.dir(&path);
            disk.file(&format!("{path}/file"), b"x");
            let files = count_files(&disk.at(&top), 1000).unwrap();
            assert_eq!((files.count, files.more), (u64::from(!more), more));
        }
    }

    #[test]
    fn an_empty_directory_has_no_files() {
        let disk = Scratch::new();
        disk.dir("a/b");
        let files = count_files(&disk.at("a"), 100).unwrap();
        assert_eq!((files.count, files.more), (0, false));
    }
}
