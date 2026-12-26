// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A walk of a folder's disk, and whether a file changed since the last one.
//!
//! [`scan`] lists every directory beneath a [`Root`], each reached through
//! the resolver ([`Root::top`], [`Root::dir`]) and every name examined by
//! [`Dir::stat`](crate::Dir::stat), so that nothing is followed through a
//! symbolic link, across a mount point or into another folder (TM-4). It
//! reads no content: what it finds is what a stat says ([`Entry`]: kind,
//! file ID, size, times, mode, links), and [`change`] decides from two of
//! those whether a file must be read again.
//!
//! What a scan finds is in [`Scan::found`]; what it saw and left alone is in
//! [`Scan::skipped`], each with the reason: the folder's ignore rules, a
//! symbolic link, a FIFO, socket or device, a mount point, another folder's
//! root, a name this device cannot store, two names the file system lists
//! that read as one, a name kept in a Unicode form the policy does not
//! reach it by, a name gone while the scan ran, or what could not be read. A path is gone from the
//! disk only when [`Scan::absent`] says so: never when it, or a directory
//! above it, was skipped, since a name left alone, or a listing cut short,
//! says nothing about what is not there.
//!
//! A scan is not a snapshot: each directory is listed, and each name
//! examined, at its own moment, while the person's programs go on writing. A
//! name listed and then gone before it is examined, or a directory gone
//! before it is listed, was renamed as often as removed, so it is skipped
//! ([`Skip::Vanished`]), not absent; the next scan says which. A name made
//! after its directory was listed is not seen, and a later look at a path
//! does not settle it: a file moved during the scan from a directory not
//! yet listed into one already listed reads as absent at both its old and
//! its new path, and a fresh [`Dir::stat`](crate::Dir::stat) of the old
//! path agrees. So one scan never decides a deletion: it needs two
//! consecutive scans that agree.
//!
//! [`scan_area`] does the same for one directory's names or one subtree.
//!
//! The root's own hidden directory is not listed. A scan holds one
//! directory open at a time: each is reached again from the root, so a deep
//! or wide tree costs no more descriptors than a shallow one.

use std::collections::{HashMap, HashSet};
use std::fmt;

use unicode_normalization::UnicodeNormalization;

use crate::name::{HIDDEN_DIR, IndexPath, Name, NameError, NamePolicy};
use crate::resolver::{Dir, Entry, Kind, ResolveError, Root};

/// The folder's ignore rules, as the scan asks them: whether `path`, of the
/// kind `kind`, is left alone. An ignored directory is not listed.
pub trait Ignore {
    /// Whether `path` is ignored.
    fn ignores(&self, path: &IndexPath, kind: Kind) -> bool;
}

impl<F: Fn(&IndexPath, Kind) -> bool> Ignore for F {
    fn ignores(&self, path: &IndexPath, kind: Kind) -> bool {
        self(path, kind)
    }
}

/// How far beneath its directory an [`Area`] reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Depth {
    /// The directory's own names only.
    Listing,
    /// Everything beneath it.
    Tree,
}

/// A part of a folder to scan.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Area {
    /// The directory (`None`: the root). It may be gone by now.
    pub dir: Option<IndexPath>,
    /// How far beneath it.
    pub depth: Depth,
}

impl Area {
    /// The whole folder.
    pub const WHOLE: Self = Self {
        dir: None,
        depth: Depth::Tree,
    };

    /// The names in `dir` (`None`: the root).
    #[must_use]
    pub const fn listing(dir: Option<IndexPath>) -> Self {
        Self {
            dir,
            depth: Depth::Listing,
        }
    }

    /// `dir` (`None`: the root) and everything beneath it.
    #[must_use]
    pub const fn tree(dir: Option<IndexPath>) -> Self {
        Self {
            dir,
            depth: Depth::Tree,
        }
    }
}

/// A file or directory a scan found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// Where it is.
    pub path: IndexPath,
    /// What a stat said of it.
    pub entry: Entry,
}

/// Why a scan left a name alone.
#[derive(Debug)]
#[non_exhaustive]
pub enum Skip {
    /// The folder's ignore rules leave it alone.
    Ignored,
    /// A symbolic link, which is never followed.
    Symlink,
    /// A FIFO, a socket or a device.
    Special,
    /// A mount point: another file system.
    OtherFileSystem,
    /// Another folder's root: it holds `.licketysync`.
    NestedFolder,
    /// The folder's own hidden directory under another name.
    HiddenDirectory,
    /// A name this device cannot store.
    Unstorable(NameError),
    /// Another name in the same directory reads as the same name (two
    /// Unicode forms on a file system that keeps both): neither is read.
    Collision,
    /// The name is listed in a form other than NFC, and the file system
    /// keeps that form apart (exFAT, SMB, NFS on macOS): it cannot be reached
    /// by its NFC name, so it is not read, and never read as deleted.
    OtherForm,
    /// Listed, then gone before it was examined or listed in turn: renamed or
    /// removed while the scan ran. Not known to be gone until the next scan.
    Vanished,
    /// The name, or the listing of the directory, could not be read: what
    /// is beneath it is not known.
    Unreadable(ResolveError),
}

impl Skip {
    /// The reason for a refusal of the resolver.
    fn of(e: ResolveError) -> Self {
        match e {
            ResolveError::Symlink => Self::Symlink,
            ResolveError::Special => Self::Special,
            ResolveError::OtherFileSystem => Self::OtherFileSystem,
            ResolveError::NestedFolder => Self::NestedFolder,
            ResolveError::HiddenDirectory => Self::HiddenDirectory,
            ResolveError::Unstorable(e) => Self::Unstorable(e),
            ResolveError::NotFound => Self::Vanished,
            e => Self::Unreadable(e),
        }
    }
}

impl Skip {
    /// Whether a directory may be here whose content the scan does not know,
    /// and which may become readable with no event to say so.
    #[must_use]
    pub const fn hides(&self) -> bool {
        match self {
            // A file now: its directory changed.
            Self::Unreadable(ResolveError::NotADirectory) => false,
            Self::OtherFileSystem | Self::NestedFolder | Self::Unreadable(_) => true,
            _ => false,
        }
    }
}

impl fmt::Display for Skip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ignored => f.write_str("ignored"),
            Self::Symlink => f.write_str("a symbolic link, which is never followed"),
            Self::Special => f.write_str("a FIFO, socket or device"),
            Self::OtherFileSystem => f.write_str("on another file system (a mount point)"),
            Self::NestedFolder => f.write_str("another folder"),
            Self::HiddenDirectory => f.write_str("the folder's hidden directory"),
            Self::Unstorable(e) => write!(f, "cannot be stored here: {e}"),
            Self::Collision => f.write_str("another name here reads as the same name"),
            Self::OtherForm => {
                f.write_str("kept in another Unicode form, which this device cannot reach it by")
            }
            Self::Vanished => f.write_str("renamed or removed while the folder was scanned"),
            Self::Unreadable(e) => write!(f, "could not be read: {e}"),
        }
    }
}

/// A name a scan left alone.
#[derive(Debug)]
pub struct Skipped {
    /// The directory it is in (`None`: the root), or for a listing that
    /// could not be read, the directory itself.
    pub dir: Option<IndexPath>,
    /// The name as the directory listed it, raw; empty for a listing that
    /// could not be read, and for the directory of the area scanned.
    pub raw: Vec<u8>,
    /// Its path, when its name is one an index path can hold; for a name
    /// refused only for not being in NFC, the path of its NFC form, which
    /// the index may hold for this very file.
    pub path: Option<IndexPath>,
    /// Why.
    pub why: Skip,
    /// What a stat said of it, where its name kept it from being read
    /// ([`Skip::Unstorable`], [`Skip::Collision`], [`Skip::OtherForm`]). On
    /// Windows always an error.
    pub entry: Option<Result<Entry, ResolveError>>,
}

/// What a scan found.
#[derive(Debug, Default)]
pub struct Scan {
    found: Vec<Found>,
    skipped: Vec<Skipped>,
    /// Every path found.
    seen: HashSet<String>,
    /// Every path skipped, and every directory whose listing was cut short:
    /// nothing at or beneath one is known to be absent.
    unknown: HashSet<String>,
    /// The root's own listing was cut short: nothing is known to be absent.
    root_unknown: bool,
    /// What every path in the area scanned starts with; `None`: the whole
    /// folder was.
    within: Option<String>,
}

impl Scan {
    /// The files and directories found, each directory before what it
    /// holds.
    #[must_use]
    pub fn found(&self) -> &[Found] {
        &self.found
    }

    /// The names left alone, and the listings cut short.
    #[must_use]
    pub fn skipped(&self) -> &[Skipped] {
        &self.skipped
    }

    /// What was found and what was left alone.
    #[cfg(unix)]
    pub(crate) fn into_parts(self) -> (Vec<Found>, Vec<Skipped>) {
        (self.found, self.skipped)
    }

    /// Whether `path` is known to be gone from the disk: it was not found,
    /// and neither it nor a directory above it was skipped, listed only in
    /// part, or outside the area scanned.
    #[must_use]
    pub fn absent(&self, path: &IndexPath) -> bool {
        self.lacks(path.as_str())
    }

    /// [`Scan::absent`] for the path `text`.
    pub(crate) fn lacks(&self, text: &str) -> bool {
        if self.root_unknown || self.seen.contains(text) {
            return false;
        }
        if self
            .within
            .as_ref()
            .is_some_and(|dir| !text.starts_with(dir.as_str()))
        {
            return false;
        }
        let mut ancestors = text
            .match_indices('/')
            .map(|(at, _)| text.get(..at).unwrap_or(text))
            .chain(std::iter::once(text));
        !ancestors.any(|p| self.unknown.contains(p))
    }

    /// Whether the path `text` was found.
    #[cfg(unix)]
    pub(crate) fn has_found(&self, text: &str) -> bool {
        self.seen.contains(text)
    }

    fn find(&mut self, path: IndexPath, entry: Entry) {
        self.seen.insert(path.as_str().to_owned());
        self.found.push(Found { path, entry });
    }

    pub(crate) fn skip(
        &mut self,
        dir: Option<&IndexPath>,
        raw: Vec<u8>,
        path: Option<IndexPath>,
        why: Skip,
    ) {
        // A name no index path can hold, in any Unicode form, hides no path.
        if let Some(p) = &path {
            self.unknown.insert(p.as_str().to_owned());
        }
        self.skipped.push(Skipped {
            dir: dir.cloned(),
            raw,
            path,
            why,
            entry: None,
        });
    }

    /// The listing of `dir` (`None`: the root) was cut short by `e`.
    fn unread(&mut self, dir: Option<&IndexPath>, e: ResolveError) {
        match dir {
            Some(d) => {
                self.unknown.insert(d.as_str().to_owned());
            }
            None => self.root_unknown = true,
        }
        self.skipped.push(Skipped {
            dir: dir.cloned(),
            raw: Vec::new(),
            path: dir.cloned(),
            why: Skip::Unreadable(e),
            entry: None,
        });
    }

    /// [`Scan::skip`] of a name in `dir`, at `at`, for the name alone.
    fn skip_name(
        &mut self,
        (dir, at): (&Dir, Option<&IndexPath>),
        raw: Vec<u8>,
        path: Option<IndexPath>,
        why: Skip,
    ) {
        let entry = dir.stat_raw(&raw);
        self.skip(at, raw, path, why);
        if let Some(skipped) = self.skipped.last_mut() {
            skipped.entry = Some(entry);
        }
    }
}

/// Walks the folder beneath `root`, leaving alone what `ignore` ignores.
///
/// # Errors
/// [`ResolveError::RootChanged`] when the root's hidden directory was
/// removed or replaced before the walk ended (it is checked as each
/// directory is opened, and once more at the end): the folder must be opened
/// again; or the system's refusal of that last check, since without it the
/// scan's findings cannot be trusted. Every other refusal is a [`Skipped`]
/// in the result.
pub fn scan(root: &Root, ignore: &dyn Ignore) -> Result<Scan, ResolveError> {
    scan_area(root, &Area::WHOLE, ignore)
}

/// As [`scan`], for one `area` of the folder: [`Scan::found`] holds what is
/// in it, never its directory itself, and [`Scan::absent`] says nothing of
/// what is outside it. An area whose directory cannot be opened, or is
/// ignored, is one [`Skipped`].
///
/// # Errors
/// As [`scan`].
pub fn scan_area(root: &Root, area: &Area, ignore: &dyn Ignore) -> Result<Scan, ResolveError> {
    let mut scan = Scan {
        within: area.dir.as_ref().map(|d| format!("{}/", d.as_str())),
        ..Scan::default()
    };
    let opened = match &area.dir {
        None => root.top(),
        Some(dir) => {
            let ignored = above(dir).any(|d| ignore.ignores(&d, Kind::Directory));
            if ignored {
                scan.skip(
                    parent_of(dir).as_ref(),
                    Vec::new(),
                    Some(dir.clone()),
                    Skip::Ignored,
                );
                return Ok(scan);
            }
            root.dir(dir)
        }
    };
    let top = match (opened, &area.dir) {
        (Ok(top), _) => top,
        (Err(ResolveError::RootChanged), _) => return Err(ResolveError::RootChanged),
        (Err(e), None) => {
            scan.unread(None, e);
            return Ok(scan);
        }
        (Err(e), Some(dir)) => {
            let parent = parent_of(dir);
            scan.skip(parent.as_ref(), Vec::new(), Some(dir.clone()), Skip::of(e));
            return Ok(scan);
        }
    };
    // Directories found and not yet listed, each with its raw name.
    let mut pending = list(&mut scan, &top, area.dir.as_ref(), root.policy(), ignore);
    drop(top);
    while let Some((path, raw)) = pending.pop() {
        let opened = root.dir(&path).and_then(|dir| {
            // What the directory held is, not what its name led to when it
            // was listed: another directory may have taken the name since.
            let entry = dir.entry()?;
            Ok((dir, entry))
        });
        let (dir, entry) = match opened {
            Ok(opened) => opened,
            Err(ResolveError::RootChanged) => return Err(ResolveError::RootChanged),
            Err(e) => {
                let parent = parent_of(&path);
                scan.skip(parent.as_ref(), raw, Some(path), Skip::of(e));
                continue;
            }
        };
        scan.find(path.clone(), entry);
        match area.depth {
            Depth::Tree => {
                pending.extend(list(&mut scan, &dir, Some(&path), root.policy(), ignore));
            }
            // What it holds was not looked at.
            Depth::Listing => {
                scan.unknown.insert(path.as_str().to_owned());
            }
        }
    }
    // The last listings were made after the last check.
    root.top()?;
    Ok(scan)
}

/// `path` and each directory above it, but the root.
pub(crate) fn above(path: &IndexPath) -> impl Iterator<Item = IndexPath> {
    std::iter::successors(Some(path.clone()), parent_of)
}

/// For a disk name refused only for not being in NFC (on Linux, where its
/// NFC form names another file), the path of that form in the directory at
/// `at` (`None`: the root): the index may hold this very file there, renamed
/// to the decomposed form, so that path must not read as absent.
fn nfc_alias(policy: NamePolicy, at: Option<&IndexPath>, raw: &[u8]) -> Option<IndexPath> {
    let text: String = std::str::from_utf8(raw).ok()?.nfc().collect();
    let name = policy.name(&text).ok()?;
    match at {
        Some(at) => at.join(&name).ok(),
        None => policy.index_path(name.as_str()).ok(),
    }
}

/// The directory that holds `path`, `None` for the root.
pub(crate) fn parent_of(path: &IndexPath) -> Option<IndexPath> {
    let (parent, _) = path.as_str().rsplit_once('/')?;
    path.policy().index_path(parent).ok()
}

/// Lists `dir` (at `at`, `None` for the root): finds its files, returns its
/// directories with their raw names, and skips the rest.
fn list(
    scan: &mut Scan,
    dir: &Dir,
    at: Option<&IndexPath>,
    policy: NamePolicy,
    ignore: &dyn Ignore,
) -> Vec<(IndexPath, Vec<u8>)> {
    let mut raws = Vec::new();
    match dir.entries() {
        Ok(entries) => {
            for raw in entries {
                match raw {
                    Ok(raw) => raws.push(raw),
                    Err(e) => {
                        scan.unread(at, e);
                        break;
                    }
                }
            }
        }
        Err(e) => scan.unread(at, e),
    }
    let mut dirs = Vec::new();
    for (raw, read) in names(policy, at.is_none(), raws) {
        let named = read.and_then(|(name, collides)| {
            let path = match at {
                Some(at) => at.join(&name)?,
                None => policy.index_path(name.as_str())?,
            };
            Ok((name, path, collides))
        });
        let (name, path, collides) = match named {
            Ok(named) => named,
            Err(e) => {
                let alias = match e {
                    NameError::NotNfc => nfc_alias(policy, at, &raw),
                    _ => None,
                };
                scan.skip_name((dir, at), raw, alias, Skip::Unstorable(e));
                continue;
            }
        };
        if collides {
            scan.skip_name((dir, at), raw, Some(path), Skip::Collision);
            continue;
        }
        let entry = match dir.stat(&name) {
            Ok(Some(entry)) => entry,
            // The policy read the listed name in NFC, and the file system
            // keeps the two forms apart.
            Ok(None) if raw != name.as_str().as_bytes() => {
                scan.skip_name((dir, at), raw, Some(path), Skip::OtherForm);
                continue;
            }
            Ok(None) => {
                scan.skip(at, raw, Some(path), Skip::Vanished);
                continue;
            }
            Err(e) => {
                scan.skip(at, raw, Some(path), Skip::of(e));
                continue;
            }
        };
        if ignore.ignores(&path, entry.kind) {
            scan.skip(at, raw, Some(path), Skip::Ignored);
        } else if entry.kind == Kind::Directory {
            dirs.push((path, raw));
        } else {
            scan.find(path, entry);
        }
    }
    dirs
}

/// A raw name as a policy reads it: the name, and whether another name in
/// the same listing reads as the same one; or why it cannot be stored.
type Read = Result<(Name, bool), NameError>;

/// The raw names of one listing, each as `policy` reads it, in the order
/// listed, and whether another name in the listing reads as the same one;
/// at the root (`top`), without the hidden directory. On a file system that
/// keeps two Unicode forms of one name apart, macOS's policy reads both as
/// one name, and neither may stand for the other.
fn names(policy: NamePolicy, top: bool, raws: Vec<Vec<u8>>) -> Vec<(Vec<u8>, Read)> {
    let read: Vec<(Vec<u8>, Result<Name, NameError>)> = raws
        .into_iter()
        .filter(|raw| !(top && raw.as_slice() == HIDDEN_DIR.as_bytes()))
        .map(|raw| {
            let name = policy.from_disk(&raw);
            (raw, name)
        })
        .collect();
    let mut count: HashMap<String, usize> = HashMap::new();
    for name in read.iter().filter_map(|(_, name)| name.as_ref().ok()) {
        *count.entry(name.as_str().to_owned()).or_default() += 1;
    }
    read.into_iter()
        .map(|(raw, name)| {
            let listed = name.map(|name| {
                let collides = count.get(name.as_str()).is_some_and(|&n| n > 1);
                (name, collides)
            });
            (raw, listed)
        })
        .collect()
}

/// How a file or directory differs from what a stat said of it before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Nothing a scan reads differs.
    Unchanged,
    /// Only what says nothing of its content or mode differs (its change
    /// time, its links; for a directory, also its size and modification
    /// time, which change with what it holds): the stat is kept, nothing is
    /// read.
    StatOnly,
    /// It must be read again: its kind, file ID or mode differs, or, for a
    /// file, its size or modification time.
    Changed,
}

/// How `now` differs from `before`, both stats of one path.
#[must_use]
pub fn change(before: &Entry, now: &Entry) -> Change {
    let content = match now.kind {
        Kind::File => before.size != now.size || before.mtime != now.mtime,
        Kind::Directory => false,
    };
    if before.kind != now.kind || before.id != now.id || before.mode != now.mode || content {
        Change::Changed
    } else if before == now {
        Change::Unchanged
    } else {
        Change::StatOnly
    }
}

// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
mod tests;
