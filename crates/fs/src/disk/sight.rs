// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What is at a path, as the engine is told it, and the stamps that name it.

use std::hash::{DefaultHasher, Hash, Hasher};

use licketysync_engine::disk::{self, FILE_ID_LEN, Found, Refusal, STAMP_LEN, Seen, Stamp};
use licketysync_protocol::record;
use unicode_normalization::UnicodeNormalization;

use crate::name::{IndexPath, Name};
use crate::resolver::{Create, Dir, Entry, Kind, ResolveError, Root, Time, without_group};
use crate::scan::above;

/// What a look at a path found.
#[derive(Debug)]
pub(super) enum Sight {
    /// Nothing, for certain.
    Absent,
    Here(Box<Here>),
    /// Something no record can hold.
    Foreign,
    /// It cannot be told, and a change there is refused for this.
    Unseen(Refusal),
}

/// A file or a directory found.
#[derive(Debug)]
pub(super) struct Here {
    /// The directory it is in, and its name there.
    pub(super) dir: Dir,
    pub(super) name: Name,
    pub(super) entry: Entry,
    /// It may have an access control list, so its group bits are a mask.
    listed: bool,
    /// What is made in its directory gets the group it has.
    grouped: bool,
}

impl Here {
    pub(super) fn found(&self) -> Found {
        let mode = self.entry.permissions().map(|mode| {
            // No group bits rather than more than the group has (TM-35), and none
            // that a copy would give another group.
            let mode = if self.listed { mode & !0o070 } else { mode };
            let mode = if self.grouped {
                mode
            } else {
                without_group(mode)
            };
            mode & 0o777
        });
        Found {
            mode,
            ..listed(&self.entry)
        }
    }
}

/// What a scan alone tells of `entry`: all but the mode, since it sees neither
/// access lists nor groups.
pub(super) fn listed(entry: &Entry) -> Found {
    let (kind, size) = match entry.kind {
        Kind::File => (record::Kind::File, entry.size),
        Kind::Directory => (record::Kind::Directory, 0),
    };
    Found {
        kind,
        size,
        mtime_ns: nanos(entry.mtime),
        mode: None,
        stamp: stamp(entry),
        id: id(entry),
    }
}

impl Sight {
    pub(super) fn seen(&self) -> Seen {
        match self {
            Self::Absent => Seen::Absent,
            Self::Here(here) => Seen::Here(here.found()),
            Self::Foreign => Seen::Foreign,
            Self::Unseen(_) => Seen::Unseen,
        }
    }
}

/// `time` in nanoseconds since 1970, or the nearest there is.
pub(super) fn nanos(time: Time) -> i64 {
    time.secs
        .saturating_mul(1_000_000_000)
        .saturating_add(time.nanos.into())
}

/// The inverse of [`nanos`].
pub(super) fn time(nanos: i64) -> Time {
    Time {
        secs: nanos.div_euclid(1_000_000_000),
        nanos: u32::try_from(nanos.rem_euclid(1_000_000_000)).unwrap_or(0),
    }
}

/// The parts of a stamp or an ID, one after the other, and zeros.
fn opaque<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut out = [0; N];
    let bytes = parts.iter().copied().flatten();
    out.iter_mut().zip(bytes).for_each(|(to, from)| *to = *from);
    out
}

/// Says in a stamp that it is a file's: nanoseconds need 30 bits.
const FILE: u32 = 1 << 31;

/// The state of what `entry` describes: a file's inode, size and times; a
/// directory's inode and when it was made, which stay as what is in it changes.
/// No device number, which can differ after a reboot.
pub(super) fn stamp(entry: &Entry) -> Stamp {
    let ino = entry.id.ino.to_be_bytes();
    let (size, first, second) = match entry.kind {
        Kind::File => (entry.size, entry.mtime, entry.ctime),
        Kind::Directory => {
            let none = Time { secs: 0, nanos: 0 };
            (0, entry.born.unwrap_or(none), none)
        }
    };
    let kind = if entry.kind == Kind::File { FILE } else { 0 };
    Stamp(opaque::<STAMP_LEN>(&[
        &ino,
        &size.to_be_bytes(),
        &first.secs.to_be_bytes(),
        &(first.nanos | kind).to_be_bytes(),
        &second.secs.to_be_bytes(),
        &second.nanos.to_be_bytes(),
    ]))
}

/// Whether a stamp is a file's.
pub(super) fn is_file(stamp: &Stamp) -> bool {
    // The first of the four bytes with [`FILE`], behind inode, size and seconds.
    const AT: usize = 16 + 8 + 8;
    stamp.0.get(AT).is_some_and(|byte| byte & 0x80 != 0)
}

/// Whether two stamps are of one file with the same content, as far as its
/// size and times tell: all but the change time, which a move changes.
pub(super) fn is_moved(a: &Stamp, b: &Stamp) -> bool {
    // Inode, size, and the time of the content.
    const CONTENT: usize = 16 + 8 + 8 + 4;
    a.0.iter().take(CONTENT).eq(b.0.iter().take(CONTENT))
}

/// Which file `entry` describes, where the file system says when it was made:
/// an inode alone goes to another file soon after.
pub(super) fn id(entry: &Entry) -> Option<disk::FileId> {
    let ino = u64::try_from(entry.id.ino).ok()?;
    let born = nanos(entry.born?);
    let parts: [&[u8]; 2] = [&ino.to_be_bytes(), &born.to_be_bytes()];
    Some(disk::FileId(opaque::<FILE_ID_LEN>(&parts)))
}

/// Looks at `path`.
///
/// # Errors
/// What says nothing of the path and may pass; [`ResolveError::RootChanged`]
/// when the folder is gone.
pub(super) fn sight(root: &Root, path: &IndexPath) -> Result<Sight, ResolveError> {
    let mut alias = false;
    let parent = root.walk(path, Create::No, |above, name, there, _| {
        let name = root.policy().name(name).map_err(ResolveError::Unstorable)?;
        alias = is_alias(above, &name, &there.entry()?)?;
        // Any refusal ends the walk; the flag says which this is.
        if alias {
            Err(ResolveError::NotFound)
        } else {
            Ok(())
        }
    });
    if alias {
        return Ok(Sight::Unseen(Refusal::Occupied));
    }
    let (dir, name) = match parent {
        Ok(parent) => parent,
        // Nothing is beneath a file either.
        Err(ResolveError::NotFound | ResolveError::NotADirectory) => return absent(root, path),
        Err(e) => return hidden(e),
    };
    let (entry, listed, grouped) = match dir.look(&name) {
        Ok(Some((entry, group))) => (entry, group.is_listed(), dir.gives(&group)?),
        Ok(None) => return absent(root, path),
        Err(e) if is_foreign(&e) => return Ok(Sight::Foreign),
        Err(e) => return hidden(e),
    };
    if is_alias(&dir, &name, &entry)? {
        return Ok(Sight::Unseen(Refusal::Occupied));
    }
    if entry.kind == Kind::File {
        return Ok(Sight::Here(Box::new(Here {
            dir,
            name,
            entry,
            listed,
            grouped,
        })));
    }
    // Only a look into it tells another folder's root.
    let there = root.dir(path).and_then(|there| {
        let entry = there.entry()?;
        Ok((entry, there.is_listed()))
    });
    match there {
        Ok((entry, listed)) => Ok(Sight::Here(Box::new(Here {
            dir,
            name,
            entry,
            listed,
            grouped,
        }))),
        Err(ResolveError::NotFound) => absent(root, path),
        Err(e) if is_foreign(&e) => Ok(Sight::Foreign),
        // Another program put a file there at once: the next look says it.
        Err(ResolveError::NotADirectory) => Err(ResolveError::Changed),
        Err(e) => hidden(e),
    }
}

/// Nothing has the name `path`: it is absent, unless its file, or a directory
/// on the way, is there in another Unicode form, which this device cannot reach
/// by the name (as `Scan::absent` has it).
fn absent(root: &Root, path: &IndexPath) -> Result<Sight, ResolveError> {
    for at in above(path).filter(|at| !at.file_name().as_str().is_ascii()) {
        let name = at.file_name();
        let dir = match root.parent(&at, Create::No) {
            Ok((dir, _)) => dir,
            Err(ResolveError::NotFound | ResolveError::NotADirectory) => continue,
            Err(e) => return hidden(e),
        };
        match dir.stat(&name) {
            Ok(None) => {}
            Ok(Some(_)) => continue,
            Err(e) => return hidden(e),
        }
        for raw in dir.entries()? {
            let raw = raw?;
            let text = std::str::from_utf8(&raw).unwrap_or_default();
            if text != name.as_str() && text.nfc().eq(name.as_str().chars()) {
                return Ok(Sight::Unseen(Refusal::Name));
            }
        }
    }
    Ok(Sight::Absent)
}

/// Whether a refusal says that what is there is nothing a record can hold.
pub(super) const fn is_foreign(e: &ResolveError) -> bool {
    matches!(
        e,
        ResolveError::Symlink
            | ResolveError::Special
            | ResolveError::OtherFileSystem
            | ResolveError::NestedFolder
            | ResolveError::HiddenDirectory
    )
}

/// A path that something hides, by the refusal it met on the way; or that
/// refusal, if it says nothing of the path.
pub(super) fn hidden(e: ResolveError) -> Result<Sight, ResolveError> {
    Ok(Sight::Unseen(match e {
        ResolveError::Unstorable(_) => Refusal::Name,
        ResolveError::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Refusal::Denied,
        e if is_foreign(&e) => Refusal::Occupied,
        e => return Err(e),
    }))
}

/// What says whether a refusal of `path` may have ended, as a number that
/// changes with it: what is there, the directory on the way that is the last
/// to be reached, and which directories lead there with which modes.
pub(super) fn evidence(root: &Root, path: &IndexPath) -> u64 {
    let mut seen = DefaultHasher::new();
    let mut last = root.top().and_then(|top| top.entry()).ok();
    let parent = root.walk(path, Create::No, |_, _, there, _| {
        // What happens in a directory further up says nothing.
        let above = last.map(|entry| (entry.id, entry.mode));
        above.hash(&mut seen);
        last = there.entry().ok();
        Ok(())
    });
    last.hash(&mut seen);
    let there = parent.and_then(|(dir, name)| dir.stat(&name));
    there.ok().flatten().hash(&mut seen);
    seen.finish()
}

/// Whether `name` reaches `entry` in `dir`, though the directory lists it
/// under another name. Only a directory that may take two spellings for one
/// name is listed, so one that does not costs a few more looks.
pub(super) fn is_alias(dir: &Dir, name: &Name, entry: &Entry) -> Result<bool, ResolveError> {
    #[cfg(test)]
    if crate::resolver::fault::is_alias(name.as_str()) {
        return Ok(true);
    }
    if !may_be_alias(name.as_str(), |spelling| dir.leads_to(spelling, entry)) {
        return Ok(false);
    }
    for raw in dir.entries()? {
        let raw = raw?;
        if name.policy().from_disk(&raw).is_ok_and(|n| n == *name) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether the directory that has something at `name` may take two spellings
/// for one name: unless it is known of each of its [`spellings`] that it leads
/// elsewhere.
fn may_be_alias(name: &str, leads: impl Fn(&str) -> Option<bool>) -> bool {
    let known = spellings(name);
    known.is_none_or(|all| all.iter().any(|spelling| leads(spelling) != Some(false)))
}

/// Other spellings of `name`, one of which reaches the same file on every
/// file system known to take two spellings of any name for one. `None` if
/// they would not show that.
fn spellings(name: &str) -> Option<Vec<String>> {
    let with = |at: usize, new: char| {
        let (before, rest) = name.split_at_checked(at)?;
        let after = rest.get(rest.chars().next()?.len_utf8()..)?;
        Some(format!("{before}{new}{after}"))
    };
    let first = |is: fn(&char) -> bool| name.char_indices().find(|(_, c)| is(c));
    // FAT ignores dots at the end, and gives files short names with a `~`,
    // whatever it makes of case.
    if name.ends_with('.') || name.contains('~') {
        return None;
    }
    // The full-width form: ZFS can take that for the same (`normalization`).
    let (at, c) = first(char::is_ascii_alphanumeric)?;
    let mut all = vec![with(at, char::from_u32(u32::from(c) + 0xfee0)?)?];
    if let Some((at, c)) = first(char::is_ascii_alphabetic) {
        // What ignores case does so for these letters.
        let other = if c.is_ascii_uppercase() {
            c.to_ascii_lowercase()
        } else {
            c.to_ascii_uppercase()
        };
        all.push(with(at, other)?);
    } else if name.chars().any(is_several) {
        return None;
    } else {
        // A joiner: ext4, F2FS and tmpfs, where they fold, and HFS+ ignore it.
        all.push(format!("{name}\u{200d}"));
        // What folds these letters need not ignore any.
        let other = name
            .char_indices()
            .find_map(|(at, c)| Some((at, other_case(c)?)));
        if let Some((at, other)) = other {
            all.push(with(at, other)?);
        }
        all.push(format!("{name}."));
    }
    // What takes the decomposed form for the same may leave case alone.
    let decomposed: String = name.nfd().collect();
    if decomposed != name {
        all.push(decomposed);
    }
    // These three are the decomposed form of another.
    let single = [('K', '\u{212a}'), (';', '\u{37e}'), ('`', '\u{1fef}')];
    for (plain, composed) in single {
        if let Some(at) = name.find(plain) {
            all.push(with(at, composed)?);
        }
    }
    Some(all)
}

/// Whether `c` is several letters in another case, as `ß` is: what takes it for
/// those need not ignore any character.
fn is_several(c: char) -> bool {
    c.to_uppercase().count() > 1 || c.to_lowercase().count() > 1
}

/// `c` in the other case, if that is one letter.
fn other_case(c: char) -> Option<char> {
    let single = |mut to: Box<dyn Iterator<Item = char>>| to.next().filter(|_| to.next().is_none());
    let up = single(Box::new(c.to_uppercase()));
    let low = single(Box::new(c.to_lowercase()));
    up.into_iter().chain(low).find(|other| *other != c)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;
    use crate::resolver::scratch;

    /// What a file system compares names by.
    type Fold = fn(&str) -> String;

    /// ext4, F2FS and tmpfs, in a directory with `+F`.
    fn unicode(name: &str) -> String {
        let folded = name.to_lowercase().replace(['\u{ad}', '\u{200d}'], "");
        folded.replace('\u{df}', "ss").nfd().collect()
    }

    /// FAT and exFAT, with FAT's short names of the one file there.
    fn fat(name: &str) -> String {
        let name = name.trim_end_matches('.').to_lowercase();
        if name == "202412~1" {
            return "20241224-101500".into();
        }
        name
    }

    /// APFS, and a server that ignores case.
    fn caseless(name: &str) -> String {
        name.to_lowercase().replace('\u{df}', "ss").nfd().collect()
    }

    /// HFS+.
    fn hfs(name: &str) -> String {
        caseless(&name.replace('\u{200d}', ""))
    }

    /// FAT that tells cases apart (`check=s`).
    fn strict_fat(name: &str) -> String {
        name.trim_end_matches('.').into()
    }

    #[test]
    fn no_alias_goes_unnoticed() {
        let canonical: Fold = |name| name.nfd().collect();
        let compatible: Fold = |name| name.nfkd().collect();
        for (folds, there, asked) in [
            (unicode as Fold, "a", "A"),
            (unicode, "ss", "\u{df}"),
            (unicode, "1ss", "1\u{df}"),
            (unicode, "12", "12\u{ad}"),
            (unicode, "12\u{ad}", "12"),
            (unicode, "-", "-\u{ad}"),
            (unicode, "\u{c9}1", "\u{e9}1"),
            (fat, "12", "12."),
            (fat, "Ab", "aB."),
            (
                caseless,
                "\u{424}\u{43e}\u{442}\u{43e} 2024",
                "\u{444}\u{43e}\u{442}\u{43e} 2024",
            ),
            (caseless, "1ss", "1\u{df}"),
            (hfs, "12", "12\u{200d}"),
            (hfs, "12\u{200d}", "12"),
            (strict_fat, "a", "a."),
            (fat, "20241224-101500", "202412~1"),
            (canonical, "e\u{301}a", "\u{e9}a"),
            (canonical, "e\u{301}", "\u{e9}"),
            (canonical, "1\u{212a}", "1K"),
            (canonical, "1\u{37e}", "1;"),
            (canonical, "1\u{1fef}", "1`"),
            (compatible, "fix", "\u{fb01}x"),
            (compatible, "\u{ff11}", "1"),
        ] {
            assert_eq!(folds(there), folds(asked), "no alias: {asked}");
            let leads = |spelling: &str| Some(folds(spelling) == folds(there));
            assert!(may_be_alias(asked, leads), "{there} for {asked}");
        }
    }

    /// `A` stands for what the system finds when asked for `a`.
    #[test]
    fn a_name_the_directory_does_not_list_is_an_alias() {
        let scratch = scratch::Scratch::new();
        let root = scratch::open(&scratch.root(), crate::name::NamePolicy::native()).unwrap();
        scratch.file("A", b"x");
        let dir = root.top().unwrap();
        let name = |name: &str| root.policy().name(name).unwrap();
        let entry = dir.stat(&name("A")).unwrap().unwrap();
        assert!(is_alias(&dir, &name("a"), &entry).unwrap());
        assert!(!is_alias(&dir, &name("A"), &entry).unwrap());
    }

    #[test]
    fn a_directory_that_tells_names_apart_is_not_listed() {
        for name in ["a", "Ab.txt", "2024-12-24", "\u{e9}1", "\u{5199}1", "K;`"] {
            assert!(!may_be_alias(name, |spelling| Some(spelling == name)));
            // Unless it does not say.
            assert!(may_be_alias(name, |_| None));
        }
    }

    #[test]
    fn times_survive_the_way_to_the_engine_and_back() {
        for (secs, nanos_of) in [(0, 0), (1_700_000_000, 999_999_999), (-1, 1), (-5, 0)] {
            let at = Time {
                secs,
                nanos: nanos_of,
            };
            assert_eq!(time(nanos(at)), at);
        }
        let far = Time {
            secs: i64::MAX,
            nanos: 5,
        };
        assert_eq!(nanos(far), i64::MAX);
    }

    #[test]
    fn a_stamp_tells_each_part_of_a_state() {
        let at = Time { secs: 5, nanos: 6 };
        let file = Entry {
            kind: Kind::File,
            size: 3,
            mtime: at,
            ctime: at,
            born: Some(at),
            mode: 0o644,
            nlink: 1,
            id: crate::resolver::FileId { dev: 1, ino: 2 },
        };
        let later = Time { secs: 5, nanos: 7 };
        let other = crate::resolver::FileId { dev: 1, ino: 3 };
        for changed in [
            Entry { size: 4, ..file },
            Entry {
                mtime: later,
                ..file
            },
            Entry {
                ctime: later,
                ..file
            },
            Entry { id: other, ..file },
            Entry {
                kind: Kind::Directory,
                ..file
            },
        ] {
            assert_ne!(stamp(&changed), stamp(&file), "{changed:?}");
            let moved = changed.ctime != file.ctime;
            assert_eq!(is_moved(&stamp(&changed), &stamp(&file)), moved);
        }
        // A reboot can give the disk another number.
        let moved = crate::resolver::FileId { dev: 9, ino: 2 };
        assert_eq!(stamp(&Entry { id: moved, ..file }), stamp(&file));

        let dir = Entry {
            kind: Kind::Directory,
            ..file
        };
        let filled = Entry {
            size: 9,
            mtime: later,
            ctime: later,
            ..dir
        };
        assert_eq!(stamp(&filled), stamp(&dir));
        let anew = Entry {
            born: Some(later),
            ..dir
        };
        assert_ne!(stamp(&anew), stamp(&dir));
        assert_ne!(id(&anew), id(&dir));
        assert_eq!(id(&Entry { born: None, ..dir }), None);
    }
}
