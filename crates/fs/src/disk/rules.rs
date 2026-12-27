// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Where a folder has ignore files. Nothing applies their rules yet, so one of
//! them closes the folder ([`Barred`]), and so does a look for one that fails:
//! what is there may not be told then.

use licketysync_engine::ignore;

use super::Barred;
use super::sight::{hidden, is_alias, is_foreign};
use crate::name::{IndexPath, Name, could_be};
use crate::resolver::descent::Descent;
use crate::resolver::{Create, Dir, Kind, ResolveError, Root};
use crate::scan::{Area, Depth, Scan};

/// Whether `path` is one of an ignore file.
pub(super) fn is_rules(path: &str) -> bool {
    path.rsplit('/').next() == Some(ignore::FILE_NAME)
}

/// Whether a file at `path` could be an ignore file, by whatever name a file
/// system takes for one.
pub(super) fn may_be_rules(path: &str) -> bool {
    let name = path.rsplit('/').next();
    name.is_some_and(|name| could_be(name, ignore::FILE_NAME))
}

/// An ignore file for `area`, or for a part of it, now that `scan` has listed it;
/// the directory it is in where its own path is too long.
pub(super) fn of_scan(root: &Root, area: &Area, scan: &Scan) -> Option<Barred> {
    let files = scan
        .found()
        .filter(|there| there.entry.kind == Kind::File && is_rules(there.path.as_str()));
    let too_long = scan
        .skipped()
        .iter()
        .filter(|skipped| skipped.path.is_none() && skipped.raw == ignore::FILE_NAME.as_bytes());
    let too_long = too_long.filter_map(|skipped| skipped.dir.as_ref());
    let mut files = files.map(|there| there.path).chain(too_long.cloned());
    if let Some(path) = files.next() {
        return Some(Barred::IgnoreFile(path));
    }
    // Then above, and once more in each directory listed: one may have been made
    // after its directory was listed, and before a file it leaves out was found.
    let dir = area.dir.as_ref().map_or("", IndexPath::as_str);
    over(root, dir).or_else(|| {
        let mut descent = Descent::new(root);
        let mut dirs = scan.directories().filter(|_| area.depth == Depth::Tree);
        dirs.find_map(|dir| {
            let path = path_in(root, dir.path.as_str())?;
            let there = match descent.dir(Some(&dir.path)) {
                Ok(dir) => is_in(dir, &path.file_name()),
                Err(e) => unreached(e),
            };
            barred(there, path)
        })
    })
}

/// The first ignore file in the directory `dir` (`""`: the root) or above it.
pub(super) fn over(root: &Root, dir: &str) -> Option<Barred> {
    // Too long for one there: the scan knows of it.
    let Some(within) = path_in(root, dir) else {
        return parent(dir).and_then(|above| over(root, above));
    };
    let rules = within.file_name();
    let mut reached = String::new();
    let mut there = root.top().and_then(|top| is_in(&top, &rules));
    if matches!(there, Ok(false)) {
        let walked = root.walk(&within, Create::No, |_, name, dir, _| {
            if !reached.is_empty() {
                reached.push('/');
            }
            reached.push_str(name);
            there = is_in(dir, &rules);
            match there {
                Ok(false) => Ok(()),
                // Ends the walk.
                _ => Err(ResolveError::NotFound),
            }
        });
        if let Err(e) = walked
            && matches!(there, Ok(false))
        {
            // Then a look there fails as well, for as long as this does.
            return barred(unreached(e), within);
        }
    }
    barred(there, path_in(root, &reached)?)
}

/// The ignore file at `path`, if there is one.
pub(super) fn at(root: &Root, path: &IndexPath) -> Option<Barred> {
    let there = match root.parent(path, Create::No) {
        Ok((dir, name)) => is_in(&dir, &name),
        Err(e) => unreached(e),
    };
    barred(there, path.clone())
}

fn barred(there: Result<bool, ResolveError>, path: IndexPath) -> Option<Barred> {
    match there.map_err(drop) {
        Ok(false) => None,
        Ok(true) => Some(Barred::IgnoreFile(path)),
        Err(()) => Some(Barred::Unchecked(path)),
    }
}

/// The path of an ignore file in the directory `dir` (`""`: the root), if it is
/// not too long.
fn path_in(root: &Root, dir: &str) -> Option<IndexPath> {
    let slash = if dir.is_empty() { "" } else { "/" };
    let path = format!("{dir}{slash}{}", ignore::FILE_NAME);
    root.policy().index_path(&path).ok()
}

/// The directory that `path` is in (`""`: the root), but for the root.
fn parent(path: &str) -> Option<&str> {
    (!path.is_empty()).then(|| path.rsplit_once('/').map_or("", |(dir, _)| dir))
}

/// Whether what `dir` has at `rules` is an ignore file: a directory is not, and
/// neither is anything of another name; a link or the like is, since whoever made
/// it wants files left out.
fn is_in(dir: &Dir, rules: &Name) -> Result<bool, ResolveError> {
    if rules.as_str() != ignore::FILE_NAME {
        return Ok(false);
    }
    #[cfg(test)]
    if crate::resolver::fault::hides_rules() {
        return Err(ResolveError::Changed);
    }
    match dir.look(rules) {
        Ok(Some((entry, _))) => Ok(entry.kind == Kind::File && !is_alias(dir, rules, &entry)?),
        Ok(None) => Ok(false),
        Err(e) if is_foreign(&e) => Ok(true),
        Err(e) => unreached(e),
    }
}

/// `Ok(false)` if `e` says that nothing in a directory can be reached: then
/// nothing in it is told either.
fn unreached(e: ResolveError) -> Result<bool, ResolveError> {
    match e {
        ResolveError::NotFound | ResolveError::NotADirectory => Ok(false),
        e => hidden(e).map(|_| false),
    }
}
