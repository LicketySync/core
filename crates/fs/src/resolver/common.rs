// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the resolver does alike on every system, on its own calls there.

use super::{CROSSES_MOUNTS, Create, Dir, FileId, Onto, OpenError, ResolveError, Root};
use crate::name::{IndexPath, Name, NamePolicy, is_hidden};

#[cfg(test)]
use super::fault;

/// What every component beneath a root is checked against.
#[derive(Clone, Copy, Debug)]
pub(super) struct Bounds {
    /// The root's device; on Windows its volume.
    pub(super) dev: u64,
    /// The root's mount, where the system reports one.
    pub(super) mount: Option<u64>,
    /// The hidden directory's identity.
    pub(super) hidden: Option<FileId>,
}

impl Bounds {
    /// Whether what has this identity and is on this mount is on the root's
    /// mount, and is not the hidden directory.
    pub(super) fn within(&self, id: FileId, mount: Option<u64>) -> Result<(), ResolveError> {
        if !CROSSES_MOUNTS && (id.dev != self.dev || mount != self.mount) {
            return Err(ResolveError::OtherFileSystem);
        }
        if self.hidden == Some(id) {
            return Err(ResolveError::HiddenDirectory);
        }
        Ok(())
    }
}

/// Why one of the hidden directories cannot be used.
pub(super) fn unusable(e: OpenError) -> ResolveError {
    match e {
        OpenError::Io(e) => ResolveError::Io(e),
        OpenError::Hidden => ResolveError::OtherFileSystem,
        _ => ResolveError::HiddenNotPrivate,
    }
}

/// A path admitted by another policy, judged again by `policy`.
pub(super) fn check_policy(path: &IndexPath, policy: NamePolicy) -> Result<(), ResolveError> {
    if path.policy() != policy {
        for name in path.names() {
            policy.name(name).map_err(ResolveError::Unstorable)?;
        }
    }
    Ok(())
}

impl Root {
    /// The policy this root judges paths by.
    #[must_use]
    pub const fn policy(&self) -> NamePolicy {
        self.policy
    }

    /// Whether the folder holds nothing at all but its hidden directory. A name
    /// that could be taken for that one is no file.
    ///
    /// # Errors
    /// As [`Root::top`]'s, and the system's refusal to list it.
    pub fn is_bare(&self) -> Result<bool, ResolveError> {
        for raw in self.top()?.entries()? {
            if !std::str::from_utf8(&raw?).is_ok_and(is_hidden) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The directory that holds `path`'s last component, and that component.
    /// Each directory on the way is opened in the one before, never through
    /// a symbolic link (nor a junction), never across a mount point (by mount
    /// ID where Linux reports one, else by device, which misses a bind mount
    /// of the root's own file system), and never into another folder or the
    /// hidden directory; with [`Create::Directories`], one that is missing is
    /// made. A path admitted by another policy is judged again by this root's.
    ///
    /// # Errors
    /// [`ResolveError::RootChanged`] when the hidden directory was removed
    /// or replaced, else the first refusal on the way.
    pub fn parent(&self, path: &IndexPath, create: Create) -> Result<(Dir, Name), ResolveError> {
        self.walk(path, create, |_, _, _, _| Ok(()))
    }

    /// [`Root::parent`], which shows `each` every directory on the way as it
    /// is reached: the one it is in, its name, itself, and whether it was made
    /// now, and so is on the disk. An error of `each` ends the walk.
    pub(crate) fn walk(
        &self,
        path: &IndexPath,
        create: Create,
        mut each: impl FnMut(&Dir, &str, &Dir, bool) -> Result<(), ResolveError>,
    ) -> Result<(Dir, Name), ResolveError> {
        check_policy(path, self.policy)?;
        let mut above = self.top()?;
        let mut on_the_way = path.names();
        let last = on_the_way.next_back().unwrap_or_default();
        let name = self.policy.name(last).map_err(ResolveError::Unstorable)?;
        for component in on_the_way {
            let (there, made) = match self.step(&above, component, Create::No) {
                Err(ResolveError::NotFound) if create == Create::Directories => {
                    (self.step(&above, component, create)?, true)
                }
                found => (found?, false),
            };
            each(&above, component, &there, made)?;
            above = there;
        }
        Ok((above, name))
    }

    /// The directory at `path` itself, to list it: reached as
    /// [`Root::parent`] reaches the directories on the way, its last
    /// component included, so that it is never a symbolic link, a mount
    /// point, another folder's root or the hidden directory. Nothing is
    /// made.
    ///
    /// # Errors
    /// [`ResolveError::RootChanged`] when the hidden directory was removed
    /// or replaced, else the first refusal on the way:
    /// [`ResolveError::NotFound`] when the directory is gone,
    /// [`ResolveError::NotADirectory`] when it is a file now.
    pub fn dir(&self, path: &IndexPath) -> Result<Dir, ResolveError> {
        let (parent, name) = self.parent(path, Create::No)?;
        self.enter(&parent, &name)
    }

    /// The directory `name` in `above`, with every check that [`Root::dir`]
    /// makes on the way.
    pub(crate) fn enter(&self, above: &Dir, name: &Name) -> Result<Dir, ResolveError> {
        self.step(above, name.as_str(), Create::No)
    }
}

impl Dir {
    /// A name admitted by another policy, judged again by this directory's.
    pub(super) fn admit(&self, name: &Name) -> Result<(), ResolveError> {
        if name.policy() != self.policy {
            self.policy
                .name(name.as_str())
                .map_err(ResolveError::Unstorable)?;
        }
        Ok(())
    }

    /// Moves `name`, whatever it is, to `to_name` in `to`, and fails with
    /// `ErrorKind::AlreadyExists` rather than replace anything there. Where
    /// the file system has no such move, what `onto` allows (`Dir::try_move`).
    /// A network or failing disk can answer a move that it made with an
    /// error, any at all: if a look then shows it made, that is no error.
    pub(crate) fn move_new(
        &self,
        name: &Name,
        to: &Self,
        to_name: &Name,
        onto: Onto,
    ) -> Result<(), ResolveError> {
        self.moved(name, to, to_name, || self.try_move(name, to, to_name, onto))
    }

    /// Moves the file `name` over the file `to_name`, both in this directory,
    /// which must be the hidden one: `to_name` is the old file or the new one at
    /// every moment, and after a crash where the file system keeps a journal. As
    /// in [`Dir::move_new`], a move that was made is no error.
    pub(super) fn move_over(&self, name: &Name, to_name: &Name) -> Result<(), ResolveError> {
        self.moved(name, self, to_name, || self.try_move_over(name, to_name))
    }

    /// Does `make`, which moves `name` to `to_name` in `to`.
    fn moved(
        &self,
        name: &Name,
        to: &Self,
        to_name: &Name,
        make: impl FnOnce() -> Result<(), ResolveError>,
    ) -> Result<(), ResolveError> {
        self.admit(name)?;
        to.admit(to_name)?;
        let was = self.id_at(name);
        make().or_else(|e| {
            #[cfg(test)]
            if fault::blind() {
                return Err(e);
            }
            if self.is_gone(name) && was.is_some() && to.id_at(to_name) == was {
                Ok(())
            } else {
                Err(e)
            }
        })
    }

    /// Whether the directory `name` has nothing in it.
    pub(crate) fn is_empty(&self, name: &Name) -> Result<bool, ResolveError> {
        self.admit(name)?;
        let first = self.inside(name)?.entries()?.next().transpose()?;
        Ok(first.is_none())
    }
}
