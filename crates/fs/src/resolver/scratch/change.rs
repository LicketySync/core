// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the watchers' tests do to a tree.

use std::fs;
#[cfg(not(windows))]
use std::{collections::BTreeMap, os::unix::fs::MetadataExt as _, path::Path, time::SystemTime};

use super::Scratch;

/// Changes to a tree that a test makes at random: each fails quietly where
/// it does not fit what is there.
impl Scratch {
    pub(crate) fn try_dir(&self, rel: &str) {
        let _ = fs::create_dir(self.at(rel));
    }

    pub(crate) fn try_file(&self, rel: &str, content: &[u8]) {
        let _ = fs::write(self.at(rel), content);
    }

    pub(crate) fn try_rename(&self, from: &str, to: &str) {
        let _ = fs::rename(self.at(from), self.at(to));
    }

    pub(crate) fn try_remove(&self, rel: &str) {
        let _ = fs::remove_file(self.at(rel));
        let _ = fs::remove_dir_all(self.at(rel));
    }

    /// Moves `rel` out of the folder, to `name`.
    pub(crate) fn move_out(&self, rel: &str, name: &str) {
        let _ = fs::rename(self.at(rel), self.outside().join(name));
    }

    /// Moves `name` back in, to `rel`.
    pub(crate) fn move_in(&self, name: &str, rel: &str) {
        let _ = fs::rename(self.outside().join(name), self.at(rel));
    }

    /// Renames the root itself.
    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    pub(crate) fn rename_root(&self) {
        fs::rename(self.root(), self.outside().join("moved")).unwrap();
    }

    /// Makes the directory `name` outside the folder, and those on the way.
    pub(crate) fn outside_dir(&self, name: &str) {
        fs::create_dir_all(self.outside().join(name)).unwrap();
    }

    /// Writes the file `name` outside the folder.
    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    pub(crate) fn outside_file(&self, name: &str) {
        fs::write(self.outside().join(name), b"x").unwrap();
    }

    /// Renames the root to its name in capitals.
    #[cfg(windows)]
    pub(crate) fn capitalize_root(&self) {
        fs::rename(self.root(), self.root().with_file_name("ROOT")).unwrap();
    }

    /// Removes the root and all in it.
    #[cfg(windows)]
    pub(crate) fn remove_root(&self) {
        fs::remove_dir_all(self.root()).unwrap();
    }
}

/// What a name led to: its inode, whether it is a directory, and for a file
/// its size and time.
#[cfg(not(windows))]
pub(crate) type Node = (u64, bool, Option<(u64, SystemTime)>);

/// Everything beneath `top`, by its path as Windows writes it.
#[cfg(not(windows))]
pub(crate) fn nodes(top: &Path) -> BTreeMap<String, Node> {
    let mut nodes = BTreeMap::new();
    let mut dirs = vec![(top.to_owned(), String::new())];
    while let Some((dir, path)) = dirs.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let path = if path.is_empty() {
                name
            } else {
                format!("{path}\\{name}")
            };
            let found = entry.metadata().unwrap();
            let content = found
                .is_file()
                .then(|| (found.len(), found.modified().unwrap()));
            if found.is_dir() {
                dirs.push((entry.path(), path.clone()));
            }
            nodes.insert(path, (found.ino(), found.is_dir(), content));
        }
    }
    nodes
}
