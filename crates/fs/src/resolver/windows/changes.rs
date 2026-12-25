// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The Windows calls beneath the watcher ([`crate::watch::windows`]): one read
//! of changes on the handle each root holds, never on a path (TM-4).

use std::collections::{BTreeMap, btree_map::Entry};
use std::io;
use std::os::windows::io::AsHandle as _;
#[cfg(test)]
use std::time::Duration;

use licketysync_fs_windows::layout::{Action, Change, is_one_name, same_but_for_case};
use licketysync_fs_windows::{
    Changes, Signal, Taken, listed_as, reports_changes, stat, whereabouts,
};

use super::{Dir, GOING, Root};
use crate::resolver::ResolveError;
use crate::watch::hint::{self, Folder, Lost};
use crate::watch::windows::{Refusal, Report, Reports, Told, What, is_disk_gone};

/// The bytes of one read, and of what the system keeps between two: more than
/// a thousand changes of ordinary paths. Beyond it the whole folder is named.
const ROOM: usize = 256 * 1024;

/// How often one [`Reports::read`] goes round the folders, so that a program
/// that never stops writing cannot hold it.
const ROUNDS: usize = 8;

/// Windows, as the watcher asks it.
#[derive(Debug)]
pub(crate) struct System {
    /// Made with the first folder.
    signal: Option<Signal>,
    /// The reads of the folders that are reported on.
    folders: BTreeMap<Folder, Changes>,
    /// Where each folder's root was when it was first opened, if the system
    /// said, whether or not it is reported on.
    at: BTreeMap<Folder, String>,
    room: usize,
}

impl System {
    pub(crate) const fn new() -> Self {
        Self::with_room(ROOM)
    }

    /// One whose reads hold `room` bytes.
    pub(crate) const fn with_room(room: usize) -> Self {
        Self {
            signal: None,
            folders: BTreeMap::new(),
            at: BTreeMap::new(),
            room,
        }
    }

    fn begin(&mut self, folder: Folder, root: &Root) -> io::Result<()> {
        let signal = match self.signal.take() {
            Some(signal) => signal,
            None => Signal::new()?,
        };
        let signal = self.signal.insert(signal);
        let changes = Changes::beneath(root.handle.as_handle(), self.room, signal)?;
        self.folders.insert(folder, changes);
        Ok(())
    }

    /// Whether the signal is ready now.
    #[cfg(test)]
    pub(crate) fn is_ready(&self) -> bool {
        let signal = self.signal.as_ref();
        signal.is_some_and(|signal| signal.is_ready(Duration::ZERO))
    }

    /// Has `folder` reported on no more, as when the system refuses to.
    #[cfg(test)]
    pub(crate) fn end(&mut self, folder: Folder) {
        self.folders.remove(&folder);
    }
}

fn place(root: std::os::windows::io::BorrowedHandle<'_>) -> Option<String> {
    let units = whereabouts(root).ok()?;
    Some(String::from_utf16_lossy(&units))
}

impl Reports for System {
    fn open(&mut self, folder: Folder, root: &Root) -> Result<(), Refusal> {
        self.folders.remove(&folder);
        if let Entry::Vacant(at) = self.at.entry(folder)
            && let Some(now) = place(root.handle.as_handle())
        {
            at.insert(now);
        }
        match reports_changes(root.handle.as_handle()) {
            Ok(true) => self.begin(folder, root).map_err(|_| Refusal::Refused),
            Ok(false) => Err(Refusal::Disk),
            Err(_) => Err(Refusal::Refused),
        }
    }

    fn close(&mut self, folder: Folder) {
        self.folders.remove(&folder);
        self.at.remove(&folder);
    }

    fn read(&mut self, each: &mut dyn FnMut(Folder, Told)) -> bool {
        let Some(signal) = &self.signal else {
            return false;
        };
        // Before the first is asked: what ends after its folder was asked
        // makes it ready again, until a round in which none had.
        let _ = signal.clear();
        for _ in 0..ROUNDS {
            let mut any = false;
            self.folders.retain(|&folder, changes| {
                let taken = changes.take();
                any |= !matches!(taken, Ok(Taken::Nothing));
                match taken {
                    Ok(Taken::Nothing) => {}
                    Ok(Taken::Changes(changes)) => {
                        for change in changes {
                            each(folder, Told::Report(report(&change)));
                        }
                    }
                    Ok(Taken::Missed) => each(folder, Told::Missed),
                    Err(_) => {
                        each(folder, Told::Ended);
                        return false;
                    }
                }
                true
            });
            if !any {
                return false;
            }
        }
        true
    }

    fn listed_as(&self, dir: &Dir, name: &str) -> io::Result<Option<Vec<u8>>> {
        if !is_one_name(name) {
            return Ok(None);
        }
        listed_as(dir.handle.as_handle(), name)
    }

    fn lost(&self, folder: Folder, root: &Root) -> Option<Lost> {
        let held = root.handle.as_handle();
        match root.verify() {
            Err(ResolveError::RootChanged) => return Some(Lost::Removed),
            Err(ResolveError::Io(e)) => {
                let code = e.raw_os_error();
                if code.is_some_and(is_disk_gone) {
                    return Some(Lost::Unmounted);
                }
                let removed = code == Some(GOING) || stat(held).is_ok_and(|found| found.removed);
                return removed.then_some(Lost::Removed);
            }
            Err(_) => return None,
            Ok(_) => {}
        }
        let before = self.at.get(&folder)?;
        // A name in another case still leads to it.
        (!same_but_for_case(before, &place(held)?)).then_some(Lost::Renamed)
    }

    fn signal(&self) -> Option<hint::Signal<'_>> {
        let signal = self.signal.as_ref()?;
        (!self.folders.is_empty()).then(|| signal.as_handle())
    }
}

pub(crate) fn report(change: &Change) -> Report {
    Report {
        what: match change.action {
            Action::Added | Action::RenamedTo => What::Arrived,
            Action::Removed | Action::RenamedFrom => What::Left,
            Action::Modified => What::Changed,
        },
        directory: change.directory,
        reparse: change.reparse,
        path: String::from_utf16_lossy(&change.path),
    }
}
