// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a watcher tells the engine, whatever the system underneath.
//!
//! A [`Watcher`] never says what changed, only which [`Area`] of a folder to
//! scan again: the scan stays the truth, and a deletion still needs two
//! scans that agree. The engine calls [`Watcher::poll`], scans each area it
//! names ([`scan_area`](crate::scan_area)), and hands what the scan found to
//! [`Watcher::scanned`], which is how the watcher learns of directories.

use std::sync::Arc;
use std::time::Duration;

use super::Problem;
use crate::resolver::{ResolveError, Root};
use crate::scan::{Area, Scan};

/// A folder, by the number its caller gave it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Folder(pub u64);

/// How a folder's root was lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Lost {
    /// The root, or the hidden directory that marks it, was removed or
    /// replaced.
    Removed,
    /// The root was renamed: its path no longer leads to it.
    Renamed,
    /// Its file system was unmounted.
    Unmounted,
}

/// What [`Watcher::poll`] tells.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// Something in `area` may have changed: scan it.
    Scan {
        /// The folder.
        folder: Folder,
        /// What to scan.
        area: Area,
    },
    /// The folder's root is lost and is watched no more. Nothing beneath it
    /// may be read as deleted; it must be opened again.
    Lost {
        /// The folder.
        folder: Folder,
        /// How.
        how: Lost,
    },
}

/// What the system makes ready when [`Watcher::poll`] has something to take
/// in: a descriptor that becomes readable.
#[cfg(unix)]
pub type Signal<'a> = std::os::fd::BorrowedFd<'a>;
/// What the system makes ready when [`Watcher::poll`] has something to take
/// in: a handle that is signalled.
#[cfg(windows)]
pub type Signal<'a> = std::os::windows::io::BorrowedHandle<'a>;

/// A device's watcher, for all its folders. `now` is the time since any
/// fixed moment, on a clock that never goes back.
///
/// Its caller waits for [`Watcher::signal`] or [`Watcher::wake`], whichever
/// comes first, calls [`Watcher::poll`], scans what that names, and hands
/// each result to [`Watcher::scanned`]: once for each time an area was named,
/// also when it was named again before its scan was handed back.
///
/// The guarantee: a change to a watched directory, or to one the watcher does
/// not know yet, is followed by a [`Notice::Scan`] whose area covers it, as
/// long as every area named is scanned after [`Watcher::poll`] returned it
/// and handed to [`Watcher::scanned`]. A directory without a watch is named
/// on a timer instead ([`super::TIMED_SCAN`]), and counted in
/// [`Watcher::problems`]; so is what a scan could not read. What a scan left
/// alone as another folder or file system is named on the timer too, in case
/// it no longer is one, and not counted.
///
/// No area is forgotten until a scan of it was handed back and read it: an
/// area whose scan failed, or was not handed back, is named again on the
/// timer.
///
/// An area named before a rename may be scanned after it, and find what lies in
/// another directory, or in one by its old name. So each path that a scan finds
/// beneath a directory that is not known is looked up once more, by exactly
/// the names its directories list. And where a listing shows no directory,
/// nothing beneath it is known any more, though that directory never was.
///
/// Areas are of three kinds: the whole folder, subtrees and single
/// directories. After a batch of one kind, no more of that kind is named
/// until each was handed back, or none was for as long as the timer, and then
/// for a rest of four times what their scans took, at most as long as the
/// timer. (On Linux the second scan of the whole folder follows the first at
/// once.)
/// The kinds do not wait for each other, and a poll names the smallest first.
/// So a saved file is named soon even while the whole folder is scanned, and
/// a caller that is to notice it then scans the smaller area beside the
/// larger: what was read later is right. The time from [`Watcher::poll`] to
/// [`Watcher::scanned`] counts as the scan's.
pub trait Watcher {
    /// Watches the folder at `root` as `folder`, in place of what `folder`
    /// was before, and names the whole of it.
    fn open(&mut self, folder: Folder, root: Arc<Root>, now: Duration);

    /// Stops watching `folder`; nothing more is told of it.
    fn close(&mut self, folder: Folder);

    /// What becomes ready when the system has reported something; `None`
    /// while it can report nothing. It may be another after any call that
    /// changes the watcher.
    fn signal(&self) -> Option<Signal<'_>>;

    /// What the scan of `area` of `folder` came to, its failure included:
    /// every area named is to be handed back, once for each time it was named,
    /// and a scan of the whole folder also when it was not: it may show
    /// directories no event told of. Where each directory has a watch of its
    /// own, those not known yet are watched from here on, and named again,
    /// since the scan read them before that. What was not read is named
    /// again on the timer; a root that must be opened again is
    /// [`Notice::Lost`]. A directory that a change of the ignore rules leaves
    /// out stays watched until the folder is opened again.
    fn scanned(
        &mut self,
        folder: Folder,
        area: &Area,
        scan: Result<&Scan, &ResolveError>,
        now: Duration,
    );

    /// Takes in what the system reported since the last call, and returns
    /// what is due. Changes close together are joined into one notice.
    fn poll(&mut self, now: Duration) -> Vec<Notice>;

    /// When [`Watcher::poll`] has something to return even if the system
    /// reports nothing more: at once when that is not after now.
    fn wake(&self) -> Option<Duration>;

    /// What keeps directories of `folder` from being watched, to tell the
    /// person.
    fn problems(&self, folder: Folder) -> Vec<Problem>;
}

// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
mod tests;
