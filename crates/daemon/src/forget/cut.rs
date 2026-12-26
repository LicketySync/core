// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ends an erasure at each of its steps in turn, in the test's own thread.

use std::cell::{Cell, RefCell};
use std::io;

thread_local! {
    static LEFT: Cell<Option<usize>> = const { Cell::new(None) };
    static WAS_CUT: Cell<bool> = const { Cell::new(false) };
    static LOOK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    static BEFORE_LOCK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

/// Lets so many steps be, and none after them.
pub(crate) fn after(steps: usize) {
    LEFT.set(Some(steps));
}

/// Looks at what is there at the cut, before anything is dropped.
pub(crate) fn look(then: impl FnOnce() + 'static) {
    LOOK.set(Some(Box::new(then)));
}

/// Lets every step be again. Whether one was not.
pub(crate) fn clear() -> bool {
    LEFT.take();
    LOOK.take();
    WAS_CUT.take()
}

pub(crate) fn step() -> io::Result<()> {
    match LEFT.get() {
        Some(0) => {
            WAS_CUT.set(true);
            if let Some(look) = LOOK.take() {
                look();
            }
            Err(io::Error::other("cut short"))
        }
        left => {
            LEFT.set(left.map(|left| left - 1));
            Ok(())
        }
    }
}

/// What one that was cut before any file went is taken to say.
pub(crate) fn erased() -> super::Erased {
    super::Erased {
        remains: true,
        kept: None,
        failed: vec!["cut short".to_owned()],
    }
}

/// Happens once, when a service has opened the lock and not locked it.
pub(crate) fn before_lock(then: impl FnOnce() + 'static) {
    BEFORE_LOCK.set(Some(Box::new(then)));
}

pub(crate) fn meet_lock() {
    if let Some(then) = BEFORE_LOCK.take() {
        then();
    }
}
