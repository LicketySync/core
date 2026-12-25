// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reading what changes beneath a directory (`ReadDirectoryChangesExW`), one
//! read after the other, each into the same memory.
//!
//! While a read is under way that memory is the system's: this program neither
//! reads, moves nor frees it until the read has ended or its cancellation has
//! ([`Changes::is_done`]). The system ends a read when the thread that began it
//! ends.

use std::io;
use std::os::windows::io::{
    AsHandle, AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle,
};
use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_NOTIFY_ENUM_DIR, ERROR_OPERATION_ABORTED,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE, FILE_NOTIFY_CHANGE_ATTRIBUTES,
    FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_EXTENDED_INFORMATION, ReadDirectoryChangesExW,
    ReadDirectoryNotifyExtendedInformation, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForSingleObject,
};

use super::{FILE_DIRECTORY_FILE, FILE_OPEN, SHARE, bytes, done_or_error, native_open, size};
use crate::layout::{ACTION_AT, CHANGED_ATTRIBUTES_AT, Change, PATH_AT, PATH_LENGTH_AT, changes};

// What `layout` reads by offset is where Windows' declaration has it.
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, NextEntryOffset) == 0);
    assert!(offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, Action) == ACTION_AT);
    assert!(offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, FileAttributes) == CHANGED_ATTRIBUTES_AT);
    assert!(offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, FileNameLength) == PATH_LENGTH_AT);
    assert!(offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, FileName) == PATH_AT);
};

/// A name made, removed or renamed; a file's size, its time or its attributes
/// changed. Reading reports nothing.
const REPORTED: FILE_NOTIFY_CHANGE = FILE_NOTIFY_CHANGE_FILE_NAME
    | FILE_NOTIFY_CHANGE_DIR_NAME
    | FILE_NOTIFY_CHANGE_ATTRIBUTES
    | FILE_NOTIFY_CHANGE_SIZE
    | FILE_NOTIFY_CHANGE_LAST_WRITE;

/// How often a closed directory's read is asked whether its cancellation has
/// ended, before its memory is given up. It ends at once, unless another thread
/// began the read, which then has to run for a moment.
const ASKED: usize = 10_000;

/// Ready once a read of any of the [`Changes`] that share it has ended, until
/// it is cleared, or a read of another of them begins: whoever shares it asks all
/// of them until none has anything.
#[derive(Debug)]
pub struct Signal(OwnedHandle);

impl Signal {
    /// One that is not ready.
    ///
    /// # Errors
    /// The system's refusal.
    pub fn new() -> io::Result<Self> {
        // SAFETY: no attributes and no name, which may be null.
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call succeeded, so `event` is an open handle that nothing
        // else owns.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(event) }))
    }

    /// Makes it not ready. Every [`Changes`] that shares it is to be asked
    /// after this, since any of them may have made it ready before.
    ///
    /// # Errors
    /// The system's refusal.
    pub fn clear(&self) -> io::Result<()> {
        // SAFETY: the handle is an open event's.
        done_or_error(unsafe { ResetEvent(self.0.as_raw_handle()) })
    }

    /// Waits for it to be ready, at most for `within`; whether it is.
    #[must_use]
    pub fn is_ready(&self, within: Duration) -> bool {
        // The greatest number would mean for ever.
        let millis = u32::try_from(within.as_millis()).unwrap_or(INFINITE);
        let millis = millis.min(INFINITE - 1);
        // SAFETY: the handle is an open event's.
        unsafe { WaitForSingleObject(self.0.as_raw_handle(), millis) == WAIT_OBJECT_0 }
    }

    fn set(&self) -> io::Result<()> {
        // SAFETY: the handle is an open event's.
        done_or_error(unsafe { SetEvent(self.0.as_raw_handle()) })
    }
}

impl AsHandle for Signal {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

/// What [`Changes::take`] gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Taken {
    /// Nothing changed since.
    Nothing,
    /// These changes.
    Changes(Vec<Change>),
    /// Changes there is no word of: more than fit, or while no read could be
    /// under way.
    Missed,
}

/// What changes beneath a directory, from [`Changes::beneath`] on.
#[derive(Debug)]
pub struct Changes {
    dir: OwnedHandle,
    /// The event `state` names.
    signal: OwnedHandle,
    /// Both from `Box::into_raw`, and freed when this is dropped.
    state: *mut OVERLAPPED,
    buffer: *mut [u64],
    /// A read is under way: `state` and `buffer` are the system's.
    reading: bool,
}

// SAFETY: the two pointers are this value's own, to memory no thread has a claim
// on, and every call made with them may be made from any thread.
unsafe impl Send for Changes {}

impl Changes {
    /// Begins to read what changes beneath the directory `dir`, into a buffer
    /// of `room` bytes; the system keeps as much between two reads. `signal` is
    /// ready when there is something to take, and also at once, since beginning a
    /// read makes it not ready though another that shares it may have ended.
    ///
    /// # Errors
    /// The system's refusal; Windows 10 before version 1709 and some file
    /// systems do not know the call.
    pub fn beneath(dir: BorrowedHandle<'_>, room: usize, signal: &Signal) -> io::Result<Self> {
        // A handle of its own, the only one here whose reads do not wait.
        let how = (
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            SHARE,
            FILE_DIRECTORY_FILE,
        );
        let dir = native_open(dir, "", how, FILE_OPEN, None)?;
        let event = signal.0.try_clone()?;
        let buffer = vec![0_u64; room.div_ceil(size_of::<u64>())].into_boxed_slice();
        let mut changes = Self {
            dir,
            signal: event,
            state: Box::into_raw(Box::default()),
            buffer: Box::into_raw(buffer),
            reading: false,
        };
        let begun = changes.begin();
        signal.set()?;
        begun.map(|()| changes)
    }

    /// Begins a read, if none is under way.
    fn begin(&mut self) -> io::Result<()> {
        if self.reading {
            return Ok(());
        }
        let length = size(self.buffer.len().saturating_mul(size_of::<u64>()))?;
        let state = OVERLAPPED {
            hEvent: self.signal.as_raw_handle(),
            ..OVERLAPPED::default()
        };
        // SAFETY: `state` is this value's, and no read is under way.
        unsafe { self.state.write(state) };
        // SAFETY: `dir` is open and does not wait; `buffer`, aligned as the
        // entries are and of the length given, and `state` stay where they are,
        // and untouched, until `is_done`; the event is open for as long.
        let begun = unsafe {
            ReadDirectoryChangesExW(
                self.dir.as_raw_handle(),
                self.buffer.cast(),
                length,
                1,
                REPORTED,
                ptr::null_mut(),
                self.state,
                None,
                ReadDirectoryNotifyExtendedInformation,
            )
        };
        match done_or_error(begun) {
            Err(e) if code(&e) != Some(ERROR_IO_PENDING) => Err(e),
            _ => {
                self.reading = true;
                Ok(())
            }
        }
    }

    /// Whether the read has ended, and with how many bytes or which error; the
    /// memory is this value's again then.
    fn is_done(&mut self) -> Option<io::Result<u32>> {
        let mut length = 0;
        // SAFETY: `dir` is open, `state` is that of the read last begun on it,
        // and `length` is live.
        let done = unsafe {
            GetOverlappedResult(self.dir.as_raw_handle(), self.state, &raw mut length, 0)
        };
        let result = done_or_error(done).map(|()| length);
        if matches!(&result, Err(e) if code(e) == Some(ERROR_IO_INCOMPLETE)) {
            return None;
        }
        self.reading = false;
        Some(result)
    }

    /// What changed since the last call, and begins the next read. There may
    /// be more until it gives [`Taken::Nothing`].
    ///
    /// # Errors
    /// The system will tell no more, as when the directory was removed or its
    /// disk is gone.
    pub fn take(&mut self) -> io::Result<Taken> {
        if !self.reading {
            // The last call could not begin it.
            self.begin()?;
            return Ok(Taken::Missed);
        }
        let Some(done) = self.is_done() else {
            return Ok(Taken::Nothing);
        };
        let taken = match done {
            Ok(0) => Taken::Missed,
            Ok(length) => {
                let length = usize::try_from(length).unwrap_or(usize::MAX);
                // SAFETY: the read has ended, so the buffer is this value's
                // alone, and it was made of whole words.
                let words = unsafe { &*self.buffer };
                let filled = words.get(..length.div_ceil(size_of::<u64>()));
                let mut filled = bytes(filled.unwrap_or(words));
                filled.truncate(length);
                changes(&filled).map_or(Taken::Missed, Taken::Changes)
            }
            Err(e) => match code(&e) {
                // The second: the thread that began the read has ended.
                Some(ERROR_NOTIFY_ENUM_DIR | ERROR_OPERATION_ABORTED) => Taken::Missed,
                _ => return Err(e),
            },
        };
        // The next call tries again, and says why not.
        let _ = self.begin();
        Ok(taken)
    }
}

impl Drop for Changes {
    fn drop(&mut self) {
        if self.reading {
            // SAFETY: `dir` is open, and `state` is that of the read last begun
            // on it.
            let _ = unsafe { CancelIoEx(self.dir.as_raw_handle(), self.state) };
            for _ in 0..ASKED {
                if self.is_done().is_some() {
                    break;
                }
                std::thread::yield_now();
            }
        }
        if !self.reading {
            // SAFETY: from `Box::into_raw`, freed once, and no read is under way.
            drop(unsafe { Box::from_raw(self.state) });
            // SAFETY: as above.
            drop(unsafe { Box::from_raw(self.buffer) });
        }
        // Else the memory stays the system's for good: a little is lost, and
        // nothing is written over.
    }
}

fn code(e: &io::Error) -> Option<u32> {
    e.raw_os_error().map(i32::cast_unsigned)
}
