// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Being asked to stop, by SIGTERM or SIGINT. The signals are blocked and a
//! thread waits for them, so no code runs in a signal handler.

use std::io;
use std::os::unix::thread::JoinHandleExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use nix::sys::pthread::{Pthread, pthread_kill};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use tokio::sync::watch;

/// Wakes the thread that waits for the others, to end it. It asks for
/// nothing, whoever sends it.
const WAKE: Signal = Signal::SIGUSR1;

/// Holds back the signals that stop the service in this thread, and in those
/// it starts from now on, until dropped.
///
/// A thread that does not hold them back takes them as any program does: the
/// process ends at once. So a program that starts threads before it calls
/// [`crate::serve()`] does this first.
///
/// A program these threads start inherits the block (`std`'s `Command` leaves
/// the signal mask as it is), so SIGTERM and SIGINT would not end it: whoever
/// has the service start one must undo that for it, or end it with SIGKILL.
#[derive(Debug)]
#[must_use = "dropped, it holds nothing back"]
pub struct HeldSignals {
    held: SigSet,
    before: SigSet,
}

impl HeldSignals {
    /// Begins to hold them back.
    ///
    /// # Errors
    /// When the system refuses.
    pub fn new() -> io::Result<Self> {
        let held: SigSet = [Signal::SIGTERM, Signal::SIGINT, WAKE]
            .into_iter()
            .collect();
        let before = held.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
        Ok(Self { held, before })
    }

    /// Waits for them from now on, also for one that came before this. Those
    /// after the first are taken too and change nothing, so that a second
    /// Ctrl-C does not cut the stop short.
    pub(crate) fn wait(&self) -> io::Result<Asked> {
        let held = self.held;
        let (sender, came) = watch::channel(false);
        let enough = Arc::new(AtomicBool::new(false));
        let ends = enough.clone();
        // It ends with the process, or when told.
        let thread = std::thread::Builder::new()
            .name("signals".to_owned())
            .spawn(move || {
                loop {
                    let signal = held.wait();
                    if signal != Ok(WAKE) {
                        // An error is no way to wait any longer either.
                        sender.send_replace(true);
                    }
                    if signal.is_err() || ends.load(Ordering::Acquire) {
                        return;
                    }
                }
            })?;
        Ok(Asked {
            came,
            enough,
            thread,
        })
    }
}

/// Whether one of the signals has come.
#[derive(Debug)]
pub(crate) struct Asked {
    came: watch::Receiver<bool>,
    enough: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

impl Asked {
    /// Until the first has come.
    pub(crate) async fn first(&mut self) {
        // It fails when the thread is gone, which could tell of none.
        let _ = self.came.wait_for(|came| *came).await;
    }

    /// Takes no more of them, and answers whether one came: each that comes
    /// after this waits for the program that this process runs next.
    pub(crate) fn close(self) -> bool {
        self.enough.store(true, Ordering::Release);
        // The standard library gives a number, which is a pointer in musl.
        let thread = self.thread.as_pthread_t() as Pthread;
        // It fails only when the thread has ended.
        let _ = pthread_kill(thread, WAKE);
        let _ = self.thread.join();
        *self.came.borrow()
    }
}

impl Drop for HeldSignals {
    fn drop(&mut self) {
        // It fails only for a wrong argument.
        let _ = self.before.thread_set_mask();
    }
}
