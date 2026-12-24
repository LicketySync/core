// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Being asked to stop, by SIGTERM or SIGINT. The signals are blocked and a
//! thread waits for them, so no code runs in a signal handler.

use std::io;

use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use tokio::sync::oneshot;

/// Holds back the signals that stop the service in this thread, and in those
/// it starts from now on, until dropped.
///
/// A thread that does not hold them back takes them as any program does: the
/// process ends at once. So a program that starts threads before it calls
/// [`crate::serve()`] does this first.
///
/// A program these threads start inherits the block (`std`'s `Command` leaves
/// the signal mask as it is), so SIGTERM and SIGINT would not end it: whoever
/// has the service start one must undo that for it.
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
        let held: SigSet = [Signal::SIGTERM, Signal::SIGINT].into_iter().collect();
        let before = held.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
        Ok(Self { held, before })
    }

    /// Answers once one has come, also one that came before this. Those after
    /// it are taken too and change nothing, so that a second Ctrl-C does not
    /// cut the stop short.
    pub(crate) fn first(&self) -> io::Result<oneshot::Receiver<()>> {
        let held = self.held;
        let (sender, receiver) = oneshot::channel();
        // It ends with the process.
        std::thread::Builder::new()
            .name("signals".to_owned())
            .spawn(move || {
                let mut sender = Some(sender);
                loop {
                    let failed = held.wait().is_err();
                    if let Some(sender) = sender.take() {
                        // Fails when the service has ended by itself.
                        let _ = sender.send(());
                    }
                    if failed {
                        return;
                    }
                }
            })?;
        Ok(receiver)
    }
}

impl Drop for HeldSignals {
    fn drop(&mut self) {
        // It fails only for a wrong argument.
        let _ = self.before.thread_set_mask();
    }
}
