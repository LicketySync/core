// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A terminal that does not show what is typed, and is as it was afterwards,
//! however the program ends.

#[cfg(unix)]
pub(crate) use unix::Hidden;

#[cfg(unix)]
mod unix {
    use std::io;
    use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

    use nix::sys::signal::{SigSet, SigmaskHow, Signal};
    use rustix::termios::{
        LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
    };

    /// What the terminal was like, while it is hidden.
    static BEFORE: Mutex<Option<Termios>> = Mutex::new(None);

    /// The value of a special character that no key sends.
    const NO_KEY: u8 = if cfg!(any(target_os = "linux", target_os = "android")) {
        0
    } else {
        0xff
    };

    fn before() -> MutexGuard<'static, Option<Termios>> {
        BEFORE.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// While it lives, the terminal does not show what is typed, and Ctrl-Z
    /// does not leave the question: a shell would bring its own modes back
    /// when it goes on. What is typed or pasted before or after the answer is
    /// dropped, so that no part of a key reaches the shell.
    pub(crate) struct Hidden {
        /// Let go after the terminal is restored.
        _held: Held,
    }

    impl Hidden {
        pub(crate) fn new() -> io::Result<Self> {
            let held = Held::new()?;
            watch(held.signals)?;
            let input = rustix::stdio::stdin();
            let mut before = before();
            let now = tcgetattr(input)?;
            let mut hidden = now.clone();
            hidden
                .local_modes
                .remove(LocalModes::ECHO | LocalModes::ECHONL);
            hidden.special_codes[SpecialCodeIndex::VSUSP] = NO_KEY;
            #[cfg(target_vendor = "apple")]
            {
                hidden.special_codes[SpecialCodeIndex::VDSUSP] = NO_KEY;
            }
            tcsetattr(input, OptionalActions::Flush, &hidden)?;
            *before = Some(now);
            Ok(Self { _held: held })
        }
    }

    impl Drop for Hidden {
        fn drop(&mut self) {
            restore(&mut before());
        }
    }

    fn restore(before: &mut Option<Termios>) {
        if let Some(before) = before.take() {
            // Nothing is left to do if the terminal is gone.
            let _ = tcsetattr(rustix::stdio::stdin(), OptionalActions::Flush, &before);
        }
    }

    /// Holds back the signals that end the program in this thread, and in the
    /// one it starts, until dropped. No code runs in a signal handler.
    struct Held {
        signals: SigSet,
        before: SigSet,
    }

    impl Held {
        fn new() -> io::Result<Self> {
            let signals: SigSet = [
                Signal::SIGINT,
                Signal::SIGTERM,
                Signal::SIGHUP,
                Signal::SIGQUIT,
            ]
            .into_iter()
            .collect();
            let before = signals.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
            Ok(Self { signals, before })
        }
    }

    impl Drop for Held {
        fn drop(&mut self) {
            // It fails only for a wrong argument.
            let _ = self.before.thread_set_mask();
        }
    }

    /// Starts the thread that waits for the held signals, since a question
    /// blocks the program's own. It stays for the next question; between
    /// questions the signals end the program as they do any other.
    fn watch(signals: SigSet) -> io::Result<()> {
        static WATCHED: OnceLock<()> = OnceLock::new();
        if WATCHED.get().is_none() {
            std::thread::Builder::new()
                .name("signals".to_owned())
                .spawn(move || {
                    // It fails only for a wrong argument.
                    if let Ok(signal) = signals.wait() {
                        end(signal);
                    }
                })?;
            let _ = WATCHED.set(());
        }
        Ok(())
    }

    /// Ends the program with the exit code shells give a signal.
    fn end(signal: Signal) {
        // Held to the end, so that no other question hides the terminal again.
        let mut before = before();
        if before.is_some() {
            restore(&mut before);
            // The person's cursor is still behind the question. Past std's
            // lock, which whoever asks may hold.
            let _ = rustix::io::write(rustix::stdio::stderr(), b"\n");
        }
        std::process::exit(128 + signal as i32);
    }
}

/// No secret is read from a console that would show it.
#[cfg(not(unix))]
pub(crate) struct Hidden;

#[cfg(not(unix))]
impl Hidden {
    pub(crate) fn new() -> std::io::Result<Self> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}
