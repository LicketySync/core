// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The check that it is the person who asks for a write key
//! (`spec/local-api.md` §5; TM-39): the operating system's prompt, or the key
//! store's passphrase where there is none.

use std::sync::{Arc, Mutex, PoisonError, TryLockError};
use std::time::Duration;

use licketysync_api::Secret;
use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::limits::{PROMPT_PAUSE, PROMPT_TIME};

use crate::clock::Clock;
use crate::keystore::KeyStore;
use crate::service::{Answer, Caller};

/// What came of asking the person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It is the person.
    Passed,
    /// The person refused, failed, or did not answer in time.
    Refused,
    /// Nobody was asked, since the system cannot.
    NoPrompt,
    /// The same, because LicketySync's package is not installed.
    NotInstalled,
}

/// The operating system's prompt.
pub trait Prompt: Send + Sync + 'static {
    /// Whether the system would ask, found out without asking. `ask` can
    /// still find that no program is there to show the question.
    fn is_there(&self) -> bool;

    /// Asks the person, for at most `time` and only while `wanted` says so.
    /// `Passed` means that the person has answered just now, for this.
    fn ask(&self, time: Duration, wanted: &dyn Fn() -> bool) -> Outcome;
}

/// A system without a prompt.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPrompt;

impl Prompt for NoPrompt {
    fn is_there(&self) -> bool {
        false
    }

    fn ask(&self, _: Duration, _: &dyn Fn() -> bool) -> Outcome {
        Outcome::NoPrompt
    }
}

/// The one prompt of the device.
pub struct Guard {
    prompt: Box<dyn Prompt>,
    clock: Arc<dyn Clock>,
    /// When the person last refused; held while they are asked.
    refused: Mutex<Option<Duration>>,
}

impl Guard {
    /// The guard with this prompt.
    #[must_use]
    pub fn new(prompt: Box<dyn Prompt>, clock: Arc<dyn Clock>) -> Self {
        Self {
            prompt,
            clock,
            refused: Mutex::default(),
        }
    }

    pub(crate) fn has_prompt(&self) -> bool {
        self.prompt.is_there()
    }

    /// Lets one request of `caller` have a write key, or not. The passphrase
    /// counts only where the prompt found nobody to ask. The caller may be
    /// gone by the time it answers.
    ///
    /// # Errors
    /// `prompt-open`, `too-many`, `prompt-refused`; without a prompt
    /// `needs-command-line`, `wrong-passphrase` or `needs-protection`.
    pub(crate) fn pass(
        &self,
        caller: &Caller,
        keys: &KeyStore,
        passphrase: Option<&Secret>,
    ) -> Answer<()> {
        // The prompt comes first, also when a passphrase was given: only a real
        // question shows whether a program is there to put it to the person.
        match self.ask(caller)? {
            Outcome::Passed => Ok(()),
            Outcome::Refused => Err(ErrorCode::PromptRefused.into()),
            Outcome::NotInstalled if !keys.has_passphrase() => Err(ApiError::needs_package()),
            Outcome::NoPrompt if !keys.has_passphrase() => Err(ErrorCode::NeedsProtection.into()),
            Outcome::NoPrompt | Outcome::NotInstalled => {
                if caller.is_browser() {
                    let mut error = ApiError::new(ErrorCode::NeedsCommandLine);
                    error.details.command = Some("licketysync key show".to_owned());
                    return Err(error);
                }
                let passphrase = passphrase.ok_or(ErrorCode::WrongPassphrase)?;
                Ok(keys.check_passphrase(passphrase)?)
            }
        }
    }

    fn ask(&self, caller: &Caller) -> Answer<Outcome> {
        let mut refused = match self.refused.try_lock() {
            Ok(refused) => refused,
            Err(TryLockError::WouldBlock) => return Err(ErrorCode::PromptOpen.into()),
            Err(TryLockError::Poisoned(held)) => PoisonError::into_inner(held),
        };
        if let Some(at) = *refused
            && self.clock.total() < at.saturating_add(PROMPT_PAUSE)
        {
            return Err(ErrorCode::TooMany.into());
        }
        let outcome = self.prompt.ask(PROMPT_TIME, &|| !caller.is_gone());
        *refused = (outcome == Outcome::Refused).then(|| self.clock.total());
        Ok(outcome)
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod testing {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::{Duration, Mutex, Outcome, Prompt};

    /// A prompt that does as it is told.
    #[derive(Clone)]
    pub(crate) struct FakePrompt {
        /// What it answers; nothing until the request is given up, if `None`.
        pub(crate) answer: Arc<Mutex<Option<Outcome>>>,
        /// How often the person was asked.
        pub(crate) asked: Arc<AtomicUsize>,
        /// Whether the system says that it would ask, whatever comes of it.
        seems_there: Arc<AtomicBool>,
    }

    impl FakePrompt {
        pub(crate) fn new(answer: Option<Outcome>) -> Self {
            Self {
                answer: Arc::new(Mutex::new(answer)),
                asked: Arc::default(),
                seems_there: Arc::default(),
            }
        }

        pub(crate) fn set(&self, answer: Option<Outcome>) {
            *self.answer.lock().unwrap() = answer;
        }

        /// From now on the system says that it would ask.
        pub(crate) fn seems_there(&self) {
            self.seems_there.store(true, Ordering::SeqCst);
        }

        pub(crate) fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }
    }

    impl Prompt for FakePrompt {
        fn is_there(&self) -> bool {
            self.seems_there.load(Ordering::SeqCst)
                || !matches!(
                    *self.answer.lock().unwrap(),
                    Some(Outcome::NoPrompt | Outcome::NotInstalled)
                )
        }

        fn ask(&self, time: Duration, wanted: &dyn Fn() -> bool) -> Outcome {
            assert_eq!(time, Duration::from_secs(60), "local-api.md §9");
            let answer = *self.answer.lock().unwrap();
            if self.is_there() {
                self.asked.fetch_add(1, Ordering::SeqCst);
            }
            answer.unwrap_or_else(|| {
                while wanted() {
                    std::thread::yield_now();
                }
                Outcome::Refused
            })
        }
    }
}
