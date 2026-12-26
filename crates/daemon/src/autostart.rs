// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Starting when the person signs in (`spec/local-api.md` §7.1.1). What
//! starts is only ever the running program with its own data directory: no
//! request names another.

use std::path::PathBuf;

use licketysync_api::service::{SignInStart, SignInState};

use crate::service::Answer;

#[cfg(target_os = "linux")]
mod entry;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod manager;
#[cfg(target_os = "linux")]
pub(crate) mod record;
#[cfg(all(test, target_os = "linux"))]
mod tests;

#[cfg(target_os = "linux")]
pub(crate) use entry::Files;
#[cfg(target_os = "linux")]
pub use linux::{Running, SystemStart};
#[cfg(target_os = "linux")]
pub use record::{Account, Unusable};

/// What starts the service when the person signs in.
pub trait Autostart: Send + Sync + 'static {
    /// How it is now, as the system has it.
    ///
    /// # Errors
    /// `cannot-start-at-sign-in` when the system does not say.
    fn look(&self) -> Answer<SignInStart>;

    /// Turns it on or off, and answers how it is then. `folders` are those
    /// that sync, which hold nothing that decides on it.
    ///
    /// # Errors
    /// `cannot-start-at-sign-in`: it is then as it was, or off; or on, when
    /// the system stopped answering halfway.
    fn set(&self, on: bool, folders: &[PathBuf]) -> Answer<SignInStart>;

    /// Turns it off for good and removes what LicketySync wrote for it, if it
    /// is for this data directory. No service may run.
    ///
    /// # Errors
    /// `cannot-start-at-sign-in` when it may still start.
    fn forget(&self) -> Answer<()>;

    /// Whether there is something that [`Self::forget`] would remove, or
    /// cannot tell whose it is.
    fn is_left(&self) -> bool;
}

/// A system that starts nothing.
pub struct NoAutostart;

impl Autostart for NoAutostart {
    fn look(&self) -> Answer<SignInStart> {
        Ok(is(SignInState::Unavailable))
    }

    fn set(&self, on: bool, _: &[PathBuf]) -> Answer<SignInStart> {
        if on {
            Err(licketysync_api::ErrorCode::NotSupported.into())
        } else {
            self.look()
        }
    }

    fn forget(&self) -> Answer<()> {
        Ok(())
    }

    fn is_left(&self) -> bool {
        false
    }
}

/// One that remembers, for tests.
#[cfg(all(test, target_os = "linux"))]
#[derive(Clone, Default)]
pub(crate) struct FakeAutostart {
    pub(crate) on: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The directory that no folder may hold.
    pub(crate) dir: PathBuf,
    /// Whether it fails once it has done what was asked.
    pub(crate) fails: bool,
}

#[cfg(all(test, target_os = "linux"))]
impl Autostart for FakeAutostart {
    fn look(&self) -> Answer<SignInStart> {
        let on = self.on.load(std::sync::atomic::Ordering::SeqCst);
        Ok(is(if on {
            SignInState::On
        } else {
            SignInState::Off
        }))
    }

    fn set(&self, on: bool, folders: &[PathBuf]) -> Answer<SignInStart> {
        let roots = folders.iter().map(PathBuf::as_path);
        if on && crate::places::Places::touches(&self.dir, roots) {
            return Err(licketysync_api::ErrorCode::CannotStartAtSignIn.into());
        }
        self.on.store(on, std::sync::atomic::Ordering::SeqCst);
        if self.fails {
            return Err(licketysync_api::ErrorCode::CannotStartAtSignIn.into());
        }
        self.look()
    }

    fn forget(&self) -> Answer<()> {
        // Unlike a change, one that fails here leaves it on.
        if self.fails {
            return Err(licketysync_api::ErrorCode::CannotStartAtSignIn.into());
        }
        self.set(false, &[]).map(drop)
    }

    fn is_left(&self) -> bool {
        self.on.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// An answer of a state alone.
pub(crate) const fn is(state: SignInState) -> SignInStart {
    SignInStart { state, other: None }
}
