// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `licketysync forget-this-computer` (`spec/local-api.md` §7.1.2): what
//! LicketySync keeps on this computer for one person, found and then erased,
//! by the command itself while no service runs. No request of the local API
//! does it, so that nothing that can only talk to the service can.
//!
//! Only files that LicketySync makes are removed, each by its name and only
//! where it is a plain file of the person's own, and a directory only once it
//! is empty, in the directories that were looked at, whatever their paths lead
//! to by then. Nothing in a synced folder is touched. What says that there is
//! something to erase goes last, so an erasure cut short at any moment is
//! finished by the next one.

use std::path::PathBuf;

#[cfg(all(unix, test))]
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "the tests are Linux's")
)]
pub(crate) mod cut;
#[cfg(all(test, target_os = "linux"))]
mod tests;
#[cfg(unix)]
mod unix;

#[cfg(unix)]
pub use unix::Forgetting;
#[cfg(unix)]
pub(crate) use unix::remove_own;

/// What the key that opens the folder keys is called in the system's own store
/// of passwords, for the person to see.
pub const KEYRING_ENTRY: &str = "LicketySync: opens your folder keys";

/// What there is to erase, and what stays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The data directory, all of whose files of LicketySync's go.
    pub data_dir: PathBuf,
    /// Whether it has any; else only the start at sign-in is left.
    pub data: bool,
    /// Whether there is a start at sign-in for this data directory, or
    /// something left of one.
    pub start: bool,
    /// Whether folder keys are there.
    pub keys: bool,
    /// What becomes of the entries that open them in the system's own store of
    /// passwords; none when it is not known to have one.
    pub keyring: Vec<Entry>,
    /// The folders; `None` when the list cannot be read.
    pub folders: Option<Vec<KnownFolder>>,
    /// The settings file, if there is one.
    pub settings: Option<FoundSettings>,
}

/// An entry in the system's own store of passwords.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// It goes too.
    Goes,
    /// It stays, since it also opens the keys in this other data directory.
    Shared(PathBuf),
}

/// A folder of this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownFolder {
    /// Its name here.
    pub name: String,
    /// Where it is, and stays.
    pub path: PathBuf,
    /// Whether this device has its write key.
    pub full_control: bool,
    /// When another device that said it has the write key last had the folder
    /// open, in milliseconds since 1970; `None` when none ever did.
    pub other_seen: Option<u64>,
}

/// The settings file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundSettings {
    /// Where it is.
    pub path: PathBuf,
    /// Why it stays, if it does.
    pub stays: Option<Stays>,
}

/// Why the settings file stays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stays {
    /// Another program keeps it: it or its directory is a link, or it is not
    /// the person's to change.
    Managed,
    /// It is in a synced folder, so it would go on every device.
    Synced,
    /// The folders are not known, so it may be in one.
    MaybeSynced,
}

/// How an erasure went.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Erased {
    /// Whether keys or settings are still there that should have gone.
    pub remains: bool,
    /// The data directory, if it is still there.
    pub kept: Option<PathBuf>,
    /// What could not be done, in words, and what to do about it.
    pub failed: Vec<String>,
}
