// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Where the platform keeps the store key, behind a trait so that no test
//! touches the person's own keys (`keys.md` §8.2).

use std::fmt;

use licketysync_keys::key_store::StoreKey;

use super::format::StoreId;

/// The platform's keystore gives no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailable {
    /// There is none, or it did not answer in time.
    Absent,
    /// It is locked, or the person did not let LicketySync in.
    Locked,
}

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Absent => "the system's own store of passwords gives no answer",
            Self::Locked => "the system's own store of passwords is locked",
        })
    }
}

impl std::error::Error for Unavailable {}

/// Whether the platform may ask the person to let LicketySync in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asking {
    /// It may: the person is waiting for it.
    Allowed,
    /// It may not: nobody asked for anything.
    Not,
}

/// The platform's keystore, which holds store keys by their names. Calls may
/// block, for a limited time.
pub trait PlatformKeys: Send + Sync + 'static {
    /// The key of that name, `None` when there is none.
    ///
    /// # Errors
    /// [`Unavailable`].
    fn get(&self, id: &StoreId, asking: Asking) -> Result<Option<StoreKey>, Unavailable>;

    /// Keeps a key under a name.
    ///
    /// # Errors
    /// [`Unavailable`]; the key may then be there or not.
    fn put(&self, id: &StoreId, key: &StoreKey, asking: Asking) -> Result<(), Unavailable>;

    /// Forgets the key of that name, if there is one.
    ///
    /// # Errors
    /// [`Unavailable`], unless it is certain that there is none any more.
    fn remove(&self, id: &StoreId, asking: Asking) -> Result<(), Unavailable>;
}

/// A system without a keystore: a passphrase takes its place.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPlatformKeys;

impl PlatformKeys for NoPlatformKeys {
    fn get(&self, _: &StoreId, _: Asking) -> Result<Option<StoreKey>, Unavailable> {
        Err(Unavailable::Absent)
    }

    fn put(&self, _: &StoreId, _: &StoreKey, _: Asking) -> Result<(), Unavailable> {
        Err(Unavailable::Absent)
    }

    fn remove(&self, _: &StoreId, _: Asking) -> Result<(), Unavailable> {
        Err(Unavailable::Absent)
    }
}
