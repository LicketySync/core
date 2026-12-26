// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The service itself, and its key store (sections 5 and 7.1).

use crate::secret::Secret;

words! {
    /// The state of the store that holds this device's folder keys.
    pub enum KeyStoreState {
        /// Keys can be used.
        Open = "open",
        /// It needs its passphrase, or the keyring that has its key.
        Locked = "locked",
        /// There is none yet: no platform keystore and no passphrase.
        Missing = "missing",
    }

    /// What opens the key store.
    pub enum KeyStoreLock {
        /// The platform's keystore, which lets the person in by itself.
        Keyring = "keyring",
        /// The person's passphrase, after each start.
        Passphrase = "passphrase",
    }

    /// What became of an update that put another program in the running one's
    /// place.
    pub enum UpdateState {
        /// A restart starts it.
        Ready = "ready",
        /// It runs once the person has stopped the service and opened it
        /// again: this system has no restart.
        Reopen = "reopen",
        /// The system could not start it, so the program before goes on.
        Failed = "failed",
    }

    /// Whether the system starts the service when the person signs in.
    pub enum SignInState {
        /// It starts this program with this data directory.
        On = "on",
        /// Nobody turned it on.
        Off = "off",
        /// It was turned off in the system's own settings.
        OffInSystem = "off-in-system",
        /// Something else starts: another copy of the program, or this one
        /// with another data directory.
        AnotherCopy = "another-copy",
        /// This system has nothing that would start it.
        Unavailable = "unavailable",
    }
}

answers! {
    /// The service and this device.
    pub struct ServiceInfo {
        /// The program's version.
        pub version: String,
        /// The operating system: `linux`, `windows` or `macos`.
        pub platform: String,
        /// This device's name.
        pub device_name: String,
        /// This device's ID, once its keys are made.
        pub device_id: Option<String>,
        /// The key store's state.
        pub key_store: KeyStoreState,
        /// What opens the key store, open or locked; missing while nothing
        /// does.
        pub key_store_lock: Option<KeyStoreLock>,
        /// Whether the system says that it would ask the person before a write
        /// key is shown. Asking may still find no program to ask with.
        pub prompt: bool,
        /// Whether the first-run setup is answered.
        pub setup_answered: bool,
        /// The update that has come since the start, if one has.
        pub update: Option<UpdateState>,
        /// Set when the data is made up, for trying the program out.
        pub stand_in: Option<bool>,
    }

    /// The start at sign-in, as the system has it.
    pub struct SignInStart {
        /// Its state.
        pub state: SignInState,
        /// For `another-copy`: the path of the program, of its data directory
        /// or of the system's entry, whichever is not this service's.
        pub other: Option<String>,
    }

    /// The request is done.
    #[derive(Default)]
    pub struct Done {}
}

impl ServiceInfo {
    /// Whether the end of the service locks keys that then need the
    /// passphrase again.
    #[must_use]
    pub fn end_locks_keys(&self) -> bool {
        self.key_store == KeyStoreState::Open
            && self.key_store_lock == Some(KeyStoreLock::Passphrase)
    }
}

requests! {
    /// Unlocks the key store.
    pub struct UnlockKeyStore {
        /// Its passphrase; none for a keyring, which asks the person itself.
        pub passphrase: Option<Secret>,
    }

    /// Turns the start at sign-in on or off. What starts is always the
    /// program that answers, so none is named.
    pub struct SetSignInStart {
        /// Whether the system starts the service when the person signs in.
        pub on: bool,
    }

    /// Sets the key store's passphrase.
    pub struct SetPassphrase {
        /// The passphrase until now, required if there is one.
        pub old: Option<Secret>,
        /// The passphrase from now on.
        pub new: Secret,
    }
}
