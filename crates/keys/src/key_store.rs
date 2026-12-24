// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The cryptography of a device's key store (`keys.md` section 8.2,
//! `suites.md` section 2.5; TM-6): the store key, random or made from a
//! passphrase by Argon2id, the sealing of the store's file under a key derived
//! from it, and the file's checksum. The file's layout and its place are the
//! daemon's.

use core::fmt;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::aead::{AeadError, SealError, xchacha_open, xchacha_seal};
use crate::labels::{self, derive_key, labelled_hash};
use crate::rng::RandomFill;
use crate::secret::SecretBytes;
use crate::suite::sizes;

/// The length of a passphrase's salt.
pub const SALT: usize = 16;
/// How much longer than its plaintext a sealed one is.
pub const SEAL_OVERHEAD: usize = sizes::NONCE + sizes::TAG;

/// The parameters that make a store key from a passphrase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    /// `m`, in KiB.
    pub memory: u32,
    /// `t`.
    pub passes: u32,
    /// `p`.
    pub lanes: u32,
}

impl Cost {
    /// What this release makes stores with.
    pub const CURRENT: Self = Self {
        memory: 65_536,
        passes: 3,
        lanes: 4,
    };

    /// Whether a store may ask for this. Below the floor the key would be
    /// weak; above the ceiling a file could ask for memory without limit, or
    /// hours of the device's time.
    #[must_use]
    pub const fn is_accepted(self) -> bool {
        self.memory >= 19_456
            && self.memory <= 1_048_576
            && self.passes >= 2
            && self.passes <= 16
            && self.lanes >= 1
            && self.lanes <= 16
    }

    /// Whether [`Cost::CURRENT`] asks for more, so that the store is sealed
    /// anew the next time its passphrase is there.
    #[must_use]
    pub const fn is_outdated(self) -> bool {
        self.memory < Self::CURRENT.memory || self.passes < Self::CURRENT.passes
    }
}

/// Why a passphrase gave no key. Neither says anything of the passphrase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassphraseError {
    /// The parameters are not ones [`Cost::is_accepted`] accepts.
    Cost,
    /// The device has not enough memory free.
    Memory,
}

impl fmt::Display for PassphraseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Cost => "the passphrase's parameters are out of range",
            Self::Memory => "there is not enough memory to use the passphrase",
        })
    }
}

impl std::error::Error for PassphraseError {}

/// The store key: 32 random bytes that the platform's keystore keeps, or
/// Argon2id's output over the person's passphrase.
pub struct StoreKey(Zeroizing<[u8; sizes::KEY]>);

impl fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoreKey([redacted])")
    }
}

impl StoreKey {
    /// Draws a store key from the caller's randomness.
    #[must_use]
    pub fn generate(rng: &mut RandomFill<'_>) -> Self {
        let mut key = Zeroizing::new([0; sizes::KEY]);
        rng(key.as_mut_slice());
        Self(key)
    }

    /// Takes over what the platform's keystore gave back.
    #[must_use]
    pub fn from_bytes(bytes: Zeroizing<[u8; sizes::KEY]>) -> Self {
        Self(bytes)
    }

    /// The key itself, which goes to the platform's keystore and nowhere else.
    #[must_use]
    pub fn expose(&self) -> &[u8; sizes::KEY] {
        &self.0
    }

    /// Constant-time equality (`suites.md` section 4.2).
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_slice().ct_eq(other.0.as_slice())
    }

    /// Argon2id, version 1.3, over a passphrase. Its memory is asked for
    /// first, so that a refusal is an error and not the end of the process (a
    /// system that promises more than it has may still end it), and is wiped
    /// after use.
    ///
    /// # Errors
    ///
    /// [`PassphraseError`].
    pub fn from_passphrase(
        passphrase: &[u8],
        salt: &[u8; SALT],
        cost: Cost,
    ) -> Result<Self, PassphraseError> {
        if !cost.is_accepted() {
            return Err(PassphraseError::Cost);
        }
        let params = Params::new(cost.memory, cost.passes, cost.lanes, Some(sizes::KEY))
            .map_err(|_| PassphraseError::Cost)?;
        let blocks = params.block_count();
        let mut memory = Zeroizing::new(Vec::new());
        memory
            .try_reserve_exact(blocks)
            .map_err(|_| PassphraseError::Memory)?;
        memory.resize(blocks, Block::new());
        let mut key = Zeroizing::new([0; sizes::KEY]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                passphrase,
                salt,
                key.as_mut_slice(),
                memory.as_mut_slice(),
            )
            .map_err(|_| PassphraseError::Cost)?;
        Ok(Self(key))
    }

    /// Seals the store's contents and binds them to `head`, the clear bytes
    /// before them: `nonce || ciphertext || tag`, the nonce fresh from the
    /// caller's randomness each time.
    ///
    /// # Errors
    ///
    /// [`SealError`].
    pub fn seal(
        &self,
        rng: &mut RandomFill<'_>,
        head: &[u8],
        contents: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        let mut nonce = [0; sizes::NONCE];
        rng(&mut nonce);
        let key = derive_key(labels::KEY_KEY_STORE, &self.0);
        let sealed = xchacha_seal(&key, &nonce, head, contents)?;
        Ok([nonce.as_slice(), &sealed].concat())
    }

    /// Opens what [`StoreKey::seal`] made under the same key and `head`.
    ///
    /// # Errors
    ///
    /// [`AeadError`] for another key and for a change to any byte alike.
    pub fn open(&self, head: &[u8], sealed: &[u8]) -> Result<SecretBytes, AeadError> {
        let (nonce, sealed) = sealed
            .split_first_chunk::<{ sizes::NONCE }>()
            .ok_or(AeadError)?;
        let key = derive_key(labels::KEY_KEY_STORE, &self.0);
        xchacha_open(&key, nonce, head, sealed)
    }
}

/// The checksum at the file's end, over everything before it. It tells
/// damage from a wrong passphrase and protects nothing: whoever can write the
/// file can write its checksum too, and is stopped by the seal.
#[must_use]
pub fn checksum(file: &[u8]) -> [u8; 32] {
    labelled_hash(labels::HASH_KEY_STORE, &[file])
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
mod tests {
    use super::*;

    fn key(byte: u8) -> StoreKey {
        StoreKey::from_bytes(Zeroizing::new([byte; 32]))
    }

    #[test]
    fn a_seal_binds_key_head_and_every_byte_and_never_repeats_a_nonce() {
        let mut next = 0;
        let mut rng = |out: &mut [u8]| {
            next += 1;
            out.fill(next);
        };
        let sealed = key(1).seal(&mut rng, b"head", b"contents").unwrap();
        assert_eq!(sealed.len(), b"contents".len() + SEAL_OVERHEAD);
        let again = key(1).seal(&mut rng, b"head", b"contents").unwrap();
        assert_ne!(sealed[..sizes::NONCE], again[..sizes::NONCE]);
        let opened = key(1).open(b"head", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"contents");
        assert!(key(2).open(b"head", &sealed).is_err());
        assert!(key(1).open(b"hea", &sealed).is_err());
        assert!(key(1).open(b"head", &sealed[..sizes::NONCE - 1]).is_err());
        for at in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[at] ^= 1;
            assert!(key(1).open(b"head", &bad).is_err(), "byte {at}");
        }
    }

    #[test]
    fn a_cost_out_of_range_derives_nothing() {
        let fit = |memory, passes, lanes| {
            Cost {
                memory,
                passes,
                lanes,
            }
            .is_accepted()
        };
        assert!(Cost::CURRENT.is_accepted());
        for (memory, passes, lanes, accepted) in [
            (19_456, 2, 1, true),
            (1_048_576, 16, 16, true),
            (19_455, 2, 1, false),
            (1_048_577, 2, 1, false),
            (19_456, 1, 1, false),
            (19_456, 17, 1, false),
            (19_456, 2, 0, false),
            (19_456, 2, 17, false),
        ] {
            assert_eq!(
                fit(memory, passes, lanes),
                accepted,
                "{memory} {passes} {lanes}"
            );
        }
        let weak = Cost {
            passes: 1,
            ..Cost::CURRENT
        };
        let refused = StoreKey::from_passphrase(b"x", &[0; SALT], weak);
        assert_eq!(refused.unwrap_err(), PassphraseError::Cost);
    }

    #[test]
    fn a_lower_cost_is_outdated_and_a_higher_one_is_not() {
        let now = Cost::CURRENT;
        assert!(!now.is_outdated());
        for (memory, passes, outdated) in [
            (now.memory - 1, now.passes, true),
            (now.memory, now.passes - 1, true),
            (now.memory + 1, now.passes + 1, false),
        ] {
            let cost = Cost {
                memory,
                passes,
                lanes: 1,
            };
            assert_eq!(cost.is_outdated(), outdated, "{cost:?}");
        }
    }

    #[test]
    fn tm_6_a_store_key_prints_nothing_and_compares() {
        assert_eq!(format!("{:?}", key(7)), "StoreKey([redacted])");
        assert!(bool::from(key(7).ct_eq(&key(7))));
        assert!(!bool::from(key(7).ct_eq(&key(8))));
        let drawn = StoreKey::generate(&mut |out| out.fill(9));
        assert_eq!(drawn.expose(), &[9; 32]);
        for error in [PassphraseError::Cost, PassphraseError::Memory] {
            assert_ne!(error.to_string(), "");
        }
    }
}
