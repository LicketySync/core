// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Folder keys (`keys.md` sections 1, 2.1 and 8.2): the write secret and its
//! derivation tree, the three tiers, the folder's verification key and ID, and
//! the stored form of a folder key.
//!
//! A folder is its write secret. Everything else derives from it in one
//! direction only, so each tier's key holds exactly what that tier may do:
//!
//! - a [`WriteKey`] holds `ws` and derives the folder's ML-DSA-65 key pair,
//!   its data key and through it every other key;
//! - a [`ReadKey`] holds the folder ID and `dk`: it verifies and decrypts but
//!   cannot sign;
//! - a [`SealedKey`] holds the folder ID and `ak`: it verifies and relays
//!   ciphertext it cannot open.
//!
//! A read or sealed key names its folder by the ID alone, which is the hash of
//! the 1 952-byte verification key: the key itself comes from a peer or from
//! the device's own copy, and is taken only when it hashes to the ID
//! ([`FolderKey::learn_verifying_key`], `keys.md` 1.4). From then on every
//! holder verifies every update ([`FolderVerifier`]). There is no owner,
//! no per-person key and no record of who holds which key: holding a key is
//! the access. A holder derives the lower keys from its own
//! ([`FolderKey::lowered`]). A read or sealed key is made only from a write
//! key or from a payload (a key string, the stored form), never from loose
//! halves: the chunk keys, the record keys and the handshake keys
//! ([`crate::chunk::ChunkKeys`], [`crate::sealed_meta::RecordKeys`],
//! [`crate::handshake`]) are built from these keys, so they always pair a key
//! with the folder ID it belongs to.

use core::fmt;

use zeroize::Zeroizing;

use crate::ids::FolderId;
use crate::labels::{self, derive_key, labelled_hash};
use crate::mldsa::{PublicKey, SecretKey};
use crate::rng::RandomFill;
use crate::secret::{AccessKey, DataKey, SecretBytes, WriteSecret};
use crate::sig::Signing;
use crate::suite::{Suite, SuiteError, Tier, sizes};

/// Why key material could not be read: a key string's payload or a stored
/// key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// A stored key with no bytes at all.
    Empty,
    /// The payload is not the length its tier has under its suite (for suite
    /// 1, 34 for write and 66 for read and sealed), or is too short to hold a
    /// suite.
    Length {
        /// The tier's length under suite 1.
        expected: usize,
        /// The length found.
        found: usize,
    },
    /// The suite is 0.
    Suite(SuiteError),
    /// A suite this release does not implement: "this key needs a newer
    /// release of LicketySync" (`keys.md` 0.1, 6.1).
    UnimplementedSuite(u16),
    /// Another test version's key (`suites.md` 1.1); the folder is shared again
    /// under a new one.
    TestVersion(u16),
    /// A verification key is not 1 952 bytes; the length found.
    VerifyingKeyLength(usize),
    /// A verification key does not hash to the folder ID (`keys.md` 1.4).
    VerifyingKeyMismatch,
    /// The cryptography library could not hold or derive an ML-DSA-65 key,
    /// for want of memory, say. It says nothing about the key.
    Library,
    /// A stored key's tier byte is not 1, 2 or 3.
    Tier(u8),
    /// A key cannot be lowered to a tier above its own.
    NotLower {
        /// The key's own tier.
        own: Tier,
        /// The tier asked for.
        wanted: Tier,
    },
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the stored key is empty"),
            Self::Length { expected, found } => {
                let unit = if *found == 1 { "byte" } else { "bytes" };
                write!(f, "key material is {found} {unit}, not {expected}")
            }
            Self::Suite(e) => write!(f, "{e}"),
            Self::UnimplementedSuite(_) => {
                f.write_str("this key needs a newer release of LicketySync")
            }
            Self::TestVersion(_) => {
                f.write_str("another test version of LicketySync made this key")
            }
            Self::VerifyingKeyLength(n) => write!(
                f,
                "the folder's verification key is {n} bytes, not {}",
                sizes::ML_DSA_65_PK
            ),
            Self::VerifyingKeyMismatch => {
                f.write_str("the verification key does not hash to the folder ID")
            }
            Self::Library => f.write_str("the cryptography library could not make the key"),
            Self::Tier(t) => write!(f, "tier {t} is not a key tier"),
            Self::NotLower { own, wanted } => {
                write!(f, "a {own:?} key cannot give a {wanted:?} key")
            }
        }
    }
}

impl std::error::Error for KeyError {}

/// Requires that this release opens folders under `suite`.
fn implemented(suite: Suite) -> Result<Suite, KeyError> {
    if suite.is_for_folders() {
        Ok(suite)
    } else if suite.is_test() {
        Err(KeyError::TestVersion(suite.as_u16()))
    } else {
        Err(KeyError::UnimplementedSuite(suite.as_u16()))
    }
}

/// `folder_id = H("licketysync/v1/hash/id/folder", be16(suite) || folder_vk)`
/// (`keys.md` 0.3, 2.1).
fn folder_id_of(suite: Suite, vk: &[u8; sizes::ML_DSA_65_PK]) -> FolderId {
    FolderId(labelled_hash(labels::HASH_ID_FOLDER, &[&suite.be16(), vk]))
}

/// What verifies a folder's index records and cleanups
/// ([`FolderVerifier::verify_record`]): the suite, the folder's ML-DSA-65
/// verification key `folder_vk`, and the folder ID that is its hash. Made only
/// from a write secret or from a key that hashed to the ID. Cloning shares the
/// key.
#[derive(Clone, PartialEq, Eq)]
pub struct FolderVerifier {
    suite: Suite,
    vk: PublicKey,
    folder_id: FolderId,
}

impl fmt::Debug for FolderVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FolderVerifier(suite {}, {})",
            self.suite.as_u16(),
            self.folder_id
        )
    }
}

impl FolderVerifier {
    /// Checks a verification key received from a peer or read from a store
    /// against the ID and suite of the device's own folder key (`keys.md`
    /// 1.4): exactly 1 952 bytes, judged before any crate sees them, whose
    /// hash is `folder_id`.
    ///
    /// # Errors
    ///
    /// [`KeyError::UnimplementedSuite`], [`KeyError::VerifyingKeyLength`],
    /// [`KeyError::VerifyingKeyMismatch`], in that order, and
    /// [`KeyError::Library`], which is no fault of the key.
    pub fn check(suite: Suite, folder_id: FolderId, vk: &[u8]) -> Result<FolderVerifier, KeyError> {
        let suite = implemented(suite)?;
        let vk: &[u8; sizes::ML_DSA_65_PK] = vk
            .try_into()
            .map_err(|_| KeyError::VerifyingKeyLength(vk.len()))?;
        if folder_id_of(suite, vk) != folder_id {
            return Err(KeyError::VerifyingKeyMismatch);
        }
        Ok(FolderVerifier {
            suite,
            vk: PublicKey::from_bytes(vk).ok_or(KeyError::Library)?,
            folder_id,
        })
    }

    /// The folder's suite.
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The folder's verification key, its 1 952 public bytes.
    #[must_use]
    pub fn verifying_key(&self) -> &[u8; sizes::ML_DSA_65_PK] {
        self.vk.as_bytes()
    }

    /// The folder ID (`keys.md` 0.3, 2.1).
    #[must_use]
    pub fn folder_id(&self) -> FolderId {
        self.folder_id
    }

    /// The verification key, for this crate's verifying functions.
    pub(crate) fn key(&self) -> &PublicKey {
        &self.vk
    }
}

/// What a read or sealed key carries in public: the suite and the folder ID,
/// and the verifier once the verification key is known (`keys.md` 1.4).
#[derive(Clone)]
struct Named {
    suite: Suite,
    folder_id: FolderId,
    verifier: Option<FolderVerifier>,
}

impl Named {
    fn known(verifier: &FolderVerifier) -> Named {
        Named {
            suite: verifier.suite,
            folder_id: verifier.folder_id,
            verifier: Some(verifier.clone()),
        }
    }
}

/// The write key (`keys.md` 1.1, 1.3): the write secret and what it derives.
/// It signs index records and cleanups and can give out every tier.
/// Zeroized on drop; its `Debug` names only the folder.
pub struct WriteKey {
    secret: WriteSecret,
    signing: SecretKey,
    verifier: FolderVerifier,
    data_key: DataKey,
}

impl fmt::Debug for WriteKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WriteKey({}, [redacted])", self.verifier.folder_id)
    }
}

impl WriteKey {
    /// A new folder (`keys.md` 7.1): 32 fresh bytes from the caller's
    /// randomness, drawn straight into the write secret, under
    /// [`Suite::FOLDER`].
    ///
    /// # Errors
    ///
    /// [`KeyError::Library`].
    pub fn generate(rng: &mut RandomFill<'_>) -> Result<WriteKey, KeyError> {
        WriteKey::derive(
            Suite::FOLDER,
            WriteSecret::generate(rng),
            Signing::default(),
        )
    }

    /// The write key of `secret` under `suite` (a key the caller holds as
    /// bytes). The derivations are those of `keys.md` 1.2: the signing seed
    /// `derive_key("licketysync/v1/folder/ml-dsa-65", ws)`, which FIPS 204's
    /// key generation expands into the key pair, and `dk = derive_key("licketysync/v1/folder/data-key", ws)`.
    ///
    /// # Errors
    ///
    /// [`KeyError::UnimplementedSuite`] for a suite this release does not
    /// implement, [`KeyError::Library`].
    pub fn from_secret(suite: Suite, secret: WriteSecret) -> Result<WriteKey, KeyError> {
        WriteKey::derive(implemented(suite)?, secret, Signing::default())
    }

    /// The same key, signing as `signing` says: the runtime's choice
    /// ([`Signing`]), hedged until made.
    ///
    /// # Errors
    ///
    /// [`KeyError::Library`].
    pub fn with_signing(self, signing: Signing) -> Result<WriteKey, KeyError> {
        if self.signing.signing() == signing {
            return Ok(self);
        }
        WriteKey::derive(self.verifier.suite, self.secret, signing)
    }

    /// The derivation, for an implemented suite.
    fn derive(suite: Suite, secret: WriteSecret, signing: Signing) -> Result<WriteKey, KeyError> {
        let seed = derive_key(labels::FOLDER_ML_DSA_65, secret.expose());
        let signing = SecretKey::from_seed(&seed, signing).ok_or(KeyError::Library)?;
        let vk = signing.public().clone();
        Ok(WriteKey {
            data_key: secret.data_key(),
            secret,
            verifier: FolderVerifier {
                suite,
                folder_id: folder_id_of(suite, vk.as_bytes()),
                vk,
            },
            signing,
        })
    }

    /// The write secret. It leaves a device only as the write key string or
    /// words, or the stored form (`keys.md` 1.1); outside this crate it only
    /// compares in constant time.
    #[must_use]
    pub fn secret(&self) -> &WriteSecret {
        &self.secret
    }

    /// The suite, verification key and folder ID.
    #[must_use]
    pub fn verifier(&self) -> &FolderVerifier {
        &self.verifier
    }

    /// The data key.
    #[must_use]
    pub fn data_key(&self) -> &DataKey {
        &self.data_key
    }

    /// The folder's signing key, for this crate's signing functions.
    pub(crate) fn signing_key(&self) -> &SecretKey {
        &self.signing
    }

    /// The read key this write key gives.
    #[must_use]
    pub fn read_key(&self) -> ReadKey {
        ReadKey {
            named: Named::known(&self.verifier),
            data_key: self.secret.data_key(),
        }
    }

    /// The sealed key this write key gives.
    #[must_use]
    pub fn sealed_key(&self) -> SealedKey {
        SealedKey {
            named: Named::known(&self.verifier),
            access_key: self.data_key.access_key(),
        }
    }
}

/// The read key (`keys.md` 1.3): the folder ID and the data key. Once it knows
/// the verification key it verifies every record; it decrypts contents, names and structure, and
/// cannot sign. Zeroized on drop; its `Debug` names only the folder.
pub struct ReadKey {
    named: Named,
    data_key: DataKey,
}

impl fmt::Debug for ReadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReadKey({}, [redacted])", self.named.folder_id)
    }
}

impl ReadKey {
    /// The folder ID.
    #[must_use]
    pub fn folder_id(&self) -> FolderId {
        self.named.folder_id
    }

    /// The folder's verifier, once the verification key is known.
    #[must_use]
    pub fn verifier(&self) -> Option<&FolderVerifier> {
        self.named.verifier.as_ref()
    }

    /// The data key.
    #[must_use]
    pub fn data_key(&self) -> &DataKey {
        &self.data_key
    }

    /// The sealed key this read key gives.
    #[must_use]
    pub fn sealed_key(&self) -> SealedKey {
        SealedKey {
            named: self.named.clone(),
            access_key: self.data_key.access_key(),
        }
    }
}

/// The sealed key (`keys.md` 1.3): the folder ID and the access key. Once it
/// knows the verification key it verifies every record and every chunk against the hashes the signed
/// records name, and stores, serves and relays ciphertext it cannot open.
/// Zeroized on drop; its `Debug` names only the folder.
pub struct SealedKey {
    named: Named,
    access_key: AccessKey,
}

impl fmt::Debug for SealedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealedKey({}, [redacted])", self.named.folder_id)
    }
}

impl SealedKey {
    /// The folder ID.
    #[must_use]
    pub fn folder_id(&self) -> FolderId {
        self.named.folder_id
    }

    /// The folder's verifier, once the verification key is known.
    #[must_use]
    pub fn verifier(&self) -> Option<&FolderVerifier> {
        self.named.verifier.as_ref()
    }

    /// The access key, for the handshake keys.
    pub(crate) fn access_key(&self) -> &AccessKey {
        &self.access_key
    }
}

/// The one key a device holds for a folder, at its tier. A device holds one
/// key per folder (`keys.md` 8.2).
#[derive(Debug)]
pub enum FolderKey {
    /// The write key, boxed: it is twice the size of the others.
    Write(Box<WriteKey>),
    /// The read key.
    Read(ReadKey),
    /// The sealed key.
    Sealed(SealedKey),
}

impl From<WriteKey> for FolderKey {
    fn from(key: WriteKey) -> Self {
        FolderKey::Write(Box::new(key))
    }
}

impl From<ReadKey> for FolderKey {
    fn from(key: ReadKey) -> Self {
        FolderKey::Read(key)
    }
}

impl From<SealedKey> for FolderKey {
    fn from(key: SealedKey) -> Self {
        FolderKey::Sealed(key)
    }
}

/// The payload length of each tier under suite 1 and the test versions'
/// numbers, which share its sizes (`keys.md` 6.1).
pub(crate) fn payload_len(tier: Tier) -> usize {
    match tier {
        Tier::Write => sizes::WRITE_PAYLOAD,
        Tier::Read => sizes::READ_PAYLOAD,
        Tier::Sealed => sizes::SEALED_PAYLOAD,
    }
}

/// A read or sealed payload after its suite: the folder ID and the 32-byte
/// secret, if `rest` is exactly that long.
fn id_and_secret(rest: &[u8]) -> Option<(&[u8; sizes::ID], &[u8; sizes::KEY])> {
    let (id, secret) = rest.split_first_chunk::<{ sizes::ID }>()?;
    Some((id, secret.try_into().ok()?))
}

impl FolderKey {
    /// The key's tier.
    #[must_use]
    pub fn tier(&self) -> Tier {
        match self {
            FolderKey::Write(_) => Tier::Write,
            FolderKey::Read(_) => Tier::Read,
            FolderKey::Sealed(_) => Tier::Sealed,
        }
    }

    /// The folder's suite.
    #[must_use]
    pub fn suite(&self) -> Suite {
        match self {
            FolderKey::Write(k) => k.verifier.suite,
            FolderKey::Read(k) => k.named.suite,
            FolderKey::Sealed(k) => k.named.suite,
        }
    }

    /// The folder ID.
    #[must_use]
    pub fn folder_id(&self) -> FolderId {
        match self {
            FolderKey::Write(k) => k.verifier.folder_id,
            FolderKey::Read(k) => k.named.folder_id,
            FolderKey::Sealed(k) => k.named.folder_id,
        }
    }

    /// The folder's verifier: always there for a write key, which derives the
    /// verification key, and for a key lowered from one that knows it; `None`
    /// for a read or sealed key read from a key string or the key store until
    /// [`FolderKey::learn_verifying_key`] took the key.
    #[must_use]
    pub fn verifier(&self) -> Option<&FolderVerifier> {
        match self {
            FolderKey::Write(k) => Some(&k.verifier),
            FolderKey::Read(k) => k.verifier(),
            FolderKey::Sealed(k) => k.verifier(),
        }
    }

    /// Takes the folder's verification key, from a peer or from a stored
    /// copy, after [`FolderVerifier::check`] against this key's own folder ID
    /// and suite (`keys.md` 1.4). A key refused changes nothing.
    ///
    /// # Errors
    ///
    /// As [`FolderVerifier::check`].
    pub fn learn_verifying_key(&mut self, vk: &[u8]) -> Result<(), KeyError> {
        let verifier = FolderVerifier::check(self.suite(), self.folder_id(), vk)?;
        let _same_folder = self.learn(&verifier);
        Ok(())
    }

    /// Takes a verification key that was checked before. `false`, and nothing
    /// changes, when it is of another folder.
    #[must_use]
    pub fn learn(&mut self, verifier: &FolderVerifier) -> bool {
        // The ID is a hash of the suite too (`keys.md` 2.1).
        if verifier.folder_id != self.folder_id() {
            return false;
        }
        match self {
            FolderKey::Write(_) => {}
            FolderKey::Read(k) => k.named.verifier = Some(verifier.clone()),
            FolderKey::Sealed(k) => k.named.verifier = Some(verifier.clone()),
        }
        true
    }

    /// The same key, whose write key, if it is one, signs as `signing` says
    /// ([`WriteKey::with_signing`]).
    ///
    /// # Errors
    ///
    /// [`KeyError::Library`].
    pub fn with_signing(self, signing: Signing) -> Result<FolderKey, KeyError> {
        match self {
            FolderKey::Write(k) => Ok(FolderKey::from(k.with_signing(signing)?)),
            key @ (FolderKey::Read(_) | FolderKey::Sealed(_)) => Ok(key),
        }
    }

    /// The data key, for the write and read tiers.
    #[must_use]
    pub fn data_key(&self) -> Option<&DataKey> {
        match self {
            FolderKey::Write(k) => Some(&k.data_key),
            FolderKey::Read(k) => Some(&k.data_key),
            FolderKey::Sealed(_) => None,
        }
    }

    /// The write key, for the write tier.
    #[must_use]
    pub fn write_key(&self) -> Option<&WriteKey> {
        match self {
            FolderKey::Write(k) => Some(k),
            FolderKey::Read(_) | FolderKey::Sealed(_) => None,
        }
    }

    /// The key this one gives at `tier`, its own or a lower one (`keys.md`
    /// 1.3: any holder can hand out its own tier or a lower one). A key at
    /// its own tier is a second copy, made in place.
    ///
    /// # Errors
    ///
    /// [`KeyError::NotLower`] for a tier above the key's own,
    /// [`KeyError::Library`].
    pub fn lowered(&self, tier: Tier) -> Result<FolderKey, KeyError> {
        match (self, tier) {
            (FolderKey::Write(k), Tier::Write) => Ok(FolderKey::from(WriteKey::derive(
                k.verifier.suite,
                WriteSecret::fill_with(|out| *out = *k.secret.expose()),
                k.signing.signing(),
            )?)),
            (FolderKey::Write(k), Tier::Read) => Ok(FolderKey::Read(k.read_key())),
            (FolderKey::Write(k), Tier::Sealed) => Ok(FolderKey::Sealed(k.sealed_key())),
            (FolderKey::Read(k), Tier::Read) => Ok(FolderKey::Read(ReadKey {
                named: k.named.clone(),
                data_key: DataKey::fill_with(|out| *out = *k.data_key.expose()),
            })),
            (FolderKey::Read(k), Tier::Sealed) => Ok(FolderKey::Sealed(k.sealed_key())),
            (FolderKey::Sealed(k), Tier::Sealed) => Ok(FolderKey::Sealed(SealedKey {
                named: k.named.clone(),
                access_key: AccessKey::fill_with(|out| *out = *k.access_key.expose()),
            })),
            (FolderKey::Read(_) | FolderKey::Sealed(_), Tier::Write)
            | (FolderKey::Sealed(_), Tier::Read) => Err(KeyError::NotLower {
                own: self.tier(),
                wanted: tier,
            }),
        }
    }

    /// The key string payload (`keys.md` 6.1): `be16(suite) || ws` for write,
    /// `be16(suite) || folder_id || dk` for read, `be16(suite) || folder_id ||
    /// ak` for sealed, in a buffer sized once and zeroized on drop.
    #[must_use]
    pub fn payload(&self) -> SecretBytes {
        let mut out = Zeroizing::new(Vec::with_capacity(payload_len(self.tier())));
        out.extend_from_slice(&self.suite().be16());
        match self {
            FolderKey::Write(k) => out.extend_from_slice(k.secret.expose()),
            FolderKey::Read(k) => {
                out.extend_from_slice(k.named.folder_id.as_bytes());
                out.extend_from_slice(k.data_key.expose());
            }
            FolderKey::Sealed(k) => {
                out.extend_from_slice(k.named.folder_id.as_bytes());
                out.extend_from_slice(k.access_key.expose());
            }
        }
        out
    }

    /// Reads a tier's payload, checking in the order of `keys.md` 6.1: a
    /// payload shorter than its 2-byte suite is malformed; then the suite (0
    /// is malformed; one this release does not implement needs a newer
    /// release, whatever the payload's length, since a later suite's payloads
    /// may have other lengths); then the length under that suite. A
    /// folder ID has no further check. The secret is copied straight from
    /// `payload` into its zeroizing type.
    ///
    /// # Errors
    ///
    /// [`KeyError`].
    pub fn from_payload(tier: Tier, payload: &[u8]) -> Result<FolderKey, KeyError> {
        let length = KeyError::Length {
            expected: payload_len(tier),
            found: payload.len(),
        };
        let (suite, rest) = payload
            .split_first_chunk::<{ sizes::SUITE }>()
            .ok_or(length)?;
        let suite = implemented(Suite::from_be16(*suite).map_err(KeyError::Suite)?)?;
        if tier == Tier::Write {
            let ws: &[u8; sizes::KEY] = rest.try_into().map_err(|_| length)?;
            return Ok(FolderKey::from(WriteKey::derive(
                suite,
                WriteSecret::fill_with(|out| *out = *ws),
                Signing::default(),
            )?));
        }
        let (id, secret) = id_and_secret(rest).ok_or(length)?;
        let named = Named {
            suite,
            folder_id: FolderId(*id),
            verifier: None,
        };
        Ok(if tier == Tier::Read {
            FolderKey::Read(ReadKey {
                named,
                data_key: DataKey::fill_with(|out| *out = *secret),
            })
        } else {
            FolderKey::Sealed(SealedKey {
                named,
                access_key: AccessKey::fill_with(|out| *out = *secret),
            })
        })
    }

    /// The key as the local key store keeps it (`keys.md` 8.2): its tier
    /// byte and its payload, `u8(tier) || payload`. Nothing derived is
    /// stored. The store's file layout around it is the phase 1 change's.
    #[must_use]
    pub fn to_stored(&self) -> SecretBytes {
        let payload = self.payload();
        let mut out = Zeroizing::new(Vec::with_capacity(1 + payload.len()));
        out.push(self.tier().as_u8());
        out.extend_from_slice(&payload);
        out
    }

    /// Reads a key from its stored form.
    ///
    /// # Errors
    ///
    /// [`KeyError::Empty`] for an empty input, [`KeyError::Tier`] for an
    /// unknown tier byte, then as [`FolderKey::from_payload`].
    pub fn from_stored(bytes: &[u8]) -> Result<FolderKey, KeyError> {
        let (&tier, payload) = bytes.split_first().ok_or(KeyError::Empty)?;
        let tier = Tier::from_wire(u32::from(tier)).ok_or(KeyError::Tier(tier))?;
        FolderKey::from_payload(tier, payload)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code"
)]
pub(crate) mod tests {
    use super::*;
    use crate::ids::hex;
    use proptest::prelude::*;

    /// A write key as 1.0 will have it, which no public function gives.
    pub(crate) fn suite_1_key(secret: WriteSecret) -> WriteKey {
        WriteKey::derive(Suite::ONE, secret, Signing::default()).unwrap()
    }

    pub(crate) fn write_key(byte: u8) -> WriteKey {
        WriteKey::from_secret(Suite::FOLDER, WriteSecret::from_bytes([byte; 32])).unwrap()
    }

    /// The access key a folder key holds or derives.
    pub(crate) fn access_key_of(key: &FolderKey) -> [u8; 32] {
        match key {
            FolderKey::Write(k) => *k.data_key.access_key().expose(),
            FolderKey::Read(k) => *k.data_key.access_key().expose(),
            FolderKey::Sealed(k) => *k.access_key.expose(),
        }
    }

    #[test]
    fn the_derivation_tree_of_keys_md_1_2() {
        let w = write_key(1);
        let ws = w.secret().expose();
        assert_eq!(
            w.data_key().expose(),
            &*derive_key(labels::FOLDER_DATA_KEY, ws)
        );
        let seed = derive_key(labels::FOLDER_ML_DSA_65, ws);
        let vk = *SecretKey::from_seed(&seed, Signing::Hedged)
            .unwrap()
            .public()
            .as_bytes();
        assert_eq!(w.verifier().verifying_key(), &vk);
        assert_eq!(
            w.verifier().folder_id().0,
            labelled_hash(labels::HASH_ID_FOLDER, &[&Suite::FOLDER.be16(), &vk])
        );
        assert_eq!(w.verifier().suite(), Suite::FOLDER);
        // Deterministic, and another secret is another folder.
        assert_eq!(write_key(1).verifier(), w.verifier());
        assert_ne!(
            write_key(2).verifier().folder_id(),
            w.verifier().folder_id()
        );
        let mut fill = |b: &mut [u8]| b.fill(1);
        assert_eq!(
            WriteKey::generate(&mut fill).unwrap().verifier(),
            w.verifier()
        );
    }

    #[test]
    fn every_tier_derives_the_same_folder_id_access_key_and_verifier() {
        let w = write_key(3);
        let r = w.read_key();
        let s = w.sealed_key();
        assert_eq!(r.verifier(), Some(w.verifier()));
        assert_eq!(s.verifier(), Some(w.verifier()));
        assert_eq!(r.folder_id(), w.verifier().folder_id());
        assert_eq!(s.folder_id(), w.verifier().folder_id());
        assert!(bool::from(r.data_key().ct_eq(w.data_key())));
        let keys = [
            FolderKey::from(write_key(3)),
            FolderKey::from(r),
            FolderKey::from(s),
        ];
        for k in &keys {
            assert_eq!(k.folder_id(), w.verifier().folder_id());
            assert_eq!(k.suite(), Suite::FOLDER);
            assert_eq!(k.verifier(), Some(w.verifier()));
            assert_eq!(access_key_of(k), *w.data_key().access_key().expose());
        }
        assert!(keys[0].data_key().is_some() && keys[1].data_key().is_some());
        assert!(keys[2].data_key().is_none());
        assert!(keys[0].write_key().is_some());
        assert!(keys[1].write_key().is_none() && keys[2].write_key().is_none());
        assert_eq!(
            keys.iter().map(FolderKey::tier).collect::<Vec<_>>(),
            Tier::ALL
        );
        // A read key lowered to sealed is the write key's sealed key.
        let from_read = keys[1].lowered(Tier::Sealed).unwrap();
        assert_eq!(*from_read.payload(), *keys[2].payload());
    }

    #[test]
    fn lowering_gives_own_or_lower_tiers_only() {
        let w = FolderKey::from(write_key(4));
        for (from, to, ok) in [
            (Tier::Write, Tier::Write, true),
            (Tier::Write, Tier::Read, true),
            (Tier::Write, Tier::Sealed, true),
            (Tier::Read, Tier::Write, false),
            (Tier::Read, Tier::Read, true),
            (Tier::Read, Tier::Sealed, true),
            (Tier::Sealed, Tier::Write, false),
            (Tier::Sealed, Tier::Read, false),
            (Tier::Sealed, Tier::Sealed, true),
        ] {
            let key = w.lowered(from).unwrap();
            match key.lowered(to) {
                Ok(lower) => {
                    assert!(ok, "{from:?} gave {to:?}");
                    assert_eq!(lower.tier(), to);
                    assert_eq!(*lower.payload(), *w.lowered(to).unwrap().payload());
                    assert_eq!(lower.verifier(), w.verifier());
                }
                Err(e) => {
                    assert!(!ok, "{from:?} refused {to:?}");
                    assert_eq!(
                        e,
                        KeyError::NotLower {
                            own: from,
                            wanted: to
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn payloads_and_stored_forms_round_trip() {
        let w = write_key(5);
        let keys = [
            FolderKey::from(write_key(5)),
            FolderKey::from(w.read_key()),
            FolderKey::from(w.sealed_key()),
        ];
        for key in &keys {
            let payload = key.payload();
            assert_eq!(payload.len(), payload_len(key.tier()));
            assert_eq!(&payload[..2], &Suite::FOLDER.be16());
            assert_eq!(payload.capacity(), payload.len(), "sized once");
            let back = FolderKey::from_payload(key.tier(), &payload).unwrap();
            assert_eq!(back.folder_id(), key.folder_id());
            // Only the write key's payload gives the verification key.
            assert_eq!(back.verifier().is_some(), key.tier() == Tier::Write);
            assert_eq!(*back.payload(), *payload);
            let stored = key.to_stored();
            assert_eq!(stored[0], key.tier().as_u8());
            assert_eq!(&stored[1..], &payload[..]);
            assert_eq!(
                *FolderKey::from_stored(&stored).unwrap().payload(),
                *payload
            );
        }
        assert_eq!(&keys[0].payload()[2..], w.secret().expose());
        assert_eq!(
            &keys[1].payload()[2..34],
            w.verifier().folder_id().as_bytes()
        );
        assert_eq!(&keys[1].payload()[34..], w.data_key().expose());
        assert_eq!(&keys[2].payload()[34..], w.data_key().access_key().expose());
    }

    /// `keys.md` 6.1's order: a payload too short for its suite, then the
    /// suite whatever the length, then the length.
    #[test]
    fn payload_rejections_in_the_order_of_keys_md_6_1() {
        let w = write_key(6);
        let read = FolderKey::from(w.read_key()).payload();
        let length = |tier: Tier, found: usize| KeyError::Length {
            expected: payload_len(tier),
            found,
        };
        // Too short to hold a suite.
        for tier in Tier::ALL {
            assert_eq!(
                FolderKey::from_payload(tier, &[]).unwrap_err(),
                length(tier, 0)
            );
            assert_eq!(
                FolderKey::from_payload(tier, &[0]).unwrap_err(),
                length(tier, 1)
            );
        }
        // Suite 1, the wrong length.
        assert_eq!(
            FolderKey::from_payload(Tier::Read, &read[..65]).unwrap_err(),
            length(Tier::Read, 65)
        );
        assert_eq!(
            FolderKey::from_payload(Tier::Write, &read).unwrap_err(),
            length(Tier::Write, 66)
        );
        assert_eq!(
            FolderKey::from_payload(Tier::Write, &Suite::FOLDER.be16()).unwrap_err(),
            length(Tier::Write, 2)
        );
        // Suite 0 and suite 2 are judged before the length, at every tier.
        for tier in Tier::ALL {
            for len in [2, payload_len(tier), 70] {
                let mut p = vec![7u8; len];
                p[0] = 0;
                p[1] = 0;
                assert_eq!(
                    FolderKey::from_payload(tier, &p).unwrap_err(),
                    KeyError::Suite(SuiteError::Zero),
                    "{tier:?} {len}"
                );
                p[1] = 2;
                let e = FolderKey::from_payload(tier, &p).unwrap_err();
                assert_eq!(e, KeyError::UnimplementedSuite(2), "{tier:?} {len}");
                assert_eq!(
                    e.to_string(),
                    "this key needs a newer release of LicketySync"
                );
                // Suite 1 is 1.0's, and 0xffff another test version's.
                p[1] = 1;
                let e = FolderKey::from_payload(tier, &p).unwrap_err();
                assert_eq!(e, KeyError::UnimplementedSuite(1), "{tier:?} {len}");
                p[..2].copy_from_slice(&[0xff, 0xff]);
                let e = FolderKey::from_payload(tier, &p).unwrap_err();
                assert_eq!(e, KeyError::TestVersion(0xffff), "{tier:?} {len}");
                assert_eq!(
                    e.to_string(),
                    "another test version of LicketySync made this key"
                );
            }
        }
        let [high, low] = Suite::FOLDER.be16();
        // The stored form: empty, an unknown tier, then the payload's checks.
        assert_eq!(FolderKey::from_stored(&[]).unwrap_err(), KeyError::Empty);
        assert_eq!(
            FolderKey::from_stored(&[0, 0, 1]).unwrap_err(),
            KeyError::Tier(0)
        );
        assert_eq!(
            FolderKey::from_stored(&[4, 0, 1]).unwrap_err(),
            KeyError::Tier(4)
        );
        assert_eq!(
            FolderKey::from_stored(&[1, high, low]).unwrap_err(),
            length(Tier::Write, 2)
        );
        assert_eq!(
            FolderKey::from_stored(&[3, 0, 2]).unwrap_err(),
            KeyError::UnimplementedSuite(2)
        );
        for e in [
            KeyError::Empty,
            length(Tier::Read, 2),
            KeyError::Suite(SuiteError::Zero),
            KeyError::VerifyingKeyLength(1951),
            KeyError::VerifyingKeyMismatch,
            KeyError::Library,
            KeyError::Tier(7),
            KeyError::NotLower {
                own: Tier::Sealed,
                wanted: Tier::Write,
            },
        ] {
            assert_ne!(e.to_string(), "");
        }
        assert_eq!(KeyError::Empty.to_string(), "the stored key is empty");
        assert_eq!(
            length(Tier::Read, 1).to_string(),
            "key material is 1 byte, not 66"
        );
        assert_eq!(
            length(Tier::Write, 2).to_string(),
            "key material is 2 bytes, not 34"
        );
    }

    /// Every constructor that takes a suite refuses one this release does not
    /// implement.
    #[test]
    fn suite_2_is_refused_by_every_constructor() {
        let two = Suite::from_wire(2).unwrap();
        let w = write_key(8);
        let v = w.verifier();
        assert_eq!(
            FolderVerifier::check(two, v.folder_id(), v.verifying_key()).unwrap_err(),
            KeyError::UnimplementedSuite(2)
        );
        assert_eq!(
            WriteKey::from_secret(two, WriteSecret::from_bytes([0; 32])).unwrap_err(),
            KeyError::UnimplementedSuite(2)
        );
        assert_eq!(
            WriteKey::from_secret(
                Suite::from_wire(9).unwrap(),
                WriteSecret::from_bytes([0; 32])
            )
            .unwrap_err(),
            KeyError::UnimplementedSuite(9)
        );
    }

    /// `keys.md` 1.4 and section 9 item 2: a read or sealed key read from its
    /// string knows no verification key until one that hashes to its folder
    /// ID arrives; a wrong one changes nothing, and the right one is still
    /// taken after it.
    #[test]
    fn a_verification_key_is_taken_only_when_it_hashes_to_the_folder_id() {
        let w = write_key(9);
        let v = w.verifier();
        let vk = *v.verifying_key();
        let mut flipped = vk;
        flipped[1951] ^= 1;
        let long = [&vk[..], &[0]].concat();
        let der = crate::mldsa::tests::spki(&vk);
        let other = *write_key(10).verifier().verifying_key();
        for tier in [Tier::Read, Tier::Sealed] {
            let known = FolderKey::from(write_key(9)).lowered(tier).unwrap();
            let mut key = FolderKey::from_payload(tier, &known.payload()).unwrap();
            assert_eq!(key.verifier(), None);
            assert!(key.lowered(Tier::Sealed).unwrap().verifier().is_none());
            for (bad, e) in [
                (&vk[..1951], KeyError::VerifyingKeyLength(1951)),
                (&long, KeyError::VerifyingKeyLength(1953)),
                (&der, KeyError::VerifyingKeyLength(1974)),
                (&[], KeyError::VerifyingKeyLength(0)),
                (&flipped, KeyError::VerifyingKeyMismatch),
                (&other, KeyError::VerifyingKeyMismatch),
            ] {
                assert_eq!(key.learn_verifying_key(bad), Err(e));
                assert_eq!(key.verifier(), None);
            }
            let mut checked = FolderKey::from_payload(tier, &known.payload()).unwrap();
            assert!(!checked.learn(write_key(10).verifier()));
            assert_eq!(checked.verifier(), None);
            assert!(checked.learn(v));
            assert_eq!(checked.verifier(), Some(v));
            key.learn_verifying_key(&vk).unwrap();
            assert_eq!(key.verifier(), Some(v));
            assert_eq!(key.lowered(Tier::Sealed).unwrap().verifier(), Some(v));
            // A wrong key later leaves the right one in place.
            assert!(key.learn_verifying_key(&flipped).is_err());
            assert_eq!(key.verifier(), Some(v));
            assert_eq!(
                *key.payload(),
                *known.payload(),
                "the payload never holds it"
            );
        }
        let mut write = FolderKey::from(write_key(9));
        assert_eq!(write.learn_verifying_key(&vk), Ok(()));
        assert_eq!(
            write.learn_verifying_key(&other),
            Err(KeyError::VerifyingKeyMismatch)
        );
        // Hashed as a device key's ID is, the same key names another ID.
        let as_device = FolderId(labelled_hash(
            labels::HASH_ID_DEVICE,
            &[&Suite::FOLDER.be16(), &vk],
        ));
        assert_eq!(
            FolderVerifier::check(Suite::FOLDER, as_device, &vk),
            Err(KeyError::VerifyingKeyMismatch)
        );
    }

    /// The signer is the runtime's choice and stays with a copy of the key;
    /// keys that sign nothing have none.
    #[test]
    fn the_signer_stays_with_the_key() {
        let sign = |k: &FolderKey| {
            let k = k.write_key().unwrap();
            crate::sig::sign(k.signing_key(), labels::SIG_INDEX, b"b").unwrap()
        };
        let hedged = FolderKey::from(write_key(11));
        assert_ne!(sign(&hedged), sign(&hedged));
        let fixed = hedged.with_signing(Signing::Deterministic).unwrap();
        assert_eq!(fixed.folder_id(), write_key(11).verifier().folder_id());
        let copy = fixed.lowered(Tier::Write).unwrap();
        assert_eq!(sign(&fixed), sign(&copy));
        assert_eq!(*fixed.payload(), *copy.payload());
        let fixed = fixed.with_signing(Signing::Deterministic).unwrap();
        let hedged = fixed.with_signing(Signing::Hedged).unwrap();
        assert_ne!(sign(&hedged), sign(&hedged));
        let read = copy.lowered(Tier::Read).unwrap();
        let read = read.with_signing(Signing::Deterministic).unwrap();
        assert_eq!(read.tier(), Tier::Read);
    }

    #[test]
    fn debug_output_names_the_folder_and_nothing_secret() {
        let w = write_key(7);
        let id = w.verifier().folder_id().to_string();
        let secret_hex = hex(w.secret().expose());
        let dk_hex = hex(w.data_key().expose());
        let outputs = [
            format!("{w:?}"),
            format!("{:?}", w.read_key()),
            format!("{:?}", w.sealed_key()),
            format!("{:?}", FolderKey::from(write_key(7))),
            format!("{:?}", w.verifier()),
        ];
        for out in &outputs {
            assert!(out.contains(&id), "{out}");
            assert!(
                !out.contains(&secret_hex) && !out.contains(&dk_hex),
                "{out}"
            );
        }
        assert!(outputs[0].starts_with("WriteKey(") && outputs[0].ends_with("[redacted])"));
    }

    fn tier_strategy() -> impl Strategy<Value = Tier> {
        prop::sample::select(Tier::ALL.to_vec())
    }

    proptest! {
        #![proptest_config(crate::proptest_config(256))]

        /// The stored form of any key at any tier reads back to the same key.
        #[test]
        fn stored_forms_round_trip(ws in any::<[u8; 32]>(), tier in tier_strategy()) {
            let w = WriteKey::from_secret(Suite::FOLDER, WriteSecret::from_bytes(ws)).unwrap();
            let key = FolderKey::from(w).lowered(tier).unwrap();
            let stored = key.to_stored();
            let back = FolderKey::from_stored(&stored).unwrap();
            prop_assert_eq!(back.tier(), tier);
            prop_assert_eq!(back.folder_id(), key.folder_id());
            prop_assert_eq!(&*back.to_stored(), &*stored);
            let payload = key.payload();
            prop_assert_eq!(&*FolderKey::from_payload(tier, &payload).unwrap().payload(), &*payload);
        }

        /// Any bytes into the stored-form parser: no panic, and what it accepts
        /// it writes back byte for byte.
        #[test]
        fn any_bytes_into_the_stored_form(bytes in proptest::collection::vec(any::<u8>(), 0..80)) {
            if let Ok(key) = FolderKey::from_stored(&bytes) {
                prop_assert_eq!(&*key.to_stored(), &bytes[..]);
            }
        }

        /// The same with a valid tier and suite in front, so that the length
        /// check is reached; no folder ID is refused.
        #[test]
        fn any_payload_after_a_valid_suite(tier in tier_strategy(), rest in proptest::collection::vec(any::<u8>(), 0..70)) {
            let mut payload = Suite::FOLDER.be16().to_vec();
            payload.extend(&rest);
            match FolderKey::from_payload(tier, &payload) {
                Ok(key) => prop_assert_eq!(&*key.payload(), &payload[..]),
                Err(e) => {
                    let KeyError::Length { expected, found } = e else {
                        return Err(TestCaseError::fail(format!("{e:?}")));
                    };
                    prop_assert_eq!(expected, payload_len(tier));
                    prop_assert_eq!(found, payload.len());
                    prop_assert_ne!(found, expected);
                }
            }
        }
    }
}
