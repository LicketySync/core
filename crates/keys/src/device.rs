// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Device keys (`keys.md` 8.1): the device seed and the three single-purpose
//! keys derived from it, the device ID, and the handshake's device
//! proof (`protocol.md` 3.4).
//!
//! - The **device key**, an ML-DSA-65 key whose seed is
//!   `derive_key("licketysync/v1/key/device-ml-dsa-65", device_seed)`, signs only the device proof; its public key is what Hello
//!   carries as `be16(suite) || device_pk` and what the device ID hashes.
//! - The **libp2p identity**, an Ed25519 key, seed `derive_key("licketysync/v1/key/libp2p-identity",
//!   device_seed)`, is used for nothing but the transport.
//! - The **DHT key** (phase 2), an Ed25519 key, seed `derive_key("licketysync/v1/key/dht-bep44",
//!   device_seed)`, signs nothing but the BEP 44 items the device publishes.
//!
//! A device ID is proven only at the handshake; inside a folder it is only a sync key
//! (section 5.3).

use core::fmt;

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::handshake::Role;
use crate::ids::DeviceId;
use crate::labels::{self, derive_key, labelled_hash};
use crate::mldsa::{PublicKey, SecretKey};
use crate::secret::DeviceSeed;
use crate::sig::{self, SignError, Signature, SignatureError, Signing};
use crate::suite::{Suite, SuiteError, sizes};

/// Why a device key could not be read or derived. In a Hello each but
/// [`DeviceKeyError::Library`] is a `Close(PROTOCOL_ERROR)` (`protocol.md` 3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceKeyError {
    /// Not exactly `be16(suite) || device_pk`, 1 954 bytes under suite 1.
    Length(usize),
    /// The suite is 0.
    Suite(SuiteError),
    /// A suite this release does not implement.
    UnimplementedSuite(u16),
    /// The cryptography library could not hold or derive the key, for want of
    /// memory, say. It says nothing about the key.
    Library,
}

impl fmt::Display for DeviceKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length(n) => write!(
                f,
                "device public key is {n} bytes, not {}",
                sizes::DEVICE_PUBLIC_KEY
            ),
            Self::Suite(e) => write!(f, "{e}"),
            Self::UnimplementedSuite(n) => write!(f, "device key of unimplemented suite {n}"),
            Self::Library => f.write_str("the cryptography library could not make the device key"),
        }
    }
}

impl std::error::Error for DeviceKeyError {}

/// A device's public key as Hello carries it, `be16(suite) || device_pk`,
/// validated as `protocol.md` 3.2 checks it: the length and an implemented
/// suite. Every string of the right length is the one encoding of one key
/// (`keys.md` 0.3), so one device has one device ID. Cloning shares the key.
#[derive(Clone, PartialEq, Eq)]
pub struct DevicePublicKey {
    suite: Suite,
    key: PublicKey,
}

impl fmt::Debug for DevicePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DevicePublicKey(suite {}, {})",
            self.suite.as_u16(),
            self.device_id()
        )
    }
}

impl DevicePublicKey {
    /// Reads the 1 954 bytes of Hello's `device_public_key`.
    ///
    /// # Errors
    ///
    /// [`DeviceKeyError`]: the length, judged before any crate sees the key;
    /// suite 0; a suite this release does not implement; or, no fault of the
    /// peer's, [`DeviceKeyError::Library`].
    pub fn from_hello(bytes: &[u8]) -> Result<DevicePublicKey, DeviceKeyError> {
        let (suite, key) = bytes
            .split_first_chunk::<{ sizes::SUITE }>()
            .and_then(|(s, k)| Some((s, <&[u8; sizes::ML_DSA_65_PK]>::try_from(k).ok()?)))
            .ok_or(DeviceKeyError::Length(bytes.len()))?;
        let suite = Suite::from_be16(*suite).map_err(DeviceKeyError::Suite)?;
        if suite != Suite::ONE {
            return Err(DeviceKeyError::UnimplementedSuite(suite.as_u16()));
        }
        let key = PublicKey::from_bytes(key).ok_or(DeviceKeyError::Library)?;
        Ok(DevicePublicKey { suite, key })
    }

    /// The 1 954 bytes Hello carries.
    #[must_use]
    pub fn to_hello(&self) -> [u8; sizes::DEVICE_PUBLIC_KEY] {
        crate::bytes::join(&self.suite.be16(), self.key.as_bytes())
    }

    /// The suite.
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The 1 952-byte ML-DSA-65 key, which the handshake's role rule compares
    /// (`protocol.md` 3.2: the byte-wise smaller key is A).
    #[must_use]
    pub fn key_bytes(&self) -> &[u8; sizes::ML_DSA_65_PK] {
        self.key.as_bytes()
    }

    /// `device_id = H("licketysync/v1/hash/id/device", be16(suite) || device_pk)`.
    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        DeviceId(labelled_hash(
            labels::HASH_ID_DEVICE,
            &[&self.suite.be16(), self.key.as_bytes()],
        ))
    }

    /// Verifies a peer's device proof (`protocol.md` 3.4):
    /// `Verify(device_pk, "licketysync/v1/sig/device-proof", th || u8(role), sig)`,
    /// `role` being the peer's.
    ///
    /// # Errors
    ///
    /// [`SignatureError`] for any failure (`Close(PROOF_REJECTED)`).
    pub fn verify_device_proof(
        &self,
        th: &[u8; 32],
        role: Role,
        signature: &Signature,
    ) -> Result<(), SignatureError> {
        sig::verify(
            &self.key,
            labels::SIG_DEVICE_PROOF,
            &device_proof_message(th, role),
            signature,
        )
    }
}

/// The body of a device proof, `th || u8(role)`.
fn device_proof_message(th: &[u8; 32], role: Role) -> [u8; 33] {
    crate::bytes::join(th, &[role.as_u8()])
}

/// The device key: the ML-DSA-65 key that signs only the device proof.
/// Zeroized on drop; its `Debug` names only the device.
pub struct DeviceKey {
    key: SecretKey,
    public: DevicePublicKey,
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceKey({}, [redacted])", self.public.device_id())
    }
}

impl DeviceKey {
    /// Derives the device key from the device seed, under suite 1, to sign as
    /// `signing` says: the runtime's choice ([`Signing`]).
    ///
    /// # Errors
    ///
    /// [`DeviceKeyError::Library`].
    pub fn from_device_seed(
        seed: &DeviceSeed,
        signing: Signing,
    ) -> Result<DeviceKey, DeviceKeyError> {
        let seed = derive_key(labels::KEY_DEVICE_ML_DSA_65, seed.expose());
        let key = SecretKey::from_seed(&seed, signing).ok_or(DeviceKeyError::Library)?;
        Ok(DeviceKey {
            public: DevicePublicKey {
                suite: Suite::ONE,
                key: key.public().clone(),
            },
            key,
        })
    }

    /// The public key, as Hello carries it.
    #[must_use]
    pub fn public(&self) -> &DevicePublicKey {
        &self.public
    }

    /// The device ID.
    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        self.public.device_id()
    }

    /// This device's proof for the transcript hash `th` and its own `role`:
    /// `Sign(device_sk, "licketysync/v1/sig/device-proof", th || u8(role))`.
    ///
    /// # Errors
    ///
    /// [`SignError`]; the handshake then stops.
    pub fn sign_device_proof(&self, th: &[u8; 32], role: Role) -> Result<Signature, SignError> {
        sig::sign(
            &self.key,
            labels::SIG_DEVICE_PROOF,
            &device_proof_message(th, role),
        )
    }
}

/// The device's libp2p identity: a separate Ed25519 key, used for nothing but
/// the transport (`suites.md` 2.6). This type gives the `net` crate the seed
/// to hand to `libp2p-identity` and the public key for Hello; it signs
/// nothing here.
pub struct Libp2pIdentity {
    key: SigningKey,
}

impl fmt::Debug for Libp2pIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Libp2pIdentity([redacted])")
    }
}

impl Libp2pIdentity {
    /// Derives the identity from the device seed.
    #[must_use]
    pub fn from_device_seed(seed: &DeviceSeed) -> Self {
        Libp2pIdentity {
            key: SigningKey::from_bytes(&derive_key(labels::KEY_LIBP2P_IDENTITY, seed.expose())),
        }
    }

    /// The 32-byte Ed25519 public key that Hello carries as `libp2p_identity`.
    #[must_use]
    pub fn public_key(&self) -> [u8; sizes::ED25519_PK] {
        self.key.verifying_key().to_bytes()
    }

    /// The 32-byte Ed25519 seed, for the transport layer's key type only.
    #[must_use]
    pub fn expose_seed(&self) -> Zeroizing<[u8; sizes::KEY]> {
        Zeroizing::new(self.key.to_bytes())
    }
}

/// A peer's libp2p identity key is not the canonical encoding of an Ed25519
/// point, or the point is of small order (`suites.md` 2.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityKeyError;

impl fmt::Display for IdentityKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("identity key is not a canonical Ed25519 point of large order")
    }
}

impl std::error::Error for IdentityKeyError {}

/// Checks the libp2p identity key a peer's transport handshake authenticated
/// (`suites.md` 2.6, `keys.md` 0.3): the canonical encoding of an Ed25519 point
/// that is not of small order, so that decoding it and encoding the point
/// again gives back the same 32 bytes. `libp2p-identity` decodes by ZIP-215's
/// rules and verifies the TLS certificate's extension with `ed25519-dalek`'s
/// non-strict `verify`, so under a small-order key, such as the identity point
/// `01 00 … 00`, a forged extension signature verifies and anyone can present
/// that peer ID; the transport therefore refuses such a peer.
///
/// # Errors
///
/// [`IdentityKeyError`] for a non-canonical encoding, bytes that are not a
/// point, or a point of small order.
pub fn check_peer_identity_key(public: &[u8; sizes::ED25519_PK]) -> Result<(), IdentityKeyError> {
    let key = VerifyingKey::from_bytes(public).map_err(|_| IdentityKeyError)?;
    if key.to_edwards().compress().as_bytes() == public && !key.is_weak() {
        Ok(())
    } else {
        Err(IdentityKeyError)
    }
}

/// The device's DHT key (phase 2): an Ed25519 key of its own, which signs nothing
/// but the BEP 44 mutable items the device publishes (`keys.md` 2.2, 8.1).
pub struct DhtKey {
    key: SigningKey,
}

impl fmt::Debug for DhtKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DhtKey([redacted])")
    }
}

impl DhtKey {
    /// Derives the key from the device seed.
    #[must_use]
    pub fn from_device_seed(seed: &DeviceSeed) -> Self {
        DhtKey {
            key: SigningKey::from_bytes(&derive_key(labels::KEY_DHT_BEP44, seed.expose())),
        }
    }

    /// The 32-byte Ed25519 public key under which the device's items are stored.
    #[must_use]
    pub fn public_key(&self) -> [u8; sizes::ED25519_PK] {
        self.key.verifying_key().to_bytes()
    }

    /// Signs a BEP 44 mutable item's signing buffer (phase 2 builds it; BEP
    /// 44 fixes the message, so it carries no label of ours).
    #[must_use]
    pub fn sign_bep44(&self, item: &[u8]) -> [u8; sizes::ED25519_SIG] {
        self.key.sign(item).to_bytes()
    }
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code"
)]
mod tests {
    use super::*;

    fn seed(byte: u8) -> DeviceSeed {
        DeviceSeed::from_bytes([byte; 32])
    }

    fn device(byte: u8) -> DeviceKey {
        DeviceKey::from_device_seed(&seed(byte), Signing::Hedged).unwrap()
    }

    #[test]
    fn device_keys_are_distinct_single_purpose_keys() {
        let s = seed(5);
        let device = device(5);
        let identity = Libp2pIdentity::from_device_seed(&s);
        let dht = DhtKey::from_device_seed(&s);
        assert_ne!(identity.public_key(), dht.public_key());
        // Three labels, three seeds; the device key is an ML-DSA-65 key.
        let expected = SecretKey::from_seed(
            &derive_key(labels::KEY_DEVICE_ML_DSA_65, s.expose()),
            Signing::Hedged,
        )
        .unwrap();
        assert_eq!(device.public().key_bytes(), expected.public().as_bytes());
        assert_eq!(
            &*identity.expose_seed(),
            &*derive_key(labels::KEY_LIBP2P_IDENTITY, s.expose())
        );
        assert_eq!(format!("{identity:?}"), "Libp2pIdentity([redacted])");
        // A derived identity passes the check the transport applies to peers.
        assert_eq!(check_peer_identity_key(&identity.public_key()), Ok(()));
        assert_eq!(format!("{dht:?}"), "DhtKey([redacted])");
        assert_eq!(
            format!("{device:?}"),
            format!("DeviceKey({}, [redacted])", device.device_id())
        );
        let sig = dht.sign_bep44(b"item");
        let vk = VerifyingKey::from_bytes(&dht.public_key()).unwrap();
        assert!(
            vk.verify_strict(b"item", &ed25519_dalek::Signature::from_bytes(&sig))
                .is_ok()
        );
    }

    #[test]
    fn hello_form_and_device_id() {
        let device = device(6);
        let hello = device.public().to_hello();
        assert_eq!(hello.len(), 1954);
        assert_eq!(&hello[..2], &[0, 1]);
        let back = DevicePublicKey::from_hello(&hello).unwrap();
        assert_eq!(&back, device.public());
        assert_eq!(back.suite(), Suite::ONE);
        assert_eq!(
            back.device_id().0,
            labelled_hash(labels::HASH_ID_DEVICE, &[&hello])
        );
        // The same key as the DER that aws-lc-rs would read, the Ed25519
        // form, and one byte off either way: refused by length alone.
        let mut der = vec![0, 1];
        der.extend(crate::mldsa::tests::spki(device.public().key_bytes()));
        for bad in [
            &hello[..0],
            &hello[..1],
            &hello[..34],
            &hello[..1953],
            &[0u8; 1955],
            &der,
        ] {
            assert_eq!(
                DevicePublicKey::from_hello(bad),
                Err(DeviceKeyError::Length(bad.len()))
            );
        }
        let mut zero = hello;
        zero[1] = 0;
        assert_eq!(
            DevicePublicKey::from_hello(&zero),
            Err(DeviceKeyError::Suite(SuiteError::Zero))
        );
        let mut two = hello;
        two[1] = 2;
        assert_eq!(
            DevicePublicKey::from_hello(&two),
            Err(DeviceKeyError::UnimplementedSuite(2))
        );
        // A folder's number is not a device key's.
        let mut folder = hello;
        folder[..2].copy_from_slice(&Suite::FOLDER.be16());
        assert_eq!(
            DevicePublicKey::from_hello(&folder),
            Err(DeviceKeyError::UnimplementedSuite(Suite::FOLDER.as_u16()))
        );
        assert_eq!(
            format!("{back:?}"),
            format!("DevicePublicKey(suite 1, {})", back.device_id())
        );
        for e in [
            DeviceKeyError::Length(1),
            DeviceKeyError::Suite(SuiteError::Zero),
            DeviceKeyError::UnimplementedSuite(2),
            DeviceKeyError::Library,
        ] {
            assert_ne!(e.to_string(), "");
        }
        assert_ne!(IdentityKeyError.to_string(), "");
    }

    /// A non-canonical encoding of a valid point that is not of small order:
    /// `y + p` for a small `y`, with either sign bit. The first such encoding
    /// is found by search, as the curve fixes it.
    fn non_canonical_point() -> [u8; 32] {
        for k in 0u8..19 {
            for sign in [0u8, 0x80] {
                // p + k = 2^255 - 19 + k, little-endian.
                let mut bytes = [0xffu8; 32];
                bytes[0] = 0xed + k;
                bytes[31] = 0x7f | sign;
                if let Ok(key) = VerifyingKey::from_bytes(&bytes)
                    && !key.is_weak()
                {
                    return bytes;
                }
            }
        }
        panic!("no non-canonical encoding of a large-order point below p + 19")
    }

    #[test]
    fn identity_keys_must_be_canonical_and_not_of_small_order() {
        let good = SigningKey::from_bytes(&[3u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(check_peer_identity_key(&good), Ok(()));
        // Decodes (ZIP-215) but is not canonical.
        let nc = non_canonical_point();
        let lax = VerifyingKey::from_bytes(&nc).unwrap();
        assert_ne!(lax.to_edwards().compress().as_bytes(), &nc);
        // The identity point: canonical and of small order.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(VerifyingKey::from_bytes(&identity).unwrap().is_weak());
        // Not a point at all.
        let undecodable = (0u8..=255)
            .find(|&b| VerifyingKey::from_bytes(&[b; 32]).is_err())
            .unwrap();
        for bad in [nc, identity, [undecodable; 32]] {
            assert_eq!(check_peer_identity_key(&bad), Err(IdentityKeyError));
        }
    }

    /// Why the check above refuses small order: under the identity point the
    /// signature `R = identity, s = 0` verifies for every message by RFC
    /// 8032's cofactorless equation, which `libp2p-identity`'s lax `verify`
    /// uses.
    #[test]
    fn a_weak_identity_key_passes_lax_verify() {
        use ed25519_dalek::Verifier as _;
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let weak = VerifyingKey::from_bytes(&identity).unwrap();
        let mut forged = [0u8; 64];
        forged[0] = 1;
        let forged = ed25519_dalek::Signature::from_bytes(&forged);
        assert!(weak.verify(b"any message", &forged).is_ok());
        assert!(weak.verify_strict(b"any message", &forged).is_err());
        assert_eq!(check_peer_identity_key(&identity), Err(IdentityKeyError));
    }

    #[test]
    fn the_device_proof_binds_the_transcript_and_the_role() {
        let key = device(7);
        let th = [9u8; 32];
        let proof = key.sign_device_proof(&th, Role::A).unwrap();
        let pk = key.public();
        assert_eq!(pk.verify_device_proof(&th, Role::A, &proof), Ok(()));
        assert_eq!(
            pk.verify_device_proof(&th, Role::B, &proof),
            Err(SignatureError)
        );
        assert_eq!(
            pk.verify_device_proof(&[8u8; 32], Role::A, &proof),
            Err(SignatureError)
        );
        assert_eq!(
            device(8).public().verify_device_proof(&th, Role::A, &proof),
            Err(SignatureError)
        );
        // The message is `th || role` under the device-proof label.
        assert!(
            sig::verify(
                &pk.key,
                labels::SIG_DEVICE_PROOF,
                &[&th[..], &[0x01]].concat(),
                &proof
            )
            .is_ok()
        );
        // The runtime's choice of signer reaches the proof.
        let fixed = DeviceKey::from_device_seed(&seed(7), Signing::Deterministic).unwrap();
        assert_eq!(fixed.public(), pk);
        let again = fixed.sign_device_proof(&th, Role::A).unwrap();
        assert_eq!(fixed.sign_device_proof(&th, Role::A).unwrap(), again);
        assert_ne!(again, proof);
        assert_eq!(pk.verify_device_proof(&th, Role::A, &again), Ok(()));
    }
}
