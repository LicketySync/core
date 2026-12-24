// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ML-DSA-65 over labelled messages (`keys.md` 0.2, `suites.md` 2.2): every
//! signature on a record or a device proof is pure ML-DSA-65 (FIPS 204, no
//! prehash, an empty context string) over `M = label || 0x00 || body`.
//!
//! Signing is hedged: each signature mixes in fresh randomness, so one body
//! signed twice has two signatures, both valid, and nothing depends on a
//! signature's bytes. A key asked for [`Signing::Deterministic`], which only
//! the feature `deterministic-signing` offers, signs with FIPS 204's
//! deterministic variant, for test vectors and the simulator; a verifier
//! cannot tell the two apart.
//!
//! The keys that sign are [`crate::folder::WriteKey`] (index records and
//! cleanups) and [`crate::device::DeviceKey`] (the device proof); this module
//! holds the signature type and the two operations they share.

use core::fmt;

use crate::ids::hex;
use crate::labels::{SigLabel, signed_message};
use crate::mldsa::{PublicKey, SecretKey};
use crate::suite::sizes;

/// How a key signs. The runtime chooses, as it supplies randomness: a
/// production runtime never names anything but the default, whatever features
/// are built in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Signing {
    /// FIPS 204's default: 32 fresh random bytes in every signature.
    #[default]
    Hedged,
    /// FIPS 204's deterministic variant, 32 zero bytes in their place, so
    /// that a simulator run and the test vectors reproduce to the byte.
    #[cfg(any(test, feature = "deterministic-signing"))]
    Deterministic,
    /// As `Deterministic`, but the key's signature of this number, counted
    /// from 0, fails, as a library out of memory would; those after it do
    /// not. For tests of what a failure to sign leaves behind.
    #[cfg(any(test, feature = "deterministic-signing"))]
    FailingAt(u32),
}

/// An ML-DSA-65 signature, exactly 3 309 bytes. Validity is judged by the
/// verifier, never here.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Box<[u8; sizes::ML_DSA_65_SIG]>);

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Signature({}..)",
            hex(self.0.get(..8).unwrap_or_default())
        )
    }
}

impl Signature {
    /// Reads a signature from exactly 3 309 bytes; any other length is
    /// malformed, judged before any verification runs.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<Signature> {
        if bytes.len() != sizes::ML_DSA_65_SIG {
            return None;
        }
        Box::<[u8]>::from(bytes).try_into().ok().map(Signature)
    }

    /// Takes a signature's bytes without copying them; the length of any
    /// other string.
    pub(crate) fn from_vec(bytes: Vec<u8>) -> Result<Signature, usize> {
        let bytes: Box<[u8; sizes::ML_DSA_65_SIG]> = bytes
            .into_boxed_slice()
            .try_into()
            .map_err(|b: Box<[u8]>| b.len())?;
        Ok(Signature(bytes))
    }

    /// Wraps 3 309 bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; sizes::ML_DSA_65_SIG]) -> Signature {
        Signature(Box::new(bytes))
    }

    /// The 3 309 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; sizes::ML_DSA_65_SIG] {
        &self.0
    }
}

/// A signature did not verify: wrong key, wrong label, wrong body, or an
/// encoding FIPS 204 refuses. One error on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureError;

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("signature did not verify")
    }
}

impl std::error::Error for SignatureError {}

/// The cryptography library could not sign, for want of memory, say. The
/// write or the handshake stops, and nothing is sent unsigned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignError;

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the cryptography library could not sign")
    }
}

impl std::error::Error for SignError {}

/// `Sign(sk, label, body) = ML-DSA-65.Sign(sk, label || 0x00 || body, ctx = "")`.
pub(crate) fn sign(key: &SecretKey, label: SigLabel, body: &[u8]) -> Result<Signature, SignError> {
    key.sign(&signed_message(label, body)).map(Signature)
}

/// `Verify(pk, label, body, sig) = ML-DSA-65.Verify(pk, label || 0x00 || body,
/// sig, ctx = "")`; the two lengths are the types'.
pub(crate) fn verify(
    key: &PublicKey,
    label: SigLabel,
    body: &[u8],
    sig: &Signature,
) -> Result<(), SignatureError> {
    if key.verify(&signed_message(label, body), &sig.0) {
        Ok(())
    } else {
        Err(SignatureError)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code"
)]
mod tests {
    use super::*;
    use crate::labels::{SIG_DEVICE_PROOF, SIG_INDEX};

    fn key(byte: u8, signing: Signing) -> SecretKey {
        SecretKey::from_seed(&[byte; 32], signing).unwrap()
    }

    #[test]
    fn signatures_bind_label_body_and_key() {
        for signing in [Signing::Hedged, Signing::Deterministic] {
            let key7 = key(7, signing);
            assert_eq!(key7.signing(), signing);
            let pk = key7.public();
            let sig = sign(&key7, SIG_INDEX, b"body").unwrap();
            assert_eq!(verify(pk, SIG_INDEX, b"body", &sig), Ok(()));
            assert_eq!(
                verify(pk, SIG_DEVICE_PROOF, b"body", &sig),
                Err(SignatureError)
            );
            assert_eq!(verify(pk, SIG_INDEX, b"bodz", &sig), Err(SignatureError));
            assert_eq!(
                verify(key(8, signing).public(), SIG_INDEX, b"body", &sig),
                Err(SignatureError)
            );
            // The message is the label, a zero byte and the body.
            assert!(pk.verify(b"licketysync/v1/sig/index\0body", sig.as_bytes()));
        }
    }

    /// `suites.md` 4.4, "Hedging": the default signs one body twice with two
    /// different signatures, both valid; the deterministic variant repeats
    /// itself, and the two are one key.
    #[test]
    fn signing_is_hedged_unless_asked_to_be_deterministic() {
        assert_eq!(Signing::default(), Signing::Hedged);
        let hedged = key(7, Signing::default());
        let (a, b) = (
            sign(&hedged, SIG_INDEX, b"body").unwrap(),
            sign(&hedged, SIG_INDEX, b"body").unwrap(),
        );
        assert_ne!(a, b);
        let fixed = key(7, Signing::Deterministic);
        assert_eq!(hedged.public().as_bytes(), fixed.public().as_bytes());
        let c = sign(&fixed, SIG_INDEX, b"body").unwrap();
        assert_eq!(sign(&fixed, SIG_INDEX, b"body").unwrap(), c);
        for sig in [a, b, c] {
            assert_eq!(verify(fixed.public(), SIG_INDEX, b"body", &sig), Ok(()));
        }
    }

    #[test]
    fn a_key_told_to_fail_fails_once_at_that_signature() {
        let k = key(7, Signing::FailingAt(1));
        assert_eq!(k.signing(), Signing::FailingAt(1));
        let made = [0; 4].map(|_| sign(&k, SIG_INDEX, b"body").is_ok());
        assert_eq!(made, [true, false, true, true]);
        let a = sign(&k, SIG_INDEX, b"body").unwrap();
        let fixed = key(7, Signing::Deterministic);
        assert_eq!(a, sign(&fixed, SIG_INDEX, b"body").unwrap());
    }

    #[test]
    fn a_signature_is_exactly_3309_bytes() {
        for len in [0, 64, 3308, 3310] {
            assert!(Signature::from_slice(&vec![0u8; len]).is_none(), "{len}");
        }
        let bytes: [u8; 3309] = core::array::from_fn(|i| u8::try_from(i % 251).unwrap());
        let sig = Signature::from_slice(&bytes).unwrap();
        assert_eq!(sig.as_bytes(), &bytes);
        assert_eq!(sig, Signature::from_bytes(bytes));
        assert_eq!(format!("{sig:?}"), "Signature(0001020304050607..)");
        assert_eq!(SignatureError.to_string(), "signature did not verify");
        assert_eq!(
            SignError.to_string(),
            "the cryptography library could not sign"
        );
    }
}
