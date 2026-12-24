// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ML-DSA-65 (FIPS 204, pure, empty context), the one place that calls a
//! crate for it (`suites.md` 2.2).
//!
//! `aws-lc-rs` makes keys, signs and verifies. It signs hedged, with 32
//! fresh bytes from AWS-LC's own generator, and has no other way to sign. The
//! deterministic variant is `ml-dsa`'s, compiled only for this crate's tests
//! and under the feature `deterministic-signing`, and used only by a key that
//! was asked for it ([`Signing::Deterministic`]); verification is
//! `aws-lc-rs`'s either way. `aws-lc-rs` does not build for the browser, whose
//! back end comes with the browser client.
//!
//! Lengths are fixed by the types, so no key or signature of another length
//! reaches a crate.

use std::sync::Arc;

use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, ParsedPublicKey, PqdsaKeyPair,
};

use crate::sig::{SignError, Signing};
use crate::suite::sizes;

/// The DER that precedes a raw ML-DSA-65 public key in a
/// `SubjectPublicKeyInfo`: a sequence of 1 970 bytes, the algorithm
/// identifier `id-ml-dsa-65` (2.16.840.1.101.3.4.3.18) and a bit string of
/// 1 953 bytes with no unused bits (RFC 9881).
const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// An ML-DSA-65 public key: its 1 952 bytes, which are its only encoding
/// (`keys.md` 0.3), and the same key as `aws-lc-rs` holds it, parsed once.
/// Shared, so that a clone copies no key.
#[derive(Clone)]
pub(crate) struct PublicKey(Arc<Parsed>);

struct Parsed {
    bytes: [u8; sizes::ML_DSA_65_PK],
    key: ParsedPublicKey,
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.bytes == other.0.bytes
    }
}

impl Eq for PublicKey {}

impl PublicKey {
    /// The key whose encoding is `bytes`; every string of this length is one.
    /// `None` only when AWS-LC cannot hold it (it is out of memory).
    ///
    /// `aws-lc-rs` reads a key as DER first and as raw bytes only when that
    /// fails, and its DER reader ignores trailing bytes: raw bytes that begin
    /// as a DER key of another ML-DSA parameter set would be refused as that
    /// key, where `ml-dsa` takes them. So the key always goes in as the DER
    /// this function writes around it, which reads one way.
    pub(crate) fn from_bytes(bytes: &[u8; sizes::ML_DSA_65_PK]) -> Option<PublicKey> {
        let der = [&SPKI_PREFIX[..], bytes].concat();
        let key = ParsedPublicKey::new(&ML_DSA_65, der).ok()?;
        Some(PublicKey(Arc::new(Parsed { bytes: *bytes, key })))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; sizes::ML_DSA_65_PK] {
        &self.0.bytes
    }

    /// `ML-DSA-65.Verify(pk, message, signature, ctx = "")`.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8; sizes::ML_DSA_65_SIG]) -> bool {
        self.0.key.verify_sig(message, signature).is_ok()
    }
}

/// An ML-DSA-65 key pair. The expanded key lives in AWS-LC's heap, which
/// wipes every block it frees (`suites.md` 4.1), or in `ml-dsa`'s type, which
/// zeroizes on drop. Private to the crate, with no `Clone`, no `Debug` and no
/// export: the types that hold one print `[redacted]`.
pub(crate) struct SecretKey {
    signer: Signer,
    public: PublicKey,
}

enum Signer {
    Hedged(PqdsaKeyPair),
    #[cfg(any(test, feature = "deterministic-signing"))]
    Deterministic(Box<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>>),
    /// The same, with the number of the signature that fails and the number
    /// asked for so far.
    #[cfg(any(test, feature = "deterministic-signing"))]
    FailingAt(
        Box<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>>,
        u32,
        core::sync::atomic::AtomicU32,
    ),
}

/// `key`'s deterministic signature over `message`.
#[cfg(any(test, feature = "deterministic-signing"))]
fn sign_deterministic(
    key: &ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>,
    message: &[u8],
) -> Result<Box<[u8; sizes::ML_DSA_65_SIG]>, SignError> {
    let mut out = Box::new([0u8; sizes::ML_DSA_65_SIG]);
    let signature = key
        .sign_deterministic(message, &[])
        .map_err(|_| SignError)?;
    out.copy_from_slice(&signature.encode());
    Ok(out)
}

impl SecretKey {
    /// `ML-DSA.KeyGen_internal(seed)`, for a key that signs as `signing` says.
    /// `None` only when AWS-LC cannot make it (it is out of memory).
    pub(crate) fn from_seed(seed: &[u8; sizes::KEY], signing: Signing) -> Option<SecretKey> {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).ok()?;
        let public = PublicKey::from_bytes(pair.public_key().as_ref().try_into().ok()?)?;
        let signer = match signing {
            Signing::Hedged => Signer::Hedged(pair),
            #[cfg(any(test, feature = "deterministic-signing"))]
            Signing::Deterministic => {
                Signer::Deterministic(Box::new(ml_dsa::ExpandedSigningKey::from_seed(seed.into())))
            }
            #[cfg(any(test, feature = "deterministic-signing"))]
            Signing::FailingAt(n) => Signer::FailingAt(
                Box::new(ml_dsa::ExpandedSigningKey::from_seed(seed.into())),
                n,
                core::sync::atomic::AtomicU32::new(0),
            ),
        };
        Some(SecretKey { signer, public })
    }

    pub(crate) fn public(&self) -> &PublicKey {
        &self.public
    }

    /// How this key signs.
    pub(crate) fn signing(&self) -> Signing {
        match self.signer {
            Signer::Hedged(_) => Signing::Hedged,
            #[cfg(any(test, feature = "deterministic-signing"))]
            Signer::Deterministic(_) => Signing::Deterministic,
            #[cfg(any(test, feature = "deterministic-signing"))]
            Signer::FailingAt(_, n, _) => Signing::FailingAt(n),
        }
    }

    /// `ML-DSA-65.Sign(sk, message, ctx = "")`.
    pub(crate) fn sign(
        &self,
        message: &[u8],
    ) -> Result<Box<[u8; sizes::ML_DSA_65_SIG]>, SignError> {
        match &self.signer {
            Signer::Hedged(pair) => {
                let mut out = Box::new([0u8; sizes::ML_DSA_65_SIG]);
                match pair.sign(message, &mut out[..]) {
                    Ok(sizes::ML_DSA_65_SIG) => Ok(out),
                    _ => Err(SignError),
                }
            }
            #[cfg(any(test, feature = "deterministic-signing"))]
            Signer::Deterministic(key) => sign_deterministic(key, message),
            #[cfg(any(test, feature = "deterministic-signing"))]
            Signer::FailingAt(key, n, asked) => {
                if asked.fetch_add(1, core::sync::atomic::Ordering::Relaxed) == *n {
                    return Err(SignError);
                }
                sign_deterministic(key, message)
            }
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::similar_names,
    reason = "test code"
)]
pub(crate) mod tests {
    use super::*;
    use aws_lc_rs::signature::{ML_DSA_44, ML_DSA_44_SIGNING, PqdsaVerifier, UnparsedPublicKey};
    use ml_dsa::MlDsa65;
    use proptest::prelude::*;
    use serde_json::Value;

    type Ours = ml_dsa::VerifyingKey<MlDsa65>;

    /// The key as the DER `SubjectPublicKeyInfo` a crate might read.
    pub(crate) fn spki(pk: &[u8; sizes::ML_DSA_65_PK]) -> Vec<u8> {
        [&SPKI_PREFIX[..], pk].concat()
    }

    /// The groups of one vector file of `tests/vectors/`, and how many tests
    /// they hold.
    fn groups(name: &str) -> (Vec<Value>, usize) {
        let path = format!("{}/tests/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
        let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let groups = file["groups"].as_array().unwrap().clone();
        let count = groups.iter().map(|g| tests_of(g).len()).sum();
        (groups, count)
    }

    fn tests_of(group: &Value) -> &Vec<Value> {
        group["tests"].as_array().unwrap()
    }

    fn bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap()).unwrap()
    }

    /// `ml-dsa`'s verdict, `false` for a wrong length or an encoding it
    /// refuses.
    fn rust_verifies(pk: &[u8], message: &[u8], ctx: &[u8], signature: &[u8]) -> bool {
        let (Ok(pk), Ok(signature)) = (pk.try_into(), signature.try_into()) else {
            return false;
        };
        ml_dsa::Signature::<MlDsa65>::decode(&signature)
            .is_some_and(|s| Ours::decode(&pk).verify_with_context(message, ctx, &s))
    }

    /// AWS-LC's verdict under a context, which production never sets, on a
    /// key parsed as [`PublicKey::from_bytes`] parses it.
    fn aws_verifies(pk: &[u8], message: &[u8], ctx: &[u8], signature: &[u8]) -> bool {
        let Ok(pk) = pk.try_into() else {
            return false;
        };
        PqdsaVerifier::new(&PublicKey::from_bytes(pk).unwrap().0.key)
            .unwrap()
            .verify_with_context(message, ctx, signature)
            .is_ok()
    }

    /// This module's verdict: the lengths are its types'.
    fn verifies(pk: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let (Ok(pk), Ok(signature)) = (pk.try_into(), signature.try_into()) else {
            return false;
        };
        PublicKey::from_bytes(pk)
            .unwrap()
            .verify(message, signature)
    }

    /// Asserts that both crates verify `signature` under the empty context.
    pub(crate) fn both_verify(
        pk: &[u8; sizes::ML_DSA_65_PK],
        message: &[u8],
        signature: &[u8; sizes::ML_DSA_65_SIG],
    ) {
        assert!(rust_verifies(pk, message, b"", signature));
        assert!(verifies(pk, message, signature));
    }

    /// NIST ACVP key generation: both crates give NIST's key for each seed.
    #[test]
    fn acvp_key_generation() {
        let (groups, count) = groups("ml_dsa_65_acvp_keygen");
        assert_eq!(count, 25);
        for t in groups.iter().flat_map(tests_of) {
            let seed: [u8; 32] = bytes(&t["seed"]).try_into().unwrap();
            let pk = bytes(&t["pk"]);
            for signing in [Signing::Hedged, Signing::Deterministic] {
                let key = SecretKey::from_seed(&seed, signing).unwrap();
                assert_eq!(&key.public().as_bytes()[..], pk, "{}", t["tcId"]);
            }
            let rust = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_seed(&seed.into());
            assert_eq!(&rust.verifying_key().encode()[..], pk, "{}", t["tcId"]);
        }
    }

    /// NIST ACVP signature generation, pure and deterministic: `ml-dsa`, the
    /// only one of the two that signs so, gives NIST's bytes, and both verify
    /// them.
    #[test]
    fn acvp_deterministic_signature_generation() {
        let (groups, count) = groups("ml_dsa_65_acvp_siggen");
        assert_eq!(count, 15);
        for t in groups.iter().flat_map(tests_of) {
            let (pk, message, ctx, signature) = (
                bytes(&t["pk"]),
                bytes(&t["message"]),
                bytes(&t["context"]),
                bytes(&t["signature"]),
            );
            let sk = bytes(&t["sk"]);
            #[allow(deprecated, reason = "NIST gives expanded keys, not seeds")]
            let key = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_expanded(
                &sk.as_slice().try_into().unwrap(),
            );
            let made = key.sign_deterministic(&message, &ctx).unwrap().encode();
            assert_eq!(&made[..], signature, "{}", t["tcId"]);
            assert!(rust_verifies(&pk, &message, &ctx, &signature));
            assert!(aws_verifies(&pk, &message, &ctx, &signature));
        }
    }

    /// NIST ACVP verification, on both crates.
    #[test]
    fn acvp_verification() {
        let (groups, count) = groups("ml_dsa_65_acvp_sigver");
        assert_eq!(count, 15);
        let mut passed = 0;
        for t in groups.iter().flat_map(tests_of) {
            let (pk, message, ctx, signature) = (
                bytes(&t["pk"]),
                bytes(&t["message"]),
                bytes(&t["context"]),
                bytes(&t["signature"]),
            );
            let expected = t["testPassed"].as_bool().unwrap();
            passed += usize::from(expected);
            let name = format!("{} {}", t["tcId"], t["reason"]);
            assert_eq!(
                rust_verifies(&pk, &message, &ctx, &signature),
                expected,
                "{name}"
            );
            assert_eq!(
                aws_verifies(&pk, &message, &ctx, &signature),
                expected,
                "{name}"
            );
        }
        assert!(passed > 0 && passed < count);
    }

    /// Wycheproof's verification tests: hints out of order or too many, `z`
    /// at and past its bound, wrong lengths, contexts. Both crates, and this
    /// module for every test without a context.
    #[test]
    fn wycheproof_verification() {
        let (groups, count) = groups("ml_dsa_65_wycheproof_verify");
        assert_eq!(count, 210);
        let mut valid = 0;
        for g in &groups {
            let pk = bytes(&g["publicKey"]);
            for t in tests_of(g) {
                let (message, signature) = (bytes(&t["msg"]), bytes(&t["sig"]));
                let ctx = t.get("ctx").map(bytes).unwrap_or_default();
                let expected = t["result"] == "valid";
                valid += usize::from(expected);
                let name = format!("{} {}", t["tcId"], t["comment"]);
                assert_eq!(
                    rust_verifies(&pk, &message, &ctx, &signature),
                    expected,
                    "{name}"
                );
                assert_eq!(
                    aws_verifies(&pk, &message, &ctx, &signature),
                    expected,
                    "{name}"
                );
                if ctx.is_empty() {
                    assert_eq!(verifies(&pk, &message, &signature), expected, "{name}");
                }
            }
        }
        assert!(valid > 0 && valid < count);
    }

    /// `aws-lc-rs`, given 1 952 raw bytes that begin as a complete DER key of
    /// ML-DSA-44, reads that key and refuses them; `ml-dsa` takes them, as
    /// `keys.md` 0.3 says of every string of this length. The module reads
    /// them as the one key they are.
    #[test]
    fn a_raw_key_that_begins_as_der_is_still_one_key() {
        let small = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &[1; 32]).unwrap();
        // The same DER as above for 1 312 bytes and id-ml-dsa-44.
        let mut raw = vec![
            0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x03, 0x11, 0x03, 0x82, 0x05, 0x21, 0x00,
        ];
        raw.extend_from_slice(small.public_key().as_ref());
        assert!(ParsedPublicKey::new(&ML_DSA_44, &raw).is_ok(), "it is DER");
        raw.resize(sizes::ML_DSA_65_PK, 0);
        assert!(
            ParsedPublicKey::new(&ML_DSA_65, &raw).is_err(),
            "the crate's reading"
        );
        let pk: [u8; sizes::ML_DSA_65_PK] = raw.try_into().unwrap();
        assert_eq!(Ours::decode(&pk.into()).encode()[..], pk);
        assert_eq!(PublicKey::from_bytes(&pk).unwrap().as_bytes(), &pk);
    }

    /// The crate also reads a key as DER, which the module's callers never
    /// offer it: their length checks come first (`from_hello`,
    /// `FolderVerifier::check`). The DER this module writes is the crate's
    /// own encoding of the same key.
    #[test]
    fn the_der_around_a_key_is_the_crates_own() {
        use aws_lc_rs::encoding::{AsDer as _, PublicKeyX509Der};
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[2; 32]).unwrap();
        let der: PublicKeyX509Der<'_> = pair.public_key().as_der().unwrap();
        let pk = pair.public_key().as_ref().try_into().unwrap();
        assert_eq!(der.as_ref(), spki(pk));
        let mut sig = vec![0; sizes::ML_DSA_65_SIG];
        pair.sign(b"m", &mut sig).unwrap();
        assert!(
            UnparsedPublicKey::new(&ML_DSA_65, spki(pk))
                .verify(b"m", &sig)
                .is_ok()
        );
    }

    #[test]
    fn a_public_key_is_equal_by_its_bytes() {
        let a = SecretKey::from_seed(&[3; 32], Signing::Hedged).unwrap();
        let b = SecretKey::from_seed(&[4; 32], Signing::Hedged).unwrap();
        assert!(*a.public() == PublicKey::from_bytes(a.public().as_bytes()).unwrap());
        assert!(a.public() != b.public());
    }

    proptest! {
        #![proptest_config(crate::proptest_config(32))]

        /// Any seed and message: the two crates make one key, each verifies
        /// what the other signs, and neither a changed message nor a changed
        /// signature passes either.
        #[test]
        fn the_two_crates_verify_each_other(
            seed in any::<[u8; 32]>(),
            message in proptest::collection::vec(any::<u8>(), 0..300),
            at in 0..sizes::ML_DSA_65_SIG,
            bit in 0u8..8,
        ) {
            let hedged = SecretKey::from_seed(&seed, Signing::Hedged).unwrap();
            let fixed = SecretKey::from_seed(&seed, Signing::Deterministic).unwrap();
            let pk = *hedged.public().as_bytes();
            prop_assert_eq!(&pk, fixed.public().as_bytes());
            for key in [&hedged, &fixed] {
                let sig = key.sign(&message).unwrap();
                prop_assert!(hedged.public().verify(&message, &sig));
                prop_assert!(rust_verifies(&pk, &message, b"", &sig[..]));
                let mut longer = message.clone();
                longer.push(0);
                prop_assert!(!hedged.public().verify(&longer, &sig));
                prop_assert!(!rust_verifies(&pk, &longer, b"", &sig[..]));
                let mut flipped = sig;
                flipped[at] ^= 1 << bit;
                prop_assert!(!hedged.public().verify(&message, &flipped));
                prop_assert!(!rust_verifies(&pk, &message, b"", &flipped[..]));
            }
        }

        /// Every string of 1 952 bytes is one key, whose only encoding is
        /// itself, to both crates, and any bytes as its signature are judged
        /// alike.
        #[test]
        fn any_1952_bytes_are_one_key(start in any::<[u8; 32]>(), fill in any::<u8>(), sig in any::<u8>()) {
            let mut pk = [fill; sizes::ML_DSA_65_PK];
            pk[..32].copy_from_slice(&start);
            let key = PublicKey::from_bytes(&pk).unwrap();
            prop_assert_eq!(key.as_bytes(), &pk);
            prop_assert_eq!(&Ours::decode(&pk.into()).encode()[..], &pk[..]);
            let sig = [sig; sizes::ML_DSA_65_SIG];
            prop_assert_eq!(key.verify(b"m", &sig), rust_verifies(&pk, b"m", b"", &sig));
        }
    }
}
