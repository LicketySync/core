// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Step 4 of the handshake (`protocol.md` 3.5): the folder proof, one for
//! every tier. The prover seals a `ProofPayload` naming the tier
//! it reports, and whether it needs the folder's verification key, under the
//! proof key of the transcript, with the hint as
//! associated data; a payload that opens proves that its sender holds the
//! folder's access key (TM-32). Every value is the keys crate's
//! ([`HandshakeKeys`], `keys.md` 4, which draws each proof's nonce from the
//! caller's randomness); this module only frames them.

use licketysync_keys::folder::FolderKey;
use licketysync_keys::handshake::HandshakeKeys;
use licketysync_keys::{FolderId, FolderVerifier, RandomFill, Role, SealError, Suite, Tier};
use prost::Message as _;

use crate::hello::TranscriptHash;
use crate::limits::PROOF_NONCE_LEN;
use crate::messages::{FolderProof, ProofPayload};
use crate::parse::Parse;

/// What a device holds of one folder for its handshakes: the handshake keys
/// derived from its folder key, its suite, the device's own tier, and the
/// folder's verifier (suite, verification key and folder ID, which every
/// record of the folder is checked against), which a read or sealed key lacks
/// until a peer sent the verification key (`keys.md` 1.4): such a holder
/// proves its key all the same, and says that it needs the other.
/// The engine builds one per folder it holds and has not paused, and hands
/// them to the connection on every call that needs them. Zeroized on drop
/// (the keys); its `Debug` names only the folder.
#[derive(Debug)]
pub struct FolderCredential {
    keys: HandshakeKeys,
    suite: Suite,
    verifier: Option<FolderVerifier>,
    tier: Tier,
}

/// What a peer's `FolderProof` that opened said (3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The tier it reports.
    pub tier: Tier,
    /// It needs the folder's verification key.
    pub needs_key: bool,
}

impl FolderCredential {
    /// The credential of the folder `key` is a key to, at its tier.
    #[must_use]
    pub fn new(key: &FolderKey) -> Self {
        Self {
            keys: key.handshake_keys(),
            suite: key.suite(),
            verifier: key.verifier().cloned(),
            tier: key.tier(),
        }
    }

    /// The folder's verifier; `None` while its verification key is not known
    /// here.
    #[must_use]
    pub fn verifier(&self) -> Option<&FolderVerifier> {
        self.verifier.as_ref()
    }

    /// The folder.
    #[must_use]
    pub fn folder_id(&self) -> FolderId {
        self.keys.folder_id()
    }

    /// The folder's suite.
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// This device's tier for the folder, the one its proofs report.
    #[must_use]
    pub fn tier(&self) -> Tier {
        self.tier
    }

    /// The folder's hint for the transcript `th` and the prover's `role`.
    #[must_use]
    pub fn hint(&self, th: &TranscriptHash, role: Role) -> [u8; 32] {
        self.keys.hint(&th.0, role)
    }

    /// This device's `FolderProof` for the folder on the connection whose
    /// transcript is `th`, as the side with `role`. It says whether this
    /// device needs the folder's verification key.
    ///
    /// # Errors
    /// [`SealError`] only for a payload beyond the cipher's limit, which a
    /// four-byte payload never is.
    pub fn prove(
        &self,
        th: &TranscriptHash,
        role: Role,
        rng: &mut RandomFill<'_>,
    ) -> Result<FolderProof, SealError> {
        let folder_key = if self.verifier.is_some() {
            HOLDS_KEY
        } else {
            NEEDS_KEY
        };
        seal_proof(&self.keys, th, role, self.tier, folder_key, rng)
    }

    /// Opens a peer's `FolderProof` whose hint matched this folder (3.5 steps
    /// 3 and 4); `peer_role` is the prover's.
    ///
    /// # Errors
    /// [`ProofFailure`], every one answered REJECTED.
    pub fn open(
        &self,
        th: &TranscriptHash,
        peer_role: Role,
        proof: &FolderProof,
    ) -> Result<Opened, ProofFailure> {
        // A proof whose hint is not this folder's for the prover's role does
        // not open (step 2 matched it already in the connection).
        if proof.hint.as_slice() != self.keys.hint(&th.0, peer_role) {
            return Err(ProofFailure::Seal);
        }
        let nonce = <[u8; PROOF_NONCE_LEN]>::try_from(proof.nonce.as_slice())
            .map_err(|_| ProofFailure::Seal)?;
        let opened = self
            .keys
            .open_proof(&th.0, peer_role, &nonce, &proof.sealed)
            .map_err(|_| ProofFailure::Seal)?;
        let payload = ProofPayload::parse(&opened).map_err(|_| ProofFailure::Payload)?;
        let tier = Tier::from_wire(payload.tier).ok_or(ProofFailure::Tier(payload.tier))?;
        let needs_key = match payload.folder_key {
            HOLDS_KEY => false,
            NEEDS_KEY => true,
            other => return Err(ProofFailure::FolderKey(other)),
        };
        Ok(Opened { tier, needs_key })
    }
}

/// `ProofPayload.folder_key`: the prover holds the folder's verification key.
pub(crate) const HOLDS_KEY: u32 = 1;
/// `ProofPayload.folder_key`: the prover needs the verification key.
pub(crate) const NEEDS_KEY: u32 = 2;

/// Why a `FolderProof` whose hint matched did not open the folder (3.5 steps
/// 3 and 4). Each is answered with the same uniform REJECTED.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofFailure {
    /// The sealed payload did not open under this connection's proof key.
    Seal,
    /// The opened payload does not parse.
    Payload,
    /// The reported tier is not 1, 2 or 3.
    Tier(u32),
    /// The `folder_key` value is not 1 or 2.
    FolderKey(u32),
}

/// The `FolderProof` of the folder whose handshake keys are `keys`, for the
/// transcript `th` and the prover's `role`, reporting `tier` and `folder_key`: the hint, and
/// the keys crate's `seal_proof` of `ProofPayload { tier, folder_key }` (24 fresh bytes from
/// `rng` as the nonce, the hint as associated data). Crate-private: a device
/// proves through [`FolderCredential::prove`], which reports its own tier; the
/// vectors seal every tier under one folder's keys.
pub(crate) fn seal_proof(
    keys: &HandshakeKeys,
    th: &TranscriptHash,
    role: Role,
    tier: Tier,
    folder_key: u32,
    rng: &mut RandomFill<'_>,
) -> Result<FolderProof, SealError> {
    let payload = ProofPayload {
        tier: tier.to_wire(),
        folder_key,
    }
    .encode_to_vec();
    let (nonce, sealed) = keys.seal_proof(&th.0, role, &payload, rng)?;
    Ok(FolderProof {
        hint: keys.hint(&th.0, role).to_vec(),
        sealed,
        nonce: nonce.to_vec(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
mod tests {
    use licketysync_keys::WriteKey;
    use licketysync_keys::secret::WriteSecret;

    use super::*;

    fn folder(byte: u8) -> WriteKey {
        WriteKey::from_secret(Suite::FOLDER, WriteSecret::from_bytes([byte; 32])).unwrap()
    }

    fn tiers(byte: u8) -> [FolderKey; 3] {
        let w = folder(byte);
        let r = w.read_key();
        let s = w.sealed_key();
        [
            FolderKey::from(folder(byte)),
            FolderKey::from(r),
            FolderKey::from(s),
        ]
    }

    #[test]
    fn every_tier_proves_to_every_tier_and_reports_its_own() {
        let th = TranscriptHash([3; 32]);
        let mut fill = |b: &mut [u8]| b.fill(0x55);
        for prover in tiers(1) {
            let p = FolderCredential::new(&prover);
            let proof = p.prove(&th, Role::A, &mut fill).unwrap();
            assert_eq!(proof.sealed.len(), 20, "a full payload seals to 20 bytes");
            assert_eq!(proof.nonce, vec![0x55; 24]);
            for verifier in tiers(1) {
                let v = FolderCredential::new(&verifier);
                assert_eq!(v.hint(&th, Role::A), proof.hint.as_slice());
                assert_eq!(
                    v.open(&th, Role::A, &proof),
                    Ok(Opened {
                        tier: prover.tier(),
                        needs_key: false
                    })
                );
            }
        }
    }

    #[test]
    fn the_proof_is_bound_to_the_transcript_role_and_folder() {
        let th = TranscriptHash([3; 32]);
        let mut fill = |b: &mut [u8]| b.fill(1);
        let [w, _, _] = tiers(1);
        let c = FolderCredential::new(&w);
        assert_eq!(c.folder_id(), w.folder_id());
        assert_eq!(c.suite(), Suite::FOLDER);
        assert_eq!(c.tier(), Tier::Write);
        let proof = c.prove(&th, Role::A, &mut fill).unwrap();
        // Replayed into another connection: another proof key.
        assert_eq!(
            c.open(&TranscriptHash([4; 32]), Role::A, &proof),
            Err(ProofFailure::Seal)
        );
        // Reflected: the sender's hint for role B is another hint.
        assert_ne!(c.hint(&th, Role::B), proof.hint.as_slice());
        let mut moved = proof.clone();
        moved.hint = c.hint(&th, Role::B).to_vec();
        assert_eq!(c.open(&th, Role::B, &moved), Err(ProofFailure::Seal));
        // Another folder's key opens nothing.
        let [other, _, _] = tiers(2);
        let o = FolderCredential::new(&other);
        assert_ne!(o.hint(&th, Role::A), proof.hint.as_slice());
        assert_eq!(o.open(&th, Role::A, &proof), Err(ProofFailure::Seal));
        let mut bad_nonce = proof.clone();
        bad_nonce.nonce.truncate(23);
        assert_eq!(c.open(&th, Role::A, &bad_nonce), Err(ProofFailure::Seal));
    }

    /// `protocol.md` 3.5: a read or sealed key without the folder's
    /// verification key proves the folder and asks for it, and opens the proofs
    /// of others as any holder does.
    #[test]
    fn a_key_without_its_verification_key_proves_and_asks() {
        let th = TranscriptHash([3; 32]);
        let mut fill = |b: &mut [u8]| b.fill(0x55);
        let [write, ..] = tiers(1);
        let holder = FolderCredential::new(&write);
        for key in tiers(1) {
            let bare = FolderKey::from_payload(key.tier(), &key.payload()).unwrap();
            let c = FolderCredential::new(&bare);
            let needs_key = key.tier() != Tier::Write;
            assert_eq!(c.verifier().is_none(), needs_key);
            assert_eq!(c.suite(), Suite::FOLDER);
            let proof = c.prove(&th, Role::A, &mut fill).unwrap();
            let said = Opened {
                tier: key.tier(),
                needs_key,
            };
            assert_eq!(holder.open(&th, Role::A, &proof), Ok(said));
            let theirs = holder.prove(&th, Role::B, &mut fill).unwrap();
            assert!(!c.open(&th, Role::B, &theirs).unwrap().needs_key);
        }
    }

    #[test]
    fn a_payload_that_opens_but_is_wrong_is_refused() {
        let th = TranscriptHash([3; 32]);
        let [w, _, _] = tiers(1);
        let keys = w.handshake_keys();
        let c = FolderCredential::new(&w);
        let seal = |payload: &[u8]| {
            let (nonce, sealed) = keys
                .seal_proof(&th.0, Role::A, payload, &mut |b: &mut [u8]| b.fill(9))
                .unwrap();
            FolderProof {
                hint: keys.hint(&th.0, Role::A).to_vec(),
                sealed,
                nonce: nonce.to_vec(),
            }
        };
        assert_eq!(
            c.open(&th, Role::A, &seal(&[0x20, 0, 0x28, 1])),
            Err(ProofFailure::Tier(0))
        );
        assert_eq!(
            c.open(&th, Role::A, &seal(&[0x20, 4, 0x28, 1])),
            Err(ProofFailure::Tier(4))
        );
        assert_eq!(c.open(&th, Role::A, &seal(&[])), Err(ProofFailure::Tier(0)));
        assert_eq!(
            c.open(&th, Role::A, &seal(&[0x0b])),
            Err(ProofFailure::Payload)
        );
        // Fields a later release adds are skipped.
        assert_eq!(
            c.open(&th, Role::A, &seal(&[0x30, 1, 0x20, 3, 0x28, 1])),
            Ok(Opened {
                tier: Tier::Sealed,
                needs_key: false
            })
        );
        // folder_key absent, 1, 2 and any other value.
        assert_eq!(
            c.open(&th, Role::A, &seal(&[0x20, 3])),
            Err(ProofFailure::FolderKey(0))
        );
        assert_eq!(
            c.open(&th, Role::A, &seal(&[0x20, 3, 0x28, 2])),
            Ok(Opened {
                tier: Tier::Sealed,
                needs_key: true
            })
        );
        assert_eq!(
            c.open(&th, Role::A, &seal(&[0x20, 3, 0x28, 3])),
            Err(ProofFailure::FolderKey(3))
        );
    }
}
