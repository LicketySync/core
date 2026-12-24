// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! How the service proves to a page that it is still the one the page signed
//! in to (section 3.4).

use zeroize::Zeroize;

use crate::secret::Secret;

/// `BLAKE3_keyed(proof_key, challenge)`, which the service answers with and
/// the page computes to compare. The only call into BLAKE3 outside the `keys`
/// crate (`suites.md` 2.4): the proof key is random, serves nothing else and
/// never leaves the service and the page.
#[must_use]
pub fn session_proof(proof_key: &[u8; 32], challenge: &[u8; 32]) -> Secret {
    // Not `blake3::keyed_hash`, whose hasher cannot be wiped afterwards.
    let mut hasher = blake3::Hasher::new_keyed(proof_key);
    hasher.update(challenge);
    let mut hash = hasher.finalize();
    hasher.zeroize();
    let proof = Secret::from_bytes(hash.as_bytes());
    hash.zeroize();
    proof
}

/// The known answer that the service's and the page's tests share: the proof
/// for the key 0, 1, … 31 and the challenge 32, 33, … 63. Computed from the
/// BLAKE3 specification by a separate implementation, not by the crate.
pub const KNOWN_ANSWER: &str = "4-SbETkNzQNvlSuSnU7epYAk3tOlxki-5rs6lGrKz8s";
