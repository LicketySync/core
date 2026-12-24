// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Signing in from a browser (section 3).

use crate::secret::Secret;

answers! {
    /// Where the browser listener is, and the code that signs in there once.
    pub struct SignInCode {
        /// The listener's loopback address.
        pub address: String,
        /// The listener's port.
        pub port: u16,
        /// The sign-in code.
        pub code: Secret,
    }

    /// A browser session.
    pub struct Session {
        /// The session token, sent as `Authorization: Bearer`.
        pub token: Secret,
        /// The session's ID, which is no secret.
        pub session: String,
        /// The key of the service's proofs, which the page never sends.
        pub proof_key: Secret,
    }

    /// The service's answer to a challenge.
    pub struct SessionProof {
        /// Keyed BLAKE3 of the challenge under the proof key.
        pub proof: Secret,
    }
}

requests! {
    /// Spends a sign-in code.
    pub struct SignIn {
        /// The code from the address's fragment.
        pub code: Secret,
    }

    /// Asks the service to prove itself.
    pub struct ProofRequest {
        /// The session's ID.
        pub session: String,
        /// 32 fresh random bytes.
        pub challenge: Secret,
    }
}

/// What the fragment of the sign-in address holds before the code.
pub const CODE_FRAGMENT: &str = "code=";

impl SignInCode {
    /// The address to open in the browser. It holds the code.
    #[must_use]
    pub fn link(&self) -> Secret {
        let port = self.port.to_string();
        let parts = [
            "http://",
            &self.address,
            ":",
            &port,
            "/#",
            CODE_FRAGMENT,
            self.code.expose(),
        ];
        // Room for all of it at once: a string that grows leaves copies.
        let mut link = String::with_capacity(parts.iter().map(|part| part.len()).sum());
        for part in parts {
            link.push_str(part);
        }
        Secret::new(link)
    }
}
