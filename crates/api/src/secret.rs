// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The one type every secret travels in (section 4, "Logs"; TM-6).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::wire::{Types, Wire};

/// How many characters 32 bytes take in base64url without padding.
const TEXT_LEN: usize = 43;

/// A folder key, passphrase, sign-in code, token or proof key: a string on the
/// wire (random bytes as base64url without padding), wiped from memory when
/// dropped, each clone on its own. It prints as `Secret([redacted])`, has no
/// `Display`, and `==` takes the same time wherever two secrets of one length
/// differ (`suites.md` 4.2).
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// Takes over a string, which is wiped with the secret.
    #[must_use]
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    /// 32 bytes, as base64url.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        // Room for all of it at once: a string that grows leaves copies.
        let mut text = Zeroizing::new(String::with_capacity(TEXT_LEN));
        URL_SAFE_NO_PAD.encode_string(bytes, &mut text);
        Self(text)
    }

    /// The 32 bytes it stands for; `None` when it is anything else.
    #[must_use]
    pub fn to_bytes(&self) -> Option<Zeroizing<[u8; 32]>> {
        if self.0.len() != TEXT_LEN {
            return None;
        }
        // One more than needed: the decoder asks for its upper estimate.
        let mut buffer = Zeroizing::new([0; 33]);
        let len = URL_SAFE_NO_PAD
            .decode_slice(self.0.as_bytes(), buffer.as_mut_slice())
            .ok()?;
        let mut bytes = Zeroizing::new([0; 32]);
        bytes.copy_from_slice(buffer.get(..len).filter(|b| b.len() == 32)?);
        Some(bytes)
    }

    /// The text itself. Every call is a place the secret leaves its type.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for Secret {}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

impl serde::Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Text;
        impl serde::de::Visitor<'_> for Text {
            type Value = Secret;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E>(self, text: &str) -> Result<Secret, E> {
                Ok(Secret::new(text.to_owned()))
            }
            fn visit_string<E>(self, text: String) -> Result<Secret, E> {
                Ok(Secret::new(text))
            }
        }
        // The reader's own error repeats what it was given, such as a number
        // where a passphrase belongs.
        d.deserialize_string(Text)
            .map_err(|_| serde::de::Error::custom("a secret must be a string"))
    }
}

impl Wire for Secret {
    fn schema(_: &mut Types) -> Value {
        json!({ "type": "string", "format": "password" })
    }
}
