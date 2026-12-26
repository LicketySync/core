// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The key store's bytes (`keys.md` §8.2, "The file").
//!
//! Whoever can write the data directory can put anything here, so every
//! length is checked before it is used, and anything out of the ordinary is
//! damage.

use std::collections::BTreeMap;

use licketysync_engine::config::MAX_FOLDERS;
use licketysync_keys::folder::KeyError;
use licketysync_keys::key_store::{Cost, SALT, SEAL_OVERHEAD, StoreKey, checksum};
use licketysync_keys::suite::sizes;
use licketysync_keys::{FolderId, FolderKey, RandomFill, Suite};
use zeroize::Zeroizing;

use super::KeyStoreError;

pub(super) const MAGIC: &[u8; 16] = b"licketysync-keys";
/// This test version's number (`suites.md` 1.1).
const VERSION: u16 = Suite::FOLDER.as_u16();
/// Magic, version, kind, name or salt, and cost.
pub(super) const HEAD: usize = 16 + 2 + 1 + SALT + 12;
const SUM: usize = 32;

/// The longest stored key: a tier and a read or sealed key's payload.
const MAX_KEY: usize = 1 + sizes::READ_PAYLOAD;
/// The most one folder takes: the key's length, the key, whether its
/// verification key follows, and that.
const MAX_ENTRY: usize = 2 + MAX_KEY + 1 + sizes::ML_DSA_65_PK;
/// The most the name of a key left with the platform takes, with whether
/// there is one.
const MAX_LEFT: usize = 1 + SALT;
/// The largest file.
pub(super) const MAX_FILE: usize =
    HEAD + SEAL_OVERHEAD + sizes::KEY + 4 + MAX_FOLDERS * MAX_ENTRY + MAX_LEFT + SUM;

/// The name the platform keeps a store key under: random, and no secret.
pub type StoreId = [u8; SALT];

/// Where the store key comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Source {
    /// The platform keeps it under this name.
    Platform(StoreId),
    /// The passphrase makes it.
    Passphrase([u8; SALT], Cost),
}

/// What the store holds.
pub(super) struct Contents {
    pub(super) seed: Zeroizing<[u8; sizes::KEY]>,
    pub(super) keys: BTreeMap<FolderId, FolderKey>,
    /// The platform's key that a passphrase replaced and that the platform may
    /// still have.
    pub(super) left: Option<StoreId>,
}

/// A file as it was read, not opened yet.
#[derive(Debug)]
pub(super) struct Sealed {
    pub(super) source: Source,
    head: Vec<u8>,
    body: Vec<u8>,
}

/// Bytes, taken from the front.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], KeyStoreError> {
        let (front, rest) = self.0.split_at_checked(len).ok_or(KeyStoreError::Damaged)?;
        self.0 = rest;
        Ok(front)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], KeyStoreError> {
        let bytes = self.take(N)?;
        bytes.try_into().map_err(|_| KeyStoreError::Damaged)
    }

    fn u32(&mut self) -> Result<u32, KeyStoreError> {
        Ok(u32::from_be_bytes(self.array()?))
    }
}

impl Sealed {
    pub(super) fn read(file: &[u8]) -> Result<Self, KeyStoreError> {
        let mut reader = Reader(file);
        if reader.take(MAGIC.len())? != MAGIC {
            return Err(KeyStoreError::Damaged);
        }
        // Before the checksum, which a later version may make otherwise.
        match u16::from_be_bytes(reader.array()?) {
            VERSION => {}
            0 => return Err(KeyStoreError::Damaged),
            other if Suite::from_wire(other.into()).is_ok_and(Suite::is_test) => {
                return Err(KeyStoreError::TestVersion);
            }
            _ => return Err(KeyStoreError::Newer),
        }
        let (rest, sum) = file
            .split_last_chunk::<SUM>()
            .ok_or(KeyStoreError::Damaged)?;
        if checksum(rest) != *sum {
            return Err(KeyStoreError::Damaged);
        }
        let (head, body) = rest.split_at_checked(HEAD).ok_or(KeyStoreError::Damaged)?;
        let [kind] = reader.array()?;
        let name = reader.array()?;
        let cost = Cost {
            memory: reader.u32()?,
            passes: reader.u32()?,
            lanes: reader.u32()?,
        };
        let source = match kind {
            1 if (cost.memory, cost.passes, cost.lanes) == (0, 0, 0) => Source::Platform(name),
            2 if cost.is_accepted() => Source::Passphrase(name, cost),
            _ => return Err(KeyStoreError::Damaged),
        };
        Ok(Self {
            source,
            head: head.to_vec(),
            body: body.to_vec(),
        })
    }

    /// What is in it; `None` when `key` does not open it.
    pub(super) fn open(&self, key: &StoreKey) -> Option<Result<Contents, KeyStoreError>> {
        let contents = key.open(&self.head, &self.body).ok()?;
        Some(Contents::read(&contents))
    }
}

impl Contents {
    pub(super) fn read(bytes: &[u8]) -> Result<Self, KeyStoreError> {
        let mut reader = Reader(bytes);
        let mut seed = Zeroizing::new([0; sizes::KEY]);
        seed.copy_from_slice(reader.take(sizes::KEY)?);
        let count = reader.u32()?;
        let mut keys = BTreeMap::new();
        for _ in 0..count {
            let len = usize::from(u16::from_be_bytes(reader.array()?));
            let mut key = FolderKey::from_stored(reader.take(len)?).map_err(|e| match e {
                KeyError::UnimplementedSuite(_) => KeyStoreError::Newer,
                KeyError::TestVersion(_) => KeyStoreError::TestVersion,
                _ => KeyStoreError::Damaged,
            })?;
            match reader.array()? {
                [0] => {}
                [1] => {
                    // One that does not fit the folder is asked for again
                    // (`keys.md` §1.4), so it costs the person nothing.
                    let _ = key.learn_verifying_key(reader.take(sizes::ML_DSA_65_PK)?);
                }
                _ => return Err(KeyStoreError::Damaged),
            }
            if keys.insert(key.folder_id(), key).is_some() {
                return Err(KeyStoreError::Damaged);
            }
        }
        let left = match reader.array()? {
            [0] => None,
            [1] => Some(reader.array()?),
            _ => return Err(KeyStoreError::Damaged),
        };
        if !reader.0.is_empty() {
            return Err(KeyStoreError::Damaged);
        }
        Ok(Self { seed, keys, left })
    }
}

/// The contents' bytes.
///
/// # Errors
/// `TooMany` for more folders than there can be.
pub(super) fn contents<'a>(
    seed: &[u8; sizes::KEY],
    keys: impl Iterator<Item = &'a FolderKey> + Clone,
    left: Option<StoreId>,
) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
    let count = keys.clone().count();
    if count > MAX_FOLDERS {
        return Err(KeyStoreError::TooMany);
    }
    let too_long = |_| KeyStoreError::TooMany;
    // Room for all of it at once: a buffer that grows leaves copies.
    let mut out = Zeroizing::new(Vec::with_capacity(
        sizes::KEY + 4 + count * MAX_ENTRY + MAX_LEFT,
    ));
    out.extend_from_slice(seed);
    out.extend_from_slice(&u32::try_from(count).map_err(too_long)?.to_be_bytes());
    for key in keys {
        let stored = key.to_stored();
        let len = u16::try_from(stored.len()).map_err(too_long)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&stored);
        // A write key gives its own.
        match key.verifier().filter(|_| key.write_key().is_none()) {
            Some(verifier) => {
                out.push(1);
                out.extend_from_slice(verifier.verifying_key());
            }
            None => out.push(0),
        }
    }
    match left {
        Some(id) => {
            out.push(1);
            out.extend_from_slice(&id);
        }
        None => out.push(0),
    }
    Ok(out)
}

/// The whole file, with `contents` sealed under `key`, which `source` gives.
pub(super) fn file(
    contents: &[u8],
    key: &StoreKey,
    source: Source,
    rng: &mut RandomFill<'_>,
) -> Option<Vec<u8>> {
    let (kind, name, cost) = match source {
        Source::Platform(name) => (1, name, [0; 3]),
        Source::Passphrase(salt, cost) => (2, salt, [cost.memory, cost.passes, cost.lanes]),
    };
    let mut file = Vec::with_capacity(HEAD + SEAL_OVERHEAD + contents.len() + SUM);
    file.extend_from_slice(MAGIC);
    file.extend_from_slice(&VERSION.to_be_bytes());
    file.push(kind);
    file.extend_from_slice(&name);
    for number in cost {
        file.extend_from_slice(&number.to_be_bytes());
    }
    let sealed = key.seal(rng, &file, contents).ok()?;
    file.extend_from_slice(&sealed);
    let sum = checksum(&file);
    file.extend_from_slice(&sum);
    Some(file)
}
