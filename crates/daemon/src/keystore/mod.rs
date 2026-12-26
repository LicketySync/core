// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The key store (`keys.md` §8.2; TM-6, TM-39): the device seed and one key
//! for each folder, in one encrypted file. Its store key is kept by the
//! platform's keystore or made from the person's passphrase.
//!
//! A file that cannot be used is never replaced: a damaged one may still be
//! repaired from a backup, and one of a later release belongs to that.

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use licketysync_api::Secret;
use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::service::{KeyStoreLock, KeyStoreState};
use licketysync_keys::device::DeviceKey;
use licketysync_keys::key_store::{Cost, PassphraseError, SALT, StoreKey};
use licketysync_keys::secret::DeviceSeed;
use licketysync_keys::{DeviceId, FolderId, FolderKey, RandomFill, Signing};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::clock::{NoRandomness, Random};
use crate::replace::Placed;

mod files;
mod format;
mod platform;
#[cfg(target_os = "linux")]
mod secret_service;
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests;

pub use format::StoreId;
pub use platform::{Asking, NoPlatformKeys, PlatformKeys, Unavailable};
#[cfg(target_os = "linux")]
pub use secret_service::SecretService;

pub(crate) use files::{FILES, NAME, NEW, Stored, recognise};

use files::Files;
use format::{Contents, Sealed, Source};

/// What went wrong with the key store. Nothing has changed, but for
/// `NotLasting`, `PassphraseNotLasting` and `OldKeyLeft`.
#[derive(Debug)]
pub enum KeyStoreError {
    /// There is none, and the platform cannot keep its key: it takes a
    /// passphrase.
    Missing,
    /// It needs its passphrase.
    Locked,
    /// The platform's keystore, which has its key or is to keep one, is
    /// locked or gives no answer.
    PlatformLocked,
    /// The platform's keystore answers, but has no key that opens the file.
    PlatformLost,
    /// The passphrase is missing or wrong.
    WrongPassphrase,
    /// The new passphrase is empty.
    EmptyPassphrase,
    /// The file is not whole, or something else.
    Damaged,
    /// A later release made the file.
    Newer,
    /// Another test version made the file.
    TestVersion,
    /// The file or its directory is a link, another user's, or open to
    /// others.
    Unsafe,
    /// A file came where there was none.
    Appeared,
    /// More folders than there can be.
    TooMany,
    /// The key allows less than the one that is there.
    Lower,
    /// Not enough memory to use the passphrase.
    Memory,
    /// The system gave no random bytes.
    Random,
    /// The file cannot be read or written.
    Io(io::Error),
    /// The change is made and in use, but the disk did not confirm that it
    /// lasts.
    NotLasting(io::Error),
    /// The same of a new passphrase, so the platform keeps the key that it
    /// replaced.
    PassphraseNotLasting(io::Error),
    /// The passphrase is set, but the platform may still have the key that it
    /// replaced.
    OldKeyLeft,
}

/// The same words as in an answer of the API.
impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_answer().fmt(f)?;
        match self {
            Self::Io(e) | Self::NotLasting(e) | Self::PassphraseNotLasting(e) => {
                write!(f, " ({e})")
            }
            _ => Ok(()),
        }
    }
}

impl std::error::Error for KeyStoreError {}

impl From<io::Error> for KeyStoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rustix::io::Errno> for KeyStoreError {
    fn from(e: rustix::io::Errno) -> Self {
        Self::Io(e.into())
    }
}

impl From<NoRandomness> for KeyStoreError {
    fn from(_: NoRandomness) -> Self {
        Self::Random
    }
}

impl From<PassphraseError> for KeyStoreError {
    fn from(e: PassphraseError) -> Self {
        match e {
            PassphraseError::Cost => Self::Damaged,
            PassphraseError::Memory => Self::Memory,
        }
    }
}

impl KeyStoreError {
    fn as_answer(&self) -> ApiError {
        let failed = |message, fix| ApiError::in_words(ErrorCode::StoreFailed, message, fix);
        match self {
            Self::Missing => ErrorCode::KeyStoreMissing.into(),
            Self::Locked => ErrorCode::KeyStoreLocked.into(),
            Self::PlatformLocked => ApiError::platform_keys_locked(),
            Self::PlatformLost => ApiError::platform_keys_lost(),
            Self::WrongPassphrase => ErrorCode::WrongPassphrase.into(),
            Self::EmptyPassphrase => ApiError::in_words(
                ErrorCode::BadRequest,
                "A passphrase cannot be empty.",
                "Type a passphrase, then try again.",
            ),
            Self::Damaged => failed(
                "The file \"keys\" with your folder keys is damaged. It was left as it is.",
                "Put back a copy of it from a backup. Or move it away, restart LicketySync, and \
                 add each folder again with its key from another device.",
            ),
            Self::Newer => failed(
                "A newer LicketySync made the file \"keys\" with your folder keys.",
                "Update LicketySync, then try again.",
            ),
            Self::TestVersion => failed(
                "Another test version of LicketySync made the file \"keys\" with your folder \
                 keys. It was left as it is.",
                "Test versions do not take over each other's folders. Move LicketySync's data \
                 folder away, restart LicketySync, then add and share your folders again. Your \
                 files stay where they are. If you did not change versions, the file is damaged: \
                 put back a copy of it from a backup instead.",
            ),
            Self::Unsafe => failed(
                "The file \"keys\" with your folder keys, or the folder it is in, is a link, \
                 belongs to somebody else or can be changed by others.",
                "Put a file and a folder of your own there that only you can change, then \
                 restart LicketySync.",
            ),
            Self::Appeared => failed(
                "A file \"keys\" came into LicketySync's data folder while LicketySync was \
                 running, so no new one was made.",
                "Restart LicketySync, so that it reads that file.",
            ),
            Self::TooMany => ApiError::too_many_folders(),
            Self::Lower => ErrorCode::KeyNotHigher.into(),
            Self::Memory => ApiError::in_words(
                ErrorCode::Internal,
                "There is not enough memory free to use your passphrase.",
                "Close some programs, then try again.",
            ),
            Self::Random => ErrorCode::Internal.into(),
            Self::Io(_) => ErrorCode::StoreFailed.into(),
            Self::NotLasting(_) => failed(
                "The change to your folder keys is made, but the disk reported an error, so a \
                 power cut could undo it.",
                "Check the disk for problems.",
            ),
            Self::PassphraseNotLasting(_) => failed(
                "Your passphrase is set, but the disk reported an error, so a power cut could \
                 undo it. This computer's keyring therefore still has the old key to your folder \
                 keys, \"LicketySync: opens your folder keys\".",
                "Check the disk, then set your passphrase again, which also deletes the old key.",
            ),
            Self::OldKeyLeft => ErrorCode::KeyringEntryLeft.into(),
        }
    }
}

impl From<KeyStoreError> for ApiError {
    fn from(e: KeyStoreError) -> Self {
        e.as_answer()
    }
}

type Result<T> = std::result::Result<T, KeyStoreError>;

/// Lets `make` draw from the system's generator, and gives what it made only
/// if there were random bytes each time.
pub(crate) fn drawn<T>(
    random: &dyn Random,
    make: impl FnOnce(&mut RandomFill<'_>) -> T,
) -> std::result::Result<T, NoRandomness> {
    let mut failed = false;
    let result = make(&mut |bytes| failed |= random.fill(bytes).is_err());
    if failed {
        Err(NoRandomness)
    } else {
        Ok(result)
    }
}

/// The key store of one data directory.
pub struct KeyStore {
    files: Files,
    platform: Box<dyn PlatformKeys>,
    random: Arc<dyn Random>,
    /// Held by whatever changes the store, across the slow parts: Argon2id,
    /// the platform, the disk. Always taken before `state`.
    turn: Mutex<()>,
    /// Never held across a slow part, so that asking for it does not wait.
    state: Mutex<State>,
}

enum State {
    Missing {
        /// The platform's keystore could keep a store's key once it is
        /// unlocked.
        locked: bool,
    },
    Locked(Arc<Sealed>),
    Open(Box<Open>),
}

struct Open {
    contents: Contents,
    device_id: DeviceId,
    lock: Arc<Lock>,
}

/// What the file is sealed with.
struct Lock {
    source: Source,
    key: StoreKey,
}

/// A passphrase as Argon2id gets it: in Unicode's composed form, since
/// keyboards differ in how they write one accented letter.
fn normal(passphrase: &Secret) -> Zeroizing<String> {
    let text = passphrase.expose();
    // Room for all of it at once: a buffer that grows leaves copies. The
    // composed form is at most three times as long.
    let mut normal = Zeroizing::new(String::with_capacity(text.len().saturating_mul(3)));
    normal.extend(text.nfc());
    normal
}

fn lasting(placed: Placed) -> Result<()> {
    match placed {
        Placed::Lasting => Ok(()),
        Placed::Unsure(e) => Err(KeyStoreError::NotLasting(e)),
    }
}

fn hold<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Open {
    fn new(contents: Contents, lock: Lock) -> Result<Self> {
        let seed = DeviceSeed::from_bytes(*contents.seed);
        let device = DeviceKey::from_device_seed(&seed, Signing::default())
            .map_err(|_| KeyStoreError::Memory)?;
        Ok(Self {
            device_id: device.device_id(),
            contents,
            lock: Arc::new(lock),
        })
    }
}

impl KeyStore {
    /// Reads the key store in `data_dir`, or makes one where there is none
    /// and the platform can keep its key. It never asks the person anything.
    ///
    /// # Errors
    /// For a file that cannot be used, which is left as it is. A store that
    /// is locked or missing is no error.
    pub fn open(
        data_dir: &Path,
        platform: Box<dyn PlatformKeys>,
        random: Arc<dyn Random>,
    ) -> Result<Self> {
        Self::open_at(Files::new(data_dir), platform, random)
    }

    /// Makes every write from now on one that may not last.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn lose_writes(&self) {
        let unsure = &self.files.unsure;
        unsure.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn open_at(
        files: Files,
        platform: Box<dyn PlatformKeys>,
        random: Arc<dyn Random>,
    ) -> Result<Self> {
        let state = match files.read()? {
            Some(file) => State::Locked(Arc::new(Sealed::read(&file)?)),
            None => State::Missing { locked: false },
        };
        let store = Self {
            files,
            platform,
            random,
            turn: Mutex::default(),
            state: Mutex::new(state),
        };
        match store.ready(Asking::Not) {
            Ok(())
            | Err(
                KeyStoreError::Missing
                | KeyStoreError::Locked
                | KeyStoreError::PlatformLocked
                | KeyStoreError::PlatformLost
                // It was made and is in use; the next start shows whether it
                // lasted.
                | KeyStoreError::NotLasting(_),
            ) => Ok(store),
            Err(e) => Err(e),
        }
    }

    /// Whether keys can be used. A store that waits for the platform's
    /// keystore to be unlocked is locked, also before it is made.
    pub fn state(&self) -> KeyStoreState {
        match *hold(&self.state) {
            State::Missing { locked: false } => KeyStoreState::Missing,
            State::Missing { locked: true } | State::Locked(_) => KeyStoreState::Locked,
            State::Open(_) => KeyStoreState::Open,
        }
    }

    /// What opens it; `None` while there is nothing to open it.
    pub fn lock(&self) -> Option<KeyStoreLock> {
        let source = match &*hold(&self.state) {
            State::Missing { locked } => return locked.then_some(KeyStoreLock::Keyring),
            State::Locked(sealed) => sealed.source,
            State::Open(open) => open.lock.source,
        };
        Some(match source {
            Source::Platform(_) => KeyStoreLock::Keyring,
            Source::Passphrase(..) => KeyStoreLock::Passphrase,
        })
    }

    /// Whether a passphrase opens it.
    pub fn has_passphrase(&self) -> bool {
        self.lock() == Some(KeyStoreLock::Passphrase)
    }

    /// This device's ID, while the store is open.
    pub fn device_id(&self) -> Option<DeviceId> {
        match &*hold(&self.state) {
            State::Open(open) => Some(open.device_id),
            State::Missing { .. } | State::Locked(_) => None,
        }
    }

    /// What this device proves itself with, while the store is open.
    pub fn device_seed(&self) -> Option<DeviceSeed> {
        match &*hold(&self.state) {
            State::Open(open) => Some(DeviceSeed::from_bytes(*open.contents.seed)),
            State::Missing { .. } | State::Locked(_) => None,
        }
    }

    /// Opens the store, or makes it, if it takes no passphrase: the platform's
    /// keystore may have become ready since the last look, or let the person
    /// be asked.
    ///
    /// # Errors
    /// `Missing`, `Locked`, `PlatformLocked` or `PlatformLost` when it does
    /// take something.
    pub fn ready(&self, asking: Asking) -> Result<()> {
        let _turn = hold(&self.turn);
        self.ready_in_turn(asking)
    }

    /// The same, but only if the platform's keystore could make a difference
    /// and nothing else is at work on the store, which may be waiting for the
    /// person.
    pub fn look_again(&self) {
        if self.state() == KeyStoreState::Open || self.has_passphrase() {
            return;
        }
        let _turn = match self.turn.try_lock() {
            Ok(turn) => turn,
            Err(TryLockError::Poisoned(turn)) => turn.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        // The state says what came of it.
        let _ = self.ready_in_turn(Asking::Not);
    }

    fn ready_in_turn(&self, asking: Asking) -> Result<()> {
        let sealed = match &*hold(&self.state) {
            State::Open(_) => return Ok(()),
            State::Locked(sealed) => Some(sealed.clone()),
            State::Missing { .. } => None,
        };
        let Some(sealed) = sealed else {
            return self.make_for_platform(asking);
        };
        let Source::Platform(id) = sealed.source else {
            return Err(KeyStoreError::Locked);
        };
        let key = match self.platform.get(&id, asking) {
            Ok(key) => key.ok_or(KeyStoreError::PlatformLost)?,
            Err(_) => return Err(KeyStoreError::PlatformLocked),
        };
        // A key that does not open it is another store's.
        let contents = sealed.open(&key).ok_or(KeyStoreError::PlatformLost)??;
        let source = sealed.source;
        self.set_open(Open::new(contents, Lock { source, key })?);
        Ok(())
    }

    fn set_open(&self, open: Open) {
        *hold(&self.state) = State::Open(Box::new(open));
    }

    /// Makes a new store whose key the platform keeps.
    fn make_for_platform(&self, asking: Asking) -> Result<()> {
        let id = self.draw()?;
        let key = drawn(self.random.as_ref(), StoreKey::generate)?;
        // Nothing may hang on a key that does not come back.
        let kept = self.platform.put(&id, &key, asking);
        let kept = kept.and_then(|()| self.platform.get(&id, Asking::Not));
        let locked = matches!(kept, Err(Unavailable::Locked));
        if !matches!(kept, Ok(Some(kept)) if bool::from(kept.ct_eq(&key))) {
            if !locked {
                // It may be there all the same.
                let _ = self.platform.remove(&id, Asking::Not);
            }
            *hold(&self.state) = State::Missing { locked };
            return Err(if locked {
                KeyStoreError::PlatformLocked
            } else {
                KeyStoreError::Missing
            });
        }
        let source = Source::Platform(id);
        let made = self.make(Lock { source, key });
        if made
            .as_ref()
            .is_err_and(|e| !matches!(e, KeyStoreError::NotLasting(_)))
        {
            // No file needs it.
            let _ = self.platform.remove(&id, Asking::Not);
        }
        made
    }

    /// Makes a new store, with a device seed of its own.
    fn make(&self, lock: Lock) -> Result<()> {
        // Looked at again: what came there since is not ours to replace.
        if self.files.read()?.is_some() {
            return Err(KeyStoreError::Appeared);
        }
        let mut seed = Zeroizing::new([0; 32]);
        self.random.fill(seed.as_mut_slice())?;
        let contents = Contents {
            seed,
            keys: std::collections::BTreeMap::new(),
            left: None,
        };
        let file = self.seal(&contents.seed, [].iter(), None, &lock)?;
        // All that can fail comes before the file.
        let open = Open::new(contents, lock)?;
        let placed = self.files.write(&file)?;
        self.set_open(open);
        lasting(placed)
    }

    /// The file with this seed and these keys.
    fn seal<'a>(
        &self,
        seed: &[u8; 32],
        keys: impl Iterator<Item = &'a FolderKey> + Clone,
        left: Option<StoreId>,
        lock: &Lock,
    ) -> Result<Vec<u8>> {
        let contents = format::contents(seed, keys, left)?;
        let file = drawn(self.random.as_ref(), |rng| {
            format::file(&contents, &lock.key, lock.source, rng)
        })?;
        file.ok_or(KeyStoreError::Memory)
    }

    fn draw<const N: usize>(&self) -> Result<[u8; N]> {
        let mut bytes = [0; N];
        self.random.fill(&mut bytes)?;
        Ok(bytes)
    }

    /// A lock made from a passphrase, with this release's cost.
    fn passphrase_lock(&self, passphrase: &Secret) -> Result<Lock> {
        let salt: [u8; SALT] = self.draw()?;
        let cost = Cost::CURRENT;
        let key = StoreKey::from_passphrase(normal(passphrase).as_bytes(), &salt, cost)?;
        Ok(Lock {
            source: Source::Passphrase(salt, cost),
            key,
        })
    }

    /// Opens a locked store with its passphrase. One whose key the platform
    /// has, or is to keep, opens without: the platform may then ask the
    /// person.
    ///
    /// # Errors
    /// `WrongPassphrase` also when it is open already; `Missing`,
    /// `PlatformLocked`, `PlatformLost`, or what goes wrong with the file.
    pub fn unlock(&self, passphrase: Option<&Secret>) -> Result<()> {
        let _turn = hold(&self.turn);
        if !self.has_passphrase() {
            return self.ready_in_turn(Asking::Allowed);
        }
        let passphrase = passphrase.ok_or(KeyStoreError::WrongPassphrase)?;
        let Some((contents, lock)) = self.open_with(passphrase)? else {
            self.forget_left();
            return Ok(());
        };
        let outdated = matches!(lock.source, Source::Passphrase(_, cost) if cost.is_outdated());
        let mut open = Open::new(contents, lock)?;
        if outdated
            // Only now is the passphrase there to make a stronger key from.
            // The old file serves as well when this fails.
            && let Ok(stronger) = self.passphrase_lock(passphrase)
            && let Ok(file) = self.seal_all(&open.contents, &stronger)
            && self.files.write(&file).is_ok()
        {
            open.lock = Arc::new(stronger);
        }
        self.set_open(open);
        self.forget_left();
        Ok(())
    }

    /// The file with all of `contents`.
    fn seal_all(&self, contents: &Contents, lock: &Lock) -> Result<Vec<u8>> {
        self.seal(&contents.seed, contents.keys.values(), contents.left, lock)
    }

    /// Writes the file of an open store again.
    fn rewrite(&self) -> Result<Placed> {
        let file = self.with_open(|open| self.seal_all(&open.contents, &open.lock))??;
        self.files.write(&file)
    }

    /// Tries again to remove the platform's key that a passphrase replaced,
    /// without asking the person.
    fn forget_left(&self) {
        let left = self.with_open(|open| open.contents.left);
        if let Ok(Some(id)) = left
            // The last write may not have lasted, and the file before it needs
            // the key.
            && matches!(self.rewrite(), Ok(Placed::Lasting))
        {
            // The file still names it, so the next unlock tries again. The
            // person was told when they set the passphrase.
            let _ = self.remove_left(id, Asking::Not);
        }
    }

    /// Removes the key, and its name from the file, which must be one that
    /// lasts and does not need it.
    fn remove_left(&self, id: StoreId, asking: Asking) -> Result<()> {
        let removed = self.platform.remove(&id, asking);
        removed.map_err(|_| KeyStoreError::OldKeyLeft)?;
        self.with_open(|open| open.contents.left = None)?;
        // If this fails, a later unlock finds nothing left to remove.
        let _ = self.rewrite();
        Ok(())
    }

    /// Checks the passphrase of a store that has one: of an open one, `None`;
    /// of a locked one, what is in it.
    fn open_with(&self, passphrase: &Secret) -> Result<Option<(Contents, Lock)>> {
        enum Against {
            Key(Arc<Lock>),
            File(Arc<Sealed>),
        }
        let against = match &*hold(&self.state) {
            State::Missing { .. } => return Err(KeyStoreError::Missing),
            State::Open(open) => Against::Key(open.lock.clone()),
            State::Locked(sealed) => Against::File(sealed.clone()),
        };
        let source = match &against {
            Against::Key(lock) => lock.source,
            Against::File(sealed) => sealed.source,
        };
        let Source::Passphrase(salt, cost) = source else {
            return Err(KeyStoreError::WrongPassphrase);
        };
        let key = StoreKey::from_passphrase(normal(passphrase).as_bytes(), &salt, cost)?;
        match against {
            Against::Key(lock) if bool::from(lock.key.ct_eq(&key)) => Ok(None),
            Against::Key(_) => Err(KeyStoreError::WrongPassphrase),
            Against::File(sealed) => {
                let contents = sealed.open(&key).ok_or(KeyStoreError::WrongPassphrase)??;
                Ok(Some((contents, Lock { source, key })))
            }
        }
    }

    /// Checks the passphrase before a write key is shown (TM-39). The store
    /// must be open and have one.
    ///
    /// # Errors
    /// `WrongPassphrase`, `Locked` or `Missing`.
    pub fn check_passphrase(&self, passphrase: &Secret) -> Result<()> {
        let _turn = hold(&self.turn);
        match self.open_with(passphrase)? {
            None => Ok(()),
            Some(_) => Err(KeyStoreError::Locked),
        }
    }

    /// Sets the passphrase, in place of the old one, of the platform's
    /// keystore, or of nothing. The store is open afterwards. The platform
    /// may ask the person, to give its key or to forget it.
    ///
    /// # Errors
    /// `WrongPassphrase` when there is an old one and `old` is not it. After
    /// `NotLasting`, `PassphraseNotLasting` and `OldKeyLeft` the passphrase is
    /// set.
    pub fn set_passphrase(&self, old: Option<&Secret>, new: &Secret) -> Result<()> {
        if new.expose().is_empty() {
            return Err(KeyStoreError::EmptyPassphrase);
        }
        let _turn = hold(&self.turn);
        if matches!(*hold(&self.state), State::Missing { .. }) {
            return self.make(self.passphrase_lock(new)?);
        }
        if self.has_passphrase() {
            let old = old.ok_or(KeyStoreError::WrongPassphrase)?;
            if let Some((contents, lock)) = self.open_with(old)? {
                self.set_open(Open::new(contents, lock)?);
            }
        } else {
            self.ready_in_turn(Asking::Allowed)?;
        }
        let lock = self.passphrase_lock(new)?;
        let (file, left) = self.with_open(|open| {
            // It still opens every older copy of the file. The new one names
            // it, so that a restart does not forget it.
            let left = match open.lock.source {
                Source::Platform(id) => Some(id),
                Source::Passphrase(..) => open.contents.left,
            };
            let contents = &open.contents;
            let file = self.seal(&contents.seed, contents.keys.values(), left, &lock);
            file.map(|file| (file, left))
        })??;
        let placed = self.files.write(&file)?;
        self.with_open(|open| {
            open.lock = Arc::new(lock);
            open.contents.left = left;
        })?;
        match (placed, left) {
            (Placed::Lasting, Some(id)) => self.remove_left(id, Asking::Allowed),
            // The old file may come back, and needs it.
            (Placed::Unsure(e), Some(_)) => Err(KeyStoreError::PassphraseNotLasting(e)),
            (placed, None) => lasting(placed),
        }
    }

    fn with_open<T>(&self, act: impl FnOnce(&mut Open) -> T) -> Result<T> {
        match &mut *hold(&self.state) {
            State::Missing { locked: false } => Err(KeyStoreError::Missing),
            State::Missing { locked: true } => Err(KeyStoreError::PlatformLocked),
            State::Locked(_) => Err(KeyStoreError::Locked),
            State::Open(open) => Ok(act(open)),
        }
    }

    /// Looks at a folder's key, while the store is open; `None` when it has
    /// none for this folder.
    ///
    /// # Errors
    /// `Missing`, `Locked` or `PlatformLocked`.
    pub fn with_key<T>(
        &self,
        folder: &FolderId,
        look: impl FnOnce(&FolderKey) -> T,
    ) -> Result<Option<T>> {
        self.with_open(|open| open.contents.keys.get(folder).map(look))
    }

    /// Keeps a folder's key, in place of the one there was. The platform may
    /// ask the person first.
    ///
    /// # Errors
    /// `Lower` when that one allows more. After `NotLasting` the key is kept.
    pub fn keep(&self, key: FolderKey) -> Result<()> {
        let _turn = hold(&self.turn);
        self.ready_in_turn(Asking::Allowed)?;
        let id = key.folder_id();
        // The highest tier is the lowest number.
        if self
            .with_key(&id, FolderKey::tier)?
            .is_some_and(|held| held < key.tier())
        {
            return Err(KeyStoreError::Lower);
        }
        self.change(id, Some(key))
    }

    /// Keeps a folder's key also in place of one that allows more, which is
    /// then gone from here.
    ///
    /// # Errors
    /// After `NotLasting` the key is kept.
    pub fn lower(&self, key: FolderKey) -> Result<()> {
        let _turn = hold(&self.turn);
        self.ready_in_turn(Asking::Allowed)?;
        self.change(key.folder_id(), Some(key))
    }

    /// Erases a folder's key and its copy of the verification key.
    ///
    /// # Errors
    /// After `NotLasting` the key is erased.
    pub fn erase(&self, folder: &FolderId) -> Result<()> {
        let _turn = hold(&self.turn);
        self.ready_in_turn(Asking::Not)?;
        self.change(*folder, None)
    }

    /// Writes the file with one key changed, in the caller's turn.
    fn change(&self, folder: FolderId, key: Option<FolderKey>) -> Result<()> {
        let file = self.with_open(|open| {
            let contents = &open.contents;
            let others = contents.keys.iter().filter(|(id, _)| **id != folder);
            let keys = others.map(|(_, key)| key).chain(&key);
            self.seal(&contents.seed, keys, contents.left, &open.lock)
        })??;
        let placed = self.files.write(&file)?;
        self.with_open(|open| match key {
            Some(key) => open.contents.keys.insert(folder, key),
            None => open.contents.keys.remove(&folder),
        })?;
        lasting(placed)
    }
}
