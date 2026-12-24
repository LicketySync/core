// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The service as it is: the device's settings and its folders, kept in a
//! store of their own beside the engine's. What nothing stands behind yet
//! answers `not-supported`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use licketysync_api::error::ErrorCode;
use licketysync_api::event::Changed;
use licketysync_api::folders::{
    AddFolder, AddedFolder, ChangeFolder, Directories, Folder, FolderDetail, FolderRef,
    FolderState, InspectedKey, KeyInput, ListDirectories, PausedBy, ShowKey, ShownKey, Tier,
};
use licketysync_api::issues::{Action, Issue, IssueId, RunAction};
use licketysync_api::peers::{AskPath, FolderPeer, PathStatus, Peer, WaitingFiles};
use licketysync_api::service::{Done, KeyStoreState, ServiceInfo, SetPassphrase, UnlockKeyStore};
use licketysync_api::settings::{ChangeSettings, SettingId, Settings};
use licketysync_api::{Page, body};
use licketysync_engine::runtime::{Storage, StorageError};
use serde::{Deserialize, Serialize};

use crate::api::Changes;
use crate::clock::Clock;
use crate::keystore::KeyStore;
use crate::places::Places;
use crate::service::{Answer, Backend, Caller, Confirming, check_room, page};
use crate::settings::{Book, FolderBook, turns_on, unlinks};
use crate::store::{OpenError, SqliteStorage};

/// How long the keyring is left alone between two looks at it.
pub(crate) const LOOK_AGAIN: Duration = Duration::from_secs(5);

/// The store's name in the data directory.
const STORE: &str = "service.db";
/// The settings' key in it.
const SETTINGS: &[u8] = b"settings";
/// What a folder's key starts with; its number follows, as 16 hex digits.
const FOLDER: &[u8] = b"folder/";

/// The connectivity settings this release has (TM-25).
const HAS: &[SettingId] = &[SettingId::LanDiscovery, SettingId::DirectConnections];

/// A folder of this device, as it is kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Where it is.
    pub path: PathBuf,
    /// Its folder ID.
    pub folder_id: String,
    /// What this device's key allows.
    pub tier: Tier,
    /// What the person can change.
    pub book: FolderBook,
}

/// The real backend.
pub struct Registry {
    changes: Changes,
    /// The computer's own name.
    computer: String,
    places: Places,
    keys: KeyStore,
    clock: Arc<dyn Clock>,
    /// When the keyring was last looked at for the key store's key.
    looked: Mutex<Option<Duration>>,
    state: Mutex<State>,
}

struct State {
    store: Box<dyn Storage + Send>,
    settings: Book,
    folders: BTreeMap<FolderRef, Record>,
}

/// Why the registry did not open.
#[derive(Debug)]
pub enum RegistryError {
    /// Its store did not open.
    Store(OpenError),
    /// Its store cannot be read, or holds something else.
    Unreadable,
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(e) => e.fmt(f),
            Self::Unreadable => f.write_str("its settings cannot be read"),
        }
    }
}

impl std::error::Error for RegistryError {}

fn store_failed(_: StorageError) -> ErrorCode {
    ErrorCode::StoreFailed
}

fn folder_key(number: FolderRef) -> Vec<u8> {
    [FOLDER, format!("{:016x}", number.get()).as_bytes()].concat()
}

fn read_folder_key(key: &[u8]) -> Option<FolderRef> {
    let number = std::str::from_utf8(key.strip_prefix(FOLDER)?).ok()?;
    FolderRef::new(u64::from_str_radix(number, 16).ok()?)
}

impl State {
    fn load(store: Box<dyn Storage + Send>) -> Result<Self, RegistryError> {
        let unreadable = |_| RegistryError::Unreadable;
        let settings = match store.get(SETTINGS).map_err(unreadable)? {
            Some(bytes) => body::read(&bytes).map_err(|_| RegistryError::Unreadable)?,
            None => Book::default(),
        };
        let mut folders = BTreeMap::new();
        for (key, bytes) in store.scan(FOLDER).map_err(unreadable)? {
            let number = read_folder_key(&key).ok_or(RegistryError::Unreadable)?;
            let record = body::read(&bytes).map_err(|_| RegistryError::Unreadable)?;
            folders.insert(number, record);
        }
        Ok(Self {
            store,
            settings,
            folders,
        })
    }

    /// Keeps new settings and changed folders, `None` for one that goes, all
    /// of it or nothing.
    fn keep(
        &mut self,
        settings: Option<Book>,
        folders: BTreeMap<FolderRef, Option<Record>>,
    ) -> Answer<()> {
        let written = self.write(settings.as_ref(), &folders);
        if let Err(code) = written {
            self.store.rollback();
            return Err(code.into());
        }
        if let Some(settings) = settings {
            self.settings = settings;
        }
        for (number, record) in folders {
            match record {
                Some(record) => self.folders.insert(number, record),
                None => self.folders.remove(&number),
            };
        }
        Ok(())
    }

    fn write(
        &mut self,
        settings: Option<&Book>,
        folders: &BTreeMap<FolderRef, Option<Record>>,
    ) -> Result<(), ErrorCode> {
        if let Some(settings) = settings {
            let bytes = body::write(settings)?;
            self.store.put(SETTINGS, &bytes).map_err(store_failed)?;
        }
        for (number, record) in folders {
            let key = folder_key(*number);
            match record {
                Some(record) => {
                    let bytes = body::write(record)?;
                    self.store.put(&key, &bytes)
                }
                None => self.store.delete(&key),
            }
            .map_err(store_failed)?;
        }
        self.store.commit().map_err(store_failed)
    }

    fn folder(&self, number: FolderRef) -> Answer<&Record> {
        self.folders
            .get(&number)
            .ok_or_else(|| ErrorCode::NotFound.into())
    }
}

/// A folder as the list shows it. Nothing syncs yet, so no device is
/// connected and nothing is counted.
fn summary(number: FolderRef, record: &Record, keys: KeyStoreState) -> Folder {
    let locked = keys == KeyStoreState::Locked;
    let paused = record.book.paused && !locked;
    Folder {
        r#ref: number,
        name: record.book.name.clone(),
        tier: record.tier,
        state: if locked {
            FolderState::Locked
        } else if paused {
            FolderState::Paused
        } else {
            FolderState::WaitingForPeers
        },
        by: paused.then_some(PausedBy::Person),
        issue: None,
        size: 0,
        files: 0,
        bytes_needed: 0,
        peers_connected: 0,
        waiting: 0,
        issues: 0,
    }
}

fn not_yet<T>() -> Answer<T> {
    Err(ErrorCode::NotSupported.into())
}

fn none<T>() -> Page<T> {
    Page {
        items: Vec::new(),
        next: None,
    }
}

impl Registry {
    /// Opens the registry in the service's data directory, on a computer of
    /// that name, with its key store.
    ///
    /// # Errors
    /// [`RegistryError`].
    pub fn open(
        data_dir: &Path,
        computer: String,
        places: Places,
        keys: KeyStore,
        changes: Changes,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, RegistryError> {
        let store = SqliteStorage::open(&data_dir.join(STORE)).map_err(RegistryError::Store)?;
        Ok(Self {
            changes,
            computer,
            places,
            keys,
            clock,
            looked: Mutex::default(),
            state: Mutex::new(State::load(Box::new(store))?),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds a folder whose keys are in the key store.
    ///
    /// # Errors
    /// `store-failed`.
    #[cfg(test)]
    pub(crate) fn insert(&self, number: FolderRef, record: Record) -> Answer<()> {
        let folders = BTreeMap::from([(number, Some(record))]);
        self.state().keep(None, folders)?;
        self.changes.mark(Changed::Folders, None);
        Ok(())
    }

    /// Changes what the person can change of a folder, and says so.
    fn change(
        &self,
        number: FolderRef,
        change: impl FnOnce(&FolderBook) -> Answer<FolderBook>,
    ) -> Answer<FolderDetail> {
        let mut state = self.state();
        let mut record = state.folder(number)?.clone();
        let renamed = {
            let book = change(&record.book)?;
            let before = std::mem::replace(&mut record.book, book);
            before.name != record.book.name
        };
        state.keep(None, BTreeMap::from([(number, Some(record))]))?;
        drop(state);
        self.changes.mark(Changed::Folder, Some(number));
        if renamed {
            self.changes.mark(Changed::Folders, None);
        }
        self.folder(number)
    }

    /// Does something to the key store, and says so if it is in another state
    /// afterwards, also after an error. Every folder shows whether it is
    /// locked.
    fn with_keys<T>(&self, act: impl FnOnce(&KeyStore) -> T) -> T {
        let now = || (self.keys.state(), self.keys.lock());
        let before = now();
        let done = act(&self.keys);
        let after = now();
        if after != before {
            self.changes.mark(Changed::Service, None);
        }
        if after.0 != before.0 {
            self.changes.mark(Changed::Folders, None);
            let folders: Vec<_> = self.state().folders.keys().copied().collect();
            for folder in folders {
                self.changes.mark(Changed::Folder, Some(folder));
            }
        }
        done
    }

    /// Opens the key store if the keyring was unlocked meanwhile, looking now
    /// and then while somebody asks and never asking the person.
    fn look_at_keys(&self) {
        let now = self.clock.total();
        {
            let mut looked = self.looked.lock().unwrap_or_else(PoisonError::into_inner);
            if looked.is_some_and(|at| now < at.saturating_add(LOOK_AGAIN)) {
                return;
            }
            *looked = Some(now);
        }
        self.with_keys(KeyStore::look_again);
        // A keyring that does not answer took its time.
        *self.looked.lock().unwrap_or_else(PoisonError::into_inner) = Some(self.clock.total());
    }

    fn set_paused(&self, number: FolderRef, paused: bool) -> Answer<Done> {
        self.change(number, |book| {
            let mut book = book.clone();
            book.paused = paused;
            Ok(book)
        })?;
        Ok(Done {})
    }
}

impl Backend for Registry {
    fn service(&self) -> Answer<ServiceInfo> {
        self.look_at_keys();
        let state = self.state();
        Ok(ServiceInfo {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            platform: std::env::consts::OS.to_owned(),
            device_name: state.settings.device_name(&self.computer).to_owned(),
            device_id: self.keys.device_id().map(|id| id.to_string()),
            key_store: self.keys.state(),
            key_store_lock: self.keys.lock(),
            prompt: false,
            setup_answered: state.settings.is_answered(),
            stand_in: None,
        })
    }

    fn unlock_keys(&self, request: &UnlockKeyStore) -> Answer<Done> {
        self.with_keys(|keys| keys.unlock(request.passphrase.as_ref()))?;
        Ok(Done {})
    }

    fn change_passphrase(&self, request: &SetPassphrase) -> Answer<Done> {
        self.with_keys(|keys| keys.set_passphrase(request.old.as_ref(), &request.new))?;
        Ok(Done {})
    }

    fn settings(&self) -> Answer<Settings> {
        Ok(self.state().settings.view(HAS, &self.computer))
    }

    fn apply_settings(&self, request: &ChangeSettings) -> Answer<Settings> {
        let mut state = self.state();
        let new = state.settings.changed(request, HAS)?;
        state.keep(Some(new), BTreeMap::new())?;
        let view = state.settings.view(HAS, &self.computer);
        let folders: Vec<_> = state.folders.keys().copied().collect();
        drop(state);
        self.changes.mark(Changed::Settings, None);
        self.changes.mark(Changed::Service, None);
        // What a folder's switches and archive days do follows the device's.
        for folder in folders {
            self.changes.mark(Changed::Folder, Some(folder));
        }
        Ok(view)
    }

    fn apply_to_folders(&self, id: SettingId, confirming: &Confirming) -> Answer<Done> {
        if !(HAS.contains(&id) && id.is_folder_switch()) {
            return Err(ErrorCode::NotFound.into());
        }
        let mut state = self.state();
        let books = state.folders.iter().map(|(n, record)| (*n, &record.book));
        confirming.require(turns_on(&state.settings, id, books), 0)?;
        let mut changed = BTreeMap::new();
        for (number, record) in &state.folders {
            let mut record = record.clone();
            if record.book.reset_switch(id) {
                changed.insert(*number, Some(record));
            }
        }
        let folders: Vec<_> = changed.keys().copied().collect();
        state.keep(None, changed)?;
        drop(state);
        for folder in folders {
            self.changes.mark(Changed::Folder, Some(folder));
        }
        Ok(Done {})
    }

    fn folders(&self, after: Option<u64>) -> Answer<Page<Folder>> {
        self.look_at_keys();
        let state = self.state();
        let keys = self.keys.state();
        let folders = state.folders.iter();
        Ok(page(
            folders.map(|(number, record)| (number.get(), summary(*number, record, keys))),
            after,
        ))
    }

    fn add_folder(
        &self,
        request: &AddFolder,
        caller: &Caller,
        _: &Confirming,
    ) -> Answer<AddedFolder> {
        let roots: Vec<_> = {
            let state = self.state();
            state.settings.check_answered()?;
            check_room(state.folders.len())?;
            let folders = state.folders.iter();
            folders
                .map(|(n, record)| (*n, record.path.clone()))
                .collect()
        };
        // Without the lock: a network disk that no longer answers would hold
        // up every other request.
        let roots = roots.iter().map(|(n, path)| (*n, path.as_path()));
        let create = request.create.unwrap_or(false);
        self.places
            .check(Path::new(&request.path), create, caller.is_browser(), roots)?;
        FolderBook::new(
            request.name.as_deref().unwrap_or("-"),
            request.switches.as_ref(),
        )?;
        // From here on it takes keys.
        not_yet()
    }

    fn folder(&self, number: FolderRef) -> Answer<FolderDetail> {
        let state = self.state();
        let record = state.folder(number)?;
        Ok(record.book.detail(
            summary(number, record, self.keys.state()),
            record.path.display().to_string(),
            record.folder_id.clone(),
            &state.settings,
            HAS,
        ))
    }

    fn change_folder(&self, folder: FolderRef, request: &ChangeFolder) -> Answer<FolderDetail> {
        self.change(folder, |book| book.changed(request))
    }

    fn pause(&self, folder: FolderRef) -> Answer<Done> {
        self.set_paused(folder, true)
    }

    fn resume(&self, folder: FolderRef) -> Answer<Done> {
        self.set_paused(folder, false)
    }

    fn raise(&self, folder: FolderRef, _: &KeyInput) -> Answer<Done> {
        self.state().folder(folder)?;
        not_yet()
    }

    fn unlink(&self, folder: FolderRef, confirming: &Confirming) -> Answer<Done> {
        let mut state = self.state();
        let record = state.folder(folder)?;
        confirming.require(unlinks(folder, &record.book, None), 0)?;
        state.keep(None, BTreeMap::from([(folder, None)]))?;
        drop(state);
        self.changes.mark(Changed::Folders, None);
        Ok(Done {})
    }

    fn show_key(&self, folder: FolderRef, _: &ShowKey, _: &Caller) -> Answer<ShownKey> {
        self.state().folder(folder)?;
        not_yet()
    }

    fn inspect_key(&self, _: &KeyInput) -> Answer<InspectedKey> {
        not_yet()
    }

    fn directories(&self, _: &ListDirectories, _: &Caller) -> Answer<Directories> {
        not_yet()
    }

    fn peers(&self, _: Option<u64>) -> Answer<Page<Peer>> {
        Ok(none())
    }

    fn folder_peers(&self, folder: FolderRef, _: Option<u64>) -> Answer<Page<FolderPeer>> {
        self.state().folder(folder)?;
        Ok(none())
    }

    fn waiting(
        &self,
        folder: FolderRef,
        _: Option<u64>,
        _: Option<IssueId>,
    ) -> Answer<WaitingFiles> {
        self.state().folder(folder)?;
        not_yet()
    }

    fn path_status(&self, folder: FolderRef, _: &AskPath) -> Answer<PathStatus> {
        self.state().folder(folder)?;
        not_yet()
    }

    fn issues(&self, _: Option<u64>) -> Answer<Page<Issue>> {
        Ok(none())
    }

    fn run_action(&self, _: IssueId, _: Action, _: &RunAction, _: &Confirming) -> Answer<Done> {
        Err(ErrorCode::NotFound.into())
    }

    fn run_checks(&self) -> Answer<Done> {
        // Nothing looks for problems yet, and nobody is told that all is
        // well.
        not_yet()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use std::hash::RandomState;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier};

    use licketysync_api::route::Listener;
    use licketysync_engine::runtime::Entry;

    use super::*;
    use crate::api::tests::{TestDir, registry};

    fn number(n: u64) -> FolderRef {
        FolderRef::new(n).unwrap()
    }

    fn record(name: &str) -> Record {
        Record {
            path: PathBuf::from("/nowhere").join(name),
            folder_id: "id".to_owned(),
            tier: Tier::Read,
            book: FolderBook::new(name, None).unwrap(),
        }
    }

    /// A store whose next commit fails when told to.
    struct Failing(SqliteStorage, Arc<AtomicBool>);

    impl Storage for Failing {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.0.get(key)
        }

        fn scan(&self, prefix: &[u8]) -> Result<Vec<Entry>, StorageError> {
            self.0.scan(prefix)
        }

        fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
            self.0.put(key, value)
        }

        fn delete(&mut self, key: &[u8]) -> Result<(), StorageError> {
            self.0.delete(key)
        }

        fn commit(&mut self) -> Result<(), StorageError> {
            if self.1.swap(false, Ordering::Relaxed) {
                return Err(StorageError::Full);
            }
            self.0.commit()
        }

        fn rollback(&mut self) {
            self.0.rollback();
        }
    }

    #[test]
    fn a_change_that_cannot_be_kept_changes_nothing() {
        let dir = TestDir::new();
        drop(registry(&dir.0, &Changes::new()));
        let open = || SqliteStorage::open(&dir.0.join("data").join(STORE)).unwrap();
        let full = Arc::new(AtomicBool::new(false));
        let mut state = State::load(Box::new(Failing(open(), full.clone()))).unwrap();
        let one = |n, record| BTreeMap::from([(number(n), record)]);
        state.keep(None, one(1, Some(record("One")))).unwrap();

        for change in [one(1, None), one(2, Some(record("Two")))] {
            full.store(true, Ordering::Relaxed);
            let error = state.keep(None, change).unwrap_err();
            assert_eq!(error.code, ErrorCode::StoreFailed);
            assert_eq!(state.folders, BTreeMap::from([(number(1), record("One"))]));
        }
        // The next commit takes nothing along that failed before.
        state.keep(None, one(3, Some(record("Three")))).unwrap();
        drop(state);
        let state = State::load(Box::new(open())).unwrap();
        let kept: Vec<_> = state.folders.keys().map(|n| n.get()).collect();
        assert_eq!(kept, [1, 3]);
    }

    /// What this release writes, and the least an older one could have.
    #[test]
    fn a_store_of_an_older_release_still_reads() {
        let dir = TestDir::new();
        drop(registry(&dir.0, &Changes::new()));
        let path = dir.0.join("data").join(STORE);
        let mut store = SqliteStorage::open(&path).unwrap();
        let book = br#"{"revision":4,"answered":true,"connectivity":{"lan-discovery":"default"},
            "device_name":"Attic","archive_days":7,"advanced":true}"#;
        store.put(SETTINGS, book).unwrap();
        let folder = br#"{"path":"/a","folder_id":"id","tier":"write","book":{"name":"A",
            "paused":true,"revision":2,"switches":{"lan-discovery":"off"},
            "brake":{"on":false,"percent":10,"files":20},"archive_days":3}}"#;
        store.put(&folder_key(number(1)), folder).unwrap();
        let least = br#"{"path":"/b","folder_id":"id","tier":"read","book":{"name":"B"}}"#;
        store.put(&folder_key(number(2)), least).unwrap();
        store.commit().unwrap();

        let state = State::load(Box::new(store)).unwrap();
        let view = state.settings.view(HAS, "tower");
        assert!(view.setup.answered && view.advanced.value);
        assert_eq!(view.archive_days.value, 7);
        assert_eq!(view.device_name.value, "Attic");
        let first = &state.folders.get(&number(1)).unwrap().book;
        assert_eq!((first.name.as_str(), first.paused), ("A", true));
        let second = &state.folders.get(&number(2)).unwrap().book;
        assert_eq!(*second, FolderBook::new("B", None).unwrap());

        let mut store = state.store;
        store.put(SETTINGS, br#"{"answered":true}"#).unwrap();
        store.commit().unwrap();
        let state = State::load(store).unwrap();
        assert!(state.settings.is_answered());
        let default = Book::default().view(HAS, "tower");
        let view = state.settings.view(HAS, "tower");
        assert_eq!(view.connectivity, default.connectivity);
        assert_eq!(view.archive_days, default.archive_days);

        // What cannot be read is no reason to start afresh.
        let mut store = state.store;
        store.put(SETTINGS, b"7").unwrap();
        assert!(matches!(State::load(store), Err(RegistryError::Unreadable)));
    }

    /// A folder on a disk that no longer answers.
    #[test]
    fn a_dead_disk_does_not_stop_other_requests() {
        let dir = TestDir::new();
        let mut registry = registry(&dir.0, &Changes::new());
        let pause = Arc::new(Barrier::new(2));
        registry.places.pause = Some(pause.clone());
        let connectivity: Vec<_> = HAS
            .iter()
            .map(|id| serde_json::json!({ "id": id, "state": "default" }))
            .collect();
        let change = serde_json::json!({ "revision": 1, "connectivity": connectivity });
        let change = serde_json::from_str(&change.to_string()).unwrap();
        registry.apply_settings(&change).unwrap();
        let add = serde_json::json!({ "path": dir.0.join("home/New"), "create": true });
        let add: AddFolder = serde_json::from_str(&add.to_string()).unwrap();
        let caller = Caller::new(Listener::Private, None);
        let confirming = Confirming::new(&RandomState::new(), "POST", "", b"", None);
        std::thread::scope(|scope| {
            let adding = scope.spawn(|| registry.add_folder(&add, &caller, &confirming));
            pause.wait();
            // The disk is being asked now.
            let is_free = registry.state.try_lock().is_ok();
            pause.wait();
            assert!(is_free);
            assert!(adding.join().unwrap().is_err());
        });
    }
}
