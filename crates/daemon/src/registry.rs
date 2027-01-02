// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The service as it is: the device's settings and its folders, kept in a
//! store of their own beside the engine's, and the folders' keys in the key
//! store. What nothing stands behind yet
//! answers `not-supported`.

pub(crate) mod marks;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use licketysync_api::error::{ApiError, ErrorCode, KeyProblem};
use licketysync_api::event::Changed;
use licketysync_api::folders::{
    AddFolder, AddedFolder, ChangeFolder, Directories, Folder, FolderDetail, FolderRef,
    FolderState, InspectedKey, KeyForm, KeyInput, ListDirectories, PausedBy, ShowKey, ShownKey,
    Tier,
};
use licketysync_api::issues::{Action, Issue, IssueCode, IssueId, Issues, RunAction, TakenFiles};
use licketysync_api::limits::MAX_NUMBER;
use licketysync_api::peers::{AskPath, FolderPeer, PathStatus, Peer, PeerName, WaitingFiles};
use licketysync_api::route::Query;
use licketysync_api::service::{
    Done, KeyStoreLock, KeyStoreState, ServiceInfo, SetPassphrase, SetSignInStart, SignInStart,
    UnlockKeyStore,
};
use licketysync_api::settings::{
    ChangeSettings, PutBackSettings, SeenSettings, SettingId, Settings,
};
use licketysync_api::texts::update_needed;
use licketysync_api::{Page, body};
use licketysync_engine::runtime::{Storage, StorageError};
use licketysync_fs::OpenError as Unmarkable;
use licketysync_keys::folder::KeyError;
use licketysync_keys::keystring::Link;
use licketysync_keys::{FolderId, FolderKey, Tier as KeyTier, WriteKey};
use licketysync_protocol::PROTOCOL_ID;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use self::marks::{Found, Mark, MarkValue, overlap};
use crate::api::Changes;
use crate::autostart::Autostart;
use crate::clock::{Clock, Random};
use crate::directories;
use crate::forget::KnownFolder;
use crate::keystore::{Asking, KeyStore, KeyStoreError, drawn};
use crate::places::{Chosen, Places, in_use, open_directory};
use crate::prompt::Guard;
use crate::service::{
    Answer, Backend, Caller, Confirming, check_revision, check_room, issues, page,
};
use crate::settings::file::NotWritten;
use crate::settings::kept::{Kept, Looked, Save, Standing, Step, Trouble};
use crate::settings::{Book, FolderBook, Has, turns_on, unlinks};
use crate::sharing::{COUNTED, files_there, read_key, shown_tier, tier_from, tier_of, write_out};
use crate::store::{OpenError, SqliteStorage};
use crate::syncing::{OpenFolder, OpenFolders, Syncing};

/// How long the keyring is left alone between two looks at it.
pub(crate) const LOOK_AGAIN: Duration = Duration::from_secs(5);

/// How far the time that another device with a write key was last seen may be
/// behind in the store, in milliseconds: it is written down no more often.
const NOTED_EVERY: u64 = 60 * 60 * 1000;

/// The store's name in the data directory.
pub(crate) const STORE: &str = "service.db";
/// The key in it of what is kept of the settings and their file.
const SETTINGS: &[u8] = b"settings";
/// What a folder's key starts with; its number follows, as 16 hex digits.
const FOLDER: &[u8] = b"folder/";
/// The key of the value that the markers of all this device's folders have.
const MARK: &[u8] = b"mark";

/// The version of the protocol, the only one there is: the end of its name.
pub(crate) fn protocol_version() -> String {
    let version = PROTOCOL_ID.rsplit('/').next();
    version.unwrap_or_default().to_owned()
}

/// The settings that do something in this release. No file syncs, so none is
/// kept in an archive, and no large change is told of. Before `archive` is on, a last right
/// settings file must be read again: its `archive-days` was not looked at.
pub(crate) const HAS: Has = Has {
    connectivity: &[SettingId::LanDiscovery, SettingId::DirectConnections],
    archive: false,
    large_changes: false,
};

/// A folder of this device, as it is kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Where it is.
    pub path: PathBuf,
    /// Its folder ID.
    pub folder_id: String,
    /// What this device's key allows, as far as is known while the key store
    /// is locked.
    pub tier: Tier,
    /// Where the link it was joined by said to look for the first peer.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// What the person can change.
    pub book: FolderBook,
    /// The value that only this folder's marker has. A folder that was added
    /// before there were markers has none.
    #[serde(default)]
    pub own: Option<MarkValue>,
    /// When another device that reported a write key last had this folder open,
    /// in milliseconds since 1970: `forget-this-computer` says it.
    #[serde(default)]
    pub full_control_seen: Option<u64>,
}

impl Record {
    fn name(&self) -> String {
        self.book.shown_name(&self.path)
    }
}

/// What the registry stands on.
pub struct Parts {
    /// Told what changes.
    pub changes: Changes,
    /// The computer's own name.
    pub computer: String,
    /// Where a folder may be.
    pub places: Places,
    /// Where the settings file is on the first start with this data
    /// directory.
    pub settings_file: PathBuf,
    /// The folders' keys.
    pub keys: KeyStore,
    /// For how often the keyring is looked at.
    pub clock: Arc<dyn Clock>,
    /// Where new keys and numbers come from.
    pub random: Arc<dyn Random>,
    /// What starts the service when the person signs in.
    pub autostart: Box<dyn Autostart>,
    /// What asks the person before a write key is shown.
    pub guard: Guard,
    /// What syncs the folders.
    pub syncing: Box<dyn Syncing>,
}

/// The real backend.
pub struct Registry {
    parts: Parts,
    /// The folders at the start. If one held the program, unlinking it does
    /// not take back what it brought there; one added since holds none.
    first_roots: Vec<PathBuf>,
    /// When the keyring was last looked at for the key store's key.
    looked: Mutex<Option<Duration>>,
    /// Held by whatever changes the settings, from its look at their file to
    /// the end. Taken before `state`, which is not held while the file is read
    /// or written.
    settling: Mutex<()>,
    /// Held by whatever changes which folders and keys there are, from its
    /// last look at them to the end. Always taken before `state`, which is
    /// never held while the disk or the person may take long.
    changing: Mutex<()>,
    state: Mutex<State>,
}

struct State {
    store: Box<dyn Storage + Send>,
    settings: Kept,
    /// Whether the store has them so.
    noted: bool,
    /// How the settings file was at the last look.
    standing: Standing,
    folders: BTreeMap<FolderRef, Record>,
    /// The value of this device's markers, once it may have any.
    mark: Option<MarkValue>,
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

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests;

impl State {
    fn load(store: Box<dyn Storage + Send>) -> Result<Self, RegistryError> {
        let unreadable = |_| RegistryError::Unreadable;
        let settings = match store.get(SETTINGS).map_err(unreadable)? {
            Some(bytes) => body::read(&bytes).map_err(|_| RegistryError::Unreadable)?,
            None => Kept::default(),
        };
        let mark = match store.get(MARK).map_err(unreadable)? {
            Some(bytes) => Some(body::read(&bytes).map_err(|_| RegistryError::Unreadable)?),
            None => None,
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
            noted: true,
            standing: Standing::default(),
            folders,
            mark,
        })
    }

    /// The settings in force.
    const fn book(&self) -> &Book {
        &self.settings.book
    }

    /// Writes what is kept of the settings, or leaves the store as it was.
    fn note(&mut self, settings: &Kept) -> Answer<()> {
        let written = body::write(settings).and_then(|bytes| {
            self.store.put(SETTINGS, &bytes).map_err(store_failed)?;
            self.store.commit().map_err(store_failed)
        });
        self.noted = written.is_ok();
        written.map_err(|code| {
            self.store.rollback();
            code.into()
        })
    }

    /// The value of this device's markers, in the store before the first one is
    /// made: so no crash leaves a marker that is not known.
    fn mark(&mut self, random: &dyn Random) -> Answer<MarkValue> {
        if let Some(mark) = self.mark {
            return Ok(mark);
        }
        let mark = MarkValue::new(random).map_err(|_| ErrorCode::Internal)?;
        let bytes = body::write(&mark)?;
        let put = self.store.put(MARK, &bytes);
        put.and_then(|()| self.store.commit()).map_err(|e| {
            self.store.rollback();
            store_failed(e)
        })?;
        self.mark = Some(mark);
        Ok(mark)
    }

    /// Keeps changed folders, `None` for one that goes, all of it or nothing.
    fn keep(&mut self, folders: BTreeMap<FolderRef, Option<Record>>) -> Answer<()> {
        let written = self.write(&folders);
        if let Err(code) = written {
            self.store.rollback();
            return Err(code.into());
        }
        for (number, record) in folders {
            match record {
                Some(record) => self.folders.insert(number, record),
                None => self.folders.remove(&number),
            };
        }
        Ok(())
    }

    fn write(&mut self, folders: &BTreeMap<FolderRef, Option<Record>>) -> Result<(), ErrorCode> {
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

    /// Where each folder is, to look at without the lock: a network disk that
    /// no longer answers would hold up every other request.
    fn roots(&self) -> Vec<(FolderRef, PathBuf)> {
        let folders = self.folders.iter();
        folders
            .map(|(number, record)| (*number, record.path.clone()))
            .collect()
    }

    /// The folder of this ID.
    fn find(&self, id: &FolderId) -> Option<FolderRef> {
        let id = id.to_string();
        let mut folders = self.folders.iter();
        folders.find_map(|(number, record)| (record.folder_id == id).then_some(*number))
    }

    /// The folder whose marker this is. It may have the ID of one that was
    /// unlinked and joined again elsewhere, and is not that one's then.
    fn marked_by(&self, found: &Found) -> Option<FolderRef> {
        let folder = found.folder();
        let number = self.find(&folder)?;
        let mark = Mark {
            folder,
            device: self.mark?,
            own: self.folders.get(&number)?.own?,
        };
        found.is(&mark).then_some(number)
    }

    fn folder(&self, number: FolderRef) -> Answer<&Record> {
        self.folders
            .get(&number)
            .ok_or_else(|| ErrorCode::NotFound.into())
    }
}

/// What a store says while no service has it.
pub(crate) struct Known {
    pub(crate) folders: Vec<KnownFolder>,
    /// Where the settings file is.
    pub(crate) settings: PathBuf,
}

/// Reads the store in a data directory whose lock the caller holds; `None`
/// when this release cannot. `place` is where the settings file is unless the
/// store has another place for it.
pub(crate) fn known(data_dir: &Path, place: PathBuf) -> Option<Known> {
    let store = SqliteStorage::open(&data_dir.join(STORE)).ok()?;
    let state = State::load(Box::new(store)).ok()?;
    let folders = state.folders.values().map(|record| KnownFolder {
        name: record.name(),
        path: record.path.clone(),
        full_control: record.tier == Tier::Write,
        other_seen: record.full_control_seen,
    });
    Some(Known {
        folders: folders.collect(),
        settings: state.settings.clone().at(data_dir, place).path().to_owned(),
    })
}

/// A folder's key, as far as the list shows it.
#[derive(Clone, Copy)]
enum Held {
    /// The key store is locked.
    Locked,
    /// It allows this.
    Key(Tier),
    /// It is not in the key store.
    Gone,
}

/// A folder as the list shows it. Nothing syncs yet, so no file is counted.
fn summary(number: FolderRef, record: &Record, held: Held, counts: Counts) -> Folder {
    let paused = record.book.paused;
    let state = match held {
        Held::Locked => FolderState::Locked,
        _ if paused => FolderState::Paused,
        Held::Key(_) if counts.connected > 0 => FolderState::Connected,
        Held::Key(_) => FolderState::WaitingForPeers,
        Held::Gone => FolderState::Problem,
    };
    Folder {
        r#ref: number,
        name: record.name(),
        tier: match held {
            Held::Key(tier) => tier,
            Held::Locked | Held::Gone => record.tier,
        },
        state,
        by: (state == FolderState::Paused).then_some(PausedBy::Person),
        issue: None,
        size: 0,
        files: 0,
        bytes_needed: 0,
        peers_connected: counts.connected,
        waiting: 0,
        issues: counts.issues,
    }
}

/// What is counted of a folder.
#[derive(Clone, Copy, Default)]
struct Counts {
    /// The devices connected for it.
    connected: u64,
    issues: u64,
}

/// The counts of each folder that has any.
fn counts(syncing: &dyn Syncing) -> BTreeMap<FolderRef, Counts> {
    let mut counts = BTreeMap::<_, Counts>::new();
    let seen = syncing.seen();
    let shared = seen.iter().flat_map(|device| &device.folders);
    for shared in shared.filter(|shared| shared.via.is_some()) {
        counts.entry(shared.folder).or_default().connected += 1;
    }
    for update in syncing.updates_needed() {
        counts.entry(update.folder).or_default().issues += 1;
    }
    counts
}

/// A folder ID as [`Record`] keeps it.
fn read_folder_id(text: &str) -> Option<FolderId> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut id = [0; 32];
    for (at, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * at..2 * at + 2)?, 16).ok()?;
    }
    Some(FolderId(id))
}

/// Another copy of a key.
fn copy(key: &FolderKey) -> Result<FolderKey, KeyError> {
    key.lowered(key.tier())
}

fn is_here(code: ErrorCode, number: FolderRef) -> ApiError {
    let mut error = ApiError::new(code);
    error.details.r#ref = Some(number);
    error
}

/// The answer when a key's change is taken back because of `e`, which then
/// must not say that it was made.
fn undone(e: KeyStoreError) -> ApiError {
    match e {
        KeyStoreError::NotLasting(_) => ErrorCode::StoreFailed.into(),
        e => e.into(),
    }
}

/// An issue about nothing in particular, in the code's own words: how often and
/// when last it was `seen`, and what can be done.
fn new_issue(number: u64, code: IssueCode, seen: (u64, u64), action: Action) -> Issue {
    Issue {
        id: IssueId(number),
        code,
        message: code.message().to_owned(),
        fix: code.fix().to_owned(),
        page: code.page().to_owned(),
        count: seen.0,
        last_seen: seen.1,
        r#ref: None,
        path: None,
        peer: None,
        actions: vec![action],
        versions: None,
        changes: None,
        dismissed: None,
    }
}

/// How long a look for problems may take (§9). What is wrong still stands
/// after that.
const LOOKING: Duration = Duration::from_secs(10);

fn not_yet<T>() -> Answer<T> {
    Err(ErrorCode::NotSupported.into())
}

impl Registry {
    /// Tries again now what is wrong with what syncs the folders, and waits
    /// until that is over.
    fn try_again(&self) {
        // It never sends: the sender goes, or the time is over.
        let _ = self.parts.syncing.look_again().recv_timeout(LOOKING);
    }

    /// Opens the registry in the service's data directory.
    ///
    /// # Errors
    /// [`RegistryError`].
    pub fn open(data_dir: &Path, mut parts: Parts) -> Result<Self, RegistryError> {
        let store = SqliteStorage::open(&data_dir.join(STORE)).map_err(RegistryError::Store)?;
        let mut state = State::load(Box::new(store))?;
        let settings = state.settings.clone();
        let settings = settings.at(data_dir, parts.settings_file.clone());
        if settings != state.settings {
            // The file's place, for good. If the disk is full, the next start
            // chooses again.
            let _ = state.note(&settings);
            state.settings = settings;
        }
        parts
            .places
            .set_settings_file(state.settings.path().to_owned());
        let roots = state.roots().into_iter();
        let registry = Self {
            first_roots: roots.map(|(_, path)| path).collect(),
            parts,
            looked: Mutex::default(),
            settling: Mutex::default(),
            changing: Mutex::default(),
            state: Mutex::new(state),
        };
        registry.settle(registry.look_at_settings());
        registry.tell(&registry.state());
        Ok(registry)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the settings file. The state is not held meanwhile.
    fn look_at_settings(&self) -> Looked {
        let (settings, roots) = {
            let state = self.state();
            (state.settings.clone(), state.roots())
        };
        settings.look(&HAS, || {
            let roots = roots.iter().map(|(_, path)| path.as_path());
            self.parts.places.shares_settings(roots)
        })
    }

    /// Puts in force what a look at the settings file found, and answers
    /// whether that changed anything. If it cannot be noted, the next look
    /// tries again.
    fn settle(&self, looked: Looked) -> bool {
        let mut state = self.state();
        if !state.noted || looked.kept != state.settings {
            let _ = state.note(&looked.kept);
        }
        let changed = looked.kept.book != *state.book();
        state.settings = looked.kept;
        state.standing = looked.standing;
        changed
    }

    /// Why the settings file is not used, if it is not, and what is in force.
    /// No path is in it: it is for the log.
    #[must_use]
    pub fn settings_trouble(&self) -> Option<String> {
        let state = self.state();
        let trouble = state.standing.trouble.as_ref()?;
        let closed: Vec<_> = state.book().closed().map(SettingId::as_str).collect();
        let mut words = format!("{trouble}. The last good settings stay in force");
        if !closed.is_empty() {
            words += ", but until the file is right these are off: ";
            words += &closed.join(", ");
        }
        Some(words + ".")
    }

    /// Looks at the settings file, in the caller's turn, and
    /// [takes it in](Self::take_in).
    fn look_again(&self) -> bool {
        self.take_in(self.look_at_settings())
    }

    /// Puts in force what a look in the caller's turn found. Says so if that
    /// changed anything that shows, and answers whether it changed the
    /// settings.
    fn take_in(&self, looked: Looked) -> bool {
        let shown = self.shown_settings();
        let changed = self.settle(looked);
        if changed {
            self.settings_changed();
        } else if self.shown_settings() != shown {
            self.parts.changes.mark(Changed::Settings, None);
        }
        changed
    }

    fn shown_settings(&self) -> Settings {
        let state = self.state();
        let computer = &self.parts.computer;
        state.settings.view(&state.standing, &HAS, computer)
    }

    /// Before a change, in the caller's turn: takes in what a person changed
    /// in the settings file.
    ///
    /// # Errors
    /// `changed-elsewhere` if that changed the settings, `settings-file` while
    /// the file is not used.
    fn settle_first(&self) -> Answer<()> {
        let changed = self.look_again();
        let state = self.state();
        match &state.standing.trouble {
            Some(trouble) => Err(state.settings.refusal(trouble)),
            None if changed => Err(ErrorCode::ChangedElsewhere.into()),
            None => Ok(()),
        }
    }

    /// Keeps other settings and changes their file, in the caller's turn, which
    /// began with a look at it. The store comes first and keeps the file before
    /// too, so that the next start finishes what a crash cuts short.
    fn save_settings(&self, save: impl FnOnce(&Kept) -> Answer<Save>) -> Answer<()> {
        let (old, Save { mut kept, step }) = {
            let mut state = self.state();
            let save = save(&state.settings)?;
            if save.step == Step::Edit && state.standing.managed {
                return Err(state.settings.managed());
            }
            state.note(&save.kept)?;
            (state.settings.clone(), save)
        };
        let written = kept.carry_out(step);
        let mut state = self.state();
        if let Err(why) = written {
            // Should this fail too, the next look tries again; without one, the
            // next start finishes the save.
            let _ = state.note(&old);
            return Err(match why {
                NotWritten::Changed => ErrorCode::ChangedElsewhere.into(),
                NotWritten::Io => ErrorCode::StoreFailed.into(),
                NotWritten::Managed => old.managed(),
                NotWritten::Unusable(why) => old.refusal(&Trouble::Unusable(why)),
            });
        }
        if step != Step::Leave {
            // Only what the file was before goes. If that fails, the next look
            // tries again.
            let _ = state.note(&kept);
        }
        state.settings = kept;
        state.standing.trouble = None;
        Ok(())
    }

    fn settling(&self) -> MutexGuard<'_, ()> {
        self.settling.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Says that the settings are others, to what syncs and to clients.
    fn settings_changed(&self) {
        let folders: Vec<_> = {
            let state = self.state();
            self.tell(&state);
            state.folders.keys().copied().collect()
        };
        self.parts.changes.mark(Changed::Settings, None);
        self.parts.changes.mark(Changed::Service, None);
        // What a folder's switches and archive days do follows the device's.
        for folder in folders {
            self.parts.changes.mark(Changed::Folder, Some(folder));
        }
    }

    /// Adds a folder whose keys are in the key store.
    ///
    /// # Errors
    /// `store-failed`.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn insert(&self, number: FolderRef, record: Record) -> Answer<()> {
        let folders = BTreeMap::from([(number, Some(record))]);
        self.state().keep(folders)?;
        self.parts.changes.mark(Changed::Folders, None);
        Ok(())
    }

    /// Tells what syncs which folders are open, if their keys can be used.
    fn tell(&self, state: &State) {
        let Some(device) = self.parts.keys.device_seed() else {
            return;
        };
        let on = |book: &FolderBook, id| book.is_on(id, state.book());
        let open = state.folders.iter().filter_map(|(number, record)| {
            let id = read_folder_id(&record.folder_id)?;
            Some(OpenFolder {
                number: *number,
                path: record.path.clone(),
                key: self.parts.keys.with_key(&id, copy).ok()??.ok()?,
                paused: record.book.paused,
                lan: on(&record.book, SettingId::LanDiscovery),
                direct: on(&record.book, SettingId::DirectConnections),
                addresses: record.addresses.clone(),
            })
        });
        self.parts.syncing.open(OpenFolders {
            device,
            name: state.book().device_name(&self.parts.computer).to_owned(),
            folders: open.collect(),
        });
    }

    fn held(&self, record: &Record) -> Held {
        if self.parts.keys.state() == KeyStoreState::Locked {
            return Held::Locked;
        }
        let tier =
            read_folder_id(&record.folder_id).map(|id| self.parts.keys.with_key(&id, tier_of));
        match tier {
            Some(Ok(Some(tier))) => Held::Key(tier),
            _ => Held::Gone,
        }
    }

    /// Checks whether there is room for a folder, and none here has this key's
    /// folder.
    fn admit(state: &State, joining: Option<&FolderKey>) -> Answer<()> {
        check_room(state.folders.len())?;
        let here = joining.and_then(|key| state.find(&key.folder_id()));
        here.map_or(Ok(()), |number| {
            Err(is_here(ErrorCode::FolderExists, number))
        })
    }

    /// Opens or makes the key store if it is not open; its keyring may ask
    /// the person, who has just asked for something that needs it.
    fn open_keys(&self) -> Answer<()> {
        Ok(self.with_keys(|keys| keys.ready(Asking::Allowed))?)
    }

    fn turn(&self) -> MutexGuard<'_, ()> {
        self.changing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds a folder at a directory that was chosen, with this key, and makes
    /// the directory if it is to be made. All in one turn, so that a request
    /// that fails never takes away a directory another one came to use.
    fn insert_chosen(
        &self,
        chosen: &mut Chosen,
        key: FolderKey,
        addresses: Vec<String>,
        book: FolderBook,
    ) -> Answer<FolderRef> {
        let _turn = self.turn();
        let number = {
            let state = self.state();
            // Looked at again: another request may have come first.
            Self::admit(&state, Some(&key))?;
            let path = chosen.path();
            let mut folders = state.folders.iter();
            let other = folders.find(|(_, record)| overlap(&record.path, path));
            if let Some((number, record)) = other {
                return Err(in_use(*number, record.path == path));
            }
            self.new_number(&state)?
        };
        self.parts.places.check_start(chosen.path())?;
        let mark = self.new_mark(&key)?;
        chosen.make()?;
        self.put_on(&mark, chosen)
            .and_then(|()| self.keep_folder(number, chosen.path(), mark.own, key, addresses, book))
            .inspect_err(|_| {
                mark.take_off(chosen.directory());
                chosen.unmake();
            })?;
        Ok(number)
    }

    /// What the marker of a new folder with this key is to say.
    fn new_mark(&self, key: &FolderKey) -> Answer<Mark> {
        let random = self.parts.random.as_ref();
        Ok(Mark {
            folder: key.folder_id(),
            device: self.state().mark(random)?,
            own: MarkValue::new(random).map_err(|_| ErrorCode::Internal)?,
        })
    }

    /// Looks at all that is in a directory that was chosen, for what keeps it
    /// from being a folder's. That may take long, so it is no one's turn. Each
    /// old marker in it makes it look again, but there is seldom even one.
    fn look_through(&self, mark: &Mark, chosen: &Chosen) -> Answer<()> {
        while let Err(e) = mark.may_go_on(chosen.directory()) {
            let _turn = self.turn();
            self.clear_way(&e, mark, chosen.path())?;
        }
        Ok(())
    }

    /// Marks a directory that was chosen, in the caller's turn, and makes sure
    /// that the path still leads to it.
    fn put_on(&self, mark: &Mark, chosen: &Chosen) -> Answer<()> {
        while let Err(e) = mark.put_on(chosen.directory()) {
            self.clear_way(&e, mark, chosen.path())?;
        }
        chosen.stays()
    }

    /// Takes off a marker of this device's that keeps the directory `path` from
    /// being marked and is of no folder in the list. In the caller's turn:
    /// one that is being added is not in the list yet.
    ///
    /// # Errors
    /// Why the directory cannot be marked, if nothing was taken off.
    fn clear_way(&self, e: &Unmarkable, mark: &Mark, path: &Path) -> Answer<()> {
        let places = match e {
            Unmarkable::Unmarked => vec![path.to_owned()],
            Unmarkable::HoldsFolder(at) => vec![path.join(at)],
            Unmarkable::InFolder => path.ancestors().skip(1).map(Path::to_owned).collect(),
            _ => Vec::new(),
        };
        let mut cleared = false;
        for place in places {
            let Some(found) = marks::found_at(&place, mark.device) else {
                continue;
            };
            if let Some(number) = self.state().marked_by(&found) {
                return Err(match e {
                    Unmarkable::Unmarked => marks::moved(number),
                    _ => in_use(number, false),
                });
            }
            cleared |= found.take_off();
        }
        if cleared {
            Ok(())
        } else {
            Err(marks::refused(e))
        }
    }

    /// Keeps a new folder, whose directory is marked, and its key, in the
    /// caller's turn.
    fn keep_folder(
        &self,
        number: FolderRef,
        path: &Path,
        own: MarkValue,
        key: FolderKey,
        addresses: Vec<String>,
        book: FolderBook,
    ) -> Answer<()> {
        let folder_id = key.folder_id();
        let record = Record {
            path: path.to_owned(),
            folder_id: folder_id.to_string(),
            tier: tier_of(&key),
            addresses,
            full_control_seen: None,
            book,
            own: Some(own),
        };
        // The key first: a folder is never listed without one. It replaces
        // whatever key a crash, or a list of folders put back from an older
        // copy, left without its folder: the person was told what joining with
        // this key does to the files, which another would not do.
        if let Err(e) = self.parts.keys.lower(key) {
            let _ = self.parts.keys.erase(&folder_id);
            return Err(undone(e));
        }
        let mut state = self.state();
        if let Err(e) = state.keep(BTreeMap::from([(number, Some(record))])) {
            drop(state);
            let _ = self.parts.keys.erase(&folder_id);
            return Err(e);
        }
        self.tell(&state);
        Ok(())
    }

    /// A new folder's key.
    fn make_key(&self) -> Answer<FolderKey> {
        let made = drawn(self.parts.random.as_ref(), WriteKey::generate);
        match made {
            Ok(Ok(key)) => Ok(key.into()),
            _ => Err(ErrorCode::Internal.into()),
        }
    }

    /// A number no folder here has.
    fn new_number(&self, state: &State) -> Answer<FolderRef> {
        loop {
            let mut bytes = [0; 8];
            let filled = self.parts.random.fill(&mut bytes);
            filled.map_err(|_| ErrorCode::Internal)?;
            let number = FolderRef::new(u64::from_le_bytes(bytes) & MAX_NUMBER);
            if let Some(number) = number
                && !state.folders.contains_key(&number)
            {
                return Ok(number);
            }
        }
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
        state.keep(BTreeMap::from([(number, Some(record))]))?;
        self.tell(&state);
        drop(state);
        self.parts.changes.mark(Changed::Folder, Some(number));
        if renamed {
            self.parts.changes.mark(Changed::Folders, None);
        }
        self.folder(number)
    }

    /// Does something to the key store, and says so if it is in another state
    /// afterwards, also after an error. Every folder shows whether it is
    /// locked.
    fn with_keys<T>(&self, act: impl FnOnce(&KeyStore) -> T) -> T {
        let keys = &self.parts.keys;
        let now = || (keys.state(), keys.lock());
        let before = now();
        let done = act(keys);
        let after = now();
        if after != before {
            self.parts.changes.mark(Changed::Service, None);
        }
        if after.0 != before.0 {
            self.tell(&self.state());
            self.parts.changes.mark(Changed::Folders, None);
            let folders: Vec<_> = self.state().folders.keys().copied().collect();
            for folder in folders {
                self.parts.changes.mark(Changed::Folder, Some(folder));
            }
        }
        done
    }

    /// Opens the key store if the keyring was unlocked meanwhile, looking now
    /// and then while somebody asks and never asking the person.
    fn look_at_keys(&self) {
        let now = self.parts.clock.total();
        {
            let mut looked = self.looked.lock().unwrap_or_else(PoisonError::into_inner);
            if looked.is_some_and(|at| now < at.saturating_add(LOOK_AGAIN)) {
                return;
            }
            *looked = Some(now);
        }
        self.with_keys(KeyStore::look_again);
        // A keyring that does not answer took its time.
        *self.looked.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(self.parts.clock.total());
    }

    /// Whether a folder of now or of the start is or holds this directory. It
    /// looks at their disks.
    #[cfg(target_os = "linux")]
    pub(crate) fn shares(&self, dir: &Path) -> bool {
        Places::shares(dir, self.every_root().iter().map(PathBuf::as_path))
    }

    /// The folders of now and of the start.
    fn every_root(&self) -> Vec<PathBuf> {
        let now = self.state().roots().into_iter().map(|(_, path)| path);
        now.chain(self.first_roots.iter().cloned()).collect()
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
    fn shares_program(&self) -> bool {
        let roots = self.first_roots.iter().map(PathBuf::as_path);
        self.parts.places.shares_program(roots)
    }

    fn look_at_keyring(&self) {
        let keys = &self.parts.keys;
        if keys.state() == KeyStoreState::Locked && keys.lock() == Some(KeyStoreLock::Keyring) {
            self.look_at_keys();
        }
    }

    fn note_devices(&self) {
        let now = self.parts.clock.wall();
        // Only while it has this very folder open: it may have left the folder
        // and be connected for another.
        let seen: BTreeSet<FolderRef> = self
            .parts
            .syncing
            .seen()
            .iter()
            .flat_map(|device| &device.folders)
            .filter(|shared| shared.via.is_some() && shared.tier == KeyTier::Write)
            .map(|shared| shared.folder)
            .collect();
        let mut state = self.state();
        let changed = seen.into_iter().filter_map(|number| {
            let record = state.folders.get(&number)?;
            // One from a time when the clock was ahead would stay for good.
            let is_old = record
                .full_control_seen
                .is_none_or(|noted| noted > now || now >= noted.saturating_add(NOTED_EVERY));
            is_old.then(|| {
                let record = Record {
                    full_control_seen: Some(now),
                    ..record.clone()
                };
                (number, Some(record))
            })
        });
        let changed: BTreeMap<_, _> = changed.collect();
        if !changed.is_empty() {
            // On a full disk, the next look tries again.
            let _ = state.keep(changed);
        }
    }

    fn sign_in_start(&self) -> Answer<SignInStart> {
        self.parts.autostart.look()
    }

    fn set_sign_in_start(&self, request: &SetSignInStart) -> Answer<SignInStart> {
        // A folder that is added meanwhile is judged after it.
        let _turn = self.turn();
        let now = self.parts.autostart.set(request.on, &self.every_root());
        // What failed may have changed it too.
        self.parts.changes.mark(Changed::Service, None);
        now
    }

    fn service(&self) -> Answer<ServiceInfo> {
        self.look_at_keys();
        // Asked first: another program answers, which may take a while.
        let prompt = self.parts.guard.has_prompt();
        let state = self.state();
        Ok(ServiceInfo {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            platform: std::env::consts::OS.to_owned(),
            device_name: state.book().device_name(&self.parts.computer).to_owned(),
            device_id: self.parts.keys.device_id().map(|id| id.to_string()),
            key_store: self.parts.keys.state(),
            key_store_lock: self.parts.keys.lock(),
            prompt,
            setup_answered: state.book().is_answered(),
            // The server's to say.
            update: None,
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
        Ok(self.shown_settings())
    }

    fn apply_settings(&self, request: &ChangeSettings) -> Answer<Settings> {
        let _turn = self.settling();
        self.settle_first()?;
        self.save_settings(|kept| kept.save(kept.book.changed(request, &HAS)?, &HAS))?;
        self.settings_changed();
        self.settings()
    }

    fn reload_settings(&self) -> Answer<Settings> {
        let _turn = self.settling();
        self.look_again();
        self.settings()
    }

    fn put_settings_back(&self, request: &PutBackSettings) -> Answer<Settings> {
        let defaults = request.defaults == Some(true);
        let _turn = self.settling();
        // The person may have mended it meanwhile.
        self.look_again();
        let wrong = {
            let state = self.state();
            let standing = &state.standing;
            if let Some(trouble) = standing.trouble.as_ref().filter(|_| !standing.replaceable) {
                return Err(state.settings.refusal(trouble));
            }
            standing.trouble.is_some()
        };
        if wrong {
            self.save_settings(|kept| kept.put_back(defaults, &HAS))?;
        } else if defaults {
            self.save_settings(|kept| kept.save(kept.book.recommended(&HAS), &HAS))?;
        } else {
            return self.settings();
        }
        self.settings_changed();
        self.settings()
    }

    fn saw_settings(&self, request: &SeenSettings) -> Answer<Settings> {
        let _turn = self.settling();
        {
            let mut state = self.state();
            let mut kept = state.settings.clone();
            check_revision(request.revision, kept.book.revision())?;
            kept.seen();
            state.note(&kept)?;
            state.settings = kept;
        }
        self.parts.changes.mark(Changed::Settings, None);
        self.settings()
    }

    fn apply_to_folders(&self, id: SettingId, confirming: &Confirming) -> Answer<Done> {
        if !(HAS.connectivity.contains(&id) && id.is_folder_switch()) {
            return Err(ErrorCode::NotFound.into());
        }
        // What the folders would follow is not known while the file is wrong.
        let _turn = self.settling();
        self.settle_first()?;
        let mut state = self.state();
        let folders = state.folders.iter();
        let books = folders.map(|(n, record)| (*n, record.name(), &record.book));
        confirming.require(turns_on(state.book(), id, books), 0)?;
        let mut changed = BTreeMap::new();
        for (number, record) in &state.folders {
            let mut record = record.clone();
            if record.book.reset_switch(id) {
                changed.insert(*number, Some(record));
            }
        }
        let folders: Vec<_> = changed.keys().copied().collect();
        state.keep(changed)?;
        self.tell(&state);
        drop(state);
        for folder in folders {
            self.parts.changes.mark(Changed::Folder, Some(folder));
        }
        Ok(Done {})
    }

    fn folders(&self, after: Option<u64>) -> Answer<Page<Folder>> {
        self.look_at_keys();
        let state = self.state();
        let counts = counts(&*self.parts.syncing);
        let folders = state.folders.iter();
        Ok(page(
            folders.map(|(number, record)| {
                let counts = counts.get(number).copied().unwrap_or_default();
                (
                    number.get(),
                    summary(*number, record, self.held(record), counts),
                )
            }),
            after,
        ))
    }

    fn add_folder(
        &self,
        request: &AddFolder,
        caller: &Caller,
        confirming: &Confirming,
    ) -> Answer<AddedFolder> {
        let (link, roots) = {
            let state = self.state();
            state.book().check_answered()?;
            check_room(state.folders.len())?;
            let link = request.key.as_ref().map(read_key).transpose()?;
            Self::admit(&state, link.as_ref().map(|link| &link.key))?;
            (link, state.roots())
        };
        let roots = roots.iter().map(|(n, path)| (*n, path.as_path()));
        let create = request.create.unwrap_or(false);
        let path = Path::new(&request.path);
        let browser = caller.is_browser();
        let mut chosen = self.parts.places.check(path, create, browser, roots)?;
        let book = FolderBook::new(request.name.as_deref(), request.switches.as_ref(), &HAS)?;
        self.open_keys()?;
        if let Some(dir) = chosen.open()? {
            let there = dir.count_files(COUNTED).map_err(|_| ErrorCode::BadPath)?;
            if there.count > 0 || there.more {
                let tier = link.as_ref().map(|link| tier_of(&link.key));
                confirming.require(vec![files_there(tier, there.count, there.more)], 0)?;
            }
        }
        let (key, addresses) = match link {
            Some(link) => (link.key, link.addresses),
            None => (self.make_key()?, Vec::new()),
        };
        if chosen.is_there() {
            self.look_through(&self.new_mark(&key)?, &chosen)?;
        }
        let number = self.insert_chosen(&mut chosen, key, addresses, book)?;
        self.parts.changes.mark(Changed::Folders, None);
        Ok(AddedFolder { r#ref: number })
    }

    fn folder(&self, number: FolderRef) -> Answer<FolderDetail> {
        let state = self.state();
        let record = state.folder(number)?;
        let counts = counts(&*self.parts.syncing);
        let counts = counts.get(&number).copied().unwrap_or_default();
        Ok(record.book.detail(
            summary(number, record, self.held(record), counts),
            record.path.display().to_string(),
            record.folder_id.clone(),
            state.book(),
            &HAS,
        ))
    }

    fn change_folder(&self, folder: FolderRef, request: &ChangeFolder) -> Answer<FolderDetail> {
        self.change(folder, |book| book.changed(request, &HAS))
    }

    fn pause(&self, folder: FolderRef) -> Answer<Done> {
        self.set_paused(folder, true)
    }

    fn resume(&self, folder: FolderRef) -> Answer<Done> {
        self.set_paused(folder, false)
    }

    fn raise(&self, folder: FolderRef, request: &KeyInput) -> Answer<Done> {
        self.state().folder(folder)?;
        let Link {
            mut key, addresses, ..
        } = read_key(&request.key)?;
        self.open_keys()?;
        let _turn = self.turn();
        let mut record = self.state().folder(folder)?.clone();
        let id = key.folder_id();
        if record.folder_id != id.to_string() {
            return Err(ErrorCode::KeyNotHigher.into());
        }
        // A folder whose key is gone takes any key of its own.
        let old = self.parts.keys.with_key(&id, copy)?;
        let old = old.transpose().map_err(|_| ErrorCode::Internal)?;
        if let Some(old) = &old {
            // The highest tier is the lowest number.
            if key.tier() >= old.tier() {
                return Err(ErrorCode::KeyNotHigher.into());
            }
            // The folder ID of a read key proves nothing of the rest
            // (keys.md 1.3): one that does not hold the key that is here
            // would open nothing, and take its place. A write key's ID does.
            if key.tier() != KeyTier::Write {
                let holds = key.lowered(old.tier()).map_err(|_| ErrorCode::Internal)?;
                if !bool::from(holds.payload().ct_eq(&old.payload())) {
                    return Err(ApiError::bad_key(KeyProblem::Malformed));
                }
            }
            if let Some(known) = old.verifier()
                && key.verifier().is_none()
            {
                key.learn_verifying_key(known.verifying_key())
                    .map_err(|_| ErrorCode::Internal)?;
            }
        }
        record.tier = tier_of(&key);
        if !addresses.is_empty() {
            record.addresses = addresses;
        }
        let changed = self.parts.keys.keep(key).map_err(undone).and_then(|()| {
            let mut state = self.state();
            // What else changed meanwhile stays.
            record.book = state.folder(folder)?.book.clone();
            state.keep(BTreeMap::from([(folder, Some(record))]))
        });
        if let Err(e) = changed {
            let _ = match old {
                Some(old) => self.parts.keys.lower(old),
                None => self.parts.keys.erase(&id),
            };
            return Err(e);
        }
        self.tell(&self.state());
        self.parts.changes.mark(Changed::Folder, Some(folder));
        Ok(Done {})
    }

    fn unlink(&self, folder: FolderRef, confirming: &Confirming) -> Answer<Done> {
        let turn = self.turn();
        let (id, path, mark) = {
            let state = self.state();
            let record = state.folder(folder)?;
            confirming.require(unlinks(folder, &record.name(), None), 0)?;
            let id = read_folder_id(&record.folder_id);
            let values = id.zip(state.mark).zip(record.own);
            let mark = values.map(|((folder, device), own)| Mark {
                folder,
                device,
                own,
            });
            (id, record.path.clone(), mark)
        };
        // The key first (TM-6): if the rest fails, the folder says that its
        // key is gone, and can be unlinked again.
        let erased = match id.map_or(Ok(()), |id| self.with_keys(|keys| keys.erase(&id))) {
            // Without a key store there is no key to erase.
            Err(KeyStoreError::Missing) => Ok(()),
            // Gone, if not for certain.
            Err(e @ KeyStoreError::NotLasting(_)) => Err(e),
            erased => Ok(erased?),
        };
        let mut state = self.state();
        let removed = state.keep(BTreeMap::from([(folder, None)]));
        self.tell(&state);
        drop(state);
        self.parts.changes.mark(Changed::Folders, None);
        removed?;
        // A disk that does not answer holds up this request alone.
        drop(turn);
        if let (Some(mark), Ok(dir)) = (mark, open_directory(&path)) {
            mark.take_off(&dir);
        }
        erased?;
        Ok(Done {})
    }

    fn show_key(&self, folder: FolderRef, request: &ShowKey, caller: &Caller) -> Answer<ShownKey> {
        let tier = tier_from(request.tier)?;
        if !request.form.is_offered() || (request.form == KeyForm::Words && tier != KeyTier::Write)
        {
            return Err(ErrorCode::BadRequest.into());
        }
        if request.addresses == Some(true) {
            // Nothing dials the addresses in a link yet.
            return not_yet();
        }
        let id = self.state().folder(folder)?.folder_id.clone();
        let id = read_folder_id(&id).ok_or(ErrorCode::KeyNotHeld)?;
        self.with_keys(|keys| keys.ready(Asking::Not))?;
        let held = self.parts.keys.with_key(&id, FolderKey::tier)?;
        // The highest tier is the lowest number.
        if held.is_none_or(|held| tier < held) {
            return Err(ErrorCode::KeyNotHeld.into());
        }
        if tier == KeyTier::Write {
            self.parts
                .guard
                .pass(caller, &self.parts.keys, request.passphrase.as_ref())?;
        }
        // The person may have answered for somebody who has left or signed out.
        if caller.is_gone() {
            return Err(ErrorCode::PromptRefused.into());
        }
        // Looked up only now: no copy waits while the person is asked.
        let key = self
            .parts
            .keys
            .with_key(&id, |key| write_out(key, tier, request.form))?;
        Ok(ShownKey {
            key: key.ok_or(ErrorCode::KeyNotHeld)??,
        })
    }

    fn inspect_key(&self, request: &KeyInput) -> Answer<InspectedKey> {
        let link = read_key(&request.key)?;
        let state = self.state();
        let number = state.find(&link.key.folder_id());
        let record = number.and_then(|number| state.folders.get(&number));
        Ok(InspectedKey {
            tier: tier_of(&link.key),
            addresses: !link.addresses.is_empty(),
            r#ref: number,
            held: record.and_then(|record| match self.held(record) {
                Held::Key(tier) => Some(tier),
                Held::Locked => Some(record.tier),
                Held::Gone => None,
            }),
        })
    }

    fn directories(&self, request: &ListDirectories, caller: &Caller) -> Answer<Directories> {
        let roots = self.state().roots();
        let roots = roots.iter().map(|(n, path)| (*n, path.as_path()));
        let rules = self.parts.places.rules(caller.is_browser(), roots)?;
        if let Some(path) = &request.path {
            return directories::list(Path::new(path), &rules);
        }
        let home = self.parts.places.home();
        Ok(directories::starts(home.as_deref(), &rules))
    }

    fn peers(&self, after: Option<u64>) -> Answer<Page<Peer>> {
        let seen = self.parts.syncing.seen().into_iter();
        let peers = seen.map(|device| {
            let via = device.folders.iter().find_map(|shared| shared.via);
            let peer = Peer {
                device: device.device,
                name: device.name,
                connected: via.is_some(),
                via,
                last_seen: Some(device.last_seen),
                folders: device.folders.iter().map(|shared| shared.folder).collect(),
            };
            (device.number, peer)
        });
        Ok(page(peers, after))
    }

    fn folder_peers(&self, folder: FolderRef, after: Option<u64>) -> Answer<Page<FolderPeer>> {
        self.state().folder(folder)?;
        let seen = self.parts.syncing.seen().into_iter();
        let peers = seen.filter_map(|device| {
            let mut shared = device.folders.iter();
            let shared = shared.find(|shared| shared.folder == folder)?;
            let peer = FolderPeer {
                device: device.device,
                name: device.name,
                connected: shared.via.is_some(),
                via: shared.via,
                last_seen: Some(device.last_seen),
                tier: Some(shown_tier(shared.tier)),
                bytes_held: None,
                bytes_needed: None,
                rate_down: 0,
                rate_up: 0,
                paused: false,
                free_disk: None,
                protocol: shared.via.map(|_| protocol_version()),
            };
            Some((device.number, peer))
        });
        Ok(page(peers, after))
    }

    fn waiting(&self, folder: FolderRef, _: &Query) -> Answer<WaitingFiles> {
        self.state().folder(folder)?;
        not_yet()
    }

    fn path_status(&self, folder: FolderRef, _: &AskPath) -> Answer<PathStatus> {
        self.state().folder(folder)?;
        not_yet()
    }

    fn issues(&self, query: &Query) -> Answer<Issues> {
        let needed = self.parts.syncing.updates_needed().into_iter();
        let all = needed.map(|needed| {
            let peer = needed
                .device
                .map(|(device, name)| PeerName { device, name });
            let name = peer.as_ref().and_then(|peer| peer.name.as_deref());
            let mut issue = new_issue(
                needed.number,
                IssueCode::UpdateNeeded,
                (needed.count, needed.last_seen),
                Action::Dismiss,
            );
            issue.message = update_needed(name);
            issue.r#ref = Some(needed.folder);
            issue.peer = peer;
            (needed.number, issue)
        });
        let problems = self.parts.syncing.problems().into_iter();
        let all = all.chain(problems.map(|problem| {
            let seen = (problem.count, problem.last_seen);
            let issue = new_issue(problem.number, problem.code, seen, Action::Retry);
            (problem.number, issue)
        }));
        Ok(issues(all.collect(), query))
    }

    fn taken(&self, _: IssueId, _: &Query) -> Answer<TakenFiles> {
        // No file syncs, so none was lost to a large change.
        Err(ErrorCode::NotFound.into())
    }

    fn run_action(
        &self,
        issue: IssueId,
        action: Action,
        _: &RunAction,
        _: &Confirming,
    ) -> Answer<Done> {
        let syncing = &self.parts.syncing;
        if syncing.problems().iter().any(|p| p.number == issue.0) {
            if action != Action::Retry {
                return Err(ErrorCode::NotOffered.into());
            }
            self.try_again();
            return Ok(Done {});
        }
        let needed = syncing.updates_needed().into_iter();
        let mut needed = needed.filter(|needed| needed.number == issue.0);
        let folder = needed.next().ok_or(ErrorCode::NotFound)?.folder;
        if action != Action::Dismiss {
            return Err(ErrorCode::NotOffered.into());
        }
        if !syncing.dismiss_update(issue.0) {
            return Err(ErrorCode::NotFound.into());
        }
        self.parts.changes.mark(Changed::Issues, None);
        self.parts.changes.mark(Changed::Folder, Some(folder));
        Ok(Done {})
    }

    fn run_checks(&self) -> Answer<Done> {
        // A settings file that is not right shows with the settings, until it
        // is; an edit of a right one counts from the next reload, as it says.
        let turn = self.settling();
        let looked = self.look_at_settings();
        if looked.standing.trouble.is_some() || self.state().standing.trouble.is_some() {
            self.take_in(looked);
        }
        drop(turn);
        self.try_again();
        Ok(Done {})
    }
}
