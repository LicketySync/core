// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A made-up service to work on the command line and the web GUI with, behind
//! the feature `stand-in` only. It has folders, devices, waiting files and
//! issues, all invented; it touches no file and no network.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use licketysync_api::error::{ApiError, ErrorCode, KeyProblem};
use licketysync_api::event::Changed;
use licketysync_api::folders::{
    AddFolder, AddedFolder, ChangeFolder, Consequence, ConsequenceKind, Directories, Directory,
    DirectoryRefusal, Folder, FolderDetail, FolderRef, FolderState, InspectedKey, KeyForm,
    KeyInput, ListDirectories, PausedBy, ShowKey, ShownKey, Tier,
};
use licketysync_api::issues::{
    Action, ConflictVersion, Issue, IssueCode, IssueId, Issues, RunAction, Urgency,
};
use licketysync_api::limits::MAX_NUMBER;
use licketysync_api::peers::{
    AskPath, Connection, FolderPeer, HeldBy, PathStatus, Peer, PeerName, Reason, WaitingFiles,
    WaitingTotal,
};
use licketysync_api::route::Query;
use licketysync_api::service::{
    Done, KeyStoreLock, KeyStoreState, ServiceInfo, SetPassphrase, SetSignInStart, SignInStart,
    SignInState, UnlockKeyStore,
};
use licketysync_api::settings::{
    ChangeSettings, PutBackSettings, SeenSettings, SettingChange, SettingId, SettingState, Settings,
};
use licketysync_api::{Page, Secret};

use crate::api::Changes;
use crate::autostart::is;
use crate::clock::Clock;
use crate::registry::protocol_version;
use crate::service::{
    Answer, Backend, Caller, Confirming, check_room, issues, page, waiting_files,
};
use crate::settings::{Book, FolderBook, Has, turns_on, unlinks};
use crate::sharing::files_there;

/// What the stand-in starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scene {
    /// Folders, devices and issues of every kind.
    Busy,
    /// The same, with the key store locked by [`PASSPHRASE`].
    Locked,
    /// A new device: the setup unanswered, and no folders.
    Fresh,
}

/// What unlocks [`Scene::Locked`].
pub const PASSPHRASE: &str = "made up";

const COMPUTER: &str = "Kitchen laptop";
const HOME: &str = "/home/robin";
const MB: u64 = 1_000_000;
const GB: u64 = 1000 * MB;
/// How fast the made-up downloads go, in bytes a second.
const RATE: u64 = 12 * MB;
/// How long a download that has finished stays so before the next begins.
const REST: Duration = Duration::from_secs(30);
/// How often things move.
const STEP: Duration = Duration::from_secs(1);

/// The made-up service.
pub struct StandIn {
    clock: Arc<dyn Clock>,
    changes: Changes,
    state: Mutex<State>,
}

struct State {
    book: Book,
    passphrase: Option<Secret>,
    locked: bool,
    /// Whether it starts at sign-in.
    starts: bool,
    folders: BTreeMap<FolderRef, Made>,
    issues: BTreeMap<u64, Issue>,
    next: u64,
    /// When progress was last reckoned.
    moved: Duration,
    /// When the download that finished last did.
    finished: Option<Duration>,
}

/// A made-up folder.
struct Made {
    book: FolderBook,
    path: String,
    tier: Tier,
    size: u64,
    files: u64,
    needed: u64,
    peers: Vec<usize>,
    waiting: Vec<PathStatus>,
}

impl Made {
    fn name(&self) -> String {
        self.book.shown_name(Path::new(&self.path))
    }
}

/// The made-up devices: ID, name, how connected, bytes free.
const DEVICES: [(&str, &str, Option<Connection>, u64); 4] = [
    (
        "made-up-device-1",
        "Attic server",
        Some(Connection::Lan),
        812 * GB,
    ),
    (
        "made-up-device-2",
        "Robin's phone",
        Some(Connection::Relayed),
        9 * GB,
    ),
    (
        "made-up-device-3",
        "Sam's desktop",
        Some(Connection::Direct),
        240 * GB,
    ),
    ("made-up-device-4", "Old netbook", None, 3 * GB),
];

/// Every connectivity setting but Tor and the browser's, which come later.
const HAS: Has = Has {
    connectivity: &[
        SettingId::LanDiscovery,
        SettingId::DirectConnections,
        SettingId::HolePunching,
        SettingId::InternetDiscovery,
        SettingId::PublicRelays,
        SettingId::PortMapping,
        SettingId::Coordinating,
        SettingId::Relaying,
    ],
    archive: true,
    brake: true,
};

/// The directories there are to choose from, below [`HOME`].
const PLACES: [&str; 9] = [
    "Desktop",
    "Documents",
    "Documents/Taxes",
    "Downloads",
    "Music",
    "Pictures",
    "Pictures/Camera",
    "Recipes",
    "Videos",
];

fn device(at: usize) -> PeerName {
    let (id, name) = DEVICES
        .get(at)
        .map_or(("made-up-device", "A device"), |(id, name, ..)| (id, name));
    PeerName {
        device: id.to_owned(),
        name: Some(name.to_owned()),
    }
}

/// A file that waits for `reason`; the rest as it is for that.
fn waits(path: &str, reason: Reason, peers: &[usize]) -> PathStatus {
    PathStatus {
        path: Some(path.to_owned()),
        reason: Some(reason),
        by: None,
        peers: peers.iter().map(|at| device(*at)).collect(),
        place: None,
        rate: None,
        retry_at: None,
        issue: None,
    }
}

fn made(path: &str, tier: Tier, size: u64, files: u64, peers: &[usize]) -> Made {
    Made {
        book: FolderBook::default(),
        path: path.to_owned(),
        tier,
        size,
        files,
        needed: 0,
        peers: peers.to_vec(),
        waiting: Vec::new(),
    }
}

fn folder_ref(number: u64) -> Answer<FolderRef> {
    FolderRef::new(number).ok_or_else(|| ErrorCode::Internal.into())
}

fn setup_answered() -> Book {
    let book = Book::default();
    let change = ChangeSettings {
        revision: 1,
        connectivity: Some(
            HAS.connectivity
                .iter()
                .map(|id| SettingChange {
                    id: *id,
                    state: SettingState::Default,
                })
                .collect(),
        ),
        device_name: None,
        archive_days: None,
        advanced: None,
    };
    book.changed(&change, &HAS).unwrap_or(book)
}

impl StandIn {
    /// Starts the scene.
    #[must_use]
    pub fn new(scene: Scene, clock: Arc<dyn Clock>, changes: Changes) -> Self {
        let mut state = State {
            book: Book::default(),
            passphrase: None,
            locked: false,
            starts: false,
            folders: BTreeMap::new(),
            issues: BTreeMap::new(),
            next: 100,
            moved: clock.total(),
            finished: None,
        };
        if scene != Scene::Fresh {
            state.book = setup_answered();
            busy_scene(&mut state, clock.wall());
        }
        if scene == Scene::Locked {
            state.passphrase = Some(Secret::new(PASSPHRASE.to_owned()));
            state.locked = true;
        }
        Self {
            clock,
            changes,
            state: Mutex::new(state),
        }
    }

    /// Moves things along for as long as it is polled.
    pub async fn run(self: Arc<Self>) {
        loop {
            self.clock.wait(STEP).await;
            self.step();
        }
    }

    /// Reckons what has come in since the last time, and says what changed.
    pub fn step(&self) {
        let now = self.clock.total();
        let mut moved = Vec::new();
        let mut state = self.state();
        let time = now.saturating_sub(state.moved);
        state.moved = now;
        let rested = state
            .finished
            .is_some_and(|at| now.saturating_sub(at) >= REST);
        let came = RATE * time.as_millis().try_into().unwrap_or(u64::MAX / RATE) / 1000;
        let mut finished = None;
        for (folder, made) in &mut state.folders {
            if made.book.paused || made.peers.is_empty() {
                continue;
            }
            if made.needed > 0 {
                made.needed = made.needed.saturating_sub(came);
                if made.needed == 0 {
                    finished = Some(now);
                }
                moved.push(*folder);
            } else if rested && made.path.ends_with("/Holiday") {
                made.needed = made.size * 36 / 100;
                moved.push(*folder);
            }
        }
        if rested {
            state.finished = None;
        }
        state.finished = finished.or(state.finished);
        drop(state);
        for folder in moved {
            self.changes.mark(Changed::Folder, Some(folder));
            self.changes.mark(Changed::Waiting, Some(folder));
            self.changes.mark(Changed::Peers, Some(folder));
        }
    }

    /// Keeps every request that reaches this waiting until dropped.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn hold(&self) -> impl Drop + '_ {
        self.state()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Says that the settings are others, and shows them.
    fn settings_changed(&self, state: MutexGuard<'_, State>) -> Settings {
        let view = state.book.view(&HAS, COMPUTER);
        let folders: Vec<_> = state.folders.keys().copied().collect();
        drop(state);
        self.changes.mark(Changed::Settings, None);
        self.changes.mark(Changed::Service, None);
        for folder in folders {
            self.changes.mark(Changed::Folder, Some(folder));
        }
        view
    }

    /// Changes one folder and says so.
    fn change(
        &self,
        folder: FolderRef,
        change: impl FnOnce(&mut Made) -> Answer<()>,
    ) -> Answer<Done> {
        let mut state = self.state();
        change(state.folders.get_mut(&folder).ok_or(ErrorCode::NotFound)?)?;
        drop(state);
        self.changes.mark(Changed::Folder, Some(folder));
        Ok(Done {})
    }
}

#[expect(clippy::too_many_lines, reason = "a list of made-up things")]
fn busy_scene(state: &mut State, now: u64) {
    let conflict = IssueId(1);
    let held = IssueId(2);
    let full = IssueId(3);

    let mut videos = made(
        "/home/robin/Videos/Holiday",
        Tier::Read,
        18 * GB,
        2_140,
        &[0, 2],
    );
    videos.needed = videos.size * 36 / 100;
    videos.waiting = vec![
        PathStatus {
            rate: Some(RATE),
            ..waits("2026 Lisbon/tram ride.mp4", Reason::Slow, &[0])
        },
        PathStatus {
            place: Some(1),
            ..waits("2026 Lisbon/harbour.mp4", Reason::Queued, &[0, 2])
        },
        PathStatus {
            place: Some(2),
            ..waits("2026 Lisbon/market.mp4", Reason::Queued, &[0, 2])
        },
        waits("2024 Alps/summit.mp4", Reason::NoPeerHasIt, &[]),
        waits("2024 Alps/cable car.mp4", Reason::NoPeerHasIt, &[]),
    ];
    // More than a list shows at once.
    videos.waiting.extend((3..=1_500).map(|place| PathStatus {
        place: Some(place),
        ..waits(
            &format!("2026 Lisbon/clip {place}.mp4"),
            Reason::Queued,
            &[0, 2],
        )
    }));

    let mut documents = made("/home/robin/Documents", Tier::Write, 3 * GB, 4_812, &[0, 2]);
    documents.waiting = vec![
        PathStatus {
            by: Some(HeldBy::Brake),
            issue: Some(held),
            ..waits("Archive/2019/letters.odt", Reason::Held, &[])
        },
        PathStatus {
            by: Some(HeldBy::Brake),
            issue: Some(held),
            ..waits("Archive/2019/budget.ods", Reason::Held, &[])
        },
        PathStatus {
            by: Some(HeldBy::IgnoreRule),
            ..waits("Taxes/.~lock.2026.ods#", Reason::Held, &[])
        },
        waits("Taxes/2026.ods", Reason::NotScanned, &[]),
        waits("Manuals/boiler.pdf", Reason::PeerCannotTake, &[1]),
    ];

    let mut music = made("/home/robin/Music", Tier::Write, 61 * GB, 9_377, &[0, 3]);
    music.waiting = vec![
        PathStatus {
            issue: Some(full),
            retry_at: Some(now + 60_000),
            ..waits("Live/concert part 1.flac", Reason::CannotWrite, &[0])
        },
        PathStatus {
            issue: Some(full),
            retry_at: Some(now + 60_000),
            ..waits("Live/concert part 2.flac", Reason::CannotWrite, &[0])
        },
    ];

    let mut recipes = made("/home/robin/Recipes", Tier::Write, 40 * MB, 311, &[1, 2]);
    recipes.book.paused = true;

    let folders = [
        (
            4_201,
            "Photos",
            made(
                "/home/robin/Pictures",
                Tier::Write,
                42 * GB,
                12_904,
                &[0, 1, 2],
            ),
        ),
        (7_304, "Holiday videos", videos),
        (1_822, "Documents", documents),
        (9_055, "Music", music),
        (5_518, "Recipes", recipes),
        (
            6_640,
            "Sam's backup",
            made("/home/robin/Sam", Tier::Sealed, 88 * GB, 20_113, &[]),
        ),
    ];
    for (number, name, mut folder) in folders {
        folder.book.name = Some(name.to_owned());
        if let Some(number) = FolderRef::new(number) {
            state.folders.insert(number, folder);
        }
    }

    let issue = |id: IssueId, code: IssueCode, folder: u64, actions: &[Action]| Issue {
        id,
        code,
        message: String::new(),
        fix: String::new(),
        page: code.as_str().to_owned(),
        count: 1,
        last_seen: now - 90_000,
        r#ref: FolderRef::new(folder),
        path: None,
        peer: None,
        actions: actions.to_vec(),
        versions: None,
    };
    let issues = [
        Issue {
            message: "\"Pictures/garden plan.svg\" was changed on two devices at once.".to_owned(),
            fix: "Choose the version to keep, or keep both.".to_owned(),
            path: Some("garden plan.svg".to_owned()),
            versions: Some(vec![
                ConflictVersion {
                    number: 1,
                    device: device(2),
                    time: now - 7_200_000,
                    size: 184_220,
                },
                ConflictVersion {
                    number: 2,
                    device: device(1),
                    time: now - 7_140_000,
                    size: 190_004,
                },
            ]),
            ..issue(
                conflict,
                IssueCode::Conflict,
                4_201,
                &[Action::Keep, Action::KeepAll],
            )
        },
        Issue {
            message: "1,204 files were deleted here within an hour, so LicketySync has not told \
                      your other devices yet."
                .to_owned(),
            fix: "If you meant to, send the changes on. If not, undo them.".to_owned(),
            count: 1_204,
            ..issue(
                held,
                IssueCode::ManyChangesHeld,
                1_822,
                &[Action::Confirm, Action::Undo],
            )
        },
        Issue {
            message: "The disk is full, so 2 files cannot be saved.".to_owned(),
            fix: "Make some room. LicketySync tries again by itself.".to_owned(),
            count: 14,
            ..issue(full, IssueCode::DiskFull, 9_055, &[Action::Retry])
        },
    ];
    for issue in issues {
        state.issues.insert(issue.id.0, issue);
    }
}

impl State {
    fn folder(&self, number: FolderRef) -> Answer<&Made> {
        self.folders
            .get(&number)
            .ok_or_else(|| ErrorCode::NotFound.into())
    }

    /// The folder as the list shows it.
    fn summary(&self, number: FolderRef, made: &Made) -> Folder {
        let own = || self.issues.values().filter(|i| i.r#ref == Some(number));
        let connected = made.peers.iter().filter(|at| is_connected(**at)).count();
        let problem = own().find(|issue| issue.code.urgency() == Urgency::Stops);
        let state = if self.locked {
            FolderState::Locked
        } else if made.book.paused {
            FolderState::Paused
        } else if problem.is_some() {
            FolderState::Problem
        } else if connected == 0 {
            FolderState::WaitingForPeers
        } else if made.needed > 0 {
            FolderState::Syncing
        } else {
            FolderState::UpToDate
        };
        Folder {
            r#ref: number,
            name: made.name(),
            tier: made.tier,
            state,
            by: (state == FolderState::Paused).then_some(PausedBy::Person),
            issue: problem
                .filter(|_| state == FolderState::Problem)
                .map(|issue| issue.id),
            size: made.size,
            files: made.files,
            bytes_needed: made.needed,
            peers_connected: connected as u64,
            waiting: self.waiting(made).len() as u64,
            issues: own().count() as u64,
        }
    }

    /// The folder's files that wait: those that are coming only while some
    /// are, and those behind an issue only while it is there.
    fn waiting<'a>(&self, made: &'a Made) -> Vec<(u64, &'a PathStatus)> {
        let still = |file: &PathStatus| match (file.reason, file.issue) {
            (Some(Reason::Slow | Reason::Queued), _) => made.needed > 0,
            (_, Some(issue)) => self.issues.contains_key(&issue.0),
            _ => true,
        };
        (1..)
            .zip(&made.waiting)
            .filter(|(_, file)| still(file))
            .collect()
    }

    fn detail(&self, number: FolderRef) -> Answer<FolderDetail> {
        let made = self.folder(number)?;
        Ok(made.book.detail(
            self.summary(number, made),
            made.path.clone(),
            format!("made-up-folder-{number}"),
            &self.book,
            &HAS,
        ))
    }

    fn check_keys(&self) -> Answer<()> {
        if self.locked {
            return Err(ErrorCode::KeyStoreLocked.into());
        }
        Ok(())
    }

    /// Whether the directory `path` can become a folder.
    fn refusal(&self, path: &str) -> Option<DirectoryRefusal> {
        self.folders
            .values()
            .any(|made| made.path == path)
            .then_some(DirectoryRefusal::InUse)
    }
}

fn is_connected(at: usize) -> bool {
    DEVICES.get(at).is_some_and(|(_, _, via, _)| via.is_some())
}

/// What a made-up key says it is, by how a real one would begin.
fn read_key(key: &Secret) -> Answer<(Tier, bool)> {
    let text = key.expose().trim();
    let bad = ApiError::bad_key;
    let words = text.split_whitespace().count();
    if words > 1 {
        return Err(bad(if words == 24 {
            KeyProblem::NeedsNewerRelease
        } else {
            KeyProblem::Malformed
        }));
    }
    let link = text.split_once("#k=").map(|(_, rest)| rest);
    if link.is_none() && text.contains("://") {
        return Err(bad(KeyProblem::WrongLink));
    }
    let key = link.unwrap_or(text).to_ascii_lowercase();
    let tier = match key.get(..4) {
        Some("lsw1") => Tier::Write,
        Some("lsr1") => Tier::Read,
        Some("lss1") => Tier::Sealed,
        _ => return Err(bad(KeyProblem::Malformed)),
    };
    Ok((tier, key.contains("&a=")))
}

fn rank(tier: Tier) -> u8 {
    match tier {
        Tier::Write => 2,
        Tier::Read => 1,
        Tier::Sealed | Tier::Other => 0,
    }
}

impl Backend for StandIn {
    fn shares_program(&self) -> bool {
        false
    }

    fn look_at_keyring(&self) {}

    fn note_devices(&self) {}

    fn sign_in_start(&self) -> Answer<SignInStart> {
        Ok(is(if self.state().starts {
            SignInState::On
        } else {
            SignInState::Off
        }))
    }

    fn set_sign_in_start(&self, request: &SetSignInStart) -> Answer<SignInStart> {
        self.state().starts = request.on;
        self.changes.mark(Changed::Service, None);
        self.sign_in_start()
    }

    fn service(&self) -> Answer<ServiceInfo> {
        let state = self.state();
        Ok(ServiceInfo {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            platform: std::env::consts::OS.to_owned(),
            device_name: state.book.device_name(COMPUTER).to_owned(),
            device_id: Some("made-up-device-0".to_owned()),
            key_store: if state.locked {
                KeyStoreState::Locked
            } else {
                KeyStoreState::Open
            },
            key_store_lock: Some(if state.passphrase.is_some() {
                KeyStoreLock::Passphrase
            } else {
                KeyStoreLock::Keyring
            }),
            prompt: false,
            setup_answered: state.book.is_answered(),
            // The server's to say.
            update: None,
            stand_in: Some(true),
        })
    }

    fn unlock_keys(&self, request: &UnlockKeyStore) -> Answer<Done> {
        let mut state = self.state();
        if state.passphrase.is_some() && state.passphrase != request.passphrase {
            return Err(ErrorCode::WrongPassphrase.into());
        }
        state.locked = false;
        let folders: Vec<_> = state.folders.keys().copied().collect();
        drop(state);
        self.changes.mark(Changed::Service, None);
        for folder in folders {
            self.changes.mark(Changed::Folder, Some(folder));
        }
        Ok(Done {})
    }

    fn change_passphrase(&self, request: &SetPassphrase) -> Answer<Done> {
        let mut state = self.state();
        if state.passphrase.is_some() && state.passphrase != request.old {
            return Err(ErrorCode::WrongPassphrase.into());
        }
        state.passphrase = Some(request.new.clone());
        drop(state);
        self.changes.mark(Changed::Service, None);
        Ok(Done {})
    }

    fn settings(&self) -> Answer<Settings> {
        Ok(self.state().book.view(&HAS, COMPUTER))
    }

    // Its settings are in no file.
    fn reload_settings(&self) -> Answer<Settings> {
        self.settings()
    }

    fn put_settings_back(&self, request: &PutBackSettings) -> Answer<Settings> {
        if request.defaults != Some(true) {
            return self.settings();
        }
        let mut state = self.state();
        state.book = state.book.recommended(&HAS);
        Ok(self.settings_changed(state))
    }

    fn saw_settings(&self, _: &SeenSettings) -> Answer<Settings> {
        self.settings()
    }

    fn apply_settings(&self, request: &ChangeSettings) -> Answer<Settings> {
        let mut state = self.state();
        state.book = state.book.changed(request, &HAS)?;
        Ok(self.settings_changed(state))
    }

    fn apply_to_folders(&self, id: SettingId, confirming: &Confirming) -> Answer<Done> {
        if !(HAS.connectivity.contains(&id) && id.is_folder_switch()) {
            return Err(ErrorCode::NotFound.into());
        }
        let mut state = self.state();
        let books = state
            .folders
            .iter()
            .map(|(number, made)| (*number, made.name(), &made.book));
        confirming.require(turns_on(&state.book, id, books), 0)?;
        for made in state.folders.values_mut() {
            made.book.reset_switch(id);
        }
        let folders: Vec<_> = state.folders.keys().copied().collect();
        drop(state);
        for folder in folders {
            self.changes.mark(Changed::Folder, Some(folder));
        }
        Ok(Done {})
    }

    fn folders(&self, after: Option<u64>) -> Answer<Page<Folder>> {
        let state = self.state();
        let folders = state
            .folders
            .iter()
            .map(|(number, made)| (number.get(), state.summary(*number, made)));
        Ok(page(folders, after))
    }

    fn add_folder(
        &self,
        request: &AddFolder,
        caller: &Caller,
        confirming: &Confirming,
    ) -> Answer<AddedFolder> {
        let mut state = self.state();
        state.book.check_answered()?;
        check_room(state.folders.len())?;
        state.check_keys()?;
        let tier = match &request.key {
            Some(key) => read_key(key)?.0,
            None => Tier::Write,
        };
        let path = request.path.trim_end_matches('/');
        if !path.starts_with('/') || path.split('/').any(|part| part == "..") {
            return Err(ErrorCode::BadPath.into());
        }
        if caller.is_browser() && (path.contains("/.") || Path::new(HOME).starts_with(path)) {
            return Err(ErrorCode::NeedsCommandLine.into());
        }
        if state.refusal(path).is_some() {
            return Err(ErrorCode::PathInUse.into());
        }
        let there = path
            .strip_prefix(HOME)
            .map(|rest| rest.trim_start_matches('/'));
        let exists = there.is_some_and(|rest| PLACES.contains(&rest));
        if !exists && request.create != Some(true) {
            return Err(ErrorCode::BadPath.into());
        }
        let book = FolderBook::new(request.name.as_deref(), request.switches.as_ref(), &HAS)?;
        // Some of the made-up directories have files in them.
        let files = if exists && there != Some("Desktop") {
            37
        } else {
            0
        };
        if files > 0 {
            let joining = request.key.is_some().then_some(tier);
            confirming.require(vec![files_there(joining, files, false)], 0)?;
        }
        state.next += 1;
        let number = folder_ref(state.next.min(MAX_NUMBER))?;
        let mut folder = made(path, tier, files * MB, files, &[]);
        folder.book = book;
        state.folders.insert(number, folder);
        drop(state);
        self.changes.mark(Changed::Folders, None);
        Ok(AddedFolder { r#ref: number })
    }

    fn folder(&self, folder: FolderRef) -> Answer<FolderDetail> {
        self.state().detail(folder)
    }

    fn change_folder(&self, folder: FolderRef, request: &ChangeFolder) -> Answer<FolderDetail> {
        self.change(folder, |made| {
            made.book = made.book.changed(request, &HAS)?;
            Ok(())
        })?;
        if request.name.is_some() {
            self.changes.mark(Changed::Folders, None);
        }
        self.folder(folder)
    }

    fn pause(&self, folder: FolderRef) -> Answer<Done> {
        self.change(folder, |made| {
            made.book.paused = true;
            Ok(())
        })
    }

    fn resume(&self, folder: FolderRef) -> Answer<Done> {
        self.change(folder, |made| {
            made.book.paused = false;
            Ok(())
        })
    }

    fn raise(&self, folder: FolderRef, request: &KeyInput) -> Answer<Done> {
        let (tier, _) = read_key(&request.key)?;
        self.state().check_keys()?;
        self.change(folder, |made| {
            if rank(tier) <= rank(made.tier) {
                return Err(ErrorCode::KeyNotHigher.into());
            }
            made.tier = tier;
            Ok(())
        })
    }

    fn unlink(&self, folder: FolderRef, confirming: &Confirming) -> Answer<Done> {
        let mut state = self.state();
        let made = state.folder(folder)?;
        confirming.require(unlinks(folder, &made.name(), Some(made.files)), 0)?;
        state.folders.remove(&folder);
        state.issues.retain(|_, issue| issue.r#ref != Some(folder));
        drop(state);
        self.changes.mark(Changed::Folders, None);
        self.changes.mark(Changed::Issues, None);
        Ok(Done {})
    }

    fn show_key(&self, folder: FolderRef, request: &ShowKey, caller: &Caller) -> Answer<ShownKey> {
        let state = self.state();
        let made = state.folder(folder)?;
        state.check_keys()?;
        if rank(request.tier) > rank(made.tier) {
            return Err(ErrorCode::KeyNotHeld.into());
        }
        if !request.form.is_offered()
            || (request.form == KeyForm::Words && request.tier != Tier::Write)
        {
            return Err(ErrorCode::BadRequest.into());
        }
        if request.tier == Tier::Write {
            if caller.is_browser() {
                let mut error = ApiError::new(ErrorCode::NeedsCommandLine);
                error.details.command = Some("licketysync key show".to_owned());
                return Err(error);
            }
            match (&state.passphrase, &request.passphrase) {
                (None, _) => return Err(ApiError::needs_package()),
                (Some(known), Some(given)) if known == given => {}
                (Some(_), _) => return Err(ErrorCode::WrongPassphrase.into()),
            }
        }
        let (start, len) = match request.tier {
            Tier::Write => ("lsw1", 61),
            Tier::Read => ("lsr1", 112),
            _ => ("lss1", 112),
        };
        // As long as a real one, and plainly none.
        let key = format!(
            "{start}{}",
            "madeup".repeat(19).get(..len).unwrap_or_default()
        );
        Ok(ShownKey {
            key: Secret::new(match request.form {
                KeyForm::Words => ["example"; 24].join(" "),
                KeyForm::Link => {
                    let addresses = if request.addresses == Some(true) {
                        "&a=/ip4/192.0.2.7/udp/1/quic-v1"
                    } else {
                        ""
                    };
                    format!("https://licketysync.app/join#k={key}{addresses}")
                }
                _ => key,
            }),
        })
    }

    fn inspect_key(&self, request: &KeyInput) -> Answer<InspectedKey> {
        let (tier, addresses) = read_key(&request.key)?;
        Ok(InspectedKey {
            tier,
            addresses,
            r#ref: None,
            held: None,
        })
    }

    fn directories(&self, request: &ListDirectories, caller: &Caller) -> Answer<Directories> {
        let state = self.state();
        let entry = |name: &str, path: String| Directory {
            name: name.to_owned(),
            refused: state.refusal(&path).or_else(|| {
                (caller.is_browser() && path == HOME).then_some(DirectoryRefusal::NeedsCommandLine)
            }),
            path,
        };
        let Some(path) = &request.path else {
            return Ok(Directories {
                path: None,
                parent: None,
                entries: vec![entry("Home", HOME.to_owned())],
                cut: false,
            });
        };
        let path = path.trim_end_matches('/');
        let below = path
            .strip_prefix(HOME)
            .map(|rest| rest.trim_start_matches('/'))
            .filter(|rest| rest.is_empty() || PLACES.contains(rest))
            .ok_or(ErrorCode::BadPath)?;
        let entries = PLACES
            .iter()
            .filter_map(|place| {
                let name = if below.is_empty() {
                    place
                } else {
                    place.strip_prefix(below)?.strip_prefix('/')?
                };
                (!name.contains('/')).then(|| entry(name, format!("{path}/{name}")))
            })
            .collect();
        Ok(Directories {
            path: Some(path.to_owned()),
            parent: path
                .rsplit_once('/')
                .filter(|_| !below.is_empty())
                .map(|(parent, _)| parent.to_owned()),
            entries,
            cut: false,
        })
    }

    fn peers(&self, after: Option<u64>) -> Answer<Page<Peer>> {
        let state = self.state();
        let now = self.clock.wall();
        let peers = (1..).zip(DEVICES.iter().enumerate()).filter_map(
            |(number, (at, (id, name, via, _)))| {
                let folders: Vec<_> = state
                    .folders
                    .iter()
                    .filter(|(_, made)| made.peers.contains(&at))
                    .map(|(folder, _)| *folder)
                    .collect();
                let peer = Peer {
                    device: (*id).to_owned(),
                    name: Some((*name).to_owned()),
                    connected: via.is_some(),
                    via: *via,
                    last_seen: Some(last_seen(*via, now)),
                    folders,
                };
                (!peer.folders.is_empty()).then_some((number, peer))
            },
        );
        Ok(page(peers, after))
    }

    fn folder_peers(&self, folder: FolderRef, after: Option<u64>) -> Answer<Page<FolderPeer>> {
        let state = self.state();
        let made = state.folder(folder)?;
        let now = self.clock.wall();
        let connected = made.peers.iter().filter(|at| is_connected(**at)).count() as u64;
        let peers = made.peers.iter().filter_map(|at| {
            let (id, name, via, free) = DEVICES.get(*at)?;
            let coming = via.is_some() && made.needed > 0 && !made.book.paused;
            let peer = FolderPeer {
                device: (*id).to_owned(),
                name: Some((*name).to_owned()),
                connected: via.is_some(),
                via: *via,
                last_seen: Some(last_seen(*via, now)),
                tier: Some(if *at == 1 { Tier::Read } else { Tier::Write }),
                bytes_held: Some(made.size),
                bytes_needed: Some(0),
                rate_down: if coming { RATE / connected.max(1) } else { 0 },
                rate_up: 0,
                paused: *at == 1,
                free_disk: Some(*free),
                protocol: Some(protocol_version()),
            };
            Some((*at as u64 + 1, peer))
        });
        Ok(page(peers, after))
    }

    fn waiting(&self, folder: FolderRef, query: &Query) -> Answer<WaitingFiles> {
        let state = self.state();
        let made = state.folder(folder)?;
        if made.tier == Tier::Sealed {
            return Ok(WaitingFiles {
                items: Vec::new(),
                next: None,
                count: 41,
                totals: Some(vec![WaitingTotal {
                    reason: Reason::NoPeerHasIt,
                    files: 41,
                    bytes: 2 * GB,
                }]),
            });
        }
        let files = state
            .waiting(made)
            .into_iter()
            .filter(|(_, file)| query.issue.is_none() || file.issue == query.issue)
            .map(|(number, file)| (number, file.clone()));
        Ok(waiting_files(files.collect(), query))
    }

    fn path_status(&self, folder: FolderRef, request: &AskPath) -> Answer<PathStatus> {
        let state = self.state();
        let made = state.folder(folder)?;
        if made.tier == Tier::Sealed {
            return Err(ErrorCode::SealedFolder.into());
        }
        let waiting = state.waiting(made);
        let file = waiting
            .iter()
            .find(|(_, file)| file.path.as_ref() == Some(&request.path));
        Ok(file.map_or_else(
            || PathStatus {
                reason: None,
                ..waits(&request.path, Reason::NotScanned, &[])
            },
            |(_, file)| (*file).clone(),
        ))
    }

    fn issues(&self, query: &Query) -> Answer<Issues> {
        let state = self.state();
        let all = state.issues.iter().map(|(id, issue)| (*id, issue.clone()));
        Ok(issues(all.collect(), query))
    }

    fn run_action(
        &self,
        issue: IssueId,
        action: Action,
        request: &RunAction,
        confirming: &Confirming,
    ) -> Answer<Done> {
        let now = self.clock.wall();
        let mut state = self.state();
        let State {
            issues, folders, ..
        } = &mut *state;
        let found = issues.get_mut(&issue.0).ok_or(ErrorCode::NotFound)?;
        if !found.actions.contains(&action) {
            return Err(ErrorCode::NotOffered.into());
        }
        let folder = found.r#ref;
        match action {
            Action::Retry => {
                found.count += 1;
                found.last_seen = now;
            }
            Action::Confirm | Action::Undo => {
                // Only what waits by name can be chosen by name.
                let is_chosen = |file: &PathStatus| {
                    let chosen = request.paths.as_ref().zip(file.path.as_ref());
                    file.issue == Some(issue) && chosen.is_some_and(|(all, it)| all.contains(it))
                };
                let made = folder.and_then(|number| folders.get_mut(&number));
                let files = if request.paths.is_none() {
                    found.count
                } else {
                    let waiting = made.iter().flat_map(|made| &made.waiting);
                    waiting.filter(|file| is_chosen(file)).count() as u64
                };
                if files == 0 {
                    return Err(ErrorCode::BadRequest.into());
                }
                let (kind, message) = if action == Action::Confirm {
                    (
                        ConsequenceKind::ChangesSent,
                        "The files are deleted on your other devices too.",
                    )
                } else {
                    (ConsequenceKind::ChangesUndone, "The files come back here.")
                };
                let consequence = Consequence {
                    kind,
                    message: message.to_owned(),
                    r#ref: folder,
                    setting: None,
                    files: Some(files),
                };
                confirming.require(vec![consequence], found.count)?;
                if let Some(made) = made {
                    made.waiting.retain(|file| !is_chosen(file));
                }
                found.count = found.count.saturating_sub(files);
                if found.count == 0 {
                    issues.remove(&issue.0);
                }
            }
            Action::Keep => {
                let versions = found.versions.as_deref().unwrap_or_default();
                let chosen = request.versions.as_deref().unwrap_or_default();
                let known = |number: &u64| versions.iter().any(|v| v.number == *number);
                if chosen.is_empty() || !chosen.iter().all(known) {
                    return Err(ErrorCode::BadRequest.into());
                }
                issues.remove(&issue.0);
            }
            Action::KeepAll | Action::Dismiss | Action::Other => {
                issues.remove(&issue.0);
            }
        }
        drop(state);
        self.changes.mark(Changed::Issues, None);
        if folder.is_some() {
            self.changes.mark(Changed::Folder, folder);
            self.changes.mark(Changed::Waiting, folder);
        }
        Ok(Done {})
    }

    fn run_checks(&self) -> Answer<Done> {
        self.changes.mark(Changed::Issues, None);
        Ok(Done {})
    }
}

fn last_seen(via: Option<Connection>, now: u64) -> u64 {
    if via.is_some() {
        now
    } else {
        now - 3 * 24 * 60 * 60 * 1000
    }
}
