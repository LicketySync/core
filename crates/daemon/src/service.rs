// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the local API asks of the service behind it: [`Backend`], one method
//! for each resource of `spec/local-api.md` §7 and §5, and the rules every
//! backend shares: confirming, revisions and pages of lists (§4).
//!
//! The server checks who asks and that the request is well formed before a
//! method is called. Methods may block: each call has a thread of its own.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::folders::{
    AddFolder, AddedFolder, ChangeFolder, Confirm, Consequence, Directories, Folder, FolderDetail,
    FolderRef, InspectedKey, KeyInput, ListDirectories, ShowKey, ShownKey,
};
use licketysync_api::issues::{Action, Issue, IssueId, RunAction};
use licketysync_api::limits::PAGE_ENTRIES;
use licketysync_api::peers::{AskPath, FolderPeer, PathStatus, Peer, WaitingFiles};
use licketysync_api::route::Listener;
use licketysync_api::service::{Done, ServiceInfo, SetPassphrase, UnlockKeyStore};
use licketysync_api::settings::{ChangeSettings, SettingId, Settings};
use licketysync_api::{Page, Secret};
use licketysync_engine::config::MAX_FOLDERS;
use zeroize::Zeroizing;

/// An answer, or the error in its place.
pub type Answer<T> = Result<T, ApiError>;

/// What stands behind the local API.
#[expect(
    clippy::missing_errors_doc,
    reason = "each answers the codes section 4.1 of the specification lists"
)]
pub trait Backend: Send + Sync + 'static {
    /// `GET /service`.
    fn service(&self) -> Answer<ServiceInfo>;
    /// `POST /key-store/unlock`.
    fn unlock_keys(&self, request: &UnlockKeyStore) -> Answer<Done>;
    /// `POST /key-store/passphrase`.
    fn change_passphrase(&self, request: &SetPassphrase) -> Answer<Done>;

    /// `GET /settings`.
    fn settings(&self) -> Answer<Settings>;
    /// `PATCH /settings`.
    fn apply_settings(&self, request: &ChangeSettings) -> Answer<Settings>;
    /// `POST /settings/{setting}/apply-to-folders` †.
    fn apply_to_folders(&self, id: SettingId, confirming: &Confirming) -> Answer<Done>;

    /// `GET /folders`.
    fn folders(&self, after: Option<u64>) -> Answer<Page<Folder>>;
    /// `POST /folders` †.
    fn add_folder(
        &self,
        request: &AddFolder,
        caller: &Caller,
        confirming: &Confirming,
    ) -> Answer<AddedFolder>;
    /// `GET /folders/{ref}`.
    fn folder(&self, folder: FolderRef) -> Answer<FolderDetail>;
    /// `PATCH /folders/{ref}`.
    fn change_folder(&self, folder: FolderRef, request: &ChangeFolder) -> Answer<FolderDetail>;
    /// `POST /folders/{ref}/pause`.
    fn pause(&self, folder: FolderRef) -> Answer<Done>;
    /// `POST /folders/{ref}/resume`.
    fn resume(&self, folder: FolderRef) -> Answer<Done>;
    /// `POST /folders/{ref}/raise`.
    fn raise(&self, folder: FolderRef, request: &KeyInput) -> Answer<Done>;
    /// `POST /folders/{ref}/unlink` †.
    fn unlink(&self, folder: FolderRef, confirming: &Confirming) -> Answer<Done>;
    /// `POST /folders/{ref}/show-key`, the only one that may answer a key.
    /// The server has refused a passphrase from a browser.
    fn show_key(&self, folder: FolderRef, request: &ShowKey, caller: &Caller) -> Answer<ShownKey>;
    /// `POST /keys/inspect`.
    fn inspect_key(&self, request: &KeyInput) -> Answer<InspectedKey>;
    /// `POST /directories`.
    fn directories(&self, request: &ListDirectories, caller: &Caller) -> Answer<Directories>;

    /// `GET /peers`.
    fn peers(&self, after: Option<u64>) -> Answer<Page<Peer>>;
    /// `GET /folders/{ref}/peers`.
    fn folder_peers(&self, folder: FolderRef, after: Option<u64>) -> Answer<Page<FolderPeer>>;
    /// `GET /folders/{ref}/waiting`.
    fn waiting(
        &self,
        folder: FolderRef,
        after: Option<u64>,
        issue: Option<IssueId>,
    ) -> Answer<WaitingFiles>;
    /// `POST /folders/{ref}/path-status`.
    fn path_status(&self, folder: FolderRef, request: &AskPath) -> Answer<PathStatus>;

    /// `GET /issues`.
    fn issues(&self, after: Option<u64>) -> Answer<Page<Issue>>;
    /// `POST /issues/{id}/actions/{action}`, † for `confirm` and `undo`.
    fn run_action(
        &self,
        issue: IssueId,
        action: Action,
        request: &RunAction,
        confirming: &Confirming,
    ) -> Answer<Done>;
    /// `POST /checks`.
    fn run_checks(&self) -> Answer<Done>;
}

/// Who asks.
#[derive(Clone, Debug)]
pub struct Caller {
    listener: Listener,
    gone: Arc<AtomicBool>,
    /// For a browser's: whether its session has ended.
    signed_out: Option<Arc<AtomicBool>>,
}

impl Caller {
    /// A caller on `listener`, whose session, if it has one, has ended once
    /// `signed_out` is true.
    pub(crate) fn new(listener: Listener, signed_out: Option<Arc<AtomicBool>>) -> Self {
        Self {
            listener,
            gone: Arc::default(),
            signed_out,
        }
    }

    /// Nobody waits any more.
    pub(crate) fn leave(&self) {
        self.gone.store(true, Ordering::Release);
    }

    /// Whether the request came from a browser.
    #[must_use]
    pub fn is_browser(&self) -> bool {
        self.listener == Listener::Browser
    }

    /// Whether the connection or the session has ended, so that a prompt to the person must
    /// end too (§5).
    #[must_use]
    pub fn is_gone(&self) -> bool {
        let signed_out = self.signed_out.as_ref();
        self.gone.load(Ordering::Acquire) || signed_out.is_some_and(|it| it.load(Ordering::Acquire))
    }
}

/// A request that can be confirmed (†).
pub(crate) trait Confirmable {
    /// Takes the `confirm` value out, which leaves what is confirmed.
    fn take_confirm(&mut self) -> Option<String>;
}

macro_rules! confirmable {
    ($($request:ty),+) => {$(
        impl Confirmable for $request {
            fn take_confirm(&mut self) -> Option<String> {
                self.confirm.take()
            }
        }
    )+};
}

confirmable!(AddFolder, Confirm, RunAction);

/// How a † request is confirmed (§4, "Confirming"): the server fills in what
/// was asked, the backend what it would do.
///
/// The value is a keyed 64-bit hash, new at each start, of the request and
/// its consequences, so nothing is kept between the two requests. It guards
/// against mistakes only.
#[derive(Clone, Debug)]
pub struct Confirming {
    state: RandomState,
    request: u64,
    given: Option<String>,
}

impl Confirming {
    /// What was asked: the method, the address and the body without its
    /// `confirm`, which is `given`.
    pub(crate) fn new(
        state: &RandomState,
        method: &str,
        address: &str,
        body: &[u8],
        given: Option<String>,
    ) -> Self {
        let mut hasher = state.build_hasher();
        for part in [method.as_bytes(), address.as_bytes(), body] {
            hasher.write_usize(part.len());
            hasher.write(part);
        }
        Self {
            state: state.clone(),
            request: hasher.finish(),
            given,
        }
    }

    /// Lets the request go on when it was confirmed for the same kinds of
    /// consequences in the same folders. `mark` is a number that grows with
    /// what the request acts on, 0 when that cannot grow; the answer is the
    /// mark of when the value was given, and only what was there then may be
    /// acted on.
    ///
    /// # Errors
    /// `confirm-needed`, with `consequences`, when it was not confirmed.
    pub fn require(&self, consequences: Vec<Consequence>, mark: u64) -> Answer<u64> {
        let given = self.given.as_deref().and_then(|given| {
            let mark = u64::from_str_radix(given.split_once('-')?.0, 16).ok()?;
            (self.value(&consequences, mark) == given).then_some(mark)
        });
        given.ok_or_else(|| {
            let value = self.value(&consequences, mark);
            ApiError::confirm_needed(consequences, value)
        })
    }

    fn value(&self, consequences: &[Consequence], mark: u64) -> String {
        let mut kinds: Vec<_> = consequences
            .iter()
            .map(|consequence| {
                let folder = consequence.r#ref.map(FolderRef::get);
                let setting = consequence.setting.map(SettingId::as_str);
                (consequence.kind.as_str(), folder, setting)
            })
            .collect();
        kinds.sort_unstable();
        let hash = self.state.hash_one((self.request, mark, kinds));
        format!("{mark:x}-{hash:016x}")
    }
}

/// Checks the revision an edit was made from (§4, "Editing").
///
/// # Errors
/// `changed-elsewhere` when it is not the current one.
pub fn check_revision(given: u64, current: u64) -> Answer<()> {
    if given == current {
        Ok(())
    } else {
        Err(ErrorCode::ChangedElsewhere.into())
    }
}

/// One page of a list (§4, "Lists"). Each entry comes with a number that
/// stays its own while it exists; the list goes by those, so whatever comes
/// or goes between two pages, an entry that stays comes exactly once.
pub fn page<T>(entries: impl IntoIterator<Item = (u64, T)>, after: Option<u64>) -> Page<T> {
    let mut entries: Vec<_> = entries
        .into_iter()
        .filter(|(number, _)| after.is_none_or(|after| *number > after))
        .collect();
    entries.sort_unstable_by_key(|(number, _)| *number);
    let more = entries.len() > PAGE_ENTRIES;
    entries.truncate(PAGE_ENTRIES);
    Page {
        next: entries.last().filter(|_| more).map(|(number, _)| *number),
        items: entries.into_iter().map(|(_, entry)| entry).collect(),
    }
}

/// Checks that a device with `folders` folders can take another.
///
/// # Errors
/// `too-many`.
pub fn check_room(folders: usize) -> Answer<()> {
    if folders >= MAX_FOLDERS {
        return Err(ApiError::too_many_folders());
    }
    Ok(())
}

/// 32 random bytes as a secret.
pub(crate) fn random_secret(random: &dyn crate::clock::Random) -> Answer<Secret> {
    let mut bytes = Zeroizing::new([0; 32]);
    random
        .fill(bytes.as_mut_slice())
        .map_err(|_| ErrorCode::Internal)?;
    Ok(Secret::from_bytes(&bytes))
}
