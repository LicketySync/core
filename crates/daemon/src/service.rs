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
use licketysync_api::issues::{
    Action, Issue, IssueId, Issues, PutBackState, RunAction, TakenFile, TakenFiles,
};
use licketysync_api::limits::PAGE_ENTRIES;
use licketysync_api::peers::{AskPath, FolderPeer, PathStatus, Peer, Reason, WaitingFiles};
use licketysync_api::route::{Listener, Query};
use licketysync_api::service::{
    Done, ServiceInfo, SetPassphrase, SetSignInStart, SignInStart, UnlockKeyStore,
};
use licketysync_api::settings::{
    ChangeSettings, PutBackSettings, SeenSettings, SettingId, Settings,
};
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
    /// Whether a folder holds the running program, which others may then
    /// change (TM-29).
    fn shares_program(&self) -> bool;
    /// Every now and then: opens the key store if the keyring that has its key
    /// is open by now, without asking the person.
    fn look_at_keyring(&self);
    /// Every now and then: writes down when other devices with a write key
    /// were last seen, for `forget-this-computer`.
    fn note_devices(&self);
    /// `GET /service/sign-in-start`.
    fn sign_in_start(&self) -> Answer<SignInStart>;
    /// `POST /service/sign-in-start`.
    fn set_sign_in_start(&self, request: &SetSignInStart) -> Answer<SignInStart>;
    /// `POST /key-store/unlock`.
    fn unlock_keys(&self, request: &UnlockKeyStore) -> Answer<Done>;
    /// `POST /key-store/passphrase`.
    fn change_passphrase(&self, request: &SetPassphrase) -> Answer<Done>;

    /// `GET /settings`.
    fn settings(&self) -> Answer<Settings>;
    /// `PATCH /settings`.
    fn apply_settings(&self, request: &ChangeSettings) -> Answer<Settings>;
    /// `POST /settings/reload`.
    fn reload_settings(&self) -> Answer<Settings>;
    /// `POST /settings/put-back`.
    fn put_settings_back(&self, request: &PutBackSettings) -> Answer<Settings>;
    /// `POST /settings/seen`.
    fn saw_settings(&self, request: &SeenSettings) -> Answer<Settings>;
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
    /// `GET /folders/{ref}/waiting`; of `query`, `after`, `issue` and `top`.
    fn waiting(&self, folder: FolderRef, query: &Query) -> Answer<WaitingFiles>;
    /// `POST /folders/{ref}/path-status`.
    fn path_status(&self, folder: FolderRef, request: &AskPath) -> Answer<PathStatus>;

    /// `GET /issues`; of `query`, `after` and `top`.
    fn issues(&self, query: &Query) -> Answer<Issues>;
    /// `GET /issues/{id}/taken`; of `query`, `after`, `change` and `top`.
    fn taken(&self, issue: IssueId, query: &Query) -> Answer<TakenFiles>;
    /// `POST /issues/{id}/actions/{action}`, † for `delete-kept`, and for
    /// `put-back` with `anyway` where the archive is off.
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

/// A page of `entries`, or with `top` the first few by `rank`.
fn page_or_top<T, K: Ord>(
    mut entries: Vec<(u64, T)>,
    query: &Query,
    rank: impl Fn(&T) -> K,
) -> Page<T> {
    let Some(top) = query.top else {
        return page(entries, query.after);
    };
    entries.sort_by_cached_key(|(number, entry)| (rank(entry), *number));
    entries.truncate(top);
    Page {
        items: entries.into_iter().map(|(_, entry)| entry).collect(),
        next: None,
    }
}

/// The answer about the issues, numbered as [`page`] needs: with `top`, by
/// their urgency, so that what other devices cause hides nothing that needs
/// the person (TM-22, TM-35).
#[must_use]
pub fn issues(all: Vec<(u64, Issue)>, query: &Query) -> Issues {
    let count = all.len() as u64;
    let dismissed = all
        .iter()
        .filter(|(_, issue)| issue.dismissed == Some(true));
    let dismissed = dismissed.count() as u64;
    let Page { items, next } = page_or_top(all, query, Issue::urgency);
    Issues {
        items,
        next,
        count,
        dismissed: (dismissed != 0).then_some(dismissed),
    }
}

/// The answer about the files that a large change took, numbered as [`page`]
/// needs: with `top`, those that were left alone come first, then those still
/// to be done, those nobody asked for, and those that are back.
#[must_use]
pub fn taken_files(files: Vec<(u64, TakenFile)>, query: &Query) -> TakenFiles {
    let count = files.len() as u64;
    let Page { items, next } = page_or_top(files, query, |file| match file.put_back {
        Some(PutBackState::Waiting) => 1,
        None => 2,
        Some(PutBackState::Back) => 3,
        Some(_) => 0,
    });
    TakenFiles { items, next, count }
}

/// The answer about a folder's waiting files, numbered as [`page`] needs:
/// with `top`, those on their way come first, then those that are stuck, the
/// queue in its order, and those left alone on purpose or not looked at yet.
#[must_use]
pub fn waiting_files(files: Vec<(u64, PathStatus)>, query: &Query) -> WaitingFiles {
    let count = files.len() as u64;
    let Page { items, next } = page_or_top(files, query, |file| {
        let group = match file.reason {
            Some(Reason::Slow) => 0,
            Some(Reason::Queued) => 2,
            Some(Reason::NotScanned | Reason::Held) => 3,
            _ => 1,
        };
        (group, file.place.unwrap_or(u64::MAX))
    });
    WaitingFiles {
        items,
        next,
        count,
        totals: None,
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

#[cfg(test)]
mod tests {
    use licketysync_api::issues::IssueCode;
    use licketysync_api::peers::PeerName;

    use super::*;

    fn file(number: u64, reason: Reason, place: Option<u64>) -> (u64, PathStatus) {
        let status = PathStatus {
            path: Some(number.to_string()),
            reason: Some(reason),
            by: None,
            peers: Vec::new(),
            place,
            rate: None,
            retry_at: None,
            issue: None,
        };
        (number, status)
    }

    fn issue(number: u64, code: IssueCode) -> (u64, Issue) {
        let issue = Issue {
            id: IssueId(number),
            code,
            message: String::new(),
            fix: String::new(),
            page: String::new(),
            count: 1,
            last_seen: 0,
            r#ref: None,
            path: None,
            peer: None::<PeerName>,
            actions: Vec::new(),
            versions: None,
            changes: None,
            dismissed: None,
        };
        (number, issue)
    }

    fn top(top: usize) -> Query {
        Query {
            top: Some(top),
            ..Query::default()
        }
    }

    #[test]
    fn the_first_waiting_files_are_those_that_matter_most() {
        let files = vec![
            file(1, Reason::NotScanned, None),
            file(2, Reason::Queued, Some(9)),
            file(3, Reason::Queued, Some(4)),
            file(4, Reason::NoPeerHasIt, None),
            file(5, Reason::Slow, None),
            file(6, Reason::Held, None),
        ];
        let paths = |answer: &WaitingFiles| -> Vec<String> {
            let paths = answer.items.iter().filter_map(|file| file.path.clone());
            paths.collect()
        };
        let answer = waiting_files(files.clone(), &top(5));
        assert_eq!(paths(&answer), ["5", "4", "3", "2", "1"]);
        assert_eq!((answer.count, answer.next), (6, None));
        assert_eq!(waiting_files(files.clone(), &top(6)).items.len(), 6);
        // Without it, in the order of their numbers, in pages.
        let answer = waiting_files(files, &Query::default());
        assert_eq!(paths(&answer), ["1", "2", "3", "4", "5", "6"]);
    }

    /// Thousands of files never come in one answer, whichever is asked for.
    #[test]
    fn a_long_list_is_cut_and_says_how_long_it_is() {
        let many = |n: u64| (1..=n).map(|n| file(n, Reason::Queued, Some(n)));
        let answer = waiting_files(many(5_000).collect(), &top(20));
        assert_eq!((answer.items.len(), answer.count), (20, 5_000));
        let answer = waiting_files(many(5_000).collect(), &Query::default());
        assert_eq!((answer.items.len(), answer.count), (PAGE_ENTRIES, 5_000));
        assert_eq!(answer.next, Some(PAGE_ENTRIES as u64));
    }

    #[test]
    fn of_a_large_change_what_could_not_be_put_back_comes_first() {
        let taken = |number: u64, put_back| {
            let file = TakenFile {
                path: number.to_string(),
                deleted: true,
                time: 0,
                size: 0,
                kept: true,
                put_back,
            };
            (number, file)
        };
        let files = vec![
            taken(1, Some(PutBackState::Back)),
            taken(2, None),
            taken(3, Some(PutBackState::Waiting)),
            taken(4, Some(PutBackState::Conflict)),
            taken(5, Some(PutBackState::ChangedSince)),
        ];
        let paths = |answer: TakenFiles| -> Vec<String> {
            answer.items.into_iter().map(|file| file.path).collect()
        };
        let answer = taken_files(files.clone(), &top(5));
        assert_eq!((answer.count, answer.next), (5, None));
        assert_eq!(paths(answer), ["4", "5", "3", "2", "1"]);
        let pages = taken_files(files, &Query::default());
        assert_eq!(paths(pages), ["1", "2", "3", "4", "5"]);
    }

    /// Files that went are told of before what others publish, until the person
    /// has seen it: then it hides nothing else.
    #[test]
    fn tm_35_a_large_change_comes_first_until_it_is_dismissed() {
        let all = |dismissed| {
            let mut gone = issue(41, IssueCode::ManyFilesChanged);
            gone.1.dismissed = dismissed;
            let others = (1..=40).map(|n| issue(n, IssueCode::DeviceMisbehaved));
            let conflict = issue(42, IssueCode::Conflict);
            others.chain([gone, conflict]).collect::<Vec<_>>()
        };
        let place = |answer: &Issues| answer.items.iter().position(|i| i.id == IssueId(41));
        let answer = issues(all(None), &top(42));
        assert_eq!((place(&answer), answer.dismissed), (Some(0), None));
        let answer = issues(all(Some(true)), &top(42));
        assert_eq!(place(&answer), Some(40));
        assert_eq!((answer.count, answer.dismissed), (42, Some(1)));
        assert_eq!(answer.open(), 41);
    }

    #[test]
    fn what_other_devices_cause_does_not_hide_a_folder_that_stopped() {
        let mut all: Vec<_> = (1..=20)
            .map(|n| issue(n, IssueCode::ChangeUnreadable))
            .collect();
        all.extend((21..=40).map(|n| issue(n, IssueCode::DeviceMisbehaved)));
        all.push(issue(41, IssueCode::StoredFileDamaged));
        all.push(issue(42, IssueCode::RecordsWrong));
        let answer = issues(all, &top(20));
        let first: Vec<_> = answer
            .items
            .iter()
            .map(|issue| issue.code)
            .take(2)
            .collect();
        assert_eq!(
            first,
            [IssueCode::RecordsWrong, IssueCode::StoredFileDamaged]
        );
    }

    #[test]
    fn a_full_disk_is_not_lost_behind_many_conflicts() {
        let mut all: Vec<_> = (1..=600).map(|n| issue(n, IssueCode::Conflict)).collect();
        all.push(issue(601, IssueCode::DiskFull));
        let ids = |answer: &Issues| -> Vec<u64> { answer.items.iter().map(|i| i.id.0).collect() };
        let answer = issues(all.clone(), &top(3));
        assert_eq!(ids(&answer), [601, 1, 2]);
        assert_eq!((answer.count, answer.next), (601, None));
        let page = issues(all.clone(), &Query::default());
        assert_eq!((page.items.len(), page.next), (PAGE_ENTRIES, Some(500)));
        let rest = Query {
            after: page.next,
            ..Query::default()
        };
        assert_eq!(issues(all, &rest).items.len(), 101);
    }
}
