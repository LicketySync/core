// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A peer's simulated files: the engine's [`Disk`] in memory, with the person
//! who edits them, faults, crashes at any step and power cuts that lose what
//! was not synced.
//!
//! [`SimDisk::ask`] only queues. Each [`SimDisk::step`] does one step of the
//! oldest request for a folder, as one system call would, so that an edit
//! ([`SimDisk::edit`]), a fault or a crash can fall between any two steps. A
//! placement takes these:
//!
//! 1. the temporary file is checked, and the path against what the engine
//!    expects there;
//! 2. what is at the path is moved aside, whatever it is by now;
//! 3. what was moved is checked: if a person saved the file since step 1, it
//!    goes back, and the answer is `Changed`;
//! 4. the new file gets the name, unless a person's new file has it by now;
//! 5. everything is synced, the old file goes to the archive or away, and the
//!    answer goes out.
//!
//! An archive or a removal takes steps 1, 2, 3 and 5. If the disk fails, turns
//! read-only or is gone from step 3 on, what was moved aside stays there and
//! the answer is `Later`, the change made or not; the next request for the
//! path that can puts it back, or in the archive once the path has the new
//! file.
//!
//! A walk ([`Action::List`]) lists one directory a step, so what a person moves
//! meanwhile can be found twice or not at all.
//!
//! The answer that ends a read, and a look's that finds nothing, a directory or
//! an empty file, come with that synced.
//!
//! **What survives.** A dying process loses only its queue and the step it
//! was at ([`SimDisk::crash`]). A power cut ([`SimDisk::cut_power`]) also
//! takes the disk back to some state between the last sync and now, names
//! being kept in the order they were made, as a journalling file system does,
//! and may empty any file whose bytes were never synced. A person's saves are
//! not synced until something syncs the disk. The next start puts right what
//! it finds half done, once the engine named the folder's tag
//! ([`SimDisk::is_accepted`]): a file moved aside goes back if its path is free,
//! else to the archive, and temporary files go.
//!
//! What the disk has to say unasked is [`SimDisk::news`]: the paths to report
//! after an edit, a start or the end of a refusal, and how a folder
//! stands. [`SimDisk::report`] then looks at one, and says nothing if it is as
//! it was last reported, stamp and all, as a scanner that compares stamps
//! does; so it must forget what it said of a path once an answer said
//! something else, and of all beneath it if that was no directory. When a link
//! goes, every known path beneath it is news.
//!
//! [`conformance`] is the suite any other implementation runs too.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::rc::{Rc, Weak};

use licketysync_engine::disk::{
    Action, Delay, Disk, Displaced, FILE_ID_LEN, FileId, Found, MAX_READ, New, Old, Outcome, Page,
    Refusal, Request, STAMP_LEN, Seen, Stamp, Tag, Ticket, Trouble, Walk,
};
use licketysync_keys::{FolderId, RecordHash};
use licketysync_protocol::record::Kind;

use crate::network::Probability;
use crate::rng::SimRng;

pub mod conformance;

/// The chance that a power cut empties a file whose bytes were not synced.
const TORN: Probability = Probability::from_per_million(500_000);

/// The chance that such a file holds zeros instead, with the stamp it had before
/// it was last written: the disk had the new bytes' place by then, and neither
/// the bytes nor the new stamp.
const OLD_STAMP: Probability = Probability::from_per_million(500_000);

/// The most bytes a file takes here.
const MAX_FILE: usize = 1 << 30;

/// The modes the system gives a new file and a new directory.
const FILE_MODE: u32 = 0o644;
const DIR_MODE: u32 = 0o755;

/// A path of a folder.
pub type At = (FolderId, String);

/// What a person does to a folder's files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit {
    /// Saves `content` at `path`, in place if a file is there, making the
    /// directories above it.
    Write {
        /// The path.
        path: String,
        /// The bytes.
        content: Vec<u8>,
    },
    /// Makes a directory, and those above it.
    Mkdir {
        /// The path.
        path: String,
    },
    /// Deletes what is at `path` and everything beneath it.
    Delete {
        /// The path.
        path: String,
    },
    /// Renames `from`, with everything beneath it, to `to`, replacing what
    /// is there.
    Rename {
        /// The old path.
        from: String,
        /// The new path.
        to: String,
    },
    /// Puts something at `path` that no record can hold, a symlink say.
    Link {
        /// The path.
        path: String,
    },
    /// The system writes everything out.
    Sync,
}

/// How the files fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskFault {
    /// No room: nothing is filled or placed ([`Delay::Full`]).
    Full,
    /// Every request fails ([`Delay::Io`]).
    Io,
    /// Nothing is changed ([`Refusal::ReadOnly`]).
    ReadOnly,
    /// No file can be read, and no path changed ([`Refusal::Denied`]).
    Denied,
    /// The folders are gone, as on a drive taken out ([`Trouble::Gone`]).
    Gone,
}

/// What the disk has to say unasked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum News {
    /// How a folder stands, and the tag in its marker.
    Folder(FolderId, Option<Trouble>, Option<Tag>),
    /// A path to report, with what is there when the disk looks.
    Path(At),
}

/// A file, a directory (`Some` kind) or something foreign (`None`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Node {
    kind: Option<Kind>,
    content: Rc<Vec<u8>>,
    mtime_ns: i64,
    mode: u32,
    /// Which file it is, and its version, a new one for every save: the
    /// stamp.
    id: u64,
    version: u64,
    /// Its bytes are on the disk itself.
    synced: bool,
}

/// `numbers` in order, and zeros.
fn opaque<const N: usize>(numbers: &[u64]) -> [u8; N] {
    let mut out = [0; N];
    let bytes = numbers.iter().flat_map(|n| n.to_be_bytes());
    out.iter_mut().zip(bytes).for_each(|(to, from)| *to = from);
    out
}

impl Node {
    fn stamp(&self) -> Stamp {
        Stamp(opaque::<STAMP_LEN>(&[self.id, self.version]))
    }

    fn seen(&self) -> Seen {
        self.kind.map_or(Seen::Foreign, |kind| {
            Seen::Here(Found {
                kind,
                size: self.content.len() as u64,
                mtime_ns: self.mtime_ns,
                mode: Some(self.mode),
                stamp: self.stamp(),
                id: Some(FileId(opaque::<FILE_ID_LEN>(&[self.id]))),
            })
        })
    }
}

/// Everything on the disk at one moment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Tree {
    files: BTreeMap<At, Node>,
    /// Files moved aside, by the path they were at.
    held: BTreeMap<At, Node>,
    archive: Vec<(At, Node)>,
    temps: BTreeMap<(FolderId, RecordHash), Rc<Vec<u8>>>,
    /// The tag in each folder's marker, if it was ever changed.
    tags: BTreeMap<FolderId, Tag>,
}

/// `path`'s ancestors, the outermost first.
fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').filter_map(|(i, _)| path.get(..i))
}

/// The path a request is about, if any, and whether it changes it.
fn about(request: &Request) -> Option<(At, bool)> {
    let (path, changing) = match &request.action {
        Action::Look { path } | Action::Read { path, .. } => (path, false),
        Action::Place { path, .. } | Action::Archive { path, .. } | Action::Remove { path, .. } => {
            (path, true)
        }
        Action::Fill { .. } | Action::Drop { .. } | Action::List { .. } | Action::Mark { .. } => {
            return None;
        }
    };
    Some(((request.folder, path.clone()), changing))
}

/// At most `len` bytes of `content` from `offset`, and at most [`MAX_READ`].
fn part(content: &[u8], offset: u64, len: u32) -> Vec<u8> {
    let from = usize::try_from(offset).unwrap_or(usize::MAX);
    let len = usize::try_from(len.min(MAX_READ)).unwrap_or(0);
    content.iter().skip(from).take(len).copied().collect()
}

/// Whether `path` lies beneath `dir`.
fn beneath(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir).is_some_and(|r| r.starts_with('/'))
}

impl Tree {
    fn has_beneath(&self, at: &At) -> bool {
        self.files
            .keys()
            .any(|(f, p)| *f == at.0 && beneath(p, &at.1))
    }

    /// Whether something that is no directory is where a directory above
    /// `at` must be.
    fn blocked(&self, at: &At) -> bool {
        ancestors(&at.1).any(|a| {
            self.files
                .get(&(at.0, a.to_owned()))
                .is_some_and(|n| n.kind != Some(Kind::Directory))
        })
    }

    fn seen(&self, at: &At) -> Seen {
        self.files.get(at).map_or(Seen::Absent, Node::seen)
    }

    /// Whether what is at `at` cannot be seen: a directory above it is
    /// something foreign, or its file is moved aside.
    fn unseen(&self, at: &At) -> bool {
        let foreign = |a: &str| {
            self.files
                .get(&(at.0, a.to_owned()))
                .is_some_and(|n| n.kind.is_none())
        };
        !self.files.contains_key(at)
            && (self.held.contains_key(at) || ancestors(&at.1).any(foreign))
    }

    /// Whether `at`, or a directory above it, has the name of something else
    /// in another case.
    fn aliased(&self, at: &At) -> bool {
        ancestors(&at.1).chain([at.1.as_str()]).any(|a| {
            !self.files.contains_key(&(at.0, a.to_owned()))
                && self
                    .files
                    .keys()
                    .any(|(f, p)| *f == at.0 && p.eq_ignore_ascii_case(a))
        })
    }

    /// Puts what was moved aside back; if its path is taken, a file goes to
    /// the archive and an empty directory away.
    fn put_back(&mut self, at: &At) {
        if let Some(node) = self.held.remove(at) {
            if self.files.contains_key(at) || self.blocked(at) {
                self.keep(at.clone(), node);
            } else {
                self.files.insert(at.clone(), node);
            }
        }
    }

    /// Archives a file, its bytes synced; an empty directory is worth no copy.
    fn keep(&mut self, at: At, mut node: Node) {
        node.synced = true;
        if node.kind == Some(Kind::File) {
            self.archive.push((at, node));
        }
    }
}

/// Where the request being carried out stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Check,
    Aside,
    Verify,
    Name,
    Settle(Option<Stamp>),
}

/// A change of a path, whichever action asks for it.
struct Change {
    at: At,
    old: Old,
    new: Option<New>,
    displaced: Displaced,
}

/// A walk that goes on.
#[derive(Clone, Debug, Default)]
struct Walking {
    /// Directories still to be listed; the root is the empty path.
    ahead: Vec<String>,
    /// What a look says of each path found.
    found: BTreeMap<String, Found>,
    hidden: Vec<String>,
}

/// One folder's requests, the oldest first, and where that one stands.
#[derive(Clone, Debug, Default)]
struct Queue {
    requests: VecDeque<(Ticket, Request)>,
    stage: Option<Stage>,
    /// The walk that the oldest request asked for.
    walking: Option<Walking>,
}

/// A peer's files (module documentation).
#[derive(Clone, Debug, Default)]
pub struct SimDisk {
    live: Tree,
    /// What the last sync wrote out.
    durable: Tree,
    /// The state after each change since, the last one `live`.
    unsynced: Vec<Tree>,
    /// What each folder was asked and has not answered.
    queues: BTreeMap<FolderId, Queue>,
    /// The finished walks whose pages are asked for.
    walks: BTreeMap<FolderId, Walk<Found>>,
    fault: Option<DiskFault>,
    /// Names that differ only in case are one file's.
    case_blind: bool,
    /// The folders it was given.
    folders: BTreeSet<FolderId>,
    /// The tags each folder's marker may have for the engine to go on with it:
    /// those of the last [`Action::Mark`] since the start that named the one
    /// there.
    accepted: BTreeMap<FolderId, [Tag; 2]>,
    /// Every path touched or asked for since the start, there or gone.
    known: BTreeSet<At>,
    /// Where links were before the last edit.
    linked: BTreeSet<At>,
    /// The paths refused for want of permission.
    refused: BTreeSet<At>,
    news: Vec<News>,
    /// What each path was last reported as, unless the engine was told
    /// something else since.
    told: BTreeMap<At, Seen>,
    /// Where the engine ever put which content, by a hash.
    placed: BTreeSet<(At, u64)>,
    /// How many times the disk wrote everything out.
    syncs: u64,
    /// The files that an event named, until a report shows them or their absence.
    named: BTreeSet<At>,
    next: u64,
    /// The time the files get, set by each call that takes one.
    now_ns: i64,
}

thread_local! {
    /// The contents in use on this thread's disks, by a hash.
    static CONTENTS: RefCell<BTreeMap<u64, Weak<Vec<u8>>>> = const { RefCell::new(BTreeMap::new()) };
}

fn hash_of(content: &Vec<u8>) -> u64 {
    let mut hasher = DefaultHasher::new();
    content.hash(&mut hasher);
    hasher.finish()
}

/// `content`, or the same bytes already in use: a scenario ends with a copy of
/// every file on every peer, which are gigabytes if each is its own.
fn shared(content: Rc<Vec<u8>>) -> Rc<Vec<u8>> {
    CONTENTS.with_borrow_mut(|all| {
        let known = all.entry(hash_of(&content)).or_default();
        if let Some(same) = known.upgrade().filter(|c| *c == content) {
            return same;
        }
        *known = Rc::downgrade(&content);
        content
    })
}

impl Disk for SimDisk {
    fn ask(&mut self, ticket: Ticket, request: Request) {
        self.open(request.folder);
        if let Some((at, _)) = about(&request) {
            self.known.insert(at);
        }
        self.queues
            .entry(request.folder)
            .or_default()
            .requests
            .push_back((ticket, request));
    }
}

impl SimDisk {
    /// An empty disk.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty disk that takes names that differ only in ASCII case for one,
    /// as the usual ones of Windows and macOS do.
    #[must_use]
    pub fn case_blind() -> Self {
        Self {
            case_blind: true,
            ..Self::default()
        }
    }

    /// Gives it `folder`: it says how that stands, now and after each start.
    pub fn open(&mut self, folder: FolderId) {
        if self.folders.insert(folder) {
            self.news.push(self.stands(folder));
        }
    }

    /// Whether the engine knows the tag in `folder`'s marker: until then nothing
    /// in it is changed or told of.
    #[must_use]
    pub fn is_accepted(&self, folder: FolderId) -> bool {
        let accepted = self.accepted.get(&folder);
        accepted.is_some_and(|tags| tags.contains(&self.tag(folder)))
    }

    /// Fails as `fault` says from now on; `None` works again.
    pub fn set_fault(&mut self, fault: Option<DiskFault>) {
        let (before, gone) = (self.trouble(), self.is_gone());
        self.fault = fault;
        if self.trouble() != before {
            self.say_folders();
        }
        if self.is_gone() {
            self.walks.clear();
            for queue in self.queues.values_mut() {
                queue.walking = None;
            }
        }
        if gone && !self.is_gone() {
            for folder in self.folders.clone() {
                self.say_paths(folder);
            }
        }
        if fault != Some(DiskFault::Denied) {
            for at in core::mem::take(&mut self.refused) {
                self.told.remove(&at);
                if self.is_accepted(at.0) {
                    self.news.push(News::Path(at));
                }
            }
        }
    }

    /// Whether the folders are gone: then nothing is reported.
    #[must_use]
    pub fn is_gone(&self) -> bool {
        self.fault == Some(DiskFault::Gone)
    }

    fn trouble(&self) -> Option<Trouble> {
        match self.fault? {
            DiskFault::Gone => Some(Trouble::Gone),
            DiskFault::ReadOnly => Some(Trouble::ReadOnly),
            DiskFault::Full | DiskFault::Io | DiskFault::Denied => None,
        }
    }

    /// Takes what the disk has to say unasked since the last call.
    pub fn news(&mut self) -> Vec<News> {
        core::mem::take(&mut self.news)
    }

    /// Says how each folder stands.
    fn say_folders(&mut self) {
        let folders = self.folders.iter();
        let stand: Vec<News> = folders.map(|f| self.stands(*f)).collect();
        self.news.extend(stand);
    }

    /// How `folder` stands.
    fn stands(&self, folder: FolderId) -> News {
        let tag = (!self.is_gone()).then(|| self.tag(folder));
        News::Folder(folder, self.trouble(), tag)
    }

    /// The tag in `folder`'s marker.
    #[must_use]
    pub fn tag(&self, folder: FolderId) -> Tag {
        self.live.tags.get(&folder).copied().unwrap_or_default()
    }

    /// Something past this disk gives `folder`'s marker the tag `tag`, as
    /// a backup put back does: the folder was gone, and is back with that.
    pub fn replace_tag(&mut self, folder: FolderId, tag: Tag) {
        self.live.tags.insert(folder, tag);
        self.changed();
        if self.is_gone() {
            return;
        }
        self.folders.insert(folder);
        self.walks.remove(&folder);
        if let Some(queue) = self.queues.get_mut(&folder) {
            queue.walking = None;
        }
        // What was seen before is said no more.
        self.news
            .retain(|news| !matches!(news, News::Path(at) if at.0 == folder));
        let gone = News::Folder(folder, Some(Trouble::Gone), None);
        self.news.extend([gone, self.stands(folder)]);
        self.say_paths(folder);
    }

    /// Reports every path of `folder`, there or gone since the start, if the
    /// engine knows its tag.
    fn say_paths(&mut self, folder: FolderId) {
        let files = self.live.files.keys().filter(|at| at.0 == folder);
        self.known.extend(files.cloned());
        self.told.retain(|at, _| at.0 != folder);
        if self.is_accepted(folder) {
            let paths = self.known.iter().filter(|at| at.0 == folder);
            self.news.extend(paths.cloned().map(News::Path));
        }
    }

    /// Looks at a path of the [news](SimDisk::news): what to report, if it is
    /// not what was reported last or an event named that file; and whether one
    /// did.
    pub fn report(&mut self, at: &At) -> Option<(Seen, bool)> {
        let seen = self.look(at);
        // Until the file is seen, or is told absent, the event's report is due.
        let named = !matches!(seen, Seen::Foreign | Seen::Unseen)
            && self.named.remove(at)
            && matches!(seen, Seen::Here(f) if f.kind == Kind::File);
        let news = self.told.insert(at.clone(), seen) != Some(seen);
        (news || named).then_some((seen, named))
    }

    /// An event names the file at `at`, whether or not it changed.
    pub fn event(&mut self, at: At) {
        self.named.insert(at.clone());
        self.say(at);
    }

    /// The engine's request about `at` was answered: a report of what was
    /// reported before is news again if the answer said something else.
    fn answered(&mut self, at: &At, changing: bool, outcome: &Outcome) {
        match outcome {
            Outcome::Seen(seen) | Outcome::Changed(seen) => {
                if self.told.get(at) != Some(seen) {
                    self.told.remove(at);
                }
                if !matches!(seen, Seen::Here(f) if f.kind == Kind::Directory) {
                    self.told
                        .retain(|t, _| t.0 != at.0 || !beneath(&t.1, &at.1));
                }
            }
            Outcome::Cannot(Refusal::Denied) => {
                self.refused.insert(at.clone());
            }
            // The change is made, or may be, with the directories above it.
            Outcome::Done(_) | Outcome::Later(_) if changing => {
                for path in ancestors(&at.1).chain([at.1.as_str()]) {
                    self.told.remove(&(at.0, path.to_owned()));
                }
            }
            _ => {}
        }
    }

    /// The links and other things that are neither file nor directory.
    fn foreign(&self) -> Vec<At> {
        let files = self.live.files.iter();
        files
            .filter(|(_, n)| n.kind.is_none())
            .map(|(at, _)| at.clone())
            .collect()
    }

    /// `at` changed: it is reported, or will be with all others once the engine
    /// knows the folder's tag.
    fn say(&mut self, at: At) {
        self.open(at.0);
        self.known.insert(at.clone());
        if self.is_accepted(at.0) {
            self.news.push(News::Path(at));
        }
    }

    /// The folders with a request that waits or is being carried out.
    pub fn busy(&self) -> impl Iterator<Item = FolderId> {
        self.queues
            .iter()
            .filter(|(_, q)| !q.requests.is_empty())
            .map(|(f, _)| *f)
    }

    /// The files in `folder` that a placement under way has moved aside: each
    /// is put back unless it was what the engine meant to replace.
    pub fn aside(&self, folder: FolderId) -> impl Iterator<Item = (&str, &[u8])> {
        let held = self.live.held.iter().filter(move |(at, _)| at.0 == folder);
        held.map(|(at, node)| (at.1.as_str(), node.content.as_slice()))
    }

    /// Whether the engine ever put a file with these bytes at `at`.
    #[must_use]
    pub fn placed(&self, at: &At, content: &Vec<u8>) -> bool {
        self.placed.contains(&(at.clone(), hash_of(content)))
    }

    /// How many times everything was written out: a power cut takes back only
    /// what came after the last.
    #[must_use]
    pub const fn syncs(&self) -> u64 {
        self.syncs
    }

    /// The path in `folder` that the oldest request, waiting or being carried
    /// out, changes, if it does.
    #[must_use]
    pub fn changing(&self, folder: FolderId) -> Option<String> {
        let (_, request) = self.queues.get(&folder)?.requests.front()?;
        let ((_, path), changing) = about(request)?;
        changing.then_some(path)
    }

    /// What is at `at` now, as a report says it.
    #[must_use]
    pub fn look(&self, at: &At) -> Seen {
        if self.live.unseen(at) || self.case_blind && self.live.aliased(at) {
            return Seen::Unseen;
        }
        self.live.seen(at)
    }

    /// The bytes of the file at `at`.
    #[must_use]
    pub fn content(&self, at: &At) -> Option<&[u8]> {
        self.live
            .files
            .get(at)
            .filter(|n| n.kind == Some(Kind::File))
            .map(|n| n.content.as_slice())
    }

    /// Every path that holds something, ascending.
    pub fn paths(&self) -> impl Iterator<Item = &At> {
        self.live.files.keys()
    }

    /// The archive's files, oldest first: where each was and its bytes.
    pub fn archive(&self) -> impl Iterator<Item = (&At, &[u8])> {
        self.live
            .archive
            .iter()
            .map(|(at, n)| (at, n.content.as_slice()))
    }

    fn fresh(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    fn node(&mut self, kind: Option<Kind>, content: Vec<u8>) -> Node {
        let id = self.fresh();
        let mode = if kind == Some(Kind::Directory) {
            DIR_MODE
        } else {
            FILE_MODE
        };
        Node {
            kind,
            content: shared(Rc::new(content)),
            mtime_ns: self.now_ns,
            mode,
            id,
            version: id,
            synced: false,
        }
    }

    /// Notes the state after one change.
    fn changed(&mut self) {
        self.unsynced.push(self.live.clone());
    }

    /// Writes every name out; the bytes of files not synced stay so.
    fn sync_names(&mut self) {
        self.durable = self.live.clone();
        self.unsynced.clear();
        self.syncs += 1;
    }

    /// Makes the directories above `at`; the paths made.
    fn parents(&mut self, at: &At) -> Vec<At> {
        let mut made = Vec::new();
        for dir in ancestors(&at.1) {
            let dir = (at.0, dir.to_owned());
            if !self.live.files.contains_key(&dir) {
                let node = self.node(Some(Kind::Directory), Vec::new());
                self.live.files.insert(dir.clone(), node);
                made.push(dir);
            }
        }
        made
    }

    /// Whether a link ever was at `at`, above it or beneath it.
    #[must_use]
    pub fn was_linked(&self, at: &At) -> bool {
        let near = |link: &At| {
            let (link, path) = (&link.1, &at.1);
            link == path || beneath(link, path) || beneath(path, link)
        };
        let links = self.foreign();
        let mut links = self.linked.iter().chain(&links);
        links.any(|link| link.0 == at.0 && near(link))
    }

    /// Removes what is at and beneath `at`; the paths removed.
    fn clear(&mut self, at: &At) -> Vec<At> {
        let gone: Vec<At> = self
            .paths()
            .filter(|(f, p)| *f == at.0 && (*p == at.1 || beneath(p, &at.1)))
            .cloned()
            .collect();
        for g in &gone {
            self.live.files.remove(g);
        }
        gone
    }

    /// A person's edit at `now_ns`, and the paths it touched, which become
    /// [news](SimDisk::news), as does every known path beneath a link that
    /// went. One that cannot be made (a file is where a
    /// directory must be, nothing is there to rename) does nothing.
    pub fn edit(&mut self, folder: FolderId, edit: Edit, now_ns: i64) -> Vec<At> {
        self.now_ns = now_ns;
        let links = self.foreign();
        self.linked.extend(links.iter().cloned());
        let at = |path: String| (folder, path);
        let touched = match edit {
            Edit::Sync => {
                for node in self.live.files.values_mut() {
                    node.synced = true;
                }
                self.sync_names();
                return Vec::new();
            }
            Edit::Write { path, content } => {
                let at = at(path);
                let old = self.live.files.get(&at).cloned();
                if self.live.blocked(&at)
                    || old.as_ref().is_some_and(|n| n.kind != Some(Kind::File))
                {
                    return Vec::new();
                }
                let mut touched = self.parents(&at);
                let mut node = self.node(Some(Kind::File), content);
                if let Some(old) = old {
                    (node.id, node.mode) = (old.id, old.mode);
                }
                self.live.files.insert(at.clone(), node);
                touched.push(at);
                touched
            }
            Edit::Mkdir { path } | Edit::Link { path } if self.live.blocked(&at(path.clone())) => {
                return Vec::new();
            }
            Edit::Mkdir { path } => {
                let at = at(path);
                let mut touched = self.parents(&at);
                if self.live.files.contains_key(&at) {
                    return touched;
                }
                let node = self.node(Some(Kind::Directory), Vec::new());
                self.live.files.insert(at.clone(), node);
                touched.push(at);
                touched
            }
            Edit::Link { path } => {
                let at = at(path);
                let mut touched = self.parents(&at);
                touched.extend(self.clear(&at));
                let node = self.node(None, Vec::new());
                self.live.files.insert(at.clone(), node);
                touched.push(at);
                touched
            }
            Edit::Delete { path } => self.clear(&at(path)),
            Edit::Rename { from, to } => {
                let (from, to) = (at(from), at(to));
                if from == to
                    || beneath(&to.1, &from.1)
                    || beneath(&from.1, &to.1)
                    || self.live.blocked(&to)
                    || !self.live.files.contains_key(&from)
                {
                    return Vec::new();
                }
                let mut touched = self.parents(&to);
                touched.extend(self.clear(&to));
                let nodes = self.live.files.clone();
                for gone in self.clear(&from) {
                    if let (Some(node), Some(rest)) =
                        (nodes.get(&gone), gone.1.strip_prefix(&from.1))
                    {
                        let new = (folder, format!("{}{rest}", to.1));
                        self.live.files.insert(new.clone(), node.clone());
                        touched.push(new);
                    }
                    touched.push(gone);
                }
                touched
            }
        };
        self.changed();
        for at in &touched {
            self.say(at.clone());
        }
        let now = self.foreign();
        let known = self.is_accepted(folder);
        for link in links.iter().filter(|l| known && !now.contains(l)) {
            let known = self.known.iter();
            let hidden = known.filter(|k| k.0 == link.0 && beneath(&k.1, &link.1));
            self.news.extend(hidden.cloned().map(News::Path));
        }
        touched
    }

    /// The process died, at whatever step it was.
    pub fn crash(&mut self) {
        self.queues.clear();
        self.accepted.clear();
        self.news.clear();
        self.known.clear();
        self.told.clear();
        self.named.clear();
        self.walks.clear();
        self.refused.clear();
    }

    /// `backup`'s files, archive and markers take the place of all that is
    /// here, all of it written out; `copied` one by one, so that each is a new
    /// file to the system. The process ended before.
    pub fn put_back(&mut self, backup: Self, copied: bool) {
        self.crash();
        let known: Vec<At> = self.live.files.keys().cloned().collect();
        self.linked.extend(backup.linked);
        self.placed.extend(backup.placed);
        self.live = backup.live;
        self.next = self.next.max(backup.next);
        let mut next = self.next;
        for node in self.live.files.values_mut() {
            node.synced = true;
            if copied {
                next += 1;
                node.id = next;
                node.version = next;
            }
        }
        self.next = next;
        self.known.extend(known);
        self.sync_names();
    }

    /// The power failed: the process with it, and what was not synced may be
    /// lost (module documentation).
    pub fn cut_power(&mut self, rng: &mut SimRng) {
        self.crash();
        let mut states = core::mem::take(&mut self.unsynced);
        let durable = core::mem::take(&mut self.durable);
        let before = durable.files.clone();
        states.insert(0, durable);
        let keep = usize::try_from(rng.below(states.len() as u64)).unwrap_or(0);
        self.live = states.into_iter().nth(keep).unwrap_or_default();
        let mut next = self.next;
        let Tree {
            files,
            held,
            archive,
            ..
        } = &mut self.live;
        let files = files.iter_mut().map(|(at, n)| (before.get(at), n));
        let held = held.values_mut().map(|n| (None, n));
        let archived = archive.iter_mut().map(|(_, n)| (None, n));
        for (old, node) in files.chain(held).chain(archived) {
            if !node.synced && !node.content.is_empty() && rng.chance(TORN) {
                let len = node.content.len();
                node.content = Rc::default();
                next += 1;
                node.version = next;
                if let Some(old) = old
                    && old.id == node.id
                    && rng.chance(OLD_STAMP)
                {
                    (node.version, node.mtime_ns) = (old.version, old.mtime_ns);
                    node.content = shared(Rc::new(vec![0; len]));
                }
            }
            node.synced = true;
        }
        self.next = next;
        self.durable = self.live.clone();
    }

    /// What a start does first: says how each folder stands.
    pub fn start(&mut self) {
        self.news.clear();
        self.say_folders();
    }

    /// The engine knows the tag in `folder`'s marker, one of `tags`. If it did not
    /// before, what the last instance left half done is put right, and then
    /// there is every path to report.
    fn accept(&mut self, folder: FolderId, tags: [Tag; 2]) {
        let before = self.is_accepted(folder);
        self.accepted.insert(folder, tags);
        if before {
            return;
        }
        let mut held: Vec<At> = Vec::new();
        if self.stuck().is_none() {
            let all = self.live.held.keys().filter(|at| at.0 == folder);
            held.extend(all.cloned());
        }
        for at in &held {
            self.live.put_back(at);
        }
        let temps = self.live.temps.len();
        self.live.temps.retain(|(of, _), _| *of != folder);
        if !held.is_empty() || self.live.temps.len() < temps {
            self.changed();
            self.sync_names();
        }
        self.say_paths(folder);
    }

    /// Does one step of the oldest request for `folder` at `now_ns`; its
    /// answer, once it is done.
    pub fn step(&mut self, folder: FolderId, now_ns: i64) -> Option<(Ticket, Outcome)> {
        self.now_ns = now_ns;
        let queue = self.queues.get(&folder)?;
        let (ticket, request) = queue.requests.front().cloned()?;
        let mut stage = queue.stage;
        let about = about(&request);
        let outcome = match request.action {
            Action::Mark { old, new } => self.mark(folder, [old, new], &mut stage),
            _ if stage.is_none() && !self.is_accepted(folder) => Some(Outcome::Later(Delay::Gone)),
            Action::List {
                dir,
                deep,
                after,
                max,
            } => self.list(folder, (dir, deep), after.as_deref(), max),
            _ => self.advance(request, &mut stage),
        };
        let queue = self.queues.entry(folder).or_default();
        queue.stage = stage;
        let outcome = outcome?;
        queue.requests.pop_front();
        queue.stage = None;
        queue.walking = None;
        if let Some((at, changing)) = about {
            self.answered(&at, changing, &outcome);
        }
        Some((ticket, outcome))
    }

    /// Writes the marker anew, and in a step of its own syncs it.
    fn mark(
        &mut self,
        folder: FolderId,
        tags: [Tag; 2],
        stage: &mut Option<Stage>,
    ) -> Option<Outcome> {
        if let Some(delay) = self.unreadable() {
            return Some(Outcome::Later(delay));
        }
        let found = self.tag(folder);
        let [_, new] = tags;
        if !tags.contains(&found) || stage.is_some() && found != new {
            return Some(Outcome::Later(Delay::Gone));
        }
        self.accept(folder, tags);
        if let Some(fault) = self.write_fault() {
            return Some(fault);
        }
        if stage.is_none() {
            self.live.tags.insert(folder, new);
            self.changed();
            *stage = Some(Stage::Settle(None));
            return None;
        }
        self.sync_names();
        self.accepted.insert(folder, [new; 2]);
        Some(Outcome::Done(None))
    }

    /// The next page of the walk there is; with no `after`, a step of a new
    /// walk, and its first page once it is done.
    fn list(
        &mut self,
        folder: FolderId,
        (dir, deep): (Option<String>, bool),
        after: Option<&str>,
        max: u32,
    ) -> Option<Outcome> {
        if let Some(delay) = self.unreadable() {
            return Some(Outcome::Later(delay));
        }
        if after.is_none() {
            let walking = self.queues.get_mut(&folder)?.walking.take();
            let mut walking = walking.unwrap_or_else(|| self.set_out(folder, dir.clone()));
            if let Some(next) = walking.ahead.pop() {
                self.list_one(folder, &mut walking, (dir, deep), next);
                self.queues.get_mut(&folder)?.walking = Some(walking);
                return None;
            }
            let walk = Walk::new(
                walking.found.into_iter().collect(),
                walking.hidden,
                Vec::new(),
            );
            self.walks.insert(folder, walk);
        }
        Some(self.page(folder, after, max))
    }

    /// Why nothing can be read, if so.
    fn unreadable(&self) -> Option<Delay> {
        match self.fault? {
            DiskFault::Io => Some(Delay::Io),
            DiskFault::Gone => Some(Delay::Gone),
            DiskFault::Full | DiskFault::ReadOnly | DiskFault::Denied => None,
        }
    }

    /// A walk of `dir` that has listed nothing yet. What is moved aside goes
    /// back first, if it can.
    fn set_out(&mut self, folder: FolderId, dir: Option<String>) -> Walking {
        self.walks.remove(&folder);
        let held = |disk: &Self| -> Vec<At> {
            let held = disk.live.held.keys();
            held.filter(|at| at.0 == folder).cloned().collect()
        };
        let back = held(self);
        if self.stuck().is_none() && !back.is_empty() {
            for at in &back {
                self.live.put_back(at);
            }
            self.changed();
            self.sync_names();
        }
        Walking {
            ahead: vec![dir.unwrap_or_default()],
            hidden: held(self).into_iter().map(|at| at.1).collect(),
            ..Walking::default()
        }
    }

    /// Lists the directory `path` for a walk of `dir`.
    fn list_one(
        &self,
        folder: FolderId,
        walking: &mut Walking,
        (dir, deep): (Option<String>, bool),
        path: String,
    ) {
        let mut within = String::new();
        if !path.is_empty() {
            // What a person put there since, or nothing, is not read.
            let here = match self.look(&(folder, path.clone())) {
                Seen::Here(here) if here.kind == Kind::Directory => here,
                // It went since the one above it was listed.
                Seen::Absent if dir.as_ref() != Some(&path) => return,
                _ => {
                    walking.hidden.push(path);
                    return;
                }
            };
            within = format!("{path}/");
            if dir.as_ref() != Some(&path) {
                walking.found.insert(path, here);
            }
        }
        let from = (folder, within.clone());
        let all = self.live.files.range(from..);
        let all = all.take_while(|(at, _)| at.0 == folder && at.1.starts_with(&within));
        for ((_, path), node) in all {
            let is_in = path
                .strip_prefix(&within)
                .is_some_and(|name| !name.contains('/'));
            if !is_in {
                continue;
            }
            match node.seen() {
                Seen::Here(here) if here.kind == Kind::Directory && deep => {
                    walking.ahead.push(path.clone());
                }
                Seen::Here(here) => {
                    walking.found.insert(path.clone(), here);
                }
                _ => walking.hidden.push(path.clone()),
            }
        }
    }

    /// The page after `after` of the walk of `folder`, which ends with its last.
    fn page(&mut self, folder: FolderId, after: Option<&str>, max: u32) -> Outcome {
        let Some(walk) = self.walks.remove(&folder) else {
            return Outcome::Cannot(Refusal::NoWalk);
        };
        let page: Page = walk.page(after, max, |path, found| {
            let at = (folder, path.to_owned());
            self.known.insert(at.clone());
            let listed = Found {
                mode: None,
                ..*found
            };
            // Another mode alone is still to be reported.
            if !matches!(self.told.get(&at), Some(Seen::Here(told)) if told.stamp == found.stamp) {
                self.told.insert(at, Seen::Here(listed));
            }
            listed
        });
        if page.through.is_some() {
            self.walks.insert(folder, walk);
        }
        Outcome::Listed(page)
    }

    fn advance(&mut self, request: Request, at_stage: &mut Option<Stage>) -> Option<Outcome> {
        let folder = request.folder;
        if at_stage.is_none()
            && let Some(later) = self.begin(folder, &request.action)
        {
            return Some(later);
        }
        let change = match self.at_once(folder, request.action) {
            Ok(outcome) => return Some(outcome),
            Err(change) => change,
        };
        let stage = at_stage.unwrap_or(Stage::Check);
        if let (Stage::Verify | Stage::Name | Stage::Settle(_), Some(delay)) = (stage, self.stuck())
        {
            return Some(Outcome::Later(delay));
        }
        match stage {
            Stage::Check => match self.check(&change) {
                Ok(next) => {
                    *at_stage = Some(next);
                    None
                }
                Err(outcome) => Some(outcome),
            },
            Stage::Aside => {
                if self.stuck().is_some() {
                    return self.write_fault();
                }
                let Some(node) = self.live.files.remove(&change.at) else {
                    return Some(Outcome::Changed(Seen::Absent));
                };
                self.live.held.insert(change.at, node);
                self.changed();
                *at_stage = Some(Stage::Verify);
                None
            }
            Stage::Verify => {
                let is = self.live.held.get(&change.at).map(Node::stamp);
                if is.map(Old::Is) != Some(change.old) || self.live.has_beneath(&change.at) {
                    return Some(self.undo(&change.at, None));
                }
                *at_stage = Some(if change.new.is_some() {
                    Stage::Name
                } else {
                    Stage::Settle(None)
                });
                None
            }
            Stage::Name => {
                if let Some(fault) = self.write_fault() {
                    return Some(self.undo(&change.at, Some(fault)));
                }
                match self.name(&change) {
                    Ok(stamp) => {
                        *at_stage = Some(Stage::Settle(Some(stamp)));
                        None
                    }
                    Err(outcome) => Some(outcome),
                }
            }
            Stage::Settle(stamp) => {
                self.sync_names();
                if let Some(old) = self.live.held.remove(&change.at) {
                    if change.displaced == Displaced::Archive {
                        self.live.keep(change.at, old);
                    }
                    self.changed();
                    self.sync_names();
                }
                Some(Outcome::Done(stamp))
            }
        }
    }

    /// The answer to what takes one step, or the change of a path asked for,
    /// which takes several.
    fn at_once(&mut self, folder: FolderId, action: Action) -> Result<Outcome, Box<Change>> {
        Ok(match action {
            Action::Look { path } => {
                let at = (folder, path);
                let seen = self.look(&at);
                if matches!(seen, Seen::Absent | Seen::Here(Found { size: 0, .. })) {
                    self.sync_file(&at);
                }
                Outcome::Seen(seen)
            }
            // `step` answers these.
            Action::List { .. } | Action::Mark { .. } => Outcome::Cannot(Refusal::NoWalk),
            Action::Read {
                path,
                stamp,
                offset,
                len,
            } => self.read(&(folder, path), stamp, offset, len),
            Action::Fill {
                temp,
                offset,
                bytes,
            } => self.fill((folder, temp), offset, &bytes),
            Action::Drop { temp } => {
                self.live.temps.remove(&(folder, temp));
                self.changed();
                Outcome::Done(None)
            }
            Action::Place {
                path,
                old,
                new,
                displaced,
            } => {
                return Err(Box::new(Change {
                    at: (folder, path),
                    old,
                    new: Some(new),
                    displaced,
                }));
            }
            Action::Archive { path, old } => {
                return Err(Box::new(Change {
                    at: (folder, path),
                    old: Old::Is(old),
                    new: None,
                    displaced: Displaced::Archive,
                }));
            }
            Action::Remove { path, old } => {
                return Err(Box::new(Change {
                    at: (folder, path),
                    old: Old::Is(old),
                    new: None,
                    displaced: Displaced::Discard,
                }));
            }
        })
    }

    /// Whether nothing on the disk can be moved now, and what that is called
    /// where the answer must say nothing of the path.
    fn stuck(&self) -> Option<Delay> {
        match self.fault? {
            DiskFault::Io | DiskFault::ReadOnly => Some(Delay::Io),
            DiskFault::Gone => Some(Delay::Gone),
            DiskFault::Full | DiskFault::Denied => None,
        }
    }

    /// Before a request: the answer if it cannot be taken up now. What an
    /// earlier one left moved aside at its path is put right, if it can be.
    fn begin(&mut self, folder: FolderId, action: &Action) -> Option<Outcome> {
        match self.fault {
            Some(DiskFault::Io) => return Some(Outcome::Later(Delay::Io)),
            Some(DiskFault::Gone) => return Some(Outcome::Later(Delay::Gone)),
            _ => {}
        }
        let (Action::Look { path }
        | Action::Read { path, .. }
        | Action::Place { path, .. }
        | Action::Archive { path, .. }
        | Action::Remove { path, .. }) = action
        else {
            return None;
        };
        let at = (folder, path.clone());
        if self.live.held.contains_key(&at) {
            if let Some(delay) = self.stuck() {
                return Some(Outcome::Later(delay));
            }
            self.live.put_back(&at);
            self.changed();
            self.sync_names();
        }
        None
    }

    /// The bytes of the file at `at`, and every name, are on the disk to stay.
    fn sync_file(&mut self, at: &At) {
        if let Some(node) = self.live.files.get_mut(at) {
            node.synced = true;
        }
        self.sync_names();
    }

    /// The answer when nothing may be written now.
    fn write_fault(&self) -> Option<Outcome> {
        match self.fault? {
            DiskFault::Full => Some(Outcome::Later(Delay::Full)),
            DiskFault::Io => Some(Outcome::Later(Delay::Io)),
            DiskFault::Gone => Some(Outcome::Later(Delay::Gone)),
            DiskFault::ReadOnly => Some(Outcome::Cannot(Refusal::ReadOnly)),
            DiskFault::Denied => None,
        }
    }

    /// Puts back what was moved aside and answers `outcome`, or what is at
    /// the path then.
    fn undo(&mut self, at: &At, outcome: Option<Outcome>) -> Outcome {
        self.live.put_back(at);
        self.changed();
        outcome.unwrap_or_else(|| Outcome::Changed(self.look(at)))
    }

    /// Step 1 of a change.
    fn check(&self, change: &Change) -> Result<Stage, Outcome> {
        let removing = change.new.is_none() && self.fault == Some(DiskFault::Full);
        if let Some(fault) = self.write_fault().filter(|_| !removing) {
            return Err(fault);
        }
        if self.fault == Some(DiskFault::Denied) {
            return Err(Outcome::Cannot(Refusal::Denied));
        }
        if let Some(New::File { temp, size, .. }) = change.new
            && self
                .live
                .temps
                .get(&(change.at.0, temp))
                .is_none_or(|t| t.len() as u64 != size)
        {
            return Err(Outcome::Cannot(Refusal::Incomplete));
        }
        let occupied = Err(Outcome::Cannot(Refusal::Occupied));
        let seen = self.look(&change.at);
        let stage = match (change.old, seen) {
            (_, Seen::Foreign | Seen::Unseen) => return occupied,
            (Old::Absent, Seen::Absent) => Stage::Name,
            (Old::Is(old), Seen::Here(f)) if f.stamp == old => {
                let same_dir = matches!(change.new, Some(New::Directory { .. }));
                if f.kind == Kind::Directory && same_dir {
                    Stage::Name
                } else if self.live.has_beneath(&change.at) {
                    return occupied;
                } else {
                    Stage::Aside
                }
            }
            _ => return Err(Outcome::Changed(seen)),
        };
        if self.live.blocked(&change.at) {
            return occupied;
        }
        Ok(stage)
    }

    /// Step 4 of a placement: the stamp of what has the name now.
    fn name(&mut self, change: &Change) -> Result<Stamp, Outcome> {
        let at = &change.at;
        let (kind, mode) = match change.new {
            Some(New::File { mode, .. }) => (Kind::File, mode),
            Some(New::Directory { mode }) => (Kind::Directory, mode),
            None => return Err(self.undo(at, None)),
        };
        if let Some(node) = self.live.files.get_mut(at) {
            let same = kind == Kind::Directory && node.kind == Some(kind);
            if same && Old::Is(node.stamp()) == change.old {
                node.mode = mode.unwrap_or(node.mode);
                let stamp = node.stamp();
                self.changed();
                return Ok(stamp);
            }
            return Err(self.undo(at, None));
        }
        if self.live.blocked(at) {
            return Err(self.undo(at, Some(Outcome::Cannot(Refusal::Occupied))));
        }
        self.parents(at);
        let mut node = self.node(Some(kind), Vec::new());
        let old = self.live.held.get(at).filter(|o| o.kind == Some(kind));
        node.mode = mode.or(old.map(|o| o.mode)).unwrap_or(node.mode);
        if let Some(New::File { temp, mtime_ns, .. }) = change.new {
            let content = self.live.temps.remove(&(at.0, temp));
            node.content = shared(content.unwrap_or_default());
            self.placed.insert((at.clone(), hash_of(&node.content)));
            node.mtime_ns = mtime_ns;
        }
        node.synced = true;
        let stamp = node.stamp();
        self.live.files.insert(at.clone(), node);
        self.changed();
        Ok(stamp)
    }

    fn read(&mut self, at: &At, stamp: Stamp, offset: u64, len: u32) -> Outcome {
        if self.fault == Some(DiskFault::Denied) {
            return Outcome::Cannot(Refusal::Denied);
        }
        match self.live.files.get(at) {
            Some(n) if n.stamp() == stamp && n.kind == Some(Kind::File) => {
                let bytes = part(&n.content, offset, len);
                if offset.saturating_add(bytes.len() as u64) >= n.content.len() as u64 {
                    self.sync_file(at);
                }
                Outcome::Bytes(bytes)
            }
            _ => Outcome::Changed(self.look(at)),
        }
    }

    fn fill(&mut self, temp: (FolderId, RecordHash), offset: u64, bytes: &[u8]) -> Outcome {
        if let Some(fault) = self.write_fault() {
            return fault;
        }
        let from = usize::try_from(offset).unwrap_or(usize::MAX);
        let end = from.saturating_add(bytes.len());
        if end > MAX_FILE {
            return Outcome::Cannot(Refusal::TooLarge);
        }
        // No state to go back to after a power cut: a start clears these files.
        let content = Rc::make_mut(self.live.temps.entry(temp).or_default());
        content.resize(content.len().max(end), 0);
        if let Some(to) = content.get_mut(from..end) {
            to.copy_from_slice(bytes);
        }
        Outcome::Done(None)
    }
}

#[cfg(test)]
#[allow(clippy::panic, reason = "test code")]
mod tests {
    use super::*;
    use licketysync_engine::disk::DiskEvent;

    const F: FolderId = conformance::FOLDER;
    const TEMP: RecordHash = RecordHash([1; 32]);

    /// The simulated disk under the suite, made by this.
    struct Simulated(fn() -> SimDisk);

    impl conformance::Subject for Simulated {
        type Files = SimDisk;

        fn fresh(&mut self) -> SimDisk {
            (self.0)()
        }

        fn news(&mut self, files: &mut SimDisk) -> Vec<DiskEvent> {
            news(files)
        }

        fn deny(&mut self, files: &mut SimDisk, _path: &str, denied: bool) -> bool {
            files.set_fault(denied.then_some(DiskFault::Denied));
            true
        }

        fn alias(&mut self, files: &SimDisk, path: &str) -> Option<String> {
            files.case_blind.then(|| path.to_ascii_uppercase())
        }

        fn event(&mut self, files: &mut SimDisk, path: &str) {
            files.event(at(path));
        }

        fn answer(&mut self, files: &mut SimDisk) -> Option<(Ticket, Outcome)> {
            answer(files)
        }

        fn restart(&mut self, mut files: SimDisk, meanwhile: Vec<Edit>) -> SimDisk {
            files.crash();
            for edit in meanwhile {
                files.edit(F, edit, 5);
            }
            files.start();
            files
        }

        fn replace_tag(&mut self, files: &mut SimDisk, tag: Tag) {
            files.replace_tag(F, tag);
        }

        fn edit(&mut self, files: &mut SimDisk, edit: Edit) {
            files.edit(F, edit, 5);
        }

        fn content(&mut self, files: &SimDisk, path: &str) -> Option<Vec<u8>> {
            content(files, path)
        }

        fn archived(&mut self, files: &SimDisk, path: &str) -> Vec<Vec<u8>> {
            files
                .archive()
                .filter(|(a, _)| a.1 == path)
                .map(|(_, b)| b.to_vec())
                .collect()
        }
    }

    /// A disk whose folder the engine knows.
    fn fresh() -> SimDisk {
        let mut d = SimDisk::new();
        d.open(F);
        names(&mut d, F);
        d.news();
        d
    }

    /// The engine names the tag in `folder`'s marker.
    fn names(d: &mut SimDisk, folder: FolderId) {
        let tag = d.tag(folder);
        d.accept(folder, [tag; 2]);
    }

    /// The next instance starts and names the tag that is there.
    fn restarted(d: &mut SimDisk) {
        d.start();
        names(d, F);
    }

    fn at(path: &str) -> At {
        (F, path.to_owned())
    }

    fn content(files: &SimDisk, path: &str) -> Option<Vec<u8>> {
        files.content(&at(path)).map(<[u8]>::to_vec)
    }

    fn answer(files: &mut SimDisk) -> Option<(Ticket, Outcome)> {
        while files.busy().next().is_some() {
            if let Some(a) = files.step(F, 7) {
                return Some(a);
            }
        }
        None
    }

    fn news(files: &mut SimDisk) -> Vec<DiskEvent> {
        let news = files.news();
        news.into_iter()
            .filter_map(|n| match n {
                News::Folder(folder, trouble, tag) => Some(DiskEvent::Folder {
                    folder,
                    trouble,
                    tag,
                }),
                News::Path(at) => files.report(&at).map(|(seen, named)| DiskEvent::Report {
                    seen,
                    named,
                    folder: at.0,
                    path: at.1,
                }),
            })
            .collect()
    }

    fn write(path: &str, content: &[u8]) -> Edit {
        Edit::Write {
            path: path.to_owned(),
            content: content.to_vec(),
        }
    }

    fn stamp(files: &SimDisk, path: &str) -> Option<Stamp> {
        match files.look(&at(path)) {
            Seen::Here(f) => Some(f.stamp),
            _ => None,
        }
    }

    fn ask(files: &mut SimDisk, action: Action) {
        files.ask(Ticket(1), Request { folder: F, action });
    }

    /// `old` synced at `a`, a temporary file holding `new`, and its placement
    /// over `old` asked for.
    fn placing() -> SimDisk {
        placing_over(write("a", b"old"), None)
    }

    /// What `old` makes of `a`, synced, and the placement over it asked for:
    /// of `new`, or of a temporary file holding `new`.
    fn placing_over(old: Edit, new: Option<New>) -> SimDisk {
        let mut d = fresh();
        d.edit(F, old, 1);
        d.edit(F, Edit::Sync, 1);
        ask(
            &mut d,
            Action::Fill {
                temp: TEMP,
                offset: 0,
                bytes: b"new".to_vec(),
            },
        );
        assert_eq!(answer(&mut d), Some((Ticket(1), Outcome::Done(None))));
        let old = stamp(&d, "a").map_or(Old::Absent, Old::Is);
        ask(
            &mut d,
            Action::Place {
                path: "a".into(),
                old,
                new: new.unwrap_or(New::File {
                    temp: TEMP,
                    size: 3,
                    mtime_ns: 9,
                    mode: None,
                }),
                displaced: Displaced::Archive,
            },
        );
        d
    }

    /// How many steps [`placing`]'s placement takes.
    const STEPS: usize = 5;

    /// Every content on the disk or in the archive.
    fn kept(d: &SimDisk) -> Vec<Vec<u8>> {
        let mut all: Vec<Vec<u8>> = d
            .paths()
            .filter_map(|a| d.content(a))
            .chain(d.archive().map(|(_, b)| b))
            .map(<[u8]>::to_vec)
            .collect();
        all.sort_unstable();
        all
    }

    #[test]
    fn the_simulated_disk_keeps_the_contract() {
        for make in [SimDisk::new, SimDisk::case_blind] {
            assert_eq!(conformance::run(&mut Simulated(make)), Ok(()));
        }
    }

    /// What an edit during a placement leads to: the file then at `a`, the one
    /// at `b`, the archive, and whether the placement is made.
    type Then = (
        Option<&'static str>,
        Option<&'static str>,
        &'static [&'static str],
        bool,
    );

    #[test]
    fn an_edit_between_any_two_steps_of_a_placement_is_never_lost() {
        let rename = Edit::Rename {
            from: "a".into(),
            to: "b".into(),
        };
        let mkdir = Edit::Mkdir { path: "a".into() };
        let mine = write("a", b"mine");
        let (new, old) = (Some("new"), Some("old"));
        let saved = Some("mine");
        let placed: Then = (new, None, &["old"], true);
        let cases: [(Edit, [Then; STEPS]); 3] = [
            // The save stays at its path, and a placement already there is
            // what it replaced.
            (
                mine,
                [
                    (saved, None, &[], false),
                    (saved, None, &[], false),
                    (saved, None, &["old"], false),
                    (saved, None, &["old"], false),
                    (saved, None, &["old"], true),
                ],
            ),
            // With the file moved aside there is nothing to rename.
            (
                rename,
                [
                    (None, old, &[], false),
                    (None, old, &[], false),
                    placed,
                    placed,
                    (None, new, &["old"], true),
                ],
            ),
            // With a file there no directory can be made.
            (
                mkdir,
                [
                    placed,
                    placed,
                    (None, None, &["old"], false),
                    (None, None, &["old"], false),
                    placed,
                ],
            ),
        ];
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        for (edit, then) in cases {
            for (before, (a, b, archive, made)) in then.into_iter().enumerate() {
                let what = format!("{edit:?} after {before} steps");
                let mut d = placing();
                for _ in 0..before {
                    assert_eq!(d.step(F, 7), None);
                }
                d.edit(F, edit.clone(), 8);
                let there = d.look(&at("a"));
                let outcome = answer(&mut d);
                let got = |path| d.content(&at(path)).map(text);
                assert_eq!(got("a").as_deref(), a, "{what}");
                assert_eq!(got("b").as_deref(), b, "{what}");
                let kept: Vec<String> = d.archive().map(|(_, b)| text(b)).collect();
                assert_eq!(kept, archive, "{what}");
                match outcome {
                    Some((_, Outcome::Done(Some(stamp)))) => {
                        assert!(made, "{what}");
                        let same = Some(stamp) == self::stamp(&d, "a");
                        assert_eq!(same, a == new, "{what}: the stamp of what was placed");
                    }
                    Some((_, Outcome::Changed(seen))) => {
                        assert!(!made, "{what}");
                        assert_eq!(seen, d.look(&at("a")), "{what}");
                        assert!(there == Seen::Unseen || seen == there, "{what}");
                    }
                    other => panic!("{what}: {other:?}"),
                }
                assert!(d.live.held.is_empty(), "{what}");
            }
        }
    }

    #[test]
    fn a_crash_while_a_file_and_a_directory_change_places_leaves_one_of_them() {
        let dir = New::Directory { mode: None };
        let mkdir = Edit::Mkdir { path: "a".into() };
        for (old, new) in [(write("a", b"old"), Some(dir)), (mkdir, None)] {
            let to_dir = new.is_some();
            let mut ends = std::collections::BTreeSet::new();
            for before in 0..=STEPS {
                for seed in 0..20 {
                    let mut d = placing_over(old.clone(), new);
                    for _ in 0..before {
                        d.step(F, 7);
                    }
                    if before == 3 {
                        assert_eq!(d.look(&at("a")), Seen::Unseen, "no deletion");
                    }
                    if seed == 0 {
                        d.crash();
                    } else {
                        d.cut_power(&mut SimRng::from_seed(seed));
                    }
                    restarted(&mut d);
                    let Seen::Here(now) = d.look(&at("a")) else {
                        panic!("nothing at the path after {before} steps");
                    };
                    let made = (now.kind == Kind::Directory) == to_dir;
                    let want: Option<&[u8]> = match (made, to_dir) {
                        (true, false) => Some(b"new"),
                        (false, true) => Some(b"old"),
                        _ => None,
                    };
                    assert_eq!(content(&d, "a").as_deref(), want);
                    assert!(made || before < STEPS, "what was answered is durable");
                    let archived = usize::from(made && to_dir);
                    assert_eq!(d.archive().count(), archived, "{before} {seed}");
                    ends.insert(made);
                }
            }
            assert_eq!(ends.len(), 2, "both happen");
        }
    }

    #[test]
    fn a_folder_with_a_request_half_done_holds_up_no_other() {
        let other = FolderId([0xd2; 32]);
        let mut d = placing();
        assert_eq!(d.step(F, 7), None);
        let look = Action::Look { path: "a".into() };
        let request = Request {
            folder: other,
            action: look,
        };
        names(&mut d, other);
        d.ask(Ticket(2), request);
        assert_eq!(d.busy().count(), 2);
        let absent = Outcome::Seen(Seen::Absent);
        assert_eq!(d.step(other, 7), Some((Ticket(2), absent)));
        assert!(matches!(
            answer(&mut d),
            Some((Ticket(1), Outcome::Done(Some(_))))
        ));
    }

    #[test]
    fn a_folder_that_is_gone_says_so_and_nothing_of_its_paths() {
        let mut d = fresh();
        d.edit(F, write("a", b"one"), 1);
        d.news();
        d.set_fault(Some(DiskFault::Gone));
        let stands = |trouble| {
            let tag = (trouble != Some(Trouble::Gone)).then(Tag::default);
            News::Folder(F, trouble, tag)
        };
        assert_eq!(d.news(), [stands(Some(Trouble::Gone))]);
        ask(&mut d, Action::Look { path: "a".into() });
        let gone = Outcome::Later(Delay::Gone);
        assert_eq!(answer(&mut d), Some((Ticket(1), gone)));
        d.set_fault(None);
        assert_eq!(d.news(), [stands(None), News::Path(at("a"))]);
        d.set_fault(Some(DiskFault::Gone));
        d.crash();
        d.start();
        assert_eq!(d.news(), [stands(Some(Trouble::Gone))]);
        d.set_fault(None);
        assert_eq!(d.news(), [stands(None)]);
        names(&mut d, F);
        assert_eq!(d.news(), [News::Path(at("a"))]);
        d.set_fault(Some(DiskFault::ReadOnly));
        assert_eq!(d.news(), [stands(Some(Trouble::ReadOnly))]);
    }

    /// What the engine must be ready for: it learns by the answer alone that the
    /// new tag is there to stay.
    #[test]
    fn a_tag_not_yet_answered_for_can_be_there_or_not() {
        let new = Tag([0xa7; 16]);
        let marking = |steps| {
            let mut d = fresh();
            let old = Tag::default();
            ask(&mut d, Action::Mark { old, new });
            let answers = (0..steps).filter_map(|_| d.step(F, 7)).count();
            (d, answers)
        };
        assert_eq!((marking(1).1, marking(2).1), (0, 1));
        for (steps, want) in [
            (0, vec![Tag::default()]),
            (1, vec![Tag::default(), new]),
            (2, vec![new]),
        ] {
            let mut found = Vec::new();
            for seed in 0..32 {
                let mut d = marking(steps).0;
                d.cut_power(&mut SimRng::from_seed(seed));
                if !found.contains(&d.tag(F)) {
                    found.push(d.tag(F));
                }
            }
            assert_eq!(found.len(), want.len(), "{steps}");
            assert!(want.iter().all(|tag| found.contains(tag)), "{steps}");
        }
        // Another's, put there between the two steps, stays.
        for other in [Tag([9; 16]), Tag::default()] {
            let mut d = marking(1).0;
            d.replace_tag(F, other);
            let gone = Outcome::Later(Delay::Gone);
            assert_eq!(answer(&mut d), Some((Ticket(1), gone)));
            assert_eq!(d.tag(F), other);
        }
        // While the folder is gone, nothing is said of it.
        let mut d = marking(2).0;
        d.set_fault(Some(DiskFault::Gone));
        d.news();
        d.replace_tag(F, Tag::default());
        assert_eq!(d.news(), []);
        d.set_fault(None);
        let back = News::Folder(F, None, Some(Tag::default()));
        assert_eq!(d.news().first(), Some(&back));
        // One of a process that died stays.
        let mut d = marking(1).0;
        d.crash();
        assert_eq!(d.tag(F), new);
        for (fault, want) in [
            (DiskFault::Full, Outcome::Later(Delay::Full)),
            (DiskFault::ReadOnly, Outcome::Cannot(Refusal::ReadOnly)),
            (DiskFault::Gone, Outcome::Later(Delay::Gone)),
        ] {
            let mut d = marking(0).0;
            d.set_fault(Some(fault));
            assert_eq!(answer(&mut d), Some((Ticket(1), want)));
            assert_eq!(d.tag(F), Tag::default());
        }
    }

    #[test]
    fn a_save_between_any_two_steps_of_an_archive_or_a_removal_is_never_lost() {
        for discard in [false, true] {
            for before in 0..4 {
                let mut d = fresh();
                d.edit(F, write("a", b"old"), 1);
                let old = stamp(&d, "a").unwrap_or(Stamp([0; STAMP_LEN]));
                let path = "a".to_owned();
                ask(
                    &mut d,
                    if discard {
                        Action::Remove { path, old }
                    } else {
                        Action::Archive { path, old }
                    },
                );
                for _ in 0..before {
                    assert_eq!(d.step(F, 7), None);
                }
                d.edit(F, write("a", b"mine"), 8);
                let outcome = answer(&mut d);
                assert_eq!(content(&d, "a"), Some(b"mine".to_vec()), "{before}");
                let done = outcome == Some((Ticket(1), Outcome::Done(None)));
                assert_eq!(done, before >= 2, "{outcome:?}");
                assert_eq!(d.archive().count(), usize::from(done && !discard));
                assert!(d.live.held.is_empty());
            }
        }
    }

    #[test]
    fn a_crash_or_a_power_cut_at_any_step_leaves_the_old_file_or_the_new() {
        at_any_step(&write("a", b"old"), Some(b"old"), STEPS);
        // Where nothing was, nothing is moved aside and checked.
        at_any_step(&Edit::Sync, None, STEPS - 2);
    }

    /// A placement of `steps` over what `edit` makes of `a`, which holds
    /// `old`, stopped before each of them and after the last.
    fn at_any_step(edit: &Edit, old: Option<&[u8]>, steps: usize) {
        let mut seen = std::collections::BTreeSet::new();
        for before in 0..=steps {
            for seed in 0..40 {
                let mut d = placing_over(edit.clone(), None);
                let mut done = false;
                for _ in 0..before {
                    done = d.step(F, 7).is_some();
                }
                assert_eq!(done, before == steps);
                if seed == 0 {
                    d.crash();
                } else {
                    d.cut_power(&mut SimRng::from_seed(seed));
                }
                restarted(&mut d);
                assert_eq!(d.busy().count(), 0);
                let now = content(&d, "a");
                let new = now == Some(b"new".to_vec());
                assert!(new || now.as_deref() == old, "{before}: {now:?}");
                assert!(new || !done, "what was answered is durable");
                let kept = kept(&d);
                let safe = old.is_none_or(|old| kept.iter().any(|k| k == old));
                assert!(safe, "{before} {seed}");
                assert!(d.live.held.is_empty() && d.live.temps.is_empty());
                seen.insert(new);
            }
        }
        assert_eq!(seen.len(), 2, "both happen");
    }

    #[test]
    fn a_power_cut_loses_only_what_was_not_synced() {
        let mut outcomes = std::collections::BTreeSet::new();
        for seed in 0..60 {
            let mut d = fresh();
            d.edit(F, write("a", b"one"), 1);
            d.edit(F, Edit::Sync, 1);
            d.edit(F, write("a", b"two"), 1);
            d.edit(F, write("b", b"three"), 1);
            d.cut_power(&mut SimRng::from_seed(seed));
            let (a, b) = (content(&d, "a"), content(&d, "b"));
            if b.is_some() {
                assert_ne!(a, Some(b"one".to_vec()), "names are kept in order");
            }
            outcomes.insert((a, b));
            // What survived is on the disk to stay.
            let after = d.clone();
            d.cut_power(&mut SimRng::from_seed(seed + 1));
            assert_eq!(d.live, after.live);
        }
        let old = (Some(b"one".to_vec()), None);
        let torn = (Some(Vec::new()), None);
        let all = (Some(b"two".to_vec()), Some(b"three".to_vec()));
        for want in [old, torn, all] {
            assert!(outcomes.contains(&want), "{want:?} in {outcomes:?}");
        }
    }

    #[test]
    fn a_fault_at_any_step_gives_its_answer_and_loses_nothing() {
        let old = stamp(&placing(), "a").unwrap_or(Stamp([0; STAMP_LEN]));
        let archive = Action::Archive {
            path: "a".into(),
            old,
        };
        for (fault, want, late) in [
            (DiskFault::Full, Outcome::Later(Delay::Full), None),
            (DiskFault::Io, Outcome::Later(Delay::Io), Some(Delay::Io)),
            (
                DiskFault::ReadOnly,
                Outcome::Cannot(Refusal::ReadOnly),
                Some(Delay::Io),
            ),
            (
                DiskFault::Gone,
                Outcome::Later(Delay::Gone),
                Some(Delay::Gone),
            ),
        ] {
            for (placing_it, steps) in [(true, STEPS), (false, 4)] {
                if !placing_it && late.is_none() {
                    // A full disk refuses no removal.
                    continue;
                }
                for before in 0..steps {
                    let what = format!("{fault:?} after {before} steps, {placing_it}");
                    let mut d = placing();
                    if !placing_it {
                        d.crash();
                        restarted(&mut d);
                        ask(&mut d, archive.clone());
                    }
                    for _ in 0..before {
                        assert_eq!(d.step(F, 7), None);
                    }
                    d.set_fault(Some(fault));
                    let outcome = answer(&mut d).map(|(_, o)| o);
                    let want = match (&late, before) {
                        (Some(delay), 2..) => Outcome::Later(*delay),
                        (None, 4..) => {
                            assert!(matches!(outcome, Some(Outcome::Done(_))), "{what}");
                            continue;
                        }
                        _ => want.clone(),
                    };
                    assert_eq!(outcome, Some(want), "{what}");
                    let look = || Action::Look { path: "a".into() };
                    if late.is_some() && before >= 2 {
                        assert_ne!(d.look(&at("a")), Seen::Absent, "{what}");
                        ask(&mut d, look());
                        let still = answer(&mut d).map(|(_, o)| o);
                        assert_eq!(still, late.map(Outcome::Later), "{what}");
                    }
                    d.set_fault(None);
                    ask(&mut d, look());
                    assert!(answer(&mut d).is_some());
                    let made = placing_it && before == 4;
                    let there: &[u8] = if made { b"new" } else { b"old" };
                    assert_eq!(content(&d, "a").as_deref(), Some(there), "{what}");
                    assert_eq!(d.archive().count(), usize::from(made), "{what}");
                    assert!(d.live.held.is_empty(), "{what}");
                }
            }
        }
        let mut d = placing();
        assert!(answer(&mut d).is_some());
        let read = Action::Read {
            path: "a".into(),
            stamp: stamp(&d, "a").unwrap_or(Stamp([0; STAMP_LEN])),
            offset: 0,
            len: 3,
        };
        d.set_fault(Some(DiskFault::Denied));
        ask(&mut d, read.clone());
        let denied = Outcome::Cannot(Refusal::Denied);
        assert_eq!(answer(&mut d), Some((Ticket(1), denied)));
        d.set_fault(None);
        ask(&mut d, read);
        let bytes = Outcome::Bytes(b"new".to_vec());
        assert_eq!(answer(&mut d), Some((Ticket(1), bytes)));
    }

    #[test]
    fn what_was_read_or_looked_at_survives_a_power_cut() {
        // The bug: a save read and sent on before it was synced was lost with
        // the power, and the next start deleted it on every other device.
        for seed in 0..40 {
            let mut d = fresh();
            for path in ["changed", "gone"] {
                d.edit(F, write(path, b"old"), 1);
            }
            d.edit(F, Edit::Sync, 1);
            d.edit(F, write("changed", b"changed"), 2);
            d.edit(F, write("new", b"new"), 2);
            for path in ["changed", "new"] {
                let read = Action::Read {
                    path: path.into(),
                    stamp: stamp(&d, path).unwrap_or(Stamp([0; STAMP_LEN])),
                    offset: 0,
                    len: 100,
                };
                ask(&mut d, read);
                let bytes = Outcome::Bytes(path.as_bytes().to_vec());
                assert_eq!(answer(&mut d), Some((Ticket(1), bytes)));
            }
            d.edit(F, Edit::Mkdir { path: "dir".into() }, 3);
            d.edit(
                F,
                Edit::Delete {
                    path: "gone".into(),
                },
                3,
            );
            for path in ["dir", "gone"] {
                ask(&mut d, Action::Look { path: path.into() });
                assert!(answer(&mut d).is_some());
            }
            let contents = |d: &SimDisk| -> Vec<_> {
                let paths = d.paths().cloned();
                paths
                    .map(|a| (d.content(&a).map(<[u8]>::to_vec), a))
                    .collect()
            };
            let before = contents(&d);
            d.cut_power(&mut SimRng::from_seed(seed));
            assert_eq!(contents(&d), before);
        }
    }

    #[test]
    fn an_unsynced_save_that_was_archived_survives_a_power_cut() {
        for seed in 0..40 {
            let mut d = fresh();
            d.edit(F, write("a", b"mine"), 1);
            let old = stamp(&d, "a").unwrap_or(Stamp([0; STAMP_LEN]));
            let path = "a".to_owned();
            ask(&mut d, Action::Archive { path, old });
            assert_eq!(answer(&mut d), Some((Ticket(1), Outcome::Done(None))));
            d.cut_power(&mut SimRng::from_seed(seed));
            assert_eq!(kept(&d), [b"mine".to_vec()], "{seed}");
        }
    }

    #[test]
    fn an_edit_names_every_path_it_touched() {
        let mut d = fresh();
        let paths = |touched: Vec<At>| {
            let mut p: Vec<String> = touched.into_iter().map(|a| a.1).collect();
            p.sort_unstable();
            p
        };
        assert_eq!(
            paths(d.edit(F, write("x/y/a", b"1"), 1)),
            ["x", "x/y", "x/y/a"]
        );
        assert_eq!(paths(d.edit(F, write("x/b", b"2"), 1)), ["x/b"]);
        let rename = |from: &str, to: &str| Edit::Rename {
            from: from.into(),
            to: to.into(),
        };
        let moved = paths(d.edit(F, rename("x", "z"), 1));
        assert_eq!(
            moved,
            ["x", "x/b", "x/y", "x/y/a", "z", "z/b", "z/y", "z/y/a"]
        );
        assert_eq!(content(&d, "z/y/a"), Some(b"1".to_vec()));
        for nothing in [
            rename("z", "z/in"),
            rename("z/b", "z"),
            rename("gone", "q"),
            write("z/b/c", b""),
            write("z", b""),
            Edit::Mkdir {
                path: "z/b/c".into(),
            },
            Edit::Link {
                path: "z/b/c".into(),
            },
            Edit::Mkdir { path: "z".into() },
            Edit::Sync,
        ] {
            assert_eq!(d.edit(F, nothing.clone(), 1), [], "{nothing:?}");
        }
        assert_eq!(
            paths(d.edit(F, Edit::Link { path: "z/y".into() }, 1)),
            ["z/y", "z/y", "z/y/a"]
        );
        let gone = paths(d.edit(F, Edit::Delete { path: "z".into() }, 1));
        assert_eq!(gone, ["z", "z/b", "z/y"]);
        assert_eq!(d.paths().count(), 0);
    }

    fn list(d: &mut SimDisk, max: u32) {
        ask(
            d,
            Action::List {
                dir: None,
                deep: true,
                after: None,
                max,
            },
        );
    }

    fn listed(outcome: Option<(Ticket, Outcome)>) -> Page {
        match outcome {
            Some((_, Outcome::Listed(page))) => page,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_walk_stays_in_its_folder() {
        let mut d = fresh();
        d.edit(F, write("d/a", b"one"), 1);
        for other in [[0; 32], [0xff; 32]] {
            d.edit(FolderId(other), write("d/b", b"two"), 1);
        }
        list(&mut d, 9);
        let page = listed(answer(&mut d));
        let paths: Vec<_> = page.found.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(paths, ["d", "d/a"]);
    }

    /// Why one walk that misses a path proves nothing.
    #[test]
    fn a_file_moved_while_a_walk_runs_can_be_found_twice_or_not_at_all() {
        let mut times = std::collections::BTreeSet::new();
        for (from, to) in [("d/a", "e/a"), ("e/a", "d/a")] {
            for before in 0..4 {
                let mut d = fresh();
                d.edit(F, write(from, b"one"), 1);
                for dir in ["d", "e"] {
                    d.edit(F, Edit::Mkdir { path: dir.into() }, 1);
                }
                list(&mut d, MAX_READ);
                for _ in 0..before {
                    assert_eq!(d.step(F, 1), None);
                }
                let (from, to) = (from.to_owned(), to.to_owned());
                d.edit(F, Edit::Rename { from, to }, 1);
                let page = listed(answer(&mut d));
                let found = page.found.iter().filter(|(path, _)| path.ends_with("/a"));
                times.insert(found.count());
                assert!(!page.hides("d/a") && !page.hides("e/a"));
            }
        }
        assert_eq!(times.into_iter().collect::<Vec<_>>(), [0, 1, 2]);
    }

    #[test]
    fn a_directory_a_link_takes_while_a_walk_runs_is_hidden_and_one_deleted_is_not() {
        for link in [false, true] {
            let mut d = fresh();
            d.edit(F, write("d/a", b"one"), 1);
            list(&mut d, 9);
            assert_eq!(d.step(F, 1), None);
            let path = "d".to_owned();
            let edit = if link {
                Edit::Link { path }
            } else {
                Edit::Delete { path }
            };
            d.edit(F, edit, 1);
            let page = listed(answer(&mut d));
            assert_eq!(page.found.len(), 0);
            assert_eq!(page.hides("d/a"), link);
        }
    }

    #[test]
    fn a_walk_ends_with_the_folder_or_the_process() {
        for (fault, delay) in [(DiskFault::Io, Delay::Io), (DiskFault::Gone, Delay::Gone)] {
            let mut d = fresh();
            d.edit(F, write("d/a", b"one"), 1);
            list(&mut d, 9);
            assert_eq!(d.step(F, 1), None);
            d.set_fault(Some(fault));
            assert_eq!(answer(&mut d), Some((Ticket(1), Outcome::Later(delay))));
            d.set_fault(None);
            // The next one begins again, and finds what came meanwhile.
            d.edit(F, write("b", b"two"), 1);
            list(&mut d, 9);
            assert_eq!(listed(answer(&mut d)).found.len(), 3);
            d.edit(F, Edit::Delete { path: "b".into() }, 1);
            list(&mut d, 1);
            assert_eq!(listed(answer(&mut d)).through.as_deref(), Some("d"));
            d.set_fault(Some(fault));
            d.set_fault(None);
            let on = Action::List {
                dir: None,
                deep: true,
                after: Some("d".into()),
                max: 1,
            };
            ask(&mut d, on);
            let went_on = matches!(answer(&mut d), Some((_, Outcome::Listed(_))));
            assert_eq!(went_on, fault == DiskFault::Io);
        }
    }

    #[test]
    fn an_event_is_forgotten_at_a_crash() {
        let mut d = fresh();
        d.edit(F, write("a", b"one"), 1);
        d.event(at("a"));
        d.crash();
        assert!(matches!(d.report(&at("a")), Some((Seen::Here(_), false))));
    }

    /// Else the engine would take a file that is moved aside for one deleted.
    #[test]
    fn a_walk_hides_a_file_moved_aside_until_it_is_back() {
        let mut d = placing();
        for _ in 0..2 {
            assert_eq!(d.step(F, 7), None);
        }
        assert!(d.live.held.contains_key(&at("a")), "the test's premise");
        d.set_fault(Some(DiskFault::ReadOnly));
        assert!(matches!(answer(&mut d), Some((_, Outcome::Later(_)))));
        list(&mut d, 9);
        let page = listed(answer(&mut d));
        assert!(page.found.is_empty() && page.hides("a"));
        d.set_fault(None);
        list(&mut d, 9);
        let page = listed(answer(&mut d));
        assert!(page.found.len() == 1 && !page.hides("a"));
    }
}
