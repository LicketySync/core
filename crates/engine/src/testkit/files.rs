// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The files of one node of a [`Net`](super::Net): a disk that does what it
//! is asked at once, and fails only as a test says ([`Upset`]). A write a test
//! makes on the engine is a person's, whose files hold it already: they take up
//! each base the engine made of its own at once ([`Files::follow`]), unless a
//! person edits them ([`Files::edit`]). Each folder has a marker, whose tag it
//! tells the engine at the start and changes when asked, by hand or not
//! ([`Files::marks`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use licketysync_keys::{FolderId, RecordHash};
use licketysync_protocol::record::Kind;

use crate::disk::{
    Action, Delay, Displaced, Found, MAX_READ, New, Old, Outcome, Refusal, Request, STAMP_LEN,
    Seen, Stamp, Tag, Ticket, Walk,
};
use crate::engine::Engine;
use crate::runtime::Storage;

/// A file's bytes, or a directory (`None`).
pub(crate) type Content = Option<Vec<u8>>;

/// What goes otherwise with one request.
#[derive(Clone, Debug)]
pub(crate) enum Upset {
    /// A person makes this edit just before it ([`Files::edit`]).
    Edit(String, Option<Content>),
    /// It is answered this; it is carried out all the same if `made`.
    Says { made: bool, outcome: Outcome },
    /// It is carried out, and the process ends before the answer.
    Dies,
}

#[derive(Clone, Debug)]
struct File {
    content: Content,
    version: u64,
    /// The record whose content it holds.
    record: Option<RecordHash>,
    /// A file in its place keeps them.
    mode: Option<u32>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Files {
    /// What was asked and not yet answered.
    pub(crate) asked: VecDeque<(Ticket, Request)>,
    /// The test answers, not this.
    pub(crate) by_hand: bool,
    /// Only a person and the engine's requests change the files.
    pub(crate) edited: bool,
    /// What goes otherwise with the next request of this name.
    pub(crate) upset: Option<(&'static str, Upset)>,
    /// The answer to every removal of a directory, which is not carried out.
    pub(crate) refuse_removals: Option<Outcome>,
    /// It says nothing of a folder at the start.
    pub(crate) quiet: bool,
    /// The marker's tag of each folder; zeros if there is none here.
    pub(crate) tags: BTreeMap<FolderId, Tag>,
    /// The changes of a tag asked for and not yet answered.
    pub(crate) marks: VecDeque<(Ticket, Request)>,
    /// The test answers those.
    pub(crate) marks_by_hand: bool,
    /// The names of the requests answered, but for a change of a tag.
    pub(crate) log: Vec<&'static str>,
    /// The files archived, and where each was.
    pub(crate) archive: Vec<(String, Vec<u8>)>,
    held: BTreeMap<(FolderId, String), File>,
    /// Paths where a person put a link.
    links: BTreeSet<(FolderId, String)>,
    /// What is not there cannot be seen, as after a crash that left files
    /// nobody can tell the paths of.
    pub(crate) unsure: bool,
    pub(crate) temps: BTreeMap<(FolderId, RecordHash), Vec<u8>>,
    /// The last walk.
    walk: Option<Walk<Found>>,
    last: u64,
}

impl Files {
    fn put(&mut self, at: (FolderId, String), content: Content, record: Option<RecordHash>) {
        self.last += 1;
        let version = self.last;
        let mode = self.held.get(&at).and_then(|f| f.mode);
        let file = File {
            content,
            version,
            record,
            mode,
        };
        self.held.insert(at, file);
    }

    /// The bytes at `path`, `Some(None)` for a directory.
    pub(crate) fn content(&self, folder: &FolderId, path: &str) -> Option<&Content> {
        self.held
            .get(&(*folder, path.to_owned()))
            .map(|f| &f.content)
    }

    /// Takes up what the engine wrote of its own (module documentation).
    pub(crate) fn follow(&mut self, engine: &Engine, storage: &dyn Storage) {
        if self.edited {
            return;
        }
        for (folder, f) in &engine.folders {
            // A tree delete of its own leaves no base beneath it.
            self.held.retain(|(of, path), file| {
                let slot = f.index.current(path).is_some() || f.disk.copies.contains_key(path);
                of != folder || file.record.is_none() || slot
            });
            for (path, place, record) in f.index.bases_beneath("") {
                let at = (*folder, crate::sync::disk::file(path, place).to_owned());
                if self.held.get(&at).and_then(|f| f.record) == Some(*record) {
                    continue;
                }
                let base = f.index.base(path, place.clone()).unwrap();
                let content = match base.kind {
                    _ if base.deleted => {
                        self.held.remove(&at);
                        continue;
                    }
                    Kind::Directory => None,
                    Kind::File => match engine.read_file(storage, folder, record) {
                        Ok(bytes) => Some(bytes),
                        // A base kept only as a base has no content to read.
                        Err(_) => continue,
                    },
                };
                match self.held.get_mut(&at).filter(|f| f.content == content) {
                    Some(same) => same.record = Some(*record),
                    None => self.put(at, content, Some(*record)),
                }
            }
        }
    }

    /// A person puts `content` at `path`, with the directories above it, or
    /// (`None`) removes what is at and beneath it.
    pub(crate) fn edit(&mut self, folder: FolderId, path: &str, content: Option<Content>) {
        self.edited = true;
        let at = (folder, path.to_owned());
        self.links.remove(&at);
        if let Some(content) = content {
            self.put(at.clone(), content, None);
            self.above(&at);
        } else {
            let dir = format!("{path}/");
            let gone =
                |(f, p): &(FolderId, String)| *f == folder && (p == path || p.starts_with(&dir));
            self.held.retain(|at, _| !gone(at));
            self.links.retain(|at| !gone(at));
        }
    }

    /// A person puts a link at `path`, in place of what is at and beneath it.
    pub(crate) fn link(&mut self, folder: FolderId, path: &str) {
        self.edit(folder, path, None);
        self.links.insert((folder, path.to_owned()));
    }

    /// The bytes at `path` become `bytes`, and its stamp stays: what a power
    /// cut can leave of a file that was being saved.
    pub(crate) fn tear(&mut self, folder: FolderId, path: &str, bytes: &[u8]) {
        let file = self.held.get_mut(&(folder, path.to_owned())).unwrap();
        file.content = Some(bytes.to_vec());
    }

    /// The permission bits of what is at `path`.
    pub(crate) fn mode(&mut self, folder: FolderId, path: &str) -> &mut Option<u32> {
        &mut self.held.get_mut(&(folder, path.to_owned())).unwrap().mode
    }

    /// Every path there is in `folder`.
    pub(crate) fn paths(&self, folder: &FolderId) -> Vec<String> {
        let all = self.held.keys().filter(|(f, _)| f == folder);
        all.map(|(_, p)| p.clone()).collect()
    }

    /// Makes the directories above `at`.
    fn above(&mut self, at: &(FolderId, String)) {
        for (i, _) in at.1.match_indices('/') {
            let dir = (at.0, at.1[..i].to_owned());
            if !self.held.contains_key(&dir) {
                self.put(dir, None, None);
            }
        }
    }

    /// The bytes at `at` go to the archive.
    fn keep(&mut self, at: &(FolderId, String)) {
        if let Some(Some(bytes)) = self.held.get(at).map(|f| f.content.clone()) {
            self.archive.push((at.1.clone(), bytes));
        }
    }

    pub(crate) fn seen(&self, at: &(FolderId, String)) -> Seen {
        if self.links.contains(at) {
            return Seen::Foreign;
        }
        let mut above = at.1.match_indices('/').map(|(i, _)| &at.1[..i]);
        if above.any(|dir| self.links.contains(&(at.0, dir.to_owned()))) {
            return Seen::Unseen;
        }
        let none = if self.unsure {
            Seen::Unseen
        } else {
            Seen::Absent
        };
        self.held.get(at).map_or(none, |f| {
            Seen::Here(Found {
                kind: match f.content {
                    Some(_) => Kind::File,
                    None => Kind::Directory,
                },
                size: f.content.as_ref().map_or(0, |c| c.len() as u64),
                mtime_ns: 0,
                mode: f.mode,
                stamp: stamp(f.version),
                id: None,
            })
        })
    }

    /// Whether `at` holds what a change expects there; its answer if not.
    fn check(&self, at: &(FolderId, String), old: Old) -> Result<(), Outcome> {
        let seen = self.seen(at);
        let is = match (old, seen) {
            (Old::Absent, Seen::Absent) => true,
            (Old::Is(s), Seen::Here(f)) => f.stamp == s,
            _ => false,
        };
        let above = at.1.match_indices('/').map(|(i, _)| &at.1[..i]);
        let mut above = above.filter_map(|a| self.content(&at.0, a));
        if !is {
            Err(Outcome::Changed(seen))
        } else if above.any(Option::is_some) {
            Err(Outcome::Cannot(Refusal::Occupied))
        } else {
            Ok(())
        }
    }

    fn has_beneath(&self, at: &(FolderId, String)) -> bool {
        let dir = format!("{}/", at.1);
        self.held
            .keys()
            .any(|(f, p)| *f == at.0 && p.starts_with(&dir))
    }

    /// What there is in `dir`, and beneath it if `deep`.
    fn walk_of(&self, folder: FolderId, dir: Option<&str>, deep: bool) -> Walk<Found> {
        let within = dir.map_or(String::new(), |dir| format!("{dir}/"));
        let is_in = |(f, path): &&(FolderId, String)| {
            let rest = path.strip_prefix(&within);
            *f == folder && rest.is_some_and(|rest| deep || !rest.contains('/'))
        };
        let links = self.links.iter().filter(is_in);
        let mut hidden: Vec<String> = links.map(|(_, path)| path.clone()).collect();
        let is_dir = |dir: &str| matches!(self.content(&folder, dir), Some(None));
        hidden.extend(dir.filter(|dir| !is_dir(dir)).map(str::to_owned));
        hidden.extend(self.unsure.then(String::new));
        let found = self.held.keys().filter(is_in);
        let found = found.filter_map(|at| match self.seen(at) {
            Seen::Here(found) => Some((
                at.1.clone(),
                Found {
                    mode: None,
                    ..found
                },
            )),
            _ => None,
        });
        Walk::new(found.collect(), hidden, Vec::new())
    }

    /// The answer to the oldest change of a tag.
    pub(crate) fn mark(&mut self) -> Option<(Ticket, Outcome)> {
        if self.marks_by_hand {
            return None;
        }
        let (ticket, request) = self.marks.pop_front()?;
        Some((ticket, self.carry_out(request).unwrap_or_else(|o| o)))
    }

    /// The answer to the oldest request.
    pub(crate) fn answer(&mut self) -> Option<(Ticket, Outcome)> {
        if self.by_hand || self.asked.is_empty() {
            return None;
        }
        let (ticket, request) = self.asked.pop_front()?;
        self.log.push(request.action.name());
        let upset = self
            .upset
            .take_if(|(name, _)| *name == request.action.name());
        let says = match upset {
            Some((
                _,
                Upset::Says {
                    made: false,
                    outcome,
                },
            )) => return Some((ticket, outcome)),
            Some((_, Upset::Says { outcome, .. })) => Some(outcome),
            Some((_, Upset::Edit(path, content))) => {
                self.edit(request.folder, &path, content);
                None
            }
            Some((_, Upset::Dies)) => {
                self.by_hand = true;
                None
            }
            None => None,
        };
        let refused = self.refuse_removals.clone();
        let refused = refused.filter(|_| matches!(request.action, Action::Remove { .. }));
        if let Some(outcome) = refused {
            return Some((ticket, outcome));
        }
        let outcome = self.carry_out(request).unwrap_or_else(|o| o);
        (!self.by_hand).then(|| (ticket, says.unwrap_or(outcome)))
    }

    fn carry_out(&mut self, request: Request) -> Result<Outcome, Outcome> {
        let folder = request.folder;
        Ok(match request.action {
            Action::Look { path } => Outcome::Seen(self.seen(&(folder, path))),
            Action::Read {
                path,
                stamp,
                offset,
                len,
            } => {
                let at = (folder, path);
                self.check(&at, Old::Is(stamp))?;
                let bytes = self.held[&at].content.iter().flatten();
                let len = len.min(MAX_READ) as usize;
                Outcome::Bytes(bytes.skip(offset as usize).take(len).copied().collect())
            }
            Action::Fill {
                temp,
                offset,
                bytes,
            } => {
                let to = self.temps.entry((folder, temp)).or_default();
                let from = offset as usize;
                to.resize(to.len().max(from + bytes.len()), 0);
                to[from..from + bytes.len()].copy_from_slice(&bytes);
                Outcome::Done(None)
            }
            Action::Drop { temp } => {
                self.temps.remove(&(folder, temp));
                Outcome::Done(None)
            }
            Action::Place {
                path,
                old,
                new,
                displaced,
            } => {
                let at = (folder, path);
                self.check(&at, old)?;
                if displaced == Displaced::Archive {
                    self.keep(&at);
                }
                let over_dir = matches!(self.held.get(&at), Some(f) if f.content.is_none());
                match new {
                    New::Directory { .. } if over_dir => {}
                    New::Directory { mode } => {
                        self.put(at.clone(), None, None);
                        *self.mode(folder, &at.1) = mode;
                    }
                    New::File { .. } if self.has_beneath(&at) => {
                        return Err(Outcome::Cannot(Refusal::Occupied));
                    }
                    New::File {
                        temp, size, mode, ..
                    } => {
                        let bytes = self.temps.remove(&(folder, temp));
                        let whole = bytes.filter(|b| b.len() as u64 == size);
                        let bytes = whole.ok_or(Outcome::Cannot(Refusal::Incomplete))?;
                        self.put(at.clone(), Some(bytes), Some(temp));
                        if mode.is_some() {
                            *self.mode(folder, &at.1) = mode;
                        }
                    }
                }
                self.above(&at);
                Outcome::Done(Some(stamp(self.held[&at].version)))
            }
            Action::Archive { path, old } => {
                let at = (folder, path);
                self.check(&at, Old::Is(old))?;
                self.keep(&at);
                self.held.remove(&at);
                Outcome::Done(None)
            }
            Action::Remove { path, old } => {
                let at = (folder, path);
                self.check(&at, Old::Is(old))?;
                if self.has_beneath(&at) {
                    return Err(Outcome::Cannot(Refusal::Occupied));
                }
                self.held.remove(&at);
                Outcome::Done(None)
            }
            Action::Mark { old, new } => {
                let tag = self.tags.entry(folder).or_default();
                if ![old, new].contains(tag) {
                    return Err(Outcome::Later(Delay::Gone));
                }
                *tag = new;
                Outcome::Done(None)
            }
            Action::List {
                dir,
                deep,
                after,
                max,
            } => {
                if after.is_none() {
                    self.walk = Some(self.walk_of(folder, dir.as_deref(), deep));
                }
                let walk = self.walk.as_ref();
                let walk = walk.ok_or(Outcome::Cannot(Refusal::NoWalk))?;
                Outcome::Listed(walk.page(after.as_deref(), max, |_, found| *found))
            }
        })
    }
}

fn stamp(version: u64) -> Stamp {
    let mut out = [0; STAMP_LEN];
    out[..8].copy_from_slice(&version.to_be_bytes());
    Stamp(out)
}
