// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What every [`Disk`] must do, checked the same way on each: the simulated
//! one here, and `licketysync-fs`'s real one.
//!
//! A disk is reached through a [`Subject`], which also plays the person who
//! edits the files. [`run`] makes every check on a fresh disk and returns the
//! first difference from the contract (`licketysync_engine::disk`), named.
//! What it does not check: a crash or an edit between two steps of a change, a
//! folder that is gone, and that one folder waits for no other, which each disk
//! has tests of its own for; that what was read
//! survives a power cut; and the delay of a report.

use std::collections::BTreeMap;

use licketysync_engine::disk::{
    Action, Delay, Disk, DiskEvent, Displaced, Found, MAX_LISTED, MAX_READ, New, Old, Outcome,
    Page, Refusal, Request, Seen, Stamp, TAG_LEN, Tag, Ticket, Trouble,
};
use licketysync_keys::{FolderId, RecordHash};
use licketysync_protocol::record::Kind;

use super::Edit;

/// The folder the checks work in.
pub const FOLDER: FolderId = FolderId([0xd1; 32]);
/// The record the temporary files are for.
const TEMP: RecordHash = RecordHash([0x7e; 32]);
const MTIME: i64 = 1_700_000_000_000_000_000;

/// A disk under test, as the checks reach it.
pub trait Subject {
    /// The disk.
    type Files: Disk;

    /// A new disk whose [`FOLDER`] is empty, which nothing was asked of yet.
    fn fresh(&mut self) -> Self::Files;

    /// Carries out what was asked, and returns the next answer, `None` when
    /// nothing is outstanding.
    fn answer(&mut self, files: &mut Self::Files) -> Option<(Ticket, Outcome)>;

    /// What the disk says unasked, all it has to say by now: how the folder
    /// stands, and reports.
    fn news(&mut self, files: &mut Self::Files) -> Vec<DiskEvent>;

    /// The system tells that the file at `path` changed, by an event that names
    /// it.
    fn event(&mut self, files: &mut Self::Files, path: &str);

    /// The system refuses to let the file at `path` be read or changed, or no longer
    /// does; `false` if this subject cannot arrange it.
    fn deny(&mut self, files: &mut Self::Files, path: &str, denied: bool) -> bool;

    /// Another name by which this disk reaches the file at `path`, in another
    /// case say, if it has one.
    fn alias(&mut self, files: &Self::Files, path: &str) -> Option<String>;

    /// The process ends, whatever it was doing, a person makes the edits
    /// `meanwhile`, and it starts again.
    fn restart(&mut self, files: Self::Files, meanwhile: Vec<Edit>) -> Self::Files;

    /// The folder's marker gets the tag `tag` past the disk under test, as when a
    /// backup is put back.
    fn replace_tag(&mut self, files: &mut Self::Files, tag: Tag);

    /// A person edits the files, past the disk under test. Two saves of one
    /// file are apart by more than the grain of its times.
    fn edit(&mut self, files: &mut Self::Files, edit: Edit);

    /// The bytes of the file at `path`, read past the disk under test.
    fn content(&mut self, files: &Self::Files, path: &str) -> Option<Vec<u8>>;

    /// The bytes of the files the archive keeps for `path`, oldest first.
    fn archived(&mut self, files: &Self::Files, path: &str) -> Vec<Vec<u8>>;
}

/// What a check found: `Err` names the difference.
pub type Verdict = Result<(), String>;

type Check<T> = fn(&mut Bench<'_, T>) -> Verdict;

/// Runs every check, each on a fresh disk.
///
/// # Errors
/// The first check that fails, as `name: what differed`.
pub fn run<T: Subject>(subject: &mut T) -> Verdict {
    let checks: [(&str, Check<T>); 32] = [
        ("look", look),
        ("read", read),
        ("read of an old version", read_old_version),
        ("fill", fill),
        ("place a new file", place_new),
        ("place over a file", place_over),
        ("place over an edit", place_over_edit),
        ("place a directory", place_directory),
        ("occupied", occupied),
        ("archive and remove", archive_and_remove),
        ("order", order),
        ("restart", restart),
        ("beneath a link", beneath_link),
        ("the file's identity", identity),
        ("a long read", long_read),
        ("modes", modes),
        ("aliases", aliases),
        ("reports of edits and after a start", reports),
        ("reports of a second deletion", reports_of_a_second_deletion),
        ("reports of what comes back", reports_of_what_comes_back),
        ("reports of what a link hid", reports_of_what_a_link_hid),
        ("a report after a refusal", report_after_refusal),
        ("list", list),
        ("list of one directory", list_of_one),
        ("list of what a link hides", list_of_hidden),
        ("list without a walk", list_without_a_walk),
        ("reports of what was listed", reports_of_what_was_listed),
        ("a report of an event", report_of_an_event),
        ("nothing before the tag", nothing_before_the_tag),
        ("mark", mark),
        ("a tag from elsewhere", tag_from_elsewhere),
        ("a tag that ends a walk", tag_that_ends_a_walk),
    ];
    for (name, check) in checks {
        let files = subject.fresh();
        let mut bench = Bench {
            subject: &mut *subject,
            files: Some(files),
            last: 0,
        };
        bench
            .names(Tag::default())
            .and_then(|()| check(&mut bench))
            .map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(())
}

/// One disk being checked.
struct Bench<'a, T: Subject> {
    subject: &'a mut T,
    /// `None` only while it restarts.
    files: Option<T::Files>,
    last: u64,
}

fn same<V: PartialEq + core::fmt::Debug>(what: &str, got: &V, want: &V) -> Verdict {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what}: got {got:?}, not {want:?}"))
    }
}

fn write(path: &str, content: &[u8]) -> Edit {
    Edit::Write {
        path: path.to_owned(),
        content: content.to_vec(),
    }
}

fn place(path: &str, old: Old, size: usize) -> Action {
    Action::Place {
        path: path.to_owned(),
        old,
        new: New::File {
            temp: TEMP,
            size: size as u64,
            mtime_ns: MTIME,
            mode: Some(0o600),
        },
        displaced: Displaced::Archive,
    }
}

fn place_dir(path: &str, old: Old) -> Action {
    Action::Place {
        path: path.to_owned(),
        old,
        new: New::Directory { mode: Some(0o700) },
        displaced: Displaced::Archive,
    }
}

impl<T: Subject> Bench<'_, T> {
    fn files(&mut self) -> Result<&mut T::Files, String> {
        self.files.as_mut().ok_or_else(|| "no disk".to_owned())
    }

    fn ask(&mut self, action: Action) -> Result<Ticket, String> {
        self.last += 1;
        let ticket = Ticket(self.last);
        let request = Request {
            folder: FOLDER,
            action,
        };
        self.files()?.ask(ticket, request);
        Ok(ticket)
    }

    fn answer(&mut self) -> Result<Option<(Ticket, Outcome)>, String> {
        let files = self.files.as_mut().ok_or("no disk")?;
        Ok(self.subject.answer(files))
    }

    fn news(&mut self) -> Result<Vec<DiskEvent>, String> {
        let files = self.files.as_mut().ok_or("no disk")?;
        Ok(self.subject.news(files))
    }

    /// What the disk reports by now, by path.
    fn reported(&mut self) -> Result<BTreeMap<String, Seen>, String> {
        Ok(paths(self.news()?))
    }

    /// Asks, and takes the one answer.
    fn get(&mut self, action: Action) -> Result<Outcome, String> {
        let name = action.name();
        let ticket = self.ask(action)?;
        match self.answer()? {
            Some((t, outcome)) if t == ticket => Ok(outcome),
            other => Err(format!("{name}: answered {other:?}")),
        }
    }

    fn seen(&mut self, path: &str) -> Result<Seen, String> {
        let path = path.to_owned();
        match self.get(Action::Look { path })? {
            Outcome::Seen(seen) => Ok(seen),
            other => Err(format!("look: {other:?}")),
        }
    }

    fn found(&mut self, path: &str) -> Result<Found, String> {
        match self.seen(path)? {
            Seen::Here(found) => Ok(found),
            other => Err(format!("{path}: {other:?}, not there")),
        }
    }

    /// Tells the disk that the engine knows the tag in the marker, `tag`: nothing
    /// is told or changed before.
    fn names(&mut self, tag: Tag) -> Verdict {
        let done = self.get(Action::Mark { old: tag, new: tag })?;
        same("a tag named", &done, &Outcome::Done(None))
    }

    /// The process ends, a person makes the edits `meanwhile`, and the next names
    /// the tag that is there.
    fn restart(&mut self, meanwhile: Vec<Edit>) -> Result<Vec<DiskEvent>, String> {
        let files = self.files.take().ok_or("no disk")?;
        self.files = Some(self.subject.restart(files, meanwhile));
        let mut news = self.news()?;
        match stands(&news)[..] {
            [(None, Some(tag))] => self.names(tag)?,
            _ => return Err(format!("after a start: {news:?}")),
        }
        news.extend(self.news()?);
        Ok(news)
    }

    fn replace_tag(&mut self, tag: Tag) -> Verdict {
        let files = self.files.as_mut().ok_or("no disk")?;
        self.subject.replace_tag(files, tag);
        Ok(())
    }

    fn edit(&mut self, edit: Edit) -> Verdict {
        let files = self.files.as_mut().ok_or("no disk")?;
        self.subject.edit(files, edit);
        Ok(())
    }

    /// The file at `path` holds `want`, or there is none.
    fn holds(&mut self, path: &str, want: Option<&[u8]>) -> Verdict {
        let files = self.files.as_ref().ok_or("no disk")?;
        let got = self.subject.content(files, path);
        same(path, &got, &want.map(<[u8]>::to_vec))
    }

    /// The archive keeps `want` for `path`.
    fn archive(&mut self, path: &str, want: &[&[u8]]) -> Verdict {
        let files = self.files.as_ref().ok_or("no disk")?;
        let got = self.subject.archived(files, path);
        let want: Vec<Vec<u8>> = want.iter().map(|w| w.to_vec()).collect();
        same(&format!("the archive of {path}"), &got, &want)
    }

    /// Fills the temporary file with `bytes`.
    fn fill(&mut self, bytes: &[u8]) -> Verdict {
        let action = Action::Fill {
            temp: TEMP,
            offset: 0,
            bytes: bytes.to_vec(),
        };
        same("fill", &self.get(action)?, &Outcome::Done(None))
    }

    /// Asks for a change that must be made; what is there then.
    fn placed(&mut self, path: &str, action: Action) -> Result<Found, String> {
        let outcome = self.get(action)?;
        let now = self.found(path)?;
        same("place", &outcome, &Outcome::Done(Some(now.stamp)))?;
        Ok(now)
    }

    fn list(
        &mut self,
        (dir, deep): (Option<&str>, bool),
        after: Option<String>,
        max: u32,
    ) -> Result<Outcome, String> {
        self.get(Action::List {
            dir: dir.map(str::to_owned),
            deep,
            after,
            max,
        })
    }

    /// Every page of a new walk.
    fn pages(&mut self, area: (Option<&str>, bool), max: u32) -> Result<Vec<Page>, String> {
        let mut pages: Vec<Page> = Vec::new();
        loop {
            let after = pages.last().and_then(|page| page.through.clone());
            let page = match self.list(area, after.clone(), max)? {
                Outcome::Listed(page) => page,
                other => return Err(format!("list: {other:?}")),
            };
            let is_last = page.through.is_none();
            if !is_last && page.through <= after {
                return Err(format!("a page after {after:?} ends at {:?}", page.through));
            }
            pages.push(page);
            if is_last {
                return Ok(pages);
            }
        }
    }

    fn read(&mut self, path: &str, stamp: Stamp, offset: u64, len: u32) -> Result<Outcome, String> {
        self.get(Action::Read {
            path: path.to_owned(),
            stamp,
            offset,
            len,
        })
    }
}

fn look<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    same("nothing", &b.seen("a")?, &Seen::Absent)?;
    b.edit(write("d/a", b"one"))?;
    let first = b.found("d/a")?;
    same("kind and size", &(first.kind, first.size), &(Kind::File, 3))?;
    same("unchanged", &b.found("d/a")?, &first)?;
    let dir = b.found("d")?;
    same(
        "kind and size",
        &(dir.kind, dir.size),
        &(Kind::Directory, 0),
    )?;
    b.edit(write("d/a", b"two"))?;
    if b.found("d/a")?.stamp == first.stamp {
        return Err("a save of the same length left the stamp".to_owned());
    }
    b.edit(write("d/b", b"x"))?;
    same("the directory", &b.found("d")?.stamp, &dir.stamp)?;
    b.edit(Edit::Link { path: "l".into() })?;
    same("a link", &b.seen("l")?, &Seen::Foreign)
}

fn read<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("a", b"0123456789"))?;
    let stamp = b.found("a")?.stamp;
    for (offset, len, want) in [
        (0, 10, &b"0123456789"[..]),
        (0, 4, b"0123"),
        (4, 100, b"456789"),
        (10, 1, b""),
        (u64::MAX, 1, b""),
    ] {
        let got = b.read("a", stamp, offset, len)?;
        same("bytes", &got, &Outcome::Bytes(want.to_vec()))?;
    }
    Ok(())
}

fn read_old_version<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("a", b"one"))?;
    let old = b.found("a")?.stamp;
    b.edit(write("a", b"two"))?;
    let now = b.seen("a")?;
    same("read", &b.read("a", old, 0, 3)?, &Outcome::Changed(now))?;
    b.edit(Edit::Delete { path: "a".into() })?;
    let gone = Outcome::Changed(Seen::Absent);
    same("read", &b.read("a", old, 0, 3)?, &gone)
}

fn fill<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    let part = |offset, bytes: &[u8]| Action::Fill {
        temp: TEMP,
        offset,
        bytes: bytes.to_vec(),
    };
    let incomplete = Outcome::Cannot(Refusal::Incomplete);
    same("no temp", &b.get(place("a", Old::Absent, 0))?, &incomplete)?;
    // In any order, and again.
    for (offset, bytes) in [(2, b"cd"), (0, b"xx"), (0, b"ab")] {
        same("fill", &b.get(part(offset, bytes))?, &Outcome::Done(None))?;
    }
    let short = b.get(place("a", Old::Absent, 5))?;
    same("another size", &short, &incomplete)?;
    b.holds("a", None)?;
    b.placed("a", place("a", Old::Absent, 4))?;
    b.holds("a", Some(b"abcd"))?;
    let again = b.get(place("b", Old::Absent, 4))?;
    same("a temp already placed", &again, &incomplete)?;
    b.fill(b"abcd")?;
    for _ in 0..2 {
        let gone = b.get(Action::Drop { temp: TEMP })?;
        same("drop", &gone, &Outcome::Done(None))?;
    }
    let dropped = b.get(place("b", Old::Absent, 4))?;
    same("a temp dropped", &dropped, &incomplete)
}

fn place_new<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.fill(b"new")?;
    let now = b.placed("x/y/a", place("x/y/a", Old::Absent, 3))?;
    same("size", &(now.kind, now.size), &(Kind::File, 3))?;
    same("mtime", &now.mtime_ns, &MTIME)?;
    b.holds("x/y/a", Some(b"new"))?;
    same("above", &b.found("x/y")?.kind, &Kind::Directory)?;
    let read = b.read("x/y/a", now.stamp, 0, 3)?;
    same("read", &read, &Outcome::Bytes(b"new".to_vec()))
}

fn place_over<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("a", b"old"))?;
    let old = b.found("a")?.stamp;
    b.fill(b"new")?;
    let now = b.placed("a", place("a", Old::Is(old), 3))?;
    b.holds("a", Some(b"new"))?;
    b.archive("a", &[b"old"])?;
    b.fill(b"newer")?;
    let mut discard = place("a", Old::Is(now.stamp), 5);
    if let Action::Place { displaced, .. } = &mut discard {
        *displaced = Displaced::Discard;
    }
    b.placed("a", discard)?;
    b.holds("a", Some(b"newer"))?;
    b.archive("a", &[b"old"])
}

fn place_over_edit<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("a", b"old"))?;
    let old = b.found("a")?.stamp;
    b.edit(write("a", b"mine"))?;
    let mine = b.seen("a")?;
    b.fill(b"new")?;
    for expected in [Old::Is(old), Old::Absent] {
        let got = b.get(place("a", expected, 3))?;
        same("place", &got, &Outcome::Changed(mine))?;
    }
    b.holds("a", Some(b"mine"))?;
    b.edit(Edit::Delete { path: "a".into() })?;
    let got = b.get(place("a", Old::Is(old), 3))?;
    same("place", &got, &Outcome::Changed(Seen::Absent))?;
    b.holds("a", None)?;
    b.archive("a", &[])?;
    // The temporary file is still there for the next try.
    b.placed("a", place("a", Old::Absent, 3))?;
    b.holds("a", Some(b"new"))
}

fn place_directory<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    let dir = b.placed("d", place_dir("d", Old::Absent))?;
    same("kind", &dir.kind, &Kind::Directory)?;
    b.edit(write("d/a", b"in"))?;
    let again = b.placed("d", place_dir("d", Old::Is(dir.stamp)))?;
    same("the directory", &again.stamp, &dir.stamp)?;
    b.holds("d/a", Some(b"in"))?;
    // A file takes an empty directory's place, and a directory a file's.
    let file = b.found("d/a")?.stamp;
    b.placed("d/a", place_dir("d/a", Old::Is(file)))?;
    b.archive("d/a", &[b"in"])?;
    let empty = b.found("d/a")?.stamp;
    b.fill(b"new")?;
    b.placed("d/a", place("d/a", Old::Is(empty), 3))?;
    b.holds("d/a", Some(b"new"))
}

fn occupied<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    let occupied = Outcome::Cannot(Refusal::Occupied);
    b.edit(write("d/a", b"in"))?;
    b.edit(Edit::Link { path: "l".into() })?;
    let dir = b.found("d")?.stamp;
    b.fill(b"new")?;
    let full = b.get(place("d", Old::Is(dir), 3))?;
    same("over a directory in use", &full, &occupied)?;
    let above = b.get(place("d/a/b", Old::Absent, 3))?;
    same("beneath a file", &above, &occupied)?;
    let link = b.get(place("l", Old::Absent, 3))?;
    same("over a link", &link, &occupied)?;
    let through = b.get(place("l/a", Old::Absent, 3))?;
    same("through a link", &through, &occupied)?;
    let remove = Action::Remove {
        path: "d".into(),
        old: dir,
    };
    same("remove", &b.get(remove)?, &occupied)?;
    same("the link", &b.seen("l")?, &Seen::Foreign)?;
    b.holds("d/a", Some(b"in"))
}

fn archive_and_remove<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    let archive = |old| Action::Archive {
        path: "d/a".into(),
        old,
    };
    let remove = |path: &str, old| Action::Remove {
        path: path.to_owned(),
        old,
    };
    b.edit(write("d/a", b"old"))?;
    let old = b.found("d/a")?.stamp;
    b.edit(write("d/a", b"mine"))?;
    let mine = b.found("d/a")?;
    let changed = Outcome::Changed(Seen::Here(mine));
    same("archive", &b.get(archive(old))?, &changed)?;
    same("remove", &b.get(remove("d/a", old))?, &changed)?;
    b.holds("d/a", Some(b"mine"))?;
    same(
        "archive",
        &b.get(archive(mine.stamp))?,
        &Outcome::Done(None),
    )?;
    b.holds("d/a", None)?;
    b.archive("d/a", &[b"mine"])?;
    b.edit(write("d/a", b"last"))?;
    let last = b.found("d/a")?.stamp;
    let gone = b.get(remove("d/a", last))?;
    same("remove", &gone, &Outcome::Done(None))?;
    b.archive("d/a", &[b"mine"])?;
    let dir = b.found("d")?.stamp;
    same("remove", &b.get(remove("d", dir))?, &Outcome::Done(None))?;
    same("the directory", &b.seen("d")?, &Seen::Absent)
}

fn order<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    let a = || Action::Look { path: "a".into() };
    let asked = [
        b.ask(a())?,
        b.ask(place_dir("a", Old::Absent))?,
        b.ask(a())?,
    ];
    let mut kinds = Vec::new();
    for ticket in asked {
        match b.answer()? {
            Some((t, outcome)) if t == ticket => {
                kinds.push(matches!(outcome, Outcome::Seen(Seen::Here(_))));
            }
            other => return Err(format!("{ticket:?} answered {other:?}")),
        }
    }
    same("what each look saw", &kinds, &vec![false, false, true])?;
    same("more answers", &b.answer()?, &None)
}

fn restart<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("a", b"one"))?;
    let stamp = b.found("a")?.stamp;
    b.fill(b"new")?;
    let look = Action::Look { path: "a".into() };
    b.ask(look)?;
    let news = b.restart(Vec::new())?;
    let answered = |event: &DiskEvent| matches!(event, DiskEvent::Answer { .. });
    same(
        "an answer to the last instance",
        &news.iter().any(answered),
        &false,
    )?;
    same("the stamp", &b.found("a")?.stamp, &stamp)?;
    b.holds("a", Some(b"one"))?;
    let gone = b.get(place("b", Old::Absent, 3))?;
    let incomplete = Outcome::Cannot(Refusal::Incomplete);
    same("a temporary file of the last instance", &gone, &incomplete)
}

/// What was beneath a directory that gave way to a link is not known to be
/// gone, and nothing goes through the link.
fn beneath_link<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("d/e/a", b"one"))?;
    let old = b.found("d/e/a")?.stamp;
    b.edit(Edit::Link { path: "d".into() })?;
    same("the link", &b.seen("d")?, &Seen::Foreign)?;
    for path in ["d/e/a", "d/e", "d/never"] {
        same(path, &b.seen(path)?, &Seen::Unseen)?;
    }
    let read = b.read("d/e/a", old, 0, 3)?;
    same("read", &read, &Outcome::Changed(Seen::Unseen))?;
    b.fill(b"new")?;
    let occupied = Outcome::Cannot(Refusal::Occupied);
    let over = b.get(place("d/e/a", Old::Is(old), 3))?;
    same("place", &over, &occupied)?;
    // A file in a directory's way leaves nothing beneath it.
    b.edit(Edit::Delete { path: "d".into() })?;
    same("the link deleted", &b.seen("d/e/a")?, &Seen::Absent)?;
    b.edit(write("d", b"file"))?;
    same("beneath a file", &b.seen("d/e/a")?, &Seen::Absent)
}

/// A renamed file is known by its identity, where there is one.
fn identity<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("a", b"one"))?;
    b.edit(write("b", b"one"))?;
    let (a, other) = (b.found("a")?, b.found("b")?);
    if a.id.is_some() && a.id == other.id {
        return Err("two files have one identity".to_owned());
    }
    b.edit(Edit::Rename {
        from: "a".into(),
        to: "c".into(),
    })?;
    let c = b.found("c")?;
    let known = |f: &Found| (f.id, f.size, f.mtime_ns);
    same("the renamed file", &known(&c), &known(&a))
}

fn long_read<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    let len = MAX_READ as usize;
    b.edit(write("a", &vec![7; len + 10]))?;
    let stamp = b.found("a")?.stamp;
    for (offset, want) in [(0, len), (5, len), (u64::from(MAX_READ), 10)] {
        match b.read("a", stamp, offset, u32::MAX)? {
            Outcome::Bytes(bytes) => same("bytes", &bytes.len(), &want)?,
            other => return Err(format!("read: {other:?}")),
        }
    }
    Ok(())
}

/// A record without a mode never opens a file or a directory to others.
fn modes<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("p/person", b"x"))?;
    let (file, dir) = (b.found("p/person")?.mode, b.found("p")?.mode);
    let no_mode = |mut action| {
        if let Action::Place { new, .. } = &mut action {
            let (New::File { mode, .. } | New::Directory { mode }) = new;
            *mode = None;
        }
        action
    };
    if file.is_none() {
        // The platform has none.
        return Ok(());
    }
    b.fill(b"new")?;
    let a = b.placed("a", no_mode(place("a", Old::Absent, 3)))?;
    same("a new file", &a.mode, &file)?;
    b.fill(b"new")?;
    let a = b.placed("a", place("a", Old::Is(a.stamp), 3))?;
    same("a file's own", &a.mode, &Some(0o600))?;
    b.fill(b"new")?;
    let a = b.placed("a", no_mode(place("a", Old::Is(a.stamp), 3)))?;
    same("the replaced file's", &a.mode, &Some(0o600))?;
    let d = b.placed("d", no_mode(place_dir("d", Old::Absent)))?;
    same("a new directory", &d.mode, &dir)?;
    let d = b.placed("d", place_dir("d", Old::Is(d.stamp)))?;
    same("a directory's own", &d.mode, &Some(0o700))?;
    let d = b.placed("d", no_mode(place_dir("d", Old::Is(d.stamp))))?;
    same("the directory's", &d.mode, &Some(0o700))?;
    let a = b.placed("a", no_mode(place_dir("a", Old::Is(a.stamp))))?;
    same("a directory for a file", &a.mode, &dir)?;
    b.fill(b"new")?;
    let d = b.placed("d", no_mode(place("d", Old::Is(d.stamp), 3)))?;
    same("a file for a directory", &d.mode, &file)
}

/// Another name of a file is no path of its own.
fn aliases<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("d/a", b"one"))?;
    let files = b.files.as_ref().ok_or("no disk")?;
    let Some(alias) = b.subject.alias(files, "d/a") else {
        return Ok(());
    };
    same("an alias", &b.seen(&alias)?, &Seen::Unseen)?;
    // Nor does a walk list a directory by one, which the real name's hides.
    let dir = alias.split('/').next().unwrap_or_default();
    let pages = b.pages((Some(dir), true), 9)?;
    same("found by an alias", &found(&pages), &Vec::new())?;
    same("hidden", &pages.iter().all(|p| p.hides(&alias)), &true)?;
    same(
        "found",
        &found(&b.pages((None, true), 9)?),
        &vec!["d", "d/a"],
    )?;
    b.fill(b"new")?;
    let over = b.get(place(&alias, Old::Absent, 3))?;
    same("place", &over, &Outcome::Cannot(Refusal::Occupied))?;
    b.holds("d/a", Some(b"one"))
}

fn reports<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("a", b"one"))?;
    b.edit(write("d/b", b"two"))?;
    let told = b.reported()?;
    for path in ["a", "d", "d/b"] {
        same(path, &told.get(path).copied(), &Some(b.seen(path)?))?;
    }
    b.edit(Edit::Delete { path: "d".into() })?;
    let told = b.reported()?;
    for path in ["d", "d/b"] {
        same(path, &told.get(path).copied(), &Some(Seen::Absent))?;
    }
    b.edit(write("e", b"three"))?;
    b.reported()?;
    let told = paths(b.restart(vec![Edit::Delete { path: "e".into() }])?);
    let a = b.seen("a")?;
    same("a", &told.get("a").copied(), &Some(a))?;
    // It need not say what went: the engine looks at what it knows of.
    for path in ["d", "d/b", "e"] {
        let told = told.get(path).copied().unwrap_or(Seen::Absent);
        same(path, &told, &Seen::Absent)?;
        same(path, &b.seen(path)?, &Seen::Absent)?;
    }
    Ok(())
}

/// A look that found a directory gone, or a link in its place, made the engine
/// delete or drop what is beneath it: what comes back must be reported, though
/// not a byte or a time changed.
fn reports_of_what_comes_back<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    let rename = |from: &str, to: &str| Edit::Rename {
        from: from.to_owned(),
        to: to.to_owned(),
    };
    for (n, link, looked, want) in [
        (0, false, "", Seen::Absent),
        (1, true, "", Seen::Foreign),
        (2, true, "/x/a", Seen::Unseen),
    ] {
        let (d, away) = (format!("d{n}"), format!("away{n}"));
        let a = format!("{d}/x/a");
        b.edit(write(&a, b"one"))?;
        b.reported()?;
        b.edit(rename(&d, &away))?;
        if link {
            b.edit(Edit::Link { path: d.clone() })?;
        }
        same("moved away", &b.seen(&format!("{d}{looked}"))?, &want)?;
        if link {
            b.edit(Edit::Delete { path: d.clone() })?;
        }
        b.edit(rename(&away, &d))?;
        let told = b.reported()?;
        let mut back = vec![a];
        if looked.is_empty() {
            back.extend([d.clone(), format!("{d}/x")]);
        }
        for path in back {
            same(&path, &told.get(&path).copied(), &Some(b.seen(&path)?))?;
        }
    }
    Ok(())
}

/// The bug: a file reported deleted, made again, seen by a look and deleted
/// again was not reported again, being as it was last reported, and every
/// peer kept it. So with one the engine placed itself.
fn reports_of_a_second_deletion<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    fn deleted<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
        b.edit(Edit::Delete { path: "d".into() })?;
        let told = b.reported()?;
        for path in ["d", "d/a"] {
            same(path, &told.get(path).copied(), &Some(Seen::Absent))?;
        }
        Ok(())
    }
    for placed in [false, true] {
        b.edit(write("d/a", b"one"))?;
        b.reported()?;
        deleted(b)?;
        if placed {
            b.fill(b"new")?;
            b.placed("d/a", place("d/a", Old::Absent, 3))?;
        } else {
            b.edit(write("d/a", b"two"))?;
            b.found("d")?;
            b.found("d/a")?;
        }
        deleted(b)?;
    }
    Ok(())
}

/// The bug: what lay beneath a link and was gone when the link went was never
/// reported, and every peer kept it.
fn reports_of_what_a_link_hid<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    for goes in [
        Edit::Delete { path: "d".into() },
        Edit::Rename {
            from: "d".into(),
            to: "e".into(),
        },
    ] {
        b.edit(write("d/x/a", b"one"))?;
        b.reported()?;
        b.edit(Edit::Link { path: "d".into() })?;
        same("hidden", &b.seen("d/x/a")?, &Seen::Unseen)?;
        b.reported()?;
        b.edit(goes)?;
        let told = b.reported()?;
        for path in ["d", "d/x", "d/x/a"] {
            same(path, &told.get(path).copied(), &Some(Seen::Absent))?;
        }
    }
    // After a start the disk knows of it only because it was asked.
    b.edit(Edit::Link { path: "d".into() })?;
    b.restart(Vec::new())?;
    same("hidden", &b.seen("d/gone")?, &Seen::Unseen)?;
    b.edit(Edit::Delete { path: "d".into() })?;
    let told = b.reported()?;
    same("asked", &told.get("d/gone").copied(), &Some(Seen::Absent))
}

fn report_after_refusal<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("a", b"one"))?;
    let a = b.found("a")?;
    b.reported()?;
    let files = b.files.as_mut().ok_or("no disk")?;
    if !b.subject.deny(files, "a", true) {
        return Ok(());
    }
    let denied = Outcome::Cannot(Refusal::Denied);
    let now = b.found("a")?;
    same("read", &b.read("a", now.stamp, 0, 3)?, &denied)?;
    refused_and_reported(b, a.size)?;
    // A change refused is reported again too.
    let files = b.files.as_mut().ok_or("no disk")?;
    b.subject.deny(files, "a", true);
    let old = b.found("a")?.stamp;
    b.reported()?;
    let archive = Action::Archive {
        path: "a".into(),
        old,
    };
    same("archive", &b.get(archive)?, &denied)?;
    refused_and_reported(b, a.size)
}

/// Nothing is reported of `a`, which was refused, until it no longer is.
fn refused_and_reported<T: Subject>(b: &mut Bench<'_, T>, size: u64) -> Verdict {
    same("reports", &b.reported()?.get("a"), &None)?;
    let files = b.files.as_mut().ok_or("no disk")?;
    b.subject.deny(files, "a", false);
    let told = b.reported()?;
    let now = b.seen("a")?;
    same("the report", &told.get("a").copied(), &Some(now))?;
    same("the file", &b.found("a")?.size, &size)
}

/// What `news` says of the folder as a whole.
fn stands(news: &[DiskEvent]) -> Vec<(Option<Trouble>, Option<Tag>)> {
    let folder = news.iter().filter_map(|event| match event {
        DiskEvent::Folder { trouble, tag, .. } => Some((*trouble, *tag)),
        _ => None,
    });
    folder.collect()
}

/// The tag the disk says after a start.
fn tag_after_a_start<T: Subject>(b: &mut Bench<'_, T>, want: Tag) -> Verdict {
    let said = stands(&b.restart(Vec::new())?);
    // Without the tags, which print no value.
    if said == [(None, Some(want))] {
        Ok(())
    } else {
        Err(format!("after a start: {said:?}, or another tag"))
    }
}

fn mark<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("a", b"one"))?;
    b.reported()?;
    tag_after_a_start(b, Tag::default())?;
    // The second time the change is made already.
    for (old, new) in [(0, 1), (0, 1), (1, 2)] {
        let [old, tag] = [old, new].map(|n| Tag([n; TAG_LEN]));
        let done = b.get(Action::Mark { old, new: tag })?;
        same("mark", &done, &Outcome::Done(None))?;
        // The engine knows it from the answer.
        same("news", &b.news()?, &Vec::new())?;
        b.found("a")?;
        tag_after_a_start(b, tag)?;
    }
    Ok(())
}

/// Until the engine names the tag that is there, it hears of the folder alone, and
/// nothing in it is changed: what the last instance left half done neither.
fn nothing_before_the_tag<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("a", b"one"))?;
    let stamp = b.found("a")?.stamp;
    let files = b.files.take().ok_or("no disk")?;
    b.files = Some(b.subject.restart(files, Vec::new()));
    let zeros = Tag::default();
    let there = |news: Vec<DiskEvent>| {
        let alone = stands(&news) == [(None, Some(zeros))] && news.len() == 1;
        alone
            .then_some(())
            .ok_or_else(|| format!("before the tag is named: {news:?}"))
    };
    there(b.news()?)?;
    refuses_all(b, stamp)?;
    let [one, two] = [1, 2].map(|n| Tag([n; TAG_LEN]));
    let gone = Outcome::Later(Delay::Gone);
    let other = b.get(Action::Mark { old: one, new: two })?;
    same("a mark that names others", &other, &gone)?;
    b.edit(write("b", b"two"))?;
    same("news", &b.news()?, &Vec::new())?;
    refuses_all(b, stamp)?;
    // Either of the two names it.
    b.names(zeros)?;
    let told = b.reported()?;
    for path in ["a", "b"] {
        same(path, &told.get(path).copied(), &Some(b.seen(path)?))?;
    }
    let files = b.files.take().ok_or("no disk")?;
    b.files = Some(b.subject.restart(files, Vec::new()));
    there(b.news()?)?;
    let done = b.get(Action::Mark {
        old: one,
        new: zeros,
    })?;
    same("a mark made before", &done, &Outcome::Done(None))?;
    b.found("a").map(drop)
}

/// Every other request is answered that the folder is gone, and the file `a`, of
/// `stamp`, stays.
fn refuses_all<T: Subject>(b: &mut Bench<'_, T>, stamp: Stamp) -> Verdict {
    let path = || "a".to_owned();
    let bytes = b"new".to_vec();
    let (temp, offset, len) = (TEMP, 0, 1);
    let kept = b.subject.content(b.files.as_ref().ok_or("no disk")?, "a");
    for action in [
        Action::Look { path: path() },
        Action::Read {
            path: path(),
            stamp,
            offset,
            len,
        },
        Action::Fill {
            temp,
            offset,
            bytes,
        },
        Action::Drop { temp },
        place_dir("d", Old::Absent),
        place_dir("a", Old::Is(stamp)),
        Action::Archive {
            path: path(),
            old: stamp,
        },
        Action::Remove {
            path: path(),
            old: stamp,
        },
        Action::List {
            dir: None,
            deep: true,
            after: None,
            max: 1,
        },
    ] {
        let name = action.name();
        same(name, &b.get(action)?, &Outcome::Later(Delay::Gone))?;
    }
    b.holds("a", kept.as_deref())
}

/// The folder is then another than the one the engine knows: it hears of that, and
/// of nothing in it before it names that tag.
fn tag_from_elsewhere<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("a", b"one"))?;
    b.reported()?;
    let [own, other, third] = [1, 2, 3].map(|n| Tag([n; TAG_LEN]));
    let mark = |old, new| Action::Mark { old, new };
    let done = b.get(mark(Tag::default(), own))?;
    same("mark", &done, &Outcome::Done(None))?;
    let stamp = b.found("a")?.stamp;
    b.replace_tag(other)?;
    let news = b.news()?;
    if stands(&news) != [(Some(Trouble::Gone), None), (None, Some(other))] || news.len() != 2 {
        return Err(format!("the news is {news:?}, or has another tag"));
    }
    refuses_all(b, stamp)?;
    // The right one is back: it goes on by itself.
    b.replace_tag(own)?;
    let news = b.news()?;
    if stands(&news).last() != Some(&(None, Some(own))) {
        return Err(format!("back again: {news:?}, or another tag"));
    }
    let a = b.seen("a")?;
    same("a", &paths(news).get("a").copied(), &Some(a))?;
    // Once named, another can be changed as any.
    b.replace_tag(other)?;
    b.news()?;
    let done = b.get(mark(other, third))?;
    same("mark", &done, &Outcome::Done(None))?;
    let a = b.seen("a")?;
    same("a", &b.reported()?.get("a").copied(), &Some(a))?;
    tag_after_a_start(b, third)?;
    // What was asked of the folder that was there before is not done in this one,
    // nor is anything said of a file in it.
    let stamp = b.found("a")?.stamp;
    let late = [
        Action::Look { path: "a".into() },
        Action::Read {
            path: "a".into(),
            stamp,
            offset: 0,
            len: MAX_READ,
        },
        place_dir("a", Old::Is(stamp)),
        Action::Archive {
            path: "a".into(),
            old: stamp,
        },
        Action::Remove {
            path: "a".into(),
            old: stamp,
        },
    ];
    for action in late {
        let name = action.name();
        let ticket = b.ask(action)?;
        b.replace_tag(own)?;
        let gone = Some((ticket, Outcome::Later(Delay::Gone)));
        same(name, &b.answer()?, &gone)?;
        b.holds("a", Some(b"one"))?;
        b.news()?;
        same("mark", &b.get(mark(own, third))?, &Outcome::Done(None))?;
    }
    // Nor is a change of the tag, whether the news of the other comes first or the
    // answer.
    let mut known = third;
    for (news_first, found) in [(true, 4), (false, 5)] {
        let found = Tag([found; TAG_LEN]);
        let ticket = b.ask(mark(known, own))?;
        b.replace_tag(found)?;
        let news = if news_first { b.news()? } else { Vec::new() };
        // A disk may answer among its news.
        let mut answers = news.into_iter().filter_map(|event| match event {
            DiskEvent::Answer { ticket, outcome } => Some((ticket, outcome)),
            _ => None,
        });
        let answer = match answers.next() {
            None => b.answer()?,
            answer => answer,
        };
        let gone = Some((ticket, Outcome::Later(Delay::Gone)));
        same("a late mark", &answer, &gone)?;
        tag_after_a_start(b, found)?;
        known = found;
    }
    Ok(())
}

fn tag_that_ends_a_walk<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("a", b"one"))?;
    b.edit(write("b", b"one"))?;
    b.reported()?;
    let first = b.list((None, true), None, 1)?;
    let Outcome::Listed(Page {
        through: Some(through),
        ..
    }) = first
    else {
        return Err(format!("the first page: {first:?}"));
    };
    let tag = Tag([1; TAG_LEN]);
    b.replace_tag(tag)?;
    b.news()?;
    b.names(tag)?;
    let next = b.list((None, true), Some(through), 1)?;
    same("next page", &next, &Outcome::Cannot(Refusal::NoWalk))
}

/// The paths that `pages` found, in their order.
fn found(pages: &[Page]) -> Vec<&str> {
    let all = pages.iter().flat_map(|page| &page.found);
    all.map(|(path, _)| path.as_str()).collect()
}

/// Every path there is comes once, in the order of the paths' bytes, which is
/// the store's and not that of a walk, and as a look sees it.
fn list<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    same("an empty folder", &b.pages((None, true), 1)?.len(), &1)?;
    for path in ["a/c", "a-b", "a.b", "a0", "a/b/c", "B"] {
        b.edit(write(path, b"one"))?;
    }
    let all = ["B", "a", "a-b", "a.b", "a/b", "a/b/c", "a/c", "a0"];
    for (max, count) in [
        (0, 8),
        (1, 8),
        (3, 3),
        (8, 1),
        (MAX_LISTED, 1),
        (u32::MAX, 1),
    ] {
        let pages = b.pages((None, true), max)?;
        same("the pages", &pages.len(), &count)?;
        same("the paths", &found(&pages), &all.to_vec())?;
        if pages.iter().any(|page| !page.hidden.is_empty()) {
            return Err("something is hidden".to_owned());
        }
        for (path, listed) in pages.iter().flat_map(|page| &page.found) {
            let mode = None;
            let seen = Found {
                mode,
                ..b.found(path)?
            };
            same(path, listed, &seen)?;
        }
    }
    Ok(())
}

fn list_of_one<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    for path in ["a", "d/b", "d/e/c", "d-x", "f/g"] {
        b.edit(write(path, b"one"))?;
    }
    for (dir, deep, want) in [
        (None, false, &["a", "d", "d-x", "f"][..]),
        (Some("d"), true, &["d/b", "d/e", "d/e/c"]),
        (Some("d"), false, &["d/b", "d/e"]),
        (Some("d/e"), true, &["d/e/c"]),
        // Neither says that what it lists is gone.
        (Some("gone"), true, &[]),
        (Some("a"), true, &[]),
    ] {
        let pages = b.pages((dir, deep), 1)?;
        same("the paths", &found(&pages), &want.to_vec())?;
        let hides = |path| pages.iter().any(|page| page.hides(path));
        for (path, want) in [("gone/x", dir == Some("gone")), ("a/x", dir == Some("a"))] {
            same(path, &hides(path), &want)?;
        }
    }
    Ok(())
}

/// What a link hides is hidden on each page that could have it, those too that
/// begin past the link: `l-m` sorts before `l/x`.
fn list_of_hidden<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("l/x", b"one"))?;
    b.edit(write("l-m", b"one"))?;
    b.edit(write("z", b"one"))?;
    b.edit(Edit::Link { path: "l".into() })?;
    let pages = b.pages((None, true), 1)?;
    same("the paths", &found(&pages), &vec!["l-m", "z"])?;
    let mut after: Option<&str> = None;
    for page in &pages {
        let (from, to) = (after, page.through.as_deref());
        let reaches = |path: &str| from.is_none_or(|a| path > a) && to.is_none_or(|t| path <= t);
        for (path, want) in [("l", true), ("l/x", true), ("l-m/x", false), ("y", false)] {
            if reaches(path) {
                same(path, &page.hides(path), &want)?;
            }
        }
        after = to;
    }
    let beneath = b.pages((Some("l"), true), 1)?;
    same("found through the link", &found(&beneath), &Vec::new())?;
    same("beneath it", &beneath.iter().all(|p| p.hides("l/x")), &true)
}

fn list_without_a_walk<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    let none = Outcome::Cannot(Refusal::NoWalk);
    let whole = (None, true);
    for path in ["a", "b", "c"] {
        b.edit(write(path, b"one"))?;
    }
    let on = || Some("a".to_owned());
    same("before any", &b.list(whole, on(), 9)?, &none)?;
    b.list(whole, None, 1)?;
    // A walk is what there was when it ran.
    b.edit(Edit::Delete { path: "b".into() })?;
    b.edit(write("bb", b"one"))?;
    match b.list(whole, on(), 9)? {
        Outcome::Listed(rest) => same("the rest", &found(&[rest]), &vec!["b", "c"])?,
        other => return Err(format!("list: {other:?}")),
    }
    same("after its last page", &b.list(whole, on(), 9)?, &none)?;
    b.list(whole, None, 1)?;
    b.restart(Vec::new())?;
    same("after a start", &b.list(whole, on(), 9)?, &none)
}

/// A page tells the engine of a path as a report does: what then differs from
/// it is news, though it is what was reported before.
fn reports_of_what_was_listed<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    for path in ["a", "b"] {
        b.edit(write(path, b"one"))?;
    }
    b.list((None, true), None, 1)?;
    b.edit(Edit::Delete { path: "b".into() })?;
    b.reported()?;
    // This page still has it.
    b.list((None, true), Some("a".to_owned()), 1)?;
    // An event of anything there: the simulated disk scans nothing by itself.
    let files = b.files.as_mut().ok_or("no disk")?;
    b.subject.event(files, "b");
    let told = b.reported()?;
    same("b", &told.get("b").copied(), &Some(Seen::Absent))
}

fn report_of_an_event<T: Subject>(b: &mut Bench<'_, T>) -> Verdict {
    b.edit(write("d/a", b"one"))?;
    let named = |news: Vec<DiskEvent>| -> Vec<(String, Seen)> {
        let news = news.into_iter().filter_map(|event| match event {
            DiskEvent::Report {
                path,
                seen,
                named: true,
                ..
            } => Some((path, seen)),
            _ => None,
        });
        news.collect()
    };
    same("an edit alone", &named(b.news()?), &Vec::new())?;
    let a = b.seen("d/a")?;
    for path in ["d/a", "d", "gone"] {
        let files = b.files.as_mut().ok_or("no disk")?;
        b.subject.event(files, path);
        // Only a file can have changed unseen.
        let want = (path == "d/a").then(|| (path.to_owned(), a));
        same(path, &named(b.news()?), &want.into_iter().collect())?;
        same("said once", &named(b.news()?), &Vec::new())?;
    }
    // While something hides the file, the event waits.
    let rename = |from: &str, to: &str| Edit::Rename {
        from: from.to_owned(),
        to: to.to_owned(),
    };
    b.edit(rename("d", "e"))?;
    b.edit(Edit::Link { path: "d".into() })?;
    let files = b.files.as_mut().ok_or("no disk")?;
    b.subject.event(files, "d/a");
    same("hidden", &named(b.news()?), &Vec::new())?;
    b.edit(Edit::Delete { path: "d".into() })?;
    b.edit(rename("e", "d"))?;
    let news = named(b.news()?);
    same("back", &news, &vec![("d/a".to_owned(), a)])
}

/// The reports among `news`, the last of each path.
fn paths(news: Vec<DiskEvent>) -> BTreeMap<String, Seen> {
    news.into_iter()
        .filter_map(|e| match e {
            DiskEvent::Report { path, seen, .. } => Some((path, seen)),
            _ => None,
        })
        .collect()
}
