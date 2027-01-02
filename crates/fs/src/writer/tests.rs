// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The writer on real directories. The sweeps run one operation once for
//! every call it makes that changes the disk, and crash it, fail it or race
//! it there; each runs with the file system's own no-replace rename and with
//! that refused (`refuse_flags`), as on ZFS before 2.2.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::io::{self, ErrorKind};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::rc::Rc;

#[cfg(unix)]
use rustix::io::Errno;

use licketysync_protocol::limits::MAX_PATH_BYTES;

use super::held::MAX_NOTE;
use super::*;
use crate::name::NamePolicy;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod lists;
mod power;
#[cfg(windows)]
mod windows;
use crate::resolver::fault;
#[cfg(windows)]
use crate::resolver::fault::Errno;
use crate::resolver::scratch::{self, Scratch};
#[cfg(unix)]
use crate::resolver::tests::{as_root, flatten};

const POLICY: NamePolicy = NamePolicy::native();

/// 2026-12-24 15:30:12 UTC, when every test's files are archived.
const NOW: Time = Time {
    secs: 1_798_126_212,
    nanos: 0,
};

const ATTRIBUTES: Attributes = Attributes {
    mode: Some(0o640),
    mtime: Time {
        secs: 1_600_000_000,
        nanos: 0,
    },
};

/// Where the old file of `d/f.txt` is archived.
const ARCHIVED: &str = "d/f~20261224-153012.txt";

fn ip(s: &str) -> IndexPath {
    POLICY.index_path(s).unwrap()
}

fn root(scratch: &Scratch) -> Arc<Root> {
    Arc::new(scratch::open(&scratch.root(), POLICY).unwrap())
}

/// Where the archived files went.
fn places(settled: &Settled) -> Vec<&str> {
    settled
        .archived
        .iter()
        .filter_map(|a| a.to.as_deref())
        .collect()
}

fn entry(root: &Root, path: &str) -> Option<Entry> {
    let (dir, name) = root.parent(&ip(path), Create::No).unwrap();
    dir.stat(&name).unwrap()
}

fn hidden(rel: &str) -> String {
    format!(".licketysync/{rel}")
}

/// Whether a no-replace rename is refused: both, but on Windows, where every
/// file system has one.
#[cfg(unix)]
const REFUSED: [bool; 2] = [false, true];
#[cfg(windows)]
const REFUSED: [bool; 1] = [false];

#[cfg(unix)]
use fault::refuse_flags;
#[cfg(windows)]
const fn refuse_flags(_: bool) {}

/// Runs `test` both ways a file is moved.
fn both_ways(test: impl Fn()) {
    for refuse in REFUSED {
        refuse_flags(refuse);
        test();
    }
    refuse_flags(false);
}

/// The permission bits `mode`, or 0 on Windows, which has none.
const fn kept(mode: u32) -> u32 {
    if cfg!(windows) { 0 } else { mode }
}

/// [`Writer::place`] with a stage that a refusal gives back.
trait Put {
    fn put(
        &mut self,
        path: &IndexPath,
        new: &mut Option<Staged>,
        attributes: Attributes,
        expect: Option<&Entry>,
        versioning: Versioning,
        now: Time,
    ) -> Result<Placed, WriteError>;
}

impl Put for Writer {
    fn put(
        &mut self,
        path: &IndexPath,
        new: &mut Option<Staged>,
        attributes: Attributes,
        expect: Option<&Entry>,
        versioning: Versioning,
        now: Time,
    ) -> Result<Placed, WriteError> {
        let staged = new.take().unwrap();
        self.place(path, staged, attributes, expect, versioning, now)
            .map_err(|refusal| {
                let NotPlaced { error, staged } = *refusal;
                // Nobody gets to write to a file at its path.
                if let Some(staged) = &staged {
                    let there = staged.entry(&self.own(TMP).unwrap()).unwrap();
                    assert_eq!(there.nlink, 1, "{error:?}");
                    let at_path = self.root.parent(path, Create::No);
                    let at_path = at_path.and_then(|(dir, name)| dir.stat(&name));
                    let same = matches!(at_path, Ok(Some(e)) if e.id == there.id);
                    assert!(!same && !matches!(error, WriteError::NotFlushed(_)));
                }
                *new = staged;
                error
            })
    }
}

fn staged(writer: &mut Writer, content: &[u8]) -> Result<Option<Staged>, WriteError> {
    let new = writer.stage()?;
    if let Err(e) = new.write_at(content, 0) {
        writer.discard(new)?;
        return Err(e);
    }
    Ok(Some(new))
}

const NO_MODE: Attributes = Attributes {
    mode: None,
    ..ATTRIBUTES
};

/// The operations the sweeps run on `d/f.txt`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Act {
    /// Placed where nothing is.
    New,
    /// Placed over the old file.
    Replace(Versioning),
    Remove(Versioning),
    /// Placed over the old file, its owner's alone, from a record with no
    /// mode.
    KeepMode,
    /// A directory placed over the old file.
    FileToDir,
    /// Placed over an empty directory.
    DirToFile,
}

const ACTS: [Act; 8] = [
    Act::New,
    Act::Replace(Versioning::TrashCan),
    Act::Replace(Versioning::Off),
    Act::Remove(Versioning::TrashCan),
    Act::Remove(Versioning::Off),
    Act::KeepMode,
    Act::FileToDir,
    Act::DirToFile,
];

impl Act {
    fn scratch(self) -> Scratch {
        let scratch = Scratch::new();
        scratch.dir("d");
        match self {
            Self::New => {}
            Self::DirToFile => scratch.dir("d/f.txt"),
            _ => scratch.file("d/f.txt", b"old"),
        }
        if self == Self::KeepMode {
            scratch.chmod("d/f.txt", 0o600);
        }
        // The sweeps are of the writer's calls, not of the root's opening.
        root(&scratch);
        scratch
    }

    fn run(self, writer: &mut Writer, expect: Option<&Entry>) -> Result<(), WriteError> {
        let path = ip("d/f.txt");
        match self {
            Self::New => {
                let mut new = staged(writer, b"new")?;
                writer.put(&path, &mut new, ATTRIBUTES, None, Versioning::TrashCan, NOW)?;
            }
            Self::Replace(versioning) => {
                let mut new = staged(writer, b"new")?;
                writer.put(&path, &mut new, ATTRIBUTES, expect, versioning, NOW)?;
            }
            Self::KeepMode => {
                let mut new = staged(writer, b"new")?;
                writer.put(&path, &mut new, NO_MODE, expect, Versioning::TrashCan, NOW)?;
            }
            Self::FileToDir => {
                writer.place_dir(&path, Some(0o750), expect, Versioning::TrashCan, NOW)?;
            }
            Self::DirToFile => {
                let mut new = staged(writer, b"new")?;
                writer.put(
                    &path,
                    &mut new,
                    ATTRIBUTES,
                    expect,
                    Versioning::TrashCan,
                    NOW,
                )?;
            }
            Self::Remove(versioning) => {
                writer.remove(&path, expect.unwrap(), versioning, NOW)?;
            }
        }
        Ok(())
    }
}

/// How many calls that change the disk `body` makes.
fn calls(body: impl FnOnce()) -> usize {
    let count = Rc::new(Cell::new(0));
    let seen = Rc::clone(&count);
    let hook = move |_| {
        seen.set(seen.get() + 1);
        Ok(())
    };
    fault::with(hook, body);
    count.get()
}

/// How many calls that change the disk `act` makes, its scratch made before.
fn steps_of(act: Act) -> usize {
    let scratch = act.scratch();
    calls(|| run(act, &scratch).unwrap())
}

/// What a crash unwinds with.
struct Crash;

/// Runs `body` until it is about to make its `n`th call (from 0), and
/// abandons it there; whether it got that far.
fn crash_at(n: usize, body: impl FnOnce()) -> bool {
    let mut left = n;
    let hook = move |_| {
        if left == 0 {
            resume_unwind(Box::new(Crash));
        }
        left -= 1;
        Ok(())
    };
    match catch_unwind(AssertUnwindSafe(|| fault::with(hook, body))) {
        Ok(()) => false,
        Err(cause) => {
            assert!(cause.is::<Crash>(), "the test itself failed");
            true
        }
    }
}

/// Runs `body` with `race` run just before its `n`th call.
fn race_at<T>(n: usize, race: impl FnOnce() + 'static, body: impl FnOnce() -> T) -> T {
    let mut left = n;
    let mut race = Some(race);
    let hook = move |_| {
        if left == 0
            && let Some(race) = race.take()
        {
            race();
        }
        left = left.saturating_sub(1);
        Ok(())
    };
    fault::with(hook, body)
}

/// Whether `content` is in the archive.
fn archived(scratch: &Scratch, content: &[u8]) -> bool {
    let files = scratch.files_beneath(&hidden(ARCHIVE));
    files
        .iter()
        .any(|f| scratch.read(f).as_deref() == Some(content))
}

fn assert_no_leftovers(scratch: &Scratch, context: &str) {
    for dir in [TMP, HELD] {
        let within = format!("{}/", hidden(dir));
        let left = scratch.snapshot().into_iter().map(|(path, ..)| path);
        let left: Vec<_> = left.filter(|path| path.starts_with(&within)).collect();
        assert!(left.is_empty(), "{context}: {left:?}");
    }
}

/// `d/f.txt` is whole, old or new, and the old content is not lost unless
/// versioning is off.
fn assert_whole(act: Act, scratch: &Scratch, context: &str) {
    let now = scratch.read("d/f.txt");
    let expected = match act {
        Act::New => matches!(now.as_deref(), None | Some(b"new")),
        Act::Replace(_) => matches!(now.as_deref(), Some(b"old" | b"new")),
        Act::KeepMode => {
            matches!(now.as_deref(), Some(b"old" | b"new"))
                && scratch.mode("d/f.txt") == kept(0o600)
        }
        Act::Remove(_) => matches!(now.as_deref(), None | Some(b"old")),
        Act::FileToDir => scratch.is_dir("d/f.txt") || now.as_deref() == Some(b"old"),
        Act::DirToFile => scratch.is_dir("d/f.txt") || now.as_deref() == Some(b"new"),
    };
    assert!(expected, "{context}: {now:?}");
    if let Act::Replace(Versioning::TrashCan)
    | Act::Remove(Versioning::TrashCan)
    | Act::KeepMode
    | Act::FileToDir = act
    {
        let kept = now.as_deref() == Some(b"old") || archived(scratch, b"old");
        assert!(kept, "{context}: the old file is gone");
    }
    // No file is both at its path and in the archive.
    if let Some(now) = now {
        assert!(!archived(scratch, &now), "{context}: archived and in place");
    }
}

fn run(act: Act, scratch: &Scratch) -> Result<(), WriteError> {
    let root = root(scratch);
    let expect = entry(&root, "d/f.txt");
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW)?;
    act.run(&mut writer, expect.as_ref())
}

fn recover(scratch: &Scratch) -> Settled {
    Writer::open(root(scratch), NOW).unwrap().1
}

#[test]
fn a_new_file_appears_with_its_content_mode_and_time() {
    both_ways(|| {
        let scratch = Scratch::new();
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let mut new = Some(writer.stage().unwrap());
        new.as_ref().unwrap().write_at(b"world", 6).unwrap();
        new.as_ref().unwrap().write_at(b"hello ", 0).unwrap();
        // Its owner's alone until it is placed.
        assert_eq!(scratch.mode(".licketysync/tmp/t0"), kept(0o600));
        let mode = Some(0o7751);
        let attributes = Attributes { mode, ..ATTRIBUTES };
        let path = ip("a/b/c.txt");
        let placed = writer
            .put(&path, &mut new, attributes, None, Versioning::TrashCan, NOW)
            .unwrap();
        assert!(matches!(placed.old, Old::None));
        assert_eq!(scratch.read("a/b/c.txt").unwrap(), b"hello world");
        assert_eq!(entry(&root, "a/b/c.txt"), Some(placed.entry));
        assert_eq!(placed.entry.mtime, ATTRIBUTES.mtime);
        assert_eq!(placed.entry.mode, kept(0o751));
        assert_eq!(placed.entry.size, 11);
        assert_no_leftovers(&scratch, "placed");
    });
}

#[test]
fn a_file_with_no_mode_gets_the_systems_default() {
    let scratch = Scratch::new();
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let mut new = Some(writer.stage().unwrap());
    let placed = writer
        .put(&ip("f"), &mut new, NO_MODE, None, Versioning::TrashCan, NOW)
        .unwrap();
    scratch.file("theirs", b"");
    assert_eq!(placed.entry.mode, scratch.mode("theirs"));
    let new = staged(&mut writer, b"unwanted").unwrap();
    writer.discard(new.unwrap()).unwrap();
    assert_no_leftovers(&scratch, "discarded");
}

#[test]
fn a_replaced_file_goes_to_the_archive_at_its_path() {
    both_ways(|| {
        let scratch = Act::Replace(Versioning::TrashCan).scratch();
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let path = ip("d/f.txt");
        for (content, at) in [
            (&b"2"[..], ARCHIVED),
            (&b"3"[..], "d/f~20261224-153012-2.txt"),
        ] {
            let before = scratch.read("d/f.txt");
            let expect = entry(&root, "d/f.txt");
            let mut new = staged(&mut writer, content).unwrap();
            let placed = writer
                .put(
                    &path,
                    &mut new,
                    ATTRIBUTES,
                    expect.as_ref(),
                    Versioning::TrashCan,
                    NOW,
                )
                .unwrap();
            let Old::Archived(to) = placed.old else {
                panic!("{:?}", placed.old)
            };
            assert_eq!(to, at);
            assert_eq!(scratch.read(&hidden(&format!("archive/{to}"))), before);
            assert_eq!(scratch.read("d/f.txt").unwrap(), content);
        }
        assert_no_leftovers(&scratch, "replaced");
    });
}

#[test]
fn a_deleted_file_goes_to_the_archive_an_empty_one_too() {
    both_ways(|| {
        let scratch = Scratch::new();
        scratch.file("empty", b"");
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let expect = entry(&root, "empty").unwrap();
        let old = writer
            .remove(&ip("empty"), &expect, Versioning::TrashCan, NOW)
            .unwrap();
        assert!(matches!(old, Old::Archived(to) if to == "empty~20261224-153012"));
        assert_eq!(scratch.read("empty"), None);
        assert!(archived(&scratch, b""));
        assert_no_leftovers(&scratch, "deleted");
    });
}

#[test]
fn with_versioning_off_the_old_file_is_removed() {
    both_ways(|| {
        for act in [Act::Replace(Versioning::Off), Act::Remove(Versioning::Off)] {
            let scratch = act.scratch();
            run(act, &scratch).unwrap();
            assert_ne!(scratch.read("d/f.txt").as_deref(), Some(&b"old"[..]));
            assert_eq!(scratch.files_beneath(&hidden(ARCHIVE)).len(), 0);
            assert_no_leftovers(&scratch, "off");
        }
    });
}

#[test]
fn what_the_caller_did_not_expect_stays() {
    both_ways(|| {
        let scratch = Act::Replace(Versioning::TrashCan).scratch();
        scratch.dir("dir");
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let mut new = staged(&mut writer, b"new").unwrap();
        let old = entry(&root, "d/f.txt").unwrap();
        let dir = entry(&root, "dir").unwrap();
        // Saved since, of the same size.
        scratch.file("d/f.txt", b"OLD");
        scratch.set_mtime("d/f.txt", 1);
        for (path, expect) in [
            ("d/f.txt", None),
            ("d/f.txt", Some(&old)),
            ("d/gone", Some(&old)),
            ("dir", None),
            ("dir", Some(&old)),
            ("d/f.txt", Some(&dir)),
        ] {
            let got = writer.put(
                &ip(path),
                &mut new,
                ATTRIBUTES,
                expect,
                Versioning::TrashCan,
                NOW,
            );
            assert!(
                matches!(got, Err(WriteError::Changed(_))),
                "{path}: {got:?}"
            );
            if let Some(expect) = expect {
                let got = writer.remove(&ip(path), expect, Versioning::TrashCan, NOW);
                assert!(
                    matches!(got, Err(WriteError::Changed(_))),
                    "{path}: {got:?}"
                );
            }
        }
        let got = writer.remove(&ip("no/such"), &old, Versioning::TrashCan, NOW);
        assert!(matches!(got, Err(WriteError::Changed(_))), "{got:?}");
        assert_eq!(scratch.read("d/f.txt").unwrap(), b"OLD");
        // The staged file is still there to place elsewhere.
        writer
            .put(
                &ip("g"),
                &mut new,
                ATTRIBUTES,
                None,
                Versioning::TrashCan,
                NOW,
            )
            .unwrap();
        assert_eq!(scratch.read("g").unwrap(), b"new");
    });
}

#[test]
fn a_staged_file_replaced_or_gone_is_not_placed() {
    for gone in [false, true] {
        let scratch = Scratch::new();
        let (mut writer, _) = Writer::open(root(&scratch), NOW).unwrap();
        let mut new = staged(&mut writer, b"new").unwrap();
        scratch.file("bad", b"bad");
        let (bad, t0) = (scratch.at("bad"), scratch.at(".licketysync/tmp/t0"));
        if gone {
            scratch.remove(".licketysync/tmp/t0");
        } else {
            Scratch::rename_paths(&bad, &t0);
        }
        let trash = Versioning::TrashCan;
        let got = writer.put(&ip("f"), &mut new, ATTRIBUTES, None, trash, NOW);
        assert!(matches!(got, Err(WriteError::StageChanged)), "{got:?}");
        assert!(new.is_none());
        assert_eq!(scratch.read("f"), None);
    }
}

/// TM-35: a crash before any call leaves the old file or the new one, once
/// recovery ran, and so does a crash in the recovery.
#[test]
fn a_crash_at_any_step_leaves_the_old_file_or_the_new() {
    both_ways(|| {
        for act in ACTS {
            let steps = steps_of(act);
            assert!(steps > 5, "{act:?} made {steps} calls");
            for step in 0..steps {
                let mut again = 0;
                loop {
                    let scratch = act.scratch();
                    assert!(crash_at(step, || run(act, &scratch).unwrap()));
                    let cut = crash_at(again, || {
                        recover(&scratch);
                    });
                    let context = format!("{act:?}, crash {step}, then {again}");
                    let settled = recover(&scratch);
                    assert!(settled.stuck.is_empty(), "{context}: {settled:?}");
                    assert_eq!(settled.unknown, 0, "{context}");
                    assert_whole(act, &scratch, &context);
                    if act == Act::FileToDir && scratch.is_dir("d/f.txt") {
                        assert_eq!(scratch.mode("d/f.txt"), kept(0o750), "{context}");
                    }
                    assert_no_leftovers(&scratch, &context);
                    if !cut {
                        break;
                    }
                    again += 1;
                }
            }
        }
    });
}

/// TM-35: a call the system refuses loses nothing, is a typed error, and
/// leaves nothing that settling does not clear.
#[test]
fn a_refusal_at_any_step_loses_nothing() {
    both_ways(|| {
        for act in ACTS {
            let steps = steps_of(act);
            for (errno, step) in [Errno::NOSPC, Errno::ROFS, Errno::ACCESS, Errno::IO]
                .into_iter()
                .flat_map(|e| (0..steps).map(move |step| (e, step)))
            {
                let context = format!("{act:?}, {errno:?} at {step}");
                let scratch = act.scratch();
                let mut call = 0;
                let hook = move |_| {
                    call += 1;
                    if call == step + 1 { Err(errno) } else { Ok(()) }
                };
                let got = fault::with(hook, || run(act, &scratch));
                let now = scratch.read("d/f.txt");
                let expected = match &got {
                    Ok(()) => true,
                    Err(WriteError::NoSpace) => errno == Errno::NOSPC,
                    Err(WriteError::ReadOnly) => errno == Errno::ROFS,
                    Err(WriteError::Denied) => errno == Errno::ACCESS,
                    Err(WriteError::Io(_)) => errno == Errno::IO,
                    Err(WriteError::NotFlushed(_)) => match act {
                        Act::Remove(_) => now.is_none(),
                        Act::FileToDir => scratch.is_dir("d/f.txt"),
                        _ => now.as_deref() == Some(b"new"),
                    },
                    Err(_) => false,
                };
                assert!(expected, "{context}: {got:?}");
                // One refusal: the way back works, so an error leaves no
                // path empty.
                let removed = matches!(act, Act::Remove(_))
                    && matches!(got, Ok(()) | Err(WriteError::NotFlushed(_)));
                assert!(
                    Scratch::present(&scratch.at("d/f.txt")) || act == Act::New || removed,
                    "{context}: the path is empty"
                );
                assert!(recover(&scratch).stuck.is_empty(), "{context}");
                assert_whole(act, &scratch, &context);
                assert_no_leftovers(&scratch, &context);
            }
        }
    });
}

/// A disk that refuses everything from some call on: the old file may be
/// held, which the error says, and settling brings it back.
#[test]
fn a_disk_that_fails_for_good_strands_no_file_unsaid() {
    both_ways(|| {
        let mut stranded = 0;
        for act in ACTS {
            let steps = steps_of(act);
            for step in 0..steps {
                let context = format!("{act:?}, from {step}");
                let scratch = act.scratch();
                let mut call = 0;
                let hook = move |_| {
                    call += 1;
                    if call > step { Err(Errno::IO) } else { Ok(()) }
                };
                let got = fault::with(hook, || run(act, &scratch));
                let empty = !Scratch::present(&scratch.at("d/f.txt"));
                let settled = recover(&scratch);
                if let Err(e) = &got
                    && empty
                    && act != Act::New
                    && !matches!(e, WriteError::NotFlushed(_))
                {
                    assert!(matches!(e, WriteError::Stranded(_)), "{context}: {e:?}");
                    stranded += 1;
                    // A deletion past its mark is finished instead.
                    if !matches!(act, Act::Remove(_)) || !archived(&scratch, b"old") {
                        assert_eq!(settled.put_back, [ip("d/f.txt")], "{context}");
                        let there = scratch.read("d/f.txt").as_deref() == Some(b"old")
                            || act == Act::DirToFile && scratch.is_dir("d/f.txt");
                        assert!(there, "{context}");
                    }
                }
                assert_whole(act, &scratch, &context);
                assert_no_leftovers(&scratch, &context);
            }
        }
        assert!(stranded > 0);
    });
}

/// A person's save at any moment survives: at the path, or in the archive.
#[test]
fn a_file_saved_at_any_step_is_never_lost() {
    both_ways(|| {
        for act in ACTS {
            let steps = steps_of(act);
            for step in 0..steps {
                let scratch = act.scratch();
                scratch.file("saving", b"theirs");
                let (from, to) = (scratch.at("saving"), scratch.at("d/f.txt"));
                let save = move || Scratch::save_at(&from, &to);
                let got = race_at(step, save, || run(act, &scratch));
                let context = format!("{act:?}, saved before {step}: {got:?}");
                assert!(
                    matches!(
                        got,
                        Ok(()) | Err(WriteError::Changed(_) | WriteError::NotEmpty)
                    ),
                    "{context}"
                );
                let kept = scratch.read("d/f.txt").as_deref() == Some(b"theirs")
                    || scratch.read("d/f.txt/inside").as_deref() == Some(b"theirs")
                    || archived(&scratch, b"theirs");
                assert!(kept, "{context}");
                recover(&scratch);
                assert_no_leftovers(&scratch, &context);
            }
        }
    });
}

/// TM-4: the path, or the directory it is in, becomes a link out of the
/// folder at any step: nothing appears where it leads, and the link stays.
#[test]
fn tm_4_a_path_that_becomes_a_link_at_any_step_is_never_followed() {
    both_ways(|| {
        for act in ACTS {
            let steps = steps_of(act);
            for (swapped, step) in ["d/f.txt", "d"]
                .into_iter()
                .flat_map(|s| (0..steps).map(move |step| (s, step)))
            {
                let scratch = act.scratch();
                let (at, aside) = (scratch.at(swapped), scratch.at("aside"));
                let outside = scratch.outside();
                let done = Rc::new(Cell::new(false));
                let seen = Rc::clone(&done);
                let swap = move || seen.set(Scratch::swap_for_link(&at, &aside, &outside));
                let got = race_at(step, swap, || run(act, &scratch));
                let context = format!("{act:?}, {swapped} linked before {step}: {got:?}");
                assert!(scratch.outside_is_empty(), "{context}");
                recover(&scratch);
                assert!(scratch.outside_is_empty(), "{context}");
                assert_no_leftovers(&scratch, &context);
                assert!(
                    !done.get() || scratch.is_link(swapped) || scratch.holds_link(&hidden(ARCHIVE)),
                    "{context}"
                );
            }
        }
    });
}

/// The path becomes a directory while the old file is moved out: it goes
/// back, though no hard link to it can be made.
#[test]
fn a_directory_that_takes_the_path_is_put_back() {
    both_ways(|| {
        let act = Act::Remove(Versioning::TrashCan);
        let steps = steps_of(act);
        for step in 0..steps {
            let scratch = act.scratch();
            scratch.dir("made");
            scratch.file("made/inside", b"theirs");
            let (path, made) = (scratch.at("d/f.txt"), scratch.at("made"));
            let aside = scratch.at("aside");
            let swap = move || {
                if Scratch::present(&path) {
                    Scratch::rename_paths(&path, &aside);
                }
                Scratch::rename_paths(&made, &path);
            };
            let got = race_at(step, swap, || run(act, &scratch));
            let context = format!("before {step}: {got:?}");
            let inside = scratch.read("d/f.txt/inside");
            assert_eq!(inside.as_deref(), Some(&b"theirs"[..]), "{context}");
            assert!(recover(&scratch).stuck.is_empty(), "{context}");
        }
    });
}

#[test]
fn links_and_other_folders_are_refused() {
    let scratch = Scratch::new();
    scratch.link("link", &scratch.outside());
    scratch.nested_folder("nested");
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let mut new = staged(&mut writer, b"new").unwrap();
    for path in ["link", "link/f", "link/a/f", "nested/f"] {
        let got = writer.put(
            &ip(path),
            &mut new,
            ATTRIBUTES,
            None,
            Versioning::TrashCan,
            NOW,
        );
        let refused = matches!(
            got,
            Err(WriteError::Path(
                ResolveError::Symlink | ResolveError::NestedFolder
            ))
        );
        assert!(refused, "{path}: {got:?}");
        assert!(writer.make_dir(&ip(path), None).is_err(), "{path}");
    }
    assert!(writer.remove_dir(&ip("link")).is_err());
    assert!(scratch.outside_is_empty());
}

/// The archive itself may be a link someone made: no file goes through it,
/// and none leaves its path for it.
#[test]
fn an_archive_that_is_a_link_is_never_followed() {
    let act = Act::Replace(Versioning::TrashCan);
    let scratch = act.scratch();
    recover(&scratch);
    scratch.rename(".licketysync/archive", "was");
    scratch.link(".licketysync/archive", &scratch.outside());
    let got = run(act, &scratch);
    assert!(
        matches!(got, Err(WriteError::Path(ResolveError::Symlink))),
        "{got:?}"
    );
    assert_eq!(scratch.read("d/f.txt").unwrap(), b"old");
    assert!(scratch.outside_is_empty());
}

/// Another program that has a leftover open would otherwise keep the folder
/// shut for as long as it likes.
#[test]
fn tm_35_a_leftover_that_cannot_be_removed_does_not_keep_the_folder_shut() {
    let scratch = Scratch::new();
    recover(&scratch);
    for name in ["tmp/t0", "tmp/t1", "tmp/t2"] {
        scratch.file(&hidden(name), b"left");
    }
    scratch.dir(&hidden("tmp/t3"));
    let removals = Rc::new(Cell::new(0));
    let count = Rc::clone(&removals);
    let refuse = move |op| match op {
        fault::Op::Remove => {
            count.set(count.get() + 1);
            Err(Errno::ACCESS)
        }
        _ => Ok(()),
    };
    let (mut writer, settled) = fault::with(refuse, || Writer::open(root(&scratch), NOW)).unwrap();
    assert_eq!((settled.left, settled.unknown), (4, 0));
    // Each may take a while: one at a time.
    assert_eq!(removals.get(), 1);
    // And another first the next time, or one held for good would keep all.
    let refuse = |op| match op {
        fault::Op::Remove => Err(Errno::ACCESS),
        _ => Ok(()),
    };
    let mut first = BTreeSet::new();
    for _ in 0..4 {
        first.insert(writer.left[0].0.as_str().to_owned());
        assert_eq!(fault::with(refuse, || writer.settle(NOW)).unwrap().left, 4);
    }
    assert_eq!(first.len(), 4);
    // The name of one that is still there is not given out.
    let mut new = staged(&mut writer, b"new").unwrap();
    writer
        .put(
            &ip("f"),
            &mut new,
            ATTRIBUTES,
            None,
            Versioning::TrashCan,
            NOW,
        )
        .unwrap();
    assert_eq!(scratch.read("f").unwrap(), b"new");

    // The one that cannot go does not keep the others.
    let first = Cell::new(true);
    let refuse = move |op| match op {
        fault::Op::Remove if first.replace(false) => Err(Errno::ACCESS),
        _ => Ok(()),
    };
    assert_eq!(fault::with(refuse, || writer.settle(NOW)).unwrap().left, 4);
    // Nor is what else has the name by now taken for one.
    scratch.rename(&hidden("tmp/t3"), "aside");
    scratch.dir(&hidden("tmp/t3"));
    assert_eq!(writer.settle(NOW).unwrap().left, 0);
    assert!(scratch.is_dir(&hidden("tmp/t3")));
    assert_eq!(scratch.files_beneath(&hidden("tmp")), [""; 0]);
}

#[test]
fn what_could_not_be_removed_after_a_failed_change_is_removed_later() {
    let scratch = Scratch::new();
    let (mut writer, _) = Writer::open(root(&scratch), NOW).unwrap();
    let refuse = |op| match op {
        fault::Op::Rename | fault::Op::Link | fault::Op::Remove => Err(Errno::ACCESS),
        _ => Ok(()),
    };
    let new = staged(&mut writer, b"new").unwrap().unwrap();
    fault::with(refuse, || {
        writer.discard(new).unwrap_err();
        writer.make_dir(&ip("d"), None).unwrap_err();
        let placed = writer.place_dir(&ip("d"), None, None, Versioning::TrashCan, NOW);
        placed.unwrap_err();
    });
    // Nor what fails before it is whole.
    let mut new = staged(&mut writer, b"new").unwrap();
    for failing in [fault::Op::SyncFile, fault::Op::Describe] {
        let refuse = move |op| match op {
            fault::Op::Remove => Err(Errno::ACCESS),
            op if op == failing => Err(Errno::IO),
            _ => Ok(()),
        };
        fault::with(refuse, || {
            if failing == fault::Op::SyncFile {
                let placed = writer.put(
                    &ip("f"),
                    &mut new,
                    ATTRIBUTES,
                    None,
                    Versioning::TrashCan,
                    NOW,
                );
                placed.unwrap_err();
            } else {
                writer.make_dir(&ip("d"), None).unwrap_err();
            }
        });
    }
    assert_eq!(writer.left.len(), 5);
    assert_eq!(writer.settle(NOW).unwrap().left, 0);
    assert!(Scratch::is_empty_at(&scratch.at(&hidden("tmp"))));
}

#[test]
fn recovery_leaves_what_it_did_not_make() {
    let scratch = Scratch::new();
    recover(&scratch);
    for name in ["tmp/notes.txt", "tmp/t01", "held/mine", "held/h1.txt"] {
        scratch.file(&hidden(name), b"theirs");
    }
    scratch.dir(".licketysync/tmp/t7");
    scratch.file(".licketysync/tmp/t7/inside", b"theirs");
    let settled = recover(&scratch);
    assert_eq!(settled.unknown, 5);
    assert_eq!(scratch.read(".licketysync/tmp/t01").unwrap(), b"theirs");
    assert_eq!(scratch.files_beneath(&hidden(TMP)).len(), 3);
    assert_eq!(scratch.files_beneath(&hidden(HELD)).len(), 2);
}

/// Every byte of a note is untrusted: one that names no path in the folder
/// sends its file to the archive, never elsewhere.
#[test]
fn a_held_file_whose_note_is_no_path_is_archived() {
    let long = format!("{}a", "a/".repeat(5_000));
    for note in [
        "",
        "a//b",
        "../outside/f",
        "/f",
        ".licketysync/f",
        "a/.licketysync/f",
        long.as_str(),
    ] {
        let scratch = Scratch::new();
        recover(&scratch);
        scratch.file(".licketysync/held/h3", b"theirs");
        scratch.file(".licketysync/held/h3.note", note.as_bytes());
        let settled = recover(&scratch);
        assert_eq!(places(&settled), ["h3~20261224-153012"], "{note:?}");
        assert!(archived(&scratch, b"theirs"), "{note:?}");
        assert_no_leftovers(&scratch, note);
        assert!(scratch.outside_is_empty());
    }
}

#[test]
fn a_held_file_whose_path_is_beneath_a_link_now_is_archived() {
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.link("d", &scratch.outside());
    scratch.file(".licketysync/held/h0", b"theirs");
    scratch.file(".licketysync/held/h0.note", &scratch.note("d/f.txt"));
    assert_eq!(places(&recover(&scratch)), [ARCHIVED]);
    assert!(archived(&scratch, b"theirs"));
    assert!(scratch.outside_is_empty());
}

/// Numbers left in use by files that could not be settled are skipped.
#[test]
fn a_held_name_in_use_is_never_taken() {
    let scratch = Act::Replace(Versioning::TrashCan).scratch();
    let root = root(&scratch);
    let expect = entry(&root, "d/f.txt").unwrap();
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    for n in 0..4 {
        scratch.file(&hidden(&format!("held/h{n}")), b"theirs");
    }
    scratch.file(".licketysync/held/h4.note", &scratch.note("theirs"));
    scratch.file(".licketysync/tmp/t0", b"theirs");
    writer
        .remove(&ip("d/f.txt"), &expect, Versioning::TrashCan, NOW)
        .unwrap();
    assert!(archived(&scratch, b"old"));
    for n in 0..4 {
        let held = scratch.read(&hidden(&format!("held/h{n}")));
        assert_eq!(held.as_deref(), Some(&b"theirs"[..]));
    }
}

#[test]
fn a_file_in_the_way_in_the_archive_sends_the_next_to_its_top() {
    let act = Act::Remove(Versioning::TrashCan);
    let scratch = act.scratch();
    recover(&scratch);
    scratch.dir(".licketysync/archive");
    scratch.file(".licketysync/archive/d", b"in the way");
    run(act, &scratch).unwrap();
    let to = ".licketysync/archive/f~20261224-153012.txt";
    assert_eq!(scratch.read(to).unwrap(), b"old");
}

#[test]
fn directories_are_made_and_only_empty_ones_removed() {
    let scratch = Scratch::new();
    scratch.file("f", b"");
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    // The owner's bits are always set, and no more than 0o777 taken.
    let made = writer.make_dir(&ip("a/b"), Some(0o7050)).unwrap();
    assert_eq!((made.kind, made.mode), (Kind::Directory, kept(0o750)));
    let again = writer.make_dir(&ip("a/b"), Some(0o700)).unwrap();
    assert_eq!((again.id, again.mode), (made.id, kept(0o750)));
    writer.make_dir(&ip("a/c"), None).unwrap();
    let got = writer.make_dir(&ip("f"), None);
    assert!(matches!(got, Err(WriteError::Changed(_))), "{got:?}");
    let got = writer.remove_dir(&ip("f"));
    assert!(matches!(got, Err(WriteError::Changed(_))), "{got:?}");
    let got = writer.remove_dir(&ip("a"));
    assert!(matches!(got, Err(WriteError::NotEmpty)), "{got:?}");
    for path in ["a/b", "a/c", "a", "a", "a/b"] {
        writer.remove_dir(&ip(path)).unwrap();
    }
    assert!(!Scratch::present(&scratch.at("a")));
    assert!(Scratch::present(&scratch.at("f")));
}

#[test]
#[cfg(unix)]
fn a_directory_this_user_cannot_write_is_a_typed_error() {
    if as_root() {
        return;
    }
    both_ways(|| {
        for act in ACTS {
            let scratch = act.scratch();
            scratch.chmod("d", 0o555);
            let got = run(act, &scratch);
            scratch.chmod("d", 0o755);
            assert!(matches!(got, Err(WriteError::Denied)), "{act:?}: {got:?}");
            assert_whole(act, &scratch, "denied");
            recover(&scratch);
            assert_no_leftovers(&scratch, "denied");
        }
    });
}

#[test]
fn a_writer_can_settle_what_an_error_left() {
    let scratch = Scratch::new();
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    scratch.file(".licketysync/held/h9", b"theirs");
    scratch.file(".licketysync/held/h9.note", &scratch.note("back"));
    let settled = writer.settle(NOW).unwrap();
    assert_eq!(settled.put_back, [ip("back")]);
    assert_eq!(scratch.read("back").unwrap(), b"theirs");
    assert_no_leftovers(&scratch, "settled");
}

#[test]
fn a_system_refusal_is_told_by_its_kind() {
    let of = |errno: Errno| WriteError::from(ResolveError::Io(errno.into()));
    assert!(matches!(of(Errno::NOSPC), WriteError::NoSpace));
    assert!(matches!(of(Errno::DQUOT), WriteError::NoSpace));
    assert!(matches!(of(Errno::FBIG), WriteError::TooLarge));
    assert!(matches!(of(Errno::ROFS), WriteError::ReadOnly));
    assert!(matches!(of(Errno::ACCESS), WriteError::Denied));
    assert!(matches!(of(Errno::PERM), WriteError::Denied));
    assert!(matches!(of(Errno::XDEV), WriteError::OtherFileSystem));
    assert!(matches!(of(Errno::NOTEMPTY), WriteError::NotEmpty));
    assert!(matches!(of(Errno::IO), WriteError::Io(_)));
    let refused = ResolveError::Io(ErrorKind::Unsupported.into());
    assert!(matches!(refused.into(), WriteError::NoSafeMove));
    let mount = WriteError::from(ResolveError::OtherFileSystem);
    assert!(matches!(mount, WriteError::OtherFileSystem));
}

#[test]
fn every_error_says_what_it_is_and_why() {
    use std::error::Error as _;
    let io = || io::Error::other("why");
    let errors = [
        WriteError::Changed(Now::Nothing),
        WriteError::StageChanged,
        WriteError::NotEmpty,
        WriteError::NoSpace,
        WriteError::TooLarge,
        WriteError::ReadOnly,
        WriteError::Denied,
        WriteError::OtherFileSystem,
        WriteError::NoSafeMove,
        WriteError::Path(ResolveError::Symlink),
        WriteError::NotFlushed(io()),
        WriteError::Stranded(Box::new(WriteError::Io(io()))),
        WriteError::Io(io()),
    ];
    let mut said = BTreeSet::new();
    for (i, e) in errors.iter().enumerate() {
        assert!(said.insert(e.to_string()), "{e}");
        assert_eq!(e.source().is_some(), i >= 9, "{e}");
    }
}

/// The disk does not say that the new file is on it: the old one stays held,
/// with versioning off too, so that a crash that loses the new file still
/// brings the old one back.
#[test]
fn an_unflushed_place_keeps_the_old_file_held() {
    both_ways(|| {
        for versioning in [Versioning::TrashCan, Versioning::Off] {
            for lost in [false, true] {
                let scratch = Act::Replace(versioning).scratch();
                let path = scratch.at("d/f.txt");
                // Refuses the first flush once the new file is in place.
                let hook = move |op| {
                    if op == fault::Op::SyncDir && Scratch::holds(&path, b"new") {
                        Err(Errno::IO)
                    } else {
                        Ok(())
                    }
                };
                let got = fault::with(hook, || run(Act::Replace(versioning), &scratch));
                assert!(matches!(got, Err(WriteError::NotFlushed(_))), "{got:?}");
                assert_eq!(scratch.read("d/f.txt").unwrap(), b"new");
                assert_eq!(scratch.files_beneath(&hidden(HELD)).len(), 2);
                if lost {
                    scratch.remove("d/f.txt");
                    assert_eq!(recover(&scratch).put_back, [ip("d/f.txt")]);
                    assert_eq!(scratch.read("d/f.txt").unwrap(), b"old");
                } else {
                    assert_eq!(places(&recover(&scratch)), [ARCHIVED]);
                    assert!(archived(&scratch, b"old"));
                }
                assert_no_leftovers(&scratch, "settled");
            }
        }
    });
}

/// A note that cannot be read now is not one that says nothing: its file
/// stays held, and goes back once the note can be read.
#[test]
#[cfg(unix)]
fn a_note_that_cannot_be_read_leaves_its_file_held() {
    if as_root() {
        return;
    }
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.file(".licketysync/held/h0", b"theirs");
    scratch.file(".licketysync/held/h0.note", &scratch.note("back"));
    scratch.chmod(".licketysync/held/h0.note", 0o000);
    let settled = recover(&scratch);
    let [stuck] = &settled.stuck[..] else {
        panic!("{settled:?}");
    };
    assert_eq!((&*stuck.held, &stuck.origin), ("h0", &Origin::Unknown));
    assert!(matches!(stuck.error, WriteError::Denied), "{stuck:?}");
    assert_eq!(scratch.read(".licketysync/held/h0").unwrap(), b"theirs");
    // It may be the file of any path.
    let (mut writer, _) = Writer::open(root(&scratch), NOW).unwrap();
    let mut new = staged(&mut writer, b"new").unwrap();
    let trash = Versioning::TrashCan;
    let got = writer.put(&ip("back"), &mut new, ATTRIBUTES, None, trash, NOW);
    assert!(matches!(got, Err(WriteError::Unsettled)), "{got:?}");
    drop(writer);
    scratch.chmod(".licketysync/held/h0.note", 0o600);
    assert_eq!(recover(&scratch).put_back, [ip("back")]);
}

/// A note that cannot be read, and no file held under its number: nothing is
/// stuck, or no path could ever be read as deleted, and the note goes.
#[test]
#[cfg(unix)]
fn an_unreadable_note_without_a_file_is_removed() {
    if as_root() {
        return;
    }
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.file(&hidden("held/h0.note"), &scratch.note("back"));
    scratch.chmod(&hidden("held/h0.note"), 0o000);
    let settled = recover(&scratch);
    assert!(settled.stuck.is_empty(), "{settled:?}");
    assert_no_leftovers(&scratch, "the note");
}

/// The person saved a file while the old one was held, and the archive takes
/// nothing; then deletes that save. The old one must not come back for it.
#[test]
fn a_file_given_up_for_a_save_stays_away_when_that_is_deleted() {
    let act = Act::Replace(Versioning::TrashCan);
    let scratch = act.scratch();
    recover(&scratch);
    scratch.file("saving", b"saved");
    let (from, to) = (scratch.at("saving"), scratch.at("d/f.txt"));
    let mut renames = 0;
    let hook = move |op| {
        if op != fault::Op::Rename {
            return Ok(());
        }
        renames += 1;
        match renames {
            // The note, the old file; the save comes before the new file.
            3 => Scratch::save_at(&from, &to),
            // Put back, marked, then archived.
            6.. => return Err(Errno::NOSPC),
            _ => {}
        }
        Ok(())
    };
    let got = fault::with(hook, || run(act, &scratch));
    assert!(matches!(got, Err(WriteError::Changed(_))), "{got:?}");
    assert_eq!(scratch.read("d/f.txt").unwrap(), b"saved");
    assert!(!archived(&scratch, b"old"));
    scratch.remove("d/f.txt");
    let settled = recover(&scratch);
    assert!(settled.put_back.is_empty(), "{settled:?}");
    assert!(archived(&scratch, b"old"));
}

/// A note that another user put there while `.licketysync` was open to them,
/// and that only they can read, stops nothing: it is none, and is removed.
#[test]
#[cfg(unix)]
fn another_users_note_is_none() {
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.file(&hidden("held/h9"), b"theirs");
    scratch.file(&hidden("held/h9.note"), &scratch.note("f"));
    scratch.chmod(&hidden("held/h9.note"), 0o000);
    fault::make_foreign(Some(Scratch::inode(&scratch.at(&hidden("held/h9.note")))));
    let settled = recover(&scratch);
    fault::make_foreign(None);
    assert!(settled.stuck.is_empty(), "{settled:?}");
    assert!(matches!(
        settled.archived[..],
        [Archived { path: None, .. }]
    ));
    assert_no_leftovers(&scratch, "its note too");
}

/// What is held without a note, and cannot be archived, puts no path in
/// doubt: the others change as ever.
#[test]
#[cfg(unix)]
fn what_is_stuck_without_a_note_stops_no_other_path() {
    if as_root() {
        return;
    }
    let scratch = Scratch::new();
    recover(&scratch);
    // A directory closed to this user cannot be moved to another.
    scratch.dir(&hidden("held/h9"));
    scratch.file(&hidden("held/h9/inside"), b"theirs");
    scratch.chmod(&hidden("held/h9"), 0o000);
    let (mut writer, settled) = Writer::open(root(&scratch), NOW).unwrap();
    let stuck = settled.stuck.iter().map(|s| (&*s.held, &s.origin));
    assert_eq!(stuck.collect::<Vec<_>>(), [("h9", &Origin::None)]);
    let mut new = staged(&mut writer, b"new").unwrap();
    let trash = Versioning::TrashCan;
    let placed = writer.put(&ip("f"), &mut new, ATTRIBUTES, None, trash, NOW);
    let removed = writer.remove(&ip("f"), &placed.unwrap().entry, trash, NOW);
    scratch.chmod(&hidden("held/h9"), 0o700);
    assert!(matches!(removed, Ok(Old::Archived(_))), "{removed:?}");
}

/// A lasting refusal to look at the held names ends the search for a free
/// one.
#[test]
#[cfg(unix)]
fn held_names_that_cannot_be_looked_at_are_an_error() {
    if as_root() {
        return;
    }
    let act = Act::Remove(Versioning::TrashCan);
    let scratch = act.scratch();
    recover(&scratch);
    scratch.chmod(".licketysync/held", 0o600);
    let got = run(act, &scratch);
    scratch.chmod(".licketysync/held", 0o700);
    assert!(matches!(got, Err(WriteError::Denied)), "{got:?}");
    assert_eq!(scratch.read("d/f.txt").unwrap(), b"old");
}

/// A directory never shows at its path with another mode than asked, not
/// even when that cannot be set or a crash comes between.
#[test]
fn a_directory_appears_with_its_mode_or_not_at_all() {
    let make = |scratch: &Scratch| {
        let (mut writer, _) = Writer::open(root(scratch), NOW)?;
        writer.make_dir(&ip("d"), Some(0o750))
    };
    let new = || {
        let scratch = Scratch::new();
        root(&scratch);
        scratch
    };
    both_ways(|| {
        let scratch = new();
        let steps = calls(|| {
            make(&scratch).unwrap();
        });
        for step in 0..steps {
            let scratch = new();
            assert!(crash_at(step, || {
                make(&scratch).unwrap();
            }));
            let there = Scratch::present(&scratch.at("d"));
            assert!(!there || scratch.mode("d") == kept(0o750), "crash {step}");
            recover(&scratch);
            assert!(!Scratch::present(&scratch.at(".licketysync/tmp/t0")));
        }
        let scratch = new();
        let hook = |op| match op {
            fault::Op::Describe => Err(Errno::IO),
            _ => Ok(()),
        };
        let got = fault::with(hook, || make(&scratch));
        assert!(matches!(got, Err(WriteError::Io(_))), "{got:?}");
        assert!(!Scratch::present(&scratch.at("d")));
        assert_eq!(make(&scratch).unwrap().mode, kept(0o750));
    });
}

/// Another user who can write in a shared folder puts the person's private
/// directory at the name of the one being made, at any step: its mode stays.
#[test]
fn tm_4_making_a_directory_never_changes_another_that_takes_its_name() {
    both_ways(|| {
        let new = || {
            let scratch = Scratch::new();
            scratch.dir("private");
            scratch.file("private/inside", b"theirs");
            scratch.chmod("private", 0o700);
            root(&scratch);
            scratch
        };
        let make = |scratch: &Scratch| {
            let (mut writer, _) = Writer::open(root(scratch), NOW)?;
            writer.make_dir(&ip("new"), Some(0o777))
        };
        let scratch = new();
        let steps = calls(|| {
            make(&scratch).unwrap();
        });
        for step in 0..steps {
            let scratch = new();
            let (private, at) = (scratch.at("private"), scratch.at("new"));
            let aside = scratch.at("aside");
            let swap = move || {
                if Scratch::present(&at) {
                    Scratch::rename_paths(&at, &aside);
                }
                Scratch::rename_paths(&private, &at);
            };
            let got = race_at(step, swap, || make(&scratch));
            assert_eq!(scratch.mode("new"), kept(0o700), "before {step}: {got:?}");
            assert_eq!(scratch.read("new/inside").unwrap(), b"theirs");
        }
    });
}

#[test]
#[cfg(unix)]
fn only_the_directory_expected_gets_another_mode() {
    let scratch = Scratch::new();
    scratch.file("f", b"");
    scratch.dir("d");
    scratch.chmod("d", 0o3700);
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let before = entry(&root, "d").unwrap();
    // Its set-group-ID and sticky bits stay, and its owner's.
    let after = writer.set_dir_mode(&ip("d"), &before, 0o4055).unwrap();
    assert_eq!((after.id, after.mode), (before.id, 0o3755));
    let file = entry(&root, "f").unwrap();
    for (path, expect) in [
        ("d", &before),
        ("f", &file),
        ("f", &after),
        ("no/d", &after),
    ] {
        let got = writer.set_dir_mode(&ip(path), expect, 0o777);
        assert!(
            matches!(got, Err(WriteError::Changed(_))),
            "{path}: {got:?}"
        );
    }
    assert_eq!(scratch.mode("d"), 0o3755);
    // Swapped in the last moment: refused through the directory's descriptor.
    let (dir, name) = root.parent(&ip("d"), Create::No).unwrap();
    let got = dir.change_dir_mode(&name, &before, 0o777, root.marker());
    assert!(matches!(got, Err(ResolveError::Changed)), "{got:?}");
}

/// A file system that calls every name taken ends the search for a free one.
#[test]
fn a_search_for_a_free_name_ends() {
    let act = Act::Remove(Versioning::TrashCan);
    for taken in [fault::Op::Create, fault::Op::Rename] {
        let scratch = act.scratch();
        let hook = move |op| {
            if op == taken {
                Err(Errno::EXIST)
            } else {
                Ok(())
            }
        };
        let got = fault::with(hook, || run(act, &scratch));
        assert!(
            matches!(&got, Err(WriteError::Io(e)) if e.kind() == ErrorKind::AlreadyExists),
            "{taken:?}: {got:?}"
        );
        assert_eq!(scratch.read("d/f.txt").unwrap(), b"old");
        assert_no_leftovers(&scratch, "no free name");
    }
}

/// The calls `body` makes that change the disk, in order.
fn ops(body: impl FnOnce()) -> Vec<fault::Op> {
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    let hook = move |op| {
        log.borrow_mut().push(op);
        Ok(())
    };
    fault::with(hook, body);
    seen.take()
}

/// A crash takes away a directory whose name was not flushed, with every
/// flushed file in it: each one made, the hidden ones too, is flushed before
/// anything else happens.
#[test]
fn a_directory_made_on_the_way_is_flushed_before_it_is_used() {
    let scratch = Scratch::new();
    let made = ops(|| {
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let path = ip("a/b/c.txt");
        let mut new = staged(&mut writer, b"new").unwrap();
        let placed = writer
            .put(&path, &mut new, ATTRIBUTES, None, Versioning::TrashCan, NOW)
            .unwrap();
        writer
            .remove(&path, &placed.entry, Versioning::TrashCan, NOW)
            .unwrap();
        writer.make_dir(&ip("e/f"), None).unwrap();
    });
    let after: Vec<_> = made
        .iter()
        .zip(made.iter().skip(1))
        .filter(|(op, _)| **op == fault::Op::MakeDir)
        .map(|(_, next)| *next)
        .collect();
    // The hidden directory, tmp, held, archive, a, a/b, the archive's a and
    // a/b, and e; e/f itself is made out of sight, and flushed with its mode.
    let mut expected = [fault::Op::SyncDir; 10];
    expected[9] = fault::Op::Describe;
    assert_eq!(after, expected);
}

/// A directory that took the name of a flushed one, removed since, is not
/// flushed itself: a power cut could take it away with what is placed in it.
#[test]
fn another_directory_at_a_flushed_ones_name_is_flushed() {
    let scratch = Scratch::new();
    let (mut writer, _) = Writer::open(root(&scratch), NOW).unwrap();
    let mut place = |path: &str| {
        let mut new = staged(&mut writer, b"new").unwrap();
        let trash = Versioning::TrashCan;
        writer
            .put(&ip(path), &mut new, ATTRIBUTES, None, trash, NOW)
            .unwrap();
    };
    place("a/f");
    let top = Scratch::inode(&scratch.root());
    scratch.dir("new");
    // One the writer never saw, then the first again, moved back.
    for (from, to, path) in [("new", "was", "a/g"), ("was", "gone", "a/h")] {
        scratch.rename("a", to);
        scratch.rename(from, "a");
        let made = fault::recorded(|| place(path));
        let flushed = |change: &_| matches!(change, fault::Change::SyncDir { dir } if *dir == top);
        assert!(made.iter().any(flushed), "{path}: {made:?}");
    }
}

/// The deepest path a record can have costs one walk down, and what is
/// remembered of it is bounded.
#[test]
#[cfg(unix)]
fn a_very_deep_path_costs_one_walk_and_little_memory() {
    let scratch = Scratch::new();
    let (mut writer, _) = Writer::open(root(&scratch), NOW).unwrap();
    let levels = 2047;
    let path = ip(&("a/".repeat(levels) + "b"));
    let mut new = staged(&mut writer, b"new").unwrap();
    let trash = Versioning::TrashCan;
    let before = fault::steps();
    let placed = writer.put(&path, &mut new, ATTRIBUTES, None, trash, NOW);
    let steps = fault::steps() - before;
    // One look for each, and one to make it.
    assert!(steps <= 2 * levels, "{steps}");
    assert!(writer.flushed.0.len() <= Flushed::MOST);
    let entry = placed.unwrap().entry;
    // The archive's directories are remembered too.
    writer.remove(&path, &entry, trash, NOW).unwrap();
    assert!(writer.flushed.0.len() <= Flushed::MOST);
    flatten(&scratch.root());
    flatten(&scratch.at(&hidden(ARCHIVE)));
}

/// A directory whose name could not be flushed is not left for the next
/// attempt to take for a flushed one.
#[test]
fn a_directory_that_cannot_be_flushed_is_not_left() {
    let scratch = Scratch::new();
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let mut new = staged(&mut writer, b"new").unwrap();
    let refuse = |op| {
        if op == fault::Op::SyncDir {
            Err(Errno::IO)
        } else {
            Ok(())
        }
    };
    let got = fault::with(refuse, || {
        writer.put(
            &ip("a/f"),
            &mut new,
            ATTRIBUTES,
            None,
            Versioning::TrashCan,
            NOW,
        )
    });
    assert!(matches!(got, Err(WriteError::Io(_))), "{got:?}");
    assert!(!Scratch::present(&scratch.at("a")));
    writer
        .put(
            &ip("a/f"),
            &mut new,
            ATTRIBUTES,
            None,
            Versioning::TrashCan,
            NOW,
        )
        .unwrap();
    // One asked for by name is flushed out of sight first.
    let got = fault::with(refuse, || writer.make_dir(&ip("d"), None));
    assert!(matches!(got, Err(WriteError::Io(_))), "{got:?}");
    assert!(!Scratch::present(&scratch.at("d")));
    writer.make_dir(&ip("d"), None).unwrap();
}

/// A record with no mode, from a system that has none, never opens a file
/// that was its owner's alone to others.
#[test]
#[cfg(unix)]
fn a_record_with_no_mode_keeps_the_replaced_files() {
    both_ways(|| {
        let scratch = Act::KeepMode.scratch();
        scratch.file("theirs", b"");
        let system = scratch.mode("theirs");
        assert_ne!(system, 0o600);
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let mut new = staged(&mut writer, b"new").unwrap();
        // Saved in between: the place fails once the mode is set.
        let old = entry(&root, "d/f.txt").unwrap();
        scratch.file("saving", b"theirs");
        let (from, to) = (scratch.at("saving"), scratch.at("d/f.txt"));
        let mut save = Some(move || Scratch::rename_paths(&from, &to));
        let hook = move |op| {
            if op == fault::Op::Rename
                && let Some(save) = save.take()
            {
                save();
            }
            Ok(())
        };
        let trash = Versioning::TrashCan;
        let path = ip("d/f.txt");
        let got = fault::with(hook, || {
            writer.put(&path, &mut new, NO_MODE, Some(&old), trash, NOW)
        });
        assert!(matches!(got, Err(WriteError::Changed(_))), "{got:?}");
        assert_eq!(scratch.mode(".licketysync/tmp/t0"), 0o600);
        // It can still be placed where nothing is, with the default again.
        let placed = writer
            .put(&ip("d/new"), &mut new, NO_MODE, None, trash, NOW)
            .unwrap();
        assert_eq!(placed.entry.mode, system);
        // Of another file's mode only the nine permission bits are taken.
        scratch.chmod("d/f.txt", 0o4640);
        let old = entry(&root, "d/f.txt").unwrap();
        let mut new = staged(&mut writer, b"new").unwrap();
        let placed = writer
            .put(&path, &mut new, NO_MODE, Some(&old), trash, NOW)
            .unwrap();
        assert_eq!(
            (placed.entry.mode, placed.entry.mtime),
            (0o640, ATTRIBUTES.mtime)
        );
        assert_eq!(entry(&root, "d/f.txt"), Some(placed.entry));
    });
}

/// The bits a file's group had are for that group: the new file gets it, or
/// its own group and everyone else get only what both had. The same for a new file and a
/// new directory where the directory passes its group on.
#[test]
#[cfg(unix)]
fn a_group_keeps_its_file_and_no_other_group_gets_it() {
    let scratch = Scratch::new();
    let Some(board) = scratch.other_group() else {
        // This user has one group only: nothing to test with.
        return;
    };
    for refuse in [false, true] {
        let scratch = Scratch::new();
        scratch.file("old", b"old");
        scratch.chgrp("old", board);
        scratch.chmod("old", 0o640);
        scratch.dir("shared");
        scratch.chgrp("shared", board);
        scratch.chmod("shared", 0o2770);
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let hook = move |op| match op {
            fault::Op::Group if refuse => Err(Errno::PERM),
            _ => Ok(()),
        };
        fault::with(hook, || {
            for (path, attributes) in [("old", NO_MODE), ("shared/new", ATTRIBUTES)] {
                let expect = entry(&root, path);
                let mut new = staged(&mut writer, b"new").unwrap();
                let path = ip(path);
                writer
                    .put(
                        &path,
                        &mut new,
                        attributes,
                        expect.as_ref(),
                        Versioning::Off,
                        NOW,
                    )
                    .unwrap();
            }
            writer.make_dir(&ip("shared/dir"), Some(0o770)).unwrap();
        });
        let (file, dir) = if refuse {
            (0o600, 0o700)
        } else {
            (0o640, 0o2770)
        };
        for (path, mode) in [("old", file), ("shared/new", file), ("shared/dir", dir)] {
            assert_eq!(scratch.mode(path), mode, "{path}, refused: {refuse}");
            assert_eq!(scratch.group(path) == board, !refuse, "{path}");
        }
    }
}

/// `made`, with a move by a hard link counted as the rename it stands for:
/// the link is flushed, then the old name removed, then that is flushed. It is
/// the only way on some file systems, and the tests can run on one.
fn as_renames(made: &[fault::Op]) -> Vec<fault::Op> {
    use fault::Op::{Link, Remove, Rename, SyncDir};
    let by_link = [Rename, Link, SyncDir, Remove, SyncDir];
    let (mut rest, mut plain) = (made, Vec::new());
    while let [first, after @ ..] = rest {
        plain.push(*first);
        rest = rest.strip_prefix(&by_link).unwrap_or(after);
    }
    plain
}

/// Every call that changes the disk or waits for it, in order: what a later
/// step relies on is flushed before it.
#[test]
fn every_step_is_flushed_before_the_next_relies_on_it() {
    use fault::Op::{Create, Describe, MakeDir, Remove, Rename, SyncDir, SyncFile, Write};
    // `tmp`, `held` and `archive`, then the hidden directory and the root.
    let own = [MakeDir, SyncDir, MakeDir, SyncDir, MakeDir, SyncDir];
    let opened = [&own[..], &[SyncDir, SyncDir]].concat();
    let stage = [Create, Write];
    let dir_staged = [MakeDir, Describe, SyncDir];
    // The new file whole, before anything moves.
    let whole = [Describe, SyncFile];
    let archive_made = [MakeDir, SyncDir];
    // The note, its name, the old file in held/.
    let hold = [Create, Write, SyncFile, Rename, SyncDir, Rename, SyncDir];
    let place = [Rename, SyncDir];
    // The change at the path was flushed: the old file is never to go back.
    let mark = [Rename, SyncDir];
    // The bytes too, which the program that saved them may not have flushed.
    let archive = [SyncFile, Rename, SyncDir, Remove, Remove];
    let discard = [Remove, Remove, Remove];
    let expected: [&[&[fault::Op]]; 8] = [
        // Its directory, the first time in a run.
        &[&opened, &stage, &[SyncDir], &whole, &place],
        &[
            &opened,
            &stage,
            &whole,
            &archive_made,
            &hold,
            &place,
            &mark,
            &archive,
        ],
        &[&opened, &stage, &whole, &hold, &place, &mark, &discard],
        &[&opened, &archive_made, &hold, &[SyncDir], &mark, &archive],
        &[&opened, &hold, &[SyncDir], &mark, &discard],
        &[
            &opened,
            &stage,
            &whole,
            &archive_made,
            &hold,
            &place,
            &mark,
            &archive,
        ],
        &[
            &opened,
            &dir_staged,
            &archive_made,
            &hold,
            &place,
            &mark,
            &archive,
        ],
        // An empty directory is removed, not archived.
        &[&opened, &stage, &whole, &hold, &place, &mark, &discard],
    ];
    for refused in REFUSED {
        refuse_flags(refused);
        for (act, expected) in ACTS.into_iter().zip(expected) {
            let scratch = act.scratch();
            let made = as_renames(&ops(|| run(act, &scratch).unwrap()));
            assert_eq!(made, expected.concat(), "{act:?}, {refused}");
        }
    }
    refuse_flags(false);
    let scratch = Scratch::new();
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(root, NOW).unwrap();
    let made = ops(|| {
        writer.make_dir(&ip("d"), None).unwrap();
        writer.remove_dir(&ip("d")).unwrap();
    });
    // Its mode is flushed too, before it is moved to its path.
    let expected = [MakeDir, Describe, SyncDir, Rename, SyncDir, Remove, SyncDir];
    assert_eq!(made, expected);
}

/// Putting a file back is flushed before its note goes, and so is what has
/// taken its path before it goes to the archive.
#[test]
fn a_file_put_back_or_given_up_is_flushed_before_its_note_goes() {
    use fault::Op::{Remove, Rename, SyncDir, SyncFile};
    // Refused at the third rename: the note, the old file, then the new one.
    let act = Act::Replace(Versioning::Off);
    let scratch = act.scratch();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    let mut renames = 0;
    let hook = move |op| {
        renames += usize::from(op == Rename);
        if renames >= 3 {
            log.borrow_mut().push(op);
        }
        if op == Rename && renames == 3 {
            return Err(Errno::NOSPC);
        }
        Ok(())
    };
    let got = fault::with(hook, || run(act, &scratch));
    assert!(matches!(got, Err(WriteError::NoSpace)), "{got:?}");
    let seen = as_renames(&seen.take());
    assert_eq!(seen, [Rename, Rename, SyncDir, Remove, Remove]);

    let settle = |at_path: bool| {
        let scratch = Scratch::new();
        recover(&scratch);
        scratch.dir(".licketysync/archive");
        scratch.file(".licketysync/held/h0", b"old");
        scratch.file(".licketysync/held/h0.note", &scratch.note("f"));
        if at_path {
            scratch.file("f", b"new");
        }
        as_renames(&ops(|| {
            recover(&scratch);
        }))
    };
    assert_eq!(settle(false)[2..], [Rename, SyncDir, Remove, Remove]);
    let given_up = [
        SyncDir, Rename, SyncDir, SyncFile, Rename, SyncDir, Remove, Remove,
    ];
    assert_eq!(settle(true)[2..], given_up);
}

/// A note without its file: a run that ended may have moved the file to the
/// archive and not flushed that, so it is flushed before the note goes.
#[test]
fn a_note_goes_once_the_archive_is_flushed() {
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.dir("d");
    scratch.dir(&hidden("archive/d"));
    scratch.file(&hidden("archive/d/f~20261224-153012.txt"), b"old");
    scratch.file(&hidden("held/h0.old"), b"d/f.txt");
    let dirs = ["d", &hidden("archive"), &hidden("archive/d")].map(|dir| scratch.at(dir));
    let made = fault::recorded(|| {
        recover(&scratch);
    });
    let gone = made
        .iter()
        .position(|change| matches!(change, fault::Change::Remove { .. }))
        .unwrap();
    for path in dirs {
        let dir = Scratch::inode(&path);
        let flushed = |change: &_| matches!(change, fault::Change::SyncDir { dir: d } if *d == dir);
        assert!(made[..gone].iter().any(flushed), "{path:?}: {made:?}");
    }
}

/// A file whose replacement is in place is never put back, whatever becomes
/// of the replacement: not after the archive refused it, nor after a crash
/// just before it was archived.
#[test]
fn a_file_replaced_and_then_deleted_does_not_come_back() {
    let act = Act::Replace(Versioning::TrashCan);
    for (refused, crash) in [(1..99, false), (2..99, false), (2..3, true)] {
        let scratch = act.scratch();
        let path = scratch.at("d/f.txt");
        let context = format!("{refused:?}, {crash}");
        let mut renames = 0;
        // Counts from the first rename once the new file is in place.
        let hook = move |op| {
            if op == fault::Op::Rename && Scratch::holds(&path, b"new") {
                renames += 1;
                if refused.contains(&renames) {
                    if crash {
                        resume_unwind(Box::new(Crash));
                    }
                    return Err(Errno::NOSPC);
                }
            }
            Ok(())
        };
        let ran = catch_unwind(AssertUnwindSafe(|| {
            fault::with(hook, || run(act, &scratch).unwrap());
        }));
        assert_eq!(ran.is_err(), crash, "{context}");
        assert_eq!(scratch.read("d/f.txt").unwrap(), b"new", "{context}");
        scratch.remove("d/f.txt");
        let settled = recover(&scratch);
        assert_eq!(settled.put_back, [], "{context}");
        assert_eq!(scratch.read("d/f.txt"), None, "{context}");
        assert!(archived(&scratch, b"old"), "{context}");
        assert_no_leftovers(&scratch, &context);
    }
}

/// Settling after a place that could not be flushed: while the path cannot
/// be flushed, the old file stays held, to go back if the new one is lost.
#[test]
fn settling_flushes_the_path_before_it_gives_a_file_up() {
    let act = Act::Replace(Versioning::TrashCan);
    let scratch = act.scratch();
    let path = scratch.at("d/f.txt");
    let hook = move |op| {
        if op == fault::Op::SyncDir && Scratch::holds(&path, b"new") {
            Err(Errno::IO)
        } else {
            Ok(())
        }
    };
    let got = fault::with(hook, || run(act, &scratch));
    assert!(matches!(got, Err(WriteError::NotFlushed(_))), "{got:?}");
    // The flushes at the start of a run succeed, of its own directories.
    let mut flushes = 0;
    let refuse = move |op| {
        flushes += usize::from(op == fault::Op::SyncDir);
        if op == fault::Op::SyncDir && flushes > 2 {
            Err(Errno::IO)
        } else {
            Ok(())
        }
    };
    let settled = fault::with(refuse, || recover(&scratch));
    assert_eq!(settled.stuck.len(), 1, "{settled:?}");
    scratch.remove("d/f.txt");
    assert_eq!(recover(&scratch).put_back, [ip("d/f.txt")]);
    assert_eq!(scratch.read("d/f.txt").unwrap(), b"old");
}

/// Two saves, one just before the old file moves and one before that save
/// goes back: with versioning off too, the first is in the archive.
#[test]
fn two_saves_in_a_row_are_both_kept() {
    both_ways(|| {
        for act in [Act::Replace(Versioning::Off), Act::Remove(Versioning::Off)] {
            let scratch = act.scratch();
            scratch.file("one", b"one");
            scratch.file("two", b"two");
            let mut saves = [scratch.at("one"), scratch.at("two")].into_iter();
            let to = scratch.at("d/f.txt");
            let mut renames = 0;
            let hook = move |op| {
                renames += usize::from(op == fault::Op::Rename);
                if op == fault::Op::Rename && matches!(renames, 2 | 3) {
                    Scratch::rename_paths(&saves.next().unwrap(), &to);
                }
                Ok(())
            };
            let got = fault::with(hook, || run(act, &scratch));
            assert!(matches!(got, Err(WriteError::Changed(_))), "{got:?}");
            assert_eq!(scratch.read("d/f.txt").unwrap(), b"two");
            assert!(archived(&scratch, b"one"), "{act:?}");
        }
    });
}

/// The archive's directory could not be flushed: a crash may still bring the
/// file back, so the deletion is not reported as done.
#[test]
fn a_deletion_whose_archive_is_not_flushed_is_an_error() {
    both_ways(|| {
        let act = Act::Remove(Versioning::TrashCan);
        let scratch = act.scratch();
        let archived = scratch.at(&hidden(&format!("archive/{ARCHIVED}")));
        let hook = move |op| {
            if op == fault::Op::SyncDir && Scratch::present(&archived) {
                Err(Errno::IO)
            } else {
                Ok(())
            }
        };
        let got = fault::with(hook, || run(act, &scratch));
        assert!(matches!(got, Err(WriteError::NotFlushed(_))), "{got:?}");
        // The note stays, for the crash.
        assert_eq!(scratch.files_beneath(&hidden(HELD)).len(), 1);
        recover(&scratch);
        assert_no_leftovers(&scratch, "settled");
    });
}

#[test]
fn a_directory_the_person_deleted_is_not_made_again_for_an_edit() {
    let scratch = Act::Replace(Versioning::TrashCan).scratch();
    let root = root(&scratch);
    let old = entry(&root, "d/f.txt").unwrap();
    let (mut writer, _) = Writer::open(root, NOW).unwrap();
    let mut new = staged(&mut writer, b"new").unwrap();
    Scratch::rename_paths(&scratch.at("d"), &scratch.at("gone"));
    let path = ip("d/f.txt");
    let got = writer.put(
        &path,
        &mut new,
        ATTRIBUTES,
        Some(&old),
        Versioning::TrashCan,
        NOW,
    );
    assert!(matches!(got, Err(WriteError::Changed(_))), "{got:?}");
    let got = writer.place_dir(&path, None, Some(&old), Versioning::TrashCan, NOW);
    assert!(matches!(got, Err(WriteError::Changed(_))), "{got:?}");
    assert!(!Scratch::present(&scratch.at("d")));
}

/// Recovery does not make a directory the person removed either: the file is
/// in the archive.
#[test]
fn a_held_file_whose_directory_is_gone_is_archived() {
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.file(".licketysync/held/h0", b"theirs");
    scratch.file(".licketysync/held/h0.note", &scratch.note("d/f.txt"));
    let settled = recover(&scratch);
    let archived = Archived {
        path: Some(ip("d/f.txt")),
        to: Some(ARCHIVED.to_owned()),
        why: Why::NoDirectory,
    };
    assert_eq!(settled.archived, [archived]);
    assert!(!Scratch::present(&scratch.at("d")));
}

/// A crash at any step, and then the directory is another one, or the same after
/// a while elsewhere: what was held goes back to both, but to the other, which it
/// never was in, for this user alone; so to either where the file system does not
/// say when a directory was made.
#[test]
fn what_is_held_goes_back_to_another_directory_for_this_user_alone() {
    for act in ACTS {
        let mut held = 0;
        for n in 0..=steps_of(act) {
            for (same, told) in [(true, true), (false, true), (true, false), (false, false)] {
                fault::hide_births(!told);
                let scratch = act.scratch();
                scratch.chmod("d", 0o755);
                let left = scratch.at("d/f.txt");
                if act != Act::New {
                    scratch.chmod("d/f.txt", 0o755);
                }
                crash_at(n, || run(act, &scratch).unwrap());
                if Scratch::present(&left) || act == Act::New {
                    continue;
                }
                let is_held = |name: &str| {
                    let there = Scratch::present(&scratch.at(&hidden(&format!("held/{name}"))));
                    there && Scratch::present(&scratch.at(&hidden(&format!("held/{name}.note"))))
                };
                let waits = (0..4).any(|n| is_held(&format!("h{n}")));
                let away = scratch.outside().join("d");
                Scratch::rename_paths(&scratch.at("d"), &away);
                if same {
                    Scratch::rename_paths(&away, &scratch.at("d"));
                } else {
                    scratch.dir("d");
                }
                let settled = recover(&scratch);
                fault::hide_births(false);
                let context = format!("{act:?}, {n}, {same}, {told}: {settled:?}");
                assert_no_leftovers(&scratch, &context);
                assert_eq!(Scratch::present(&left), waits, "{context}");
                if !waits {
                    continue;
                }
                held += 1;
                assert_eq!(settled.put_back, [ip("d/f.txt")], "{context}");
                assert!(settled.archived.is_empty(), "{context}");
                if act != Act::DirToFile {
                    assert_eq!(scratch.read("d/f.txt").unwrap(), b"old", "{context}");
                }
                #[cfg(unix)]
                {
                    let mode = if same && told { 0o755 } else { 0o700 };
                    assert_eq!(scratch.mode("d/f.txt"), mode, "{context}");
                }
            }
        }
        assert!(act == Act::New || held > 1, "{act:?}: {held}");
    }
}

/// A note that does not say which directory, as where the system does not know
/// when one was made, or that says another than there is.
#[test]
#[cfg(unix)]
fn a_file_whose_directory_cannot_be_told_from_another_goes_back_for_this_user_alone() {
    let scratch = Scratch::new();
    recover(&scratch);
    let right = scratch.note("f.txt");
    let text = std::str::from_utf8(&right).unwrap();
    let (path, within) = text.split_once('\0').unwrap();
    let mut numbers = within.split(' ').map(|n| n.parse::<u128>().unwrap());
    let [ino, secs, nanos] = std::array::from_fn(|_| numbers.next().unwrap());
    let longest = format!("{} {} {}", u128::MAX, i64::MIN, u32::MAX);
    for (note, mode) in [
        (path.to_owned(), 0o600),
        (format!("{path}\0"), 0o600),
        (format!("{path}\0{} {secs} {nanos}", ino + 1), 0o600),
        (format!("{path}\0{ino} {} {nanos}", secs + 1), 0o600),
        (format!("{path}\0{ino} {secs} {}", nanos + 1), 0o600),
        (format!("{text}\0"), 0o600),
        (format!("{path}\0{longest}"), 0o600),
        (text.to_owned(), 0o644),
    ] {
        scratch.file(&hidden("held/h0"), b"theirs");
        scratch.chmod(&hidden("held/h0"), 0o644);
        scratch.file(&hidden("held/h0.note"), note.as_bytes());
        assert_eq!(recover(&scratch).put_back, [ip("f.txt")], "{note:?}");
        assert_eq!(scratch.read("f.txt").unwrap(), b"theirs", "{note:?}");
        assert_eq!(scratch.mode("f.txt"), mode, "{note:?}");
        scratch.remove("f.txt");
    }
}

/// So at every step of putting it back, and that is on the disk before the file
/// is where others may find it.
#[test]
#[cfg(unix)]
fn a_file_is_this_users_alone_before_it_goes_to_another_directory() {
    let held = || {
        let scratch = Scratch::new();
        recover(&scratch);
        scratch.file(&hidden("held/h0"), b"old");
        scratch.chmod(&hidden("held/h0"), 0o644);
        scratch.file(&hidden("held/h0.note"), b"f");
        scratch
    };
    // What a start does to the file.
    let recorded = |scratch: &Scratch, node: u64| -> Vec<String> {
        let made = fault::recorded(|| {
            recover(scratch);
        });
        let of_it = |change: &fault::Change| match change {
            fault::Change::Mode { node: n, mode } => (*n == node).then(|| format!("{mode:o}")),
            fault::Change::SyncFile { node: n } => (*n == node).then(|| "flushed".into()),
            // The rename, or the hard link where the file system refuses it.
            fault::Change::Move { node: n, .. } | fault::Change::Link { node: n, .. } => {
                (*n == node).then(|| "moved".into())
            }
            _ => None,
        };
        made.iter().filter_map(of_it).collect()
    };
    let steps = calls(|| {
        recover(&held());
    });
    let mut again = 0;
    for n in 0..=steps {
        let scratch = held();
        let node = Scratch::inode(&scratch.at(&hidden("held/h0")));
        crash_at(n, || {
            recover(&scratch);
        });
        if Scratch::present(&scratch.at("f")) {
            assert_eq!(scratch.mode("f"), 0o600, "{n}");
        } else {
            let narrowed = scratch.mode(&hidden("held/h0")) == 0o600;
            again += usize::from(narrowed);
            let steps = recorded(&scratch, node);
            let all = ["600", "flushed", "moved"];
            assert_eq!(steps, all[usize::from(narrowed)..], "{n}");
        }
        recover(&scratch);
        assert_eq!(scratch.read("f").unwrap(), b"old", "{n}");
        assert_eq!(scratch.mode("f"), 0o600, "{n}");
    }
    assert!(again > 0);
}

/// It waits while its mode cannot be changed for a reason that may pass; a file
/// system that keeps no modes gives it the one that it gives every file.
#[test]
#[cfg(unix)]
fn a_file_whose_mode_cannot_be_changed_waits_unless_its_file_system_keeps_none() {
    for (error, waits) in [(Errno::IO, true), (Errno::PERM, false)] {
        let scratch = Scratch::new();
        recover(&scratch);
        scratch.file(&hidden("held/h0"), b"old");
        scratch.chmod(&hidden("held/h0"), 0o644);
        scratch.file(&hidden("held/h0.note"), b"f");
        let refuse = move |op| match op {
            fault::Op::Describe => Err(error),
            _ => Ok(()),
        };
        let settled = fault::with(refuse, || recover(&scratch));
        assert_eq!(settled.stuck.len(), usize::from(waits), "{settled:?}");
        assert_eq!(Scratch::present(&scratch.at("f")), !waits, "{error}");
        recover(&scratch);
        let mode = if waits { 0o600 } else { 0o644 };
        assert_eq!(scratch.mode("f"), mode, "{error}");
    }
}

/// One that cannot be made this user's alone does not go to a directory that may
/// be another: one with a second name, whose mode is that one's too, another
/// user's, one that its owner may not read, and a link.
#[test]
#[cfg(unix)]
fn what_cannot_be_made_this_users_alone_goes_back_only_where_it_was() {
    for (how, own) in (0..4).flat_map(|how| [(how, true), (how, false)]) {
        if how == 2 && as_root() {
            continue;
        }
        let scratch = Scratch::new();
        recover(&scratch);
        let held = hidden("held/h0");
        if how == 3 {
            scratch.link(&held, &scratch.outside());
        } else {
            scratch.file(&held, b"old");
            scratch.chmod(&held, if how == 2 { 0o044 } else { 0o644 });
        }
        match how {
            0 => scratch.hard_link(&held, "elsewhere"),
            1 => fault::make_foreign(Some(Scratch::inode(&scratch.at(&held)))),
            _ => {}
        }
        let note = if own { scratch.note("f") } else { b"f".into() };
        scratch.file(&hidden("held/h0.note"), &note);
        let settled = recover(&scratch);
        fault::make_foreign(None);
        assert_eq!(Scratch::present(&scratch.at("f")), own, "{how}");
        if own {
            assert_eq!(settled.put_back, [ip("f")], "{how}");
            continue;
        }
        let [told] = &settled.archived[..] else {
            panic!("{how}: {settled:?}");
        };
        assert_eq!((told.why, &told.path), (Why::NoDirectory, &Some(ip("f"))));
        if how == 0 {
            assert_eq!(scratch.mode("elsewhere"), 0o644);
        }
    }
}

/// One that is its owner's alone already goes back as it is, with a second name
/// too, and where its owner may not read it.
#[test]
#[cfg(unix)]
fn what_is_this_users_alone_already_goes_back_as_it_is() {
    for mode in [0o600, 0o200, 0o000] {
        let scratch = Scratch::new();
        recover(&scratch);
        scratch.file(&hidden("held/h0"), b"old");
        scratch.hard_link(&hidden("held/h0"), "elsewhere");
        scratch.chmod("elsewhere", mode);
        scratch.file(&hidden("held/h0.note"), b"f");
        assert_eq!(recover(&scratch).put_back, [ip("f")], "{mode:o}");
        assert_eq!(scratch.mode("f"), mode);
    }
}

/// Neither where the newer one is another user's.
#[test]
#[cfg(unix)]
fn an_older_file_does_not_go_back_when_the_newer_one_is_another_users() {
    let scratch = Scratch::new();
    recover(&scratch);
    for (n, content) in [("h1", &b"older"[..]), ("h2", b"newer")] {
        scratch.file(&hidden(&format!("held/{n}")), content);
        scratch.file(&hidden(&format!("held/{n}.note")), &scratch.note("f"));
    }
    fault::make_foreign(Some(Scratch::inode(&scratch.at(&hidden("held/h2")))));
    // The older one could go back.
    let mut links = 0;
    let hook = move |op| {
        links += usize::from(op == fault::Op::Link);
        if op == fault::Op::Link && links == 1 {
            return Err(Errno::PERM);
        }
        Ok(())
    };
    refuse_flags(true);
    let settled = fault::with(hook, || recover(&scratch));
    refuse_flags(false);
    fault::make_foreign(None);
    let told: Vec<_> = settled.archived.iter().map(|a| a.why).collect();
    assert_eq!(told, [Why::OtherOwner, Why::OtherOwner], "{settled:?}");
    assert!(!Scratch::present(&scratch.at("f")));
}

/// An older file of a path never comes back once a newer one of it could not.
#[test]
#[cfg(unix)]
fn an_older_file_does_not_go_back_when_the_newer_one_could_not() {
    let scratch = Scratch::new();
    recover(&scratch);
    for (n, content) in [("h1", &b"older"[..]), ("h2", b"newer"), ("h3", b"other")] {
        scratch.file(&hidden(&format!("held/{n}")), content);
        scratch.file(&hidden(&format!("held/{n}.note")), &scratch.note("f"));
    }
    scratch.file(&hidden("held/h3.note"), &scratch.note("g"));
    // With a second name and no word of its directory, it cannot.
    scratch.hard_link(&hidden("held/h2"), "elsewhere");
    scratch.file(&hidden("held/h2.note"), b"f");
    let settled = recover(&scratch);
    assert_eq!(settled.put_back, [ip("g")]);
    let told: Vec<_> = settled.archived.iter().map(|a| (a.why, &a.path)).collect();
    let f = (Why::NoDirectory, &Some(ip("f")));
    assert_eq!(told, [f, f]);
    assert!(!Scratch::present(&scratch.at("f")));
    assert!(archived(&scratch, b"older") && archived(&scratch, b"newer"));
}

/// The newer one goes back though an older one, marked and refused before, went to
/// the archive first.
#[test]
#[cfg(unix)]
fn a_newer_file_goes_back_after_an_older_one_was_archived() {
    let mut older_first = 0;
    for refused in 0..4 {
        let scratch = Scratch::new();
        let (mut writer, _) = Writer::open(root(&scratch), NOW).unwrap();
        for (file, note) in [("h1", "h1.old"), ("h2", "h2.note")] {
            scratch.file(&hidden(&format!("held/{file}")), file.as_bytes());
            scratch.file(&hidden(&format!("held/{note}")), &scratch.note("f"));
        }
        let refuse = |op| match op {
            fault::Op::Rename => Err(Errno::ACCESS),
            _ => Ok(()),
        };
        for _ in 0..refused {
            let settled = fault::with(refuse, || writer.settle(NOW)).unwrap();
            assert_eq!(settled.stuck.len(), 2, "{settled:?}");
        }
        let node = Scratch::inode(&scratch.at(&hidden("held/h1")));
        let made = fault::recorded(|| {
            let settled = writer.settle(NOW).unwrap();
            assert_eq!(settled.put_back, [ip("f")], "{refused}: {settled:?}");
        });
        let first = made.iter().find_map(|change| match change {
            fault::Change::Move { node, .. } | fault::Change::Link { node, .. } => Some(*node),
            _ => None,
        });
        older_first += usize::from(first == Some(node));
        assert_eq!(scratch.read("f").unwrap(), b"h2", "{refused}");
    }
    assert!(older_first > 0);
}

/// A directory is flushed as one: some file systems refuse that, which is no
/// failure.
#[test]
#[cfg(unix)]
fn a_held_directory_is_flushed_as_one() {
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.dir(&hidden("held/h0"));
    scratch.file(&hidden("held/h0.note"), b"d");
    let node = Scratch::inode(&scratch.at(&hidden("held/h0")));
    let refuse = |op| match op {
        fault::Op::SyncFile => Err(Errno::INVAL),
        _ => Ok(()),
    };
    let made = fault::recorded(|| {
        let settled = fault::with(refuse, || recover(&scratch));
        assert_eq!(settled.put_back, [ip("d")]);
    });
    let flushed = |change: &_| matches!(change, fault::Change::SyncDir { dir } if *dir == node);
    assert!(made.iter().any(flushed), "{made:?}");
}

/// An empty directory that does not go back is removed, and told unless it was
/// to go.
#[test]
fn a_held_directory_that_nobody_deleted_is_told() {
    for (note, path, why) in [
        (
            Some("held/h0.note"),
            Some(ip("d/f")),
            Some(Why::NoDirectory),
        ),
        (None, None, Some(Why::NoNote)),
        (Some("held/h0.old"), None, None),
    ] {
        let scratch = Scratch::new();
        recover(&scratch);
        scratch.dir(&hidden("held/h0"));
        if let Some(note) = note {
            scratch.file(&hidden(note), b"d/f");
        }
        let settled = recover(&scratch);
        let told = why.map(|why| Archived {
            path,
            to: None,
            why,
        });
        assert_eq!(settled.archived, Vec::from_iter(told));
        assert_no_leftovers(&scratch, "directory");
    }
}

/// The longest path there can be, in a directory with the longest numbers.
#[test]
fn the_longest_note_is_read_whole() {
    let path = "a/".repeat(MAX_PATH_BYTES / 2 - 1) + "ab";
    let within = format!("\0{} {} {}", u128::MAX, i64::MIN, u32::MAX);
    assert_eq!(path.len(), MAX_PATH_BYTES);
    let note = path.clone() + &within;
    assert_eq!(note.len(), MAX_NOTE);
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.file(&hidden("held/h0"), b"theirs");
    scratch.file(&hidden("held/h0.note"), note.as_bytes());
    let settled = recover(&scratch);
    assert!(settled.stuck.is_empty(), "{:?}", settled.stuck[0].error);
    assert_eq!(settled.archived[0].path, Some(ip(&path)));
}

/// Retention counts from when the person can first find the file in the
/// archive, not from when it was held.
#[test]
fn a_file_settled_late_is_archived_under_the_time_of_settling() {
    let scratch = Act::Replace(Versioning::TrashCan).scratch();
    let path = scratch.at("d/f.txt");
    let hook = move |op| {
        if op == fault::Op::SyncDir && Scratch::holds(&path, b"new") {
            Err(Errno::IO)
        } else {
            Ok(())
        }
    };
    let got = fault::with(hook, || run(Act::Replace(Versioning::TrashCan), &scratch));
    assert!(matches!(got, Err(WriteError::NotFlushed(_))), "{got:?}");
    let secs = NOW.secs + 40 * 86_400;
    let (_, settled) = Writer::open(root(&scratch), Time { secs, nanos: 0 }).unwrap();
    let to = settled.archived[0].to.as_deref().unwrap();
    assert_eq!(settled.archived[0].why, Why::Taken);
    assert_eq!(archived_at(to.rsplit('/').next().unwrap()), Some(secs));
}

/// What a `chmod -R` on the folder opened to others is closed again before
/// it is used.
#[test]
#[cfg(unix)]
fn directories_within_the_hidden_one_are_made_private_again() {
    let act = Act::Replace(Versioning::TrashCan);
    let scratch = act.scratch();
    run(act, &scratch).unwrap();
    let own = ["archive", "archive/d", "held", "tmp"].map(hidden);
    for dir in &own {
        scratch.chmod(dir, 0o775);
    }
    run(act, &scratch).unwrap();
    for dir in &own {
        assert_eq!(scratch.mode(dir), 0o700, "{dir}");
    }
}

/// A name the archive's time makes too long for the file system gets a plain
/// one, rather than its file being stuck.
#[test]
fn a_name_too_long_for_the_file_system_is_archived_under_a_plain_one() {
    let act = Act::Remove(Versioning::TrashCan);
    let scratch = act.scratch();
    let mut renames = 0;
    // The note, the file held, the mark, then the archive.
    let hook = move |op| {
        renames += usize::from(op == fault::Op::Rename);
        if op == fault::Op::Rename && renames == 4 {
            Err(Errno::NAMETOOLONG)
        } else {
            Ok(())
        }
    };
    fault::with(hook, || run(act, &scratch).unwrap());
    let to = ".licketysync/archive/d/file~20261224-153012";
    assert_eq!(scratch.read(to).unwrap(), b"old");
    assert_no_leftovers(&scratch, "archived");
    // Every name refused: an error, and the file back at its path.
    let scratch = act.scratch();
    let mut renames = 0;
    let hook = move |op| {
        renames += usize::from(op == fault::Op::Rename);
        if op == fault::Op::Rename && (4..6).contains(&renames) {
            Err(Errno::NAMETOOLONG)
        } else {
            Ok(())
        }
    };
    let got = fault::with(hook, || run(act, &scratch));
    let refused = matches!(got, Err(WriteError::Path(ResolveError::Unstorable(_))));
    assert!(refused, "{got:?}");
    assert_eq!(scratch.read("d/f.txt").unwrap(), b"old");
}

/// Refuses every hard link with `e`, and with `unnamed` also to make a file
/// after one.
#[cfg(unix)]
fn refuse_links(unnamed: bool) -> impl FnMut(fault::Op) -> Result<(), Errno> {
    let mut linked = false;
    move |op| match op {
        fault::Op::Link => {
            linked = true;
            Err(Errno::PERM)
        }
        fault::Op::Create if linked && unnamed => Err(Errno::INVAL),
        _ => Ok(()),
    }
}

/// vfat refuses a name with the error of an unknown flag: one such name is
/// not a file system that can place nothing.
#[test]
#[cfg(unix)]
fn a_name_the_file_system_refuses_is_told_from_no_safe_move() {
    refuse_flags(true);
    for unnamed in [false, true] {
        let scratch = Scratch::new();
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(root, NOW).unwrap();
        let mut new = staged(&mut writer, b"new").unwrap();
        let trash = Versioning::TrashCan;
        let got = fault::with(refuse_links(unnamed), || {
            writer.put(&ip("a:b"), &mut new, ATTRIBUTES, None, trash, NOW)
        });
        let told = match got {
            Err(WriteError::NoSafeMove) => !unnamed,
            Err(WriteError::Path(ResolveError::Unstorable(crate::name::NameError::FileSystem))) => {
                unnamed
            }
            _ => false,
        };
        assert!(told, "{unnamed}: {got:?}");
        assert_eq!(scratch.files_beneath(&hidden(TMP)), [hidden("tmp/t0")]);
    }
    refuse_flags(false);
}

/// `fs.protected_hardlinks` refuses a link to another user's file, so it
/// cannot go back: it is archived, where the person is told of it, and not
/// stuck where only this user can reach it.
#[test]
#[cfg(unix)]
fn another_users_file_that_cannot_go_back_is_archived() {
    refuse_flags(true);
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.file(".licketysync/held/h0", b"theirs");
    fault::make_foreign(Some(Scratch::inode(&scratch.at(&hidden("held/h0")))));
    scratch.file(".licketysync/held/h0.note", &scratch.note("f.txt"));
    let settled = fault::with(refuse_links(false), || recover(&scratch));
    let to = Some("f~20261224-153012.txt".to_owned());
    let (path, why) = (Some(ip("f.txt")), Why::OtherOwner);
    assert_eq!(settled.archived, [Archived { path, to, why }]);
    assert!(settled.stuck.is_empty(), "{settled:?}");
    assert!(archived(&scratch, b"theirs"));
    let denied = WriteError::from(ResolveError::OtherOwner);
    assert!(matches!(denied, WriteError::Denied));
    fault::make_foreign(None);
    refuse_flags(false);
}

/// An edit that leaves the size and the modification time as they were still
/// changes the change time, which a move would hide: it is seen before that.
#[test]
fn an_edit_that_hides_itself_before_the_file_moves_is_seen() {
    for act in [
        Act::Replace(Versioning::Off),
        Act::Remove(Versioning::Off),
        Act::FileToDir,
    ] {
        let scratch = act.scratch();
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let old = entry(&root, "d/f.txt");
        let (at, dir) = (scratch.at("d/f.txt"), Arc::clone(&root));
        let held = scratch.at(&hidden(HELD));
        let mut edited = false;
        let hook = move |op| {
            let noted = !Scratch::is_empty_at(&held);
            if op == fault::Op::SyncDir && noted && !edited {
                edited = true;
                // Until the clock of change times has moved on.
                while entry(&dir, "d/f.txt").unwrap().ctime == old.unwrap().ctime {
                    Scratch::edit_unseen(&at, b"own");
                }
            }
            Ok(())
        };
        let got = fault::with(hook, || act.run(&mut writer, old.as_ref()));
        assert!(
            matches!(got, Err(WriteError::Changed(_))),
            "{act:?}: {got:?}"
        );
        assert_eq!(scratch.read("d/f.txt").as_deref(), Some(&b"own"[..]));
    }
}

/// A directory with something in it is never moved or removed, whether that
/// was there before or put in it as it was moved, when it goes back.
#[test]
fn a_directory_that_is_not_empty_stays() {
    both_ways(|| {
        for late in [false, true] {
            let scratch = Act::DirToFile.scratch();
            scratch.file("theirs", b"theirs");
            let (from, to) = (scratch.at("theirs"), scratch.at("d/f.txt"));
            let mut save = Some(move || Scratch::save_at(&from, &to));
            if !late {
                save.take().unwrap()();
            }
            // The first rename is the note's, just before the directory's.
            let hook = move |op| {
                if op == fault::Op::Rename {
                    assert!(late, "moved, though not empty");
                    if let Some(save) = save.take() {
                        save();
                    }
                }
                Ok(())
            };
            let got = fault::with(hook, || run(Act::DirToFile, &scratch));
            assert!(matches!(got, Err(WriteError::NotEmpty)), "{late}: {got:?}");
            assert_eq!(scratch.read("d/f.txt/inside").unwrap(), b"theirs");
            recover(&scratch);
            assert_no_leftovers(&scratch, "put back");
        }
    });
}

/// What is inside a directory is no change of the directory; its mode, and
/// another in its place, is.
#[test]
#[cfg(unix)]
fn a_directory_is_the_same_whatever_changes_inside() {
    let scratch = Scratch::new();
    scratch.dir("d");
    scratch.chmod("d", 0o755);
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let before = entry(&root, "d").unwrap();
    scratch.dir("d/sub");
    scratch.set_dir_mtime("d", 1);
    let trash = Versioning::TrashCan;
    let path = ip("d");
    let placed = writer
        .place_dir(&path, Some(0o700), Some(&before), trash, NOW)
        .unwrap();
    assert!(matches!(placed.old, Old::None));
    assert_eq!((placed.entry.id, placed.entry.mode), (before.id, 0o700));
    assert!(scratch.is_dir("d/sub"));
    let same = writer
        .place_dir(&path, None, Some(&placed.entry), trash, NOW)
        .unwrap();
    assert_eq!(same.entry.mode, 0o700);
    let got = writer.place_dir(&path, None, Some(&before), trash, NOW);
    assert!(matches!(got, Err(WriteError::Changed(_))), "{got:?}");
    // The mode aside, another directory is not the same one.
    scratch.rename("d", "was");
    scratch.dir("d");
    scratch.chmod("d", 0o700);
    let got = writer.place_dir(&path, None, Some(&placed.entry), trash, NOW);
    assert!(matches!(got, Err(WriteError::Changed(_))), "{got:?}");
}

#[test]
fn changed_says_what_is_there_now() {
    let scratch = Act::Replace(Versioning::TrashCan).scratch();
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let mut new = staged(&mut writer, b"new").unwrap();
    let old = entry(&root, "d/f.txt").unwrap();
    let trash = Versioning::TrashCan;
    let mut place = |path: &str, expect: Option<&Entry>| {
        let got = writer.put(&ip(path), &mut new, ATTRIBUTES, expect, trash, NOW);
        match got {
            Err(WriteError::Changed(now)) => now,
            got => panic!("{path}: {got:?}"),
        }
    };
    assert_eq!(place("d/f.txt", None), Now::Here(old));
    assert_eq!(place("d/gone", Some(&old)), Now::Nothing);
    assert_eq!(place("no/such", Some(&old)), Now::Nothing);
    // Saved, or replaced by a link, as the old file is moved away or the new
    // one comes: that stays, or is back.
    for (link, nth) in [(false, 2), (false, 3), (true, 2), (true, 3)] {
        scratch.remove("d/f.txt");
        scratch.file("d/f.txt", b"old");
        let expect = entry(&root, "d/f.txt").unwrap();
        scratch.file("saving", b"theirs");
        if link {
            scratch.remove("saving");
            scratch.link("saving", &scratch.outside());
        }
        let (from, to) = (scratch.at("saving"), scratch.at("d/f.txt"));
        let mut renames = 0;
        let hook = move |op| {
            renames += usize::from(op == fault::Op::Rename);
            if op == fault::Op::Rename && renames == nth {
                Scratch::rename_paths(&from, &to);
            }
            Ok(())
        };
        let now = fault::with(hook, || place("d/f.txt", Some(&expect)));
        if link {
            assert_eq!(now, Now::Other);
            assert!(scratch.is_link("d/f.txt"));
        } else {
            assert_eq!(now, Now::Here(entry(&root, "d/f.txt").unwrap()));
        }
    }
}

/// What a program puts in an empty directory after it was moved away is
/// archived, with versioning off too.
#[test]
fn what_is_put_in_a_held_directory_is_archived() {
    for versioning in [Versioning::TrashCan, Versioning::Off] {
        let scratch = Act::DirToFile.scratch();
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let mut new = staged(&mut writer, b"new").unwrap();
        let expect = entry(&root, "d/f.txt").unwrap();
        let held = scratch.at(&hidden("held"));
        let mut renames = 0;
        // The note, the directory held, then the new file.
        let hook = move |op| {
            renames += usize::from(op == fault::Op::Rename);
            if op == fault::Op::Rename && renames == 3 {
                Scratch::write_into_dirs(&held, "late", b"late");
            }
            Ok(())
        };
        let placed = fault::with(hook, || {
            let path = ip("d/f.txt");
            writer.put(&path, &mut new, ATTRIBUTES, Some(&expect), versioning, NOW)
        });
        let Old::Archived(to) = placed.unwrap().old else {
            panic!("not archived");
        };
        let late = format!("{}/{to}/late", hidden("archive"));
        assert_eq!(scratch.read(&late).unwrap(), b"late");
        assert_eq!(scratch.read("d/f.txt").unwrap(), b"new");
        assert_no_leftovers(&scratch, "archived");
    }
}

/// A file in the place of a directory has the default mode and the group of a
/// new file, not the directory's; the empty directory is removed, not
/// archived, with versioning off too.
#[test]
#[cfg(unix)]
fn a_file_takes_nothing_from_the_directory_it_replaces() {
    for versioning in [Versioning::TrashCan, Versioning::Off] {
        let scratch = Act::DirToFile.scratch();
        scratch.chmod("d/f.txt", 0o777);
        if let Some(group) = scratch.other_group() {
            scratch.chgrp("d/f.txt", group);
        }
        scratch.file("plain", b"");
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let mut new = staged(&mut writer, b"new").unwrap();
        let expect = entry(&root, "d/f.txt").unwrap();
        let path = ip("d/f.txt");
        let placed = writer.put(&path, &mut new, NO_MODE, Some(&expect), versioning, NOW);
        assert!(matches!(placed.unwrap().old, Old::Removed));
        assert_eq!(scratch.mode("d/f.txt"), scratch.mode("plain"));
        assert_eq!(scratch.group("d/f.txt"), scratch.group("plain"));
        assert_no_leftovers(&scratch, "removed");
    }
}

/// A directory that could not be placed is not left in `tmp`, and one is
/// never deleted as a file.
#[test]
fn a_refused_directory_leaves_nothing_behind() {
    let scratch = Act::FileToDir.scratch();
    scratch.dir("empty");
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let empty = entry(&root, "empty").unwrap();
    let got = writer.remove(&ip("empty"), &empty, Versioning::Off, NOW);
    assert!(matches!(got, Err(WriteError::Changed(Now::Here(e))) if e == empty));
    let old = entry(&root, "d/f.txt").unwrap();
    let mut renames = 0;
    let hook = move |op| {
        renames += usize::from(op == fault::Op::Rename);
        if op == fault::Op::Rename && renames == 3 {
            return Err(Errno::IO);
        }
        Ok(())
    };
    let trash = Versioning::TrashCan;
    let got = fault::with(hook, || {
        writer.place_dir(&ip("d/f.txt"), None, Some(&old), trash, NOW)
    });
    assert!(got.is_err());
    assert_eq!(scratch.read("d/f.txt").unwrap(), b"old");
    assert_no_leftovers(&scratch, "refused");
}

/// A file that is not the one to delete is seen to be another before
/// anything moves.
#[test]
fn a_deletion_of_another_file_moves_nothing() {
    let scratch = Act::Remove(Versioning::Off).scratch();
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let old = entry(&root, "d/f.txt").unwrap();
    scratch.file("d/f.txt", b"edited since");
    let hook = |op| -> Result<(), Errno> { panic!("{op:?}") };
    let got = fault::with(hook, || {
        writer.remove(&ip("d/f.txt"), &old, Versioning::Off, NOW)
    });
    assert!(matches!(got, Err(WriteError::Changed(Now::Here(_)))));
    assert_eq!(scratch.read("d/f.txt").unwrap(), b"edited since");
}

/// TM-35: a directory that another user put in `.licketysync` is not used.
#[test]
fn another_users_directory_among_the_hidden_is_refused() {
    let scratch = Act::Replace(Versioning::TrashCan).scratch();
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let old = entry(&root, "d/f.txt").unwrap();
    let inode = |dir| Some(Scratch::inode(&scratch.at(&hidden(dir))));
    fault::make_foreign(inode(TMP));
    let staged = writer.stage();
    fault::make_foreign(inode(HELD));
    let removed = writer.remove(&ip("d/f.txt"), &old, Versioning::Off, NOW);
    fault::make_foreign(None);
    assert!(staged.is_err());
    assert!(removed.is_err());
    assert_eq!(scratch.read("d/f.txt").unwrap(), b"old");
    assert_no_leftovers(&scratch, "refused");
}

/// Another user's directory in the archive does not stop what was beneath
/// that path from being archived: it goes to the top.
#[test]
fn another_users_directory_in_the_archive_is_passed_by() {
    let act = Act::Remove(Versioning::TrashCan);
    let scratch = act.scratch();
    recover(&scratch);
    scratch.dir(&hidden("archive/d"));
    let theirs = Scratch::inode(&scratch.at(&hidden("archive/d")));
    fault::make_foreign(Some(theirs));
    run(act, &scratch).unwrap();
    fault::make_foreign(None);
    let to = hidden("archive/f~20261224-153012.txt");
    assert_eq!(scratch.read(&to).unwrap(), b"old");
}

/// A `chmod -R` on the folder while it is open: the hidden directory is
/// closed to others again at its next use.
#[test]
#[cfg(unix)]
fn a_hidden_directory_opened_to_others_is_closed_at_its_next_use() {
    let scratch = Act::Replace(Versioning::TrashCan).scratch();
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let hidden = ".licketysync";
    scratch.chmod(hidden, 0o775);
    let new = writer.stage().unwrap();
    assert_eq!(scratch.mode(hidden), 0o700);
    writer.discard(new).unwrap();
    scratch.chmod(hidden, 0o770);
    entry(&root, "d/f.txt").unwrap();
    assert_eq!(scratch.mode(hidden), 0o700);
}

/// The change was made, but not to the disk as far as the system says; asked
/// again, the directory's change is flushed before it is said to be done.
#[test]
fn a_change_of_a_directory_is_flushed_when_asked_again() {
    let scratch = Scratch::new();
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let trash = Versioning::TrashCan;
    let path = ip("d");
    let refuse = |op| match op {
        fault::Op::SyncDir => Err(Errno::IO),
        _ => Ok(()),
    };
    let unflushed = |got: Result<(), WriteError>| {
        assert!(matches!(got, Err(WriteError::NotFlushed(_))), "{got:?}");
    };
    writer.make_dir(&path, Some(0o700)).unwrap();
    for _ in 0..2 {
        let there = entry(&root, "d").unwrap();
        unflushed(fault::with(refuse, || {
            writer.set_dir_mode(&path, &there, 0o750).map(drop)
        }));
        let there = entry(&root, "d").unwrap();
        unflushed(fault::with(refuse, || {
            let placed = writer.place_dir(&path, None, Some(&there), trash, NOW);
            placed.map(drop)
        }));
    }
    let there = entry(&root, "d").unwrap();
    let again = ops(|| {
        writer.set_dir_mode(&path, &there, 0o750).unwrap();
    });
    assert_eq!(again, [fault::Op::Describe, fault::Op::SyncDir]);
    for _ in 0..2 {
        unflushed(fault::with(refuse, || writer.remove_dir(&path)));
        assert!(!Scratch::present(&scratch.at("d")));
    }
    assert_eq!(
        ops(|| writer.remove_dir(&path).unwrap()),
        [fault::Op::SyncDir]
    );
}

/// Many files with one archived name in one second: each finds its number at
/// once.
#[test]
fn a_number_in_the_archive_is_not_searched_for_from_the_start() {
    let scratch = Scratch::new();
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let mut calls = Vec::new();
    for _ in 0..6 {
        scratch.file("f.txt", b"old");
        let old = entry(&root, "f.txt").unwrap();
        let made = ops(|| {
            let old = writer.remove(&ip("f.txt"), &old, Versioning::TrashCan, NOW);
            assert!(matches!(old, Ok(Old::Archived(_))));
        });
        calls.push(made.len());
    }
    assert_eq!(calls[2..], [calls[2]; 4]);
    let last = hidden("archive/f~20261224-153012-6.txt");
    assert!(Scratch::present(&scratch.at(&last)));
    // The next second starts again.
    scratch.file("f.txt", b"old");
    let old = entry(&root, "f.txt").unwrap();
    let later = Time {
        secs: NOW.secs + 1,
        nanos: 0,
    };
    let old = writer.remove(&ip("f.txt"), &old, Versioning::TrashCan, later);
    assert!(matches!(old, Ok(Old::Archived(to)) if to == "f~20261224-153013.txt"));
}

/// The report tells a deletion that only its archiving was left of from a
/// file whose note is gone.
#[test]
fn a_settled_file_says_why_it_did_not_go_back() {
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.file(&hidden("held/h0"), b"deleted");
    scratch.file(&hidden("held/h0.old"), b"f.txt");
    scratch.file(&hidden("held/h1"), b"unknown");
    let why: Vec<_> = recover(&scratch).archived.iter().map(|a| a.why).collect();
    assert_eq!(why, [Why::NoNote, Why::Finished]);
    // Also when something else has the path, or its directory is gone.
    scratch.file("taken.txt", b"new");
    for (number, path) in ["taken.txt", "gone/f.txt"].into_iter().enumerate() {
        scratch.file(&hidden(&format!("held/h{number}")), b"deleted");
        scratch.file(&hidden(&format!("held/h{number}.old")), path.as_bytes());
    }
    let why: Vec<_> = recover(&scratch).archived.iter().map(|a| a.why).collect();
    assert_eq!(why, [Why::Finished, Why::Finished]);
}

/// Another folder on the way may be there for a while only: the file waits.
#[test]
fn a_held_file_whose_path_is_in_another_folder_now_waits() {
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.dir("d");
    scratch.dir("d/.licketysync");
    scratch.file(&hidden("held/h0"), b"theirs");
    scratch.file(&hidden("held/h0.note"), &scratch.note("d/f.txt"));
    let settled = recover(&scratch);
    assert!(settled.archived.is_empty(), "{settled:?}");
    assert_eq!(settled.stuck.len(), 1);
    scratch.rename("d/.licketysync", "moved");
    assert_eq!(recover(&scratch).put_back, [ip("d/f.txt")]);
}

/// TM-35: a change of a name that was made, and answered with an error, as a
/// network or failing disk can: the answer says what is there, and nothing is
/// lost. With a look that helps, no such answer even fails the call.
#[test]
fn a_change_made_but_answered_with_an_error_is_seen_for_what_it_is() {
    both_ways(|| {
        for act in ACTS {
            for errno in [Errno::IO, Errno::NOENT, Errno::EXIST] {
                for blind in [false, true] {
                    for nth in 0.. {
                        let scratch = act.scratch();
                        let before = (scratch.read("d/f.txt"), scratch.is_dir("d/f.txt"));
                        let root = root(&scratch);
                        let late = fault::Late { nth, errno, blind };
                        let (got, fired) = fault::answered_late(late, || {
                            let expect = entry_if_any(&root);
                            let (mut writer, _) = Writer::open(Arc::clone(&root), NOW)?;
                            act.run(&mut writer, expect.as_ref())
                        });
                        if !fired {
                            break;
                        }
                        let context = format!("{act:?}, {late:?}: {got:?}");
                        let after = (scratch.read("d/f.txt"), scratch.is_dir("d/f.txt"));
                        match &got {
                            Ok(()) => assert!(power::is_done(act, &scratch), "{context}"),
                            Err(e) if !blind => panic!("{e:?}, {context}"),
                            Err(WriteError::Stranded(_) | WriteError::NotFlushed(_)) => {}
                            Err(WriteError::Changed(Now::Here(found))) => {
                                assert_eq!(entry_if_any(&root).unwrap().id, found.id, "{context}");
                            }
                            Err(_) => assert_eq!(after, before, "{context}"),
                        }
                        let settled = recover(&scratch);
                        assert!(settled.stuck.is_empty(), "{context}: {settled:?}");
                        assert_whole(act, &scratch, &context);
                        assert_no_leftovers(&scratch, &context);
                    }
                }
            }
        }
    });
}

/// What is at `d/f.txt`, whose directory may not be there.
fn entry_if_any(root: &Root) -> Option<Entry> {
    let (dir, name) = root.parent(&ip("d/f.txt"), Create::No).ok()?;
    dir.stat(&name).unwrap()
}

/// Replaces `d/f.txt`, whatever is there, by `content`.
fn replace(writer: &mut Writer, root: &Root, content: &[u8]) -> Result<Placed, WriteError> {
    let expect = entry_if_any(root);
    let mut new = staged(writer, content)?;
    let trash = Versioning::TrashCan;
    writer.put(
        &ip("d/f.txt"),
        &mut new,
        ATTRIBUTES,
        expect.as_ref(),
        trash,
        NOW,
    )
}

/// Crashes as soon as `d/f.txt` is empty.
fn crash_when_empty(scratch: &Scratch, body: impl FnOnce()) {
    let path = scratch.at("d/f.txt");
    let hook = move |_| {
        if !Scratch::present(&path) {
            resume_unwind(Box::new(Crash));
        }
        Ok(())
    };
    assert!(catch_unwind(AssertUnwindSafe(|| fault::with(hook, body))).is_err());
}

/// An error leaves the first version held, and a crash the second: only the
/// second may go back. The path takes no change until the first is settled.
#[test]
fn an_older_version_never_goes_back_over_a_newer_one() {
    both_ways(|| {
        let scratch = Act::Replace(Versioning::TrashCan).scratch();
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let path = scratch.at("d/f.txt");
        let hook = move |op| {
            if op == fault::Op::SyncDir && Scratch::holds(&path, b"two") {
                Err(Errno::IO)
            } else {
                Ok(())
            }
        };
        let got = fault::with(hook, || replace(&mut writer, &root, b"two"));
        assert!(matches!(got, Err(WriteError::NotFlushed(_))), "{got:?}");
        let got = replace(&mut writer, &root, b"three");
        assert!(matches!(got, Err(WriteError::Unsettled)), "{got:?}");
        let two = entry_if_any(&root).unwrap();
        let got = writer.remove(&ip("d/f.txt"), &two, Versioning::Off, NOW);
        assert!(matches!(got, Err(WriteError::Unsettled)), "{got:?}");
        // Another path is not in its way.
        writer.make_dir(&ip("e"), None).unwrap();
        assert_eq!(places(&writer.settle(NOW).unwrap()), [ARCHIVED]);
        crash_when_empty(&scratch, || drop(replace(&mut writer, &root, b"three")));
        assert_eq!(recover(&scratch).put_back, [ip("d/f.txt")]);
        assert_eq!(scratch.read("d/f.txt").unwrap(), b"two");
        assert!(archived(&scratch, b"old"));
    });
}

/// The same where the first is stuck as the folder opens, and the second is
/// the person's; and where two are held all the same, the newest goes back.
#[test]
fn a_file_stuck_since_the_start_never_goes_back_over_a_newer_one() {
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.dir("d");
    scratch.file(&hidden("held/h7"), b"one");
    scratch.file(&hidden("held/h7.note"), &scratch.note("d/f.txt"));
    let root = root(&scratch);
    let refuse = |op| match op {
        fault::Op::Rename => Err(Errno::ACCESS),
        _ => Ok(()),
    };
    let (mut writer, settled) =
        fault::with(refuse, || Writer::open(Arc::clone(&root), NOW).unwrap());
    assert_eq!(settled.stuck.len(), 1);
    // Nor does anything take its empty path.
    for got in [
        replace(&mut writer, &root, b"three").map(drop),
        writer.make_dir(&ip("d/f.txt"), None).map(drop),
    ] {
        assert!(matches!(got, Err(WriteError::Unsettled)), "{got:?}");
    }
    scratch.file("d/f.txt", b"two");
    let got = replace(&mut writer, &root, b"three");
    assert!(matches!(got, Err(WriteError::Unsettled)), "{got:?}");
    let old = entry(&root, "d/f.txt").unwrap();
    let (dir, name) = root.parent(&ip("d/f.txt"), Create::No).unwrap();
    let held = writer.note(&ip("d/f.txt"), &dir, NOW).unwrap();
    let number: u64 = held.file.as_str()[1..].parse().unwrap();
    assert!(number > 7, "{held:?}");
    assert_eq!(dir.stat(&name).unwrap(), Some(old));
    dir.move_new(&name, &held.dir, &held.file, Onto::Hidden)
        .unwrap();
    drop(writer);
    let settled = recover(&scratch);
    assert_eq!(settled.put_back, [ip("d/f.txt")]);
    assert_eq!(settled.archived[0].why, Why::Taken);
    assert_eq!(scratch.read("d/f.txt").unwrap(), b"two");
}

/// A planted name with the highest number there is.
#[test]
fn numbers_go_round() {
    let act = Act::Replace(Versioning::TrashCan);
    let scratch = act.scratch();
    recover(&scratch);
    let last = hidden(&format!("held/h{}", u64::MAX));
    scratch.file(&last, b"planted");
    run(act, &scratch).unwrap();
    assert!(archived(&scratch, b"planted"));
    assert!(archived(&scratch, b"old"));
}

/// A flush that failed may have lost what was written, and the next one say
/// nothing of it: the stage is not given back, and the old file stays.
#[test]
fn a_stage_whose_flush_failed_is_never_placed() {
    let scratch = Act::Replace(Versioning::Off).scratch();
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let old = entry(&root, "d/f.txt");
    let refuse = |op| match op {
        // Nor can it be removed from `tmp`.
        fault::Op::SyncFile | fault::Op::Remove => Err(Errno::NOSPC),
        _ => Ok(()),
    };
    let mut new = staged(&mut writer, b"new").unwrap();
    let off = Versioning::Off;
    let got = fault::with(refuse, || {
        writer.put(&ip("d/f.txt"), &mut new, ATTRIBUTES, old.as_ref(), off, NOW)
    });
    assert!(matches!(got, Err(WriteError::NoSpace)), "{got:?}");
    assert!(new.is_none());
    assert_eq!(scratch.read("d/f.txt").unwrap(), b"old");
    recover(&scratch);
    assert_no_leftovers(&scratch, "spoiled");
}

/// With versioning off, what a program with the file open writes while it is
/// held is kept, up to the call that removes it.
#[test]
fn what_is_written_to_a_held_file_is_archived_with_versioning_off() {
    for act in [Act::Replace(Versioning::Off), Act::Remove(Versioning::Off)] {
        // The file, then its two notes.
        for step in 0..steps_of(act) - 3 {
            let scratch = act.scratch();
            let write = scratch.writer_of("d/f.txt", b"written");
            let got = race_at(step, write, || run(act, &scratch));
            let kept = scratch.read("d/f.txt").as_deref() == Some(b"written")
                || archived(&scratch, b"written");
            assert!(kept, "{act:?}, {step}: {got:?}");
        }
    }
}

/// The directory of held files cannot be opened again halfway through a
/// recovery: what was settled before is told.
#[test]
fn a_recovery_cut_off_says_what_it_did() {
    let scratch = Scratch::new();
    recover(&scratch);
    for n in ["1", "2"] {
        scratch.file(&hidden(&format!("held/h{n}")), n.as_bytes());
        scratch.file(&hidden(&format!("held/h{n}.note")), &scratch.note(n));
    }
    let (mut writer, _) = Writer::open(root(&Scratch::new()), NOW).unwrap();
    writer.root = root(&scratch);
    let held = Scratch::inode(&scratch.at(&hidden("held")));
    let hook = move |op| {
        if op == fault::Op::Rename {
            fault::make_foreign(Some(held));
        }
        Ok(())
    };
    let settled = fault::with(hook, || writer.settle(NOW).unwrap());
    fault::make_foreign(None);
    assert_eq!(settled.put_back, [ip("2")]);
    assert_eq!(settled.stuck.len(), 1);
    assert_eq!(settled.stuck[0].origin, Origin::Path(ip("1")));
    assert_eq!(recover(&scratch).put_back, [ip("1")]);
}

/// The hard link was made, and the old name could not be removed, alone or
/// with all after it: the file has two names, and its note stays, so that
/// recovery finds that out.
#[test]
#[cfg(unix)]
fn a_second_name_that_could_not_be_removed_is_not_archived() {
    refuse_flags(true);
    for failing in [1, 2, 3, usize::MAX] {
        let act = Act::Replace(Versioning::TrashCan);
        let scratch = act.scratch();
        let (mut renames, mut removals) = (0, 0);
        let hook = move |op| {
            renames += usize::from(op == fault::Op::Rename);
            match op {
                // The new file's move is refused, then removals.
                fault::Op::Rename if renames == 3 => Err(Errno::NOSPC),
                fault::Op::Remove if renames >= 3 => {
                    removals += 1;
                    let fails = removals <= failing;
                    if fails { Err(Errno::IO) } else { Ok(()) }
                }
                _ => Ok(()),
            }
        };
        let got = fault::with(hook, || run(act, &scratch));
        assert!(matches!(got, Err(WriteError::NoSpace)), "{got:?}");
        let settled = recover(&scratch);
        assert!(settled.archived.is_empty(), "{failing}: {settled:?}");
        assert_eq!(scratch.read("d/f.txt").unwrap(), b"old");
        assert_no_leftovers(&scratch, "one name");
    }
    refuse_flags(false);
}

/// Something is put in the empty directory at any step, by its path or where
/// it is held, and the process may die at any later one: it is kept.
#[test]
fn what_is_put_in_a_directory_at_any_step_is_kept() {
    both_ways(|| {
        let steps = steps_of(Act::DirToFile);
        for (step, crash) in (0..steps).flat_map(|s| (s..=steps).map(move |c| (s, c))) {
            let scratch = Act::DirToFile.scratch();
            let places = [scratch.at("d/f.txt"), scratch.at(&hidden("held"))];
            let put = Rc::new(Cell::new(false));
            let done = Rc::clone(&put);
            let mut n = 0;
            let hook = move |_| {
                if n == step {
                    done.set(Scratch::write_late(&places));
                }
                if n == crash {
                    resume_unwind(Box::new(Crash));
                }
                n += 1;
                Ok(())
            };
            let _ = catch_unwind(AssertUnwindSafe(|| {
                fault::with(hook, || drop(run(Act::DirToFile, &scratch)));
            }));
            let settled = recover(&scratch);
            let context = format!("put at {step}, crash at {crash}: {settled:?}");
            assert!(settled.stuck.is_empty(), "{context}");
            assert_no_leftovers(&scratch, &context);
            let mut left = scratch.snapshot().into_iter();
            let kept = left.any(|(path, ..)| path.ends_with("/late"));
            assert_eq!(kept, put.get(), "{context}");
        }
    });
}

/// A file that its owner may only write is replaced by one like it; the stage
/// can be placed again after a refusal, with the default mode.
#[test]
#[cfg(unix)]
fn a_mode_the_owner_cannot_read_can_be_placed_again() {
    let scratch = Act::New.scratch();
    scratch.file("a", b"a");
    scratch.chmod("a", 0o200);
    scratch.file("plain", b"");
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let mut new = staged(&mut writer, b"new").unwrap();
    let old = entry(&root, "a");
    let refuse = |op| match op {
        fault::Op::Rename => Err(Errno::IO),
        _ => Ok(()),
    };
    let trash = Versioning::TrashCan;
    let got = fault::with(refuse, || {
        writer.put(&ip("a"), &mut new, NO_MODE, old.as_ref(), trash, NOW)
    });
    assert!(matches!(got, Err(WriteError::Io(_))), "{got:?}");
    writer
        .put(&ip("b"), &mut new, NO_MODE, None, trash, NOW)
        .unwrap();
    assert_eq!(scratch.mode("b"), scratch.mode("plain"));
}

/// Placed by a hard link whose hidden name stays, since the link could not be
/// flushed: the stage is not given back, though it is still in `tmp`.
#[test]
#[cfg(unix)]
fn a_stage_with_a_second_name_is_not_given_back() {
    refuse_flags(true);
    for linked_elsewhere in [false, true] {
        let scratch = Act::New.scratch();
        let (mut writer, _) = Writer::open(root(&scratch), NOW).unwrap();
        let mut new = staged(&mut writer, b"new").unwrap();
        let tmp = scratch.files_beneath(&hidden(TMP)).remove(0);
        if linked_elsewhere {
            scratch.hard_link(&tmp, "elsewhere");
        }
        let mut linked = false;
        let hook = move |op| {
            linked |= op == fault::Op::Link;
            match op {
                fault::Op::Link if linked_elsewhere => Err(Errno::IO),
                fault::Op::SyncDir if linked => Err(Errno::IO),
                _ => Ok(()),
            }
        };
        let trash = Versioning::TrashCan;
        let got = fault::with(hook, || {
            writer.put(&ip("d/f.txt"), &mut new, ATTRIBUTES, None, trash, NOW)
        });
        let placed = matches!(got, Err(WriteError::NotFlushed(_)));
        assert_eq!(placed, !linked_elsewhere, "{got:?}");
        assert!(new.is_none());
        assert!(Scratch::present(&scratch.at(&tmp)));
        recover(&scratch);
        assert_no_leftovers(&scratch, "leftover");
        assert_eq!(scratch.read("d/f.txt").is_some(), placed);
    }
    refuse_flags(false);
}

/// The flush after a directory took a file's place failed, so the file is
/// held and may go back. The directory is then removed on request.
#[test]
fn a_removed_directory_does_not_bring_back_the_file_before_it() {
    both_ways(|| {
        let scratch = Act::FileToDir.scratch();
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let mut renames = 0;
        let hook = move |op| {
            renames += usize::from(op == fault::Op::Rename);
            // After the note's, the file's and the directory's own.
            if op == fault::Op::SyncDir && renames == 3 {
                Err(Errno::IO)
            } else {
                Ok(())
            }
        };
        let got = fault::with(hook, || {
            let expect = entry_if_any(&root);
            let trash = Versioning::TrashCan;
            writer.place_dir(&ip("d/f.txt"), None, expect.as_ref(), trash, NOW)
        });
        assert!(matches!(got, Err(WriteError::NotFlushed(_))), "{got:?}");
        let removed = writer.remove_dir(&ip("d/f.txt"));
        let settled = writer.settle(NOW).unwrap();
        assert!(
            matches!(removed, Err(WriteError::Unsettled)) || settled.put_back.is_empty(),
            "{removed:?}, {settled:?}"
        );
    });
}

/// Two unmarked files of one path (only leftovers can be): the newest is
/// refused for a moment; the older must not take its place.
#[test]
fn an_older_file_waits_for_a_newer_one_that_is_stuck() {
    let scratch = Scratch::new();
    recover(&scratch);
    for (n, content) in [("1", &b"older"[..]), ("2", b"newer")] {
        scratch.file(&hidden(&format!("held/h{n}")), content);
        scratch.file(&hidden(&format!("held/h{n}.note")), &scratch.note("f.txt"));
    }
    let mut renames = 0;
    let hook = move |op| {
        renames += usize::from(op == fault::Op::Rename);
        if op == fault::Op::Rename && renames == 1 {
            Err(Errno::ACCESS)
        } else {
            Ok(())
        }
    };
    let first = fault::with(hook, || recover(&scratch));
    let stuck: Vec<_> = first.stuck.iter().map(|s| &*s.held).collect();
    assert_eq!(stuck, ["h2", "h1"]);
    recover(&scratch);
    assert_eq!(
        scratch.read("f.txt").as_deref(),
        Some(&b"newer"[..]),
        "{first:?}"
    );
}

/// Each held file that a program has open costs a wait: many would cost as many
/// at every scan. Nor does one refused for good keep the others from settling.
#[test]
fn one_more_refusal_ends_the_tries_of_files_refused_before() {
    let scratch = Scratch::new();
    let (mut writer, _) = Writer::open(root(&scratch), NOW).unwrap();
    // Another folder's, for as long as it is one.
    for dir in ["n", "n/.licketysync"] {
        scratch.dir(dir);
    }
    for (n, path) in ["f0", "f1", "f2", "n/f"].iter().enumerate() {
        scratch.file(&hidden(&format!("held/h{n}")), b"old");
        scratch.file(&hidden(&format!("held/h{n}.note")), &scratch.note(path));
    }
    let mut settle = |refuse: bool| {
        let tries = Rc::new(Cell::new(0));
        let count = Rc::clone(&tries);
        let hook = move |op| {
            count.set(count.get() + usize::from(op == fault::Op::Rename));
            let refused = refuse && op == fault::Op::Rename;
            if refused { Err(Errno::ACCESS) } else { Ok(()) }
        };
        let settled = fault::with(hook, || writer.settle(NOW)).unwrap();
        let stuck = settled.stuck.iter().map(|s| s.held.clone()).collect();
        let stuck: Vec<String> = stuck;
        (tries.get(), stuck.join(" "), settled.put_back.len())
    };
    let all = "h3 h2 h1 h0".to_owned();
    assert_eq!(settle(true), (3, all.clone(), 0));
    assert_eq!(settle(true), (0, all.clone(), 0));
    assert_eq!(settle(true), (1, all, 0));
    assert_eq!(settle(false), (2, "h3 h2".to_owned(), 2));
    assert_eq!(settle(false), (1, "h3".to_owned(), 1));
}

/// Else it would be told as stuck, though nothing refuses it any more.
#[test]
fn older_files_of_a_path_settle_with_the_newer_one_they_waited_for() {
    let scratch = Scratch::new();
    let (mut writer, _) = Writer::open(root(&scratch), NOW).unwrap();
    for n in 0..3 {
        scratch.file(&hidden(&format!("held/h{n}")), format!("{n}").as_bytes());
        scratch.file(&hidden(&format!("held/h{n}.note")), &scratch.note("f"));
    }
    // While the newest is refused, no other is; it is the last to be tried again.
    for _ in 0..3 {
        let tries = Rc::new(Cell::new(0));
        let count = Rc::clone(&tries);
        let hook = move |op| match op {
            fault::Op::Rename => {
                count.set(count.get() + 1);
                Err(Errno::ACCESS)
            }
            _ => Ok(()),
        };
        let settled = fault::with(hook, || writer.settle(NOW)).unwrap();
        assert_eq!(tries.get(), 1);
        let [newest, older @ ..] = &settled.stuck[..] else {
            panic!("{settled:?}")
        };
        assert_eq!(older.len(), 2);
        let waits = |s: &Stuck| matches!(s.error, WriteError::Unsettled);
        assert!(!waits(newest), "{newest:?}");
        assert!(older.iter().all(waits));
    }
    assert_eq!(writer.refused, [1, 0, 2]);
    // One that is gone is no refusal, and whatever the order all settle.
    writer.refused = [9, 0, 1, 2].into();
    let settled = writer.settle(NOW).unwrap();
    assert!(settled.stuck.is_empty(), "{settled:?}");
    assert_eq!(settled.put_back, [ip("f")]);
    assert_eq!(settled.archived.len(), 2);
    assert_eq!(scratch.read("f").unwrap(), b"2");
}

/// Only an empty one can be removed, and the removal finds that out.
#[test]
#[cfg(unix)]
fn a_staged_directory_that_cannot_be_listed_is_removed() {
    let scratch = Scratch::new();
    recover(&scratch);
    scratch.dir(&hidden("tmp/t0"));
    scratch.chmod(&hidden("tmp/t0"), 0);
    let (_, settled) = Writer::open(root(&scratch), NOW).unwrap();
    assert_eq!((settled.left, settled.unknown), (0, 0));
    assert!(!scratch.is_dir(&hidden("tmp/t0")));
}

/// The directory's file `folder` could be the marker of a renamed hidden one, so
/// while it changes the directory is refused; that must not read as gone. On
/// Windows only a file with a list of this program's could be one.
#[test]
#[cfg(unix)]
fn a_held_file_goes_back_beside_a_file_that_keeps_changing() {
    let scratch = Scratch::new();
    let (mut writer, _) = Writer::open(root(&scratch), NOW).unwrap();
    scratch.dir("d");
    scratch.file("d/folder", &vec![b'x'; scratch::mark().len()]);
    scratch.chmod("d/folder", 0o644);
    scratch.file(&hidden("held/h0"), b"old");
    scratch.file(&hidden("held/h0.note"), &scratch.note("d/f"));
    let hook = scratch::rewriting(&scratch.at("d/folder"));
    let settled = fault::while_read(hook, || writer.settle(NOW)).unwrap();
    assert!(settled.archived.is_empty(), "{settled:?}");
    assert_eq!(settled.stuck.len(), 1);
    assert_eq!(writer.settle(NOW).unwrap().put_back, [ip("d/f")]);
}

/// What went back or to the archive before the hidden directory is gone must be
/// known: a path not told would read as deleted.
#[test]
#[cfg(unix)]
fn what_was_settled_is_told_when_the_next_try_cannot_begin() {
    let scratch = Rc::new(Scratch::new());
    let (mut writer, _) = Writer::open(root(&scratch), NOW).unwrap();
    for n in 0..2 {
        scratch.file(&hidden(&format!("held/h{n}")), b"old");
        scratch.file(
            &hidden(&format!("held/h{n}.note")),
            &scratch.note(&format!("f{n}")),
        );
    }
    let refuse = |op| {
        let refused = op == fault::Op::Rename;
        if refused { Err(Errno::ACCESS) } else { Ok(()) }
    };
    let first = fault::with(refuse, || writer.settle(NOW)).unwrap();
    assert_eq!(first.stuck.len(), 2);
    let folder = Rc::clone(&scratch);
    let hook = move |op| {
        if op == fault::Op::Remove && Scratch::present(&folder.at(".licketysync")) {
            folder.rename(".licketysync", "elsewhere");
        }
        Ok(())
    };
    let settled = fault::with(hook, || writer.settle(NOW)).unwrap();
    assert_eq!(settled.put_back, [ip("f1")]);
    let [stuck] = &settled.stuck[..] else {
        panic!("{settled:?}")
    };
    assert_eq!(stuck.origin, Origin::Path(ip("f0")));
}

/// The same when the newer one's note cannot be read for a moment: it may be
/// of any path, unless the note is another user's, which is none.
#[test]
#[cfg(unix)]
fn an_older_file_waits_for_a_newer_one_whose_note_cannot_be_read() {
    if as_root() {
        return;
    }
    for foreign in [false, true] {
        let scratch = Scratch::new();
        recover(&scratch);
        for (n, content) in [("1", &b"older"[..]), ("2", b"newer")] {
            scratch.file(&hidden(&format!("held/h{n}")), content);
            scratch.file(&hidden(&format!("held/h{n}.note")), &scratch.note("f.txt"));
        }
        let note = hidden("held/h2.note");
        scratch.chmod(&note, 0o000);
        fault::make_foreign(foreign.then(|| Scratch::inode(&scratch.at(&note))));
        let first = recover(&scratch);
        fault::make_foreign(None);
        if foreign {
            assert_eq!(first.put_back, [ip("f.txt")]);
            assert!(archived(&scratch, b"newer"));
            continue;
        }
        let stuck: Vec<_> = first.stuck.iter().map(|s| (&*s.held, &s.origin)).collect();
        let older = Origin::Path(ip("f.txt"));
        assert_eq!(stuck, [("h2", &Origin::Unknown), ("h1", &older)]);
        scratch.chmod(&note, 0o600);
        recover(&scratch);
        assert_eq!(scratch.read("f.txt").as_deref(), Some(&b"newer"[..]));
        assert!(archived(&scratch, b"older"));
    }
}

/// Another folder's root within this one is not this folder's to change.
#[test]
fn another_folders_root_is_never_changed() {
    let scratch = Scratch::new();
    scratch.dir("other");
    scratch.dir("other/.licketysync");
    scratch.chmod("other", 0o700);
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
    let (path, there) = (ip("other"), entry(&root, "other").unwrap());
    let trash = Versioning::TrashCan;
    let mut place = |mode| writer.place_dir(&path, mode, Some(&there), trash, NOW);
    let placed = [place(None), place(Some(0o755))].map(|got| got.map(|placed| placed.entry));
    let others = [
        writer.set_dir_mode(&path, &there, 0o755),
        writer.make_dir(&path, Some(0o755)),
    ];
    for got in placed.into_iter().chain(others) {
        let nested = matches!(got, Err(WriteError::Path(ResolveError::NestedFolder)));
        assert!(nested, "{got:?}");
    }
    assert_eq!(scratch.mode("other"), kept(0o700));
}

/// A directory of this user's own that a mistaken `chmod` closed is told apart
/// from another folder's root by listing it, and can be opened again. One that
/// cannot be read is left as it is.
#[test]
#[cfg(unix)]
fn a_directory_that_cannot_be_searched_can_be_given_its_mode() {
    if as_root() {
        return;
    }
    for (mode, nested) in [(0o600, false), (0o600, true), (0o300, false), (0, false)] {
        let scratch = Scratch::new();
        scratch.dir("d");
        // A file of that name marks no folder.
        if nested {
            scratch.dir("d/.licketysync");
        } else {
            scratch.file("d/.licketysync", b"");
        }
        scratch.chmod("d", mode);
        let root = root(&scratch);
        let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
        let (path, there) = (ip("d"), entry(&root, "d").unwrap());
        let off = Versioning::Off;
        let made = writer.make_dir(&path, None).map(drop);
        let placed = writer.place_dir(&path, None, Some(&there), off, NOW);
        let set = writer.set_dir_mode(&path, &there, 0o755).map(drop);
        let now = scratch.mode("d");
        scratch.chmod("d", 0o700);
        let refused = |got: &Result<(), WriteError>| {
            matches!(got, Err(WriteError::Path(ResolveError::NestedFolder)))
        };
        for got in [made, placed.map(drop)] {
            assert_eq!(got.is_err(), nested, "{mode:o}: {got:?}");
            assert_eq!(refused(&got), nested, "{mode:o}: {got:?}");
        }
        assert_eq!(refused(&set), nested, "{mode:o}: {set:?}");
        let mended = mode == 0o600 && !nested;
        assert_eq!(set.is_ok(), mended, "{mode:o}: {set:?}");
        assert_eq!(now, if mended { 0o755 } else { mode });
    }
}
