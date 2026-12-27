// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A power cut, which a crash of the process alone does not show: any change
//! whose directory or file was not flushed since may be missing afterwards,
//! each on its own and in any order. The writer's changes are recorded on a
//! real folder; what a cut at each moment can leave is worked out from the
//! record, laid out in a new folder, and recovered there, where the power is
//! cut again. A rename is one change, on the disk once the directory it moves
//! to is flushed.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::*;
use crate::resolver::fault::Change;
use crate::resolver::scratch::Node;

/// The most unflushed changes of which every subset is tried; of more, a
/// seeded choice of [`CHOICES`].
const EVERY: usize = 6;
const CHOICES: u64 = 64;

/// What a folder holds: each path, what is there, and the first path of the
/// same file when it has others (a move by a hard link cut short).
type Tree = BTreeMap<String, (Node, Option<String>)>;

/// Inode numbers are used again, so each thing made gets a number of its own.
struct Disk {
    top: usize,
    names: BTreeMap<(usize, String), usize>,
    nodes: Vec<Node>,
    /// The changes, by those numbers.
    changes: Vec<Change>,
}

fn number(n: usize) -> u64 {
    u64::try_from(n).unwrap()
}

fn index(n: u64) -> usize {
    usize::try_from(n).unwrap()
}

/// What a note says in a [`Tree`] of the directory that its file was in. A
/// folder [laid out](laid_out) anew has other directories, so its notes get
/// their numbers.
const WITHIN: &str = "\0.";

/// `node` with [`WITHIN`] in it, if it is a note that says one.
fn told_alike(node: Node) -> Node {
    node.map(|(content, mode)| {
        let text = std::str::from_utf8(&content).ok();
        let path = text.and_then(|text| text.split_once('\0'));
        match path {
            Some((path, _)) if !path.is_empty() => ((path.to_owned() + WITHIN).into(), mode),
            _ => (content, mode),
        }
    })
}

impl Disk {
    /// The folder `before` the `changes`, as [`Scratch::snapshot`] gave it.
    fn from_snapshot(before: Vec<(String, u64, Node)>, changes: Vec<Change>) -> Self {
        let mut current = HashMap::new();
        let mut paths = HashMap::new();
        let (mut names, mut nodes) = (BTreeMap::new(), Vec::new());
        for (path, inode, file) in before {
            let node = *current.entry(inode).or_insert_with(|| {
                nodes.push(file);
                nodes.len() - 1
            });
            if !path.is_empty() {
                let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
                names.insert((paths[dir], name.to_owned()), node);
            }
            paths.insert(path, node);
        }
        let changes = changes
            .into_iter()
            .map(|mut change| {
                if let Change::Make {
                    node, directory, ..
                } = &change
                {
                    current.insert(*node, nodes.len());
                    nodes.push((!directory).then(|| (Vec::new(), kept(0o600))));
                }
                let of = |inode: &mut u64| *inode = number(current[inode]);
                match &mut change {
                    Change::Make { dir, node, .. } | Change::Remove { dir, node, .. } => {
                        of(dir);
                        of(node);
                    }
                    Change::Write { node, .. }
                    | Change::Mode { node, .. }
                    | Change::SyncFile { node }
                    | Change::SyncFailed { node } => of(node),
                    Change::Move { node, from, to, .. } => {
                        of(node);
                        of(from);
                        of(to);
                    }
                    Change::Link { node, to, .. } => {
                        of(node);
                        of(to);
                    }
                    Change::SyncDir { dir } => of(dir),
                }
                change
            })
            .collect();
        Self {
            top: paths[""],
            names,
            nodes,
            changes,
        }
    }

    /// Which of the first `cut` changes a power cut may undo.
    fn unflushed(&self, cut: usize) -> Vec<usize> {
        let made = &self.changes[..cut];
        let open = |at: usize, change: &Change| {
            let since = &made[at..];
            let dir_flushed = |dir: u64| {
                since
                    .iter()
                    .any(|c| matches!(c, Change::SyncDir { dir: d } if *d == dir))
            };
            // A flush that failed can have lost it, whatever a later one says.
            let file_flushed = |node: u64| {
                let mut flushes = since.iter().filter_map(|c| match c {
                    Change::SyncFile { node: n } if *n == node => Some(true),
                    Change::SyncFailed { node: n } if *n == node => Some(false),
                    _ => None,
                });
                flushes.next() == Some(true)
            };
            match change {
                Change::Make { dir, .. } | Change::Remove { dir, .. } => !dir_flushed(*dir),
                Change::Move { to, .. } | Change::Link { to, .. } => !dir_flushed(*to),
                Change::Write { node, .. } | Change::Mode { node, .. } => !file_flushed(*node),
                Change::SyncFile { .. } | Change::SyncFailed { .. } | Change::SyncDir { .. } => {
                    false
                }
            }
        };
        let all = made.iter().enumerate();
        all.filter(|(at, change)| open(*at, change))
            .map(|(at, _)| at)
            .collect()
    }

    /// The folder after the first `cut` changes but those in `lost`.
    fn without(&self, cut: usize, lost: &HashSet<usize>) -> Tree {
        let (mut names, mut nodes) = (self.names.clone(), self.nodes.clone());
        for (at, change) in self.changes[..cut].iter().enumerate() {
            if lost.contains(&at) {
                continue;
            }
            match change.clone() {
                Change::Make {
                    dir, name, node, ..
                } => {
                    names.insert((index(dir), name), index(node));
                }
                Change::Link { node, to, to_name } => {
                    names.insert((index(to), to_name), index(node));
                }
                Change::Move {
                    node,
                    from,
                    name,
                    to,
                    to_name,
                } => {
                    let old = (index(from), name);
                    if names.get(&old) == Some(&index(node)) {
                        names.remove(&old);
                    }
                    names.insert((index(to), to_name), index(node));
                }
                Change::Remove { dir, name, node } => {
                    let old = (index(dir), name);
                    if names.get(&old) == Some(&index(node)) {
                        names.remove(&old);
                    }
                }
                Change::Write {
                    node,
                    offset,
                    bytes,
                } => {
                    let (content, _) = nodes[index(node)].as_mut().unwrap();
                    let from = index(offset);
                    let end = from + bytes.len();
                    content.resize(content.len().max(end), 0);
                    content[from..end].copy_from_slice(&bytes);
                }
                Change::Mode { node, mode } => {
                    nodes[index(node)].as_mut().unwrap().1 = mode;
                }
                Change::SyncFile { .. } | Change::SyncFailed { .. } | Change::SyncDir { .. } => {}
            }
        }
        let mut tree = BTreeMap::new();
        let mut dirs = vec![(self.top, String::new())];
        while let Some((dir, path)) = dirs.pop() {
            for ((_, name), node) in names.range((dir, String::new())..(dir + 1, String::new())) {
                let path = format!("{path}{name}");
                if nodes[*node].is_none() {
                    dirs.push((*node, format!("{path}/")));
                }
                tree.insert(path, *node);
            }
        }
        let mut first = HashMap::new();
        tree.into_iter()
            .map(|(path, node)| {
                let other = first.get(&node).cloned();
                first.entry(node).or_insert_with(|| path.clone());
                (path, (told_alike(nodes[node].clone()), other))
            })
            .collect()
    }

    /// Every folder that a power cut after the first `cut` changes can leave,
    /// or a seeded choice of them.
    fn cuts(&self, cut: usize) -> HashSet<Tree> {
        let open = self.unflushed(cut);
        let every = open.len() <= EVERY;
        let count = if every { 1 << open.len() } else { CHOICES };
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        (0..count)
            .map(|choice| {
                let bits = match choice {
                    _ if every => choice,
                    0 => 0,
                    1 => u64::MAX,
                    _ => {
                        // xorshift64
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        seed
                    }
                };
                let lost = open.iter().enumerate();
                let lost = lost.filter(|(bit, _)| bits >> bit & 1 == 1);
                self.without(cut, &lost.map(|(_, at)| *at).collect())
            })
            .collect()
    }
}

fn laid_out(tree: &Tree) -> Scratch {
    let scratch = Scratch::new();
    // The hidden directory and those in it are the program's own, as they were
    // before the cut.
    let root = root(&scratch);
    // The notes last, once the directories they tell of are there.
    let is_note = |node: &Node| {
        let content = node.as_ref().map(|(content, _)| content);
        content.is_some_and(|content| content.ends_with(WITHIN.as_bytes()))
    };
    let (notes, others): (Vec<_>, Vec<_>) = tree.iter().partition(|(_, (node, _))| is_note(node));
    for (path, (node, other)) in others.into_iter().chain(notes) {
        match (node, other) {
            (_, Some(other)) => scratch.hard_link(other, path),
            (None, None) => match path.strip_prefix(".licketysync/") {
                Some(own) => {
                    let mut dir = root.hidden_dir().unwrap();
                    for name in own.split('/') {
                        let name = POLICY.name(name).unwrap();
                        dir = dir.child(&name, Create::Directories).unwrap();
                    }
                }
                None => scratch.dir(path),
            },
            (Some((content, mode)), None) => {
                let text = std::str::from_utf8(content).ok();
                match text.and_then(|text| text.strip_suffix(WITHIN)) {
                    Some(of) => scratch.file(path, &scratch.note(of)),
                    None => scratch.file(path, content),
                }
                scratch.chmod(path, *mode);
            }
        }
    }
    scratch
}

/// Recovers `tree`, checks what is there, and does the same for what a power
/// cut during that recovery, or after it, can leave. `done`: the operation
/// had been reported, so its change stays.
fn check(act: Act, tree: Tree, done: bool, seen: &mut HashSet<(Tree, bool)>) {
    follow(tree, done, seen, &|scratch, context| {
        let context = format!("{act:?}, done: {done}, {context}");
        assert_whole(act, scratch, &context);
        if done {
            assert_done(act, scratch, &context);
        }
    });
}

fn follow(
    tree: Tree,
    done: bool,
    seen: &mut HashSet<(Tree, bool)>,
    holds: &dyn Fn(&Scratch, &str),
) {
    let mut left = vec![tree];
    while let Some(tree) = left.pop() {
        if !seen.insert((tree.clone(), done)) {
            continue;
        }
        let context = format!("after a cut: {tree:?}");
        let scratch = laid_out(&tree);
        let mut settled = Settled::default();
        let start = scratch.snapshot();
        let changes = fault::recorded(|| settled = recover(&scratch));
        let disk = Disk::from_snapshot(start, changes);
        assert!(settled.stuck.is_empty(), "{context}: {settled:?}");
        holds(&scratch, &context);
        assert_no_leftovers(&scratch, &context);
        for cut in 0..=disk.changes.len() {
            left.extend(disk.cuts(cut));
        }
    }
}

/// The operation's change is there.
fn assert_done(act: Act, scratch: &Scratch, context: &str) {
    let now = scratch.read("d/f.txt");
    let is_dir = scratch.is_dir("d/f.txt");
    assert_eq!(is_dir, act == Act::FileToDir, "{context}: undone");
    let expected = match act {
        Act::Remove(_) | Act::FileToDir => None,
        _ => Some(&b"new"[..]),
    };
    assert_eq!(now.as_deref(), expected, "{context}: undone");
}

/// TM-35: the power goes at any moment of an operation, or after it was
/// reported, and again in the recovery: the path holds the old file or the
/// new one (or the empty directory that either is), whole; what was reported
/// stays; and nothing is lost.
#[test]
fn a_power_cut_at_any_moment_leaves_the_old_file_or_the_new() {
    both_ways(|| {
        for act in ACTS {
            let mut seen = HashSet::new();
            let scratch = act.scratch();
            let start = scratch.snapshot();
            let changes = fault::recorded(|| run(act, &scratch).unwrap());
            let disk = Disk::from_snapshot(start, changes);
            let all = disk.changes.len();
            assert!(all > 5, "{act:?} made {all} changes");
            for cut in 0..=all {
                for tree in disk.cuts(cut) {
                    check(act, tree, cut == all, &mut seen);
                }
            }
        }
    });
}

/// The process dies first, its last changes not flushed; the power goes in
/// or after the recovery that follows, which must not rely on them.
#[test]
fn a_power_cut_after_a_crash_and_its_recovery_loses_nothing() {
    both_ways(|| {
        for act in ACTS {
            let mut seen = HashSet::new();
            for step in 0..steps_of(act) {
                let scratch = act.scratch();
                let start = scratch.snapshot();
                let mut crashed = 0;
                let changes = fault::recorded(|| {
                    assert!(crash_at(step, || run(act, &scratch).unwrap()));
                    crashed = fault::changes();
                    recover(&scratch);
                });
                let disk = Disk::from_snapshot(start, changes);
                for cut in crashed..=disk.changes.len() {
                    for tree in disk.cuts(cut) {
                        check(act, tree, false, &mut seen);
                    }
                }
            }
        }
    });
}

/// The recovery dies too, and the one after it must not rely on what that
/// one left unflushed.
#[test]
fn a_power_cut_after_a_recovery_that_crashed_loses_nothing() {
    both_ways(|| {
        for act in [Act::Replace(Versioning::TrashCan), Act::DirToFile] {
            let mut seen = HashSet::new();
            for step in 0..steps_of(act) {
                for again in 0.. {
                    let scratch = act.scratch();
                    assert!(crash_at(step, || run(act, &scratch).unwrap()));
                    let start = scratch.snapshot();
                    let mut crashed = None;
                    let changes = fault::recorded(|| {
                        if crash_at(again, || drop(recover(&scratch))) {
                            crashed = Some(fault::changes());
                            recover(&scratch);
                        }
                    });
                    let Some(crashed) = crashed else { break };
                    let disk = Disk::from_snapshot(start, changes);
                    for cut in crashed..=disk.changes.len() {
                        for tree in disk.cuts(cut) {
                            check(act, tree, false, &mut seen);
                        }
                    }
                }
            }
        }
    });
}

/// A person's program saves `content` at `d/f.txt`, by a new file moved over
/// it, and flushes nothing.
fn save(scratch: &Scratch, content: &[u8]) {
    let inode = |rel: &str| Scratch::inode(&scratch.at(rel));
    scratch.file("saving", content);
    let (top, node) = (Scratch::inode(&scratch.root()), inode("saving"));
    let name = || "saving".to_owned();
    fault::record(|| Change::Make {
        dir: top,
        name: name(),
        node,
        directory: false,
    });
    fault::record(|| Change::Write {
        node,
        offset: 0,
        bytes: content.to_vec(),
    });
    Scratch::rename_paths(&scratch.at("saving"), &scratch.at("d/f.txt"));
    fault::record(|| Change::Move {
        node,
        from: top,
        name: name(),
        to: inode("d"),
        to_name: "f.txt".to_owned(),
    });
}

/// Files saved while the old one is moved away, then a power cut: the path is
/// never empty, which would read as a deletion, and what the archive holds is
/// whole.
#[test]
fn a_power_cut_after_a_save_empties_no_path_and_archives_whole_files() {
    let trash = Versioning::TrashCan;
    // Just before the old file moves, the new one comes, or it goes back.
    let cases = [
        (Act::Replace(trash), &[2][..]),
        (Act::Replace(trash), &[3]),
        (Act::Replace(trash), &[2, 3]),
        (Act::Remove(trash), &[2]),
        (Act::Remove(trash), &[2, 3]),
    ];
    both_ways(|| {
        for (act, saves) in cases {
            let scratch = Rc::new(act.scratch());
            let start = scratch.snapshot();
            let folder = Rc::clone(&scratch);
            let mut renames = 0;
            let hook = move |op| {
                if op == fault::Op::Rename {
                    renames += 1;
                    if saves.contains(&renames) {
                        save(&folder, format!("save {renames}").as_bytes());
                    }
                }
                Ok(())
            };
            let changes = fault::recorded(|| {
                let got = fault::with(hook, || run(act, &scratch));
                assert!(matches!(got, Err(WriteError::Changed(_))), "{got:?}");
            });
            let disk = Disk::from_snapshot(start, changes);
            let whole = [&b"old"[..], b"save 2", b"save 3"];
            let mut seen = HashSet::new();
            for cut in 0..=disk.changes.len() {
                for tree in disk.cuts(cut) {
                    for (path, (node, _)) in &tree {
                        if let Some((content, _)) = node
                            && path.starts_with(&hidden("archive/"))
                        {
                            let found = whole.contains(&content.as_slice());
                            assert!(found, "{act:?}, {saves:?}: {path} in {tree:?}");
                        }
                    }
                    follow(tree, false, &mut seen, &|scratch, context| {
                        let there = Scratch::present(&scratch.at("d/f.txt"));
                        assert!(there, "{act:?}, {saves:?}, {context}: empty");
                        if saves == [3] {
                            let kept = scratch.read("d/f.txt").as_deref() == Some(b"old")
                                || archived(scratch, b"old");
                            assert!(kept, "{act:?}, {context}: the old file is gone");
                        }
                    });
                }
            }
        }
    });
}

/// A directory's change whose flush failed, asked for again: once that says
/// it is done, no power cut undoes it.
#[test]
fn a_power_cut_does_not_undo_a_directory_change_asked_for_again() {
    let refuse = |op| match op {
        fault::Op::SyncDir => Err(Errno::IO),
        _ => Ok(()),
    };
    let scratch = Scratch::new();
    scratch.dir("gone");
    let root = root(&scratch);
    let (mut writer, _) = Writer::open(root, NOW).unwrap();
    let start = scratch.snapshot();
    let changes = fault::recorded(|| {
        let got = fault::with(refuse, || writer.remove_dir(&ip("gone")));
        assert!(matches!(got, Err(WriteError::NotFlushed(_))), "{got:?}");
        writer.remove_dir(&ip("gone")).unwrap();
        // The directory's own flush in `tmp` comes before this one.
        let mut flushes = 0;
        let second = move |op| {
            flushes += usize::from(op == fault::Op::SyncDir);
            if flushes == 2 { Err(Errno::IO) } else { Ok(()) }
        };
        let got = fault::with(second, || writer.make_dir(&ip("made"), None));
        assert!(matches!(got, Err(WriteError::NotFlushed(_))), "{got:?}");
        writer.make_dir(&ip("made"), None).unwrap();
    });
    let disk = Disk::from_snapshot(start, changes);
    for tree in disk.cuts(disk.changes.len()) {
        assert!(!tree.contains_key("gone"), "{tree:?}");
        assert!(tree.contains_key("made"), "{tree:?}");
    }
}

/// A run is killed, and the next one recovers and changes the same path; then
/// the power goes. The second must not rely on what the first left unflushed,
/// the directories it made among that.
#[test]
fn a_power_cut_after_the_next_runs_change_loses_nothing() {
    both_ways(|| {
        for act in ACTS {
            let mut seen = HashSet::new();
            for step in 0..steps_of(act) {
                let scratch = act.scratch();
                let start = scratch.snapshot();
                let mut crashed = 0;
                let mut done = false;
                let changes = fault::recorded(|| {
                    assert!(crash_at(step, || run(act, &scratch).unwrap()));
                    crashed = fault::changes();
                    recover(&scratch);
                    if !is_done(act, &scratch) {
                        run(act, &scratch).unwrap();
                        done = true;
                    }
                });
                let disk = Disk::from_snapshot(start, changes);
                let all = disk.changes.len();
                for cut in crashed..=all {
                    for tree in disk.cuts(cut) {
                        check(act, tree, done && cut == all, &mut seen);
                    }
                }
            }
        }
    });
}

/// The same for the folder's own directories that the first run made.
#[test]
fn a_power_cut_after_the_next_run_leaves_the_directories_the_first_made() {
    let place = |scratch: &Scratch| {
        let (mut writer, _) = Writer::open(root(scratch), NOW).unwrap();
        let mut new = staged(&mut writer, b"new").unwrap();
        let trash = Versioning::TrashCan;
        writer.put(&ip("a/b/f"), &mut new, ATTRIBUTES, None, trash, NOW)
    };
    let base = Act::New.scratch();
    let steps = calls(|| drop(place(&base).unwrap()));
    for step in 0..steps {
        let scratch = Act::New.scratch();
        let start = scratch.snapshot();
        let mut done = false;
        let changes = fault::recorded(|| {
            assert!(crash_at(step, || drop(place(&scratch).unwrap())));
            done = place(&scratch).is_ok();
        });
        let disk = Disk::from_snapshot(start, changes);
        for tree in disk.cuts(disk.changes.len()) {
            let whole = tree.get("a/b/f").and_then(|(node, _)| node.as_ref());
            let whole = whole.is_some_and(|(content, _)| content == b"new");
            assert!(whole || !done, "{step}: {tree:?}");
        }
    }
}

/// Whether `act` has nothing left to do.
pub(super) fn is_done(act: Act, scratch: &Scratch) -> bool {
    match act {
        Act::Remove(_) => !Scratch::present(&scratch.at("d/f.txt")),
        Act::FileToDir => scratch.is_dir("d/f.txt"),
        _ => scratch.read("d/f.txt").as_deref() == Some(b"new"),
    }
}

/// One flush fails, once, and with it what it was for may be lost for good;
/// the caller goes on as it is told. What it is then told is done is on the
/// disk.
#[test]
fn a_flush_that_fails_once_loses_nothing() {
    both_ways(|| {
        for act in [
            Act::New,
            Act::Replace(Versioning::TrashCan),
            Act::Replace(Versioning::Off),
            Act::KeepMode,
            Act::DirToFile,
        ] {
            let mut seen = HashSet::new();
            for nth in 0.. {
                let scratch = act.scratch();
                let root = root(&scratch);
                let (mut writer, _) = Writer::open(Arc::clone(&root), NOW).unwrap();
                let start = scratch.snapshot();
                let failed = Rc::new(Cell::new(false));
                let changes = fault::recorded(|| {
                    let told = Rc::clone(&failed);
                    let mut flushes = 0;
                    let hook = move |op| {
                        flushes +=
                            usize::from(matches!(op, fault::Op::SyncFile | fault::Op::SyncDir));
                        if flushes == nth + 1 && !told.replace(told.get() || flushes == nth + 1) {
                            return Err(Errno::IO);
                        }
                        Ok(())
                    };
                    fault::with(hook, || keep_trying(act, &scratch, &root, &mut writer));
                });
                if !failed.get() {
                    break;
                }
                let disk = Disk::from_snapshot(start, changes);
                for tree in disk.cuts(disk.changes.len()) {
                    follow(tree, true, &mut seen, &|scratch, context| {
                        let context = format!("{act:?}, flush {nth}, {context}");
                        assert!(is_done(act, scratch), "{context}");
                        let trash = act != Act::Replace(Versioning::Off);
                        let had = !matches!(act, Act::New | Act::DirToFile);
                        assert!(!trash || !had || archived(scratch, b"old"), "{context}");
                    });
                }
            }
        }
    });
}

/// Places the new file as a caller does: again with the stage it gets back,
/// with a new one if it gets none, and after settling where it is told so.
fn keep_trying(act: Act, scratch: &Scratch, root: &Root, writer: &mut Writer) {
    let versioning = match act {
        Act::Replace(versioning) => versioning,
        _ => Versioning::TrashCan,
    };
    let attributes = if act == Act::KeepMode {
        NO_MODE
    } else {
        ATTRIBUTES
    };
    let mut new = None;
    for _ in 0..4 {
        if new.is_none() {
            new = staged(writer, b"new").unwrap();
        }
        let there = root.parent(&ip("d/f.txt"), Create::No);
        let expect = there.ok().and_then(|(dir, name)| dir.stat(&name).unwrap());
        let path = ip("d/f.txt");
        match writer.put(
            &path,
            &mut new,
            attributes,
            expect.as_ref(),
            versioning,
            NOW,
        ) {
            Ok(_) => return,
            Err(_) => writer.settle(NOW).unwrap(),
        };
    }
    panic!("{act:?}: {:?}", scratch.read("d/f.txt"));
}
