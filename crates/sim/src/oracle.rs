// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What "converged" means for engine members (the phase 0 gate), as a cheap
//! predicate the scheduler evaluates whenever nothing is in flight (and in an
//! engine scenario after every event until it first holds, and again after
//! each member coming back or fault ending until it next holds), and as the
//! full oracle a run applies once at its end.
//!
//! **The predicate** ([`converged`]) holds when at least one member runs and
//! every running member has finished its workload, has no staged writes, and
//! has every folder Up to date with nothing lacking; and when, per folder,
//! every member that holds it agrees on its records (the root set digest),
//! and every read or write holder on its heads. Agreement is compared by
//! digest (FNV through [`TraceHasher`]) over the engine's
//! [`Engine::fingerprint`]. The stored chunks are per member (a writer keeps
//! the chunks of versions others never fetched), so they are not compared:
//! "nothing lacking" is the per-member check that each stores every chunk
//! its tier wants.
//!
//! **The full oracle** ([`check`]) adds, per folder: (a) the same set of
//! record hashes on every member (TM-41); (b) for read and write holders the
//! same paths and heads in display order, and no record opaque (no scenario
//! plants one); (b′) what each has on its disk, its bases, matching its heads
//! (each path's base its first head, each conflict copy in its copy slot, no
//! base at a path without heads but a tree delete's own) and the same on
//! every read and write holder, and its files holding, byte for byte, just
//! those bases and the directories they are in (what a person replaced by a
//! link aside), every path checked: (b) refuses opaque
//! records in every gate scenario, so (b′) needs no carve-out (a future
//! scenario that plants them must make (b′) skip each path with no heads and
//! an opaque record, the `protocol.md` 4.4 residual, where the engine leaves
//! such a path's disk as it is); (c) every head that is not a tombstone
//! reassembled by every key holder to exactly the ledger's bytes, every
//! stored blob named by a held record or on the pending-free list, and, for a
//! sealed holder, every record kept sealed and every named blob matching its
//! ciphertext hash and the stored length a record names; (d) no issue naming
//! a peer or a record and only the issues the scenario expects, no close
//! blaming a peer, no overflowed connection, no internal error, exactly as
//! many writes refused as the scenario expects (none unless members write
//! with a read or sealed key), every start shown as Checking, and, over
//! every instance of each member, no high-water mark that fell and no counter
//! given to two records (no counter reuse within one device, checked
//! everywhere).
//!
//! A scenario may expect less ([`Expect`]). What it may only because the engine
//! still does it wrong, [`Expect::strict`] leaves out. With [`Expect::lost`] a
//! member may wait for content that no member has: "nothing lacking" is then
//! "nothing lacking that somebody has", (c) passes over such heads, and (b′) wants
//! them on no disk and lets what they replaced be there.

use core::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use licketysync_engine::disk::Seen;
use licketysync_engine::inspect::{
    FolderView, HeadView, Place, RecordState, RecordView, conflict_copy_name, stored_blob,
};
use licketysync_engine::runtime::PeerId;
use licketysync_engine::{Engine, FolderState, Issue, IssueKind};
use licketysync_keys::chunk::cipher_hash;
use licketysync_keys::{CipherHash, FolderId, RecordHash, Tier};
use licketysync_protocol::record::Kind;

use crate::member::{Ledger, Member};
use crate::scenario::Sim;
use crate::trace::TraceHasher;

/// The digest of what `engine` holds of `folder`, its heads included or not.
fn digest(engine: &Engine, folder: &FolderId, heads: bool) -> u64 {
    let mut h = TraceHasher::default();
    let mut part = 0u8;
    engine.fingerprint(folder, &mut |bytes: &[u8]| {
        if bytes == b"heads" {
            part = 1;
        }
        if heads || part == 0 {
            h.write_bytes(bytes);
        }
    });
    h.finish()
}

/// The cheap convergence predicate (module documentation).
#[must_use]
pub fn converged(sim: &Sim<Member>) -> bool {
    converged_but(sim, Expect::default())
}

/// [`converged`], but for what [`Expect::stale`] and [`Expect::lost`] allow.
#[must_use]
pub fn converged_but(sim: &Sim<Member>, expect: Expect) -> bool {
    let Expect { stale, lost, .. } = expect;
    let members: Vec<(PeerId, &Member)> = sim.peers().collect();
    // The cheap checks first, a member's views only if they all pass: the
    // simulator may evaluate this after every event.
    let unready = |(id, m): &(PeerId, &Member)| {
        m.engine().is_none()
            || !m.done()
            || sim.storage(*id).is_none_or(|s| s.staged_len() != 0)
            || (!lost && m.known_up_to_date() == Some(false))
    };
    if members.is_empty() || members.iter().any(unready) {
        return false;
    }
    let rests = |m: &Member| m.up_to_date() || (lost && m.only_lacks());
    if !members.iter().all(|(_, m)| rests(m)) {
        return false;
    }
    let mut records: BTreeMap<FolderId, u64> = BTreeMap::new();
    let mut heads: BTreeMap<FolderId, u64> = BTreeMap::new();
    for e in members.iter().filter_map(|(_, m)| m.engine()) {
        for folder in e.folder_ids() {
            let r = digest(e, &folder, false);
            if *records.entry(folder).or_insert(r) != r {
                let first = members
                    .iter()
                    .find_map(|(_, m)| m.engine()?.folder(&folder));
                let both = first.zip(e.folder(&folder));
                if !(stale
                    && both
                        .is_some_and(|(all, one)| only_stale(&all.records, one.tier, &one.records)))
                {
                    return false;
                }
            }
            if e.folder(&folder).is_some_and(|v| v.tier != Tier::Sealed) {
                let full = digest(e, &folder, true);
                if *heads.entry(folder).or_insert(full) != full {
                    return false;
                }
            }
        }
    }
    members.iter().all(|(_, m)| m.up_to_date())
        || records.keys().all(|folder| {
            let engines = members.iter().filter_map(|(_, m)| m.engine());
            let views: Vec<_> = engines.filter_map(|e| e.folder(folder)).collect();
            let stored = stored(&views);
            let mut lacking = views.iter().flat_map(|v| &v.lacking);
            lacking.all(|c| !stored.contains(c))
        })
}

/// The chunks that somebody has.
pub(crate) fn stored<'v>(views: impl IntoIterator<Item = &'v FolderView>) -> BTreeSet<CipherHash> {
    let all = views.into_iter().flat_map(|v| &v.stored_chunks);
    all.copied().collect()
}

/// The records that `v` holds of which nobody has the whole content, `stored` being
/// what anybody has.
fn lost(v: &FolderView, stored: &BTreeSet<CipherHash>) -> BTreeSet<RecordHash> {
    let lacks = |r: &&RecordView| r.chunks.iter().any(|c| !stored.contains(&c.cipher_hash));
    v.records.iter().filter(lacks).map(|r| r.hash).collect()
}

/// Whether `one` is a sealed holder's and has every record of `all`, and beside
/// them only versions and deletions: copies that no write holder has named to it.
fn only_stale(all: &[RecordView], tier: Tier, one: &[RecordView]) -> bool {
    let has: BTreeSet<_> = one.iter().map(|r| r.hash).collect();
    let want: BTreeSet<_> = all.iter().map(|r| r.hash).collect();
    let mut more = one.iter().filter(|r| !want.contains(&r.hash));
    tier == Tier::Sealed && want.is_subset(&has) && more.all(|r| !r.cleanup)
}

/// A digest of every running member's final state, records, heads and
/// stored chunks included: two runs of one seed give the same.
#[must_use]
pub fn state_digest(sim: &Sim<Member>) -> u64 {
    let mut h = TraceHasher::default();
    for (id, e) in sim.peers().filter_map(|(id, m)| Some((id, m.engine()?))) {
        h.write_u64(id.as_u64());
        for folder in e.folder_ids() {
            h.write_u64(digest(e, &folder, true));
            // A stored chunk no held record names is on the pending-free
            // list, on its way out at the next round's end, whenever that
            // comes: not part of the state. One named again stays listed
            // until then, and is part of it from the start.
            if let Some(v) = e.folder(&folder) {
                let named = named(&v);
                for c in v.stored_chunks.iter().filter(|c| named.contains(c)) {
                    h.write(c.as_bytes());
                }
            }
        }
    }
    h.finish()
}

/// The chunks the records `v` holds name.
fn named(v: &FolderView) -> BTreeSet<CipherHash> {
    v.records
        .iter()
        .flat_map(|r| r.chunks.iter().map(|c| c.cipher_hash))
        .collect()
}

/// What a scenario expects beyond the common criteria.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is one thing a scenario expects, apart from the others"
)]
pub struct Expect {
    /// The own-ID hint (a restored or cloned device) is expected.
    pub own_counter_ahead: bool,
    /// A store failure is expected.
    pub store_failure: bool,
    /// What the peers' files are expected to raise.
    pub files: &'static [IssueKind],
    /// The engine is expected to write a conflict copy down as a file of its
    /// own, in a record no member asked for: one the ledger does not know has
    /// to hold bytes that it does.
    pub promoted: bool,
    /// Any number of writes refused because the key cannot write is expected
    /// beside [`Expect::refused`]: a device with a read key whose file a crash
    /// left as no base says.
    pub no_key: bool,
    /// A sealed holder may keep copies that no other holds (`protocol.md` 4.5,
    /// "Stale copies"): of a directory deleted within another while it was
    /// away, it gets the outer deletion alone. The cleanup of the inner one
    /// then never applies there, and since it names the copies, no write holder
    /// names them again while it lasts. And of a file replaced twice while its
    /// store failed it keeps the first version, which the write holders note but
    /// do not name until something else starts a round.
    pub stale: bool,
    /// Empty directories that no record names may be left: one that was to go
    /// while a person's new file was in it, and which nobody looks at again
    /// when that file goes too.
    pub leftover: bool,
    /// The content of some versions may be gone from every device: whoever wrote
    /// them was put back from a backup. Each device then waits for it, or shows
    /// another version (`protocol.md` 4.4, "A version whose content is not here").
    pub lost: bool,
    /// How many writes the engine refuses ([`Ledger::refused`]): exactly
    /// these, so that fewer writes never pass for convergence.
    pub refused: u64,
}

impl Expect {
    /// The same, less what is allowed only because the engine still does it
    /// wrong ([`Expect::stale`], [`Expect::leftover`]).
    #[must_use]
    pub const fn strict(self) -> Self {
        Self {
            stale: false,
            leftover: false,
            ..self
        }
    }

    fn allows(self, issue: &Issue) -> bool {
        match issue.kind {
            IssueKind::OwnCounterAhead => self.own_counter_ahead,
            IssueKind::StoreFailure(_) => self.store_failure,
            ref kind => self.files.contains(kind),
        }
    }
}

/// The full oracle (module documentation). The first difference found, as
/// text, on failure.
///
/// # Errors
/// What differs.
pub fn check(
    sim: &Sim<Member>,
    ledger: &Rc<RefCell<Ledger>>,
    expect: Expect,
) -> Result<(), String> {
    check_ledger(sim, &ledger.borrow(), expect)?;
    let mut by_folder: BTreeMap<FolderId, Vec<(PeerId, FolderView)>> = BTreeMap::new();
    for (id, m) in sim.peers() {
        let e = m
            .engine()
            .ok_or_else(|| format!("{id}: its config was refused"))?;
        if !m.done() {
            return Err(format!("{id}: workload not done"));
        }
        if sim.storage(id).is_none_or(|s| s.staged_len() != 0) {
            return Err(format!("{id}: staged writes left"));
        }
        for folder in e.folder_ids() {
            let view = e.folder(&folder).ok_or_else(|| format!("{id}: no view"))?;
            if view.state != FolderState::UpToDate && !(expect.lost && m.only_lacks()) {
                return Err(format!("{id}: folder {folder} is {:?}", view.state));
            }
            by_folder.entry(folder).or_default().push((id, view));
        }
    }
    if by_folder.is_empty() {
        return Err("no member runs".to_owned());
    }
    for (folder, views) in &by_folder {
        let stored = stored(views.iter().map(|(_, v)| v));
        for (id, v) in views {
            let mut lacking = v.lacking.iter();
            if lacking.any(|c| !expect.lost || stored.contains(c)) {
                return Err(format!("{id}: lacks {} chunks", v.lacking.len()));
            }
        }
        check_records(expect, folder, views)?;
        check_heads(sim, folder, views)?;
        check_bases(sim, &ledger.borrow(), folder, views, &stored)?;
        let read = check_chunks(sim, ledger, expect, folder, views, &stored)?;
        check_files(sim, &ledger.borrow(), expect, folder, views, &read)?;
    }
    Ok(())
}

fn check_ledger(sim: &Sim<Member>, ledger: &Ledger, expect: Expect) -> Result<(), String> {
    if let Some((peer, e)) = ledger.configs_refused.first() {
        return Err(format!("{peer}: config refused: {e}"));
    }
    if let Some((peer, issue)) = ledger
        .issues
        .iter()
        .find(|(_, i)| i.blames() || !expect.allows(i))
    {
        return Err(format!("{peer}: unexpected issue {issue:?}"));
    }
    if ledger.bad_closes > 0 {
        return Err(format!("{} closes blamed a peer", ledger.bad_closes));
    }
    if ledger.internal_errors > 0 {
        return Err(format!("{} internal errors", ledger.internal_errors));
    }
    let free = if expect.no_key { ledger.no_key } else { 0 };
    if ledger.refused - free != expect.refused {
        return Err(format!(
            "{} writes refused, not {}: the first {:?}",
            ledger.refused, expect.refused, ledger.why_refused
        ));
    }
    if let Some((peer, before, after)) = ledger.hw_fell.first() {
        return Err(format!(
            "{peer}: its high-water mark fell from {before} to {after}"
        ));
    }
    if let Some((peer, counter)) = ledger.counters_reused.first() {
        return Err(format!("{peer}: counter {counter} given to two records"));
    }
    if sim.stats().overflowed > 0 {
        return Err(format!("{} connections overflowed", sim.stats().overflowed));
    }
    if let Some((peer, _)) = ledger.starts.iter().find(|(_, ok)| !ok) {
        return Err(format!(
            "{peer}: a start did not show Checking, then Syncing or Up to date"
        ));
    }
    Ok(())
}

/// (a), and (b)'s no opaque record (no scenario plants one; the adversary
/// tests do, outside the oracle).
fn check_records(
    expect: Expect,
    folder: &FolderId,
    views: &[(PeerId, FolderView)],
) -> Result<(), String> {
    let Some((first_peer, first)) = views.first() else {
        return Ok(());
    };
    let hashes = |v: &FolderView| v.records.iter().map(|r| r.hash).collect::<BTreeSet<_>>();
    let want = hashes(first);
    for (peer, v) in views {
        if hashes(v) != want && !(expect.stale && only_stale(&first.records, v.tier, &v.records)) {
            return Err(format!(
                "{peer} and {first_peer} hold different records of {folder}"
            ));
        }
        let sealed = v.tier == Tier::Sealed;
        for r in &v.records {
            let ok = if sealed {
                r.state == RecordState::Sealed
            } else {
                r.state == RecordState::Applied
            };
            if !ok {
                return Err(format!("{peer}: record {} is {:?}", r.hash, r.state));
            }
        }
    }
    Ok(())
}

/// (b): the same heads in display order on every read and write holder.
fn check_heads(
    sim: &Sim<Member>,
    folder: &FolderId,
    views: &[(PeerId, FolderView)],
) -> Result<(), String> {
    let mut want: Option<(PeerId, Vec<(String, Vec<_>)>)> = None;
    for (peer, v) in views {
        if v.tier == Tier::Sealed {
            continue;
        }
        let Some(e) = sim.peer(*peer).and_then(Member::engine) else {
            continue;
        };
        let files: Vec<(String, Vec<_>)> = e
            .files(folder)
            .into_iter()
            .map(|f| (f.path, f.heads.iter().map(|h| h.hash).collect()))
            .collect();
        match &want {
            None => want = Some((*peer, files)),
            Some((p, w)) if *w != files => {
                return Err(format!("{peer} and {p} differ in the heads of {folder}"));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// A holder's disk: each path with heads, and its bases.
type Disk = Vec<(String, Vec<(Place, RecordHash)>)>;

/// The bases a read or write holder has at a path with heads: its first head
/// at the path, and each conflict copy (`copies`, in display order) that a
/// name fits in its `Place::Copy` slot, of copies that share a name only the
/// first, as the engine names them.
fn expected_bases(
    path: &str,
    first: Option<RecordHash>,
    copies: &[RecordHash],
) -> Vec<(Place, RecordHash)> {
    let mut named = BTreeSet::new();
    first
        .map(|h| (Place::Path, h))
        .into_iter()
        .chain(copies.iter().filter_map(|c| {
            conflict_copy_name(path, c)
                .filter(|name| named.insert(name.clone()))
                .map(|name| (Place::Copy(name), *c))
        }))
        .collect()
}

/// (b′): what each read and write holder has on its disk (its bases)
/// matches its heads ([`expected_bases`]); at a path with no heads the only
/// base is a held tree delete's at its own directory, so that nothing
/// beneath a tree delete keeps a base unless it is live; and every read and
/// write holder has the same slots. Every path
/// is checked, since (b) refuses opaque records in every gate scenario
/// (module documentation), but for one that a link hides on a holder's disk:
/// what is there stays as it is, and so does its base.
///
/// A head whose content nobody has is on no disk (`protocol.md` 4.4, "A version
/// whose content is not here"). Beside it a holder may still have the file that it
/// replaced, unless one that is here did too: at the path, where no other version is
/// or that one is beside it, or as a conflict copy. Which
/// one depends on what the holder had, so there the holders may differ.
pub(crate) fn check_bases(
    sim: &Sim<Member>,
    ledger: &Ledger,
    folder: &FolderId,
    views: &[(PeerId, FolderView)],
    stored: &BTreeSet<CipherHash>,
) -> Result<(), String> {
    let hidden = |peer: PeerId, path: &str| {
        let look = sim.disk(peer).map(|d| d.look(&(*folder, path.to_owned())));
        matches!(look, Some(Seen::Foreign | Seen::Unseen))
    };
    let mut want: Option<(PeerId, Disk)> = None;
    for (peer, v) in views {
        if v.tier == Tier::Sealed {
            continue;
        }
        let Some(e) = sim.peer(*peer).and_then(Member::engine) else {
            continue;
        };
        let mut disk = Vec::new();
        let mut headed: BTreeSet<String> = BTreeSet::new();
        let lost = lost(v, stored);
        for f in e.files(folder) {
            headed.insert(f.path.clone());
            let heads = f.heads.iter().map(|h| h.hash);
            let (away, here): (Vec<_>, Vec<_>) = heads.partition(|h| lost.contains(h));
            if f.not_here != away || f.conflict_copies.iter().any(|c| away.contains(c)) {
                return Err(format!(
                    "{peer}: {} of the heads at {} are nowhere, and it says {}",
                    away.len(),
                    f.path,
                    f.not_here.len()
                ));
            }
            let mut expected = expected_bases(&f.path, here.first().copied(), &f.conflict_copies);
            let mut bases = f.bases.clone();
            if hidden(*peer, &f.path) {
                // A link is in the way, so its base stays what it was.
                bases.clone_from(&expected);
            }
            if !away.is_empty() {
                let shown = f.heads.iter().find(|h| Some(&h.hash) == here.first());
                let beside = |h: &HeadView| {
                    let is = |(at, of): &(Place, _)| *at != Place::Path && *of == h.hash;
                    f.bases.iter().any(is)
                };
                let may_stay = |(place, record): &(Place, RecordHash)| {
                    let copy = conflict_copy_name(&f.path, record).map(Place::Copy);
                    let at = match place {
                        Place::Path => shown.is_none_or(|h| h.tombstone || beside(h)),
                        Place::Copy(_) => Some(place) == copy.as_ref(),
                    };
                    let gone = |by: &RecordHash| ledger.replaces(by, record) == Some(true);
                    let kept = here.iter().all(|h| h != record && !gone(h));
                    at && kept && !away.contains(record)
                };
                let (stay, other): (Vec<_>, Vec<_>) = bases.into_iter().partition(may_stay);
                bases = other;
                if stay.iter().any(|(place, _)| *place == Place::Path) {
                    expected.retain(|(place, _)| *place != Place::Path);
                }
            }
            expected.sort();
            bases.sort();
            if bases != expected {
                let (have, want) = (bases.len(), expected.len());
                return Err(format!(
                    "{peer}: the disk at {} is not its heads \
                     ({have} bases, {want} expected)",
                    f.path
                ));
            }
            if away.is_empty() {
                disk.push((f.path, bases));
            }
        }
        let heads: BTreeSet<RecordHash> = e
            .files(folder)
            .iter()
            .flat_map(|f| f.heads.iter().map(|h| h.hash))
            .collect();
        // Held records that are no head and no cleanup: the tree deletes.
        let trees: BTreeSet<RecordHash> = v
            .records
            .iter()
            .filter(|r| !r.cleanup && !heads.contains(&r.hash))
            .map(|r| r.hash)
            .collect();
        for (path, place, hash) in e.bases_beneath(folder, "") {
            if headed.contains(&path) || views.iter().any(|(p, _)| hidden(*p, &path)) {
                continue;
            }
            if place != Place::Path || !trees.contains(&hash) {
                return Err(format!(
                    "{peer}: a base of {folder} lies at a path with no heads \
                     and is no tree delete's"
                ));
            }
            disk.push((path, vec![(place, hash)]));
        }
        disk.sort();
        match &want {
            None => want = Some((*peer, disk)),
            Some((p, w)) if *w != disk => {
                return Err(format!(
                    "{peer} and {p} differ in what is on the disk of {folder}"
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// (b′): each read and write holder's files hold just what its bases say, by
/// the bytes of its heads (`read`, from [`check_chunks`]), or, for a version that
/// one whose content nobody has replaced, by the ledger's.
fn check_files(
    sim: &Sim<Member>,
    ledger: &Ledger,
    expect: Expect,
    folder: &FolderId,
    views: &[(PeerId, FolderView)],
    read: &HeadBytes,
) -> Result<(), String> {
    for (peer, v) in views {
        let engine = sim.peer(*peer).and_then(Member::engine);
        let (Some(e), Some(disk)) = (engine, sim.disk(*peer)) else {
            continue;
        };
        if v.tier == Tier::Sealed {
            continue;
        }
        // Each file's bytes, `None` for a directory; and what may be anything.
        let mut want: BTreeMap<String, Option<&[u8]>> = BTreeMap::new();
        let mut any: BTreeSet<String> = BTreeSet::new();
        for f in e.files(folder) {
            for (place, record) in &f.bases {
                let path = match place {
                    Place::Path => f.path.clone(),
                    Place::Copy(name) => name.clone(),
                };
                let Some(head) = f.heads.iter().find(|h| h.hash == *record) else {
                    match ledger.bytes.get(record).filter(|b| !b.is_empty()) {
                        Some(bytes) => {
                            want.entry(path).or_insert(Some(bytes));
                        }
                        // A deletion, a directory, an empty file, or a copy made a
                        // file of its own.
                        None => {
                            any.insert(path);
                        }
                    }
                    continue;
                };
                if head.tombstone {
                    continue;
                }
                let bytes = head
                    .is_file()
                    .then(|| {
                        read.get(&(*peer, *folder, *record))
                            .map(Vec::as_slice)
                            .ok_or_else(|| format!("{peer}: base {record} was not read back"))
                    })
                    .transpose()?;
                want.insert(path, bytes);
            }
        }
        for (path, bytes) in &want {
            let at = (*folder, path.clone());
            let holds = match disk.look(&at) {
                Seen::Foreign | Seen::Unseen => true,
                Seen::Absent => false,
                Seen::Here(_) => disk.content(&at) == *bytes,
            };
            if !holds {
                return Err(format!("{peer}: the file at {path} is not its base"));
            }
        }
        for (_, path) in disk.paths().filter(|at| at.0 == *folder) {
            // A link keeps the directories above it.
            let links = || disk.paths().filter(|at| disk.look(at) == Seen::Foreign);
            let beneath = |p: &String| p.starts_with(&format!("{path}/"));
            let within = || {
                want.keys().chain(&any).any(beneath)
                    || links().any(|(f, p)| f == folder && beneath(p))
            };
            let look = disk.look(&(*folder, path.clone()));
            let directory = matches!(look, Seen::Here(f) if f.kind == Kind::Directory);
            // A file in one is itself no base, or it is within.
            let may_stay = directory && (within() || expect.leftover);
            if !want.contains_key(path) && !any.contains(path) && look != Seen::Foreign && !may_stay
            {
                return Err(format!("{peer}: {path} is on the disk and is no base"));
            }
        }
    }
    Ok(())
}

/// The bytes of every file head on each key holder, as its own store gave them.
/// They are of one [`check`] alone, and one holder's never stand for another's.
type HeadBytes = BTreeMap<(PeerId, FolderId, RecordHash), Vec<u8>>;

/// (c): reassembly on key holders, blobs on sealed holders. Returns the bytes
/// it read, for [`check_files`]: decrypting them is most of what a scenario
/// costs.
fn check_chunks(
    sim: &Sim<Member>,
    ledger: &Rc<RefCell<Ledger>>,
    expect: Expect,
    folder: &FolderId,
    views: &[(PeerId, FolderView)],
    stored: &BTreeSet<CipherHash>,
) -> Result<HeadBytes, String> {
    let mut read = HeadBytes::new();
    for (peer, v) in views {
        let (Some(e), Some(storage)) =
            (sim.peer(*peer).and_then(Member::engine), sim.storage(*peer))
        else {
            continue;
        };
        let named = named(v);
        if let Some(c) = v.stored_chunks.iter().find(|c| {
            let kept = v.kept_chunks.binary_search(c).is_ok();
            !named.contains(c) && !kept && !v.pending_free.contains(c)
        }) {
            return Err(format!(
                "{peer}: blob {c} is kept with no record and no loss naming it and no free pending"
            ));
        }
        for loss in &v.losses {
            let hash = loss.record;
            let bytes = e
                .read_kept(storage, folder, &hash)
                .map_err(|e| format!("{peer}: the loss {hash} does not read back: {e:?}"))?;
            if !known(&ledger.borrow(), expect, &hash, &bytes) {
                return Err(format!("{peer}: the loss {hash} reads other bytes"));
            }
        }
        if v.tier == Tier::Sealed {
            check_sealed_blobs(*peer, v, storage)?;
            continue;
        }
        let lost = lost(v, stored);
        for f in e.files(folder) {
            let heads = f.heads.iter().filter(|h| !lost.contains(&h.hash));
            for head in heads.filter(|h| h.is_file()) {
                let bytes = e
                    .read_file(storage, folder, &head.hash)
                    .map_err(|e| format!("{peer}: head {} does not read back: {e:?}", head.hash))?;
                if !known(&ledger.borrow(), expect, &head.hash, &bytes) {
                    return Err(format!(
                        "{peer}: head {} reads other bytes than were written",
                        head.hash
                    ));
                }
                read.insert((*peer, *folder, head.hash), bytes);
            }
        }
    }
    Ok(read)
}

/// Whether the version `hash` holds `bytes` rightly: those written with it or, for a
/// record that no member asked for ([`Expect::promoted`]), some that were written.
fn known(ledger: &Ledger, expect: Expect, hash: &RecordHash, bytes: &[u8]) -> bool {
    match ledger.bytes.get(hash) {
        Some(written) => *written == bytes,
        None => expect.promoted && ledger.bytes.values().any(|b| *b == bytes),
    }
}

fn check_sealed_blobs(
    peer: PeerId,
    v: &FolderView,
    storage: &crate::storage::SimStorage,
) -> Result<(), String> {
    let named = named(v);
    for hash in v.stored_chunks.iter().filter(|c| named.contains(c)) {
        let blob = stored_blob(storage, &v.folder, hash)
            .ok()
            .flatten()
            .ok_or_else(|| format!("{peer}: blob {hash} missing"))?;
        if cipher_hash(&blob) != *hash {
            return Err(format!("{peer}: blob {hash} does not hash to its name"));
        }
        let named = v.records.iter().flat_map(|r| r.chunks.iter()).any(|c| {
            c.cipher_hash == *hash && usize::try_from(c.stored_len).ok() == Some(blob.len())
        });
        if !named {
            return Err(format!(
                "{peer}: blob {hash} has no record naming its length"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record hash whose first bytes are `head`, the rest zero.
    fn hash(head: &[u8]) -> RecordHash {
        let mut h = [0u8; 32];
        for (b, x) in h.iter_mut().zip(head) {
            *b = *x;
        }
        RecordHash(h)
    }

    #[test]
    fn a_sealed_device_may_keep_versions_but_lack_nothing_and_keep_no_cleanup() {
        let record = |n: u8, cleanup| RecordView {
            hash: hash(&[n]),
            state: RecordState::Sealed,
            cleanup,
            forget_before: 0,
            dot: None,
            chunks: Vec::new(),
        };
        let all = [record(1, false), record(2, true)];
        let more = |n, cleanup| [all.to_vec(), vec![record(n, cleanup)]].concat();
        assert!(only_stale(&all, Tier::Sealed, &more(3, false)));
        assert!(!only_stale(&all, Tier::Sealed, &more(3, true)));
        assert!(!only_stale(&all, Tier::Read, &more(3, false)));
        let lacks = [record(1, false), record(3, false)];
        assert!(!only_stale(&all, Tier::Sealed, &lacks));
    }

    #[test]
    fn of_copies_that_share_a_name_only_the_first_has_the_slot() {
        // Two copies of one path whose record hashes share their first four
        // bytes share one name; the engine gives the slot to the first in
        // display order, and so does the oracle.
        let first = hash(&[9]);
        let (a, b, c) = (hash(&[1, 2, 3, 4, 5]), hash(&[1, 2, 3, 4, 6]), hash(&[7]));
        let name = |r: &RecordHash| conflict_copy_name("f.txt", r);
        assert_eq!(name(&a), name(&b));
        let named = |r: &RecordHash| (Place::Copy(name(r).unwrap_or_default()), *r);
        assert_eq!(
            expected_bases("f.txt", Some(first), &[b, c, a]),
            vec![(Place::Path, first), named(&b), named(&c)]
        );
        let long = format!("{}/f", "d".repeat(4_090));
        assert_eq!(
            expected_bases(&long, Some(first), &[a]),
            vec![(Place::Path, first)],
            "a copy that no name fits has no slot"
        );
    }
}
