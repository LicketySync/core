// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The engine scenarios: real engines as [`Member`]s, each over
//! `Timing::SPEC` with 1200 s of simulated time, any probes on the way, the
//! oracle applied at the end and again, unchanged and with no new issue, at
//! the first quiet moment 60 s (two `STATUS_INTERVAL`s) or more later, waited
//! for up to 1200 s ([`Run::check`]). A run stops at its first quiet moment,
//! so only a slow seed spends either limit; in `engine-chaos`, nine of seeds
//! 0 to 7999 needed more than 600 s for one or the other. They are the phase
//! 0 gate (`crates/engine/tests/converge.rs` runs every one but
//! `engine-drops-stress` over seeds 0 to 4, and the nightly job over more).
//! Measured on seeds 0 to 9 with a 600 s limit: at a drop rate of 0.2
//! (`engine-drops-stress`) none reaches a quiet moment within 600 s, since a
//! handshake and a first round need some 25 pieces in a row to survive and
//! the connections keep dropping; at 0.1 (`engine-drops`, the gate's rate)
//! every one converges.
//!
//! So that a slow engine cannot pass on that budget, the files must also
//! first match (the predicate holds after an event, whatever is in flight)
//! within a bound: [`MATCH_BY`], 240 s, or 360 s in `engine-reconnect` and
//! 300 s in `engine-late-joiner`. Over seeds 0 to 999 (`engine-chaos` 0 to
//! 7999, `engine-late-joiner` 0 to 299) the latest first match, from 0, is
//! 117 s in `engine-reconnect`, 92 s in `engine-late-joiner` (77 s after its
//! isolation ends), 116 s in `engine-partition` and `engine-tree-delete`
//! (1.3 s after their cut heals), 73 s in `engine-chaos` (99 % by 47 s) and
//! 71 s in `engine-person`, whose people go on editing (seeds 0 to 479), and
//! 52 s or less elsewhere. Each bound is about three times its scenario's
//! latest, but in `engine-partition` and `engine-tree-delete` 240 s is about
//! twice their 116 s and about 125 s past their cut, which heals at a fixed
//! 115 s. In `engine-expiry` and three of the watermark runs the files first
//! match at 3 to 6 s, before a later stop or clock step.
//!
//! That bound covers the first time the running members' files match. Each
//! member that comes back (restarts after a crash or a stop, or resumes) and
//! each fault that ends (a cut heals, a disk has room again, commits work
//! again) is then timed from that instant until the predicate next holds,
//! with that member running ([`Sim::catch_ups`]): within [`CATCH_UP_BY`],
//! 240 s. A member that goes down again first must have done so within the
//! bound. Timing from the comeback, not from the end of every fault active
//! then, needs no rule for which fault holds which member back, and counts
//! fault time on purpose: a member restarted inside a cut that lasts past
//! the bound fails however well its engine does. Of overlapping cuts, each
//! is timed from its own end. Only `engine-chaos` (2 s of a full disk)
//! and `engine-person` restart a member while another fault lasts. A clock step, a
//! [`Fault::Reconnect`] or the network's own reconnection is no comeback,
//! and a change made after the first match with no later comeback is not
//! timed: [`LIMIT`] alone bounds those. Over the same seeds the latest
//! catch-up is 77 s in `engine-late-joiner` (its cut healing; median 47 s),
//! 79 s in `engine-person` (seeds 0 to 479),
//! 67 s in `engine-chaos` (99 % by 40 s), 40 s in the `engine-identical-*`
//! runs, 34 s in `engine-crash`, 31 s in `engine-clones` and 27 s or less
//! elsewhere; 240 s is about three times the latest.
//!
//! Unless a scenario says otherwise, peers 0 to 4 hold the write key and run
//! the default workload ([`default_workload`]), the first step at 1 s and the
//! rest 300 ms apart. Files are cut by the folder's keyed chunker (`keys.md`
//! 3.2), whose chunks are 512 KiB to 4 MiB. The default workload's larger
//! file is a [`BIG_FILE`] of several chunks in `engine-clean`,
//! `engine-reconnect` (2 % of pieces dropped), `engine-cross-reorder`,
//! `engine-crash` and `engine-sealed-relay`, and a [`SMALL_FILE`] of one
//! chunk elsewhere. In `engine-drops`, `engine-drops-stress` and
//! `engine-chaos`, which drop a tenth or a fifth of the network's 64 KiB
//! pieces, a chunk of 512 KiB or more spans eight pieces or more and more
//! than half its transfers fail: with a 3.5 MiB file, neither `engine-drops`
//! nor `engine-chaos` converged on seeds 0 to 4 with a 600 s limit. In the
//! others the reason is memory: every peer holds every writer's file, and
//! with the larger file in all of them, the converge tests run by `cargo test` (as
//! cargo-mutants runs them, each process capped at 6 GiB) peaked at 9.0 GiB
//! on 16 threads, against 4.0 GiB with these five. `engine-pacing` writes
//! one 12 MiB file instead. Where two groups must never meet for
//! the whole run, the members are cut from each other ([`Member::cut`]):
//! a partition needs an end, which the run waits for before it can be
//! quiescent.
//!
//! Content takes its time: a chunk pass that met a `CHUNK_NOT_FOUND` waits
//! for a trigger, acted on at most once per `STATUS_INTERVAL` in each of two
//! windows (`protocol.md` 4.6), so in a mesh writing at once every chunk is on
//! every disk some 35 s in. A hash a refusal frees is kept for the next
//! connection in line whose pass waits, which asks within about a second
//! unless both its windows are spent, and up to the hold (`STATUS_INTERVAL`
//! and 1 s) then (4.6, "Several connections"), so such a hand-off can make it
//! some 65 s. A scenario whose edits must be made over versions already on
//! the editor's disk (an edit made before is concurrent with the version, 4.4
//! "Bases"; a delete or a rename of a path with nothing on the disk is
//! refused) makes them after that; `engine-partition` checks with a probe
//! that they are there.
//!
//! The `engine-identical-*` runs (the `identical` module) are two or three
//! members that write one path with the same bytes apart, meet, and then
//! change it once: every twin is covered, and nothing of the old content is
//! left anywhere (the identical-heads bug).
//!
//! In `engine-person` and `engine-person-calm` (the [`person`] module) the
//! edits are made as the run goes, and a second oracle asks whether anything a
//! person wrote is lost.

use core::cell::RefCell;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use licketysync_engine::disk::{Seen, Trouble};
use licketysync_engine::inspect::{HeadView, Place};
use licketysync_engine::runtime::{Instant, PeerId};
use licketysync_engine::{EngineConfig, FolderState, IssueKind};
use licketysync_keys::{FolderId, FolderKey, RecordHash, Signing, Tier};
use licketysync_protocol::record::Kind;

use crate::disk::{DiskFault, Edit};
use crate::member::{Action, Ledger, Member, Step, content, default_workload};
use crate::network::{NetworkConfig, Partition};
use crate::oracle::{self, Expect};
use crate::rng::SimRng;
use crate::scenario::{Fault, Outcome, PutBack, Scenario, Sim};
use crate::storage::{FailureMode, SimStorage};
use crate::world::{MAIN, World};

/// Simulated time a run may take.
pub const LIMIT: Instant = Instant::from_secs(1200);
/// How long after converging the oracle looks again (two
/// `STATUS_INTERVAL`s), at the first quiet moment from then on.
pub const RECHECK: Duration = Duration::from_secs(60);
/// How long the recheck may wait for that quiet moment.
const LIMIT_AGAIN: Duration = Duration::from_secs(1200);
/// How long the files may take to first match, unless a scenario says
/// otherwise ([`Run::check`]).
pub const MATCH_BY: Duration = Duration::from_secs(240);
/// How long the files may take to match again after a member comes back
/// or a fault ends ([`Sim::catch_ups`]).
pub const CATCH_UP_BY: Duration = Duration::from_secs(240);
/// The length of the default workload's larger file: 64 KiB more than the
/// keyed chunker's longest chunk (4 MiB), so two chunks or more under any key.
pub const BIG_FILE: usize = 65 << 16;
/// The length of that file in the other scenarios: 56 KiB, one chunk.
pub const SMALL_FILE: usize = 7 << 13;

const FIRST: Duration = Duration::from_secs(1);
const GAP: Duration = Duration::from_millis(300);

const fn p(id: u64) -> PeerId {
    PeerId::new(id)
}

/// A scenario's own expectations beyond the oracle's.
pub type Extra = fn(&Run) -> Result<(), String>;

/// One engine scenario, built and ready to run.
pub struct Run {
    /// Its name.
    pub name: &'static str,
    /// The simulation.
    pub sim: Sim<Member>,
    /// What the members share.
    pub ledger: Rc<RefCell<Ledger>>,
    /// Who holds what.
    pub world: World,
    /// What the oracle allows.
    pub expect: Expect,
    extra: Option<Extra>,
    /// Looks taken on the way, each at its instant, in order.
    probes: Vec<(Instant, Extra)>,
    /// By when the files must first match.
    match_by: Duration,
    /// Who edits the files as the run goes, if anyone does.
    pub person: Option<person::Person>,
    /// Whether a failure says the fewest acts of theirs that still fail.
    shrinks: bool,
}

/// What [`Run::check`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The outcome of the run to quiescence, its `failure` set by the oracle,
    /// its trace hash taken at the end of the recheck.
    pub outcome: Outcome,
    /// [`oracle::state_digest`] at the end.
    pub digest: u64,
}

impl Report {
    /// Whether the run converged, quiescent, within its budget, and every
    /// check passed.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.outcome.converged
            && self.outcome.quiescent
            && !self.outcome.exhausted
            && self.outcome.failure.is_none()
    }
}

impl Run {
    /// The main folder's ID.
    #[must_use]
    pub fn folder(&self) -> FolderId {
        self.world.folder_id(MAIN).unwrap_or(FolderId([0; 32]))
    }

    /// Runs to each probe's instant and takes its look, then to quiescence
    /// within [`LIMIT`], applies the oracle and the scenario's own
    /// expectations, checks that the files first matched (the predicate
    /// held, whatever was in flight) within the scenario's bound
    /// ([`MATCH_BY`] unless it says otherwise) and matched again within
    /// [`CATCH_UP_BY`] of every member coming back and every fault ending
    /// ([`Sim::catch_ups`]), runs [`RECHECK`] longer and checks that nothing
    /// changed and no issue was raised.
    pub fn check(&mut self) -> Report {
        let mut probed = None;
        for (at, look) in self.probes.clone() {
            self.sim.run_until(at);
            if let Err(e) = look(self) {
                probed = Some(format!("at {} ms: {e}", at.as_nanos() / 1_000_000));
                break;
            }
        }
        if let Some(mut person) = self.person.take() {
            probed = probed.or(person.act(self).err());
            self.person = Some(person);
        }
        let now = self.sim.now();
        let limit = if now < LIMIT {
            LIMIT
        } else {
            now.saturating_add(LIMIT_AGAIN)
        };
        let mut outcome = self.sim.run_until_quiescent(limit);
        let failure = if let Some(why) = probed {
            Some(why)
        } else if !(outcome.converged && outcome.quiescent) || outcome.exhausted {
            let why = self
                .verify()
                .err()
                .unwrap_or_else(|| "the predicate never held at a quiet moment".to_owned());
            Some(format!("did not converge: {why}"))
        } else {
            self.verify()
                .err()
                .or_else(|| self.late_match())
                .or_else(|| self.slow_catch_up())
        };
        let failure = failure.or_else(|| self.recheck());
        let failure = failure.map(|why| match &self.person {
            Some(person) if self.shrinks => format!("{why}\n{}", person.smallest()),
            _ => why,
        });
        if failure.is_some() {
            outcome.converged = false;
        }
        outcome.trace_hash = self.sim.trace_hash();
        outcome.failure = failure;
        Report {
            outcome,
            digest: oracle::state_digest(&self.sim),
        }
    }

    /// Runs [`RECHECK`] longer, and says what changed. A state that only an
    /// excuse allows ([`Expect::strict`]) may still be put right: one that was
    /// is looked at again.
    fn recheck(&mut self) -> Option<String> {
        const LOOKS: u32 = 4;
        for _ in 0..LOOKS {
            // `verify` has just passed on this state, so only a stricter look
            // can fail.
            let strict = self.expect.strict();
            let excused =
                strict != self.expect && oracle::check(&self.sim, &self.ledger, strict).is_err();
            let before = (
                oracle::state_digest(&self.sim),
                self.ledger.borrow().issues.len(),
            );
            self.sim.run_until(self.sim.now().saturating_add(RECHECK));
            // A lossy network may be mid-handshake at that instant: look at
            // the next quiet moment.
            let again = self
                .sim
                .run_until_quiescent(self.sim.now().saturating_add(LIMIT_AGAIN));
            let after = (
                oracle::state_digest(&self.sim),
                self.ledger.borrow().issues.len(),
            );
            if !(again.converged && again.quiescent) || again.exhausted {
                return Some("no quiet moment after the recheck".to_owned());
            }
            if before.1 != after.1 {
                let issues = self.ledger.borrow().issues.clone();
                return Some(format!(
                    "new issues during the recheck: {:?}",
                    issues.get(before.1..)
                ));
            }
            if let Err(e) = self.verify() {
                return Some(format!("after the recheck: {e}"));
            }
            if before.0 == after.0 {
                return None;
            }
            if !excused {
                break;
            }
        }
        Some("the state changed during the recheck".to_owned())
    }

    /// Why the files first matched too late, if they did.
    fn late_match(&self) -> Option<String> {
        let by = Instant::ZERO.saturating_add(self.match_by);
        match self.sim.first_converged() {
            Some(at) if at <= by => None,
            Some(at) => Some(format!(
                "the files first matched at {}, past the {} s bound",
                at_secs(at),
                self.match_by.as_secs()
            )),
            None => Some("the files never matched".to_owned()),
        }
    }

    /// Why the files matched too late after a comeback, if they did: the
    /// first such comeback.
    fn slow_catch_up(&self) -> Option<String> {
        self.sim.catch_ups().iter().find_map(|c| {
            let late = |took: Duration| took > CATCH_UP_BY;
            let back = format!("{} at {}", c.what, at_secs(c.at));
            let bound = CATCH_UP_BY.as_secs();
            match (c.matched, c.interrupted) {
                (Some(matched), _) => {
                    let took = matched.saturating_duration_since(c.at);
                    late(took).then(|| {
                        format!(
                            "{back}, and the files matched only {} later, at {}, past the {bound} s bound",
                            secs(took.as_nanos()),
                            at_secs(matched)
                        )
                    })
                }
                (None, Some(down)) => {
                    let took = down.saturating_duration_since(c.at);
                    let who = c.what.peer().map_or_else(String::new, |p| format!("{p} "));
                    late(took).then(|| {
                        format!(
                            "{back}, and {who}went down {} later, at {}, before the files matched, past the {bound} s bound",
                            secs(took.as_nanos()),
                            at_secs(down)
                        )
                    })
                }
                (None, None) => Some(format!("{back}, and the files never matched after")),
            }
        })
    }

    fn verify(&self) -> Result<(), String> {
        oracle::check(&self.sim, &self.ledger, self.expect)?;
        if let Some(person) = &self.person {
            person.check(self)?;
        }
        self.extra.map_or(Ok(()), |f| f(self))
    }

    /// The record `peer` wrote last at `path`.
    #[must_use]
    pub fn written(&self, peer: PeerId, path: &str) -> Option<RecordHash> {
        self.ledger
            .borrow()
            .written
            .iter()
            .rev()
            .find(|(w, p, _)| *w == peer && p == path)
            .map(|(_, _, h)| *h)
    }

    /// The heads of `path` on `peer`, by hash in display order.
    #[must_use]
    pub fn heads(&self, peer: PeerId, path: &str) -> Vec<RecordHash> {
        let folder = self.folder();
        self.sim
            .peer(peer)
            .and_then(Member::engine)
            .map(|e| e.files(&folder))
            .unwrap_or_default()
            .into_iter()
            .find(|f| f.path == path)
            .map(|f| f.heads.iter().map(|h| h.hash).collect())
            .unwrap_or_default()
    }
}

/// `362.517 s` or `30 s`: seconds, plainly, as the bounds are written.
fn secs(nanos: u128) -> String {
    let (whole, frac) = (nanos / 1_000_000_000, nanos % 1_000_000_000);
    if frac == 0 {
        return format!("{whole} s");
    }
    let frac = format!("{frac:09}");
    format!("{whole}.{} s", frac.trim_end_matches('0'))
}

/// [`secs`] of an instant.
fn at_secs(at: Instant) -> String {
    secs(u128::from(at.as_nanos()))
}

/// How a scenario's members are made.
struct Plan {
    world: World,
    tweak: fn(PeerId, &mut EngineConfig),
    workloads: BTreeMap<PeerId, Vec<Step>>,
    cuts: Vec<(Vec<PeerId>, Vec<PeerId>)>,
    expect: Expect,
    extra: Option<Extra>,
    probes: Vec<(Instant, Extra)>,
    match_by: Duration,
}

impl Plan {
    /// `peers` write members, each with the default workload, its larger
    /// file `big` bytes long.
    fn new(peers: u32, big: usize) -> Self {
        let world = World::new(peers);
        let workloads = world
            .ids()
            .into_iter()
            .map(|id| (id, default_workload(id, big, FIRST, GAP)))
            .collect();
        Self {
            world,
            tweak: |_, _| {},
            workloads,
            cuts: Vec::new(),
            expect: Expect::default(),
            extra: None,
            probes: Vec::new(),
            match_by: MATCH_BY,
        }
    }

    /// A plan with no workload.
    fn quiet(peers: u32) -> Self {
        let mut plan = Self::new(peers, 0);
        plan.workloads = BTreeMap::new();
        plan
    }

    /// Appends `steps` to `peer`'s workload.
    fn then(mut self, peer: PeerId, steps: Vec<Step>) -> Self {
        self.workloads.entry(peer).or_default().extend(steps);
        self
    }

    fn cut(&self, id: PeerId) -> BTreeSet<PeerId> {
        let mut out = BTreeSet::new();
        for (a, b) in &self.cuts {
            if a.contains(&id) {
                out.extend(b.iter().copied());
            }
            if b.contains(&id) {
                out.extend(a.iter().copied());
            }
        }
        out
    }

    /// The run of `name` for `seed`, the network and faults set by `scene`.
    fn build(
        self,
        name: &'static str,
        seed: u64,
        scene: impl FnOnce(Scenario<Member>) -> Scenario<Member>,
    ) -> Run {
        let ledger = Rc::new(RefCell::new(Ledger::default()));
        let world = self.world.clone();
        let folder = world.folder_id(MAIN);
        let cuts: BTreeMap<PeerId, BTreeSet<PeerId>> = world
            .ids()
            .into_iter()
            .map(|id| (id, self.cut(id)))
            .collect();
        let (shared, w, workloads, tweak) = (
            Rc::clone(&ledger),
            world.clone(),
            self.workloads,
            self.tweak,
        );
        let peers = u32::try_from(world.ids().len()).unwrap_or(0);
        let factory = move |id: PeerId| {
            let mut config = EngineConfig::new(w.device_seed(id), w.keys_of(id));
            config.signing = Signing::Deterministic;
            config.device_name = format!("peer-{}", id.as_u64());
            tweak(id, &mut config);
            let steps = workloads.get(&id).cloned().unwrap_or_default();
            let cut = cuts.get(&id).cloned().unwrap_or_default();
            Member::new(config, id, folder, steps, cut, Rc::clone(&shared))
        };
        let (edited, expect) = (Rc::clone(&ledger), self.expect);
        let scenario = Scenario::new(seed, peers, factory)
            .edited_by(move || core::mem::take(&mut edited.borrow_mut().hands))
            .folders((0..world.folders()).filter_map(|f| world.folder_id(f)))
            .converged_when(move |sim| oracle::converged_but(sim, expect))
            .watch_first_converged(true);
        Run {
            name,
            sim: scene(scenario).build(),
            ledger,
            world,
            expect: self.expect,
            extra: self.extra,
            probes: self.probes,
            match_by: self.match_by,
            person: None,
            shrinks: true,
        }
    }
}

/// A write of `len` bytes of `(peer, step)` content at `path`, `delay` after
/// the step before.
fn write(peer: u64, step: u64, path: &str, len: usize, delay: Duration) -> Step {
    Step {
        delay,
        action: Action::Write {
            path: path.to_owned(),
            content: content(peer, step, len),
        },
    }
}

fn clean(seed: u64) -> Run {
    Plan::new(5, BIG_FILE).build("engine-clean", seed, |s| s)
}

/// A tenth of the pieces take their connection down (the gate's rate).
fn drops(seed: u64) -> Run {
    Plan::new(5, SMALL_FILE).build("engine-drops", seed, |s| {
        s.network(NetworkConfig::default().drops(0.1))
    })
}

/// A fifth of the pieces take their connection down: a stress run, outside
/// the gate, whose pass rate is reported.
fn drops_stress(seed: u64) -> Run {
    Plan::new(5, SMALL_FILE).build("engine-drops-stress", seed, |s| {
        s.network(NetworkConfig::default().drops(0.2))
    })
}

fn reconnect(seed: u64) -> Run {
    Plan::new(5, BIG_FILE)
        .match_by(360)
        .build("engine-reconnect", seed, |s| {
            s.network(
                NetworkConfig::default()
                    .drops(0.02)
                    .reconnect(Duration::from_secs(2), Duration::from_secs(5)),
            )
        })
}

fn cross_reorder(seed: u64) -> Run {
    Plan::new(5, BIG_FILE).build("engine-cross-reorder", seed, |s| {
        s.network(
            NetworkConfig::default().latency(Duration::from_millis(5), Duration::from_secs(2)),
        )
    })
}

/// Paths of the partition scenario.
pub const P_PATH: &str = "shared/p.txt";
/// The path deleted and edited across the cut.
pub const Q_PATH: &str = "shared/q.txt";

/// When the cut of `engine-partition` and `engine-tree-delete` begins. In
/// `engine-partition`, once every peer has P and Q on its disk (the probe
/// [`p_and_q_on_every_disk`]): a five-peer mesh writing at once has every chunk
/// some 35 s in (at most 33.5 s over seeds 0 to 11 999, first in seed 7296,
/// with the record hashes of suite 1), or some 65 s in when a hash was kept for
/// a connection whose trigger windows were both spent (the module
/// documentation); this leaves room for one such hand-off.
/// An edit made before the version it edits is on the editor's disk is
/// concurrent with it (4.4, "Bases"), which is not what these scenarios test,
/// and a delete of a path with nothing on the disk is refused.
const CUT_FROM: Instant = Instant::from_secs(95);
/// When the cut heals.
const CUT_UNTIL: Instant = Instant::from_secs(115);
/// When the edits across the cut are made.
const CUT_EDITS: Duration = Duration::from_secs(100);

/// The cut: {0,1} from {2,3,4}, [`CUT_FROM`] to [`CUT_UNTIL`]. Peer 2
/// writes P and Q before it, which every peer has on its disk by then;
/// during it, 1 and 3 edit P, 0 deletes Q while 4 edits it.
fn partition(seed: u64) -> Run {
    // After the default workload's last step.
    let during = CUT_EDITS.saturating_sub(FIRST + GAP * 6);
    let edit = |peer: u64| vec![write(peer, 20, P_PATH, 300, during)];
    Plan::new(5, SMALL_FILE)
        .then(
            p(2),
            vec![
                write(2, 10, P_PATH, 200, GAP),
                write(2, 11, Q_PATH, 200, GAP),
            ],
        )
        .then(p(1), edit(1))
        .then(p(3), edit(3))
        .then(
            p(0),
            vec![Step {
                delay: during,
                action: Action::Delete {
                    path: Q_PATH.to_owned(),
                },
            }],
        )
        .then(p(4), vec![write(4, 21, Q_PATH, 250, during)])
        .with_extra(partition_expect)
        .with_probe(CUT_FROM, p_and_q_on_every_disk)
        .build("engine-partition", seed, |s| {
            s.fault(Fault::Partition {
                partition: Partition::between(vec![p(0), p(1)], vec![p(2), p(3), p(4)]),
                from: CUT_FROM,
                until: CUT_UNTIL,
            })
        })
}

/// Every peer has P and Q on its disk: the version at each path is its base
/// there.
fn p_and_q_on_every_disk(run: &Run) -> Result<(), String> {
    let folder = run.folder();
    for peer in run.world.ids() {
        let files = run
            .sim
            .peer(peer)
            .and_then(Member::engine)
            .map(|e| e.files(&folder))
            .ok_or_else(|| format!("{peer} is down"))?;
        for (name, path) in [("P", P_PATH), ("Q", Q_PATH)] {
            let on_disk = files.iter().find(|f| f.path == path).is_some_and(|f| {
                f.current
                    .is_some_and(|h| f.bases.contains(&(Place::Path, h)))
            });
            if !on_disk {
                return Err(format!("{peer} does not have {name} on its disk"));
            }
        }
    }
    Ok(())
}

fn partition_expect(run: &Run) -> Result<(), String> {
    let (e1, e3) = (run.written(p(1), P_PATH), run.written(p(3), P_PATH));
    let (del, e4) = (run.written(p(0), Q_PATH), run.written(p(4), Q_PATH));
    for peer in run.world.ids() {
        let mut heads = run.heads(peer, P_PATH);
        heads.sort_unstable();
        let mut want: Vec<RecordHash> = [e1, e3].into_iter().flatten().collect();
        want.sort_unstable();
        if want.len() != 2 || heads != want {
            return Err(format!("{peer}: P's heads are not the two edits"));
        }
        let q = run.heads(peer, Q_PATH);
        if q != [e4, del].into_iter().flatten().collect::<Vec<_>>() {
            return Err(format!(
                "{peer}: Q's heads are not the edit, then the tombstone"
            ));
        }
    }
    Ok(())
}

impl Plan {
    const fn with_extra(mut self, extra: Extra) -> Self {
        self.extra = Some(extra);
        self
    }

    /// By when the files must first match, if not [`MATCH_BY`].
    const fn match_by(mut self, secs: u64) -> Self {
        self.match_by = Duration::from_secs(secs);
        self
    }

    /// A look at the run at `at`, on the way to the end.
    fn with_probe(mut self, at: Instant, look: Extra) -> Self {
        self.probes.push((at, look));
        self
    }
}

/// The toy's crash, stop and restart schedule, plus a crash of peer 1 one
/// millisecond after its third write (committed and sent), restarted at 8 s.
/// Beyond the nine starts, the oracle checks for every scenario, over every
/// instance, that no member's high-water mark fell and that no member gave
/// one counter to two records (no counter reuse within one device).
fn crash(seed: u64) -> Run {
    let third = FIRST + GAP * 2 + Duration::from_millis(1);
    Plan::new(5, BIG_FILE)
        .with_extra(crash_expect)
        .build("engine-crash", seed, |s| {
            s.fault(Fault::Crash {
                peer: p(2),
                at: Instant::ZERO,
            })
            .fault(Fault::Restart {
                peer: p(2),
                at: Instant::from_secs(5),
            })
            .fault(Fault::Crash {
                peer: p(0),
                at: Instant::from_secs(2),
            })
            .fault(Fault::Restart {
                peer: p(0),
                at: Instant::from_secs(12),
            })
            .fault(Fault::Stop {
                peer: p(4),
                at: Instant::from_secs(4),
            })
            .fault(Fault::Restart {
                peer: p(4),
                at: Instant::from_secs(6),
            })
            .fault(Fault::Crash {
                peer: p(1),
                at: Instant::ZERO.saturating_add(third),
            })
            .fault(Fault::Restart {
                peer: p(1),
                at: Instant::from_secs(8),
            })
        })
}

fn crash_expect(run: &Run) -> Result<(), String> {
    let starts = run.ledger.borrow().starts.len();
    // Five starts, then the restarts of 2, 0, 4 and 1.
    if starts != 9 {
        return Err(format!("{starts} starts, not 9"));
    }
    Ok(())
}

/// The path both a skewed and an unskewed writer edit at once.
pub const S_PATH: &str = "shared/s.txt";

/// Clocks 5 min, 1 h and 23 h ahead (peers 1, 3, 4), `mtime_ns` from each
/// writer's wall clock; 0 and 4 write [`S_PATH`] at the same instant. No
/// issue is allowed: no rule judges a record or a peer by a clock.
fn skew(seed: u64) -> Run {
    skewed("engine-skew", seed, Duration::from_secs(23 * 60 * 60))
}

/// As `engine-skew`, with peer 4 two years ahead: nothing is refused, no
/// issue is raised, and the run converges (`protocol.md` 4.4, "Expiry by the
/// watermark": no peer and no record is refused for a clock).
fn clock_ahead(seed: u64) -> Run {
    let mut run = skewed(
        "engine-clock-ahead",
        seed,
        Duration::from_secs(2 * 365 * 24 * 60 * 60),
    );
    run.extra = Some(clock_ahead_expect);
    run
}

fn skewed(name: &'static str, seed: u64, four: Duration) -> Run {
    Plan::new(5, SMALL_FILE)
        .then(p(0), vec![write(0, 30, S_PATH, 120, GAP)])
        .then(p(4), vec![write(4, 30, S_PATH, 130, GAP)])
        .with_extra(skew_expect)
        .build(name, seed, |s| {
            s.wall_epoch(1_700_000_000)
                .clock_ahead(p(1), Duration::from_secs(5 * 60))
                .clock_ahead(p(3), Duration::from_secs(60 * 60))
                .clock_ahead(p(4), four)
        })
}

fn clock_ahead_expect(run: &Run) -> Result<(), String> {
    skew_expect(run)?;
    let issues = run.ledger.borrow().issues.len();
    if issues != 0 {
        return Err(format!("{issues} issues raised, not 0"));
    }
    Ok(())
}

fn skew_expect(run: &Run) -> Result<(), String> {
    let skewed = run.written(p(4), S_PATH);
    for peer in run.world.ids() {
        let heads = run.heads(peer, S_PATH);
        if heads.len() != 2 || heads.first().copied() != skewed {
            return Err(format!(
                "{peer}: the skewed writer's edit is not first of two heads"
            ));
        }
    }
    Ok(())
}

/// Peer 0's disk is full from 0 to 5 s while the others write; its own
/// writes start at 1 s, inside the window.
fn disk_full(seed: u64) -> Run {
    let mut plan = Plan::new(5, SMALL_FILE).with_extra(disk_full_expect);
    plan.expect.store_failure = true;
    plan.build("engine-disk-full", seed, |s| {
        s.fault(Fault::DiskFull {
            peer: p(0),
            from: Instant::ZERO,
            until: Instant::from_secs(5),
        })
    })
}

fn disk_full_expect(run: &Run) -> Result<(), String> {
    let paused = run
        .ledger
        .borrow()
        .issues
        .iter()
        .any(|(peer, i)| *peer == p(0) && matches!(i.kind, IssueKind::StoreFailure(_)));
    let resumed = run
        .sim
        .peer(p(0))
        .and_then(Member::engine)
        .is_some_and(|e| e.counters().rounds_owed > 0);
    if paused && resumed {
        Ok(())
    } else {
        Err("peer 0 did not pause for its store and resume".to_owned())
    }
}

/// Peer 1's second write (`big.bin`, at 1.3 s) meets a store whose commit
/// puts the batch on the disk and then fails, as SQLite's does when the
/// log's `fsync` fails ([`FailureMode::PersistsThenFails`]): the engine rolls
/// back, sends nothing, and pauses; peer 1 crashes a microsecond later and
/// restarts at 8 s over the batch it was told had failed. The oracle's checks
/// of every run cover the rest: convergence, no high-water mark that fell and
/// no counter given to two records.
fn commit_persists(seed: u64) -> Run {
    let write = Instant::ZERO.saturating_add(FIRST + GAP);
    let micros = Duration::from_micros;
    let mut plan = Plan::new(5, SMALL_FILE).with_extra(commit_persists_expect);
    plan.expect.store_failure = true;
    plan.build("engine-commit-persists", seed, |s| {
        s.fault(Fault::CommitsFail {
            peer: p(1),
            from: Instant::from_nanos(write.as_nanos() - 1_000),
            until: write.saturating_add(micros(2)),
            mode: FailureMode::PersistsThenFails,
        })
        .fault(Fault::Crash {
            peer: p(1),
            at: write.saturating_add(micros(1)),
        })
        .fault(Fault::Restart {
            peer: p(1),
            at: Instant::from_secs(8),
        })
    })
}

/// The failed commit was peer 1's write, and the restart found it.
fn commit_persists_expect(run: &Run) -> Result<(), String> {
    let kept = run
        .sim
        .storage(p(1))
        .map_or(0, SimStorage::failed_batches_kept);
    if kept != 1 {
        return Err(format!("{kept} failed commits kept, not 1"));
    }
    if run.written(p(1), "p1/big.bin").is_none() {
        return Err("peer 1's big.bin is not in the ledger".to_owned());
    }
    Ok(())
}

/// 0 and 2 hold write, 1 and 3 read, 4 sealed; {0,1} never meet {2,3}, and
/// 4 bridges.
fn sealed_relay(seed: u64) -> Run {
    let mut plan = Plan::new(5, BIG_FILE).with_extra(sealed_expect);
    plan.world = plan
        .world
        .holds(p(1), MAIN, Some(Tier::Read))
        .holds(p(3), MAIN, Some(Tier::Read))
        .holds(p(4), MAIN, Some(Tier::Sealed));
    plan.cuts.push((vec![p(0), p(1)], vec![p(2), p(3)]));
    // The default workload's seven writes, refused for each of 1, 3 and 4:
    // a read or sealed key cannot sign.
    plan.expect.refused = 21;
    plan.build("engine-sealed-relay", seed, |s| s)
}

fn sealed_expect(run: &Run) -> Result<(), String> {
    let folder = run.folder();
    let e = run
        .sim
        .peer(p(4))
        .and_then(Member::engine)
        .ok_or("no peer 4")?;
    let view = e.folder(&folder).ok_or("peer 4 lacks the folder")?;
    if view.tier != Tier::Sealed || !e.files(&folder).is_empty() || view.stored_chunks.is_empty() {
        return Err("peer 4 is not a sealed holder of every chunk".to_owned());
    }
    Ok(())
}

/// 0 holds write and writes; 1 and 3 hold read and 2 sealed, each with its key
/// string alone, so none knows the folder's verification key (`protocol.md`
/// 3.5). Each meets only its neighbours, so the key and the records go down the
/// chain, through a sealed holder. 0 is cut off until 10 s, so that the others
/// open the folder with each other while nobody has the key; the disk of 1 is
/// full until 14 s, past the key's arrival, and 2 is down from 12 s to 20 s.
fn new_holders(seed: u64) -> Run {
    let mut plan = Plan::new(4, SMALL_FILE).with_extra(new_holders_expect);
    plan.workloads.retain(|id, _| *id == p(0));
    plan.world = plan
        .world
        .holds(p(1), MAIN, Some(Tier::Read))
        .holds(p(2), MAIN, Some(Tier::Sealed))
        .holds(p(3), MAIN, Some(Tier::Read));
    plan.tweak = |id, c| {
        if id != p(0) {
            c.folders = c
                .folders
                .iter()
                .filter_map(|k| FolderKey::from_payload(k.tier(), &k.payload()).ok())
                .collect();
        }
    };
    plan.cuts.push((vec![p(0)], vec![p(2), p(3)]));
    plan.cuts.push((vec![p(1)], vec![p(3)]));
    plan.probes.push((Instant::from_secs(9), all_wait));
    plan.expect.store_failure = true;
    plan.build("engine-new-holders", seed, |s| {
        s.fault(Fault::Partition {
            partition: Partition::isolate(p(0), [p(1)]),
            from: Instant::ZERO,
            until: Instant::from_secs(10),
        })
        .fault(Fault::DiskFull {
            peer: p(1),
            from: Instant::ZERO,
            until: Instant::from_secs(14),
        })
        .fault(Fault::Crash {
            peer: p(2),
            at: Instant::from_secs(12),
        })
        .fault(Fault::Restart {
            peer: p(2),
            at: Instant::from_secs(20),
        })
    })
}

/// The state words peers 1 to 3 went through, and whether each has the key.
fn new_holders_seen(run: &Run) -> Vec<(bool, Vec<FolderState>)> {
    let folder = run.folder();
    let engines = (1..4).filter_map(|i| run.sim.peer(p(i)).and_then(Member::engine));
    engines
        .map(|e| {
            let words = e.folder(&folder).map(|v| v.transitions).unwrap_or_default();
            (
                e.verification_key(&folder).is_some(),
                words.into_iter().map(|(_, s)| s).collect(),
            )
        })
        .collect()
}

fn all_wait(run: &Run) -> Result<(), String> {
    let seen = new_holders_seen(run);
    let waits = (
        false,
        vec![FolderState::Checking, FolderState::WaitingForKey],
    );
    if seen == vec![waits; 3] {
        Ok(())
    } else {
        Err(format!("not every new holder waits for the key: {seen:?}"))
    }
}

fn new_holders_expect(run: &Run) -> Result<(), String> {
    let seen = new_holders_seen(run);
    let paused = |w: &Vec<FolderState>| w.iter().any(|s| matches!(s, FolderState::Paused(_)));
    if seen.iter().filter(|(known, _)| *known).count() != 3 {
        return Err("a new holder does not have the key".to_owned());
    }
    if !seen.first().is_some_and(|(_, words)| paused(words)) {
        return Err("the full disk did not pause peer 1 with the key".to_owned());
    }
    Ok(())
}

/// How many small files each of the late-joiner scenario's writers writes.
const LATE_FILES: u64 = 90;

/// Peer 4 (read key, `max_records` 64) meets the others, then is isolated
/// from 0.8 s to 15 s while 0 to 3 write [`LATE_FILES`] small files each from
/// 1 s: it comes back with per-peer state, so it catches up through Since
/// pages of 64 (and reconciliation, which ends each of its rounds).
fn late_joiner(seed: u64) -> Run {
    let mut plan = Plan::new(5, SMALL_FILE)
        .with_extra(late_expect)
        .match_by(300);
    plan.world = plan.world.holds(p(4), MAIN, Some(Tier::Read));
    plan.tweak = |id, c| {
        if id == p(4) {
            c.max_records = 64;
        }
    };
    plan.workloads = (0..4u64)
        .map(|w| {
            let steps = (0..LATE_FILES)
                .map(|i| {
                    write(
                        w,
                        100 + i,
                        &format!("p{w}/f{i:03}.txt"),
                        64,
                        if i == 0 {
                            FIRST
                        } else {
                            Duration::from_millis(100)
                        },
                    )
                })
                .collect();
            (p(w), steps)
        })
        .collect();
    plan.build("engine-late-joiner", seed, |s| {
        s.fault(Fault::Partition {
            partition: Partition::isolate(p(4), [p(0), p(1), p(2), p(3)]),
            from: Instant::from_millis(800),
            until: Instant::from_secs(15),
        })
    })
}

fn late_expect(run: &Run) -> Result<(), String> {
    let e = run
        .sim
        .peer(p(4))
        .and_then(Member::engine)
        .ok_or("no peer 4")?;
    let pages = e.counters().most_reply_pages;
    let records = e
        .folder(&run.folder())
        .map_or(0, |v| v.records.len() as u64);
    if records < 4 * LATE_FILES || pages < 5 {
        return Err(format!(
            "peer 4 caught up with {records} records over at most {pages} pages on a connection"
        ));
    }
    Ok(())
}

/// A 12 MiB file in keyed chunks of 512 KiB to 4 MiB, a 2 MiB send budget,
/// an 8 MiB send queue.
fn pacing(seed: u64) -> Run {
    let mut plan = Plan::quiet(5).with_extra(pacing_expect);
    plan.workloads = BTreeMap::from([(p(0), vec![write(0, 1, "p0/huge.bin", 12 << 20, FIRST)])]);
    plan.tweak = |_, c| c.send_budget = 2 << 20;
    plan.build("engine-pacing", seed, |s| {
        s.network(NetworkConfig::default().max_send_queue(8 << 20))
    })
}

fn pacing_expect(run: &Run) -> Result<(), String> {
    let deferrals = run
        .sim
        .peer(p(0))
        .and_then(Member::engine)
        .map_or(0, |e| e.counters().deferrals);
    if deferrals == 0 {
        return Err("the writer never held a frame back for its budget".to_owned());
    }
    Ok(())
}

/// The path both clones write.
pub const CLONE_PATH: &str = "clones/shared.txt";

/// Six peers; 5 gets a copy of 0's disk at 0.9 s, its device seed with it, and
/// the two never meet. {0,1,2} are cut from {3,4,5} from 0.5 s to 20 s: both
/// clones write [`CLONE_PATH`] at 1 s, 5 then its default workload and one more
/// file, 0 its default workload at 9 s and one more file at about 31 s, and 5
/// one more at about 45 s. Each clone so receives records under the writer ID
/// that both had, and goes on under one of its own (`protocol.md` 4.4, "Writer
/// IDs" 3).
fn clones(seed: u64) -> Run {
    let mut plan = Plan::new(6, SMALL_FILE).with_extra(clones_expect);
    plan.world = plan.world.clone_device(p(0), p(5));
    plan.cuts.push((vec![p(0)], vec![p(5)]));
    plan.expect.own_counter_ahead = true;
    let mut five = vec![write(5, 40, CLONE_PATH, 90, FIRST)];
    five.extend(default_workload(
        p(5),
        SMALL_FILE,
        GAP,
        Duration::from_millis(100),
    ));
    five.push(write(5, 41, "p5/extra.txt", 50, GAP));
    five.push(write(5, 42, "p5/later.txt", 50, Duration::from_secs(43)));
    let mut zero = vec![write(0, 40, CLONE_PATH, 80, FIRST)];
    zero.extend(default_workload(
        p(0),
        SMALL_FILE,
        Duration::from_secs(8),
        GAP,
    ));
    zero.push(write(0, 41, "p0/after.txt", 50, Duration::from_secs(20)));
    plan.workloads.insert(p(5), five);
    plan.workloads.insert(p(0), zero);
    let copied = Instant::from_millis(900);
    plan.build("engine-clones", seed, |s| {
        s.fault(Fault::Partition {
            partition: Partition::between(vec![p(0), p(1), p(2)], vec![p(3), p(4), p(5)]),
            from: Instant::from_millis(500),
            until: Instant::from_secs(20),
        })
        .fault(Fault::BackUp {
            peer: p(0),
            at: copied,
        })
        .fault(Fault::PutBack {
            peer: p(5),
            of: p(0),
            at: copied,
            what: PutBack::Both,
        })
        .fault(Fault::Restart {
            peer: p(5),
            at: copied,
        })
    })
}

fn clones_expect(run: &Run) -> Result<(), String> {
    let folder = run.folder();
    let writes_under = |peer: PeerId| {
        let engine = run.sim.peer(peer).and_then(Member::engine);
        engine.and_then(|e| e.writer_id(&folder))
    };
    if writes_under(p(0)) == writes_under(p(5)) {
        return Err("the clones write under one ID".to_owned());
    }
    for (id, m) in run.sim.peers() {
        let e = m.engine().ok_or("no engine")?;
        let conflicts: Vec<String> = e
            .files(&folder)
            .into_iter()
            .filter(|f| !f.conflict_copies.is_empty())
            .map(|f| f.path)
            .collect();
        if conflicts != [CLONE_PATH] {
            return Err(format!("{id}: the conflicts are {conflicts:?}"));
        }
    }
    Ok(())
}

/// Everything at once: drops 0.1, latency 5 to 500 ms, a partition, a crash
/// and a restart, a full disk and skew; 0 to 3 write, 4 reads.
fn chaos(seed: u64) -> Run {
    let mut plan = Plan::new(5, SMALL_FILE);
    plan.world = plan.world.holds(p(4), MAIN, Some(Tier::Read));
    plan.workloads.remove(&p(4));
    plan.expect.store_failure = true;
    plan.build("engine-chaos", seed, |s| {
        s.network(
            NetworkConfig::default()
                .latency(Duration::from_millis(5), Duration::from_millis(500))
                .drops(0.1),
        )
        .fault(Fault::Partition {
            partition: Partition::between(vec![p(0), p(1)], vec![p(2), p(3), p(4)]),
            from: Instant::from_secs(2),
            until: Instant::from_secs(6),
        })
        .fault(Fault::Crash {
            peer: p(1),
            at: Instant::from_secs(1),
        })
        .fault(Fault::Restart {
            peer: p(1),
            at: Instant::from_secs(7),
        })
        .fault(Fault::DiskFull {
            peer: p(3),
            from: Instant::from_secs(3),
            until: Instant::from_secs(9),
        })
        .clock_ahead(p(2), Duration::from_secs(3600))
    })
}

/// The directory the tree-delete scenario deletes.
pub const TREE_DIR: &str = "tree";
/// How many files lie in it.
const TREE_FILES: u64 = 200;
/// The file edited beneath it while it is deleted.
pub const TREE_EDIT: &str = "tree/f007.txt";
/// The directory beneath it that a third member deletes at the same time.
pub const TREE_SUB: &str = "tree/sub";
/// The directory two members delete while apart.
pub const TREE_TWICE: &str = "twice";

/// Three writers. Peer 0 makes [`TREE_DIR`] at 1 s, [`TREE_SUB`] in it and
/// [`TREE_TWICE`] beside it, a file in each, and writes [`TREE_FILES`] small
/// files in [`TREE_DIR`], 10 ms apart; 0 is cut from 1 and 2 from
/// [`CUT_FROM`] to [`CUT_UNTIL`]. At [`CUT_EDITS`] 0 deletes [`TREE_DIR`]
/// (one tree delete) and [`TREE_TWICE`], while 1 edits [`TREE_EDIT`] and
/// deletes [`TREE_TWICE`] too, and 2 deletes [`TREE_SUB`] (a concurrent
/// nested tree delete). The edit survives as the directory's only live
/// content, and every member holds all four tree deletes and keeps the same
/// disk (oracle b').
fn tree_delete(seed: u64) -> Run {
    let mut plan = Plan::quiet(3).with_extra(tree_expect);
    let gap = Duration::from_millis(10);
    let mkdir = |path: &str, delay| Step {
        delay,
        action: Action::Mkdir {
            path: path.to_owned(),
        },
    };
    let delete = |path: &str, delay| Step {
        delay,
        action: Action::Delete {
            path: path.to_owned(),
        },
    };
    let mut zero = vec![
        mkdir(TREE_DIR, FIRST),
        mkdir(TREE_SUB, gap),
        write(0, 190, &format!("{TREE_SUB}/s.txt"), 40, gap),
        mkdir(TREE_TWICE, gap),
        write(0, 191, &format!("{TREE_TWICE}/t.txt"), 40, gap),
    ];
    zero.extend(
        (0..TREE_FILES).map(|i| write(0, 200 + i, &format!("{TREE_DIR}/f{i:03}.txt"), 40, gap)),
    );
    let steps = u32::try_from(zero.len() - 1).unwrap_or(u32::MAX);
    let wrote = FIRST + gap * steps;
    zero.push(delete(TREE_DIR, CUT_EDITS.saturating_sub(wrote)));
    zero.push(delete(TREE_TWICE, gap));
    plan.workloads.insert(p(0), zero);
    plan.workloads.insert(
        p(1),
        vec![
            write(1, 300, TREE_EDIT, 70, CUT_EDITS),
            delete(TREE_TWICE, gap),
        ],
    );
    plan.workloads
        .insert(p(2), vec![delete(TREE_SUB, CUT_EDITS)]);
    plan.build("engine-tree-delete", seed, |s| {
        s.fault(Fault::Partition {
            partition: Partition::isolate(p(0), [p(1), p(2)]),
            from: CUT_FROM,
            until: CUT_UNTIL,
        })
    })
}

/// Whether `path` is `dir` or lies beneath it.
fn at_or_beneath(path: &str, dir: &str) -> bool {
    path == dir
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn tree_expect(run: &Run) -> Result<(), String> {
    let folder = run.folder();
    let edit = run.written(p(1), TREE_EDIT).ok_or("no edit")?;
    let deleted = run.written(p(0), TREE_DIR).ok_or("no tree delete")?;
    let nested = run.written(p(2), TREE_SUB).ok_or("no nested tree delete")?;
    let twice = [
        run.written(p(0), TREE_TWICE)
            .ok_or("no first delete of twice")?,
        run.written(p(1), TREE_TWICE)
            .ok_or("no second delete of twice")?,
    ];
    for (id, m) in run.sim.peers() {
        let files = m.engine().ok_or("no engine")?.files(&folder);
        let live: Vec<&str> = files
            .iter()
            .filter(|f| at_or_beneath(&f.path, TREE_DIR) && f.heads.iter().any(HeadView::is_file))
            .map(|f| f.path.as_str())
            .collect();
        if live != [TREE_EDIT] {
            return Err(format!(
                "{id}: {} live files beneath the deleted directory, not the edit alone",
                live.len()
            ));
        }
        if run.heads(id, TREE_EDIT) != [edit] {
            return Err(format!("{id}: the edit is not the only head of its file"));
        }
        // A tree delete is no head of a path: it is held beside them.
        if files
            .iter()
            .flat_map(|f| f.heads.iter())
            .any(|h| h.tombstone)
        {
            return Err(format!("{id}: a tombstone is a head"));
        }
        let view = m
            .engine()
            .and_then(|e| e.folder(&folder))
            .ok_or("no folder")?;
        let held: BTreeSet<RecordHash> = view
            .records
            .iter()
            .filter(|r| !r.cleanup)
            .map(|r| r.hash)
            .collect();
        if held != BTreeSet::from([deleted, edit, nested, twice[0], twice[1]]) {
            return Err(format!(
                "{id}: {} records beside the cleanups, not the four tree deletes and the edit",
                held.len()
            ));
        }
        if files
            .iter()
            .any(|f| at_or_beneath(&f.path, TREE_TWICE) && !f.heads.is_empty())
        {
            return Err(format!("{id}: something of {TREE_TWICE} is left"));
        }
    }
    Ok(())
}

/// The file the sealed-cleanup scenario writes three times.
pub const C_PATH: &str = "c.txt";

/// Peer 0 holds the write key, 1 the read key and 2 the sealed key. 0 writes
/// V1 of [`C_PATH`] at 1 s; 2 is cut from both from 5 s while 0 writes V2 at
/// 8 s and V3 at 12 s. At 20 s 2 meets 1 again, which serves it V3: a sealed
/// peer cannot tell that V3 replaces V1 (V3 names V2, which 2 never held), so
/// it holds both (the probe at 35 s). At 40 s it meets 0, whose round with it
/// ends in a cleanup that names V1 `because` V3, and 2 drops V1. Every clock
/// is unskewed.
fn sealed_cleanup(seed: u64) -> Run {
    let mut plan = Plan::quiet(3)
        .with_extra(sealed_cleanup_expect)
        .with_probe(Instant::from_secs(35), sealed_cleanup_probe);
    plan.world =
        plan.world
            .holds(p(1), MAIN, Some(Tier::Read))
            .holds(p(2), MAIN, Some(Tier::Sealed));
    plan.workloads.insert(
        p(0),
        vec![
            write(0, 1, C_PATH, 80, FIRST),
            write(0, 2, C_PATH, 90, Duration::from_secs(7)),
            write(0, 3, C_PATH, 100, Duration::from_secs(4)),
        ],
    );
    plan.build("engine-sealed-cleanup", seed, |s| {
        s.fault(Fault::Partition {
            partition: Partition::isolate(p(2), [p(1)]),
            from: Instant::from_secs(5),
            until: Instant::from_secs(20),
        })
        .fault(Fault::Partition {
            partition: Partition::isolate(p(2), [p(0)]),
            from: Instant::from_secs(5),
            until: Instant::from_secs(40),
        })
    })
}

/// The three versions of [`C_PATH`], in order.
fn versions(run: &Run) -> Result<[RecordHash; 3], String> {
    let ledger = run.ledger.borrow();
    let all: Vec<RecordHash> = ledger
        .written
        .iter()
        .filter(|(w, path, _)| *w == p(0) && path == C_PATH)
        .map(|(_, _, h)| *h)
        .collect();
    <[RecordHash; 3]>::try_from(all).map_err(|v| format!("{} versions written, not 3", v.len()))
}

fn sealed_records(run: &Run) -> Result<BTreeSet<RecordHash>, String> {
    let e = run
        .sim
        .peer(p(2))
        .and_then(Member::engine)
        .ok_or("no peer 2")?;
    let view = e.folder(&run.folder()).ok_or("peer 2 lacks the folder")?;
    Ok(view.records.iter().map(|r| r.hash).collect())
}

fn sealed_cleanup_probe(run: &Run) -> Result<(), String> {
    let [v1, v2, v3] = versions(run)?;
    let held = sealed_records(run)?;
    if !(held.contains(&v1) && held.contains(&v3)) || held.contains(&v2) {
        return Err("the sealed peer does not hold V1 and V3 (and not V2) once back".to_owned());
    }
    Ok(())
}

fn sealed_cleanup_expect(run: &Run) -> Result<(), String> {
    let [v1, _, v3] = versions(run)?;
    let held = sealed_records(run)?;
    if held.contains(&v1) || !held.contains(&v3) {
        return Err("the sealed peer did not drop V1 for V3".to_owned());
    }
    let e = run
        .sim
        .peer(p(2))
        .and_then(Member::engine)
        .ok_or("no peer 2")?;
    let cleanups = e
        .folder(&run.folder())
        .map_or(0, |v| v.records.iter().filter(|r| r.cleanup).count());
    if cleanups == 0 {
        return Err("no cleanup reached the sealed peer".to_owned());
    }
    Ok(())
}

/// The file the expiry scenario deletes.
pub const E_PATH: &str = "e.txt";
/// How far every wall clock steps ahead: past `TOMBSTONE_HORIZON` (365
/// days) with a day to spare.
const EXPIRY_STEP: u64 = 366 * 24 * 60 * 60;

/// Three writers, their watermark checks scaled ([`watermark::scaled`]).
/// Peer 0 writes [`E_PATH`] at 1 s; 2 stops at 4 s holding it, and 0 deletes
/// it at 6 s. At 10 s every wall clock steps [`EXPIRY_STEP`] ahead; at their
/// next checks 0 and 1, which have held the tombstone a year, sign a
/// watermark past it (one of them, or both, whichever checks first), and
/// both forget it (the probe at 25 s). 2 comes back at 30 s, still holding
/// the old file, and brings it back (a deleted file comes back wherever a
/// copy survives).
fn expiry(seed: u64) -> Run {
    let mut plan = Plan::quiet(3)
        .with_extra(expiry_expect)
        .with_probe(Instant::from_secs(25), expiry_probe);
    plan.tweak = watermark::scaled;
    plan.workloads.insert(
        p(0),
        vec![
            write(0, 1, E_PATH, 60, FIRST),
            Step {
                delay: Duration::from_secs(5),
                action: Action::Delete {
                    path: E_PATH.to_owned(),
                },
            },
        ],
    );
    plan.build("engine-expiry", seed, |s| {
        let mut s = s
            .fault(Fault::Stop {
                peer: p(2),
                at: Instant::from_secs(4),
            })
            .fault(Fault::Restart {
                peer: p(2),
                at: Instant::from_secs(30),
            });
        for i in 0..3 {
            s = s.fault(Fault::ClockStep {
                peer: p(i),
                at: Instant::from_secs(10),
                secs: EXPIRY_STEP,
            });
        }
        s
    })
}

/// The file and its tombstone, as peer 0 wrote them.
fn file_and_tombstone(run: &Run) -> Result<(RecordHash, RecordHash), String> {
    let ledger = run.ledger.borrow();
    let all: Vec<RecordHash> = ledger
        .written
        .iter()
        .filter(|(w, path, _)| *w == p(0) && path == E_PATH)
        .map(|(_, _, h)| *h)
        .collect();
    match all.as_slice() {
        [file, tombstone] => Ok((*file, *tombstone)),
        _ => Err(format!("{} records written at the path, not 2", all.len())),
    }
}

fn expiry_probe(run: &Run) -> Result<(), String> {
    let (_, tombstone) = file_and_tombstone(run)?;
    for id in [p(0), p(1)] {
        let e = run
            .sim
            .peer(id)
            .and_then(Member::engine)
            .ok_or("a writer is down")?;
        let view = e.folder(&run.folder()).ok_or("no folder")?;
        if view.records.iter().any(|r| r.hash == tombstone) {
            return Err(format!("{id} still holds the expired tombstone"));
        }
        if !run.heads(id, E_PATH).is_empty() {
            return Err(format!("{id} still has heads at the deleted path"));
        }
    }
    Ok(())
}

fn expiry_expect(run: &Run) -> Result<(), String> {
    let (file, tombstone) = file_and_tombstone(run)?;
    let mut signers = 0;
    for id in run.world.ids() {
        if run.heads(id, E_PATH) != [file] {
            return Err(format!("{id}: the old file did not come back"));
        }
        let e = run
            .sim
            .peer(id)
            .and_then(Member::engine)
            .ok_or("a member is down")?;
        let view = e.folder(&run.folder()).ok_or("no folder")?;
        if view.records.iter().any(|r| r.hash == tombstone) {
            return Err(format!("{id} holds the expired tombstone"));
        }
        if view.watermark == 0 {
            return Err(format!("{id} holds no watermark"));
        }
        signers += e.counters().watermarks_signed;
    }
    if signers == 0 {
        return Err("nobody signed a watermark".to_owned());
    }
    Ok(())
}

/// Three peers' files edited by hand ([`Fault::Edit`]), each peer only its own
/// paths, and every one put on the others' files. The engine reads every change through the simulated disk: peer 0 crashes while
/// it reads and is edited while it is down, peer 1's files fail for two
/// seconds, first every request and then for want of permission, and peer 2
/// loses power, its whole folder for two seconds, and power again. Nobody syncs
/// anything, so that only what the engine read survives a power cut; peer 0 has
/// one while a save of its own may not have been read. Each replaces a directory by a link, which deletes nothing on any
/// device, moves another away and back, which deletes nothing in the end though
/// the engine may look while it is away, and saves one file a hundred times in
/// half a second, so that it changes while it is read.
fn disk_edits(seed: u64) -> Run {
    let mut plan = Plan::quiet(3).with_extra(disk_edits_expect);
    plan.expect.files = &[
        IssueKind::DiskRefused,
        IssueKind::DiskTrouble(Trouble::Gone),
    ];
    let folder = plan.world.folder_id(MAIN).unwrap_or(FolderId([0; 32]));
    plan.build("engine-disk-edits", seed, |s| {
        let ms = |n| Instant::ZERO.saturating_add(Duration::from_millis(n));
        let s = hand_edits().into_iter().fold(s, |s, (peer, at, edit)| {
            s.fault(Fault::Edit {
                peer: p(peer),
                at: ms(at),
                folder,
                edit,
            })
        });
        s.fault(Fault::Crash {
            peer: p(0),
            at: ms(4500),
        })
        .fault(Fault::Restart {
            peer: p(0),
            at: ms(7000),
        })
        .fault(Fault::FilesFail {
            peer: p(1),
            from: ms(1150),
            until: ms(3150),
            fault: DiskFault::Io,
        })
        .fault(Fault::FilesFail {
            peer: p(1),
            from: ms(10_500),
            until: ms(12_900),
            fault: DiskFault::Denied,
        })
        .fault(Fault::PowerCut {
            peer: p(2),
            at: ms(8300),
        })
        .fault(Fault::Restart {
            peer: p(2),
            at: ms(8900),
        })
        .fault(Fault::FilesFail {
            peer: p(2),
            from: ms(11_000),
            until: ms(13_000),
            fault: DiskFault::Gone,
        })
        .fault(Fault::PowerCut {
            peer: p(2),
            at: ms(18_000),
        })
        .fault(Fault::Restart {
            peer: p(2),
            at: ms(19_000),
        })
        .fault(Fault::PowerCut {
            peer: p(0),
            at: ms(20_900),
        })
        .fault(Fault::Restart {
            peer: p(0),
            at: ms(21_500),
        })
    })
}

/// The edits of [`disk_edits`]: which peer's files, when in milliseconds, and
/// what.
fn hand_edits() -> Vec<(u64, u64, Edit)> {
    let write = |path: String, peer, step, len| Edit::Write {
        path,
        content: content(peer, step, len),
    };
    let mut edits = Vec::new();
    for n in 0..3 {
        let path = |name: &str| format!("p{n}/{name}");
        let rename_to = |from, to| Edit::Rename {
            from: path(from),
            to: path(to),
        };
        edits.extend([
            (n, 1000, write(path("small"), n, 1, 100)),
            (n, 1100, write(path("sub/big"), n, 2, BIG_FILE)),
            (n, 1200, write(path("sub/empty"), n, 3, 0)),
            (n, 1300, Edit::Mkdir { path: path("dir") }),
            (n, 1400, Edit::Link { path: path("link") }),
            (n, 1500, write(path("small"), n, 4, 100)),
            (n, 1600, write(path("linked/a"), n, 10, 100)),
            (
                n,
                9500,
                Edit::Link {
                    path: path("linked"),
                },
            ),
            (n, 4000, rename_to("sub", "moved")),
            (n, 4100, write(path("late"), n, 5, 200)),
            (
                n,
                6000,
                Edit::Delete {
                    path: path("small"),
                },
            ),
            (n, 9000, write(path("late"), n, 6, 300)),
            (n, 14_000, rename_to("moved", "away")),
            (n, 14_700, rename_to("away", "moved")),
        ]);
        // Saved faster than it is reported and read.
        edits.extend((0..100).map(|k| {
            let at = 2400 + 5 * k;
            (n, at, write(path("busy"), n, 100 + k, SMALL_FILE))
        }));
    }
    edits.extend([
        (0, 5500, write("p0/down".to_owned(), 0, 7, SMALL_FILE)),
        (
            0,
            5600,
            Edit::Delete {
                path: "p0/dir".to_owned(),
            },
        ),
        (1, 10_600, write("p1/denied".to_owned(), 1, 8, 50)),
        (1, 13_000, write("p1/denied".to_owned(), 1, 9, 50)),
        (0, 20_000, write("p0/race".to_owned(), 0, 13, 500)),
        (2, 15_000, write("p2/late".to_owned(), 2, 11, 400)),
        (
            2,
            15_000,
            write("p2/unsynced".to_owned(), 2, 12, SMALL_FILE),
        ),
        (
            2,
            15_000,
            Edit::Delete {
                path: "p2/dir".to_owned(),
            },
        ),
    ]);
    edits
}

/// Every file and directory on a peer's own files is, byte for byte, what
/// every peer's engine holds at that path, and the engines hold nothing else
/// but what was beneath a directory replaced by a link.
fn disk_edits_expect(run: &Run) -> Result<(), String> {
    for want in [
        (p(1), IssueKind::DiskRefused),
        (p(2), IssueKind::DiskTrouble(Trouble::Gone)),
    ] {
        let issues = &run.ledger.borrow().issues;
        if !issues
            .iter()
            .any(|(peer, i)| (*peer, &i.kind) == (want.0, &want.1))
        {
            return Err(format!("{} did not say {:?}", want.0, want.1));
        }
    }
    let mut want = on_disks(run)?;
    for n in 0..3 {
        let dir = format!("p{n}/linked");
        want.insert(format!("{dir}/a"), Some(content(n, 10, 100)));
        want.insert(dir, None);
    }
    // Of each peer: itself, linked, linked/a, moved, moved/big, moved/empty, late, busy and, of
    // peer 1, dir; and the three files of one peer alone. The save that raced
    // the power cut may be there or not.
    let raced = usize::from(want.contains_key("p0/race"));
    if want.len() != 3 * 8 + 1 + 3 + raced {
        return Err(format!("the files are {:?}", want.keys()));
    }
    // A power cut takes back nothing that was read.
    if want.get("p2/late") != Some(&Some(content(2, 11, 400))) {
        return Err("the power cut put an old version back".to_owned());
    }
    for peer in run.world.ids() {
        same_files(peer, &held(run, peer)?, &want)?;
    }
    Ok(())
}

/// What each path holds: a file's bytes, or `None` for a directory.
type Files = BTreeMap<String, Option<Vec<u8>>>;

/// The files and directories on the peers' own files.
fn on_disks(run: &Run) -> Result<Files, String> {
    let mut files = Files::new();
    for peer in run.world.ids() {
        let disk = run.sim.disk(peer).ok_or("no disk")?;
        for at in disk.paths() {
            if matches!(disk.look(at), Seen::Here(_)) {
                files.insert(at.1.clone(), disk.content(at).map(<[u8]>::to_vec));
            }
        }
    }
    Ok(files)
}

/// The files and directories `peer`'s engine holds, none of them in conflict.
fn held(run: &Run, peer: PeerId) -> Result<Files, String> {
    let folder = run.folder();
    let engine = run.sim.peer(peer).and_then(Member::engine);
    let (Some(engine), Some(store)) = (engine, run.sim.storage(peer)) else {
        return Err(format!("{peer} is down"));
    };
    let mut files = Files::new();
    for file in engine.files(&folder) {
        if !file.conflict_copies.is_empty() {
            return Err(format!("{peer}: {} is a conflict", file.path));
        }
        let Some(head) = file.heads.first() else {
            continue;
        };
        if head.tombstone {
            continue;
        }
        let bytes = (head.kind == Kind::File)
            .then(|| engine.read_file(store, &folder, &head.hash))
            .transpose()
            .map_err(|e| format!("{peer}: {}: {e:?}", file.path))?;
        files.insert(file.path, bytes);
    }
    Ok(files)
}

/// Whether `peer`'s engine holds what the disks do.
fn same_files(peer: PeerId, have: &Files, want: &Files) -> Result<(), String> {
    let paths: BTreeSet<&String> = have.keys().chain(want.keys()).collect();
    let differ: Vec<_> = paths
        .into_iter()
        .filter(|p| have.get(*p) != want.get(*p))
        .collect();
    if differ.is_empty() {
        return Ok(());
    }
    Err(format!("{peer} and the files differ at {differ:?}"))
}

/// Sixty random edits to each of three peers' own few paths within nine
/// seconds, so that they fall on one another and on the engine's reads: a path
/// is saved, deleted, renamed, made a directory and made again before the
/// first of it is written down. Meanwhile peer 0 crashes, peer 1's files fail
/// for three seconds, and peer 2's are refused for as long and lose power.
fn disk_random(seed: u64) -> Run {
    random_edits("engine-disk-random", seed, false)
}

/// The file of each peer that a link hides for a while in
/// [`disk_random_links`].
const KEPT: &str = "kept/f";

/// What is in peer `n`'s [`KEPT`].
fn kept(n: u64) -> Vec<u8> {
    format!("nobody deletes the file {n}").into_bytes()
}

/// [`disk_random`], where an edit may also put a link at a path. Each peer has
/// a file besides that a link hides, which goes again once it is told of: that
/// file has to come back.
fn disk_random_links(seed: u64) -> Run {
    random_edits("engine-disk-random-links", seed, true)
}

fn random_edits(name: &'static str, seed: u64, links: bool) -> Run {
    const NAMES: [&str; 7] = ["a", "a/x", "a/y", "a/x/q", "b", "b/x", "c"];
    const SIZES: [usize; 4] = [0, 50, 50, 5000];
    let mut plan = Plan::quiet(3).with_extra(if links {
        random_links_expect
    } else {
        random_edits_expect
    });
    plan.expect.files = &[IssueKind::DiskRefused];
    // Each peer edits its own files, but one that a failing disk left where no base
    // says so passes for a person's: a conflict, whose copy the next save keeps.
    plan.expect.promoted = true;
    let folder = plan.world.folder_id(MAIN).unwrap_or(FolderId([0; 32]));
    // Apart from the run's own draws from the seed.
    let mut rng = SimRng::from_seed(seed ^ 0xd15c);
    let mut pick = |n: usize| usize::try_from(rng.below(n as u64)).unwrap_or(0);
    let ms = |n: usize| Instant::ZERO.saturating_add(Duration::from_millis(n as u64));
    plan.build(name, seed, |mut s| {
        for n in 0..3 {
            for step in 0..60 {
                let at = ms(1000 + pick(9000));
                let mut path = || {
                    let name = NAMES.get(pick(NAMES.len())).unwrap_or(&"a");
                    format!("p{n}/{name}")
                };
                let (path, to) = (path(), path());
                let edit = match pick(if links { 13 } else { 11 }) {
                    0..=4 => Edit::Write {
                        path,
                        content: content(n, step, *SIZES.get(pick(SIZES.len())).unwrap_or(&0)),
                    },
                    5 | 6 => Edit::Mkdir { path },
                    7 | 8 => Edit::Delete { path },
                    9 | 10 => Edit::Rename { from: path, to },
                    _ => Edit::Link { path },
                };
                s = s.fault(Fault::Edit {
                    peer: p(n),
                    at,
                    folder,
                    edit,
                });
            }
        }
        for (peer, fault) in [(1, DiskFault::Io), (2, DiskFault::Denied)] {
            s = s.fault(Fault::FilesFail {
                peer: p(peer),
                from: ms(3000),
                until: ms(6000),
                fault,
            });
        }
        let cut = 6500 + pick(2000);
        // Saved again as the power goes, which may leave neither version.
        for (at, step) in [(50, 60), (cut - 1, 61)] {
            s = s.fault(Fault::Edit {
                peer: p(2),
                at: ms(at),
                folder,
                edit: Edit::Write {
                    path: "p2/torn".to_owned(),
                    content: content(2, step, 50),
                },
            });
        }
        for n in (0..3).filter(|_| links) {
            // A link hides it, is told of, and goes: nobody deleted it.
            let path = if pick(2) == 0 { "kept" } else { KEPT };
            let path = format!("p{n}/{path}");
            let file = format!("p{n}/{KEPT}");
            let content = kept(n);
            let gone = 11_000 + pick(2000);
            for (at, edit) in [
                (
                    50,
                    Edit::Write {
                        path: file,
                        content,
                    },
                ),
                (3000, Edit::Link { path: path.clone() }),
                (3001, Edit::Sync),
                (gone, Edit::Delete { path }),
            ] {
                s = s.fault(Fault::Edit {
                    peer: p(n),
                    at: ms(at),
                    folder,
                    edit,
                });
            }
        }
        s.fault(Fault::Crash {
            peer: p(0),
            at: ms(3000 + pick(4000)),
        })
        .fault(Fault::Restart {
            peer: p(0),
            at: ms(8000),
        })
        .fault(Fault::PowerCut {
            peer: p(2),
            at: ms(cut),
        })
        .fault(Fault::Restart {
            peer: p(2),
            at: ms(cut + 700),
        })
    })
}

/// Every file and directory on a peer's own files is, byte for byte, what
/// every peer's engine holds at that path, and the engines hold nothing else.
fn random_edits_expect(run: &Run) -> Result<(), String> {
    let want = on_disks(run)?;
    for peer in run.world.ids() {
        same_files(peer, &held(run, peer)?, &want)?;
    }
    Ok(())
}

/// As [`random_edits_expect`], but for what a link hides, and a directory that
/// is there only for what is in it.
fn random_links_expect(run: &Run) -> Result<(), String> {
    let hidden = |path: &String| {
        let at = (run.folder(), path.clone());
        let disks = run.world.ids().into_iter();
        let mut disks = disks.filter_map(|id| run.sim.disk(id));
        disks.any(|d| matches!(d.look(&at), Seen::Foreign | Seen::Unseen))
    };
    let mut have = Vec::new();
    for peer in run.world.ids() {
        have.push((peer, held(run, peer)?));
    }
    // What a link hid is put back, or waits to be, in directories that no
    // record may name: the person replaced one before it was written down, or
    // deleted it.
    let made = |path: &String| {
        let dir = format!("{path}/");
        let beneath = |held: &Files| held.keys().any(|p| p.starts_with(&dir));
        let at = (run.folder(), path.clone());
        let disks = run.world.ids().into_iter();
        let mut disks = disks.filter_map(|id| run.sim.disk(id));
        disks.any(|d| d.was_linked(&at))
            && have
                .iter()
                .all(|(_, held)| !held.contains_key(path) && beneath(held))
    };
    let mut want = on_disks(run)?;
    for n in 0..3 {
        let path = format!("p{n}/{KEPT}");
        if want.get(&path) != Some(&Some(kept(n))) {
            return Err(format!("nobody deleted {path}, and it is gone"));
        }
    }
    want.retain(|path, content| !hidden(path) && (content.is_some() || !made(path)));
    for (peer, held) in &mut have {
        held.retain(|path, _| !hidden(path));
        same_files(*peer, held, &want)?;
    }
    Ok(())
}

/// What builds one engine scenario's run for a seed.
pub type Builder = fn(u64) -> Run;

/// Every engine scenario's name and builder.
pub const ALL: [(&str, Builder); 38] = [
    ("engine-clean", clean),
    ("engine-drops", drops),
    ("engine-drops-stress", drops_stress),
    ("engine-reconnect", reconnect),
    ("engine-cross-reorder", cross_reorder),
    ("engine-partition", partition),
    ("engine-crash", crash),
    ("engine-skew", skew),
    ("engine-clock-ahead", clock_ahead),
    ("engine-disk-full", disk_full),
    ("engine-commit-persists", commit_persists),
    ("engine-sealed-relay", sealed_relay),
    ("engine-new-holders", new_holders),
    ("engine-late-joiner", late_joiner),
    ("engine-pacing", pacing),
    ("engine-clones", clones),
    ("engine-chaos", chaos),
    ("engine-tree-delete", tree_delete),
    ("engine-sealed-cleanup", sealed_cleanup),
    ("engine-expiry", expiry),
    ("engine-disk-edits", disk_edits),
    ("engine-disk-random", disk_random),
    ("engine-disk-random-links", disk_random_links),
    ("engine-person", person::person),
    ("engine-person-calm", person::calm),
    ("engine-person-restored", person::restored),
    ("engine-watermark-offline", watermark::offline),
    ("engine-watermark-late", watermark::late),
    ("engine-watermark-two", watermark::two),
    ("engine-watermark-replay", watermark::replay),
    ("engine-watermark-sealed", watermark::sealed),
    (
        "engine-identical-edit-0",
        identical::equal_mtimes_zero_edits,
    ),
    ("engine-identical-edit-1", identical::equal_mtimes_one_edits),
    ("engine-identical-later-edits", identical::later_twin_edits),
    (
        "engine-identical-earlier-edits",
        identical::earlier_twin_edits,
    ),
    ("engine-identical-three", identical::three),
    ("engine-identical-delete", identical::delete),
    ("engine-identical-directories", identical::directories),
];

/// The run of the engine scenario `name` for `seed`.
#[must_use]
pub fn build(name: &str, seed: u64) -> Option<Run> {
    ALL.iter().find(|(n, _)| *n == name).map(|(_, f)| f(seed))
}

/// Builds and checks `name` for `seed`: its outcome, `converged` only when
/// every check passed.
#[must_use]
pub fn run(name: &str, seed: u64) -> Outcome {
    if let Some(mut r) = build(name, seed) {
        return r.check().outcome;
    }
    let mut outcome = Scenario::new(seed, 0, |_| {
        crate::toy::SetUnion::new(0, Duration::from_secs(1))
    })
    .build()
    .outcome();
    outcome.converged = false;
    outcome.failure = Some(format!("no engine scenario `{name}`"));
    outcome
}

mod identical;
pub mod person;
pub mod watermark;

#[cfg(test)]
mod tests {
    use licketysync_engine::Issue;
    use licketysync_engine::disk::Tag;

    use super::*;

    /// TM-35, the bug: a backup put back over a folder in use, or a copy of it,
    /// read as the person's edits, and what it lacked was deleted everywhere.
    #[test]
    fn a_folder_put_back_from_a_backup_deletes_and_changes_nothing_elsewhere() {
        for restarts in [false, true] {
            let mut run = clean(0);
            run.sim.run_until_quiescent(LIMIT);
            let folder = run.folder();
            let want = held(&run, p(0)).unwrap_or_default();
            let files: Vec<&String> = want
                .iter()
                .filter_map(|(p, c)| c.as_ref().map(|_| p))
                .collect();
            assert!(files.len() > 1);
            let [first, last] =
                [files.first(), files.last()].map(|p| p.map_or("", |p| p).to_owned());
            if restarts {
                let at = run.sim.now();
                run.sim.inject(Fault::Stop { peer: p(1), at });
                run.sim.run_until(at.saturating_add(Duration::from_secs(1)));
            }
            run.sim.replace_tag(p(1), folder, Tag([0xee; 16]));
            run.sim.edit(p(1), folder, Edit::Delete { path: first });
            let older = b"older".to_vec();
            run.sim.edit(
                p(1),
                folder,
                Edit::Write {
                    path: last,
                    content: older,
                },
            );
            if restarts {
                let at = run.sim.now();
                run.sim.inject(Fault::Restart { peer: p(1), at });
            }
            let later = run.sim.now().saturating_add(Duration::from_secs(120));
            run.sim.run_until(later);
            for peer in run.world.ids() {
                let same = held(&run, peer).and_then(|files| same_files(peer, &files, &want));
                assert_eq!(same, Ok(()));
            }
            let issues = &run.ledger.borrow().issues;
            let told =
                |(peer, i): &(PeerId, Issue)| *peer == p(1) && i.kind == IssueKind::Unfamiliar;
            assert!(issues.iter().any(told), "restarts {restarts}");
        }
    }

    /// Peer 0 holds the write key and 1 the read key; 1 writes one file,
    /// which the engine refuses (`NotWriteKey`), and the run expects
    /// `refused` writes refused.
    fn one_refused(refused: u64) -> Run {
        let mut plan = Plan::quiet(2).then(p(1), vec![write(1, 1, "r.txt", 40, FIRST)]);
        plan.world = plan.world.holds(p(1), MAIN, Some(Tier::Read));
        plan.expect.refused = refused;
        plan.build("one-refused", 0, |s| s)
    }

    /// The bug: the oracle never read the ledger's refused writes, so a run
    /// in which the engine refused writes passed (fewer writes still
    /// converge). Exactly the count
    /// expected passes, any other fails.
    #[test]
    fn a_run_with_a_write_refused_unexpectedly_fails_the_oracle() {
        let failure = |refused| one_refused(refused).check().outcome.failure;
        assert_eq!(
            failure(0).as_deref(),
            Some("1 writes refused, not 0: the first Some((PeerId(1), NotWriteKey))")
        );
        assert_eq!(
            failure(2).as_deref(),
            Some("1 writes refused, not 2: the first Some((PeerId(1), NotWriteKey))")
        );
        assert_eq!(failure(1), None);
    }

    /// A file that is not what was synced fails the oracle, on whichever disk
    /// it is.
    #[test]
    fn a_file_that_is_not_its_base_on_one_disk_fails_the_oracle() {
        for peer in [p(0), p(1)] {
            let mut run = Plan::quiet(2)
                .then(p(0), vec![write(1, 1, "a.txt", 40, FIRST)])
                .build("another-file", 0, |s| s);
            assert_eq!(run.check().outcome.failure, None);
            assert_eq!(run.verify(), Ok(()));
            let content = b"not what was synced".to_vec();
            let path = "a.txt".to_owned();
            run.sim
                .edit(peer, run.folder(), Edit::Write { path, content });
            assert_eq!(
                run.verify(),
                Err(format!("{peer}: the file at a.txt is not its base"))
            );
        }
    }

    /// The bug: a hash a refusal frees is kept for the next connection in line
    /// whose pass waits (4.6, "Several connections"), and that connection's
    /// freed-hash trigger shared the one `STATUS_INTERVAL` window its own
    /// peer's Statuses kept spent. With the record hashes of suite 1, in seed
    /// 29, Q's one chunk, refused to peer 0 by peer 4 at 32 s, was kept for its
    /// connection to peer 1, whose trigger could act only at 62 s, while its
    /// connection to peer 2, Q's writer, could have asked at once, and P and Q
    /// reached the last disk only after 61.5 s. The seeds here fail so with
    /// this test version's. A freed hash is now acted on in a window of its
    /// own. The probe the cut relies on ([`CUT_FROM`]) does see a peer without
    /// them, early on.
    #[test]
    fn a_chunk_kept_for_a_waiting_connection_reaches_every_disk_by_35_s() {
        for seed in [1, 10, 14, 44, 45] {
            let mut run = partition(seed);
            run.sim.run_until(Instant::from_secs(35));
            assert_eq!(p_and_q_on_every_disk(&run), Ok(()), "seed {seed}");
        }
        let mut run = partition(0);
        run.sim.run_until(Instant::from_secs(5));
        assert!(p_and_q_on_every_disk(&run).is_err(), "the probe sees one");
    }

    /// `engine-clean`'s plan with every `STATUS_INTERVAL` (and the idle
    /// timeout) twelve times as long: a crawling engine, which converges and
    /// goes quiet well within [`LIMIT`], but whose files first match some
    /// 360 s in, in the seeds where one waits on a Status (about half; in the
    /// others they match within seconds).
    fn crawling(seed: u64) -> Run {
        let mut plan = Plan::new(5, SMALL_FILE);
        plan.tweak = |_, c| {
            c.timing.status *= 12;
            c.timing.idle *= 12;
        };
        plan.build("engine-crawling", seed, |s| s)
    }

    #[test]
    fn a_run_whose_files_first_match_past_its_bound_fails() {
        let mut late = 0;
        for seed in 0..8 {
            let report = crawling(seed).check();
            let o = &report.outcome;
            assert!(
                o.quiescent && !o.exhausted && o.now < LIMIT,
                "seed {seed}: {o}"
            );
            if let Some(why) = o.failure.as_deref() {
                assert!(
                    why.starts_with("the files first matched at ")
                        && why.ends_with(", past the 240 s bound"),
                    "seed {seed}: {why:?}"
                );
                assert!(clean(seed).check().ok(), "seed {seed}");
                late += 1;
            }
        }
        assert!(late > 0, "no seed's files matched late");
    }

    /// `engine-clean`'s plan with small files, but peer 4 writes nothing,
    /// is down from the start, and restarts at 60 s into a cut from every
    /// other peer that lasts until `heals`, and then `more` faults of its
    /// own. The others' files match within seconds and 4 catches up as soon
    /// as the cut heals, so the run converges and goes quiet well within
    /// [`LIMIT`]. The bound counts the cut's time on purpose: a member
    /// restarted inside a long cut fails however well its engine does.
    fn slow_comeback(seed: u64, heals: Instant, more: Vec<Fault>) -> Run {
        let mut plan = Plan::new(5, SMALL_FILE);
        plan.workloads.remove(&p(4));
        plan.build("engine-slow-comeback", seed, |s| {
            let s = s
                .fault(Fault::Crash {
                    peer: p(4),
                    at: Instant::ZERO,
                })
                .fault(Fault::Restart {
                    peer: p(4),
                    at: BACK,
                })
                .fault(Fault::Partition {
                    partition: Partition::isolate(p(4), [p(0), p(1), p(2), p(3)]),
                    from: Instant::ZERO,
                    until: heals,
                });
            more.into_iter().fold(s, Scenario::fault)
        })
    }

    /// When [`slow_comeback`]'s peer 4 restarts.
    const BACK: Instant = Instant::from_secs(60);

    /// Checks that the run is otherwise sound (quiet within [`LIMIT`], the
    /// first match in time) and returns its failure.
    fn failure_of(mut run: Run, seed: u64) -> String {
        let report = run.check();
        let o = &report.outcome;
        assert!(
            o.quiescent && !o.exhausted && o.now < LIMIT,
            "seed {seed}: {o}"
        );
        assert!(
            run.sim
                .first_converged()
                .is_some_and(|at| at <= Instant::ZERO.saturating_add(MATCH_BY)),
            "seed {seed}: the files first matched at {:?}",
            run.sim.first_converged()
        );
        o.failure.clone().unwrap_or_default()
    }

    #[test]
    fn a_run_whose_restarted_member_catches_up_past_its_bound_fails() {
        let heals = BACK.saturating_add(CATCH_UP_BY * 2);
        for seed in 0..3 {
            let why = failure_of(slow_comeback(seed, heals, Vec::new()), seed);
            assert!(
                why.starts_with("p4 restarted at 60 s, and the files matched only ")
                    && why.ends_with(&format!(", past the {} s bound", CATCH_UP_BY.as_secs())),
                "seed {seed}: {why:?}"
            );
        }
        let mut normal = crash(0);
        assert!(normal.check().ok());
        let restarts = normal.sim.catch_ups();
        assert!(
            restarts.len() == 4 && restarts.iter().all(|c| c.matched.is_some()),
            "{restarts:?}"
        );
    }

    /// The bug: a member taken down dropped its pending catch-ups, so one
    /// that came back, stayed behind past the bound and then crashed
    /// escaped it: down at 0, back at 60 s inside a cut until 540 s,
    /// crashed at 400 s and back at 410 s passed. Its going down 340 s after
    /// the comeback, unmatched, now fails; one within the bound does not.
    #[test]
    fn a_member_that_goes_down_again_past_its_catch_up_bound_fails() {
        let heals = Instant::from_secs(540);
        let again = |crash: u64, back: u64| {
            vec![
                Fault::Crash {
                    peer: p(4),
                    at: Instant::from_secs(crash),
                },
                Fault::Restart {
                    peer: p(4),
                    at: Instant::from_secs(back),
                },
            ]
        };
        for seed in 0..3 {
            let why = failure_of(slow_comeback(seed, heals, again(400, 410)), seed);
            assert_eq!(
                why,
                "p4 restarted at 60 s, and p4 went down 340 s later, at 400 s, \
                 before the files matched, past the 240 s bound",
                "seed {seed}"
            );
        }
        let early = Instant::from_secs(200);
        assert_eq!(
            failure_of(slow_comeback(0, early, again(100, 110)), 0),
            "",
            "down 40 s after the comeback, then caught up within the bound"
        );
    }

    #[test]
    fn seconds_in_a_failure_are_written_as_plainly_as_the_bound() {
        assert_eq!(secs(362_517_000_000), "362.517 s");
        assert_eq!(secs(30_000_000_000), "30 s");
        assert_eq!(secs(1), "0.000000001 s");
    }

    /// A member's `up_to_date`, once worked out, is kept until an event
    /// reaches its engine; the predicate after every event relies on the
    /// kept value being the one a fresh look gives. Checked over drops, and
    /// over a crash, a restart, a cut and a full disk (`engine-chaos`).
    #[test]
    fn a_kept_up_to_date_matches_a_fresh_look_after_every_event() {
        let fresh = |m: &Member| {
            m.engine().is_some_and(|e| {
                e.folder_ids().all(|id| {
                    e.folder(&id).is_some_and(|v| {
                        v.state == licketysync_engine::FolderState::UpToDate && v.lacking.is_empty()
                    })
                }) && !e.local_changes_pending()
            })
        };
        for mut run in [drops(0), chaos(0)] {
            let mut kept = 0u64;
            while run.sim.now() < Instant::from_secs(30) && run.sim.step() {
                for (id, m) in run.sim.peers() {
                    if let Some(known) = m.known_up_to_date() {
                        kept += 1;
                        assert_eq!(known, fresh(m), "{}: {id} at {}", run.name, run.sim.now());
                    }
                    let _ = m.up_to_date();
                }
            }
            assert!(kept > 1000, "{}: {kept} kept values compared", run.name);
        }
    }

    /// The chunks the folder's keyed chunker cuts `content` into.
    #[allow(clippy::expect_used, reason = "test code")]
    fn chunks_of(world: &World, content: &[u8]) -> usize {
        let main = world.folder_id(MAIN);
        let key = world
            .keys_of(p(0))
            .into_iter()
            .find(|k| Some(k.folder_id()) == main)
            .and_then(|k| k.chunk_keys())
            .expect("peer 0 holds the main folder's write key");
        key.chunker().chunks(content).count()
    }

    #[test]
    fn the_big_file_of_every_writer_and_the_pacing_file_cut_into_several_chunks() {
        // The multi-chunk scenarios move files of several keyed chunks
        // (keys.md 3.2) only if these cut more than once.
        let world = World::new(6);
        for peer in 0..6 {
            let n = chunks_of(&world, &content(peer, 2, BIG_FILE));
            assert!(n >= 2, "peer {peer}'s big file: {n} chunk");
        }
        let n = chunks_of(&world, &content(0, 1, 12 << 20));
        assert!(n >= 4, "the pacing file: {n} chunks");
        assert_eq!(chunks_of(&world, &content(0, 2, SMALL_FILE)), 1);
    }
}
