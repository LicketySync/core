// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The named scenarios the `licketysync-sim` binary runs over seed ranges:
//! five set-union peers with three items each, one fault class per scenario
//! (dropped connections, slow reconnects, reordering across connections, a
//! partition, crashes and restarts, clock skew, a full disk), and `chaos` with
//! all of them at once. `contract` runs the probing peers of the `contract`
//! module, which hang up, send and re-arm from every handler under every fault
//! at once and check the runtime's own promises; for it, converged means no
//! promise was broken. `broken` is the deaf peer and is meant to fail; it is
//! there so that the reporting path is exercised too. The `engine-*`
//! scenarios ([`engine`]) run the real engine, with its full oracle applied at
//! the end; for them, converged means every check passed. They are the phase
//! 0 gate (`crates/engine/tests/converge.rs`, five seeds each), all but
//! `engine-drops-stress`, a stress run whose pass rate is reported; the
//! nightly job runs the gate's over more seeds ([`engine_scenarios`], kept
//! apart from [`all`] for that).

use core::time::Duration;

use licketysync_engine::runtime::{Instant, PeerId};

use crate::contract;
use crate::network::{NetworkConfig, Partition};
use crate::scenario::{Fault, Outcome, Scenario};
use crate::toy::{LIMIT, SetUnion, all_hold, total_items};

pub mod engine;

/// A scenario by name.
pub struct NamedScenario {
    /// The name given on the command line.
    pub name: &'static str,
    /// One line on what it injects.
    pub about: &'static str,
    run: fn(u64) -> Outcome,
}

impl NamedScenario {
    /// Runs the scenario for `seed`.
    #[must_use]
    pub fn run(&self, seed: u64) -> Outcome {
        (self.run)(seed)
    }
}

const PEERS: u32 = 5;
const ITEMS: u32 = 3;
const TICK: Duration = Duration::from_secs(1);

const fn p(id: u64) -> PeerId {
    PeerId::new(id)
}

fn base(seed: u64) -> Scenario<SetUnion> {
    Scenario::new(seed, PEERS, |_| SetUnion::new(ITEMS, TICK))
        .converged_when(all_hold(total_items(PEERS, ITEMS)))
}

fn clean(seed: u64) -> Outcome {
    base(seed).build().run_until_quiescent(LIMIT)
}

fn drops(seed: u64) -> Outcome {
    base(seed)
        .network(NetworkConfig::default().drops(0.2))
        .build()
        .run_until_quiescent(LIMIT)
}

fn reconnect(seed: u64) -> Outcome {
    base(seed)
        .network(
            NetworkConfig::default()
                .drops(0.02)
                .reconnect(Duration::from_secs(2), Duration::from_secs(5)),
        )
        .build()
        .run_until_quiescent(LIMIT)
}

/// Latencies up to 2 s against the usual 1 s tick would keep a message in
/// flight at almost every instant, so this scenario gossips every 5 s: once
/// converged, the network drains between ticks and the run is quiescent.
fn cross_reorder(seed: u64) -> Outcome {
    Scenario::new(seed, PEERS, |_| {
        SetUnion::new(ITEMS, Duration::from_secs(5))
    })
    .converged_when(all_hold(total_items(PEERS, ITEMS)))
    .network(NetworkConfig::default().latency(Duration::from_millis(5), Duration::from_secs(2)))
    .build()
    .run_until_quiescent(LIMIT)
}

fn partition(seed: u64) -> Outcome {
    base(seed)
        .fault(Fault::Partition {
            partition: Partition::between(vec![p(0), p(1)], vec![p(2), p(3), p(4)]),
            from: Instant::ZERO,
            until: Instant::from_secs(10),
        })
        .build()
        .run_until_quiescent(LIMIT)
}

fn crash(seed: u64) -> Outcome {
    base(seed)
        .fault(Fault::Crash {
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
        .build()
        .run_until_quiescent(LIMIT)
}

fn skew(seed: u64) -> Outcome {
    base(seed)
        .wall_epoch(1_700_000_000)
        .clock_ahead(p(1), Duration::from_secs(5 * 60))
        .clock_ahead(p(3), Duration::from_secs(60 * 60))
        .clock_ahead(p(4), Duration::from_secs(24 * 60 * 60))
        .build()
        .run_until_quiescent(LIMIT)
}

fn disk_full(seed: u64) -> Outcome {
    base(seed)
        .fault(Fault::DiskFull {
            peer: p(0),
            from: Instant::ZERO,
            until: Instant::from_secs(5),
        })
        .build()
        .run_until_quiescent(LIMIT)
}

fn chaos(seed: u64) -> Outcome {
    base(seed)
        .network(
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
        .build()
        .run_until_quiescent(LIMIT)
}

fn contract(seed: u64) -> Outcome {
    contract::run(seed).0
}

fn broken(seed: u64) -> Outcome {
    Scenario::new(seed, PEERS, |_| SetUnion::deaf(ITEMS, TICK))
        .converged_when(all_hold(total_items(PEERS, ITEMS)))
        .build()
        .run_until_quiescent(Instant::from_secs(10))
}

/// One `fn(u64) -> Outcome` per engine scenario, for the table below.
macro_rules! engine_runs {
    ($($f:ident => $name:literal),* $(,)?) => {
        $(fn $f(seed: u64) -> Outcome { engine::run($name, seed) })*
    };
}

engine_runs! {
    engine_clean => "engine-clean",
    engine_drops => "engine-drops",
    engine_drops_stress => "engine-drops-stress",
    engine_reconnect => "engine-reconnect",
    engine_cross_reorder => "engine-cross-reorder",
    engine_partition => "engine-partition",
    engine_crash => "engine-crash",
    engine_skew => "engine-skew",
    engine_clock_ahead => "engine-clock-ahead",
    engine_disk_full => "engine-disk-full",
    engine_commit_persists => "engine-commit-persists",
    engine_sealed_relay => "engine-sealed-relay",
    engine_new_holders => "engine-new-holders",
    engine_late_joiner => "engine-late-joiner",
    engine_pacing => "engine-pacing",
    engine_clones => "engine-clones",
    engine_chaos => "engine-chaos",
    engine_tree_delete => "engine-tree-delete",
    engine_sealed_cleanup => "engine-sealed-cleanup",
    engine_expiry => "engine-expiry",
    engine_disk_edits => "engine-disk-edits",
    engine_disk_random => "engine-disk-random",
    engine_disk_random_links => "engine-disk-random-links",
    engine_person => "engine-person",
    engine_person_calm => "engine-person-calm",
    engine_person_restored => "engine-person-restored",
    engine_watermark_offline => "engine-watermark-offline",
    engine_watermark_late => "engine-watermark-late",
    engine_watermark_two => "engine-watermark-two",
    engine_watermark_replay => "engine-watermark-replay",
    engine_watermark_sealed => "engine-watermark-sealed",
    engine_identical_edit_0 => "engine-identical-edit-0",
    engine_identical_edit_1 => "engine-identical-edit-1",
    engine_identical_later_edits => "engine-identical-later-edits",
    engine_identical_earlier_edits => "engine-identical-earlier-edits",
    engine_identical_three => "engine-identical-three",
    engine_identical_delete => "engine-identical-delete",
    engine_identical_directories => "engine-identical-directories",
}

static ALL: [NamedScenario; 11] = [
    NamedScenario {
        name: "clean",
        about: "no faults; a quiet LAN",
        run: clean,
    },
    NamedScenario {
        name: "drops",
        about: "a fifth of pieces take their connection down; back in 0.1 to 1 s",
        run: drops,
    },
    NamedScenario {
        name: "reconnect",
        about: "rare drops (2%); reconnects take 2 to 5 s, peers tick meanwhile",
        run: reconnect,
    },
    NamedScenario {
        name: "cross-reorder",
        about: "latency 5 ms to 2 s: streams stay in order, connections overtake",
        run: cross_reorder,
    },
    NamedScenario {
        name: "partition",
        about: "peers 0,1 cut from 2,3,4 for the first 10 s",
        run: partition,
    },
    NamedScenario {
        name: "crash",
        about: "crashes, a clean stop and restarts",
        run: crash,
    },
    NamedScenario {
        name: "skew",
        about: "clocks (monotonic and wall) 5 min, 1 h and 1 day ahead",
        run: skew,
    },
    NamedScenario {
        name: "disk-full",
        about: "peer 0's disk full for the first 5 s",
        run: disk_full,
    },
    NamedScenario {
        name: "chaos",
        about: "all of the above at once",
        run: chaos,
    },
    NamedScenario {
        name: "contract",
        about: "probing peers hang up, send and re-arm from every handler; checks the runtime",
        run: contract,
    },
    NamedScenario {
        name: "broken",
        about: "deaf peers; never converges (checks the reporting)",
        run: broken,
    },
];

/// The engine scenarios, run by name.
static ENGINE: [NamedScenario; 38] = [
    NamedScenario {
        name: "engine-clean",
        about: "engines: five writers, the default workload, a 4 MiB 64 KiB file",
        run: engine_clean,
    },
    NamedScenario {
        name: "engine-drops",
        about: "engines: a tenth of pieces take their connection down",
        run: engine_drops,
    },
    NamedScenario {
        name: "engine-drops-stress",
        about: "engines: a fifth of pieces take their connection down (stress; not all pass)",
        run: engine_drops_stress,
    },
    NamedScenario {
        name: "engine-reconnect",
        about: "engines: rare drops; reconnects take 2 to 5 s",
        run: engine_reconnect,
    },
    NamedScenario {
        name: "engine-cross-reorder",
        about: "engines: latency 5 ms to 2 s",
        run: engine_cross_reorder,
    },
    NamedScenario {
        name: "engine-partition",
        about: "engines: 0,1 cut from 2,3,4 from 95 to 115 s; a conflict, an edit beats a delete",
        run: engine_partition,
    },
    NamedScenario {
        name: "engine-crash",
        about: "engines: crashes, a clean stop and restarts, one just after a write",
        run: engine_crash,
    },
    NamedScenario {
        name: "engine-skew",
        about: "engines: clocks 5 min, 1 h and 23 h ahead; the same head first, no issue",
        run: engine_skew,
    },
    NamedScenario {
        name: "engine-clock-ahead",
        about: "engines: as engine-skew with one clock 2 years ahead; no issue, all converge",
        run: engine_clock_ahead,
    },
    NamedScenario {
        name: "engine-disk-full",
        about: "engines: peer 0's disk full for 5 s; it pauses, resumes and converges",
        run: engine_disk_full,
    },
    NamedScenario {
        name: "engine-commit-persists",
        about: "engines: a failed commit that persists; peer 1 crashes and restarts over it",
        run: engine_commit_persists,
    },
    NamedScenario {
        name: "engine-sealed-relay",
        about: "engines: write, read and sealed holders; a sealed peer bridges two groups",
        run: engine_sealed_relay,
    },
    NamedScenario {
        name: "engine-new-holders",
        about: "engines: holders of a key string alone get the folder's key, then the records",
        run: engine_new_holders,
    },
    NamedScenario {
        name: "engine-late-joiner",
        about: "engines: a read holder back after 360 records, Since pages of 64",
        run: engine_late_joiner,
    },
    NamedScenario {
        name: "engine-pacing",
        about: "engines: a 12 MiB file under a 2 MiB send budget and an 8 MiB queue",
        run: engine_pacing,
    },
    NamedScenario {
        name: "engine-clones",
        about: "engines: two devices with one seed; concurrent heads, the own-ID hint, nobody blamed",
        run: engine_clones,
    },
    NamedScenario {
        name: "engine-chaos",
        about: "engines: every fault at once",
        run: engine_chaos,
    },
    NamedScenario {
        name: "engine-tree-delete",
        about: "engines: 200 files deleted as one is edited, a subdirectory too; one deleted twice",
        run: engine_tree_delete,
    },
    NamedScenario {
        name: "engine-sealed-cleanup",
        about: "engines: a sealed peer back after V1 to V3 holds V1 and V3 until a cleanup",
        run: engine_sealed_cleanup,
    },
    NamedScenario {
        name: "engine-expiry",
        about: "engines: a tombstone held a year is forgotten by a signed watermark; the file returns",
        run: engine_expiry,
    },
    NamedScenario {
        name: "engine-disk-edits",
        about: "files edited by hand, through a crash, failing files and a power cut",
        run: engine_disk_edits,
    },
    NamedScenario {
        name: "engine-disk-random",
        about: "files edited by hand at random, through crashes, a power cut and failing files",
        run: engine_disk_random,
    },
    NamedScenario {
        name: "engine-disk-random-links",
        about: "engine-disk-random with directories and files replaced by links",
        run: engine_disk_random_links,
    },
    NamedScenario {
        name: "engine-person",
        about: "nothing a person saved is lost, through random edits, crashes and failures on three devices",
        run: engine_person,
    },
    NamedScenario {
        name: "engine-person-calm",
        about: "one edit at a time: every device ends with just the files of the one edited",
        run: engine_person_calm,
    },
    NamedScenario {
        name: "engine-person-restored",
        about: "nothing is lost that another device had, through random edits, crashes and backups put back",
        run: engine_person_restored,
    },
    NamedScenario {
        name: "engine-watermark-offline",
        about: "engines: a write holder offline most of the year signs at its open; all forget together",
        run: engine_watermark_offline,
    },
    NamedScenario {
        name: "engine-watermark-late",
        about: "engines: a late arrival dated below holds a write holder's watermark back",
        run: engine_watermark_late,
    },
    NamedScenario {
        name: "engine-watermark-two",
        about: "engines: two write holders apart sign different watermarks; both held, the greater counts",
        run: engine_watermark_two,
    },
    NamedScenario {
        name: "engine-watermark-replay",
        about: "engines: an old deletion replayed below the watermark is ignored, then named away",
        run: engine_watermark_replay,
    },
    NamedScenario {
        name: "engine-watermark-sealed",
        about: "engines: a sealed peer keeps a deletion until the round a watermark owes names it",
        run: engine_watermark_sealed,
    },
    NamedScenario {
        name: "engine-identical-edit-0",
        about: "engines: two twins (one path, the same bytes, written apart); member 0 edits",
        run: engine_identical_edit_0,
    },
    NamedScenario {
        name: "engine-identical-edit-1",
        about: "engines: two twins written in the same second; member 1 edits",
        run: engine_identical_edit_1,
    },
    NamedScenario {
        name: "engine-identical-later-edits",
        about: "engines: two twins, the later at the path; its writer edits",
        run: engine_identical_later_edits,
    },
    NamedScenario {
        name: "engine-identical-earlier-edits",
        about: "engines: two twins, the later at the path; the other writer edits",
        run: engine_identical_earlier_edits,
    },
    NamedScenario {
        name: "engine-identical-three",
        about: "engines: three twins; one edit covers all three",
        run: engine_identical_three,
    },
    NamedScenario {
        name: "engine-identical-delete",
        about: "engines: two twins; one delete covers both",
        run: engine_identical_delete,
    },
    NamedScenario {
        name: "engine-identical-directories",
        about: "engines: one directory made on two members apart; one tree delete covers both",
        run: engine_identical_directories,
    },
];

/// The engine scenarios ([`engine`]), which [`all`] leaves out.
#[must_use]
pub fn engine_scenarios() -> &'static [NamedScenario] {
    &ENGINE
}

/// Every named scenario but the engine ones, `broken` last.
#[must_use]
pub fn all() -> &'static [NamedScenario] {
    &ALL
}

/// The scenario called `name`, an engine scenario included.
#[must_use]
pub fn find(name: &str) -> Option<&'static NamedScenario> {
    ALL.iter().chain(ENGINE.iter()).find(|s| s.name == name)
}

/// The scenarios that must converge: all but `broken`.
pub fn expected_to_converge() -> impl Iterator<Item = &'static NamedScenario> {
    ALL.iter().filter(|s| s.name != "broken")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bug: `engine-commit-persists` was in [`engine::ALL`], which the
    /// gate runs, but not in [`ENGINE`], so the command line could not run it
    /// and the nightly job, which runs every scenario `list` prints, never
    /// did. The two lists hold the same names in the same order.
    #[test]
    fn the_command_line_and_the_nightly_run_every_engine_scenario() {
        let listed: Vec<&str> = ENGINE.iter().map(|s| s.name).collect();
        let built: Vec<&str> = engine::ALL.iter().map(|(name, _)| *name).collect();
        assert_eq!(listed, built);
    }
}
