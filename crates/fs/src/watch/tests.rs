// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The watch budget: its arithmetic and its choice as properties, the
//! reading of `/proc` on made-up trees, and on Linux the real one.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::ErrorKind;

use proptest::prelude::*;

use super::*;
use crate::name::NamePolicy;
use crate::resolver::{Entry, FileId, Time};

const POLICY: NamePolicy = NamePolicy::native();

/// A process's descriptors' `fdinfo` texts, or the system error each meets;
/// or the system error listing them meets.
type Fds = Result<Vec<Result<Vec<u8>, i32>>, i32>;

/// The system errors the fixtures meet, as Linux numbers them: a
/// descriptor or process gone, or a process exited mid-read, and a refusal.
const ENOENT: i32 = 2;
const ESRCH: i32 = 3;
const EACCES: i32 = 13;

/// A made-up `/proc`: the limits' texts, and each process's descriptors'
/// `fdinfo` texts, or the error each meets.
#[derive(Default)]
struct Fixture {
    watches: Option<Vec<u8>>,
    instances: Option<Vec<u8>>,
    /// `None`: the processes cannot be listed.
    processes: Option<BTreeMap<u32, Fds>>,
}

impl Fixture {
    fn with_limits(watches: &str, instances: &str) -> Self {
        Self {
            watches: Some(watches.as_bytes().to_vec()),
            instances: Some(instances.as_bytes().to_vec()),
            processes: Some(BTreeMap::new()),
        }
    }

    fn process(mut self, pid: u32, fds: Result<Vec<Result<&str, i32>>, i32>) -> Self {
        let fds = fds.map(|fds| {
            fds.into_iter()
                .map(|fd| fd.map(|text| text.as_bytes().to_vec()))
                .collect()
        });
        self.processes.get_or_insert_default().insert(pid, fds);
        self
    }
}

impl Sys for Fixture {
    fn limit(&self, setting: Setting) -> Option<Vec<u8>> {
        match setting {
            Setting::MaxUserWatches => self.watches.clone(),
            Setting::MaxUserInstances => self.instances.clone(),
        }
    }

    fn processes(&self) -> io::Result<Vec<u32>> {
        self.processes
            .as_ref()
            .map(|p| p.keys().copied().collect())
            .ok_or_else(|| ErrorKind::PermissionDenied.into())
    }

    fn fdinfo(&self, pid: u32, each: &mut dyn FnMut(io::Result<&mut dyn Read>)) -> io::Result<()> {
        let fds = self
            .processes
            .as_ref()
            .and_then(|p| p.get(&pid))
            .ok_or_else(|| io::Error::from_raw_os_error(ENOENT))?
            .as_ref()
            .map_err(|&e| io::Error::from_raw_os_error(e))?;
        for fd in fds {
            match fd {
                Ok(text) => each(Ok(&mut text.as_slice())),
                Err(e) => each(Err(io::Error::from_raw_os_error(*e))),
            }
        }
        Ok(())
    }
}

/// The `fdinfo` of a watcher that holds `n` watches, as Linux writes it.
fn watcher(n: usize) -> String {
    let mut text = String::from("pos:\t0\nflags:\t02004000\nmnt_id:\t15\nino:\t1057\n");
    for wd in 1..=n {
        writeln!(
            text,
            "inotify wd:{wd:x} ino:{wd:x} sdev:800002 mask:fc6 ignored_mask:0 fhandle-bytes:8 \
             fhandle-type:1 f_handle:{wd:016x}"
        )
        .unwrap();
    }
    text
}

/// A descriptor that is not a watcher.
const PIPE: &str = "pos:\t0\nflags:\t0100000\nmnt_id:\t16\nino:\t42\n";

#[test]
fn limits_are_read_as_decimal_numbers_or_not_at_all() {
    let read = |w: &str, i: &str| limits(&Fixture::with_limits(w, i));
    assert_eq!(
        read("524288\n", "128\n"),
        Some(Limits {
            watches: 524_288,
            instances: 128
        })
    );
    assert_eq!(
        read(" 0 ", "1"),
        Some(Limits {
            watches: 0,
            instances: 1
        })
    );
    for bad in [
        "",
        "\n",
        "-1",
        "+5",
        "12a",
        "0x10",
        "1 2",
        "18446744073709551616",
        "١٢",
    ] {
        assert_eq!(read(bad, "128"), None, "{bad:?}");
        assert_eq!(read("8192", bad), None, "{bad:?}");
    }
    let mut fixture = Fixture::with_limits("8192", "128");
    fixture.watches = Some(vec![0xff, b'1']);
    assert_eq!(limits(&fixture), None);
    fixture.watches = None;
    assert_eq!(limits(&fixture), None);
    let mut fixture = Fixture::with_limits("8192", "128");
    fixture.instances = None;
    assert_eq!(limits(&fixture), None);
}

#[test]
fn usage_counts_the_watches_and_watchers_of_other_processes() {
    let w3 = watcher(3);
    let w5 = watcher(5);
    let fixture = Fixture::with_limits("8192", "128")
        .process(
            10,
            Ok(vec![Ok(PIPE), Ok(w3.as_str()), Ok(watcher(0).as_str())]),
        )
        .process(11, Ok(vec![Ok(w5.as_str()), Ok(PIPE), Ok(w3.as_str())]))
        .process(12, Ok(vec![]));
    assert_eq!(
        usage(&fixture),
        Usage {
            watches: 11,
            instances: 3,
            unknown: 0
        }
    );
}

#[test]
fn what_cannot_be_read_is_unknown_and_what_is_gone_is_nothing() {
    let w2 = watcher(2);
    let fixture = Fixture::with_limits("8192", "128")
        // Their descriptors cannot be listed.
        .process(20, Err(EACCES))
        .process(21, Err(EACCES))
        // Exited while /proc was read.
        .process(22, Err(ENOENT))
        // Two descriptors unreadable, one closed meanwhile, one whose
        // process exited while it was read.
        .process(
            23,
            Ok(vec![Err(EACCES), Err(ENOENT), Err(EACCES), Err(ESRCH), Ok(w2.as_str())]),
        );
    assert_eq!(
        usage(&fixture),
        Usage {
            watches: 2,
            instances: 1,
            unknown: 4
        }
    );
    let mut nothing = Fixture::with_limits("8192", "128");
    nothing.processes = None;
    assert_eq!(
        usage(&nothing),
        Usage {
            watches: 0,
            instances: 0,
            unknown: 1
        }
    );
}

/// Hands out its text one byte per read, interrupted before each, and then
/// fails with `end` (or ends).
struct Trickle<'a> {
    text: &'a [u8],
    interrupt: bool,
    end: Option<ErrorKind>,
}

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.interrupt = !self.interrupt;
        if self.interrupt {
            return Err(ErrorKind::Interrupted.into());
        }
        let Some((&b, rest)) = self.text.split_first() else {
            return self.end.map_or(Ok(0), |e| Err(e.into()));
        };
        buf[0] = b;
        self.text = rest;
        Ok(1)
    }
}

#[test]
fn only_lines_that_start_with_the_tag_are_watches() {
    let count = |text: &str| count_watches(&mut text.as_bytes()).unwrap();
    assert_eq!(count(""), 0);
    assert_eq!(count("inotify wd:"), 1);
    assert_eq!(count("inotify wd:1\ninotify wd:2"), 2);
    assert_eq!(count(" inotify wd:1\n"), 0);
    assert_eq!(count("inotify wd 1\ninotify wd\n:1\n"), 0);
    assert_eq!(count("xinotify wd:1\ninotify wd:2 inotify wd:3\n"), 1);
    assert_eq!(count("inotify\nwd:1\n"), 0);
    assert_eq!(count("fanotify flags:0\nINOTIFY WD:1\n"), 0);
    // Across reads of any size, past the buffer, and after a long line.
    let long = format!("{}\n{}", "x".repeat(10_000), watcher(500));
    assert_eq!(count(&long), 500);
    let text = watcher(4);
    let mut trickle = Trickle {
        text: text.as_bytes(),
        interrupt: false,
        end: None,
    };
    assert_eq!(count_watches(&mut trickle).unwrap(), 4);
    let mut failing = Trickle {
        text: text.as_bytes(),
        interrupt: false,
        end: Some(ErrorKind::Other),
    };
    assert_eq!(
        count_watches(&mut failing).unwrap_err().kind(),
        ErrorKind::Other
    );
}

/// A budget of `watches` more, the rest as `lim` and `others` give them.
fn more(watches: u64, limit: u64, in_use: u64, held: u64) -> Budget {
    Budget::Watches {
        watches,
        limit,
        in_use,
        held,
        headroom: headroom(limit),
        unknown: 0,
    }
}

#[expect(clippy::unnecessary_wraps, reason = "budget takes an Option")]
fn lim(watches: u64, instances: u64) -> Option<Limits> {
    Some(Limits { watches, instances })
}

fn others(watches: u64, instances: u64) -> Usage {
    Usage {
        watches,
        instances,
        unknown: 0,
    }
}

const NONE_HELD: Own = Own {
    watches: 0,
    watcher: false,
};

#[test]
fn the_budget_on_common_limits() {
    let idle = Usage::default();
    assert_eq!(budget(None, idle, NONE_HELD), Budget::Unlimited);
    // The default before Linux 5.11: half stays free, half is this device's.
    assert_eq!(headroom(8192), 4096);
    assert_eq!(
        budget(lim(8192, 128), idle, NONE_HELD),
        more(4096, 8192, 0, 0)
    );
    assert_eq!(
        budget(lim(8192, 128), others(1000, 3), NONE_HELD),
        more(3096, 8192, 1000, 0)
    );
    // Half the limit up to 16 384, then 8 192.
    assert_eq!(headroom(0), 0);
    assert_eq!(headroom(1), 0);
    assert_eq!(headroom(19), 9);
    assert_eq!(headroom(16_383), 8191);
    assert_eq!(headroom(16_384), 8192);
    assert_eq!(
        budget(lim(16_384, 128), idle, NONE_HELD),
        more(8192, 16_384, 0, 0)
    );
    assert_eq!(
        budget(lim(65_536, 128), idle, NONE_HELD),
        more(32_768, 65_536, 0, 0)
    );
    // The headroom passes 8192 at a limit of 81 920.
    assert_eq!(headroom(81_919), 8192);
    assert_eq!(headroom(81_930), 8193);
    assert_eq!(headroom(81_920), 8192);
    assert_eq!(headroom(1_048_576), 104_857);
    assert_eq!(headroom(u64::MAX), u64::MAX / 10);
    assert_eq!(
        budget(lim(1_048_576, 128), others(900_000, 4), NONE_HELD),
        more(43_719, 1_048_576, 900_000, 0)
    );
    // Others hold more than the limit (it was lowered after they started).
    assert_eq!(
        budget(lim(100_000, 128), others(200_000, 1), NONE_HELD),
        more(0, 100_000, 200_000, 0)
    );
    // Opening a watcher leaves 8 free.
    assert_eq!(
        budget(lim(524_288, 128), others(0, 119), NONE_HELD),
        more(262_144, 524_288, 0, 0)
    );
    // What could not be read is carried, for the person to be told.
    let unseen = Usage {
        watches: 10,
        instances: 1,
        unknown: 3,
    };
    assert!(matches!(
        budget(lim(524_288, 128), unseen, NONE_HELD),
        Budget::Watches { unknown: 3, .. }
    ));
    assert!(matches!(
        budget(lim(524_288, 1), unseen, NONE_HELD),
        Budget::NoWatcher { unknown: 3, .. }
    ));
}

#[test]
fn no_watcher_only_when_this_process_holds_none_and_none_is_free() {
    let full = others(0, 128);
    assert_eq!(
        budget(lim(524_288, 128), full, NONE_HELD),
        Budget::NoWatcher {
            limit: 128,
            in_use: 128,
            unknown: 0
        }
    );
    assert_eq!(
        budget(lim(524_288, 0), Usage::default(), NONE_HELD),
        Budget::NoWatcher {
            limit: 0,
            in_use: 0,
            unknown: 0
        }
    );
    // Opening one would leave only 7 free for the person's other programs.
    assert_eq!(
        budget(lim(524_288, 128), others(0, 120), NONE_HELD),
        Budget::NoWatcher {
            limit: 128,
            in_use: 120,
            unknown: 0
        }
    );
    assert_eq!(
        budget(lim(524_288, 8), Usage::default(), NONE_HELD),
        Budget::NoWatcher {
            limit: 8,
            in_use: 0,
            unknown: 0
        }
    );
    assert_eq!(
        budget(lim(524_288, 9), Usage::default(), NONE_HELD),
        more(262_144, 524_288, 0, 0)
    );
    // An estimate past any limit takes nothing, never wraps.
    assert!(matches!(
        budget(lim(524_288, u64::MAX), others(0, u64::MAX), NONE_HELD),
        Budget::NoWatcher { .. }
    ));
    // Its own watcher serves every folder: a full pool takes nothing from it.
    let holding = Own {
        watches: 1000,
        watcher: true,
    };
    assert_eq!(
        budget(lim(524_288, 128), full, holding),
        more(261_144, 524_288, 0, 1000)
    );
}

#[test]
fn a_second_folder_gets_what_the_first_left_of_the_share() {
    let limits = lim(65_536, 128);
    let idle = Usage::default();
    // The first folder takes 30 000 of the device's 32 768.
    assert_eq!(budget(limits, idle, NONE_HELD), more(32_768, 65_536, 0, 0));
    let first = Own {
        watches: 30_000,
        watcher: true,
    };
    assert_eq!(budget(limits, idle, first), more(2_768, 65_536, 0, 30_000));
    // Together they hold the share and no more; the headroom stays free.
    let both = Own {
        watches: 32_768,
        watcher: true,
    };
    assert_eq!(budget(limits, idle, both), more(0, 65_536, 0, 32_768));
    // Others started meanwhile: nothing more, never less than nothing.
    assert_eq!(
        budget(limits, others(20_000, 3), first),
        more(0, 65_536, 20_000, 30_000)
    );
}

proptest! {
    #[test]
    fn the_budget_keeps_the_headroom_and_half_the_free(
        limit in prop_oneof![any::<u64>(), 0..200_000_u64],
        in_use in prop_oneof![Just(0), any::<u64>(), 0..2_000_000_u64],
        held in prop_oneof![Just(0), any::<u64>(), 0..2_000_000_u64],
        watcher in any::<bool>(),
        instances in WATCHER_HEADROOM + 1..1000_u64,
        watchers in 0..1000_u64,
    ) {
        // A watcher can be opened, or this process holds one.
        let watchers = if watcher {
            watchers
        } else {
            watchers.min(instances - WATCHER_HEADROOM - 1)
        };
        let usage = others(in_use, watchers);
        let own = Own { watches: held, watcher };
        let Budget::Watches { watches, limit: l, in_use: u, held: o, headroom: h, unknown } =
            budget(Some(Limits { watches: limit, instances }), usage, own)
        else {
            panic!("a watcher is free");
        };
        prop_assert_eq!((l, u, o, h, unknown), (limit, in_use, held, headroom(limit), 0));
        let free = limit.saturating_sub(in_use);
        // A tenth of the limit, at least 8 192 or half of it, never more
        // than half.
        prop_assert!(h >= limit / 10);
        prop_assert!(h >= MIN_HEADROOM.min(limit / 2));
        prop_assert!(h <= limit / 2);
        prop_assert!(h == limit / 10 || h == MIN_HEADROOM || h == limit / 2);
        // So a device alone on a small limit gets half of it.
        if in_use == 0 && held == 0 && limit < 10 * MIN_HEADROOM {
            prop_assert_eq!(watches, limit / 2);
        }
        prop_assert!(watches <= limit);
        prop_assert!(watches <= free / 2);
        // Never negative, and with what this process holds, at most half
        // the free and the headroom kept.
        let total = u128::from(watches) + u128::from(held);
        prop_assert!(watches == 0 || total <= u128::from(free / 2));
        prop_assert!(watches == 0 || total + u128::from(h) <= u128::from(free));
        // As much as both rules allow.
        prop_assert_eq!(watches, free.saturating_sub(h).min(free / 2).saturating_sub(held));
    }

    #[test]
    fn a_watcher_is_opened_only_while_eight_more_stay_free(
        limit in any::<u64>(),
        instances in prop_oneof![any::<u64>(), 0..1000_u64],
        in_use in prop_oneof![any::<u64>(), 0..1000_u64],
        watcher in any::<bool>(),
    ) {
        let own = Own { watches: 0, watcher };
        let got = budget(Some(Limits { watches: limit, instances }), others(0, in_use), own);
        let left = u128::from(instances) - u128::from(in_use).min(u128::from(instances));
        if !watcher && left < u128::from(WATCHER_HEADROOM) + 1 {
            prop_assert_eq!(got, Budget::NoWatcher { limit: instances, in_use, unknown: 0 });
        } else {
            prop_assert!(matches!(got, Budget::Watches { .. }), "{got:?}");
        }
    }
}

fn holding(watches: u64) -> Own {
    Own {
        watches,
        watcher: true,
    }
}

#[test]
fn a_full_pool_takes_back_the_headroom() {
    // The estimate said 3 000; the kernel says the others hold the rest.
    assert_eq!(
        give_back(lim(8192, 128).unwrap(), others(3000, 2), holding(4096)),
        4096
    );
    // Read again, the others hold more than the pool leaves them: what the
    // estimate says counts, and 4 096 must be free beside it.
    assert_eq!(
        give_back(lim(8192, 128).unwrap(), others(3000, 2), holding(6000)),
        6000 - (8192 - 4096 - 3000)
    );
    assert_eq!(
        give_back(
            lim(524_288, 128).unwrap(),
            others(100_000, 5),
            holding(200_000)
        ),
        52_428
    );
    // The others hold more than the estimate at the time of the budget.
    assert_eq!(
        give_back(
            lim(524_288, 128).unwrap(),
            others(450_000, 5),
            holding(100_000)
        ),
        52_428 + 25_712
    );
    // The limit was lowered beneath what is held: everything goes.
    assert_eq!(
        give_back(
            lim(100_000, 128).unwrap(),
            others(120_000, 5),
            holding(10_000)
        ),
        10_000
    );
    // Nothing held, nothing to give; no overflow at the edges.
    assert_eq!(
        give_back(lim(8192, 128).unwrap(), others(9000, 5), holding(0)),
        0
    );
    assert_eq!(
        give_back(
            lim(u64::MAX, 128).unwrap(),
            others(u64::MAX, 5),
            holding(u64::MAX)
        ),
        u64::MAX
    );
}

proptest! {
    #[test]
    fn what_is_given_back_frees_the_headroom_and_no_more(
        limit in prop_oneof![any::<u64>(), 0..2_000_000_u64],
        in_use in prop_oneof![any::<u64>(), 0..2_000_000_u64],
        held in prop_oneof![any::<u64>(), 0..2_000_000_u64],
    ) {
        let back = give_back(Limits { watches: limit, instances: 128 }, others(in_use, 1), holding(held));
        prop_assert!(back <= held);
        // The pool is full: the others hold at least what this process does not.
        let theirs = u128::from(in_use).max(u128::from(limit.saturating_sub(held)));
        let free = |kept: u64| {
            i128::from(limit)
                - i128::try_from(theirs + u128::from(kept)).unwrap()
        };
        let h = i128::from(headroom(limit));
        // Enough for the headroom, unless everything goes; one fewer is not.
        prop_assert!(back == held || free(held - back) >= h);
        prop_assert!(back == 0 || free(held - back + 1) < h);
    }
}

fn dir(path: &str, secs: i64) -> Found {
    Found {
        path: POLICY.index_path(path).unwrap(),
        entry: Entry {
            kind: Kind::Directory,
            id: FileId { dev: 1, ino: 1 },
            size: 4096,
            mtime: Time { secs, nanos: 0 },
            ctime: Time { secs, nanos: 0 },
            mode: 0o755,
            nlink: 2,
        },
    }
}

fn file(path: &str, secs: i64) -> Found {
    let mut f = dir(path, secs);
    f.entry.kind = Kind::File;
    f
}

fn names(paths: &[IndexPath]) -> Vec<&str> {
    paths.iter().map(IndexPath::as_str).collect()
}

fn watches(watches: u64) -> Budget {
    more(watches, 524_288, 0, 0)
}

#[test]
fn the_shallowest_then_the_most_recently_changed_are_watched() {
    let found = [
        dir("a", 5),
        dir("a/deep", 100),
        file("new.txt", 200),
        dir("b", 9),
        dir("a/deep/deeper", 300),
        dir("c", 9),
        file("a/x", 400),
        dir("a/new", 50),
    ];
    let all = choose(&found, Budget::Unlimited);
    assert!(all.root);
    assert_eq!(
        names(&all.watched),
        ["b", "c", "a", "a/deep", "a/new", "a/deep/deeper"]
    );
    assert_eq!(names(&all.timed), [""; 0]);
    assert_eq!(all.problem, None);
    // Six directories and the root: seven watches are enough.
    let enough = choose(&found, watches(7));
    assert_eq!(enough, all);

    let four = choose(&found, watches(4));
    assert!(four.root);
    assert_eq!(names(&four.watched), ["b", "c", "a"]);
    assert_eq!(names(&four.timed), ["a/deep", "a/new", "a/deep/deeper"]);
    assert_eq!(
        four.problem,
        Some(Problem::WatchLimit {
            setting: Setting::MaxUserWatches,
            unwatched: 3
        })
    );

    let root_only = choose(&found, watches(1));
    assert!(root_only.root);
    assert_eq!(names(&root_only.watched), [""; 0]);
    assert_eq!(root_only.timed.len(), 6);

    let none = choose(&found, watches(0));
    assert!(!none.root);
    assert_eq!(names(&none.watched), [""; 0]);
    assert_eq!(names(&none.timed), names(&all.watched));
    assert_eq!(
        none.problem,
        Some(Problem::WatchLimit {
            setting: Setting::MaxUserWatches,
            unwatched: 7
        })
    );

    let no_watcher = choose(
        &found,
        Budget::NoWatcher {
            limit: 128,
            in_use: 128,
            unknown: 0,
        },
    );
    assert!(!no_watcher.root);
    assert_eq!(no_watcher.timed.len(), 6);
    assert_eq!(
        no_watcher.problem,
        Some(Problem::WatchLimit {
            setting: Setting::MaxUserInstances,
            unwatched: 7
        })
    );
}

#[test]
fn an_empty_folder_needs_one_watch() {
    let empty = choose(&[], watches(1));
    assert!(empty.root);
    assert_eq!(empty.problem, None);
    let starved = choose(&[file("f", 1)], watches(0));
    assert!(!starved.root);
    assert_eq!(names(&starved.timed), [""; 0]);
    assert_eq!(
        starved.problem,
        Some(Problem::WatchLimit {
            setting: Setting::MaxUserWatches,
            unwatched: 1
        })
    );
}

#[test]
fn the_problem_has_its_code_and_names_the_setting() {
    let problem = |setting, unwatched| Problem::WatchLimit { setting, unwatched };
    assert_eq!(problem(Setting::MaxUserWatches, 2).code(), "watch-limit");
    assert_eq!(problem(Setting::MaxUserInstances, 2).code(), "watch-limit");
    assert_eq!(
        problem(Setting::MaxUserInstances, 12).to_string(),
        "Linux's limit fs.inotify.max_user_instances leaves too few inotify watchers: 12 \
         directories of this folder are checked every 10 minutes instead of at once"
    );
    assert_eq!(
        problem(Setting::MaxUserWatches, 1).to_string(),
        "Linux's limit fs.inotify.max_user_watches leaves too few inotify watches: 1 directory \
         of this folder is checked every 10 minutes instead of at once"
    );
    assert_eq!(
        Setting::MaxUserWatches.sysctl(),
        "fs.inotify.max_user_watches"
    );
    assert_eq!(
        Setting::MaxUserInstances.sysctl(),
        "fs.inotify.max_user_instances"
    );
    assert_eq!(Setting::MaxUserWatches.file(), "max_user_watches");
    assert_eq!(Setting::MaxUserInstances.file(), "max_user_instances");
}

/// Directories at up to four levels, of a few names each, with times.
fn tree() -> impl Strategy<Value = Vec<Found>> {
    prop::collection::btree_map(prop::collection::vec(0..3_u8, 1..5), 0..4_i64, 0..40).prop_map(
        |dirs| {
            dirs.into_iter()
                .map(|(path, secs)| {
                    let path: Vec<String> = path.iter().map(|n| format!("n{n}")).collect();
                    dir(&path.join("/"), secs)
                })
                .collect()
        },
    )
}

proptest! {
    #[test]
    fn every_directory_is_watched_or_timed_and_the_order_holds(
        found in tree(),
        allowed in 0..50_u64,
        seed in any::<u64>(),
    ) {
        let choice = choose(&found, watches(allowed));
        let taken = u64::from(choice.root) + choice.watched.len() as u64;
        prop_assert!(taken <= allowed);
        prop_assert_eq!(choice.root, allowed > 0);
        // As many as the budget allows, every directory once.
        prop_assert_eq!(taken, allowed.min(found.len() as u64 + 1));
        let mut all: Vec<&str> = names(&choice.watched);
        all.extend(names(&choice.timed));
        let expected: BTreeSet<&str> = found.iter().map(|f| f.path.as_str()).collect();
        prop_assert_eq!(all.len(), expected.len());
        prop_assert_eq!(all.iter().copied().collect::<BTreeSet<_>>(), expected);
        // Shallowest first, then the most recently changed, then by path.
        let when: BTreeMap<&str, Time> =
            found.iter().map(|f| (f.path.as_str(), f.entry.mtime)).collect();
        let key = |p: &str| (p.split('/').count(), Reverse(when[p]), p.to_owned());
        prop_assert!(all.windows(2).all(|w| key(w[0]) < key(w[1])));
        let unwatched = choice.timed.len() as u64 + u64::from(!choice.root);
        prop_assert_eq!(
            choice.problem,
            (unwatched > 0)
                .then_some(Problem::WatchLimit { setting: Setting::MaxUserWatches, unwatched })
        );
        // The same choice whatever order the scan found them in.
        let mut shuffled = found.clone();
        let mut state = seed;
        for i in (1..shuffled.len()).rev() {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            shuffled.swap(i, usize::try_from(state >> 33).unwrap() % (i + 1));
        }
        prop_assert_eq!(choose(&shuffled, watches(allowed)), choice);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn the_real_proc_reads_as_limits_and_usage() {
    use crate::procfs::tests::{parent_if_ours, this_process};
    let Some(Limits { watches, instances }) = limits(&System) else {
        panic!("Linux has both limits");
    };
    assert!(watches > 0 && instances > 0);
    let pids = System.processes().unwrap();
    assert!(!pids.contains(&this_process()));
    if let Some(parent) = parent_if_ours() {
        assert!(pids.contains(&parent), "{parent} in {pids:?}");
    }
    let seen = usage(&System);
    assert!(seen.instances <= seen.watches);
    // This process's own descriptors read as fdinfo text.
    let mut texts = 0;
    System
        .fdinfo(this_process(), &mut |info| {
            let mut text = String::new();
            match info.and_then(|info| info.read_to_string(&mut text)) {
                Ok(_) => {
                    assert!(text.starts_with("pos:"), "{text:?}");
                    texts += 1;
                }
                // Another test's descriptor, closed meanwhile (tests share
                // this process under cargo test).
                Err(e) => assert_eq!(e.kind(), ErrorKind::NotFound),
            }
        })
        .unwrap();
    assert!(texts > 0);
    assert_eq!(
        System.fdinfo(u32::MAX, &mut |_| {}).unwrap_err().kind(),
        ErrorKind::NotFound
    );
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[test]
fn elsewhere_no_limit_is_known() {
    assert_eq!(limits(&System), None);
    assert_eq!(usage(&System), Usage::default());
    assert_eq!(
        budget(limits(&System), usage(&System), Own::default()),
        Budget::Unlimited
    );
    System.fdinfo(1, &mut |_| panic!("no descriptors")).unwrap();
}
