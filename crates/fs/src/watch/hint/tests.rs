// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A watcher needs nothing of Linux: one of made-up notices, behind the
//! trait, on every platform.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::collections::BTreeMap;

use super::*;
use crate::name::NamePolicy;

/// Tells what a test wrote down, each at its time.
#[derive(Default)]
struct Simulated {
    script: BTreeMap<Duration, Vec<Notice>>,
    timed: u64,
}

impl Watcher for Simulated {
    fn open(&mut self, folder: Folder, _: Arc<Root>, now: Duration) {
        let area = Area::WHOLE;
        self.script.insert(now, vec![Notice::Scan { folder, area }]);
    }

    fn close(&mut self, _: Folder) {
        self.script.clear();
    }

    fn signal(&self) -> Option<Signal<'_>> {
        None
    }

    fn scanned(&mut self, _: Folder, _: &Area, _: Result<&Scan, &ResolveError>, _: Duration) {
        self.timed = 0;
    }

    fn poll(&mut self, now: Duration) -> Vec<Notice> {
        let later = self.script.split_off(&(now + Duration::from_nanos(1)));
        let due = std::mem::replace(&mut self.script, later);
        due.into_values().flatten().collect()
    }

    fn wake(&self) -> Option<Duration> {
        self.script.keys().next().copied()
    }

    fn problems(&self, _: Folder) -> Vec<Problem> {
        let unwatched = self.timed;
        let refused = Problem::WatchRefused { unwatched };
        (unwatched > 0).then_some(refused).into_iter().collect()
    }
}

#[test]
fn a_watcher_of_made_up_notices_serves_behind_the_trait() {
    let folder = Folder(1);
    let dir = NamePolicy::native().index_path("a/b").unwrap();
    let scan = |area| Notice::Scan { folder, area };
    let lost = Notice::Lost {
        folder,
        how: Lost::Unmounted,
    };
    let script = [
        (1, vec![scan(Area::WHOLE)]),
        (5, vec![scan(Area::listing(Some(dir))), lost.clone()]),
    ];
    let mut watcher: Box<dyn Watcher + Send> = Box::new(Simulated {
        script: script
            .into_iter()
            .map(|(s, n)| (Duration::from_secs(s), n))
            .collect(),
        timed: 3,
    });
    assert_eq!(watcher.problems(folder)[0].unwatched(), 3);
    let mut told = Vec::new();
    while let Some(now) = watcher.wake() {
        for notice in watcher.poll(now) {
            if let Notice::Scan { folder, area } = &notice {
                watcher.scanned(
                    *folder,
                    area,
                    Ok(&Scan::new(NamePolicy::native(), None)),
                    now,
                );
            }
            told.push((now.as_secs(), notice));
        }
    }
    assert_eq!(told.len(), 3);
    assert_eq!(told[0], (1, scan(Area::WHOLE)));
    assert_eq!(told[2], (5, lost));
    assert_eq!(watcher.problems(folder), []);
    assert!(watcher.signal().is_none());
    watcher.close(folder);
    assert_eq!(watcher.wake(), None);
}
