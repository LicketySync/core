// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The one watcher of all folders, on a thread of its own: Linux limits the
//! watches of all together (`licketysync_fs::watch`). It names areas, which each
//! folder's thread scans, and is told what was found.
//!
//! **A disk that hangs** can hold up this thread, since watches are placed on it.
//! No folder's thread and no scan by the timetable waits for it; once it has been
//! at one thing for ten minutes, all folders are scanned as if nothing watched
//! them ([`Watching::is_blind`]).

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::Duration;

use licketysync_fs::resolver::{ResolveError, Root};
use licketysync_fs::scan::{Area, Scan};
use licketysync_fs::watch::TIMED_SCAN;
use licketysync_fs::watch::hint::{Folder, Notice, Signal, Watcher};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;

use super::disks::{Named, with};
use crate::clock::Clock;

/// How often the watcher is asked where the system does not say when.
const UNTOLD: Duration = Duration::from_secs(1);

/// What a folder's thread tells the watcher. The number is one opening's: what
/// is said of an earlier one finds nothing.
enum Say {
    /// The root is not held here: while the thread is held up, no other drive could
    /// be unmounted.
    Open(u64, Weak<Root>, Named),
    Close(u64),
    Scanned(u64, Scanned),
}

/// What a scan of an area found, for the watcher.
pub(super) struct Scanned {
    pub(super) area: Area,
    /// How many times it was named.
    pub(super) times: usize,
    pub(super) found: Result<Scan, ResolveError>,
    /// Dropped once the watcher has it.
    pub(super) unasked: Option<Arc<()>>,
}

/// The way to the watcher, for each folder's thread.
#[derive(Clone)]
pub(super) struct Watching {
    say: mpsc::UnboundedSender<Say>,
    openings: Arc<AtomicU64>,
    /// Since when the thread has been at what it does.
    busy: Arc<Mutex<Option<Duration>>>,
}

impl Watching {
    /// The system's watcher; `None` where there is none yet.
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android")),
        expect(clippy::unnecessary_wraps, reason = "no watcher here yet")
    )]
    pub(super) fn start(clock: &Arc<dyn Clock>) -> io::Result<Option<Self>> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        return Self::with(clock, licketysync_fs::LinuxWatcher::new).map(Some);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = clock;
            Ok(None)
        }
    }

    /// The watcher that `make` gives, on the thread that then makes every call to
    /// it.
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android")),
        allow(dead_code, reason = "no watcher here yet")
    )]
    pub(super) fn with<W: Watcher>(
        clock: &Arc<dyn Clock>,
        make: impl FnOnce() -> W + Send + 'static,
    ) -> io::Result<Self> {
        let (say, said) = mpsc::unbounded_channel();
        let busy = Arc::default();
        let (clock, at) = (Arc::clone(clock), Arc::clone(&busy));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        thread::Builder::new()
            .name("watcher".to_owned())
            .spawn(move || runtime.block_on(run(make(), said, &*clock, &at)))?;
        Ok(Self {
            say,
            openings: Arc::default(),
            busy,
        })
    }

    /// Watches the folder at `root` and names what may have changed; the number
    /// of this opening.
    pub(super) fn open(&self, root: Weak<Root>, named: Named) -> u64 {
        let number = self.openings.fetch_add(1, Ordering::Relaxed);
        self.say(Say::Open(number, root, named));
        number
    }

    pub(super) fn close(&self, number: u64) {
        self.say(Say::Close(number));
    }

    /// What waits here must be bounded, since the thread may be held up: it is no
    /// more than the watcher named, which names nothing more until it has taken
    /// this in, and what the caller gives unasked.
    pub(super) fn scanned(&self, number: u64, scanned: Scanned) {
        self.say(Say::Scanned(number, scanned));
    }

    fn say(&self, what: Say) {
        // It fails if the thread panicked: `is_blind`.
        let _ = self.say.send(what);
    }

    /// Whether nothing may be told of what changes: the thread is held up, or
    /// panicked.
    pub(super) fn is_blind(&self, now: Duration) -> bool {
        self.say.is_closed()
            || with(&self.busy, |busy| *busy)
                .is_some_and(|since| now.saturating_sub(since) >= TIMED_SCAN)
    }
}

/// Runs until nobody can say anything any more.
async fn run(
    mut watcher: impl Watcher,
    mut said: mpsc::UnboundedReceiver<Say>,
    clock: &dyn Clock,
    busy: &Mutex<Option<Duration>>,
) {
    let mut folders: BTreeMap<u64, Named> = BTreeMap::new();
    loop {
        for notice in watcher.poll(clock.total()) {
            match notice {
                Notice::Scan { folder, area } => {
                    if let Some(named) = folders.get(&folder.0) {
                        named.add(folder.0, area);
                    }
                }
                Notice::Lost { folder, .. } => {
                    if let Some(named) = folders.remove(&folder.0) {
                        named.lost(folder.0);
                    }
                }
            }
        }
        let wake = watcher.wake();
        let pause = async {
            match wake {
                Some(at) => clock.wait(at.saturating_sub(clock.total())).await,
                None => std::future::pending().await,
            }
        };
        with(busy, |busy| *busy = None);
        let next = tokio::select! {
            say = said.recv() => Some(say),
            () = ready(watcher.signal(), clock) => None,
            () = pause => None,
        };
        with(busy, |busy| *busy = Some(clock.total()));
        let mut next = match next {
            Some(None) => return,
            Some(say) => say,
            None => None,
        };
        while let Some(say) = next {
            let now = clock.total();
            match say {
                Say::Open(number, root, named) => {
                    // Else it was closed since.
                    if let Some(root) = root.upgrade() {
                        watcher.open(Folder(number), root, now);
                        folders.insert(number, named);
                    }
                }
                Say::Close(number) => {
                    watcher.close(Folder(number));
                    folders.remove(&number);
                }
                Say::Scanned(number, scanned) => {
                    let Scanned {
                        area,
                        times,
                        found,
                        unasked,
                    } = scanned;
                    for _ in 0..times {
                        watcher.scanned(Folder(number), &area, found.as_ref(), now);
                    }
                    drop((found, unasked));
                }
            }
            next = said.try_recv().ok();
        }
    }
}

/// Until the system has something for the watcher.
async fn ready(signal: Option<Signal<'_>>, clock: &dyn Clock) {
    let Some(signal) = signal else {
        return std::future::pending().await;
    };
    #[expect(
        deprecated,
        reason = "unsound for a type that may close its descriptor early or give another; a \
                  borrowed one stays open and the same, and what replaces this needs code \
                  that this crate forbids"
    )]
    let signal = AsyncFd::with_interest(signal, Interest::READABLE);
    let is_ready = match signal {
        Ok(signal) => signal.readable().await.is_ok(),
        Err(_) => false,
    };
    if !is_ready {
        clock.wait(UNTOLD).await;
    }
}
