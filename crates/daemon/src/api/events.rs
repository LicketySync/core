// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Events (`spec/local-api.md` §6): what changed, to every open stream. Each
//! stream keeps one mark for each thing that changed, so however slowly a
//! client reads, it costs no more than that.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use licketysync_api::event::{Changed, Event};
use licketysync_api::folders::FolderRef;
use licketysync_api::limits::{ALIVE_INTERVAL, EVENTS_PER_SECOND, MAX_PRIVATE_STREAMS};
use licketysync_api::route::Listener;
use tokio::sync::Notify;

use crate::clock::Clock;

/// The least time between two events for one thing.
const GAP: Duration = Duration::from_millis(1000 / EVENTS_PER_SECOND as u64);

/// Where a backend says what changed. Clones share their streams.
#[derive(Clone, Debug, Default)]
pub struct Changes(Arc<Mutex<Streams>>);

#[derive(Debug, Default)]
struct Streams {
    next: u64,
    open: BTreeMap<u64, Arc<Stream>>,
}

impl Changes {
    /// No streams yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Says that `what` changed; `folder` for the kinds that concern one.
    /// Call it once the change can be read.
    pub fn mark(&self, what: Changed, folder: Option<FolderRef>) {
        for stream in lock(&self.0).open.values() {
            let mut state = lock(&stream.state);
            state.count += 1;
            let count = state.count;
            let mark = state.marks.entry((what, folder)).or_default();
            mark.due.get_or_insert(count);
            drop(state);
            stream.wake.notify_one();
        }
    }

    /// Opens a stream on a listener. `None` when the private one has as many
    /// as it may; a browser session has one, which [`super::sessions`] sees
    /// to.
    pub(super) fn open(&self, clock: &dyn Clock, listener: Listener) -> Option<Registered> {
        let mut streams = lock(&self.0);
        let private = |listener| listener == Listener::Private;
        let others = streams.open.values().filter(|s| private(s.listener));
        if private(listener) && others.count() >= MAX_PRIVATE_STREAMS {
            return None;
        }
        let number = streams.next;
        streams.next += 1;
        let stream = Arc::new(Stream {
            listener,
            state: Mutex::new(State {
                marks: BTreeMap::new(),
                end: None,
                alive: clock.total() + ALIVE_INTERVAL,
                count: 0,
            }),
            wake: Notify::new(),
        });
        streams.open.insert(number, stream.clone());
        Some(Registered {
            changes: self.clone(),
            number,
            stream,
        })
    }

    /// What `act` marks.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn during(&self, act: impl FnOnce()) -> Vec<(Changed, Option<FolderRef>)> {
        let clock = crate::clock::testing::ManualClock::new();
        let stream = self.open(&clock, Listener::Browser);
        act();
        let marks = stream.map(|stream| lock(&stream.stream.state).marks.keys().copied().collect());
        marks.unwrap_or_default()
    }

    /// Ends every stream.
    pub(super) fn end_all(&self) {
        for stream in lock(&self.0).open.values() {
            stream.end(End::Closed);
        }
    }
}

/// A stream while it is open; dropped, it counts no longer.
#[derive(Debug)]
pub(super) struct Registered {
    changes: Changes,
    number: u64,
    pub(super) stream: Arc<Stream>,
}

impl Drop for Registered {
    fn drop(&mut self) {
        lock(&self.changes.0).open.remove(&self.number);
    }
}

/// Why a stream ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum End {
    /// The session opened another, which the client is told.
    Replaced,
    /// The session or the service ended.
    Closed,
}

/// One stream's side of the events.
#[derive(Debug)]
pub(super) struct Stream {
    listener: Listener,
    state: Mutex<State>,
    /// Only the stream's own task waits for it.
    wake: Notify,
}

#[derive(Debug)]
struct State {
    marks: BTreeMap<(Changed, Option<FolderRef>), Mark>,
    end: Option<End>,
    /// When the next `alive` is due.
    alive: Duration,
    /// Counts the changes, to tell which came first.
    count: u64,
}

/// Whether a thing changed since it was last sent, and when that was. One
/// that did not, and may be sent again at once, needs no mark.
#[derive(Debug, Default)]
struct Mark {
    /// The number of the first change that was not sent yet.
    due: Option<u64>,
    sent: Option<Duration>,
}

impl Stream {
    /// Ends the stream; the first reason stands.
    pub(super) fn end(&self, end: End) {
        lock(&self.state).end.get_or_insert(end);
        self.wake.notify_one();
    }

    /// Waits for the end.
    pub(super) async fn ended(&self) -> End {
        loop {
            if let Some(end) = lock(&self.state).end {
                return end;
            }
            self.wake.notified().await;
        }
    }

    /// The next event, or the end. A change that came before a call is in
    /// what that call or a later one returns.
    pub(super) async fn next(&self, clock: &dyn Clock) -> Result<Event, End> {
        loop {
            let wait = match self.poll(clock.total()) {
                Next::Event(event) => return Ok(event),
                Next::End(end) => return Err(end),
                Next::Wait(wait) => wait,
            };
            tokio::select! {
                () = self.wake.notified() => {}
                () = clock.wait(wait) => {}
            }
        }
    }

    fn poll(&self, now: Duration) -> Next {
        let mut state = lock(&self.state);
        if let Some(end) = state.end {
            return Next::End(end);
        }
        if state.alive <= now {
            state.alive = now + ALIVE_INTERVAL;
            return Next::Event(Event::Alive);
        }
        let ready = |mark: &Mark| mark.sent.is_none_or(|sent| now.saturating_sub(sent) >= GAP);
        state
            .marks
            .retain(|_, mark| mark.due.is_some() || !ready(mark));
        // The one that has waited longest, so that a client too slow for all
        // of them still learns of each.
        let due = state
            .marks
            .iter_mut()
            .filter(|(_, mark)| mark.due.is_some() && ready(mark))
            .min_by_key(|(_, mark)| mark.due);
        if let Some((&(what, r#ref), mark)) = due {
            *mark = Mark {
                due: None,
                sent: Some(now),
            };
            return Next::Event(Event::Changed { what, r#ref });
        }
        let next = state
            .marks
            .values()
            .filter(|mark| mark.due.is_some())
            .filter_map(|mark| Some(mark.sent? + GAP))
            .chain([state.alive])
            .min()
            .unwrap_or(now);
        Next::Wait(next.saturating_sub(now))
    }
}

enum Next {
    Event(Event),
    End(End),
    Wait(Duration),
}

/// Locks, also after a panic elsewhere: no change here is left half made.
pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;
    use crate::clock::testing::ManualClock;

    #[tokio::test]
    async fn a_busy_folder_does_not_keep_other_events_from_a_slow_client() {
        let clock = ManualClock::new();
        let changes = Changes::new();
        let open = changes.open(&clock, Listener::Private).unwrap();
        let folder = FolderRef::new(1);
        let of = |what, r#ref| Ok(Event::Changed { what, r#ref });
        for what in [Changed::Issues, Changed::Settings, Changed::Service] {
            changes.mark(Changed::Folder, folder);
            changes.mark(what, None);
            // The client is slower than the pace: the folder is ready again
            // each time.
            clock.advance(GAP);
            assert_eq!(open.stream.next(&clock).await, of(Changed::Folder, folder));
            changes.mark(Changed::Folder, folder);
            clock.advance(GAP);
            assert_eq!(open.stream.next(&clock).await, of(what, None));
            assert_eq!(open.stream.next(&clock).await, of(Changed::Folder, folder));
        }
    }
}
