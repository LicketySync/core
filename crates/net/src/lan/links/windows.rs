// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Windows' reports on its links, by its IP Helper: it calls at every change of
//! an interface or an address, on a thread of its own, and each call looks at
//! once whether the link is down. Windows keeps no count of a link's changes,
//! and needs none here: no call is dropped, and what the calls saw is kept until
//! it is asked for.

use core::task::{Context, Poll, Waker};
use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use licketysync_net_windows::{self as native, Change, Watch};

pub(super) use licketysync_net_windows::asleep;

use super::{Links, Seen};

/// What the system's calls saw since it was last asked for: at most one entry
/// for each interface, however many calls came.
#[derive(Default)]
struct Heard {
    changed: bool,
    down: BTreeSet<u32>,
    waker: Option<Waker>,
}

impl Heard {
    fn next(&mut self) -> Option<Seen> {
        let down = self.down.pop_first();
        let changed = core::mem::take(&mut self.changed);
        (changed || down.is_some()).then_some(Seen::Change { down })
    }
}

/// The registration for the system's calls.
pub(super) struct Reports {
    heard: Arc<Mutex<Heard>>,
    _watch: Watch,
}

/// The lock, held for a few instructions that cannot panic.
fn lock(heard: &Mutex<Heard>) -> MutexGuard<'_, Heard> {
    heard.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Reports {
    pub(super) fn open() -> io::Result<Self> {
        let heard = Arc::new(Mutex::new(Heard::default()));
        let watch = native::watch(listener(Arc::clone(&heard)))?;
        Ok(Self {
            heard,
            _watch: watch,
        })
    }
}

impl Links for Reports {
    fn ask(&mut self) -> bool {
        false
    }

    fn poll_seen(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Seen>> {
        let mut heard = lock(&self.heard);
        if let Some(seen) = heard.next() {
            return Poll::Ready(Ok(seen));
        }
        heard.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// What the system calls.
fn listener(heard: Arc<Mutex<Heard>>) -> impl Fn(Change) + Send + Sync + 'static {
    move |change| note(&heard, change, was_down(change, up, tentative))
}

/// Keeps `change`, and wakes the service.
fn note(heard: &Mutex<Heard>, change: Change, down: bool) {
    let (Change::Interface(interface) | Change::Address(interface, _)) = change;
    let mut heard = lock(heard);
    heard.changed = true;
    if down {
        heard.down.insert(interface);
    }
    let waker = heard.waker.take();
    drop(heard);
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// Whether the link that changed is down or gone, or was since its address was
/// last in use: `up` says whether an interface is up, `tentative` whether an
/// address is being checked for a duplicate.
fn was_down(
    change: Change,
    up: impl Fn(u32) -> bool,
    tentative: impl Fn(u32, IpAddr) -> bool,
) -> bool {
    match change {
        Change::Interface(interface) => !up(interface),
        Change::Address(interface, address) => {
            comes_with_the_link(address) && tentative(interface, address)
        }
    }
}

/// Whether the interface is there and up.
fn up(interface: u32) -> bool {
    native::adapter(interface).is_ok_and(|adapter| adapter.is_up())
}

fn tentative(interface: u32, address: IpAddr) -> bool {
    native::is_tentative(interface, address).unwrap_or(false)
}

/// Whether Windows checks `address` for a duplicate only when it is new or its
/// link has come up, so that the check shows a link that went down and came up
/// faster than it could be looked at. Other IPv6 addresses come and go while
/// the link stays, temporary ones every day.
fn comes_with_the_link(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(_) => true,
        IpAddr::V6(address) => address.is_unicast_link_local(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use super::*;

    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn changes_are_kept_merged_until_asked_for_and_wake_the_service() {
        let mut reports = Reports::open().unwrap();
        // The machine's own changes would come between: only the test's.
        reports.heard = Arc::default();
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let mut cx = Context::from_waker(&waker);
        assert!(reports.poll_seen(&mut cx).is_pending());
        let address = Change::Address(7, Ipv4Addr::LOCALHOST.into());
        for _ in 0..100 {
            note(&reports.heard, Change::Interface(9), true);
            note(&reports.heard, address, false);
            note(&reports.heard, Change::Interface(5), true);
        }
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        for down in [5, 9] {
            let seen = reports.poll_seen(&mut cx);
            let expected = Seen::Change { down: Some(down) };
            assert!(matches!(seen, Poll::Ready(Ok(s)) if s == expected));
        }
        assert!(reports.poll_seen(&mut cx).is_pending());
        note(&reports.heard, address, false);
        assert_eq!(count.0.load(Ordering::SeqCst), 2);
        let seen = reports.poll_seen(&mut cx);
        let expected = Seen::Change { down: None };
        assert!(matches!(seen, Poll::Ready(Ok(s)) if s == expected));
    }

    #[test]
    fn a_link_was_down_when_it_is_or_its_address_is_checked_again() {
        let v4 = Ipv4Addr::new(192, 168, 1, 7).into();
        let temporary = "2001:db8::1".parse().unwrap();
        for (change, up, tentative, down) in [
            (Change::Interface(3), true, true, false),
            (Change::Interface(3), false, false, true),
            (Change::Address(3, v4), true, true, true),
            (Change::Address(3, v4), false, false, false),
            (Change::Address(3, temporary), true, true, false),
        ] {
            let seen = was_down(change, |_| up, |_, _| tentative);
            assert_eq!(seen, down, "{change:?}");
        }
    }

    #[test]
    fn the_listener_asks_the_system_and_keeps_what_it_says() {
        let local = Ipv4Addr::LOCALHOST.into();
        let loopback = native::route(None, local).unwrap().interface;
        let heard = Arc::new(Mutex::new(Heard::default()));
        let listener = listener(Arc::clone(&heard));
        listener(Change::Interface(loopback));
        listener(Change::Address(loopback, local));
        let seen = lock(&heard).next();
        assert_eq!(seen, Some(Seen::Change { down: None }));
        listener(Change::Interface(u32::MAX));
        let seen = lock(&heard).next();
        assert_eq!(
            seen,
            Some(Seen::Change {
                down: Some(u32::MAX)
            })
        );
    }

    #[test]
    fn only_addresses_that_come_with_the_link_speak_of_it() {
        assert!(comes_with_the_link(Ipv4Addr::LOCALHOST.into()));
        assert!(comes_with_the_link("fe80::1".parse().unwrap()));
        assert!(!comes_with_the_link("fd00::1".parse().unwrap()));
        assert!(!comes_with_the_link("2001:db8::1".parse().unwrap()));
    }
}
