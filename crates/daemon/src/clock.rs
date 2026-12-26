// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Time and randomness, behind traits so that tests have their own.

use std::fmt;
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A wait.
pub type Wait<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// The clocks the service reads (`spec/local-api.md` §9, last paragraph).
pub trait Clock: Send + Sync + 'static {
    /// Milliseconds since 1970, which the person may set.
    fn wall(&self) -> u64;
    /// Time since some moment, sleep included.
    fn total(&self) -> Duration;
    /// Time since some moment while the computer was awake.
    fn awake(&self) -> Duration;
    /// Waits until [`Clock::total`] has gone on by `time`.
    fn wait(&self, time: Duration) -> Wait<'_>;
}

/// The operating system's clocks.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

/// The longest single wait: a timer stands still while the computer sleeps,
/// so a longer wait looks at the clock again this often.
const LONGEST_NAP: Duration = Duration::from_secs(15);

impl Clock for SystemClock {
    fn wall(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|time| time.as_millis().try_into().ok())
            .unwrap_or(0)
    }

    fn total(&self) -> Duration {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        return read(rustix::time::ClockId::Boottime);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        since_start()
    }

    fn awake(&self) -> Duration {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        return read(rustix::time::ClockId::Monotonic);
        // Browser sessions need it, which no other system has yet, and the runner,
        // which there misses the time asleep.
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        since_start()
    }

    fn wait(&self, time: Duration) -> Wait<'_> {
        let end = self.total().saturating_add(time);
        Box::pin(async move {
            loop {
                let left = end.saturating_sub(self.total());
                if left.is_zero() {
                    return;
                }
                tokio::time::sleep(left.min(LONGEST_NAP)).await;
            }
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read(clock: rustix::time::ClockId) -> Duration {
    let time = rustix::time::clock_gettime(clock);
    Duration::new(
        time.tv_sec.try_into().unwrap_or(0),
        time.tv_nsec.try_into().unwrap_or(0),
    )
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn since_start() -> Duration {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed()
}

/// The system gave no random bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoRandomness;

impl fmt::Display for NoRandomness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the system gave no random bytes")
    }
}

impl std::error::Error for NoRandomness {}

/// Where codes, tokens, proof keys and the browser listener's address come
/// from.
pub trait Random: Send + Sync + 'static {
    /// Fills `bytes`.
    ///
    /// # Errors
    /// When there are none; nothing may then be made from `bytes`.
    fn fill(&self, bytes: &mut [u8]) -> Result<(), NoRandomness>;
}

/// The operating system's generator.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRandom;

impl Random for SystemRandom {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), NoRandomness> {
        getrandom::fill(bytes).map_err(|_| NoRandomness)
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod testing {
    #![allow(clippy::expect_used, clippy::indexing_slicing, reason = "test code")]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use tokio::sync::watch;

    use super::{Clock, Duration, NoRandomness, Random, Wait};

    #[derive(Clone, Debug, Default)]
    struct Times {
        total: Duration,
        awake: Duration,
        /// The ends of the waits under way.
        ends: Vec<Duration>,
    }

    /// A clock that moves when told.
    #[derive(Clone, Debug)]
    pub(crate) struct ManualClock(Arc<watch::Sender<Times>>);

    impl ManualClock {
        pub(crate) fn new() -> Self {
            Self(Arc::new(watch::Sender::new(Times::default())))
        }

        /// Time goes on with the computer awake.
        pub(crate) fn advance(&self, time: Duration) {
            self.0.send_modify(|times| {
                times.total += time;
                times.awake += time;
            });
        }

        /// Time goes on with the computer asleep.
        pub(crate) fn suspend(&self, time: Duration) {
            self.0.send_modify(|times| times.total += time);
        }

        /// Until something waits for exactly `time` from now.
        pub(crate) async fn until_waited_for(&self, time: Duration) {
            let mut times = self.0.subscribe();
            times
                .wait_for(|times| times.ends.contains(&(times.total + time)))
                .await
                .expect("the clock is held");
        }
    }

    struct Waiting(Arc<watch::Sender<Times>>, Duration);

    impl Drop for Waiting {
        fn drop(&mut self) {
            self.0.send_modify(|times| {
                if let Some(at) = times.ends.iter().position(|end| *end == self.1) {
                    times.ends.swap_remove(at);
                }
            });
        }
    }

    impl Clock for ManualClock {
        fn wall(&self) -> u64 {
            1_800_000_000_000 + u64::try_from(self.total().as_millis()).expect("small")
        }

        fn total(&self) -> Duration {
            self.0.borrow().total
        }

        fn awake(&self) -> Duration {
            self.0.borrow().awake
        }

        fn wait(&self, time: Duration) -> Wait<'_> {
            let end = self.total() + time;
            Box::pin(async move {
                let mut times = self.0.subscribe();
                self.0.send_modify(|times| times.ends.push(end));
                let _waiting = Waiting(self.0.clone(), end);
                times
                    .wait_for(|times| times.total >= end)
                    .await
                    .expect("the clock is held");
            })
        }
    }

    /// Bytes that never repeat within a test, and are no secret.
    #[derive(Debug, Default)]
    pub(crate) struct CountingRandom(AtomicU64);

    impl Random for CountingRandom {
        fn fill(&self, bytes: &mut [u8]) -> Result<(), NoRandomness> {
            for piece in bytes.chunks_mut(8) {
                // SplitMix64's step and output.
                let n = self.0.fetch_add(1, Ordering::Relaxed) + 1;
                let mut z = n.wrapping_mul(0x9e37_79b9_7f4a_7c15);
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                piece.copy_from_slice(&z.to_le_bytes()[..piece.len()]);
            }
            Ok(())
        }
    }
}
