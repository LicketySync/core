// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The fixed-size tables LAN discovery keeps about other addresses: token
//! buckets, and a table that forgets the address used least recently (TM-22).

use core::time::Duration;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// A token bucket, full at first. Its level is kept as time: a token is worth
/// the time one takes to come back.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bucket {
    level: Duration,
    at: Duration,
}

/// How fast a [`Bucket`] fills, and how many tokens it holds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Rate {
    /// The time one token takes to come back.
    pub(crate) period: Duration,
    /// The tokens a full bucket holds.
    pub(crate) burst: u32,
}

impl Rate {
    fn full(self) -> Duration {
        self.period.saturating_mul(self.burst)
    }
}

impl Bucket {
    pub(crate) fn new(rate: Rate, now: Duration) -> Self {
        Self {
            level: rate.full(),
            at: now,
        }
    }

    /// Takes a token, or says that there is none.
    pub(crate) fn take(&mut self, rate: Rate, now: Duration) -> bool {
        let gained = now.saturating_sub(self.at);
        self.at = self.at.max(now);
        self.level = self.level.saturating_add(gained).min(rate.full());
        match self.level.checked_sub(rate.period) {
            Some(rest) => {
                self.level = rest;
                true
            }
            None => false,
        }
    }
}

/// A table of at most `cap` addresses, which forgets the one used least
/// recently for a new one, in time logarithmic in its size.
#[derive(Clone, Debug)]
pub(crate) struct Recent<V> {
    cap: usize,
    /// Rises with each use.
    uses: u64,
    entries: BTreeMap<IpAddr, (u64, V)>,
    by_use: BTreeMap<u64, IpAddr>,
}

impl<V> Recent<V> {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            cap,
            uses: 0,
            entries: BTreeMap::new(),
            by_use: BTreeMap::new(),
        }
    }

    /// The entry of `ip`, now the most recently used, made by `new` when
    /// there is none.
    pub(crate) fn use_or_insert(&mut self, ip: IpAddr, new: impl FnOnce() -> V) -> &mut V {
        if !self.entries.contains_key(&ip)
            && self.entries.len() >= self.cap
            && let Some((_, oldest)) = self.by_use.pop_first()
        {
            self.entries.remove(&oldest);
        }
        self.uses = self.uses.saturating_add(1);
        let used = self.uses;
        let entry = self.entries.entry(ip).or_insert_with(|| (used, new()));
        self.by_use.remove(&entry.0);
        entry.0 = used;
        self.by_use.insert(used, ip);
        &mut entry.1
    }

    /// The entry of `ip`, without using it.
    pub(crate) fn peek(&self, ip: IpAddr) -> Option<&V> {
        self.entries.get(&ip).map(|(_, value)| value)
    }

    pub(crate) fn remove(&mut self, ip: IpAddr) {
        if let Some((used, _)) = self.entries.remove(&ip) {
            self.by_use.remove(&used);
        }
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.by_use.clear();
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        assert_eq!(self.entries.len(), self.by_use.len());
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RATE: Rate = Rate {
        period: Duration::from_secs(5),
        burst: 3,
    };

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    #[test]
    fn a_bucket_gives_its_burst_then_one_a_period() {
        let start = Duration::from_secs(100);
        let mut bucket = Bucket::new(RATE, start);
        let mut take = |ms| bucket.take(RATE, start + Duration::from_millis(ms));
        assert!(take(0) && take(0) && take(0));
        assert!(!take(4_999));
        assert!(take(5_000));
        assert!(!take(9_999));
        assert!(take(10_000));
        assert!(!take(0), "an earlier time gives nothing");
        assert!(!take(14_999), "and takes nothing");
        assert!(take(1_000_000) && take(1_000_000) && take(1_000_000));
        assert!(!take(1_000_000), "never more than the burst");
    }

    #[test]
    fn a_full_table_forgets_the_least_recently_used() {
        let mut table = Recent::new(2);
        *table.use_or_insert(ip(1), || 0) += 1;
        *table.use_or_insert(ip(2), || 0) += 2;
        *table.use_or_insert(ip(1), || 0) += 10;
        assert_eq!(table.peek(ip(2)), Some(&2), "a peek is no use");
        table.use_or_insert(ip(3), || 3);
        assert_eq!(table.len(), 2);
        assert_eq!(table.peek(ip(1)), Some(&11));
        assert_eq!(table.peek(ip(2)), None);
        table.remove(ip(1));
        table.remove(ip(1));
        assert_eq!(table.len(), 1);
        table.clear();
        assert_eq!(table.len(), 0);
    }
}
