// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The temporary files of the records being fetched, and which of their bytes
//! are written.

use std::collections::BTreeMap;

use licketysync_keys::RecordHash;

use crate::writer::{Staged, WriteError, Writer};

/// A file being filled.
#[derive(Debug)]
pub(super) struct Temp {
    staged: Staged,
    /// The parts written, by their start: apart, and none empty.
    filled: BTreeMap<u64, u64>,
}

impl Temp {
    /// Whether exactly the bytes up to `size` are written.
    fn is_whole(&self, size: u64) -> bool {
        match self.filled.first_key_value() {
            None => size == 0,
            Some((&start, &end)) => self.filled.len() == 1 && (start, end) == (0, size),
        }
    }

    /// Whether a byte of `start..end` is written.
    fn overlaps(&self, start: u64, end: u64) -> bool {
        start < end && self.filled.range(..end).any(|(_, to)| *to > start)
    }

    fn fill(&mut self, start: u64, end: u64) {
        let (mut from, mut to) = (start, end);
        let touched = self.filled.range(..=end).filter(|(_, to)| **to >= start);
        let touched: Vec<_> = touched.map(|(a, b)| (*a, *b)).collect();
        for (a, b) in touched {
            self.filled.remove(&a);
            (from, to) = (from.min(a), to.max(b));
        }
        if from < to {
            self.filled.insert(from, to);
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Temps(BTreeMap<RecordHash, Temp>);

impl Temps {
    /// Writes `bytes` at `offset` of the file of `record`, made when missing.
    /// A write that fails can leave anything where it was to go: if bytes
    /// were written there before, the file goes, and is incomplete from then
    /// on.
    pub(super) fn fill(
        &mut self,
        writer: &mut Writer,
        record: RecordHash,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), WriteError> {
        let end = u64::try_from(bytes.len())
            .ok()
            .and_then(|len| offset.checked_add(len))
            .filter(|end| i64::try_from(*end).is_ok())
            .ok_or(WriteError::TooLarge)?;
        let mut temp = match self.0.remove(&record) {
            Some(temp) => temp,
            None => Temp {
                staged: writer.stage()?,
                filled: BTreeMap::new(),
            },
        };
        let wrote = temp.staged.write_at(bytes, offset);
        match &wrote {
            Ok(()) => temp.fill(offset, end),
            Err(_) if !temp.overlaps(offset, end) => {}
            Err(_) => {
                // The next start removes what this cannot.
                let _ = writer.discard(temp.staged);
                return wrote;
            }
        }
        self.0.insert(record, temp);
        wrote
    }

    /// Whether the file of `record` holds exactly `size` bytes.
    pub(super) fn has(&self, record: &RecordHash, size: u64) -> bool {
        self.0.get(record).is_some_and(|temp| temp.is_whole(size))
    }

    /// Takes the file of `record` out to place it.
    pub(super) fn take(&mut self, record: &RecordHash) -> Option<Staged> {
        self.0.remove(record).map(|temp| temp.staged)
    }

    /// Keeps a file that was not placed for the next try.
    pub(super) fn put_back(&mut self, record: RecordHash, size: u64, staged: Staged) {
        let mut filled = BTreeMap::new();
        if size > 0 {
            filled.insert(0, size);
        }
        self.0.insert(record, Temp { staged, filled });
    }

    /// Removes the file of `record`, if there is one.
    pub(super) fn discard(
        &mut self,
        writer: &mut Writer,
        record: &RecordHash,
    ) -> Result<(), WriteError> {
        match self.0.remove(record) {
            Some(temp) => writer.discard(temp.staged),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
mod tests {
    use super::*;
    use crate::name::NamePolicy;
    use crate::resolver::Time;
    use crate::resolver::scratch::{self, Scratch};
    use std::sync::Arc;

    /// Every three writes of up to six bytes against a map of the bytes.
    #[test]
    fn the_parts_written_are_the_bytes_written() {
        const SIZE: usize = 6;
        let scratch = Scratch::new();
        let root = scratch::open(&scratch.root(), NamePolicy::native()).unwrap();
        let now = Time { secs: 0, nanos: 0 };
        let (mut writer, _) = Writer::open(Arc::new(root), now).unwrap();
        let mut temp = Temp {
            staged: writer.stage().unwrap(),
            filled: BTreeMap::new(),
        };
        let parts: Vec<(usize, usize)> = (0..=SIZE)
            .flat_map(|start| (start..=SIZE).map(move |end| (start, end)))
            .collect();
        for a in &parts {
            for b in &parts {
                for c in &parts {
                    temp.filled.clear();
                    let mut bytes = [false; SIZE];
                    for (start, end) in [*a, *b, *c] {
                        let overlaps = bytes[start..end].contains(&true);
                        assert_eq!(temp.overlaps(start as u64, end as u64), overlaps);
                        temp.fill(start as u64, end as u64);
                        bytes[start..end].fill(true);
                    }
                    for size in 0..=SIZE {
                        let whole = bytes.iter().enumerate().all(|(i, b)| *b == (i < size));
                        assert_eq!(temp.is_whole(size as u64), whole, "{a:?} {b:?} {c:?}");
                    }
                }
            }
        }
    }
}
