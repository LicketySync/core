// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! D-Bus's encoding, as much of it as the calls beside this need. What comes
//! from the bus is untrusted: no length is used before it was checked against
//! the bytes there are. Every machine LicketySync has a build for is
//! little-endian, and a bus is on one machine, so nothing else is read.

use zeroize::Zeroizing;

use super::BusError;

/// The largest message taken.
pub(super) const MAX_MESSAGE: u32 = 1024 * 1024;
/// The largest message sent, which also fits every call beside this. The
/// buffer has this room from the start, so it never grows and leaves copies.
const MAX_SENT: usize = 8 * 1024;

type Result<T> = std::result::Result<T, BusError>;

/// Writes little-endian values one after another.
pub(crate) struct Writer {
    bytes: Zeroizing<Vec<u8>>,
    full: bool,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(MAX_SENT)),
            full: false,
        }
    }

    fn put(&mut self, bytes: &[u8]) {
        if bytes.len() > MAX_SENT - self.bytes.len() {
            self.full = true;
        } else {
            self.bytes.extend_from_slice(bytes);
        }
    }

    pub(crate) fn align(&mut self, to: usize) {
        let len = self.bytes.len().next_multiple_of(to) - self.bytes.len();
        self.put([0; 8].get(..len).unwrap_or_default());
    }

    pub(crate) fn byte(&mut self, value: u8) {
        self.put(&[value]);
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.align(4);
        self.put(&value.to_le_bytes());
    }

    pub(crate) fn u64(&mut self, value: u64) {
        self.align(8);
        self.put(&value.to_le_bytes());
    }

    fn len(&mut self, len: usize) {
        // One too long does not fit the buffer either.
        self.u32(u32::try_from(len).unwrap_or(u32::MAX));
    }

    /// `s` or `o`.
    pub(crate) fn text(&mut self, text: &str) {
        self.len(text.len());
        self.put(text.as_bytes());
        self.put(&[0]);
    }

    /// `g`.
    pub(crate) fn signature(&mut self, text: &str) {
        self.byte(u8::try_from(text.len()).unwrap_or(u8::MAX));
        self.put(text.as_bytes());
        self.put(&[0]);
    }

    /// `ay`.
    pub(crate) fn bytes(&mut self, bytes: &[u8]) {
        self.len(bytes.len());
        self.put(bytes);
    }

    /// An array whose elements are aligned to `to`.
    pub(crate) fn array(&mut self, to: usize, write: impl FnOnce(&mut Self)) {
        self.u32(0);
        let len_at = self.bytes.len().saturating_sub(4);
        self.align(to);
        let start = self.bytes.len();
        write(self);
        let len = u32::try_from(self.bytes.len() - start).unwrap_or(u32::MAX);
        if let Some(place) = self.bytes.get_mut(len_at..len_at + 4) {
            place.copy_from_slice(&len.to_le_bytes());
        }
    }

    pub(super) fn finish(self) -> Result<Zeroizing<Vec<u8>>> {
        if self.full {
            Err(BusError::Malformed)
        } else {
            Ok(self.bytes)
        }
    }
}

/// Reads little-endian values one after another.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    pub(super) const fn is_done(&self) -> bool {
        self.at == self.bytes.len()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(len).ok_or(BusError::Malformed)?;
        let part = self.bytes.get(self.at..end).ok_or(BusError::Malformed)?;
        self.at = end;
        Ok(part)
    }

    pub(crate) fn align(&mut self, to: usize) -> Result<()> {
        let padding = self.take(self.at.next_multiple_of(to) - self.at)?;
        if padding.iter().any(|byte| *byte != 0) {
            return Err(BusError::Malformed);
        }
        Ok(())
    }

    pub(crate) fn byte(&mut self) -> Result<u8> {
        self.take(1)?.first().copied().ok_or(BusError::Malformed)
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        self.align(4)?;
        let bytes = self.take(4)?.try_into().map_err(|_| BusError::Malformed)?;
        Ok(u32::from_le_bytes(bytes))
    }

    pub(crate) fn bool(&mut self) -> Result<bool> {
        match self.u32()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(BusError::Malformed),
        }
    }

    fn len(&mut self) -> Result<usize> {
        usize::try_from(self.u32()?).map_err(|_| BusError::Malformed)
    }

    /// Text of a known length and the zero after it.
    fn ended(&mut self, len: usize) -> Result<&'a str> {
        let text = self.take(len)?;
        if self.byte()? != 0 || text.contains(&0) {
            return Err(BusError::Malformed);
        }
        std::str::from_utf8(text).map_err(|_| BusError::Malformed)
    }

    /// `s` or `o`.
    pub(crate) fn text(&mut self) -> Result<&'a str> {
        let len = self.len()?;
        self.ended(len)
    }

    /// `g`.
    pub(crate) fn signature(&mut self) -> Result<&'a str> {
        let len = self.byte()?;
        self.ended(len.into())
    }

    /// `ay`, still in the message's buffer, which is wiped.
    pub(crate) fn bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.len()?;
        self.take(len)
    }

    /// An array whose elements are aligned to `to`, each read by `read`,
    /// which must take something.
    pub(crate) fn array(
        &mut self,
        to: usize,
        mut read: impl FnMut(&mut Self) -> Result<()>,
    ) -> Result<()> {
        let len = self.len()?;
        self.align(to)?;
        let elements = self.take(len)?;
        // Alignment counts from the message's start, so the elements are read
        // in place, up to the array's end.
        let mut inside = Self {
            bytes: self.bytes.get(..self.at).unwrap_or_default(),
            at: self.at - elements.len(),
        };
        while !inside.is_done() {
            let before = inside.at;
            read(&mut inside)?;
            if inside.at == before {
                return Err(BusError::Malformed);
            }
        }
        Ok(())
    }
}
