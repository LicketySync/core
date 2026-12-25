// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a peer's yamux frames may make this side hold (TM-22's residual (c)).
//!
//! yamux counts a stream's unread bytes, but keeps each data frame as an
//! allocation of its own, about 64 bytes for a frame of one byte, and it makes
//! room for a whole frame before it asks whether the window allows it.
//! [`Frames`] sits beneath yamux, reads each frame's header before yamux does,
//! and ends the connection at a frame that
//!
//! - is longer than a stream's whole window ([`STREAM_WINDOW`]);
//! - would be the stream's frame number [`MAX_UNREAD_FRAMES`] and one with
//!   data not read yet. A window full of frames of 64 bytes or more never is;
//! - opens a stream past the limit, or one whose number is in use or was a
//!   short while ago: yamux may still hold what came for the stream of that
//!   number, and goes on adding to it.
//!
//! Data for a stream this side has dropped is taken from the connection here
//! and never reaches yamux: until its own queue to the peer moves, yamux would
//! keep it, for nobody, and the peer decides when that is.
//!
//! What was read is told by [`Ledger::read`], from the stream.

use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures::{AsyncRead, AsyncWrite};

use crate::muxer::STREAM_WINDOW;

/// The most frames with unread data of one stream: a full window of frames of
/// 64 bytes each, about what yamux keeps beside a frame's data.
pub const MAX_UNREAD_FRAMES: usize = STREAM_WINDOW / 64;

/// The numbers of dropped streams that are kept, for each stream the limit
/// allows, so that the peer cannot use them again while yamux still holds the
/// stream. It lets a dropped stream go once it has sent what that had queued,
/// at most 12 frames and the end, a frame a turn, and the other places can each
/// be opened and dropped again in every turn.
const DROPPED: usize = 16;

/// yamux's header: version, type, flags, stream and length, big-endian.
const HEADER: usize = 12;
const DATA: u8 = 0;
const WINDOW_UPDATE: u8 = 1;
const SYN: u16 = 1;
const RST: u16 = 8;

/// The unread frames of one connection's streams, shared by its [`Frames`] and
/// its streams.
#[derive(Clone, Debug)]
pub(crate) struct Ledger {
    streams: Arc<Mutex<Streams>>,
    max_streams: usize,
}

#[derive(Debug, Default)]
struct Streams {
    /// The length of each frame not wholly read, by stream, oldest first; a
    /// stream is here from its first frame, or its opening on this side, until
    /// this side drops it.
    unread: HashMap<u32, VecDeque<usize>>,
    /// The last streams this side dropped, oldest first: [`DROPPED`] for each
    /// that the limit allows.
    dropped: VecDeque<u32>,
}

impl Ledger {
    pub(crate) fn new(max_streams: usize) -> Self {
        Self {
            streams: Arc::default(),
            max_streams,
        }
    }

    fn streams(&self) -> MutexGuard<'_, Streams> {
        self.streams.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// This side opened `stream`.
    pub(crate) fn opened(&self, stream: u32) {
        self.streams().unread.entry(stream).or_default();
    }

    /// This side read `bytes` more of `stream`.
    pub(crate) fn read(&self, stream: u32, mut bytes: usize) {
        let mut streams = self.streams();
        let Some(unread) = streams.unread.get_mut(&stream) else {
            return;
        };
        while let Some(first) = unread.front_mut() {
            if *first > bytes {
                *first -= bytes;
                return;
            }
            bytes -= *first;
            unread.pop_front();
        }
    }

    /// This side dropped `stream`, and reads no more of it.
    pub(crate) fn dropped(&self, stream: u32) {
        let mut streams = self.streams();
        streams.unread.remove(&stream);
        if streams.dropped.len() >= self.max_streams.saturating_mul(DROPPED) {
            streams.dropped.pop_front();
        }
        streams.dropped.push_back(stream);
    }

    /// The peer opens `stream`. yamux may still refuse it and leave it here;
    /// the limit bounds those too.
    fn accept(&self, stream: u32) -> io::Result<()> {
        let mut streams = self.streams();
        if streams.unread.contains_key(&stream) || streams.dropped.contains(&stream) {
            return Err(refused("a stream's number used again"));
        }
        if streams.unread.len() >= self.max_streams {
            return Err(refused("one stream too many"));
        }
        streams.unread.insert(stream, VecDeque::new());
        Ok(())
    }

    /// A frame with `bytes` of data comes for `stream`: whether anyone here
    /// still reads that stream.
    fn receive(&self, stream: u32, bytes: usize) -> io::Result<bool> {
        let mut streams = self.streams();
        let Some(unread) = streams.unread.get_mut(&stream) else {
            return Ok(false);
        };
        if unread.len() >= MAX_UNREAD_FRAMES {
            return Err(refused("too many small frames unread"));
        }
        unread.push_back(bytes);
        Ok(true)
    }
}

fn refused(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// Where in the peer's frames the next byte is.
#[derive(Debug)]
enum At {
    /// In a header, of which so many bytes are here.
    Header(usize),
    /// In a header that is whole, of which yamux has had so many bytes; then
    /// come so many of data.
    Passing(usize, usize),
    /// In data for yamux, so many bytes from its end.
    Data(usize),
    /// In data for nobody, so many bytes from its end.
    Skipped(usize),
}

/// A connection whose incoming yamux frames are checked.
#[derive(Debug)]
pub(crate) struct Frames<C> {
    io: C,
    ledger: Ledger,
    header: [u8; HEADER],
    at: At,
}

impl<C> Frames<C> {
    pub(crate) fn new(io: C, ledger: Ledger) -> Self {
        Self {
            io,
            ledger,
            header: [0; HEADER],
            at: At::Header(0),
        }
    }

    /// Checks the frame whose header is here, and says where that leads. What
    /// yamux itself refuses (another version or type) it is left to refuse.
    fn check(&self) -> io::Result<At> {
        let [_, kind, f0, f1, s0, s1, s2, s3, l0, l1, l2, l3] = self.header;
        let flags = u16::from_be_bytes([f0, f1]);
        let stream = u32::from_be_bytes([s0, s1, s2, s3]);
        let length = u32::from_be_bytes([l0, l1, l2, l3]);
        // A type without data has another number there.
        let data = if kind == DATA {
            usize::try_from(length).unwrap_or(usize::MAX)
        } else {
            0
        };
        if data > STREAM_WINDOW {
            return Err(refused("a frame longer than a stream's window"));
        }
        let resets = flags & RST != 0;
        if matches!(kind, DATA | WINDOW_UPDATE) && flags & SYN != 0 && !resets {
            self.ledger.accept(stream)?;
        }
        // yamux keeps no data that comes with a reset.
        if data > 0 && !resets && !self.ledger.receive(stream, data)? {
            return Ok(At::Skipped(data));
        }
        Ok(At::Passing(0, data))
    }
}

impl<C: AsyncRead + Unpin> AsyncRead for Frames<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            match this.at {
                At::Header(HEADER) => this.at = this.check()?,
                At::Header(have) => {
                    let rest = this.header.get_mut(have..).unwrap_or_default();
                    match ready!(Pin::new(&mut this.io).poll_read(cx, rest))? {
                        0 if have == 0 => return Poll::Ready(Ok(0)),
                        0 => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                        n => this.at = At::Header(have.saturating_add(n)),
                    }
                }
                At::Passing(HEADER, data) => this.at = At::Data(data),
                At::Passing(had, data) => {
                    let rest = this.header.get(had..).unwrap_or_default();
                    let n = rest.len().min(buf.len());
                    for (to, from) in buf.iter_mut().zip(rest) {
                        *to = *from;
                    }
                    this.at = At::Passing(had.saturating_add(n), data);
                    return Poll::Ready(Ok(n));
                }
                At::Data(0) | At::Skipped(0) => this.at = At::Header(0),
                At::Data(left) => {
                    let most = left.min(buf.len());
                    let into = buf.get_mut(..most).unwrap_or_default();
                    let n = ready!(Pin::new(&mut this.io).poll_read(cx, into))?;
                    this.at = At::Data(left.saturating_sub(n));
                    // yamux takes an end here for the error it is.
                    return Poll::Ready(Ok(n));
                }
                At::Skipped(left) => {
                    let mut waste = [0; 1024];
                    let into = waste.get_mut(..left.min(1024)).unwrap_or_default();
                    match ready!(Pin::new(&mut this.io).poll_read(cx, into))? {
                        0 => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                        n => this.at = At::Skipped(left.saturating_sub(n)),
                    }
                }
            }
        }
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for Frames<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_close(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use futures::executor::block_on;
    use futures::{AsyncReadExt as _, io::Cursor};

    use super::*;

    fn frame(kind: u8, flags: u16, stream: u32, length: usize) -> Vec<u8> {
        let mut frame = vec![0, kind];
        frame.extend(flags.to_be_bytes());
        frame.extend(stream.to_be_bytes());
        frame.extend(u32::try_from(length).unwrap().to_be_bytes());
        if kind == DATA {
            frame.resize(HEADER + length, 7);
        }
        frame
    }

    /// Reads `bytes` as yamux would, at most `step` at a time: what came, and
    /// the error it ended with, if any.
    fn through(ledger: &Ledger, bytes: Vec<u8>, step: usize) -> (Vec<u8>, Option<io::ErrorKind>) {
        let mut frames = Frames::new(Cursor::new(bytes), ledger.clone());
        let (mut all, mut buf) = (Vec::new(), vec![0; step]);
        loop {
            match block_on(frames.read(&mut buf)) {
                Ok(0) => return (all, None),
                Ok(n) => all.extend(buf.iter().take(n)),
                Err(e) => return (all, Some(e.kind())),
            }
        }
    }

    const REFUSED: Option<io::ErrorKind> = Some(io::ErrorKind::InvalidData);

    #[test]
    fn frames_pass_unchanged_however_they_are_read() {
        let bytes = [
            frame(WINDOW_UPDATE, SYN, 1, 9),
            frame(DATA, 0, 1, 5),
            frame(DATA, SYN, 3, STREAM_WINDOW),
            frame(DATA, 0, 3, 0),
            // A ping's number is no length, nor is a data frame's reset.
            frame(2, SYN, 0, 0xffff_ffff),
            frame(DATA, RST, 1, 4),
            frame(3, 0, 0, 0),
        ]
        .concat();
        for step in [1, 5, 12, 13, 4096] {
            let ledger = Ledger::new(2);
            assert_eq!(through(&ledger, bytes.clone(), step), (bytes.clone(), None));
        }
    }

    #[test]
    fn a_frame_longer_than_the_window_ends_it_before_yamux_makes_room() {
        let bytes = frame(DATA, SYN, 1, STREAM_WINDOW + 1);
        assert_eq!(through(&Ledger::new(4), bytes, 64), (Vec::new(), REFUSED));
    }

    #[test]
    fn a_stream_may_have_4096_unread_frames_and_reading_makes_room() {
        assert_eq!(MAX_UNREAD_FRAMES, 4096);
        let ledger = Ledger::new(2);
        let full = [
            frame(WINDOW_UPDATE, SYN, 1, 0),
            frame(DATA, 0, 1, 2).repeat(MAX_UNREAD_FRAMES),
            // Another stream's are its own, and an empty frame is none.
            frame(DATA, SYN, 3, 1),
            frame(DATA, 0, 1, 0),
        ]
        .concat();
        assert_eq!(through(&ledger, full, 4096).1, None);
        let one_more = || through(&ledger, frame(DATA, 0, 1, 2), 64).1;
        assert_eq!(one_more(), REFUSED);
        // Half of a frame is still that frame.
        ledger.read(1, 1);
        assert_eq!(one_more(), REFUSED);
        ledger.read(1, 1);
        assert_eq!(one_more(), None);
        assert_eq!(one_more(), REFUSED);
        ledger.read(1, 5);
        assert_eq!(one_more(), None);
        assert_eq!(one_more(), None);
        assert_eq!(one_more(), REFUSED);
    }

    #[test]
    fn data_for_a_dropped_stream_never_reaches_yamux() {
        let ledger = Ledger::new(1);
        ledger.opened(2);
        ledger.dropped(2);
        let ping = frame(2, SYN, 0, 1);
        let end = frame(DATA, 4, 2, 0);
        let bytes = [
            frame(DATA, 0, 2, 3000),
            ping.clone(),
            frame(DATA, 0, 2, 1).repeat(MAX_UNREAD_FRAMES + 1),
            end.clone(),
        ]
        .concat();
        assert_eq!(through(&ledger, bytes, 64), ([ping, end].concat(), None));
        assert!(ledger.streams().unread.is_empty());
    }

    #[test]
    fn a_stream_past_the_limit_ends_it_until_one_is_dropped() {
        for kind in [DATA, WINDOW_UPDATE] {
            let ledger = Ledger::new(2);
            ledger.opened(2);
            let open = |stream| through(&ledger, frame(kind, SYN, stream, 1), 64).1;
            assert_eq!(open(1), None);
            assert_eq!(open(3), REFUSED);
            ledger.dropped(1);
            assert_eq!(open(3), None);
            assert_eq!(ledger.streams().unread.len(), 2);
        }
    }

    /// yamux keeps neither a stream that comes with its reset nor the data.
    #[test]
    fn a_frame_with_a_reset_opens_nothing_and_counts_for_nothing() {
        for kind in [DATA, WINDOW_UPDATE] {
            let ledger = Ledger::new(1);
            let bytes = frame(kind, SYN | RST, 1, 4);
            assert_eq!(through(&ledger, bytes.clone(), 64), (bytes, None));
            assert!(ledger.streams().unread.is_empty());
        }
        let ledger = Ledger::new(1);
        ledger.opened(2);
        assert_eq!(through(&ledger, frame(DATA, RST, 2, 4), 64).1, None);
        let unread = ledger.streams().unread.get(&2).map(VecDeque::len);
        assert_eq!(unread, Some(0));
    }

    /// yamux would keep both the old stream's frames and the new one's.
    #[test]
    fn a_streams_number_used_again_ends_it() {
        for kind in [DATA, WINDOW_UPDATE] {
            let ledger = Ledger::new(2);
            let open = |stream| through(&ledger, frame(kind, SYN, stream, 1), 64).1;
            assert_eq!(open(1), None);
            assert_eq!(open(1), REFUSED, "in use");
            ledger.dropped(1);
            assert_eq!(open(1), REFUSED, "dropped");
            // Not in the order of their numbers: yamux opens a stream on the
            // wire with its first frame, whichever stream that is.
            assert_eq!(open(7), None);
            assert_eq!(open(5), None);
        }
    }

    #[test]
    fn the_numbers_of_16_dropped_streams_for_each_allowed_are_kept() {
        let ledger = Ledger::new(4);
        for stream in 1..=1000 {
            ledger.opened(stream);
            ledger.dropped(stream);
        }
        let open = |stream| through(&ledger, frame(DATA, SYN, stream, 0), 64).1;
        assert_eq!(ledger.streams().dropped.len(), 64);
        assert_eq!(open(937), REFUSED);
        assert_eq!(open(936), None);
    }

    #[test]
    fn an_end_within_a_frame_is_an_error() {
        let end = Some(io::ErrorKind::UnexpectedEof);
        let cut = |mut bytes: Vec<u8>, by| {
            bytes.truncate(bytes.len() - by);
            bytes
        };
        let ledger = Ledger::new(1);
        assert_eq!(through(&ledger, cut(frame(2, 0, 0, 1), 1), 64).1, end);
        assert_eq!(through(&ledger, cut(frame(DATA, 0, 9, 8), 1), 64).1, end);
    }
}
