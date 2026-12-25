// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The UDP socket beneath quinn (TM-22 (a) and (h)).
//!
//! quinn copies each read into one buffer and frees it only when nothing of
//! it is kept, and a read is up to 64 KiB: one large datagram, or many that
//! the system joined (GRO). So a peer's one-byte frame could keep 64 KiB. This
//! socket still reads many datagrams at once, but hands quinn each as a read
//! of its own, and drops those above the size quinn tells peers to keep to
//! (RFC 9000, 18.2), so that a small frame no longer keeps a read of 64 KiB.
//!
//! It also puts the interface of an IPv6 link-local source into the address
//! itself, since quinn's Retry token holds no interface ([`with_scope`]).

use core::fmt;
use core::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io::{self, IoSliceMut};
use std::sync::{Arc, Mutex, PoisonError};

use quinn::udp::{BATCH_SIZE, RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

/// A socket that hands out one datagram a buffer.
#[derive(Debug)]
pub(super) struct Socket {
    inner: Arc<dyn AsyncUdpSocket>,
    /// Locked by quinn's one receiving task alone.
    batch: Mutex<Batch>,
}

impl Socket {
    /// `inner`, for an endpoint that takes datagrams of at most `largest`
    /// bytes.
    pub(super) fn new(inner: Arc<dyn AsyncUdpSocket>, largest: usize) -> Self {
        // One byte more than the largest read wanted, so that a datagram cut
        // short to fit is still seen to be too large.
        let read_size = largest * inner.max_receive_segments() + 1;
        Self {
            inner,
            batch: Mutex::new(Batch {
                bytes: vec![0; read_size * BATCH_SIZE].into(),
                read_size,
                reads: [RecvMeta::default(); BATCH_SIZE],
                count: 0,
                read: 0,
                offset: 0,
            }),
        }
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(&Transmit {
            destination: with_scope(transmit.destination),
            ..transmit.clone()
        })
    }

    /// Fills each of `bufs` with one datagram. A dropped one leaves its buffer
    /// empty, which quinn passes over but counts as work, so that a flood of
    /// them does not hold up the rest.
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut batch = self.batch.lock().unwrap_or_else(PoisonError::into_inner);
        if batch.read == batch.count {
            ready!(batch.fill(&*self.inner, cx))?;
        }
        let mut handed = 0;
        for (buf, meta) in bufs.iter_mut().zip(meta) {
            let Some((read, datagram)) = batch.next() else {
                break;
            };
            let kept = without_scope(read.addr).zip(buf.get_mut(..datagram.len()));
            let len = kept.as_ref().map_or(0, |_| datagram.len());
            *meta = RecvMeta {
                len,
                stride: len,
                ..read
            };
            if let Some((addr, to)) = kept {
                meta.addr = addr;
                to.copy_from_slice(datagram);
            }
            handed += 1;
        }
        Poll::Ready(Ok(handed))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    // `max_receive_segments` stays 1, from which quinn sizes its buffers: each
    // holds the largest datagram it takes, and a larger one does not fit.

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// The reads of one system call, handed out datagram by datagram.
struct Batch {
    /// `BATCH_SIZE` buffers of `read_size` bytes.
    bytes: Box<[u8]>,
    read_size: usize,
    /// What each buffer holds.
    reads: [RecvMeta; BATCH_SIZE],
    /// The buffers filled.
    count: usize,
    /// The buffer handed out next, and from which byte.
    read: usize,
    offset: usize,
}

impl fmt::Debug for Batch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Batch")
            .field("count", &self.count)
            .field("read", &self.read)
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}

impl Batch {
    /// Reads what the socket has.
    fn fill(&mut self, socket: &dyn AsyncUdpSocket, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut buffers = self.bytes.chunks_mut(self.read_size);
        let mut bufs: [IoSliceMut<'_>; BATCH_SIZE] =
            core::array::from_fn(|_| IoSliceMut::new(buffers.next().unwrap_or_default()));
        self.count = ready!(socket.poll_recv(cx, &mut bufs, &mut self.reads))?;
        self.read = 0;
        self.offset = 0;
        Poll::Ready(Ok(()))
    }

    /// The next datagram, which may be empty, and the read it came in.
    fn next(&mut self) -> Option<(RecvMeta, &[u8])> {
        let read = *self.reads.get(..self.count)?.get(self.read)?;
        let bytes = self.bytes.chunks(self.read_size).nth(self.read)?;
        // No read is longer than its buffer; were one said to be, the rest is
        // passed over.
        let left = bytes.get(self.offset..read.len.min(self.read_size))?;
        let len = left.len().min(read.stride);
        self.offset += len;
        // A size of 0 would never end.
        if self.offset >= read.len || len == 0 {
            self.read += 1;
            self.offset = 0;
        }
        Some((read, left.get(..len)?))
    }
}

/// Where a link-local address keeps its interface: in bytes 4 to 7, which are
/// zero in every such address (RFC 4291, 2.5.6).
///
/// quinn's Retry token holds an address and a port, and quinn compares them
/// with the source it sees, interface and all; and one link-local address may
/// be another device's on another link. In the address, the interface is part
/// of both, so a token counts on its own link alone.
///
/// `None` for a link-local source that is not as the RFC has it, whose bytes
/// would be taken for an interface.
fn without_scope(address: SocketAddr) -> Option<SocketAddr> {
    let SocketAddr::V6(v6) = address else {
        return Some(address);
    };
    if !v6.ip().is_unicast_link_local() {
        return Some(address);
    }
    let [0xfe80, 0, 0, 0, a, b, c, d] = v6.ip().segments() else {
        return None;
    };
    let [high, low] = halves(v6.scope_id());
    let ip = Ipv6Addr::new(0xfe80, 0, high, low, a, b, c, d);
    Some(SocketAddrV6::new(ip, v6.port(), v6.flowinfo(), 0).into())
}

/// The address [`without_scope`] was given. It serves every destination, so a
/// dial to a link-local address with bytes 4 to 7 set leaves by the interface
/// they name.
pub(super) fn with_scope(address: SocketAddr) -> SocketAddr {
    let SocketAddr::V6(v6) = address else {
        return address;
    };
    let [0xfe80, 0, high, low, a, b, c, d] = v6.ip().segments() else {
        return address;
    };
    if (high, low) == (0, 0) {
        return address;
    }
    let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, a, b, c, d);
    let scope = (u32::from(high) << 16) | u32::from(low);
    SocketAddrV6::new(ip, v6.port(), v6.flowinfo(), scope).into()
}

fn halves(scope: u32) -> [u16; 2] {
    let [a, b, c, d] = scope.to_be_bytes();
    [u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])]
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
mod tests {
    use core::net::IpAddr;
    use std::collections::VecDeque;

    use quinn::udp::EcnCodepoint;

    use super::*;

    const LARGEST: usize = 1_472;

    /// A read: the bytes, and the size of each datagram in it.
    type Read = (Vec<u8>, usize);

    /// A transmission: where it went, from which address, its mark, its bytes
    /// and its segment size.
    type Sent = (
        SocketAddr,
        Option<IpAddr>,
        Option<EcnCodepoint>,
        Vec<u8>,
        Option<usize>,
    );

    /// What one receive gave: each buffer's description and bytes.
    type Received = Poll<io::Result<Vec<(RecvMeta, Vec<u8>)>>>;

    /// A socket that gives scripted batches, then nothing, and keeps where it
    /// was told to send.
    #[derive(Debug, Default)]
    struct Script {
        batches: Mutex<VecDeque<io::Result<Vec<Read>>>>,
        source: Mutex<Option<SocketAddr>>,
        sent: Mutex<Vec<Sent>>,
        segments: usize,
    }

    #[derive(Debug)]
    struct Writable;

    impl UdpPoller for Writable {
        fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn source() -> SocketAddr {
        "192.0.2.1:9".parse().unwrap()
    }

    impl AsyncUdpSocket for Script {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(Writable)
        }

        fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
            self.sent.lock().unwrap().push((
                transmit.destination,
                transmit.src_ip,
                transmit.ecn,
                transmit.contents.to_vec(),
                transmit.segment_size,
            ));
            Ok(())
        }

        fn poll_recv(
            &self,
            _: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let Some(batch) = self.batches.lock().unwrap().pop_front() else {
                return Poll::Pending;
            };
            let mut batch = batch?;
            // The system fills as many buffers as it is given (one on Windows)
            // and keeps the rest.
            let rest = batch.split_off(batch.len().min(bufs.len()));
            if !rest.is_empty() {
                self.batches.lock().unwrap().push_front(Ok(rest));
            }
            for (i, (bytes, stride)) in batch.iter().enumerate() {
                // As the system does, what does not fit is cut off.
                let len = bytes.len().min(bufs[i].len());
                bufs[i][..len].copy_from_slice(&bytes[..len]);
                meta[i] = RecvMeta {
                    addr: self.source.lock().unwrap().unwrap_or_else(source),
                    len,
                    stride: (*stride).min(len),
                    ecn: Some(EcnCodepoint::Ce),
                    dst_ip: Some([192, 0, 2, 2].into()),
                };
            }
            Poll::Ready(Ok(batch.len()))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(source())
        }

        fn max_transmit_segments(&self) -> usize {
            7
        }

        fn max_receive_segments(&self) -> usize {
            self.segments
        }

        fn may_fragment(&self) -> bool {
            false
        }
    }

    fn socket(segments: usize, batches: Vec<io::Result<Vec<Read>>>) -> (Arc<Script>, Socket) {
        let script = Arc::new(Script {
            batches: Mutex::new(batches.into()),
            segments,
            ..Script::default()
        });
        let inner: Arc<dyn AsyncUdpSocket> = Arc::clone(&script) as _;
        (script, Socket::new(inner, LARGEST))
    }

    /// One receive into `buffers` buffers of the size quinn makes them.
    fn receive(socket: &Socket, buffers: usize) -> Received {
        let mut bytes = vec![0; LARGEST * socket.max_receive_segments() * buffers];
        let mut bufs: Vec<_> = bytes.chunks_mut(LARGEST).map(IoSliceMut::new).collect();
        let mut meta = vec![RecvMeta::default(); buffers];
        let mut cx = Context::from_waker(core::task::Waker::noop());
        let handed = ready!(socket.poll_recv(&mut cx, &mut bufs, &mut meta))?;
        let handed = bufs.iter().zip(meta).take(handed);
        Poll::Ready(Ok(handed
            .map(|(buf, meta)| {
                assert_eq!(meta.stride, meta.len, "one datagram a buffer");
                (meta, buf[..meta.len].to_vec())
            })
            .collect()))
    }

    /// Every datagram there is, over receives of 8 buffers.
    fn datagrams(socket: &Socket) -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        while let Poll::Ready(received) = receive(socket, 8) {
            all.extend(received.unwrap().into_iter().map(|(_, d)| d));
        }
        all
    }

    /// Reads of several datagrams come out one a buffer, in order, with their
    /// read's source, mark and destination, over as many receives as it takes;
    /// the next batch is read only then.
    #[test]
    fn joined_datagrams_are_handed_out_one_a_buffer() {
        let joined = [[1; 1_000], [2; 1_000]].concat();
        let (_, socket) = socket(
            64,
            vec![
                Ok(vec![
                    ([joined, vec![3; 10]].concat(), 1_000),
                    (vec![4; 5], 5),
                ]),
                Ok(vec![(vec![5; LARGEST], LARGEST)]),
            ],
        );
        let Poll::Ready(Ok(first)) = receive(&socket, 2) else {
            unreachable!("nothing received")
        };
        for (meta, _) in &first {
            assert_eq!(meta.addr, source());
            assert_eq!(meta.ecn, Some(EcnCodepoint::Ce));
            assert_eq!(meta.dst_ip, Some([192, 0, 2, 2].into()));
        }
        let first: Vec<_> = first.into_iter().map(|(_, d)| d).collect();
        assert_eq!(first, [vec![1; 1_000], vec![2; 1_000]]);
        assert_eq!(
            datagrams(&socket),
            [vec![3; 10], vec![4; 5], vec![5; LARGEST]]
        );
        // Nothing is handed out again, however often quinn asks.
        assert!(receive(&socket, 8).is_pending());
        assert!(receive(&socket, 8).is_pending());
    }

    /// A datagram above the size quinn takes is dropped, whether it was read
    /// whole or cut short, alone or joined, and so is an empty one; each still
    /// counts as one received, and what follows it is handed out.
    #[test]
    fn a_datagram_too_large_or_empty_is_dropped_and_counted() {
        let large = LARGEST + 1;
        for segments in [1, 64] {
            let (_, socket) = socket(
                segments,
                vec![Ok(vec![
                    (vec![1; 65_507], 65_507),
                    (vec![2; large], large),
                    (Vec::new(), 0),
                    (vec![3; LARGEST], LARGEST),
                ])],
            );
            let expected = [vec![], vec![], vec![], vec![3; LARGEST]];
            assert_eq!(datagrams(&socket), expected, "{segments}");
        }
        let (_, socket) = socket(64, vec![Ok(vec![(vec![1; 2 * large + 9], large)])]);
        let expected = [vec![], vec![], vec![1; 9]];
        assert_eq!(datagrams(&socket), expected);
    }

    /// A read said to hold datagrams of no size ends all the same.
    #[test]
    fn a_read_of_no_datagram_size_is_passed_over() {
        let batch = vec![(vec![1; 9], 0), (vec![2; 9], 9)];
        let (_, socket) = socket(64, vec![Ok(batch)]);
        assert_eq!(datagrams(&socket), [vec![], vec![2; 9]]);
    }

    /// An error is passed on and the next receive reads again.
    #[test]
    fn an_error_is_passed_on() {
        let reset = io::ErrorKind::ConnectionReset;
        let (_, socket) = socket(1, vec![Err(reset.into()), Ok(vec![(vec![1], 1)])]);
        assert!(matches!(receive(&socket, 8), Poll::Ready(Err(e)) if e.kind() == reset));
        assert_eq!(datagrams(&socket), [vec![1]]);
    }

    /// What quinn asks of a socket besides is the inner one's answer.
    #[test]
    fn the_rest_is_the_inner_sockets() {
        let (_, socket) = socket(64, Vec::new());
        assert_eq!(socket.local_addr().unwrap(), source());
        assert_eq!(socket.max_transmit_segments(), 7);
        assert_eq!(socket.max_receive_segments(), 1);
        assert!(!socket.may_fragment());
    }

    fn v6(ip: &str, scope: u32) -> SocketAddr {
        SocketAddrV6::new(ip.parse().unwrap(), 9, 0, scope).into()
    }

    /// The interface of a link-local source goes into its address and comes
    /// back when sending; every other address is left as it is.
    #[test]
    fn a_link_local_source_carries_its_interface_in_its_address() {
        for (seen, scope, given) in [
            ("fe80::1:2:3:4", 5, "fe80::5:1:2:3:4"),
            ("fe80::1:2:3:4", 0x1_0002, "fe80:0:1:2:1:2:3:4"),
            ("fe80::1:2:3:4", u32::MAX, "fe80:0:ffff:ffff:1:2:3:4"),
            ("fe80::1", 0, "fe80::1"),
            ("2001:db8::1", 0, "2001:db8::1"),
            ("::1", 0, "::1"),
        ] {
            let seen = v6(seen, scope);
            assert_eq!(without_scope(seen), Some(v6(given, 0)));
            assert_eq!(with_scope(v6(given, 0)), seen);
        }
        assert_eq!(without_scope(source()), Some(source()));
        assert_eq!(with_scope(source()), source());
        assert_eq!(with_scope(v6("fe80::1", 5)), v6("fe80::1", 5));
    }

    /// quinn is given the address with the interface, and answers go to the
    /// address and the interface they came from, otherwise unchanged. A
    /// link-local source with something else in those bytes is dropped.
    #[test]
    fn a_link_local_source_is_answered_on_its_interface() {
        let (script, socket) = socket(1, vec![Ok(vec![(vec![1], 1)])]);
        *script.source.lock().unwrap() = Some(v6("fe80::1", 5));
        let Poll::Ready(Ok(received)) = receive(&socket, 1) else {
            unreachable!("nothing received")
        };
        let from = received[0].0.addr;
        assert_eq!(from, v6("fe80::5:0:0:0:1", 0));
        socket
            .try_send(&Transmit {
                destination: from,
                ecn: Some(EcnCodepoint::Ce),
                contents: &[1, 2, 3],
                segment_size: Some(2),
                src_ip: Some(v6("fe80::2", 0).ip()),
            })
            .unwrap();
        let sent = script.sent.lock().unwrap().clone();
        let expected = (
            v6("fe80::1", 5),
            Some(v6("fe80::2", 0).ip()),
            Some(EcnCodepoint::Ce),
            vec![1, 2, 3],
            Some(2),
        );
        assert_eq!(sent, [expected]);

        for odd in ["fe80::7:0:0:0:1", "fe81::1"] {
            *script.source.lock().unwrap() = Some(v6(odd, 5));
            let read = Ok(vec![(vec![1], 1)]);
            script.batches.lock().unwrap().push_back(read);
            assert_eq!(datagrams(&socket), [Vec::<u8>::new()], "{odd}");
        }
    }
}
