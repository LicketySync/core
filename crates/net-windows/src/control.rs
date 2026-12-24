// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The control messages that go with a datagram, as bytes: a header (its
//! length, a `usize`, and two `i32`s, its level and type), then the data, each
//! padded to a multiple of a `usize`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const WORD: usize = size_of::<usize>();
/// The header's length, itself a multiple of [`WORD`].
pub(crate) const HEADER: usize = WORD + 8;

/// One control message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    /// Its protocol level.
    pub level: i32,
    /// Its type within that level.
    pub kind: i32,
    /// Its data.
    pub data: &'a [u8],
}

/// The messages in `bytes`, up to the first that makes no sense.
pub fn messages(mut bytes: &[u8]) -> impl Iterator<Item = Message<'_>> {
    core::iter::from_fn(move || {
        let (length, rest) = bytes.split_first_chunk()?;
        let (level, rest) = rest.split_first_chunk()?;
        let (kind, _) = rest.split_first_chunk()?;
        let length = usize::from_ne_bytes(*length);
        let data = bytes.get(HEADER..length)?;
        // The last message need not be padded.
        let next = length.checked_next_multiple_of(WORD)?;
        bytes = bytes.get(next..).unwrap_or_default();
        Some(Message {
            level: i32::from_ne_bytes(*level),
            kind: i32::from_ne_bytes(*kind),
            data,
        })
    })
}

/// `message` as bytes, padded.
#[must_use]
pub fn write(message: Message<'_>) -> Vec<u8> {
    let length = HEADER.saturating_add(message.data.len());
    let mut bytes = Vec::with_capacity(length.next_multiple_of(WORD));
    bytes.extend(length.to_ne_bytes());
    bytes.extend(message.level.to_ne_bytes());
    bytes.extend(message.kind.to_ne_bytes());
    bytes.extend(message.data);
    bytes.resize(length.next_multiple_of(WORD), 0);
    bytes
}

/// The address and the interface of an `IN_PKTINFO` or an `IN6_PKTINFO`, told
/// apart by their length: of a datagram that came, the destination in its header
/// and where it arrived; of one to send, its source and where it leaves.
#[must_use]
pub fn packet_info(data: &[u8]) -> Option<(IpAddr, u32)> {
    let (address, interface) = data.split_last_chunk::<4>()?;
    let address = if let Ok(v4) = <[u8; 4]>::try_from(address) {
        Ipv4Addr::from(v4).into()
    } else {
        Ipv6Addr::from(<[u8; 16]>::try_from(address).ok()?).into()
    };
    Some((address, u32::from_ne_bytes(*interface)))
}

/// The bytes [`packet_info`] reads.
#[must_use]
pub fn packet_info_bytes(address: IpAddr, interface: u32) -> Vec<u8> {
    let interface = interface.to_ne_bytes();
    match address {
        IpAddr::V4(address) => [&address.octets()[..], &interface].concat(),
        IpAddr::V6(address) => [&address.octets()[..], &interface].concat(),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, reason = "test code")]
mod tests {
    use super::*;

    const INFO: Message<'_> = Message {
        level: 0,
        kind: 19,
        data: &[192, 168, 1, 255, 1, 2, 3, 4],
    };
    const TTL: Message<'_> = Message {
        level: 0,
        kind: 21,
        data: &[255, 0, 0, 0],
    };

    #[test]
    fn messages_are_read_back_as_written() {
        let both = [write(TTL), write(INFO)].concat();
        assert_eq!(both.len() % WORD, 0);
        assert_eq!(messages(&both).collect::<Vec<_>>(), [TTL, INFO]);
        // The last one's padding may be missing.
        let unpadded = &write(TTL)[..HEADER + 4];
        assert_eq!(messages(unpadded).collect::<Vec<_>>(), [TTL]);
        assert_eq!(messages(&[]).next(), None);
    }

    #[test]
    fn a_length_that_makes_no_sense_ends_the_messages() {
        for length in [0, HEADER - 1, HEADER + 9, usize::MAX] {
            let mut bytes = [write(INFO), write(INFO)].concat();
            let second = write(INFO).len();
            bytes[second..second + WORD].copy_from_slice(&length.to_ne_bytes());
            assert_eq!(messages(&bytes).collect::<Vec<_>>(), [INFO], "{length}");
        }
        let cut = &write(INFO)[..HEADER - 1];
        assert_eq!(messages(cut).next(), None);
    }

    #[test]
    fn packet_info_is_an_address_and_an_interface() {
        let v4 = Ipv4Addr::new(192, 168, 1, 255);
        let v6 = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
        for (address, octets) in [(v4.into(), &v4.octets()[..]), (v6.into(), &v6.octets()[..])] {
            let bytes = packet_info_bytes(address, 18);
            assert_eq!(bytes[..octets.len()], *octets);
            assert_eq!(packet_info(&bytes), Some((address, 18)));
            assert_eq!(packet_info(&bytes[1..]), None);
        }
        assert_eq!(packet_info(&[0; 3]), None);
    }
}
