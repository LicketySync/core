// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The LAN beacon's bytes (`keys.md` section 2.2) and its form in a DNS TXT
//! record (`protocol.md` 3.7, "mDNS carrier"): one encoding each way, and a
//! decoder that refuses every other.

use core::fmt;
use std::collections::BTreeSet;

use licketysync_keys::discovery::{LAN_MINUTE_WINDOW, lan_id, peer_tag};
use licketysync_keys::{FolderId, RandomFill};

/// The three ASCII bytes and the version every beacon starts with.
const PREFIX: [u8; 4] = *b"lsb\x01";
/// The bytes before the IDs.
const HEADER_LEN: usize = 41;
/// The bytes of a salt, a peer tag and an ID.
const HASH_LEN: usize = 16;
/// The numbers of IDs a beacon may carry.
const BUCKETS: [usize; 5] = [4, 8, 16, 32, 64];
/// The most folders one beacon names.
pub const MAX_BEACON_FOLDERS: usize = 64;
/// The bytes of a beacon in each string of its TXT record, but the last.
const TXT_PIECE: usize = 250;

/// The ports a device listens on for sync, at least one of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ports {
    quic: u16,
    tcp: u16,
}

impl Ports {
    /// The ports for QUIC (UDP) and TCP, `0` for a transport the device does
    /// not listen on; `None` when both are `0`.
    #[must_use]
    pub fn new(quic: u16, tcp: u16) -> Option<Self> {
        (quic != 0 || tcp != 0).then_some(Self { quic, tcp })
    }

    /// The QUIC port, or `0`.
    #[must_use]
    pub fn quic(self) -> u16 {
        self.quic
    }

    /// The TCP port, or `0`.
    #[must_use]
    pub fn tcp(self) -> u16 {
        self.tcp
    }
}

/// Why bytes are not a beacon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BeaconError {
    /// Not one of the five lengths, or not the length its count of IDs gives.
    Length,
    /// Another prefix or version.
    Prefix,
    /// Both ports are 0.
    Ports,
    /// The IDs are not strictly ascending.
    Order,
    /// The TXT strings are not `b0` to `bk`, each once, every piece but the
    /// last 250 bytes.
    Strings,
}

impl fmt::Display for BeaconError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "not a beacon's length",
            Self::Prefix => "not a beacon's prefix and version",
            Self::Ports => "no port",
            Self::Order => "IDs not strictly ascending",
            Self::Strings => "not a beacon's TXT strings",
        })
    }
}

impl std::error::Error for BeaconError {}

/// A well-formed beacon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Beacon {
    salt: [u8; HASH_LEN],
    peer_tag: [u8; HASH_LEN],
    ports: Ports,
    /// Strictly ascending, one of [`BUCKETS`] in number.
    ids: Vec<[u8; HASH_LEN]>,
}

impl Beacon {
    /// Whether `len` is a beacon's length.
    #[must_use]
    pub fn is_length(len: usize) -> bool {
        BUCKETS.iter().any(|n| HEADER_LEN + n * HASH_LEN == len)
    }

    /// The beacon that announces `folders` (1 to [`MAX_BEACON_FOLDERS`] of
    /// them) for the device `identity`, under a fresh salt, at the device's
    /// Unix `minute`, or `None` for another number of folders. `full` pads it
    /// to 64 IDs whatever the number, as every beacon of a device that
    /// announces more than 64 folders is.
    pub(crate) fn make(
        identity: &[u8; 32],
        ports: Ports,
        folders: &[FolderId],
        full: bool,
        minute: u64,
        rng: &mut RandomFill<'_>,
    ) -> Option<Self> {
        let least = if full {
            MAX_BEACON_FOLDERS
        } else {
            folders.len()
        };
        let count = BUCKETS
            .into_iter()
            .find(|n| *n >= least && *n >= folders.len())?;
        if folders.is_empty() {
            return None;
        }
        let mut salt = [0; HASH_LEN];
        rng(&mut salt);
        let peer_tag = peer_tag(&salt, identity);
        let mut ids: BTreeSet<[u8; HASH_LEN]> = folders
            .iter()
            .map(|folder| lan_id(&salt, folder, &peer_tag, minute))
            .collect();
        while ids.len() < count {
            let mut filler = [0; HASH_LEN];
            rng(&mut filler);
            ids.insert(filler);
        }
        Some(Self {
            salt,
            peer_tag,
            ports,
            ids: ids.into_iter().collect(),
        })
    }

    /// The beacon `bytes` encode.
    ///
    /// # Errors
    /// [`BeaconError`] for anything but the one encoding of a beacon.
    pub fn decode(bytes: &[u8]) -> Result<Self, BeaconError> {
        if !Self::is_length(bytes.len()) {
            return Err(BeaconError::Length);
        }
        let mut rest = bytes;
        if take::<4>(&mut rest)? != PREFIX {
            return Err(BeaconError::Prefix);
        }
        let salt = take(&mut rest)?;
        let peer_tag = take(&mut rest)?;
        let quic = u16::from_be_bytes(take(&mut rest)?);
        let tcp = u16::from_be_bytes(take(&mut rest)?);
        let [count] = take(&mut rest)?;
        if rest.len() != usize::from(count) * HASH_LEN {
            return Err(BeaconError::Length);
        }
        let ports = Ports::new(quic, tcp).ok_or(BeaconError::Ports)?;
        let mut ids: Vec<[u8; HASH_LEN]> = Vec::with_capacity(usize::from(count));
        while !rest.is_empty() {
            let id = take(&mut rest)?;
            if ids.last().is_some_and(|last| *last >= id) {
                return Err(BeaconError::Order);
            }
            ids.push(id);
        }
        Ok(Self {
            salt,
            peer_tag,
            ports,
            ids,
        })
    }

    /// The beacon's bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let count = u8::try_from(self.ids.len()).unwrap_or(u8::MAX);
        let mut out = Vec::with_capacity(HEADER_LEN + self.ids.len() * HASH_LEN);
        out.extend_from_slice(&PREFIX);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.peer_tag);
        out.extend_from_slice(&self.ports.quic.to_be_bytes());
        out.extend_from_slice(&self.ports.tcp.to_be_bytes());
        out.push(count);
        out.extend(self.ids.iter().flatten());
        out
    }

    /// The strings of the beacon's TXT record: `b0=` to at most `b4=`, each
    /// followed by the next 250 bytes of [`Beacon::encode`].
    #[must_use]
    pub fn txt_strings(&self) -> Vec<Vec<u8>> {
        self.encode()
            .chunks(TXT_PIECE)
            .zip(b'0'..)
            .map(|(piece, digit)| [&[b'b', digit, b'='], piece].concat())
            .collect()
    }

    /// The beacon the strings of a TXT record hold, in whatever order the
    /// record lists them.
    ///
    /// # Errors
    /// [`BeaconError::Strings`] unless they are exactly `b0` to `bk`, each
    /// once, every piece but the last 250 bytes; otherwise as
    /// [`Beacon::decode`].
    pub fn from_txt_strings(strings: &[&[u8]]) -> Result<Self, BeaconError> {
        let most = (HEADER_LEN + MAX_BEACON_FOLDERS * HASH_LEN).div_ceil(TXT_PIECE);
        if strings.len() > most {
            return Err(BeaconError::Strings);
        }
        let mut bytes = Vec::new();
        for (digit, position) in (b'0'..).zip(1..=strings.len()) {
            let key = [b'b', digit, b'='];
            let mut pieces = strings.iter().filter_map(|s| s.strip_prefix(&key));
            // As many keys are looked for as there are strings, so one string
            // too many, a repeated key and an unknown one each leave a key
            // without its piece.
            let piece = pieces.next().ok_or(BeaconError::Strings)?;
            if piece.len() > TXT_PIECE || (position < strings.len() && piece.len() != TXT_PIECE) {
                return Err(BeaconError::Strings);
            }
            bytes.extend_from_slice(piece);
        }
        Self::decode(&bytes)
    }

    /// The salt this beacon's hashes are made under.
    #[must_use]
    pub fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    /// The announcer's ports.
    #[must_use]
    pub fn ports(&self) -> Ports {
        self.ports
    }

    /// Whether the announcer is the device whose libp2p identity key is
    /// `identity`: one hash.
    #[must_use]
    pub fn is_from(&self, identity: &[u8; 32]) -> bool {
        #[cfg(test)]
        hashes::count();
        self.peer_tag == peer_tag(&self.salt, identity)
    }

    /// Whether the beacon names `folder`, for a listener whose Unix minute is
    /// `minute`: at most 11 hashes, each looked up among the IDs.
    #[must_use]
    pub fn names(&self, folder: &FolderId, minute: u64) -> bool {
        let window =
            minute.saturating_sub(LAN_MINUTE_WINDOW)..=minute.saturating_add(LAN_MINUTE_WINDOW);
        window.into_iter().any(|m| {
            #[cfg(test)]
            hashes::count();
            self.ids
                .binary_search(&lan_id(&self.salt, folder, &self.peer_tag, m))
                .is_ok()
        })
    }
}

/// The next `N` bytes of `rest`, which then starts after them.
fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], BeaconError> {
    let (first, after) = rest.split_first_chunk().ok_or(BeaconError::Length)?;
    *rest = after;
    Ok(*first)
}

/// The hashes a test's thread spent on the beacons it heard.
#[cfg(test)]
pub(crate) mod hashes {
    use core::cell::Cell;

    std::thread_local! {
        static COUNT: Cell<u64> = const { Cell::new(0) };
    }

    pub(crate) fn count() {
        COUNT.set(COUNT.get() + 1);
    }

    /// The hashes since the last call.
    pub(crate) fn take() -> u64 {
        COUNT.replace(0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn filled(seed: u8) -> impl FnMut(&mut [u8]) {
        let mut draws = 0u8;
        move |out: &mut [u8]| {
            out.fill(seed);
            out[0] = draws;
            draws += 1;
        }
    }

    fn folders(n: u8) -> Vec<FolderId> {
        (0..n).map(|i| FolderId([i; 32])).collect()
    }

    fn make(n: u8, full: bool) -> Option<Beacon> {
        let ports = Ports::new(1, 2).unwrap();
        Beacon::make(&[9; 32], ports, &folders(n), full, 100, &mut filled(3))
    }

    #[test]
    fn the_ids_are_padded_to_the_least_bucket_that_holds_them() {
        for (n, full, ids) in [
            (1, false, 4),
            (4, false, 4),
            (5, false, 8),
            (9, false, 16),
            (17, false, 32),
            (33, false, 64),
            (64, false, 64),
            (1, true, 64),
        ] {
            let bytes = make(n, full).unwrap().encode();
            assert_eq!(bytes.len(), 41 + 16 * ids, "{n}");
        }
        assert_eq!(make(0, false), None);
        assert_eq!(make(0, true), None);
        assert_eq!(make(65, false), None);
        assert_eq!(make(65, true), None);
    }

    #[test]
    fn a_filler_equal_to_another_id_is_drawn_again() {
        let mut draws = 0u8;
        let mut rng = |out: &mut [u8]| {
            draws += 1;
            // The salt, then each filler twice.
            out.fill(draws / 2);
        };
        let ports = Ports::new(1, 0).unwrap();
        let beacon = Beacon::make(&[9; 32], ports, &folders(1), false, 100, &mut rng).unwrap();
        assert_eq!(Beacon::decode(&beacon.encode()), Ok(beacon));
        assert_eq!(draws, 6, "a salt, three fillers and two drawn again");
    }

    #[test]
    fn six_txt_strings_are_refused_before_their_pieces_are_joined() {
        let strings: Vec<Vec<u8>> = (b'0'..=b'5')
            .map(|digit| [&[b'b', digit, b'='][..], &[0; TXT_PIECE]].concat())
            .collect();
        let six: Vec<&[u8]> = strings.iter().map(Vec::as_slice).collect();
        assert_eq!(Beacon::from_txt_strings(&six), Err(BeaconError::Strings));
        // Five are joined, and are no beacon's length.
        let five = Beacon::from_txt_strings(&six[..5]);
        assert_eq!(five, Err(BeaconError::Length));
    }

    #[test]
    fn a_device_with_no_port_has_no_beacon() {
        assert_eq!(Ports::new(0, 0), None);
        for (quic, tcp) in [(0, 7), (7, 0), (7, 8)] {
            let ports = Ports::new(quic, tcp).unwrap();
            assert_eq!((ports.quic(), ports.tcp()), (quic, tcp));
        }
    }

    #[test]
    fn a_minute_near_the_epoch_is_looked_up_without_overflow() {
        let ports = Ports::new(1, 2).unwrap();
        for (made, ours) in [(0, 3), (3, 0), (u64::MAX, u64::MAX - 5)] {
            let beacon =
                Beacon::make(&[9; 32], ports, &folders(1), false, made, &mut filled(1)).unwrap();
            assert!(beacon.names(&folders(1)[0], ours));
        }
    }

    proptest! {
        #![proptest_config(crate::testkit::proptest_config(256))]

        #[test]
        fn any_beacon_round_trips_by_both_carriers(n in 1u8..=64, full: bool, seed: u8, reverse: bool) {
            let ports = Ports::new(u16::from(seed), 5).unwrap();
            let beacon = Beacon::make(&[seed; 32], ports, &folders(n), full, 7, &mut filled(seed)).unwrap();
            prop_assert_eq!(Beacon::decode(&beacon.encode()).unwrap(), beacon.clone());
            let strings = beacon.txt_strings();
            let mut strings: Vec<&[u8]> = strings.iter().map(Vec::as_slice).collect();
            if reverse {
                strings.reverse();
            }
            prop_assert_eq!(Beacon::from_txt_strings(&strings).unwrap(), beacon.clone());
            prop_assert!(folders(n).iter().all(|f| beacon.names(f, 7)));
            prop_assert!(!beacon.names(&FolderId([0xee; 32]), 7));
        }

        #[test]
        fn bytes_decode_only_to_the_beacon_they_encode(
            bytes in prop::sample::select(BUCKETS.to_vec())
                .prop_flat_map(|n| prop::collection::vec(any::<u8>(), 41 + 16 * n)),
            fix: bool,
        ) {
            let mut bytes = bytes;
            if fix {
                bytes[..4].copy_from_slice(&PREFIX);
                bytes[40] = u8::try_from((bytes.len() - 41) / 16).unwrap();
                bytes[41..].chunks_mut(16).zip(0u8..).for_each(|(id, i)| id[0] = i);
            }
            match Beacon::decode(&bytes) {
                Ok(beacon) => prop_assert_eq!(beacon.encode(), bytes),
                Err(e) => prop_assert!(!fix || e == BeaconError::Ports, "{e}"),
            }
        }
    }
}
