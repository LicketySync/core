// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The devices that proved a key to a folder here, and which are connected.
//! Kept in memory alone, at most [`MAX_DEVICES`].

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use libp2p_identity::PeerId;
use libp2p_swarm::ConnectionId;
use licketysync_api::folders::FolderRef;
use licketysync_api::peers::Connection;
use licketysync_keys::{DeviceId, Tier};

use crate::syncing::{SeenDevice, SharedFolder, UpdateNeeded};

/// The most devices kept. More than there are connections
/// ([`Limits`](licketysync_net::limits::Limits)), so one of them is always
/// gone and can make room.
pub(super) const MAX_DEVICES: usize = 256;

/// The devices, by device ID.
#[derive(Debug, Default)]
pub(super) struct Devices {
    /// How many were ever kept.
    count: u64,
    known: BTreeMap<DeviceId, Device>,
    /// The number of the last issue.
    issues: u64,
    /// The devices whose version cannot talk to this one.
    old: BTreeMap<Who, Old>,
}

/// How long an update stays needed without being found needed again, and how
/// long one that was dismissed stays away at least. Counted on
/// [`Clock::total`](crate::clock::Clock::total), which nobody sets.
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Whose version it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Who {
    /// One of [`Devices::known`].
    Known(DeviceId),
    /// Any other, found through this folder. Whoever knows the folder's ID can
    /// be one, and as many as they like, so they are not told apart.
    Nearby(FolderRef),
}

#[derive(Debug)]
struct Old {
    number: u64,
    /// The last of them.
    peer: PeerId,
    folder: FolderRef,
    count: u64,
    /// When it was found needed last, on the clock that nobody sets and, to
    /// show, on the wall's.
    found: Duration,
    last_seen: u64,
    /// The device opened a folder since. Kept for a day all the same: one that
    /// opens a folder and then asks for an update, over and over, is not to
    /// undo a dismissal.
    is_settled: bool,
    /// When the person had read it.
    dismissed: Option<Dismissed>,
}

#[derive(Clone, Copy, Debug)]
struct Dismissed {
    at: Duration,
    /// Whether it holds for a day, not for as long as the update is needed.
    is_for_a_day: bool,
}

impl Old {
    fn is_shown(&self) -> bool {
        !self.is_settled && self.dismissed.is_none()
    }

    fn is_over(&self, now: Duration) -> bool {
        now >= self.ends()
    }

    fn ends(&self) -> Duration {
        let read = self.dismissed.map(|dismissed| dismissed.at);
        read.unwrap_or(self.found)
            .max(self.found)
            .saturating_add(DAY)
    }
}

#[derive(Debug)]
struct Device {
    number: u64,
    peer: PeerId,
    name: Option<String>,
    /// When its last connection ended.
    last_seen: u64,
    /// The folders it proved a key to, with the tier it reported last.
    folders: BTreeMap<FolderRef, Tier>,
    /// Its connections on which a folder is open.
    links: BTreeMap<ConnectionId, Link>,
}

#[derive(Debug)]
struct Link {
    via: Connection,
    open: BTreeSet<FolderRef>,
}

impl Devices {
    /// `device`, which is `peer` to libp2p, opened `folder` on `connection`.
    /// Gives the folders that an update was needed for until then.
    pub(super) fn opened(
        &mut self,
        device: DeviceId,
        peer: PeerId,
        connection: (ConnectionId, Connection),
        folder: (FolderRef, Tier),
    ) -> Vec<FolderRef> {
        let mut over = Vec::new();
        if !self.known.contains_key(&device) {
            over.extend(self.make_room());
            self.count += 1;
        }
        let number = self.count;
        let device = self.known.entry(device).or_insert_with(|| Device {
            number,
            peer,
            name: None,
            last_seen: 0,
            folders: BTreeMap::new(),
            links: BTreeMap::new(),
        });
        device.folders.insert(folder.0, folder.1);
        let link = device.links.entry(connection.0).or_insert_with(|| Link {
            via: connection.1,
            open: BTreeSet::new(),
        });
        link.open.insert(folder.0);
        for old in self.old.values_mut().filter(|old| old.peer == peer) {
            if old.is_shown() {
                over.push(old.folder);
            }
            old.is_settled = true;
            if let Some(dismissed) = &mut old.dismissed {
                dismissed.is_for_a_day = true;
            }
        }
        over
    }

    /// The versions of this device and `peer` cannot talk to each other, which
    /// was found through `folder`, if through one, at `now` and `wall`. Gives the
    /// folder to tell the person of, if they are to be told; one that is neither known
    /// nor found through a folder is nobody they would know.
    pub(super) fn update_needed(
        &mut self,
        peer: &PeerId,
        folder: Option<FolderRef>,
        now: Duration,
        wall: u64,
    ) -> Option<FolderRef> {
        let known = self.known.iter().find(|(_, d)| d.peer == *peer);
        let found = known.map(|(id, device)| {
            let folder = folder.or_else(|| device.folders.keys().next().copied());
            (Who::Known(*id), folder)
        });
        let (who, folder) = match (found, folder) {
            (Some((who, Some(folder))), _) => (who, folder),
            (_, Some(folder)) => (Who::Nearby(folder), folder),
            (_, None) => return None,
        };
        if self.old.get(&who).is_some_and(|old| old.is_over(now)) {
            self.old.remove(&who);
        }
        let issues = &mut self.issues;
        let old = self.old.entry(who).or_insert_with(|| {
            *issues += 1;
            Old {
                number: *issues,
                peer: *peer,
                folder,
                count: 0,
                found: now,
                last_seen: wall,
                is_settled: true,
                dismissed: None,
            }
        });
        let was_shown = old.is_shown();
        (old.peer, old.found, old.last_seen) = (*peer, now, wall);
        old.count = old.count.saturating_add(1);
        old.is_settled = false;
        old.dismissed = old
            .dismissed
            .filter(|d| !d.is_for_a_day || now.saturating_sub(d.at) < DAY);
        (!was_shown && old.is_shown()).then_some(old.folder)
    }

    /// The number of a new issue that is not about a device.
    pub(super) const fn issue_number(&mut self) -> u64 {
        self.issues += 1;
        self.issues
    }

    /// When the next of the updates needed is over.
    pub(super) fn next_over(&self) -> Option<Duration> {
        self.old.values().map(Old::ends).min()
    }

    /// Forgets the updates that are over at `now`. Gives the folders of those
    /// that were shown.
    pub(super) fn forget_over(&mut self, now: Duration) -> Vec<FolderRef> {
        let mut shown = Vec::new();
        self.old.retain(|_, old| {
            if old.is_over(now) && old.is_shown() {
                shown.push(old.folder);
            }
            !old.is_over(now)
        });
        shown
    }

    /// The updates needed as at `now`, but for those dismissed.
    pub(super) fn updates_needed(&self, now: Duration) -> Vec<UpdateNeeded> {
        let old = self.old.iter();
        let shown = old.filter(|(_, old)| old.is_shown() && !old.is_over(now));
        shown
            .map(|(who, old)| UpdateNeeded {
                number: old.number,
                device: match who {
                    Who::Known(id) => {
                        let device = self.known.get(id);
                        Some((id.to_string(), device.and_then(|d| d.name.clone())))
                    }
                    Who::Nearby(_) => None,
                },
                folder: old.folder,
                count: old.count,
                last_seen: old.last_seen,
            })
            .collect()
    }

    /// Hides the one of this number at `now`; `false` if none is shown.
    pub(super) fn dismiss_update(&mut self, number: u64, now: Duration) -> bool {
        let mut old = self.old.iter_mut();
        let Some((who, old)) = old.find(|(_, old)| old.number == number && old.is_shown()) else {
            return false;
        };
        old.dismissed = Some(Dismissed {
            at: now,
            is_for_a_day: matches!(who, Who::Nearby(_)),
        });
        true
    }

    /// Forgets the device that has been gone the longest if there is no room
    /// for another. Gives the folder of the update it needed, if that was shown.
    fn make_room(&mut self) -> Option<FolderRef> {
        if self.known.len() < MAX_DEVICES {
            return None;
        }
        let gone = self.known.iter().filter(|(_, d)| d.links.is_empty());
        let oldest = gone.min_by_key(|(_, d)| (d.last_seen, d.number));
        let oldest = oldest.map(|(id, _)| *id)?;
        self.known.remove(&oldest);
        let old = self.old.remove(&Who::Known(oldest));
        old.filter(Old::is_shown).map(|old| old.folder)
    }

    /// `device` calls itself `name`. Gives the folders it is known in, if
    /// that is new: a device can say its name as often as it likes.
    pub(super) fn named(&mut self, device: &DeviceId, name: String) -> Vec<FolderRef> {
        let Some(device) = self.known.get_mut(device) else {
            return Vec::new();
        };
        if device.name.as_ref() == Some(&name) {
            return Vec::new();
        }
        device.name = Some(name);
        device.folders.keys().copied().collect()
    }

    /// `connection` ended at `now`. Gives the folders that were open on it.
    pub(super) fn closed(&mut self, connection: ConnectionId, now: u64) -> Vec<FolderRef> {
        for device in self.known.values_mut() {
            if let Some(link) = device.links.remove(&connection) {
                device.last_seen = now;
                return link.open.into_iter().collect();
            }
        }
        Vec::new()
    }

    /// Forgets every folder but these at `now`, and the devices that have none
    /// left. Gives the folders forgotten.
    pub(super) fn keep(&mut self, folders: &BTreeSet<FolderRef>, now: u64) -> BTreeSet<FolderRef> {
        let mut forgotten = BTreeSet::new();
        self.known.retain(|_, device| {
            let gone = device.folders.keys().filter(|f| !folders.contains(f));
            forgotten.extend(gone.copied());
            device.folders.retain(|folder, _| folders.contains(folder));
            let was_connected = !device.links.is_empty();
            for link in device.links.values_mut() {
                link.open.retain(|folder| folders.contains(folder));
            }
            device.links.retain(|_, link| !link.open.is_empty());
            if was_connected && device.links.is_empty() {
                device.last_seen = now;
            }
            !device.folders.is_empty()
        });
        let devices = &self.known;
        self.old.retain(|who, old| {
            let stays = folders.contains(&old.folder);
            let Who::Known(id) = who else {
                return stays;
            };
            // Another folder it is known by does as well.
            let other = devices.get(id).and_then(|d| d.folders.keys().next());
            if let (false, Some(other)) = (stays, other) {
                old.folder = *other;
            }
            other.is_some()
        });
        forgotten
    }

    /// Every device, as at `now`.
    pub(super) fn seen(&self, now: u64) -> Vec<SeenDevice> {
        let devices = self.known.iter();
        devices
            .map(|(id, device)| SeenDevice {
                number: device.number,
                device: id.to_string(),
                name: device.name.clone(),
                last_seen: if device.links.is_empty() {
                    device.last_seen
                } else {
                    now
                },
                folders: device
                    .folders
                    .iter()
                    .map(|(folder, tier)| SharedFolder {
                        folder: *folder,
                        tier: *tier,
                        via: device.via(*folder),
                    })
                    .collect(),
            })
            .collect()
    }
}

impl Device {
    /// How it is connected for `folder`: over the same network, if it is.
    fn via(&self, folder: FolderRef) -> Option<Connection> {
        let links = self.links.values();
        let open = links.filter(|link| link.open.contains(&folder));
        open.map(|link| link.via)
            .min_by_key(|via| *via != Connection::Lan)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

    use super::*;

    fn connection(n: usize, via: Connection) -> (ConnectionId, Connection) {
        (ConnectionId::new_unchecked(n), via)
    }

    fn folder(n: u64) -> FolderRef {
        FolderRef::new(n).unwrap()
    }

    fn device(n: usize) -> DeviceId {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&(n as u64).to_le_bytes());
        DeviceId(id)
    }

    fn peer(n: usize) -> PeerId {
        let mut seed = [0; 32];
        seed[..8].copy_from_slice(&(n as u64).to_le_bytes());
        let key = libp2p_identity::Keypair::ed25519_from_bytes(seed).unwrap();
        key.public().to_peer_id()
    }

    #[test]
    fn a_device_is_connected_while_one_of_its_connections_has_the_folder_open() {
        let mut devices = Devices::default();
        let (one, two) = (
            connection(1, Connection::Direct),
            connection(2, Connection::Lan),
        );
        devices.opened(device(1), peer(1), one, (folder(1), Tier::Write));
        devices.opened(device(1), peer(1), one, (folder(2), Tier::Read));
        devices.opened(device(1), peer(1), two, (folder(1), Tier::Write));
        assert_eq!(devices.named(&device(1), "tower".to_owned()).len(), 2);
        assert_eq!(devices.named(&device(1), "tower".to_owned()), []);
        assert_eq!(devices.named(&device(2), "other".to_owned()), []);
        let seen = devices.seen(5);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].name.as_deref(), Some("tower"));
        assert_eq!(seen[0].last_seen, 5);
        let via = |devices: &Devices| -> Vec<_> {
            let seen = devices.seen(9);
            seen[0].folders.iter().map(|f| (f.tier, f.via)).collect()
        };
        let (lan, direct) = (Some(Connection::Lan), Some(Connection::Direct));
        assert_eq!(via(&devices), [(Tier::Write, lan), (Tier::Read, direct)]);

        assert_eq!(devices.closed(one.0, 6), [folder(1), folder(2)]);
        assert_eq!(devices.closed(one.0, 7), []);
        assert_eq!(via(&devices), [(Tier::Write, lan), (Tier::Read, None)]);
        assert_eq!(devices.seen(9)[0].last_seen, 9);

        assert_eq!(devices.closed(two.0, 8), [folder(1)]);
        assert_eq!(via(&devices), [(Tier::Write, None), (Tier::Read, None)]);
        assert_eq!(devices.seen(9)[0].last_seen, 8);
    }

    #[test]
    fn an_unlinked_folder_is_forgotten_with_the_devices_known_by_it_alone() {
        let mut devices = Devices::default();
        let one = connection(1, Connection::Lan);
        devices.opened(device(1), peer(1), one, (folder(1), Tier::Write));
        devices.opened(device(1), peer(1), one, (folder(2), Tier::Write));
        let two = connection(2, Connection::Lan);
        devices.opened(device(2), peer(2), two, (folder(1), Tier::Write));
        let three = connection(3, Connection::Lan);
        devices.opened(device(3), peer(3), three, (folder(1), Tier::Write));
        devices.opened(device(3), peer(3), three, (folder(3), Tier::Write));
        devices.closed(three.0, 5);
        devices.opened(
            device(3),
            peer(3),
            connection(4, Connection::Lan),
            (folder(1), Tier::Write),
        );
        assert_eq!(
            devices.keep(&[folder(2), folder(3)].into(), 7),
            [folder(1)].into()
        );
        assert_eq!(devices.keep(&[folder(2), folder(3)].into(), 8), [].into());
        // Connected by the folder that went alone.
        assert_eq!(devices.seen(9)[1].last_seen, 7);
        assert_eq!(devices.keep(&[folder(2)].into(), 8), [folder(3)].into());
        let seen = devices.seen(1);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].folders.len(), 1);
        assert_eq!(seen[0].folders[0].folder, folder(2));
        assert_eq!(devices.closed(one.0, 2), [folder(2)]);
    }

    #[test]
    fn the_device_gone_the_longest_makes_room() {
        let mut devices = Devices::default();
        for n in 0..MAX_DEVICES {
            let link = connection(n, Connection::Lan);
            devices.opened(device(n), peer(n), link, (folder(1), Tier::Write));
        }
        // The first two are gone, the second for longer.
        devices.closed(ConnectionId::new_unchecked(1), 10);
        devices.closed(ConnectionId::new_unchecked(0), 20);
        let link = connection(MAX_DEVICES, Connection::Lan);
        devices.opened(
            device(MAX_DEVICES),
            peer(MAX_DEVICES),
            link,
            (folder(1), Tier::Write),
        );
        let seen = devices.seen(30);
        assert_eq!(seen.len(), MAX_DEVICES);
        let has = |n| seen.iter().any(|d| d.device == device(n).to_string());
        assert!(has(0) && !has(1) && has(2) && has(MAX_DEVICES));
        // Its number is its own.
        let mut numbers: Vec<_> = seen.iter().map(|d| d.number).collect();
        numbers.sort_unstable();
        numbers.dedup();
        assert_eq!(numbers.len(), MAX_DEVICES);
    }

    /// Of each update needed: its number, the device's name if it is known,
    /// the folder and the count.
    fn needed(devices: &Devices, now: Duration) -> Vec<(u64, Option<String>, FolderRef, u64)> {
        let needed = devices.updates_needed(now).into_iter();
        let needed = needed.map(|n| {
            let name = n.device.map(|(_, name)| name.unwrap_or_default());
            (n.number, name, n.folder, n.count)
        });
        needed.collect()
    }

    fn at(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    /// [`Devices::update_needed`] for the device `n`; whether it is to be told.
    fn needs(devices: &mut Devices, n: usize, through: Option<u64>, now: Duration) -> bool {
        let told = devices.update_needed(&peer(n), through.map(folder), now, 9);
        told.is_some()
    }

    #[test]
    fn a_known_device_needs_one_update_however_many_folders_it_shares() {
        let mut devices = Devices::default();
        let one = connection(1, Connection::Lan);
        assert_eq!(
            devices.opened(device(1), peer(1), one, (folder(2), Tier::Write)),
            []
        );
        devices.opened(device(1), peer(1), one, (folder(3), Tier::Write));
        devices.named(&device(1), "tower".to_owned());
        // Also with no folder of its own to blame.
        assert!(needs(&mut devices, 1, None, at(5)));
        assert!(!needs(&mut devices, 1, Some(3), at(6)));
        let tower = Some("tower".to_owned());
        assert_eq!(needed(&devices, at(6)), [(1, tower.clone(), folder(2), 2)]);
        assert_eq!(devices.updates_needed(at(6))[0].last_seen, 9);
        // The folder it stands for goes, then the last one.
        devices.keep(&[folder(3)].into(), 7);
        assert_eq!(needed(&devices, at(7)), [(1, tower, folder(3), 2)]);
        devices.keep(&[folder(4)].into(), 7);
        assert_eq!(needed(&devices, at(7)), []);
    }

    #[test]
    fn devices_nearby_need_one_update_for_each_folder() {
        let mut devices = Devices::default();
        assert_eq!(
            devices.update_needed(&peer(1), None, at(5), 9),
            None,
            "nobody to name"
        );
        assert!(needs(&mut devices, 1, Some(1), at(5)));
        for stranger in 2..50 {
            assert!(!needs(&mut devices, stranger, Some(1), at(5)));
        }
        assert!(needs(&mut devices, 50, Some(2), at(5)));
        let both = [(1, None, folder(1), 49), (2, None, folder(2), 1)];
        assert_eq!(needed(&devices, at(5)), both);
        devices.keep(&[folder(2)].into(), 5);
        assert_eq!(needed(&devices, at(5)), both[1..]);
    }

    #[test]
    fn an_update_is_needed_until_the_device_opens_a_folder_or_a_day_is_over() {
        let mut devices = Devices::default();
        needs(&mut devices, 1, Some(1), at(5));
        needs(&mut devices, 2, Some(2), at(6));
        let one = connection(1, Connection::Lan);
        assert_eq!(
            devices.opened(device(1), peer(1), one, (folder(1), Tier::Write)),
            [folder(1)]
        );
        assert_eq!(
            devices.opened(device(1), peer(1), one, (folder(2), Tier::Write)),
            []
        );
        assert_eq!(needed(&devices, DAY + at(5)), [(2, None, folder(2), 1)]);
        assert_eq!(needed(&devices, DAY + at(6)), []);
        // It is a new one then.
        assert!(needs(&mut devices, 2, Some(2), DAY + at(6)));
        assert_eq!(needed(&devices, DAY + at(6)), [(3, None, folder(2), 1)]);
    }

    #[test]
    fn a_device_that_opens_a_folder_and_asks_for_an_update_does_not_undo_its_dismissal() {
        let mut devices = Devices::default();
        let one = connection(1, Connection::Lan);
        let open = |devices: &mut Devices| {
            devices.opened(device(1), peer(1), one, (folder(1), Tier::Sealed))
        };
        open(&mut devices);
        let asks = |devices: &mut Devices, now| needs(devices, 1, Some(1), now);
        assert!(asks(&mut devices, at(5)));
        // The same issue all along, whatever it does.
        assert_eq!(open(&mut devices), [folder(1)]);
        assert_eq!(needed(&devices, at(6)), []);
        assert!(asks(&mut devices, at(7)));
        assert_eq!(devices.updates_needed(at(7))[0].number, 1);

        assert!(devices.dismiss_update(1, at(10)));
        for now in [at(11), DAY / 2, DAY + at(9)] {
            assert_eq!(open(&mut devices), []);
            assert!(!asks(&mut devices, now), "at {now:?}");
            assert_eq!(needed(&devices, now), []);
        }
        // A day after the dismissal it is told again.
        assert!(asks(&mut devices, DAY + at(10)));
        assert_eq!(needed(&devices, DAY + at(10)).len(), 1);
    }

    #[test]
    fn a_dismissal_holds_for_a_day_after_the_update_would_have_been_over() {
        let mut devices = Devices::default();
        needs(&mut devices, 1, Some(1), at(0));
        assert!(devices.dismiss_update(1, DAY / 2));
        assert_eq!(devices.forget_over(DAY), []);
        assert!(!needs(&mut devices, 1, Some(1), DAY + at(1)));
        assert!(needs(&mut devices, 1, Some(1), DAY + DAY / 2));
    }

    #[test]
    fn an_update_goes_with_the_device_though_the_folder_it_was_found_through_stays() {
        let mut devices = Devices::default();
        let one = connection(1, Connection::Lan);
        devices.opened(device(1), peer(1), one, (folder(1), Tier::Write));
        needs(&mut devices, 1, Some(2), at(5));
        assert_eq!(needed(&devices, at(5)).len(), 1);
        devices.keep(&[folder(2)].into(), 6);
        assert_eq!(devices.old.len(), 0);
    }

    #[test]
    fn an_update_that_is_over_is_told_once() {
        let mut devices = Devices::default();
        assert_eq!(devices.next_over(), None);
        needs(&mut devices, 1, Some(1), at(5));
        needs(&mut devices, 2, Some(2), at(6));
        assert!(devices.dismiss_update(2, at(6)));
        assert_eq!(devices.next_over(), Some(DAY + at(5)));
        assert_eq!(devices.forget_over(DAY + at(4)), []);
        assert_eq!(devices.forget_over(DAY + at(5)), [folder(1)]);
        assert_eq!(devices.next_over(), Some(DAY + at(6)));
        // Nobody sees that a dismissed one is over.
        assert_eq!(devices.forget_over(DAY + at(6)), []);
        assert_eq!(devices.next_over(), None);
    }

    #[test]
    fn a_dismissed_update_stays_away_for_a_known_device_and_a_day_for_the_others() {
        let mut devices = Devices::default();
        let one = connection(1, Connection::Lan);
        devices.opened(device(1), peer(1), one, (folder(1), Tier::Write));
        needs(&mut devices, 1, Some(1), at(5));
        needs(&mut devices, 2, Some(1), at(5));
        assert!(devices.dismiss_update(1, at(5)) && devices.dismiss_update(2, at(5)));
        assert!(!devices.dismiss_update(1, at(5)) && !devices.dismiss_update(3, at(5)));
        assert_eq!(needed(&devices, at(5)), []);
        for (now, again) in [(at(6), false), (DAY + at(4), false), (DAY + at(5), true)] {
            assert!(!needs(&mut devices, 1, Some(1), now));
            assert_eq!(needs(&mut devices, 2, Some(1), now), again);
        }
        assert_eq!(needed(&devices, DAY + at(5)), [(2, None, folder(1), 4)]);
        // It is told again if the device was updated and is too old once more.
        devices.opened(device(1), peer(1), one, (folder(1), Tier::Write));
        assert!(needs(&mut devices, 1, Some(1), DAY + at(6)));
    }

    #[test]
    fn a_device_that_made_room_takes_its_update_along() {
        let mut devices = Devices::default();
        for n in 0..MAX_DEVICES {
            let link = connection(n, Connection::Lan);
            devices.opened(device(n), peer(n), link, (folder(1), Tier::Write));
        }
        devices.closed(ConnectionId::new_unchecked(0), 10);
        needs(&mut devices, 0, Some(1), at(11));
        let link = connection(MAX_DEVICES, Connection::Lan);
        let new = MAX_DEVICES;
        let told = devices.opened(device(new), peer(new), link, (folder(1), Tier::Write));
        assert_eq!(told, [folder(1)]);
        assert_eq!(needed(&devices, at(11)), []);
    }
}
