// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The devices that proved a key to a folder here, and which are connected.
//! Kept in memory alone, at most [`MAX_DEVICES`].

use std::collections::{BTreeMap, BTreeSet};

use libp2p_swarm::ConnectionId;
use licketysync_api::folders::FolderRef;
use licketysync_api::peers::Connection;
use licketysync_keys::{DeviceId, Tier};

use crate::syncing::{SeenDevice, SharedFolder};

/// The most devices kept. More than there are connections
/// ([`Limits`](licketysync_net::limits::Limits)), so one of them is always
/// gone and can make room.
pub(super) const MAX_DEVICES: usize = 256;

/// The devices, by device ID.
#[derive(Debug, Default)]
pub(super) struct Devices {
    /// How many were ever kept.
    count: u64,
    devices: BTreeMap<DeviceId, Device>,
}

#[derive(Debug)]
struct Device {
    number: u64,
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
    /// `device` opened `folder` on `connection`.
    pub(super) fn opened(
        &mut self,
        device: DeviceId,
        connection: (ConnectionId, Connection),
        folder: (FolderRef, Tier),
    ) {
        if !self.devices.contains_key(&device) {
            self.make_room();
            self.count += 1;
        }
        let number = self.count;
        let device = self.devices.entry(device).or_insert_with(|| Device {
            number,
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
    }

    /// Forgets the device that has been gone the longest if there is no room
    /// for another.
    fn make_room(&mut self) {
        if self.devices.len() < MAX_DEVICES {
            return;
        }
        let gone = self.devices.iter().filter(|(_, d)| d.links.is_empty());
        let oldest = gone.min_by_key(|(_, d)| (d.last_seen, d.number));
        if let Some(oldest) = oldest.map(|(id, _)| *id) {
            self.devices.remove(&oldest);
        }
    }

    /// `device` calls itself `name`. Gives the folders it is known in, if
    /// that is new: a device can say its name as often as it likes.
    pub(super) fn named(&mut self, device: &DeviceId, name: String) -> Vec<FolderRef> {
        let Some(device) = self.devices.get_mut(device) else {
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
        for device in self.devices.values_mut() {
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
        self.devices.retain(|_, device| {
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
        forgotten
    }

    /// Every device, as at `now`.
    pub(super) fn seen(&self, now: u64) -> Vec<SeenDevice> {
        let devices = self.devices.iter();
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
        id[..8].copy_from_slice(&n.to_le_bytes());
        DeviceId(id)
    }

    #[test]
    fn a_device_is_connected_while_one_of_its_connections_has_the_folder_open() {
        let mut devices = Devices::default();
        let (one, two) = (
            connection(1, Connection::Direct),
            connection(2, Connection::Lan),
        );
        devices.opened(device(1), one, (folder(1), Tier::Write));
        devices.opened(device(1), one, (folder(2), Tier::Read));
        devices.opened(device(1), two, (folder(1), Tier::Write));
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
        devices.opened(device(1), one, (folder(1), Tier::Write));
        devices.opened(device(1), one, (folder(2), Tier::Write));
        let two = connection(2, Connection::Lan);
        devices.opened(device(2), two, (folder(1), Tier::Write));
        let three = connection(3, Connection::Lan);
        devices.opened(device(3), three, (folder(1), Tier::Write));
        devices.opened(device(3), three, (folder(3), Tier::Write));
        devices.closed(three.0, 5);
        devices.opened(
            device(3),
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
            devices.opened(device(n), link, (folder(1), Tier::Write));
        }
        // The first two are gone, the second for longer.
        devices.closed(ConnectionId::new_unchecked(1), 10);
        devices.closed(ConnectionId::new_unchecked(0), 20);
        let link = connection(MAX_DEVICES, Connection::Lan);
        devices.opened(device(MAX_DEVICES), link, (folder(1), Tier::Write));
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
}
