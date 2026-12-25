// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Peers, and files not in sync (section 7.4).

use crate::folders::{FolderRef, Tier};
use crate::issues::IssueId;

words! {
    /// How a device is connected.
    pub enum Connection {
        /// Over the same network.
        Lan = "lan",
        /// Directly over the internet.
        Direct = "direct",
        /// Through a public relay.
        Relayed = "relayed",
        /// Through Tor.
        Tor = "tor",
    }

    /// Why a file is not in sync.
    pub enum Reason {
        /// Not scanned yet, or waiting for a second scan to agree.
        NotScanned = "not-scanned",
        /// No connected device has its contents.
        NoPeerHasIt = "no-peer-has-it",
        /// Behind other files.
        Queued = "queued",
        /// On its way.
        Slow = "slow",
        /// Held; `by` says by what.
        Held = "held",
        /// The other device is paused, full or too old.
        PeerCannotTake = "peer-cannot-take",
        /// This device cannot write it; `issue` says why.
        CannotWrite = "cannot-write",
        /// This device cannot read the records at this path.
        CannotRead = "cannot-read",
    }

    /// What holds a file.
    pub enum HeldBy {
        /// The change brake.
        Brake = "brake",
        /// Selective sync.
        SelectiveSync = "selective-sync",
        /// An ignore rule.
        IgnoreRule = "ignore-rule",
        /// The schedule.
        Schedule = "schedule",
        /// A pause.
        Pause = "pause",
    }
}

answers! {
    /// A device seen in a folder.
    pub struct Peer {
        /// Its device ID.
        pub device: String,
        /// Its name, as it calls itself.
        pub name: Option<String>,
        /// Whether it is connected.
        pub connected: bool,
        /// How it is connected.
        pub via: Option<Connection>,
        /// When it was last seen.
        pub last_seen: Option<u64>,
        /// The folders it shares with this device.
        pub folders: Vec<FolderRef>,
    }

    /// A device in one folder.
    pub struct FolderPeer {
        /// Its device ID.
        pub device: String,
        /// Its name, as it calls itself.
        pub name: Option<String>,
        /// Whether it is connected.
        pub connected: bool,
        /// How it is connected.
        pub via: Option<Connection>,
        /// When it was last seen.
        pub last_seen: Option<u64>,
        /// What its key allows, as it reports it.
        pub tier: Option<Tier>,
        /// Bytes of the folder it has.
        pub bytes_held: Option<u64>,
        /// Bytes of the folder it still needs.
        pub bytes_needed: Option<u64>,
        /// Bytes a second from it.
        pub rate_down: u64,
        /// Bytes a second to it.
        pub rate_up: u64,
        /// Whether it paused the folder.
        pub paused: bool,
        /// Bytes free on its disk.
        pub free_disk: Option<u64>,
        /// The protocol version it speaks.
        pub protocol: Option<String>,
    }

    /// A device a waiting file waits for.
    pub struct PeerName {
        /// Its device ID.
        pub device: String,
        /// Its name, as it calls itself.
        pub name: Option<String>,
    }

    /// Where one path stands.
    pub struct PathStatus {
        /// The path in the folder; missing where this device cannot read it.
        pub path: Option<String>,
        /// Why it is not in sync; missing when it is.
        pub reason: Option<Reason>,
        /// What holds it.
        pub by: Option<HeldBy>,
        /// The devices concerned.
        pub peers: Vec<PeerName>,
        /// Its place in the queue, from 1.
        pub place: Option<u64>,
        /// Bytes a second.
        pub rate: Option<u64>,
        /// When it is tried next.
        pub retry_at: Option<u64>,
        /// The issue behind it.
        pub issue: Option<IssueId>,
    }

    /// The files not in sync, in pages or the first few. A sealed folder has no paths to give:
    /// `items` is empty and `totals` counts them.
    pub struct WaitingFiles {
        /// The files.
        pub items: Vec<PathStatus>,
        /// What to pass as `after` for the next page; missing on the last and
        /// with `top`.
        pub next: Option<u64>,
        /// How many files there are in all, listed here or not.
        pub count: u64,
        /// A sealed folder's files by reason.
        pub totals: Option<Vec<WaitingTotal>>,
    }

    /// How much waits for one reason.
    pub struct WaitingTotal {
        /// The reason.
        pub reason: Reason,
        /// How many files.
        pub files: u64,
        /// How many bytes.
        pub bytes: u64,
    }
}

requests! {
    /// Asks where one path stands.
    pub struct AskPath {
        /// The path in the folder.
        pub path: String,
    }
}
