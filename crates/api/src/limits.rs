// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The limits of section 9.

use std::time::Duration;

const fn hours(n: u64) -> Duration {
    Duration::from_secs(n * 60 * 60)
}

/// The largest number JSON carries exactly everywhere: 2^53 − 1.
pub const MAX_NUMBER: u64 = (1 << 53) - 1;

/// How long a sign-in code works.
pub const SIGN_IN_CODE_LIFE: Duration = Duration::from_secs(60);
/// Sign-in codes alive at once.
pub const MAX_SIGN_IN_CODES: usize = 4;

/// Browser sessions alive at once.
pub const MAX_SESSIONS: usize = 4;
/// How long a session lasts unused, counting only time awake.
pub const SESSION_IDLE: Duration = hours(1);
/// How long a session lasts in all.
pub const SESSION_LIFE: Duration = hours(7 * 24);

/// How long `licketysync open` waits for the service.
pub const OPEN_WAIT: Duration = Duration::from_secs(15);

/// How long `licketysync stop` and `licketysync restart` wait for the service
/// to end, or to be back.
pub const RESTART_WAIT: Duration = Duration::from_secs(30);

/// How long `licketysync stop` looks for a service that left its token before
/// it takes it for gone: it may be starting again, which a keyring can hold up
/// for ten seconds.
pub const GONE_WAIT: Duration = Duration::from_secs(12);

/// How long `licketysync open` does so before it starts one. By then a
/// service that starts again holds the lock, so no other gets in its way.
pub const REOPEN_WAIT: Duration = Duration::from_secs(1);

/// How often the service looks whether an update has come.
pub const UPDATE_LOOK: Duration = Duration::from_secs(15);

/// How long the new program must have been still before the service starts it
/// by itself.
pub const UPDATE_STILL: Duration = Duration::from_secs(30);

/// How often the service looks for itself, asked by nobody: whether the keyring
/// that has the key to its folder keys is open by now, and which devices with
/// full control are there.
pub const OWN_LOOK: Duration = Duration::from_secs(12);

/// How often the page tries again for a proof.
pub const PROOF_TRIES: u32 = 10;
/// The time between two tries.
pub const PROOF_RETRY: Duration = Duration::from_secs(1);

/// Connections to each listener.
pub const MAX_CONNECTIONS: usize = 64;
/// How long a connection may be idle.
pub const CONNECTION_IDLE: Duration = Duration::from_secs(60);

/// The size of a request's headers, in bytes.
pub const MAX_HEADERS: usize = 16 * 1024;
/// The size of a request's body, in bytes.
pub const MAX_BODY: usize = 256 * 1024;
/// How long a request's headers may take to arrive.
pub const HEADERS_TIME: Duration = Duration::from_secs(10);
/// How long a request's body may take to arrive.
pub const BODY_TIME: Duration = Duration::from_secs(30);
/// How long a client may leave an answer or an event stream without taking any
/// of what waits; then its connection closes.
pub const UNREAD_TIME: Duration = Duration::from_secs(30);

/// Requests at work on each listener, event streams aside.
pub const MAX_REQUESTS: usize = 32;
/// Requests at work that carry a passphrase.
pub const MAX_PASSPHRASE_REQUESTS: usize = 1;

/// Event streams of one browser session.
pub const MAX_SESSION_STREAMS: usize = 1;
/// Event streams on the private listener.
pub const MAX_PRIVATE_STREAMS: usize = 16;
/// Events a second for each thing that changed.
pub const EVENTS_PER_SECOND: u32 = 4;
/// The time between two `alive` events.
pub const ALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// The page takes a stream for broken after this many intervals of silence.
pub const ALIVE_MISSED: u32 = 3;

/// Entries in one page of a list.
pub const PAGE_ENTRIES: usize = 500;
/// Waiting files a client asks for first, and rows the page shows at once.
pub const FIRST_ENTRIES: usize = 20;
/// Entries read from one directory.
pub const DIRECTORY_ENTRIES: usize = 10_000;

/// The most days replaced and deleted files can be kept: ten years.
pub const MAX_ARCHIVE_DAYS: u32 = 3650;

/// How long the write key's prompt waits.
pub const PROMPT_TIME: Duration = Duration::from_secs(60);
/// How long after a refusal the next prompt must wait.
pub const PROMPT_PAUSE: Duration = Duration::from_secs(10);

/// How long the GUI shows a key.
pub const KEY_ON_SHOW: Duration = Duration::from_secs(2 * 60);
/// How long the GUI shows a key as words.
pub const WORDS_ON_SHOW: Duration = Duration::from_secs(10 * 60);
