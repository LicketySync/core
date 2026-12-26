// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The disk as the engine sees it: a folder's files, asked for and answered
//! (TM-4, TM-35; `protocol.md` 4.7 items 1 and 6).
//!
//! The engine performs no I/O and waits for none. It **asks** through
//! [`Disk::ask`], which only queues, and the runtime carries the request out
//! on its own time (a worker thread, say) and brings the **answer** in a later
//! call of [`Peer::on_disk`](crate::runtime::Peer::on_disk). What a scan or a
//! watcher finds comes through the same handler, as a **report**. `licketysync-fs`
//! implements it on a real disk, beneath its one resolver (Unix so far);
//! `licketysync-sim` implements it in memory.
//!
//! # What the engine uses today
//!
//! All of it but [`Page::misfits`]: a change a person makes on the disk becomes
//! a record (`crate::local`), and the versions that arrive from peers are put in
//! place (`crate::place`). It lists the folder after a start, and to prove that a
//! file is gone (`crate::walks`). It knows a folder by its marker's [`Tag`] and
//! asks nothing of another (`crate::familiar`). It keeps the stamps it saw over a
//! restart (`crate::entries`), compares no [`FileId`] and always says
//! [`Displaced::Archive`]. Nothing may run it on a person's folder
//! yet: a deletion has no file moved to the archive (TM-35).
//!
//! # States of a path
//!
//! What is at a path is a [`Seen`]. **[`Seen::Absent`] means known to be
//! gone**, since the engine writes a deletion for it: a disk that cannot tell
//! says [`Seen::Unseen`], of which nothing is written (item 4).
//!
//! A [`Stamp`] names one state of one file: the implementation makes it from
//! whatever tells it that a file changed (on Linux the inode, the size and the
//! modification and change times), and the engine keeps it, compares it and
//! hands it back, and never looks inside. Two equal stamps at a path are one
//! unchanged file. A directory's stamp changes when another directory takes
//! its place, not when something changes in it. A file just saved can be saved
//! again within the grain of its times and keep them, so the disk answers for
//! one only once that has passed ([`Delay::Busy`]). A stamp stays the same over
//! restarts, reboots and remounts as far as the file system allows, so it
//! holds no device number, which does not; where it cannot, the file gets a
//! stamp it never had.
//!
//! A [`FileId`] says which file it is, whatever its name and its state: the
//! same one at a new path, with the same size and time, is the file that left
//! another path. It is a hint, never a proof.
//!
//! Every request that changes a path says what the engine expects there
//! ([`Old`]). The disk checks it as part of the change, not before it, so a
//! file a person saved in between is never replaced: the answer is
//! [`Outcome::Changed`], and the person's change is written first, a conflict
//! (4.7 item 6, "Bases").
//!
//! # What an implementation promises
//!
//! 1. **Asking never blocks and never answers.** `ask` queues, and every
//!    request gets exactly one answer, in a later handler, unless the process
//!    ends first. An answer lost with the process is not repeated: the next
//!    instance asks afresh, from ticket 1 again, and is never given an answer
//!    or a report meant for the one before.
//! 2. **Order.** The requests of one folder are carried out in the order
//!    asked. Those of two folders wait for each other in nothing: one on a
//!    drive that hangs leaves the others working.
//! 3. **Only beneath the root.** Every path goes through the one resolver, no
//!    symlink is followed, and nothing in the folder's hidden directory is
//!    reported or can be named (TM-4). What no record can hold (a symlink, a
//!    device, a mount point, a nested folder) is [`Seen::Foreign`]: never
//!    read, and never replaced ([`Refusal::Occupied`]).
//! 4. **Absent** is said only of a path that is gone: neither it nor a
//!    directory above it is foreign, could not be read or listed, is one of
//!    two names that read as one, or is an alias, a name by which this device
//!    reaches a file of another case or form (`licketysync-fs`'s
//!    `Scan::absent`). Of all those beneath or at which
//!    it cannot tell it says [`Seen::Unseen`]: a directory a person replaced
//!    by a link to another drive has not lost its files. A report says it
//!    only when a watcher saw the path go or two scans in a row agree, since
//!    one scan misses a file moved while it ran. To the engine it is a hint all
//!    the same: it deletes nothing before two listings and a look agree
//!    (item 13).
//! 5. **Read.** The bytes are those of the version the stamp names, checked
//!    after they were read: a file changed meanwhile gives
//!    [`Outcome::Changed`]. Fewer bytes than asked, up to [`MAX_READ`], come
//!    only at its end. **What the engine writes down is durable first**, bytes
//!    and name, or a power cut would take the disk back behind the record and
//!    the next start would delete, for everyone, a file they all hold, or put
//!    its old content back over the new (TM-35): the answer that brings a
//!    file's last byte, and a look's that finds a path absent, a directory or
//!    an empty file, come once that is on the disk to stay. Syncing leaves the
//!    stamp as it was. How is the disk's own choice: one flush of the whole
//!    file system may serve all the files of a first scan, where one each would
//!    take hours.
//! 6. **Place.** The new file or directory replaces the old whole, or not at
//!    all, a file an empty directory and the other way round too: its bytes
//!    are durable before its name is, and the answer [`Outcome::Done`] comes
//!    once both are, with the stamp of what was placed (not of what a person
//!    put there since). Missing directories above it are made. A file it
//!    replaced is in the archive, its bytes durable, or gone for
//!    [`Displaced::Discard`], or held out of sight until it can be. (A program
//!    that still has it open goes on writing to it there.) With no mode
//!    given, what replaces its own kind keeps the mode that was there, and
//!    anything else gets the system's default for a new one. An alias of
//!    another file (another case or Unicode form of its name) and a directory
//!    that is not empty are [`Refusal::Occupied`], never written over.
//!    On Windows, which has no permission bits, bits that give nothing to the
//!    group and to everyone else make what is new this user's alone, other bits
//!    do nothing, and a directory already there keeps its list;
//!    [`Found::mode`] is `None` there.
//! 7. **Archive and Remove** take a file away under the same check, durably
//!    before `Done`. `Remove` keeps no copy: it is for a file whose folder
//!    keeps no archive, and for a directory, which goes only when empty
//!    ([`Refusal::Occupied`] otherwise).
//! 8. **`Changed` and `Cannot` leave the path as it was**, or as a person has
//!    made it since; a file moved aside for the change is back, or, when a
//!    person's new file has taken its place, in the archive. **`Later` says
//!    nothing of the path**: a change may be made and not known to be durable.
//!    So the engine looks before it asks for that change again. While a file
//!    moved aside cannot be put back, every request for its path is answered
//!    `Later` and nothing is reported there, or it would read as a deletion.
//! 9. **A crash** at any point can leave a change half made. The next start
//!    puts that right once the engine has named the folder's tag (item 12),
//!    before it says anything of a path, and then the
//!    path holds the old state or the new one, whatever their kinds, and no
//!    file a person made is lost. The engine commits a base after `Done`, so
//!    a crash between the two leaves the new file with the old base, which
//!    the first scan reports.
//! 10. **Temporary files** ([`Action::Fill`]) are never reported as paths,
//!     are named by the record they are for, and go once placed and when
//!     dropped ([`Action::Drop`]), or with the process at the latest. One that
//!     lost any of its bytes is [`Refusal::Incomplete`], whatever its size.
//! 11. **Reports are hints.** One says what was at a path when the disk
//!     looked; the file may differ since. After each start the disk reports
//!     every path there is: what the last instance had heard and not yet
//!     written down ended with it. It keeps no list of the paths there were:
//!     after each start the engine lists the folder (item 13). A
//!     change made later is reported at least once by a look made after it,
//!     best a second after the path's last change and at most ten after its
//!     first, so that a file saved without pause costs one read in ten
//!     seconds. It is a change from what the engine was last told, by a report
//!     or by an answer, not from the last report alone:
//!     - a file reported absent, made again and seen by a look, or placed by
//!       the engine, is reported absent again once it is deleted;
//!     - an answer that finds no directory at a path (`Absent`, `Foreign`,
//!       `Unseen` or a file) speaks for all beneath it too. Each such path is
//!       reported when it is next there, though its stamp is the one it had: a
//!       directory moved away and back, or a link in its place for a moment,
//!       brings its files back unchanged;
//!     - when what hid paths goes (a link, a mount, a nested folder), every
//!       path it reported or was asked for beneath it since the start is
//!       reported, those now gone too.
//!
//!     A report **caused by an event that named this very file** says so, and is
//!     made though nothing differs from what the engine was told: some systems
//!     tell of a change that neither the size nor the times show. If the file
//!     cannot be seen then, the first report that shows it says so, unless the
//!     engine was told meanwhile that nothing is there.
//!
//!     Reports may overtake each other and the answers. A path whose
//!     look, read or change was answered [`Outcome::Cannot`] is reported again
//!     once that may have passed, though the file itself did not change: the
//!     engine asks no more until then. One whose cause no event tells of is
//!     tried again by the disk itself, from its own list of them. A refused
//!     [`Action::Fill`] names no path, and the engine asks again itself.
//! 12. **The folder itself.** Before anything else of a folder after a start,
//!     and whenever it changes, the disk says how the folder stands
//!     ([`DiskEvent::Folder`]). With its root or its marker gone, unmounted or
//!     another's ([`Trouble::Gone`]), or while something else keeps it closed
//!     ([`Trouble::closes`]), nothing in it is `Absent`: a look is
//!     answered `Later` ([`Delay::Gone`]), as is every other request, and
//!     nothing is reported. Once it is back, every path is, as after a start, and the
//!     engine lists the folder.
//!
//!     With it the disk says which [`Tag`] the folder's marker holds. A store
//!     that knows another belongs to another state of the folder: one of them
//!     came from a backup, or the directory is a copy. [`Action::Mark`] changes
//!     the tag, durably before `Done`; after any other answer, or a crash, the
//!     marker has the old tag or the new, so the engine asks for the same change
//!     again before it asks for another.
//!
//!     **Nothing in the folder is touched before such a request named the tag that
//!     is there**, as the old one or the new: the folder may be another than the
//!     store knows, and only the engine can tell. (The disk may still close its
//!     own hidden directory to other users.) Until then the disk puts nothing
//!     right (item 9), reports nothing, and answers every other request `Later`
//!     ([`Delay::Gone`]). While the process runs it remembers the two tags last
//!     named, or the new one alone once `Done`, and a folder that comes back with
//!     one of them needs no request. The disk checks the tag wherever it
//!     checks the marker, before each report, and before it answers a look or a
//!     read; once it finds one it did not
//!     give and has not told of, the folder was gone and is back with that. A
//!     tag that the request does not name stays, for it is what shows that
//!     something is wrong: the folder that was meant is gone ([`Delay::Gone`]).
//!
//!     The engine hears that a folder is gone, or has another tag, only after the
//!     answer to every change that the disk made before: one made in one folder
//!     must not count as made in the next.
//!
//! 13. **List.** With no `after`, the disk walks what the request names, each
//!     directory at its own moment, and answers with the first [`Page`]; with
//!     the last page's `through` it goes on with that walk, whatever changed
//!     since. Of every path that a page reaches it says one of three things:
//!     found; hidden ([`Page::hides`]), of which nothing is known; or neither,
//!     and then the walk did not see it. **That is no absence**: a file moved
//!     while the walk ran can be missed at both its names, so it takes a second
//!     walk, and then a look. Hidden are, with all beneath them, what is
//!     [`Seen::Foreign`] or [`Seen::Unseen`] and what cannot be told apart from
//!     them: a path whose file is moved aside (item 8). What went while it was
//!     walked is not hidden: the walk did not see it. A directory asked for that is
//!     not there hides itself, so its absence shows in a walk of the one above
//!     it. One thing that is unseen is not hidden, and only the look tells it: a
//!     path that names in another way what the page found at its own name, `D/x`
//!     for `d/x`.
//!
//!     The disk keeps one walk for a folder, until its last page or the next
//!     walk, and none over a start or a time gone ([`Trouble::Gone`]); going on
//!     with one it does not have is [`Refusal::NoWalk`]. What a page says was
//!     found, the engine was told (item 11), but for its mode; of what it hides
//!     the engine was told nothing, so what it knew of that stands. It flushes nothing and does not
//!     wait until a file saved a moment ago can no longer change unseen: of a
//!     path whose stamp is not the one the engine holds, a look or a read says
//!     more. It tells no mode.
//!
//! # What the engine promises
//!
//! It names no path that fails `check_path`; it reads at most [`MAX_READ`]
//! bytes a request and fills at most as many; and before it places a temporary
//! file it has filled every byte of it. It has one request outstanding for a
//! folder, and few for the device (`crate::local`). It writes nothing
//! down on a report alone: a file's bytes are read by version, and anything
//! else is looked at again, which the order of requests puts after every
//! change the engine asked for before. A file name and a
//! file's bytes are as untrusted as a peer's: a name is checked before it is
//! used, and a size is a hint, never an allocation.
//!
//! No `Debug` output here prints a path or a file's bytes (TM-6).

use core::fmt;

use licketysync_keys::{FolderId, RecordHash};
use licketysync_protocol::record::Kind;

mod walk;

pub use walk::{MAX_LISTED, MAX_MISFITS, Page, Walk};

/// The most bytes one [`Action::Read`] or [`Action::Fill`] carries: the
/// longest chunk.
pub const MAX_READ: u32 = 4 << 20;

const _: () = assert!(MAX_READ as usize == licketysync_protocol::limits::MAX_CHUNK_PLAINTEXT);

/// The bytes of a [`Stamp`]: room for a 128-bit file ID, a size and three
/// times.
pub const STAMP_LEN: usize = 48;

/// One state of one file or directory (module documentation). The bytes are
/// the implementation's own; unused ones are zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stamp(pub [u8; STAMP_LEN]);

/// The bytes of a [`FileId`]: a 128-bit file ID, or an inode and when it was
/// made.
pub const FILE_ID_LEN: usize = 16;

/// Which file one is, whatever its name and content (module documentation).
/// The bytes are the implementation's own and hold no device number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileId(pub [u8; FILE_ID_LEN]);

/// The bytes of a [`Tag`].
pub const TAG_LEN: usize = 16;

/// What a folder's marker holds that changes while the folder is in use, so that
/// a directory or a store of another time is told from the one last used (item
/// 12; TM-35). Random; the default, zeros, is that of a marker just made.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Tag(pub [u8; TAG_LEN]);

/// Prints no value: who knows it could make a copy pass for the folder.
impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tag").finish_non_exhaustive()
    }
}

/// Names one request until its answer; the engine never uses one twice in an
/// instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ticket(pub u64);

/// A file or directory on the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found {
    /// File or directory.
    pub kind: Kind,
    /// A file's bytes; 0 for a directory.
    pub size: u64,
    /// When it was last modified, in nanoseconds since the Unix epoch.
    pub mtime_ns: i64,
    /// Its permission bits, where the platform has them.
    pub mode: Option<u32>,
    /// Its state.
    pub stamp: Stamp,
    /// Which file it is, where the file system can tell.
    pub id: Option<FileId>,
}

/// What is at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// Nothing: what was there is gone.
    Absent,
    /// A file or a directory.
    Here(Found),
    /// Something no record can hold.
    Foreign,
    /// The disk cannot see what is there, or whether anything is: it lies
    /// beneath something foreign, say (module documentation, item 4).
    Unseen,
}

/// What the engine expects at a path it changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Old {
    /// Nothing.
    Absent,
    /// This state.
    Is(Stamp),
}

/// What [`Action::Place`] puts at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum New {
    /// A directory; over a directory it changes only the mode.
    Directory {
        /// Its permission bits; `None` when the record has none (item 6).
        mode: Option<u32>,
    },
    /// The temporary file of `temp`, which holds exactly `size` bytes.
    File {
        /// The record the temporary file is for.
        temp: RecordHash,
        /// Its bytes.
        size: u64,
        /// The modification time it gets.
        mtime_ns: i64,
        /// Its permission bits; `None` when the record has none (item 6).
        mode: Option<u32>,
    },
}

/// What becomes of a file that [`Action::Place`] replaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Displaced {
    /// It goes to the archive (TM-35).
    Archive,
    /// It goes: the person turned the archive off.
    Discard,
}

/// What a request asks for.
#[derive(Clone, PartialEq, Eq)]
pub enum Action {
    /// What is at `path` now: [`Outcome::Seen`].
    Look {
        /// The path.
        path: String,
    },
    /// At most `len` bytes of the file at `path` from `offset`, of the
    /// version `stamp`: [`Outcome::Bytes`].
    Read {
        /// The path.
        path: String,
        /// The version.
        stamp: Stamp,
        /// Where to start.
        offset: u64,
        /// How many, at most [`MAX_READ`].
        len: u32,
    },
    /// Writes `bytes` at `offset` of the temporary file of `temp`, making the
    /// file if there is none: [`Outcome::Done`] with no stamp. Offsets come in
    /// any order, and what lies between is no content until it is filled.
    Fill {
        /// The record the file is for.
        temp: RecordHash,
        /// Where to write.
        offset: u64,
        /// At most [`MAX_READ`] bytes.
        bytes: Vec<u8>,
    },
    /// Removes the temporary file of `temp`, if there is one: nothing will be
    /// placed from it. [`Outcome::Done`] with no stamp.
    Drop {
        /// The record the file is for.
        temp: RecordHash,
    },
    /// Puts `new` at `path`, which holds `old`: [`Outcome::Done`] with its
    /// stamp.
    Place {
        /// The path.
        path: String,
        /// What is expected there.
        old: Old,
        /// What goes there.
        new: New,
        /// What becomes of the old file.
        displaced: Displaced,
    },
    /// Moves the file `old` at `path` to the archive: [`Outcome::Done`] with
    /// no stamp.
    Archive {
        /// The path.
        path: String,
        /// What is expected there.
        old: Stamp,
    },
    /// Removes the file or empty directory `old` at `path`, keeping no copy:
    /// [`Outcome::Done`] with no stamp.
    Remove {
        /// The path.
        path: String,
        /// What is expected there. A directory's says nothing of what is in
        /// it, and only an empty one goes.
        old: Stamp,
    },
    /// What there is, a page at a time (item 13): [`Outcome::Listed`].
    List {
        /// The directory walked, itself not listed; `None`: the whole folder.
        dir: Option<String>,
        /// All that is beneath it. If not, only what is in it: then a page says
        /// nothing of what is further down.
        deep: bool,
        /// `None` begins a walk. Otherwise the last page's [`Page::through`]:
        /// `dir` and `deep` are then those the walk began with.
        after: Option<String>,
        /// The most paths to go on by, at most [`MAX_LISTED`].
        max: u32,
    },
    /// Gives the folder's marker the tag `new` (item 12): [`Outcome::Done`] with
    /// no stamp. The same request can be made again.
    Mark {
        /// The tag it must have, if not `new` already.
        old: Tag,
        /// The new one.
        new: Tag,
    },
}

impl Action {
    /// The action's name, for traces and logs.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Look { .. } => "look",
            Self::Read { .. } => "read",
            Self::Fill { .. } => "fill",
            Self::Drop { .. } => "drop",
            Self::Place { .. } => "place",
            Self::Archive { .. } => "archive",
            Self::Remove { .. } => "remove",
            Self::List { .. } => "list",
            Self::Mark { .. } => "mark",
        }
    }
}

impl fmt::Debug for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(self.name()).finish_non_exhaustive()
    }
}

/// One request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The folder.
    pub folder: FolderId,
    /// What to do in it.
    pub action: Action,
}

/// Why asking again helps only after something on the device changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// This device cannot store the name.
    Name,
    /// It would be an ignore file, whose rules nothing applies yet: with it the
    /// folder would close ([`Trouble::IgnoreFile`]).
    Ignored,
    /// Something is in the way: a file where a directory above the path must
    /// be, a [`Seen::Foreign`] or an alias at the path, or something in a
    /// directory that is to go.
    Occupied,
    /// The device's permissions refuse it.
    Denied,
    /// The disk is read-only.
    ReadOnly,
    /// The file system takes no file that long.
    TooLarge,
    /// The temporary file does not hold what was said of it, or there is
    /// none.
    Incomplete,
    /// The file system can put no file in place without the risk of replacing
    /// another (TM-35).
    NoSafeMove,
    /// The disk no longer has the walk that [`Action::List`] is to go on with:
    /// another has to begin.
    NoWalk,
}

/// Why the same request may succeed later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Delay {
    /// The disk is full.
    Full,
    /// Another program holds the file.
    Busy,
    /// The folder is closed for now ([`Trouble::closes`]), or another.
    Gone,
    /// Any other failure.
    Io,
}

/// The answer to a request.
#[derive(Clone, PartialEq, Eq)]
pub enum Outcome {
    /// To [`Action::Look`].
    Seen(Seen),
    /// To [`Action::Read`]: none at or past the file's end.
    Bytes(Vec<u8>),
    /// To [`Action::List`].
    Listed(Page),
    /// The change is made and durable; the stamp of what [`Action::Place`]
    /// put there.
    Done(Option<Stamp>),
    /// The path does not hold what the request named, but this; nothing was
    /// done.
    Changed(Seen),
    /// Not done, and asking again is no use until something changes.
    Cannot(Refusal),
    /// Not done now.
    Later(Delay),
}

impl fmt::Debug for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Seen(s) => f.debug_tuple("Seen").field(s).finish(),
            Self::Bytes(b) => write!(f, "Bytes([{} bytes])", b.len()),
            Self::Listed(p) => f.debug_tuple("Listed").field(p).finish(),
            Self::Done(s) => f.debug_tuple("Done").field(s).finish(),
            Self::Changed(s) => f.debug_tuple("Changed").field(s).finish(),
            Self::Cannot(r) => f.debug_tuple("Cannot").field(r).finish(),
            Self::Later(d) => f.debug_tuple("Later").field(d).finish(),
        }
    }
}

/// What is wrong with a folder as a whole: the worst, if several things are,
/// the first here being the worst.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trouble {
    /// Its root or its marker is gone, unmounted, or another folder's: nothing
    /// in it can be seen.
    Gone,
    /// Another process has it open.
    InUse,
    /// There is an ignore file in it, whose rules nothing applies yet.
    IgnoreFile,
    /// Whether there is an ignore file in it cannot be told.
    Unchecked,
    /// Its hidden directory is not the person's alone: nothing is written.
    NotPrivate,
    /// It cannot be written to.
    ReadOnly,
    /// Its file system can put no file in place without the risk of replacing
    /// another, so none is placed (TM-35).
    NoSafeMove,
}

impl Trouble {
    /// Whether the folder is closed for it: nothing in it is seen or changed, as
    /// if it were [`Trouble::Gone`].
    #[must_use]
    pub const fn closes(self) -> bool {
        matches!(
            self,
            Self::Gone | Self::InUse | Self::IgnoreFile | Self::Unchecked
        )
    }
}

/// What the disk tells the engine.
#[derive(Clone, PartialEq, Eq)]
pub enum DiskEvent {
    /// The answer to the request `ticket`.
    Answer {
        /// Which.
        ticket: Ticket,
        /// The answer.
        outcome: Outcome,
    },
    /// A scan or a watcher found this at `path`.
    Report {
        /// The folder.
        folder: FolderId,
        /// The path.
        path: String,
        /// What was there.
        seen: Seen,
        /// An event named this very file: it may have changed though its stamp
        /// did not (item 11).
        named: bool,
    },
    /// How a folder stands as a whole (item 12).
    Folder {
        /// The folder.
        folder: FolderId,
        /// What is wrong with it, if anything is.
        trouble: Option<Trouble>,
        /// The tag in its marker; `None` while that cannot be read, as whenever
        /// the folder is closed ([`Trouble::closes`]).
        tag: Option<Tag>,
    },
}

impl fmt::Debug for DiskEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Answer { ticket, outcome } => f
                .debug_struct("Answer")
                .field("ticket", ticket)
                .field("outcome", outcome)
                .finish(),
            Self::Report {
                folder,
                seen,
                named,
                ..
            } => f
                .debug_struct("Report")
                .field("folder", folder)
                .field("path", &"[path]")
                .field("seen", seen)
                .field("named", named)
                .finish(),
            Self::Folder {
                folder,
                trouble,
                tag,
            } => f
                .debug_struct("Folder")
                .field("folder", folder)
                .field("trouble", trouble)
                .field("tag", tag)
                .finish(),
        }
    }
}

/// A device's folders on its disk (module documentation).
pub trait Disk {
    /// Queues `request`; its answer comes later, naming `ticket`.
    fn ask(&mut self, ticket: Ticket, request: Request);
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOLDER: FolderId = FolderId([1; 32]);
    const STAMP: Stamp = Stamp([7; STAMP_LEN]);
    const TAG: Tag = Tag([0xa7; TAG_LEN]);

    #[test]
    fn no_debug_output_prints_a_path_or_a_files_bytes() {
        let path = || "secret/name.txt".to_owned();
        let temp = RecordHash([2; 32]);
        let bytes = b"secret".to_vec();
        let actions = [
            (Action::Look { path: path() }, "look"),
            (
                Action::Read {
                    path: path(),
                    stamp: STAMP,
                    offset: 0,
                    len: 1,
                },
                "read",
            ),
            (
                Action::Fill {
                    temp,
                    offset: 0,
                    bytes: bytes.clone(),
                },
                "fill",
            ),
            (Action::Drop { temp }, "drop"),
            (
                Action::List {
                    dir: Some(path()),
                    deep: true,
                    after: Some(path()),
                    max: 1,
                },
                "list",
            ),
            (
                Action::Mark {
                    old: Tag::default(),
                    new: TAG,
                },
                "mark",
            ),
            (
                Action::Place {
                    path: path(),
                    old: Old::Absent,
                    new: New::Directory { mode: None },
                    displaced: Displaced::Archive,
                },
                "place",
            ),
            (
                Action::Archive {
                    path: path(),
                    old: STAMP,
                },
                "archive",
            ),
            (
                Action::Remove {
                    path: path(),
                    old: STAMP,
                },
                "remove",
            ),
        ];
        for (action, name) in actions {
            let text = format!(
                "{:?}",
                Request {
                    folder: FOLDER,
                    action
                }
            );
            assert!(text.contains(name) && !text.contains("secret"), "{text}");
        }
        let report = DiskEvent::Report {
            folder: FOLDER,
            path: path(),
            seen: Seen::Foreign,
            named: false,
        };
        let text = format!("{report:?}");
        assert!(
            text.contains("Foreign") && !text.contains("secret"),
            "{text}"
        );
        let read_only = DiskEvent::Folder {
            folder: FOLDER,
            trouble: Some(Trouble::ReadOnly),
            tag: Some(TAG),
        };
        let text = format!("{read_only:?}");
        assert!(
            text.contains("ReadOnly") && text.contains("Tag { .. }"),
            "{text}"
        );
        for (outcome, want) in [
            (Outcome::Bytes(bytes), "Bytes([6 bytes])"),
            (Outcome::Seen(Seen::Absent), "Seen(Absent)"),
            (Outcome::Listed(Page::default()), "Listed(Page"),
            (Outcome::Done(None), "Done(None)"),
            (Outcome::Changed(Seen::Absent), "Changed(Absent)"),
            (Outcome::Cannot(Refusal::Denied), "Cannot(Denied)"),
            (Outcome::Later(Delay::Full), "Later(Full)"),
        ] {
            let text = format!(
                "{:?}",
                DiskEvent::Answer {
                    ticket: Ticket(3),
                    outcome
                }
            );
            assert!(text.contains(want) && text.contains("Ticket(3)"), "{text}");
        }
    }
}
