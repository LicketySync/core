// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A thread for each folder's disk, which may take its time.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use licketysync_engine::disk::{Delay, Disk, DiskEvent, Outcome, Request, Ticket, Trouble};
use licketysync_fs::disk::{FolderDisk, system_clock};
use licketysync_fs::name::NamePolicy;
use licketysync_fs::resolver::{Marker, ResolveError, Root};
use licketysync_fs::scan::{Area, Depth, Scan};
use licketysync_keys::FolderId;
use tokio::sync::mpsc as queue;

use super::Event;
use super::timetable::{Report, Stands, Walked};
use super::watching::{Scanned, Watching};
use crate::clock::Clock;

/// A folder's files, on the thread that waits for them.
pub trait Files: Disk + Send {
    /// Does the next thing there is to do, and says what the engine is to hear
    /// of it; `None` when there is nothing to do.
    fn poll(&mut self) -> Option<DiskEvent>;

    /// Looks for changes in `area` ([`FolderDisk::scan`]).
    ///
    /// # Errors
    /// Nothing can be said of it.
    fn scan(&mut self, area: &Area) -> Result<Scan, ResolveError>;

    /// The root to watch, while the folder is open ([`FolderDisk::root`]).
    fn root(&self) -> Option<&Arc<Root>>;

    /// [`FolderDisk::has_trouble`].
    fn has_trouble(&self) -> bool;

    /// [`FolderDisk::doubts`].
    fn doubts(&self) -> Option<Vec<Area>>;
}

impl Files for FolderDisk {
    fn poll(&mut self) -> Option<DiskEvent> {
        Self::poll(self)
    }

    fn scan(&mut self, area: &Area) -> Result<Scan, ResolveError> {
        Self::scan(self, area)
    }

    fn root(&self) -> Option<&Arc<Root>> {
        Self::root(self)
    }

    fn has_trouble(&self) -> bool {
        Self::has_trouble(self)
    }

    fn doubts(&self) -> Option<Vec<Area>> {
        Self::doubts(self)
    }
}

/// A folder and its files.
pub struct Folder {
    /// The folder.
    pub id: FolderId,
    /// The directory, which one thread at a time has open.
    pub path: PathBuf,
    /// What reads and writes there.
    pub files: Box<dyn Files>,
}

impl fmt::Debug for Folder {
    /// Prints no path (TM-6).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Folder").finish_non_exhaustive()
    }
}

impl Folder {
    /// The files beneath `path`, a directory that was [marked](FolderDisk::mark)
    /// with [`Marker::new`] of these three.
    #[must_use]
    pub fn on_disk(id: FolderId, device: [u8; 16], own: [u8; 16], path: PathBuf) -> Self {
        let marker = Marker::new(id, device, own);
        let files = FolderDisk::new(marker, path.clone(), NamePolicy::native(), system_clock());
        Self {
            id,
            path,
            files: Box::new(files),
        }
    }
}

/// The most areas that wait to be scanned; one more, and the whole folder does.
/// A watcher names about half as many at a time.
pub(super) const MAX_AREAS: usize = 1_024;

/// The areas to scan, each once.
#[derive(Default)]
struct Areas {
    /// In the order asked, each with how many times the watcher named it, which
    /// is to hear so many times what was found.
    waiting: VecDeque<(Area, usize)>,
    /// The number the watcher has for the folder ([`Watching::open`]).
    watched: Option<u64>,
    /// A folder that is not watched is to be, if it can.
    rewatch: bool,
}

impl Areas {
    /// Whether none waited before.
    fn add(&mut self, area: Area, named: bool) -> bool {
        let first = self.waiting.is_empty();
        let times = usize::from(named);
        if let Some((_, before)) = self.waiting.iter_mut().find(|(a, _)| *a == area) {
            *before = before.saturating_add(times);
            return first;
        }
        if self.waiting.len() == MAX_AREAS {
            // Those named are named again by the watcher's timer.
            self.waiting.clear();
            self.waiting.push_back((Area::WHOLE, 0));
            return first;
        }
        let whole = |(area, _): &(Area, usize)| *area == Area::WHOLE;
        if area == Area::WHOLE {
            self.waiting.retain(|(_, times)| *times > 0);
        } else if !named && self.waiting.iter().any(whole) {
            return first;
        }
        self.waiting.push_back((area, times));
        first
    }

    /// The next, the smallest first: a saved file does not wait for a scan of the
    /// whole folder.
    fn next(&mut self) -> Option<(Area, usize)> {
        let size = |area: &Area| match area.depth {
            Depth::Listing => 0,
            Depth::Tree if *area != Area::WHOLE => 1,
            Depth::Tree => 2,
        };
        let areas = self.waiting.iter().enumerate();
        let (at, _) = areas.min_by_key(|(_, (area, _))| size(area))?;
        self.waiting.remove(at)
    }

    /// The watcher has this number for the folder now, and named nothing yet.
    fn watch(&mut self, number: Option<u64>) {
        self.watched = number;
        for (_, times) in &mut self.waiting {
            *times = 0;
        }
    }

    /// The folder closed: each that waits would be another try to open it.
    fn close(&mut self) {
        if !self.waiting.is_empty() {
            self.waiting.clear();
            self.waiting.push_back((Area::WHOLE, 0));
        }
    }
}

/// Where the watcher names what a folder's thread is to scan.
pub(super) struct Named {
    areas: Shared<Areas>,
    tasks: Sender<Task>,
}

/// Both sides check the number: a folder's thread may open or close it while the
/// watcher's is about to name something, and the other way round.
impl Named {
    /// To be scanned for the opening of this number.
    pub(super) fn add(&self, number: u64, area: Area) {
        self.tell(|areas| areas.watched == Some(number) && areas.add(area, true));
    }

    /// That opening is watched no more: a scan finds what became of the folder.
    pub(super) fn lost(&self, number: u64) {
        self.tell(|areas| {
            if areas.watched != Some(number) {
                return false;
            }
            areas.watch(None);
            areas.add(Area::WHOLE, false)
        });
    }

    fn tell(&self, change: impl FnOnce(&mut Areas) -> bool) {
        if with(&self.areas, change) {
            // It fails once the folder's thread has ended.
            let _ = self.tasks.send(Task::Scan);
        }
    }
}

type Shared<T> = Arc<Mutex<T>>;

/// Does something with what two threads share. No thread leaves it half done.
pub(super) fn with<T, R>(shared: &Mutex<T>, act: impl FnOnce(&mut T) -> R) -> R {
    act(&mut shared.lock().unwrap_or_else(PoisonError::into_inner))
}

enum Task {
    Request(Ticket, Request),
    /// There is something to scan again.
    Scan,
    Stop,
}

/// What a folder's thread has to do. Dropped, it stops, once it is done with
/// what it is at.
struct Tasks(Sender<Task>);

impl Drop for Tasks {
    fn drop(&mut self) {
        // It fails if the thread has ended.
        let _ = self.0.send(Task::Stop);
    }
}

/// There is no disk for the request.
#[derive(Debug)]
pub(super) struct NoDisk;

struct Running {
    path: PathBuf,
    tasks: Tasks,
    areas: Shared<Areas>,
    thread: JoinHandle<()>,
}

pub(super) struct Disks {
    tell: queue::Sender<Event>,
    clock: Arc<dyn Clock>,
    watching: Option<Watching>,
    running: BTreeMap<FolderId, Running>,
    /// The last thread of each directory that was told to stop.
    leaving: BTreeMap<PathBuf, JoinHandle<()>>,
    /// Every thread holds the one, which is closed once all have ended.
    alive: queue::Sender<()>,
    ended: queue::Receiver<()>,
}

impl Disks {
    /// Without `watching` the folders are scanned by the timetable alone.
    pub(super) fn new(
        tell: queue::Sender<Event>,
        clock: Arc<dyn Clock>,
        watching: Option<Watching>,
    ) -> Self {
        let (alive, ended) = queue::channel(1);
        Self {
            tell,
            clock,
            watching,
            running: BTreeMap::new(),
            leaving: BTreeMap::new(),
            alive,
            ended,
        }
    }

    /// Opens a folder for the engine of this number.
    pub(super) fn start(&mut self, engine: u64, folder: Folder) -> io::Result<()> {
        let Folder { id, path, files } = folder;
        let (tasks, todo) = mpsc::channel();
        let areas = Shared::<Areas>::default();
        // Shared, so that it is still there when no thread can be made.
        let before = Arc::new(Mutex::new(self.leaving.remove(&path)));
        let worker = Worker {
            todo,
            areas: areas.clone(),
            asked: BTreeSet::new(),
            tell: self.tell.clone(),
            engine,
            folder: id,
            clock: Arc::clone(&self.clock),
            watching: self.watching.clone(),
            tasks: tasks.clone(),
            root: Weak::new(),
            unasked: Arc::default(),
            unsaid: None,
            said: None,
            said_at: Duration::ZERO,
        };
        let (last, alive) = (before.clone(), self.alive.clone());
        let made = thread::Builder::new()
            .name("folder".to_owned())
            .spawn(move || {
                // The directory is locked until then. It fails if that one
                // panicked, and the lock is gone all the same.
                let _ = with(&last, Option::take).map(JoinHandle::join);
                worker.run(files);
                drop(alive);
            });
        let thread = match made {
            Ok(thread) => thread,
            Err(e) => {
                let before = with(&before, Option::take);
                self.leaving.extend(before.map(|before| (path, before)));
                return Err(e);
            }
        };
        let running = Running {
            path,
            tasks: Tasks(tasks),
            areas,
            thread,
        };
        self.running.insert(id, running);
        Ok(())
    }

    pub(super) fn ask(&self, ticket: Ticket, request: Request) -> Result<(), NoDisk> {
        let disk = self.running.get(&request.folder).ok_or(NoDisk)?;
        let task = Task::Request(ticket, request);
        disk.tasks.0.send(task).map_err(|_| NoDisk)
    }

    pub(super) fn scan(&self, folder: &FolderId, area: Area) {
        self.add(folder, |areas| areas.add(area, false));
    }

    /// Scans the whole folder, and watches it if it is not and can be.
    pub(super) fn walk(&self, folder: &FolderId) {
        self.add(folder, |areas| {
            areas.rewatch = areas.watched.is_none();
            areas.add(Area::WHOLE, false)
        });
    }

    fn add(&self, folder: &FolderId, change: impl FnOnce(&mut Areas) -> bool) {
        if let Some(disk) = self.running.get(folder)
            && with(&disk.areas, change)
        {
            // The thread goes on until it is told to stop.
            let _ = disk.tasks.0.send(Task::Scan);
        }
    }

    /// Whether nobody tells of what changes on the disks.
    pub(super) fn is_blind(&self) -> bool {
        let watching = self.watching.as_ref();
        watching.is_none_or(|watching| watching.is_blind(self.clock.total()))
    }

    /// Tells every thread to stop, once it is done with what it is at.
    pub(super) fn stop(&mut self) {
        self.leaving.retain(|_, thread| !thread.is_finished());
        let running = std::mem::take(&mut self.running).into_values();
        self.leaving
            .extend(running.map(|disk| (disk.path, disk.thread)));
    }

    /// Waits until every thread that was told to stop has ended.
    pub(super) async fn gone(self) {
        let Self {
            alive, mut ended, ..
        } = self;
        drop(alive);
        // Nothing is ever sent.
        let _ = ended.recv().await;
    }
}

/// Told to stop, or there is nobody to tell any more.
struct Stopped;

/// While a folder's thread has much to do, how often it says how the folder
/// stands.
pub(super) const SAY: Duration = Duration::from_secs(2);

/// What a folder's thread works with, but for its files.
struct Worker {
    todo: Receiver<Task>,
    areas: Shared<Areas>,
    /// The requests that have no answer yet.
    asked: BTreeSet<Ticket>,
    tell: queue::Sender<Event>,
    engine: u64,
    folder: FolderId,
    clock: Arc<dyn Clock>,
    watching: Option<Watching>,
    /// For the watcher.
    tasks: Sender<Task>,
    /// The root that the watcher was told of. Not held: its disk could not be
    /// unmounted.
    root: Weak<Root>,
    /// The watcher has another of these while it has not taken in a scan that it did
    /// not ask for.
    unasked: Arc<()>,
    /// Of the scans since the timetable last heard: the last of the whole folder,
    /// and how long all others took that the watcher did not name.
    unsaid: Option<(Option<Walked>, Duration)>,
    /// What the timetable last heard, and when, while awake.
    said: Option<Stands>,
    said_at: Duration,
}

impl Worker {
    /// Works until told to stop. Should the files panic, the folder is gone as
    /// if its disk were, and nothing the engine asks stays without an answer.
    fn run(mut self, files: Box<dyn Files>) {
        let work = AssertUnwindSafe(|| self.work(files));
        let ended = catch_unwind(work);
        self.unwatch();
        if ended.is_ok() || self.tell(Event::Broken).is_err() {
            return;
        }
        let gone = DiskEvent::Folder {
            folder: self.folder,
            trouble: Some(Trouble::Gone),
            tag: None,
        };
        let _ = self.say(gone);
        for ticket in std::mem::take(&mut self.asked) {
            let _ = self.say(no_disk(ticket));
        }
        loop {
            match self.todo.recv() {
                Ok(Task::Request(ticket, _)) => {
                    let _ = self.say(no_disk(ticket));
                }
                Ok(Task::Scan) => {}
                Ok(Task::Stop) | Err(_) => return,
            }
        }
    }

    /// Polls at least once between two scans, which may take long, so that
    /// requests are answered however many scans are asked for.
    fn work(&mut self, mut files: Box<dyn Files>) -> Stopped {
        let mut polled = false;
        loop {
            loop {
                match self.todo.try_recv() {
                    Ok(task) => {
                        if self.take(task, &mut *files).is_err() {
                            return Stopped;
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return Stopped,
                }
            }
            self.watch(&*files);
            let next = || with(&self.areas, Areas::next);
            if let Some((area, times)) = polled.then(next).flatten() {
                self.scan(&area, times, &mut *files);
                polled = false;
                if self.report(&*files, false).is_err() {
                    return Stopped;
                }
                continue;
            }
            polled = true;
            if let Some(event) = files.poll() {
                if let DiskEvent::Answer { ticket, .. } = &event {
                    self.asked.remove(ticket);
                }
                if self.say(event).is_err() {
                    return Stopped;
                }
            } else if with(&self.areas, |areas| areas.waiting.is_empty()) {
                if self.report(&*files, true).is_err() {
                    return Stopped;
                }
                let Ok(task) = self.todo.recv() else {
                    return Stopped;
                };
                if self.take(task, &mut *files).is_err() {
                    return Stopped;
                }
            }
        }
    }

    fn take(&mut self, task: Task, files: &mut dyn Files) -> Result<(), Stopped> {
        match task {
            Task::Request(ticket, request) => {
                self.asked.insert(ticket);
                files.ask(ticket, request);
            }
            Task::Scan => {}
            Task::Stop => return Err(Stopped),
        }
        Ok(())
    }

    /// Scans `area`, which the watcher named so many times.
    fn scan(&mut self, area: &Area, times: usize, files: &mut dyn Files) {
        let number = with(&self.areas, |areas| areas.watched);
        let began = self.clock.awake();
        let found = files.scan(area);
        let took = self.clock.awake().saturating_sub(began);
        let (walked, spent) = self.unsaid.take().unwrap_or_default();
        let is_whole = *area == Area::WHOLE;
        self.unsaid = Some(if is_whole {
            // A folder closed or opened just now is looked over by that.
            let failed = !matches!(found, Ok(_) | Err(ResolveError::RootChanged));
            (Some(Walked { took, failed }), spent)
        } else {
            // The watcher has those it named rest.
            let took = if times == 0 { took } else { Duration::ZERO };
            (walked, spent.saturating_add(took))
        });
        // The watcher takes a scan of the whole folder that it did not name too. One
        // at a time: it may hold all that is in the folder.
        let unasked = times == 0 && is_whole && Arc::strong_count(&self.unasked) == 1;
        let times = times.max(unasked.into());
        // The number of when the scan began: only [`Named::lost`] may have ended that
        // opening since.
        if times > 0
            && let (Some(watching), Some(number)) = (&self.watching, number)
        {
            let scanned = Scanned {
                area: area.clone(),
                times,
                found,
                unasked: unasked.then(|| Arc::clone(&self.unasked)),
            };
            watching.scanned(number, scanned);
        }
    }

    /// Has the watcher, if any, watch the root there is.
    fn watch(&mut self, files: &dyn Files) {
        let root = files.root();
        let now = root.map(Arc::downgrade).unwrap_or_default();
        let rewatch = with(&self.areas, |areas| std::mem::take(&mut areas.rewatch));
        if now.ptr_eq(&self.root) && !rewatch {
            return;
        }
        self.root = now.clone();
        // Nothing is named before the number is known.
        with(&self.areas, |areas| {
            if root.is_none() {
                areas.close();
            }
            let Some(watching) = &self.watching else {
                return;
            };
            if let Some(before) = areas.watched {
                watching.close(before);
            }
            let named = || Named {
                areas: Arc::clone(&self.areas),
                tasks: self.tasks.clone(),
            };
            let number = root.map(|_| watching.open(now, named()));
            areas.watch(number);
        });
    }

    fn unwatch(&self) {
        let number = with(&self.areas, |areas| areas.watched.take());
        if let (Some(watching), Some(number)) = (&self.watching, number) {
            watching.close(number);
        }
    }

    /// Tells the timetable how the folder stands: after a scan, and when that
    /// changed; at once if there is nothing else to do, else now and then.
    fn report(&mut self, files: &dyn Files, idle: bool) -> Result<(), Stopped> {
        let now = self.clock.awake();
        if !idle && now.saturating_sub(self.said_at) < SAY {
            return Ok(());
        }
        // What still waits to be looked at though there is nothing to do could not
        // be: any scan has it tried again.
        let again = || idle.then(|| vec![Area::listing(None)]);
        let stands = Stands {
            open: files.root().is_some(),
            trouble: files.has_trouble(),
            watched: with(&self.areas, |areas| areas.watched.is_some()),
            // Worked out anew after each request too, about 0.1 ms for a thousand files
            // in doubt.
            doubts: files.doubts().or_else(again),
        };
        if self.unsaid.is_none() && self.said.as_ref() == Some(&stands) {
            return Ok(());
        }
        let (walked, spent) = self.unsaid.take().unwrap_or_default();
        self.said = Some(stands.clone());
        self.said_at = now;
        let report = Report {
            stands,
            walked,
            spent,
        };
        self.tell(Event::Scans(self.engine, self.folder, report))
    }

    fn say(&self, event: DiskEvent) -> Result<(), Stopped> {
        self.tell(Event::Disk(self.engine, event))
    }

    fn tell(&self, event: Event) -> Result<(), Stopped> {
        self.tell.blocking_send(event).map_err(|_| Stopped)
    }
}

/// The answer to a request for which there is no disk.
pub(super) const fn no_disk(ticket: Ticket) -> DiskEvent {
    DiskEvent::Answer {
        ticket,
        outcome: Outcome::Later(Delay::Gone),
    }
}
