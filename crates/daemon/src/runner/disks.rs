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
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use licketysync_engine::disk::{Delay, Disk, DiskEvent, Outcome, Request, Ticket, Trouble};
use licketysync_fs::disk::{FolderDisk, system_clock};
use licketysync_fs::name::NamePolicy;
use licketysync_fs::resolver::Marker;
use licketysync_fs::scan::Area;
use licketysync_keys::FolderId;
use tokio::sync::mpsc as queue;

use super::Event;

/// A folder's files, on the thread that waits for them.
pub trait Files: Disk + Send {
    /// Does the next thing there is to do, and says what the engine is to hear
    /// of it; `None` when there is nothing to do.
    fn poll(&mut self) -> Option<DiskEvent>;

    /// Looks for changes in `area`.
    fn scan(&mut self, area: &Area);
}

impl Files for FolderDisk {
    fn poll(&mut self) -> Option<DiskEvent> {
        Self::poll(self)
    }

    fn scan(&mut self, area: &Area) {
        Self::scan(self, area);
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
pub(super) const MAX_AREAS: usize = 256;

/// The areas to scan, each once, in the order asked.
#[derive(Default)]
struct Areas(VecDeque<Area>);

impl Areas {
    /// Whether it was empty before.
    fn add(&mut self, area: Area) -> bool {
        let first = self.0.is_empty();
        if self.0.contains(&Area::WHOLE) || self.0.contains(&area) {
            return first;
        }
        if area == Area::WHOLE || self.0.len() == MAX_AREAS {
            self.0.clear();
            self.0.push_back(Area::WHOLE);
        } else {
            self.0.push_back(area);
        }
        first
    }
}

type Shared<T> = Arc<Mutex<T>>;

/// Does something with what two threads share. No thread leaves it half done.
fn with<T, R>(shared: &Mutex<T>, act: impl FnOnce(&mut T) -> R) -> R {
    act(&mut shared.lock().unwrap_or_else(PoisonError::into_inner))
}

enum Task {
    Request(Ticket, Request),
    /// There is something to scan again.
    Scan,
}

/// There is no disk for the request.
#[derive(Debug)]
pub(super) struct NoDisk;

struct Running {
    path: PathBuf,
    tasks: Sender<Task>,
    areas: Shared<Areas>,
    thread: JoinHandle<()>,
}

pub(super) struct Disks {
    tell: queue::Sender<Event>,
    running: BTreeMap<FolderId, Running>,
    /// The last thread of each directory that was told to stop.
    leaving: BTreeMap<PathBuf, JoinHandle<()>>,
    /// Every thread holds the one, which is closed once all have ended.
    alive: queue::Sender<()>,
    ended: queue::Receiver<()>,
}

impl Disks {
    pub(super) fn new(tell: queue::Sender<Event>) -> Self {
        let (alive, ended) = queue::channel(1);
        Self {
            tell,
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
        };
        let (last, alive) = (before.clone(), self.alive.clone());
        let made = thread::Builder::new()
            .name("folder".to_owned())
            .spawn(move || {
                // The directory is locked until then. It fails if that one
                // panicked, and the lock is gone all the same.
                let _ = with(&last, Option::take).map(JoinHandle::join);
                worker.run(id, files);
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
            tasks,
            areas,
            thread,
        };
        self.running.insert(id, running);
        Ok(())
    }

    pub(super) fn ask(&self, ticket: Ticket, request: Request) -> Result<(), NoDisk> {
        let disk = self.running.get(&request.folder).ok_or(NoDisk)?;
        let task = Task::Request(ticket, request);
        disk.tasks.send(task).map_err(|_| NoDisk)
    }

    pub(super) fn scan(&self, folder: &FolderId, area: Area) {
        if let Some(disk) = self.running.get(folder)
            && with(&disk.areas, |areas| areas.add(area))
        {
            // The thread goes on until it is told to stop.
            let _ = disk.tasks.send(Task::Scan);
        }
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

/// What a folder's thread works with, but for its files.
struct Worker {
    todo: Receiver<Task>,
    areas: Shared<Areas>,
    /// The requests that have no answer yet.
    asked: BTreeSet<Ticket>,
    tell: queue::Sender<Event>,
    engine: u64,
}

impl Worker {
    /// Works until told to stop. Should the files panic, the folder is gone as
    /// if its disk were, and nothing the engine asks stays without an answer.
    fn run(mut self, folder: FolderId, files: Box<dyn Files>) {
        let work = AssertUnwindSafe(|| self.work(files));
        if catch_unwind(work).is_ok() || self.tell(Event::Broken).is_err() {
            return;
        }
        let gone = DiskEvent::Folder {
            folder,
            trouble: Some(Trouble::Gone),
            tag: None,
        };
        let _ = self.say(gone);
        for ticket in std::mem::take(&mut self.asked) {
            let _ = self.say(no_disk(ticket));
        }
        while let Ok(task) = self.todo.recv() {
            if let Task::Request(ticket, _) = task {
                let _ = self.say(no_disk(ticket));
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
                    Ok(task) => self.take(task, &mut *files),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return Stopped,
                }
            }
            let next = || with(&self.areas, |areas| areas.0.pop_front());
            if let Some(area) = polled.then(next).flatten() {
                files.scan(&area);
                polled = false;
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
            } else if with(&self.areas, |areas| areas.0.is_empty()) {
                let Ok(task) = self.todo.recv() else {
                    return Stopped;
                };
                self.take(task, &mut *files);
            }
        }
    }

    fn take(&mut self, task: Task, files: &mut dyn Files) {
        if let Task::Request(ticket, request) = task {
            self.asked.insert(ticket);
            files.ask(ticket, request);
        }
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
