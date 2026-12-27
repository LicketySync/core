// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Scans that nobody asked the runner for: by a watcher that says what the test
//! does, by the clock, and by the system's watcher on directories made for the
//! test.

use std::cell::Cell;
use std::io::Read as _;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;

use licketysync_fs::watch::hint::{Folder as Number, Lost, Notice, Signal, Watcher};
use licketysync_fs::watch::{Problem, TIMED_SCAN};

use super::*;
use crate::runner::disks::{Disks, SAY};
use crate::runner::timetable::{DOUBTED, Report, WATCHED};

/// What the watcher was told.
#[derive(Debug, PartialEq)]
enum Heard {
    Open(u64),
    Close(u64),
    /// A scan of this, and whether the root was another by then.
    Scanned(u64, Area, bool),
    /// It has said and heard all there was, and waits.
    Waits,
    Gone,
}

/// Says what the test does.
struct Fake {
    heard: threads::Sender<Heard>,
    notices: threads::Receiver<Notice>,
    bell: UnixStream,
    /// Placing watches lasts until this ends.
    hangs: Option<threads::Receiver<()>>,
    /// Something was said or heard since it waited.
    news: Cell<bool>,
}

impl Fake {
    fn tell(&self, what: Heard) {
        let _ = self.heard.send(what);
    }
}

impl Watcher for Fake {
    fn open(&mut self, folder: Number, _: Arc<Root>, _: Duration) {
        self.tell(Heard::Open(folder.0));
        if let Some(hangs) = &self.hangs {
            let _ = hangs.recv();
        }
        self.news.set(true);
    }

    fn close(&mut self, folder: Number) {
        self.tell(Heard::Close(folder.0));
    }

    fn signal(&self) -> Option<Signal<'_>> {
        if self.news.take() {
            self.tell(Heard::Waits);
        }
        Some(self.bell.as_fd())
    }

    fn scanned(
        &mut self,
        folder: Number,
        area: &Area,
        scan: Result<&Scan, &ResolveError>,
        _: Duration,
    ) {
        let is_other = matches!(scan, Err(ResolveError::RootChanged));
        self.tell(Heard::Scanned(folder.0, area.clone(), is_other));
    }

    fn poll(&mut self, _: Duration) -> Vec<Notice> {
        let _ = self.bell.read(&mut [0; 64]);
        let notices: Vec<Notice> = self.notices.try_iter().collect();
        self.news.set(self.news.get() || !notices.is_empty());
        notices
    }

    fn wake(&self) -> Option<Duration> {
        None
    }

    fn problems(&self, _: Number) -> Vec<Problem> {
        Vec::new()
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.tell(Heard::Gone);
    }
}

/// How a scan ends.
enum End {
    Same,
    /// This is the root from then on.
    Other(Option<Arc<Root>>),
}

/// Files whose scans last until they are let, beneath a root that the test
/// changes.
struct Rooted {
    began: threads::Sender<Area>,
    let_go: threads::Receiver<End>,
    asked: VecDeque<Ticket>,
    root: Option<Arc<Root>>,
    trouble: bool,
    doubts: Vec<Area>,
    /// What the last scan found was looked at.
    looked: bool,
}

impl Disk for Rooted {
    fn ask(&mut self, ticket: Ticket, _: Request) {
        self.asked.push_back(ticket);
    }
}

impl Files for Rooted {
    fn poll(&mut self) -> Option<DiskEvent> {
        self.looked = true;
        let ticket = self.asked.pop_front()?;
        Some(answer(ticket, Outcome::Seen(Seen::Absent)))
    }

    fn scan(&mut self, area: &Area) -> Result<Scan, ResolveError> {
        self.looked = false;
        let _ = self.began.send(area.clone());
        if let Ok(End::Other(root)) = self.let_go.recv() {
            self.root = root;
            return Err(ResolveError::RootChanged);
        }
        Err(ResolveError::NotFound)
    }

    fn root(&self) -> Option<&Arc<Root>> {
        self.root.as_ref()
    }

    fn has_trouble(&self) -> bool {
        self.trouble
    }

    fn doubts(&self) -> Option<Vec<Area>> {
        self.looked.then(|| self.doubts.clone())
    }
}

/// What the test does with such files.
struct Held {
    begins: threads::Receiver<Area>,
    go: threads::Sender<End>,
    _dir: TestDir,
}

/// Folder `n` on such files, open, with this in doubt.
fn held(n: u8, trouble: bool, doubts: Vec<Area>) -> (Folder, Held) {
    let (began, begins) = threads::channel();
    let (go, let_go) = threads::channel();
    let (dir, root) = root();
    let files = Rooted {
        began,
        let_go,
        asked: VecDeque::new(),
        root: Some(root),
        trouble,
        doubts,
        looked: false,
    };
    let folder = Folder {
        id: FolderId([n; 32]),
        path: dir.0.clone(),
        files: Box::new(files),
    };
    let held = Held {
        begins,
        go,
        _dir: dir,
    };
    (folder, held)
}

impl Held {
    fn begins(&self, area: &Area) {
        assert_eq!(self.begins.recv().unwrap(), *area);
    }

    /// Lets the scan under way end.
    fn go(&self) {
        self.go.send(End::Same).unwrap();
    }

    /// The same, and the root is this from then on.
    fn go_with(&self, root: Option<Arc<Root>>) {
        self.go.send(End::Other(root)).unwrap();
    }
}

/// What the test does with such a watcher.
struct Ear {
    heard: threads::Receiver<Heard>,
    notices: threads::Sender<Notice>,
    bell: UnixStream,
}

fn fake(hangs: Option<threads::Receiver<()>>) -> (impl FnOnce() -> Fake + Send, Ear) {
    let (tell, heard) = threads::channel();
    let (notices, named) = threads::channel();
    let (bell, rung) = UnixStream::pair().unwrap();
    rung.set_nonblocking(true).unwrap();
    let make = move || Fake {
        heard: tell,
        notices: named,
        bell: rung,
        hangs,
        news: Cell::new(false),
    };
    let told = Ear {
        heard,
        notices,
        bell,
    };
    (make, told)
}

impl Ear {
    /// The watcher is told exactly these next.
    fn hears(&self, what: impl IntoIterator<Item = Heard>) {
        for what in what {
            assert_eq!(self.heard.recv().unwrap(), what);
        }
    }

    /// The watcher says these, and they were taken in.
    fn says(&self, what: impl IntoIterator<Item = Notice>) {
        for notice in what {
            self.notices.send(notice).unwrap();
        }
        io::Write::write_all(&mut &self.bell, b"!").unwrap();
        self.hears([Heard::Waits]);
    }
}

/// A runner with folder 1 on such files, and such a watcher.
struct Scene {
    bench: Bench,
    watcher: Ear,
    files: Held,
    _calls: UnboundedReceiver<Call>,
}

fn root() -> (TestDir, Arc<Root>) {
    let dir = TestDir::new();
    FolderDisk::mark(&marker(1), &dir.0, NamePolicy::native()).unwrap();
    let root = Root::open(&dir.0, NamePolicy::native(), &marker(1)).unwrap();
    (dir, Arc::new(root))
}

impl Scene {
    async fn new(doubts: Vec<Area>, hangs: Option<threads::Receiver<()>>) -> Self {
        let (folder, files) = held(1, false, doubts);
        let scene = Self::with(vec![folder], files, hangs).await;
        scene.hears([Heard::Open(0)]);
        scene
    }

    async fn with(folders: Vec<Folder>, files: Held, hangs: Option<threads::Receiver<()>>) -> Self {
        let (make, watcher) = fake(hangs);
        let bench = Bench::watched(make);
        let calls = bench.script(folders, |_, _| {}).await;
        Self {
            bench,
            watcher,
            files,
            _calls: calls,
        }
    }

    fn hears(&self, what: impl IntoIterator<Item = Heard>) {
        self.watcher.hears(what);
    }

    fn says(&self, what: impl IntoIterator<Item = Notice>) {
        self.watcher.says(what);
    }

    fn begins(&self, area: &Area) {
        self.files.begins(area);
    }

    fn go(&self) {
        self.files.go();
    }

    fn go_with(&self, root: Option<Arc<Root>>) {
        self.files.go_with(root);
    }

    fn scan(&self, area: Area) {
        self.bench.runner.scan(FolderId([1; 32]), area);
    }

    /// The computer sleeps again and again until these were scanned for that.
    async fn sleeps_until_scanned(&self, all: &[&Held]) {
        for files in all {
            while files.begins.try_recv() != Ok(Area::WHOLE) {
                self.bench.clock.suspend(SLEPT);
                self.bench.settled().await;
            }
        }
    }
}

fn names(folder: u64, n: usize) -> Notice {
    Notice::Scan {
        folder: Number(folder),
        area: listing(n),
    }
}

fn scanned(folder: u64, n: usize) -> Heard {
    Heard::Scanned(folder, listing(n), false)
}

#[tokio::test]
async fn what_the_watcher_names_is_scanned_and_handed_back_as_often_as_it_was_named() {
    let scene = Scene::new(vec![], None).await;
    scene.hears([Heard::Waits]);
    scene.says([names(0, 1)]);
    scene.begins(&listing(1));
    // While that lasts, one twice; the engine's runner asks for others.
    scene.says([names(0, 2), names(0, 3), names(0, 2)]);
    for area in [Area::WHOLE, listing(4), listing(3)] {
        scene.scan(area);
    }
    scene.bench.settled().await;
    // What the watcher names is not left to the whole folder, which it waits for.
    let tree = Area {
        dir: listing(7).dir,
        ..Area::WHOLE
    };
    let named = Notice::Scan {
        folder: Number(0),
        area: tree.clone(),
    };
    scene.says([named, names(0, 6)]);
    scene.go();
    scene.hears([scanned(0, 1)]);
    scene.begins(&listing(2));
    scene.go();
    scene.hears([scanned(0, 2), scanned(0, 2)]);
    scene.begins(&listing(3));
    scene.go();
    scene.hears([scanned(0, 3)]);
    scene.begins(&listing(6));
    scene.go();
    scene.hears([scanned(0, 6)]);
    scene.begins(&tree);
    scene.go();
    scene.hears([Heard::Scanned(0, tree, false)]);
    // The whole folder waited for the small ones, and has the fourth in it.
    scene.begins(&Area::WHOLE);
    scene.go();
    // The watcher did not name that, and may learn of new directories by it.
    scene.hears([Heard::Scanned(0, Area::WHOLE, false)]);
    scene.says([names(0, 5)]);
    scene.begins(&listing(5));
    scene.go();
    scene.hears([scanned(0, 5)]);
}

#[tokio::test]
async fn a_folder_that_opens_again_is_watched_anew() {
    let scene = Scene::new(vec![], None).await;
    scene.hears([Heard::Waits]);
    scene.says([names(0, 1)]);
    scene.begins(&listing(1));
    scene.says([names(0, 2)]);
    let (_dir, other) = root();
    let seen = Arc::downgrade(&other);
    scene.go_with(Some(other));
    // Told of the root before, which it was named for.
    scene.hears([
        Heard::Scanned(0, listing(1), true),
        Heard::Close(0),
        Heard::Open(1),
        Heard::Waits,
    ]);
    // Named for the root before: scanned, and nobody waits to hear of it.
    scene.begins(&listing(2));
    scene.go();
    scene.says([names(0, 6), names(1, 3)]);
    scene.begins(&listing(3));
    scene.says([names(1, 4), names(1, 5)]);
    scene.go_with(None);
    scene.hears([Heard::Scanned(1, listing(3), true), Heard::Close(1)]);
    // One look whether it is back does for all that waited.
    scene.begins(&Area::WHOLE);
    assert!(seen.upgrade().is_none(), "its disk can be unmounted");
    scene.scan(listing(7));
    scene.go();
    scene.begins(&listing(7));
}

#[tokio::test]
async fn a_folder_the_watcher_lost_is_scanned_and_watched_again_by_a_later_walk() {
    let scene = Scene::new(vec![], None).await;
    scene.hears([Heard::Waits]);
    scene.says([Notice::Lost {
        folder: Number(0),
        how: Lost::Renamed,
    }]);
    scene.begins(&Area::WHOLE);
    scene.go();
    while scene.files.begins.try_recv().is_err() {
        scene.bench.clock.advance(LOOK);
        scene.bench.settled().await;
    }
    scene.hears([Heard::Open(1), Heard::Waits]);
}

#[tokio::test]
async fn while_the_watcher_waits_the_clock_asks_for_what_is_in_doubt_alone() {
    let scene = Scene::new(vec![listing(9)], None).await;
    scene.hears([Heard::Waits]);
    let clock = &scene.bench.clock;
    // Ever more rarely: what a scan settles is known only after a look.
    for times in [1, 2, 4, 8] {
        clock.until_waited_for(DOUBTED.0 * times).await;
        assert!(scene.files.begins.try_recv().is_err());
        clock.advance(DOUBTED.0 * times);
        scene.begins(&listing(9));
        scene.go();
    }
    clock.until_waited_for(DOUBTED.0 * 16).await;
    clock.advance(TIMED_SCAN);
    scene.begins(&listing(9));
    scene.go();
    clock.until_waited_for(LOOK).await;
    assert!(scene.files.begins.try_recv().is_err());
    clock.advance(WATCHED.0);
    // It has the rest in it.
    scene.begins(&Area::WHOLE);
}

#[tokio::test]
async fn what_is_in_doubt_rests_for_as_long_as_its_scans_took() {
    let scene = Scene::new(vec![listing(9)], None).await;
    let clock = &scene.bench.clock;
    clock.until_waited_for(DOUBTED.0).await;
    clock.advance(DOUBTED.0);
    scene.begins(&listing(9));
    let took = Duration::from_secs(5);
    clock.advance(took);
    scene.go();
    clock.until_waited_for(took * DOUBTED.1).await;
}

/// The bug it guards against: while the watcher named something every few seconds, a
/// deletion waited for the hourly scan.
#[test]
fn what_is_in_doubt_does_not_rest_for_what_the_watcher_names() {
    let _watch = Watch::new();
    let clock = ManualClock::new();
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let (make, watcher) = fake(None);
    let watching = Watching::with(&shared, make).unwrap();
    let (tell, mut told) = mpsc::channel(QUEUE);
    let mut disks = Disks::new(tell, shared, Some(watching));
    let (folder, files) = held(1, false, vec![]);
    let id = folder.id;
    disks.start(7, folder).unwrap();
    report(told.blocking_recv());
    watcher.hears([Heard::Open(0), Heard::Waits]);
    for (is_named, spent) in [(true, Duration::ZERO), (false, SAY)] {
        if is_named {
            watcher.says([names(0, 1)]);
        } else {
            disks.scan(&id, listing(1));
        }
        files.begins(&listing(1));
        clock.advance(SAY);
        files.go();
        // At once, and when what it found was looked at.
        let told = [(); 2].map(|()| report(told.blocking_recv()).spent);
        assert_eq!(told, [spent, Duration::ZERO]);
    }
}

/// The end of a scan of the whole folder gets lost nowhere: until the clock hears of
/// it there is no other.
#[tokio::test]
async fn the_whole_folder_is_scanned_again_though_another_scan_ends_right_after_it() {
    let scene = Scene::new(vec![], None).await;
    scene.hears([Heard::Waits]);
    scene.sleeps_until_scanned(&[&scene.files]).await;
    scene.says([names(0, 1)]);
    scene.go();
    scene.hears([Heard::Scanned(0, Area::WHOLE, false)]);
    scene.begins(&listing(1));
    scene.go();
    scene.hears([scanned(0, 1)]);
    let again = loop {
        if let Ok(area) = scene.files.begins.try_recv() {
            break area;
        }
        scene.bench.clock.advance(LOOK);
        scene.bench.settled().await;
    };
    assert_eq!(again, Area::WHOLE);
    scene.go();
    // It is watched, and so not watched anew.
    scene.hears([Heard::Scanned(0, Area::WHOLE, false)]);
}

#[tokio::test]
async fn the_next_engine_begins_with_a_timetable_of_its_own() {
    let scene = Scene::new(vec![], None).await;
    let clock = &scene.bench.clock;
    scene.sleeps_until_scanned(&[&scene.files]).await;
    let (folder, files) = held(1, false, vec![listing(9)]);
    let _calls = scene.bench.script(vec![folder], |_, _| {}).await;
    clock.until_waited_for(DOUBTED.0).await;
    clock.advance(SAY);
    // That of the engine before failed, which would call for another in a minute.
    scene.go();
    assert!(scene.files.begins.recv().is_err(), "it has ended");
    // Less than the ten minutes after which a watcher whose thread got no turn
    // counts as held up.
    for _ in 0..5 {
        clock.advance(LOOK);
        scene.bench.settled().await;
        if let Ok(area) = files.begins.try_recv() {
            assert_eq!(area, listing(9));
            files.go();
        }
    }
    loop {
        match files.begins.try_recv() {
            Ok(Area::WHOLE) => break,
            Ok(_) => files.go(),
            Err(_) => {
                clock.advance(LOOK);
                scene.bench.settled().await;
            }
        }
    }
}

#[tokio::test]
async fn folders_that_share_the_watcher_each_get_what_is_theirs() {
    let ((one, first), (two, second)) = (held(1, false, vec![]), held(2, false, vec![]));
    let scene = Scene::with(vec![one, two], first, None).await;
    let mut opened = [
        scene.watcher.heard.recv().unwrap(),
        scene.watcher.heard.recv().unwrap(),
    ];
    if opened[1] == Heard::Waits {
        opened[1] = scene.watcher.heard.recv().unwrap();
    }
    assert!(opened.contains(&Heard::Open(0)) && opened.contains(&Heard::Open(1)));
    scene.hears([Heard::Waits]);
    scene.says([names(0, 1), names(1, 2)]);
    // Either may have opened first.
    let area = scene.files.begins.recv().unwrap();
    let (mine, other) = if area == listing(1) { (0, 1) } else { (1, 0) };
    let area = |folder: u64| listing(if folder == 0 { 1 } else { 2 });
    second.begins(&area(other));
    scene.go();
    scene.hears([Heard::Scanned(mine, area(mine), false)]);
    second.go();
    scene.hears([Heard::Scanned(other, area(other), false)]);
    scene.sleeps_until_scanned(&[&scene.files, &second]).await;
}

/// No event tells that a full disk has room again.
#[tokio::test]
async fn a_watched_folder_with_trouble_is_scanned_every_ten_minutes() {
    let (folder, files) = held(1, true, vec![listing(9)]);
    let scene = Scene::with(vec![folder], files, None).await;
    scene.bench.clock.until_waited_for(DOUBTED.0).await;
    scene.bench.clock.advance(TIMED_SCAN);
    scene.begins(&Area::WHOLE);
}

/// What a folder of engine 7 tells the timetable.
fn report(event: Option<Event>) -> Report {
    match event {
        Some(Event::Scans(7, _, report)) => report,
        _ => panic!("no report"),
    }
}

#[test]
fn a_folder_tells_of_its_scans_now_and_then_while_it_is_busy_and_nothing_twice() {
    let _watch = Watch::new();
    let clock = ManualClock::new();
    let (tell, mut told) = mpsc::channel(QUEUE);
    let mut disks = Disks::new(tell, Arc::new(clock.clone()), None);
    let (folder, files) = held(1, false, vec![]);
    let id = folder.id;
    disks.start(7, folder).unwrap();
    let first = report(told.blocking_recv());
    assert!(first.walked.is_none() && first.stands.open);
    // The next waits as each ends.
    disks.scan(&id, listing(1));
    files.begins(&listing(1));
    disks.scan(&id, listing(2));
    clock.advance(SAY / 2);
    files.go();
    files.begins(&listing(2));
    assert!(told.try_recv().is_err(), "too soon");
    disks.scan(&id, Area::WHOLE);
    clock.advance(SAY / 2);
    files.go();
    files.begins(&Area::WHOLE);
    let busy = report(told.try_recv().ok());
    assert!(busy.walked.is_none());
    assert_eq!(busy.spent, SAY);
    disks.scan(&id, listing(3));
    clock.advance(SAY / 2);
    // Opened anew, which is no failure.
    let (_dir, other) = root();
    files.go_with(Some(other));
    files.begins(&listing(3));
    assert!(told.try_recv().is_err(), "too soon");
    files.go();
    let idle = report(told.blocking_recv());
    let walked = idle.walked.unwrap();
    assert_eq!((walked.took, walked.failed), (SAY / 2, false));
    assert_eq!(idle.spent, Duration::ZERO);
    for n in 0..5 {
        let action = Action::Look { path: "a".into() };
        let asked = disks.ask(Ticket(n), Request { folder: id, action });
        asked.unwrap();
        let answer = told.blocking_recv();
        assert!(matches!(answer, Some(Event::Disk(7, _))), "told twice");
    }
    disks.scan(&id, Area::WHOLE);
    files.begins(&Area::WHOLE);
    files.go();
    assert!(report(told.blocking_recv()).walked.unwrap().failed);
}

/// The bug it guards against: where there is no watcher, each area that waited was
/// another try to open the folder.
#[test]
fn a_folder_that_closes_is_tried_once_for_all_that_waited_without_a_watcher() {
    let _watch = Watch::new();
    let (tell, _told) = mpsc::channel(QUEUE);
    let mut disks = Disks::new(tell, Arc::new(ManualClock::new()), None);
    let (folder, files) = held(1, false, vec![]);
    let id = folder.id;
    disks.start(1, folder).unwrap();
    disks.scan(&id, listing(1));
    files.begins(&listing(1));
    for n in 2..5 {
        disks.scan(&id, listing(n));
    }
    files.go_with(None);
    files.begins(&Area::WHOLE);
    disks.scan(&id, listing(7));
    files.go();
    files.begins(&listing(7));
}

/// The bug it guards against: a report that could not be made for a moment waited
/// for the next scan of the whole folder.
#[tokio::test]
async fn what_still_waits_to_be_looked_at_is_tried_again_soon() {
    let bench = Bench::new();
    let (began, begins) = threads::channel();
    let mut folder = slow(1, None);
    folder.files = Box::new(Unlooked(began));
    let _calls = bench.script(vec![folder], |_, _| {}).await;
    bench.clock.until_waited_for(DOUBTED.0).await;
    bench.clock.advance(DOUBTED.0);
    assert_eq!(begins.recv().unwrap(), Area::listing(None));
}

/// Files that have something to look at and cannot.
struct Unlooked(threads::Sender<Area>);

impl Disk for Unlooked {
    fn ask(&mut self, _: Ticket, _: Request) {}
}

impl Files for Unlooked {
    fn poll(&mut self) -> Option<DiskEvent> {
        None
    }

    fn scan(&mut self, area: &Area) -> Result<Scan, ResolveError> {
        let _ = self.0.send(area.clone());
        Err(ResolveError::NotFound)
    }

    nothing_to_watch!();

    fn doubts(&self) -> Option<Vec<Area>> {
        None
    }
}

#[tokio::test]
async fn a_watcher_that_hangs_for_ten_minutes_leaves_the_folders_to_the_clock() {
    let (go_on, hangs) = threads::channel();
    go_on.send(()).unwrap();
    let scene = Scene::new(vec![], Some(hangs)).await;
    scene.hears([Heard::Waits]);
    let clock = &scene.bench.clock;
    clock.advance(TIMED_SCAN / 2);
    scene.scan(listing(1));
    scene.begins(&listing(1));
    let (_dir, other) = root();
    scene.go_with(Some(other));
    // It hangs from here.
    scene.hears([Heard::Close(0), Heard::Open(1)]);
    clock.advance(TIMED_SCAN.saturating_sub(millis(1)));
    for _ in 0..2 {
        scene.bench.settled().await;
    }
    scene.scan(listing(2));
    scene.begins(&listing(2));
    clock.advance(millis(1));
    scene.go();
    scene.begins(&Area::WHOLE);
}

/// The bug it guards against: what each scan found waited for a watcher that hung,
/// and could fill the memory.
#[tokio::test]
async fn tm_22_a_watcher_that_hangs_is_given_one_scan_it_did_not_name() {
    let (go_on, hangs) = threads::channel();
    let scene = Scene::new(vec![], Some(hangs)).await;
    for _ in 0..3 {
        scene.scan(Area::WHOLE);
        scene.begins(&Area::WHOLE);
        scene.go();
    }
    // The third has ended once this begins.
    scene.scan(listing(1));
    scene.begins(&listing(1));
    go_on.send(()).unwrap();
    scene.hears([Heard::Scanned(0, Area::WHOLE, false), Heard::Waits]);
    scene.go();
    // The next is taken in again.
    scene.scan(Area::WHOLE);
    scene.begins(&Area::WHOLE);
    scene.go();
    scene.hears([Heard::Scanned(0, Area::WHOLE, false)]);
}

/// The bug it guards against: a drive could not be unmounted while the watcher hung
/// at another's.
#[tokio::test]
async fn a_watcher_that_hangs_holds_no_root_it_has_not_seen() {
    let (go_on, hangs) = threads::channel();
    let scene = Scene::new(vec![], Some(hangs)).await;
    let (_dir, other) = root();
    let seen = Arc::downgrade(&other);
    let scan = |area: Area| {
        scene.scan(area.clone());
        scene.begins(&area);
    };
    scan(listing(1));
    scene.go_with(Some(other));
    scan(Area::WHOLE);
    scene.go_with(None);
    scan(Area::WHOLE);
    assert!(seen.upgrade().is_none());
    go_on.send(()).unwrap();
    // Nor was it opened there since.
    scene.hears([Heard::Close(0)]);
    assert!(
        !scene
            .watcher
            .heard
            .iter()
            .take_while(|heard| *heard != Heard::Waits)
            .any(|heard| heard == Heard::Open(1))
    );
}

#[tokio::test]
async fn a_watcher_whose_thread_panics_is_blind() {
    let _watch = Watch::new();
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new());
    let watching = Watching::with(&clock, || -> Fake { panic!("a bug") }).unwrap();
    while !watching.is_blind(Duration::ZERO) {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_scan_after_sleep_that_fails_is_made_again_soon() {
    let scene = Scene::new(vec![listing(9)], None).await;
    scene.hears([Heard::Waits]);
    scene.bench.clock.until_waited_for(DOUBTED.0).await;
    scene.bench.clock.suspend(LOOK);
    scene.begins(&Area::WHOLE);
    // It fails, so another follows soon, though this and the watcher's are done.
    // What is in doubt may be scanned beside it.
    scene.go();
    scene.go();
    scene.bench.clock.until_waited_for(DOUBTED.0 * 2).await;
    scene.bench.clock.advance(LOOK);
    while scene.files.begins.recv().unwrap() != Area::WHOLE {}
}

/// The bug it guards against: a thread that got no turn between its looks at the two
/// clocks took that for sleep, and every folder was scanned.
#[test]
fn a_thread_held_up_between_the_clocks_is_no_sleep() {
    struct HeldUp(ManualClock, AtomicU64);
    impl Clock for HeldUp {
        fn wall(&self) -> u64 {
            self.0.wall()
        }

        fn total(&self) -> Duration {
            self.0.total()
        }

        fn awake(&self) -> Duration {
            let now = self.0.awake();
            if self.1.fetch_add(1, Ordering::Relaxed) == 0 {
                self.0.advance(LOOK);
            }
            now
        }

        fn wait(&self, time: Duration) -> Wait<'_> {
            self.0.wait(time)
        }
    }
    let clock = HeldUp(ManualClock::new(), AtomicU64::new(0));
    clock.0.suspend(SLEPT);
    assert_eq!(asleep(&clock), SLEPT);
}

#[tokio::test]
async fn the_watcher_ends_with_the_runner() {
    let scene = Scene::new(vec![], None).await;
    scene.hears([Heard::Waits]);
    let Scene { bench, watcher, .. } = scene;
    bench.runner.stop().await;
    let rest: Vec<Heard> = watcher.heard.iter().collect();
    assert_eq!(rest, [Heard::Close(0), Heard::Gone]);
}

#[tokio::test]
async fn files_changed_and_deleted_sync_without_being_asked_for() {
    let (a, b) = (Device::new(1), Device::new(2));
    std::fs::create_dir(a.path("1/dir")).unwrap();
    for file in ["1/dir/one.txt", "1/two.txt"] {
        std::fs::write(a.path(file), "first").unwrap();
    }
    a.open(&[1], Tier::Write).await;
    b.open(&[1], Tier::Write).await;
    joined(&a, &b, async {
        b.holds("1/dir/one.txt", "first").await;
        b.holds("1/two.txt", "first").await;
        std::fs::write(a.path("1/dir/one.txt"), "second").unwrap();
        b.holds("1/dir/one.txt", "second").await;
        std::fs::write(b.path("1/dir/three.txt"), "third").unwrap();
        a.holds("1/dir/three.txt", "third").await;
        std::fs::remove_file(a.path("1/two.txt")).unwrap();
        until(async || !b.path("1/two.txt").exists()).await;
    })
    .await;
}

#[tokio::test]
async fn directories_deleted_and_replaced_sync_without_being_asked_for() {
    let (a, b) = (Device::new(1), Device::new(2));
    std::fs::create_dir(a.path("1/dir")).unwrap();
    std::fs::write(a.path("1/dir/one.txt"), "first").unwrap();
    a.open(&[1], Tier::Write).await;
    b.open(&[1], Tier::Write).await;
    joined(&a, &b, async {
        b.holds("1/dir/one.txt", "first").await;
        // A directory with all in it, whose own listing nobody can make any more, and
        // one that a file takes the place of.
        std::fs::create_dir(b.path("1/kind")).unwrap();
        std::fs::write(b.path("1/kind/four.txt"), "fourth").unwrap();
        a.holds("1/kind/four.txt", "fourth").await;
        std::fs::remove_dir_all(a.path("1/kind")).unwrap();
        std::fs::write(a.path("1/kind"), "a file").unwrap();
        b.holds("1/kind", "a file").await;
        std::fs::remove_dir_all(a.path("1/dir")).unwrap();
        until(async || !b.path("1/dir").exists()).await;
    })
    .await;
}

#[tokio::test]
async fn a_folder_that_was_away_deletes_nothing_and_is_watched_when_it_is_back() {
    let (a, b) = (Device::new(1), Device::new(2));
    std::fs::write(a.path("1/one.txt"), "one").unwrap();
    a.open(&[1], Tier::Write).await;
    b.open(&[1], Tier::Write).await;
    joined(&a, &b, async {
        b.holds("1/one.txt", "one").await;
        let is_away = async || {
            let gone = |engine: &Engine, _: &dyn Storage| {
                let issues = engine.issues().list();
                issues
                    .iter()
                    .any(|issue| matches!(issue.kind, IssueKind::DiskTrouble(Trouble::Gone)))
            };
            a.runner.look(gone).await == Some(true)
        };
        std::fs::rename(a.path("1"), a.path("away")).unwrap();
        until(is_away).await;
        std::fs::rename(a.path("away"), a.path("1")).unwrap();
        // The clock would do that within a minute.
        a.runner.scan(id(1), Area::WHOLE);
        until(async || !is_away().await).await;
        std::fs::write(a.path("1/two.txt"), "two").unwrap();
        b.holds("1/two.txt", "two").await;
        b.holds("1/one.txt", "one").await;
    })
    .await;
}
