// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The two listeners (`spec/local-api.md` §1 to §3): opening them, who may
//! connect, and closing them.

use std::fmt;
use std::hash::RandomState;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use licketysync_api::Secret;
use licketysync_api::error::ErrorCode;
use licketysync_api::limits::MAX_PASSPHRASE_REQUESTS;
use licketysync_api::route::Listener;
use tokio::net::{TcpListener, TcpSocket, UnixListener};
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use super::connection::{Socket, serve};
use super::events::Changes;
use super::owner::OwnerLookup;
use super::request::Door;
use super::sessions::Sessions;
use super::{keyring, update};
use crate::clock::{Clock, Random};
use crate::page::Page;
use crate::program::{CannotStart, Program};
use crate::service::{Answer, Backend};

/// What the server is made of; everything a test replaces is here.
pub struct Parts {
    /// What answers.
    pub backend: Arc<dyn Backend>,
    /// Where the backend says what changed.
    pub changes: Changes,
    /// The web page's files.
    pub page: Page,
    /// Time.
    pub clock: Arc<dyn Clock>,
    /// Randomness, the browser listener's address included.
    pub random: Arc<dyn Random>,
    /// Who made a connection; the browser listener is not offered without.
    pub owners: Option<Box<dyn OwnerLookup>>,
    /// The log.
    pub log: Box<dyn Log>,
    /// The program this is, and the one an update put in its place.
    pub program: Arc<dyn Program>,
}

/// How a client asked the service to end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// For good.
    Stop,
    /// To start again, as the program that is there now.
    Restart,
}

/// Where the log goes.
pub trait Log: Send + Sync + 'static {
    /// Takes one answered request.
    fn log(&self, line: &LogLine);
}

/// What the log holds of a request (§4, "Logs"; TM-6): nothing it said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine {
    /// Where it came in.
    pub listener: Listener,
    /// Its method; `other` for one HTTP does not name.
    pub method: &'static str,
    /// Its route's pattern, when it has a route.
    pub route: Option<&'static str>,
    /// The answer's status.
    pub status: u16,
    /// The time to the answer's start.
    pub time: Duration,
}

impl fmt::Display for LogLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let listener = match self.listener {
            Listener::Private => "private",
            Listener::Browser => "browser",
        };
        let route = self.route.unwrap_or("-");
        let time = self.time.as_millis();
        write!(
            f,
            "{listener} {} {route} {} {time}ms",
            self.method, self.status
        )
    }
}

/// What every request sees.
pub(super) struct App {
    pub(super) backend: Arc<dyn Backend>,
    pub(super) changes: Changes,
    pub(super) page: Page,
    pub(super) clock: Arc<dyn Clock>,
    random: Arc<dyn Random>,
    pub(super) log: Box<dyn Log>,
    /// The private listener's token.
    pub(super) token: Secret,
    pub(super) sessions: Sessions,
    pub(super) browser: Browser,
    pub(super) confirming: RandomState,
    pub(super) passphrases: Arc<Semaphore>,
    pub(super) stopping: AtomicBool,
    pub(super) program: Arc<dyn Program>,
    /// Held by each request at work on either listener, event streams aside.
    pub(super) at_work: Arc<()>,
    asked: watch::Sender<Option<Ending>>,
}

impl App {
    /// Whether no request is at work.
    pub(super) fn is_quiet(&self) -> bool {
        Arc::strong_count(&self.at_work) == 1
    }

    /// Makes sure that a restart starts a program that only the person or
    /// root put there. It reads the disk.
    pub(super) fn prepare_restart(&self) -> Answer<()> {
        self.program.prepare()?;
        if self.backend.shares_program() {
            return Err(CannotStart::Synced(self.program.path().to_owned()).into());
        }
        Ok(())
    }

    /// Asks whoever runs the server to end it. Nothing new begins from now
    /// on, so the next answer but this one's comes from another service.
    pub(super) fn end(&self, ending: Ending) -> Answer<()> {
        if self.stopping.swap(true, Ordering::AcqRel) {
            return Err(ErrorCode::Stopping.into());
        }
        self.asked.send_replace(Some(ending));
        Ok(())
    }
}

/// How long the requests under way have to finish when the service stops.
const STOP_TIME: Duration = Duration::from_secs(5);
/// How long they have when the browser listener closes: as long as any
/// request may take to be answered.
const CLOSE_TIME: Duration = Duration::from_secs(90);
/// The pause after the system could not hand over a connection, as when the
/// process has too many files open.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// The running server.
pub struct Server {
    pub(super) app: Arc<App>,
    private: Listening,
    /// What looks after the program and the keyring in the background.
    looks: [JoinHandle<()>; 2],
}

/// A listener at work.
struct Listening {
    stop: watch::Sender<Stop>,
    task: JoinHandle<()>,
}

/// What a listener is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// Go on.
    No,
    /// Give the port up, then let the requests under way finish.
    Close,
    /// Let them finish, streams included, and give the port up only then, so
    /// that no other program answers in this one's place while a page still
    /// believes in it.
    Release,
}

impl Server {
    /// Starts to answer on the private listener's socket, whose directory is
    /// checked and whose token is `token`. Needs a tokio runtime.
    ///
    /// # Errors
    /// When the runtime cannot take the socket.
    pub fn start(
        parts: Parts,
        token: Secret,
        socket: std::os::unix::net::UnixListener,
    ) -> io::Result<Self> {
        let socket = UnixListener::from_std(socket)?;
        let app = Arc::new(App {
            backend: parts.backend,
            changes: parts.changes,
            page: parts.page,
            sessions: Sessions::new(parts.clock.clone(), parts.random.clone()),
            clock: parts.clock,
            random: parts.random,
            log: parts.log,
            token,
            browser: Browser {
                owners: parts.owners.map(Arc::from),
                open: Mutex::default(),
            },
            confirming: RandomState::new(),
            passphrases: Arc::new(Semaphore::new(MAX_PASSPHRASE_REQUESTS)),
            stopping: AtomicBool::new(false),
            program: parts.program,
            at_work: Arc::default(),
            asked: watch::Sender::new(None),
        });
        let door = Arc::new(Door::private(app.clone()));
        let looks = [
            tokio::spawn(update::watch(app.clone())),
            tokio::spawn(keyring::watch(app.clone())),
        ];
        let private = Listening::start(Port::Private(socket), door);
        Ok(Self {
            app,
            private,
            looks,
        })
    }

    /// Until a client, or an update, asks the service to end. The caller then
    /// calls [`Self::stop`].
    pub async fn asked(&self) -> Ending {
        let mut asked = self.app.asked.subscribe();
        let ending = asked.wait_for(Option::is_some).await;
        // It cannot fail: the sender is here.
        ending
            .ok()
            .and_then(|ending| *ending)
            .unwrap_or(Ending::Stop)
    }

    /// Stops: nothing new begins, every stream ends, then the requests under
    /// way, then the ports close. The private listener's is the last, after
    /// the browser's and `others`: until then it answers that the service is
    /// stopping, so a client knows how long to wait.
    pub async fn stop(self, others: impl Future<Output = ()>) {
        self.app.stopping.store(true, Ordering::Release);
        self.looks.iter().for_each(JoinHandle::abort);
        // Before the sessions end, or their end closes the port at once.
        let browser = self.app.browser.open.lock().await.take();
        self.app.sessions.stop();
        self.app.changes.end_all();
        let browser = async {
            if let Some((_, listening)) = browser {
                listening.stop(Stop::Release).await;
            }
        };
        tokio::join!(browser, others);
        self.private.stop(Stop::Release).await;
    }
}

impl Listening {
    fn start(port: Port, door: Arc<Door>) -> Self {
        let (stop, stopped) = watch::channel(Stop::No);
        Self {
            stop,
            task: tokio::spawn(accept(port, door, stopped)),
        }
    }

    async fn stop(self, how: Stop) {
        self.stop.send_replace(how);
        // It fails only if the task panicked, which closed the port.
        let _ = self.task.await;
    }
}

/// A listener's socket, with the check of who connects.
enum Port {
    Private(UnixListener),
    Browser {
        listener: TcpListener,
        address: SocketAddr,
        owners: Arc<dyn OwnerLookup>,
    },
}

/// A connection no one has checked yet.
enum Unchecked {
    Private(tokio::net::UnixStream),
    Browser(tokio::net::TcpStream, SocketAddr),
}

impl Port {
    async fn accept(&self) -> io::Result<Unchecked> {
        Ok(match self {
            Self::Private(listener) => Unchecked::Private(listener.accept().await?.0),
            Self::Browser { listener, .. } => {
                let (stream, client) = listener.accept().await?;
                Unchecked::Browser(stream, client)
            }
        })
    }

    /// The connection when it is the service's own user's; dropped, before a
    /// byte of it is read, when it is another's or that cannot be learned.
    async fn check(&self, connection: Unchecked) -> Option<Box<dyn Socket>> {
        let user = rustix::process::geteuid().as_raw();
        match (self, connection) {
            (Self::Private(_), Unchecked::Private(stream)) => {
                let peer = stream.peer_cred().ok()?;
                (peer.uid() == user).then(|| Box::new(stream) as _)
            }
            (
                Self::Browser {
                    address, owners, ..
                },
                Unchecked::Browser(stream, client),
            ) => {
                let (owners, address) = (owners.clone(), *address);
                let owner =
                    tokio::task::spawn_blocking(move || owners.owner(client, address)).await;
                // Another user's connection may have been reset before it was
                // accepted, and its port taken by a program of this user: the
                // row found is then the new one's, while what was sent before
                // the reset can still be read here. Two live connections
                // cannot share the addresses, so one that is connected still
                // is the row's.
                let is_connected = stream.peer_addr().is_ok();
                (owner.ok()? == Some(user) && is_connected).then(|| Box::new(stream) as _)
            }
            _ => None,
        }
    }
}

/// Takes connections until told to stop, then sees them out.
async fn accept(port: Port, door: Arc<Door>, mut stop: watch::Receiver<Stop>) {
    let clock = door.clock();
    let (finish, finishing) = watch::channel(false);
    let mut connections = JoinSet::new();
    let how = loop {
        tokio::select! {
            how = stopped(&mut stop) => break how,
            Some(_) = connections.join_next() => {}
            accepted = port.accept() => {
                let Ok(connection) = accepted else {
                    clock.wait(ACCEPT_PAUSE).await;
                    continue;
                };
                // One at a time: whoever floods the port makes it slow, and
                // costs no memory.
                let Some(socket) = port.check(connection).await else {
                    continue;
                };
                let Ok(place) = door.connections.clone().try_acquire_owned() else {
                    continue;
                };
                let (door, finishing) = (door.clone(), finishing.clone());
                connections.spawn(async move {
                    let _place = place;
                    serve(socket, door, finishing).await;
                });
            }
        }
    };
    let (port, time) = match how {
        Stop::Release => (Some(port), STOP_TIME),
        Stop::No | Stop::Close => {
            // Now, not after the wait: a connection the system took in
            // between would hang.
            drop(port);
            (None, CLOSE_TIME)
        }
    };
    finish.send_replace(true);
    tokio::select! {
        () = async { while connections.join_next().await.is_some() {} } => {}
        () = clock.wait(time) => {}
    }
    connections.shutdown().await;
    drop(port);
}

async fn stopped(stop: &mut watch::Receiver<Stop>) -> Stop {
    // An error means that nobody is left to say how.
    stop.wait_for(|stop| *stop != Stop::No)
        .await
        .map_or(Stop::Close, |stop| *stop)
}

/// The browser listener, open only while a code or a session is alive.
pub(super) struct Browser {
    owners: Option<Arc<dyn OwnerLookup>>,
    open: Mutex<Option<(SocketAddr, Listening)>>,
}

impl Browser {
    /// Ends the service if nobody is signed in or signing in, nor can be from
    /// now on.
    pub(super) async fn end_unused(&self, app: &App, ending: Ending) {
        // Held to the end, so that no code is made in between.
        let open = self.open.lock().await;
        if open.is_none() {
            // It fails when the service ends already.
            let _ = app.end(ending);
        }
    }

    /// Whether the listener is open.
    #[cfg(all(test, target_os = "linux"))]
    pub(super) async fn is_open(&self) -> bool {
        self.open.lock().await.is_some()
    }

    /// Makes a sign-in code, and opens the listener if it is closed.
    pub(super) async fn make_code(&self, app: &Arc<App>) -> Answer<(SocketAddr, Secret)> {
        let owners = self.owners.clone().ok_or(ErrorCode::NotSupported)?;
        // A code with no page to spend it would only stay in the address.
        if app.page.is_empty() {
            return Err(ErrorCode::NoPage.into());
        }
        // Held to the end, so that the listener cannot close between.
        let mut open = self.open.lock().await;
        if app.stopping.load(Ordering::Acquire) {
            return Err(ErrorCode::Stopping.into());
        }
        if let Some((address, _)) = &*open {
            return Ok((*address, app.sessions.make_code()?));
        }
        let listener = bind(app.random.as_ref()).map_err(|_| ErrorCode::Internal)?;
        let address = listener.local_addr().map_err(|_| ErrorCode::Internal)?;
        let code = app.sessions.make_code()?;
        let door = Arc::new(Door::browser(app.clone(), address.to_string()));
        let port = Port::Browser {
            listener,
            address,
            owners,
        };
        *open = Some((address, Listening::start(port, door)));
        tokio::spawn(close_when_unused(app.clone()));
        Ok((address, code))
    }
}

/// Closes the browser listener once the last code and session are gone. One
/// runs while the listener is open.
async fn close_when_unused(app: Arc<App>) {
    loop {
        if let Some(left) = app.sessions.next_end() {
            tokio::select! {
                () = app.sessions.changed.notified() => {}
                () = app.clock.wait(left) => {}
            }
            continue;
        }
        let mut open = app.browser.open.lock().await;
        // A code may have been made while this waited for the lock.
        if app.sessions.next_end().is_some() {
            continue;
        }
        let listening = open.take();
        drop(open);
        if let Some((_, listening)) = listening {
            listening.stop(Stop::Close).await;
        }
        return;
    }
}

/// Opens a port at a new loopback address: at one used before, a browser
/// could still hold another program's page (§3.2).
fn bind(random: &dyn Random) -> io::Result<TcpListener> {
    let address = loopback(random)?;
    // Not `TcpListener::bind`, which lets the address be shared with a
    // socket that is closing.
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::new(address.into(), 0))?;
    socket.listen(BACKLOG)
}

/// Connections the system holds until they are accepted.
const BACKLOG: u32 = 64;

/// A random address in 127.0.0.0/8, each of the last three bytes from 1 to
/// 254.
fn loopback(random: &dyn Random) -> io::Result<Ipv4Addr> {
    let mut address = [127, 0, 0, 0];
    for byte in address.iter_mut().skip(1) {
        // 0 and 255 are drawn again, so that every other is as likely.
        while !(1..=254).contains(byte) {
            let mut drawn = [0];
            random.fill(&mut drawn).map_err(io::Error::other)?;
            [*byte] = drawn;
        }
    }
    Ok(address.into())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use tokio::io::AsyncWriteExt;

    use super::super::owner::linux::ProcNet;
    use super::*;

    #[tokio::test]
    async fn tm_21_a_reset_connection_is_not_taken_for_the_next_from_its_port() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        // An address no other test connects from: one could take the port in
        // between.
        let socket = TcpSocket::new_v4().unwrap();
        let here = Ipv4Addr::new(127, 0, 0, 2);
        socket.bind((here, 0).into()).unwrap();
        let mut first = socket.connect(address).await.unwrap();
        let from = first.local_addr().unwrap();
        first.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        first.set_zero_linger().unwrap();
        drop(first);
        let second = TcpSocket::new_v4().unwrap();
        second.bind(from).unwrap();
        let _second = second.connect(address).await.unwrap();

        let owners: Arc<dyn OwnerLookup> = Arc::new(ProcNet);
        let me = rustix::process::geteuid().as_raw();
        assert_eq!(owners.owner(from, address), Some(me), "the second's row");
        let port = Port::Browser {
            listener,
            address,
            owners,
        };
        let connection = port.accept().await.unwrap();
        assert!(port.check(connection).await.is_none(), "the first");
        let connection = port.accept().await.unwrap();
        assert!(port.check(connection).await.is_some(), "the second");
    }
}
