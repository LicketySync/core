// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `licketysync serve`: the service from its start to its end.

use std::fmt;
use std::io;
use std::path::PathBuf;

use crate::page::Page;

#[cfg(all(test, target_os = "linux"))]
mod tests;

/// What the service says unless told otherwise.
const RUNNING: &str = "LicketySync is running.";

/// What the service is started with.
#[derive(Clone, Debug)]
#[non_exhaustive]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is one choice, and most are for the stand-in alone"
)]
pub struct ServeOptions {
    /// Where the service keeps its data.
    pub data_dir: PathBuf,
    /// The web page's files.
    pub page: Page,
    /// Whether the system's own store of passwords may keep the key to the
    /// folder keys, its prompt ask before a write key is shown, and its
    /// start at sign-in be turned on or off. Tests turn it off, so that none
    /// touches the person's or asks them.
    pub system_keys: bool,
    /// Whether the data directory comes from the record of a start by the
    /// system, and not from the command line: a restart then goes on with it,
    /// whatever the record says by then.
    pub recorded: bool,
    /// The line it says on standard error once it takes connections.
    pub running: String,
    /// Whether a made-up service stands behind the API instead of the real
    /// one.
    #[cfg(feature = "stand-in")]
    pub stand_in: bool,
    /// Whether the made-up one starts as on a new device.
    #[cfg(feature = "stand-in")]
    pub fresh: bool,
    /// Whether the made-up one starts with its key store locked, by the
    /// passphrase `stand_in::PASSPHRASE`; `fresh` goes first.
    #[cfg(feature = "stand-in")]
    pub locked: bool,
}

impl ServeOptions {
    /// The service with its data in `data_dir`, and no web page.
    #[must_use]
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            page: Page::default(),
            system_keys: true,
            recorded: false,
            running: RUNNING.to_owned(),
            #[cfg(feature = "stand-in")]
            stand_in: false,
            #[cfg(feature = "stand-in")]
            fresh: false,
            #[cfg(feature = "stand-in")]
            locked: false,
        }
    }
}

/// Why the service did not start, or ended early.
#[derive(Debug)]
#[non_exhaustive]
pub enum ServeError {
    /// Another service has this data directory.
    AlreadyRunning,
    /// Something else is where a directory of the service, or one above it,
    /// belongs, such as a link.
    NotADirectory(PathBuf),
    /// A directory of the service, or the one it would be made in, belongs to
    /// another user.
    NotOwned(PathBuf),
    /// Other users can reach into a directory of the service.
    Exposed(PathBuf),
    /// Other users can change what is in a directory that the service's would
    /// be made in.
    ExposedAbove(PathBuf),
    /// The data directory's path is too long for the socket in it.
    PathTooLong(PathBuf),
    /// The service does not run on this system yet.
    NotSupported,
    /// What the service keeps cannot be opened.
    Store(String),
    /// The key store in this data directory cannot be used: what happened and
    /// what to do.
    Keys(PathBuf, String),
    /// The record of the data directory, in this directory, is in a folder
    /// that syncs.
    SharedRecord(PathBuf),
    /// A file that LicketySync did not make has the name of one of its own in
    /// the data directory. Only `forget-this-computer` says so.
    Foreign(PathBuf),
    /// It was started as root.
    Root,
    /// Anything else.
    Io(io::Error),
}

impl fmt::Display for ServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRunning => f.write_str("LicketySync is already running."),
            Self::NotADirectory(path) => write!(
                f,
                "LicketySync needs a directory at {}, and something else is there. \
                 Move it away, then try again.",
                path.display()
            ),
            Self::NotOwned(path) => write!(
                f,
                "{} belongs to another user, so it is not safe to use. \
                 Choose another place for LicketySync's data.",
                path.display()
            ),
            Self::Exposed(path) => write!(
                f,
                "Other users can reach into {}, so it is not safe to use. \
                 Allow only yourself in, then try again.",
                path.display()
            ),
            Self::ExposedAbove(path) => write!(
                f,
                "Other users, or a group of them, can change what is in {}, so it is not safe \
                 to keep LicketySync's data there. Allow only yourself to change it \
                 (chmod go-w), or choose another place.",
                path.display()
            ),
            Self::PathTooLong(path) => write!(
                f,
                "The path {} is too long for LicketySync's data. Choose a shorter one.",
                path.display()
            ),
            Self::NotSupported => {
                f.write_str("LicketySync cannot run in the background on this system yet.")
            }
            Self::Store(why) => write!(f, "LicketySync could not open its own data: {why}."),
            Self::Keys(dir, why) => write!(f, "{why} The data folder is {}.", dir.display()),
            Self::SharedRecord(dir) => write!(
                f,
                "LicketySync keeps a note of where its data is in {}, and a folder that syncs holds \
                 that place, so others could change the note. Start LicketySync yourself with \
                 \"licketysync open\", and unlink that folder.",
                dir.display()
            ),
            Self::Foreign(path) => write!(
                f,
                "{} is not a file that LicketySync made, so nothing was erased. Look whether this \
                 is the right data folder.",
                path.display()
            ),
            Self::Root => f.write_str(
                "LicketySync does not run as root, where one mistake could change every file on \
                 this computer. Start it as yourself, without sudo.",
            ),
            Self::Io(e) => write!(f, "LicketySync could not start: {e}."),
        }
    }
}

impl std::error::Error for ServeError {}

impl From<io::Error> for ServeError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Runs the service until it is asked to stop. It has a runtime of its own,
/// so it must not be called from one.
///
/// The caller must switch the process's core dumps off first (`suites.md`
/// §4.3), and must not leave its standard error on a pipe nobody reads: the
/// log goes there, and a full pipe stops the service.
///
/// # Errors
/// [`ServeError`], when it cannot start.
#[cfg(not(unix))]
pub fn serve(_: &ServeOptions) -> Result<(), ServeError> {
    Err(ServeError::NotSupported)
}

#[cfg(unix)]
pub use unix::serve;
#[cfg(unix)]
pub(crate) use unix::{autostart, platform_keys, refuse_root};
#[cfg(target_os = "linux")]
pub(crate) use unix::{session_bus, user_bus};

#[cfg(unix)]
mod unix {
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use rustix::process::{Uid, geteuid, getuid};

    use super::{ServeError, ServeOptions};
    use crate::api::{Changes, Ending, Log, LogLine, Parts, Server};
    use crate::autostart::{Autostart, NoAutostart};
    use crate::clock::{SystemClock, SystemRandom};
    use crate::keystore::{KeyStore, NoPlatformKeys, PlatformKeys};
    use crate::network::{self, Network};
    use crate::places::Places;
    use crate::program::{Installed, Program as _};
    use crate::prompt::{Guard, NoPrompt, Prompt};
    use crate::registry::{self, Registry};
    use crate::run::RunDir;
    use crate::service::{Backend, random_secret};
    use crate::settings;
    use crate::signals::{Asked, HeldSignals};
    use crate::syncing::{NotSyncing, Syncing};

    impl From<rustix::io::Errno> for ServeError {
        fn from(e: rustix::io::Errno) -> Self {
            Self::Io(e.into())
        }
    }

    /// Runs the service until it is asked to stop, by SIGTERM, SIGINT or a
    /// client. Asked to restart, it does not return: the program in this
    /// one's place then runs in this process. It has a runtime of its own,
    /// so it must not be called from one.
    ///
    /// The caller must switch the process's core dumps off first
    /// (`suites.md` §4.3), and must not leave its standard error on a pipe
    /// nobody reads: the log goes there, and a full pipe stops the service.
    /// Threads it starts before this call need
    /// [`HeldSignals`] first.
    ///
    /// # Errors
    /// [`ServeError`], when it cannot start.
    pub fn serve(options: &ServeOptions) -> Result<(), ServeError> {
        refuse_root(getuid(), geteuid())?;
        // A program started by a handle on its file is listed by that
        // handle's number otherwise, by older kernels.
        #[cfg(target_os = "linux")]
        let _ = rustix::thread::set_name(c"licketysync");
        // Before anything is there to stop, so that no signal is lost.
        let signals = HeldSignals::new()?;
        let mut asked = signals.wait()?;
        #[cfg(all(test, target_os = "linux"))]
        let program = super::tests::program()?;
        #[cfg(not(all(test, target_os = "linux")))]
        let program = Installed::new()?;
        let program = Arc::new(program);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let ending = runtime.block_on(run(options, &mut asked, &program));
        // Whatever still runs past the time it had is left behind.
        runtime.shutdown_background();
        match ending? {
            // A signal that came during the restart asks for a stop.
            Ending::Restart if !asked.close() => {
                let data_dir = options.recorded.then_some(options.data_dir.as_path());
                Err(program.start_again(data_dir).into())
            }
            Ending::Stop | Ending::Restart => Ok(()),
        }
    }

    /// The service reaches every file its user does, so one flaw in it must
    /// not reach every file there is.
    pub(crate) fn refuse_root(real: Uid, effective: Uid) -> Result<(), ServeError> {
        if real.is_root() || effective.is_root() {
            Err(ServeError::Root)
        } else {
            Ok(())
        }
    }

    /// Whoever a folder is shared with could change a record that lies in it,
    /// and so the data directory that the system starts the service with.
    #[cfg(target_os = "linux")]
    pub(super) fn refuse_shared_record(
        options: &ServeOptions,
        files: &crate::autostart::Files,
        is_shared: impl FnOnce(&Path) -> bool,
    ) -> Result<(), ServeError> {
        let dir = files.record_dir();
        if options.recorded && is_shared(&dir) {
            Err(ServeError::SharedRecord(dir))
        } else {
            Ok(())
        }
    }

    async fn run(
        options: &ServeOptions,
        asked: &mut Asked,
        program: &Arc<Installed>,
    ) -> Result<Ending, ServeError> {
        let run_dir = RunDir::open(&options.data_dir)?;
        let random = Arc::new(SystemRandom);
        let token = random_secret(random.as_ref()).map_err(std::io::Error::other)?;
        let changes = Changes::new();
        let network = Network::start(network::Parts {
            changes: changes.clone(),
            clock: Arc::new(SystemClock),
            random: random.clone(),
            log: Box::new(|line| say(format_args!("network: {line}"))),
        });
        let backend = backend(options, &changes, &network, program.path())?;
        run_dir.write_token(&token)?;
        let server = Server::start(
            Parts {
                backend,
                changes,
                page: options.page.clone(),
                clock: Arc::new(SystemClock),
                random,
                owners: crate::api::system_owners(),
                log: Box::new(StderrLog),
                program: program.clone(),
            },
            token,
            run_dir.listen()?,
        )?;
        say(&options.running);
        let ending = tokio::select! {
            biased;
            () = asked.first() => Ending::Stop,
            ending = server.asked() => ending,
        };
        server.stop(network.stop()).await;
        match ending {
            Ending::Restart => run_dir.hand_over(),
            Ending::Stop => drop(run_dir),
        }
        Ok(ending)
    }

    fn backend(
        options: &ServeOptions,
        changes: &Changes,
        network: &Network,
        program: &Path,
    ) -> Result<Arc<dyn Backend>, ServeError> {
        #[cfg(feature = "stand-in")]
        if options.stand_in {
            use crate::stand_in::{Scene, StandIn};
            let scene = if options.fresh {
                Scene::Fresh
            } else if options.locked {
                Scene::Locked
            } else {
                Scene::Busy
            };
            let clock = Arc::new(SystemClock);
            let stand_in = Arc::new(StandIn::new(scene, clock, changes.clone()));
            tokio::spawn(stand_in.clone().run());
            return Ok(stand_in);
        }
        let set = |name| std::env::var_os(name).map(PathBuf::from);
        let mut places = Places::new(
            options.data_dir.clone(),
            set("HOME"),
            set("XDG_CONFIG_HOME"),
        );
        places.set_program(program.to_owned());
        #[cfg(target_os = "linux")]
        let start = crate::autostart::Files::own();
        #[cfg(target_os = "linux")]
        if let Ok(files) = &start {
            places.set_start(files.clone());
        }
        // Before the folders, which say whether their keys can be used.
        let platform = platform_keys(options);
        let keys = KeyStore::open(&options.data_dir, platform, Arc::new(SystemRandom))
            .map_err(|e| ServeError::Keys(options.data_dir.clone(), e.to_string()))?;
        // This crate's tests share the network with the machine they run on, so
        // none of them reaches it by starting a service.
        let syncing: Box<dyn Syncing> = if cfg!(test) {
            Box::new(NotSyncing)
        } else {
            Box::new(network.clone())
        };
        let parts = registry::Parts {
            changes: changes.clone(),
            computer: computer(),
            places,
            settings_file: settings::file::place(&options.data_dir),
            autostart: autostart(options, program),
            keys,
            clock: Arc::new(SystemClock),
            random: Arc::new(SystemRandom),
            syncing,
            guard: Guard::new(prompt(options), Arc::new(SystemClock)),
        };
        let registry = Registry::open(&options.data_dir, parts)
            .map_err(|e| ServeError::Store(e.to_string()))?;
        #[cfg(target_os = "linux")]
        if let Ok(files) = &start {
            refuse_shared_record(options, files, |dir| registry.shares(dir))?;
        }
        if let Some(trouble) = registry.settings_trouble() {
            say(format_args!("settings: {trouble}"));
        }
        Ok(Arc::new(registry))
    }

    /// The platform's keystore. This crate's tests never get the real one,
    /// whatever their options say.
    pub(crate) fn platform_keys(options: &ServeOptions) -> Box<dyn PlatformKeys> {
        #[cfg(target_os = "linux")]
        if options.system_keys
            && !cfg!(test)
            && let Some(address) = session_bus()
        {
            return Box::new(crate::keystore::SecretService::at(address));
        }
        let _ = options.system_keys;
        Box::new(NoPlatformKeys)
    }

    /// What starts the service when the person signs in, which this crate's
    /// tests never change either.
    pub(crate) fn autostart(options: &ServeOptions, program: &Path) -> Box<dyn Autostart> {
        #[cfg(target_os = "linux")]
        if options.system_keys
            && !cfg!(test)
            && let Ok(data_dir) = std::path::absolute(&options.data_dir)
            && let Some(start) = crate::autostart::SystemStart::here(program.to_owned(), data_dir)
        {
            return Box::new(start);
        }
        let _ = (options.system_keys, program);
        Box::new(NoAutostart)
    }

    /// The system's prompt, which this crate's tests never open either.
    fn prompt(options: &ServeOptions) -> Box<dyn Prompt> {
        #[cfg(target_os = "linux")]
        if options.system_keys && !cfg!(test) {
            return Box::new(crate::polkit::Polkit::default());
        }
        let _ = options.system_keys;
        Box::new(NoPrompt)
    }

    /// Where the person's session bus is.
    #[cfg(target_os = "linux")]
    pub(crate) fn session_bus() -> Option<String> {
        if let Ok(address) = std::env::var("DBUS_SESSION_BUS_ADDRESS")
            && !address.is_empty()
        {
            return Some(address);
        }
        user_bus()
    }

    /// Where the bus is that systemd has for the person, which all their
    /// sessions share.
    #[cfg(target_os = "linux")]
    pub(crate) fn user_bus() -> Option<String> {
        let run = std::env::var("XDG_RUNTIME_DIR").ok()?;
        let kind = "unix:path";
        Some(format!("{kind}={run}/bus"))
    }

    /// The computer's name, up to the first dot.
    fn computer() -> String {
        let system = rustix::system::uname();
        let name = system.nodename().to_string_lossy();
        match name.split('.').next() {
            Some(name) if !name.is_empty() => name.to_owned(),
            _ => "This computer".to_owned(),
        }
    }

    /// A line on standard error. Nobody may be listening, which stops nothing.
    fn say(line: impl std::fmt::Display) {
        let _ = writeln!(std::io::stderr(), "{line}");
    }

    /// The log, for the system's journal to take from standard error.
    struct StderrLog;

    impl Log for StderrLog {
        fn log(&self, line: &LogLine) {
            say(line);
        }
    }
}
