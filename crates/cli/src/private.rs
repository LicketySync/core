// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The way to the private listener (`spec/local-api.md` section 2). Before the
//! token is sent, the directory that holds it and the socket must be this
//! user's alone, and so must the program that answers.

use std::path::{Path, PathBuf};

use licketysync_api::Secret;

use crate::client::Dial;
use crate::failure::Failure;

/// The service of this user, found through its data directory.
pub(crate) struct Private {
    data: PathBuf,
}

impl Private {
    /// The service whose data directory is `data`.
    pub(crate) fn new(data: &Path) -> Self {
        Self {
            data: data.to_owned(),
        }
    }
}

#[cfg(unix)]
mod unix {
    use std::io::{self, Read as _};
    use std::os::fd::OwnedFd;

    use licketysync_daemon::ServeError;
    use licketysync_daemon::run::{RUN_DIR, TOKEN, check_run_dir, socket_path};
    use rustix::fs::{FileType, Mode, OFlags};
    use rustix::process::geteuid;
    use tokio::net::UnixStream;
    use zeroize::Zeroizing;

    use super::{Dial, Failure, Private, Secret};

    /// 32 bytes in base64url.
    const TOKEN_LEN: usize = 43;

    /// Whether a program runs as this user does.
    pub(super) fn is_this_user(uid: u32) -> bool {
        uid == geteuid().as_raw()
    }

    fn failed(error: impl Into<io::Error>) -> Failure {
        let error = error.into();
        match error.kind() {
            // No directory, no token or no socket; or a socket that nobody
            // listens on, left by a crash.
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => Failure::NotRunning,
            _ => Failure::Io(error),
        }
    }

    /// The same for a new connection. A service that stops or restarts closes
    /// its socket, with the connections it has not taken yet. Connecting may
    /// then fail (Linux), or the look at who listens (macOS).
    fn cut_off(error: io::Error) -> Failure {
        match error.kind() {
            io::ErrorKind::ConnectionReset | io::ErrorKind::NotConnected => Failure::Broken,
            _ => failed(error),
        }
    }

    impl Private {
        /// Opens `run/`, which must be a directory, not a link, that belongs
        /// to this user and is closed to everyone else.
        fn open_run(&self) -> Result<OwnedFd, Failure> {
            check_run_dir(&self.data).map_err(|error| match error {
                ServeError::Io(error) => failed(error),
                _ => self.unsafe_place(),
            })
        }

        fn unsafe_place(&self) -> Failure {
            Failure::said(format!(
                "Someone else could reach LicketySync's own directory {}, so nothing was sent. \
                 It must be a directory of yours that only you can open.",
                self.data.join(RUN_DIR).display()
            ))
        }
    }

    impl Dial for Private {
        type Stream = UnixStream;

        async fn dial(&self) -> Result<UnixStream, Failure> {
            self.open_run()?;
            let stream = UnixStream::connect(socket_path(&self.data))
                .await
                .map_err(cut_off)?;
            // Whoever listens is this user, or no token goes there.
            if !is_this_user(stream.peer_cred().map_err(cut_off)?.uid()) {
                return Err(self.unsafe_place());
            }
            Ok(stream)
        }

        fn token(&self) -> Result<Secret, Failure> {
            let dir = self.open_run()?;
            // Not blocking, in case it is a pipe.
            let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::RDONLY | OFlags::CLOEXEC;
            let file = rustix::fs::openat(&dir, TOKEN, flags, Mode::empty()).map_err(failed)?;
            let stat = rustix::fs::fstat(&file).map_err(failed)?;
            let regular = FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile;
            if !regular || stat.st_uid != geteuid().as_raw() {
                return Err(self.unsafe_place());
            }
            // One byte more than a token, to see that there is no more.
            let mut bytes = Zeroizing::new([0; TOKEN_LEN + 1]);
            let mut len = 0;
            let mut file = std::fs::File::from(file);
            while let Some(room) = bytes.get_mut(len..).filter(|room| !room.is_empty()) {
                match file.read(room)? {
                    0 => break,
                    read => len += read,
                }
            }
            let text = bytes
                .get(..len)
                .and_then(|text| std::str::from_utf8(text).ok());
            text.map(|text| Secret::new(text.to_owned()))
                .filter(|token| token.to_bytes().is_some())
                .ok_or_else(|| {
                    Failure::said(
                        "The file with LicketySync's token is damaged. Restart LicketySync.",
                    )
                })
        }
    }
}

/// The named pipe is still to come on Windows, and so is the service there.
#[cfg(not(unix))]
impl Dial for Private {
    type Stream = tokio::net::TcpStream;

    #[allow(clippy::unused_async_trait_impl, reason = "as on Unix")]
    async fn dial(&self) -> Result<Self::Stream, Failure> {
        Err(self.unsupported())
    }

    fn token(&self) -> Result<Secret, Failure> {
        Err(self.unsupported())
    }
}

#[cfg(not(unix))]
impl Private {
    fn unsupported(&self) -> Failure {
        Failure::said(format!(
            "LicketySync does not run on this system yet, so there is nothing in {}.",
            self.data.display()
        ))
    }
}

#[cfg(all(test, unix))]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]
mod tests {
    use std::fs;
    use std::future::poll_fn;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::os::unix::net::{UnixDatagram, UnixListener};
    use std::pin::pin;
    use std::task::Poll;

    use licketysync_daemon::run::{RUN_DIR, socket_path, token_path};

    use super::*;

    /// A data directory of a test's own, removed with it.
    struct Data(PathBuf);

    impl Data {
        /// With a `run/` as the service leaves it.
        fn new(name: &str) -> Self {
            // Semgrep's community rule flags every temp_dir(): a name others
            // can guess there can be taken first, which fails the test here.
            // nosemgrep: rust.lang.security.temp-dir.temp-dir
            let tmp = std::env::temp_dir();
            let dir = tmp.join(format!("ls-cli-{}-{name}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            fs::create_dir_all(dir.join(RUN_DIR)).unwrap();
            let data = Self(dir);
            data.mode(0o700);
            fs::write(token_path(&data.0), token().expose()).unwrap();
            data
        }

        fn mode(&self, mode: u32) {
            let run = self.0.join(RUN_DIR);
            fs::set_permissions(run, fs::Permissions::from_mode(mode)).unwrap();
        }

        fn private(&self) -> Private {
            Private::new(&self.0)
        }
    }

    impl Drop for Data {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn token() -> Secret {
        Secret::from_bytes(&[7; 32])
    }

    #[tokio::test]
    async fn tm_21_the_token_goes_only_to_a_directory_of_this_users_own() {
        let data = Data::new("mode");
        let _listener = UnixListener::bind(socket_path(&data.0)).unwrap();
        let private = data.private();
        assert_eq!(private.token().unwrap(), token());
        assert!(private.dial().await.is_ok());

        for mode in [0o750, 0o705, 0o720, 0o701] {
            data.mode(mode);
            assert!(matches!(private.token(), Err(Failure::Said(_))), "{mode:o}");
            assert!(
                matches!(private.dial().await, Err(Failure::Said(_))),
                "{mode:o}"
            );
        }
        data.mode(0o700);
    }

    #[test]
    fn tm_21_only_this_users_program_gets_the_token() {
        let own = rustix::process::geteuid().as_raw();
        assert!(unix::is_this_user(own));
        for other in [own + 1, own + 1000, u32::MAX] {
            assert!(!unix::is_this_user(other), "{other}");
        }
    }

    #[tokio::test]
    async fn tm_21_a_linked_directory_or_token_is_refused() {
        let data = Data::new("links");
        let other = Data::new("links-other");
        fs::remove_dir_all(data.0.join(RUN_DIR)).unwrap();
        symlink(other.0.join(RUN_DIR), data.0.join(RUN_DIR)).unwrap();
        assert!(matches!(data.private().token(), Err(Failure::Said(_))));
        assert!(matches!(data.private().dial().await, Err(Failure::Said(_))));

        let file = token_path(&other.0);
        fs::rename(&file, other.0.join("moved")).unwrap();
        symlink(other.0.join("moved"), &file).unwrap();
        assert!(other.private().token().is_err());
    }

    /// The bug: `restart` and `stop` failed now and then with "Something went
    /// wrong on this computer: Connection reset by peer", when they asked just
    /// as the service closed its socket.
    #[tokio::test]
    async fn a_service_that_closes_its_socket_on_a_connection_is_ending() {
        let data = Data::new("closing");
        let listener = UnixListener::bind(socket_path(&data.0)).unwrap();
        let private = data.private();
        let mut dial = pin!(private.dial());
        // It has connected, and has not looked how that went.
        let waits = poll_fn(|cx| Poll::Ready(dial.as_mut().poll(cx).is_pending())).await;
        assert!(waits);
        drop(listener);
        let failure = dial.await.err().unwrap();
        assert!(matches!(failure, Failure::Broken), "{failure}");
        assert!(failure.is_ending());
    }

    #[tokio::test]
    async fn a_socket_that_is_not_the_services_kind_is_a_failure_to_show() {
        let data = Data::new("datagram");
        let _other = UnixDatagram::bind(socket_path(&data.0)).unwrap();
        let failure = data.private().dial().await.err().unwrap();
        assert!(matches!(failure, Failure::Io(_)), "{failure}");
    }

    #[tokio::test]
    async fn a_service_that_is_not_there_is_not_running() {
        let data = Data::new("absent");
        assert!(matches!(
            data.private().dial().await,
            Err(Failure::NotRunning)
        ));
        // A socket that a crash left behind.
        drop(UnixListener::bind(socket_path(&data.0)).unwrap());
        assert!(matches!(
            data.private().dial().await,
            Err(Failure::NotRunning)
        ));
        fs::remove_dir_all(data.0.join(RUN_DIR)).unwrap();
        assert!(matches!(data.private().token(), Err(Failure::NotRunning)));
    }

    #[test]
    fn a_damaged_token_is_not_sent() {
        let data = Data::new("token");
        let long = format!("{}A", token().expose());
        for damaged in ["", "short", &"é".repeat(21), &long, &"A".repeat(4000)] {
            fs::write(token_path(&data.0), damaged).unwrap();
            assert!(matches!(data.private().token(), Err(Failure::Said(_))));
        }
    }
}
