// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The program as people run it: the service in one process and the commands
//! in others, over the real socket.

#![cfg(unix)]
#![allow(unused_crate_dependencies)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use std::fs::DirBuilder;
use std::io::{BufRead as _, BufReader};
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{Mode, OFlags};
use rustix::process::{Pid, Signal, getsid, kill_process};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{
    LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};

/// A data directory of a test's own, and the service in it.
struct Service {
    data: PathBuf,
    child: Option<Child>,
    /// One that is not this test's child.
    adopted: Option<Pid>,
}

impl Service {
    fn new(name: &str) -> Self {
        // In the system's own directory for them, since a socket's path must
        // be short.
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let tmp = std::env::temp_dir();
        let data = tmp.join(format!("ls-cli-{name}-{}", std::process::id()));
        // The service refuses a directory that others can write to.
        DirBuilder::new().mode(0o700).create(&data).unwrap();
        Self {
            data,
            child: None,
            adopted: None,
        }
    }

    /// Starts it, and waits until it says that it runs.
    fn start(&mut self) {
        let serve = licketysync(&self.data, &["serve"]);
        self.start_by(serve);
    }

    fn start_by(&mut self, mut serve: Command) {
        let mut child = serve.stderr(Stdio::piped()).spawn().unwrap();
        let lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let mut said = Vec::new();
        let running = lines.map(Result::unwrap).any(|line| {
            said.push(line);
            said.last().is_some_and(|line| line.contains("is running"))
        });
        self.child = Some(child);
        assert!(running, "the service ended before it ran: {said:?}");
    }

    /// Finds the service that a command left, to stop it at the end.
    fn adopt(&mut self) -> Pid {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let id = runtime.unwrap().block_on(async {
            let socket = self.data.join("run/api.sock");
            let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
            stream.peer_cred().unwrap().pid()
        });
        let id = Pid::from_raw(id.unwrap()).unwrap();
        self.adopted = Some(id);
        id
    }

    fn run(&self, line: &[&str]) -> Output {
        licketysync(&self.data, line).output().unwrap()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(id) = self.adopted.take() {
            let _ = kill_process(id, Signal::KILL);
        }
        let _ = std::fs::remove_dir_all(&self.data);
    }
}

/// The program with no input, no screen and nothing it could start.
fn licketysync(data: &Path, line: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_licketysync"));
    command.arg("--data-dir").arg(data).args(line);
    command.stdin(Stdio::null()).env("PATH", "/nonexistent");
    // Nor the person's own keyring.
    for name in [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
    ] {
        command.env_remove(name);
    }
    command
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn the_commands_reach_the_service_and_exit_codes_tell_scripts() {
    let mut service = Service::new("run");
    let away = service.run(&["status"]);
    assert_eq!(code(&away), 3);
    assert!(text(&away.stderr).contains("not running"));
    assert_eq!(code(&service.run(&["fly"])), 2);

    service.start();
    let second = service.run(&["serve"]);
    assert_eq!(code(&second), 1);
    assert!(text(&second.stderr).contains("already running"));
    // The system does not try again on this one.
    let by_system = service.run(&["serve", "--by-system"]);
    assert_eq!(code(&by_system), 4);

    // Nobody there to ask, so nothing is answered.
    let setup = service.run(&["setup"]);
    assert_eq!(code(&setup), 1);
    assert!(text(&setup.stdout).contains("licketysync setup --recommended"));
    let status = service.run(&["status", "--json"]);
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["service"]["setup_answered"], false);

    assert_eq!(code(&service.run(&["setup", "--recommended"])), 0);
    let list = service.run(&["settings", "list", "--json"]);
    let list: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list["setup"]["answered"], true);

    // The link signs in, so without a terminal it is nowhere. No browser: a
    // Mac has one for every program.
    let open = service.run(&["open", "--no-browser"]);
    assert_eq!(code(&open), 1);
    assert!(!text(&[open.stdout, open.stderr].concat()).contains("code="));

    let mut child = service.child.take().unwrap();
    kill_process(Pid::from_child(&child), Signal::TERM).unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(code(&service.run(&["status"])), 3);
}

/// In a network of its own, which has no other device, so that the test meets
/// none of the person's.
#[cfg(target_os = "linux")]
#[test]
fn an_added_folder_makes_the_service_listen_for_other_devices() {
    const ALONE: [&str; 3] = ["--user", "--map-current-user", "--net"];
    let unshare = "/usr/bin/unshare";
    let mut can = Command::new(unshare);
    let can = can.args(ALONE).arg("/usr/bin/true").status();
    let can = can.is_ok_and(|status| status.success());
    if !can {
        let required = std::env::var_os("LICKETYSYNC_REQUIRE_NS").is_some_and(|v| !v.is_empty());
        assert!(!required, "there are no network namespaces here");
        return;
    }
    let mut service = Service::new("listen");
    // The folder's place; removed with it.
    let home = Service::new("listen-home");
    let program = licketysync(&service.data, &["serve"]);
    let mut serve = Command::new(unshare);
    serve.args(ALONE).arg(program.get_program());
    serve.args(program.get_args()).env_clear();
    serve.env("PATH", "/nonexistent").env("HOME", &home.data);
    service.start_by(serve);
    let id = service.child.as_ref().unwrap().id();
    // Each socket's local port, in hexadecimal.
    let listens = || {
        let port = format!(":{:04X} ", 17962);
        ["udp", "tcp"].map(|kind| {
            let sockets = std::fs::read_to_string(format!("/proc/{id}/net/{kind}"));
            sockets.unwrap().contains(&port)
        })
    };

    let mut typed = Typed::new(&service.data, &["key", "passphrase"]);
    for question in ["The new passphrase: ", "again: "] {
        typed.wait_for(question);
        typed.write("p\n");
    }
    assert_eq!(typed.end(), 0, "{}", typed.shown);
    let setup = service.run(&["setup", "--recommended"]);
    assert_eq!(code(&setup), 0, "{}", text(&setup.stderr));
    assert_eq!(listens(), [false; 2]);
    let place = home.data.join("Photos");
    let place = place.to_str().unwrap();
    let added = service.run(&["folder", "add", place, "--create", "--yes"]);
    assert_eq!(code(&added), 0, "{}", text(&added.stderr));
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while listens() != [true; 2] {
        assert!(std::time::Instant::now() < end, "it does not listen");
        std::thread::yield_now();
    }
}

/// The kernel gives the files of a process that leaves no core dump to root.
#[cfg(target_os = "linux")]
#[test]
fn tm_6_the_program_leaves_no_core_dump() {
    use std::os::unix::fs::MetadataExt as _;

    if rustix::process::geteuid().is_root() {
        return;
    }
    let mut service = Service::new("core");
    service.start();
    let id = service.child.as_ref().unwrap().id();
    let owner = std::fs::metadata(format!("/proc/{id}/status"))
        .unwrap()
        .uid();
    assert_ne!(owner, rustix::process::geteuid().as_raw());
}

/// The service that `open` starts goes on by itself.
#[test]
fn open_starts_a_service_that_outlives_it_and_its_terminal() {
    let mut service = Service::new("open");
    let open = service.run(&["open", "--no-browser"]);
    // Only the link had nowhere to go.
    assert_eq!(code(&open), 1);
    assert!(text(&open.stderr).contains("in a terminal only"));
    let id = service.adopt();
    assert_eq!(getsid(Some(id)).unwrap(), id);
    assert_eq!(code(&service.run(&["status"])), 0);
    // Another one that `open` would start says that it is not needed.
    assert_eq!(code(&service.run(&["serve", "--background"])), 4);
}

/// A terminal with a command at a hidden question.
struct Typed {
    ours: OwnedFd,
    /// Kept open, to see what the command leaves behind.
    theirs: OwnedFd,
    child: Child,
    shown: String,
    /// What the terminal was like before.
    before: Termios,
}

impl Typed {
    fn new(data: &Path, line: &[&str]) -> Self {
        let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&ours).unwrap();
        unlockpt(&ours).unwrap();
        let name = ptsname(&ours, Vec::new()).unwrap();
        let flags = OFlags::RDWR | OFlags::NOCTTY;
        let theirs = rustix::fs::open(name.as_c_str(), flags, Mode::empty()).unwrap();
        let before = tcgetattr(&theirs).unwrap();
        let end = || Stdio::from(theirs.try_clone().unwrap());
        let mut command = licketysync(data, line);
        let child = command.stdin(end()).stdout(end()).stderr(end()).spawn();
        Self {
            ours,
            child: child.unwrap(),
            theirs,
            shown: String::new(),
            before,
        }
    }

    /// Reads until the terminal shows `text`, which must come after what was
    /// waited for before.
    fn wait_for(&mut self, text: &str) {
        let mut piece = [0; 512];
        loop {
            if let Some(at) = self.shown.find(text) {
                self.shown.drain(..at + text.len());
                return;
            }
            let mut polled = [PollFd::new(&self.ours, PollFlags::IN)];
            let patience = rustix::event::Timespec {
                tv_sec: 30,
                tv_nsec: 0,
            };
            let ready = poll(&mut polled, Some(&patience)).unwrap();
            assert_eq!(ready, 1, "no \"{text}\" after: {}", self.shown);
            let read = rustix::io::read(&self.ours, &mut piece).unwrap();
            self.shown
                .push_str(&String::from_utf8_lossy(&piece[..read]));
        }
    }

    fn write(&self, text: &str) {
        let mut rest = text.as_bytes();
        while !rest.is_empty() {
            let written = rustix::io::write(&self.ours, rest).unwrap();
            rest = &rest[written..];
        }
    }

    /// Types with the echo on, which shows that the text has arrived: a
    /// terminal takes it a moment after the write. Then all is as before.
    fn write_and_see(&mut self, text: &str) {
        let hidden = self.modes();
        let mut shown = hidden.clone();
        shown.local_modes.insert(LocalModes::ECHO);
        tcsetattr(&self.theirs, OptionalActions::Now, &shown).unwrap();
        self.write(text);
        self.wait_for(text);
        tcsetattr(&self.theirs, OptionalActions::Now, &hidden).unwrap();
        assert!(!self.echoes());
    }

    fn modes(&self) -> Termios {
        tcgetattr(&self.theirs).unwrap()
    }

    fn echoes(&self) -> bool {
        self.modes().local_modes.contains(LocalModes::ECHO)
    }

    /// Whether the next program that reads the terminal would find anything.
    fn has_input(&self) -> bool {
        let mut polled = [PollFd::new(&self.theirs, PollFlags::IN)];
        let now = rustix::event::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        poll(&mut polled, Some(&now)).unwrap() > 0
    }

    fn end(&mut self) -> i32 {
        self.child.wait().unwrap().code().unwrap()
    }
}

impl Drop for Typed {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn tm_6_a_pasted_secret_is_not_shown_and_nothing_of_it_is_left_for_the_shell() {
    let mut service = Service::new("paste");
    service.start();
    let mut typed = Typed::new(&service.data, &["key", "passphrase"]);
    let suspend = SpecialCodeIndex::VSUSP;
    let before = typed.before.special_codes[suspend];
    typed.wait_for("The new passphrase: ");
    assert!(!typed.echoes());
    assert_ne!(typed.modes().special_codes[suspend], before);
    typed.write("abandon\nability\nable\n");
    // What came after the first line did not answer this one.
    typed.wait_for("again: ");
    assert!(!typed.has_input() && !typed.echoes());
    typed.write("another\nzoo\nzone\n");
    typed.wait_for("not the same");
    assert_eq!(typed.end(), 1);
    assert!(typed.echoes() && !typed.has_input());
    assert_eq!(typed.modes().special_codes[suspend], before);
    assert!(!typed.shown.contains("zoo"));
}

#[test]
fn a_signal_at_a_hidden_question_gives_the_terminal_back() {
    let mut service = Service::new("signal");
    service.start();
    for signal in [Signal::INT, Signal::TERM, Signal::HUP, Signal::QUIT] {
        let mut typed = Typed::new(&service.data, &["key", "passphrase"]);
        typed.wait_for("The new passphrase: ");
        assert!(!typed.echoes());
        typed.write_and_see("half a sec");
        kill_process(Pid::from_child(&typed.child), signal).unwrap();
        assert_eq!(typed.end(), 128 + signal.as_raw());
        assert!(typed.echoes(), "{signal:?}");
        // The line begun there is gone too.
        typed.write("\n");
        let mut line = [0; 64];
        assert_eq!(rustix::io::read(&typed.theirs, &mut line).unwrap(), 1);
    }
}

#[test]
fn the_service_restarts_and_stops_by_command() {
    let mut service = Service::new("again");
    // None runs: there is nothing to restart, and nothing left to stop.
    assert_eq!(code(&service.run(&["restart"])), 3);
    assert_eq!(code(&service.run(&["stop"])), 0);
    service.start();
    let token = || std::fs::read(service.data.join("run/token")).unwrap();
    let before = token();
    let restart = service.run(&["restart"]);
    let said = text(&restart.stderr);
    if cfg!(target_os = "linux") {
        assert_eq!(code(&restart), 0, "{said}");
        assert_ne!(token(), before);
    } else {
        // It says that it cannot, and runs on.
        assert_eq!(code(&restart), 1, "{said}");
        assert!(
            said.contains("cannot restart itself on this system"),
            "{said}"
        );
        assert_eq!(token(), before);
    }
    assert_eq!(code(&service.run(&["status"])), 0);

    let stop = service.run(&["stop"]);
    assert_eq!(code(&stop), 0, "{}", text(&stop.stderr));
    assert_eq!(code(&service.run(&["status"])), 3);
    let mut child = service.child.take().unwrap();
    assert!(child.wait().unwrap().success(), "one process all along");
}
