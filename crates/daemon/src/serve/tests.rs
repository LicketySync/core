// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The service as a process of its own: its start, both listeners with the
//! system's own owner lookup, and its end by a signal.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code"
)]

use std::ffi::CString;
use std::io::{self, BufRead, BufReader, Lines, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Stdio};

use licketysync_api::session::SignInCode;
use nix::sys::signal::{SigSet, Signal};
use nix::unistd::execv;
use rustix::process::{DumpableBehavior, Pid, Uid, getpid, kill_process, set_dumpable_behavior};

use super::unix::{refuse_root, refuse_shared_record};
use super::{RUNNING, ServeError, ServeOptions, serve};
use crate::api::tests::{TestDir, small_page};
use crate::forget::{Erased, Forgetting};
use crate::network::tests::run_in_namespace;
use crate::program::Installed;
use crate::run::{socket_path, token_path};
use crate::signals::HeldSignals;

/// Set for the process that is the service, to its data directory.
const SERVICE: &str = "LICKETYSYNC_TEST_SERVICE";
/// Set for that process to the directory below which its program has to be
/// safe: a test's own directory is in one that everybody can write to.
const TOP: &str = "LICKETYSYNC_TEST_TOP";

/// Set for a service that the system started: its data directory comes from
/// the record.
const RECORDED: &str = "LICKETYSYNC_TEST_RECORDED";

/// The program of a service that a test runs.
pub(super) fn program() -> io::Result<Installed> {
    let top = std::env::var_os(TOP).unwrap_or_else(|| "/".into());
    Installed::below(top.into())
}

/// The service in this directory, without the person's own keystore.
fn options(data: &Path) -> ServeOptions {
    let mut options = ServeOptions::new(PathBuf::from(data));
    options.system_keys = false;
    options.page = small_page();
    options
}

/// The service's process, which ends with the test also when that fails.
struct Service {
    child: Child,
    said: Lines<BufReader<ChildStderr>>,
}

impl Service {
    /// The number of the file it runs, once it says that it runs.
    fn runs(&mut self) -> u64 {
        let mut file = None;
        for line in &mut self.said {
            let line = line.unwrap();
            if let Some(number) = line.strip_prefix(FILE) {
                file = number.parse().ok();
            }
            if line == RUNNING {
                return file.unwrap();
            }
        }
        panic!("the service ended");
    }
}

/// What it says before the number of the file it runs.
const FILE: &str = "file: ";

impl Drop for Service {
    fn drop(&mut self) {
        // It fails when the process has ended.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// This test's binary again, as the service; answers once it runs.
fn start(test: &str, data: &Path) -> Service {
    // Here it only names this test's own binary, to start again.
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let this = std::env::current_exe().unwrap();
    let mut service = start_from(&this, Path::new("/"), test, data);
    service.runs();
    service
}

/// The same binary at another place, below `top`.
fn start_from(program: &Path, top: &Path, test: &str, data: &Path) -> Service {
    start_with(Command::new(program), top, test, data)
}

fn start_with(mut program: Command, top: &Path, test: &str, data: &Path) -> Service {
    let mut child = program
        .args(["--exact", test])
        .env(SERVICE, data)
        .env(TOP, top)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let said = BufReader::new(child.stderr.take().unwrap()).lines();
    Service { child, said }
}

/// The service in the process [`start`] made; nothing in the test's own.
fn be_the_service() -> bool {
    let Some(data) = std::env::var_os(SERVICE) else {
        return false;
    };
    begin_with_held_signals();
    // As the program does, so that no other process reads the keys in it.
    set_dumpable_behavior(DumpableBehavior::NotDumpable).unwrap();
    let file = std::fs::metadata("/proc/self/exe").unwrap().ino();
    say(&format!("{FILE}{file}"));
    let mut options = options(Path::new(&data));
    options.recorded = std::env::var_os(RECORDED).is_some();
    serve(&options).unwrap();
    true
}

/// Starts this process over with the signals held back in its first thread,
/// as a program's `main` has them: the test harness has threads of its own,
/// which would take them.
fn begin_with_held_signals() {
    if SigSet::thread_get_mask().unwrap().contains(Signal::SIGTERM) {
        return;
    }
    let _held = HeldSignals::new().unwrap();
    // Only to start itself again with them.
    // nosemgrep: rust.lang.security.args.args
    let args: Vec<_> = std::env::args()
        .map(|arg| CString::new(arg).unwrap())
        .collect();
    execv(args.first().unwrap(), &args).unwrap();
}

/// Asks once and answers everything that came back.
fn ask(mut stream: impl Read + Write, request: &str) -> String {
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

/// Writes a line where the test that started this process reads it.
fn say(line: &str) {
    let mut to = io::stderr();
    to.write_all(line.as_bytes()).unwrap();
    to.write_all(b"\n").unwrap();
}

/// Asks the private listener for `route` with an empty request.
fn post(data: &Path, route: &str) -> String {
    let socket = UnixStream::connect(socket_path(data)).unwrap();
    ask(socket, &format!("{}{{}}", head(data, "POST", route, "")))
}

/// What a request to the private listener begins with; its body is two bytes.
fn head(data: &Path, method: &str, route: &str, more: &str) -> String {
    let token = std::fs::read_to_string(token_path(data)).unwrap();
    format!(
        "{method} /api/v1/{route} HTTP/1.1\r\nhost: licketysync\r\nconnection: close\r\n\
         authorization: Bearer {}\r\ncontent-type: application/json\r\n{more}\
         content-length: 2\r\n\r\n",
        token.trim()
    )
}

/// What the service says of itself.
fn status(data: &Path) -> String {
    let socket = UnixStream::connect(socket_path(data)).unwrap();
    let head = head(data, "GET", "service", "");
    ask(
        socket,
        &head.replace("content-length: 2", "content-length: 0"),
    )
}

fn ends_by(signal: rustix::process::Signal, mut service: Service, data: &Path) {
    kill_process(Pid::from_child(&service.child), signal).unwrap();
    has_ended(&mut service, data);
}

fn has_ended(service: &mut Service, data: &Path) {
    assert!(service.child.wait().unwrap().success());
    assert!(!socket_path(data).exists());
    assert!(!token_path(data).exists());
}

#[test]
fn the_service_serves_both_listeners_and_ends_on_sigterm() {
    if be_the_service() {
        return;
    }
    let dir = TestDir::new();
    let data = dir.0.join("data");
    let test = "serve::tests::the_service_serves_both_listeners_and_ends_on_sigterm";
    let child = start(test, &data);

    let again = serve(&options(&data));
    assert!(matches!(again, Err(ServeError::AlreadyRunning)));

    let answer = post(&data, "sign-in-codes");
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    let (_, body) = answer.split_once("\r\n\r\n").unwrap();
    let code: SignInCode = serde_json::from_str(body).unwrap();

    // The kernel's table, read by a process that others may not look into,
    // names this one's user as the owner of the connection.
    let at = format!("{}:{}", code.address, code.port);
    let request = format!("GET / HTTP/1.1\r\nhost: {at}\r\nconnection: close\r\n\r\n");
    let answer = ask(TcpStream::connect(&at).unwrap(), &request);
    assert!(answer.ends_with("<p>page"), "{answer}");

    ends_by(rustix::process::Signal::TERM, child, &data);
    assert!(TcpStream::connect(&at).is_err());
}

#[test]
fn the_service_ends_on_sigint_and_starts_again() {
    if be_the_service() {
        return;
    }
    let dir = TestDir::new();
    let data = dir.0.join("data");
    let test = "serve::tests::the_service_ends_on_sigint_and_starts_again";
    ends_by(rustix::process::Signal::INT, start(test, &data), &data);
    ends_by(rustix::process::Signal::INT, start(test, &data), &data);
}

#[test]
fn the_service_ends_when_a_client_says_so() {
    if be_the_service() {
        return;
    }
    let dir = TestDir::new();
    let data = dir.0.join("data");
    let mut service = start(
        "serve::tests::the_service_ends_when_a_client_says_so",
        &data,
    );
    let answer = post(&data, "service/stop");
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    has_ended(&mut service, &data);
}

/// Whatever a service comes to make in its data directory has to go with it
/// (`spec/local-api.md` §7.1.2): a new file needs a line in the erasure.
#[test]
fn what_a_service_leaves_is_forgotten_whole() {
    if be_the_service() {
        return;
    }
    let dir = TestDir::new();
    let data = dir.0.join("data");
    let test = "serve::tests::what_a_service_leaves_is_forgotten_whole";
    let mut service = start(test, &data);
    assert!(matches!(
        Forgetting::begin(&options(&data)),
        Err(ServeError::AlreadyRunning)
    ));
    // Killed, it cleans nothing up.
    service.child.kill().unwrap();
    service.child.wait().unwrap();
    assert!(token_path(&data).exists() && data.join("service.db").exists());

    let there = Forgetting::begin(&options(&data)).unwrap().unwrap();
    assert_eq!(there.erase(), Erased::default());
    assert!(!data.exists());
    assert!(Forgetting::begin(&options(&data)).unwrap().is_none());
}

#[test]
fn tm_29_a_restart_runs_the_program_that_is_there_now() {
    if be_the_service() {
        return;
    }
    let dir = TestDir::new();
    let data = dir.0.join("data");
    let program = dir.0.join("licketysync");
    let number = || std::fs::metadata(&program).unwrap().ino();
    // Whole and by a new name, as a package manager does.
    let new = dir.0.join("new");
    let put = || std::fs::rename(&new, &program).unwrap();
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let this = std::env::current_exe().unwrap();
    let install = || {
        std::fs::copy(&this, &new).unwrap();
        only_mine(&new);
        put();
        number()
    };
    let restart = |service: &mut Service| {
        let token = std::fs::read(token_path(&data)).unwrap();
        let answer = post(&data, "service/restart");
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        let runs = service.runs();
        assert_ne!(std::fs::read(token_path(&data)).unwrap(), token);
        assert!(service.child.try_wait().unwrap().is_none(), "one process");
        // The thread that serves has the name: the first one, but for a test.
        let threads = std::fs::read_dir(format!("/proc/{}/task", service.child.id())).unwrap();
        let mut names = threads.map(|at| std::fs::read_to_string(at.unwrap().path().join("comm")));
        assert!(names.any(|name| name.is_ok_and(|name| name == "licketysync\n")));
        runs
    };

    let first = install();
    let test = "serve::tests::tm_29_a_restart_runs_the_program_that_is_there_now";
    let mut service = start_from(&program, &dir.0, test, &data);
    assert_eq!(service.runs(), first);
    assert_eq!(restart(&mut service), first, "without an update");
    // The same version installed again: no update, and none is missed after.
    std::fs::copy(&program, &new).unwrap();
    only_mine(&new);
    let time = std::fs::metadata(&program).unwrap().modified().unwrap();
    let file = std::fs::File::options().write(true).open(&new).unwrap();
    file.set_modified(time).unwrap();
    drop(file);
    put();
    for _ in 0..2 {
        assert_eq!(restart(&mut service), first);
    }
    let second = install();
    assert_ne!(first, second);
    assert_eq!(restart(&mut service), second);
    // One that the system cannot run: the one that runs goes on.
    std::fs::write(&new, "no program").unwrap();
    std::fs::set_permissions(&new, std::fs::metadata(&this).unwrap().permissions()).unwrap();
    only_mine(&new);
    put();
    for _ in 0..2 {
        assert_eq!(restart(&mut service), second);
        // Which also keeps it from being tried again and again.
        assert!(status(&data).contains("\"update\":\"failed\""));
    }
    // What repairs it is noticed all the same.
    let third = install();
    assert_eq!(restart(&mut service), third);
    ends_by(rustix::process::Signal::TERM, service, &data);
}

/// The record may lead elsewhere by then, or be gone.
#[test]
fn a_restart_goes_on_with_the_data_directory_of_the_record() {
    if be_the_service() {
        return;
    }
    let dir = TestDir::new();
    let data = dir.0.join("data");
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let mut this = Command::new(std::env::current_exe().unwrap());
    this.env(RECORDED, "");
    let test = "serve::tests::a_restart_goes_on_with_the_data_directory_of_the_record";
    let mut service = start_with(this, Path::new("/"), test, &data);
    service.runs();
    let answer = post(&data, "service/restart");
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    // The test's own binary knows no such argument, and says so.
    // Without it, it is the service again, which never ends by itself.
    let ends = |line: &String| line != RUNNING;
    let said: Vec<_> = service
        .said
        .by_ref()
        .map(Result::unwrap)
        .take_while(ends)
        .collect();
    assert!(
        said.iter().any(|line| line.contains("data-dir")),
        "{said:?}"
    );
    assert!(!service.child.wait().unwrap().success());
}

#[test]
fn tm_29_a_record_in_a_folder_stops_a_start_by_the_system() {
    let dir = TestDir::new();
    let files = crate::autostart::Files::at(dir.0.clone());
    let mut options = options(&dir.0);
    // One that the person started does not read it.
    refuse_shared_record(&options, &files, |_| true).unwrap();
    options.recorded = true;
    refuse_shared_record(&options, &files, |_| false).unwrap();
    let is_it = |at: &Path| at == files.record_dir();
    let refused = refuse_shared_record(&options, &files, is_it);
    assert!(matches!(refused, Err(ServeError::SharedRecord(at)) if at == files.record_dir()));
}

#[test]
fn a_service_told_to_end_while_it_restarts_ends() {
    if be_the_service() {
        return;
    }
    let dir = TestDir::new();
    let data = dir.0.join("data");
    let test = "serve::tests::a_service_told_to_end_while_it_restarts_ends";
    let mut service = start(test, &data);
    // A request at work, which holds up the restart.
    let mut slow = UnixStream::connect(socket_path(&data)).unwrap();
    let head = head(&data, "POST", "checks", "expect: 100-continue\r\n");
    slow.write_all(head.as_bytes()).unwrap();
    let mut answer = [0; 12];
    slow.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"HTTP/1.1 100");
    let answer = post(&data, "service/restart");
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    kill_process(
        Pid::from_child(&service.child),
        rustix::process::Signal::TERM,
    )
    .unwrap();
    slow.write_all(b"{}").unwrap();
    // Until the process has ended, or runs again.
    let runs = service.said.any(|line| line.unwrap() == RUNNING);
    assert!(!runs);
    assert!(service.child.wait().unwrap().success());
}

/// Takes the right to change a file from everybody else.
fn only_mine(file: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// In a process of its own, all of whose threads hold the signals back.
#[test]
fn a_signal_during_a_restart_waits_for_the_next_program() {
    let test = "serve::tests::a_signal_during_a_restart_waits_for_the_next_program";
    if std::env::var_os(SERVICE).is_none() {
        // nosemgrep: rust.lang.security.current-exe.current-exe
        let mut command = Command::new(std::env::current_exe().unwrap());
        let ran = command.args(["--exact", test]).env(SERVICE, "").output();
        let ran = ran.unwrap();
        assert!(
            ran.status.success(),
            "{}",
            String::from_utf8_lossy(&ran.stdout)
        );
        return;
    }
    begin_with_held_signals();
    let held = HeldSignals::new().unwrap();
    assert!(!held.wait().unwrap().close(), "none came");
    kill_process(getpid(), rustix::process::Signal::TERM).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut next = held.wait().unwrap();
    runtime.block_on(next.first());
    assert!(next.close(), "it stops what would start again");
}

#[test]
fn the_service_does_not_run_as_root() {
    let [root, person] = [0, 1000].map(Uid::from_raw);
    for (real, effective) in [(root, root), (person, root), (root, person)] {
        let refused = refuse_root(real, effective).unwrap_err();
        assert!(refused.to_string().contains("without sudo"));
    }
    refuse_root(person, person).unwrap();
    if !run_in_namespace("serve::tests::the_service_does_not_run_as_root") {
        return;
    }
    let dir = TestDir::new();
    // Where it could not run either, so that this test ends.
    let data = dir.0.join("file");
    std::fs::write(&data, "").unwrap();
    assert!(matches!(serve(&options(&data)), Err(ServeError::Root)));
}
