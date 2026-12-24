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
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use licketysync_api::session::SignInCode;
use nix::sys::signal::{SigSet, Signal};
use nix::unistd::execv;
use rustix::process::{DumpableBehavior, Pid, kill_process, set_dumpable_behavior};

use super::{RUNNING, ServeError, ServeOptions, serve};
use crate::api::tests::{TestDir, small_page};
use crate::run::{socket_path, token_path};
use crate::signals::HeldSignals;

/// Set for the process that is the service, to its data directory.
const SERVICE: &str = "LICKETYSYNC_TEST_SERVICE";

/// The service in this directory, without the person's own keystore.
fn options(data: &Path) -> ServeOptions {
    let mut options = ServeOptions::new(PathBuf::from(data));
    options.system_keys = false;
    options.page = small_page();
    options
}

/// The service's process, which ends with the test also when that fails.
struct Service(Child);

impl Drop for Service {
    fn drop(&mut self) {
        // It fails when the process has ended.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// This test's binary again, as the service; answers once it runs.
fn start(test: &str, data: &Path) -> Service {
    // Here it only names this test's own binary, to start again.
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test])
        .env(SERVICE, data)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut service = Service(child);
    let mut lines = BufReader::new(service.0.stderr.as_mut().unwrap()).lines();
    assert!(lines.any(|line| line.unwrap() == RUNNING));
    service
}

/// The service in the process [`start`] made; nothing in the test's own.
fn be_the_service() -> bool {
    let Some(data) = std::env::var_os(SERVICE) else {
        return false;
    };
    begin_with_held_signals();
    // As the program does, so that no other process reads the keys in it.
    set_dumpable_behavior(DumpableBehavior::NotDumpable).unwrap();
    serve(&options(Path::new(&data))).unwrap();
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

fn ends_by(signal: rustix::process::Signal, mut service: Service, data: &Path) {
    kill_process(Pid::from_child(&service.0), signal).unwrap();
    assert!(service.0.wait().unwrap().success());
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

    let token = std::fs::read_to_string(token_path(&data)).unwrap();
    let socket = UnixStream::connect(socket_path(&data)).unwrap();
    let answer = ask(
        socket,
        &format!(
            "POST /api/v1/sign-in-codes HTTP/1.1\r\nhost: licketysync\r\nconnection: close\r\n\
             authorization: Bearer {}\r\ncontent-type: application/json\r\n\
             content-length: 2\r\n\r\n{{}}",
            token.trim()
        ),
    );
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
