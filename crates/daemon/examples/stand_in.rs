// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The service with a made-up backend, and a link to sign in with:
//! `cargo run -p licketysync-daemon --features stand-in --example stand_in --
//! --data-dir DIR [--page DIR] [--fresh | --locked | --real]`. With `--real`
//! the real backend stands behind the API, with real folders below `$HOME`, but
//! neither the person's keyring nor the system's prompt: its key store has the
//! passphrase this prints. Without a page there is no link.

#![allow(clippy::print_stdout, clippy::print_stderr, unused_crate_dependencies)]

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;

    use licketysync_daemon::page::Page;
    use licketysync_daemon::{ServeOptions, run, serve};

    no_core_dumps()?;
    let mut data_dir = None;
    let mut page = Page::default();
    let mut fresh = false;
    let mut locked = false;
    let mut real = false;
    // nosemgrep: rust.lang.security.args.args
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => data_dir = args.next().map(PathBuf::from),
            "--page" => page = Page::read(&PathBuf::from(args.next().unwrap_or_default()))?,
            "--fresh" => fresh = true,
            "--locked" => locked = true,
            "--real" => real = true,
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    let mut options = ServeOptions::new(data_dir.ok_or("--data-dir DIR is needed")?);
    options.page = page;
    options.stand_in = !real;
    options.system_keys = !real;
    options.fresh = fresh;
    options.locked = locked;
    if locked || real {
        println!("passphrase: {}", licketysync_daemon::stand_in::PASSPHRASE);
    }

    // Before the thread below starts, which would else take them.
    let _held = licketysync_daemon::signals::HeldSignals::new()?;
    let socket = run::socket_path(&options.data_dir);
    let token = run::token_path(&options.data_dir);
    println!("socket: {}\ntoken:  {}", socket.display(), token.display());
    std::thread::spawn(move || {
        let post = |path: &str, body: &str| -> Result<String, Box<dyn std::error::Error>> {
            // Until the service listens.
            let mut stream = loop {
                match UnixStream::connect(&socket) {
                    Ok(stream) => break stream,
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
                }
            };
            write!(
                stream,
                "POST /api/v1/{path} HTTP/1.1\r\nhost: licketysync\r\n\
                 authorization: Bearer {}\r\ncontent-type: application/json\r\n\
                 connection: close\r\ncontent-length: {}\r\n\r\n{body}",
                std::fs::read_to_string(&token)?,
                body.len()
            )?;
            let mut answer = String::new();
            stream.read_to_string(&mut answer)?;
            let (_, body) = answer.split_once("\r\n\r\n").ok_or("no answer")?;
            Ok(body.to_owned())
        };
        let ask = || -> Result<(), Box<dyn std::error::Error>> {
            if real {
                let passphrase = licketysync_daemon::stand_in::PASSPHRASE;
                // Refused, and so left as it is, in a directory used before.
                post(
                    "key-store/passphrase",
                    &format!("{{\"new\":\"{passphrase}\"}}"),
                )?;
            }
            let code = post("sign-in-codes", "{}")?;
            let code: licketysync_api::session::SignInCode = serde_json::from_str(&code)?;
            println!("open within a minute: {}", code.link().expose());
            Ok(())
        };
        if let Err(e) = { ask }() {
            eprintln!("no sign-in link: {e}");
        }
    });
    Ok(serve(&options)?)
}

/// As every program that serves must first (`suites.md` §4.3).
#[cfg(unix)]
fn no_core_dumps() -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let none = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        setrlimit(Resource::Core, none)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn main() {
    println!("The service does not run on this system yet.");
}
