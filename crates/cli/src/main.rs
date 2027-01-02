// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `licketysync` command line: a client of the service's local API
//! (`spec/local-api.md`), and the program that runs the service.
//!
//! - [`args`]: what is typed.
//! - [`private`] and [`client`]: the way to the service, and its requests.
//! - [`console`], [`hidden`] and [`text`]: the terminal, typing unseen, and
//!   what may reach it (TM-20).
//! - [`app`]: what the commands share; [`setup`], [`sign_in`], [`folders`], [`look`],
//!   [`open`] and [`forget`] are the commands.
//! - `page`: the web page inside the program.
//!
//! A key or passphrase is never an argument: other users can read a command
//! line, and shells keep it.

// The command line is the one crate that talks to a terminal on purpose.
#![allow(clippy::print_stdout, clippy::print_stderr)]

mod app;
mod args;
mod client;
mod console;
mod desktop;
mod failure;
mod firewall;
mod folders;
mod forget;
mod hidden;
mod look;
mod open;
#[cfg(unix)]
mod page;
mod private;
mod restart;
mod setup;
mod sign_in;
#[cfg(test)]
mod tests;
mod text;

// Only for manuals.rs.
#[cfg(test)]
use {clap_complete as _, clap_mangen as _};

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(unix)]
use licketysync_daemon::page::Page;
use licketysync_daemon::run::default_data_dir;
use licketysync_daemon::{ServeError, ServeOptions};

use app::App;
use args::{Options, Task};
use client::{Client, Dial};
use console::{Console, Terminal};
use desktop::ThisComputer;
use failure::Failure;
use private::Private;

fn main() -> ExitCode {
    if let Err(error) = no_core_dumps() {
        eprintln!("LicketySync could not keep your keys out of crash reports: {error}.");
        return ExitCode::FAILURE;
    }
    // Semgrep's community rule flags every std::env::args(): argv[0], the
    // program name, can be set to anything by the caller. It is shown in no
    // text and decides nothing.
    // nosemgrep: rust.lang.security.args-os.args-os
    let args: Vec<OsString> = std::env::args_os().collect();
    let options = match args::parse(&args) {
        Ok(options) => options,
        Err(error) => {
            return ExitCode::from(explain(&mut Terminal, &error));
        }
    };
    let json = options.json;
    let Err(failure) = run(options) else {
        return ExitCode::SUCCESS;
    };
    report(&mut Terminal, &failure, json);
    ExitCode::from(failure.code())
}

/// Prints the help that was asked for, or what is wrong with what was typed,
/// which may hold a file's name. Gives the exit code.
fn explain(console: &mut impl Console, error: &clap::Error) -> u8 {
    let code = u8::try_from(error.exit_code()).unwrap_or(2);
    let text = error.to_string();
    let said = text.lines().try_for_each(|line| {
        if code == 0 {
            console.line(line)
        } else {
            console.note(line)
        }
    });
    // There is nowhere to say that it cannot be printed.
    drop(said);
    code
}

/// Says what went wrong; with `--json` the service's own error is an answer
/// too.
fn report(console: &mut impl Console, failure: &Failure, json: bool) {
    let said = match failure {
        Failure::Found => Ok(()),
        failure if failure.is_unheard() => Ok(()),
        Failure::Refused { raw, .. } if json => {
            console.json(std::str::from_utf8(raw).unwrap_or_default())
        }
        failure => console.note(&failure.to_string()),
    };
    // A terminal that is gone cannot be told.
    drop(said);
}

/// Keys pass through this program, so a crash leaves none on the disk
/// (`suites.md` 4.3). On Linux a limit on the size would not reach a program
/// that takes the dumps, so the process is made one that has none.
#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps, reason = "as on Unix"))]
fn no_core_dumps() -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    }
    #[cfg(all(unix, not(target_os = "linux")))]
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

fn run(mut options: Options) -> Result<(), Failure> {
    let by_system = matches!(
        options.command,
        Task::Serve {
            by_system: true,
            ..
        }
    );
    // One that is given wins, as after a restart.
    let recorded = by_system && options.data_dir.is_none();
    if recorded {
        options.data_dir = Some(recorded_data_dir()?);
    }
    let data = options.data_dir.or_else(default_data_dir).ok_or_else(|| {
        Failure::said("Your home directory is not known. Say where to keep data with --data-dir.")
    })?;
    // As `serve` and the service that `open` starts elsewhere must see it.
    let data = std::path::absolute(data)?;
    let mut app = App {
        client: Client::new(Private::new(&data)),
        console: Terminal,
        json: options.json,
        yes: options.yes,
    };
    match options.command {
        Task::Serve {
            background,
            by_system,
            stand_in,
            fresh,
        } => {
            let mut options = ServeOptions::new(data);
            options.recorded = recorded;
            stand_in_for(&mut options, stand_in, fresh);
            serve(options, background, by_system)
        }
        command => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(command_with(
                &mut app,
                command,
                &mut ThisComputer::new(data),
            )),
    }
}

/// Runs one command.
async fn command_with<
    D: Dial,
    C: Console,
    S: open::Desktop + firewall::Walled + forget::Forgets,
>(
    app: &mut App<D, C>,
    command: Task,
    desktop: &mut S,
) -> Result<(), Failure> {
    match command {
        Task::Serve { .. } => Ok(()),
        Task::Open { browser } => app.open(desktop, browser).await,
        Task::Stop => app.stop().await,
        Task::ForgetThisComputer => app.forget_this_computer(desktop).await,
        Task::Restart => app.restart().await,
        Task::Status => app.status().await,
        Task::FolderList => app.folder_list().await,
        Task::Add { folder, join } => app.add(&folder, join).await,
        Task::FolderShow(folder) => app.folder_show(&folder).await,
        Task::FolderPause(folder) => app.folder_pause(&folder).await,
        Task::FolderResume(folder) => app.folder_resume(&folder).await,
        Task::FolderUnlink(folder) => app.folder_unlink(&folder).await,
        Task::KeyShow {
            folder,
            tier,
            form,
            addresses,
        } => app.key_show(&folder, tier, form, addresses).await,
        Task::KeyPassphrase => app.key_passphrase().await,
        Task::Unlock => app.unlock().await,
        Task::Peers(None) => app.peers().await,
        Task::Peers(Some(folder)) => app.folder_peers(&folder).await,
        Task::Waiting {
            folder,
            path: Some(path),
            ..
        } => app.path_status(&folder, &path).await,
        Task::Waiting {
            folder, issue, all, ..
        } => app.waiting(&folder, issue, all).await,
        Task::Issues { all } => app.issues(all).await.map(|_| ()),
        Task::IssuesFiles { id, change, all } => app.taken_files(id, change, all).await,
        Task::IssuesRun {
            id,
            action,
            request,
        } => app.issues_run(id, action, &request).await,
        Task::Doctor => app.doctor(desktop.firewall()).await,
        Task::Setup { recommended } => app.setup(recommended).await,
        Task::StartAtSignIn(None) => app.show_sign_in_start().await,
        Task::StartAtSignIn(Some(on)) => app.set_sign_in_start(on).await,
        Task::SettingsList => app.settings_list().await,
        Task::SettingsSet(change) => app.settings_set(change).await,
        Task::SettingsReset { last_good } => app.settings_reset(last_good).await,
        Task::SettingsReload => app.settings_reload().await,
        Task::SettingsConfirm => app.settings_confirm().await,
        Task::SettingsApply(id) => app.settings_apply(id).await,
    }
}

/// The page the service shows. A program without one says so, which stops
/// nothing: the commands work without it.
#[cfg(unix)]
fn page_to_show(console: &mut impl Console, built_in: Option<Page>) -> Page {
    built_in.unwrap_or_else(|| {
        // Nobody may be listening, which stops nothing either.
        drop(console.note("This build of LicketySync has no web page."));
        Page::default()
    })
}

/// The data directory for a start by the system, which has none of the
/// person's variables. A record of it that cannot be used stops the start:
/// another directory would look like an empty LicketySync.
#[cfg(target_os = "linux")]
fn recorded_data_dir() -> Result<PathBuf, Failure> {
    use licketysync_daemon::autostart::Account;
    let recorded = Account::own().and_then(|account| account.data_dir());
    recorded.map_err(|why| {
        Failure::said(format!(
            "LicketySync does not know where its data is, so it did not start. {why} Open \
             LicketySync yourself, turn \"Start when you sign in\" off and on again, or run \
             \"licketysync start-at-sign-in on\"."
        ))
    })
}

/// Nothing starts it on the other systems yet.
#[cfg(not(target_os = "linux"))]
fn recorded_data_dir() -> Result<PathBuf, Failure> {
    Err(Failure::said(
        "This system cannot start LicketySync by itself yet.",
    ))
}

#[cfg(feature = "stand-in")]
fn stand_in_for(options: &mut ServeOptions, stand_in: bool, fresh: bool) {
    options.stand_in = stand_in;
    options.fresh = fresh;
}

/// There are no such flags without the feature.
#[cfg(not(feature = "stand-in"))]
fn stand_in_for(_: &mut ServeOptions, _: bool, _: bool) {}

/// Runs the service until it is told to stop.
fn serve(mut options: ServeOptions, background: bool, by_system: bool) -> Result<(), Failure> {
    // Before any thread starts, or a signal would end the process at once.
    // Here alone: a client command does end with Ctrl-C.
    #[cfg(unix)]
    let _held = licketysync_daemon::signals::HeldSignals::new()?;
    if background {
        // A session of its own, so that it does not end with the terminal.
        // That fails for a process that leads a group, as one typed in a shell
        // does, but not for one that `open` started.
        #[cfg(unix)]
        let _ = rustix::process::setsid();
    }
    #[cfg(unix)]
    {
        options.page = page_to_show(&mut Terminal, page::built_in());
    }
    let is_unseen = background || by_system;
    if !is_unseen {
        "LicketySync is running. Press Ctrl-C to stop it.".clone_into(&mut options.running);
    }
    licketysync_daemon::serve(&options).map_err(|error| match error {
        ServeError::AlreadyRunning if is_unseen => Failure::OtherRuns,
        error => Failure::said(error.to_string()),
    })
}
