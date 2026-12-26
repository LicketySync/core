// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Not part of the program: writes the manual pages and the shell completions,
//! all from the commands in `args.rs`, into the directory `share` of a package:
//! `cargo run -p licketysync-cli --example manuals -- DIR`.
//! `packaging/package.sh` runs it, and `packaging/check.py` compares the result
//! with the program.
//!
//! There is a page for `licketysync` and one for each command, such as
//! `licketysync-folder-add(1)`.

#![allow(unused_crate_dependencies, reason = "those of the program")]

#[allow(dead_code, reason = "only the commands are needed here")]
mod args;

use std::error::Error;
use std::fs::{File, create_dir_all};
use std::io::{self, Write};
use std::path::Path;

use clap::Command;
use clap::builder::Str;
use clap_complete::Shell;
use clap_mangen::Man;
use clap_mangen::roff::{Roff, bold, roman};

const PROGRAM: &str = "licketysync";

/// Where each shell looks for completions, below `share`.
const SHELLS: [(Shell, &str); 3] = [
    (Shell::Bash, "bash-completion/completions/licketysync"),
    (Shell::Zsh, "zsh/site-functions/_licketysync"),
    (Shell::Fish, "fish/vendor_completions.d/licketysync.fish"),
];

/// What the first page shows how to do. The commands must take them.
const EXAMPLES: [(&str, &str); 3] = [
    (
        "licketysync open",
        "Open LicketySync in your browser, and start it if needed.",
    ),
    (
        "licketysync folder add ~/Photos",
        "Keep a folder of yours on several devices.",
    ),
    (
        "licketysync key show --tier read Photos",
        "Show the key for somebody who may read the folder Photos, but not change it.",
    ),
];

/// What the first page says of a file.
const FILES: [(&str, &str); 2] = [
    (
        "~/.config/licketysync/settings.ini",
        "This device's settings, which you may edit. $XDG_CONFIG_HOME takes the place of \
         ~/.config; with --data-dir, the file is in that directory.",
    ),
    (
        "~/.local/share/licketysync/",
        "LicketySync's own data, with your folder keys. $XDG_DATA_HOME takes the place of \
         ~/.local/share, and --data-dir that of the whole path.",
    ),
];

fn main() -> Result<(), Box<dyn Error>> {
    // nosemgrep: rust.lang.security.args-os.args-os
    let share = std::env::args_os().nth(1).ok_or("usage: manuals DIR")?;
    let share = Path::new(&share);
    for (shell, place) in SHELLS {
        let mut script = Vec::new();
        clap_complete::generate(shell, &mut args::command(), PROGRAM, &mut script);
        write(&share.join(place), &script)?;
    }
    for (example, _) in EXAMPLES {
        args::command().try_get_matches_from(example.split(' '))?;
    }
    // Without the "help" commands, which would each get a page.
    let mut command = with_values_named(args::command()).disable_help_subcommand(true);
    command.build();
    pages(&command, None, &share.join("man/man1"))?;
    Ok(())
}

/// Names the value of each option that takes one, as clap's help does: a page
/// would show an option without such a name as a switch.
fn with_values_named(command: Command) -> Command {
    command
        .mut_args(|arg| {
            if arg.get_value_names().is_some() || !arg.get_action().takes_values() {
                return arg;
            }
            let name = Str::from(arg.get_id().clone());
            arg.value_name(name)
        })
        .mut_subcommands(with_values_named)
}

fn write(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(directory) = path.parent() {
        create_dir_all(directory)?;
    }
    File::create_new(path)?.write_all(contents)
}

/// Writes the page of a command and those of the commands below it.
fn pages(command: &Command, above: Option<&str>, directory: &Path) -> io::Result<()> {
    let name = command.get_display_name().unwrap_or(PROGRAM);
    let page = page(command, above)?;
    write(&directory.join(format!("{name}.1")), &page)?;
    for below in command.get_subcommands().filter(|it| !it.is_hide_set()) {
        pages(below, Some(name), directory)?;
    }
    Ok(())
}

/// `clap_mangen`'s page, with the usage as the program shows it, headings that
/// say what is beneath them, and no description that only repeats the name's.
fn page(command: &Command, above: Option<&str>) -> io::Result<Vec<u8>> {
    let man = Man::new(command.clone())
        // None, so that the same commands give the same bytes. An empty text
        // would be left out, and what follows would take its place.
        .date(" ")
        .source(concat!("LicketySync ", env!("CARGO_PKG_VERSION")))
        .manual("LicketySync Manual");
    let mut page = Vec::new();
    man.render_title(&mut page)?;
    man.render_name_section(&mut page)?;
    let usage = command.clone().render_usage().to_string();
    let mut synopsis = Roff::new();
    synopsis.control("SH", ["SYNOPSIS"]);
    synopsis.text([roman(usage.trim_start_matches("Usage: "))]);
    synopsis.to_writer(&mut page)?;
    man.render_options_section(&mut page)?;
    if command.has_subcommands() {
        man.render_subcommands_section(&mut page)?;
    }
    let mut rest = Roff::new();
    if let Some(notes) = command.get_after_help() {
        let notes = notes.to_string();
        let (heading, notes) = match notes.strip_prefix("Exit codes: ") {
            Some(codes) => ("EXIT STATUS", codes),
            None => ("NOTES", notes.as_str()),
        };
        rest.control("SH", [heading]);
        rest.text([roman(notes)]);
    }
    if above.is_none() {
        for (heading, entries) in [("EXAMPLES", &EXAMPLES[..]), ("FILES", &FILES[..])] {
            rest.control("SH", [heading]);
            for &(entry, what) in entries {
                rest.control("TP", []);
                rest.text([bold(entry)]);
                rest.text([roman(what)]);
            }
        }
    }
    if let Some(above) = above {
        rest.control("SH", ["SEE ALSO"]);
        rest.text([bold(above), roman("(1)")]);
    }
    rest.to_writer(&mut page)?;
    Ok(page)
}
