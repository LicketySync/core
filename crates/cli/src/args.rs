// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The command line's words: what is typed, and what it means.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use clap::builder::PossibleValuesParser;
use clap::error::ErrorKind;
use clap::{Arg, ArgAction, ArgMatches, Command, ValueHint, value_parser};
use licketysync_api::folders::{KeyForm, Tier};
use licketysync_api::issues::{Action, IssueId, RunAction};
use licketysync_api::limits::{FIRST_ENTRIES, MAX_NUMBER};
use licketysync_api::settings::{
    ChangeSettings, SettingChange, SettingId, SettingState, check_changes,
};
use licketysync_api::texts::KEEP_OUT;
use zeroize::Zeroizing;

/// Everything typed.
#[derive(Debug)]
pub(crate) struct Options {
    /// `--data-dir`.
    pub(crate) data_dir: Option<PathBuf>,
    /// `--json`.
    pub(crate) json: bool,
    /// `--yes`, of the commands that have it.
    pub(crate) yes: bool,
    /// The command.
    pub(crate) command: Task,
}

/// A command.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Task {
    /// Run the service here.
    Serve {
        /// Started by `open`: leave the terminal.
        background: bool,
        /// Started by the system: use the data directory on record.
        by_system: bool,
        /// With made-up folders.
        stand_in: bool,
        /// With those of a new device.
        fresh: bool,
    },
    /// Open the web page.
    Open {
        /// Start the browser too.
        browser: bool,
    },
    /// Stop the service.
    Stop,
    /// Start it again.
    Restart,
    /// Erase the person's keys and settings here.
    ForgetThisComputer,
    /// Show how things stand.
    Status,
    /// List the folders.
    FolderList,
    /// Add a folder, or join one.
    Add {
        /// Where, and under which name.
        folder: NewFolder,
        /// Read a key, and join its folder.
        join: bool,
    },
    /// Show one folder.
    FolderShow(String),
    /// Pause it.
    FolderPause(String),
    /// Resume it.
    FolderResume(String),
    /// Unlink it.
    FolderUnlink(String),
    /// Show a key.
    KeyShow {
        /// The folder.
        folder: String,
        /// Which key.
        tier: Tier,
        /// How.
        form: KeyForm,
        /// With this device's addresses.
        addresses: bool,
    },
    /// Set the passphrase.
    KeyPassphrase,
    /// Unlock the keys.
    Unlock,
    /// List the devices, of one folder if named.
    Peers(Option<String>),
    /// List the files not in sync.
    Waiting {
        /// The folder.
        folder: String,
        /// Only this file.
        path: Option<String>,
        /// Only what is behind this issue.
        issue: Option<IssueId>,
        /// Every file, not only the first few.
        all: bool,
    },
    /// List the issues.
    Issues {
        /// Every one, not only the first few.
        all: bool,
    },
    /// List the files of a large change.
    IssuesFiles {
        /// Which issue.
        id: IssueId,
        /// Which large change.
        change: u64,
        /// Every file, not only the first few.
        all: bool,
    },
    /// Do something about one.
    IssuesRun {
        /// Which issue.
        id: IssueId,
        /// What to do.
        action: Action,
        /// With what.
        request: RunAction,
    },
    /// Look for issues now.
    Doctor,
    /// Answer the setup.
    Setup {
        /// With the recommended settings.
        recommended: bool,
    },
    /// Show whether it starts at sign-in, or turn that on or off.
    StartAtSignIn(Option<bool>),
    /// List the settings.
    SettingsList,
    /// Change some.
    SettingsSet(ChangeSettings),
    /// Set a switch to default in every folder.
    SettingsApply(SettingId),
    /// Set every connectivity setting to default.
    SettingsReset {
        /// The last right settings in place of a file that is not used.
        last_good: bool,
    },
    /// Read the settings file again.
    SettingsReload,
    /// Confirm what the settings file says.
    SettingsConfirm,
}

/// A folder to add.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct NewFolder {
    /// Where: an absolute path.
    pub(crate) path: String,
    /// Its name.
    pub(crate) name: Option<String>,
    /// Make the directory if it is missing.
    pub(crate) create: bool,
    /// The switches that differ from the default.
    pub(crate) switches: Vec<SettingChange>,
}

/// Reads the command line; `args` starts with the program's own name.
///
/// # Errors
///
/// What to print instead, which may be the help that was asked for.
pub(crate) fn parse(args: &[OsString]) -> Result<Options, clap::Error> {
    if has_key(args.get(1..).unwrap_or_default()) {
        // Not clap's own error, which would repeat the key.
        return Err(wrong(
            "That looks like a folder key. A key is never typed as part of a command, because \
             other people on this computer could see it and your shell may keep it in its \
             history, so nothing was done. Run the command without the key and type or paste \
             the key when you are asked. Then delete the line with the key from your shell's \
             history.",
        ));
    }
    let mut matches = whole_command().try_get_matches_from(args)?;
    let data_dir = matches.remove_one("data-dir");
    let json = matches.get_flag("json");
    let (name, mut rest) = matches.remove_subcommand().ok_or_else(misread)?;
    let task = match name.as_str() {
        "folder" | "key" | "settings" | "issues" => match rest.remove_subcommand() {
            Some((second, inner)) => {
                rest = inner;
                task(&format!("{name} {second}"), &mut rest)?
            }
            None => task(&name, &mut rest)?,
        },
        _ => task(&name, &mut rest)?,
    };
    Ok(Options {
        data_dir,
        json,
        yes: flag(&rest, "yes"),
        command: task,
    })
}

/// So many words in a row, each like one of a key's, are a key with some left
/// out: half of a write key's 24.
const SOME_WORDS: usize = 12;

/// Whether the arguments hold a key: a key string or a link with one anywhere
/// in an argument, or the words of a write key in one argument or in several,
/// which no option stands between.
fn has_key(args: &[OsString]) -> bool {
    let mut words = 0;
    for arg in args {
        let arg = Zeroizing::new(arg.to_string_lossy().to_lowercase());
        if arg.contains("/join#") || has_key_string(&arg) {
            return true;
        }
        let words_of = if arg.starts_with("--") {
            words = 0;
            // Without the option's own name.
            arg.trim_start_matches(|c: char| !c.is_whitespace() && c != '=')
        } else {
            arg.as_str()
        };
        for word in words_of.split(|c: char| c.is_whitespace() || c == ',') {
            let word = word.trim_matches(|c: char| !c.is_alphabetic());
            if word.is_empty() {
                // A number, a quote or nothing between two words.
                continue;
            }
            // As long as the words of a key are.
            let fits =
                (3..=8).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_lowercase());
            words = if fits { words + 1 } else { 0 };
            if words == SOME_WORDS {
                return true;
            }
        }
    }
    false
}

/// Whether a key string, or most of one, starts anywhere in lower-case text.
fn has_key_string(text: &str) -> bool {
    ["lsw1", "lsr1", "lss1"].iter().any(|start| {
        text.match_indices(start).any(|(at, _)| {
            let rest = text.get(at + start.len()..).unwrap_or_default();
            // It may be broken over lines. Names that begin so are shorter.
            let rest = rest.chars().filter(|c| !c.is_whitespace());
            rest.take_while(char::is_ascii_alphanumeric)
                .nth(35)
                .is_some()
        })
    })
}

fn task(name: &str, found: &mut ArgMatches) -> Result<Task, clap::Error> {
    Ok(match name {
        "serve" => Task::Serve {
            background: flag(found, "background"),
            by_system: flag(found, "by-system"),
            stand_in: flag(found, "stand-in"),
            fresh: flag(found, "fresh"),
        },
        "open" => Task::Open {
            browser: !flag(found, "no-browser"),
        },
        "stop" => Task::Stop,
        "restart" => Task::Restart,
        "forget-this-computer" => Task::ForgetThisComputer,
        "status" => Task::Status,
        "folder list" => Task::FolderList,
        "folder add" => Task::Add {
            folder: new_folder(found)?,
            join: false,
        },
        "join" => Task::Add {
            folder: new_folder(found)?,
            join: true,
        },
        "folder show" => Task::FolderShow(text(found, "folder")?),
        "folder pause" => Task::FolderPause(text(found, "folder")?),
        "folder resume" => Task::FolderResume(text(found, "folder")?),
        "folder unlink" => Task::FolderUnlink(text(found, "folder")?),
        "key show" => key_show(found)?,
        "key passphrase" => Task::KeyPassphrase,
        "unlock" => Task::Unlock,
        "peers" => Task::Peers(found.remove_one("folder")),
        "waiting" => Task::Waiting {
            folder: text(found, "folder")?,
            path: found.remove_one("path"),
            issue: found.remove_one("issue").map(IssueId),
            all: flag(found, "all"),
        },
        "issues" => Task::Issues {
            all: flag(found, "all"),
        },
        "issues files" => Task::IssuesFiles {
            id: IssueId(found.remove_one("number").ok_or_else(misread)?),
            change: found.remove_one("change").ok_or_else(misread)?,
            all: flag(found, "all"),
        },
        "issues run" => issues_run(found)?,
        "doctor" => Task::Doctor,
        "setup" => Task::Setup {
            recommended: flag(found, "recommended"),
        },
        "start-at-sign-in" => Task::StartAtSignIn(
            found
                .remove_one::<String>("answer")
                .map(|answer| answer == "on"),
        ),
        "settings list" => Task::SettingsList,
        "settings reset" => Task::SettingsReset {
            last_good: flag(found, "last-good"),
        },
        "settings reload" => Task::SettingsReload,
        "settings confirm" => Task::SettingsConfirm,
        "settings set" => Task::SettingsSet(settings(found)?),
        "settings apply" => Task::SettingsApply(SettingId::from_word(&text(found, "setting")?)),
        _ => return Err(misread()),
    })
}

/// `--all`, for a list that is cut short without it.
fn every(what: &str) -> Arg {
    Arg::new("all")
        .long("all")
        .action(ArgAction::SetTrue)
        .help(format!(
            "Every {what}, not only the first {FIRST_ENTRIES}; --json always lists every {what}"
        ))
}

/// A flag, which a command may not have.
fn flag(found: &ArgMatches, name: &str) -> bool {
    matches!(found.try_get_one(name), Ok(Some(true)))
}

/// A text the command requires.
fn text(found: &mut ArgMatches, name: &str) -> Result<String, clap::Error> {
    found.remove_one(name).ok_or_else(misread)
}

fn wrong(message: &str) -> clap::Error {
    whole_command().error(ErrorKind::ValueValidation, message)
}

fn misread() -> clap::Error {
    wrong("That command is not complete. Run \"licketysync help\" to see the commands.")
}

fn key_show(found: &mut ArgMatches) -> Result<Task, clap::Error> {
    let tier = Tier::from_word(&text(found, "tier")?);
    let form = KeyForm::from_word(&text(found, "form")?);
    let addresses = flag(found, "addresses");
    if form == KeyForm::Words && tier != Tier::Write {
        return Err(wrong("Only the write key can be shown as words."));
    }
    if addresses && form != KeyForm::Link {
        return Err(wrong(
            "Addresses can only be added to a link: use --form link.",
        ));
    }
    Ok(Task::KeyShow {
        folder: text(found, "folder")?,
        tier,
        form,
        addresses,
    })
}

fn issue_number() -> Arg {
    Arg::new("number")
        .required(true)
        .value_parser(value_parser!(u64).range(..=MAX_NUMBER))
        .help("The issue's number")
}

fn large_change() -> Arg {
    Arg::new("change")
        .long("change")
        .value_name("NUMBER")
        .value_parser(value_parser!(u64).range(..=MAX_NUMBER))
}

fn issues_run(found: &mut ArgMatches) -> Result<Task, clap::Error> {
    let action = Action::from_word(&text(found, "action")?);
    let request = RunAction {
        versions: found.remove_many("versions").map(Iterator::collect),
        change: found.remove_one("change"),
        paths: found.remove_many("path").map(Iterator::collect),
        anyway: flag(found, "anyway").then_some(true),
        confirm: None,
    };
    let of_change = matches!(action, Action::PutBack | Action::DeleteKept);
    if of_change && request.change.is_none() {
        return Err(wrong(
            "Say which large change you mean with --change NUMBER. \"licketysync issues\" lists \
             them.",
        ));
    }
    if action == Action::Keep && request.versions.is_none() {
        return Err(wrong(
            "Say which versions to keep with --versions NUMBER,... \
             \"licketysync issues\" lists them.",
        ));
    }
    if request.check(action).is_err() {
        return Err(wrong(
            "--versions is for keep, --path and --anyway for put-back, and --change for put-back, \
             delete-kept and dismiss.",
        ));
    }
    Ok(Task::IssuesRun {
        id: IssueId(found.remove_one("number").ok_or_else(misread)?),
        action,
        request,
    })
}

fn new_folder(found: &mut ArgMatches) -> Result<NewFolder, clap::Error> {
    let path: PathBuf = found.remove_one("path").ok_or_else(misread)?;
    let mut switches = Vec::new();
    for word in found.remove_many::<String>("set").into_iter().flatten() {
        let (name, value) = pair(&word)?;
        switches.push(switch(name, value).ok_or_else(|| unknown_setting(name))?);
    }
    check(&switches, true)?;
    Ok(NewFolder {
        path: absolute(&path)?,
        name: found.remove_one("name"),
        create: flag(found, "create"),
        switches,
    })
}

/// The path from the root of the disk, as text. Links stay as they are, so
/// that the service sees them. A ".." goes, with the directory before it, since
/// the service takes none; after a link it would mean the place above where the
/// link leads, so there it is refused.
fn absolute(path: &Path) -> Result<String, clap::Error> {
    let unusable = || wrong("That path cannot be used: its name is not readable text.");
    // The current directory in front of it comes from the system, without
    // links.
    let typed = std::path::absolute(path).map_err(|_| unusable())?;
    let mut whole = PathBuf::new();
    for part in typed.components() {
        if part != Component::ParentDir {
            whole.push(part);
            continue;
        }
        if !whole.symlink_metadata().is_ok_and(|about| about.is_dir()) {
            return Err(wrong(&format!(
                "In this path \"..\" does not follow a directory, but a link or nothing at all: {}. \
                 Write the path without \"..\".",
                path.display()
            )));
        }
        whole.pop();
    }
    whole.into_os_string().into_string().map_err(|_| unusable())
}

fn pair(word: &str) -> Result<(&str, &str), clap::Error> {
    word.split_once('=')
        .ok_or_else(|| wrong("Write a setting as NAME=VALUE, such as lan-discovery=on."))
}

fn switch(name: &str, value: &str) -> Option<SettingChange> {
    let id = SettingId::from_word(name);
    (id != SettingId::Other).then(|| SettingChange {
        id,
        state: SettingState::from_word(value),
    })
}

fn unknown_setting(name: &str) -> clap::Error {
    wrong(&format!(
        "There is no setting called \"{name}\". \"licketysync settings list\" shows them all."
    ))
}

/// Refuses a value a setting cannot have, and says which it can.
fn check(changes: &[SettingChange], folder: bool) -> Result<(), clap::Error> {
    let Err(error) = check_changes(changes, folder) else {
        return Ok(());
    };
    let id = error.details.setting.unwrap_or(SettingId::Other);
    if folder && !id.is_folder_switch() {
        return Err(wrong(&format!(
            "{id} is set for the whole device, not for a folder."
        )));
    }
    Err(wrong(&format!(
        "Give {id} once, as one of: {}, default.",
        levels(id)
    )))
}

/// The levels a setting can have, as they are typed.
pub(crate) fn levels(id: SettingId) -> String {
    let words: Vec<&str> = id.levels().iter().map(|level| level.as_str()).collect();
    words.join(", ")
}

fn settings(found: &mut ArgMatches) -> Result<ChangeSettings, clap::Error> {
    let mut change = ChangeSettings {
        // The current one, once it is known.
        revision: 0,
        connectivity: None,
        device_name: None,
        archive_days: None,
        advanced: None,
    };
    let mut switches = Vec::new();
    for word in found.remove_many::<String>("change").into_iter().flatten() {
        let (name, value) = pair(&word)?;
        let fresh = match name {
            "device-name" => change.device_name.replace(value.to_owned()).is_none(),
            "archive-days" => {
                let days = value
                    .parse()
                    .map_err(|_| wrong("Give archive-days as a number of days."))?;
                change.archive_days.replace(days).is_none()
            }
            "advanced" => {
                let on = match value {
                    "on" => true,
                    "off" => false,
                    _ => return Err(wrong("Give advanced as on or off.")),
                };
                change.advanced.replace(on).is_none()
            }
            _ => {
                switches.push(switch(name, value).ok_or_else(|| unknown_setting(name))?);
                true
            }
        };
        if !fresh {
            return Err(wrong(&format!("Give {name} only once.")));
        }
    }
    check(&switches, false)?;
    change.connectivity = Some(switches).filter(|switches| !switches.is_empty());
    Ok(change)
}

/// The commands, and what only `open` and the system add to `serve`: shown
/// nowhere, so neither in the manual pages nor in the completions.
fn whole_command() -> Command {
    command().mut_subcommand("serve", |serve| {
        serve.args([
            switch_arg("background", "Leave the terminal").hide(true),
            switch_arg("by-system", "Use the data directory on record").hide(true),
        ])
    })
}

/// Every command a person types, with its help.
#[allow(clippy::too_many_lines, reason = "a flat list reads better whole")]
pub(crate) fn command() -> Command {
    let folder = || {
        Arg::new("folder")
            .required(true)
            .help("The folder's name, or its number from \"folder list\"")
    };
    let yes = || switch_arg("yes", "Confirm what this will do without being asked");
    let add = |name: &'static str, about: &'static str| {
        Command::new(name).about(about).args([
            Arg::new("path")
                .required(true)
                .value_parser(value_parser!(PathBuf))
                .value_hint(ValueHint::DirPath)
                .help("Where the files are, or shall be"),
            Arg::new("name")
                .long("name")
                .help("The folder's name on this device [default: the directory's name]"),
            switch_arg("create", "Make the directory if it is missing"),
            Arg::new("set")
                .long("set")
                .value_name("SETTING=VALUE")
                .action(ArgAction::Append)
                .help("A connection setting for this folder only, such as lan-discovery=off"),
            yes(),
        ])
    };
    let mut serve = Command::new("serve").about("Run LicketySync here, until you stop it");
    if cfg!(feature = "stand-in") {
        serve = serve.args([
            switch_arg("stand-in", "Show made-up folders, to try things out"),
            switch_arg("fresh", "Start the made-up service as on a new device")
                .requires("stand-in"),
        ]);
    }
    Command::new("licketysync")
        .version(env!("CARGO_PKG_VERSION"))
        .about("LicketySync keeps your folders the same on all your devices.")
        .after_help(
            "Exit codes: 0 done, 1 not done or issues found, 2 the command was not understood, \
             3 LicketySync is not running.",
        )
        .subcommand_required(true)
        .arg_required_else_help(true)
        .args([
            Arg::new("data-dir")
                .long("data-dir")
                .value_name("DIRECTORY")
                .global(true)
                .value_parser(value_parser!(PathBuf))
                .value_hint(ValueHint::DirPath)
                .help("Where LicketySync keeps its own data"),
            switch_arg("json", "Print the answer as JSON, for scripts").global(true),
        ])
        .subcommands([
            Command::new("open")
                .about("Open LicketySync in your browser, and start it if needed")
                .arg(switch_arg("no-browser", "Only print the link")),
            Command::new("stop").about("Stop LicketySync; nothing syncs until you open it again"),
            Command::new("restart").about("Start LicketySync again, as after an update"),
            Command::new("status").about("Show how everything stands"),
            group("folder", "See and change your folders").subcommands([
                Command::new("list").about("List your folders"),
                add(
                    "add",
                    "Add a folder, to share it or keep it on several devices",
                ),
                Command::new("show").about("Show one folder").arg(folder()),
                Command::new("pause").about("Pause a folder").arg(folder()),
                Command::new("resume")
                    .about("Resume a paused folder")
                    .arg(folder()),
                Command::new("unlink")
                    .about("Stop syncing a folder here; its files stay")
                    .args([folder(), yes()])
                    .after_help(KEEP_OUT),
            ]),
            add("join", "Join a folder with a key someone gave you").after_help(
                "You are asked for the key, which is not shown as you type or paste it. A script \
                 gives it on standard input, never as part of the command.",
            ),
            group("key", "Share a folder's key, and protect your keys").subcommands([
                Command::new("show")
                    .about("Show a folder's key, to share the folder")
                    .args([
                        folder(),
                        Arg::new("tier")
                            .long("tier")
                            .required(true)
                            .value_parser(words(Tier::ALL.iter().map(|tier| tier.as_str())))
                            .help(
                                "What the key allows: write (change the files), read (only read \
                                 them) or sealed (store them encrypted, unable to open them)",
                            ),
                        Arg::new("form")
                            .long("form")
                            .default_value(KeyForm::String.as_str())
                            .value_parser(words(
                                KeyForm::ALL
                                    .iter()
                                    .filter(|form| form.is_offered())
                                    .map(|form| form.as_str()),
                            ))
                            .help("How to write it"),
                        switch_arg(
                            "addresses",
                            "Add this device's addresses to a link, so that it is found sooner",
                        ),
                    ])
                    .after_help(
                        "For a write key you may be asked for your passphrase. A script gives it \
                         on standard input.",
                    ),
                Command::new("passphrase")
                    .about("Set the passphrase that protects your keys")
                    .after_help(
                        "A script gives the new passphrase on standard input, on one line. If \
                         there is a passphrase already, that one goes on a line before it.",
                    ),
            ]),
            Command::new("unlock")
                .about("Unlock your folder keys")
                .after_help(
                    "If you set a passphrase, you are asked for it; a script gives it on standard \
                     input. Otherwise this computer's keyring may ask you.",
                ),
            Command::new("peers")
                .about("List the devices you share folders with")
                .arg(folder().required(false)),
            Command::new("waiting")
                .about("List a folder's files that are not in sync, and why")
                .args([
                    folder(),
                    Arg::new("path").help("Only this file, by its path in the folder"),
                    Arg::new("issue")
                        .long("issue")
                        .value_name("NUMBER")
                        .conflicts_with("path")
                        .value_parser(value_parser!(u64).range(..=MAX_NUMBER))
                        .help("Only files behind this issue"),
                    every("file").conflicts_with("path"),
                ]),
            Command::new("issues")
                .about("List issues, and do something about them")
                .arg(every("issue"))
                .subcommand(
                    Command::new("files")
                        .about("List the files that a large change deleted or changed")
                        .args([
                            issue_number(),
                            large_change().required(true).help("Which large change"),
                            every("file"),
                        ]),
                )
                .subcommand(
                    Command::new("run")
                        .about("Do something about an issue")
                        .args([
                            issue_number(),
                            Arg::new("action")
                                .required(true)
                                .value_parser(words(Action::ALL.iter().map(|a| a.as_str())))
                                .help("What to do"),
                            Arg::new("versions")
                                .long("versions")
                                .value_name("NUMBER,...")
                                .value_delimiter(',')
                                .value_parser(value_parser!(u64).range(..=MAX_NUMBER))
                                .help("For keep: the versions to keep, the main one first"),
                            large_change().help(
                                "For put-back and delete-kept: which large change; for dismiss: \
                                 the newest you have seen",
                            ),
                            Arg::new("path")
                                .long("path")
                                .action(ArgAction::Append)
                                .help("For put-back: only this file; may be repeated"),
                            Arg::new("anyway")
                                .long("anyway")
                                .action(ArgAction::SetTrue)
                                .help(
                                    "For put-back: also over files that changed again since; \
                                     without --path, only those already listed as such",
                                ),
                            yes(),
                        ])
                        .after_help(
                            "Whether the versions you do not keep can be brought back depends on \
                             the folder's archive: \"licketysync issues\" says it.",
                        ),
                ),
            Command::new("doctor")
                .about("Look for issues now, and say how to fix them")
                .after_help("The exit code is 1 when there is an issue."),
            Command::new("setup")
                .about("Choose how LicketySync may connect to your other devices")
                .arg(switch_arg(
                    "recommended",
                    "Use the recommended settings without being asked",
                )),
            Command::new("start-at-sign-in")
                .about("Show whether LicketySync starts when you sign in, or turn that on or off")
                .arg(
                    Arg::new("answer")
                        .value_name("on|off")
                        .value_parser(["on", "off"])
                        .help("Turn it on or off; without it, only show how it is"),
                ),
            Command::new("forget-this-computer")
                .about("Erase your keys and settings on this computer; your files stay")
                .arg(yes())
                .after_help(
                    "Use it before you give the computer away. LicketySync stops, says exactly \
                     what it will erase and what stays, and asks. A folder whose last key with \
                     full control is erased can never be changed for the others again, so keep a \
                     copy of that key first. If it is cut short, run it again. Erased files can \
                     sometimes be recovered, and backups keep their copies: before you give the \
                     computer away, erase its whole disk too.",
                ),
            group("settings", "See and change the settings of this device").subcommands([
                Command::new("list").about("List the settings"),
                Command::new("set")
                    .about("Change settings, all at once")
                    .arg(
                        Arg::new("change")
                            .required(true)
                            .value_name("SETTING=VALUE")
                            .action(ArgAction::Append)
                            .help("Such as lan-discovery=on; \"default\" follows the default"),
                    ),
                Command::new("reload")
                    .about("Use what you changed in the settings file")
                    .after_help("The exit code is 1 when the file is not right."),
                Command::new("confirm").about(
                    "Accept what the settings file says of connections nobody has confirmed on \
                     this device, and answer the setup with it",
                ),
                Command::new("reset")
                    .about(
                        "Back to the recommended settings: turns each connection on or off at \
                         once, and answers the setup",
                    )
                    .arg(switch_arg(
                        "last-good",
                        "Put the last good settings back instead, if the settings file is not \
                         right",
                    ))
                    .after_help(
                        "A settings file that is not right is kept beside the new one, with \
                         \".wrong\" in its name.",
                    ),
                Command::new("apply")
                    .about("Make every folder follow this device's setting")
                    .args([
                        Arg::new("setting")
                            .required(true)
                            .value_parser(words(
                                SettingId::ALL
                                    .iter()
                                    .filter(|id| id.is_folder_switch())
                                    .map(|id| id.as_str()),
                            ))
                            .help("The setting"),
                        yes(),
                    ]),
            ]),
            serve,
        ])
}

fn group(name: &'static str, about: &'static str) -> Command {
    Command::new(name)
        .about(about)
        .subcommand_required(true)
        .arg_required_else_help(true)
}

fn switch_arg(name: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .action(ArgAction::SetTrue)
        .help(help)
}

fn words(words: impl Iterator<Item = &'static str>) -> PossibleValuesParser {
    PossibleValuesParser::new(words)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]
mod tests {
    use super::*;

    fn read(line: &[&str]) -> Result<Options, clap::Error> {
        let args = std::iter::once("licketysync").chain(line.iter().copied());
        parse(&args.map(OsString::from).collect::<Vec<_>>())
    }

    fn task_of(line: &[&str]) -> Task {
        read(line).unwrap().command
    }

    #[test]
    fn the_commands_are_well_formed() {
        whole_command().debug_assert();
    }

    #[test]
    fn every_command_is_understood() {
        assert_eq!(task_of(&["status"]), Task::Status);
        assert_eq!(task_of(&["folder", "list"]), Task::FolderList);
        let name = || "Photos".to_owned();
        assert_eq!(
            task_of(&["folder", "show", "Photos"]),
            Task::FolderShow(name())
        );
        assert_eq!(
            task_of(&["folder", "pause", "Photos"]),
            Task::FolderPause(name())
        );
        assert_eq!(
            task_of(&["folder", "resume", "Photos"]),
            Task::FolderResume(name())
        );
        assert_eq!(
            task_of(&["folder", "unlink", "Photos"]),
            Task::FolderUnlink(name())
        );
        assert_eq!(task_of(&["peers"]), Task::Peers(None));
        assert_eq!(task_of(&["peers", "Photos"]), Task::Peers(Some(name())));
        assert_eq!(task_of(&["issues"]), Task::Issues { all: false });
        assert_eq!(task_of(&["issues", "--all"]), Task::Issues { all: true });
        assert_eq!(task_of(&["doctor"]), Task::Doctor);
        assert_eq!(task_of(&["unlock"]), Task::Unlock);
        assert_eq!(task_of(&["key", "passphrase"]), Task::KeyPassphrase);
        assert_eq!(task_of(&["setup"]), Task::Setup { recommended: false });
        assert_eq!(task_of(&["settings", "list"]), Task::SettingsList);
        for (line, last_good) in [
            (&["settings", "reset"][..], false),
            (&["settings", "reset", "--last-good"], true),
        ] {
            assert_eq!(task_of(line), Task::SettingsReset { last_good });
        }
        assert_eq!(task_of(&["settings", "reload"]), Task::SettingsReload);
        assert_eq!(task_of(&["settings", "confirm"]), Task::SettingsConfirm);
        assert_eq!(
            task_of(&["settings", "apply", "hole-punching"]),
            Task::SettingsApply(SettingId::HolePunching)
        );
        assert_eq!(
            task_of(&["open", "--no-browser"]),
            Task::Open { browser: false }
        );
        for by_system in [false, true] {
            let serve = Task::Serve {
                background: false,
                by_system,
                stand_in: false,
                fresh: false,
            };
            // What the unit and the autostart entry say.
            let line = ["serve", "--by-system"];
            assert_eq!(task_of(&line[..=usize::from(by_system)]), serve);
        }
        for (line, on) in [
            (&["start-at-sign-in"][..], None),
            (&["start-at-sign-in", "on"], Some(true)),
            (&["start-at-sign-in", "off"], Some(false)),
        ] {
            assert_eq!(task_of(line), Task::StartAtSignIn(on));
        }
        assert!(read(&["start-at-sign-in", "maybe"]).is_err());
        assert_eq!(task_of(&["forget-this-computer"]), Task::ForgetThisComputer);
        assert!(!read(&["forget-this-computer"]).unwrap().yes);
        assert!(read(&["forget-this-computer", "--yes"]).unwrap().yes);
        let waiting = Task::Waiting {
            folder: name(),
            path: None,
            issue: Some(IssueId(7)),
            all: false,
        };
        assert_eq!(task_of(&["waiting", "Photos", "--issue", "7"]), waiting);
        let run = Task::IssuesRun {
            id: IssueId(7),
            action: Action::Keep,
            request: RunAction {
                versions: Some(vec![2, 1]),
                ..RunAction::default()
            },
        };
        assert_eq!(
            task_of(&["issues", "run", "7", "keep", "--versions", "2,1"]),
            run
        );
    }

    #[test]
    fn global_flags_work_after_the_command_too() {
        let options = read(&["folder", "unlink", "Photos", "--yes", "--json"]).unwrap();
        assert!(options.yes && options.json);
        let options = read(&["--data-dir", "/d", "issues", "run", "1", "retry", "--yes"]).unwrap();
        assert!(options.yes && !options.json);
        assert_eq!(options.data_dir, Some("/d".into()));
        assert!(!read(&["status"]).unwrap().yes);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_to_add_is_read_whole() {
        let line = [
            "join",
            "/data/Photos",
            "--create",
            "--set",
            "hole-punching=on",
            "--name",
            "Pictures",
        ];
        let expected = NewFolder {
            path: "/data/Photos".to_owned(),
            name: Some("Pictures".to_owned()),
            create: true,
            switches: vec![SettingChange {
                id: SettingId::HolePunching,
                state: SettingState::At(licketysync_api::settings::SettingLevel::On),
            }],
        };
        let joined = Task::Add {
            folder: expected,
            join: true,
        };
        assert_eq!(task_of(&line), joined);
        let Task::Add { folder, join } = task_of(&["folder", "add", "Photos"]) else {
            panic!("not an add");
        };
        let here = std::env::current_dir().unwrap().join("Photos");
        assert_eq!(
            (folder.path, join),
            (here.to_str().unwrap().to_owned(), false)
        );
    }

    #[test]
    fn a_key_in_the_command_is_refused_and_not_repeated() {
        let key = format!("lsw1{}", "q".repeat(61));
        let upper = key.to_uppercase();
        let link = format!("https://licketysync.app/join#k={key}");
        for given in [&key, &upper, &link] {
            for line in [vec!["join", given], vec!["join", "x", given], vec![given]] {
                let error = read(&line).unwrap_err();
                assert_eq!(error.exit_code(), 2);
                let text = error.to_string().to_lowercase();
                assert!(
                    text.contains("folder key") && !text.contains("qqq"),
                    "{text}"
                );
            }
        }
        for fine in [
            "lsr1",
            "Cellsr1 and more",
            "one two three four five six seven",
        ] {
            assert_eq!(
                task_of(&["folder", "show", fine]),
                Task::FolderShow(fine.to_owned())
            );
        }
    }

    #[test]
    fn a_key_anywhere_in_the_command_is_refused_and_not_repeated() {
        let key = format!("lsw1{}", "q".repeat(61));
        let words = vec!["abandon"; 24];
        let numbered: Vec<String> = (1..=24).map(|i| format!("{i}. abandon")).collect();
        let several = |words: Vec<&str>| words.into_iter().map(str::to_owned).collect();
        let mut lines: Vec<Vec<String>> = vec![
            several(words.clone()),
            several(numbered.iter().flat_map(|w| w.split(' ')).collect()),
        ];
        let (start, end) = key.split_at(30);
        for given in [
            format!("key={key}"),
            format!("'{key}'"),
            format!("--name={key}"),
            format!("--set=k{key}=1"),
            format!("{start}\n{end}"),
            words.join(" "),
            words[..23].join(", "),
            numbered.join("\n"),
            format!("\"{}\"", words.join(" ")),
            format!("--name={}", words.join(" ")),
            format!("--name {}", words.join(" ")),
            format!("-- {}", words.join(" ")),
        ] {
            lines.push(vec![given]);
        }
        for line in lines {
            let given = line.iter().map(String::as_str);
            let line: Vec<&str> = ["join", "x"].into_iter().chain(given).collect();
            let text = read(&line).unwrap_err().to_string();
            assert!(text.contains("folder key"), "{line:?}: {text}");
            assert!(!text.contains("qqq") && !text.contains("abandon"), "{text}");
        }
    }

    #[test]
    fn plain_file_names_after_options_are_not_a_key() {
        let start = ["issues", "run", "3", "put-back", "--change", "1"];
        let paths = ["README", "LICENSE", "Makefile", "notes", "todo"];
        let named = |paths: &[&'static str]| -> Vec<&str> {
            let paths = paths.iter().flat_map(|path| ["--path", path]);
            start.into_iter().chain(paths).collect()
        };
        assert!(read(&named(&paths)).is_ok());
        assert!(read(&named(&["notes"; 30])).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_path_through_the_directory_above_goes_to_the_service_without_it() {
        let place = |typed: &str| absolute(Path::new(typed)).map_err(|e| e.to_string());
        assert_eq!(place("/usr/../tmp/./new").unwrap(), "/tmp/new");
        assert_eq!(place("/usr/..").unwrap(), "/");
        assert_eq!(place("/../usr").unwrap(), "/usr");
        let here = std::env::current_dir().unwrap();
        let above = here.parent().unwrap().join("new");
        assert_eq!(Path::new(&place("../new").unwrap()), above);
        // A link on each system, and nothing.
        let link = if cfg!(target_os = "macos") {
            "/tmp"
        } else {
            "/proc/self"
        };
        for nowhere in [link, "/no such place"] {
            let error = place(&format!("{nowhere}/../x")).unwrap_err();
            assert!(error.contains("nothing at all"), "{error}");
        }
    }

    #[test]
    fn a_large_change_is_named_by_its_number() {
        let run = |line: &[&'static str]| {
            let line: Vec<_> = ["issues", "run", "1"].iter().chain(line).copied().collect();
            read(&line)
        };
        for action in ["put-back", "delete-kept"] {
            let error = run(&[action]).unwrap_err();
            assert_eq!(error.exit_code(), 2);
            assert!(error.to_string().contains("--change"), "{error}");
            assert!(run(&[action, "--change", "2"]).is_ok());
        }
        assert!(run(&["dismiss"]).is_ok());
        assert!(run(&["put-back", "--change", "2", "--path", "a", "--anyway"]).is_ok());
        // Else it would delete what was kept of every file.
        assert!(run(&["delete-kept", "--change", "2", "--path", "a"]).is_err());
        assert!(run(&["dismiss", "--anyway"]).is_err());
        assert!(run(&["retry", "--change", "2"]).is_err());
        let files = Task::IssuesFiles {
            id: IssueId(1),
            change: 2,
            all: true,
        };
        let line = ["issues", "files", "1", "--change", "2", "--all"];
        assert_eq!(task_of(&line), files);
        assert!(read(&["issues", "files", "1"]).is_err());
    }

    #[test]
    fn keeping_versions_says_which() {
        let error = read(&["issues", "run", "1", "keep"]).unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("--versions"));
        assert!(read(&["issues", "run", "1", "keep-all"]).is_ok());
    }

    #[test]
    fn the_service_that_open_starts_is_told_to_leave_the_terminal() {
        let Task::Serve { background, .. } = task_of(&["serve", "--background"]) else {
            panic!("not the service");
        };
        assert!(background);
    }

    #[test]
    fn settings_are_checked_before_anything_is_sent() {
        let line = [
            "settings",
            "set",
            "hole-punching=default",
            "device-name=a=b",
            "archive-days=9",
        ];
        let Task::SettingsSet(change) = task_of(&line) else {
            panic!("not a change");
        };
        assert_eq!(change.device_name.as_deref(), Some("a=b"));
        assert_eq!((change.archive_days, change.advanced), (Some(9), None));
        assert_eq!(change.connectivity.unwrap().len(), 1);
        let wrong = [
            (vec!["hole-punching"], "NAME=VALUE"),
            (vec!["hole-punching=unconfirmed"], "off, on, default"),
            (vec!["tor=on"], "no setting called"),
            (vec!["hole-punching=on", "hole-punching=off"], "once"),
            (vec!["advanced=on", "advanced=on"], "only once"),
            (vec!["advanced=maybe"], "on or off"),
            (vec!["archive-days=many"], "number"),
            (vec!["colour=red"], "no setting called"),
        ];
        for (changes, reason) in wrong {
            let error = read(&[&["settings", "set"], changes.as_slice()].concat()).unwrap_err();
            assert_eq!(error.exit_code(), 2);
            assert!(error.to_string().contains(reason), "{error}");
        }
        let error = read(&["folder", "add", "x", "--set", "port-mapping=on"]).unwrap_err();
        assert!(error.to_string().contains("whole device"));
    }

    #[test]
    fn only_a_write_key_has_words_and_only_a_link_addresses() {
        let show = |rest: &[&str]| read(&[&["key", "show", "Photos"], rest].concat());
        assert!(show(&[]).is_err());
        assert!(show(&["--tier", "read", "--form", "words"]).is_err());
        assert!(show(&["--tier", "read", "--addresses"]).is_err());
        // A test version has no words.
        assert!(show(&["--tier", "write", "--form", "words"]).is_err());
        let link = show(&["--tier", "read", "--form", "link", "--addresses"]).unwrap();
        let expected = Task::KeyShow {
            folder: "Photos".to_owned(),
            tier: Tier::Read,
            form: KeyForm::Link,
            addresses: true,
        };
        assert_eq!(link.command, expected);
    }

    #[test]
    fn help_is_not_an_error_and_nonsense_is() {
        for line in [vec!["--help"], vec!["help", "folder"], vec!["--version"]] {
            assert_eq!(read(&line).unwrap_err().exit_code(), 0);
        }
        for line in [vec![], vec!["fly"], vec!["folder"], vec!["folder", "show"]] {
            assert_eq!(read(&line).unwrap_err().exit_code(), 2);
        }
    }
}
