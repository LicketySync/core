// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The text of `settings.ini` (`spec/settings-file.md`): reading it, and
//! changing single lines of it. What the disk and the store do with it is in
//! the modules beside this one.

use std::collections::{BTreeMap, BTreeSet};

use licketysync_api::settings::check_changes;
use licketysync_api::settings::{SettingChange, SettingId, SettingLevel, SettingState};
use licketysync_api::texts::{ADVANCED_NAME, ARCHIVE_NAME, DEVICE_NAME};

use super::{Has, checked_name};

/// The largest file, in bytes.
pub(crate) const MAX_TEXT: usize = 64 * 1024;

/// What a file that LicketySync makes begins with.
const TOP: &str = "\
# LicketySync's settings on this device.
# LicketySync reads this file when it starts. You can also change everything on
# its page, or with \"licketysync settings\".
";

/// A setting the file can hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Which {
    Connectivity(SettingId),
    DeviceName,
    ArchiveDays,
    Advanced,
}

impl Which {
    fn from_word(word: &str) -> Option<Self> {
        match word {
            "device-name" => Some(Self::DeviceName),
            "archive-days" => Some(Self::ArchiveDays),
            "advanced" => Some(Self::Advanced),
            id => match SettingId::from_word(id) {
                SettingId::Other => None,
                id => Some(Self::Connectivity(id)),
            },
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Connectivity(id) => id.as_str(),
            Self::DeviceName => "device-name",
            Self::ArchiveDays => "archive-days",
            Self::Advanced => "advanced",
        }
    }

    /// What the line above a new one says.
    fn comment(self) -> String {
        match self {
            Self::Connectivity(id) => {
                let levels: Vec<_> = id.levels().iter().map(|level| level.as_str()).collect();
                format!("{}: {} or default", id.text().name, levels.join(", "))
            }
            Self::DeviceName => DEVICE_NAME.to_owned(),
            Self::ArchiveDays => format!("{ARCHIVE_NAME} this many days"),
            Self::Advanced => format!("{ADVANCED_NAME}: on or off"),
        }
    }
}

/// What a file sets; what has no line is `None` or missing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Values {
    pub(super) connectivity: BTreeMap<SettingId, SettingState>,
    pub(super) device_name: Option<String>,
    pub(super) archive_days: Option<u32>,
    pub(super) advanced: Option<bool>,
}

/// A file with a mistake, of which nothing is used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Wrong {
    /// The first line that is wrong, from 1.
    pub(super) line: usize,
    /// The connectivity settings that are off until it is mended: those whose
    /// line says so, cannot be read or is missing.
    pub(super) closed: BTreeSet<SettingId>,
}

/// A line with a value: `name = value`.
struct Line<'a> {
    name: &'a str,
    value: &'a str,
}

/// A line without its end; `None` when it is empty or a comment, an error
/// when it is neither that nor `name = value`.
fn line(text: &str) -> Result<Option<Line<'_>>, ()> {
    let text = text.trim();
    if text.is_empty() || text.starts_with(['#', ';']) {
        return Ok(None);
    }
    let (name, value) = text.split_once('=').ok_or(())?;
    Ok(Some(Line {
        name: name.trim_end(),
        value: value.trim_start(),
    }))
}

/// The text without the mark that some editors put first.
fn unmarked(text: &[u8]) -> &[u8] {
    text.strip_prefix("\u{feff}".as_bytes()).unwrap_or(text)
}

/// Reads a whole file. The settings a release does not have may have any
/// value: their lines do nothing.
///
/// # Errors
/// [`Wrong`] when any line is.
pub(super) fn read(text: &[u8], has: &Has) -> Result<Values, Wrong> {
    let mut values = Values::default();
    let mut seen = BTreeSet::new();
    let mut twice = BTreeSet::new();
    let mut wrong = None;
    for (number, bytes) in (1..).zip(unmarked(text).split(|byte| *byte == b'\n')) {
        let read = std::str::from_utf8(bytes).map_err(|_| ()).and_then(line);
        let fits = match read {
            Ok(None) => true,
            Err(()) => false,
            Ok(Some(line)) => Which::from_word(line.name).is_some_and(|name| {
                let first = seen.insert(name);
                if !first {
                    twice.insert(name);
                }
                values.set(name, line.value, has) && first
            }),
        };
        if !fits {
            wrong.get_or_insert(number);
        }
    }
    let Some(line) = wrong else {
        return Ok(values);
    };
    let open = |id: &SettingId| {
        let state = values.connectivity.get(id);
        !twice.contains(&Which::Connectivity(*id))
            && state.is_some_and(|state| *state != SettingState::At(SettingLevel::Off))
    };
    let closed = has.connectivity.iter().copied();
    Err(Wrong {
        line,
        closed: closed.filter(|id| !open(id)).collect(),
    })
}

impl Values {
    /// Takes a line's value; `false` when the setting cannot have it.
    fn set(&mut self, name: Which, value: &str, has: &Has) -> bool {
        match name {
            Which::Connectivity(id) if has.connectivity.contains(&id) => {
                let state = SettingState::from_word(value);
                let fits = check_changes(&[SettingChange { id, state }], false).is_ok();
                if fits {
                    self.connectivity.insert(id, state);
                }
                fits
            }
            Which::ArchiveDays if has.archive => {
                let days = value.parse().ok();
                self.archive_days = days.and_then(|days| has.archive_days(days).ok());
                self.archive_days.is_some()
            }
            Which::Connectivity(_) | Which::ArchiveDays => true,
            Which::DeviceName => {
                self.device_name = checked_name(value).ok();
                self.device_name.is_some()
            }
            Which::Advanced => {
                self.advanced = match value {
                    "on" => Some(true),
                    "off" => Some(false),
                    _ => None,
                };
                self.advanced.is_some()
            }
        }
    }
}

/// What each connectivity setting's line says, right or not.
pub(super) fn said(text: &str) -> BTreeMap<SettingId, &str> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines = text
        .split('\n')
        .filter_map(|text| line(text).ok().flatten());
    lines
        .filter_map(|line| match Which::from_word(line.name)? {
            Which::Connectivity(id) => Some((id, line.value)),
            _ => None,
        })
        .collect()
}

/// A setting to write.
#[derive(Clone, Debug)]
pub(super) struct Entry {
    pub(super) name: Which,
    pub(super) value: String,
    /// Whether it is at its default, which needs no line of its own.
    pub(super) default: bool,
}

/// The text with these settings. Only lines that say something else change;
/// a setting without a line gets one at the end, beneath a comment. `None` is
/// a file that is not there yet.
pub(super) fn edited(text: Option<&str>, entries: &[Entry]) -> String {
    let text = text.unwrap_or(TOP);
    let end = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut missing: BTreeMap<Which, &Entry> =
        entries.iter().map(|entry| (entry.name, entry)).collect();
    let mut new = String::with_capacity(text.len());
    for whole in text.split_inclusive('\n') {
        let content = whole.trim_end_matches(['\r', '\n']);
        let mark = if content.starts_with('\u{feff}') {
            "\u{feff}"
        } else {
            ""
        };
        let read = line(content.trim_start_matches('\u{feff}')).ok().flatten();
        let entry = read.as_ref().and_then(|line| {
            let entry = missing.remove(&Which::from_word(line.name)?)?;
            (entry.value != line.value).then_some(entry)
        });
        match entry {
            Some(entry) => {
                let name = entry.name.as_str();
                new.extend([mark, name, " = ", &entry.value]);
                new.push_str(whole.get(content.len()..).unwrap_or_default());
            }
            None => new.push_str(whole),
        }
    }
    for entry in missing.values().filter(|entry| !entry.default) {
        if !new.is_empty() && !new.ends_with('\n') {
            new.push_str(end);
        }
        let name = entry.name.as_str();
        let comment = entry.name.comment();
        new.extend([end, "# ", &comment, end, name, " = ", &entry.value, end]);
    }
    new
}

#[cfg(test)]
mod tests;
