// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The text of `settings.ini` (`spec/settings-file.md`): reading it, and
//! changing single lines of it. What the disk and the store do with it is in
//! the modules beside this one.

use std::collections::{BTreeMap, BTreeSet};

use licketysync_api::limits::MAX_ARCHIVE_DAYS;
use licketysync_api::settings::check_changes;
use licketysync_api::settings::{SettingChange, SettingId, SettingLevel, SettingState};
use licketysync_api::texts::{ADVANCED_NAME, ARCHIVE_NAME, ARCHIVE_OFF, DEVICE_NAME};

use super::{Has, MAX_NAME, checked_name};

/// The largest file, in bytes.
pub(crate) const MAX_TEXT: usize = 64 * 1024;

/// What a file that LicketySync makes begins with.
const TOP: &str = "\
# LicketySync's settings on this device. You can also change everything on its
# page, or with \"licketysync settings\".
# After you change this file, run: licketysync settings reload
# Until then, or until LicketySync starts again, the old settings count.
";

/// A setting the file can hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Which {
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

    pub(super) const fn as_str(self) -> &'static str {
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
            Self::ArchiveDays => format!("{ARCHIVE_NAME} this many days. {ARCHIVE_OFF}"),
            Self::Advanced => format!("{ADVANCED_NAME}: on or off"),
        }
    }
}

/// The longest piece of a wrong line that is shown, in characters.
const SHOWN: usize = 100;

/// What is wrong with a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// It is neither a comment nor `name = value`.
    NoSetting,
    /// Its name is no setting's.
    UnknownName,
    /// Its setting has a line already.
    Twice,
    /// The setting cannot have its value.
    Value(Which),
    /// It is not UTF-8.
    NotText,
}

impl Why {
    /// What to do about it.
    fn fix(self) -> String {
        match self {
            Self::NoSetting => "Write each setting as \"name = value\", on a line of its own, and \
                                begin a comment with #."
                .to_owned(),
            Self::UnknownName => "LicketySync has no setting of that name. Correct the name, or \
                                  remove the line."
                .to_owned(),
            Self::Twice => "The file has two lines for this setting. Remove one.".to_owned(),
            Self::NotText => "Save the file as UTF-8 text.".to_owned(),
            Self::Value(Which::Connectivity(id)) => {
                let levels: Vec<_> = id.levels().iter().map(|level| level.as_str()).collect();
                format!("Use {} or default.", levels.join(", "))
            }
            Self::Value(Which::DeviceName) => format!("Use a name of 1 to {MAX_NAME} characters."),
            Self::Value(Which::ArchiveDays) => {
                format!("Use a number of days from 0 to {MAX_ARCHIVE_DAYS}.")
            }
            Self::Value(Which::Advanced) => "Use on or off.".to_owned(),
        }
    }
}

/// The first line of a file that is wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mistake {
    /// Which line, from 1.
    pub(crate) line: usize,
    /// What it says, unless it may hold a key.
    pub(crate) text: Option<String>,
    pub(crate) why: Why,
}

impl Mistake {
    /// What to do about it.
    pub(crate) fn fix(&self) -> String {
        let fix = self.why.fix();
        if self.text.is_some() || self.why == Why::NotText {
            return fix;
        }
        format!(
            "The line is not shown, since it may hold a folder's key. If it does, remove it: \
             whoever sees the file could use the key. {fix}"
        )
    }
}

/// Whether a line may hold a folder's key, or a part of one, which somebody
/// pasted in the wrong place: a key string, a link, or three words in a row
/// that could be from a write key's 24.
fn has_key(line: &str) -> bool {
    let line = line.to_lowercase();
    let whole: String = line
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control() && *c != char::REPLACEMENT_CHARACTER)
        .collect();
    if ["lsw1", "lsr1", "lss1", "/join#"]
        .iter()
        .any(|key| whole.contains(key))
    {
        return true;
    }
    let mut row = 0;
    for word in line.split(|c: char| c.is_whitespace() || c.is_control() || c == ',') {
        let word = word.trim_matches(|c: char| !c.is_alphabetic());
        if word.is_empty() {
            // A number or a sign between two words.
            continue;
        }
        let fits = (3..=8).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_lowercase());
        row = if fits { row + 1 } else { 0 };
        if row == 3 {
            return true;
        }
    }
    false
}

/// A line as it may be shown: cut short, and without control characters.
/// `None` when it is no text or may hold a key.
fn shown(line: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(line).ok()?.trim();
    // Text in another encoding, which would hide a key's words.
    if text.contains('\0') || has_key(text) {
        return None;
    }
    let plain = |c: char| {
        if c.is_control() {
            char::REPLACEMENT_CHARACTER
        } else {
            c
        }
    };
    let mut shown: String = text.chars().take(SHOWN).map(plain).collect();
    if text.chars().nth(SHOWN).is_some() {
        shown.push('…');
    }
    Some(shown)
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
    pub(super) mistake: Mistake,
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
fn line(text: &str) -> Result<Option<Line<'_>>, Why> {
    let text = text.trim();
    if text.is_empty() || text.starts_with(['#', ';']) {
        return Ok(None);
    }
    let (name, value) = text.split_once('=').ok_or(Why::NoSetting)?;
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
        let read = std::str::from_utf8(bytes);
        let read = read.map_err(|_| Why::NotText).and_then(line);
        let why = match read {
            Ok(None) => None,
            Err(why) => Some(why),
            Ok(Some(line)) => match Which::from_word(line.name) {
                None => Some(Why::UnknownName),
                Some(name) => {
                    let fits = values.set(name, line.value, has);
                    if !seen.insert(name) {
                        twice.insert(name);
                        Some(Why::Twice)
                    } else if fits {
                        None
                    } else {
                        Some(Why::Value(name))
                    }
                }
            },
        };
        if let Some(why) = why {
            // A NUL comes from text in another encoding.
            let why = if bytes.contains(&0) {
                Why::NotText
            } else {
                why
            };
            wrong.get_or_insert_with(|| Mistake {
                line: number,
                text: shown(bytes),
                why,
            });
        }
    }
    let Some(mistake) = wrong else {
        return Ok(values);
    };
    let open = |id: &SettingId| {
        let state = values.connectivity.get(id);
        !twice.contains(&Which::Connectivity(*id))
            && state.is_some_and(|state| *state != SettingState::At(SettingLevel::Off))
    };
    let closed = has.connectivity.iter().copied();
    Err(Wrong {
        mistake,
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
