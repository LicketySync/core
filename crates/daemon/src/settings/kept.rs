// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The settings in force and the file they come from
//! (`spec/settings-file.md`): the store keeps the last right file whole, so
//! that a wrong one changes nothing, a person's edit is told from a save, and
//! a save that a crash cut short is finished.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use licketysync_api::error::{ApiError, ErrorCode};
use licketysync_api::settings::{
    ChangedSetting, FileProblem, PutBack, SettingChange, SettingId, SettingState, Settings,
    SettingsFile as ShownFile, check_changes,
};
use serde::{Deserialize, Serialize};

use super::file::{NotWritten, SettingsFile, Unusable};
use super::text::{self, MAX_TEXT, Mistake};
use super::{Book, Has, Last};
use crate::places::real;
use crate::replace::Placed;
use crate::service::Answer;

/// The settings as the store keeps them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Kept {
    pub(crate) book: Book,
    file: KeptFile,
    /// What was changed in the file, by the name there, until the person has
    /// seen it.
    edits: BTreeMap<String, Edited>,
}

/// A setting that was changed in the file: `None` for the computer's name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Edited {
    before: Option<String>,
    after: Option<String>,
}

/// The settings file as it was when it was last right.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct KeptFile {
    /// The data directory it was chosen for: a copy of that has another file.
    #[serde(with = "any_path")]
    data_dir: PathBuf,
    #[serde(with = "any_path")]
    path: PathBuf,
    /// `None` until there is one.
    text: Option<String>,
    /// What a save was replacing, until the new file is sure to last.
    before: Option<Before>,
    /// Whether others could change the file at a look since then, so that a
    /// line that differs may be theirs.
    doubted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Before {
    /// `None` for no file.
    text: Option<String>,
}

/// A path as it is kept: one that is no UTF-8 as its bytes, which serde would
/// refuse, and with it every change of the settings.
mod any_path {
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Written {
        Text(PathBuf),
        Bytes(Vec<u8>),
    }

    pub(super) fn serialize<S: Serializer>(path: &Path, to: S) -> Result<S::Ok, S::Error> {
        match path.to_str() {
            Some(text) => text.serialize(to),
            None => path.as_os_str().as_bytes().serialize(to),
        }
    }

    pub(super) fn deserialize<'a, D: Deserializer<'a>>(from: D) -> Result<PathBuf, D::Error> {
        Ok(match Written::deserialize(from)? {
            Written::Text(path) => path,
            Written::Bytes(bytes) => OsString::from_vec(bytes).into(),
        })
    }
}

/// Why the file is not used; the last good settings stay.
#[derive(Debug)]
pub(crate) enum Trouble {
    /// A line is not right.
    Mistake(Mistake),
    /// It is no longer there.
    Gone,
    /// It was changed in a synced folder, where others can.
    Shared,
    /// Something is wrong with the file itself.
    Unusable(Unusable),
    /// A save could not be finished.
    NotWritten,
}

impl fmt::Display for Trouble {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mistake(Mistake { line, .. }) => {
                write!(f, "Line {line} of settings.ini is not right")
            }
            Self::Gone => f.write_str("settings.ini is gone"),
            Self::Shared => f.write_str(
                "settings.ini was changed, and it is in a synced folder, where others can change it",
            ),
            Self::Unusable(why) => write!(f, "settings.ini {why}"),
            Self::NotWritten => f.write_str("settings.ini cannot be written"),
        }
    }
}

impl Trouble {
    /// What to do about it.
    fn fix(&self) -> String {
        match self {
            Self::Mistake(mistake) => return mistake.fix(),
            Self::Gone => "Put the file back, or an empty one to choose again.",
            Self::Shared => {
                "Look at what the file says. Then unlink the folder it is in, or undo the change."
            }
            Self::Unusable(Unusable::NotAFile) => "Move away what is in its place.",
            Self::Unusable(Unusable::TooLarge) => "Make it smaller than 64 KiB.",
            Self::Unusable(Unusable::Exposed | Unusable::NoDirectory(_)) => {
                "Keep other users out, and look at what the file says."
            }
            Self::Unusable(Unusable::Io(_)) => "Make sure that you can read the file.",
            Self::NotWritten => {
                "Make sure that the disk is not full and that you can write in the file's folder."
            }
        }
        .to_owned()
    }
}

/// How the file was at a look.
#[derive(Debug, Default)]
pub(crate) struct Standing {
    /// Whether another program keeps it.
    pub(crate) managed: bool,
    /// Why it is not used, if it is not.
    pub(crate) trouble: Option<Trouble>,
    /// Whether something else may take its place, if it is not used.
    pub(crate) replaceable: bool,
}

/// What a look at the file found.
#[derive(Debug)]
pub(crate) struct Looked {
    /// The settings now in force, and what to keep.
    pub(crate) kept: Kept,
    pub(crate) standing: Standing,
}

/// What a save does to the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Nothing: it says so already.
    Leave,
    /// It changes some lines.
    Edit,
    /// It sets a file that is not used aside, and puts a right one there.
    PutBack,
}

/// A save, worked out.
#[derive(Debug)]
pub(crate) struct Save {
    pub(crate) kept: Kept,
    pub(crate) step: Step,
}

impl Kept {
    /// The settings of the service with this data directory, whose file is at
    /// `place` unless one was chosen for it before.
    pub(crate) fn at(mut self, data_dir: &Path, place: PathBuf) -> Self {
        let data_dir = real(data_dir);
        if self.file.data_dir != data_dir {
            self.book.doubt_closed();
            self.file = KeptFile {
                data_dir,
                path: place,
                ..KeptFile::default()
            };
        }
        self.book.check_defaults();
        self
    }

    pub(crate) fn path(&self) -> &Path {
        &self.file.path
    }

    /// The file is right: what a wrong one closed opens, and its lines are
    /// the person's.
    fn right(&mut self) {
        self.book.closed.clear();
        self.file.doubted = false;
    }

    /// What the last right file says of each connectivity setting.
    fn said(&self) -> BTreeMap<SettingId, &str> {
        self.file
            .text
            .as_deref()
            .map(text::said)
            .unwrap_or_default()
    }

    fn on_disk(&self) -> SettingsFile {
        SettingsFile::at(self.file.path.clone())
    }

    /// Reads the file, and takes in what a person changed in it, or finishes
    /// the save that a crash cut short. `shared` says whether the file is in
    /// a synced folder; it is asked only about a file that changed.
    pub(crate) fn look(&self, has: &Has, shared: impl FnOnce() -> bool) -> Looked {
        let mut looked = Looked {
            kept: self.clone(),
            standing: Standing::default(),
        };
        let trouble = looked.take(self, has, shared).err();
        looked.standing.replaceable = trouble.is_some() && self.on_disk().is_replaceable();
        // One that leads to no usable file is another program's all the same.
        looked.standing.managed |= trouble.is_some() && self.on_disk().is_link();
        looked.standing.trouble = trouble;
        looked
    }

    /// The settings as the API shows them, with how their file is.
    pub(crate) fn view(&self, standing: &Standing, has: &Has, computer: &str) -> Settings {
        let mut settings = self.book.view(has, computer);
        // A file that is not used says nothing that could be confirmed.
        if standing.trouble.is_none() {
            let said = self.said();
            for setting in &mut settings.connectivity {
                let word = said.get(&setting.id);
                let state = word.map(|word| SettingState::from_word(word));
                setting.in_file = state.filter(|state| {
                    let (id, state) = (setting.id, *state);
                    setting.state == SettingState::Unconfirmed
                        && check_changes(&[SettingChange { id, state }], false).is_ok()
                });
            }
        }
        let value = |value: &Option<String>| value.as_deref().unwrap_or(computer).to_owned();
        let changed = self.edits.iter().map(|(name, edited)| ChangedSetting {
            name: name.clone(),
            before: value(&edited.before),
            after: value(&edited.after),
        });
        // The computer's own name, written down, is no change.
        let changed = changed.filter(|changed| changed.before != changed.after);
        settings.file = Some(ShownFile {
            path: self.path().display().to_string(),
            managed: standing.managed,
            problem: standing
                .trouble
                .as_ref()
                .map(|it| self.problem(it, standing)),
            changed: changed.collect(),
        });
        settings
    }

    fn problem(&self, trouble: &Trouble, standing: &Standing) -> FileProblem {
        let mistake = match trouble {
            Trouble::Mistake(mistake) => Some(mistake),
            _ => None,
        };
        let put_back = if self.file.text.is_some() {
            PutBack::LastGood
        } else {
            PutBack::Nothing
        };
        FileProblem {
            line: mistake.and_then(|mistake| u64::try_from(mistake.line).ok()),
            text: mistake.and_then(|mistake| mistake.text.clone()),
            message: format!("{trouble}."),
            fix: trouble.fix(),
            off: self.book.closed().collect(),
            put_back: standing.replaceable.then_some(put_back),
        }
    }

    /// Notes what a person changed in the file, for them to see. Before the
    /// setup is answered nothing was chosen that could have changed.
    fn note_edits(&mut self, old: &Book, has: &Has) {
        if !old.is_answered() {
            return;
        }
        let mut now = self.book.values(has);
        for (name, before) in old.values(has) {
            let after = now.remove(name).flatten();
            if before != after {
                let edited = self.edits.entry(name.to_owned()).or_insert(Edited {
                    before,
                    after: None,
                });
                edited.after = after;
            }
        }
        self.edits.retain(|_, edited| edited.before != edited.after);
    }

    /// The person has seen what was changed in the file.
    pub(crate) fn seen(&mut self) {
        self.edits.clear();
    }

    /// These settings in place of the ones there are.
    ///
    /// # Errors
    /// `too-large` when the file would be, and `settings-file` when the disk
    /// did not make the last save last.
    pub(crate) fn save(&self, book: Book, has: &Has) -> Answer<Save> {
        let old = &self.file.text;
        let new = text::edited(old.as_deref(), &book.entries(has));
        if new.len() > MAX_TEXT {
            return Err(ErrorCode::TooLarge.into());
        }
        let mut kept = self.with(book, has);
        let writes = old.as_ref() != Some(&new);
        if writes {
            if self.file.before.is_some() {
                // The one before that could come back, and count as an edit.
                return Err(self.refusal(&Trouble::NotWritten));
            }
            kept.file.before = Some(Before { text: old.clone() });
            kept.file.text = Some(new);
        }
        let step = if writes { Step::Edit } else { Step::Leave };
        Ok(Save { kept, step })
    }

    /// These settings, and what was changed in the file but for what they
    /// change again.
    fn with(&self, book: Book, has: &Has) -> Self {
        let now = book.values(has);
        let mut edits = self.edits.clone();
        edits.retain(|name, edited| now.get(name.as_str()) == Some(&edited.after));
        Self {
            book,
            file: self.file.clone(),
            edits,
        }
    }

    /// The last right settings, or with `defaults` the recommended ones, and a
    /// file that says so in the place of one that is not used.
    ///
    /// # Errors
    /// `too-large` when the file would be.
    pub(crate) fn put_back(&self, defaults: bool, has: &Has) -> Answer<Save> {
        let mut kept = self.clone();
        if defaults {
            kept = self.with(self.book.recommended(has), has);
            let new = text::edited(self.file.text.as_deref(), &kept.book.entries(has));
            if new.len() > MAX_TEXT {
                return Err(ErrorCode::TooLarge.into());
            }
            kept.file.text = Some(new);
        }
        // The new file is written where the wrong one is gone from.
        let text = &kept.file.text;
        kept.file.before = text.is_some().then_some(Before { text: None });
        Ok(Save {
            kept,
            step: Step::PutBack,
        })
    }

    /// Does to the file what a save is about.
    pub(crate) fn carry_out(&mut self, step: Step) -> Result<(), NotWritten> {
        match step {
            Step::Leave => Ok(()),
            Step::Edit => self.write(),
            Step::PutBack => {
                let text = self.file.text.as_deref();
                if let Placed::Lasting = self.on_disk().put_back(text)? {
                    self.file.before = None;
                }
                if self.file.text.is_none() {
                    // No right file can open these again.
                    self.book.doubt_closed();
                }
                self.right();
                Ok(())
            }
        }
    }

    /// Puts the file that was saved in the place of the one before.
    pub(crate) fn write(&mut self) -> Result<(), NotWritten> {
        let (Some(before), Some(text)) = (&self.file.before, &self.file.text) else {
            return Ok(());
        };
        let old = before.text.as_deref().map(str::as_bytes);
        if let Placed::Lasting = self.on_disk().write(old, text)? {
            self.file.before = None;
        }
        Ok(())
    }

    /// The answer to a change while the file is not used.
    pub(crate) fn refusal(&self, trouble: &Trouble) -> ApiError {
        let mut error = ApiError::new(ErrorCode::SettingsFile);
        let path = self.path().display();
        error.message = format!("{trouble}, so nothing was changed. The file is {path}.");
        error.fix = format!("{} Then try again.", trouble.fix());
        error
    }

    /// The answer to a change of a file that another program keeps.
    pub(crate) fn managed(&self) -> ApiError {
        let mut error = ApiError::new(ErrorCode::SettingsManaged);
        error.message = format!("{} The file is {}.", error.message, self.path().display());
        error
    }
}

impl Looked {
    fn take(
        &mut self,
        old: &Kept,
        has: &Has,
        shared: impl FnOnce() -> bool,
    ) -> Result<(), Trouble> {
        let found = old.on_disk().read().map_err(|why| {
            self.kept.file.doubted |= matches!(why, Unusable::Exposed);
            Trouble::Unusable(why)
        })?;
        self.standing.managed = found.as_ref().is_some_and(|found| found.managed);
        let found = found.map(|found| found.text);
        let is = |text: &Option<String>| found.as_deref() == text.as_deref().map(str::as_bytes);
        if is(&old.file.text) {
            if found.is_none() {
                // There never was a right file, so none can open these again.
                self.kept.book.doubt_closed();
                return Ok(());
            }
            // A save got this far. What it replaced is an edit like any other
            // from now on, once a power cut cannot bring it back.
            if old.file.before.is_some() && old.on_disk().flush().is_ok() {
                self.kept.file.before = None;
            }
            self.kept.right();
            return Ok(());
        }
        let before = old.file.before.as_ref();
        if !self.standing.managed && before.is_some_and(|before| is(&before.text)) {
            self.kept.write().map_err(|_| Trouble::NotWritten)?;
            self.kept.right();
            return Ok(());
        }
        let found = found.ok_or(Trouble::Gone)?;
        if shared() {
            self.kept.file.doubted = true;
            return Err(Trouble::Shared);
        }
        let values = text::read(&found, has).map_err(|wrong| {
            self.kept.book.closed.extend(wrong.closed);
            Trouble::Mistake(wrong.mistake)
        })?;
        // It was read line by line, so it is text.
        let text = String::from_utf8_lossy(&found).into_owned();
        let saved = old.file.text.as_deref().filter(|_| !old.file.doubted);
        let last = saved.and_then(|saved| {
            let before = match before {
                // The very first save was cut short, so this file is new here.
                Some(Before { text: None }) => return None,
                Some(Before { text }) => text.as_deref(),
                None => None,
            };
            Some(Last { saved, before })
        });
        self.kept.book = old.book.taken(last, &text, values, has);
        // Nobody confirms a line that says something else than they saw.
        let (was, now) = (old.said(), text::said(&text));
        let open = has.connectivity.iter();
        let mut open = open.filter(|id| self.kept.book.state(**id) == SettingState::Unconfirmed);
        if self.kept.book.revision() == old.book.revision()
            && open.any(|id| was.get(id) != now.get(id))
        {
            self.kept.book.renumber();
        }
        self.kept.file.text = Some(text);
        self.kept.file.before = None;
        self.kept.right();
        self.kept.note_edits(&old.book, has);
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
