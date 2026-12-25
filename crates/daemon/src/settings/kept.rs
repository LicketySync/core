// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The settings in force and the file they come from
//! (`spec/settings-file.md`): the store keeps the last right file whole, so
//! that a wrong one changes nothing, a person's edit is told from a save, and
//! a save that a crash cut short is finished.

use std::fmt;
use std::path::{Path, PathBuf};

use licketysync_api::error::{ApiError, ErrorCode};
use serde::{Deserialize, Serialize};

use super::file::{NotWritten, SettingsFile, Unusable};
use super::text::{self, MAX_TEXT};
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
    /// This line is not right.
    Mistake(usize),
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
            Self::Mistake(line) => write!(f, "Line {line} of settings.ini is not right"),
            Self::Gone => f.write_str("settings.ini is gone"),
            Self::Shared => f.write_str(
                "settings.ini was changed, and it is in a synced folder, where others can change it",
            ),
            Self::Unusable(why) => write!(f, "settings.ini {why}"),
            Self::NotWritten => f.write_str("settings.ini cannot be written"),
        }
    }
}

/// What a look at the file found.
#[derive(Debug)]
pub(crate) struct Looked {
    /// The settings now in force, and what to keep.
    pub(crate) kept: Kept,
    /// Whether another program keeps the file.
    pub(crate) managed: bool,
    pub(crate) trouble: Option<Trouble>,
}

/// A save, worked out.
#[derive(Debug)]
pub(crate) struct Save {
    pub(crate) kept: Kept,
    /// Whether the file changes with it.
    pub(crate) writes: bool,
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

    fn on_disk(&self) -> SettingsFile {
        SettingsFile::at(self.file.path.clone())
    }

    /// Reads the file, and takes in what a person changed in it, or finishes
    /// the save that a crash cut short. `shared` says whether the file is in
    /// a synced folder; it is asked only about a file that changed.
    pub(crate) fn look(&self, has: &Has, shared: impl FnOnce() -> bool) -> Looked {
        let mut looked = Looked {
            kept: self.clone(),
            managed: false,
            trouble: None,
        };
        looked.trouble = looked.take(self, has, shared).err();
        looked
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
        let mut kept = Self {
            book,
            file: self.file.clone(),
        };
        let writes = old.as_ref() != Some(&new);
        if writes {
            if self.file.before.is_some() {
                // The one before that could come back, and count as an edit.
                return Err(self.refusal(&Trouble::NotWritten));
            }
            kept.file.before = Some(Before { text: old.clone() });
            kept.file.text = Some(new);
        }
        Ok(Save { kept, writes })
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
        self.managed = found.as_ref().is_some_and(|found| found.managed);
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
        if !self.managed && before.is_some_and(|before| is(&before.text)) {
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
            Trouble::Mistake(wrong.line)
        })?;
        let text = String::from_utf8(found).map_err(|_| Trouble::Mistake(1))?;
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
        self.kept.file.text = Some(text);
        self.kept.file.before = None;
        self.kept.right();
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
