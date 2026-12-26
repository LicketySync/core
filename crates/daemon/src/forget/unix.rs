// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Finding and erasing (`spec/local-api.md` §7.1.2).

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType};
use rustix::io::Errno;
use rustix::process::{geteuid, getuid};

use super::{Entry, Erased, Found, FoundSettings, KEYRING_ENTRY, Stays};
use crate::autostart::Autostart;
use crate::keystore::{self, Asking, KeyStoreError, PlatformKeys, StoreId, Stored};
use crate::places::{Places, real};
use crate::program::{Installed, Program as _};
use crate::registry::{self, Known, STORE};
use crate::replace::{Placed, flushed};
use crate::run::{RunDir, default_data_dir, is_left_over};
use crate::serve::{ServeError, ServeOptions, autostart, platform_keys, refuse_root};
use crate::settings::file::{SettingsFile, place};
use crate::store;

/// What is known to be there, with no service running and none able to start
/// until this is dropped or done.
pub struct Forgetting {
    found: Found,
    /// `None` when only the start at sign-in is left.
    files: Option<Files>,
    platform: Box<dyn PlatformKeys>,
    autostart: Box<dyn Autostart>,
}

/// The files to erase, in the directories that were looked at.
struct Files {
    run: RunDir,
    /// The names of the system's keys that open the key store and the next one.
    ids: Vec<StoreId>,
    /// The names to erase of the key store's.
    keys: Vec<&'static str>,
    settings: SettingsFile,
    /// The settings file's directory, if the file may go.
    settings_dir: Option<OwnedFd>,
}

/// What the computer has apart from the data directory.
pub(super) struct Around {
    /// The settings file's usual place.
    pub(super) place: PathBuf,
    pub(super) platform: Box<dyn PlatformKeys>,
    pub(super) autostart: Box<dyn Autostart>,
    /// The data directories that the person's other starts would use.
    pub(super) usual: Vec<PathBuf>,
}

impl Forgetting {
    /// Finds what there is to erase; `None` when there is nothing. Nothing is
    /// made in a directory that holds no data of LicketySync's.
    ///
    /// # Errors
    /// [`ServeError`]: a service runs, or what is there is not LicketySync's,
    /// or not safe to use. Nothing is erased then.
    pub fn begin(options: &ServeOptions) -> Result<Option<Self>, ServeError> {
        refuse_root(getuid(), geteuid())?;
        let program = Installed::new()?;
        let around = Around {
            place: place(&options.data_dir),
            platform: platform_keys(options),
            autostart: autostart(options, program.path()),
            usual: usual_data_dirs(options),
        };
        Self::find(&options.data_dir, around)
    }

    pub(super) fn find(data_dir: &Path, around: Around) -> Result<Option<Self>, ServeError> {
        let Around {
            place,
            platform,
            autostart,
            usual,
        } = around;
        let start = autostart.is_left();
        if recognise(data_dir)?.is_none() {
            // Left by a try that could not remove it, or whose data directory
            // the person removed: it would start a new LicketySync.
            return Ok(start.then(|| Self {
                found: Found {
                    data_dir: data_dir.to_owned(),
                    data: false,
                    start,
                    keys: false,
                    keyring: Vec::new(),
                    folders: Some(Vec::new()),
                    settings: None,
                },
                files: None,
                platform,
                autostart,
            }));
        }
        let run = RunDir::open(data_dir)?;
        // Again: a service may have been there until now.
        let There { keys, store } = recognise(data_dir)?.unwrap_or_default();
        let known = store
            .then(|| registry::known(data_dir, place.clone()))
            .flatten();
        let at = known.as_ref().map_or(place, |known| known.settings.clone());
        let settings = SettingsFile::at(at);
        // LicketySync's settings are never in this directory without a store:
        // with neither store nor keys, a file of that name is another program's.
        let is_whole = keys.is_some() || store;
        let is_here = settings.path().parent().map(real) == Some(real(data_dir));
        let held = if is_whole || !is_here {
            settings.hold()
        } else {
            Ok(None)
        };
        let found_settings = found_settings(data_dir, settings.path(), &held, known.as_ref());
        let stays = found_settings.as_ref().is_some_and(|it| it.stays.is_some());

        // A next one that was cut short may be all there is, or anything.
        let next = keystore::recognise(data_dir, keystore::NEW);
        let is_ours = is_whole || next.is_ok() || is_empty(&data_dir.join(keystore::NEW));
        let next = next.ok().flatten();
        let mut ids: Vec<StoreId> = [keys, next]
            .into_iter()
            .filter_map(|stored| match stored? {
                Stored::Platform(id) => Some(id),
                Stored::Other => None,
            })
            .collect();
        ids.dedup();
        let mut keyring = Vec::new();
        for other in usual.into_iter().filter(|other| !run.is_at(other)) {
            // A copy of a data directory names the same entry.
            if let Ok(Some(Stored::Platform(id))) = keystore::recognise(&other, keystore::NAME)
                && ids.contains(&id)
            {
                ids.retain(|own| *own != id);
                keyring.push(Entry::Shared(other));
            }
        }
        if !ids.is_empty() {
            keyring.push(Entry::Goes);
        }
        if !run.is_at(data_dir) {
            // What was read may be another one's.
            let why = format!("{} was moved or replaced just now", data_dir.display());
            return Err(ServeError::Io(io::Error::other(why)));
        }
        Ok(Some(Self {
            found: Found {
                data_dir: data_dir.to_owned(),
                data: true,
                start,
                keys: keys.is_some(),
                keyring,
                settings: found_settings,
                folders: known.map(|known| known.folders),
            },
            files: Some(Files {
                run,
                ids,
                keys: keystore::FILES
                    .into_iter()
                    .filter(|name| is_ours || *name != keystore::NEW)
                    .collect(),
                settings,
                settings_dir: held.ok().flatten().filter(|_| !stays),
            }),
            platform,
            autostart,
        }))
    }

    /// What there is.
    #[must_use]
    pub const fn found(&self) -> &Found {
        &self.found
    }

    /// Erases it. What fails is told, and as long as a file could not be
    /// removed, enough stays for another try to find the rest.
    #[must_use]
    pub fn erase(self) -> Erased {
        let data_dir = self.found.data_dir;
        if let Some(files) = &self.files
            && !files.run.is_at(&data_dir)
        {
            return Erased {
                remains: true,
                kept: None,
                failed: vec![format!(
                    "Nothing was erased: {} was moved or replaced since you were asked. Look where \
                     your data folder is now, and who can change the folder it was in.",
                    data_dir.display()
                )],
            };
        }
        #[cfg(test)]
        if super::cut::step().is_err() {
            return super::cut::erased();
        }
        let mut failed = Vec::new();
        // First, or it would start a new and empty LicketySync.
        if let Err(why) = self.autostart.forget() {
            failed.push(format!("{} {}", why.message, why.fix));
        }
        let mut remains = false;
        if let Some(mut files) = self.files {
            // Before the file that names it. Without that file it opens nothing.
            for id in &files.ids {
                #[cfg(test)]
                if super::cut::step().is_err() {
                    return super::cut::erased();
                }
                if let Err(why) = self.platform.remove(id, Asking::Allowed) {
                    failed.push(format!(
                        "The entry \"{KEYRING_ENTRY}\" may still be in this computer's own store \
                         of passwords: {why}. It opens only old copies of your keys, as in a \
                         backup. You can remove it there."
                    ));
                }
            }
            if let Err(why) = files.erase(&data_dir, &mut failed) {
                remains = true;
                failed.push(format!(
                    "Not everything could be removed. {why}. Run \"licketysync \
                     forget-this-computer\" again once that is put right."
                ));
            }
        }
        Erased {
            remains,
            kept: std::fs::symlink_metadata(&data_dir)
                .is_ok()
                .then_some(data_dir),
            failed,
        }
    }
}

impl Files {
    /// Erases them all or says which stopped it; what else goes wrong is told
    /// in `failed`.
    fn erase(&mut self, data_dir: &Path, failed: &mut Vec<String>) -> io::Result<()> {
        let at =
            |dir: &Path, why: io::Error| io::Error::other(format!("In {}: {why}", dir.display()));
        for name in &self.keys {
            let removed = remove_own(self.run.data(), name.as_ref());
            removed.map_err(|why| at(data_dir, why))?;
        }
        // The keys are gone for good before the list of what they open. Some
        // file systems cannot be asked for that.
        if let Placed::Unsure(why) = flushed(self.run.data())
            && !matches!(
                why.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            )
        {
            failed.push(format!(
                "Your keys are removed, but the disk did not confirm it ({why}), so they may come \
                 back if the power fails now."
            ));
        }
        if let Some(held) = &self.settings_dir {
            let path = self.settings.path();
            let erased = self.settings.erase(held);
            erased.map_err(|why| at(path.parent().unwrap_or(path), why))?;
        }
        self.erase_store(data_dir)
            .map_err(|why| at(data_dir, why))?;
        #[cfg(test)]
        super::cut::step()?;
        // Only when it is empty: what else is there is not LicketySync's. It
        // can be a link of the person's own, or in a directory that is not
        // theirs to change; it holds nothing more, and is named if it stays.
        let _ = rustix::fs::rmdir(data_dir);
        Ok(())
    }

    fn erase_store(&mut self, data_dir: &Path) -> io::Result<()> {
        let names = store::every_name(&data_dir.join(STORE)).map_err(io::Error::other)?;
        for path in &names {
            if path.ends_with(STORE) {
                // Its log is not found without it.
                let _ = flushed(self.run.data());
            }
            remove_own(self.run.data(), path.file_name().unwrap_or_default())?;
        }
        let _ = flushed(self.run.data());
        self.run.erase()
    }
}

/// Where a service of the person's has its data unless told otherwise: in the
/// usual place, or where the start at sign-in has it. None without the
/// system's keystore, as they are asked only which entry there they need. This
/// crate's tests never look into the person's own.
fn usual_data_dirs(options: &ServeOptions) -> Vec<PathBuf> {
    if !options.system_keys || cfg!(test) {
        return Vec::new();
    }
    #[cfg(target_os = "linux")]
    let recorded = crate::autostart::record::Account::own().and_then(|own| own.data_dir());
    #[cfg(target_os = "linux")]
    let recorded = recorded.ok();
    #[cfg(not(target_os = "linux"))]
    let recorded = None;
    default_data_dir().into_iter().chain(recorded).collect()
}

/// What is LicketySync's in a data directory.
#[derive(Default)]
struct There {
    keys: Option<Stored>,
    store: bool,
}

/// Looks without making or changing anything; `None` when nothing of
/// LicketySync's is there.
fn recognise(data_dir: &Path) -> Result<Option<There>, ServeError> {
    let keys = keystore::recognise(data_dir, keystore::NAME).map_err(|why| match why {
        KeyStoreError::Io(why) => ServeError::Io(why),
        _ => foreign(data_dir.join(keystore::NAME)),
    })?;
    let path = data_dir.join(STORE);
    let store = store::recognise(&path).map_err(|why| match why {
        store::OpenError::Io(why) => ServeError::Io(io::Error::other(why)),
        _ => foreign(path),
    })?;
    let is_there = keys.is_some() || store || is_left_over(data_dir)?;
    Ok(is_there.then_some(There { keys, store }))
}

/// Whether an empty file is there, as a crash leaves one.
fn is_empty(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|it| it.is_file() && it.len() == 0)
}

fn foreign(path: PathBuf) -> ServeError {
    ServeError::Foreign(path)
}

/// The settings file, and whether it is LicketySync's to remove. `held` is its
/// directory.
fn found_settings(
    data_dir: &Path,
    path: &Path,
    held: &io::Result<Option<OwnedFd>>,
    known: Option<&Known>,
) -> Option<FoundSettings> {
    let file = SettingsFile::at(path.to_owned());
    let has_any = match held {
        Ok(None) => return None,
        Ok(Some(held)) => SettingsFile::has_any(held),
        Err(_) => true,
    };
    if !has_any {
        return None;
    }
    let dir = path.parent().map(real)?;
    let is_shared = |known: &Known| {
        let mut places = Places::new(data_dir.to_owned(), None, None);
        places.set_settings_file(path.to_owned());
        places.shares_settings(known.folders.iter().map(|folder| folder.path.as_path()))
    };
    let stays = if held.is_err() || !file.is_replaceable() {
        Some(Stays::Managed)
    } else if dir == real(data_dir) {
        // No folder can be here.
        None
    } else if known.is_some_and(is_shared) {
        Some(Stays::Synced)
    } else if file.is_in_a_link() {
        Some(Stays::Managed)
    } else if known.is_none() {
        Some(Stays::MaybeSynced)
    } else {
        None
    };
    // Where it really is, whatever leads there.
    let path = dir.join(path.file_name()?);
    Some(FoundSettings { path, stays })
}

/// Removes a file that LicketySync made, if it is there. A link, a directory
/// or another user's file has the name by somebody else's doing.
///
/// # Errors
/// When it is there afterwards.
pub(crate) fn remove_own(dir: impl AsFd, name: &std::ffi::OsStr) -> io::Result<()> {
    let stat = match rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => return Ok(()),
        stat => stat?,
    };
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != geteuid().as_raw()
    {
        let name = name.display();
        return Err(io::Error::other(format!(
            "{name} is not a file that LicketySync made"
        )));
    }
    #[cfg(test)]
    super::cut::step()?;
    match rustix::fs::unlinkat(&dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(why) => Err(why.into()),
    }
}
