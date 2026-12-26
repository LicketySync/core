// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The Secret Service, which GNOME's keyring, KDE's wallet and others offer
//! on the session bus: where Linux keeps the store key.
//!
//! The key crosses the session bus as it is ("plain"). Whoever can listen
//! there is a process of the same user, which could as well ask for the key
//! itself (`keys.md` §8.2; TM-39's residuals).

use std::time::{Duration, Instant};

use licketysync_keys::key_store::StoreKey;
use zeroize::Zeroizing;

use super::format::StoreId;
use super::platform::{Asking, PlatformKeys, Unavailable};
use crate::dbus::{Bus, BusError, Message, Reader, Target, Writer};
use crate::forget::KEYRING_ENTRY;

#[cfg(test)]
mod tests;

const NAME: &str = "org.freedesktop.secrets";
const PATH: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const PROMPT: &str = "org.freedesktop.Secret.Prompt";

/// "No object", as the service writes it.
const NONE: &str = "/";

/// How long the service may take for what needs nobody.
const QUICK: Duration = Duration::from_secs(10);
/// How long the person may take to let LicketySync in.
const PATIENT: Duration = Duration::from_secs(90);

type Result<T> = std::result::Result<T, BusError>;
/// What a request of the store came to.
type Answer<T> = std::result::Result<T, Unavailable>;
type Connect = dyn Fn(Duration) -> Result<Bus> + Send + Sync;

/// The Secret Service of one session bus. It connects anew for each call, so
/// one that starts later, or again, is found.
pub struct SecretService {
    connect: Box<Connect>,
    /// How long the person may take, in all of one call.
    patient: Duration,
}

impl SecretService {
    /// The one on the bus at `address`, as `$DBUS_SESSION_BUS_ADDRESS` has it.
    #[must_use]
    pub fn at(address: String) -> Self {
        Self::by(move |time| Bus::session(&address, time))
    }

    pub(super) fn by(connect: impl Fn(Duration) -> Result<Bus> + Send + Sync + 'static) -> Self {
        Self {
            connect: Box::new(connect),
            patient: PATIENT,
        }
    }

    /// Runs `work` on a new connection.
    fn within<T>(&self, asking: Asking, work: impl FnOnce(&mut Session) -> Answer<T>) -> Answer<T> {
        work(&mut Session::open(
            (self.connect)(QUICK)?,
            asking,
            self.patient,
        )?)
    }
}

impl From<BusError> for Unavailable {
    fn from(_: BusError) -> Self {
        Self::Absent
    }
}

/// A connection to the service.
struct Session {
    bus: Bus,
    owner: String,
    asking: Asking,
    /// What is left of the time for the person.
    patient: Duration,
}

fn path(r: &mut Reader<'_>) -> Result<String> {
    Ok(r.text()?.to_owned())
}

fn flag(r: &mut Reader<'_>) -> Result<bool> {
    r.bool()
}

/// What tells LicketySync's keys from others, and then the name of what tells
/// one from another.
const APPLICATION: (&str, &str) = ("application", "licketysync");
const STORE: &str = "store";

/// What tells this key from others.
fn attributes(w: &mut Writer, id: &StoreId) {
    let store = crate::hex(id);
    w.array(8, |w| {
        for (name, value) in [APPLICATION, (STORE, &store)] {
            w.align(8);
            w.text(name);
            w.text(value);
        }
    });
}

/// Items, by whether their collections are locked.
struct Found {
    unlocked: Vec<String>,
    locked: Vec<String>,
}

impl Found {
    fn is_empty(&self) -> bool {
        self.unlocked.is_empty() && self.locked.is_empty()
    }
}

impl Session {
    fn open(mut bus: Bus, asking: Asking, patient: Duration) -> Answer<Self> {
        let (owner, user) = bus.find(NAME)?;
        if user != rustix::process::geteuid().as_raw() {
            return Err(Unavailable::Absent);
        }
        Ok(Self {
            bus,
            owner,
            asking,
            patient,
        })
    }

    /// The person's default collection, unlocked.
    fn default(&mut self) -> Answer<String> {
        let collection = self
            .call(PATH, SERVICE, "ReadAlias", "s", |w| w.text("default"))?
            .read("o", path)?;
        // One kept in memory alone would lose the key at the next login.
        if collection == NONE || collection.ends_with("/session") {
            return Err(Unavailable::Absent);
        }
        self.unlock(&collection)?;
        Ok(collection)
    }

    fn call(
        &mut self,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        arguments: impl FnOnce(&mut Writer),
    ) -> Result<Message> {
        let target = Target {
            name: &self.owner,
            path,
            interface,
        };
        self.bus.call(target, member, signature, arguments)
    }

    fn unlock(&mut self, collection: &str) -> Answer<()> {
        let (unlocked, prompt) = self
            .call(PATH, SERVICE, "Unlock", "ao", |w| {
                w.array(4, |w| w.text(collection));
            })?
            .read("aoo", |r| {
                let mut unlocked = false;
                r.array(4, |r| {
                    unlocked |= r.text()? == collection;
                    Ok(())
                })?;
                Ok((unlocked, path(r)?))
            })?;
        if prompt == NONE && !unlocked {
            return Err(Unavailable::Locked);
        }
        self.pass(&prompt)
    }

    /// Lets the service ask the person what it wants to, if anything, and if
    /// it may.
    fn pass(&mut self, prompt: &str) -> Answer<()> {
        if prompt == NONE {
            return Ok(());
        }
        if self.asking == Asking::Not {
            return Err(Unavailable::Locked);
        }
        let start = Instant::now();
        self.bus.allow(self.patient);
        let target = Target {
            name: &self.owner,
            path: prompt,
            interface: PROMPT,
        };
        let done = self
            .bus
            .call_and_wait(target, "Prompt", "s", |w| w.text(""), "Completed");
        let dismissed = match done {
            Ok(done) => done.read("bv", Reader::bool)?,
            // Nobody answered it.
            Err(BusError::TooLate) => return Err(Unavailable::Locked),
            Err(e) => return Err(e.into()),
        };
        self.patient = self.patient.saturating_sub(start.elapsed());
        self.bus.allow(QUICK);
        if dismissed {
            Err(Unavailable::Locked)
        } else {
            Ok(())
        }
    }

    /// The items of this name in every collection, since the default may be
    /// another one than when the item was made.
    fn search(&mut self, id: &StoreId) -> Result<Found> {
        self.call(PATH, SERVICE, "SearchItems", "a{ss}", |w| attributes(w, id))?
            .read("aoao", |r| {
                let mut items = || {
                    let mut items = Vec::new();
                    r.array(4, |r| {
                        items.push(path(r)?);
                        Ok(())
                    })?;
                    Ok::<_, BusError>(items)
                };
                Ok(Found {
                    unlocked: items()?,
                    locked: items()?,
                })
            })
    }

    /// The same; if there is none, once more with the default collection
    /// unlocked, since a service may not see into a locked one.
    fn find(&mut self, id: &StoreId) -> Answer<Found> {
        let found = self.search(id)?;
        if !found.is_empty() {
            return Ok(found);
        }
        self.default()?;
        Ok(self.search(id)?)
    }

    /// Whether any collection is locked.
    fn has_locked(&mut self) -> Result<bool> {
        let collections = self.property(PATH, SERVICE, "Collections", "ao", |r| {
            let mut all = Vec::new();
            r.array(4, |r| {
                all.push(path(r)?);
                Ok(())
            })?;
            Ok(all)
        })?;
        for collection in collections {
            if self.property(&collection, COLLECTION, "Locked", "b", flag)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn property<T>(
        &mut self,
        path: &str,
        interface: &str,
        name: &str,
        kind: &str,
        read: impl FnOnce(&mut Reader<'_>) -> Result<T>,
    ) -> Result<T> {
        self.call(path, PROPERTIES, "Get", "ss", |w| {
            w.text(interface);
            w.text(name);
        })?
        .read("v", |r| {
            if r.signature()? != kind {
                return Err(BusError::Malformed);
            }
            read(r)
        })
    }

    /// Unlocks the collection that holds this item, which its path begins
    /// with.
    fn unlock_around(&mut self, item: &str) -> Answer<()> {
        let (collection, _) = item.rsplit_once('/').ok_or(Unavailable::Absent)?;
        self.unlock(collection)
    }

    /// Agrees on how secrets are written: as they are.
    fn session(&mut self) -> Result<String> {
        self.call(PATH, SERVICE, "OpenSession", "sv", |w| {
            w.text("plain");
            w.signature("s");
            w.text("");
        })?
        .read("vo", |r| {
            if r.signature()? != "s" {
                return Err(BusError::Malformed);
            }
            r.text()?;
            path(r)
        })
    }
}

impl PlatformKeys for SecretService {
    fn get(&self, id: &StoreId, asking: Asking) -> Answer<Option<StoreKey>> {
        self.within(asking, |service| {
            let found = service.find(id)?;
            // All of one name are the same key.
            let item = match (found.unlocked.first(), found.locked.first()) {
                (Some(item), _) => item,
                (None, Some(item)) => {
                    service.unlock_around(item)?;
                    item
                }
                // It may be where nobody can look.
                (None, None) if service.has_locked()? => return Err(Unavailable::Locked),
                (None, None) => return Ok(None),
            };
            let session = service.session()?;
            let key = service
                .call(item, ITEM, "GetSecret", "o", |w| w.text(&session))?
                .read("(oayays)", |r| {
                    r.align(8)?;
                    r.text()?;
                    r.bytes()?;
                    let value = r.bytes()?;
                    let mut key = Zeroizing::new([0; 32]);
                    if value.len() != key.len() {
                        return Err(BusError::Malformed);
                    }
                    key.copy_from_slice(value);
                    Ok(StoreKey::from_bytes(key))
                })?;
            Ok(Some(key))
        })
    }

    fn put(&self, id: &StoreId, key: &StoreKey, asking: Asking) -> Answer<()> {
        self.within(asking, |service| {
            let collection = service.default()?;
            let session = service.session()?;
            let prompt = service
                .call(
                    &collection,
                    COLLECTION,
                    "CreateItem",
                    "a{sv}(oayays)b",
                    |w| {
                        w.array(8, |w| {
                            w.align(8);
                            w.text("org.freedesktop.Secret.Item.Label");
                            w.signature("s");
                            w.text(KEYRING_ENTRY);
                            w.align(8);
                            w.text("org.freedesktop.Secret.Item.Attributes");
                            w.signature("a{ss}");
                            attributes(w, id);
                        });
                        w.align(8);
                        w.text(&session);
                        w.bytes(&[]);
                        w.bytes(key.expose());
                        w.text("application/octet-stream");
                        // In place of one of the same name.
                        w.u32(1);
                    },
                )?
                .read("oo", |r| {
                    r.text()?;
                    path(r)
                })?;
            service.pass(&prompt)
        })
    }

    fn remove(&self, id: &StoreId, asking: Asking) -> Answer<()> {
        self.within(asking, |service| {
            let mut found = service.search(id)?;
            if found.is_empty() && service.has_locked()? {
                // A service may not see into a locked collection. What comes
                // of this is looked at below.
                let _ = service.default();
                found = service.search(id)?;
            }
            for item in &found.locked {
                service.unlock_around(item)?;
            }
            for item in found.unlocked.iter().chain(&found.locked) {
                let prompt = service
                    .call(item, ITEM, "Delete", "", |_| {})?
                    .read("o", path)?;
                service.pass(&prompt)?;
            }
            // It is gone when a search that sees everything finds nothing.
            let locked = service.has_locked()?;
            if !locked && service.search(id)?.is_empty() && !service.has_locked()? {
                Ok(())
            } else {
                Err(Unavailable::Locked)
            }
        })
    }
}
