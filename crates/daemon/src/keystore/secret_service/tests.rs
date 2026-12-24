// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The Secret Service's client against a service made up in this process.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use std::sync::{Arc, Mutex};

use super::*;
use crate::dbus::tests::{Call, OWNER, bus_with, signal};

const LOGIN: &str = "/org/freedesktop/secrets/collection/login";
const OTHER: &str = "/org/freedesktop/secrets/collection/other";

/// A Secret Service with any collections.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is one thing that a test sets"
)]
struct Fake {
    user: u32,
    /// The default collection.
    alias: &'static str,
    locked: Vec<String>,
    /// Whether it does not see into locked collections.
    blind: bool,
    /// Whether the person dismisses the prompt.
    dismisses: bool,
    prompts: usize,
    /// By the number at the end of their paths; `None` once deleted.
    items: Vec<Option<Item>>,
    /// Whether making or deleting an item needs a prompt.
    asks_for_items: bool,
    /// Whether it says that it deletes items and does not.
    keeps: bool,
    /// What waits for the person.
    waits: Option<Change>,
}

/// An item: its collection, its attributes' bytes, what `GetSecret` gives.
#[derive(Clone)]
struct Item(String, Vec<u8>, Vec<u8>);

enum Change {
    Unlock(String),
    Make(Item),
    Delete(usize),
}

impl Default for Fake {
    fn default() -> Self {
        Self {
            user: rustix::process::geteuid().as_raw(),
            alias: LOGIN,
            locked: Vec::new(),
            blind: false,
            dismisses: false,
            prompts: 0,
            items: Vec::new(),
            asks_for_items: false,
            keeps: false,
            waits: None,
        }
    }
}

const ASK: &str = "/org/freedesktop/secrets/prompt/1";

/// Reads `a{ss}` as text, in order.
fn read_attributes(r: &mut Reader<'_>) -> Result<Vec<u8>> {
    let mut all = Vec::new();
    r.array(8, |r| {
        r.align(8)?;
        for _ in 0..2 {
            all.extend_from_slice(r.text()?.as_bytes());
            all.push(b'\n');
        }
        Ok(())
    })?;
    Ok(all)
}

impl Fake {
    fn is_locked(&self, collection: &str) -> bool {
        self.locked.iter().any(|locked| locked == collection)
    }

    fn change(&mut self, change: Change) {
        match change {
            Change::Unlock(collection) => self.locked.retain(|locked| *locked != collection),
            Change::Make(new) => {
                let same = |old: &&mut Option<Item>| {
                    let old = old.as_ref();
                    old.is_some_and(|old| (&old.0, &old.1) == (&new.0, &new.1))
                };
                match self.items.iter_mut().find(same) {
                    Some(old) => *old = Some(new),
                    None => self.items.push(Some(new)),
                }
            }
            Change::Delete(_) if self.keeps => {}
            Change::Delete(at) => self.items[at] = None,
        }
    }

    /// Makes the change, or has it wait; answers the prompt's path.
    fn change_or_wait(&mut self, change: Change, waits: bool) -> &'static str {
        if waits {
            self.waits = Some(change);
            ASK
        } else {
            self.change(change);
            NONE
        }
    }

    fn count(&self) -> usize {
        self.items.iter().flatten().count()
    }

    fn answer(&mut self, call: &Call) -> Vec<Vec<u8>> {
        let member = call.member();
        let reply = match member {
            "ReadAlias" => {
                assert!(call.is_to(SERVICE));
                call.reply("o", |w| w.text(self.alias))
            }
            "Unlock" => {
                let mut wanted = String::new();
                let read = |r: &mut Reader<'_>| {
                    r.array(4, |r| {
                        r.text()?.clone_into(&mut wanted);
                        Ok(())
                    })
                };
                call.message.read("ao", read).unwrap();
                let locked = self.is_locked(&wanted);
                let prompt = self.change_or_wait(Change::Unlock(wanted.clone()), locked);
                call.reply("aoo", |w| {
                    w.array(4, |w| {
                        if !locked {
                            w.text(&wanted);
                        }
                    });
                    w.text(prompt);
                })
            }
            "Prompt" => {
                assert_eq!(call.path(), ASK);
                self.prompts += 1;
                if let Some(change) = self.waits.take().filter(|_| !self.dismisses) {
                    self.change(change);
                }
                let done = signal(OWNER, ASK, PROMPT, "Completed", "bv", |w| {
                    w.u32(self.dismisses.into());
                    w.signature("s");
                    w.text("");
                });
                return vec![call.reply("", |_| {}), done];
            }
            "Get" => {
                assert!(call.is_to(PROPERTIES));
                call.reply("v", |w| {
                    if call.path() == PATH {
                        w.signature("ao");
                        w.array(4, |w| [LOGIN, OTHER].iter().for_each(|it| w.text(it)));
                    } else {
                        w.signature("b");
                        w.u32(self.is_locked(call.path()).into());
                    }
                })
            }
            "OpenSession" => call.reply("vo", |w| {
                w.signature("s");
                w.text("");
                w.text("/session/1");
            }),
            "SearchItems" => {
                assert_eq!(call.path(), PATH);
                let wanted = call.message.read("a{ss}", read_attributes).unwrap();
                let list = |w: &mut Writer, locked: bool| {
                    w.array(4, |w| {
                        for (at, item) in self.items.iter().enumerate() {
                            let Some(Item(collection, attributes, _)) = item else {
                                continue;
                            };
                            let fits = self.is_locked(collection) == locked;
                            if fits && *attributes == wanted && !(locked && self.blind) {
                                w.text(&format!("{collection}/{at}"));
                            }
                        }
                    });
                };
                call.reply("aoao", |w| {
                    list(w, false);
                    list(w, true);
                })
            }
            "CreateItem" => {
                assert!(!self.is_locked(call.path()));
                let (name, value) = call.message.read("a{sv}(oayays)b", read_new_item).unwrap();
                let item = Item(call.path().to_owned(), name, value);
                let prompt = self.change_or_wait(Change::Make(item), self.asks_for_items);
                call.reply("oo", |w| {
                    w.text("/item");
                    w.text(prompt);
                })
            }
            "GetSecret" | "Delete" => {
                let (collection, at) = call.path().rsplit_once('/').unwrap();
                assert!(!self.is_locked(collection));
                let at: usize = at.parse().unwrap();
                let Item(_, _, value) = self.items[at].clone().unwrap();
                if member == "Delete" {
                    let prompt = self.change_or_wait(Change::Delete(at), self.asks_for_items);
                    call.reply("o", |w| w.text(prompt))
                } else {
                    call.reply("(oayays)", |w| {
                        w.align(8);
                        w.text("/session/1");
                        w.bytes(&[]);
                        w.bytes(&value);
                        w.text("application/octet-stream");
                    })
                }
            }
            _ => call.error(OWNER, "org.freedesktop.DBus.Error.UnknownMethod"),
        };
        vec![reply]
    }
}

fn read_new_item(r: &mut Reader<'_>) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut item = Vec::new();
    r.array(8, |r| {
        r.align(8)?;
        let property = r.text()?.to_owned();
        if r.signature()? == "s" {
            assert!(property.ends_with(".Label"));
            assert!(r.text()?.starts_with("LicketySync"));
        } else {
            assert!(property.ends_with(".Attributes"));
            item = read_attributes(r)?;
        }
        Ok(())
    })?;
    r.align(8)?;
    assert_eq!(r.text()?, "/session/1");
    assert_eq!(r.bytes()?, b"");
    let value = r.bytes()?.to_vec();
    r.text()?;
    assert!(r.bool()?, "it replaces one of the same name");
    Ok((item, value))
}

fn service(fake: Fake) -> (SecretService, Arc<Mutex<Fake>>) {
    let fake = Arc::new(Mutex::new(fake));
    let shared = fake.clone();
    let service = SecretService::by(move |time| {
        let shared = shared.clone();
        let user = shared.lock().unwrap().user;
        bus_with(time, user, move |call| shared.lock().unwrap().answer(call))
    });
    (service, fake)
}

fn key(byte: u8) -> StoreKey {
    StoreKey::from_bytes(Zeroizing::new([byte; 32]))
}

fn has(service: &SecretService, id: u8) -> Option<[u8; 32]> {
    let key = service.get(&[id; 16], Asking::Not).unwrap();
    key.map(|key| *key.expose())
}

#[test]
fn a_key_is_kept_found_replaced_and_removed_by_its_name() {
    let (service, fake) = service(Fake::default());
    assert_eq!(has(&service, 1), None);
    service.put(&[1; 16], &key(10), Asking::Not).unwrap();
    service.put(&[2; 16], &key(20), Asking::Not).unwrap();
    assert_eq!(has(&service, 1), Some([10; 32]));
    assert_eq!(has(&service, 2), Some([20; 32]));
    service.put(&[1; 16], &key(11), Asking::Not).unwrap();
    assert_eq!(has(&service, 1), Some([11; 32]));
    service.remove(&[1; 16], Asking::Not).unwrap();
    service.remove(&[1; 16], Asking::Not).unwrap();
    assert_eq!(has(&service, 1), None);
    assert_eq!(has(&service, 2), Some([20; 32]));
    assert_eq!(fake.lock().unwrap().prompts, 0);
}

#[test]
fn a_locked_service_asks_only_when_it_may() {
    let (service, fake) = service(Fake::default());
    service.put(&[1; 16], &key(1), Asking::Not).unwrap();
    fake.lock().unwrap().locked = vec![LOGIN.to_owned()];
    assert!(service.get(&[1; 16], Asking::Not).is_err());
    assert!(service.put(&[2; 16], &key(2), Asking::Not).is_err());
    assert!(service.remove(&[1; 16], Asking::Not).is_err());
    assert_eq!(fake.lock().unwrap().prompts, 0);

    fake.lock().unwrap().dismisses = true;
    assert!(service.get(&[1; 16], Asking::Allowed).is_err());
    fake.lock().unwrap().dismisses = false;
    let found = service.get(&[1; 16], Asking::Allowed).unwrap().unwrap();
    assert_eq!(found.expose(), &[1; 32]);
    assert_eq!(fake.lock().unwrap().prompts, 2);
}

#[test]
fn only_a_lasting_collection_of_the_same_user_is_used() {
    let me = rustix::process::geteuid().as_raw();
    for (user, alias) in [
        (me, NONE),
        (me, "/org/freedesktop/secrets/collection/session"),
        (me + 1, LOGIN),
    ] {
        let (service, fake) = service(Fake {
            user,
            alias,
            ..Fake::default()
        });
        assert!(
            service.put(&[1; 16], &key(1), Asking::Not).is_err(),
            "{alias}"
        );
        assert!(service.get(&[1; 16], Asking::Allowed).is_err(), "{alias}");
        assert_eq!(fake.lock().unwrap().count(), 0);
    }
}

#[test]
fn a_locked_service_takes_and_forgets_a_key_once_the_person_lets_it() {
    let (service, fake) = service(Fake::default());
    let lock = || fake.lock().unwrap().locked = vec![LOGIN.to_owned()];
    lock();
    let refused = service.put(&[1; 16], &key(1), Asking::Not);
    assert_eq!(refused, Err(Unavailable::Locked));
    service.put(&[1; 16], &key(1), Asking::Allowed).unwrap();
    assert_eq!(has(&service, 1), Some([1; 32]));
    lock();
    service.remove(&[1; 16], Asking::Allowed).unwrap();
    assert_eq!(has(&service, 1), None);
    assert_eq!(fake.lock().unwrap().prompts, 2);
}

/// The person chose another default collection after the key was put.
#[test]
fn a_key_is_found_and_removed_when_the_default_collection_changed() {
    let (service, fake) = service(Fake::default());
    service.put(&[1; 16], &key(1), Asking::Not).unwrap();
    fake.lock().unwrap().alias = OTHER;
    assert_eq!(has(&service, 1), Some([1; 32]));

    // Its collection is the one to unlock, and the default is not.
    fake.lock().unwrap().locked = vec![LOGIN.to_owned()];
    let locked = Err(Unavailable::Locked);
    assert_eq!(service.get(&[1; 16], Asking::Not).map(drop), locked);
    assert!(service.remove(&[1; 16], Asking::Not).is_err());
    assert_eq!(fake.lock().unwrap().count(), 1);
    assert!(service.get(&[1; 16], Asking::Allowed).unwrap().is_some());
    assert_eq!(fake.lock().unwrap().prompts, 1);

    // One more of the same name, and each is removed.
    service.put(&[1; 16], &key(1), Asking::Not).unwrap();
    assert_eq!(fake.lock().unwrap().count(), 2);
    fake.lock().unwrap().locked = vec![LOGIN.to_owned()];
    service.remove(&[1; 16], Asking::Allowed).unwrap();
    assert_eq!(fake.lock().unwrap().count(), 0);
}

#[test]
fn nothing_is_said_to_be_gone_that_may_be_there() {
    let (service, fake) = service(Fake::default());
    service.put(&[1; 16], &key(1), Asking::Not).unwrap();
    // A service that does not see into a locked collection.
    fake.lock().unwrap().blind = true;
    fake.lock().unwrap().locked = vec![LOGIN.to_owned()];
    let locked = Err(Unavailable::Locked);
    assert_eq!(service.get(&[1; 16], Asking::Not).map(drop), locked);
    assert!(service.remove(&[1; 16], Asking::Not).is_err());
    assert!(service.get(&[1; 16], Asking::Allowed).unwrap().is_some());
    // One that only says that it deletes.
    fake.lock().unwrap().keeps = true;
    assert!(service.remove(&[1; 16], Asking::Not).is_err());
    fake.lock().unwrap().keeps = false;
    service.remove(&[1; 16], Asking::Not).unwrap();
    assert_eq!(fake.lock().unwrap().count(), 0);
}

/// KDE's wallet finds nothing in a locked collection, which the default one
/// is no longer.
#[test]
fn a_key_that_may_be_in_a_locked_collection_is_not_lost() {
    let (service, fake) = service(Fake::default());
    service.put(&[1; 16], &key(1), Asking::Not).unwrap();
    {
        let mut fake = fake.lock().unwrap();
        fake.blind = true;
        fake.alias = OTHER;
        fake.locked = vec![LOGIN.to_owned()];
    }
    for asking in [Asking::Not, Asking::Allowed] {
        let found = service.get(&[1; 16], asking).map(drop);
        assert_eq!(found, Err(Unavailable::Locked));
    }
    fake.lock().unwrap().locked.clear();
    assert_eq!(has(&service, 1), Some([1; 32]));
}

/// Such a wallet again.
#[test]
fn an_empty_search_beside_a_locked_collection_proves_nothing() {
    let (service, fake) = service(Fake::default());
    fake.lock().unwrap().blind = true;
    service.put(&[1; 16], &key(1), Asking::Not).unwrap();
    // The default collection is unlocked to look into it.
    fake.lock().unwrap().locked = vec![LOGIN.to_owned()];
    service.remove(&[1; 16], Asking::Allowed).unwrap();
    assert_eq!(fake.lock().unwrap().count(), 0);

    // Another one stays locked, and may hold the key.
    service.put(&[1; 16], &key(1), Asking::Not).unwrap();
    fake.lock().unwrap().alias = OTHER;
    fake.lock().unwrap().locked = vec![LOGIN.to_owned()];
    let removed = service.remove(&[1; 16], Asking::Allowed);
    assert!(removed.is_err());
    fake.lock().unwrap().locked.clear();
    service.remove(&[1; 16], Asking::Not).unwrap();
    assert_eq!(fake.lock().unwrap().count(), 0);
    // And with nothing locked, nothing found is nothing there.
    service.remove(&[1; 16], Asking::Not).unwrap();

    // Nor is one that was seen and deleted known to have been the only one.
    service.put(&[1; 16], &key(1), Asking::Not).unwrap();
    fake.lock().unwrap().locked = vec![LOGIN.to_owned()];
    assert!(service.remove(&[1; 16], Asking::Not).is_err());
    assert_eq!(fake.lock().unwrap().count(), 0);
    fake.lock().unwrap().locked.clear();
    service.remove(&[1; 16], Asking::Not).unwrap();
}

#[test]
fn an_item_that_needs_a_prompt_waits_for_the_person() {
    let (service, fake) = service(Fake::default());
    fake.lock().unwrap().asks_for_items = true;
    let refused = service.put(&[1; 16], &key(1), Asking::Not);
    assert_eq!(refused, Err(Unavailable::Locked));
    assert_eq!(fake.lock().unwrap().prompts, 0);
    service.put(&[1; 16], &key(1), Asking::Allowed).unwrap();
    assert_eq!(has(&service, 1), Some([1; 32]));
    assert!(service.remove(&[1; 16], Asking::Not).is_err());
    fake.lock().unwrap().dismisses = true;
    let refused = service.remove(&[1; 16], Asking::Allowed);
    assert!(refused.is_err());
    assert_eq!(has(&service, 1), Some([1; 32]));
    fake.lock().unwrap().dismisses = false;
    service.remove(&[1; 16], Asking::Allowed).unwrap();
    assert_eq!(has(&service, 1), None);
}

#[test]
fn the_persons_time_is_for_the_prompt_alone() {
    let (mut service, fake) = service(Fake::default());
    service.patient = Duration::ZERO;
    // Without a prompt nothing takes the person's time.
    service.put(&[1; 16], &key(1), Asking::Allowed).unwrap();
    fake.lock().unwrap().locked = vec![LOGIN.to_owned()];
    let late = service.get(&[1; 16], Asking::Allowed);
    assert_eq!(late.err(), Some(Unavailable::Locked));
}

#[test]
fn a_secret_of_another_length_is_no_key() {
    let (service, fake) = service(Fake::default());
    service.put(&[1; 16], &key(1), Asking::Not).unwrap();
    for item in fake.lock().unwrap().items.iter_mut().flatten() {
        item.2.pop();
    }
    assert!(service.get(&[1; 16], Asking::Not).is_err());
}

#[test]
fn without_a_bus_there_is_no_service() {
    let service = SecretService::at("unix:dir=/nowhere/at/all".to_owned());
    assert!(matches!(
        service.get(&[1; 16], Asking::Allowed),
        Err(Unavailable::Absent)
    ));
}
