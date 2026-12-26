// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! polkit, which asks the person for their password on a Linux desktop. The
//! action is the package's (`packaging/linux/app.licketysync.policy`).

use std::time::Duration;

use crate::dbus::{Bus, BusError, Reader, Target, Writer};
use crate::prompt::{Outcome, Prompt};

const NAME: &str = "org.freedesktop.PolicyKit1";
const PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
const INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";
/// The action, as the package's file names it.
const ACTION: &str = "app.licketysync.show-write-key";
/// What this connection calls its question, to take it back.
const QUESTION: &str = "show-write-key";
/// polkit's flag that lets it ask the person.
const MAY_ASK: u32 = 1;
/// The error with which polkit refuses to answer about an action it does not
/// know.
const UNKNOWN: &str = "org.freedesktop.PolicyKit1.Error.Failed";
/// The errors, or how they start, with which the bus says that nobody has a
/// name and that it cannot start who would.
const NOBODY: [&str; 4] = [
    "org.freedesktop.DBus.Error.NameHasNoOwner",
    "org.freedesktop.DBus.Error.ServiceUnknown",
    "org.freedesktop.DBus.Error.Spawn.",
    "org.freedesktop.systemd1.",
];
/// polkit's word that a password typed now would count for a while.
const KEEPS: &str = "polkit.retains_authorization_after_challenge";
/// How long polkit may take for what needs nobody.
const QUICK: Duration = Duration::from_secs(5);

type Result<T> = std::result::Result<T, BusError>;
type Connect = dyn Fn(Duration) -> Result<Bus> + Send + Sync;

/// polkit on the system bus.
pub struct Polkit {
    connect: Box<Connect>,
}

impl Default for Polkit {
    fn default() -> Self {
        Self {
            connect: Box::new(Bus::system),
        }
    }
}

/// polkit's answer about the action.
struct Said {
    allowed: bool,
    /// The person can be asked, or, once that was tried, could not be.
    would_ask: bool,
    keeps: bool,
}

/// Who asks polkit: this process.
struct Subject {
    pid: u32,
    started: u64,
    user: u32,
}

impl Subject {
    fn this() -> Option<Self> {
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        Some(Self {
            pid: std::process::id(),
            started: started(&stat)?,
            user: rustix::process::geteuid().as_raw(),
        })
    }

    fn write(&self, w: &mut Writer) {
        w.align(8);
        w.text("unix-process");
        w.array(8, |w| {
            w.align(8);
            w.text("pid");
            w.signature("u");
            w.u32(self.pid);
            w.align(8);
            w.text("start-time");
            w.signature("t");
            w.u64(self.started);
            w.align(8);
            w.text("uid");
            // A signed number of the same four bytes.
            w.signature("i");
            w.u32(self.user);
        });
    }
}

/// When a process started, from its `/proc/<pid>/stat`: the 22nd field, the
/// second being a name in brackets that may hold anything.
fn started(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(") ")?;
    rest.split(' ').nth(19)?.parse().ok()
}

fn target(owner: &str) -> Target<'_> {
    Target {
        name: owner,
        path: PATH,
        interface: INTERFACE,
    }
}

fn check(
    bus: &mut Bus,
    owner: &str,
    subject: &Subject,
    flags: u32,
    wanted: &dyn Fn() -> bool,
) -> Result<Said> {
    let arguments = |w: &mut Writer| {
        subject.write(w);
        w.text(ACTION);
        // Details are for programs polkit trusts alone.
        w.array(8, |_| {});
        w.u32(flags);
        w.text(QUESTION);
    };
    let signature = "(sa{sv})sa{ss}us";
    bus.call_while(
        target(owner),
        "CheckAuthorization",
        signature,
        arguments,
        wanted,
    )?
    .read("(bba{ss})", |r| {
        r.align(8)?;
        let (allowed, would_ask) = (r.bool()?, r.bool()?);
        let mut keeps = false;
        r.array(8, |r: &mut Reader<'_>| {
            r.align(8)?;
            keeps |= r.text()? == KEEPS;
            r.text().map(drop)
        })?;
        Ok(Said {
            allowed,
            would_ask,
            keeps,
        })
    })
}

impl Polkit {
    /// Connects, and finds out without asking the person whether polkit
    /// would. It must not when it would allow the action by itself, would
    /// remember the answer, or does not know the action. `Refused` when that
    /// cannot be found out: a polkit that is slow or cut off is no missing one,
    /// for which the passphrase would stand in.
    fn ready(&self) -> std::result::Result<(Bus, String, Subject), Outcome> {
        let subject = Subject::this().ok_or(Outcome::Refused)?;
        let mut bus = (self.connect)(QUICK).map_err(|e| match e {
            BusError::NoBus => Outcome::NoPrompt,
            _ => Outcome::Refused,
        })?;
        let (owner, _) = bus.find(NAME).map_err(|e| match e {
            BusError::Refused(e) if NOBODY.iter().any(|nobody| e.starts_with(nobody)) => {
                Outcome::NoPrompt
            }
            _ => Outcome::Refused,
        })?;
        match check(&mut bus, &owner, &subject, 0, &|| true) {
            Ok(said) if said.would_ask && !said.allowed && !said.keeps => Ok((bus, owner, subject)),
            Ok(_) => Err(Outcome::NoPrompt),
            Err(BusError::Refused(e)) if e == UNKNOWN => Err(Outcome::NotInstalled),
            Err(_) => Err(Outcome::Refused),
        }
    }
}

impl Prompt for Polkit {
    fn is_there(&self) -> bool {
        !matches!(self.ready(), Err(Outcome::NoPrompt | Outcome::NotInstalled))
    }

    fn ask(&self, time: Duration, wanted: &dyn Fn() -> bool) -> Outcome {
        let (mut bus, owner, subject) = match self.ready() {
            Ok(ready) => ready,
            Err(outcome) => return outcome,
        };
        bus.allow(time);
        match check(&mut bus, &owner, &subject, MAY_ASK, wanted) {
            Ok(said) if said.allowed && !said.keeps => Outcome::Passed,
            // It still wants to ask: no program is there to show the
            // question. A person who refused or failed gets a plain no.
            Ok(said) if said.would_ask => Outcome::NoPrompt,
            Ok(_) => Outcome::Refused,
            Err(_) => {
                // The question may still be on the screen.
                bus.allow(QUICK);
                let take_back = |w: &mut Writer| w.text(QUESTION);
                let _ = bus.call(target(&owner), "CancelCheckAuthorization", "s", take_back);
                Outcome::Refused
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use std::cell::Cell;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::dbus::tests::{Call, OWNER, bus_with, bus_without};

    /// What a made-up polkit says to a question.
    #[derive(Clone, Copy)]
    enum Says {
        /// Allowed, would ask, keeps the answer.
        Answer(bool, bool, bool),
        /// It does not know the action.
        Unknown,
        /// Another error, as from a bus that is too busy.
        Fails,
        /// Nothing, as while the person has not answered.
        Nothing,
    }

    const CHALLENGE: Says = Says::Answer(false, true, false);

    fn say(call: &Call, says: Says) -> Vec<Vec<u8>> {
        let Says::Answer(allowed, would_ask, keeps) = says else {
            return match says {
                Says::Unknown => vec![call.error(OWNER, UNKNOWN)],
                Says::Fails => {
                    vec![call.error(OWNER, "org.freedesktop.DBus.Error.LimitsExceeded")]
                }
                _ => Vec::new(),
            };
        };
        vec![call.reply("(bba{ss})", |w| {
            w.align(8);
            w.u32(allowed.into());
            w.u32(would_ask.into());
            w.array(8, |w| {
                for (name, value) in [("polkit.lang", "C"), (KEEPS, "1")] {
                    if name != KEEPS || keeps {
                        w.align(8);
                        w.text(name);
                        w.text(value);
                    }
                }
            });
        })]
    }

    /// The flags of a question, once the rest of it was found right.
    fn flags(call: &Call) -> u32 {
        let this = Subject::this().unwrap();
        let read = call.message.read("(sa{sv})sa{ss}us", |r| {
            r.align(8)?;
            assert_eq!(r.text()?, "unix-process");
            let mut said = Vec::new();
            r.array(8, |r| {
                r.align(8)?;
                let name = r.text()?.to_owned();
                match r.signature()? {
                    "t" => {
                        r.align(8)?;
                        let (low, high) = (r.u32()?, r.u32()?);
                        assert_eq!(u64::from(low) | u64::from(high) << 32, this.started);
                    }
                    _ => said.push((name, r.u32()?)),
                }
                Ok(())
            })?;
            assert_eq!(said, [("pid".into(), this.pid), ("uid".into(), this.user)]);
            assert_eq!(r.text()?, ACTION);
            let mut details = 0;
            r.array(8, |r| {
                details += 1;
                r.align(8)?;
                r.text()?;
                r.text().map(drop)
            })?;
            assert_eq!(details, 0, "polkit refuses details from us");
            r.u32()
        });
        read.unwrap()
    }

    /// polkit that answers `first` without asking and `then` once it may ask,
    /// and the methods called.
    fn polkit(first: Says, then: Says) -> (Polkit, Arc<Mutex<Vec<String>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let log = calls.clone();
        let connect = move |time| {
            let log = log.clone();
            bus_with(time, 0, move |call| {
                if call.member() == "CancelCheckAuthorization" {
                    log.lock().unwrap().push("cancel".to_owned());
                    // No reply but a broken one, which ends the wait: a call
                    // that found no time to be sent has put the numbers of
                    // the replies out.
                    return vec![vec![0; 16]];
                }
                assert!(call.is_to(INTERFACE));
                let may_ask = flags(call) == MAY_ASK;
                let what = if may_ask { "ask" } else { "look" };
                log.lock().unwrap().push(what.to_owned());
                say(call, if may_ask { then } else { first })
            })
        };
        let polkit = Polkit {
            connect: Box::new(connect),
        };
        (polkit, calls)
    }

    const TIME: Duration = Duration::from_secs(60);

    #[test]
    fn the_person_is_asked_and_the_answer_counts_once() {
        for (then, outcome) in [
            (Says::Answer(true, false, false), Outcome::Passed),
            (Says::Answer(false, false, false), Outcome::Refused),
            (Says::Unknown, Outcome::Refused),
        ] {
            let (polkit, calls) = polkit(CHALLENGE, then);
            assert!(polkit.is_there());
            assert_eq!(polkit.ask(TIME, &|| true), outcome);
            let calls = calls.lock().unwrap();
            assert_eq!(
                calls.first_chunk(),
                Some(&["look", "look", "ask"].map(str::to_owned))
            );
        }
    }

    /// Every case that counts as no prompt (`local-api.md` §5).
    #[test]
    fn tm_39_a_polkit_that_would_not_ask_is_no_prompt() {
        for (first, outcome) in [
            // It would allow it without asking.
            (Says::Answer(true, false, false), Outcome::NoPrompt),
            // Never.
            (Says::Answer(false, false, false), Outcome::NoPrompt),
            // It would remember the password.
            (Says::Answer(false, true, true), Outcome::NoPrompt),
            // LicketySync's package is not installed.
            (Says::Unknown, Outcome::NotInstalled),
        ] {
            let (polkit, calls) = polkit(first, Says::Answer(true, false, false));
            assert!(!polkit.is_there());
            assert_eq!(polkit.ask(TIME, &|| true), outcome);
            assert!(!calls.lock().unwrap().contains(&"ask".to_owned()));
        }
        // No program is there to show the question, which only asking tells.
        let (polkit, _) = polkit(CHALLENGE, CHALLENGE);
        assert!(polkit.is_there());
        assert_eq!(polkit.ask(TIME, &|| true), Outcome::NoPrompt);
        // No bus, or nobody on it.
        for (connect, outcome) in [
            (unreachable(|| BusError::NoBus), Outcome::NoPrompt),
            (without_polkit(NOBODY[1]), Outcome::NoPrompt),
            (
                without_polkit("org.freedesktop.systemd1.UnitMasked"),
                Outcome::NoPrompt,
            ),
        ] {
            let polkit = Polkit { connect };
            assert!(!polkit.is_there());
            assert_eq!(polkit.ask(TIME, &|| true), outcome);
        }
    }

    fn unreachable(error: fn() -> BusError) -> Box<Connect> {
        Box::new(move |_| Err(error()))
    }

    /// A bus that refuses to start polkit with this error.
    fn without_polkit(error: &'static str) -> Box<Connect> {
        Box::new(move |time| bus_without(time, error))
    }

    /// Whoever can slow polkit down or cut it off must not get to the
    /// passphrase that way.
    #[test]
    fn tm_39_a_polkit_that_does_not_answer_is_still_a_prompt() {
        let (fails, calls) = polkit(Says::Fails, Says::Answer(true, false, false));
        let (mut silent, _) = polkit(Says::Nothing, Says::Answer(true, false, false));
        let connect = silent.connect;
        silent.connect = Box::new(move |_| connect(Duration::from_millis(20)));
        let mut all = vec![fails, silent];
        for connect in [
            unreachable(|| BusError::Gone),
            unreachable(|| BusError::TooLate),
            unreachable(|| BusError::Stranger),
            without_polkit("org.freedesktop.DBus.Error.LimitsExceeded"),
            without_polkit("org.freedesktop.DBus.Error.TimedOut"),
        ] {
            all.push(Polkit { connect });
        }
        for polkit in all {
            assert!(polkit.is_there());
            assert_eq!(polkit.ask(TIME, &|| true), Outcome::Refused);
        }
        assert!(!calls.lock().unwrap().contains(&"ask".to_owned()));
    }

    /// The person's time counts from the question on, whatever was left of
    /// the connection's.
    #[test]
    fn the_person_has_the_time_that_was_given() {
        let (polkit, calls) = polkit(CHALLENGE, Says::Answer(true, false, false));
        assert_eq!(polkit.ask(Duration::ZERO, &|| true), Outcome::Refused);
        assert!(!calls.lock().unwrap().contains(&"ask".to_owned()));
    }

    #[test]
    fn tm_39_an_answer_that_would_be_kept_does_not_pass() {
        let (polkit, _) = polkit(CHALLENGE, Says::Answer(true, false, true));
        assert_eq!(polkit.ask(TIME, &|| true), Outcome::Refused);
    }

    #[test]
    fn a_question_nobody_waits_for_is_taken_back() {
        let (polkit, calls) = polkit(CHALLENGE, Says::Nothing);
        let looks = Cell::new(0);
        let wanted = || {
            looks.set(looks.get() + 1);
            looks.get() < 2
        };
        assert_eq!(polkit.ask(TIME, &wanted), Outcome::Refused);
        // Its time is up.
        let soon = Duration::from_millis(20);
        assert_eq!(polkit.ask(soon, &|| true), Outcome::Refused);
        let calls = calls.lock().unwrap();
        assert_eq!(calls.iter().filter(|call| *call == "cancel").count(), 2);
    }

    #[test]
    fn a_process_start_is_found_after_any_name() {
        let fields: Vec<_> = (3..30).map(|field: u32| field.to_string()).collect();
        let stat = format!("7 (a) b (c) {}", fields.join(" "));
        assert_eq!(started(&stat), Some(22));
        assert_eq!(started("7 (a"), None);
        assert_eq!(started("7 (a) S 1"), None);
    }

    /// The action file the package installs says what the code relies on.
    #[test]
    fn the_package_names_the_action_and_never_keeps_an_answer() {
        // Read by the test, not by the build, whose files the project's rules
        // scan.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let file = root.join("../../packaging/linux/app.licketysync.policy");
        let file = std::fs::read_to_string(file).unwrap();
        assert!(file.contains(&format!("<action id=\"{ACTION}\">")));
        for who in ["any", "inactive", "active"] {
            assert!(file.contains(&format!("<allow_{who}>auth_self</allow_{who}>")));
        }
        assert!(file.contains("full control"));
    }
}
