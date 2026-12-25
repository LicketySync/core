// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The session's life in the page (`local-api.md` 3.1 and 3.4), as a machine
//! without a browser: [`Machine::ask`] says what to do next, and what came of
//! it goes back in through [`Machine::feed`].
//!
//! The rule it keeps (TM-21): the page shows what it holds, takes input and
//! sends the views' requests only while a stream whose first line carried a
//! right proof is open. The token opens that stream, and only after a right
//! answer to a proof request; the one exception is the first stream after
//! signing in, where the service has just given the token itself.

use licketysync_api::limits::PROOF_TRIES;
use licketysync_api::session::{CODE_FRAGMENT, ProofRequest, Session, SessionProof};
use licketysync_api::{Event, Secret, session_proof};

/// Takes a sign-in code out of the address's fragment (with or without `#`).
#[must_use]
pub fn code_in(fragment: &str) -> Option<Secret> {
    let code = fragment
        .strip_prefix('#')
        .unwrap_or(fragment)
        .strip_prefix(CODE_FRAGMENT)?;
    Some(Secret::new(code.to_owned()))
}

/// Why there is no session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    /// The page was opened without a code or a session.
    NotSignedIn,
    /// The code was used, too old or refused.
    CodeRefused,
    /// Nothing answered when the code was sent.
    NoAnswer,
    /// The session ended, or the service did not prove itself.
    Ended,
    /// Another tab took the session over.
    Elsewhere,
    /// The person signed out here.
    SignedOut,
    /// The person had LicketySync start again here.
    Restarted {
        /// Its keys are locked now, by the passphrase.
        locked: bool,
    },
}

/// What the page shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shown {
    /// Nothing yet: signing in, or proving a session for the first time.
    Starting,
    /// The views.
    Views,
    /// The views are kept, hidden and inert, while the connection is checked.
    Checking,
    /// How to open LicketySync again. The views are gone.
    Over(Over),
}

/// What to do next.
#[derive(Debug, PartialEq, Eq)]
pub enum Ask {
    /// Send this code, without a token.
    SignIn(Secret),
    /// Send this proof request, without a token.
    Proof(ProofRequest),
    /// Open the event stream with the token and this challenge.
    Stream(Secret),
    /// Wait a moment, then feed [`Input::Waited`].
    Wait,
    /// Nothing more: the session is over.
    Stop,
}

/// How a request failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Nothing answered.
    NoConnection,
    /// Something answered, but not with what was asked for.
    WrongAnswer,
}

/// What came of what was asked, or happened meanwhile.
#[derive(Debug)]
pub enum Input {
    /// The answer to [`Ask::SignIn`].
    SignedIn(Result<Session, Fault>),
    /// The answer to [`Ask::Proof`].
    Proved(Result<SessionProof, Fault>),
    /// A line of the stream.
    Line(Event),
    /// The stream did not open, broke, or fell silent.
    StreamEnded(Fault),
    /// The wait is over.
    Waited,
    /// A request was answered with 401.
    Refused,
    /// The person signed out.
    SignedOut,
    /// The service agreed to start again.
    Restarted {
        /// As in [`Over::Restarted`].
        locked: bool,
    },
}

#[derive(Debug)]
enum State {
    SigningIn(Secret),
    Proving(Secret),
    Opening(Secret),
    Live,
    Waiting,
    Over(Over),
}

/// The session of this page.
pub struct Machine {
    session: Option<Session>,
    state: State,
    /// Tries that found no connection since the stream was last good.
    tries: u32,
    /// Whether the views have been shown, and so are kept.
    shown: bool,
    /// Gives 32 fresh random bytes.
    fresh: fn() -> [u8; 32],
}

impl Machine {
    /// The page has loaded, with the code from its address and the session it
    /// kept, if any. A code wins: the person has just asked to sign in.
    #[must_use]
    pub fn new(code: Option<Secret>, kept: Option<Session>, fresh: fn() -> [u8; 32]) -> Self {
        let mut machine = Self {
            session: None,
            state: State::Over(Over::NotSignedIn),
            tries: 0,
            shown: false,
            fresh,
        };
        if let Some(code) = code {
            machine.state = State::SigningIn(code);
        } else if let Some(session) = kept {
            machine.session = Some(session);
            machine.state = State::Proving(machine.challenge());
        }
        machine
    }

    fn challenge(&self) -> Secret {
        Secret::from_bytes(&(self.fresh)())
    }

    /// The session, which the page keeps in `sessionStorage`; `None` once it
    /// is over.
    #[must_use]
    pub const fn session(&self) -> Option<&Session> {
        self.session.as_ref()
    }

    /// The token, only while a proven stream is open: the one thing a request
    /// of the views may take it from.
    #[must_use]
    pub fn token(&self) -> Option<&Secret> {
        matches!(self.state, State::Live)
            .then_some(self.session.as_ref())
            .flatten()
            .map(|session| &session.token)
    }

    /// What the page shows.
    #[must_use]
    pub const fn shown(&self) -> Shown {
        match self.state {
            State::Live => Shown::Views,
            State::Over(why) => Shown::Over(why),
            _ if self.shown => Shown::Checking,
            _ => Shown::Starting,
        }
    }

    /// What to do next. While the stream is open that is to go on reading it,
    /// so this is asked again only once it has ended.
    #[must_use]
    pub fn ask(&self) -> Ask {
        match (&self.state, &self.session) {
            (State::SigningIn(code), _) => Ask::SignIn(code.clone()),
            (State::Proving(challenge), Some(session)) => Ask::Proof(ProofRequest {
                session: session.session.clone(),
                challenge: challenge.clone(),
            }),
            (State::Opening(challenge), Some(_)) => Ask::Stream(challenge.clone()),
            (State::Waiting, Some(_)) => Ask::Wait,
            _ => Ask::Stop,
        }
    }

    /// Takes in what happened. An input that does not fit the state is late,
    /// and changes nothing.
    pub fn feed(&mut self, input: Input) {
        match (&self.state, input) {
            // Another request may have been refused first, by the service on
            // its way out.
            (State::Over(Over::Ended), Input::Restarted { locked }) => {
                self.end(Over::Restarted { locked });
            }
            (State::Over(_), _) => {}
            (_, Input::SignedOut) => self.end(Over::SignedOut),
            (_, Input::Restarted { locked }) => self.end(Over::Restarted { locked }),

            (State::SigningIn(_), Input::SignedIn(Ok(session))) => {
                self.session = Some(session);
                self.state = State::Opening(self.challenge());
            }
            (State::SigningIn(_), Input::SignedIn(Err(fault))) => self.end(match fault {
                Fault::NoConnection => Over::NoAnswer,
                Fault::WrongAnswer => Over::CodeRefused,
            }),

            (State::Proving(challenge), Input::Proved(Ok(answer))) => {
                if self.proves(challenge, Some(&answer.proof)) {
                    self.state = State::Opening(self.challenge());
                } else {
                    self.end(Over::Ended);
                }
            }
            (State::Proving(_), Input::Proved(Err(fault)))
            | (State::Opening(_), Input::StreamEnded(fault)) => self.failed(fault),

            (State::Opening(challenge), Input::Line(Event::Open { proof })) => {
                if self.proves(challenge, proof.as_ref()) {
                    self.state = State::Live;
                    self.shown = true;
                    self.tries = 0;
                } else {
                    self.end(Over::Ended);
                }
            }
            (_, Input::Refused) | (State::Opening(_), Input::Line(_)) => self.end(Over::Ended),

            (State::Live, Input::Line(Event::Replaced)) => self.end(Over::Elsewhere),
            // Not at once: a service that opens streams and ends them again
            // would be asked without a pause.
            (State::Live, Input::StreamEnded(_)) => self.state = State::Waiting,
            (State::Waiting, Input::Waited) => {
                self.state = State::Proving(self.challenge());
            }
            _ => {}
        }
    }

    /// Whether `proof` is the service's answer to `challenge`.
    fn proves(&self, challenge: &Secret, proof: Option<&Secret>) -> bool {
        let key = self.session.as_ref().and_then(|s| s.proof_key.to_bytes());
        match (key, challenge.to_bytes(), proof) {
            (Some(key), Some(challenge), Some(proof)) => *proof == session_proof(&key, &challenge),
            _ => false,
        }
    }

    fn failed(&mut self, fault: Fault) {
        self.tries += 1;
        if fault == Fault::NoConnection && self.tries < PROOF_TRIES {
            self.state = State::Waiting;
        } else {
            self.end(Over::Ended);
        }
    }

    fn end(&mut self, why: Over) {
        self.session = None;
        self.state = State::Over(why);
    }
}

/// The most one line of the stream may hold.
const MAX_LINE: usize = 64 * 1024;

/// Cuts the stream's bytes into lines and reads each as an event.
#[derive(Default)]
pub struct Lines(Vec<u8>);

impl Lines {
    /// Adds bytes and returns the events they complete; `None` when they are
    /// not a stream of events.
    pub fn push(&mut self, bytes: &[u8]) -> Option<Vec<Event>> {
        let mut events = Vec::new();
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            if self.0.len() + part.len() > MAX_LINE {
                return None;
            }
            self.0.extend_from_slice(part);
            if part.ends_with(b"\n") {
                let line = std::mem::take(&mut self.0);
                events.push(serde_json::from_slice(&line).ok()?);
            }
        }
        Some(events)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "test code"
    )]

    use super::*;
    use licketysync_api::proof::KNOWN_ANSWER;
    use std::sync::atomic::{AtomicU8, Ordering};

    const KEY: [u8; 32] = [7; 32];

    fn fresh() -> [u8; 32] {
        static NEXT: AtomicU8 = AtomicU8::new(1);
        [NEXT.fetch_add(1, Ordering::Relaxed); 32]
    }

    fn session() -> Session {
        Session {
            token: Secret::from_bytes(&[1; 32]),
            session: "s".to_owned(),
            proof_key: Secret::from_bytes(&KEY),
        }
    }

    fn proof_for(challenge: &Secret) -> Secret {
        session_proof(&KEY, &challenge.to_bytes().unwrap())
    }

    /// Answers the proof request rightly.
    fn prove(machine: &mut Machine) {
        let Ask::Proof(request) = machine.ask() else {
            panic!("asked {:?}", machine.ask());
        };
        machine.feed(Input::Proved(Ok(SessionProof {
            proof: proof_for(&request.challenge),
        })));
    }

    /// Opens the stream with the right first line.
    fn open(machine: &mut Machine) {
        let Ask::Stream(challenge) = machine.ask() else {
            panic!("asked {:?}", machine.ask());
        };
        machine.feed(Input::Line(Event::Open {
            proof: Some(proof_for(&challenge)),
        }));
    }

    #[test]
    fn the_known_answer_is_a_right_proof_and_no_other_is() {
        let key = std::array::from_fn(|i| u8::try_from(i).unwrap());
        let challenge = || std::array::from_fn(|i| u8::try_from(32 + i).unwrap());
        let known: Secret = serde_json::from_value(KNOWN_ANSWER.into()).unwrap();
        for (proof, shown) in [
            (known, Shown::Starting),
            (Secret::from_bytes(&[0; 32]), Shown::Over(Over::Ended)),
        ] {
            let session = Session {
                proof_key: Secret::from_bytes(&key),
                ..session()
            };
            let mut machine = Machine::new(None, Some(session), challenge);
            machine.feed(Input::Proved(Ok(SessionProof { proof })));
            assert_eq!(machine.shown(), shown);
        }
    }

    fn live() -> Machine {
        let mut machine = Machine::new(None, Some(session()), fresh);
        prove(&mut machine);
        open(&mut machine);
        assert_eq!(machine.shown(), Shown::Views);
        machine
    }

    #[test]
    fn a_code_is_read_from_the_fragment_only_where_it_stands() {
        assert_eq!(code_in("#code=abc").unwrap().expose(), "abc");
        assert_eq!(code_in("code=abc").unwrap().expose(), "abc");
        assert!(code_in("#/folders").is_none());
        assert!(code_in("#/x?code=abc").is_none());
        assert!(code_in("").is_none());
    }

    #[test]
    fn signing_in_shows_the_views_after_a_proven_stream() {
        let mut machine = Machine::new(Some(Secret::new("c".into())), None, fresh);
        assert_eq!(machine.ask(), Ask::SignIn(Secret::new("c".into())));
        assert_eq!(machine.shown(), Shown::Starting);
        machine.feed(Input::SignedIn(Ok(session())));
        assert!(machine.session().is_some());
        assert!(machine.token().is_none(), "not proven yet");
        open(&mut machine);
        assert_eq!(machine.shown(), Shown::Views);
        assert!(machine.token().is_some());
    }

    #[test]
    fn a_refused_code_ends_and_forgets_the_older_session() {
        let mut machine = Machine::new(Some(Secret::new("c".into())), Some(session()), fresh);
        machine.feed(Input::SignedIn(Err(Fault::WrongAnswer)));
        assert_eq!(machine.shown(), Shown::Over(Over::CodeRefused));
        assert!(machine.session().is_none());
        assert_eq!(machine.ask(), Ask::Stop);
    }

    #[test]
    fn a_service_that_does_not_answer_the_code_is_not_a_refused_code() {
        let mut machine = Machine::new(Some(Secret::new("c".into())), None, fresh);
        machine.feed(Input::SignedIn(Err(Fault::NoConnection)));
        assert_eq!(machine.shown(), Shown::Over(Over::NoAnswer));
    }

    #[test]
    fn a_restart_ends_the_session_and_says_so() {
        for locked in [false, true] {
            // The stream may end, or another request be refused, before the
            // answer comes.
            for first in [
                None,
                Some(Input::StreamEnded(Fault::NoConnection)),
                Some(Input::Refused),
            ] {
                let mut machine = live();
                if let Some(first) = first {
                    machine.feed(first);
                }
                machine.feed(Input::Restarted { locked });
                assert_eq!(machine.shown(), Shown::Over(Over::Restarted { locked }));
                assert!(machine.session().is_none());
                assert_eq!(machine.ask(), Ask::Stop);
            }
        }
    }

    #[test]
    fn a_page_with_neither_code_nor_session_asks_nothing() {
        let machine = Machine::new(None, None, fresh);
        assert_eq!(machine.shown(), Shown::Over(Over::NotSignedIn));
        assert_eq!(machine.ask(), Ask::Stop);
    }

    #[test]
    fn a_kept_session_is_proven_before_its_token_is_used() {
        let mut machine = Machine::new(None, Some(session()), fresh);
        assert!(matches!(machine.ask(), Ask::Proof(_)));
        assert!(machine.token().is_none());
        prove(&mut machine);
        assert!(matches!(machine.ask(), Ask::Stream(_)));
        assert!(machine.token().is_none());
        open(&mut machine);
        assert!(machine.token().is_some());
    }

    #[test]
    fn a_wrong_proof_ends_the_session() {
        let mut machine = Machine::new(None, Some(session()), fresh);
        let wrong = SessionProof {
            proof: Secret::from_bytes(&[9; 32]),
        };
        machine.feed(Input::Proved(Ok(wrong)));
        assert_eq!(machine.shown(), Shown::Over(Over::Ended));
        assert!(machine.session().is_none());
    }

    #[test]
    fn a_stream_without_a_right_first_line_ends_the_session() {
        let firsts = [
            Event::Open { proof: None },
            Event::Open {
                proof: Some(Secret::from_bytes(&[9; 32])),
            },
            Event::Alive,
        ];
        for first in firsts {
            let mut machine = Machine::new(None, Some(session()), fresh);
            prove(&mut machine);
            machine.feed(Input::Line(first));
            assert_eq!(machine.shown(), Shown::Over(Over::Ended));
        }
    }

    #[test]
    fn a_proof_for_an_earlier_challenge_does_not_count() {
        let mut machine = Machine::new(None, Some(session()), fresh);
        let Ask::Proof(request) = machine.ask() else {
            panic!()
        };
        prove(&mut machine);
        machine.feed(Input::Line(Event::Open {
            proof: Some(proof_for(&request.challenge)),
        }));
        assert_eq!(machine.shown(), Shown::Over(Over::Ended));
    }

    /// The stream ends, and the wait after it is over.
    fn break_off(machine: &mut Machine) {
        machine.feed(Input::StreamEnded(Fault::NoConnection));
        machine.feed(Input::Waited);
    }

    #[test]
    fn a_stream_that_opens_and_ends_again_and_again_is_not_asked_for_in_a_tight_loop() {
        let mut machine = live();
        for _ in 0..3 {
            machine.feed(Input::StreamEnded(Fault::NoConnection));
            assert_eq!(machine.ask(), Ask::Wait);
            machine.feed(Input::Waited);
            prove(&mut machine);
            open(&mut machine);
        }
    }

    #[test]
    fn a_stream_that_opens_starts_the_count_of_tries_again() {
        let mut machine = live();
        for _ in 0..2 {
            break_off(&mut machine);
            for _ in 1..PROOF_TRIES {
                machine.feed(Input::Proved(Err(Fault::NoConnection)));
                machine.feed(Input::Waited);
            }
            prove(&mut machine);
            open(&mut machine);
            assert_eq!(machine.shown(), Shown::Views);
        }
    }

    #[test]
    fn a_broken_stream_hides_the_views_and_brings_them_back() {
        let mut machine = live();
        break_off(&mut machine);
        assert_eq!(machine.shown(), Shown::Checking);
        assert!(machine.token().is_none());
        assert!(machine.session().is_some(), "kept for the proof");
        prove(&mut machine);
        assert_eq!(machine.shown(), Shown::Checking);
        open(&mut machine);
        assert_eq!(machine.shown(), Shown::Views);
    }

    #[test]
    fn a_service_that_stays_away_is_tried_ten_times() {
        let mut machine = live();
        break_off(&mut machine);
        for _ in 1..PROOF_TRIES {
            assert!(matches!(machine.ask(), Ask::Proof(_)));
            machine.feed(Input::Proved(Err(Fault::NoConnection)));
            assert_eq!(machine.ask(), Ask::Wait);
            machine.feed(Input::Waited);
        }
        machine.feed(Input::Proved(Err(Fault::NoConnection)));
        assert_eq!(machine.shown(), Shown::Over(Over::Ended));
    }

    #[test]
    fn streams_that_do_not_open_count_as_tries_too() {
        let mut machine = Machine::new(None, Some(session()), fresh);
        for _ in 1..PROOF_TRIES {
            prove(&mut machine);
            machine.feed(Input::StreamEnded(Fault::NoConnection));
            machine.feed(Input::Waited);
        }
        prove(&mut machine);
        machine.feed(Input::StreamEnded(Fault::NoConnection));
        assert_eq!(machine.shown(), Shown::Over(Over::Ended));
    }

    #[test]
    fn an_answer_that_is_no_proof_ends_at_once() {
        let mut machine = live();
        break_off(&mut machine);
        machine.feed(Input::Proved(Err(Fault::WrongAnswer)));
        assert_eq!(machine.shown(), Shown::Over(Over::Ended));
    }

    #[test]
    fn a_stream_opened_in_another_tab_ends_this_one() {
        let mut machine = live();
        machine.feed(Input::Line(Event::Replaced));
        assert_eq!(machine.shown(), Shown::Over(Over::Elsewhere));
        assert!(machine.session().is_none());
    }

    #[test]
    fn a_refused_request_or_signing_out_ends_the_session_for_good() {
        for (input, over) in [
            (Input::Refused, Over::Ended),
            (Input::SignedOut, Over::SignedOut),
        ] {
            let mut machine = live();
            machine.feed(input);
            assert_eq!(machine.shown(), Shown::Over(over));
            machine.feed(Input::StreamEnded(Fault::NoConnection));
            assert_eq!(machine.shown(), Shown::Over(over), "late news");
            assert_eq!(machine.ask(), Ask::Stop);
        }
    }

    #[test]
    fn events_are_cut_at_line_ends_wherever_the_pieces_fall() {
        let text = b"{\"event\":\"alive\"}\n{\"event\":\"replaced\"}\n";
        for cut in 0..text.len() {
            let mut lines = Lines::default();
            let mut events = lines.push(&text[..cut]).unwrap();
            events.extend(lines.push(&text[cut..]).unwrap());
            assert_eq!(events, [Event::Alive, Event::Replaced]);
        }
    }

    #[test]
    fn a_line_that_is_no_event_or_never_ends_is_refused() {
        assert!(Lines::default().push(b"<html>\n").is_none());
        let mut lines = Lines::default();
        assert!(lines.push(&vec![b' '; MAX_LINE]).is_some());
        assert!(lines.push(b" ").is_none());
    }
}
