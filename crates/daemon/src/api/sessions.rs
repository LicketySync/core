// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sign-in codes and browser sessions (`spec/local-api.md` §3.1, §3.4). They
//! live only here, in memory.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use licketysync_api::error::ErrorCode;
use licketysync_api::limits::{
    MAX_SESSIONS, MAX_SIGN_IN_CODES, SESSION_IDLE, SESSION_LIFE, SIGN_IN_CODE_LIFE,
};
use licketysync_api::session::Session;
use licketysync_api::{Secret, session_proof};
use tokio::sync::Notify;
use zeroize::Zeroizing;

use super::events::{End, Stream, lock};
use crate::clock::{Clock, Random};
use crate::service::{Answer, random_secret};

/// Which session a request came from. It never means another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SessionNumber(u64);

pub(super) struct Sessions {
    clock: Arc<dyn Clock>,
    random: Arc<dyn Random>,
    state: Mutex<State>,
    /// Told when a session or a code comes or goes, or may last longer or
    /// shorter than before.
    pub(super) changed: Notify,
}

#[derive(Default)]
struct State {
    codes: Vec<Code>,
    sessions: Vec<Live>,
    /// Counts sessions and requests, to tell which came last.
    count: u64,
    /// The service is stopping: nothing new.
    stopped: bool,
}

struct Code {
    code: Secret,
    until: Duration,
}

struct Live {
    number: SessionNumber,
    token: Secret,
    id: String,
    proof_key: Zeroizing<[u8; 32]>,
    until: Duration,
    /// When it was last used, in time awake.
    used: Duration,
    /// Its last use among all uses.
    order: u64,
    stream: Option<Arc<Stream>>,
    /// True once it has ended, for its requests under way.
    ended: Arc<AtomicBool>,
}

impl Drop for Live {
    fn drop(&mut self) {
        self.ended.store(true, Ordering::Release);
        if let Some(stream) = &self.stream {
            stream.end(End::Closed);
        }
    }
}

impl State {
    fn prune(&mut self, clock: &dyn Clock) {
        let (total, awake) = (clock.total(), clock.awake());
        self.codes.retain(|code| code.until > total);
        self.sessions.retain(|session| {
            let idle = awake.saturating_sub(session.used);
            session.until > total && (session.stream.is_some() || idle < SESSION_IDLE)
        });
    }

    fn next_count(&mut self) -> u64 {
        self.count += 1;
        self.count
    }
}

impl Sessions {
    pub(super) fn new(clock: Arc<dyn Clock>, random: Arc<dyn Random>) -> Self {
        Self {
            clock,
            random,
            state: Mutex::default(),
            changed: Notify::new(),
        }
    }

    /// The state with everything past its time gone.
    fn live(&self) -> std::sync::MutexGuard<'_, State> {
        let mut state = lock(&self.state);
        state.prune(self.clock.as_ref());
        state
    }

    /// Makes a sign-in code.
    pub(super) fn make_code(&self) -> Answer<Secret> {
        let code = random_secret(self.random.as_ref())?;
        let mut state = self.live();
        if state.stopped {
            return Err(ErrorCode::Stopping.into());
        }
        if state.codes.len() >= MAX_SIGN_IN_CODES {
            return Err(ErrorCode::TooMany.into());
        }
        state.codes.push(Code {
            code: code.clone(),
            until: self.clock.total() + SIGN_IN_CODE_LIFE,
        });
        self.changed.notify_one();
        Ok(code)
    }

    /// Spends a code for a session. When there are too many, the one used
    /// least recently ends; an open event stream is a use.
    pub(super) fn sign_in(&self, code: &Secret) -> Answer<Session> {
        // Made first: a code is not lost to a lack of random bytes.
        let token = random_secret(self.random.as_ref())?;
        let id = random_secret(self.random.as_ref())?.expose().to_owned();
        let proof_key = random_secret(self.random.as_ref())?;
        let key_bytes = proof_key.to_bytes().ok_or(ErrorCode::Internal)?;

        let mut state = self.live();
        let codes = state.codes.len();
        // Compares every code, each in constant time.
        state.codes.retain(|known| known.code != *code);
        if state.codes.len() == codes {
            return Err(ErrorCode::SignedOut.into());
        }
        if state.sessions.len() >= MAX_SESSIONS {
            let oldest = state
                .sessions
                .iter()
                .enumerate()
                .min_by_key(|(_, session)| (session.stream.is_some(), session.order))
                .map(|(at, _)| at);
            if let Some(oldest) = oldest {
                state.sessions.remove(oldest);
            }
        }
        let order = state.next_count();
        state.sessions.push(Live {
            number: SessionNumber(order),
            token: token.clone(),
            id: id.clone(),
            proof_key: key_bytes,
            until: self.clock.total() + SESSION_LIFE,
            used: self.clock.awake(),
            order,
            stream: None,
            ended: Arc::default(),
        });
        self.changed.notify_one();
        Ok(Session {
            token,
            session: id,
            proof_key,
        })
    }

    /// The session a token stands for, which this uses.
    pub(super) fn check(&self, token: &Secret) -> Option<SessionNumber> {
        let mut state = self.live();
        let order = state.next_count();
        let mut found = None;
        // Compares every token, each in constant time.
        for session in &mut state.sessions {
            if session.token == *token {
                session.used = self.clock.awake();
                session.order = order;
                found = Some(session.number);
            }
        }
        found
    }

    /// What becomes true when a session ends; `None` when it has.
    pub(super) fn ended(&self, own: SessionNumber) -> Option<Arc<AtomicBool>> {
        self.live()
            .sessions
            .iter()
            .find(|session| session.number == own)
            .map(|session| session.ended.clone())
    }

    /// The proof for a session's ID, which does not use the session.
    pub(super) fn prove(&self, id: &str, challenge: &[u8; 32]) -> Option<Secret> {
        self.live()
            .sessions
            .iter()
            .find(|session| session.id == id)
            .map(|session| session_proof(&session.proof_key, challenge))
    }

    /// The proof for the session of a request.
    pub(super) fn prove_own(&self, own: SessionNumber, challenge: &[u8; 32]) -> Option<Secret> {
        self.live()
            .sessions
            .iter()
            .find(|session| session.number == own)
            .map(|session| session_proof(&session.proof_key, challenge))
    }

    /// Gives a session its event stream, in place of the one it had. `false`
    /// when the session has ended meanwhile.
    pub(super) fn open_stream(&self, own: SessionNumber, stream: &Arc<Stream>) -> bool {
        let mut state = self.live();
        let session = state.sessions.iter_mut().find(|s| s.number == own);
        let Some(session) = session else {
            return false;
        };
        if let Some(before) = session.stream.replace(stream.clone()) {
            before.end(End::Replaced);
        }
        true
    }

    /// A session's stream has ended, from which on it may be idle.
    pub(super) fn close_stream(&self, own: SessionNumber, stream: &Arc<Stream>) {
        let mut state = lock(&self.state);
        for session in &mut state.sessions {
            let is_it = session
                .stream
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(s, stream));
            if session.number == own && is_it {
                session.stream = None;
                session.used = self.clock.awake();
            }
        }
        self.changed.notify_one();
    }

    /// Ends one session.
    pub(super) fn sign_out(&self, own: SessionNumber) {
        lock(&self.state).sessions.retain(|s| s.number != own);
        self.changed.notify_one();
    }

    /// Ends every session, and spends the codes that could start another.
    pub(super) fn sign_out_all(&self) {
        let mut state = lock(&self.state);
        state.sessions.clear();
        state.codes.clear();
        self.changed.notify_one();
    }

    /// Ends everything for good.
    pub(super) fn stop(&self) {
        lock(&self.state).stopped = true;
        self.sign_out_all();
    }

    /// How long until something here may end by itself; `None` when nothing
    /// is left. A sleep of the computer can make it later than this says.
    pub(super) fn next_end(&self) -> Option<Duration> {
        let state = self.live();
        let (total, awake) = (self.clock.total(), self.clock.awake());
        let codes = state
            .codes
            .iter()
            .map(|code| code.until.saturating_sub(total));
        let sessions = state.sessions.iter().map(|session| {
            let left = session.until.saturating_sub(total);
            if session.stream.is_some() {
                left
            } else {
                left.min((session.used + SESSION_IDLE).saturating_sub(awake))
            }
        });
        codes.chain(sessions).min()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use licketysync_api::route::Listener;

    use super::*;
    use crate::clock::testing::{CountingRandom, ManualClock};
    use crate::service::Caller;

    #[test]
    fn a_request_is_gone_when_its_session_ends() {
        let clock = ManualClock::new();
        let random = Arc::new(CountingRandom::default());
        let sessions = Sessions::new(Arc::new(clock.clone()), random);
        let sign_in = || {
            let code = sessions.make_code().unwrap();
            let session = sessions.sign_in(&code).unwrap();
            let own = sessions.check(&session.token).unwrap();
            let caller = Caller::new(Listener::Browser, sessions.ended(own));
            assert!(!caller.is_gone());
            (own, caller)
        };

        let (own, caller) = sign_in();
        let (_, other) = sign_in();
        sessions.sign_out(own);
        assert!(caller.is_gone(), "sign-out");
        assert!(!other.is_gone());
        assert!(sessions.ended(own).is_none());

        let (_, caller) = sign_in();
        let code = sessions.make_code().unwrap();
        sessions.sign_out_all();
        assert!(caller.is_gone(), "every sign-out");
        let error = sessions.sign_in(&code).unwrap_err();
        assert_eq!(error.code, ErrorCode::SignedOut, "a code not used yet");

        let (_, caller) = sign_in();
        clock.advance(SESSION_IDLE);
        sessions.next_end();
        assert!(caller.is_gone(), "idle");

        let (_, caller) = sign_in();
        for _ in 0..MAX_SESSIONS {
            assert!(!caller.is_gone());
            sign_in();
        }
        assert!(caller.is_gone(), "one too many");
    }
}
