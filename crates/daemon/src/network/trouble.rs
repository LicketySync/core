// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A network that does not work: the one problem that is shown, when it is
//! tried again, and who waits to hear how that went.

use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use licketysync_api::issues::IssueCode;

use crate::syncing::Problem;

/// How long a network that failed is left alone, at first and at most: twice
/// as long each time that nothing else had it tried sooner.
pub(super) const RETRY: Duration = Duration::from_secs(10);
pub(super) const LONGEST_RETRY: Duration = Duration::from_secs(5 * 60);
/// How long it has to work before the problem is gone: some failures come
/// only once it runs.
pub(super) const SETTLING: Duration = Duration::from_secs(1);

/// Whether the network works, as far as is known.
#[derive(Debug, Default)]
pub(super) struct Trouble {
    /// The problem, while it stands.
    standing: Option<Problem>,
    /// What else is wrong with a network that runs, one of each code.
    lesser: Vec<Problem>,
    /// How long to wait after the next failure, if not [`RETRY`].
    pause: Option<Duration>,
    /// Since when it works.
    works_since: Option<Duration>,
    /// Dropped once it was tried again.
    waiting: Vec<Sender<()>>,
}

impl Trouble {
    /// It failed at `now` and `wall`; `number` gives the problem its number if
    /// it is new. Gives how long to leave the network alone.
    pub(super) fn failed(
        &mut self,
        number: impl FnOnce() -> u64,
        now: Duration,
        wall: u64,
    ) -> Duration {
        let worked = self.works_since.take();
        if worked.is_some_and(|since| now.saturating_sub(since) >= LONGEST_RETRY) {
            self.pause = None;
        }
        let problem = self.standing.get_or_insert_with(|| Problem {
            number: number(),
            code: IssueCode::NetworkFailed,
            count: 0,
            last_seen: wall,
        });
        problem.count = problem.count.saturating_add(1);
        problem.last_seen = wall;
        self.waiting.clear();
        self.pause.unwrap_or(RETRY)
    }

    /// The network was left alone for as long as [`Self::failed`] said, or was
    /// not, since something had it tried sooner and may have mended it.
    pub(super) fn waited(&mut self, all_of_it: bool) {
        let pause = self.pause.unwrap_or(RETRY).saturating_mul(2);
        self.pause = all_of_it.then_some(pause.min(LONGEST_RETRY));
    }

    /// Whether somebody waits for the next try.
    pub(super) const fn is_waited_for(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// It has worked since `now`. Whether a problem is gone with that.
    pub(super) fn works(&mut self, now: Duration) -> bool {
        self.works_since = Some(now);
        self.waiting.clear();
        self.standing.take().is_some()
    }

    /// Nothing needs the network. Whether a problem is gone with that.
    pub(super) fn not_needed(&mut self) -> bool {
        !std::mem::take(self).problems().is_empty()
    }

    /// `code` was found wrong with the network that runs, at `wall`. Whether
    /// that is news.
    pub(super) fn found(
        &mut self,
        code: IssueCode,
        number: impl FnOnce() -> u64,
        wall: u64,
    ) -> bool {
        if let Some(problem) = self.lesser.iter_mut().find(|p| p.code == code) {
            problem.count = problem.count.saturating_add(1);
            problem.last_seen = wall;
            return false;
        }
        self.lesser.push(Problem {
            number: number(),
            code,
            count: 1,
            last_seen: wall,
        });
        true
    }

    /// `code` is not wrong any more. Whether it was.
    pub(super) fn over(&mut self, code: IssueCode) -> bool {
        let before = self.lesser.len();
        self.lesser.retain(|problem| problem.code != code);
        self.lesser.len() != before
    }

    /// Lets go of who waits: what is wrong was tried again.
    pub(super) fn answer(&mut self) {
        self.waiting.clear();
    }

    /// All that is wrong. A network that does not run hides the rest.
    pub(super) fn problems(&self) -> Vec<Problem> {
        self.standing
            .as_ref()
            .map_or_else(|| self.lesser.clone(), |problem| vec![problem.clone()])
    }

    /// Why the network does not run.
    pub(super) const fn problem(&self) -> Option<&Problem> {
        self.standing.as_ref()
    }

    /// The receiver's sender goes once the network was tried again: at once
    /// if nothing is wrong.
    pub(super) fn wait_for_retry(&mut self) -> Receiver<()> {
        let (told, hears) = channel();
        if self.standing.is_some() || !self.lesser.is_empty() {
            self.waiting.push(told);
        }
        hears
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::TryRecvError;

    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn it_is_left_alone_for_longer_after_each_failure() {
        let mut trouble = Trouble::default();
        let mut fail = |all_of_it| {
            let pause = trouble.failed(|| 1, SECOND, 0).as_secs();
            trouble.waited(all_of_it);
            pause
        };
        let pauses = [(); 7].map(|()| fail(true));
        assert_eq!(pauses, [10, 20, 40, 80, 160, 300, 300]);
        // Tried sooner, however often, it is left alone for no longer.
        assert_eq!([(); 4].map(|()| fail(false)), [300, 10, 10, 10]);
        assert_eq!([(); 6].map(|()| fail(true)), [10, 20, 40, 80, 160, 300]);
        // One that works for a moment only is no better.
        assert!(trouble.works(SECOND));
        assert_eq!(trouble.failed(|| 1, LONGEST_RETRY, 0), LONGEST_RETRY);
        trouble.works(SECOND);
        assert_eq!(trouble.failed(|| 1, SECOND + LONGEST_RETRY, 0), RETRY);
    }

    #[test]
    fn one_problem_stands_until_the_network_works_or_is_not_needed() {
        let mut trouble = Trouble::default();
        assert!(!trouble.works(SECOND) && !trouble.not_needed());
        trouble.failed(|| 7, SECOND, 100);
        trouble.failed(|| 8, SECOND, 200);
        let problem = trouble.problem().cloned();
        let same = Problem {
            number: 7,
            code: IssueCode::NetworkFailed,
            count: 2,
            last_seen: 200,
        };
        assert_eq!(problem, Some(same));
        assert!(trouble.works(SECOND));
        assert_eq!(trouble.problem(), None);
        trouble.failed(|| 8, SECOND, 300);
        assert_eq!(trouble.problem().map(|p| (p.number, p.count)), Some((8, 1)));
        assert!(trouble.not_needed());
        assert_eq!(trouble.problem(), None);
        // The next time is a new start.
        assert_eq!(trouble.failed(|| 9, SECOND, 400), RETRY);
    }

    #[test]
    fn a_network_that_does_not_run_hides_what_else_is_wrong() {
        let mut trouble = Trouble::default();
        assert!(trouble.found(IssueCode::PortsTaken, || 1, 100));
        assert!(!trouble.found(IssueCode::PortsTaken, || 2, 200));
        assert!(trouble.found(IssueCode::DiscoveryFailed, || 2, 300));
        let shown = |trouble: &Trouble| {
            let problems = trouble.problems().into_iter();
            let shown = problems.map(|p| (p.number, p.code, p.count, p.last_seen));
            shown.collect::<Vec<_>>()
        };
        let ports = (1, IssueCode::PortsTaken, 2, 200);
        let discovery = (2, IssueCode::DiscoveryFailed, 1, 300);
        assert_eq!(shown(&trouble), [ports, discovery]);
        trouble.failed(|| 3, SECOND, 400);
        assert_eq!(shown(&trouble), [(3, IssueCode::NetworkFailed, 1, 400)]);
        assert!(trouble.works(SECOND));
        assert!(trouble.over(IssueCode::PortsTaken) && !trouble.over(IssueCode::PortsTaken));
        assert_eq!(shown(&trouble), [discovery]);

        let waits = trouble.wait_for_retry();
        assert_eq!(waits.try_recv(), Err(TryRecvError::Empty));
        trouble.answer();
        assert_eq!(waits.try_recv(), Err(TryRecvError::Disconnected));
        assert!(trouble.not_needed() && !trouble.not_needed());
        assert_eq!(shown(&trouble), []);
    }

    #[test]
    fn who_waits_hears_of_the_next_try_whatever_comes_of_it() {
        let mut trouble = Trouble::default();
        let over = Err(TryRecvError::Disconnected);
        assert_eq!(trouble.wait_for_retry().try_recv(), over);
        let ends: [fn(&mut Trouble); 3] = [
            |trouble| {
                trouble.failed(|| 1, SECOND, 0);
            },
            |trouble| assert!(trouble.works(SECOND)),
            |trouble| assert!(trouble.not_needed()),
        ];
        for end in ends {
            trouble.failed(|| 1, SECOND, 0);
            let (one, two) = (trouble.wait_for_retry(), trouble.wait_for_retry());
            assert_eq!(one.try_recv(), Err(TryRecvError::Empty));
            end(&mut trouble);
            assert_eq!((one.try_recv(), two.try_recv()), (over, over));
        }
    }
}
