// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Whether the S3 store of a dataset does what it is asked for. It learns this from the requests that are made
//! anyway and asks nothing itself, because a request can cost money.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use nerofs_core::{ErrorKind, Result};

/// What was asked for. Each kind is counted apart: credentials that may only read, or a line that is too slow for
/// an upload, answer one kind and not the other. Removals are not counted, because some stores refuse them on purpose.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Asked {
    Store,
    Read,
}

/// What is known about the store now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StoreSample {
    /// How long requests of one kind have failed without a good one between them: from the first to the last of them.
    /// `None` if the last ones were good, or if there was none.
    pub failing: Option<Duration>,
    /// How long ago the last of them was, or the start of the server if there was none.
    pub quiet: Duration,
    /// There was a request since the start.
    pub asked: bool,
}

#[derive(Debug, Default)]
struct Kind {
    last: Option<Instant>,
    /// The first failure since the last good answer.
    failing: Option<Instant>,
}

#[derive(Debug)]
pub(crate) struct StoreAnswers {
    start: Instant,
    kinds: Mutex<[Kind; 2]>,
}

impl StoreAnswers {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            start: now,
            kinds: Mutex::default(),
        }
    }

    /// Notes how a request ended and gives its result back.
    pub(crate) fn note<T>(&self, asked: Asked, result: Result<T>) -> Result<T> {
        self.note_at(
            asked,
            result.as_ref().err().map(|e| e.kind()),
            Instant::now(),
        );
        result
    }

    fn note_at(&self, asked: Asked, error: Option<ErrorKind>, now: Instant) {
        // Others, such as "not found", are answers of a store that works.
        let failed = matches!(
            error,
            Some(ErrorKind::Unavailable | ErrorKind::PermissionDenied | ErrorKind::Io)
        );
        let mut kinds = self.kinds.lock().unwrap_or_else(PoisonError::into_inner);
        let [store, read] = &mut *kinds;
        let kind = match asked {
            Asked::Store => store,
            Asked::Read => read,
        };
        kind.last = Some(now);
        kind.failing = failed.then(|| kind.failing.unwrap_or(now));
    }

    pub(crate) fn sample(&self) -> StoreSample {
        self.sample_at(Instant::now())
    }

    fn sample_at(&self, now: Instant) -> StoreSample {
        let kinds = self.kinds.lock().unwrap_or_else(PoisonError::into_inner);
        let worst = kinds
            .iter()
            .filter_map(|k| Some((k.last?.saturating_duration_since(k.failing?), k.last?)))
            // One that nobody has tried for a day may work again.
            .filter(|(_, last)| now.saturating_duration_since(*last) < FORGOTTEN)
            .max();
        let last = worst.map(|(_, last)| last);
        let last = last.or_else(|| kinds.iter().filter_map(|k| k.last).max());
        StoreSample {
            failing: worst.map(|(long, _)| long),
            quiet: now.saturating_duration_since(last.unwrap_or(self.start)),
            asked: last.is_some(),
        }
    }
}

/// A failed upload or clean-up is tried again within ten minutes. After so long without a try nothing waits for the
/// store any more, and what it said last is no news.
pub(crate) const FORGOTTEN: Duration = Duration::from_secs(86_400);

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn a_failure_lasts_from_the_first_to_the_last_try() {
        let t = Instant::now();
        let a = StoreAnswers::new(t);
        let at = |minutes: u32| t + MINUTE * minutes;
        let failing = |now| a.sample_at(now).failing;
        assert_eq!(
            a.sample_at(at(5)),
            StoreSample {
                failing: None,
                quiet: MINUTE * 5,
                asked: false
            }
        );
        a.note_at(Asked::Store, Some(ErrorKind::Unavailable), at(10));
        // Nobody has tried again, so nothing says that it lasts.
        assert_eq!(failing(at(300)), Some(Duration::ZERO));
        a.note_at(Asked::Store, Some(ErrorKind::PermissionDenied), at(80));
        assert_eq!(failing(at(81)), Some(MINUTE * 70));
        assert_eq!(a.sample_at(at(81)).quiet, MINUTE);
        a.note_at(Asked::Store, None, at(82));
        assert_eq!(failing(at(83)), None);
        assert!(a.sample_at(at(83)).asked);
    }

    #[test]
    fn a_store_that_can_be_read_can_still_refuse_uploads() {
        let t = Instant::now();
        let a = StoreAnswers::new(t);
        for minutes in [0, 30, 61] {
            let now = t + MINUTE * minutes;
            a.note_at(Asked::Store, Some(ErrorKind::PermissionDenied), now);
            a.note_at(Asked::Read, None, now);
        }
        assert_eq!(a.sample_at(t + MINUTE * 62).failing, Some(MINUTE * 61));
    }

    #[test]
    fn an_object_that_is_not_there_is_an_answer() {
        let t = Instant::now();
        let a = StoreAnswers::new(t);
        for kind in [
            ErrorKind::NotFound,
            ErrorKind::AlreadyExists,
            ErrorKind::Corrupt,
        ] {
            a.note_at(Asked::Read, Some(ErrorKind::Io), t);
            a.note_at(Asked::Read, Some(kind), t);
            assert_eq!(a.sample_at(t).failing, None, "{kind:?}");
        }
    }

    #[test]
    fn what_nobody_tries_any_more_is_forgotten() {
        let t = Instant::now();
        let a = StoreAnswers::new(t);
        a.note_at(Asked::Store, Some(ErrorKind::Unavailable), t);
        a.note_at(Asked::Store, Some(ErrorKind::Unavailable), t + MINUTE * 90);
        let end = t + MINUTE * 90 + FORGOTTEN;
        assert!(a.sample_at(end - MINUTE).failing.is_some());
        assert_eq!(a.sample_at(end).failing, None);
        assert!(a.sample_at(end).quiet >= FORGOTTEN);
    }
}
