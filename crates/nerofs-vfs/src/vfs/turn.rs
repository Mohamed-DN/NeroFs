// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! A lock for long work, which goes to whoever has waited longest.
//!
//! The mutex of the standard library may go to the same thread again and again: a loop of backup images could
//! then keep garbage collection out for good. And who waits for it cannot stop.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nerofs_core::Result;

/// So often one who waits is asked whether to go on.
const ASK: Duration = Duration::from_millis(100);

#[derive(Debug, Default)]
struct Line {
    held: bool,
    waiting: VecDeque<u64>,
    next: u64,
    /// Somebody panicked while holding it.
    poisoned: bool,
}

#[derive(Debug, Default)]
pub(super) struct TurnLock {
    line: Mutex<Line>,
    changed: Condvar,
}

/// The lock is held as long as this lives.
#[derive(Debug)]
#[must_use]
pub(super) struct Turn<'a> {
    lock: &'a TurnLock,
    /// Whether somebody panicked with it before.
    pub(super) poisoned: bool,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut line = self.lock.line();
        line.held = false;
        line.poisoned |= std::thread::panicking();
        drop(line);
        self.lock.changed.notify_all();
    }
}

/// A place in the line, given up on drop.
struct Waiting<'a>(&'a TurnLock, u64);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.line().waiting.retain(|n| *n != self.1);
        self.0.changed.notify_all();
    }
}

impl TurnLock {
    /// Nothing panics while it holds this.
    fn line(&self) -> MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn lock(&self) -> Turn<'_> {
        loop {
            if let Ok(turn) = self.lock_while(&|| Ok(())) {
                return turn;
            }
        }
    }

    /// As [`Self::lock`], but ends with the error of `go_on`, which it asks only while it waits.
    pub(super) fn lock_while(&self, go_on: &dyn Fn() -> Result<()>) -> Result<Turn<'_>> {
        let mut line = self.line();
        let ticket = line.next;
        line.next = line.next.wrapping_add(1);
        line.waiting.push_back(ticket);
        // Dropped after `line` is given back, on every way out.
        let _waiting = Waiting(self, ticket);
        loop {
            if !line.held && line.waiting.front() == Some(&ticket) {
                line.held = true;
                let poisoned = line.poisoned;
                drop(line);
                return Ok(Turn {
                    lock: self,
                    poisoned,
                });
            }
            let (back, waited) = self
                .changed
                .wait_timeout(line, ASK)
                .unwrap_or_else(PoisonError::into_inner);
            line = back;
            if waited.timed_out() {
                drop(line);
                go_on()?;
                line = self.line();
            }
        }
    }

    #[cfg(test)]
    pub(super) fn is_held(&self) -> bool {
        self.line().held
    }

    /// How many wait.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.line().waiting.len()
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use nerofs_core::{Error, ErrorKind};

    use super::*;

    fn wait_until(is_so: impl Fn() -> bool) {
        while !is_so() {
            thread::yield_now();
        }
    }

    #[test]
    fn it_goes_to_whoever_waited_longest() {
        let (lock, order) = (TurnLock::default(), Mutex::new(Vec::new()));
        thread::scope(|s| {
            let first = lock.lock();
            for n in 0..8 {
                let (lock, order) = (&lock, &order);
                s.spawn(move || {
                    let _turn = lock.lock();
                    order.lock().unwrap().push(n);
                });
                wait_until(|| lock.waiting() == n + 1);
            }
            drop(first);
        });
        assert_eq!(*order.lock().unwrap(), (0..8).collect::<Vec<_>>());
    }

    #[test]
    fn one_who_gives_up_leaves_the_line() {
        let lock = TurnLock::default();
        let stopping = || Err(Error::new(ErrorKind::Unavailable, "stopping"));
        // Free, so nobody is asked.
        drop(lock.lock_while(&stopping).unwrap());
        let held = lock.lock();
        let e = lock.lock_while(&stopping).map(drop).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unavailable);
        assert_eq!(lock.waiting(), 0);
        drop(held);
        assert!(!lock.lock().poisoned);
    }

    #[test]
    fn a_panic_gives_it_back_and_is_known() {
        let lock = TurnLock::default();
        let ended = thread::scope(|s| {
            s.spawn(|| {
                let _turn = lock.lock();
                std::panic::resume_unwind(Box::new(()));
            })
            .join()
        });
        assert!(ended.is_err());
        assert!(lock.lock().poisoned);
    }
}
