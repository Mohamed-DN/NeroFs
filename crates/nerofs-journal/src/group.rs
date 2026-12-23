// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Group commit (WP-1.2b): many threads append, one fsync covers a whole batch.
//!
//! Each caller writes its record under the lock. A durable caller then waits until the durable
//! LSN reaches its own. If no sync is running, it becomes the leader: it takes a sync handle and
//! the current last LSN as target, releases the lock, fsyncs, and publishes the result to every
//! waiter. Records written while a sync runs are covered by the next batch. A failed sync fails
//! the journal for good (INV-2), and every waiter gets [`ErrorKind::ReadOnly`].

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use nerofs_core::durability::Durability;
use nerofs_core::id::Lsn;
use nerofs_core::{Error, ErrorKind, Result};

use crate::dir::JournalDir;
use crate::journal::Journal;
use crate::scrub::{JournalScrub, ScrubProgress, ScrubReport};

struct State<D: JournalDir> {
    journal: Journal<D>,
    syncing: bool,
    /// Callers of `with_journal` waiting for the in-flight fsync; no new leader starts while
    /// one waits, so retirement and checkpoint work cannot starve (re-review finding N2).
    exclusive_waiting: usize,
}

/// A [`Journal`] shared by threads, with one fsync per batch of durable appends.
pub struct GroupCommit<D: JournalDir> {
    state: Mutex<State<D>>,
    synced: Condvar,
    /// Shadow of the durable LSN for lock-free readers ([`GroupCommit::durable_lsn`], R-1.5-15).
    durable: AtomicU64,
}

impl<D: JournalDir> std::fmt::Debug for GroupCommit<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupCommit").finish_non_exhaustive()
    }
}

/// Runs while a panic unwinds out of a `with_journal` closure (R-1.8-7, CJ-2). It owns the lock
/// guard, so it can still fail the journal, then wakes every waiter; the unwind then poisons the
/// lock, and a waiter that wakes gets `ReadOnly` either way.
struct ExclusiveGuard<'a, D: JournalDir> {
    g: MutexGuard<'a, State<D>>,
    synced: &'a Condvar,
    armed: bool,
}

impl<D: JournalDir> Deref for ExclusiveGuard<'_, D> {
    type Target = State<D>;
    fn deref(&self) -> &State<D> {
        &self.g
    }
}

impl<D: JournalDir> DerefMut for ExclusiveGuard<'_, D> {
    fn deref_mut(&mut self) -> &mut State<D> {
        &mut self.g
    }
}

impl<D: JournalDir> Drop for ExclusiveGuard<'_, D> {
    fn drop(&mut self) {
        if self.armed {
            self.g.syncing = false;
            self.g.journal.fail_after_panic("a journal closure");
            self.synced.notify_all();
        }
    }
}

/// Runs while a panic unwinds out of the leader's fsync, outside the lock (R-1.8-7, CJ-2): the
/// lock is not poisoned then, so `syncing` would stay set and every waiter would sleep forever.
struct LeaderGuard<'a, D: JournalDir> {
    state: &'a Mutex<State<D>>,
    synced: &'a Condvar,
    armed: bool,
}

impl<D: JournalDir> Drop for LeaderGuard<'_, D> {
    fn drop(&mut self) {
        if self.armed {
            let mut g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            g.syncing = false;
            g.journal.fail_after_panic("the group fsync");
            drop(g);
            self.synced.notify_all();
        }
    }
}

fn poisoned() -> Error {
    Error::new(
        ErrorKind::ReadOnly,
        "journal lock poisoned by a panic; reopen to recover",
    )
}

impl<D: JournalDir> GroupCommit<D> {
    /// Shares `journal`.
    #[must_use]
    pub fn new(journal: Journal<D>) -> Self {
        let durable = AtomicU64::new(journal.durable_lsn().get());
        Self {
            state: Mutex::new(State {
                journal,
                syncing: false,
                exclusive_waiting: 0,
            }),
            synced: Condvar::new(),
            durable,
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, State<D>>> {
        self.state.lock().map_err(|p| self.poison_exit(p, false))
    }

    /// A poisoned lock means a panic unwound while the journal state was in use. Fails the
    /// journal if its state is reachable, gives back the caller's exclusive-waiter slot and wakes
    /// every waiter, so none that went back to sleep for this caller can hang (M-3, R-1.8-7).
    fn poison_exit(
        &self,
        p: PoisonError<MutexGuard<'_, State<D>>>,
        release_exclusive: bool,
    ) -> Error {
        let mut g = p.into_inner();
        g.journal.fail_after_panic("a panic under the journal lock");
        if release_exclusive {
            g.exclusive_waiting = g.exclusive_waiting.saturating_sub(1);
        }
        drop(g);
        self.synced.notify_all();
        poisoned()
    }

    fn publish(&self, g: &State<D>) {
        self.durable
            .fetch_max(g.journal.durable_lsn().get(), Ordering::Release);
    }

    /// The highest LSN known to be durable, without waiting for an in-flight fsync (for the VFS
    /// applier, which applies only durable records, R-1.3-3). It may lag the journal briefly but
    /// never runs ahead of it.
    #[must_use]
    pub fn durable_lsn(&self) -> Lsn {
        Lsn::new(self.durable.load(Ordering::Acquire))
    }

    /// As [`Journal::append`], batching the fsync with concurrent callers.
    ///
    /// # Errors
    ///
    /// As [`Journal::append`].
    pub fn append(&self, kind: u16, payload: &[u8], durability: Durability) -> Result<Lsn> {
        self.append_inner(None, kind, payload, durability)
    }

    /// As [`Journal::append_at`], batching the fsync with concurrent callers. The caller must be
    /// the only appender between choosing `lsn` and this call; the check under the journal lock
    /// refuses the record otherwise.
    ///
    /// # Errors
    ///
    /// As [`Journal::append_at`].
    pub fn append_at(
        &self,
        lsn: Lsn,
        kind: u16,
        payload: &[u8],
        durability: Durability,
    ) -> Result<Lsn> {
        self.append_inner(Some(lsn), kind, payload, durability)
    }

    fn append_inner(
        &self,
        expected: Option<Lsn>,
        kind: u16,
        payload: &[u8],
        durability: Durability,
    ) -> Result<Lsn> {
        let mut g = self.lock()?;
        // Never roll (which fsyncs and seals the active segment) while a leader is fsyncing that
        // segment outside the lock: the two fsyncs would race for the same writeback error
        // (G2 finding F2).
        // The rolling caller also holds back new leaders, so it cannot be passed over forever.
        if g.syncing && g.journal.would_roll(payload.len()) {
            g.exclusive_waiting += 1;
            while g.syncing {
                g = self.synced.wait(g).map_err(|p| self.poison_exit(p, true))?;
            }
            g.exclusive_waiting -= 1;
            // Waiters held back for this caller may start the next fsync once we release.
            self.synced.notify_all();
        }
        if let Some(expected) = expected {
            g.journal.check_next_lsn(expected)?;
        }
        let lsn = g.journal.append_unsynced(kind, payload, durability)?;
        // A segment roll inside the append can advance the durable LSN.
        self.publish(&g);
        if durability == Durability::LocalDurable {
            self.wait_durable(g, lsn)?;
        }
        Ok(lsn)
    }

    /// Makes everything appended so far durable; returns the durable LSN.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ReadOnly`] after a failure.
    pub fn sync(&self) -> Result<Lsn> {
        let g = self.lock()?;
        let target = g.journal.last_lsn();
        self.wait_durable(g, target)?;
        Ok(target)
    }

    fn wait_durable<'a>(&'a self, mut g: MutexGuard<'a, State<D>>, lsn: Lsn) -> Result<()> {
        loop {
            g.journal.check_failed()?;
            if g.journal.durable_lsn() >= lsn {
                return Ok(());
            }
            if g.syncing || g.exclusive_waiting > 0 {
                g = self
                    .synced
                    .wait(g)
                    .map_err(|p| self.poison_exit(p, false))?;
                continue;
            }
            let Some((target, handle)) = g.journal.begin_sync()? else {
                continue;
            };
            g.syncing = true;
            drop(g);
            let mut leader = LeaderGuard {
                state: &self.state,
                synced: &self.synced,
                armed: true,
            };
            let result = handle.sync_data();
            leader.armed = false;
            g = match self.lock() {
                Ok(g) => g,
                Err(e) => {
                    // Wake the waiters so they see the poisoned lock instead of hanging (F7).
                    self.synced.notify_all();
                    return Err(e);
                }
            };
            g.syncing = false;
            let finished = g.journal.finish_sync(target, result);
            self.publish(&g);
            self.synced.notify_all();
            finished?;
        }
    }

    /// Makes the durable mark durable, if there is one and it is behind. Appends and their syncs go
    /// on meanwhile. Call it once the journal is quiet: under load the next record proves that the
    /// one before was durable, and every call may cost a sync.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ReadOnly`] after a failure of the journal. An I/O error of the mark itself is
    /// returned once, also one of an earlier write; the journal goes on without a mark.
    pub fn sync_mark(&self) -> Result<()> {
        let Some((lsn, handle)) = self.lock()?.journal.begin_mark_sync()? else {
            return Ok(());
        };
        let result = handle.sync_data();
        self.lock()?.journal.finish_mark_sync(lsn, result)
    }

    /// Runs `f` with exclusive access to the journal (replay, retirement, inspection). Waits until
    /// no group fsync is in flight, so `f` may also append or sync directly.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ReadOnly`] if the lock was poisoned; otherwise what `f` returns.
    pub fn with_journal<T>(&self, f: impl FnOnce(&mut Journal<D>) -> Result<T>) -> Result<T> {
        let mut g = self.lock()?;
        g.exclusive_waiting += 1;
        while g.syncing {
            match self.synced.wait(g) {
                Ok(next) => g = next,
                Err(p) => return Err(self.poison_exit(p, true)),
            }
        }
        g.exclusive_waiting -= 1;
        let mut g = ExclusiveGuard {
            g,
            synced: &self.synced,
            armed: true,
        };
        let result = f(&mut g.journal);
        g.armed = false;
        self.publish(&g);
        // Waiters held back for this call may now start the next fsync.
        self.synced.notify_all();
        result
    }

    /// As [`Journal::rotate`], once no group fsync is in flight.
    ///
    /// # Errors
    ///
    /// As [`Journal::rotate`].
    pub fn rotate(&self) -> Result<bool> {
        self.with_journal(Journal::rotate)
    }

    /// As [`Journal::begin_scrub`]. Holds the lock only to copy names, lengths and digests, and
    /// does not wait for a group fsync in flight.
    ///
    /// # Errors
    ///
    /// As [`Journal::begin_scrub`], or [`ErrorKind::ReadOnly`] if the lock was poisoned.
    pub fn begin_scrub(&self) -> Result<JournalScrub<D>> {
        self.lock()?.journal.begin_scrub()
    }

    /// As [`Journal::scrub_step`]. It reads outside the append lock, so appends, syncs, rolls and
    /// retirement go on during the I/O.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ReadOnly`] if the lock was poisoned.
    pub fn scrub_step(
        &self,
        scrub: &mut JournalScrub<D>,
        max_bytes: usize,
    ) -> Result<ScrubProgress> {
        scrub.step(max_bytes, |first_lsn| {
            Ok(self.lock()?.journal.is_live(first_lsn))
        })
    }

    /// A whole scrub in one call.
    ///
    /// # Errors
    ///
    /// As [`GroupCommit::begin_scrub`].
    pub fn scrub(&self) -> Result<ScrubReport> {
        let mut scrub = self.begin_scrub()?;
        while self.scrub_step(&mut scrub, usize::MAX)? == ScrubProgress::More {}
        Ok(scrub.into_report())
    }

    /// Callers of `with_journal` currently waiting for an fsync (tests).
    #[cfg(test)]
    pub(crate) fn exclusive_waiting(&self) -> usize {
        self.lock().map_or(0, |g| g.exclusive_waiting)
    }

    /// Removes every segment file in the underlying journal directory and fsyncs the directory
    /// (`WP-2.2b` dataset purge).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ReadOnly`] if the lock was poisoned; otherwise I/O errors from the journal.
    pub fn purge_all_segments(&self) -> Result<usize> {
        self.with_journal(Journal::purge_all_segments)
    }

    /// Takes the journal back.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ReadOnly`] if the lock was poisoned.
    pub fn into_inner(self) -> Result<Journal<D>> {
        self.state
            .into_inner()
            .map(|s| s.journal)
            .map_err(|_| poisoned())
    }
}
