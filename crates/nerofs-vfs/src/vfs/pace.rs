// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Slows writers down beside a long checkpoint, so that they do not stop for the rest of it.
//!
//! Nothing is applied while a checkpoint runs. Fast writers would fill all the room for pending changes at
//! once and then stand still until it ends, seconds on a slow disk. Instead the room opens as the
//! checkpoint gets on: they can store as much in the end, and none waits long.

use std::sync::atomic::{AtomicU64, Ordering};

/// The whole of the room.
const ALL: u64 = 1024;
/// What opens while the data is written. The rest is for the time after that, of which no progress is told.
const WITH_PROGRESS: u64 = ALL / 16 * 15;
/// The part of the room that is open from the start: one in this many.
const AT_ONCE: u64 = 4;

/// How much of the room for pending changes is open. Without a checkpoint that is all of it.
#[derive(Debug)]
pub(super) struct Pace {
    open: AtomicU64,
    /// What was pending when progress was first told. That much is open besides.
    records: AtomicU64,
    bytes: AtomicU64,
}

impl Pace {
    pub(super) const fn new() -> Self {
        Self {
            open: AtomicU64::new(ALL),
            records: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        }
    }

    /// A checkpoint begins. All is open again when the guard is dropped.
    pub(super) const fn begin(&self) -> Paced<'_> {
        Paced(self)
    }

    /// How many records may be pending now, at most `max`.
    pub(super) fn records(&self, max: u64) -> u64 {
        self.limit(max, &self.records)
    }

    /// The same for bytes.
    pub(super) fn bytes(&self, max: u64) -> u64 {
        self.limit(max, &self.bytes)
    }

    fn limit(&self, max: u64, before: &AtomicU64) -> u64 {
        let open = self.open.load(Ordering::SeqCst);
        if open >= ALL {
            return max;
        }
        let first = before.load(Ordering::SeqCst).max(max / AT_ONCE).min(max);
        let more = u128::from(max - first) * u128::from(open) / u128::from(ALL);
        first.saturating_add(u64::try_from(more).unwrap_or(u64::MAX))
    }
}

/// See [`Pace::begin`].
#[derive(Debug)]
pub(super) struct Paced<'a>(&'a Pace);

impl Paced<'_> {
    /// `done` of `total` is written, and `pending` tells how many records and bytes wait now. A store that
    /// never tells, or has no changes to write, leaves all open.
    pub(super) fn progress(&self, done: u64, total: u64, pending: impl Fn() -> (u64, u64)) {
        if total == 0 {
            return;
        }
        if self.0.open.load(Ordering::SeqCst) >= ALL {
            // Not from the start of the checkpoint: planning it takes time as well, and writers that went
            // on meanwhile would have to wait until the room has caught up with them.
            let (records, bytes) = pending();
            self.0.records.store(records, Ordering::SeqCst);
            self.0.bytes.store(bytes, Ordering::SeqCst);
        }
        let part = u128::from(done.min(total)) * u128::from(WITH_PROGRESS);
        let open = part / u128::from(total);
        let open = u64::try_from(open).unwrap_or(WITH_PROGRESS);
        self.0.open.store(open, Ordering::SeqCst);
    }
}

impl Drop for Paced<'_> {
    fn drop(&mut self) {
        self.0.open.store(ALL, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_room_opens_with_the_checkpoint() {
        let pace = Pace::new();
        assert_eq!(pace.records(1000), 1000);
        {
            let paced = pace.begin();
            let progress = |done, total| paced.progress(done, total, || (100, 900));
            // Nothing is told yet.
            assert_eq!((pace.records(1000), pace.bytes(1000)), (1000, 1000));
            progress(0, 50);
            assert_eq!((pace.records(1000), pace.bytes(1000)), (250, 900));
            let mut last = 0;
            for done in 0..=60 {
                progress(done, 50);
                let now = pace.records(1000);
                assert!(now >= last && now < 1000);
                last = now;
            }
            assert_eq!((last, pace.bytes(1000)), (953, 993));
            // No room at all, more pending than allowed, and nothing to do.
            assert_eq!((pace.records(0), pace.bytes(10)), (0, 10));
            progress(0, 0);
            assert_eq!(pace.records(1000), last);
            progress(0, 1);
            assert_eq!(pace.records(u64::MAX), u64::MAX / 4);
        }
        assert_eq!(pace.records(1000), 1000);
    }
}
