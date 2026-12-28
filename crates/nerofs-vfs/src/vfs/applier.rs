// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The applier (`WP-1.5.md` §4.3): one dedicated thread per dataset, never a storage-pool worker.
//!
//! A step syncs the journal when the oldest unapplied, not yet durable record is older than the
//! flush interval (bounding the `volatile` loss window) or the overlay is above its soft limit,
//! then applies the durable records `(applied, durable]` in one bounded batch and prunes them
//! from the overlay. Only durable records are ever applied (R-1.3-3, R-1.5-4).
//!
//! After a journal failure the applier still applies the records that are durable, then has
//! nothing left to do; after a data-plane, engine or precondition failure it applies nothing.
//! No checkpoint runs while the dataset is failed (§4.6).

use std::cell::Cell;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use nerofs_core::id::Lsn;
use nerofs_core::time::MonoInstant;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::MetadataEngine;

use super::apply::{apply_batch, checkpoint, checkpoint_if_room};
use super::overlay::Overlay;
use super::snapshot::cleanup_once;
use super::{ApplierState, FailureCause, Inner, poisoned};
use crate::data::DataStore;

/// How long the thread sleeps when there is nothing to do; it also re-checks the flush
/// interval and the checkpoint cadence this often.
const TICK: Duration = Duration::from_millis(10);

/// How long the journal must be quiet before its durable mark is synced. Under load that is never
/// needed, because the next record proves that the one before was durable.
const MARK_QUIET: Duration = Duration::from_millis(50);

/// When the durable mark of the journal is due for a sync.
struct MarkWatch {
    /// The durable LSN when it last moved, and when that was seen.
    durable: Lsn,
    since: MonoInstant,
    settled: bool,
}

impl MarkWatch {
    /// Notes the durable LSN at `now`; returns whether it has been still for [`MARK_QUIET`] and
    /// its mark was not synced yet.
    fn is_due(&mut self, durable: Lsn, now: MonoInstant) -> bool {
        if durable != self.durable {
            *self = Self {
                durable,
                since: now,
                settled: false,
            };
        }
        !self.settled && now.saturating_duration_since(self.since) >= MARK_QUIET
    }
}

/// Syncs the durable mark once the journal is quiet. The mark only helps after damage, so a failure
/// is logged and the dataset goes on.
fn settle_mark<E, D, S>(inner: &Inner<E, D, S>, watch: &mut MarkWatch)
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    if !watch.is_due(inner.journal.durable_lsn(), inner.clock.monotonic())
        || inner.failures.has(FailureCause::Journal)
    {
        return;
    }
    watch.settled = true;
    if let Err(e) = inner.journal.sync_mark() {
        tracing::warn!(
            error = %e,
            "cannot keep the durable mark of the journal; until the next start, damage to the last \
             confirmed changes may go unnoticed"
        );
    }
}

/// One applier step. `force_sync` syncs the journal first whenever anything is unapplied (a
/// mutator is waiting for room). Returns the number of records applied.
///
/// # Errors
///
/// The error of a failed batch (the dataset is failed then) or a poisoned lock.
pub(crate) fn step<E, D, S>(
    inner: &Inner<E, D, S>,
    st: &mut ApplierState,
    force_sync: bool,
) -> Result<usize>
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    let f = &inner.failures;
    if f.has(FailureCause::DataPlane)
        || f.has(FailureCause::Engine)
        || f.has(FailureCause::Precondition)
        || f.has(FailureCause::ReadOnlyFormat)
    {
        return Ok(0);
    }
    let _work = inner.applying.begin();
    if !f.has(FailureCause::Journal)
        && needs_sync(inner, force_sync)?
        && let Err(e) = inner.journal.sync()
    {
        inner.fail(FailureCause::Journal, &e);
    }
    let durable = inner.journal.durable_lsn();
    let batch = inner.overlay.read().map_err(|_| poisoned("overlay"))?.take(
        st.applied,
        durable,
        inner.options.batch_records,
        inner.options.batch_bytes,
    );
    let Some(last) = batch.last().map(|p| p.lsn) else {
        return Ok(0);
    };
    apply_batch(inner, st, &batch)?;
    {
        // The mirror is stored under the overlay write guard, so a later insert can never be
        // overwritten by this older value (Minor-3).
        let mut ov = inner.overlay.write().map_err(|_| poisoned("overlay"))?;
        let left = ov.prune(last);
        inner.pending_bytes.store(left, Ordering::SeqCst);
        inner.pending_records.store(ov.len(), Ordering::SeqCst);
    }
    inner.drained.notify_all();
    Ok(batch.len())
}

/// Syncs of the journal in the middle of a checkpoint. What a crash may take must not grow with the length of
/// a checkpoint, as far as the data store tells how it gets on.
#[derive(Debug, Default)]
pub(crate) struct SyncsBeside {
    /// Not before this. On a disk that needs longer than the flush interval for a sync, the next one is due
    /// at once, and the checkpoint would do little else.
    next: Cell<Option<MonoInstant>>,
}

impl SyncsBeside {
    /// A sync may take one part in five of the time: this many times as long nothing is synced.
    const PAUSE: u32 = 4;

    /// Syncs if a record waits for it longer than the flush interval.
    pub(crate) fn sync_when_due<E, D, S>(&self, inner: &Inner<E, D, S>)
    where
        E: MetadataEngine,
        D: JournalDir,
        S: DataStore,
    {
        let from = inner.clock.monotonic();
        if self.is_too_early(from)
            || inner.failures.has(FailureCause::Journal)
            || !inner.overlay.read().is_ok_and(|ov| is_due(inner, &ov))
        {
            return;
        }
        if let Err(e) = inner.journal.sync() {
            inner.fail(FailureCause::Journal, &e);
        }
        self.synced(from, inner.clock.monotonic());
    }

    fn is_too_early(&self, now: MonoInstant) -> bool {
        self.next.get().is_some_and(|next| now < next)
    }

    fn synced(&self, from: MonoInstant, to: MonoInstant) {
        let pause = to
            .saturating_duration_since(from)
            .saturating_mul(Self::PAUSE);
        self.next.set(to.checked_add(pause));
    }
}

/// Whether the journal must be synced before this step (§4.3 flush rule).
fn needs_sync<E, D, S>(inner: &Inner<E, D, S>, force: bool) -> Result<bool>
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    let durable = inner.journal.durable_lsn();
    let ov = inner.overlay.read().map_err(|_| poisoned("overlay"))?;
    let Some(newest) = ov.newest() else {
        return Ok(false);
    };
    if newest.lsn <= durable {
        return Ok(false);
    }
    if force
        || ov.bytes() > inner.options.max_pending_bytes / 2
        || ov.len() > inner.options.max_pending_records / 2
    {
        return Ok(true);
    }
    Ok(is_due(inner, &ov))
}

/// Whether the oldest record that is not durable yet is older than the flush interval.
fn is_due<E, D, S>(inner: &Inner<E, D, S>, ov: &Overlay) -> bool
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    ov.first_after(inner.journal.durable_lsn())
        .is_some_and(|oldest| {
            let now = inner.clock.monotonic();
            now.saturating_duration_since(oldest.logged) >= inner.options.flush_interval
        })
}

/// Runs a checkpoint if the cadence says so (§4.4); a failure is recorded in the dataset state.
pub(crate) fn maybe_checkpoint<E, D, S>(inner: &Inner<E, D, S>, st: &mut ApplierState)
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    if inner.failures.any() || (st.applied == st.checkpoint && !inner.scrub.is_dirty()) {
        return;
    }
    let elapsed = inner
        .clock
        .monotonic()
        .saturating_duration_since(st.last_checkpoint);
    // Then it is made also without room: changes that wait take room as well.
    let must = st.bytes_since_checkpoint >= inner.options.checkpoint_bytes;
    let records = st.applied.get().saturating_sub(st.checkpoint.get());
    if must
        || elapsed >= inner.options.checkpoint_interval
        || records >= inner.options.checkpoint_records
    {
        let _work = inner.applying.begin();
        // The error is already recorded as a failure cause of the dataset, or it was put off.
        let _ = if must {
            checkpoint(inner, st)
        } else {
            checkpoint_if_room(inner, st)
        };
    }
}

/// LSN of the newest record waiting to be applied, or what is applied when none waits.
///
/// The loops below stop there: under steady writes there is always a newer record, and a loop that
/// chased it would never return to serve a requested checkpoint or to stop.
fn newest_pending<E, D, S>(inner: &Inner<E, D, S>, st: &ApplierState) -> Result<Lsn>
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    let ov = inner.overlay.read().map_err(|_| poisoned("overlay"))?;
    Ok(ov.newest().map_or(st.applied, |p| p.lsn))
}

/// Applies the records that wait at the time of the call, as far as they are durable (`force_sync`
/// makes them durable first), running the checkpoint cadence after every batch. Returns the number
/// of records applied.
///
/// # Errors
///
/// As [`step`].
pub(crate) fn run_steps<E, D, S>(inner: &Inner<E, D, S>, force_sync: bool) -> Result<usize>
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    let mut st = inner.lock_applier()?;
    let target = newest_pending(inner, &st)?;
    let mut total = 0usize;
    loop {
        let n = step(inner, &mut st, force_sync)?;
        total += n;
        // After every batch: the journal cannot be retired before a checkpoint.
        maybe_checkpoint(inner, &mut st);
        // One bounded step per batch: records never wait long behind the cleanup, and a constant
        // stream of them does not keep it from ending.
        if !inner.failures.any() {
            let _work = inner.applying.begin();
            cleanup_once(inner, &mut st)?;
        }
        if n == 0 || st.applied >= target {
            return Ok(total);
        }
    }
}

/// Applies what is durable (with `force_sync`: everything, after a journal sync) and runs a
/// checkpoint (§4.4), whatever the cadence says.
///
/// # Errors
///
/// As [`step`] and [`checkpoint_if_room`].
pub(crate) fn checkpoint_now<E, D, S>(inner: &Inner<E, D, S>, force_sync: bool) -> Result<()>
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    let mut st = inner.lock_applier()?;
    let target = newest_pending(inner, &st)?;
    while step(inner, &mut st, force_sync)? > 0 && st.applied < target {}
    let _work = inner.applying.begin();
    checkpoint_if_room(inner, &mut st)
}

/// The checkpoint of a clean shutdown, after the thread has applied everything.
///
/// # Errors
///
/// As [`checkpoint`].
pub(crate) fn last_checkpoint<E, D, S>(inner: &Inner<E, D, S>) -> Result<()>
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    checkpoint(inner, &mut *inner.lock_applier()?)
}

/// Marks the thread as ended when it returns or unwinds; an exit that was not asked for fails
/// the dataset (R-1.5-23), and every waiter is woken to see it.
struct ExitGuard<'a, E: MetadataEngine, D: JournalDir, S: DataStore>(&'a Inner<E, D, S>);

impl<E: MetadataEngine, D: JournalDir, S: DataStore> Drop for ExitGuard<'_, E, D, S> {
    fn drop(&mut self) {
        let inner = self.0;
        let asked = match inner.control.lock() {
            Ok(mut c) => {
                c.exited = true;
                c.stop
            }
            Err(poison) => {
                poison.into_inner().exited = true;
                false
            }
        };
        if !asked {
            inner.fail(
                FailureCause::Engine,
                &Error::new(ErrorKind::Io, "the applier thread ended unexpectedly"),
            );
        }
        inner.served.notify_all();
        inner.drained.notify_all();
    }
}

/// The applier thread: wait for work or a tick, apply, checkpoint, until stopped. It runs under
/// `catch_unwind`: a panic fails the dataset instead of leaving mutators waiting (R-1.5-23).
pub(crate) fn run<E, D, S>(inner: &Arc<Inner<E, D, S>>)
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    let _guard = ExitGuard(&**inner);
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| run_loop(inner)));
    let failure = match outcome {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e),
        Err(_) => Some(Error::new(ErrorKind::Io, "the applier thread panicked")),
    };
    if let Some(e) = failure {
        inner.fail(FailureCause::Engine, &e);
    }
}

/// What the thread was woken for.
enum Work {
    Stop,
    Apply { force_sync: bool },
    Checkpoint { generation: u64, force_sync: bool },
}

fn next_work<E, D, S>(inner: &Inner<E, D, S>) -> Result<Work>
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    let mut c = inner.lock_control()?;
    let idle = |c: &super::Control| {
        !c.stop && !c.kick && !c.flush && c.checkpoint_requested <= c.checkpoint_served
    };
    if idle(&c) {
        c = inner
            .wake
            .wait_timeout(c, TICK)
            .map_err(|_| poisoned("applier control"))?
            .0;
    }
    if c.stop {
        return Ok(Work::Stop);
    }
    c.kick = false;
    let force_sync = std::mem::take(&mut c.flush);
    if c.checkpoint_requested > c.checkpoint_served {
        let force = std::mem::take(&mut c.checkpoint_force);
        return Ok(Work::Checkpoint {
            generation: c.checkpoint_requested,
            force_sync: force || force_sync,
        });
    }
    Ok(Work::Apply { force_sync })
}

/// The loop proper. An error that the apply path did not already record as a failure cause
/// (for example a poisoned lock) is returned and fails the dataset.
fn run_loop<E, D, S>(inner: &Inner<E, D, S>) -> Result<()>
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    let mut watch = MarkWatch {
        durable: inner.journal.durable_lsn(),
        since: inner.clock.monotonic(),
        // Records may have been logged before this thread ran.
        settled: false,
    };
    loop {
        settle_mark(inner, &mut watch);
        match next_work(inner)? {
            Work::Stop => return Ok(()),
            Work::Apply { force_sync } => {
                // Recorded errors leave the loop running: after a journal failure, records that
                // are already durable are still applied.
                if let Err(e) = run_steps(inner, force_sync)
                    && !inner.failures.any()
                {
                    return Err(e);
                }
            }
            Work::Checkpoint {
                generation,
                force_sync,
            } => {
                let result = checkpoint_now(inner, force_sync);
                let mut c = inner.lock_control()?;
                c.checkpoint_served = generation;
                c.checkpoint_error = result.err().map(|e| (e.kind(), e.message().to_owned()));
                drop(c);
                inner.served.notify_all();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_syncs_leave_most_of_the_time_to_the_checkpoint() {
        let at = |ms: u64| MonoInstant::from_nanos(ms * 1_000_000);
        let syncs = SyncsBeside::default();
        assert!(!syncs.is_too_early(at(0)));
        syncs.synced(at(1000), at(3000));
        assert!(syncs.is_too_early(at(3000)));
        assert!(syncs.is_too_early(at(10_999)));
        assert!(!syncs.is_too_early(at(11_000)));
    }
}
