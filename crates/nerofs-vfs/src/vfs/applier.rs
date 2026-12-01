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

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use nerofs_core::Result;
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::MetadataEngine;

use super::apply::{apply_batch, checkpoint};
use super::{ApplierState, FailureCause, Inner, poisoned};
use crate::data::DataStore;

/// How long the thread sleeps when there is nothing to do; it also re-checks the flush
/// interval and the checkpoint cadence this often.
const TICK: Duration = Duration::from_millis(10);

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
    let left = inner
        .overlay
        .write()
        .map_err(|_| poisoned("overlay"))?
        .prune(last);
    inner.pending_bytes.store(left, Ordering::SeqCst);
    inner.drained.notify_all();
    Ok(batch.len())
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
    if force || ov.bytes() > inner.options.max_pending_bytes / 2 {
        return Ok(true);
    }
    // The oldest record that is not durable yet.
    let Some(oldest) = ov.first_after(durable) else {
        return Ok(false);
    };
    let age = inner
        .clock
        .monotonic()
        .saturating_duration_since(oldest.logged);
    Ok(age >= inner.options.flush_interval)
}

/// Runs a checkpoint if the cadence says so (§4.4); a failure is recorded in the dataset state.
pub(crate) fn maybe_checkpoint<E, D, S>(inner: &Inner<E, D, S>, st: &mut ApplierState)
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    if inner.failures.any() || st.applied == st.checkpoint {
        return;
    }
    let elapsed = inner
        .clock
        .monotonic()
        .saturating_duration_since(st.last_checkpoint);
    if st.bytes_since_checkpoint >= inner.options.checkpoint_bytes
        || elapsed >= inner.options.checkpoint_interval
    {
        // The error is already recorded as a failure cause of the dataset.
        let _ = checkpoint(inner, st);
    }
}

/// Applies records until nothing more is applied (`force_sync` makes everything durable first),
/// then runs the checkpoint cadence. Returns the number of records applied.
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
    let mut total = 0usize;
    loop {
        let n = step(inner, &mut st, force_sync)?;
        if n == 0 {
            break;
        }
        total += n;
    }
    maybe_checkpoint(inner, &mut st);
    Ok(total)
}

/// Makes everything durable and applies it (clean shutdown).
///
/// # Errors
///
/// As [`step`]; `ReadOnly` if the dataset failed meanwhile.
pub(crate) fn drain<E, D, S>(inner: &Inner<E, D, S>) -> Result<()>
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    run_steps(inner, true)?;
    inner.failures.check_mutable()
}

/// The applier thread: wait for work or a tick, apply, checkpoint, until stopped.
pub(crate) fn run<E, D, S>(inner: &Arc<Inner<E, D, S>>)
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    loop {
        let force = {
            let Ok(mut c) = inner.lock_control() else {
                return;
            };
            if !c.stop && !c.kick && !c.flush {
                c = match inner.wake.wait_timeout(c, TICK) {
                    Ok((g, _)) => g,
                    Err(_) => return,
                };
            }
            if c.stop {
                return;
            }
            c.kick = false;
            std::mem::take(&mut c.flush)
        };
        // Errors are recorded as failure causes of the dataset. The loop keeps running: after a
        // journal failure, records that are already durable are still applied.
        let _ = run_steps(inner, force);
    }
}
