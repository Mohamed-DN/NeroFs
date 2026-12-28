// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Background work of an object-mode dataset: snapshots by schedule, uploads to the S3 store and
//! garbage collection, at the configured intervals, in one thread for each dataset. Failures are logged and retried. While a
//! store is unreachable the retries slow down and the log has one warning per outage.

use std::cell::Cell;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nerofs_core::{Error, ErrorKind, Result};
use nerofs_storage::object::gc::GcPolicy;

use crate::backup_image::Images;
use crate::datasets::ObjectVfs;
use crate::snapshots::{Ran, Shown, Snapshots};

/// Longest pause between two attempts while a task keeps failing.
const MAX_RETRY: Duration = Duration::from_secs(600);
/// How often free space is looked at.
const SPACE_TICK: Duration = Duration::from_secs(15);
/// Shortest time between two collections started because space is low.
const LOW_SPACE_GC: Duration = Duration::from_secs(60);

/// How often the snapshot schedule runs. It decides itself whether one is due.
const SNAPSHOT_TICK: Duration = Duration::from_secs(60);
/// How long a snapshot that is due waits for an upload before it interrupts it. An upload starts from the
/// front each time, and a collection interrupts it too, so most snapshots are taken then.
pub(crate) const SNAPSHOT_PATIENCE: Duration = Duration::from_secs(1800);

/// When to do what.
#[derive(Debug)]
pub(crate) struct Schedule {
    /// `None` without an S3 store.
    pub(crate) drain: Option<Duration>,
    /// `None` when switched off.
    pub(crate) gc: Option<Duration>,
    pub(crate) gc_grace: Duration,
    /// Below this much available space, collect without waiting for `gc`.
    pub(crate) low_space: u64,
    /// `None` without a `[dataset.snapshots]` table.
    pub(crate) snapshots: Option<Snapshots>,
    /// Whether the keys have copies.
    pub(crate) key_copy: bool,
    /// The backup images, which go after a day or when room gets short.
    pub(crate) images: Arc<Images>,
}

/// How often it is looked whether an image has to go.
const IMAGE_TICK: Duration = Duration::from_secs(1);

/// Looks after the backup images, beside collections and uploads that last long, and also when the dataset has
/// failed: a full disk may be why.
fn tend_images(vfs: &ObjectVfs, images: &Images, signal: &Signal) {
    while !signal.pause(IMAGE_TICK) {
        // Without an answer of the disks only the reserve counts.
        images.tend(&|| vfs.room_beside_image().unwrap_or(0));
    }
}

/// How often the copy of the keys is opened again.
const KEY_COPY_LOOK: Duration = Duration::from_secs(86_400);
/// After a failure it is tried again so soon, then after twice as long each time, up to [`KEY_COPY_LOOK`].
const KEY_COPY_RETRY: Duration = Duration::from_secs(60);

/// When to look after the copy of the keys.
#[derive(Debug)]
struct KeyCopyTask {
    due: Instant,
    failures: u32,
}

impl KeyCopyTask {
    /// How long to wait after `failures` in a row.
    fn pause(failures: u32) -> Duration {
        match failures.checked_sub(1) {
            None => KEY_COPY_LOOK,
            Some(n) => KEY_COPY_RETRY
                .saturating_mul(1 << n.min(16))
                .min(KEY_COPY_LOOK),
        }
    }

    /// After a new domain it does not wait for the day to end.
    fn wanted(&self, vfs: &ObjectVfs) -> bool {
        self.due <= Instant::now()
            || (self.failures == 0 && !matches!(vfs.key_copy_saved(), Ok(true)))
    }

    fn run(&mut self, dataset: &str, vfs: &ObjectVfs) {
        let result = attempt(|| vfs.renew_key_copy());
        self.failures = match &result {
            Ok(()) if self.failures == 0 => 0,
            Ok(()) => {
                tracing::info!(dataset, "the copy of the keys is good again");
                0
            }
            Err(_) => self.failures.saturating_add(1),
        };
        let pause = Self::pause(self.failures);
        self.due = Instant::now() + pause;
        if let Err(e) = result {
            tracing::warn!(
                dataset,
                error = %e,
                retry_secs = pause.as_secs(),
                "there is no good copy of the keys; old wrapping keys are kept meanwhile"
            );
        }
    }
}

/// How an upload ended.
enum Drained {
    Paused,
    /// With the LSN at which there is nothing to do.
    Complete(Option<u64>),
}

#[derive(Debug, Default)]
struct Signal {
    stop: Mutex<bool>,
    wake: Condvar,
}

impl Signal {
    fn stopped(&self) -> bool {
        *self.stop.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for `how_long`, or until the thread should end; then `true`.
    fn pause(&self, how_long: Duration) -> bool {
        let stop = self.stop.lock().unwrap_or_else(PoisonError::into_inner);
        let (stop, _) = self
            .wake
            .wait_timeout_while(stop, how_long, |stop| !*stop)
            .unwrap_or_else(PoisonError::into_inner);
        *stop
    }
}

/// The running thread. [`Maintenance::stop`] must be called before the VFS is closed: the thread
/// holds a reference to it.
#[derive(Debug)]
pub(crate) struct Maintenance {
    signal: Arc<Signal>,
    /// Makes the S3 store refuse further requests (see `StoppableRemote`).
    stopping: Arc<AtomicBool>,
    snapshots: Option<Shown>,
    collects: bool,
    /// The work, and what looks after the images.
    threads: Vec<JoinHandle<()>>,
}

/// One repeated task: when it is due, and how its failures are reported.
struct Task {
    what: &'static str,
    every: Duration,
    due: Instant,
    failures: u32,
}

impl Task {
    fn new(what: &'static str, every: Duration, first: Instant) -> Self {
        Self {
            what,
            every,
            due: first,
            failures: 0,
        }
    }

    /// The attempt did not fail, and something is still in the way, which is in the log already.
    fn blocked(&mut self) {
        self.failures = 0;
        self.due = Instant::now() + self.every;
    }

    fn finish(&mut self, dataset: &str, result: Result<()>) {
        let now = Instant::now();
        match result {
            Ok(()) => {
                if self.failures > 0 {
                    tracing::info!(dataset, task = self.what, "works again");
                }
                self.failures = 0;
                self.due = now + self.every;
            }
            Err(e) => {
                let retry = Duration::from_secs(5)
                    .saturating_mul(1 << self.failures.min(10))
                    .min(MAX_RETRY)
                    .max(self.every.min(MAX_RETRY));
                self.due = now + retry;
                // An outage is one warning; anything else is worth repeating.
                if e.kind() == ErrorKind::Unavailable && self.failures > 0 {
                    tracing::debug!(dataset, task = self.what, error = %e, "still failing");
                } else if e.kind() == ErrorKind::Corrupt {
                    tracing::error!(
                        dataset,
                        task = self.what,
                        error = %e,
                        retry_secs = retry.as_secs(),
                        "found damaged data; what it is in is left alone, will retry"
                    );
                } else {
                    tracing::warn!(
                        dataset,
                        task = self.what,
                        error = %e,
                        retry_secs = retry.as_secs(),
                        "failed; will retry"
                    );
                }
                self.failures = self.failures.saturating_add(1);
            }
        }
    }
}

impl Maintenance {
    pub(crate) fn start(
        dataset: &str,
        vfs: Arc<ObjectVfs>,
        schedule: Schedule,
        stopping: Arc<AtomicBool>,
    ) -> Result<Self> {
        let signal = Arc::new(Signal::default());
        let snapshots = schedule.snapshots.as_ref().map(Snapshots::shown);
        let collects = schedule.gc.is_some();
        // Ends what was started if the second one cannot be.
        let mut started = Self {
            signal,
            stopping,
            snapshots,
            collects,
            threads: Vec::new(),
        };
        let theirs = Arc::clone(&started.signal);
        let (images, looked_at) = (Arc::clone(&schedule.images), Arc::clone(&vfs));
        started.spawn("nerofs-image", move || {
            tend_images(&looked_at, &images, &theirs);
        })?;
        let (name, theirs) = (dataset.to_owned(), Arc::clone(&started.signal));
        started.spawn("nerofs-maint", move || {
            run(&name, &vfs, schedule, &theirs);
        })?;
        Ok(started)
    }

    fn spawn(&mut self, name: &str, work: impl FnOnce() + Send + 'static) -> Result<()> {
        let thread = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(work)
            .map_err(|e| {
                Error::new(ErrorKind::Io, "cannot start the maintenance thread").with_source(e)
            })?;
        self.threads.push(thread);
        Ok(())
    }

    /// Whether unused data is collected at all.
    pub(crate) const fn collects(&self) -> bool {
        self.collects
    }

    /// What the snapshot schedule says about itself, if there is one.
    pub(crate) fn snapshots(&self) -> Option<Shown> {
        self.snapshots.clone()
    }

    /// Asks the thread to end after the request it is in.
    pub(crate) fn request_stop(&self) {
        self.stopping.store(true, Ordering::Release);
        *self
            .signal
            .stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
        self.signal.wake.notify_all();
    }

    /// Ends the thread and waits for it.
    pub(crate) fn stop(mut self) {
        self.join();
    }

    fn join(&mut self) {
        self.request_stop();
        for t in self.threads.drain(..) {
            if t.join().is_err() {
                tracing::error!("the maintenance thread panicked");
            }
        }
    }
}

impl Drop for Maintenance {
    fn drop(&mut self) {
        self.join();
    }
}

/// Uploads what is new, until `pause`. Returns the last LSN if nothing else was logged meanwhile:
/// until that number changes there is nothing to do.
fn drain(
    dataset: &str,
    vfs: &ObjectVfs,
    signal: &Signal,
    pause: &dyn Fn() -> bool,
) -> Result<Drained> {
    let before = vfs.last_lsn().get();
    let r = vfs.drain_remote_until(&|| signal.stopped() || pause())?;
    if !r.complete {
        tracing::info!(dataset, packs = r.packs, "S3 upload paused for other work");
        return Ok(Drained::Paused);
    }
    if r.packs > 0 {
        tracing::info!(
            dataset,
            packs = r.packs,
            drained_lsn = r.drained.get(),
            "S3 copy is up to date"
        );
    }
    let after = vfs.last_lsn().get();
    Ok(Drained::Complete(
        (after == before + r.commits).then_some(after),
    ))
}

fn collect(dataset: &str, vfs: &ObjectVfs, grace: Duration) -> Result<()> {
    let started = Instant::now();
    let r = vfs.run_gc(&GcPolicy {
        grace_period: grace,
        ..GcPolicy::default()
    })?;
    tracing::info!(
        dataset,
        local_packs_removed = r.local_packs_swept + r.compacted_source_packs_removed,
        local_bytes_freed = r.local_bytes_reclaimed,
        remote_objects_removed =
            r.remote_packs_swept + r.remote_packs_compacted + r.remote_orphans_reclaimed,
        waiting_for_grace = r.retained_in_grace,
        millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "garbage collection finished"
    );
    if !r.unreadable_local_packs.is_empty() {
        tracing::error!(
            dataset,
            packs = ?r.unreadable_local_packs,
            "files in the pack directory are damaged or missing; their space cannot be reclaimed"
        );
    }
    let missing = r.reconcile_missing_remote_packs.len();
    let replaced = r.missing_remote_packs_replaced;
    if missing > replaced {
        tracing::error!(
            dataset,
            missing,
            uploaded_again = replaced,
            "objects are missing from the S3 store and not all of them could be uploaded again; the copy there is incomplete"
        );
    } else if missing > 0 {
        tracing::warn!(
            dataset,
            missing,
            "objects were missing from the S3 store; what they held was uploaded again or is no longer used"
        );
    }
    Ok(())
}

/// Runs one attempt of a task. A panic in it is a failure like others: the thread goes on. If a lock
/// that writers need was held, the dataset fails at the next change and says so.
pub(crate) fn attempt<T>(work: impl FnOnce() -> Result<T>) -> Result<T> {
    std::panic::catch_unwind(AssertUnwindSafe(work)).unwrap_or_else(|_| {
        Err(Error::new(
            ErrorKind::Io,
            "a defect in the server ended this attempt (panic, see above)",
        ))
    })
}

/// Whether space is so low that a collection should not wait for its time. Not after one that failed:
/// that one has its own, slower retries.
fn collect_early(
    t: &Task,
    since_last: Duration,
    low_space: u64,
    available: impl FnOnce() -> Option<u64>,
) -> bool {
    since_last >= LOW_SPACE_GC && t.failures == 0 && available().is_some_and(|a| a < low_space)
}

fn run(dataset: &str, vfs: &ObjectVfs, mut schedule: Schedule, signal: &Signal) {
    let start = Instant::now();
    let mut upload = schedule
        .drain
        .map(|every| Task::new("S3 upload", every, start));
    let mut gc = schedule
        .gc
        .map(|every| Task::new("garbage collection", every, start + every));
    let mut snapshots = schedule
        .snapshots
        .take()
        .map(|s| (Task::new("snapshot schedule", SNAPSHOT_TICK, start), s));
    let mut key_copy = schedule.key_copy.then_some(KeyCopyTask {
        due: start,
        failures: 0,
    });
    let mut last_gc = start;
    let mut idle_at = None;
    loop {
        let now = Instant::now();
        let wait = [
            upload.as_ref().map(|t| t.due),
            gc.as_ref().map(|t| t.due),
            snapshots.as_ref().map(|(t, _)| t.due),
            key_copy.as_ref().map(|t| t.due),
            Some(now + SPACE_TICK),
        ]
        .into_iter()
        .flatten()
        .min()
        .map_or(SPACE_TICK, |due| due.saturating_duration_since(now));
        if signal.pause(wait) {
            return;
        }
        if !vfs.failures().is_empty() {
            // Read-only until it is reopened; the VFS has already logged why.
            tracing::error!(dataset, "the dataset has failed; background work stops");
            return;
        }
        if let Some((t, s)) = &mut snapshots
            && t.due <= Instant::now()
        {
            match s.run(dataset, vfs) {
                Ok(Ran::Obstacle) => t.blocked(),
                result => t.finish(dataset, result.map(|_| ())),
            }
        }
        if let Some(t) = key_copy.as_mut().filter(|t| t.wanted(vfs)) {
            t.run(dataset, vfs);
        }
        // Asked again while an upload runs: a long backlog must not keep space from being freed.
        let gc_wanted = |t: &Task, last_gc: Instant| {
            t.due <= Instant::now()
                || collect_early(t, last_gc.elapsed(), schedule.low_space, || {
                    vfs.statfs().ok().map(|s| s.avail_bytes)
                })
        };
        if let Some(t) = upload.as_mut().filter(|t| t.due <= Instant::now()) {
            if idle_at == Some(vfs.last_lsn().get()) {
                t.finish(dataset, Ok(()));
            } else {
                let interrupted = Cell::new(false);
                let pause = || {
                    let wanted = snapshots.as_ref().is_some_and(|(t, s)| {
                        t.due <= Instant::now() && s.overdue(SNAPSHOT_PATIENCE)
                    }) || gc.as_ref().is_some_and(|gc| gc_wanted(gc, last_gc))
                        || key_copy.as_ref().is_some_and(|t| t.wanted(vfs));
                    interrupted.set(wanted);
                    wanted
                };
                match attempt(|| drain(dataset, vfs, signal, &pause)) {
                    // A pack that could not be uploaded must not make the rest wait after an interruption.
                    Err(e) if interrupted.get() => {
                        let what = "S3 upload paused for other work; a part of it failed";
                        if e.kind() == ErrorKind::Corrupt {
                            tracing::error!(dataset, error = %e, "{what}");
                        } else {
                            tracing::warn!(dataset, error = %e, "{what}");
                        }
                    }
                    // Still due: it goes on after the other work.
                    Ok(Drained::Paused) => {}
                    Ok(Drained::Complete(idle)) => {
                        idle_at = idle;
                        t.finish(dataset, Ok(()));
                    }
                    Err(e) => t.finish(dataset, Err(e)),
                }
            }
        }
        if let Some(t) = &mut gc
            && gc_wanted(t, last_gc)
        {
            let result = attempt(|| collect(dataset, vfs, schedule.gc_grace));
            last_gc = Instant::now();
            t.finish(dataset, result);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_copy_that_fails_is_tried_after_longer_and_longer_pauses() {
        let secs: Vec<u64> = (0..14).map(|n| KeyCopyTask::pause(n).as_secs()).collect();
        assert_eq!(secs[..5], [86_400, 60, 120, 240, 480]);
        assert_eq!(secs[12..], [86_400, 86_400]);
        assert_eq!(KeyCopyTask::pause(u32::MAX), KEY_COPY_LOOK);
    }

    #[test]
    fn a_panic_is_a_failed_attempt() {
        #[expect(clippy::panic, reason = "a defect")]
        let e = attempt::<()>(|| panic!("defect")).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(attempt(|| Ok(1)).unwrap(), 1);
    }

    #[test]
    fn low_space_starts_a_collection_early() {
        let mut t = Task::new("test", Duration::from_secs(3600), Instant::now());
        let early = |t: &Task, since, avail| collect_early(t, since, 100, || avail);
        assert!(early(&t, LOW_SPACE_GC, Some(99)));
        assert!(!early(&t, LOW_SPACE_GC, Some(100)));
        assert!(!early(&t, LOW_SPACE_GC, None));
        assert!(!early(&t, LOW_SPACE_GC / 2, Some(0)));
        t.finish("d", Err(Error::new(ErrorKind::NoSpace, "full")));
        assert!(!early(&t, LOW_SPACE_GC, Some(0)));
    }

    #[test]
    fn a_failing_task_backs_off_and_recovers() {
        let mut t = Task::new("test", Duration::from_secs(1), Instant::now());
        let down = || Err(Error::new(ErrorKind::Unavailable, "down"));
        let mut last = Duration::ZERO;
        for _ in 0..12 {
            t.finish("d", down());
            let pause = t.due.saturating_duration_since(Instant::now());
            assert!(
                pause + Duration::from_secs(1) >= last,
                "{pause:?} < {last:?}"
            );
            last = pause;
        }
        assert!(last <= MAX_RETRY && last > MAX_RETRY / 2);
        t.finish("d", Ok(()));
        assert!(t.due <= Instant::now() + Duration::from_secs(1));
        assert_eq!(t.failures, 0);
    }
}
