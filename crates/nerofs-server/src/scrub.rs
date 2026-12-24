// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The check of the stored data in the background (`plan/phase-3/WP-3-SCRUB.md`): one thread for each
//! dataset, so that a disk that hangs holds up no other. It only reports; the exception is damage in
//! the journal, which the check itself retires without a loss.
//!
//! The thread holds the dataset only while a step runs. A step reads at most 4 MiB, and one S3 object may be
//! larger.

use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use nerofs_core::config::ScrubConfig;
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_vfs::Vfs;
use nerofs_vfs::data::DataStore;
use nerofs_vfs::vfs::scrub::{
    ScrubBudget, ScrubHealth, ScrubMetrics, ScrubOutcome, ScrubProgress, ScrubRates, ScrubSchedule,
    ScrubStatus, ScrubTarget,
};

/// The first check waits this long after the start, and up to [`SPREAD`] more.
const QUIET_START: Duration = Duration::from_secs(600);
/// Several servers that start together do not read together.
const SPREAD: Duration = Duration::from_secs(3600);
/// Pause when there is nothing to do, and the longest one in any case: the numbers for the alerts must not
/// get old.
const IDLE: Duration = Duration::from_secs(60);
/// Pause after a failed step. The library leaves the target alone for longer.
const AFTER_ERROR: Duration = Duration::from_secs(1);
/// How long a stopped check stays stopped if nobody starts it.
const PAUSE: Duration = Duration::from_secs(24 * 3600);
/// Shortest time between two updates of the numbers.
const PUBLISH_EVERY: Duration = Duration::from_secs(1);
/// How long a stop waits for the step that runs.
const STOP_PATIENCE: Duration = Duration::from_secs(30);

/// What the alerts and the metrics know about the check of a dataset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubSample {
    /// For the alerts.
    pub health: ScrubHealth,
    /// Counters.
    pub metrics: ScrubMetrics,
}

/// What the check does now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrubActivity {
    /// Something is being checked.
    Running,
    /// Nothing is due, or the server has just started.
    Idle,
    /// Stopped by the owner, for this much longer.
    Paused(Duration),
    /// Switched off, and nobody asked for a check.
    Off,
    /// The dataset is read-only, so nothing is checked until the server starts again.
    Ended,
}

/// The state of the check for the admin channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubView {
    /// What it does now.
    pub activity: ScrubActivity,
    /// The settings.
    pub config: ScrubConfig,
    /// Each target.
    pub targets: Vec<ScrubStatus>,
    /// What was found.
    pub health: ScrubHealth,
    /// Whether changed file data can be recognized.
    pub contents: bool,
    /// Bytes in the S3 store; `None` without one.
    pub remote_bytes: Option<u64>,
}

/// The name of a check in the interface and the metrics.
pub(crate) const fn check_name(target: ScrubTarget) -> &'static str {
    match target {
        ScrubTarget::LocalPacks => "data",
        ScrubTarget::RemoteShallow => "s3",
        ScrubTarget::RemoteDeep => "s3_full",
        ScrubTarget::Manifests => "file_lists",
        ScrubTarget::Journal => "journal",
        ScrubTarget::Metadata => "metadata",
        ScrubTarget::NameIndex => "name_index",
    }
}

#[derive(Debug, Default)]
struct Control {
    stop: bool,
    ended: bool,
    /// The thread is gone.
    finished: bool,
    paused_until: Option<Instant>,
    /// Asked for by the owner, and not done yet.
    asked: bool,
    /// Counts the requests, so that one during a step is not taken for done.
    requests: u64,
    /// Before this moment only what is asked for is checked.
    quiet_until: Option<Instant>,
    /// Do not wait any longer.
    hurry: bool,
}

/// What the thread, the admin channel and the health source share.
#[derive(Debug)]
pub(crate) struct Scrub {
    config: ScrubConfig,
    schedule: ScrubSchedule,
    control: Mutex<Control>,
    changed: Condvar,
    sample: Mutex<Option<ScrubSample>>,
}

fn days(n: u32) -> Option<Duration> {
    (n > 0).then(|| Duration::from_secs(u64::from(n) * 24 * 3600))
}

impl Scrub {
    pub(crate) fn new(config: &ScrubConfig) -> Self {
        let schedule = if config.enabled {
            ScrubSchedule {
                local: days(config.interval_days),
                remote_shallow: days(config.remote_interval()),
                remote_deep: days(config.remote_full_interval()),
            }
        } else {
            ScrubSchedule::NEVER
        };
        Self {
            config: config.clone(),
            schedule,
            control: Mutex::default(),
            changed: Condvar::new(),
            sample: Mutex::default(),
        }
    }

    fn control(&self) -> MutexGuard<'_, Control> {
        self.control.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What was last published. Never waits for a disk.
    pub(crate) fn sample(&self) -> Option<ScrubSample> {
        let sample = self.sample.lock().unwrap_or_else(PoisonError::into_inner);
        sample.clone()
    }

    fn publish<E, D, S>(&self, vfs: &Vfs<E, D, S>) -> Result<()>
    where
        E: MetadataEngine + 'static,
        D: JournalDir + 'static,
        S: DataStore + 'static,
    {
        let new = ScrubSample {
            health: vfs.scrub_health(&self.schedule)?,
            metrics: vfs.scrub_metrics()?,
        };
        *self.sample.lock().unwrap_or_else(PoisonError::into_inner) = Some(new);
        Ok(())
    }

    pub(crate) fn view<E, D, S>(&self, vfs: &Vfs<E, D, S>, contents: bool) -> Result<ScrubView>
    where
        E: MetadataEngine + 'static,
        D: JournalDir + 'static,
        S: DataStore + 'static,
    {
        let targets = vfs.scrub_status(&self.schedule)?;
        let activity = {
            let c = self.control();
            let paused = c
                .paused_until
                .map(|at| at.saturating_duration_since(Instant::now()));
            match paused.filter(|p| !p.is_zero()) {
                _ if c.ended || c.finished => ScrubActivity::Ended,
                Some(left) => ScrubActivity::Paused(left),
                None if !self.config.enabled && !c.asked => ScrubActivity::Off,
                None if c.asked => ScrubActivity::Running,
                None if c.quiet_until.is_some_and(|at| Instant::now() < at) => ScrubActivity::Idle,
                None if targets.iter().any(|t| t.in_progress && t.due) => ScrubActivity::Running,
                None => ScrubActivity::Idle,
            }
        };
        Ok(ScrubView {
            activity,
            config: self.config.clone(),
            targets,
            health: vfs.scrub_health(&self.schedule)?,
            contents,
            remote_bytes: vfs.remote_stored_bytes()?,
        })
    }

    /// Begins a check now, or goes on with the one that was stopped.
    pub(crate) fn begin<E, D, S>(&self, vfs: &Vfs<E, D, S>, remote_full: bool) -> Result<()>
    where
        E: MetadataEngine + 'static,
        D: JournalDir + 'static,
        S: DataStore + 'static,
    {
        if self.control().ended || !vfs.failures().is_empty() {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                "the dataset is read-only, so it is not checked",
            ));
        }
        vfs.request_scrub(remote_full)?;
        let mut c = self.control();
        c.paused_until = None;
        c.asked = true;
        c.requests = c.requests.wrapping_add(1);
        c.hurry = true;
        drop(c);
        self.changed.notify_all();
        Ok(())
    }

    /// Stops the check for [`PAUSE`]. The step that runs ends first. A full read of the S3 store that was
    /// asked for does not go on by itself, because it can cost money.
    pub(crate) fn pause<E, D, S>(&self, vfs: &Vfs<E, D, S>) -> Result<()>
    where
        E: MetadataEngine + 'static,
        D: JournalDir + 'static,
        S: DataStore + 'static,
    {
        vfs.cancel_remote_deep()?;
        self.pause_thread();
        Ok(())
    }

    fn pause_thread(&self) {
        let mut c = self.control();
        c.asked = false;
        // Switched off, it stays stopped for good.
        if self.config.enabled {
            c.paused_until = Instant::now().checked_add(PAUSE);
        }
    }

    /// Waits up to `wait`, or until somebody wants something. `false` ends the thread.
    fn sleep(&self, wait: Duration) -> bool {
        let c = self.control();
        let (mut c, _) = self
            .changed
            .wait_timeout_while(c, wait, |c| !c.stop && !c.hurry)
            .unwrap_or_else(PoisonError::into_inner);
        c.hurry = false;
        !c.stop
    }

    /// Whether a step may run now.
    fn may_run(&self) -> bool {
        let mut c = self.control();
        if c.paused_until.is_some_and(|at| at <= Instant::now()) {
            c.paused_until = None;
        }
        c.paused_until.is_none() && (self.config.enabled || c.asked)
    }

    pub(crate) fn request_stop(&self) {
        self.control().stop = true;
        self.changed.notify_all();
    }

    /// Stops the thread and waits for the step that runs. If its disk hangs the wait has an end, and the
    /// dataset is then still in use.
    pub(crate) fn stop(&self) {
        self.request_stop();
        let c = self.control();
        let (c, _) = self
            .changed
            .wait_timeout_while(c, STOP_PATIENCE, |c| !c.finished)
            .unwrap_or_else(PoisonError::into_inner);
        if !c.finished {
            tracing::error!("the check of the stored data does not end; its disk may not answer");
        }
    }
}

/// Says that the thread is gone, however it ends.
struct Finished(Arc<Scrub>);

impl Drop for Finished {
    fn drop(&mut self) {
        self.0.control().finished = true;
        self.0.changed.notify_all();
    }
}

/// The running thread. [`Scrub::stop`] must be called before the dataset is closed.
#[derive(Debug)]
pub(crate) struct ScrubThread(pub(crate) Arc<Scrub>);

impl Drop for ScrubThread {
    fn drop(&mut self) {
        self.0.request_stop();
    }
}

/// Starts the thread of one dataset. While a step runs, `locks` keeps other processes out of its
/// directories, also when the rest of the server has given the dataset up.
pub(crate) fn start<E, D, S, L>(
    dataset: &str,
    vfs: &Arc<Vfs<E, D, S>>,
    locks: &Arc<L>,
    config: &ScrubConfig,
    rng: &mut dyn Rng,
) -> Result<ScrubThread>
where
    L: Send + Sync + 'static,
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let scrub = Arc::new(Scrub::new(config));
    let rate = u64::from(config.max_mib_per_second) << 20;
    vfs.set_scrub_rates(ScrubRates {
        local_bytes_per_sec: rate,
        remote_bytes_per_sec: rate.min(ScrubRates::default().remote_bytes_per_sec),
    })?;
    // Repair is left to the owner until its open points are settled (WP-3-SCRUB, step 4).
    vfs.watch_scrub(config.enabled, false)?;
    if config.enabled && config.remote_full_interval() == 0 && vfs.remote_stored_bytes()?.is_some()
    {
        tracing::info!(
            dataset,
            "the objects in the S3 store are never read completely by itself, because that can cost money \
             (remote_full_interval_days)"
        );
    }
    scrub.publish(vfs)?;
    let spread = Duration::from_secs(rng.next_u64()? % SPREAD.as_secs());
    let name = dataset.to_owned();
    let open = (Arc::downgrade(locks), Arc::downgrade(vfs));
    let finished = Finished(Arc::clone(&scrub));
    std::thread::Builder::new()
        .name("nerofs-scrub".to_owned())
        .spawn(move || run(&name, &open, &finished.0, QUIET_START + spread))
        .map_err(|e| {
            Error::new(
                ErrorKind::Io,
                "cannot start the thread that checks the data",
            )
            .with_source(e)
        })?;
    Ok(ScrubThread(scrub))
}

fn run<E, D, S, L>(
    dataset: &str,
    (locks, vfs): &(Weak<L>, Weak<Vfs<E, D, S>>),
    scrub: &Scrub,
    first: Duration,
) where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let begin = Instant::now() + first;
    scrub.control().quiet_until = Some(begin);
    let mut published = Instant::now();
    let mut wait = first.min(IDLE);
    loop {
        if !scrub.sleep(wait) {
            return;
        }
        let (Some(_lock), Some(vfs)) = (locks.upgrade(), vfs.upgrade()) else {
            return;
        };
        if !vfs.failures().is_empty() {
            // Read-only until it is opened again; the VFS has logged why.
            scrub.control().ended = true;
            if let Err(e) = scrub.publish(&vfs) {
                tracing::warn!(dataset, error = %e, "the state of the check is not known");
            }
            tracing::error!(
                dataset,
                "the dataset has failed; its data is no longer checked"
            );
            return;
        }
        let asked = scrub.control().asked;
        let may_run = scrub.may_run() && (asked || begin <= Instant::now());
        wait = if may_run {
            step(dataset, &vfs, scrub)
        } else {
            IDLE
        };
        if wait >= PUBLISH_EVERY || published.elapsed() >= PUBLISH_EVERY {
            published = Instant::now();
            if let Err(e) = scrub.publish(&vfs) {
                tracing::warn!(dataset, error = %e, "the state of the check is not known");
            }
        }
    }
}

/// Runs one step and returns the pause after it. A panic is a failed step: the thread goes on.
fn step<E, D, S>(dataset: &str, vfs: &Vfs<E, D, S>, scrub: &Scrub) -> Duration
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let _span = tracing::error_span!("scrub", dataset).entered();
    let requests = scrub.control().requests;
    let work = || vfs.scrub_due_step(&scrub.schedule, ScrubBudget::default());
    let done = std::panic::catch_unwind(AssertUnwindSafe(work));
    match done {
        Ok(Ok(None)) => {
            let mut c = scrub.control();
            if c.requests == requests {
                c.asked = false;
                IDLE
            } else {
                Duration::ZERO
            }
        }
        Ok(Ok(Some(done))) => {
            report(dataset, &done);
            let wait = match done.retry_after {
                Some(wait) => wait,
                None if done.paused => IDLE,
                None => Duration::ZERO,
            };
            wait.min(IDLE)
        }
        Ok(Err(e)) => {
            tracing::warn!(dataset, error = %e, "a part of the data could not be checked; will retry");
            AFTER_ERROR
        }
        Err(_) => {
            tracing::error!(
                dataset,
                "a defect ended a step of the check (panic, see above)"
            );
            IDLE
        }
    }
}

fn report(dataset: &str, step: &ScrubProgress) {
    let Some(pass) = &step.complete else {
        return;
    };
    let target = pass.target;
    match pass.outcome {
        ScrubOutcome::Damaged if pass.open_findings > 0 => tracing::error!(
            dataset,
            ?target,
            findings = pass.open_findings,
            "a check of the stored data ended and found damage"
        ),
        outcome => tracing::info!(
            dataset,
            ?target,
            ?outcome,
            bytes = pass.bytes_read,
            findings = pass.open_findings,
            "a check of the stored data ended"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> ScrubConfig {
        let text = format!(
            "config_version = 2\n[[dataset]]\nname = \"a\"\njournal_dir = \"/a/j\"\nmetadata_dir = \"/a/m\"\ndata_dir = \"/a/d\"\n[dataset.scrub]\n{text}"
        );
        let config = nerofs_core::config::Config::from_toml_str(&text).unwrap();
        config.datasets[0].scrub.clone()
    }

    #[test]
    fn the_schedule_follows_the_settings() {
        const DAY: Duration = Duration::from_secs(24 * 3600);
        let schedule = Scrub::new(&config("interval_days = 3\n")).schedule;
        assert_eq!(schedule.local, Some(DAY * 3));
        assert_eq!(schedule.remote_shallow, Some(DAY * 7));
        assert_eq!(schedule.remote_deep, None, "reading a store can cost money");
        let off = Scrub::new(&config("enabled = false\n")).schedule;
        assert_eq!(off, ScrubSchedule::NEVER);
    }

    #[test]
    fn a_pause_ends_by_itself_and_off_waits_for_the_owner() {
        let scrub = Scrub::new(&config(""));
        assert!(scrub.may_run());
        scrub.pause_thread();
        assert!(!scrub.may_run());
        scrub.control().paused_until = Some(Instant::now());
        assert!(scrub.may_run());

        let off = Scrub::new(&config("enabled = false\n"));
        assert!(!off.may_run());
        off.control().asked = true;
        assert!(off.may_run());
        off.pause_thread();
        assert!(!off.may_run());
        assert_eq!(off.control().paused_until, None);
    }

    #[test]
    fn a_stop_wakes_the_thread_and_waits_for_its_end() {
        let scrub = Arc::new(Scrub::new(&config("")));
        let theirs = Finished(Arc::clone(&scrub));
        let thread = std::thread::spawn(move || theirs.0.sleep(Duration::from_secs(600)));
        scrub.stop();
        assert!(!thread.join().unwrap());
    }
}
