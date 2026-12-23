// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Snapshots by schedule (`plan/phase-3/WP-3-SNAPSHOTS.md`): what the maintenance thread of a dataset
//! does once a minute, what it logs and what it leaves for the metrics. The rules about what is taken and
//! what is removed are in [`nerofs_vfs::vfs`], not here.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use nerofs_core::config::{MAX_SCHEDULED_SNAPSHOTS, SnapshotsConfig};
use nerofs_core::{Error, Result};
use nerofs_vfs::vfs::{
    Expired, Expiry, MAX_LIVE_SNAPSHOTS, ScheduleReport, SnapshotOrigin, SnapshotSchedule,
    SnapshotState, Taken,
};

use crate::alerts::unix_time;
use crate::datasets::ObjectVfs;

const _: () = assert!(MAX_SCHEDULED_SNAPSHOTS == nerofs_vfs::vfs::MAX_SCHEDULED_SNAPSHOTS);

/// Every origin with its label, in the order of [`SnapshotSample::counts`].
pub(crate) const ORIGINS: [(SnapshotOrigin, &str); 5] = [
    (SnapshotOrigin::Manual, "manual"),
    (SnapshotOrigin::Schedule, "schedule"),
    (SnapshotOrigin::Alarm, "alarm"),
    (SnapshotOrigin::Backup, "backup"),
    (SnapshotOrigin::BeforeRestore, "before_restore"),
];

/// What the last run of the schedule left behind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotSample {
    /// The last run in which nothing was wrong, in seconds since 1970; `None` before the first. That nothing
    /// was due or nothing had changed is a success; that one was due and not taken is none.
    pub last_success: Option<i64>,
    /// The usable snapshots, by who took them: a person, the schedule, an alarm, a backup, a restore.
    pub counts: [u64; 5],
}

/// The place where the thread leaves its sample. Whoever reads it waits for no disk.
#[derive(Debug, Clone, Default)]
pub(crate) struct Shown(Arc<Mutex<SnapshotSample>>);

impl Shown {
    pub(crate) fn get(&self) -> SnapshotSample {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, sample: SnapshotSample) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = sample;
    }
}

/// The schedule of one dataset.
#[derive(Debug)]
pub(crate) struct Snapshots {
    schedule: SnapshotSchedule,
    expiry: Expiry,
    shown: Shown,
    /// The first run says what is there.
    announced: bool,
    /// The obstacle in the log, until it is gone.
    obstacle: Option<&'static str>,
}

/// What a report means.
#[derive(Debug)]
enum Verdict {
    Good,
    /// Something is in the way that the next run may find gone.
    Obstacle(&'static str),
    Failed(Error),
}

fn judge(taken: Taken, expired: Expired) -> Verdict {
    match (taken, expired) {
        (Taken::Failed(e), _) | (_, Expired::Failed(e)) => Verdict::Failed(e),
        (Taken::ListFull, Expired::Paused) => Verdict::Obstacle(
            "the dataset has as many snapshots as it can have, and removing old ones is paused",
        ),
        (Taken::ListFull, _) => Verdict::Obstacle(
            "the dataset has as many snapshots as it can have, and the schedule needs all of its own",
        ),
        (Taken::TooSoon, _) => Verdict::Obstacle(
            "one is due, but two were taken in the last hour already; is the clock of this machine right?",
        ),
        (Taken::Erasing, _) => Verdict::Obstacle(
            "one is due, but a directory is being erased; it goes on when its keys are deleted",
        ),
        (_, Expired::WrongClock) => Verdict::Obstacle(
            "none is removed, because one is dated in the future; is the clock of this machine right?",
        ),
        (Taken::New(_) | Taken::NotDue | Taken::Unchanged, Expired::Done | Expired::Paused) => {
            Verdict::Good
        }
    }
}

impl Snapshots {
    /// Removal is paused while the collection of unused data is off: that is how a restored backup is
    /// opened for the first time.
    pub(crate) fn new(config: &SnapshotsConfig, collects: bool) -> Self {
        Self {
            schedule: SnapshotSchedule {
                hourly: config.hourly,
                daily: config.daily,
                weekly: config.weekly,
                monthly: config.monthly,
            },
            expiry: if config.expire && collects {
                Expiry::Allowed
            } else {
                Expiry::Paused
            },
            shown: Shown::default(),
            announced: false,
            obstacle: None,
        }
    }

    pub(crate) fn shown(&self) -> Shown {
        self.shown.clone()
    }

    /// One run. An error is one that whoever repeats the runs reports.
    pub(crate) fn run(&mut self, dataset: &str, vfs: &ObjectVfs) -> Result<()> {
        if !self.announced {
            self.announce(dataset, vfs)?;
            self.announced = true;
        }
        let ScheduleReport {
            taken,
            removed,
            expired,
        } = vfs.run_snapshot_schedule(&self.schedule, self.expiry)?;
        if let Taken::New(s) = &taken {
            tracing::info!(dataset, id = s.snapshot_id, name = %s.name, "snapshot taken");
        }
        if !removed.is_empty() {
            tracing::info!(dataset, ids = ?removed, "old snapshots of the schedule removed");
        }
        let verdict = judge(taken, expired);
        let mut sample = SnapshotSample {
            counts: count(vfs)?,
            ..self.shown.get()
        };
        if matches!(verdict, Verdict::Good) {
            sample.last_success = Some(unix_time(SystemTime::now()));
        }
        self.shown.set(sample);
        match verdict {
            Verdict::Good => {
                if self.obstacle.take().is_some() {
                    tracing::info!(dataset, "the snapshot schedule works again");
                }
                Ok(())
            }
            Verdict::Obstacle(why) => {
                if self.obstacle.replace(why) != Some(why) {
                    tracing::warn!(
                        dataset,
                        reason = why,
                        "the snapshot schedule cannot do its work"
                    );
                }
                Ok(())
            }
            Verdict::Failed(e) => Err(e),
        }
    }

    /// Says at the start how many the present numbers do not need. None goes in the first hour, so there
    /// is time to correct a wrong number.
    fn announce(&self, dataset: &str, vfs: &ObjectVfs) -> Result<()> {
        let counts = count(vfs)?;
        let all: u64 = counts.iter().sum();
        let mine: u64 = ORIGINS
            .iter()
            .zip(counts)
            .filter(|((origin, _), _)| *origin == SnapshotOrigin::Schedule)
            .map(|(_, n)| n)
            .sum();
        let not_needed = vfs.expired_snapshots(&self.schedule)?.len();
        let s = &self.schedule;
        tracing::info!(
            dataset,
            hourly = s.hourly,
            daily = s.daily,
            weekly = s.weekly,
            monthly = s.monthly,
            by_the_schedule = mine,
            by_others = all - mine,
            not_needed,
            "snapshots are taken by schedule"
        );
        if self.expiry == Expiry::Paused {
            tracing::warn!(
                dataset,
                "no snapshot is removed: expire = false or gc_interval_secs = 0"
            );
        } else if not_needed > 0 {
            tracing::warn!(
                dataset,
                not_needed,
                "the schedule does not need this many of its snapshots; they go from in an hour on, two an \
                 hour. To keep them, set higher numbers or expire = false and restart"
            );
        }
        let keep: u64 = [s.hourly, s.daily, s.weekly, s.monthly]
            .into_iter()
            .map(u64::from)
            .sum();
        // It needs one place more than it keeps: the new one comes before the old one goes.
        if all - mine + keep + 1 > MAX_LIVE_SNAPSHOTS as u64 {
            tracing::warn!(
                dataset,
                most = MAX_LIVE_SNAPSHOTS,
                "the schedule and the snapshots of others need more places than a dataset has; in the end none \
                 can be taken"
            );
        }
        Ok(())
    }
}

fn count(vfs: &ObjectVfs) -> Result<[u64; 5]> {
    let mut all = vfs.list_snapshots()?;
    all.retain(|s| s.state == SnapshotState::Live);
    Ok(ORIGINS.map(|(origin, _)| all.iter().filter(|s| s.origin == origin).count() as u64))
}

#[cfg(test)]
mod tests {
    use nerofs_core::ErrorKind;

    use super::*;

    #[test]
    fn only_what_was_done_or_not_needed_is_a_success() {
        let failed = || Error::new(ErrorKind::NoSpace, "full");
        let good = |t, e| matches!(judge(t, e), Verdict::Good);
        assert!(good(Taken::NotDue, Expired::Done));
        assert!(good(Taken::Unchanged, Expired::Paused));
        for (taken, expired) in [
            (Taken::TooSoon, Expired::Done),
            (Taken::ListFull, Expired::Done),
            (Taken::Erasing, Expired::Paused),
            (Taken::NotDue, Expired::WrongClock),
        ] {
            assert!(matches!(judge(taken, expired), Verdict::Obstacle(_)));
        }
        for (taken, expired) in [
            (Taken::Failed(failed()), Expired::Done),
            (Taken::NotDue, Expired::Failed(failed())),
            (Taken::Failed(failed()), Expired::WrongClock),
        ] {
            assert!(matches!(judge(taken, expired), Verdict::Failed(_)));
        }
        let why = |e| match judge(Taken::ListFull, e) {
            Verdict::Obstacle(why) => why,
            _ => "",
        };
        assert!(why(Expired::Paused).contains("paused"));
        assert!(!why(Expired::Done).contains("paused"));
    }

    #[test]
    fn a_restored_backup_loses_none() {
        let config = |expire| SnapshotsConfig {
            hourly: 24,
            daily: 30,
            weekly: 0,
            monthly: 0,
            expire,
        };
        let expiry = |expire, collects| Snapshots::new(&config(expire), collects).expiry;
        assert_eq!(expiry(true, true), Expiry::Allowed);
        assert_eq!(expiry(false, true), Expiry::Paused);
        assert_eq!(expiry(true, false), Expiry::Paused);
    }
}
