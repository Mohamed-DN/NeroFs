// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Snapshots by schedule (`plan/phase-3/WP-3-SNAPSHOTS.md`): what the maintenance thread of a dataset
//! does once a minute, what it logs and what it leaves for the metrics. The rules about what is taken and
//! what is removed are in [`nerofs_vfs::vfs`], not here.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nerofs_core::config::{MAX_SCHEDULED_SNAPSHOTS, SnapshotsConfig};
use nerofs_core::time::{Clock, MonoInstant};
use nerofs_core::{Error, Result};
use nerofs_vfs::vfs::{
    Expired, Expiry, MAX_LIVE_SNAPSHOTS, ScheduleReport, SnapshotOrigin, SnapshotSchedule,
    SnapshotState, Taken,
};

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
    /// The last run in which nothing was wrong, in seconds since 1970; `None` if none was since the start. That nothing
    /// was due or nothing had changed is a success; that one was due and not taken is none.
    pub last_success: Option<i64>,
    /// The usable snapshots, by who took them: a person, the schedule, an alarm, a backup, a restore.
    pub counts: [u64; 5],
}

/// The place where the thread leaves its results. Whoever reads them waits for no disk.
#[derive(Debug, Clone)]
pub(crate) struct Shown {
    results: Arc<Mutex<Results>>,
    clock: Arc<dyn Clock>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Results {
    /// By the clock that nobody sets: a wrong date must not look like a success in the future.
    success: Option<MonoInstant>,
    counts: [u64; 5],
}

impl Shown {
    pub(crate) fn get(&self) -> SnapshotSample {
        let Results { success, counts } = *self.lock();
        let last_success = success.map(|then| {
            let ago = self.clock.monotonic().saturating_duration_since(then);
            let ago = i64::try_from(ago.as_secs()).unwrap_or(i64::MAX);
            self.clock.now().secs().saturating_sub(ago)
        });
        SnapshotSample {
            last_success,
            counts,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Results> {
        self.results.lock().unwrap_or_else(PoisonError::into_inner)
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
    /// When the next one is due at the earliest.
    next: Option<MonoInstant>,
}

/// How a run ended that did not fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ran {
    /// All that was to do is done.
    Good,
    /// Something is in the way. It is in the log.
    Obstacle,
}

/// If one is due and cannot be taken, it is not worth interrupting anything for it again
/// before this time.
const NOT_NOW: Duration = Duration::from_secs(3600);

/// What a report means.
#[derive(Debug)]
enum Verdict {
    Good,
    /// Something is in the way that the next run may find gone.
    Obstacle(&'static str),
    Failed(Error),
}

/// `spare`: the schedule has snapshots that it does not need.
fn judge(taken: Taken, expired: Expired, spare: bool) -> Verdict {
    match (taken, expired) {
        (Taken::Failed(e), _) | (_, Expired::Failed(e)) => Verdict::Failed(e),
        (Taken::ListFull, Expired::Paused) => Verdict::Obstacle(
            "the dataset has as many snapshots as it can have, and removing old ones is paused",
        ),
        (Taken::ListFull, Expired::WrongClock) => Verdict::Obstacle(
            "the dataset has as many snapshots as it can have, and none is removed because one is dated in the \
             future; is the clock of this machine right?",
        ),
        (Taken::ListFull, _) if spare => Verdict::Obstacle(
            "the dataset has as many snapshots as it can have; old ones go from an hour after the start on, two an \
             hour",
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
    pub(crate) fn new(config: &SnapshotsConfig, collects: bool, clock: Arc<dyn Clock>) -> Self {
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
            shown: Shown {
                results: Arc::default(),
                clock,
            },
            announced: false,
            obstacle: None,
            next: None,
        }
    }

    pub(crate) fn shown(&self) -> Shown {
        self.shown.clone()
    }

    /// Whether a snapshot has been due for `patience`, so that an upload should make way.
    pub(crate) fn overdue(&self, patience: Duration) -> bool {
        self.next
            .and_then(|next| next.checked_add(patience))
            .is_some_and(|then| self.shown.clock.monotonic() >= then)
    }

    /// One run. An error is one that whoever repeats the runs reports.
    pub(crate) fn run(&mut self, dataset: &str, vfs: &ObjectVfs) -> Result<Ran> {
        // Set before the work, so that they are right after an error or a panic too: nothing is interrupted
        // again soon, and an obstacle that is still there is logged again.
        self.next = self.shown.clock.monotonic().checked_add(NOT_NOW);
        let before = self.obstacle.take();
        self.run_once(dataset, vfs, before)
    }

    /// How long until the next one is due, seen after this run.
    fn wait(&self, unchanged: bool, vfs: &ObjectVfs) -> Result<Duration> {
        if unchanged {
            // It is due as soon as somebody changes something.
            return Ok(Duration::ZERO);
        }
        let now = self.shown.clock.now().secs();
        let next = vfs.next_scheduled_snapshot(&self.schedule)?;
        let secs = next.map_or(0, |next| next.secs().saturating_sub(now));
        Ok(match u64::try_from(secs) {
            Ok(secs) if secs > 0 => Duration::from_secs(secs),
            _ => NOT_NOW,
        })
    }

    fn run_once(
        &mut self,
        dataset: &str,
        vfs: &ObjectVfs,
        before: Option<&'static str>,
    ) -> Result<Ran> {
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
        self.shown.lock().counts = count(vfs)?;
        let spare =
            matches!(taken, Taken::ListFull) && !vfs.expired_snapshots(&self.schedule)?.is_empty();
        let wait = self.wait(matches!(taken, Taken::Unchanged), vfs)?;
        self.next = self.shown.clock.monotonic().checked_add(wait);
        let wrong_date = matches!(expired, Expired::WrongClock);
        match judge(taken, expired, spare) {
            Verdict::Good => {
                self.shown.lock().success = Some(self.shown.clock.monotonic());
                if before.is_some() {
                    tracing::info!(
                        dataset,
                        "nothing is in the way of the snapshot schedule any more"
                    );
                }
                Ok(Ran::Good)
            }
            Verdict::Obstacle(why) => {
                if before != Some(why) {
                    let newest = if wrong_date { latest_date(vfs)? } else { None };
                    tracing::warn!(
                        dataset,
                        reason = why,
                        dated_in_the_future = newest,
                        "the snapshot schedule cannot do its work"
                    );
                }
                self.obstacle = Some(why);
                Ok(Ran::Obstacle)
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
                 hour, unless something is in the way. To keep them, set higher numbers or expire = false and restart"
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

/// The name of the snapshot of the schedule with the latest date, which its name has.
fn latest_date(vfs: &ObjectVfs) -> Result<Option<String>> {
    let latest = vfs
        .list_snapshots()?
        .into_iter()
        .filter(|s| s.state == SnapshotState::Live && s.origin == SnapshotOrigin::Schedule)
        .max_by_key(|s| s.created);
    Ok(latest.map(|s| s.name))
}

fn count(vfs: &ObjectVfs) -> Result<[u64; 5]> {
    let mut all = vfs.list_snapshots()?;
    all.retain(|s| s.state == SnapshotState::Live);
    Ok(ORIGINS.map(|(origin, _)| all.iter().filter(|s| s.origin == origin).count() as u64))
}

#[cfg(test)]
mod tests {
    use nerofs_core::ErrorKind;
    use nerofs_core::id::{DatasetId, InodeId};
    use nerofs_core::principal::Principal;
    use nerofs_core::time::{ManualClock, Timestamp};

    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    fn config(expire: bool) -> SnapshotsConfig {
        SnapshotsConfig {
            hourly: 2,
            daily: 0,
            weekly: 0,
            monthly: 0,
            expire,
        }
    }

    #[test]
    fn only_what_was_done_or_not_needed_is_a_success() {
        let failed = || Error::new(ErrorKind::NoSpace, "full");
        let good = |t, e| matches!(judge(t, e, false), Verdict::Good);
        assert!(good(Taken::NotDue, Expired::Done));
        assert!(good(Taken::Unchanged, Expired::Paused));
        for (taken, expired) in [
            (Taken::TooSoon, Expired::Done),
            (Taken::ListFull, Expired::Done),
            (Taken::Erasing, Expired::Paused),
            (Taken::NotDue, Expired::WrongClock),
        ] {
            assert!(matches!(judge(taken, expired, false), Verdict::Obstacle(_)));
        }
        for (taken, expired) in [
            (Taken::Failed(failed()), Expired::Done),
            (Taken::NotDue, Expired::Failed(failed())),
            (Taken::Failed(failed()), Expired::WrongClock),
        ] {
            assert!(matches!(judge(taken, expired, false), Verdict::Failed(_)));
        }
        let why = |e, spare| match judge(Taken::ListFull, e, spare) {
            Verdict::Obstacle(why) => why,
            _ => "",
        };
        assert!(why(Expired::Paused, true).contains("paused"));
        assert!(why(Expired::WrongClock, true).contains("future"));
        assert!(why(Expired::Done, true).contains("two an hour"));
        assert!(why(Expired::Done, false).contains("needs all"));
    }

    #[test]
    fn a_restored_backup_loses_none() {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(0));
        let expiry =
            |expire, collects| Snapshots::new(&config(expire), collects, clock.clone()).expiry;
        assert_eq!(expiry(true, true), Expiry::Allowed);
        assert_eq!(expiry(false, true), Expiry::Paused);
        assert_eq!(expiry(true, false), Expiry::Paused);
    }

    /// A dataset on real files, with a clock that the test drives.
    fn dataset(dir: &std::path::Path, clock: &Arc<ManualClock>) -> ObjectVfs {
        use nerofs_storage::object::cdc::ChunkPolicy;
        use nerofs_storage::object::tier::{DEFAULT_TARGET_PACK_BYTES, FsPackBackend, LocalTier};
        use nerofs_vfs::data_object::{DEFAULT_OBJECT_MAX_FILE_SIZE, ObjectData};

        let id = DatasetId::from_bytes([7; 16]);
        let path = |name: &str| {
            let path = dir.join(name);
            crate::datasets::private_dir(&path).unwrap();
            path
        };
        let tier = LocalTier::open(
            FsPackBackend::open(path("d")).unwrap(),
            id,
            1 << 30,
            DEFAULT_TARGET_PACK_BYTES,
        );
        let policy = ChunkPolicy::SmallFileFastCdc;
        ObjectVfs::open(
            Arc::new(nerofs_metadata::redb_engine::open(&path("m")).unwrap()),
            nerofs_journal::dir::FsDir::create(path("j")).unwrap(),
            Arc::new(ObjectData::new(
                tier.unwrap(),
                id,
                None,
                policy,
                DEFAULT_OBJECT_MAX_FILE_SIZE,
            )),
            id,
            Arc::clone(clock) as Arc<dyn Clock>,
            nerofs_vfs::vfs::VfsOptions::default(),
        )
        .unwrap()
    }

    #[test]
    fn old_ones_go_and_a_wrong_date_is_no_success() {
        const START: i64 = 1_800_000_000;
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(START * 1_000_000_000));
        let vfs = dataset(dir.path(), &clock);
        let mut snapshots =
            Snapshots::new(&config(true), true, Arc::clone(&clock) as Arc<dyn Clock>);
        let shown = snapshots.shown();
        assert_eq!(shown.get(), SnapshotSample::default());
        let change = |n: u32| {
            let name = format!("f{n}");
            let root = Principal::root();
            vfs.mkdir(&root, InodeId::ROOT, name.as_bytes(), 0o755)
                .unwrap();
        };
        vfs.create_snapshot("mine").unwrap();
        for hour in 0..6 {
            change(hour);
            assert_eq!(snapshots.run("d", &vfs).unwrap(), Ran::Good);
            // The next hour has not begun, so nothing has to make way.
            assert!(!snapshots.overdue(Duration::ZERO));
            clock.advance(HOUR);
            assert!(snapshots.overdue(Duration::ZERO));
        }
        let sample = shown.get();
        assert_eq!(sample.counts, [1, 2, 0, 0, 0]);
        assert_eq!(sample.last_success, Some(START + 5 * 3600));

        // Nothing changed. As soon as something does, one is due.
        assert_eq!(snapshots.run("d", &vfs).unwrap(), Ran::Good);
        clock.advance(HOUR);
        assert_eq!(snapshots.run("d", &vfs).unwrap(), Ran::Good);
        assert!(snapshots.overdue(Duration::ZERO));
        assert_eq!(shown.get().counts, [1, 2, 0, 0, 0]);

        // Years ahead for one run, which takes one, and right again.
        let now = clock.now().secs();
        clock.set_wall((now + 300_000_000) * 1_000_000_000);
        change(6);
        assert_eq!(snapshots.run("d", &vfs).unwrap(), Ran::Good);
        clock.set_wall(now * 1_000_000_000);
        for _ in 0..3 {
            clock.advance(HOUR);
            assert_eq!(snapshots.run("d", &vfs).unwrap(), Ran::Obstacle);
        }
        assert!(snapshots.obstacle.unwrap().contains("future"));
        assert_eq!(shown.get().last_success, Some(now), "not in the future");
        let wrong = latest_date(&vfs).unwrap().unwrap();
        let all = vfs.list_snapshots().unwrap();
        let wrong = all.iter().find(|s| s.name == wrong).unwrap();
        assert!(wrong.created > Timestamp::new(now + 200_000_000, 0).unwrap());

        // Without that one it goes on by itself.
        vfs.delete_snapshot(wrong.snapshot_id).unwrap();
        clock.advance(HOUR);
        assert_eq!(snapshots.run("d", &vfs).unwrap(), Ran::Good);
        assert_eq!(snapshots.obstacle, None);
        assert_eq!(shown.get().counts[0], 1);
        vfs.close().unwrap();
    }
}
