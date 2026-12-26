// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Snapshots by schedule (`plan/phase-3/WP-3-SNAPSHOTS.md`): what the maintenance thread of a dataset
//! does once a minute, what it logs and what it leaves for the metrics. The rules about what is taken and
//! what is removed are in [`nerofs_vfs::vfs`], not here.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nerofs_core::config::{MAX_SCHEDULED_SNAPSHOTS, SnapshotsConfig};
use nerofs_core::time::{Clock, MonoInstant, Timestamp};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_vfs::vfs::{
    CLOCK_SLACK, Expired, Expiry, MAX_LIVE_SNAPSHOTS, ScheduleReport, SnapshotOrigin,
    SnapshotRecord, SnapshotSchedule, SnapshotState, Taken,
};

use crate::datasets::ObjectVfs;
use crate::maintenance::attempt;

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
    /// How long ago that success was, or the start if there was none, by a clock that nobody sets.
    pub quiet: Duration,
    /// What the last run could not do; `None` if it was good, or none has ended yet.
    pub trouble: Option<SnapshotTrouble>,
    /// For how long every run has had one, by that clock.
    pub failing: Duration,
    /// How long ago the last run ended, or the server started.
    pub silent: Duration,
    /// With a wrong date, the snapshot that has the latest one.
    pub dated: Option<Arc<str>>,
    /// Whether old ones are removed at all.
    pub expires: bool,
}

/// The place where the thread leaves its results. Whoever reads them waits for no disk.
#[derive(Debug, Clone)]
pub(crate) struct Shown {
    results: Arc<Mutex<Results>>,
    clock: Arc<dyn Clock>,
    start: MonoInstant,
    expires: bool,
    pub(crate) schedule: SnapshotSchedule,
}

#[derive(Debug, Clone, Default)]
struct Results {
    /// By the clock that nobody sets: a wrong date must not look like a success in the future.
    success: Option<MonoInstant>,
    counts: [u64; 5],
    trouble: Option<SnapshotTrouble>,
    /// The first run with a trouble since the last good one.
    failing: Option<MonoInstant>,
    /// The end of the last run.
    ran: Option<MonoInstant>,
    dated: Option<Arc<str>>,
}

impl SnapshotSample {
    /// The same at `now` beside the snapshots that are there: what was in the way at the last run may be deleted
    /// since, and then the next one like it is.
    fn beside(mut self, live: &[SnapshotRecord], now: Timestamp) -> Self {
        use SnapshotTrouble as Why;
        let full = live.len() >= MAX_LIVE_SNAPSHOTS;
        let latest = now.secs().saturating_add(CLOCK_SLACK);
        let ahead = live
            .iter()
            .filter(|s| s.origin == SnapshotOrigin::Schedule && s.created.secs() > latest)
            .max_by_key(|s| s.created);
        // None is removed then, whatever else the last run found.
        self.dated = ahead.map(|s| s.name.as_str().into());
        self.trouble = match self.trouble {
            Some(Why::FullPaused | Why::FullForNow | Why::Full) if !full => None,
            Some(Why::FullWrongDate | Why::WrongDate) if ahead.is_none() => None,
            Some(Why::FullWrongDate) if !full => Some(Why::WrongDate),
            other => other,
        };
        if self.trouble.is_none() && ahead.is_some() && self.expires {
            self.trouble = Some(Why::WrongDate);
        }
        self
    }
}

impl Results {
    fn good(&mut self, now: MonoInstant) {
        (self.success, self.ran) = (Some(now), Some(now));
        (self.trouble, self.failing, self.dated) = (None, None, None);
    }

    fn bad(&mut self, now: MonoInstant, trouble: SnapshotTrouble, dated: Option<String>) {
        self.failing.get_or_insert(now);
        self.ran = Some(now);
        (self.trouble, self.dated) = (Some(trouble), dated.map(Into::into));
    }
}

impl Shown {
    /// See [`SnapshotSample::beside`].
    pub(crate) fn beside(&self, live: &[SnapshotRecord]) -> SnapshotSample {
        self.get().beside(live, self.clock.now())
    }

    pub(crate) fn get(&self) -> SnapshotSample {
        let Results {
            success,
            counts,
            trouble,
            failing,
            ran,
            dated,
        } = self.lock().clone();
        let now = self.clock.monotonic();
        let since = |then: MonoInstant| now.saturating_duration_since(then);
        let quiet = since(success.unwrap_or(self.start));
        let last_success = success.map(|_| {
            let ago = i64::try_from(quiet.as_secs()).unwrap_or(i64::MAX);
            self.clock.now().secs().saturating_sub(ago)
        });
        SnapshotSample {
            last_success,
            counts,
            quiet,
            trouble,
            failing: failing.map_or(Duration::ZERO, since),
            silent: since(ran.unwrap_or(self.start)),
            dated,
            expires: self.expires,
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
    obstacle: Option<SnapshotTrouble>,
    /// When the next one is due at the earliest, or somebody should look again.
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
/// An upload of days makes way this often even if none is due, for example with daily ones only. Otherwise nobody
/// could tell it from a schedule that has stopped.
pub(crate) const LOOK_AGAIN: Duration = Duration::from_secs(6 * 3600);

/// Why the last run did not do all that it had to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotTrouble {
    /// There is no place for a new one, and removing old ones is paused.
    FullPaused,
    /// There is no place, and none is removed because one is dated in the future.
    FullWrongDate,
    /// There is no place, but old ones go soon.
    FullForNow,
    /// There is no place, and the schedule needs all of its own.
    Full,
    /// Two were taken in the last hour already.
    TooSoon,
    /// A directory is being erased.
    Erasing,
    /// None is removed because one is dated in the future.
    WrongDate,
    /// A disk had no room.
    NoRoom,
    /// Something else, which the log says.
    Failed,
}

impl SnapshotTrouble {
    /// Whether it does not pass by itself, so that nobody has to wait to know.
    pub(crate) const fn stays(self) -> bool {
        matches!(self, Self::FullPaused | Self::FullWrongDate | Self::Full)
    }

    /// For the log.
    const fn reason(self) -> &'static str {
        match self {
            Self::FullPaused => {
                "the dataset has as many snapshots as it can have, and removing old ones is paused"
            }
            Self::FullWrongDate => {
                "the dataset has as many snapshots as it can have, and none is removed because one is dated in the \
                 future; is the clock of this machine right?"
            }
            Self::FullForNow => {
                "the dataset has as many snapshots as it can have; old ones go from an hour after the start on, two an \
                 hour"
            }
            Self::Full => {
                "the dataset has as many snapshots as it can have, and the schedule needs all of its own"
            }
            Self::TooSoon => {
                "one is due, but two were taken in the last hour already; were some deleted, or does the clock of this \
                 machine jump?"
            }
            Self::Erasing => {
                "one is due, but a directory is being erased; it goes on when its keys are deleted"
            }
            Self::WrongDate => {
                "none is removed, because one is dated in the future; is the clock of this machine right?"
            }
            Self::NoRoom => "a disk has no room for it",
            Self::Failed => "it failed",
        }
    }

    fn of(e: &Error) -> Self {
        match e.kind() {
            ErrorKind::NoSpace => Self::NoRoom,
            _ => Self::Failed,
        }
    }

    /// For the owner, in the place of what the alert says in general: what is wrong and what to do.
    /// `dated` is the snapshot of `dataset` with the latest date.
    pub(crate) fn explain(self, dataset: &str, dated: Option<&str>) -> (&'static str, String) {
        const LOG: &str = "Read why in the server's log: journalctl -u nerofs";
        let clock = || {
            let name = dated.unwrap_or("NAME");
            format!(
                "Check date and time of this machine (timedatectl). If they are right, a snapshot was taken while they \
                 were wrong, and removal waits until its date has come. Delete it: \
                 sudo nerofs snapshot delete {dataset} {name}"
            )
        };
        let list =
            format!("You can also delete some yourself: sudo nerofs snapshot list {dataset}");
        match self {
            Self::FullPaused => (
                "it has as many snapshots as it can have, so no new one is taken, and removing old ones is \
                 switched off",
                format!("Look at the dataset in the server's configuration. With expire = true under [dataset.snapshots] and \
                 gc_interval_secs above 0 old ones go for good, two an hour, from an hour after the restart on, as far as the numbers \
                 there do not need them. If \
                 you switched this off after restoring a backup, first check that your files are all there. {list}"),
            ),
            Self::FullWrongDate => (
                "it has as many snapshots as it can have, so no new one is taken, and no old one is removed \
                 because one is dated in the future",
                clock(),
            ),
            Self::Full => (
                "it has as many snapshots as it can have, so no new one is taken",
                format!("Set lower numbers under [dataset.snapshots] in the server's configuration and restart the server. \
                 Old ones then go for good, two an hour, from an hour after the restart on. {list}"),
            ),
            Self::FullForNow => (
                "it has as many snapshots as it can have, so no new one is taken until an old one is removed",
                "Wait: old ones go from an hour after the start of the server on, two an hour. If nothing has \
                 changed two hours after the start, read the server's log: journalctl -u nerofs"
                    .to_owned(),
            ),
            Self::TooSoon => (
                "a snapshot is due, but two were taken in the last hour already",
                "If the newest ones were deleted, just wait: it goes on by itself within an hour. If not, check date \
                 and time of this machine (timedatectl): its clock may jump"
                    .to_owned(),
            ),
            Self::Erasing => (
                "no snapshot is taken, because a secure erase is not finished",
                format!("It goes on by itself unless something is in its way. {LOG}"),
            ),
            Self::WrongDate => (
                "new snapshots are taken, but no old one is removed, because one is dated in the future",
                clock(),
            ),
            Self::NoRoom => (
                "snapshots cannot be taken or removed, because there is no room",
                format!("df shows whether a disk is full: that of journal_dir, metadata_dir or data_dir. Enlarge it, or \
                 remove other things on it; at 0 free nothing else helps. With a little room, deleting the oldest snapshots \
                 helps too: sudo nerofs snapshot list {dataset}. Never delete anything inside these directories by hand. If \
                 none is full, look at local_capacity_gib in the server's configuration"),
            ),
            Self::Failed => ("snapshots cannot be taken or removed", LOG.to_owned()),
        }
    }
}

/// What a report means.
#[derive(Debug)]
enum Verdict {
    Good,
    /// Something is in the way that the next run may find gone.
    Obstacle(SnapshotTrouble),
    Failed(Error),
}

/// `spare`: the schedule has snapshots that it does not need.
fn judge(taken: Taken, expired: Expired, spare: bool) -> Verdict {
    use SnapshotTrouble as Why;
    match (taken, expired) {
        (Taken::Failed(e), _) | (_, Expired::Failed(e)) => Verdict::Failed(e),
        (Taken::ListFull, Expired::Paused) => Verdict::Obstacle(Why::FullPaused),
        (Taken::ListFull, Expired::WrongClock) => Verdict::Obstacle(Why::FullWrongDate),
        (Taken::ListFull, _) if spare => Verdict::Obstacle(Why::FullForNow),
        (Taken::ListFull, _) => Verdict::Obstacle(Why::Full),
        (Taken::Erasing, _) => Verdict::Obstacle(Why::Erasing),
        // Two in one hour follow from a wrong clock, and that ends by itself.
        (_, Expired::WrongClock) => Verdict::Obstacle(Why::WrongDate),
        (Taken::TooSoon, _) => Verdict::Obstacle(Why::TooSoon),
        (Taken::New(_) | Taken::NotDue | Taken::Unchanged, Expired::Done | Expired::Paused) => {
            Verdict::Good
        }
    }
}

impl Snapshots {
    /// Removal is paused while the collection of unused data is off: that is how a restored backup is
    /// opened for the first time.
    pub(crate) fn new(config: &SnapshotsConfig, collects: bool, clock: Arc<dyn Clock>) -> Self {
        let expires = config.expire && collects;
        let schedule = SnapshotSchedule {
            hourly: config.hourly,
            daily: config.daily,
            weekly: config.weekly,
            monthly: config.monthly,
        };
        Self {
            schedule,
            expiry: if expires {
                Expiry::Allowed
            } else {
                Expiry::Paused
            },
            shown: Shown {
                results: Arc::default(),
                start: clock.monotonic(),
                clock,
                expires,
                schedule,
            },
            announced: false,
            obstacle: None,
            next: None,
        }
    }

    pub(crate) fn shown(&self) -> Shown {
        self.shown.clone()
    }

    /// Whether a snapshot, or a look whether one is due, has waited for `patience`, so that an upload should make way.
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
        let result = attempt(|| self.run_once(dataset, vfs, before));
        if let Err(e) = &result {
            let now = self.shown.clock.monotonic();
            self.shown.lock().bad(now, SnapshotTrouble::of(e), None);
        }
        result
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
        before: Option<SnapshotTrouble>,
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
        self.next = self
            .shown
            .clock
            .monotonic()
            .checked_add(wait.min(LOOK_AGAIN));
        let wrong_date = matches!(expired, Expired::WrongClock);
        match judge(taken, expired, spare) {
            Verdict::Good => {
                let now = self.shown.clock.monotonic();
                self.shown.lock().good(now);
                if before.is_some() {
                    tracing::info!(
                        dataset,
                        "nothing is in the way of the snapshot schedule any more"
                    );
                }
                Ok(Ran::Good)
            }
            Verdict::Obstacle(why) => {
                let latest = if wrong_date { latest_date(vfs)? } else { None };
                if before != Some(why) {
                    tracing::warn!(
                        dataset,
                        reason = why.reason(),
                        dated_in_the_future = latest,
                        "the snapshot schedule cannot do its work"
                    );
                }
                self.obstacle = Some(why);
                let now = self.shown.clock.monotonic();
                self.shown.lock().bad(now, why, latest);
                Ok(Ran::Obstacle)
            }
            Verdict::Failed(e) => Err(e),
        }
    }

    /// Says at the start how many the present numbers do not need. None goes in the first hour, so there
    /// is time to correct a wrong number.
    fn announce(&self, dataset: &str, vfs: &ObjectVfs) -> Result<()> {
        let mut live = vfs.list_snapshots()?;
        live.retain(|s| s.state == SnapshotState::Live);
        let all = live.len() as u64;
        // One that somebody keeps takes a place for good, like those of others.
        live.retain(|s| s.origin == SnapshotOrigin::Schedule && s.keep_until.is_none());
        let mine = live.len() as u64;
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
    use nerofs_core::time::ManualClock;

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
            Verdict::Obstacle(why) => why.reason(),
            _ => "",
        };
        assert!(why(Expired::Paused, true).contains("paused"));
        assert!(why(Expired::WrongClock, true).contains("future"));
        assert!(why(Expired::Done, true).contains("two an hour"));
        assert!(why(Expired::Done, false).contains("needs all"));
        assert!(why(Expired::Paused, false).contains("paused"));
        assert_eq!(SnapshotTrouble::of(&failed()), SnapshotTrouble::NoRoom);
        let corrupt = Error::new(ErrorKind::Corrupt, "damaged");
        assert_eq!(SnapshotTrouble::of(&corrupt), SnapshotTrouble::Failed);
    }

    /// Otherwise an upload of days looks like a schedule that hangs.
    #[test]
    fn a_daily_schedule_is_looked_at_more_than_once_a_day() {
        let dir = tempfile::tempdir().unwrap();
        // Right after midnight, so that the next one is due in nearly a day.
        let clock = Arc::new(ManualClock::new(20_000 * 86_400 * 1_000_000_000));
        let vfs = dataset(dir.path(), &clock);
        vfs.mkdir(&Principal::root(), InodeId::ROOT, b"f", 0o755)
            .unwrap();
        let daily = SnapshotsConfig {
            hourly: 0,
            daily: 2,
            ..config(true)
        };
        let mut snapshots = Snapshots::new(&daily, true, Arc::clone(&clock) as Arc<dyn Clock>);
        for _ in 0..3 {
            assert_eq!(snapshots.run("d", &vfs).unwrap(), Ran::Good);
            clock.advance(LOOK_AGAIN - HOUR);
            assert!(!snapshots.overdue(Duration::ZERO));
            clock.advance(HOUR);
            assert!(snapshots.overdue(Duration::ZERO));
        }
        assert_eq!(snapshots.shown().get().counts, [0, 1, 0, 0, 0]);
        // An error is a trouble too. The configuration allows no such number.
        snapshots.schedule.daily = u16::MAX;
        assert!(snapshots.run("d", &vfs).is_err());
        let trouble = snapshots.shown().get().trouble;
        assert_eq!(trouble, Some(SnapshotTrouble::Failed));
        vfs.close().unwrap();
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
        let nothing = SnapshotSample {
            expires: true,
            ..SnapshotSample::default()
        };
        assert_eq!(shown.get(), nothing);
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
        assert_eq!(snapshots.obstacle, Some(SnapshotTrouble::WrongDate));
        let sample = shown.get();
        assert_eq!(sample.trouble, Some(SnapshotTrouble::WrongDate));
        assert_eq!(sample.quiet, 3 * HOUR);
        assert_eq!((sample.failing, sample.silent), (2 * HOUR, Duration::ZERO));
        clock.advance(HOUR / 2);
        let sample = shown.get();
        assert_eq!(sample.failing, 2 * HOUR + HOUR / 2);
        assert_eq!(sample.silent, HOUR / 2);
        assert_eq!(sample.dated, latest_date(&vfs).unwrap().map(Into::into));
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
        let sample = shown.get();
        assert_eq!(sample.counts[0], 1);
        assert_eq!((sample.trouble, sample.dated), (None, None));
        assert_eq!(sample.failing, Duration::ZERO);
        assert_eq!(sample.quiet, Duration::ZERO);
        vfs.close().unwrap();
    }

    /// Who deletes what was in the way is not told to delete it again.
    #[test]
    fn what_was_in_the_way_may_be_gone() {
        use SnapshotTrouble as Why;
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(20_000 * 86_400 * 1_000_000_000));
        let vfs = dataset(dir.path(), &clock);
        let now = clock.now();
        let of = |name: &str, hours: i64| SnapshotRecord {
            name: name.to_owned(),
            origin: SnapshotOrigin::Schedule,
            created: Timestamp::new(now.secs() + hours * 3600, 0).unwrap(),
            ..vfs.list_snapshots().unwrap()[0].clone()
        };
        vfs.create_snapshot("mine").unwrap();
        let after = |trouble, live: &[SnapshotRecord]| {
            let sample = SnapshotSample {
                trouble,
                dated: Some("gone".into()),
                expires: true,
                ..SnapshotSample::default()
            };
            let sample = sample.beside(live, now);
            (sample.trouble, sample.dated.map(|d| d.to_string()))
        };
        let few = [of("old", -5), of("new", 1)];
        let full = vec![of("old", -5); MAX_LIVE_SNAPSHOTS];
        for why in [Why::Full, Why::FullPaused, Why::FullForNow] {
            assert_eq!(after(Some(why), &few), (None, None));
            assert_eq!(after(Some(why), &full), (Some(why), None));
        }
        for why in [Why::WrongDate, Why::FullWrongDate] {
            assert_eq!(after(Some(why), &few), (None, None));
            assert_eq!(after(Some(why), &full), (None, None));
        }
        assert_eq!(after(Some(Why::NoRoom), &few), (Some(Why::NoRoom), None));
        // One of several is gone: the next one is as much in the way.
        let ahead = [of("old", -5), of("far", 900), of("near", 2)];
        for why in [None, Some(Why::WrongDate), Some(Why::FullWrongDate)] {
            let far = Some("far".to_owned());
            assert_eq!(after(why, &ahead), (Some(Why::WrongDate), far));
        }
    }
}
