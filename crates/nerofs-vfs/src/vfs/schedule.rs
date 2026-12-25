// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Snapshots by schedule (roadmap review, item 4): when the next one is due, and which old ones may go. A caller with
//! a timer calls [`Vfs::run_snapshot_schedule`] about once a minute.

use std::collections::BTreeSet;
use std::ops::Bound;
use std::sync::PoisonError;
use std::sync::atomic::Ordering;
use std::time::Duration;

use nerofs_core::time::{MonoInstant, Timestamp};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::cow::preserved_range;
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::snapshot::{
    HoldMode, PREFIX_PRESERVED, SnapshotOrigin, SnapshotRecord, SnapshotState,
};

use super::overlay::as_ref;
use super::snapshot::has_sealed_domain;
use super::{MAX_LIVE_SNAPSHOTS, Vfs};
use crate::data::DataStore;

/// Largest number of snapshots a schedule may keep. The rest of
/// [`MAX_LIVE_SNAPSHOTS`](super::MAX_LIVE_SNAPSHOTS) stays free for those a person takes.
pub const MAX_SCHEDULED_SNAPSHOTS: u32 = 200;

/// Most snapshots that a schedule takes, and most that it removes, in any hour of a clock that nobody
/// sets. In normal use a new one replaces at most one on average, so it always keeps up. With a wrong
/// number in the settings, or a wall clock that runs wild, the history goes slowly enough to be saved.
const MOST_IN_AN_HOUR: usize = 2;
const PACE: Duration = Duration::from_secs(3600);
/// How often one call looks for a snapshot to remove.
const MOST_ROUNDS: usize = 8;

/// Seconds in an hour and in a day.
const HOUR: i64 = 3600;
const DAY: i64 = 24 * HOUR;

/// How many snapshots to keep: the last one of each of the last `hourly` hours that have one, and so on.
/// One snapshot can count for several of them. Hours, days, weeks (from Monday) and months are in UTC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SnapshotSchedule {
    /// Hours. With 0 here a snapshot is taken only once a day, or less often.
    pub hourly: u16,
    /// Days.
    pub daily: u16,
    /// Weeks.
    pub weekly: u16,
    /// Months.
    pub monthly: u16,
}

/// How far the date of a snapshot may be ahead of the clock before nothing is removed any more.
pub const CLOCK_SLACK: i64 = HOUR;

/// Whether [`Vfs::run_snapshot_schedule`] may remove old snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    /// Those that the schedule no longer needs.
    Allowed,
    /// None at all, for example until a restored backup has been checked. With [`MAX_LIVE_SNAPSHOTS`] in
    /// the dataset, none can be taken either.
    Paused,
}

/// When something was done last, to do it at most [`MOST_IN_AN_HOUR`] times in an hour.
#[derive(Debug, Default)]
struct Pace([Option<MonoInstant>; MOST_IN_AN_HOUR]);

impl Pace {
    /// The place of a time that no longer counts, if there is one.
    fn free(&mut self, now: MonoInstant) -> Option<&mut Option<MonoInstant>> {
        self.0
            .iter_mut()
            .find(|t| t.is_none_or(|t| now.saturating_duration_since(t) >= PACE))
    }
}

/// What the schedule of an open dataset did lately.
#[derive(Debug)]
pub(super) struct Paces {
    taken: Pace,
    removed: Pace,
}

impl Paces {
    /// For a dataset opened at `now`. Nothing is removed in the first hour: a server that starts again and
    /// again would otherwise remove some each time.
    pub(super) fn new(now: MonoInstant) -> Self {
        Self {
            taken: Pace::default(),
            removed: Pace([Some(now); MOST_IN_AN_HOUR]),
        }
    }
}

/// Whether a snapshot was taken, and if not, why.
#[derive(Debug)]
pub enum Taken {
    /// A new one.
    New(SnapshotRecord),
    /// The present period has one already.
    NotDue,
    /// One is due, but nothing changed since the last one of the schedule.
    Unchanged,
    /// One is due, but two were taken in the last hour already: the wall clock is probably wrong.
    TooSoon,
    /// One is due, but the dataset has [`MAX_LIVE_SNAPSHOTS`] and the schedule has none to spare.
    ListFull,
    /// One is due, but a directory is being erased and its keys are not deleted yet.
    Erasing,
    /// One is due, and taking it failed.
    Failed(Error),
}

/// Whether old snapshots could be removed.
#[derive(Debug)]
pub enum Expired {
    /// None is left that may go, or the rest goes later because of the limit per hour.
    Done,
    /// The caller said [`Expiry::Paused`].
    Paused,
    /// A snapshot of the schedule is dated in the future. Either it was taken with a wrong clock or the
    /// clock is wrong now, so nobody can say which ones are old. It goes on when the clock has passed that
    /// date or somebody deleted that snapshot.
    WrongClock,
    /// Removing one failed.
    Failed(Error),
}

/// What [`Vfs::run_snapshot_schedule`] did. The next call tries again what was not possible.
#[derive(Debug)]
pub struct ScheduleReport {
    /// The new snapshot, or why there is none.
    pub taken: Taken,
    /// Ids of the snapshots that were removed, also if something else failed.
    pub removed: Vec<u64>,
    /// Whether more could have been removed.
    pub expired: Expired,
}

/// Year, month (1 to 12) and day of the month of a day counted from 1970-01-01 (Gregorian calendar).
fn civil(day: i64) -> (i64, i64, i64) {
    // Counted from 0000-03-01, so that the leap day is the last of its year; 400 years repeat.
    let day = day.saturating_add(719_468);
    let (era, in_era) = (day.div_euclid(146_097), day.rem_euclid(146_097));
    let year = (in_era - in_era / 1460 + in_era / 36_524 - in_era / 146_096) / 365;
    let in_year = in_era - (365 * year + year / 4 - year / 100);
    let march_month = (5 * in_year + 2) / 153;
    let month = if march_month < 10 {
        march_month + 3
    } else {
        march_month - 9
    };
    let year = era * 400 + year + i64::from(month <= 2);
    (year, month, in_year - (153 * march_month + 2) / 5 + 1)
}

/// The name of a snapshot taken at `at`, for example `auto-2026-12-23-0400Z`.
fn scheduled_name(at: Timestamp) -> String {
    let (year, month, day) = civil(at.secs().div_euclid(DAY));
    let minute = at.secs().rem_euclid(DAY) / 60;
    format!(
        "auto-{year:04}-{month:02}-{day:02}-{:02}{:02}Z",
        minute / 60,
        minute % 60
    )
}

impl SnapshotSchedule {
    /// Checks the limits.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` if it keeps nothing, or more than [`MAX_SCHEDULED_SNAPSHOTS`].
    pub fn validate(&self) -> Result<()> {
        let total: u32 = self.keep().into_iter().map(u32::from).sum();
        if total == 0 || total > MAX_SCHEDULED_SNAPSHOTS {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!("a snapshot schedule keeps 1 to {MAX_SCHEDULED_SNAPSHOTS} snapshots"),
            ));
        }
        Ok(())
    }

    /// How many to keep, from the shortest period to the longest.
    const fn keep(&self) -> [u16; 4] {
        [self.hourly, self.daily, self.weekly, self.monthly]
    }

    /// The number of the hour, day, week and month that `at` is in.
    fn periods(at: Timestamp) -> [i64; 4] {
        let day = at.secs().div_euclid(DAY);
        let (year, month, _) = civil(day);
        [
            at.secs().div_euclid(HOUR),
            day,
            // 1970-01-01 was a Thursday.
            (day + 3).div_euclid(7),
            year * 12 + month,
        ]
    }

    /// Whether a new snapshot is due at `now`, after one taken at `last`: in each of the shortest periods
    /// that are kept. A clock that was set back counts as a new period.
    fn is_due(&self, last: Option<Timestamp>, now: Timestamp) -> bool {
        let Some(shortest) = self.keep().iter().position(|n| *n > 0) else {
            return false;
        };
        last.is_none_or(|last| Self::periods(last)[shortest] != Self::periods(now)[shortest])
    }

    /// When the next snapshot is due at the earliest: `now` if it already is, otherwise the start of the
    /// next of the shortest periods that are kept. `None` if nothing is kept.
    fn next_due(&self, last: Option<Timestamp>, now: Timestamp) -> Option<Timestamp> {
        let shortest = self.keep().iter().position(|n| *n > 0)?;
        if self.is_due(last, now) {
            return Some(now);
        }
        let step = if shortest == 0 { HOUR } else { DAY };
        let mut next = now;
        while Self::periods(next)[shortest] == Self::periods(now)[shortest] {
            let secs = (next.secs().div_euclid(step) + 1).checked_mul(step)?;
            next = Timestamp::new(secs, 0)?;
        }
        Some(next)
    }

    /// The ids of `snapshots` (id and time, in ascending order of ids) that are no longer needed.
    ///
    /// It goes by the order in which they were taken and not by the present time: after months without
    /// power, or with a clock that was wrong for a while, the last ones are still there.
    fn expired(&self, snapshots: &[(u64, Timestamp)]) -> Vec<u64> {
        let mut left = self.keep();
        // Every period seen, and not only the last: a clock that goes wrong and right again must not make
        // the same month count twice.
        let mut seen: [BTreeSet<i64>; 4] = Default::default();
        let mut kept = BTreeSet::new();
        for &(id, at) in snapshots.iter().rev() {
            for (i, period) in Self::periods(at).into_iter().enumerate() {
                if left[i] > 0 && seen[i].insert(period) {
                    left[i] -= 1;
                    kept.insert(id);
                }
            }
        }
        snapshots
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| !kept.contains(id))
            .collect()
    }
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Takes a snapshot if one is due and something changed since the last one of the schedule, then
    /// removes those that `schedule` no longer needs. It only counts and removes snapshots that a
    /// schedule took, that nobody holds and that have no `keep_until`. The rest belongs to whoever took it.
    /// Two calls at the same time run one after the other.
    ///
    /// It takes at most two in an hour and removes at most two, the oldest first, by a clock that nobody
    /// sets, and removes none in the first hour after an open. What is left over waits for a later call.
    ///
    /// An old one never goes before the new one exists. With [`MAX_LIVE_SNAPSHOTS`] in the dataset only
    /// one that is not needed anyway makes room, so the schedule needs one place more than it keeps.
    /// A full disk never shortens the history.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for a schedule that [`SnapshotSchedule::validate`] refuses; as
    /// [`Self::list_snapshots`]. In both cases nothing was done. The report has the rest.
    pub fn run_snapshot_schedule(
        &self,
        schedule: &SnapshotSchedule,
        expiry: Expiry,
    ) -> Result<ScheduleReport> {
        schedule.validate()?;
        // It holds times only, which a panic cannot leave half written.
        let mut paces = self
            .inner
            .schedule_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let last = self.scheduled_snapshots()?.pop();
        let mut removed = Vec::new();
        let taken = self
            .take_if_due(schedule, expiry, last, &mut paces, &mut removed)
            .unwrap_or_else(Taken::Failed);
        let expired = self
            .remove_expired(schedule, expiry, &mut paces.removed, &mut removed)
            .unwrap_or_else(Expired::Failed);
        Ok(ScheduleReport {
            taken,
            removed,
            expired,
        })
    }

    fn take_if_due(
        &self,
        schedule: &SnapshotSchedule,
        expiry: Expiry,
        last: Option<SnapshotRecord>,
        paces: &mut Paces,
        removed: &mut Vec<u64>,
    ) -> Result<Taken> {
        let now = self.inner.clock.now();
        if !schedule.is_due(last.as_ref().map(|s| s.created), now) {
            return Ok(Taken::NotDue);
        }
        if let Some(last) = last
            && !self.changed_since(last.snapshot_id)?
        {
            return Ok(Taken::Unchanged);
        }
        let Some(place) = paces.taken.free(self.inner.clock.monotonic()) else {
            return Ok(Taken::TooSoon);
        };
        if self.live_snapshots()?.len() >= MAX_LIVE_SNAPSHOTS {
            self.remove_expired(schedule, expiry, &mut paces.removed, removed)?;
            if self.live_snapshots()?.len() >= MAX_LIVE_SNAPSHOTS {
                return Ok(Taken::ListFull);
            }
        }
        let erasing =
            || has_sealed_domain(&self.inner.engine.read()?, self.inner.crypto.as_deref());
        if erasing()? {
            return Ok(Taken::Erasing);
        }
        let new =
            match self.create_snapshot_for(&scheduled_name(now), SnapshotOrigin::Schedule, None) {
                Ok(new) => new,
                // A seal just before was not in the metadata yet.
                Err(e) if e.kind() == ErrorKind::Unsupported && erasing()? => {
                    return Ok(Taken::Erasing);
                }
                Err(e) => return Err(e),
            };
        *place = Some(self.inner.clock.monotonic());
        Ok(Taken::New(new))
    }

    /// Whether anything changed that snapshot `id` shows. The id is the LSN of the snapshot's own record.
    fn changed_since(&self, id: u64) -> Result<bool> {
        // Since the open, also what is not in the metadata yet.
        if self.inner.last_change.load(Ordering::SeqCst) > id {
            return Ok(true);
        }
        // Before the open: a change copied the old row for this snapshot or for a newer one. A new file
        // changes its directory, so it is seen too.
        let (from, _) = preserved_range(id, 0);
        let end = [PREFIX_PRESERVED + 1];
        let rows = self
            .inner
            .engine
            .read()?
            .range(as_ref(&from), Bound::Excluded(&end[..]), 1)?;
        Ok(!rows.is_empty())
    }

    /// The ids of the snapshots that `schedule` does not need, the oldest first: what
    /// [`Self::run_snapshot_schedule`] removes in time, if it is allowed to. Changes nothing.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for a schedule that [`SnapshotSchedule::validate`] refuses; as
    /// [`Self::list_snapshots`].
    pub fn expired_snapshots(&self, schedule: &SnapshotSchedule) -> Result<Vec<u64>> {
        schedule.validate()?;
        // It would have to start again from another one.
        let in_use = self.recovering_from();
        let candidates: Vec<_> = self
            .scheduled_snapshots()?
            .into_iter()
            .filter(|s| s.hold_mode == HoldMode::None && s.keep_until.is_none())
            .filter(|s| s.snapshot_id != in_use)
            .map(|s| (s.snapshot_id, s.created))
            .collect();
        Ok(schedule.expired(&candidates))
    }

    /// Removes [`Self::expired_snapshots`], the oldest first and no more than `pace` allows, and adds their
    /// ids to `removed`.
    fn remove_expired(
        &self,
        schedule: &SnapshotSchedule,
        expiry: Expiry,
        pace: &mut Pace,
        removed: &mut Vec<u64>,
    ) -> Result<Expired> {
        if expiry == Expiry::Paused {
            return Ok(Expired::Paused);
        }
        // Each round removes one or finds that somebody changed the list. The rest is for the next call.
        for _ in 0..MOST_ROUNDS {
            let latest = self.inner.clock.now().secs().saturating_add(CLOCK_SLACK);
            let dated = self.scheduled_snapshots()?;
            if dated.iter().any(|s| s.created.secs() > latest) {
                return Ok(Expired::WrongClock);
            }
            let Some(place) = pace.free(self.inner.clock.monotonic()) else {
                return Ok(Expired::Done);
            };
            let Some(&id) = self.expired_snapshots(schedule)?.first() else {
                return Ok(Expired::Done);
            };
            // Somebody may delete or keep another one while this waits, and then this one is needed.
            let still = |_: &SnapshotRecord| Ok(self.expired_snapshots(schedule)?.contains(&id));
            match self.delete_snapshot_if(id, still) {
                Ok(true) => {
                    *place = Some(self.inner.clock.monotonic());
                    removed.push(id);
                }
                // The list is another one now.
                Ok(false) => {}
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::Stale) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(Expired::Done)
    }

    /// When `schedule` takes its next snapshot at the earliest; a time that has come means now. It takes
    /// none while the dataset does not change. Changes nothing.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for a schedule that [`SnapshotSchedule::validate`] refuses; as
    /// [`Self::list_snapshots`].
    pub fn next_scheduled_snapshot(
        &self,
        schedule: &SnapshotSchedule,
    ) -> Result<Option<Timestamp>> {
        schedule.validate()?;
        let last = self.scheduled_snapshots()?.pop().map(|s| s.created);
        Ok(schedule.next_due(last, self.inner.clock.now()))
    }

    /// The usable snapshots that a schedule took, in the order in which they were taken.
    fn scheduled_snapshots(&self) -> Result<Vec<SnapshotRecord>> {
        let mut live = self.live_snapshots()?;
        live.retain(|s| s.origin == SnapshotOrigin::Schedule);
        Ok(live)
    }

    /// The usable snapshots, in the order in which they were taken.
    fn live_snapshots(&self) -> Result<Vec<SnapshotRecord>> {
        let mut all = self.list_snapshots()?;
        all.retain(|s| s.state == SnapshotState::Live);
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> Timestamp {
        Timestamp::new(secs, 0).unwrap()
    }

    #[test]
    fn dates() {
        // Walks 800 years day by day against the calendar rules.
        let (mut y, mut m, mut d) = (1969, 12, 31);
        for day in -1..292_194 {
            assert_eq!(civil(day), (y, m, d), "day {day}");
            let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
            let len = match m {
                2 => 28 + i64::from(leap),
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            d += 1;
            if d > len {
                (m, d) = (m + 1, 1);
            }
            if m > 12 {
                (y, m) = (y + 1, 1);
            }
        }
        assert_eq!(scheduled_name(at(1_700_000_000)), "auto-2023-11-14-2213Z");
        assert_eq!(scheduled_name(at(-1)), "auto-1969-12-31-2359Z");
        // Monday 2023-11-13 begins a week.
        let week = |s| SnapshotSchedule::periods(at(s))[2];
        assert_eq!(week(1_699_833_600), week(1_699_833_600 + 7 * DAY - 1));
        assert_eq!(week(1_699_833_600), week(1_699_833_599) + 1);
        // Times no clock shows still give an answer.
        let _ = (scheduled_name(at(i64::MAX)), scheduled_name(at(i64::MIN)));
    }

    #[test]
    fn limits() {
        let s = |hourly, daily| SnapshotSchedule {
            hourly,
            daily,
            ..SnapshotSchedule::default()
        };
        assert!(s(0, 0).validate().is_err());
        assert!(s(1, 0).validate().is_ok());
        assert!(s(100, 100).validate().is_ok());
        assert!(s(101, 100).validate().is_err());
        assert!(s(u16::MAX, u16::MAX).validate().is_err());
    }

    #[test]
    fn due_once_in_each_shortest_period() {
        let hourly = SnapshotSchedule {
            hourly: 1,
            daily: 1,
            ..SnapshotSchedule::default()
        };
        let weekly = SnapshotSchedule {
            weekly: 1,
            ..SnapshotSchedule::default()
        };
        let monday = 1_699_833_600;
        assert!(hourly.is_due(None, at(0)));
        assert!(!hourly.is_due(Some(at(monday)), at(monday + HOUR - 1)));
        assert!(hourly.is_due(Some(at(monday + HOUR - 1)), at(monday + HOUR)));
        assert!(!weekly.is_due(Some(at(monday)), at(monday + 7 * DAY - 1)));
        assert!(weekly.is_due(Some(at(monday)), at(monday + 7 * DAY)));
        // The clock was in the future when the last one was taken.
        assert!(hourly.is_due(Some(at(monday + 900 * DAY)), at(monday)));
        assert!(!SnapshotSchedule::default().is_due(None, at(0)));
    }

    #[test]
    fn the_next_one_is_due_when_a_period_begins() {
        let keep = |[hourly, daily, weekly, monthly]: [u16; 4]| SnapshotSchedule {
            hourly,
            daily,
            weekly,
            monthly,
        };
        // Tuesday 2023-11-14 22:13:20.
        let now = at(1_700_000_000);
        for (schedule, want) in [
            (keep([1, 1, 1, 1]), "auto-2023-11-14-2300Z"),
            (keep([0, 1, 1, 1]), "auto-2023-11-15-0000Z"),
            (keep([0, 0, 1, 1]), "auto-2023-11-20-0000Z"),
            (keep([0, 0, 0, 1]), "auto-2023-12-01-0000Z"),
        ] {
            let next = schedule.next_due(Some(now), now).unwrap();
            assert_eq!(scheduled_name(next), want);
            assert!(schedule.is_due(Some(now), next));
            assert!(!schedule.is_due(Some(now), at(next.secs() - 1)));
            assert_eq!(schedule.next_due(None, now), Some(now));
            assert_eq!(schedule.next_due(Some(at(0)), now), Some(now));
        }
        assert_eq!(keep([0; 4]).next_due(None, now), None);
        let end = at(i64::MAX);
        assert_eq!(keep([1, 0, 0, 0]).next_due(Some(end), end), None);
    }

    /// Two years of hourly snapshots, thinned out as they are taken.
    #[test]
    fn a_long_run_keeps_the_last_of_each_period() {
        let schedule = SnapshotSchedule {
            hourly: 24,
            daily: 7,
            weekly: 4,
            monthly: 12,
        };
        let start = 1_700_000_000;
        let mut live: Vec<(u64, Timestamp)> = Vec::new();
        for n in 0..2 * 366 * 24 {
            live.push((n, at(start + i64::try_from(n).unwrap() * HOUR)));
            let gone = schedule.expired(&live);
            assert!(!gone.contains(&n), "the newest one stays");
            live.retain(|(id, _)| !gone.contains(id));
            assert!(live.len() <= 47);
            if n > 0 {
                assert!(live.iter().any(|(id, _)| *id == n - 1) || n > 24);
            }
        }
        // As many different periods of each kind as asked for, up to the last one.
        for (kind, want) in [(0, 24), (1, 7), (2, 4), (3, 12)] {
            let mut seen: Vec<_> = live
                .iter()
                .map(|(_, t)| SnapshotSchedule::periods(*t)[kind])
                .collect();
            seen.dedup();
            let last = *seen.last().unwrap();
            for back in 0..want {
                assert!(seen.contains(&(last - back)), "kind {kind}, {back} back");
            }
        }
        // Another run changes nothing.
        assert!(schedule.expired(&live).is_empty());
    }

    #[test]
    fn a_wrong_clock_or_a_long_pause_does_not_empty_the_list() {
        let schedule = SnapshotSchedule {
            hourly: 3,
            ..SnapshotSchedule::default()
        };
        let list = |times: &[i64]| -> Vec<_> { (1..).zip(times.iter().map(|t| at(*t))).collect() };
        // Taken years ago, nothing since.
        assert!(schedule.expired(&list(&[0, HOUR, 2 * HOUR])).is_empty());
        // Three with a clock in the future, then three right ones: the right ones stay.
        let year = 365 * DAY;
        let mixed = list(&[year, year + HOUR, year + 2 * HOUR, 0, HOUR, 2 * HOUR]);
        assert_eq!(schedule.expired(&mixed), [1, 2, 3]);
    }

    /// A machine without a clock battery starts in 1970 each time, until it gets the time.
    #[test]
    fn a_clock_that_is_wrong_again_and_again_costs_one_place() {
        let schedule = SnapshotSchedule {
            hourly: 24,
            daily: 7,
            weekly: 4,
            monthly: 12,
        };
        let start = 1_700_000_000;
        let mut live = Vec::new();
        let mut id = 0;
        let mut take = |secs: i64| {
            id += 1;
            live.push((id, at(secs)));
            let gone = schedule.expired(&live);
            live.retain(|(id, _)| !gone.contains(id));
            live.clone()
        };
        for day in 0..365 {
            take(start + day * DAY);
        }
        let before = take(start + 365 * DAY);
        let mut after = Vec::new();
        for day in 366..396 {
            take(60);
            after = take(start + day * DAY);
        }
        let months = |list: &[(u64, Timestamp)]| {
            let real = list.iter().filter(|(_, t)| t.secs() >= start);
            real.map(|(_, t)| SnapshotSchedule::periods(*t)[3])
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(months(&before).len(), 12);
        assert_eq!(months(&after).len(), 11);
        assert_eq!(after.iter().filter(|(_, t)| t.secs() < start).count(), 1);
    }
}
