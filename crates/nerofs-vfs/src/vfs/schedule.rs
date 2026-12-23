// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Snapshots by schedule (roadmap review, item 4): when the next one is due, and which old ones may go. A caller with
//! a timer calls [`Vfs::run_snapshot_schedule`] about once a minute.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use nerofs_core::time::{MonoInstant, Timestamp};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_metadata::snapshot::{HoldMode, SnapshotOrigin, SnapshotRecord, SnapshotState};

use super::{MAX_LIVE_SNAPSHOTS, Vfs, poisoned};
use crate::data::DataStore;

/// Largest number of snapshots a schedule may keep. The rest of
/// [`MAX_LIVE_SNAPSHOTS`](super::MAX_LIVE_SNAPSHOTS) stays free for those a person takes.
pub const MAX_SCHEDULED_SNAPSHOTS: u32 = 200;

/// Most snapshots that a schedule takes, and most that it removes, in any hour of a clock that nobody
/// sets. In normal use a new one replaces at most one on average, so it always keeps up. With a wrong
/// number in the settings, or a wall clock that runs wild, the history goes slowly enough to be saved.
const MOST_IN_AN_HOUR: usize = 2;
const PACE: Duration = Duration::from_secs(3600);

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

/// Whether [`Vfs::run_snapshot_schedule`] may remove old snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    /// Those that the schedule no longer needs.
    Allowed,
    /// None at all, for example until a restored backup has been checked. With [`MAX_LIVE_SNAPSHOTS`] in
    /// the dataset, taking one then fails.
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

/// What the schedule of an open dataset did lately. It starts empty at every open.
#[derive(Debug, Default)]
pub(super) struct Paces {
    taken: Pace,
    removed: Pace,
}

/// What [`Vfs::run_snapshot_schedule`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleReport {
    /// The new snapshot, if one was due.
    pub taken: Option<SnapshotRecord>,
    /// Ids of the snapshots that were removed.
    pub removed: Vec<u64>,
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
    /// schedule took and that nobody holds; one with a `keep_until` stays until the clock shows that
    /// time. The rest belongs to whoever took it.
    ///
    /// The first run after an open may take a snapshot of an unchanged dataset. Two calls at the same time
    /// run one after the other.
    ///
    /// With [`MAX_LIVE_SNAPSHOTS`] in the dataset, the one that the new snapshot replaces is removed
    /// first. If the schedule has none to spare, taking one fails until somebody deletes a snapshot.
    /// A full disk never shortens the history.
    ///
    /// It takes at most two in an hour and removes at most two, the oldest first, by a clock that nobody
    /// sets. What is left over waits for a later call.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for a schedule that [`SnapshotSchedule::validate`] refuses; as
    /// [`Self::create_snapshot`] and [`Self::delete_snapshot`]. The next call tries again.
    pub fn run_snapshot_schedule(
        &self,
        schedule: &SnapshotSchedule,
        expiry: Expiry,
    ) -> Result<ScheduleReport> {
        schedule.validate()?;
        let mut paces = self
            .inner
            .schedule_lock
            .lock()
            .map_err(|_| poisoned("snapshot schedule"))?;
        let now = self.inner.clock.now();
        let last = self.scheduled_snapshots()?.pop();
        // The id is the LSN of the snapshot's own record.
        let changed = last
            .as_ref()
            .is_none_or(|s| self.inner.last_change.load(Ordering::SeqCst) > s.snapshot_id);
        let due = changed
            && schedule.is_due(last.map(|s| s.created), now)
            && paces.taken.free(self.inner.clock.monotonic()).is_some();

        let mut removed = Vec::new();
        let may_remove = expiry == Expiry::Allowed;
        if due && may_remove && self.live_snapshots()?.len() >= MAX_LIVE_SNAPSHOTS {
            self.remove_expired(schedule, Some(now), &mut paces.removed, &mut removed)?;
        }
        let taken = due
            .then(|| self.create_snapshot_for(&scheduled_name(now), SnapshotOrigin::Schedule, None))
            .transpose();
        if let (Ok(Some(_)), Some(place)) = (&taken, paces.taken.free(self.inner.clock.monotonic()))
        {
            *place = Some(self.inner.clock.monotonic());
        }
        let cleaned = if may_remove {
            self.remove_expired(schedule, None, &mut paces.removed, &mut removed)
        } else {
            Ok(())
        };
        let taken = taken?;
        cleaned?;
        Ok(ScheduleReport { taken, removed })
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
        self.not_needed(schedule, None)
    }

    /// As [`Self::expired_snapshots`], or what it will be once there is one of the time `planned`.
    fn not_needed(
        &self,
        schedule: &SnapshotSchedule,
        planned: Option<Timestamp>,
    ) -> Result<Vec<u64>> {
        let now = self.inner.clock.now();
        let candidates: Vec<_> = self
            .scheduled_snapshots()?
            .into_iter()
            .filter(|s| s.hold_mode == HoldMode::None && s.keep_until.is_none_or(|t| t <= now))
            .map(|s| (s.snapshot_id, s.created))
            .chain(planned.map(|at| (u64::MAX, at)))
            .collect();
        Ok(schedule.expired(&candidates))
    }

    /// Removes snapshots that are not needed ([`Self::not_needed`]), the oldest first and no more than
    /// `pace` allows, and adds their ids to `removed`.
    fn remove_expired(
        &self,
        schedule: &SnapshotSchedule,
        planned: Option<Timestamp>,
        pace: &mut Pace,
        removed: &mut Vec<u64>,
    ) -> Result<()> {
        for id in self.not_needed(schedule, planned)? {
            let Some(place) = pace.free(self.inner.clock.monotonic()) else {
                break;
            };
            match self.delete_snapshot(id) {
                Ok(()) => {
                    *place = Some(self.inner.clock.monotonic());
                    removed.push(id);
                }
                // Somebody else deleted it.
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::Stale) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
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
