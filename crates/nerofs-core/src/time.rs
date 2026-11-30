// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Time seam (ROADMAP A11, BACKLOG I-35).
//!
//! All NeroFS code reads time through a [`Clock`], so deterministic simulation tests can drive it.
//! [`SystemClock`] is the only implementation that touches the operating-system clocks;
//! `ManualClock` (feature `test-util`) is driven by tests. `crates/nerofs-core/clippy.toml`
//! forbids direct use of `std::time::SystemTime`/`Instant` in core.

use std::fmt;
use std::time::Duration;

const NANOS_PER_SEC: u32 = 1_000_000_000;

/// Wall-clock time in UTC: seconds since the Unix epoch plus nanoseconds. May be before 1970
/// (clients set such times).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    secs: i64,
    nanos: u32,
}

impl Timestamp {
    /// The Unix epoch.
    pub const UNIX_EPOCH: Self = Self { secs: 0, nanos: 0 };

    /// Returns `None` when `nanos` is 1 000 000 000 or more.
    #[must_use]
    pub const fn new(secs: i64, nanos: u32) -> Option<Self> {
        if nanos < NANOS_PER_SEC {
            Some(Self { secs, nanos })
        } else {
            None
        }
    }

    /// Whole seconds since the epoch (negative before 1970).
    #[must_use]
    pub const fn secs(self) -> i64 {
        self.secs
    }

    /// Nanoseconds within the second, always in `0..1_000_000_000`.
    #[must_use]
    pub const fn subsec_nanos(self) -> u32 {
        self.nanos
    }

    /// Builds a timestamp from nanoseconds since the epoch (covers years 1677 to 2262).
    #[must_use]
    pub const fn from_unix_nanos(nanos: i64) -> Self {
        let n = nanos as i128;
        Self {
            secs: n.div_euclid(NANOS_PER_SEC as i128) as i64,
            nanos: n.rem_euclid(NANOS_PER_SEC as i128) as u32,
        }
    }

    /// Nanoseconds since the epoch; exact for every representable timestamp.
    #[must_use]
    pub const fn as_unix_nanos(self) -> i128 {
        self.secs as i128 * NANOS_PER_SEC as i128 + self.nanos as i128
    }

    /// Builds a timestamp from any nanosecond count, or `None` outside the `i64` seconds range.
    fn from_i128_nanos(n: i128) -> Option<Self> {
        let secs = i64::try_from(n.div_euclid(i128::from(NANOS_PER_SEC))).ok()?;
        let nanos = u32::try_from(n.rem_euclid(i128::from(NANOS_PER_SEC))).ok()?;
        Some(Self { secs, nanos })
    }

    /// `self + d`, or `None` on overflow.
    #[must_use]
    pub fn checked_add(self, d: Duration) -> Option<Self> {
        let d = i128::try_from(d.as_nanos()).ok()?;
        Self::from_i128_nanos(self.as_unix_nanos().checked_add(d)?)
    }

    /// `self - d`, or `None` on overflow.
    #[must_use]
    pub fn checked_sub(self, d: Duration) -> Option<Self> {
        let d = i128::try_from(d.as_nanos()).ok()?;
        Self::from_i128_nanos(self.as_unix_nanos().checked_sub(d)?)
    }

    /// Converts an offset from the epoch as reported by `SystemTime::duration_since`:
    /// `Ok(d)` is `d` after the epoch, `Err(d)` is `d` before it. Saturates at the `i64` range.
    fn from_epoch_offset(offset: Result<Duration, Duration>) -> Self {
        let max = Self {
            secs: i64::MAX,
            nanos: NANOS_PER_SEC - 1,
        };
        let min = Self {
            secs: i64::MIN,
            nanos: 0,
        };
        match offset {
            Ok(d) => i128::try_from(d.as_nanos())
                .ok()
                .and_then(Self::from_i128_nanos)
                .unwrap_or(max),
            Err(d) => i128::try_from(d.as_nanos())
                .ok()
                .and_then(|n| Self::from_i128_nanos(-n))
                .unwrap_or(min),
        }
    }
}

impl fmt::Display for Timestamp {
    /// Signed decimal seconds since the epoch, for example `-0.000000001` for 1 ns before 1970.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.as_unix_nanos();
        let abs = n.unsigned_abs();
        let per_sec = u128::from(NANOS_PER_SEC);
        let sign = if n < 0 { "-" } else { "" };
        write!(f, "{sign}{}.{:09}", abs / per_sec, abs % per_sec)
    }
}

/// A point on a monotonic clock, in nanoseconds since the clock's own origin. Only comparable
/// with instants from the same clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonoInstant(u64);

impl MonoInstant {
    /// Wraps nanoseconds since the clock origin.
    #[must_use]
    pub const fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    /// Nanoseconds since the clock origin.
    #[must_use]
    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    /// Time elapsed since `earlier`, or zero if `earlier` is later.
    #[must_use]
    pub const fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }

    /// `self + d`, or `None` past about 584 years.
    #[must_use]
    pub fn checked_add(self, d: Duration) -> Option<Self> {
        let add = u64::try_from(d.as_nanos()).ok()?;
        self.0.checked_add(add).map(Self)
    }
}

/// Source of wall-clock and monotonic time.
pub trait Clock: Send + Sync + fmt::Debug {
    /// Current wall-clock time (may jump, including backwards).
    fn now(&self) -> Timestamp;
    /// Current monotonic time (never goes backwards).
    fn monotonic(&self) -> MonoInstant;
}

impl<C: Clock + ?Sized> Clock for std::sync::Arc<C> {
    fn now(&self) -> Timestamp {
        (**self).now()
    }

    fn monotonic(&self) -> MonoInstant {
        (**self).monotonic()
    }
}

impl<C: Clock + ?Sized> Clock for Box<C> {
    fn now(&self) -> Timestamp {
        (**self).now()
    }

    fn monotonic(&self) -> MonoInstant {
        (**self).monotonic()
    }
}

fn duration_nanos_saturating(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// The operating-system clocks. The only code in core that reads them.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::disallowed_types, reason = "the time seam itself")]
pub struct SystemClock {
    origin: std::time::Instant,
}

#[allow(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "the time seam itself"
)]
impl SystemClock {
    /// A clock whose monotonic origin is the moment of this call.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: std::time::Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "the time seam itself"
)]
impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_epoch_offset(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|before| before.duration()),
        )
    }

    fn monotonic(&self) -> MonoInstant {
        MonoInstant(duration_nanos_saturating(self.origin.elapsed()))
    }
}

#[cfg(any(test, feature = "test-util"))]
pub use manual::ManualClock;

#[cfg(any(test, feature = "test-util"))]
mod manual {
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
    use std::time::Duration;

    use super::{Clock, MonoInstant, Timestamp, duration_nanos_saturating};

    /// A clock driven by tests (feature `test-util`). Wall time is kept in `i64` nanoseconds
    /// (years 1677 to 2262).
    ///
    /// The two clocks are separate atomics: a reader on another thread can observe the
    /// monotonic step of [`ManualClock::advance`] before the wall step. Deterministic
    /// simulation drives it from one thread, where this cannot be seen.
    #[derive(Debug)]
    pub struct ManualClock {
        wall_nanos: AtomicI64,
        mono_nanos: AtomicU64,
    }

    impl ManualClock {
        /// A clock at wall time `start_unix_nanos` and monotonic time 0.
        #[must_use]
        pub const fn new(start_unix_nanos: i64) -> Self {
            Self {
                wall_nanos: AtomicI64::new(start_unix_nanos),
                mono_nanos: AtomicU64::new(0),
            }
        }

        /// Moves both clocks forward by `d` (saturating).
        pub fn advance(&self, d: Duration) {
            let n = duration_nanos_saturating(d);
            let wall_step = i64::try_from(n).unwrap_or(i64::MAX);
            // try_update with a closure that always returns Some cannot fail.
            let _ = self
                .mono_nanos
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |m| {
                    Some(m.saturating_add(n))
                });
            let _ = self
                .wall_nanos
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |w| {
                    Some(w.saturating_add(wall_step))
                });
        }

        /// Sets the wall clock (it may go backwards, as a real one can); monotonic time is
        /// unchanged.
        pub fn set_wall(&self, unix_nanos: i64) {
            self.wall_nanos.store(unix_nanos, Ordering::SeqCst);
        }
    }

    impl Clock for ManualClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_unix_nanos(self.wall_nanos.load(Ordering::SeqCst))
        }

        fn monotonic(&self) -> MonoInstant {
            MonoInstant::from_nanos(self.mono_nanos.load(Ordering::SeqCst))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Clock, ManualClock, MonoInstant, SystemClock, Timestamp};

    #[test]
    fn timestamp_rejects_out_of_range_nanos() {
        assert!(Timestamp::new(0, 999_999_999).is_some());
        assert!(Timestamp::new(0, 1_000_000_000).is_none());
    }

    #[test]
    fn timestamps_before_1970_normalise() {
        let t = Timestamp::from_unix_nanos(-1);
        assert_eq!((t.secs(), t.subsec_nanos()), (-1, 999_999_999));
        assert_eq!(t.as_unix_nanos(), -1);
        assert!(t < Timestamp::UNIX_EPOCH);
        let t = Timestamp::from_unix_nanos(-2_000_000_000);
        assert_eq!((t.secs(), t.subsec_nanos()), (-2, 0));
        assert_eq!(
            Timestamp::from_unix_nanos(i64::MIN).as_unix_nanos(),
            i128::from(i64::MIN)
        );
        assert_eq!(
            Timestamp::from_unix_nanos(i64::MAX).as_unix_nanos(),
            i128::from(i64::MAX)
        );
        assert_eq!(t.to_string(), "-2.000000000");
    }

    #[test]
    fn display_is_signed_decimal_seconds() {
        assert_eq!(Timestamp::from_unix_nanos(-1).to_string(), "-0.000000001");
        assert_eq!(
            Timestamp::from_unix_nanos(-1_500_000_000).to_string(),
            "-1.500000000"
        );
        assert_eq!(
            Timestamp::from_unix_nanos(1_500_000_000).to_string(),
            "1.500000000"
        );
        assert_eq!(Timestamp::UNIX_EPOCH.to_string(), "0.000000000");
    }

    #[test]
    fn epoch_offsets_convert_on_both_sides_of_1970() {
        let conv = |r: Result<Duration, Duration>| {
            let t = Timestamp::from_epoch_offset(r);
            (t.secs(), t.subsec_nanos())
        };
        assert_eq!(conv(Ok(Duration::ZERO)), (0, 0));
        assert_eq!(conv(Err(Duration::ZERO)), (0, 0));
        assert_eq!(conv(Ok(Duration::from_nanos(1))), (0, 1));
        assert_eq!(conv(Err(Duration::from_nanos(1))), (-1, 999_999_999));
        assert_eq!(conv(Ok(Duration::from_millis(1500))), (1, 500_000_000));
        assert_eq!(conv(Err(Duration::from_millis(1500))), (-2, 500_000_000));
        assert_eq!(conv(Ok(Duration::MAX)), (i64::MAX, 999_999_999));
        assert_eq!(conv(Err(Duration::MAX)), (i64::MIN, 0));
    }

    #[test]
    fn timestamp_checked_arithmetic() {
        let t = Timestamp::from_unix_nanos(-1);
        assert_eq!(
            t.checked_add(Duration::from_nanos(2)),
            Some(Timestamp::from_unix_nanos(1))
        );
        assert_eq!(
            Timestamp::UNIX_EPOCH.checked_sub(Duration::from_millis(1500)),
            Timestamp::new(-2, 500_000_000)
        );
        let max = Timestamp::new(i64::MAX, 999_999_999).unwrap();
        assert_eq!(max.checked_add(Duration::from_nanos(1)), None);
        let min = Timestamp::new(i64::MIN, 0).unwrap();
        assert_eq!(min.checked_sub(Duration::from_nanos(1)), None);
        // i64::MIN s + u64::MAX s lands exactly on the largest timestamp.
        assert_eq!(min.checked_add(Duration::MAX), Some(max));
    }

    #[test]
    fn shared_clocks_delegate() {
        let c = std::sync::Arc::new(ManualClock::new(7));
        let boxed: Box<dyn Clock> = Box::new(std::sync::Arc::clone(&c));
        c.advance(Duration::from_nanos(3));
        assert_eq!(boxed.now(), Timestamp::from_unix_nanos(10));
        assert_eq!(boxed.monotonic().as_nanos(), 3);
    }

    #[test]
    fn mono_instant_arithmetic() {
        let a = MonoInstant::from_nanos(10);
        let b = a.checked_add(Duration::from_nanos(5)).unwrap();
        assert_eq!(b.as_nanos(), 15);
        assert_eq!(b.saturating_duration_since(a), Duration::from_nanos(5));
        assert_eq!(a.saturating_duration_since(b), Duration::ZERO);
        assert_eq!(
            MonoInstant::from_nanos(u64::MAX).checked_add(Duration::from_nanos(1)),
            None
        );
        assert_eq!(a.checked_add(Duration::MAX), None);
    }

    #[test]
    fn manual_clock_advances_wall_and_monotonic_together() {
        let c = ManualClock::new(1_700_000_000_000_000_000);
        let (w0, m0) = (c.now(), c.monotonic());
        c.advance(Duration::from_millis(1500));
        assert_eq!(c.now().as_unix_nanos() - w0.as_unix_nanos(), 1_500_000_000);
        assert_eq!(
            c.monotonic().saturating_duration_since(m0),
            Duration::from_millis(1500)
        );
    }

    #[test]
    fn manual_clock_wall_may_jump_back_but_monotonic_does_not() {
        let c = ManualClock::new(5_000);
        c.advance(Duration::from_nanos(10));
        let m = c.monotonic();
        c.set_wall(-5_000);
        assert_eq!(c.now(), Timestamp::from_unix_nanos(-5_000));
        assert_eq!(c.monotonic(), m);
        c.advance(Duration::MAX);
        assert_eq!(c.monotonic().as_nanos(), u64::MAX);
    }

    #[test]
    fn system_clock_is_sane() {
        let c = SystemClock::new();
        let m1 = c.monotonic();
        let m2 = c.monotonic();
        assert!(m2 >= m1);
        // after 2026-01-01 and before 2262
        assert!(c.now().secs() > 1_767_225_600);
    }
}
