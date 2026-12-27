// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Alerts that an owner has put aside: they know, and a new one is not lost beside it. It stays in sight with its last
//! day, and comes back by itself then, or as soon as it gets worse. The server is not told: it goes on as before.

use serde::{Deserialize, Serialize};

use crate::model::{Alert, Dataset, Severity, Time};

const DAY: i64 = 86_400;
/// What can wait. Never a disk that breaks, data that is damaged, or something that this page does not know.
const CAN_WAIT: [&str; 4] = [
    "backup-unknown",
    "backup-late",
    "backup-incomplete",
    "disk-low",
];

/// For how many days at most. A late backup gets worse by itself with each day, so it waits less.
#[must_use]
pub fn days(code: &str) -> i64 {
    if code == "backup-late" { 7 } else { 30 }
}

/// An alert that waits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Aside {
    /// The dataset that it is about.
    pub dataset: String,
    /// Its code.
    pub code: String,
    /// How bad it was.
    pub severity: Severity,
    /// The free space of the fullest disk then, if it is about that.
    pub free: Option<u64>,
    /// Who did it.
    pub by: String,
    /// When it comes back.
    pub until: Time,
}

fn free(d: &Dataset, code: &str) -> Option<u64> {
    let all = [d.data, d.journal, d.metadata];
    let least = all.into_iter().flatten().map(|r| r.free).min();
    least.filter(|_| code == "disk-low")
}

/// Whether it can wait at all.
#[must_use]
pub fn can_wait(a: &Alert) -> bool {
    CAN_WAIT.contains(&a.code.as_str()) && a.severity != Severity::Urgent
}

impl Aside {
    /// Puts `a` aside; `None` if it cannot wait.
    #[must_use]
    pub fn new(d: &Dataset, a: &Alert, by: &str, now: Time) -> Option<Self> {
        can_wait(a).then(|| Self {
            dataset: d.name.clone(),
            code: a.code.clone(),
            severity: a.severity,
            free: free(d, &a.code),
            by: by.to_owned(),
            until: now + days(&a.code) * DAY,
        })
    }

    /// Whether it is over, also if the clock was turned back since. What the server said last can be a little older
    /// than the moment in which somebody pressed the button.
    #[must_use]
    pub fn is_over(&self, now: Time) -> bool {
        self.until <= now || self.until - now > days(&self.code) * DAY + 3600
    }

    /// Whether `a` still waits: it is this alert, in time, and not worse than it was.
    #[must_use]
    pub fn holds(&self, d: &Dataset, a: &Alert, now: Time) -> bool {
        // A quarter less free space than then is worse.
        let worse = match (self.free, free(d, &a.code)) {
            (Some(then), Some(now)) => now < then - then / 4,
            (None, None) => false,
            _ => true,
        };
        self.dataset == d.name
            && self.code == a.code
            && can_wait(a)
            && a.severity >= self.severity
            && !worse
            && !self.is_over(now)
    }
}
