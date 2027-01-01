// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Who comes near a limit, and whether the default of `[dataset.default_limits]` holds for everybody
//! (`plan/phase-3/WP-3-LIMITS.md`). The engine keeps the limits; this only looks and tells.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::{Mutex, PoisonError};

use nerofs_core::Result;
use nerofs_core::config::{Config, DatasetConfig, DefaultLimitsConfig};
use nerofs_metadata::schema::{QuotaLimits, QuotaSubject};
use nerofs_vfs::vfs::{QuotaStatus, UserDefaults};

/// Limits that are read at once. Changes wait meanwhile.
const PAGE: usize = 256;
/// How many are named. An alert has little room, and `nerofs quota list` shows all.
const NAMED: usize = 5;
const GIB: u128 = 1 << 30;

/// What holds for the users of one dataset.
#[derive(Debug, Default)]
pub(crate) struct Rules {
    pub(crate) defaults: Option<UserDefaults>,
    /// Each limit is that of a space: its deleted files count until the room is needed, so a healthy one
    /// rests near nine tenths.
    spaces: bool,
    /// Set when the dataset closes. Whoever holds it uses the dataset.
    closing: Mutex<bool>,
}

/// What a look at the limits found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LimitsSample {
    /// Those near a limit, the nearest first, with the used part in percent.
    pub near: Vec<(QuotaSubject, u128)>,
    /// Those that are far enough away to begin no alert and too near to end one.
    pub nearly: Vec<(QuotaSubject, u128)>,
    /// Whether the numbers are those of spaces.
    pub spaces: bool,
    /// Nothing is counted although there is a default, so nobody has a limit.
    pub not_counting: bool,
    /// Users that many people write as, without a limit of their own where others have the default.
    pub shared: Vec<u32>,
}

impl LimitsSample {
    /// Whether the default leaves somebody out.
    #[must_use]
    pub const fn has_gap(&self) -> bool {
        self.not_counting || !self.shared.is_empty()
    }

    /// Who is near a limit and what to do, or `None` if nobody is.
    pub(crate) fn explain_near(&self, dataset: &str) -> Option<(String, String)> {
        let found = if self.near.is_empty() {
            &self.nearly
        } else {
            &self.near
        };
        let mut who = String::new();
        for (subject, percent) in found.iter().take(NAMED) {
            let sep = if who.is_empty() { "" } else { ", " };
            // Writing to a String cannot fail.
            let _ = match subject {
                QuotaSubject::Dataset => write!(who, "{sep}all together ({percent} %)"),
                QuotaSubject::User(id) if self.spaces => {
                    write!(who, "{sep}the space with number {id} ({percent} %)")
                }
                QuotaSubject::User(id) => write!(who, "{sep}user {id} ({percent} %)"),
                QuotaSubject::Group(id) => write!(who, "{sep}group {id} ({percent} %)"),
            };
        }
        if who.is_empty() {
            return None;
        }
        let more = found.len().saturating_sub(NAMED);
        if more > 0 {
            let _ = write!(who, " and {more} more");
        }
        let step = if self.spaces {
            "Everything still works; at the limit nothing new can be saved there. Which space it is and what it uses: \
             sudo nerofs space list. Its owner can delete files, or give it more: sudo nerofs space limit"
                .to_owned()
        } else {
            format!(
                "Everything still works; at the limit they can save nothing more. Who uses what: sudo nerofs quota list \
                 {dataset}. They can delete files, or give them more: sudo nerofs quota set {dataset}"
            )
        };
        Some((format!("nearly at the limit: {who}"), step))
    }

    /// Whom the default leaves out and what to do, or `None` if it holds for everybody.
    pub(crate) fn explain_gap(&self, dataset: &str) -> Option<(String, String)> {
        if self.not_counting {
            return Some((
                "nobody has the limits of [dataset.default_limits] now, because what people use could not be counted"
                    .to_owned(),
                format!(
                    "The server tries again every few minutes. The reason is in its log (journalctl -u nerofs); by \
                     hand: sudo nerofs quota on {dataset}"
                ),
            ));
        }
        let first = self.shared.first()?;
        let named: Vec<_> = self.shared.iter().take(NAMED).map(u32::to_string).collect();
        let more = self.shared.len().saturating_sub(NAMED);
        let more = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        Some((
            format!(
                "the limits of [dataset.default_limits] leave out user {}{more}: an export with all_squash makes \
                 everybody that one user, so they would all share one person's limit",
                named.join(", ")
            ),
            format!(
                "Give that user limits for all of them together, for example: sudo nerofs quota set {dataset} --user \
                 {first} --space 500GB --files 5000000"
            ),
        ))
    }
}

/// `[dataset.default_limits]` for the engine.
fn engine_limits(config: &DefaultLimitsConfig) -> QuotaLimits {
    QuotaLimits {
        bytes: config.space_gib.map(|n| u128::from(n) * GIB),
        inodes: config.files,
    }
}

/// The part that is used, and whether that is near (`Some(true)`) or nearly so.
fn judge(used: u128, limit: u128, spaces: bool) -> (u128, Option<bool>) {
    let percent = used.saturating_mul(100).checked_div(limit).unwrap_or(0);
    // A limit of nothing was set to stop somebody.
    if limit == 0 {
        return (percent, None);
    }
    let (begin, end) = if spaces {
        // The bridge makes room when less than a tenth is free, 20 GiB at most. Half of that is early enough.
        let free = limit.saturating_sub(used);
        let less_than = |part: u128, most: u128| free < (limit * part / 100).min(most);
        (less_than(5, 10 * GIB), less_than(7, 14 * GIB))
    } else {
        let above = |part: u128| used.saturating_mul(100) > limit.saturating_mul(part);
        (above(90), above(85))
    };
    (percent, end.then_some(begin))
}

/// The worse of space and files for one.
fn judge_status(q: &QuotaStatus, spaces: bool) -> Option<(bool, u128)> {
    let limits = q.in_force();
    let bytes = limits.bytes.map(|l| judge(q.usage.bytes, l, spaces));
    // Files of a space have no reserve in gigabytes, but the same part of them is free.
    let files = limits
        .inodes
        .map(|l| judge(u128::from(q.usage.inodes), u128::from(l), spaces));
    [bytes, files]
        .into_iter()
        .flatten()
        .filter_map(|(percent, near)| near.map(|n| (n, percent)))
        .max()
}

impl Rules {
    /// What `config` says for `dataset`.
    pub(crate) fn new(config: &Config, dataset: &DatasetConfig) -> Self {
        let exports = config.exports.iter();
        let shared: BTreeSet<u32> = exports
            .filter(|e| e.dataset == dataset.name && e.all_squash)
            .map(|e| e.anon_uid)
            .collect();
        Self {
            defaults: dataset.default_limits.as_ref().map(|d| UserDefaults {
                limits: engine_limits(d),
                shared,
            }),
            spaces: config
                .spaces
                .as_ref()
                .is_some_and(|s| s.dataset == dataset.name),
            closing: Mutex::new(false),
        }
    }

    /// Runs `f`, which uses the dataset, or returns `None` if it closes.
    fn with<T>(&self, f: impl FnOnce() -> T) -> Option<T> {
        let closing = self.closing.lock().unwrap_or_else(PoisonError::into_inner);
        (!*closing).then(f)
    }

    /// Waits until nobody looks any more; nobody begins again.
    pub(crate) fn stop(&self) {
        *self.closing.lock().unwrap_or_else(PoisonError::into_inner) = true;
    }

    /// Looks at everybody who has a limit. `None` if the dataset is closed. It can wait for the disk.
    ///
    /// # Errors
    ///
    /// As `counts` and `list`.
    pub(crate) fn look(
        &self,
        counts: impl Fn() -> Option<Result<bool>>,
        list: impl Fn(Option<QuotaSubject>, usize) -> Option<Result<Vec<QuotaStatus>>>,
    ) -> Result<Option<LimitsSample>> {
        let mut found = LimitsSample {
            spaces: self.spaces,
            ..LimitsSample::default()
        };
        match self.with(&counts).flatten().transpose()? {
            None => return Ok(None),
            Some(false) => {
                found.not_counting = self.defaults.is_some();
                return Ok(Some(found));
            }
            Some(true) => {}
        }
        let mut missing = self.defaults.as_ref().map_or_else(BTreeSet::new, |d| {
            d.shared.iter().copied().filter(|u| *u != 0).collect()
        });
        let mut after = None;
        loop {
            let Some(page) = self.with(|| list(after, PAGE)).flatten().transpose()? else {
                return Ok(None);
            };
            for q in &page {
                if let (QuotaSubject::User(uid), Some(d)) = (q.subject, &self.defaults) {
                    let space = d.limits.bytes.is_none() || q.limits.bytes.is_some();
                    let files = d.limits.inodes.is_none() || q.limits.inodes.is_some();
                    if space && files {
                        missing.remove(&uid);
                    }
                }
                match judge_status(q, self.spaces) {
                    Some((true, percent)) => found.near.push((q.subject, percent)),
                    Some((false, percent)) => found.nearly.push((q.subject, percent)),
                    None => {}
                }
            }
            after = page.last().map(|q| q.subject);
            if page.len() < PAGE {
                break;
            }
        }
        for who in [&mut found.near, &mut found.nearly] {
            who.sort_by_key(|(subject, percent)| (std::cmp::Reverse(*percent), *subject));
        }
        found.shared = missing.into_iter().collect();
        Ok(Some(found))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use nerofs_metadata::schema::QuotaUsage;

    use super::*;

    fn status(subject: QuotaSubject, used: u128, limit: Option<u128>) -> QuotaStatus {
        QuotaStatus {
            subject,
            usage: QuotaUsage {
                bytes: used,
                inodes: 1,
            },
            limits: QuotaLimits {
                bytes: limit,
                inodes: None,
            },
            default: QuotaLimits::default(),
        }
    }

    fn look(rules: &Rules, all: &[QuotaStatus]) -> LimitsSample {
        let list = |after: Option<QuotaSubject>, n: usize| {
            let rest = all.iter().filter(|q| after.is_none_or(|a| q.subject > a));
            Some(Ok(rest.take(n).copied().collect()))
        };
        rules.look(|| Some(Ok(true)), list).unwrap().unwrap()
    }

    #[test]
    fn a_user_is_near_above_ninety_percent_and_away_from_eighty_five() {
        let near = |used| judge(used, 1000, false).1;
        assert_eq!(near(900), Some(false));
        assert_eq!(near(901), Some(true));
        assert_eq!(near(851), Some(false));
        assert_eq!(near(850), None);
        assert_eq!(near(5000), Some(true));
        // Somebody was stopped on purpose.
        assert_eq!(judge(5, 0, false).1, None);
        assert_eq!(judge(u128::MAX, 10, false).1, Some(true));
    }

    #[test]
    fn a_space_rests_near_nine_tenths_without_a_notice() {
        let near = |free: u128, limit: u128| judge(limit - free, limit, true).1;
        // Small: the part decides.
        assert_eq!(near(8 * GIB, 100 * GIB), None);
        assert_eq!(near(6 * GIB, 100 * GIB), Some(false));
        assert_eq!(near(5 * GIB, 100 * GIB), Some(false));
        assert_eq!(near(5 * GIB - 1, 100 * GIB), Some(true));
        // Large: 20 GiB stay free when all is well.
        assert_eq!(near(20 * GIB, 2000 * GIB), None);
        assert_eq!(near(14 * GIB - 1, 2000 * GIB), Some(false));
        assert_eq!(near(10 * GIB - 1, 2000 * GIB), Some(true));
    }

    #[test]
    fn everybody_is_looked_at_and_the_nearest_comes_first() {
        let mut all: Vec<_> = (1..=600)
            .map(|uid| status(QuotaSubject::User(uid), 10, Some(100)))
            .collect();
        all[255].usage.bytes = 95;
        all[256].usage.bytes = 99;
        all[599].usage.bytes = 88;
        let found = look(&Rules::default(), &all);
        let user = QuotaSubject::User;
        assert_eq!(found.near, [(user(257), 99), (user(256), 95)]);
        assert_eq!(found.nearly, [(user(600), 88)]);
        let (message, step) = found.explain_near("main").unwrap();
        assert_eq!(
            message,
            "nearly at the limit: user 257 (99 %), user 256 (95 %)"
        );
        assert!(step.contains("sudo nerofs quota set main"), "{step}");
        assert!(!found.has_gap());
        assert_eq!(found.explain_gap("main"), None);
    }

    #[test]
    fn many_are_counted_and_not_all_named() {
        let all: Vec<_> = (1..=9)
            .map(|gid| status(QuotaSubject::Group(gid), 100, Some(100)))
            .collect();
        let (message, _) = look(&Rules::default(), &all).explain_near("main").unwrap();
        assert!(message.ends_with("group 5 (100 %) and 4 more"), "{message}");
    }

    #[test]
    fn a_user_that_many_share_needs_a_limit_of_its_own() {
        let both = QuotaLimits {
            bytes: Some(100),
            inodes: Some(10),
        };
        let rules = Rules {
            defaults: Some(UserDefaults {
                limits: both,
                shared: [7, 8].into(),
            }),
            ..Rules::default()
        };
        let mut seven = status(QuotaSubject::User(7), 10, Some(1000));
        // Half of it is not enough.
        assert_eq!(look(&rules, &[seven]).shared, [7, 8]);
        seven.limits.inodes = Some(5);
        let found = look(&rules, &[seven]);
        assert_eq!(found.shared, [8]);
        assert!(found.has_gap());
        let (message, step) = found.explain_gap("main").unwrap();
        assert!(message.contains("leave out user 8:"), "{message}");
        assert!(step.contains("quota set main --user 8"), "{step}");
    }

    #[test]
    fn without_counting_there_is_a_gap_only_with_a_default() {
        let off = |rules: &Rules| {
            let none = |_: Option<QuotaSubject>, _: usize| None;
            rules.look(|| Some(Ok(false)), none).unwrap().unwrap()
        };
        assert!(!off(&Rules::default()).has_gap());
        let rules = Rules {
            defaults: Some(UserDefaults::default()),
            ..Rules::default()
        };
        assert!(off(&rules).has_gap());
        assert!(
            off(&rules)
                .explain_gap("main")
                .unwrap()
                .1
                .contains("quota on main")
        );
        // Nobody looks at a dataset that closes.
        rules.stop();
        let list = |_: Option<QuotaSubject>, _: usize| Some(Ok(Vec::new()));
        assert_eq!(rules.look(|| Some(Ok(true)), list).unwrap(), None);
    }
}
