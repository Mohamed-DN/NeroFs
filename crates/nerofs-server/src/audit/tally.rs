// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Reads, writes and refusals come by the thousand. The first of each kind for a person and a file is recorded at once,
//! the others as one summary when nothing came for a while, or after an hour.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::audit::EventKind;
use nerofs_core::id::InodeId;
use nerofs_core::time::{MonoInstant, Timestamp};
use nerofs_nfs::recorded::Actor;

/// What is counted together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Same {
    pub(super) kind: EventKind,
    pub(super) what: Option<EventKind>,
    pub(super) uid: u32,
    pub(super) address: std::net::IpAddr,
    pub(super) thing: Thing,
}

/// A file or folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Thing {
    Inode(InodeId),
    /// A name that led nowhere: its folder and a keyed hash.
    Name(InodeId, u64),
}

/// Calls after the first one.
#[derive(Debug, Clone)]
pub(super) struct Counted {
    pub(super) who: Arc<Actor>,
    pub(super) same: Same,
    /// The number of the first event in the queue.
    pub(super) first: u64,
    pub(super) reason: Option<u32>,
    pub(super) count: u64,
    pub(super) bytes: u64,
    /// When the first and the last of `count` were.
    pub(super) since: Timestamp,
    pub(super) last: Timestamp,
    began: MonoInstant,
    used: MonoInstant,
}

/// What came of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Seen {
    /// The first of its kind: record it, and tell its number with [`Tally::began`].
    First,
    /// Counted. The first one has this number.
    Again(u64),
    /// Too many things at once: counted without saying of what.
    Overflow,
}

/// So many files and persons are told apart.
const MOST: usize = 16_384;
/// Above so many, summaries are written sooner.
const CROWDED: usize = MOST / 2;

/// When a summary is written.
#[derive(Debug, Clone, Copy)]
pub(super) struct Pauses {
    /// After so long without a call.
    pub(super) quiet: Duration,
    /// The same when there are many.
    pub(super) crowded: Duration,
    /// After so long at the latest.
    pub(super) longest: Duration,
}

#[derive(Debug, Default)]
pub(super) struct Tally {
    open: HashMap<Same, Counted>,
    overflow: HashMap<(EventKind, Option<EventKind>), (u64, u64)>,
}

impl Tally {
    /// Whether the next call of this kind is only counted.
    pub(super) fn has(&self, same: &Same) -> bool {
        self.open.contains_key(same)
    }

    pub(super) fn count(
        &mut self,
        who: &Arc<Actor>,
        same: &Same,
        reason: Option<u32>,
        bytes: u64,
        (now, mono): (Timestamp, MonoInstant),
    ) -> Seen {
        if let Some(c) = self.open.get_mut(same) {
            if c.count == 0 {
                c.since = now;
            }
            c.count = c.count.saturating_add(1);
            c.bytes = c.bytes.saturating_add(bytes);
            (c.last, c.used) = (now, mono);
            return Seen::Again(c.first);
        }
        if self.open.len() >= MOST {
            let (count, sum) = self.overflow.entry((same.kind, same.what)).or_default();
            *count = count.saturating_add(1);
            *sum = sum.saturating_add(bytes);
            return Seen::Overflow;
        }
        self.open.insert(
            same.clone(),
            Counted {
                who: Arc::clone(who),
                same: same.clone(),
                first: 0,
                reason,
                count: 0,
                bytes: 0,
                since: now,
                last: now,
                began: mono,
                used: mono,
            },
        );
        Seen::First
    }

    pub(super) fn began(&mut self, same: &Same, number: u64) {
        if let Some(c) = self.open.get_mut(same) {
            c.first = number;
        }
    }

    pub(super) fn is_crowded(&self) -> bool {
        self.open.len() > CROWDED
    }

    /// The summaries that are due, all of them with `None`. Things that rest are forgotten, so their next call is a
    /// first one again.
    pub(super) fn due(&mut self, now: Option<MonoInstant>, pauses: Pauses) -> Vec<Counted> {
        let quiet = if self.is_crowded() {
            pauses.crowded
        } else {
            pauses.quiet
        };
        let mut out = Vec::new();
        self.open.retain(|_, c| {
            let rests = now.is_none_or(|n| n.saturating_duration_since(c.used) >= quiet);
            let long = now.is_some_and(|n| n.saturating_duration_since(c.began) >= pauses.longest);
            if (rests || long) && c.count > 0 {
                out.push(c.clone());
            }
            if long && let Some(n) = now {
                (c.count, c.bytes, c.began) = (0, 0, n);
            }
            !rests
        });
        out
    }

    /// What was counted without saying of what: kind, kind of what was refused, calls, bytes.
    pub(super) fn overflow(&mut self) -> Vec<(EventKind, Option<EventKind>, u64, u64)> {
        let all = std::mem::take(&mut self.overflow);
        all.into_iter()
            .map(|((kind, what), (count, bytes))| (kind, what, count, bytes))
            .collect()
    }
}
