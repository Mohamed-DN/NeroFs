// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Reads, writes and refusals come by the thousand. The first of each kind for a person and a file is recorded at once,
//! the others as one summary when nothing came for a while, or after an hour.
//!
//! There is only so much room. Who needs more than their share has their own oldest entry written and closed for it, so
//! nobody takes the place of somebody else, and no call is ever without a name.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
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
    pub(super) address: IpAddr,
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
    /// Lower for older entries.
    turn: u64,
}

/// What came of a call.
#[derive(Debug)]
pub(super) enum Seen {
    /// The first of its kind: record it, and tell its number with [`Tally::began`]. An older entry may have made room; its
    /// summary comes before.
    First(Option<Counted>),
    /// Counted. The first one has this number.
    Again(u64),
}

/// So many files and persons are told apart,
const MOST: usize = 16_384;
/// of one user so many,
const MOST_OF_USER: usize = MOST / 4;
/// and from one address so many.
const MOST_OF_ADDRESS: usize = MOST / 2;

/// When a summary is written.
#[derive(Debug, Clone, Copy)]
pub(super) struct Pauses {
    /// After so long without a call.
    pub(super) quiet: Duration,
    /// After so long at the latest.
    pub(super) longest: Duration,
}

#[derive(Debug, Default)]
pub(super) struct Tally {
    open: HashMap<Same, Counted>,
    turns: BTreeMap<u64, Same>,
    users: HashMap<u32, BTreeSet<u64>>,
    addresses: HashMap<IpAddr, BTreeSet<u64>>,
    next: u64,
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
        let left = self.make_room(same);
        let turn = self.next;
        self.next += 1;
        self.turns.insert(turn, same.clone());
        self.users.entry(same.uid).or_default().insert(turn);
        self.addresses.entry(same.address).or_default().insert(turn);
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
                turn,
            },
        );
        Seen::First(left.filter(|c| c.count > 0))
    }

    /// Takes out the oldest entry of whoever has too many.
    fn make_room(&mut self, same: &Same) -> Option<Counted> {
        let oldest = |of: Option<&BTreeSet<u64>>, most| {
            of.filter(|t| t.len() >= most)
                .and_then(BTreeSet::first)
                .copied()
        };
        let turn = oldest(self.users.get(&same.uid), MOST_OF_USER)
            .or_else(|| oldest(self.addresses.get(&same.address), MOST_OF_ADDRESS))
            .or_else(|| {
                let first = self.turns.first_key_value();
                first
                    .filter(|_| self.turns.len() >= MOST)
                    .map(|(turn, _)| *turn)
            })?;
        self.remove(turn)
    }

    fn remove(&mut self, turn: u64) -> Option<Counted> {
        fn leave<K: std::hash::Hash + Eq>(all: &mut HashMap<K, BTreeSet<u64>>, key: &K, turn: u64) {
            if let Some(turns) = all.get_mut(key) {
                turns.remove(&turn);
                if turns.is_empty() {
                    all.remove(key);
                }
            }
        }
        let same = self.turns.remove(&turn)?;
        leave(&mut self.users, &same.uid, turn);
        leave(&mut self.addresses, &same.address, turn);
        self.open.remove(&same)
    }

    /// The first event has this number, 0 if there was no room for it. Then the next call is a first one again.
    pub(super) fn began(&mut self, same: &Same, number: u64) {
        let Some(c) = self.open.get_mut(same) else {
            return;
        };
        c.first = number;
        if number == 0 {
            let turn = c.turn;
            self.remove(turn);
        }
    }

    /// The summaries that are due, all of them with `None`. Things that rest are forgotten, so their next call is a
    /// first one again.
    pub(super) fn due(&mut self, now: Option<MonoInstant>, pauses: Pauses) -> Vec<Counted> {
        let mut out = Vec::new();
        let mut resting = Vec::new();
        for c in self.open.values_mut() {
            let rests = now.is_none_or(|n| n.saturating_duration_since(c.used) >= pauses.quiet);
            let long = now.is_some_and(|n| n.saturating_duration_since(c.began) >= pauses.longest);
            if (rests || long) && c.count > 0 {
                out.push(c.clone());
            }
            if rests {
                resting.push(c.turn);
            } else if long && let Some(n) = now {
                (c.count, c.bytes, c.began) = (0, 0, n);
            }
        }
        for turn in resting {
            self.remove(turn);
        }
        out.sort_unstable_by_key(|c| c.turn);
        out
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.open.len()
    }
}
