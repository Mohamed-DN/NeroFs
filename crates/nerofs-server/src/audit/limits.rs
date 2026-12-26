// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Nobody pushes a deletion out of the record with a million events of their own: a day may fill only a part of it, and
//! one user or one address only a part of that. Beyond it events are counted by folder, user and address.
//!
//! What deletes or replaces something that was there has a part of its own, which the noise of the others cannot use up.
//! Both parts and the counts together are less than half of the record, so two whole days fit into it whatever happens.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::IpAddr;

use nerofs_core::audit::EventKind;
use nerofs_core::id::InodeId;
use nerofs_core::time::Timestamp;
use nerofs_vfs::Gone;

use super::tally::Counted;
use super::{FullPlace, Pending, Record};

const DAY: i64 = 86_400;
/// What somebody made so short a time ago is their own noise.
const FRESH: i64 = 3600;
/// So many users, and as many addresses, are told apart. The others share one part.
const MOST: usize = 4096;
/// So many old files and folders that were renamed are remembered for a day.
const MOST_MOVED: usize = 65_536;
/// So many folders get a line of their own each time the counts are written,
const MOST_FOLDERS: usize = 64;
/// and so many lines tell users and addresses apart.
const MOST_LINES: usize = 128;

/// Bytes of one class that were written today.
#[derive(Debug)]
struct Part {
    /// All of them may be so many.
    most: u64,
    all: u64,
    users: Shares<u32>,
    addresses: Shares<IpAddr>,
}

#[derive(Debug)]
struct Shares<K> {
    each: HashMap<K, u64>,
    /// Of all who came when there were too many.
    others: u64,
}

impl<K: Hash + Eq> Shares<K> {
    fn new() -> Self {
        Self {
            each: HashMap::new(),
            others: 0,
        }
    }

    fn of(&mut self, key: K) -> &mut u64 {
        if self.each.len() >= MOST && !self.each.contains_key(&key) {
            return &mut self.others;
        }
        self.each.entry(key).or_default()
    }
}

impl Part {
    fn new(most: u64) -> Self {
        Self {
            most,
            all: 0,
            users: Shares::new(),
            addresses: Shares::new(),
        }
    }

    /// Takes `len` bytes if they fit. One user and one address may have half of it all.
    fn takes(&mut self, uid: u32, address: IpAddr, len: u64) -> bool {
        let user = self.users.of(uid);
        let address = self.addresses.of(address);
        let fits = |used: u64, most: u64| used.saturating_add(len) <= most;
        let half = self.most / 2;
        if !(fits(self.all, self.most) && fits(*user, half) && fits(*address, half)) {
            return false;
        }
        for used in [&mut self.all, user, address] {
            *used = used.saturating_add(len);
        }
        true
    }
}

/// How much of one record was filled today.
#[derive(Debug)]
pub(super) struct Day {
    record: Record,
    /// The size that the record may have.
    size: u64,
    day: i64,
    any: Part,
    /// Deleting and replacing what was there.
    old: Part,
    /// Bytes of the counts.
    counts: u64,
    moved: HashSet<InodeId>,
    /// `old` did not suffice.
    crowded: bool,
}

impl Day {
    pub(super) fn new(record: Record, size: u64) -> Self {
        // Nothing in the other record belongs to `old`.
        let any = match record {
            Record::Changes => size / 8,
            Record::Rest => size / 4,
        };
        Self {
            record,
            size,
            day: i64::MIN,
            any: Part::new(any),
            old: Part::new(size / 4),
            counts: 0,
            moved: HashSet::new(),
            crowded: false,
        }
    }

    /// A new day has all its room again.
    pub(super) fn begin(&mut self, now: Timestamp) {
        let day = now.secs().div_euclid(DAY);
        if day != self.day {
            *self = Self {
                day,
                ..Self::new(self.record, self.size)
            };
        }
    }

    /// Whether `e`, which takes `len` bytes, is recorded by itself. It counts then.
    pub(super) fn takes(&mut self, e: &Pending, len: u64) -> bool {
        let old = self.touches_what_was_there(e);
        let part = if old { &mut self.old } else { &mut self.any };
        let fits = part.takes(e.who.uid, e.who.address, len);
        self.crowded |= old && !fits;
        fits
    }

    /// The same for a summary.
    pub(super) fn takes_summary(&mut self, c: &Counted, len: u64) -> bool {
        self.any.takes(c.same.uid, c.same.address, len)
    }

    /// Counts are always written, but less often when they need too much.
    pub(super) fn counted(&mut self, len: u64) {
        self.counts = self.counts.saturating_add(len);
    }

    pub(super) const fn has_many_counts(&self) -> bool {
        self.counts > self.size / 32
    }

    /// So much that was there was deleted or replaced today that some of it is only counted.
    pub(super) const fn is_crowded(&self) -> bool {
        self.crowded
    }

    /// Deleting or replacing something that the same user did not make in the last hour, or renaming it for the first
    /// time today.
    fn touches_what_was_there(&mut self, e: &Pending) -> bool {
        let old = |g: &Gone| g.uid != e.who.uid || !is_fresh(g.btime, e.at);
        match e.kind {
            EventKind::Deleted | EventKind::FolderDeleted => e.before.as_ref().is_some_and(old),
            EventKind::Renamed => {
                e.replaced.as_ref().is_some_and(old)
                    || e.before
                        .as_ref()
                        .filter(|g| old(g) && self.moved.len() < MOST_MOVED)
                        .is_some_and(|g| self.moved.insert(g.ino))
            }
            _ => false,
        }
    }
}

fn is_fresh(made: Timestamp, now: Timestamp) -> bool {
    (0..FRESH).contains(&now.secs().saturating_sub(made.secs()))
}

/// Events of one kind that are only counted.
#[derive(Debug, Clone)]
pub(super) struct Together {
    pub(super) kind: EventKind,
    pub(super) what: Option<EventKind>,
    /// `None`: in several folders.
    pub(super) folder: Option<InodeId>,
    /// `None`: several users.
    pub(super) who: Option<(u32, IpAddr)>,
    pub(super) count: u64,
    pub(super) bytes: u64,
    pub(super) since: Timestamp,
    pub(super) last: Timestamp,
    /// The first name and the last one.
    pub(super) names: [Option<FullPlace>; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    kind: EventKind,
    what: Option<EventKind>,
    folder: Option<InodeId>,
    who: Option<(u32, IpAddr)>,
}

/// The counts since they were last written.
#[derive(Debug, Default)]
pub(super) struct Counts(HashMap<Key, Together>);

impl Counts {
    pub(super) fn add(&mut self, e: &Pending) {
        let place = e.place.as_ref();
        let key = Key {
            kind: e.kind,
            what: e.what,
            folder: place.map(|p| p.folder),
            who: Some((e.who.uid, e.who.address)),
        };
        self.count(key, place, 1, e.bytes, (e.at, e.at));
    }

    pub(super) fn add_summary(&mut self, c: &Counted) {
        let key = Key {
            kind: c.same.kind,
            what: c.same.what,
            folder: None,
            who: Some((c.same.uid, c.same.address)),
        };
        self.count(key, None, c.count, c.bytes, (c.since, c.last));
    }

    fn count(
        &mut self,
        mut key: Key,
        place: Option<&FullPlace>,
        count: u64,
        bytes: u64,
        (since, last): (Timestamp, Timestamp),
    ) {
        if self.0.len() >= MOST_FOLDERS && !self.0.contains_key(&key) {
            key.folder = None;
        }
        if self.0.len() >= MOST_LINES && !self.0.contains_key(&key) {
            key.who = None;
        }
        let name = key.folder.and(place);
        let t = self.0.entry(key).or_insert_with(|| Together {
            kind: key.kind,
            what: key.what,
            folder: key.folder,
            who: key.who,
            count: 0,
            bytes: 0,
            since,
            last,
            names: [name.cloned(), None],
        });
        if t.count > 0 {
            t.names[1] = name.cloned();
        }
        t.count = t.count.saturating_add(count);
        t.bytes = t.bytes.saturating_add(bytes);
        t.since = t.since.min(since);
        t.last = t.last.max(last);
    }

    pub(super) fn take(&mut self) -> Vec<Together> {
        std::mem::take(&mut self.0).into_values().collect()
    }

    pub(super) fn forget_names(&mut self) {
        for t in self.0.values_mut() {
            t.names = [None, None];
        }
    }
}
