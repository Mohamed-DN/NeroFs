// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Nobody hides a deletion behind a million events of their own: a day may fill only a part of the record, and one user or
//! one address only a part of that. Beyond it events are counted by folder.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::IpAddr;

use nerofs_core::audit::EventKind;
use nerofs_core::id::InodeId;
use nerofs_core::time::Timestamp;
use nerofs_vfs::Gone;

use super::{FullPlace, Pending};

const DAY: i64 = 86_400;
/// What somebody made so short a time ago is their own noise.
const FRESH: i64 = 3600;
/// So many users, and as many addresses, are told apart. The others share one part.
const MOST: usize = 4096;
/// So many old files and folders that were renamed are remembered for a day.
const MOST_MOVED: usize = 65_536;
/// So many folders get a line of their own each time the counts are written.
const MOST_FOLDERS: usize = 64;

/// How much of one record was filled today.
#[derive(Debug)]
pub(super) struct Day {
    /// The size that the record may have.
    size: u64,
    day: i64,
    all: u64,
    users: Shares<u32>,
    addresses: Shares<IpAddr>,
    moved: HashSet<InodeId>,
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

impl Day {
    pub(super) fn new(size: u64) -> Self {
        Self {
            size,
            day: i64::MIN,
            all: 0,
            users: Shares::new(),
            addresses: Shares::new(),
            moved: HashSet::new(),
        }
    }

    /// Whether `e`, which takes `len` bytes, is recorded by itself. It counts then.
    pub(super) fn takes(&mut self, e: &Pending, len: u64) -> bool {
        let day = e.at.secs().div_euclid(DAY);
        if day != self.day {
            *self = Self {
                day,
                ..Self::new(self.size)
            };
        }
        let of_old = self.touches_what_was_there(e);
        let user = self.users.of(e.who.uid);
        let address = self.addresses.of(e.who.address);
        let fits = |used: u64, part: u64| used.saturating_add(len) <= self.size / part;
        if !of_old && !(fits(self.all, 4) && fits(*user, 8) && fits(*address, 8)) {
            return false;
        }
        for used in [&mut self.all, user, address] {
            *used = used.saturating_add(len);
        }
        true
    }

    /// Deleting or replacing something that the same user did not make in the last hour, or renaming it for the first
    /// time today. There is only so much of that, so it stays in detail whatever else happens.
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

/// Events of one kind in one folder that are only counted.
#[derive(Debug, Clone)]
pub(super) struct Together {
    pub(super) kind: EventKind,
    pub(super) what: Option<EventKind>,
    /// `None`: in several folders.
    pub(super) folder: Option<InodeId>,
    pub(super) count: u64,
    pub(super) bytes: u64,
    pub(super) since: Timestamp,
    pub(super) last: Timestamp,
    /// The first name and the last one.
    pub(super) names: [Option<FullPlace>; 2],
}

/// The counts since they were last written.
#[derive(Debug, Default)]
pub(super) struct Counts(HashMap<(EventKind, Option<EventKind>, Option<InodeId>), Together>);

impl Counts {
    pub(super) fn add(&mut self, e: &Pending) {
        let folder = e.place.as_ref().map(|p| p.folder);
        let mut key = (e.kind, e.what, folder);
        if self.0.len() >= MOST_FOLDERS && !self.0.contains_key(&key) {
            key.2 = None;
        }
        let t = self.0.entry(key).or_insert_with(|| Together {
            kind: e.kind,
            what: e.what,
            folder: key.2,
            count: 0,
            bytes: 0,
            since: e.at,
            last: e.at,
            names: [key.2.and(e.place.clone()), None],
        });
        t.count = t.count.saturating_add(1);
        t.bytes = t.bytes.saturating_add(e.bytes);
        t.last = e.at;
        if t.count > 1 && key.2.is_some() {
            t.names[1].clone_from(&e.place);
        }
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
