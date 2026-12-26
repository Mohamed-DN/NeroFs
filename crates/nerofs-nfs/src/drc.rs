// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The duplicate request cache (WP-MB2: R-MB2-12).
//!
//! One cache per server, shared by every connection, so a client that reconnects after a lost
//! reply still finds it. Only the non-idempotent procedures are cached: a retransmitted `CREATE`,
//! `REMOVE` or `RENAME` returns the first reply instead of failing with `EXIST` or `NOENT`.
//!
//! The key is the client address (no port), the transaction id, program, version, procedure, a
//! 64-bit SipHash of the argument bytes and the supplementary groups (keyed per process, so a client
//! cannot aim at a collision) and the identity after squash. An entry is `InProgress` while the first execution
//! runs (a duplicate is dropped: the client retransmits again) and `Done` with the reply after.
//!
//! Bounds: 4096 entries, 16 MiB of reply bytes, 256 entries per client address; a reply over
//! 64 KiB is not stored; an entry expires after 120 s; the least recently used `Done` entry is
//! evicted first and an `InProgress` entry never is. When nothing can be evicted the call runs
//! uncached (the cache is an optimisation of retransmissions, never a reason to refuse a call).

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Most entries.
pub const MAX_ENTRIES: usize = 4096;
/// Most reply bytes held.
pub const MAX_REPLY_BYTES: usize = 16 * 1024 * 1024;
/// Most entries of one client address.
pub const MAX_PER_CLIENT: usize = 256;
/// Largest reply that is stored.
pub const MAX_REPLY: usize = 64 * 1024;
/// Time an entry lives.
pub const EXPIRY: Duration = Duration::from_secs(120);

/// What identifies a request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    /// Client address, canonical, without the port.
    pub client: IpAddr,
    /// Transaction id.
    pub xid: u32,
    /// Program number.
    pub program: u32,
    /// Program version.
    pub version: u32,
    /// Procedure number.
    pub procedure: u32,
    /// Keyed hash of the argument bytes and the supplementary groups.
    pub args: u64,
    /// Effective uid after squash.
    pub uid: u32,
    /// Effective gid after squash.
    pub gid: u32,
}

#[derive(Debug)]
enum State {
    InProgress,
    Done(Arc<[u8]>),
}

#[derive(Debug)]
struct Entry {
    ticket_id: u64,
    state: State,
    stored: Instant,
    tick: u64,
}

#[derive(Debug, Default)]
struct Inner {
    entries: HashMap<Key, Entry>,
    /// `Done` entries by last use; `InProgress` entries are not in it.
    lru: BTreeMap<u64, Key>,
    per_client: HashMap<IpAddr, usize>,
    reply_bytes: usize,
    tick: u64,
    next_ticket_id: u64,
    last_sweep: Option<Instant>,
}

impl Inner {
    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn next_ticket(&mut self) -> u64 {
        self.next_ticket_id = self.next_ticket_id.wrapping_add(1);
        self.next_ticket_id
    }

    fn remove(&mut self, key: &Key) -> bool {
        let Some(e) = self.entries.remove(key) else {
            return false;
        };
        self.lru.remove(&e.tick);
        if let State::Done(reply) = &e.state {
            self.reply_bytes = self.reply_bytes.saturating_sub(reply.len());
        }
        if let Some(n) = self.per_client.get_mut(&key.client) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_client.remove(&key.client);
            }
        }
        true
    }

    fn sweep(&mut self, now: Instant) {
        if let Some(last) = self.last_sweep
            && now.saturating_duration_since(last) < Duration::from_secs(1)
        {
            return;
        }
        self.last_sweep = Some(now);
        // `InProgress` entries never expire (R-MB2-48): they stay until their ticket finishes or
        // drops so a slow call cannot run twice.
        let expired: Vec<Key> = self
            .entries
            .iter()
            .filter(|(_, e)| {
                matches!(e.state, State::Done(_))
                    && now.saturating_duration_since(e.stored) >= EXPIRY
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            self.remove(&k);
        }
    }

    /// Evicts the least recently used `Done` entry (of `client` when given). `false` when there
    /// is none. Always pops the chosen LRU tick so a stale tick cannot spin the loop.
    fn evict_one(&mut self, client: Option<IpAddr>) -> bool {
        loop {
            let victim = self
                .lru
                .iter()
                .find(|(_, k)| client.is_none_or(|c| k.client == c))
                .map(|(&tick, k)| (tick, k.clone()));
            let Some((tick, key)) = victim else {
                return false;
            };
            self.lru.remove(&tick);
            if self.remove(&key) {
                return true;
            }
        }
    }
}

/// The cache.
#[derive(Debug)]
pub struct Drc {
    inner: Mutex<Inner>,
    hasher: RandomState,
}

impl Default for Drc {
    fn default() -> Self {
        Self::new()
    }
}

/// What [`Drc::begin`] decided.
#[derive(Debug)]
pub enum Begin {
    /// Run the procedure; report the reply to the ticket.
    Execute(Ticket),
    /// A reply to the same request is cached: send it again.
    Duplicate(Arc<[u8]>),
    /// The same request is running: send nothing.
    InProgress,
}

/// The right to run one request. Dropped without [`Ticket::finish`] (a failed or abandoned
/// call), it removes its `InProgress` entry.
#[derive(Debug)]
pub struct Ticket {
    drc: Option<Arc<Drc>>,
    key: Key,
    id: u64,
}

impl Drc {
    /// An empty cache; the argument hash is keyed with a fresh per-process key.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            hasher: RandomState::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The keyed 64-bit hash of the argument bytes and the caller's supplementary groups, which decide
    /// about its rights too.
    #[must_use]
    pub fn hash_args(&self, args: &[u8], groups: &[u32]) -> u64 {
        self.hasher.hash_one((args, groups))
    }

    /// Entries now (for tests and metrics).
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// Whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().entries.is_empty()
    }

    /// Reply bytes held now.
    #[must_use]
    pub fn reply_bytes(&self) -> usize {
        self.lock().reply_bytes
    }

    /// Looks the request up and, when it is new, records it as running.
    #[must_use]
    pub fn begin(self: &Arc<Self>, key: Key) -> Begin {
        self.begin_at(key, Instant::now())
    }

    /// [`Drc::begin`] at a given time (tests).
    #[must_use]
    pub fn begin_at(self: &Arc<Self>, key: Key, now: Instant) -> Begin {
        let mut g = self.lock();
        g.sweep(now);
        if let Some(e) = g.entries.get(&key) {
            match &e.state {
                State::InProgress => return Begin::InProgress,
                State::Done(reply) if now.saturating_duration_since(e.stored) < EXPIRY => {
                    let reply = Arc::clone(reply);
                    let old = e.tick;
                    let tick = g.next_tick();
                    g.lru.remove(&old);
                    g.lru.insert(tick, key.clone());
                    if let Some(e) = g.entries.get_mut(&key) {
                        e.tick = tick;
                    }
                    return Begin::Duplicate(reply);
                }
                State::Done(_) => {
                    g.remove(&key);
                }
            }
        }
        // Make room: by count, then by this client's share.
        while g.entries.len() >= MAX_ENTRIES {
            if !g.evict_one(None) {
                return Begin::Execute(Ticket {
                    drc: None,
                    key,
                    id: 0,
                });
            }
        }
        while g.per_client.get(&key.client).copied().unwrap_or(0) >= MAX_PER_CLIENT {
            if !g.evict_one(Some(key.client)) {
                return Begin::Execute(Ticket {
                    drc: None,
                    key,
                    id: 0,
                });
            }
        }
        let tick = g.next_tick();
        let ticket_id = g.next_ticket();
        g.entries.insert(
            key.clone(),
            Entry {
                ticket_id,
                state: State::InProgress,
                stored: now,
                tick,
            },
        );
        *g.per_client.entry(key.client).or_insert(0) += 1;
        drop(g);
        Begin::Execute(Ticket {
            drc: Some(Arc::clone(self)),
            key,
            id: ticket_id,
        })
    }
}

impl Ticket {
    /// Whether the call is recorded (false when the cache was full of running calls).
    #[must_use]
    pub fn is_cached(&self) -> bool {
        self.drc.is_some()
    }

    /// Stores `reply` for retransmissions (a reply over [`MAX_REPLY`] is not stored and the entry
    /// goes away).
    pub fn finish(self, reply: &[u8]) {
        self.finish_at(reply, Instant::now());
    }

    fn finish_at(mut self, reply: &[u8], now: Instant) {
        let Some(drc) = self.drc.take() else {
            return;
        };
        let mut g = drc.lock();
        if !g
            .entries
            .get(&self.key)
            .is_some_and(|e| e.ticket_id == self.id)
        {
            return;
        }
        if reply.len() > MAX_REPLY {
            g.remove(&self.key);
            return;
        }
        while g.reply_bytes.saturating_add(reply.len()) > MAX_REPLY_BYTES {
            if !g.evict_one(None) {
                if g.entries
                    .get(&self.key)
                    .is_some_and(|e| e.ticket_id == self.id)
                {
                    g.remove(&self.key);
                }
                return;
            }
        }
        let tick = g.next_tick();
        let stored = Arc::<[u8]>::from(reply);
        let bytes = stored.len();
        let key = self.key.clone();
        let Some(e) = g.entries.get_mut(&key) else {
            return;
        };
        if e.ticket_id != self.id {
            return;
        }
        let old_tick = e.tick;
        let old_bytes = match &e.state {
            State::Done(old) => old.len(),
            State::InProgress => 0,
        };
        e.state = State::Done(stored);
        e.stored = now;
        e.tick = tick;
        g.lru.remove(&old_tick);
        g.lru.insert(tick, key);
        g.reply_bytes = g
            .reply_bytes
            .saturating_sub(old_bytes)
            .saturating_add(bytes);
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if let Some(drc) = self.drc.take() {
            let mut g = drc.lock();
            if g.entries
                .get(&self.key)
                .is_some_and(|e| e.ticket_id == self.id)
            {
                g.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::{Begin, Drc, EXPIRY, Key, MAX_ENTRIES, MAX_PER_CLIENT, MAX_REPLY, MAX_REPLY_BYTES};

    fn key(client: u8, xid: u32) -> Key {
        Key {
            client: IpAddr::V4(Ipv4Addr::new(192, 0, 2, client)),
            xid,
            program: 100_003,
            version: 3,
            procedure: 12,
            args: 7,
            uid: 1000,
            gid: 1000,
        }
    }

    fn execute(b: Begin) -> super::Ticket {
        match b {
            Begin::Execute(t) => t,
            other => unreachable!("expected Execute, got {other:?}"),
        }
    }

    #[test]
    fn a_retransmission_gets_the_first_reply() {
        let drc = Arc::new(Drc::new());
        let t = execute(drc.begin(key(1, 1)));
        assert!(t.is_cached());
        // While it runs a duplicate is dropped.
        assert!(matches!(drc.begin(key(1, 1)), Begin::InProgress));
        t.finish(b"first");
        match drc.begin(key(1, 1)) {
            Begin::Duplicate(r) => assert_eq!(&*r, b"first"),
            other => unreachable!("expected Duplicate, got {other:?}"),
        }
    }

    #[test]
    fn every_part_of_the_key_separates_requests() {
        let drc = Arc::new(Drc::new());
        execute(drc.begin(key(1, 1))).finish(b"a");
        let mut k = key(1, 1);
        k.uid = 0;
        assert!(matches!(drc.begin(k), Begin::Execute(_)));
        let mut k = key(1, 1);
        k.args = 8;
        assert!(matches!(drc.begin(k), Begin::Execute(_)));
        assert!(matches!(drc.begin(key(2, 1)), Begin::Execute(_)));
        assert!(matches!(drc.begin(key(1, 2)), Begin::Execute(_)));
        // The argument hash depends on the bytes and on the per-process key.
        assert_eq!(drc.hash_args(b"x", &[1]), drc.hash_args(b"x", &[1]));
        assert_ne!(drc.hash_args(b"x", &[1]), drc.hash_args(b"y", &[1]));
        assert_ne!(drc.hash_args(b"x", &[1]), drc.hash_args(b"x", &[1, 2]));
    }

    #[test]
    fn an_abandoned_call_leaves_no_entry() {
        let drc = Arc::new(Drc::new());
        drop(execute(drc.begin(key(1, 1))));
        assert!(drc.is_empty());
        assert!(matches!(drc.begin(key(1, 1)), Begin::Execute(_)));
    }

    #[test]
    fn a_big_reply_is_not_stored() {
        let drc = Arc::new(Drc::new());
        execute(drc.begin(key(1, 1))).finish(&vec![0u8; MAX_REPLY + 1]);
        assert!(drc.is_empty());
        assert_eq!(drc.reply_bytes(), 0);
    }

    #[test]
    fn entries_expire() {
        let drc = Arc::new(Drc::new());
        let t0 = Instant::now();
        execute(drc.begin_at(key(1, 1), t0)).finish(b"a");
        assert!(matches!(
            drc.begin_at(key(1, 1), t0 + EXPIRY - Duration::from_secs(1)),
            Begin::Duplicate(_)
        ));
        assert!(matches!(
            drc.begin_at(key(1, 1), t0 + EXPIRY + Duration::from_secs(1)),
            Begin::Execute(_)
        ));
    }

    #[test]
    fn the_entry_count_is_bounded_and_the_oldest_goes_first() {
        let drc = Arc::new(Drc::new());
        let per = MAX_PER_CLIENT - 1;
        let mut n = 0u32;
        // Many clients, each below its own cap, until the count bound.
        'fill: for c in 1..=255u8 {
            for _ in 0..per {
                n += 1;
                execute(drc.begin(key(c, n))).finish(b"r");
                if drc.len() >= MAX_ENTRIES {
                    break 'fill;
                }
            }
        }
        assert_eq!(drc.len(), MAX_ENTRIES);
        // One more: the least recently used goes, the count holds.
        execute(drc.begin(key(250, 999_999))).finish(b"r");
        assert_eq!(drc.len(), MAX_ENTRIES);
        assert!(matches!(drc.begin(key(1, 1)), Begin::Execute(_)));
    }

    #[test]
    fn one_client_cannot_take_the_whole_cache() {
        let drc = Arc::new(Drc::new());
        for xid in 0..u32::try_from(MAX_PER_CLIENT * 3).unwrap_or(0) {
            execute(drc.begin(key(1, xid))).finish(b"r");
        }
        assert_eq!(drc.len(), MAX_PER_CLIENT);
        // Another client is unaffected.
        execute(drc.begin(key(2, 1))).finish(b"r");
        assert_eq!(drc.len(), MAX_PER_CLIENT + 1);
    }

    #[test]
    fn running_entries_are_never_evicted() {
        let drc = Arc::new(Drc::new());
        let mut running = Vec::new();
        let mut xid = 0u32;
        // Fill the cache with running calls from many clients.
        'fill: for c in 1..=255u8 {
            for _ in 0..(MAX_PER_CLIENT - 1) {
                xid += 1;
                running.push(execute(drc.begin(key(c, xid))));
                if drc.len() >= MAX_ENTRIES {
                    break 'fill;
                }
            }
        }
        assert_eq!(drc.len(), MAX_ENTRIES);
        // Nothing can be evicted: the call runs, uncached.
        let t = execute(drc.begin(key(250, 999_999)));
        assert!(!t.is_cached());
        t.finish(b"r");
        assert_eq!(drc.len(), MAX_ENTRIES);
        assert!(matches!(drc.begin(key(1, 1)), Begin::InProgress));
    }

    #[test]
    fn the_reply_bytes_are_bounded() {
        let drc = Arc::new(Drc::new());
        let reply = vec![1u8; MAX_REPLY];
        let n = MAX_REPLY_BYTES / MAX_REPLY + 8;
        for i in 0..n {
            let c = u8::try_from(1 + i / 100).unwrap_or(255);
            execute(drc.begin(key(c, u32::try_from(i).unwrap_or(0)))).finish(&reply);
        }
        assert!(drc.reply_bytes() <= MAX_REPLY_BYTES);
        assert!(drc.len() >= MAX_REPLY_BYTES / MAX_REPLY - 1);
    }

    #[test]
    fn in_progress_entries_do_not_expire_and_per_client_eviction_terminates() {
        let drc = Arc::new(Drc::new());
        let t0 = Instant::now();
        let t1 = execute(drc.begin_at(key(1, 1), t0));
        // Advance past EXPIRY: the in-progress call must not be swept or replaced.
        let later = t0 + EXPIRY + Duration::from_secs(60);
        assert!(matches!(drc.begin_at(key(1, 1), later), Begin::InProgress));
        // Finishing the original ticket caches the reply once and stamps `stored` at completion.
        t1.finish_at(b"slow-reply", later);
        match drc.begin_at(key(1, 1), later) {
            Begin::Duplicate(r) => assert_eq!(&*r, b"slow-reply"),
            other => unreachable!("expected Duplicate, got {other:?}"),
        }
        // Fill the per-client cap and evict well past MAX_PER_CLIENT: must terminate cleanly.
        for xid in 2..=u32::try_from(MAX_PER_CLIENT * 2 + 10).unwrap_or(0) {
            execute(drc.begin_at(key(1, xid), later)).finish_at(b"ok", later);
        }
        assert_eq!(drc.len(), MAX_PER_CLIENT);
        assert_eq!(drc.reply_bytes(), MAX_PER_CLIENT * 2);
    }
}
