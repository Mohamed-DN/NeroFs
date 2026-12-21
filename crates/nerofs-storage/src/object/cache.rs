// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Bounded deterministic chunk read cache with sequential-read prefetch tracking (`WP-2.2a`).
//!
//! Pure in-memory (`BTreeMap` + monotonic sequence counter, zero wall clock, zero `HashMap`).

use std::collections::BTreeMap;
use std::sync::Mutex;

use nerofs_core::id::{ChunkAddress, InodeId};

const MAX_TRACKED_INODES: usize = 4096;

#[derive(Debug)]
struct CacheEntry {
    bytes: Vec<u8>,
    last_used: u64,
}

#[derive(Debug)]
struct SeqEntry {
    last_end: u64,
    streak: u32,
    last_used: u64,
}

#[derive(Debug)]
struct State {
    max_bytes: u64,
    used_bytes: u64,
    prefetch_chunks: usize,
    seq: u64,
    entries: BTreeMap<ChunkAddress, CacheEntry>,
    streams: BTreeMap<InodeId, SeqEntry>,
    hits: u64,
    misses: u64,
    prefetches: u64,
    evictions: u64,
}

impl State {
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn evict_one_chunk(&mut self) -> bool {
        let Some(victim) = self
            .entries
            .iter()
            .min_by_key(|(_, e)| e.last_used)
            .map(|(&addr, _)| addr)
        else {
            return false;
        };
        if let Some(removed) = self.entries.remove(&victim) {
            self.used_bytes = self.used_bytes.saturating_sub(removed.bytes.len() as u64);
            self.evictions = self.evictions.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn evict_one_stream(&mut self) {
        if let Some(victim) = self
            .streams
            .iter()
            .min_by_key(|(_, e)| e.last_used)
            .map(|(&ino, _)| ino)
        {
            self.streams.remove(&victim);
        }
    }
}

/// Snapshot of [`ChunkReadCache`] counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheStats {
    /// Total cache hits.
    pub hits: u64,
    /// Total cache misses.
    pub misses: u64,
    /// Total envelopes stored via speculative prefetch.
    pub prefetches: u64,
    /// Total LRU evictions.
    pub evictions: u64,
    /// Current occupied bytes.
    pub used_bytes: u64,
}

/// Thread-safe bounded LRU chunk envelope cache + per-inode sequential-read tracker.
#[derive(Debug)]
pub struct ChunkReadCache {
    state: Mutex<State>,
}

impl ChunkReadCache {
    /// Creates a cache capped at `max_bytes` with up to `prefetch_chunks` sequential lookahead.
    #[must_use]
    pub fn new(max_bytes: u64, prefetch_chunks: usize) -> Self {
        Self {
            state: Mutex::new(State {
                max_bytes,
                used_bytes: 0,
                prefetch_chunks,
                seq: 0,
                entries: BTreeMap::new(),
                streams: BTreeMap::new(),
                hits: 0,
                misses: 0,
                prefetches: 0,
                evictions: 0,
            }),
        }
    }

    /// Looks up a cached envelope and refreshes its LRU recency.
    #[must_use]
    pub fn get(&self, addr: ChunkAddress) -> Option<Vec<u8>> {
        let mut s = self.state.lock().ok()?;
        let seq = s.next_seq();
        if let Some(e) = s.entries.get_mut(&addr) {
            e.last_used = seq;
            let bytes = e.bytes.clone();
            s.hits = s.hits.saturating_add(1);
            Some(bytes)
        } else {
            s.misses = s.misses.saturating_add(1);
            None
        }
    }

    /// Returns whether `addr` is currently cached without altering recency or hit counters.
    #[must_use]
    pub fn contains(&self, addr: ChunkAddress) -> bool {
        self.state
            .lock()
            .is_ok_and(|s| s.entries.contains_key(&addr))
    }

    /// Removes `addr` from the cache (used when a cached entry fails integrity verification).
    pub fn evict(&self, addr: ChunkAddress) {
        if let Ok(mut s) = self.state.lock()
            && let Some(removed) = s.entries.remove(&addr)
        {
            s.used_bytes = s.used_bytes.saturating_sub(removed.bytes.len() as u64);
            s.evictions = s.evictions.saturating_add(1);
        }
    }

    /// Removes all cached entries and sequential stream trackers (used by dataset purge).
    pub fn clear(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.entries.clear();
            s.streams.clear();
            s.used_bytes = 0;
        }
    }

    /// Inserts an envelope, evicting least-recently-used entries until within `max_bytes`.
    /// Envelopes larger than `max_bytes` (or when `max_bytes == 0`) are skipped silently.
    pub fn insert(&self, addr: ChunkAddress, bytes: Vec<u8>) {
        self.insert_inner(addr, bytes, false);
    }

    /// Inserts a prefetched envelope and increments the prefetch counter if stored.
    pub fn insert_prefetch(&self, addr: ChunkAddress, bytes: Vec<u8>) {
        self.insert_inner(addr, bytes, true);
    }

    fn insert_inner(&self, addr: ChunkAddress, bytes: Vec<u8>, is_prefetch: bool) {
        let Ok(mut s) = self.state.lock() else {
            return;
        };
        let len = bytes.len() as u64;
        if s.max_bytes == 0 || len > s.max_bytes {
            return;
        }
        let seq = s.next_seq();
        if let Some(old) = s.entries.remove(&addr) {
            s.used_bytes = s.used_bytes.saturating_sub(old.bytes.len() as u64);
        }
        while s.used_bytes.saturating_add(len) > s.max_bytes {
            if !s.evict_one_chunk() {
                return;
            }
        }
        s.used_bytes = s.used_bytes.saturating_add(len);
        s.entries.insert(
            addr,
            CacheEntry {
                bytes,
                last_used: seq,
            },
        );
        if is_prefetch {
            s.prefetches = s.prefetches.saturating_add(1);
        }
    }

    /// Records a logical read `[offset, end)` on `ino` and returns how many sequential lookahead
    /// chunks to prefetch (non-zero once at least 2 contiguous reads are observed).
    #[must_use]
    pub fn record_read(&self, ino: InodeId, offset: u64, end: u64) -> usize {
        let Ok(mut s) = self.state.lock() else {
            return 0;
        };
        if s.prefetch_chunks == 0 || end <= offset {
            return 0;
        }
        let seq = s.next_seq();
        if !s.streams.contains_key(&ino) && s.streams.len() >= MAX_TRACKED_INODES {
            s.evict_one_stream();
        }
        let entry = s.streams.entry(ino).or_insert(SeqEntry {
            last_end: offset,
            streak: 0,
            last_used: seq,
        });
        if entry.last_end == offset {
            entry.streak = entry.streak.saturating_add(1);
        } else {
            entry.streak = 1;
        }
        entry.last_end = end;
        entry.last_used = seq;
        if entry.streak >= 2 {
            s.prefetch_chunks
        } else {
            0
        }
    }

    /// Current cache statistics.
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        let Ok(s) = self.state.lock() else {
            return CacheStats {
                hits: 0,
                misses: 0,
                prefetches: 0,
                evictions: 0,
                used_bytes: 0,
            };
        };
        CacheStats {
            hits: s.hits,
            misses: s.misses,
            prefetches: s.prefetches,
            evictions: s.evictions,
            used_bytes: s.used_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(b: u8) -> ChunkAddress {
        ChunkAddress::from_bytes([b; 32])
    }

    #[test]
    fn lru_eviction_and_sequential_prefetch_tracking() {
        let cache = ChunkReadCache::new(10, 2);
        cache.insert(addr(1), vec![1; 5]);
        cache.insert(addr(2), vec![2; 5]);
        assert!(cache.get(addr(1)).is_some()); // refreshes addr(1)
        cache.insert(addr(3), vec![3; 5]); // must evict addr(2)
        assert!(cache.contains(addr(1)));
        assert!(!cache.contains(addr(2)));
        assert!(cache.contains(addr(3)));
        assert_eq!(cache.stats().evictions, 1);

        let ino = InodeId::new(9).unwrap();
        assert_eq!(cache.record_read(ino, 0, 100), 0); // streak 1
        assert_eq!(cache.record_read(ino, 100, 200), 2); // streak 2 -> prefetch 2
        assert_eq!(cache.record_read(ino, 500, 600), 0); // seek resets streak
        assert_eq!(cache.record_read(ino, 600, 700), 2); // contiguous again
    }
}
