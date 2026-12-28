// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `MemEngine`: the in-memory reference engine (feature `test-util`).
//!
//! It defines the expected behaviour for the conformance suite and the reference model of later
//! property tests. It also models crashes: [`MemEngine::crash`] keeps the state of one commit at or
//! after the last checkpoint, chosen by the caller's random source.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use nerofs_core::format::{FormatStamp, FormatSupport};
use nerofs_core::id::Lsn;
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};

use crate::engine::{
    Commit, Entry, MetadataEngine, ReadTxn, WriteTxn, bounds_valid, check_kv, check_lsn,
};

/// Format of the (in-memory) reference engine.
pub const MEM_FORMAT: FormatSupport = FormatSupport {
    min_version: 1,
    max_version: 1,
    known_ro_compat: 0,
    known_incompat: 0,
};

#[derive(Debug, Default, Clone)]
struct State {
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    lsn: Lsn,
}

#[derive(Debug, Default)]
struct History {
    /// Every committed state, oldest first; index 0 is the last checkpoint (or the empty start).
    states: Vec<Arc<State>>,
}

/// In-memory reference engine.
#[derive(Debug)]
pub struct MemEngine {
    current: RwLock<Arc<State>>,
    writer: Mutex<()>,
    history: Mutex<History>,
}

impl Default for MemEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn poisoned() -> Error {
    Error::new(ErrorKind::Io, "memory engine lock poisoned")
}

fn range_of<'m>(
    map: &'m BTreeMap<Vec<u8>, Vec<u8>>,
    start: Bound<&[u8]>,
    end: Bound<&[u8]>,
) -> impl Iterator<Item = (&'m Vec<u8>, &'m Vec<u8>)> {
    // `BTreeMap::range` panics on inverted bounds; they are checked by the callers.
    map.range::<[u8], _>((start, end))
}

impl MemEngine {
    /// An empty engine.
    #[must_use]
    pub fn new() -> Self {
        let empty = Arc::new(State::default());
        Self {
            current: RwLock::new(Arc::clone(&empty)),
            writer: Mutex::new(()),
            history: Mutex::new(History {
                states: vec![empty],
            }),
        }
    }

    fn snapshot(&self) -> Result<Arc<State>> {
        self.current
            .read()
            .map(|g| Arc::clone(&g))
            .map_err(|_| poisoned())
    }

    /// Simulates a crash: returns an engine holding the state of one commit at or after the last
    /// checkpoint, chosen by `rng`. The recovered state is not durable by itself: until the next
    /// checkpoint, a further crash may go back to any state from the last checkpoint up to it
    /// (G2 finding 3: a process kill keeps lazy state that a later power loss can still lose).
    ///
    /// # Errors
    ///
    /// The random source's error, or a poisoned lock.
    pub fn crash(&self, rng: &mut dyn Rng) -> Result<Self> {
        let history = self.history.lock().map_err(|_| poisoned())?;
        let n = u64::try_from(history.states.len()).unwrap_or(1).max(1);
        let pick = usize::try_from(rng.next_u64()? % n).unwrap_or(0);
        let kept: Vec<Arc<State>> = history.states.iter().take(pick + 1).cloned().collect();
        let state = kept
            .last()
            .cloned()
            .unwrap_or_else(|| Arc::new(State::default()));
        Ok(Self {
            current: RwLock::new(state),
            writer: Mutex::new(()),
            history: Mutex::new(History { states: kept }),
        })
    }
}

/// A snapshot of a [`MemEngine`].
#[derive(Debug)]
pub struct MemRead {
    state: Arc<State>,
}

impl ReadTxn for MemRead {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.state.map.get(key).cloned())
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        if !bounds_valid(start, end) {
            return Ok(Vec::new());
        }
        Ok(range_of(&self.state.map, start, end)
            .take(limit)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        Ok(self.state.lsn)
    }
}

/// The write transaction of a [`MemEngine`].
#[derive(Debug)]
pub struct MemWrite<'a> {
    engine: &'a MemEngine,
    _guard: MutexGuard<'a, ()>,
    base: Arc<State>,
    overlay: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    lsn: Lsn,
}

impl ReadTxn for MemWrite<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self.overlay.get(key) {
            Some(v) => Ok(v.clone()),
            None => Ok(self.base.map.get(key).cloned()),
        }
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        if !bounds_valid(start, end) {
            return Ok(Vec::new());
        }
        let mut merged: BTreeMap<&[u8], &[u8]> = BTreeMap::new();
        for (k, v) in range_of(&self.base.map, start, end) {
            merged.insert(k, v);
        }
        for (k, v) in self.overlay.range::<[u8], _>((start, end)) {
            match v {
                Some(v) => merged.insert(k, v),
                None => merged.remove(k.as_slice()),
            };
        }
        Ok(merged
            .into_iter()
            .take(limit)
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .collect())
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        Ok(self.lsn)
    }
}

impl WriteTxn for MemWrite<'_> {
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        check_kv(key, value)?;
        self.overlay.insert(key.to_vec(), Some(value.to_vec()));
        Ok(())
    }

    fn delete(&mut self, key: &[u8]) -> Result<()> {
        check_kv(key, &[])?;
        self.overlay.insert(key.to_vec(), None);
        Ok(())
    }

    fn set_applied_lsn(&mut self, lsn: Lsn) -> Result<()> {
        check_lsn(self.lsn, lsn)?;
        self.lsn = lsn;
        Ok(())
    }

    fn commit(self, mode: Commit) -> Result<()> {
        let mut next = (*self.base).clone();
        for (k, v) in self.overlay {
            match v {
                Some(v) => next.map.insert(k, v),
                None => next.map.remove(&k),
            };
        }
        next.lsn = self.lsn;
        let next = Arc::new(next);
        // Take both locks before changing anything, so a failure leaves no trace (finding 13).
        let mut history = self.engine.history.lock().map_err(|_| poisoned())?;
        let mut current = self.engine.current.write().map_err(|_| poisoned())?;
        if mode == Commit::Checkpoint {
            history.states.clear();
        }
        history.states.push(Arc::clone(&next));
        *current = next;
        Ok(())
    }
}

impl MetadataEngine for MemEngine {
    type Read<'a> = MemRead;
    type Write<'a> = MemWrite<'a>;

    fn read(&self) -> Result<MemRead> {
        Ok(MemRead {
            state: self.snapshot()?,
        })
    }

    fn write(&self) -> Result<MemWrite<'_>> {
        let guard = self.writer.lock().map_err(|_| poisoned())?;
        let base = self.snapshot()?;
        let lsn = base.lsn;
        Ok(MemWrite {
            engine: self,
            _guard: guard,
            base,
            overlay: BTreeMap::new(),
            lsn,
        })
    }

    fn format(&self) -> FormatStamp {
        FormatStamp::current(MEM_FORMAT)
    }

    /// The copy is a file of the redb engine.
    fn write_copy(&self, from: MemRead, dir: &Path, go_on: &dyn Fn() -> Result<()>) -> Result<u64> {
        let rows = from.range(Bound::Unbounded, Bound::Unbounded, usize::MAX)?;
        crate::redb_engine::write_rows(&rows, from.applied_lsn()?, dir, go_on)
    }
}

#[cfg(test)]
mod tests {
    use nerofs_core::id::Lsn;
    use nerofs_core::rand::SeededRng;

    use super::MemEngine;
    use crate::conformance;
    use crate::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};

    #[test]
    fn reference_engine_passes_the_conformance_suite() {
        conformance::run(&mut MemEngine::new).unwrap();
    }

    #[test]
    fn a_second_crash_can_still_go_back_to_the_last_checkpoint() {
        // G2 finding 3: lazy state recovered by a kill is not durable until the next checkpoint.
        let e = MemEngine::new();
        for i in 1..=6u64 {
            let mut w = e.write().unwrap();
            w.set_applied_lsn(Lsn::new(i)).unwrap();
            w.commit(if i == 2 {
                Commit::Checkpoint
            } else {
                Commit::Lazy
            })
            .unwrap();
        }
        let mut back_to_checkpoint = false;
        for seed in 0..200 {
            let first = e.crash(&mut SeededRng::new(seed)).unwrap();
            let second = first.crash(&mut SeededRng::new(seed + 1000)).unwrap();
            let a = first.read().unwrap().applied_lsn().unwrap();
            let b = second.read().unwrap().applied_lsn().unwrap();
            assert!(b <= a && b >= Lsn::new(2), "{a} then {b}");
            back_to_checkpoint |= a > Lsn::new(2) && b == Lsn::new(2);
        }
        assert!(
            back_to_checkpoint,
            "a double crash never returned to the checkpoint"
        );
    }

    #[test]
    fn crash_keeps_a_commit_at_or_after_the_last_checkpoint() {
        let e = MemEngine::new();
        for i in 1..=10u64 {
            let mut w = e.write().unwrap();
            w.put(b"k", &i.to_be_bytes()).unwrap();
            w.set_applied_lsn(Lsn::new(i)).unwrap();
            w.commit(if i == 4 {
                Commit::Checkpoint
            } else {
                Commit::Lazy
            })
            .unwrap();
        }
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..200 {
            let c = e.crash(&mut SeededRng::new(seed)).unwrap();
            let r = c.read().unwrap();
            let lsn = r.applied_lsn().unwrap().get();
            assert!((4..=10).contains(&lsn), "{lsn}");
            assert_eq!(r.get(b"k").unwrap(), Some(lsn.to_be_bytes().to_vec()));
            seen.insert(lsn);
        }
        assert_eq!(seen.len(), 7, "every allowed state is reachable");
    }
}
