// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The VFS data seam (`plan/phase-1/WP-1.5.md` §4.5): [`DataStore`] and its crash simulator.
//!
//! The VFS never touches host files directly. It applies **data effects** (a write, a truncate, a
//! create, a remove) through [`DataStore`], and only from records that are already durable in the
//! journal (§4.3). Every effect is an idempotent "set": a write puts bytes at an offset, a
//! truncate sets the size, a create (re)sets the file to empty and removing an absent file
//! succeeds. Replaying a suffix of effects over any partially persisted state therefore converges
//! on the same final bytes and sizes (R-1.5-5). Host names derive **only** from the inode id
//! (R-1.5-6); no client-supplied name reaches the host.
//!
//! # Modes
//!
//! [`ApplyMode::Steady`] is normal operation: a missing host file for a live inode means the data
//! plane lost it, which is [`nerofs_core::ErrorKind::Corrupt`]. [`ApplyMode::Recovery`] is journal
//! replay: a missing file is created by `write_at` and `truncate`, because a later record in the
//! replayed range may remove it again.
//!
//! # Failure contract
//!
//! Any failed write, truncate, create or sync makes the store **sticky-failed** (INV-2, §4.6):
//! every later mutation, including `sync_dirty`, returns [`nerofs_core::ErrorKind::ReadOnly`]
//! until the dataset is reopened (a new store instance). A failed `fsync` may have dropped dirty
//! pages, so a later successful sync would prove nothing. Whether reads keep being served is the
//! VFS's decision (data reads return `Io` after a data-plane failure); the store still answers them.
//!
//! # Production adapter (not yet written)
//!
//! The storage crate (WP-1.4) is still on its own branch, so there is no `NativeData` yet (brief
//! OQ-2, R-1.5-16). The adapter will be a thin layer over WP-1.4's confined native plane and needs
//! these calls from it; gaps found then go back to the storage crate as a follow-up work package:
//!
//! - open-or-create a regular file named from the inode id alone (for example a fixed-width hex
//!   rendering below a sharded directory), confined to the dataset root so that no path component
//!   can come from a client;
//! - `pwrite` at an offset and `pread` at an offset (short at end of file);
//! - `ftruncate` to a size, which also serves `create_empty` (truncate to 0 after open-or-create);
//! - `unlink`, treating "not found" as success;
//! - the size of a file by id (`fstat`);
//! - `fdatasync` of every file written, created or truncated since the last checkpoint, and
//!   `fsync` of every host directory whose entries changed (creates and unlinks), both behind the
//!   single `sync_dirty` call;
//! - error mapping: `ENOSPC` to `NoSpace`, other failures to `Io`, and one sticky failed flag shared
//!   by all mutations (INV-2).

use nerofs_core::Result;
use nerofs_core::id::InodeId;

#[cfg(any(test, feature = "test-util"))]
pub use sim::{CrashMode, SimData};

/// How a data effect treats a missing host file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyMode {
    /// Normal operation: a missing file for a live inode is [`nerofs_core::ErrorKind::Corrupt`].
    Steady,
    /// Journal replay: `write_at` and `truncate` create a missing file.
    Recovery,
}

/// Host storage for file contents, keyed by inode id.
pub trait DataStore: Send + Sync {
    /// Creates the file, or truncates an existing one to 0.
    ///
    /// # Errors
    ///
    /// `ReadOnly` if the store has failed; `Io` (and the store fails) if the host refuses.
    fn create_empty(&self, id: InodeId) -> Result<()>;

    /// Writes `bytes` at `off`, extending the file (zero-filling any gap) as needed.
    ///
    /// # Errors
    ///
    /// As [`DataStore::create_empty`]; `Corrupt` if the file is missing in [`ApplyMode::Steady`].
    fn write_at(&self, id: InodeId, off: u64, bytes: &[u8], mode: ApplyMode) -> Result<()>;

    /// Sets the file size, zero-filling when it grows.
    ///
    /// # Errors
    ///
    /// As [`DataStore::write_at`].
    fn truncate(&self, id: InodeId, size: u64, mode: ApplyMode) -> Result<()>;

    /// Removes the file; an absent file is `Ok`.
    ///
    /// # Errors
    ///
    /// `ReadOnly` if the store has failed; `Io` (and the store fails) if the host refuses.
    fn remove(&self, id: InodeId) -> Result<()>;

    /// Reads up to `len` bytes at `off`; the result is short at end of file and empty past it.
    ///
    /// # Errors
    ///
    /// `NotFound` if the file does not exist.
    fn read_at(&self, id: InodeId, off: u64, len: usize) -> Result<Vec<u8>>;

    /// The file size, or `None` if the file does not exist.
    ///
    /// # Errors
    ///
    /// `Io` if the host cannot answer.
    fn size(&self, id: InodeId) -> Result<Option<u64>>;

    /// Makes every write, create, truncate and remove since the last call durable, including
    /// directory entries.
    ///
    /// # Errors
    ///
    /// `ReadOnly` if the store has failed; `Io` (and the store fails) if the sync fails.
    fn sync_dirty(&self) -> Result<()>;
}

#[cfg(any(test, feature = "test-util"))]
mod sim {
    //! `SimData`: in-memory data files with a crash and fault model (feature `test-util`).
    //!
    //! Each file keeps what the page cache shows (`current`) and what is on disk (`durable`), and
    //! tracks dirty 4 KiB pages. Whether the file exists is dirty state too, until `sync_dirty`.
    //!
    //! `CrashMode::PowerLoss` is harsher than real hardware ordering: every dirty page
    //! independently persists or not, one persisted page may be torn at a 512-byte sector
    //! boundary, the size may or may not persist, and unsynced creations and removals may or may
    //! not persist. `CrashMode::ProcessKill` leaves the page cache as it is: the next process reads
    //! every written byte, but nothing becomes durable by itself, and pages whose writeback
    //! failed never become durable unless rewritten. A crash gives a fresh process: the sticky
    //! failed flag and pending faults are cleared.

    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex, MutexGuard};

    use nerofs_core::id::InodeId;
    use nerofs_core::rand::{Rng, SeededRng};
    use nerofs_core::{Error, ErrorKind, Result};

    use super::{ApplyMode, DataStore};

    const PAGE: usize = 4096;
    const SECTOR: usize = 512;
    /// Largest simulated file; keeps a bad size from exhausting memory.
    const MAX_FILE: usize = 1 << 30;

    /// How a simulated crash treats unsynced state.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CrashMode {
        /// The process dies; the page cache survives (everything written is visible, none durable).
        ProcessKill,
        /// The machine loses power; unsynced pages, sizes and existence may each be lost.
        PowerLoss,
    }

    #[derive(Debug, Default, Clone)]
    struct SimFile {
        current: Vec<u8>,
        durable: Vec<u8>,
        dirty: BTreeSet<usize>,
        /// Pages whose data a failed sync dropped; they stay as on disk until rewritten.
        lost: BTreeSet<usize>,
        /// Existence as the page cache shows it. A removed file keeps its entry while the
        /// removal is not durable.
        exists: bool,
        durable_exists: bool,
    }

    #[derive(Debug, Default)]
    struct State {
        files: BTreeMap<u64, SimFile>,
        failed: bool,
        syncs: u64,
        fail_sync_in: Option<u64>,
        fail_write_in: Option<u64>,
    }

    fn io_err(msg: &str) -> Error {
        Error::new(ErrorKind::Io, format!("simulated: {msg}"))
    }

    fn countdown(slot: &mut Option<u64>) -> bool {
        match slot {
            Some(0) => {
                *slot = None;
                true
            }
            Some(n) => {
                *n -= 1;
                false
            }
            None => false,
        }
    }

    fn coin(rng: &mut SeededRng) -> Result<bool> {
        Ok(rng.next_u64()? & 1 == 1)
    }

    fn pick(rng: &mut SeededRng, n: usize) -> Result<usize> {
        let n64 = u64::try_from(n).unwrap_or(u64::MAX).max(1);
        Ok(usize::try_from(rng.next_u64()? % n64).unwrap_or(0))
    }

    fn to_size(v: u64) -> Result<usize> {
        usize::try_from(v)
            .ok()
            .filter(|&n| n <= MAX_FILE)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidArgument,
                    "simulated: file size beyond the simulator limit",
                )
            })
    }

    impl SimFile {
        fn mark_dirty(&mut self, from: usize, to: usize) {
            if to <= from {
                return;
            }
            for p in from / PAGE..=(to - 1) / PAGE {
                self.dirty.insert(p);
                self.lost.remove(&p);
            }
        }

        /// Empties the file (create or truncate to 0) and marks it present.
        fn reset(&mut self) {
            let old = self.current.len();
            self.current.clear();
            self.mark_dirty(0, old.max(1));
            self.exists = true;
        }

        fn resize(&mut self, len: usize) {
            let old = self.current.len();
            self.current.resize(len, 0);
            let (lo, hi) = (len.min(old), len.max(old));
            self.mark_dirty(lo, hi.max(lo + 1));
        }

        fn sync(&mut self) {
            let mut next = self.current.clone();
            for &p in &self.lost {
                let start = p * PAGE;
                let end = (start + PAGE).min(next.len());
                for i in start..end {
                    if let Some(b) = next.get_mut(i) {
                        *b = self.durable.get(i).copied().unwrap_or(0);
                    }
                }
            }
            self.durable = next;
            self.dirty.clear();
        }

        fn fail_sync(&mut self) {
            self.lost.extend(self.dirty.iter().copied());
            self.dirty.clear();
        }

        fn crash(&mut self, rng: &mut SeededRng) -> Result<()> {
            let len = if self.current.len() != self.durable.len() && coin(rng)? {
                self.current.len()
            } else {
                self.durable.len()
            };
            let mut next = self.durable.clone();
            next.resize(len, 0);
            let pages: Vec<usize> = self.dirty.iter().copied().collect();
            let torn = if pages.is_empty() {
                None
            } else {
                let i = pick(rng, pages.len())?;
                pages.get(i).copied()
            };
            for p in pages {
                if !coin(rng)? {
                    continue;
                }
                let start = p * PAGE;
                let mut end = (start + PAGE).min(len).min(self.current.len());
                if Some(p) == torn && end > start {
                    let sectors = (end - start).div_ceil(SECTOR);
                    end = start + pick(rng, sectors + 1)? * SECTOR;
                    end = end.min(len);
                }
                for i in start..end {
                    if let (Some(d), Some(s)) = (next.get_mut(i), self.current.get(i)) {
                        *d = *s;
                    }
                }
            }
            self.current = next.clone();
            self.durable = next;
            self.dirty.clear();
            self.lost.clear();
            Ok(())
        }
    }

    impl State {
        /// The failed-store gate shared by every mutation.
        fn writable(&self) -> Result<()> {
            if self.failed {
                Err(Error::new(
                    ErrorKind::ReadOnly,
                    "simulated: data store has failed",
                ))
            } else {
                Ok(())
            }
        }

        /// Makes sure the file exists for a write or truncate, per `mode`.
        fn ensure(&mut self, id: u64, mode: ApplyMode) -> Result<()> {
            if self.files.get(&id).is_some_and(|f| f.exists) {
                return Ok(());
            }
            match mode {
                ApplyMode::Steady => Err(Error::new(
                    ErrorKind::Corrupt,
                    "simulated: data file missing for a live inode",
                )),
                ApplyMode::Recovery => {
                    self.files.entry(id).or_default().reset();
                    Ok(())
                }
            }
        }

        fn live(&self, id: u64) -> Result<&SimFile> {
            self.files
                .get(&id)
                .filter(|f| f.exists)
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "simulated: no such data file"))
        }

        fn live_mut(&mut self, id: u64) -> Result<&mut SimFile> {
            self.files
                .get_mut(&id)
                .filter(|f| f.exists)
                .ok_or_else(|| io_err("data file vanished"))
        }

        /// Consumes one write-fault tick; a hit fails the store.
        fn write_fault(&mut self) -> bool {
            let hit = countdown(&mut self.fail_write_in);
            if hit {
                self.failed = true;
            }
            hit
        }
    }

    /// The in-memory data store; clone it to keep a handle across crashes.
    #[derive(Debug, Clone, Default)]
    pub struct SimData {
        state: Arc<Mutex<State>>,
    }

    impl SimData {
        /// An empty store.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        fn lock(&self) -> Result<MutexGuard<'_, State>> {
            self.state.lock().map_err(|_| io_err("state lock poisoned"))
        }

        /// Simulates a crash and a restart: the store is usable again, with its failed flag and
        /// pending faults cleared.
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn crash(&self, mode: CrashMode, rng: &mut SeededRng) -> Result<()> {
            let mut s = self.lock()?;
            s.failed = false;
            s.fail_sync_in = None;
            s.fail_write_in = None;
            if mode == CrashMode::ProcessKill {
                // The page cache survives as it is; what is durable does not change.
                return Ok(());
            }
            let mut gone = Vec::new();
            for (&id, f) in &mut s.files {
                let keep = if f.exists == f.durable_exists {
                    f.exists
                } else {
                    coin(rng)?
                };
                if keep {
                    f.crash(rng)?;
                    f.exists = true;
                    f.durable_exists = true;
                } else {
                    gone.push(id);
                }
            }
            for id in gone {
                s.files.remove(&id);
            }
            Ok(())
        }

        /// Makes the `sync_dirty` call `n` calls from now fail (0 = the next one).
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn fail_sync_in(&self, n: u64) -> Result<()> {
            self.lock()?.fail_sync_in = Some(n);
            Ok(())
        }

        /// Makes the write, truncate or create `n` calls from now fail (0 = the next one); a
        /// failed `write_at` leaves a partial write behind.
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn fail_write_in(&self, n: u64) -> Result<()> {
            self.lock()?.fail_write_in = Some(n);
            Ok(())
        }

        /// Number of successful `sync_dirty` calls so far.
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn syncs(&self) -> Result<u64> {
            Ok(self.lock()?.syncs)
        }

        /// The durable bytes of a file, or `None` if it does not durably exist.
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn durable_bytes(&self, id: InodeId) -> Result<Option<Vec<u8>>> {
            let s = self.lock()?;
            Ok(s.files
                .get(&id.get())
                .filter(|f| f.durable_exists)
                .map(|f| f.durable.clone()))
        }

        /// The ids of the files that exist now, in ascending order.
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn files(&self) -> Result<Vec<InodeId>> {
            let s = self.lock()?;
            Ok(s.files
                .iter()
                .filter(|(_, f)| f.exists)
                .filter_map(|(&id, _)| InodeId::new(id))
                .collect())
        }
    }

    impl DataStore for SimData {
        fn create_empty(&self, id: InodeId) -> Result<()> {
            let mut s = self.lock()?;
            s.writable()?;
            if s.write_fault() {
                return Err(io_err("injected create failure"));
            }
            s.files.entry(id.get()).or_default().reset();
            Ok(())
        }

        fn write_at(&self, id: InodeId, off: u64, bytes: &[u8], mode: ApplyMode) -> Result<()> {
            let mut s = self.lock()?;
            s.writable()?;
            let start = to_size(off)?;
            let full_end = start
                .checked_add(bytes.len())
                .filter(|&e| e <= MAX_FILE)
                .ok_or_else(|| {
                    Error::new(ErrorKind::InvalidArgument, "simulated: write beyond limit")
                })?;
            s.ensure(id.get(), mode)?;
            let fail = s.write_fault();
            // A failed write may still have written a prefix.
            let n = if fail { bytes.len() / 2 } else { bytes.len() };
            let end = start + n;
            let f = s.live_mut(id.get())?;
            if f.current.len() < end {
                f.current.resize(end, 0);
            }
            if let (Some(dst), Some(src)) = (f.current.get_mut(start..end), bytes.get(..n)) {
                dst.copy_from_slice(src);
            }
            f.mark_dirty(start, end.max(start + 1));
            if fail {
                return Err(io_err("injected write failure"));
            }
            debug_assert_eq!(end, full_end);
            Ok(())
        }

        fn truncate(&self, id: InodeId, size: u64, mode: ApplyMode) -> Result<()> {
            let mut s = self.lock()?;
            s.writable()?;
            let len = to_size(size)?;
            s.ensure(id.get(), mode)?;
            if s.write_fault() {
                return Err(io_err("injected truncate failure"));
            }
            s.live_mut(id.get())?.resize(len);
            Ok(())
        }

        fn remove(&self, id: InodeId) -> Result<()> {
            let mut s = self.lock()?;
            s.writable()?;
            let Some(f) = s.files.get_mut(&id.get()) else {
                return Ok(());
            };
            if !f.exists {
                return Ok(());
            }
            f.exists = false;
            if !f.durable_exists {
                s.files.remove(&id.get());
            }
            Ok(())
        }

        fn read_at(&self, id: InodeId, off: u64, len: usize) -> Result<Vec<u8>> {
            let s = self.lock()?;
            let f = s.live(id.get())?;
            let size = f.current.len();
            let Ok(start) = usize::try_from(off) else {
                return Ok(Vec::new());
            };
            if start >= size {
                return Ok(Vec::new());
            }
            let end = start.saturating_add(len).min(size);
            Ok(f.current
                .get(start..end)
                .map(<[u8]>::to_vec)
                .unwrap_or_default())
        }

        fn size(&self, id: InodeId) -> Result<Option<u64>> {
            let s = self.lock()?;
            Ok(s.files
                .get(&id.get())
                .filter(|f| f.exists)
                .map(|f| u64::try_from(f.current.len()).unwrap_or(u64::MAX)))
        }

        fn sync_dirty(&self) -> Result<()> {
            let mut s = self.lock()?;
            s.writable()?;
            if countdown(&mut s.fail_sync_in) {
                for f in s.files.values_mut() {
                    f.fail_sync();
                }
                s.failed = true;
                return Err(io_err("injected fsync failure"));
            }
            s.files.retain(|_, f| f.exists);
            for f in s.files.values_mut() {
                f.sync();
                f.durable_exists = true;
            }
            s.syncs += 1;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ApplyMode, CrashMode, DataStore, SimData};
    use nerofs_core::ErrorKind;
    use nerofs_core::id::InodeId;
    use nerofs_core::rand::{Rng, SeededRng};

    use ApplyMode::{Recovery, Steady};

    fn id(n: u64) -> InodeId {
        InodeId::new(n).unwrap()
    }

    fn kind<T: std::fmt::Debug>(r: nerofs_core::Result<T>) -> ErrorKind {
        r.unwrap_err().kind()
    }

    #[test]
    fn create_write_read_size_truncate_remove() {
        let d = SimData::new();
        assert_eq!(d.size(id(2)).unwrap(), None);
        assert_eq!(kind(d.read_at(id(2), 0, 1)), ErrorKind::NotFound);
        d.create_empty(id(2)).unwrap();
        assert_eq!(d.size(id(2)).unwrap(), Some(0));
        d.write_at(id(2), 2, b"abc", Steady).unwrap();
        assert_eq!(d.size(id(2)).unwrap(), Some(5));
        assert_eq!(d.read_at(id(2), 0, 100).unwrap(), b"\0\0abc");
        assert_eq!(d.read_at(id(2), 3, 100).unwrap(), b"bc");
        assert_eq!(d.read_at(id(2), 1, 2).unwrap(), b"\0a");
        assert_eq!(d.read_at(id(2), 5, 4).unwrap(), b"");
        assert_eq!(d.read_at(id(2), u64::MAX, 4).unwrap(), b"");
        d.truncate(id(2), 3, Steady).unwrap();
        assert_eq!(d.read_at(id(2), 0, 10).unwrap(), b"\0\0a");
        d.truncate(id(2), 5, Steady).unwrap();
        assert_eq!(d.read_at(id(2), 0, 10).unwrap(), b"\0\0a\0\0");
        d.create_empty(id(2)).unwrap();
        assert_eq!(d.size(id(2)).unwrap(), Some(0));
        d.write_at(id(2), 0, b"x", Steady).unwrap();
        assert_eq!(d.files().unwrap(), vec![id(2)]);
        d.remove(id(2)).unwrap();
        assert_eq!(d.size(id(2)).unwrap(), None);
        assert!(d.files().unwrap().is_empty());
        d.remove(id(2)).unwrap(); // absent is Ok
        d.remove(id(99)).unwrap();
    }

    #[test]
    fn steady_mode_missing_file_is_corrupt_recovery_creates_it() {
        let d = SimData::new();
        assert_eq!(kind(d.write_at(id(5), 0, b"a", Steady)), ErrorKind::Corrupt);
        assert_eq!(kind(d.truncate(id(5), 1, Steady)), ErrorKind::Corrupt);
        // Corrupt is not a data-plane failure: the store stays writable.
        d.write_at(id(5), 1, b"a", Recovery).unwrap();
        assert_eq!(d.read_at(id(5), 0, 9).unwrap(), b"\0a");
        d.remove(id(5)).unwrap();
        d.truncate(id(5), 3, Recovery).unwrap();
        assert_eq!(d.size(id(5)).unwrap(), Some(3));
        // Recovery on an existing file keeps its bytes.
        d.write_at(id(5), 0, b"zz", Recovery).unwrap();
        d.write_at(id(5), 2, b"y", Recovery).unwrap();
        assert_eq!(d.read_at(id(5), 0, 9).unwrap(), b"zzy");
    }

    #[test]
    fn oversized_arguments_are_rejected_without_failing_the_store() {
        let d = SimData::new();
        d.create_empty(id(1)).unwrap();
        assert_eq!(
            kind(d.truncate(id(1), u64::MAX, Steady)),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(d.write_at(id(1), u64::MAX, b"a", Steady)),
            ErrorKind::InvalidArgument
        );
        d.write_at(id(1), 0, b"a", Steady).unwrap();
    }

    #[test]
    fn failed_write_leaves_a_prefix_and_the_store_sticky_failed() {
        let d = SimData::new();
        d.create_empty(id(1)).unwrap();
        d.fail_write_in(1).unwrap();
        d.write_at(id(1), 0, b"ok", Steady).unwrap();
        assert_eq!(kind(d.write_at(id(1), 2, b"abcd", Steady)), ErrorKind::Io);
        assert_eq!(d.read_at(id(1), 0, 10).unwrap(), b"okab");
        assert_eq!(
            kind(d.write_at(id(1), 0, b"x", Steady)),
            ErrorKind::ReadOnly
        );
        assert_eq!(kind(d.truncate(id(1), 0, Steady)), ErrorKind::ReadOnly);
        assert_eq!(kind(d.create_empty(id(2))), ErrorKind::ReadOnly);
        assert_eq!(kind(d.remove(id(1))), ErrorKind::ReadOnly);
        assert_eq!(kind(d.sync_dirty()), ErrorKind::ReadOnly);
        // Reads are still answered by the store.
        assert_eq!(d.size(id(1)).unwrap(), Some(4));
        // A restart clears the flag.
        d.crash(CrashMode::ProcessKill, &mut SeededRng::new(1))
            .unwrap();
        d.write_at(id(1), 0, b"x", Steady).unwrap();
    }

    #[test]
    fn failed_truncate_create_and_sync_are_sticky() {
        let d = SimData::new();
        d.create_empty(id(1)).unwrap();
        d.fail_write_in(0).unwrap();
        assert_eq!(kind(d.truncate(id(1), 5, Steady)), ErrorKind::Io);
        assert_eq!(d.size(id(1)).unwrap(), Some(0), "nothing applied");
        assert_eq!(kind(d.remove(id(1))), ErrorKind::ReadOnly);

        let d = SimData::new();
        d.fail_write_in(0).unwrap();
        assert_eq!(kind(d.create_empty(id(1))), ErrorKind::Io);
        assert_eq!(kind(d.create_empty(id(1))), ErrorKind::ReadOnly);

        let d = SimData::new();
        d.create_empty(id(1)).unwrap();
        d.fail_sync_in(1).unwrap();
        d.sync_dirty().unwrap();
        d.write_at(id(1), 0, b"a", Steady).unwrap();
        assert_eq!(kind(d.sync_dirty()), ErrorKind::Io);
        assert_eq!(kind(d.sync_dirty()), ErrorKind::ReadOnly);
        assert_eq!(
            kind(d.write_at(id(1), 0, b"a", Steady)),
            ErrorKind::ReadOnly
        );
        assert_eq!(d.syncs().unwrap(), 1);
    }

    #[test]
    fn sync_makes_data_and_existence_durable() {
        let d = SimData::new();
        d.create_empty(id(3)).unwrap();
        d.write_at(id(3), 0, b"hello", Steady).unwrap();
        assert_eq!(d.durable_bytes(id(3)).unwrap(), None);
        d.sync_dirty().unwrap();
        assert_eq!(d.durable_bytes(id(3)).unwrap().unwrap(), b"hello");
        d.remove(id(3)).unwrap();
        assert_eq!(
            d.durable_bytes(id(3)).unwrap().unwrap(),
            b"hello",
            "removal is dirty until synced"
        );
        d.sync_dirty().unwrap();
        assert_eq!(d.durable_bytes(id(3)).unwrap(), None);
        assert_eq!(d.syncs().unwrap(), 2);
    }

    #[test]
    fn synced_data_survives_power_loss_and_unsynced_pages_go_page_wise() {
        let (mut kept, mut lost) = (false, false);
        for seed in 0..200 {
            let d = SimData::new();
            d.create_empty(id(1)).unwrap();
            d.write_at(id(1), 0, &[1u8; 12_288], Steady).unwrap();
            d.sync_dirty().unwrap();
            d.write_at(id(1), 0, &[2u8; 12_288], Steady).unwrap();
            d.crash(CrashMode::PowerLoss, &mut SeededRng::new(seed))
                .unwrap();
            let bytes = d.read_at(id(1), 0, 20_000).unwrap();
            assert_eq!(bytes.len(), 12_288, "size never changed");
            assert!(bytes.iter().all(|&b| b == 1 || b == 2), "seed {seed}");
            for page in bytes.chunks(4096) {
                // A page is all new, all old, or (the one torn page) new sectors then old ones.
                let first_old = page.iter().position(|&b| b == 1).unwrap_or(page.len());
                assert!(
                    page.iter().skip(first_old).all(|&b| b == 1) && first_old % 512 == 0
                        || first_old == page.len(),
                    "seed {seed}"
                );
                kept |= page.iter().all(|&b| b == 2);
                lost |= page.iter().all(|&b| b == 1);
            }
            assert_eq!(d.durable_bytes(id(1)).unwrap().unwrap(), bytes);
        }
        assert!(kept && lost);
    }

    #[test]
    fn unsynced_creation_and_removal_may_or_may_not_persist() {
        let (mut created, mut not_created) = (false, false);
        let (mut removed, mut not_removed) = (false, false);
        for seed in 0..80 {
            let d = SimData::new();
            d.create_empty(id(1)).unwrap();
            d.write_at(id(1), 0, b"x", Steady).unwrap();
            d.sync_dirty().unwrap();
            d.create_empty(id(2)).unwrap();
            d.remove(id(1)).unwrap();
            d.crash(CrashMode::PowerLoss, &mut SeededRng::new(seed))
                .unwrap();
            let files = d.files().unwrap();
            created |= files.contains(&id(2));
            not_created |= !files.contains(&id(2));
            removed |= !files.contains(&id(1));
            not_removed |= files.contains(&id(1));
            if files.contains(&id(1)) {
                assert_eq!(d.read_at(id(1), 0, 9).unwrap(), b"x", "seed {seed}");
            }
        }
        assert!(created && not_created && removed && not_removed);
    }

    #[test]
    fn process_kill_keeps_the_page_cache_without_making_it_durable() {
        let d = SimData::new();
        d.create_empty(id(1)).unwrap();
        d.write_at(id(1), 0, b"abc", Steady).unwrap();
        d.crash(CrashMode::ProcessKill, &mut SeededRng::new(1))
            .unwrap();
        assert_eq!(d.read_at(id(1), 0, 9).unwrap(), b"abc");
        assert_eq!(d.durable_bytes(id(1)).unwrap(), None, "never synced");
        d.sync_dirty().unwrap();
        assert_eq!(d.durable_bytes(id(1)).unwrap().unwrap(), b"abc");
        d.write_at(id(1), 0, b"xyz", Steady).unwrap();
        d.crash(CrashMode::ProcessKill, &mut SeededRng::new(2))
            .unwrap();
        assert_eq!(d.read_at(id(1), 0, 9).unwrap(), b"xyz");
        assert_eq!(d.durable_bytes(id(1)).unwrap().unwrap(), b"abc");
    }

    #[test]
    fn lost_pages_stay_lost_unless_rewritten() {
        let d = SimData::new();
        d.create_empty(id(1)).unwrap();
        d.write_at(id(1), 0, &[1u8; 10], Steady).unwrap();
        d.sync_dirty().unwrap();
        d.write_at(id(1), 0, &[2u8; 10], Steady).unwrap();
        d.fail_sync_in(0).unwrap();
        assert!(d.sync_dirty().is_err());
        d.crash(CrashMode::ProcessKill, &mut SeededRng::new(1))
            .unwrap();
        assert_eq!(
            d.read_at(id(1), 0, 10).unwrap(),
            vec![2u8; 10],
            "page cache still shows it"
        );
        d.sync_dirty().unwrap();
        assert_eq!(
            d.durable_bytes(id(1)).unwrap().unwrap(),
            vec![1u8; 10],
            "but it never reaches the disk"
        );
        d.write_at(id(1), 0, &[2u8; 10], Steady).unwrap();
        d.sync_dirty().unwrap();
        assert_eq!(
            d.durable_bytes(id(1)).unwrap().unwrap(),
            vec![2u8; 10],
            "unless rewritten"
        );
    }

    #[test]
    fn pages_dropped_by_a_failed_sync_cannot_persist_at_power_loss() {
        let d = SimData::new();
        d.create_empty(id(1)).unwrap();
        d.write_at(id(1), 0, &[1u8; 100], Steady).unwrap();
        d.sync_dirty().unwrap();
        d.write_at(id(1), 0, &[2u8; 100], Steady).unwrap();
        d.fail_sync_in(0).unwrap();
        assert!(d.sync_dirty().is_err());
        d.crash(CrashMode::PowerLoss, &mut SeededRng::new(3))
            .unwrap();
        assert_eq!(d.read_at(id(1), 0, 100).unwrap(), vec![1u8; 100]);
    }

    #[derive(Debug, Clone)]
    enum Effect {
        Create(u64),
        Write(u64, u64, Vec<u8>),
        Truncate(u64, u64),
        Remove(u64),
    }

    fn apply(d: &SimData, e: &Effect, mode: ApplyMode) {
        match e {
            Effect::Create(i) => d.create_empty(id(*i)).unwrap(),
            Effect::Write(i, off, b) => d.write_at(id(*i), *off, b, mode).unwrap(),
            Effect::Truncate(i, sz) => d.truncate(id(*i), *sz, mode).unwrap(),
            Effect::Remove(i) => d.remove(id(*i)).unwrap(),
        }
    }

    fn below(rng: &mut SeededRng, n: u64) -> u64 {
        rng.next_u64().unwrap() % n
    }

    /// A valid effect sequence: writes and truncates only target live inodes.
    fn generate(rng: &mut SeededRng) -> Vec<Effect> {
        let mut live = [false; 4];
        let mut out = Vec::new();
        for _ in 0..(8 + below(rng, 24)) {
            let slot = usize::try_from(below(rng, 4)).unwrap();
            let ino = u64::try_from(slot).unwrap() + 2;
            let is_live = live.get(slot).copied().unwrap_or(false);
            let e = if !is_live {
                if below(rng, 5) == 0 {
                    Effect::Remove(ino) // removing an absent file
                } else {
                    Effect::Create(ino)
                }
            } else {
                match below(rng, 8) {
                    0 => Effect::Remove(ino),
                    1 => Effect::Create(ino),
                    2 | 3 => Effect::Truncate(ino, below(rng, 14_000)),
                    _ => {
                        let len = usize::try_from(1 + below(rng, 6_000)).unwrap();
                        let fill = u8::try_from(1 + below(rng, 250)).unwrap();
                        Effect::Write(ino, below(rng, 12_000), vec![fill; len])
                    }
                }
            };
            let now = !matches!(e, Effect::Remove(_));
            if let Some(l) = live.get_mut(slot) {
                *l = now;
            }
            out.push(e);
        }
        out
    }

    fn snapshot(d: &SimData) -> Vec<(u64, u64, Vec<u8>)> {
        d.files()
            .unwrap()
            .into_iter()
            .map(|i| {
                let size = d.size(i).unwrap().unwrap();
                (i.get(), size, d.read_at(i, 0, 1 << 20).unwrap())
            })
            .collect()
    }

    fn idempotency_run(seed: u64, mode: CrashMode) {
        let mut rng = SeededRng::new(seed);
        let seq = generate(&mut rng);
        let n = seq.len();

        let reference = SimData::new();
        for e in &seq {
            apply(&reference, e, Steady);
        }
        reference.sync_dirty().unwrap();

        // Apply a prefix with random sync points, then crash.
        let d = SimData::new();
        let crash_at = usize::try_from(below(&mut rng, u64::try_from(n).unwrap() + 1)).unwrap();
        let mut synced = 0;
        for (i, e) in seq.iter().take(crash_at).enumerate() {
            apply(&d, e, Steady);
            if below(&mut rng, 4) == 0 {
                d.sync_dirty().unwrap();
                synced = i + 1;
            }
        }
        d.crash(mode, &mut rng).unwrap();

        // Recovery replays the whole journal suffix from the last sync point (K + 1).
        for e in seq.iter().skip(synced) {
            apply(&d, e, Recovery);
        }
        d.sync_dirty().unwrap();
        assert_eq!(snapshot(&d), snapshot(&reference), "seed {seed} {mode:?}");
        for i in d.files().unwrap() {
            assert_eq!(
                d.durable_bytes(i).unwrap().unwrap(),
                d.read_at(i, 0, 1 << 20).unwrap(),
                "seed {seed}"
            );
        }
        // Applying the whole sequence a second time changes nothing.
        for e in &seq {
            apply(&d, e, Recovery);
        }
        assert_eq!(snapshot(&d), snapshot(&reference), "seed {seed} twice");
    }

    #[test]
    fn replay_from_the_last_sync_point_is_idempotent_after_power_loss() {
        for seed in 0..2_000 {
            idempotency_run(seed, CrashMode::PowerLoss);
        }
    }

    #[test]
    fn replay_from_the_last_sync_point_is_idempotent_after_process_kill() {
        for seed in 0..500 {
            idempotency_run(seed, CrashMode::ProcessKill);
        }
    }

    #[test]
    fn the_trait_is_object_safe_and_thread_safe() {
        fn takes(_: &(dyn DataStore + Send + Sync)) {}
        takes(&SimData::new());
    }
}
