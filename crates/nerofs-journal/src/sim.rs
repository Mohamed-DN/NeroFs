// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `SimDir`: an in-memory journal directory with a crash and fault model (feature `test-util`).
//!
//! Each file keeps what the "page cache" shows (`current`) and what is on "disk" (`durable`), and
//! tracks dirty 4 KiB pages. The directory keeps current and durable name tables.
//!
//! [`CrashMode::PowerLoss`] is deliberately harsher than real hardware ordering: every dirty page
//! independently persists or not, one persisted page may be torn at a 512-byte sector boundary,
//! the file size may or may not persist, and unsynced creations and removals may or may not
//! persist. [`CrashMode::ProcessKill`] leaves the page cache as it is (what `kill -9` leaves):
//! the next process reads every written byte, but nothing becomes durable by itself; unsynced
//! pages and names can still be lost by a later power loss, and pages whose writeback failed
//! never become durable unless rewritten. After a crash every handle from before it fails, as file
//! descriptors would.
//!
//! Faults: the next n-th data sync or write can be made to fail. A failed sync behaves like Linux
//! after an `fsync` error: the dirty pages are dropped from the durable image and a later sync does
//! not bring them back (INV-2).
//!
//! Corruption: [`SimDir::damage_media`] changes only the durable image, as a failing medium does.
//! The page cache still shows the good bytes, a later sync writes only dirty pages, and
//! [`JournalDir::read_medium`] reads the durable image. [`SimDir::drop_caches`] makes ordinary
//! reads see it too.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::{Error, ErrorKind, Result};

use crate::dir::{JournalDir, JournalFile, MediumRead, ReadSource, SyncHandle};

const PAGE: usize = 4096;
const SECTOR: usize = 512;

/// How a simulated crash treats unsynced state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashMode {
    /// The process dies; the page cache survives (everything written persists).
    ProcessKill,
    /// The machine loses power; unsynced pages, sizes and names may each be lost.
    PowerLoss,
}

/// One corruption of a file's durable image: the six kinds of `T-K1` (WP-2.5b §10.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Damage {
    /// Flips one bit.
    BitFlip {
        /// Byte offset.
        offset: usize,
        /// Bit number, taken modulo 8.
        bit: u8,
    },
    /// Overwrites a run of bytes; the part past the end of the file is dropped.
    ByteRun {
        /// Byte offset.
        offset: usize,
        /// The new bytes.
        bytes: Vec<u8>,
    },
    /// Zeroes a range (4 KiB for `T-K1`); the part past the end of the file is dropped.
    Zero {
        /// Byte offset.
        offset: usize,
        /// Number of bytes.
        len: usize,
    },
    /// Cuts the file.
    Truncate {
        /// The new length.
        len: usize,
    },
    /// Puts a valid item from elsewhere where another one was. The file length changes when the
    /// items differ in size.
    Swap {
        /// Byte offset of the replaced item.
        offset: usize,
        /// Length of the replaced item.
        len: usize,
        /// The other item.
        with: Vec<u8>,
    },
    /// Puts back earlier bytes of the whole file.
    OldVersion {
        /// The earlier file.
        bytes: Vec<u8>,
    },
}

impl Damage {
    /// `bytes` after this damage. Offsets past the end leave them unchanged.
    #[must_use]
    pub fn apply(&self, bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        match self {
            Self::BitFlip { offset, bit } => {
                if let Some(b) = out.get_mut(*offset) {
                    *b ^= 1 << (bit % 8);
                }
            }
            Self::ByteRun { offset, bytes } => {
                for (dst, src) in out.iter_mut().skip(*offset).zip(bytes) {
                    *dst = *src;
                }
            }
            Self::Zero { offset, len } => {
                for b in out.iter_mut().skip(*offset).take(*len) {
                    *b = 0;
                }
            }
            Self::Truncate { len } => out.truncate(*len),
            Self::Swap { offset, len, with } => {
                let start = (*offset).min(out.len());
                let end = start.saturating_add(*len).min(out.len());
                out.splice(start..end, with.iter().copied());
            }
            Self::OldVersion { bytes } => out.clone_from(bytes),
        }
        out
    }
}

#[derive(Debug, Default, Clone)]
struct SimFile {
    current: Vec<u8>,
    durable: Vec<u8>,
    dirty: BTreeSet<usize>,
    /// Pages whose data was dropped by a failed sync; they stay as on disk until rewritten.
    lost: BTreeSet<usize>,
}

#[derive(Debug, Default)]
struct State {
    files: BTreeMap<u64, SimFile>,
    names: BTreeMap<String, u64>,
    durable_names: BTreeMap<String, u64>,
    next_ino: u64,
    epoch: u64,
    syncs: u64,
    writes: u64,
    fail_sync_in: Option<u64>,
    fail_write_in: Option<u64>,
    fail_dir_in: Option<u64>,
    panic_sync_in: Option<u64>,
    medium_reads: u64,
    fail_medium_in: Option<u64>,
    garble_medium_in: Option<u64>,
    sync_delay: std::time::Duration,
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

    /// Writes back the size and the dirty pages only: a clean page is not rewritten, so damage to
    /// its durable copy stays, and neither is a lost one.
    fn sync(&mut self) {
        self.durable.resize(self.current.len(), 0);
        for &p in &self.dirty {
            let start = p * PAGE;
            let end = (start + PAGE).min(self.current.len());
            if let (Some(dst), Some(src)) = (
                self.durable.get_mut(start..end),
                self.current.get(start..end),
            ) {
                dst.copy_from_slice(src);
            }
        }
        self.dirty.clear();
    }

    /// Forgets the cached copy of every page that is not dirty.
    fn drop_cache(&mut self) {
        let mut next = self.durable.clone();
        if !self.dirty.is_empty() {
            next.resize(self.current.len(), 0);
        }
        for &p in &self.dirty {
            let start = p * PAGE;
            let end = (start + PAGE).min(self.current.len());
            if let (Some(dst), Some(src)) = (next.get_mut(start..end), self.current.get(start..end))
            {
                dst.copy_from_slice(src);
            }
        }
        self.current = next;
        self.lost.clear();
    }

    fn fail_sync(&mut self) {
        self.lost.extend(self.dirty.iter().copied());
        self.dirty.clear();
    }

    fn crash(&mut self, mode: CrashMode, rng: &mut SeededRng) -> Result<()> {
        if mode == CrashMode::ProcessKill {
            // The page cache survives as it is: dirty pages are still not durable, and pages
            // whose writeback failed still show the new bytes but will never reach the disk
            // unless rewritten (Linux after an fsync error, G2 finding F1).
            return Ok(());
        }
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

fn coin(rng: &mut SeededRng) -> Result<bool> {
    Ok(rng.next_u64()? & 1 == 1)
}

fn pick(rng: &mut SeededRng, n: usize) -> Result<usize> {
    let n64 = u64::try_from(n).unwrap_or(u64::MAX).max(1);
    Ok(usize::try_from(rng.next_u64()? % n64).unwrap_or(0))
}

/// A gate that holds group-commit syncs until released, so a test can queue callers behind a
/// sync without timing assumptions.
#[derive(Debug, Default)]
struct Gate {
    held: Mutex<bool>,
    open: Condvar,
    in_flight: AtomicU64,
}

/// The in-memory directory; clone it to keep a handle across crashes.
#[derive(Debug, Clone, Default)]
pub struct SimDir {
    state: Arc<Mutex<State>>,
    gate: Arc<Gate>,
}

impl SimDir {
    /// An empty directory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn wait_at_gate(&self) -> Result<()> {
        self.gate.in_flight.fetch_add(1, Ordering::SeqCst);
        let mut held = self.gate.held.lock().map_err(|_| io_err("gate poisoned"))?;
        while *held {
            held = self
                .gate
                .open
                .wait(held)
                .map_err(|_| io_err("gate poisoned"))?;
        }
        Ok(())
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "simulated: state lock poisoned"))
    }

    /// Simulates a crash. Handles opened before it stop working.
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn crash(&self, mode: CrashMode, rng: &mut SeededRng) -> Result<()> {
        let mut s = self.lock()?;
        s.epoch += 1;
        s.fail_sync_in = None;
        s.fail_write_in = None;
        s.fail_dir_in = None;
        s.panic_sync_in = None;
        if mode == CrashMode::ProcessKill {
            // Names stay as the kernel shows them; what is durable does not change (F3).
            let live: BTreeSet<u64> = s
                .names
                .values()
                .chain(s.durable_names.values())
                .copied()
                .collect();
            s.files.retain(|ino, _| live.contains(ino));
            return Ok(());
        }
        // Names: synced entries stay; unsynced creations and removals may or may not persist.
        let mut names = BTreeMap::new();
        let all: BTreeSet<String> = s
            .names
            .keys()
            .chain(s.durable_names.keys())
            .cloned()
            .collect();
        for name in all {
            let now = s.names.get(&name).copied();
            let disk = s.durable_names.get(&name).copied();
            let keep = match (mode, now, disk) {
                (CrashMode::ProcessKill, Some(i), _) => Some(i),
                (CrashMode::ProcessKill, None, _) => None,
                (CrashMode::PowerLoss, a, b) if a == b => a,
                (CrashMode::PowerLoss, a, b) => {
                    if coin(rng)? {
                        a
                    } else {
                        b
                    }
                }
            };
            if let Some(i) = keep {
                names.insert(name, i);
            }
        }
        let live: BTreeSet<u64> = names.values().copied().collect();
        s.files.retain(|ino, _| live.contains(ino));
        for f in s.files.values_mut() {
            f.crash(mode, rng)?;
        }
        s.durable_names = names.clone();
        s.names = names;
        Ok(())
    }

    /// A disk that does not answer: every call waits until the returned guard is dropped.
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn hang(&self) -> Result<impl Drop + '_> {
        self.lock()
    }

    /// Makes the data sync `n` calls from now fail (0 = the next one).
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn fail_sync_in(&self, n: u64) -> Result<()> {
        self.lock()?.fail_sync_in = Some(n);
        Ok(())
    }

    /// Makes the write `n` calls from now fail (0 = the next one); a failed write may leave a
    /// partial write behind.
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn fail_write_in(&self, n: u64) -> Result<()> {
        self.lock()?.fail_write_in = Some(n);
        Ok(())
    }

    /// Makes the directory operation (create, remove, directory sync) `n` calls from now fail.
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn fail_dir_op_in(&self, n: u64) -> Result<()> {
        self.lock()?.fail_dir_in = Some(n);
        Ok(())
    }

    /// Makes the medium read `n` calls from now fail (0 = the next one), as an unreadable sector.
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn fail_medium_read_in(&self, n: u64) -> Result<()> {
        self.lock()?.fail_medium_in = Some(n);
        Ok(())
    }

    /// Makes the medium read `n` calls from now return one wrong bit once (0 = the next one),
    /// while the media stays good: a memory, cable or controller fault.
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn garble_medium_read_in(&self, n: u64) -> Result<()> {
        self.lock()?.garble_medium_in = Some(n);
        Ok(())
    }

    /// Number of medium reads so far.
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn medium_reads(&self) -> Result<u64> {
        Ok(self.lock()?.medium_reads)
    }

    /// Makes the group-commit sync (the one made through a [`SyncHandle`], outside the journal lock)
    /// `n` calls from now panic (0 = the next one), to test that a panicking leader does not hang
    /// the waiters.
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn panic_sync_in(&self, n: u64) -> Result<()> {
        self.lock()?.panic_sync_in = Some(n);
        Ok(())
    }

    /// Holds every group-commit sync (through a [`SyncHandle`]) at its start until
    /// [`SimDir::release_syncs`], so callers can be queued behind it deterministically.
    ///
    /// # Errors
    ///
    /// Only if the gate's lock is poisoned.
    pub fn hold_syncs(&self) -> Result<()> {
        *self.gate.held.lock().map_err(|_| io_err("gate poisoned"))? = true;
        Ok(())
    }

    /// Lets the held syncs go, and every later one.
    ///
    /// # Errors
    ///
    /// Only if the gate's lock is poisoned.
    pub fn release_syncs(&self) -> Result<()> {
        *self.gate.held.lock().map_err(|_| io_err("gate poisoned"))? = false;
        self.gate.open.notify_all();
        Ok(())
    }

    /// How many group-commit syncs have reached [`SimDir::hold_syncs`]'s gate so far.
    #[must_use]
    pub fn syncs_started(&self) -> u64 {
        self.gate.in_flight.load(Ordering::SeqCst)
    }

    /// Makes every group-commit sync take `d` (device latency), so batching can be observed.
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn set_sync_delay(&self, d: std::time::Duration) -> Result<()> {
        self.lock()?.sync_delay = d;
        Ok(())
    }

    /// Number of successful data syncs so far.
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn syncs(&self) -> Result<u64> {
        Ok(self.lock()?.syncs)
    }

    /// Replaces a file's content, durable at once (for corruption tests and fuzzing).
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn put_durable(&self, name: &str, bytes: Vec<u8>) -> Result<()> {
        let mut s = self.lock()?;
        let ino = if let Some(&i) = s.names.get(name) {
            i
        } else {
            s.next_ino += 1;
            let i = s.next_ino;
            s.names.insert(name.to_owned(), i);
            s.durable_names.insert(name.to_owned(), i);
            i
        };
        s.files.insert(
            ino,
            SimFile {
                current: bytes.clone(),
                durable: bytes,
                ..SimFile::default()
            },
        );
        Ok(())
    }

    /// Damages the durable image of a file behind the page cache. Returns `false` when the image
    /// did not change: that is not a corruption, and a campaign must draw another one.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotFound`] for a missing name, or if the simulator's lock is poisoned.
    pub fn damage_media(&self, name: &str, damage: &Damage) -> Result<bool> {
        let mut s = self.lock()?;
        let ino = *s
            .names
            .get(name)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, format!("simulated: no {name}")))?;
        let f = file(&mut s, ino)?;
        let next = damage.apply(&f.durable);
        let changed = next != f.durable;
        f.durable = next;
        Ok(changed)
    }

    /// Drops every clean page from the simulated page cache, so ordinary reads see the media
    /// (what a reboot after a clean stop does).
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn drop_caches(&self) -> Result<()> {
        for f in self.lock()?.files.values_mut() {
            f.drop_cache();
        }
        Ok(())
    }

    /// The durable bytes of a file, if the name exists durably.
    ///
    /// # Errors
    ///
    /// Only if the simulator's lock is poisoned.
    pub fn durable_bytes(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let s = self.lock()?;
        Ok(s.durable_names
            .get(name)
            .and_then(|i| s.files.get(i))
            .map(|f| f.durable.clone()))
    }

    fn handle(&self, s: &State, ino: u64) -> SimFileHandle {
        SimFileHandle {
            dir: self.clone(),
            ino,
            epoch: s.epoch,
        }
    }

    fn dir_op(s: &mut State) -> Result<()> {
        if countdown(&mut s.fail_dir_in) {
            return Err(io_err("injected directory operation failure"));
        }
        Ok(())
    }
}

impl JournalDir for SimDir {
    type File = SimFileHandle;

    fn list(&self) -> Result<Vec<String>> {
        Ok(self.lock()?.names.keys().cloned().collect())
    }

    fn create_new(&self, name: &str) -> Result<SimFileHandle> {
        let mut s = self.lock()?;
        Self::dir_op(&mut s)?;
        if s.names.contains_key(name) {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!("simulated: {name} exists"),
            ));
        }
        s.next_ino += 1;
        let ino = s.next_ino;
        s.files.insert(ino, SimFile::default());
        s.names.insert(name.to_owned(), ino);
        Ok(self.handle(&s, ino))
    }

    fn open(&self, name: &str) -> Result<SimFileHandle> {
        let s = self.lock()?;
        let ino = *s
            .names
            .get(name)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, format!("simulated: no {name}")))?;
        Ok(self.handle(&s, ino))
    }

    fn remove(&self, name: &str) -> Result<()> {
        let mut s = self.lock()?;
        Self::dir_op(&mut s)?;
        s.names
            .remove(name)
            .map(|_| ())
            .ok_or_else(|| Error::new(ErrorKind::NotFound, format!("simulated: no {name}")))
    }

    fn sync_dir(&self) -> Result<()> {
        let mut s = self.lock()?;
        Self::dir_op(&mut s)?;
        s.durable_names = s.names.clone();
        Ok(())
    }

    fn read_medium(&self, name: &str, offset: u64, len: usize) -> Result<MediumRead> {
        let mut s = self.lock()?;
        let ino = *s
            .names
            .get(name)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, format!("simulated: no {name}")))?;
        s.medium_reads += 1;
        if countdown(&mut s.fail_medium_in) {
            return Err(io_err("injected medium read failure"));
        }
        let garble = countdown(&mut s.garble_medium_in);
        let media = &file(&mut s, ino)?.durable;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(media.len());
        let end = start.saturating_add(len).min(media.len());
        let mut bytes = media.get(start..end).unwrap_or_default().to_vec();
        if garble && let Some(b) = bytes.last_mut() {
            *b ^= 0x10;
        }
        Ok(MediumRead {
            bytes,
            file_len: u64::try_from(media.len()).unwrap_or(u64::MAX),
            source: ReadSource::Medium,
        })
    }
}

/// A file handle into a [`SimDir`].
#[derive(Debug)]
pub struct SimFileHandle {
    dir: SimDir,
    ino: u64,
    epoch: u64,
}

impl SimFileHandle {
    fn with<T>(&self, f: impl FnOnce(&mut State, u64) -> Result<T>) -> Result<T> {
        let mut s = self.dir.lock()?;
        if s.epoch != self.epoch {
            return Err(io_err("handle from before a crash"));
        }
        if !s.files.contains_key(&self.ino) {
            return Err(io_err("file no longer exists"));
        }
        f(&mut s, self.ino)
    }
}

fn file(s: &mut State, ino: u64) -> Result<&mut SimFile> {
    s.files
        .get_mut(&ino)
        .ok_or_else(|| io_err("file no longer exists"))
}

fn sync_file(s: &mut State, ino: u64) -> Result<()> {
    if countdown(&mut s.fail_sync_in) {
        file(s, ino)?.fail_sync();
        return Err(io_err("injected fsync failure"));
    }
    file(s, ino)?.sync();
    s.syncs += 1;
    Ok(())
}

impl JournalFile for SimFileHandle {
    fn len(&self) -> Result<u64> {
        self.with(|s, ino| Ok(u64::try_from(file(s, ino)?.current.len()).unwrap_or(u64::MAX)))
    }

    fn read_all(&self) -> Result<Vec<u8>> {
        self.with(|s, ino| Ok(file(s, ino)?.current.clone()))
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.with(|s, ino| {
            let start = usize::try_from(offset).map_err(|_| io_err("offset too large"))?;
            let fail = countdown(&mut s.fail_write_in);
            s.writes += 1;
            // A failed write may still have written a prefix.
            let n = if fail { data.len() / 2 } else { data.len() };
            let f = file(s, ino)?;
            let end = start + n;
            if f.current.len() < end {
                f.current.resize(end, 0);
            }
            if let (Some(dst), Some(src)) = (f.current.get_mut(start..end), data.get(..n)) {
                dst.copy_from_slice(src);
            }
            f.mark_dirty(start, end.max(start + 1));
            if fail {
                return Err(io_err("injected write failure"));
            }
            Ok(())
        })
    }

    fn truncate(&mut self, len: u64) -> Result<()> {
        self.with(|s, ino| {
            let len = usize::try_from(len).map_err(|_| io_err("length too large"))?;
            let f = file(s, ino)?;
            let old = f.current.len();
            f.current.resize(len, 0);
            let (lo, hi) = (len.min(old), len.max(old));
            f.mark_dirty(lo, hi.max(lo + 1));
            Ok(())
        })
    }

    fn sync_data(&mut self) -> Result<()> {
        self.with(sync_file)
    }

    fn sync_handle(&self) -> Result<Box<dyn SyncHandle>> {
        self.with(|_, _| Ok(()))?;
        Ok(Box::new(SimSync {
            dir: self.dir.clone(),
            ino: self.ino,
            epoch: self.epoch,
        }))
    }
}

struct SimSync {
    dir: SimDir,
    ino: u64,
    epoch: u64,
}

impl SyncHandle for SimSync {
    fn sync_data(&self) -> Result<()> {
        // Model device latency outside the lock, so concurrent appends can queue up.
        let delay = self.dir.lock()?.sync_delay;
        if !delay.is_zero() {
            #[allow(
                clippy::disallowed_methods,
                reason = "test-util fault model simulates device fsync latency"
            )]
            std::thread::sleep(delay);
        }
        self.dir.wait_at_gate()?;
        let panic_now = countdown(&mut self.dir.lock()?.panic_sync_in);
        #[allow(
            clippy::panic,
            reason = "fault injection: models a panicking host sync"
        )]
        if panic_now {
            panic!("simulated: panic during fsync");
        }
        let h = SimFileHandle {
            dir: self.dir.clone(),
            ino: self.ino,
            epoch: self.epoch,
        };
        h.with(sync_file)
    }
}

#[cfg(test)]
mod tests {
    use super::{CrashMode, Damage, SimDir};
    use crate::dir::{JournalDir, JournalFile};
    use nerofs_core::rand::SeededRng;

    #[test]
    fn synced_data_survives_power_loss() {
        let d = SimDir::new();
        let mut f = d.create_new("a").unwrap();
        f.write_at(0, &[1u8; 10_000]).unwrap();
        f.sync_data().unwrap();
        d.sync_dir().unwrap();
        for seed in 0..50 {
            let d2 = SimDir::new();
            let mut g = d2.create_new("a").unwrap();
            g.write_at(0, &[1u8; 10_000]).unwrap();
            g.sync_data().unwrap();
            d2.sync_dir().unwrap();
            g.write_at(10_000, &[2u8; 9_000]).unwrap();
            d2.crash(CrashMode::PowerLoss, &mut SeededRng::new(seed))
                .unwrap();
            let bytes = d2.open("a").unwrap().read_all().unwrap();
            assert_eq!(&bytes[..10_000], &[1u8; 10_000][..], "seed {seed}");
            assert!(bytes[10_000..].iter().all(|&b| b == 0 || b == 2));
        }
        assert!(f.sync_data().is_ok());
    }

    #[test]
    fn media_damage_hides_behind_the_cache_and_survives_a_later_sync() {
        let d = SimDir::new();
        let mut f = d.create_new("a").unwrap();
        d.sync_dir().unwrap();
        f.write_at(0, &[1u8; 10_000]).unwrap();
        f.sync_data().unwrap();
        let flip = Damage::BitFlip { offset: 5, bit: 0 };
        assert!(d.damage_media("a", &flip).unwrap());
        let same = Damage::ByteRun {
            offset: 100,
            bytes: vec![1; 4],
        };
        assert!(!d.damage_media("a", &same).unwrap(), "nothing changed");
        assert_eq!(f.read_all().unwrap(), vec![1u8; 10_000]);
        assert_eq!(d.read_medium("a", 4, 3).unwrap().bytes, [1, 0, 1]);
        // The next sync writes only the page it changed.
        f.write_at(10_000, &[2u8; 10]).unwrap();
        f.sync_data().unwrap();
        assert_eq!(d.durable_bytes("a").unwrap().unwrap()[5], 0);
        f.write_at(9_000, &[3u8; 1]).unwrap();
        d.drop_caches().unwrap();
        let seen = f.read_all().unwrap();
        assert_eq!((seen[5], seen[9_000], seen.len()), (0, 3, 10_010));
    }

    #[test]
    fn every_damage_kind_does_what_it_says() {
        let b: Vec<u8> = (1..=8).collect();
        let flip = Damage::BitFlip { offset: 0, bit: 1 };
        assert_eq!(flip.apply(&b), [3, 2, 3, 4, 5, 6, 7, 8]);
        let run = Damage::ByteRun {
            offset: 6,
            bytes: vec![9; 5],
        };
        assert_eq!(run.apply(&b), [1, 2, 3, 4, 5, 6, 9, 9]);
        let zero = Damage::Zero { offset: 7, len: 9 };
        assert_eq!(zero.apply(&b), [1, 2, 3, 4, 5, 6, 7, 0]);
        assert_eq!(Damage::Truncate { len: 2 }.apply(&b), [1, 2]);
        let swap = Damage::Swap {
            offset: 1,
            len: 6,
            with: vec![0; 2],
        };
        assert_eq!(swap.apply(&b), [1, 0, 0, 8]);
        let old = Damage::OldVersion { bytes: vec![4] };
        assert_eq!(old.apply(&b), [4]);
    }

    #[test]
    fn handles_die_with_a_crash_and_kill_keeps_page_cache() {
        let d = SimDir::new();
        let mut f = d.create_new("a").unwrap();
        f.write_at(0, b"abc").unwrap();
        d.crash(CrashMode::ProcessKill, &mut SeededRng::new(1))
            .unwrap();
        assert!(f.write_at(3, b"d").is_err());
        assert_eq!(d.open("a").unwrap().read_all().unwrap(), b"abc");
        // nothing became durable by itself
        assert_eq!(d.durable_bytes("a").unwrap(), None, "name never synced");
    }

    #[test]
    fn kill_after_failed_fsync_keeps_lost_pages_lost() {
        let d = SimDir::new();
        let mut f = d.create_new("a").unwrap();
        d.sync_dir().unwrap();
        f.write_at(0, &[1u8; 10]).unwrap();
        d.fail_sync_in(0).unwrap();
        assert!(f.sync_data().is_err());
        d.crash(CrashMode::ProcessKill, &mut SeededRng::new(1))
            .unwrap();
        let mut g = d.open("a").unwrap();
        assert_eq!(
            g.read_all().unwrap(),
            vec![1u8; 10],
            "page cache still shows it"
        );
        g.sync_data().unwrap();
        assert_eq!(
            d.durable_bytes("a").unwrap().unwrap(),
            vec![0u8; 10],
            "but it never reaches the disk"
        );
        g.write_at(0, &[1u8; 10]).unwrap();
        g.sync_data().unwrap();
        assert_eq!(
            d.durable_bytes("a").unwrap().unwrap(),
            vec![1u8; 10],
            "unless rewritten"
        );
    }

    #[test]
    fn unsynced_names_may_vanish_on_power_loss() {
        let mut seen = (false, false);
        for seed in 0..40 {
            let d = SimDir::new();
            d.create_new("x").unwrap();
            d.crash(CrashMode::PowerLoss, &mut SeededRng::new(seed))
                .unwrap();
            if d.list().unwrap().is_empty() {
                seen.0 = true;
            } else {
                seen.1 = true;
            }
        }
        assert_eq!(seen, (true, true));
    }

    #[test]
    fn failed_sync_loses_dirty_pages_for_good() {
        let d = SimDir::new();
        let mut f = d.create_new("a").unwrap();
        d.sync_dir().unwrap();
        f.write_at(0, &[1u8; 100]).unwrap();
        f.sync_data().unwrap();
        f.write_at(0, &[2u8; 100]).unwrap();
        d.fail_sync_in(0).unwrap();
        assert!(f.sync_data().is_err());
        f.sync_data().unwrap(); // "succeeds", but the dropped page is not rewritten
        assert_eq!(d.durable_bytes("a").unwrap().unwrap(), vec![1u8; 100]);
        assert_eq!(d.syncs().unwrap(), 2);
    }

    #[test]
    fn failed_write_leaves_a_partial_write() {
        let d = SimDir::new();
        let mut f = d.create_new("a").unwrap();
        d.fail_write_in(0).unwrap();
        assert!(f.write_at(0, b"abcd").is_err());
        assert_eq!(f.read_all().unwrap(), b"ab");
        d.fail_dir_op_in(0).unwrap();
        assert!(d.create_new("b").is_err());
        assert!(d.create_new("b").is_ok());
    }
}
