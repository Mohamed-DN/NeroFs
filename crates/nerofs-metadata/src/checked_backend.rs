// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The storage under redb: a file whose blocks are checked on every read (WP-2.5b §7).
//!
//! redb verifies page checksums only while it repairs or checks a file, not on ordinary reads, so
//! a page damaged under a running engine could give a wrong value or hide a key. [`CheckedFile`]
//! keeps a truncated BLAKE3 of every 4 KiB block in memory, updates it on every write and compares
//! it on every read. A mismatch latches [`Health`]: the engine then answers everything with
//! `Corrupt`, and nothing more is written.
//!
//! [`CowView`] is an in-memory copy-on-write view of the same file. redb recovers and checks the
//! file there first, so a damaged file is refused without changing a byte of it.
//!
//! Lock order: `sync` or `writer`, then `table`. A reader takes `writer` only to repeat a read that
//! did not match, because the mismatch may be a write in progress.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::ops::Bound;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{
    Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
};

use nerofs_core::space::HostRoom;
use nerofs_core::{Error, ErrorKind, Result};
use redb::{BackendError, StorageBackend};

use crate::engine::{MetaScrubFault, MetaScrubFinding, MetaScrubStep};

pub(crate) use raw::RawFile;

/// Unit of checking.
pub(crate) const BLOCK: usize = 4096;
const BLOCK_U64: u64 = 4096;
/// Bytes hashed per read while seeding, and the largest scrub step (WP-2.5b §6.4).
const CHUNK: usize = 4 * 1024 * 1024;
/// Most threads that hash the file while it is opened. Each needs a buffer of [`CHUNK`].
const SEED_THREADS: usize = 4;

type BlockHash = [u8; 16];
type IoResult<T> = std::result::Result<T, BackendError>;

/// Hash of a block; a block cut short by the end of the file counts as zero-filled.
fn hash_block(data: &[u8]) -> BlockHash {
    let digest = if data.len() == BLOCK {
        blake3::hash(data)
    } else {
        let mut padded = [0u8; BLOCK];
        for (to, from) in padded.iter_mut().zip(data) {
            *to = *from;
        }
        blake3::hash(&padded)
    };
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

/// A length or index that must fit in memory; an impossible one fails the lookup that follows.
fn index(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

fn past_end() -> BackendError {
    BackendError::from(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "access beyond the end of the metadata file",
    ))
}

fn is_eof(e: &BackendError) -> bool {
    matches!(e, BackendError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof)
}

/// A poisoned lock is used as it is: a half-done update leaves hashes that do not match, which
/// is reported as damage and never as good data.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether the engine may still trust its file and redb's memory. The first problem latches it.
#[derive(Debug, Default)]
pub(crate) struct Health {
    damage: OnceLock<String>,
}

impl Health {
    /// Records damage; only the first report is kept.
    pub(crate) fn latch(&self, what: String) {
        let _ = self.damage.set(what);
    }

    fn error(&self) -> Option<Error> {
        self.damage.get().map(|what| {
            Error::new(
                ErrorKind::Corrupt,
                format!("metadata engine stopped: {what}; keep the file and reopen the dataset"),
            )
        })
    }

    /// `Corrupt` once damage was found.
    pub(crate) fn check(&self) -> Result<()> {
        self.error().map_or(Ok(()), Err)
    }

    /// Runs code that calls redb. A panic latches; once latched, every error is `Corrupt` (redb
    /// itself would report a generic earlier I/O error).
    pub(crate) fn guarded<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        self.check()?;
        match catch_unwind(AssertUnwindSafe(f)) {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(self.error().unwrap_or(e)),
            Err(payload) => {
                let detail = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_owned())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "no message".to_owned());
                self.latch(format!("metadata file damaged, redb panicked ({detail})"));
                self.check()?;
                // Not reached: the latch is set above.
                Err(Error::new(ErrorKind::Corrupt, "metadata file damaged"))
            }
        }
    }
}

/// A storage backend that can also drop the kernel's cached copy of a range.
pub(crate) trait Medium: StorageBackend {
    /// Asks the kernel to forget its cached copy of a synced range, so that the next read comes
    /// from the medium. Returns whether the request was accepted; it is advisory.
    fn uncache(&self, offset: u64, len: u64) -> bool;

    /// Bytes before `end` that have no space on the host yet: writing them takes room, although the
    /// file does not grow. All of them if that is not known.
    fn unbacked_bytes(&self, end: u64) -> u64 {
        end
    }

    /// The file system of the file, if that is known.
    fn room(&self) -> Option<HostRoom> {
        None
    }
}

/// The figures of the file system `device`.
#[cfg(target_os = "linux")]
pub(crate) const fn host_room(fs: &rustix::fs::StatVfs, device: u64) -> HostRoom {
    let unlimited = fs.f_files == 0;
    HostRoom {
        total_bytes: fs.f_blocks.saturating_mul(fs.f_frsize),
        avail_bytes: fs.f_bavail.saturating_mul(fs.f_frsize),
        block_bytes: fs.f_frsize,
        total_files: if unlimited { u64::MAX } else { fs.f_files },
        avail_files: if unlimited { u64::MAX } else { fs.f_favail },
        device,
    }
}

/// The hashes and what is known about the blocks.
#[derive(Default)]
struct Table {
    /// Length of the file as NeroFS left it.
    len: u64,
    /// One hash per block.
    hashes: Vec<BlockHash>,
    /// Blocks written since the last sync began.
    unsynced: BTreeSet<u64>,
    /// Blocks covered by the sync in progress, or by one that failed.
    syncing: BTreeSet<u64>,
    /// Blocks of a failed write: old bytes, new bytes or a mix.
    unknown: BTreeSet<u64>,
}

impl Table {
    /// Whether the medium need not hold the hashed bytes yet.
    fn pending(&self, block: u64) -> bool {
        self.unsynced.contains(&block)
            || self.syncing.contains(&block)
            || self.unknown.contains(&block)
    }
}

/// A consistent copy of part of the table.
struct Span {
    len: u64,
    /// `None` for a block that is not (fully) on the medium yet.
    hashes: Vec<Option<BlockHash>>,
}

/// The metadata file with a hash for every block. Shared by redb (through [`CheckedBackend`]),
/// the check view and the scrub.
pub(crate) struct CheckedFile<M> {
    medium: M,
    health: Arc<Health>,
    /// `false` turns every comparison off (control runs of the corruption tests).
    enforce: bool,
    zero: BlockHash,
    table: RwLock<Table>,
    /// Serialises writes and length changes.
    writer: Mutex<()>,
    /// Serialises syncs, so that a finished one clears only its own blocks.
    sync: Mutex<()>,
    /// Counts the starts and ends of writes and length changes.
    changes: AtomicU64,
    /// A write, length change or sync failed: nothing may change the file any more (R-1.8-5).
    io_failed: AtomicBool,
    /// The whole-file lock is held here, so redb's own lock requests are already satisfied.
    locked: AtomicBool,
}

impl<M> fmt::Debug for CheckedFile<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckedFile")
            .field("enforce", &self.enforce)
            .field("health", &self.health)
            .field("io_failed", &self.io_failed)
            .finish_non_exhaustive()
    }
}

impl<M: Medium> CheckedFile<M> {
    /// Locks the file and hashes all of it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] if another process has the file open or it cannot be read.
    pub(crate) fn open(medium: M, health: Arc<Health>, enforce: bool) -> Result<Arc<Self>> {
        let file = Self {
            medium,
            health,
            enforce,
            zero: hash_block(&[]),
            table: RwLock::new(Table::default()),
            writer: Mutex::new(()),
            sync: Mutex::new(()),
            changes: AtomicU64::new(0),
            io_failed: AtomicBool::new(false),
            locked: AtomicBool::new(false),
        };
        let failed = |e: BackendError| {
            Error::new(ErrorKind::Io, "cannot read the metadata file").with_source(e)
        };
        match file
            .medium
            .try_lock_range(Bound::Unbounded, Bound::Unbounded)
        {
            Ok(true) => file.locked.store(true, Ordering::Release),
            Ok(false) => {
                return Err(Error::new(
                    ErrorKind::Io,
                    "metadata engine: the metadata file is already open (locked)",
                ));
            }
            // As redb does on a platform or file system without locks.
            Err(BackendError::Unsupported) => {}
            Err(e) => return Err(failed(e)),
        }
        if let Err(e) = file.seed() {
            file.release();
            return Err(failed(e));
        }
        Ok(Arc::new(file))
    }

    fn table(&self) -> RwLockReadGuard<'_, Table> {
        self.table.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn table_mut(&self) -> RwLockWriteGuard<'_, Table> {
        self.table.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn seed(&self) -> IoResult<()> {
        let len = self.medium.len()?;
        let hashes = if self.enforce {
            self.hash_all(len)?
        } else {
            Vec::new()
        };
        let mut table = self.table_mut();
        table.len = len;
        table.hashes = hashes;
        Ok(())
    }

    /// The hash of every block. Several threads take turns in reading, from the start of the file to its
    /// end, and hash side by side.
    fn hash_all(&self, len: u64) -> IoResult<Vec<BlockHash>> {
        let mut hashes = vec![BlockHash::default(); index(len.div_ceil(BLOCK_U64))];
        let threads = std::thread::available_parallelism()
            .map_or(1, NonZeroUsize::get)
            .min(SEED_THREADS)
            .min(index(len.div_ceil(CHUNK as u64)));
        // What is left to read, and the first error.
        let left = Mutex::new((hashes.chunks_mut(CHUNK / BLOCK).zip(0u64..), Ok(())));
        let work = || {
            let mut buf = vec![0u8; CHUNK.min(index(len))];
            loop {
                let (slots, n) = {
                    let mut left = lock(&left);
                    if left.1.is_err() {
                        return;
                    }
                    let Some((slots, chunk)) = left.0.next() else {
                        return;
                    };
                    let at = chunk * CHUNK as u64;
                    let n = buf.len().min(index(len - at));
                    if let Err(e) = self.medium.read(at, &mut buf[..n]) {
                        left.1 = Err(e);
                        return;
                    }
                    (slots, n)
                };
                for (slot, data) in slots.iter_mut().zip(buf[..n].chunks(BLOCK)) {
                    *slot = hash_block(data);
                }
            }
        };
        std::thread::scope(|s| {
            for _ in 1..threads {
                // Without one of them the others do its part.
                let _ = std::thread::Builder::new()
                    .name("nerofs-meta-hash".to_owned())
                    .spawn_scoped(s, work);
            }
            work();
        });
        let (_, read) = left.into_inner().unwrap_or_else(PoisonError::into_inner);
        read.map(|()| hashes)
    }

    /// Length of the file as NeroFS left it.
    pub(crate) fn known_len(&self) -> u64 {
        self.table().len
    }

    /// Releases the file lock. Harmless after redb already closed the backend.
    pub(crate) fn release(&self) {
        self.locked.store(false, Ordering::Release);
        // Nothing is left to do about a failure: the lock ends with the file at the latest.
        let _ = self.medium.close();
    }

    fn damaged(&self, what: String) -> BackendError {
        self.health.latch(what.clone());
        BackendError::from(io::Error::new(io::ErrorKind::InvalidData, what))
    }

    fn check_readable(&self) -> IoResult<()> {
        if self.health.check().is_err() {
            return Err(BackendError::from(io::Error::new(
                io::ErrorKind::InvalidData,
                "the metadata file is damaged",
            )));
        }
        Ok(())
    }

    fn check_writable(&self) -> IoResult<()> {
        self.check_readable()?;
        if self.io_failed.load(Ordering::Acquire) {
            return Err(BackendError::from(io::Error::other(
                "an earlier write or sync of the metadata file failed",
            )));
        }
        Ok(())
    }

    /// Latches a failed change of the file. The first failure is final, also `EINTR`.
    fn changed<T>(&self, r: IoResult<T>) -> IoResult<T> {
        if r.is_err() {
            self.io_failed.store(true, Ordering::Release);
        }
        r
    }

    /// First block of `buf` (which starts at block `first`) that does not match its hash.
    fn mismatch(&self, first: u64, buf: &[u8]) -> Option<u64> {
        let from = index(first);
        let expected = {
            let table = self.table();
            table
                .hashes
                .get(from..from.saturating_add(buf.len().div_ceil(BLOCK)))
                .map(<[BlockHash]>::to_vec)
        };
        let Some(expected) = expected else {
            return Some(first);
        };
        buf.chunks(BLOCK)
            .zip(&expected)
            .position(|(data, hash)| hash_block(data) != *hash)
            .map(|i| first + i as u64)
    }

    /// Reads whole blocks (the last one may end at the end of the file) and checks them.
    fn read_blocks(&self, first: u64, buf: &mut [u8]) -> IoResult<()> {
        match self.medium.read(first * BLOCK_U64, buf) {
            Ok(()) if self.mismatch(first, buf).is_none() => return Ok(()),
            Err(e) if !is_eof(&e) => return Err(e),
            _ => {}
        }
        // Perhaps a write was in progress. None is while the writer lock is held.
        let _writer = lock(&self.writer);
        self.read_settled(first, buf)
    }

    /// As [`Self::read_blocks`], with the writer lock held: a mismatch is final.
    fn read_settled(&self, first: u64, buf: &mut [u8]) -> IoResult<()> {
        let start = first * BLOCK_U64;
        let len = self.known_len();
        if start.saturating_add(buf.len() as u64) > len {
            return Err(past_end());
        }
        match self.medium.read(start, buf) {
            Ok(()) => {}
            Err(e) if is_eof(&e) => {
                return Err(self.damaged("the metadata file was cut short".to_owned()));
            }
            Err(e) => return Err(e),
        }
        let Some(bad) = self.mismatch(first, buf) else {
            return Ok(());
        };
        if self.table().unknown.contains(&bad) {
            return Err(BackendError::from(io::Error::other(
                "metadata block is undefined after a failed write",
            )));
        }
        Err(self.damaged(format!("metadata file damaged at byte {}", bad * BLOCK_U64)))
    }

    /// Reads and checks any byte range.
    pub(crate) fn read(&self, offset: u64, out: &mut [u8]) -> IoResult<()> {
        self.check_readable()?;
        if !self.enforce {
            return self.medium.read(offset, out);
        }
        if out.is_empty() {
            return Ok(());
        }
        let first = offset / BLOCK_U64;
        let skip = index(offset % BLOCK_U64);
        if skip == 0 && out.len().is_multiple_of(BLOCK) {
            return self.read_blocks(first, out);
        }
        // Part of a block can only be checked with the rest of it.
        let len = self.known_len();
        let end = offset
            .checked_add(out.len() as u64)
            .filter(|end| *end <= len)
            .ok_or_else(past_end)?;
        let start = first * BLOCK_U64;
        let stop = end.div_ceil(BLOCK_U64).saturating_mul(BLOCK_U64).min(len);
        let mut buf = vec![0u8; index(stop - start)];
        self.read_blocks(first, &mut buf)?;
        out.copy_from_slice(&buf[skip..skip + out.len()]);
        Ok(())
    }

    /// The bytes of one block, checked and zero-filled past the end of the file. The writer lock
    /// is held.
    fn settled_block(&self, block: u64, len: u64) -> IoResult<[u8; BLOCK]> {
        let mut data = [0u8; BLOCK];
        let valid = index(len.saturating_sub(block * BLOCK_U64)).min(BLOCK);
        if valid > 0 {
            self.read_settled(block, &mut data[..valid])?;
        }
        Ok(data)
    }

    /// Hashes of the blocks that `data` at `offset` touches, as they will be after the write. A
    /// partly overwritten block is checked first, so a write cannot give damage a valid hash.
    fn hashes_after(&self, offset: u64, data: &[u8], len: u64) -> IoResult<Vec<BlockHash>> {
        let mut hashes = Vec::with_capacity(data.len() / BLOCK + 2);
        let mut block = offset / BLOCK_U64;
        let mut at = index(offset % BLOCK_U64);
        let mut rest = data;
        while !rest.is_empty() {
            let (part, tail) = rest.split_at(rest.len().min(BLOCK - at));
            if part.len() == BLOCK {
                hashes.push(hash_block(part));
            } else {
                let mut whole = self.settled_block(block, len)?;
                whole[at..at + part.len()].copy_from_slice(part);
                hashes.push(hash_block(&whole));
            }
            rest = tail;
            at = 0;
            block += 1;
        }
        Ok(hashes)
    }

    fn write(&self, offset: u64, data: &[u8]) -> IoResult<()> {
        self.check_writable()?;
        if !self.enforce {
            return self.changed(self.medium.write(offset, data));
        }
        if data.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(data.len() as u64).ok_or_else(past_end)?;
        let _writer = lock(&self.writer);
        let hashes = self.hashes_after(offset, data, self.known_len())?;
        let first = offset / BLOCK_U64;
        let blocks = first..first + hashes.len() as u64;
        self.changes.fetch_add(1, Ordering::AcqRel);
        // Marked before the write, so a scrub does not take it for damage, and again after it,
        // because a sync may have started in between.
        self.table_mut().unsynced.extend(blocks.clone());
        let written = self.changed(self.medium.write(offset, data));
        // Counted at both ends: a scrub that began in between must notice this write.
        self.changes.fetch_add(1, Ordering::AcqRel);
        let mut table = self.table_mut();
        if written.is_err() {
            table.unknown.extend(blocks);
            return written;
        }
        table.unsynced.extend(blocks);
        if end > table.len {
            // The file grew, as with a plain file; a gap reads as zeros.
            table.len = end;
            table
                .hashes
                .resize(index(end.div_ceil(BLOCK_U64)), self.zero);
        }
        for (slot, hash) in table.hashes.iter_mut().skip(index(first)).zip(hashes) {
            *slot = hash;
        }
        Ok(())
    }

    fn set_len(&self, new: u64) -> IoResult<()> {
        self.check_writable()?;
        if !self.enforce {
            return self.changed(self.medium.set_len(new));
        }
        let _writer = lock(&self.writer);
        let old = self.known_len();
        let last = new / BLOCK_U64;
        let cut = index(new % BLOCK_U64);
        // Hash of a block that the new end cuts through.
        let tail = if new < old && cut > 0 {
            let mut data = self.settled_block(last, old)?;
            data[cut..].fill(0);
            Some(hash_block(&data))
        } else {
            None
        };
        self.changes.fetch_add(1, Ordering::AcqRel);
        self.changed(self.medium.set_len(new))?;
        self.changes.fetch_add(1, Ordering::AcqRel);
        let blocks = new.div_ceil(BLOCK_U64);
        let mut table = self.table_mut();
        table.len = new;
        table.hashes.resize(index(blocks), self.zero);
        if let (Some(hash), Some(slot)) = (tail, table.hashes.get_mut(index(last))) {
            *slot = hash;
        }
        if new < old {
            drop(table.unsynced.split_off(&blocks));
            drop(table.syncing.split_off(&blocks));
            drop(table.unknown.split_off(&blocks));
        }
        Ok(())
    }

    fn sync_data(&self) -> IoResult<()> {
        self.check_writable()?;
        let _sync = lock(&self.sync);
        {
            let mut table = self.table_mut();
            let written = std::mem::take(&mut table.unsynced);
            table.syncing.extend(written);
        }
        self.changed(self.medium.sync_data())?;
        self.table_mut().syncing.clear();
        Ok(())
    }

    fn len(&self) -> IoResult<u64> {
        self.check_readable()?;
        let _writer = lock(&self.writer);
        let len = self.medium.len()?;
        let known = self.known_len();
        if self.enforce && len != known && !self.io_failed.load(Ordering::Acquire) {
            return Err(self.damaged(format!(
                "the metadata file is {len} bytes long, expected {known}"
            )));
        }
        Ok(len)
    }

    fn span(&self, first: u64, blocks: usize) -> Span {
        let table = self.table();
        let hashes = table
            .hashes
            .iter()
            .skip(index(first))
            .take(blocks)
            .zip(first..)
            .map(|(hash, block)| (!table.pending(block)).then_some(*hash))
            .collect();
        Span {
            len: table.len,
            hashes,
        }
    }

    /// Hash of a block as read again from the medium, or `None` if it cannot be read.
    fn reread(&self, block: u64, len: u64, uncached: &mut bool) -> Option<BlockHash> {
        let start = block * BLOCK_U64;
        let valid = index(len.saturating_sub(start)).min(BLOCK);
        let mut data = [0u8; BLOCK];
        *uncached &= self.medium.uncache(start, BLOCK_U64);
        self.medium
            .read(start, &mut data[..valid])
            .ok()
            .map(|()| hash_block(&data))
    }

    /// Decides about a block whose first read did not match `seen`. Reads it twice more with the
    /// writer lock held, so only this rare case makes a commit wait.
    fn recheck(
        &self,
        block: u64,
        seen: Option<BlockHash>,
        changes: u64,
        uncached: &mut bool,
    ) -> Recheck {
        let _writer = lock(&self.writer);
        let now = self.span(block, 1);
        // Written and not synced yet, or cut off meanwhile.
        let Some(expected) = now.hashes.first().copied().flatten() else {
            return Recheck::Unchecked;
        };
        let a = self.reread(block, now.len, uncached);
        let b = self.reread(block, now.len, uncached);
        match (a, b) {
            (None, _) | (_, None) => Recheck::Bad(MetaScrubFault::Unreadable),
            (Some(a), Some(b)) if a == expected && b == expected => {
                if seen != Some(expected) {
                    // The block was rewritten after the first read; this content is intact.
                    Recheck::Good
                } else if self.changes.load(Ordering::Acquire) != changes {
                    // The first read may have met a write of this block.
                    Recheck::Unchecked
                } else {
                    Recheck::Bad(MetaScrubFault::Unstable)
                }
            }
            (Some(a), Some(b)) if a == b => Recheck::Bad(MetaScrubFault::Damaged),
            _ => Recheck::Bad(MetaScrubFault::Unstable),
        }
    }
}

enum Recheck {
    Good,
    Unchecked,
    Bad(MetaScrubFault),
}

/// What the engine needs from its file besides redb, without the medium's type.
pub(crate) trait Upkeep: Send + Sync {
    /// See [`crate::engine::MetadataEngine::scrub_step`].
    fn scrub_step(&self, from: u64, max_bytes: usize) -> Result<MetaScrubStep>;

    /// See [`Medium::unbacked_bytes`].
    fn unbacked_bytes(&self, end: u64) -> u64;

    /// Releases the file lock if redb could not.
    fn release(&self);

    /// See [`crate::engine::MetadataEngine::stop_writes`].
    fn stop_writes(&self);

    /// Whether a write or sync failed. redb does not tell of one that fails while it closes the file.
    fn has_failed(&self) -> bool;
}

impl<M: Medium> Upkeep for CheckedFile<M> {
    fn scrub_step(&self, from: u64, max_bytes: usize) -> Result<MetaScrubStep> {
        self.health.check()?;
        if !self.enforce {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "block checking of the metadata file is turned off",
            ));
        }
        let first = from / BLOCK_U64;
        let blocks = max_bytes.clamp(BLOCK, CHUNK) / BLOCK;
        let changes = self.changes.load(Ordering::Acquire);
        let before = self.span(first, blocks);
        let mut step = MetaScrubStep {
            next: None,
            matched_bytes: 0,
            unchecked_bytes: 0,
            findings: Vec::new(),
            uncached: true,
        };
        if before.hashes.is_empty() {
            return Ok(step);
        }
        let start = first * BLOCK_U64;
        let mut buf = vec![0u8; index(before.len - start).min(before.hashes.len() * BLOCK)];
        step.uncached = self.medium.uncache(start, buf.len() as u64);
        // One bad sector fails the whole read; the blocks are then read one by one.
        let readable = self.medium.read(start, &mut buf).is_ok();
        let after = self.span(first, blocks);
        for (i, data) in buf.chunks(BLOCK).enumerate() {
            let block = first + i as u64;
            let bytes = data.len() as u64;
            let Some(expected) = after.hashes.get(i).copied() else {
                // Cut off meanwhile: there is nothing left to check.
                break;
            };
            let pending = expected.is_none() || before.hashes[i].is_none();
            let seen = if pending {
                None
            } else if readable {
                Some(hash_block(data))
            } else {
                self.reread(block, before.len, &mut step.uncached)
            };
            let verdict = if pending {
                Recheck::Unchecked
            } else if seen.is_some() && seen == expected {
                Recheck::Good
            } else {
                self.recheck(block, expected, changes, &mut step.uncached)
            };
            match verdict {
                Recheck::Good => step.matched_bytes += bytes,
                Recheck::Unchecked => step.unchecked_bytes += bytes,
                Recheck::Bad(fault) => step.findings.push(MetaScrubFinding {
                    offset: block * BLOCK_U64,
                    fault,
                }),
            }
        }
        let end = start + buf.len() as u64;
        step.next = (end < after.len).then_some(end);
        Ok(step)
    }

    fn unbacked_bytes(&self, end: u64) -> u64 {
        self.medium.unbacked_bytes(end)
    }

    fn release(&self) {
        Self::release(self);
    }

    fn stop_writes(&self) {
        self.io_failed.store(true, Ordering::Release);
    }

    fn has_failed(&self) -> bool {
        self.io_failed.load(Ordering::Acquire) || self.health.check().is_err()
    }
}

/// The [`StorageBackend`] given to redb for the real file.
#[derive(Debug)]
pub(crate) struct CheckedBackend<M>(pub(crate) Arc<CheckedFile<M>>);

impl<M: Medium> StorageBackend for CheckedBackend<M> {
    fn len(&self) -> IoResult<u64> {
        self.0.len()
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> IoResult<()> {
        self.0.read(offset, out)
    }

    fn set_len(&self, len: u64) -> IoResult<()> {
        self.0.set_len(len)
    }

    fn sync_data(&self) -> IoResult<()> {
        self.0.sync_data()
    }

    fn write(&self, offset: u64, data: &[u8]) -> IoResult<()> {
        self.0.write(offset, data)
    }

    fn close(&self) -> IoResult<()> {
        self.0.locked.store(false, Ordering::Release);
        self.0.medium.close()
    }

    // The exclusive whole-file lock was taken before the check and is kept until `close`. It
    // covers every range redb asks for. Without it (no lock support) the calls are passed on.
    fn try_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> IoResult<bool> {
        if self.0.locked.load(Ordering::Acquire) {
            return Ok(true);
        }
        self.0.medium.try_lock_range(start, end)
    }

    fn try_lock_shared_range(&self, start: Bound<u64>, end: Bound<u64>) -> IoResult<bool> {
        if self.0.locked.load(Ordering::Acquire) {
            return Ok(true);
        }
        self.0.medium.try_lock_shared_range(start, end)
    }

    fn lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> IoResult<()> {
        if self.0.locked.load(Ordering::Acquire) {
            return Ok(());
        }
        self.0.medium.lock_range(start, end)
    }

    fn lock_shared_range(&self, start: Bound<u64>, end: Bound<u64>) -> IoResult<()> {
        if self.0.locked.load(Ordering::Acquire) {
            return Ok(());
        }
        self.0.medium.lock_shared_range(start, end)
    }

    fn unlock_range(&self, start: Bound<u64>, end: Bound<u64>) -> IoResult<()> {
        if self.0.locked.load(Ordering::Acquire) {
            return Ok(());
        }
        self.0.medium.unlock_range(start, end)
    }

    fn query_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> IoResult<bool> {
        if self.0.locked.load(Ordering::Acquire) {
            return Ok(false);
        }
        self.0.medium.query_lock_range(start, end)
    }
}

/// An in-memory copy-on-write view of the file. Changed blocks stay in memory, up to a limit.
pub(crate) struct CowView<M> {
    base: Arc<CheckedFile<M>>,
    /// Largest number of changed blocks.
    limit: usize,
    state: Mutex<ViewState>,
    over_limit: AtomicBool,
}

struct ViewState {
    len: u64,
    /// Bytes of the file that are still visible; shrinking hides the rest for good.
    base_len: u64,
    blocks: BTreeMap<u64, Box<[u8; BLOCK]>>,
    /// What was done to the view, in order; `None` if it is not kept.
    log: Option<Log>,
}

/// Every change of a view and every sync between them.
#[derive(Default)]
struct Log {
    steps: Vec<Step>,
    bytes: usize,
}

#[cfg_attr(test, derive(Clone))]
pub(crate) enum Step {
    Write(u64, Box<[u8]>),
    SetLen(u64),
    Sync,
}

impl<M> fmt::Debug for CowView<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CowView")
            .field("limit", &self.limit)
            .field("over_limit", &self.over_limit)
            .finish_non_exhaustive()
    }
}

impl<M: Medium> CowView<M> {
    pub(crate) fn new(base: Arc<CheckedFile<M>>, limit_bytes: usize) -> Arc<Self> {
        let len = base.known_len();
        Arc::new(Self {
            base,
            limit: limit_bytes / BLOCK,
            state: Mutex::new(ViewState {
                len,
                base_len: len,
                blocks: BTreeMap::new(),
                log: None,
            }),
            over_limit: AtomicBool::new(false),
        })
    }

    /// As [`Self::new`], but the view remembers its changes for [`Self::redo_on_file`]. They take at most
    /// as much memory again.
    pub(crate) fn with_log(base: Arc<CheckedFile<M>>, limit_bytes: usize) -> Arc<Self> {
        let view = Self::new(base, limit_bytes);
        lock(&view.state).log = Some(Log::default());
        view
    }

    fn note(&self, state: &mut ViewState, step: Step) {
        let Some(log) = &mut state.log else {
            return;
        };
        if let Step::Write(_, data) = &step {
            log.bytes = log.bytes.saturating_add(data.len());
        }
        if log.bytes.div_ceil(BLOCK) > self.limit {
            state.log = None;
        } else {
            log.steps.push(step);
        }
    }

    /// Whether the view remembers all its changes, and the file system surely has room for them. redb
    /// writes more when it closes a file than when it opens one, and with a full disk a dataset must
    /// still open.
    pub(crate) fn can_redo(&self) -> bool {
        let state = lock(&self.state);
        let (Some(log), Some(room)) = (&state.log, self.base.medium.room()) else {
            return false;
        };
        // Each write may go to a hole of the file.
        let most = room.reserve_bytes().saturating_add(log.bytes as u64);
        room.avail_bytes >= most
    }

    /// Does to the file what was done to the view: the same writes, changes of length and syncs in the
    /// same order, so a crash in the middle leaves what it would leave had redb worked on the file.
    /// Returns `false`, having changed nothing, if the view did not remember all of it.
    pub(crate) fn redo_on_file(&self) -> IoResult<bool> {
        let Some(log) = lock(&self.state).log.take() else {
            return Ok(false);
        };
        for step in log.steps {
            match step {
                Step::Write(offset, data) => self.base.write(offset, &data)?,
                Step::SetLen(len) => self.base.set_len(len)?,
                Step::Sync => self.base.sync_data()?,
            }
        }
        Ok(true)
    }

    #[cfg(test)]
    pub(crate) fn steps(&self) -> Vec<Step> {
        lock(&self.state)
            .log
            .as_ref()
            .map_or_else(Vec::new, |l| l.steps.clone())
    }

    /// Whether a change was refused because of the limit: the check then says nothing.
    pub(crate) fn over_limit(&self) -> bool {
        self.over_limit.load(Ordering::Acquire)
    }

    pub(crate) fn read(&self, offset: u64, out: &mut [u8]) -> IoResult<()> {
        self.read_state(&lock(&self.state), offset, out)
    }

    fn read_state(&self, state: &ViewState, offset: u64, out: &mut [u8]) -> IoResult<()> {
        let end = offset
            .checked_add(out.len() as u64)
            .filter(|end| *end <= state.len)
            .ok_or_else(past_end)?;
        if out.is_empty() {
            return Ok(());
        }
        let visible = index(state.base_len.saturating_sub(offset)).min(out.len());
        let (from_file, zeros) = out.split_at_mut(visible);
        zeros.fill(0);
        if !from_file.is_empty() {
            self.base.read(offset, from_file)?;
        }
        for (block, data) in state
            .blocks
            .range(offset / BLOCK_U64..end.div_ceil(BLOCK_U64))
        {
            let block_start = block * BLOCK_U64;
            let from = block_start.max(offset);
            let to = (block_start + BLOCK_U64).min(end);
            out[index(from - offset)..index(to - offset)]
                .copy_from_slice(&data[index(from - block_start)..index(to - block_start)]);
        }
        Ok(())
    }

    pub(crate) fn write(&self, offset: u64, data: &[u8]) -> IoResult<()> {
        let end = offset.checked_add(data.len() as u64).ok_or_else(past_end)?;
        let mut state = lock(&self.state);
        state.len = state.len.max(end);
        let mut block = offset / BLOCK_U64;
        let mut at = index(offset % BLOCK_U64);
        let mut rest = data;
        while !rest.is_empty() {
            let (part, tail) = rest.split_at(rest.len().min(BLOCK - at));
            if !state.blocks.contains_key(&block) {
                if state.blocks.len() >= self.limit {
                    self.over_limit.store(true, Ordering::Release);
                    return Err(BackendError::from(io::Error::other(
                        "the metadata check needs more memory than its limit",
                    )));
                }
                let mut copy = Box::new([0u8; BLOCK]);
                if part.len() < BLOCK {
                    let start = block * BLOCK_U64;
                    let valid = index(state.len - start).min(BLOCK);
                    self.read_state(&state, start, &mut copy[..valid])?;
                }
                state.blocks.insert(block, copy);
            }
            if let Some(target) = state.blocks.get_mut(&block) {
                target[at..at + part.len()].copy_from_slice(part);
            }
            rest = tail;
            at = 0;
            block += 1;
        }
        self.note(&mut state, Step::Write(offset, data.into()));
        Ok(())
    }

    fn set_len(&self, new: u64) {
        let mut state = lock(&self.state);
        if new < state.len {
            state.base_len = state.base_len.min(new);
            drop(state.blocks.split_off(&new.div_ceil(BLOCK_U64)));
            let cut = index(new % BLOCK_U64);
            if cut > 0
                && let Some(tail) = state.blocks.get_mut(&(new / BLOCK_U64))
            {
                tail[cut..].fill(0);
            }
        }
        state.len = new;
        self.note(&mut state, Step::SetLen(new));
    }
}

/// The [`StorageBackend`] given to redb for the view. It has no locks: the file under it is
/// locked and the view is private.
#[derive(Debug)]
pub(crate) struct ViewBackend<M>(pub(crate) Arc<CowView<M>>);

impl<M: Medium> StorageBackend for ViewBackend<M> {
    fn len(&self) -> IoResult<u64> {
        Ok(lock(&self.0.state).len)
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> IoResult<()> {
        self.0.read(offset, out)
    }

    fn set_len(&self, len: u64) -> IoResult<()> {
        self.0.set_len(len);
        Ok(())
    }

    fn sync_data(&self) -> IoResult<()> {
        self.0.note(&mut lock(&self.0.state), Step::Sync);
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> IoResult<()> {
        self.0.write(offset, data)
    }
}

#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "RawFile is the real file seam under the metadata engine (B-P2-04)"
)]
mod raw {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::ops::Bound;
    use std::path::Path;

    use redb::StorageBackend;
    use redb::backends::FileBackend;

    use super::{IoResult, Medium};
    use nerofs_core::space::HostRoom;

    /// redb's file backend, but with a sync that is issued once.
    #[derive(Debug)]
    pub(crate) struct RawFile {
        backend: FileBackend,
        /// The same open file (a duplicated descriptor), for calls the backend does not offer.
        file: File,
    }

    impl RawFile {
        pub(crate) fn open(path: &Path, create: bool) -> io::Result<Self> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(create)
                .truncate(false)
                .open(path)?;
            Ok(Self {
                backend: FileBackend::new(file.try_clone()?),
                file,
            })
        }

        /// Whether another process holds the older whole-file lock (`flock`), which the byte-range
        /// locks do not see on Linux. redb makes the same test before its first range.
        #[cfg(target_os = "linux")]
        fn flocked_elsewhere(&self) -> io::Result<bool> {
            match self.file.try_lock() {
                Ok(()) => self.file.unlock().map(|()| false),
                Err(std::fs::TryLockError::WouldBlock) => Ok(true),
                Err(std::fs::TryLockError::Error(_)) => Ok(false),
            }
        }

        #[cfg(not(target_os = "linux"))]
        #[allow(clippy::unused_self, clippy::unnecessary_wraps, reason = "as on Linux")]
        fn flocked_elsewhere(&self) -> io::Result<bool> {
            Ok(false)
        }
    }

    impl Medium for RawFile {
        #[cfg(target_os = "linux")]
        fn uncache(&self, offset: u64, len: u64) -> bool {
            use rustix::fs::{Advice, fadvise};
            // A length of 0 would mean "to the end of the file".
            std::num::NonZeroU64::new(len)
                .is_none_or(|n| fadvise(&self.file, offset, Some(n), Advice::DontNeed).is_ok())
        }

        #[cfg(not(target_os = "linux"))]
        fn uncache(&self, _offset: u64, _len: u64) -> bool {
            false
        }

        #[cfg(target_os = "linux")]
        fn room(&self) -> Option<HostRoom> {
            let fs = rustix::fs::fstatvfs(&self.file).ok()?;
            let file = rustix::fs::fstat(&self.file).ok()?;
            Some(super::host_room(&fs, file.st_dev))
        }

        // Every access of the backend names its offset, so moving the one of the file is no harm.
        #[cfg(target_os = "linux")]
        fn unbacked_bytes(&self, end: u64) -> u64 {
            use rustix::fs::{SeekFrom, seek};
            let mut unbacked = 0;
            let mut at = 0;
            while at < end {
                let data = match seek(&self.file, SeekFrom::Data(at)) {
                    Ok(data) => data.min(end),
                    // Nothing but a hole follows.
                    Err(rustix::io::Errno::NXIO) => end,
                    Err(_) => return end,
                };
                unbacked += data.saturating_sub(at);
                if data == end {
                    break;
                }
                match seek(&self.file, SeekFrom::Hole(data)) {
                    Ok(hole) if hole > data => at = hole,
                    _ => return end,
                }
            }
            unbacked
        }
    }

    impl StorageBackend for RawFile {
        fn len(&self) -> IoResult<u64> {
            self.backend.len()
        }

        fn read(&self, offset: u64, out: &mut [u8]) -> IoResult<()> {
            self.backend.read(offset, out)
        }

        fn set_len(&self, len: u64) -> IoResult<()> {
            self.backend.set_len(len)
        }

        // R-1.8-5: std's `sync_data` retries on `EINTR`, and a retried sync can report success for
        // data whose write error the first call consumed.
        #[cfg(target_os = "linux")]
        fn sync_data(&self) -> IoResult<()> {
            rustix::fs::fdatasync(&self.file).map_err(|e| io::Error::from(e).into())
        }

        #[cfg(not(target_os = "linux"))]
        fn sync_data(&self) -> IoResult<()> {
            self.backend.sync_data()
        }

        fn write(&self, offset: u64, data: &[u8]) -> IoResult<()> {
            self.backend.write(offset, data)
        }

        fn close(&self) -> IoResult<()> {
            self.backend.close()
        }

        fn try_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> IoResult<bool> {
            if start == Bound::Unbounded && end == Bound::Unbounded && self.flocked_elsewhere()? {
                return Ok(false);
            }
            self.backend.try_lock_range(start, end)
        }

        fn try_lock_shared_range(&self, start: Bound<u64>, end: Bound<u64>) -> IoResult<bool> {
            self.backend.try_lock_shared_range(start, end)
        }

        fn lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> IoResult<()> {
            self.backend.lock_range(start, end)
        }

        fn lock_shared_range(&self, start: Bound<u64>, end: Bound<u64>) -> IoResult<()> {
            self.backend.lock_shared_range(start, end)
        }

        fn unlock_range(&self, start: Bound<u64>, end: Bound<u64>) -> IoResult<()> {
            self.backend.unlock_range(start, end)
        }

        fn query_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> IoResult<bool> {
            self.backend.query_lock_range(start, end)
        }
    }
}

/// Fault injection below the checked file.
#[cfg(test)]
pub(crate) mod testing {
    use std::io;
    use std::ops::Bound;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    use nerofs_core::space::HostRoom;
    use redb::{BackendError, StorageBackend};

    use super::{IoResult, Medium, RawFile};

    #[derive(Debug, Default)]
    pub(crate) struct Faults {
        /// Writes store the first half and fail with `EIO`.
        pub(crate) write: AtomicBool,
        /// Syncs fail with `EINTR`.
        pub(crate) sync: AtomicBool,
        /// Length changes fail.
        pub(crate) set_len: AtomicBool,
        /// The change that brings [`Self::changes`] to this number fails, if it is not zero.
        pub(crate) fail_at: AtomicUsize,
        /// A write that fails stores nothing: the file is as a process killed before it leaves it.
        pub(crate) lose_write: AtomicBool,
        pub(crate) panic_on_read: AtomicBool,
        /// The next this many reads return one flipped bit.
        pub(crate) flip_reads: AtomicUsize,
        /// Reads that begin here or behind it fail, if it is not zero.
        pub(crate) bad_from: AtomicU64,
        /// A write that fails does so for want of room.
        pub(crate) full: AtomicBool,
        /// What is free on the disk; 0 stands for plenty. Only told: writes do not fail.
        pub(crate) avail: AtomicU64,
        /// Bytes read so far.
        pub(crate) bytes_read: AtomicU64,
        pub(crate) syncs: AtomicUsize,
        writes: AtomicUsize,
        resizes: AtomicUsize,
    }

    impl Faults {
        /// Calls so far that could change the file.
        pub(crate) fn changes(&self) -> usize {
            self.syncs.load(Ordering::SeqCst)
                + self.writes.load(Ordering::SeqCst)
                + self.resizes.load(Ordering::SeqCst)
        }

        fn fails(&self, kind: &AtomicBool) -> bool {
            kind.load(Ordering::SeqCst) || self.fail_at.load(Ordering::SeqCst) == self.changes()
        }
    }

    /// The real file with switchable faults.
    #[derive(Debug)]
    pub(crate) struct FaultyFile {
        file: RawFile,
        faults: Arc<Faults>,
    }

    impl FaultyFile {
        pub(crate) const ROOM: HostRoom = HostRoom {
            total_bytes: 1 << 40,
            avail_bytes: 1 << 39,
            block_bytes: 4096,
            total_files: u64::MAX,
            avail_files: u64::MAX,
            device: 1,
        };

        pub(crate) fn open(path: &Path) -> (Self, Arc<Faults>) {
            let faults = Arc::new(Faults::default());
            let file = Self {
                file: RawFile::open(path, true).unwrap(),
                faults: Arc::clone(&faults),
            };
            (file, faults)
        }
    }

    impl Medium for FaultyFile {
        fn uncache(&self, _offset: u64, _len: u64) -> bool {
            true
        }

        fn room(&self) -> Option<HostRoom> {
            let avail = self.faults.avail.load(Ordering::SeqCst);
            Some(HostRoom {
                avail_bytes: if avail == 0 {
                    Self::ROOM.avail_bytes
                } else {
                    avail
                },
                ..Self::ROOM
            })
        }
    }

    impl StorageBackend for FaultyFile {
        fn len(&self) -> IoResult<u64> {
            self.file.len()
        }

        fn read(&self, offset: u64, out: &mut [u8]) -> IoResult<()> {
            assert!(
                !self.faults.panic_on_read.load(Ordering::SeqCst),
                "injected panic"
            );
            let bad_from = self.faults.bad_from.load(Ordering::SeqCst);
            if bad_from != 0 && offset >= bad_from {
                return Err(BackendError::from(io::Error::other("injected read error")));
            }
            self.faults
                .bytes_read
                .fetch_add(out.len() as u64, Ordering::SeqCst);
            self.file.read(offset, out)?;
            let flip = self
                .faults
                .flip_reads
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
            if flip.is_ok()
                && let Some(b) = out.first_mut()
            {
                *b ^= 1;
            }
            Ok(())
        }

        fn set_len(&self, len: u64) -> IoResult<()> {
            self.faults.resizes.fetch_add(1, Ordering::SeqCst);
            if self.faults.fails(&self.faults.set_len) {
                return Err(BackendError::from(io::Error::from(
                    io::ErrorKind::StorageFull,
                )));
            }
            self.file.set_len(len)
        }

        fn sync_data(&self) -> IoResult<()> {
            self.faults.syncs.fetch_add(1, Ordering::SeqCst);
            if self.faults.fails(&self.faults.sync) {
                return Err(BackendError::from(io::Error::from(
                    io::ErrorKind::Interrupted,
                )));
            }
            self.file.sync_data()
        }

        fn write(&self, offset: u64, data: &[u8]) -> IoResult<()> {
            self.faults.writes.fetch_add(1, Ordering::SeqCst);
            if self.faults.fails(&self.faults.write) {
                if !self.faults.lose_write.load(Ordering::SeqCst) {
                    self.file.write(offset, &data[..data.len() / 2])?;
                }
                let full = self.faults.full.load(Ordering::SeqCst);
                return Err(BackendError::from(if full {
                    io::Error::from(io::ErrorKind::StorageFull)
                } else {
                    io::Error::other("injected write error")
                }));
            }
            self.file.write(offset, data)
        }

        fn close(&self) -> IoResult<()> {
            self.file.close()
        }

        fn try_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> IoResult<bool> {
            self.file.try_lock_range(start, end)
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "unit tests damage the real file behind the engine"
)]
mod tests {
    use std::io::{Seek, SeekFrom, Write};
    use std::ops::Bound;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use nerofs_core::ErrorKind;
    use nerofs_core::rand::{Rng, SeededRng};
    use redb::StorageBackend;

    use super::testing::{Faults, FaultyFile};
    use super::{
        BLOCK, BLOCK_U64, CHUNK, CheckedBackend, CheckedFile, CowView, Health, Medium, Upkeep,
        ViewBackend,
    };
    use crate::engine::{MetaScrubFault, MetaScrubOutcome};

    type File = Arc<CheckedFile<FaultyFile>>;

    struct Rig {
        dir: tempfile::TempDir,
        file: File,
        faults: Arc<Faults>,
        health: Arc<Health>,
    }

    impl Rig {
        fn path(&self) -> PathBuf {
            self.dir.path().join("f")
        }
    }

    /// A checked file holding `content`, everything synced.
    fn rig(content: &[u8]) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, content).unwrap();
        let (medium, faults) = FaultyFile::open(&path);
        let health = Arc::new(Health::default());
        let file = CheckedFile::open(medium, Arc::clone(&health), true).unwrap();
        Rig {
            dir,
            file,
            faults,
            health,
        }
    }

    /// Changes one byte of the file behind the checks.
    fn damage(path: &Path, at: u64) {
        let old = std::fs::read(path).unwrap()[usize::try_from(at).unwrap()];
        let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        f.seek(SeekFrom::Start(at)).unwrap();
        f.write_all(&[old ^ 0x10]).unwrap();
    }

    fn below(rng: &mut SeededRng, n: usize) -> usize {
        usize::try_from(rng.next_u64().unwrap() % (n as u64)).unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gaps_that_were_never_written_are_found() {
        const PART: u64 = 1 << 20;
        let d = tempfile::tempdir().unwrap();
        let file = super::RawFile::open(&d.path().join("f"), true).unwrap();
        assert_eq!(file.unbacked_bytes(PART), PART);
        let part = vec![1; usize::try_from(PART).unwrap()];
        file.set_len(4 * PART).unwrap();
        file.write(0, &part).unwrap();
        file.write(2 * PART, &part).unwrap();
        file.sync_data().unwrap();
        for (end, unbacked) in [(1, 0), (2, 1), (3, 1), (4, 2), (5, 3)] {
            assert_eq!(file.unbacked_bytes(end * PART), unbacked * PART, "{end}");
        }
        assert_eq!(file.unbacked_bytes(PART + PART / 2), PART / 2);
    }

    #[test]
    fn random_operations_match_a_plain_buffer_and_a_view_leaves_the_file_alone() {
        const MAX: usize = 9 * BLOCK;
        for seed in 0..20 {
            let mut rng = SeededRng::new(seed);
            let r = rig(&[]);
            let mut model: Vec<u8> = Vec::new();
            let mut view: Option<(Arc<CowView<FaultyFile>>, Vec<u8>)> = None;
            for step in 0..300 {
                // Halfway, freeze the file and continue on a view of it.
                if step == 150 {
                    r.file.sync_data().unwrap();
                    let v = CowView::new(Arc::clone(&r.file), 4096 * BLOCK);
                    view = Some((v, model.clone()));
                }
                let what = format!("seed {seed} step {step}");
                match below(&mut rng, 5) {
                    0 => {
                        let new = below(&mut rng, MAX);
                        match &view {
                            Some((v, _)) => v.set_len(new as u64),
                            None => r.file.set_len(new as u64).unwrap(),
                        }
                        model.resize(new, 0);
                    }
                    1 | 2 => {
                        let at = below(&mut rng, model.len() + 1);
                        let mut data = vec![0u8; below(&mut rng, 3 * BLOCK)];
                        rng.fill_bytes(&mut data).unwrap();
                        match &view {
                            Some((v, _)) => v.write(at as u64, &data).unwrap(),
                            None => r.file.write(at as u64, &data).unwrap(),
                        }
                        let end = at + data.len();
                        if model.len() < end {
                            model.resize(end, 0);
                        }
                        model[at..end].copy_from_slice(&data);
                    }
                    _ => {
                        let at = below(&mut rng, model.len() + 1);
                        let mut out = vec![1u8; below(&mut rng, model.len() - at + 1)];
                        match &view {
                            Some((v, _)) => v.read(at as u64, &mut out).unwrap(),
                            None => r.file.read(at as u64, &mut out).unwrap(),
                        }
                        assert_eq!(out, model[at..at + out.len()], "{what}");
                    }
                }
            }
            let (_, frozen) = view.unwrap();
            assert_eq!(std::fs::read(r.path()).unwrap(), frozen, "seed {seed}");
            r.health.check().unwrap();
        }
    }

    #[test]
    fn reads_beyond_the_end_fail_without_a_latch() {
        let r = rig(&[1u8; BLOCK + 10]);
        let mut out = [0u8; 20];
        assert!(r.file.read(BLOCK_U64, &mut out).is_err());
        assert!(r.file.read(8 * BLOCK_U64, &mut [0u8; BLOCK]).is_err());
        assert!(r.file.read(u64::MAX - 3, &mut out).is_err());
        r.health.check().unwrap();
        r.file.read(BLOCK_U64, &mut out[..10]).unwrap();
        assert_eq!(out[..10], [1u8; 10]);
    }

    #[test]
    fn damage_is_found_by_any_read_of_the_block_and_latches() {
        for (at, len) in [(0, 3 * BLOCK), (5000, 1), (4000, 200)] {
            let r = rig(&[3u8; 3 * BLOCK]);
            damage(&r.path(), 8191);
            assert!(r.file.read(at, &mut vec![0u8; len]).is_err());
            assert_eq!(r.health.check().unwrap_err().kind(), ErrorKind::Corrupt);
            // Nothing works any more, not even on intact blocks.
            assert!(r.file.read(0, &mut [0u8; 8]).is_err());
            let changes = r.faults.changes();
            assert!(r.file.write(0, &[0u8; BLOCK]).is_err());
            assert!(r.file.sync_data().is_err());
            assert!(r.file.set_len(0).is_err());
            assert_eq!(r.faults.changes(), changes);
        }
    }

    /// Rewriting part of a damaged block must not give the damage a valid hash.
    #[test]
    fn a_partial_write_does_not_cover_damage() {
        let r = rig(&[3u8; 2 * BLOCK]);
        damage(&r.path(), 100);
        let before = std::fs::read(r.path()).unwrap();
        assert!(r.file.write(0, &[9u8; 50]).is_err());
        assert_eq!(r.health.check().unwrap_err().kind(), ErrorKind::Corrupt);
        assert_eq!(std::fs::read(r.path()).unwrap(), before);
        // A write of the whole block replaces it.
        let r = rig(&[3u8; 2 * BLOCK]);
        damage(&r.path(), 100);
        r.file.write(0, &[9u8; BLOCK]).unwrap();
        r.file.read(0, &mut [0u8; 2 * BLOCK]).unwrap();
    }

    #[test]
    fn a_length_changed_outside_is_damage() {
        let r = rig(&[3u8; 2 * BLOCK]);
        std::fs::OpenOptions::new()
            .write(true)
            .open(r.path())
            .unwrap()
            .set_len(BLOCK_U64)
            .unwrap();
        assert!(r.file.read(BLOCK_U64, &mut [0u8; BLOCK]).is_err());
        assert_eq!(r.health.check().unwrap_err().kind(), ErrorKind::Corrupt);
        let r = rig(&[3u8; BLOCK]);
        std::fs::write(r.path(), [3u8; 2 * BLOCK]).unwrap();
        assert!(r.file.len().is_err());
        assert_eq!(r.health.check().unwrap_err().kind(), ErrorKind::Corrupt);
    }

    /// B-P2-12: `EINTR` from the sync is final, and nothing changes the file afterwards.
    #[test]
    fn an_interrupted_sync_is_not_retried() {
        let r = rig(&[3u8; BLOCK]);
        r.file.write(0, &[4u8; BLOCK]).unwrap();
        r.faults.sync.store(true, Ordering::SeqCst);
        assert!(r.file.sync_data().is_err());
        assert_eq!(r.faults.syncs.load(Ordering::SeqCst), 1);
        r.faults.sync.store(false, Ordering::SeqCst);
        assert!(r.file.sync_data().is_err());
        assert!(r.file.write(0, &[5u8; BLOCK]).is_err());
        assert!(r.file.set_len(0).is_err());
        assert_eq!(r.faults.syncs.load(Ordering::SeqCst), 1);
        // It is an I/O failure, not damage: verified reads go on.
        r.health.check().unwrap();
        let mut out = [0u8; BLOCK];
        r.file.read(0, &mut out).unwrap();
        assert_eq!(out, [4u8; BLOCK]);
    }

    #[test]
    fn a_failed_write_leaves_its_blocks_undefined_but_is_not_damage() {
        let r = rig(&[3u8; 2 * BLOCK]);
        r.faults.write.store(true, Ordering::SeqCst);
        assert!(r.file.write(0, &[4u8; BLOCK]).is_err());
        assert!(r.file.read(0, &mut [0u8; BLOCK]).is_err());
        r.health.check().unwrap();
        r.file.read(BLOCK_U64, &mut [0u8; BLOCK]).unwrap();
        assert_eq!(
            r.file.scrub_step(0, usize::MAX).unwrap().outcome(),
            MetaScrubOutcome::Inconclusive
        );
    }

    #[test]
    fn readers_and_a_writer_do_not_disturb_each_other() {
        const BLOCKS: usize = 8;
        let r = rig(&[0u8; BLOCKS * BLOCK]);
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            for seed in 0..4 {
                let (file, done) = (&r.file, &done);
                s.spawn(move || {
                    let mut rng = SeededRng::new(seed);
                    while !done.load(Ordering::Acquire) {
                        let first = below(&mut rng, BLOCKS);
                        let n = 1 + below(&mut rng, BLOCKS - first);
                        let mut out = vec![0u8; n * BLOCK];
                        file.read((first * BLOCK) as u64, &mut out).unwrap();
                        for block in out.chunks(BLOCK) {
                            assert!(block.iter().all(|b| *b == block[0]), "torn block");
                        }
                        let step = file.scrub_step(0, usize::MAX).unwrap();
                        assert!(step.findings.is_empty(), "{step:?}");
                    }
                });
            }
            let mut rng = SeededRng::new(99);
            for i in 0..2000u32 {
                let first = below(&mut rng, BLOCKS);
                let n = 1 + below(&mut rng, BLOCKS - first);
                let value = i.to_le_bytes()[0];
                r.file
                    .write((first * BLOCK) as u64, &vec![value; n * BLOCK])
                    .unwrap();
                if i % 16 == 0 {
                    r.file.sync_data().unwrap();
                }
            }
            done.store(true, Ordering::Release);
        });
        r.health.check().unwrap();
    }

    #[test]
    fn scrub_covers_the_file_in_bounded_steps_and_never_calls_unsynced_blocks_clean() {
        let r = rig(&[7u8; 5 * BLOCK + 100]);
        let pass = || {
            let (mut at, mut steps) = (0, Vec::new());
            loop {
                let step = r.file.scrub_step(at, 2 * BLOCK).unwrap();
                let next = step.next;
                steps.push(step);
                match next {
                    Some(n) => at = n,
                    None => return steps,
                }
            }
        };
        let steps = pass();
        assert_eq!(steps.len(), 3);
        assert!(steps.iter().all(|s| s.outcome() == MetaScrubOutcome::Clean));
        let matched: u64 = steps.iter().map(|s| s.matched_bytes).sum();
        assert_eq!(matched, 5 * BLOCK_U64 + 100);

        r.file.write(BLOCK_U64, &[8u8; 10]).unwrap();
        let steps = pass();
        assert_eq!(steps[0].outcome(), MetaScrubOutcome::Inconclusive);
        assert_eq!(steps[0].unchecked_bytes, BLOCK_U64);
        r.file.sync_data().unwrap();
        assert!(
            pass()
                .iter()
                .all(|s| s.outcome() == MetaScrubOutcome::Clean)
        );

        // A step far beyond the end checks nothing and ends the pass.
        let step = r.file.scrub_step(u64::MAX, 1).unwrap();
        assert_eq!((step.next, step.matched_bytes), (None, 0));
    }

    #[test]
    fn scrub_tells_damage_from_an_unstable_read() {
        let r = rig(&[7u8; 4 * BLOCK]);
        // The first read of the step returns a flipped bit, the next ones do not.
        r.faults.flip_reads.store(1, Ordering::SeqCst);
        let step = r.file.scrub_step(0, usize::MAX).unwrap();
        assert_eq!(step.findings.len(), 1);
        assert_eq!(step.findings[0].offset, 0);
        assert_eq!(step.findings[0].fault, MetaScrubFault::Unstable);

        damage(&r.path(), 2 * BLOCK_U64 + 5);
        let step = r.file.scrub_step(0, usize::MAX).unwrap();
        assert_eq!(step.findings.len(), 1);
        assert_eq!(step.findings[0].offset, 2 * BLOCK_U64);
        assert_eq!(step.findings[0].fault, MetaScrubFault::Damaged);
        assert_eq!(step.matched_bytes, 3 * BLOCK_U64);
        // The scrub reports only; the engine stops when it reads the block itself.
        r.health.check().unwrap();
    }

    #[test]
    fn the_view_has_a_memory_limit() {
        let r = rig(&[7u8; 4 * BLOCK]);
        let v = CowView::new(Arc::clone(&r.file), 2 * BLOCK);
        v.write(10, &[1u8; BLOCK]).unwrap();
        assert!(!v.over_limit());
        assert!(v.write(2 * BLOCK_U64, &[1u8]).is_err());
        assert!(v.over_limit());
    }

    /// Every block gets its own hash, whichever thread made it, and one that cannot be read stops the
    /// opening.
    #[test]
    fn a_large_file_is_hashed_by_several_threads() {
        let mut content = vec![0u8; 5 * CHUNK + BLOCK + 100];
        for (block, n) in content.chunks_mut(BLOCK).zip(1u32..) {
            block[..4].copy_from_slice(&n.to_le_bytes());
        }
        let r = rig(&content);
        assert_eq!(
            r.faults.bytes_read.load(Ordering::SeqCst),
            content.len() as u64
        );
        let hashes: Vec<_> = content.chunks(BLOCK).map(super::hash_block).collect();
        assert_eq!(r.file.table().hashes, hashes);

        r.file.release();
        for bad_from in [1, CHUNK, 5 * CHUNK] {
            let (medium, faults) = FaultyFile::open(&r.path());
            faults.bad_from.store(bad_from as u64, Ordering::SeqCst);
            let e = CheckedFile::open(medium, Arc::new(Health::default()), true).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Io, "{bad_from}: {e}");
        }
    }

    #[test]
    fn what_was_done_to_a_view_can_be_done_to_the_file() {
        let mut rng = SeededRng::new(0x7265_646f);
        for round in 0..50 {
            let r = rig(&vec![7u8; 6 * BLOCK]);
            let view = CowView::with_log(Arc::clone(&r.file), 64 * BLOCK);
            let backend = ViewBackend(Arc::clone(&view));
            let (mut syncs, mut len) = (0, 6 * BLOCK);
            for _ in 0..below(&mut rng, 12) {
                match below(&mut rng, 4) {
                    0 => {
                        len = below(&mut rng, 10 * BLOCK);
                        backend.set_len(len as u64).unwrap();
                    }
                    1 => {
                        backend.sync_data().unwrap();
                        syncs += 1;
                    }
                    _ if len > 0 => {
                        let at = below(&mut rng, len);
                        let n = 1 + below(&mut rng, (len - at).min(2 * BLOCK));
                        let data = vec![u8::try_from(below(&mut rng, 256)).unwrap(); n];
                        backend.write(at as u64, &data).unwrap();
                    }
                    _ => {}
                }
            }
            let mut want = vec![0u8; len];
            view.read(0, &mut want).unwrap();
            assert_eq!(r.faults.changes(), 0, "round {round}");
            assert!(view.redo_on_file().unwrap());
            assert!(std::fs::read(r.path()).unwrap() == want, "round {round}");
            assert_eq!(r.faults.syncs.load(Ordering::SeqCst), syncs);
            // Only once: the view says no more what the file holds.
            assert!(!view.can_redo());
            assert!(!view.redo_on_file().unwrap());
        }
    }

    #[test]
    fn a_view_forgets_its_changes_when_they_take_too_much_memory() {
        let r = rig(&[7u8; 2 * BLOCK]);
        let view = CowView::with_log(Arc::clone(&r.file), 2 * BLOCK);
        for _ in 0..2 {
            view.write(0, &[1u8; BLOCK]).unwrap();
        }
        // Nor without room on the disk for all of it beside the reserve.
        let needed = FaultyFile::ROOM.reserve_bytes() + 2 * BLOCK_U64;
        for (avail, can) in [(needed - 1, false), (needed, true)] {
            r.faults.avail.store(avail, Ordering::SeqCst);
            assert_eq!(view.can_redo(), can);
        }
        view.write(0, &[1u8]).unwrap();
        assert!(!view.over_limit());
        assert!(!view.can_redo());
        assert!(!view.redo_on_file().unwrap());
        assert_eq!(r.faults.changes(), 0);
    }

    /// The lock is taken before the check and ends with `close`, as with redb's own backend.
    #[test]
    fn the_file_stays_locked_until_it_is_closed() {
        let r = rig(&[7u8; BLOCK]);
        let again = || {
            let (medium, _) = FaultyFile::open(&r.path());
            CheckedFile::open(medium, Arc::new(Health::default()), true)
        };
        assert_eq!(again().unwrap_err().kind(), ErrorKind::Io);
        let backend = CheckedBackend(Arc::clone(&r.file));
        assert!(
            backend
                .try_lock_range(Bound::Included(5), Bound::Unbounded)
                .unwrap()
        );
        backend
            .unlock_range(Bound::Included(5), Bound::Unbounded)
            .unwrap();
        assert_eq!(again().unwrap_err().kind(), ErrorKind::Io);
        backend.close().unwrap();
        again().unwrap();
    }
}
