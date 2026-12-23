// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The metadata engine contract (WP-1.3a, `METADATA_ENGINE_DESIGN.md` §2).
//!
//! An engine is a **transactional ordered key-value store** with an *applied LSN*: the journal
//! position up to which the stored state includes every record. The key layout (`I`, `D`, `C`, …
//! prefixes) belongs to the schema layer above the engine.
//!
//! Durability: the journal is the source of durability (ADR-0005). A [`Commit::Lazy`] commit is
//! atomic and visible at once but may be lost by a crash; the journal replays it. A
//! [`Commit::Checkpoint`] commit is atomic and durable together with every earlier commit.
//!
//! Crash contract (checked by each engine's crash test — the in-memory engine's crash model and
//! the disk engines' kill tests; `conformance::run_reopen` only checks a clean reopen): after a
//! crash the engine shows exactly the state after one commit (never part of a transaction), at or
//! after the last checkpoint.
//!
//! In NeroFS every commit that applies journal records also advances the applied LSN (the applier
//! commits them). The VFS checkpoint commit is the exception: it changes data (the data-synced LSN
//! `K`) and keeps the applied LSN where it is, which `check_lsn` accepts. So the backends'
//! compare-and-set on the stored LSN is defence in depth for a second applier, not a complete
//! second-writer check; what stops a second writer is the exclusive file lock of the disk engine
//! (a second process cannot open the files) and the writer mutex (a second writer in the process
//! waits). Because the applied LSN is written in the same transaction as the data it covers,
//! replaying the journal from `applied_lsn + 1` restores the state (INV-8; journal checkpoint
//! convention R-1.2-13).
//!
//! **Write-ahead rule (R-1.3-3):** the applier only applies journal records that are already
//! durable in the journal, so the engine's applied LSN never exceeds the journal's durable end,
//! even after a power loss that kept a lazy engine commit. On start, the journal is opened with
//! `known_durable` = the engine's applied LSN and replayed from `applied_lsn + 1`. Without this
//! rule a lost `volatile` journal record could survive only in the engine, and new records would
//! reuse its LSN (G2 finding 4).

use std::ops::Bound;

use nerofs_core::format::FormatStamp;
use nerofs_core::id::Lsn;
use nerofs_core::space::HostRoom;
use nerofs_core::{Error, ErrorKind, Result};

/// Largest key an engine accepts.
pub const MAX_KEY: usize = 4096;
/// Largest value an engine accepts: 16 MiB, and the byte that keeping a row for a snapshot adds.
pub const MAX_VALUE: usize = 16 * 1024 * 1024 + 1;

/// How a write transaction is committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Commit {
    /// Atomic and visible; may be lost by a crash (the journal replays it).
    Lazy,
    /// Atomic and durable, together with every earlier commit.
    Checkpoint,
}

/// A key-value pair returned by [`ReadTxn::range`].
pub type Entry = (Vec<u8>, Vec<u8>);

/// Read operations, available on a snapshot and inside a write transaction.
pub trait ReadTxn {
    /// The value of `key`, if present.
    ///
    /// # Errors
    ///
    /// Engine I/O or corruption errors.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;

    /// Up to `limit` entries with keys in `(start, end)` bounds, in ascending key order.
    ///
    /// # Errors
    ///
    /// Engine I/O or corruption errors.
    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>>;

    /// The journal LSN this state includes (`Lsn::ZERO` for a new engine).
    ///
    /// # Errors
    ///
    /// Engine I/O or corruption errors.
    fn applied_lsn(&self) -> Result<Lsn>;
}

/// The single write transaction. Reads see its own uncommitted writes; dropping it without
/// [`WriteTxn::commit`] discards every change.
pub trait WriteTxn: ReadTxn {
    /// Inserts or replaces `key`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] above [`MAX_KEY`]/[`MAX_VALUE`] or for an empty key; engine
    /// errors.
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()>;

    /// Removes `key` (no error if absent).
    ///
    /// # Errors
    ///
    /// As [`WriteTxn::put`].
    fn delete(&mut self, key: &[u8]) -> Result<()>;

    /// Records that the state now includes the journal up to `lsn`. `lsn` must already be durable
    /// in the journal (write-ahead rule, module docs).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if `lsn` is below the current applied LSN.
    fn set_applied_lsn(&mut self, lsn: Lsn) -> Result<()>;

    /// Commits atomically.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] if a second writer moved the applied LSN (nothing is visible then).
    /// On an I/O error during the commit the batch may or may not be durable and the engine may
    /// stop accepting writes (later commits return [`ErrorKind::ReadOnly`]; reads continue). The
    /// stored applied LSN tells which; the caller must reopen the engine and replay the journal.
    fn commit(self, mode: Commit) -> Result<()>;
}

/// A metadata engine.
pub trait MetadataEngine: Send + Sync {
    /// Snapshot type.
    type Read<'a>: ReadTxn
    where
        Self: 'a;
    /// Write transaction type.
    type Write<'a>: WriteTxn
    where
        Self: 'a;

    /// A consistent snapshot of the last committed state.
    ///
    /// # Errors
    ///
    /// Engine errors.
    fn read(&self) -> Result<Self::Read<'_>>;

    /// The write transaction. There is one writer (the journal applier): this blocks while
    /// another write transaction of this engine is open, so one thread must never hold two.
    ///
    /// # Errors
    ///
    /// Engine errors.
    fn write(&self) -> Result<Self::Write<'_>>;

    /// The engine's on-disk format stamp (INV-9).
    fn format(&self) -> FormatStamp;

    /// Room on the host file system under the engine; `None` if there is no host.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn host_room(&self) -> Result<Option<HostRoom>> {
        Ok(None)
    }

    /// Bytes the engine holds on the host and can use again without asking for more, for example
    /// after many removals. This may read the whole engine and waits for the open write
    /// transaction: ask only when [`MetadataEngine::host_room`] is not enough.
    ///
    /// # Errors
    ///
    /// Engine errors.
    fn reusable_bytes(&self) -> Result<u64> {
        Ok(0)
    }
}

/// Checks key and value sizes; engines call it in `put`.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for an empty or oversized key or an oversized value.
pub fn check_kv(key: &[u8], value: &[u8]) -> Result<()> {
    if key.is_empty() || key.len() > MAX_KEY {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            format!(
                "metadata key must be 1..={MAX_KEY} bytes, got {}",
                key.len()
            ),
        ));
    }
    if value.len() > MAX_VALUE {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            format!(
                "metadata value is {} bytes; the limit is {MAX_VALUE}",
                value.len()
            ),
        ));
    }
    Ok(())
}

/// Checks that the applied LSN never moves backwards; engines call it in `set_applied_lsn`.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if `next < current`.
pub fn check_lsn(current: Lsn, next: Lsn) -> Result<()> {
    if next < current {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            format!("applied LSN cannot move back from {current} to {next}"),
        ));
    }
    Ok(())
}

/// Whether the bounds describe a non-empty interval that ordered-map range functions accept
/// (they may panic on inverted bounds); callers return no entries when this is false.
#[must_use]
pub fn bounds_valid(start: Bound<&[u8]>, end: Bound<&[u8]>) -> bool {
    match (start, end) {
        (Bound::Included(s), Bound::Included(e)) => s <= e,
        (Bound::Included(s) | Bound::Excluded(s), Bound::Included(e) | Bound::Excluded(e)) => s < e,
        _ => true,
    }
}

/// Whether `key` lies within the bounds.
#[must_use]
pub fn in_bounds(key: &[u8], start: Bound<&[u8]>, end: Bound<&[u8]>) -> bool {
    let after_start = match start {
        Bound::Included(s) => key >= s,
        Bound::Excluded(s) => key > s,
        Bound::Unbounded => true,
    };
    let before_end = match end {
        Bound::Included(e) => key <= e,
        Bound::Excluded(e) => key < e,
        Bound::Unbounded => true,
    };
    after_start && before_end
}
