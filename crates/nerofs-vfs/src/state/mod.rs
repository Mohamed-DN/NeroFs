// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Unified per-dataset state manager (`WP-2.3`, `PC-30..PC-36`, exit criterion E4).
//!
//! Coordinates byte-range locks (`SmbRange`, `PosixRange`, `WebDavWholeFile`), open share modes
//! (deny matrix), and leases/oplocks/delegations with async break deadlines driven by [`Clock`].
//!
//! Purely in memory (`Q2-19`) with no async runtime (`I-34`) and zero `unsafe`. Strictly a **leaf
//! lock** below every VFS lock (`mutation`, `overlay`, `applier`).

mod leases;
mod locks;
mod opens;
#[cfg(test)]
mod tests;
pub mod types;

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nerofs_core::id::InodeId;
use nerofs_core::time::Clock;
use nerofs_core::{Error, ErrorKind, Result};

use leases::{GrantError, LeaseTable};
use locks::LockTable;
use opens::OpenTable;
pub use types::{
    ByteRange, CloseOutcome, DEFAULT_LEASE_BREAK_DEADLINE, DEFAULT_MAX_LEASES, DEFAULT_MAX_LOCKS,
    DEFAULT_MAX_OPENS, IoMode, LeaseId, LeaseState, LockClass, LockMode, LockOwner,
    NfsLockEnforcement, OpenId, PendingBreakInfo, ProtocolKind, ShareAccess, ShareMode,
    StateConfig, StateConflict, StateSnapshot,
};

#[derive(Debug, Default)]
struct StateInner {
    opens: OpenTable,
    locks: LockTable,
    leases: LeaseTable,
}

/// Thread-safe unified state manager for one dataset.
pub struct StateManager {
    clock: Arc<dyn Clock>,
    config: StateConfig,
    inner: Mutex<StateInner>,
}

impl std::fmt::Debug for StateManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateManager")
            .field("config", &self.config)
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl StateManager {
    /// Creates an empty state manager driven by `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, config: StateConfig) -> Self {
        Self {
            clock,
            config,
            inner: Mutex::new(StateInner::default()),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, StateInner>> {
        self.inner
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "state manager lock poisoned"))
    }

    fn purge_expired(&self, inner: &mut StateInner) -> usize {
        let now = self.clock.monotonic();
        inner.locks.expire(now);
        inner.leases.expire_deadlines(now)
    }

    /// Opens a file with the given `(access, share_mode)` after checking `PC-32`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::PermissionDenied`] on share violation, or [`ErrorKind::NoSpace`] at
    /// `max_opens`.
    pub fn open_file(
        &self,
        inode: InodeId,
        owner: LockOwner,
        access: ShareAccess,
        share_mode: ShareMode,
    ) -> Result<OpenId> {
        let mut inner = self.lock()?;
        self.purge_expired(&mut inner);
        inner
            .opens
            .open(inode, owner, access, share_mode, self.config.max_opens)
    }

    /// Closes an open handle and releases all `SmbRange` locks tied to it.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the open id does not exist.
    pub fn close_open(&self, id: OpenId) -> Result<()> {
        let _ = self.close_open_outcome(id)?;
        Ok(())
    }

    /// Closes an open handle and returns its [`CloseOutcome`] for open-unlinked / delete-pending
    /// cleanup (`PC-7`, `WP-2.4a`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the open id does not exist.
    pub fn close_open_outcome(&self, id: OpenId) -> Result<CloseOutcome> {
        let mut inner = self.lock()?;
        let (entry, remaining_opens, delete_pending) = inner
            .opens
            .close(id)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "open handle not found"))?;
        inner.locks.release_open(id);
        Ok(CloseOutcome {
            inode: entry.inode,
            remaining_opens,
            delete_pending,
        })
    }

    /// Number of active open handles referencing `inode` (`PC-7`, `WP-2.4a`).
    #[must_use]
    pub fn open_count(&self, inode: InodeId) -> usize {
        self.lock().map_or(0, |inner| inner.opens.open_count(inode))
    }

    /// Whether `inode` is currently marked SMB delete-pending (`PC-7`, `WP-2.4a`).
    #[must_use]
    pub fn is_delete_pending(&self, inode: InodeId) -> bool {
        self.lock()
            .is_ok_and(|inner| inner.opens.is_delete_pending(inode))
    }

    /// Sets or clears SMB delete-pending disposition via an active open handle (`PC-7`, `WP-2.4a`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the open id does not exist.
    pub fn set_delete_pending(&self, id: OpenId, pending: bool) -> Result<InodeId> {
        let mut inner = self.lock()?;
        inner.opens.set_delete_pending(id, pending)
    }

    /// Acquires a byte-range or whole-file lock (`PC-30`, `PC-35`, `PC-36`).
    ///
    /// Per `PC-35`, acquiring a `PosixRange` lock on an inode with a conflicting write-caching
    /// lease initiates a lease break and returns [`ErrorKind::PermissionDenied`] (retryable)
    /// *before* evaluating byte-range lock conflicts.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::PermissionDenied`] on lock or pending-break conflict,
    /// [`ErrorKind::InvalidArgument`] for empty ranges, or [`ErrorKind::NoSpace`] at `max_locks`.
    #[allow(
        clippy::too_many_arguments,
        reason = "matches PC-30/PC-36 lock request parameters directly"
    )]
    pub fn lock_range(
        &self,
        inode: InodeId,
        class: LockClass,
        owner: LockOwner,
        open_id: Option<OpenId>,
        range: ByteRange,
        mode: LockMode,
        timeout: Option<Duration>,
    ) -> Result<()> {
        let mut inner = self.lock()?;
        let now = self.clock.monotonic();
        inner.locks.expire(now);
        inner.leases.expire_deadlines(now);

        if class == LockClass::SmbRange {
            let oid = open_id.ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidArgument,
                    "SmbRange lock requires an active OpenId",
                )
            })?;
            if inner
                .opens
                .get(oid)
                .is_none_or(|e| e.inode != inode || e.owner != owner)
            {
                return Err(Error::new(
                    ErrorKind::NotFound,
                    "open handle not found for inode and owner",
                ));
            }
        }
        // PC-35: break conflicting write-caching leases before evaluating a POSIX lock request.
        if class == LockClass::PosixRange {
            let break_mode = match mode {
                LockMode::Shared => IoMode::Read,
                LockMode::Exclusive => IoMode::Write,
            };
            if let Some(conflict) = inner.leases.check_and_break(
                inode,
                break_mode,
                Some(&owner),
                now,
                self.config.lease_break_deadline,
            ) {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    conflict.to_string(),
                ));
            }
        }
        let expires_at = timeout.map(|d| {
            now.checked_add(d)
                .unwrap_or(nerofs_core::time::MonoInstant::from_nanos(u64::MAX))
        });
        inner.locks.lock(
            inode,
            class,
            owner,
            open_id,
            range,
            mode,
            expires_at,
            self.config.max_locks,
        )
    }

    /// Releases a lock (`SmbRange`/`WebDavWholeFile` require exact-range match; `PosixRange`
    /// splits/coalesces).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if no matching lock exists for exact-match classes.
    pub fn unlock_range(
        &self,
        inode: InodeId,
        class: LockClass,
        owner: &LockOwner,
        open_id: Option<OpenId>,
        range: ByteRange,
    ) -> Result<()> {
        let mut inner = self.lock()?;
        self.purge_expired(&mut inner);
        inner
            .locks
            .unlock(inode, class, owner, open_id, range, self.config.max_locks)
    }

    /// Tests whether acquiring the requested lock would conflict, without mutating state.
    pub fn test_lock(
        &self,
        inode: InodeId,
        class: LockClass,
        owner: &LockOwner,
        open_id: Option<OpenId>,
        range: ByteRange,
        mode: LockMode,
    ) -> Option<StateConflict> {
        let mut inner = self.lock().ok()?;
        self.purge_expired(&mut inner);
        inner
            .locks
            .find_conflict(inode, class, owner, open_id, range, mode)
    }

    /// Grants or upgrades a lease/oplock/delegation (`PC-33`).
    ///
    /// Returns `Ok(Ok(id))` on grant, `Ok(Err(StateConflict::LeaseBreakPending(..)))` when
    /// conflicting leases must break first, or `Err(..)` on validation/capacity error.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidArgument`] for `LeaseState::NONE` or [`ErrorKind::NoSpace`]
    /// at `max_leases`.
    pub fn grant_lease(
        &self,
        inode: InodeId,
        owner: LockOwner,
        requested: LeaseState,
    ) -> Result<std::result::Result<LeaseId, StateConflict>> {
        let mut inner = self.lock()?;
        let now = self.clock.monotonic();
        inner.locks.expire(now);
        inner.leases.expire_deadlines(now);
        match inner.leases.grant(
            inode,
            owner,
            requested,
            now,
            self.config.lease_break_deadline,
            self.config.max_leases,
        ) {
            Ok(id) => Ok(Ok(id)),
            Err(GrantError::Conflict(c)) => Ok(Err(c)),
            Err(GrantError::Error(e)) => Err(e),
        }
    }

    /// Acknowledges a pending lease break (`PC-33`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the lease is absent or [`ErrorKind::InvalidArgument`]
    /// if no break is pending or `new_state` exceeds the target.
    pub fn ack_lease_break(&self, id: LeaseId, new_state: LeaseState) -> Result<()> {
        let mut inner = self.lock()?;
        self.purge_expired(&mut inner);
        inner.leases.ack_break(id, new_state)
    }

    /// Explicitly releases a lease.
    pub fn release_lease(&self, id: LeaseId) -> bool {
        self.lock()
            .map(|mut inner| inner.leases.release(id).is_some())
            .unwrap_or(false)
    }

    /// Advances expiration checks for timed locks (`PC-36`) and lease-break deadlines (`T-O2`).
    /// Returns the number of overdue leases revoked/downgraded.
    pub fn expire_deadlines(&self) -> usize {
        self.lock()
            .map(|mut inner| self.purge_expired(&mut inner))
            .unwrap_or(0)
    }

    /// Checks an I/O or namespace operation against share modes (`PC-32`), leases (`PC-33`),
    /// and byte-range/whole-file locks (`PC-31`, `PC-36`).
    ///
    /// Stateless protocols pass `caller_open = None` (implicit short-lived deny-none open).
    ///
    /// # Errors
    ///
    /// Returns the first [`StateConflict`] blocking the operation.
    pub fn check_io(
        &self,
        inode: InodeId,
        range: ByteRange,
        mode: IoMode,
        caller_owner: Option<&LockOwner>,
        caller_open: Option<OpenId>,
        caller_protocol: ProtocolKind,
    ) -> std::result::Result<(), StateConflict> {
        let Ok(mut inner) = self.lock() else {
            // Fail closed on lock poison rather than silently bypassing mandatory locks/shares.
            return Err(StateConflict::ShareViolation);
        };
        let now = self.clock.monotonic();
        inner.locks.expire(now);
        inner.leases.expire_deadlines(now);

        // 1. Share-mode deny matrix (PC-32): implicit short-lived deny-none open for stateless I/O.
        if let Some(conflict) =
            inner
                .opens
                .check_open_compat(inode, mode.share_access(), ShareMode::ALL, caller_open)
        {
            return Err(conflict);
        }
        // 2. Conflicting leases/delegations (PC-33): initiate async break and return pending.
        if let Some(conflict) = inner.leases.check_and_break(
            inode,
            mode,
            caller_owner,
            now,
            self.config.lease_break_deadline,
        ) {
            return Err(conflict);
        }
        // 3. Mandatory / configured byte-range and whole-file locks (PC-31, PC-36).
        if let Some(conflict) = inner.locks.check_io(
            inode,
            range,
            mode,
            caller_owner,
            caller_open,
            caller_protocol,
            self.config.nfs_lock_enforcement,
        ) {
            return Err(conflict);
        }
        Ok(())
    }

    /// Returns read-only counts for diagnostics (`I-19`).
    #[must_use]
    pub fn snapshot(&self) -> StateSnapshot {
        self.lock()
            .map(|inner| StateSnapshot {
                opens: inner.opens.len(),
                locks: inner.locks.len(),
                leases: inner.leases.len(),
                pending_breaks: inner.leases.pending_breaks(),
            })
            .unwrap_or_default()
    }
}
