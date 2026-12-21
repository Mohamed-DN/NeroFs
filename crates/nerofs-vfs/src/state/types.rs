// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Shared types for the unified state manager (`PC-30..PC-36`, `T-O2`, `T-O8`).

use std::fmt;
use std::time::Duration;

use nerofs_core::id::InodeId;
use nerofs_core::time::MonoInstant;

/// Default maximum byte-range locks per dataset (`T-O8`).
pub const DEFAULT_MAX_LOCKS: usize = 1_048_576;
/// Default maximum leases/delegations per dataset (`T-O8`).
pub const DEFAULT_MAX_LEASES: usize = 65_536;
/// Default maximum active opens per dataset (`T-O8`).
pub const DEFAULT_MAX_OPENS: usize = 262_144;
/// Default asynchronous lease-break deadline (`T-O2`, PC-33, owner decision D9).
pub const DEFAULT_LEASE_BREAK_DEADLINE: Duration = Duration::from_secs(35);

/// Whether NFS/POSIX advisory locks are enforced against other NFS lock owners (`PC-31`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NfsLockEnforcement {
    /// Default: NFS locks do not block other NFS I/O (still block SMB I/O).
    #[default]
    Advisory,
    /// Mandatory: NFS locks block conflicting I/O from all protocols.
    Mandatory,
}

/// Configuration for one dataset's [`super::StateManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateConfig {
    /// Hard cap on active byte-range locks (`T-O8`).
    pub max_locks: usize,
    /// Hard cap on active leases/delegations (`T-O8`).
    pub max_leases: usize,
    /// Hard cap on active opens (`T-O8`).
    pub max_opens: usize,
    /// Break acknowledgment deadline before server-side revocation (`T-O2`).
    pub lease_break_deadline: Duration,
    /// Whether POSIX/NFS locks block other NFS owners' I/O (`PC-31`).
    pub nfs_lock_enforcement: NfsLockEnforcement,
}

impl Default for StateConfig {
    fn default() -> Self {
        Self {
            max_locks: DEFAULT_MAX_LOCKS,
            max_leases: DEFAULT_MAX_LEASES,
            max_opens: DEFAULT_MAX_OPENS,
            lease_break_deadline: DEFAULT_LEASE_BREAK_DEADLINE,
            nfs_lock_enforcement: NfsLockEnforcement::Advisory,
        }
    }
}

/// Unique identifier for an open handle inside a dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpenId(pub u64);

/// Outcome returned when closing an open handle (`PC-7`, `WP-2.4a`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseOutcome {
    /// Inode associated with the closed open handle.
    pub inode: InodeId,
    /// Number of remaining active opens on `inode` after close.
    pub remaining_opens: usize,
    /// Whether `inode` was marked SMB delete-pending (`PC-7`).
    pub delete_pending: bool,
}

/// Unique identifier for a lease/oplock/delegation entry inside a dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseId(pub u64);

/// Protocol issuing a state or I/O request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolKind {
    /// SMB 3.x (mandatory byte-range locks, share modes, leases).
    Smb,
    /// NFSv3 / NLM (stateless I/O; optional NLM advisory locks).
    NfsV3,
    /// NFSv4.x (stateful opens, POSIX locks, delegations).
    NfsV4,
    /// WebDAV (whole-file locks mapped to `WebDavWholeFile`).
    WebDav,
    /// S3 gateway (stateless I/O).
    S3,
    /// SFTP (stateless/open-flag I/O).
    Sftp,
    /// Internal/library caller.
    Internal,
}

/// Opaque lock/lease owner identity scoped by protocol.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LockOwner {
    /// Originating protocol.
    pub protocol: ProtocolKind,
    /// Protocol-defined owner bytes (client id + owner id / lock token).
    pub id: Vec<u8>,
}

impl LockOwner {
    /// Creates a new lock owner.
    #[must_use]
    pub fn new(protocol: ProtocolKind, id: impl Into<Vec<u8>>) -> Self {
        Self {
            protocol,
            id: id.into(),
        }
    }
}

/// Lock class defining unlock and enforcement semantics (`PC-30`, `PC-36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockClass {
    /// SMB byte-range lock: per `OpenId`, mandatory, exact-range unlock.
    SmbRange,
    /// POSIX/NFS byte-range lock: per `LockOwner`, coalescing/splitting, advisory for NFS unless
    /// configured mandatory, always mandatory against SMB.
    PosixRange,
    /// WebDAV whole-file lock: mandatory like `SmbRange`, optional clock timeout.
    WebDavWholeFile,
}

/// Shared (read) or exclusive (write) lock mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockMode {
    /// Multiple owners may hold overlapping shared locks.
    Shared,
    /// Conflicts with any overlapping lock held by another owner (or another SMB open).
    Exclusive,
}

/// Byte range `[start, start + len)` with `len == None` meaning "to infinity (EOF)".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteRange {
    /// Inclusive start offset.
    pub start: u64,
    /// Length in bytes; `None` means unbounded to EOF.
    pub len: Option<u64>,
}

impl ByteRange {
    /// Whole-file range `[0, ∞)`.
    pub const WHOLE_FILE: Self = Self {
        start: 0,
        len: None,
    };

    /// Creates a bounded range `[start, start + len)` (clamped to `u64::MAX` if `start + len`
    /// overflows).
    #[must_use]
    pub const fn bounded(start: u64, len: u64) -> Self {
        let clamped_len = match start.checked_add(len) {
            Some(_) => len,
            None => u64::MAX - start,
        };
        Self {
            start,
            len: Some(clamped_len),
        }
    }

    /// Creates an unbounded range `[start, ∞)`.
    #[must_use]
    pub const fn unbounded(start: u64) -> Self {
        Self { start, len: None }
    }

    /// Whether this range covers zero bytes.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        matches!(self.len, Some(0))
    }

    /// Exclusive end offset, or `None` if unbounded (or overflowing `u64`).
    #[must_use]
    pub const fn end_exclusive(self) -> Option<u64> {
        match self.len {
            Some(l) => self.start.checked_add(l),
            None => None,
        }
    }

    /// Returns `true` if `self` and `other` share at least one byte.
    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        let a_before_b = self.end_exclusive().is_some_and(|e| e <= other.start);
        let b_before_a = other.end_exclusive().is_some_and(|e| e <= self.start);
        !(a_before_b || b_before_a)
    }

    /// Returns `true` if `self` and `other` do not overlap and touch end-to-start.
    #[must_use]
    pub fn adjacent(self, other: Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        self.end_exclusive() == Some(other.start) || other.end_exclusive() == Some(self.start)
    }

    /// Returns `true` if `self` completely contains `other`.
    #[must_use]
    pub fn contains(self, other: Self) -> bool {
        if other.is_empty() {
            return true;
        }
        if self.start > other.start {
            return false;
        }
        match (self.end_exclusive(), other.end_exclusive()) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(ae), Some(be)) => ae >= be,
        }
    }
}

/// Bitmask of access rights requested by an open (`PC-32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShareAccess(u8);

impl ShareAccess {
    /// No access requested.
    pub const NONE: Self = Self(0);
    /// Read access.
    pub const READ: Self = Self(0b001);
    /// Write/truncate access.
    pub const WRITE: Self = Self(0b010);
    /// Delete/rename access.
    pub const DELETE: Self = Self(0b100);
    /// All access flags.
    pub const ALL: Self = Self(0b111);

    /// Wraps raw bitmask (masked to valid bits).
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & 0b111)
    }

    /// Raw bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether `self` contains all bits of `other`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Bitwise union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Bitmask of access modes permitted to *other* opens (`FILE_SHARE_*`, `PC-32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShareMode(u8);

impl ShareMode {
    /// Exclusive (denies read, write, and delete to others).
    pub const NONE: Self = Self(0);
    /// Allow other opens to read.
    pub const READ: Self = Self(0b001);
    /// Allow other opens to write.
    pub const WRITE: Self = Self(0b010);
    /// Allow other opens to delete/rename.
    pub const DELETE: Self = Self(0b100);
    /// Deny-none (allows read, write, and delete to others).
    pub const ALL: Self = Self(0b111);

    /// Wraps raw bitmask (masked to valid bits).
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & 0b111)
    }

    /// Raw bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` if `self` allows `requested` access by another open.
    #[must_use]
    pub const fn allows(self, requested: ShareAccess) -> bool {
        (requested.0 & !self.0) == 0
    }
}

/// Bitmask representing SMB lease R/W/H or NFS delegation equivalents (`PC-33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct LeaseState(u8);

impl LeaseState {
    /// No cached state.
    pub const NONE: Self = Self(0);
    /// Read caching (shared; maps to NFS read delegation).
    pub const READ: Self = Self(0b001);
    /// Write caching (exclusive; maps to NFS write delegation).
    pub const WRITE: Self = Self(0b010);
    /// Handle caching (blocks competing delete/rename).
    pub const HANDLE: Self = Self(0b100);
    /// Read + Write.
    pub const RW: Self = Self(0b011);
    /// Read + Handle.
    pub const RH: Self = Self(0b101);
    /// Read + Write + Handle.
    pub const RWH: Self = Self(0b111);

    /// Raw bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether `self` includes read caching.
    #[must_use]
    pub const fn has_read(self) -> bool {
        (self.0 & Self::READ.0) != 0
    }

    /// Whether `self` includes write caching.
    #[must_use]
    pub const fn has_write(self) -> bool {
        (self.0 & Self::WRITE.0) != 0
    }

    /// Whether `self` includes handle caching.
    #[must_use]
    pub const fn has_handle(self) -> bool {
        (self.0 & Self::HANDLE.0) != 0
    }

    /// Whether `self` is `NONE`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether `self` is a valid subset of `other`.
    #[must_use]
    pub const fn is_subset_of(self, other: Self) -> bool {
        (self.0 & !other.0) == 0
    }
}

/// Kind of I/O or namespace operation checked by [`super::StateManager::check_io`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IoMode {
    /// Reading file bytes.
    Read,
    /// Writing file bytes.
    Write,
    /// Truncating / extending file size.
    Truncate,
    /// Removing a directory entry pointing to the inode.
    Delete,
    /// Renaming a directory entry pointing to the inode.
    Rename,
}

impl IoMode {
    /// Maps an `IoMode` to the corresponding [`ShareAccess`] flag for `PC-32`.
    #[must_use]
    pub const fn share_access(self) -> ShareAccess {
        match self {
            Self::Read => ShareAccess::READ,
            Self::Write | Self::Truncate => ShareAccess::WRITE,
            Self::Delete | Self::Rename => ShareAccess::DELETE,
        }
    }
}

/// Information about a pending asynchronous lease break (`PC-33`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBreakInfo {
    /// Lease being broken.
    pub lease_id: LeaseId,
    /// Target inode.
    pub inode: InodeId,
    /// State currently held.
    pub current: LeaseState,
    /// State the holder must downgrade to.
    pub break_to: LeaseState,
    /// Deadline after which the server revokes the lease unilaterally (`T-O2`).
    pub deadline: MonoInstant,
}

/// Conflict returned by [`super::StateManager::check_io`] or lock/open operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateConflict {
    /// Blocked by an active byte-range or whole-file lock (`PC-30`, `PC-31`, `PC-36`).
    LockConflict {
        /// Class of the conflicting lock.
        class: LockClass,
        /// Mode of the conflicting lock.
        mode: LockMode,
    },
    /// Blocked by an incompatible open share mode (`PC-32`).
    ShareViolation,
    /// Blocked while one or more conflicting leases/delegations are breaking (`PC-33`).
    LeaseBreakPending(Vec<PendingBreakInfo>),
}

impl fmt::Display for StateConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LockConflict { class, mode } => {
                write!(f, "byte-range lock conflict ({class:?} {mode:?})")
            }
            Self::ShareViolation => f.write_str("open share-mode violation"),
            Self::LeaseBreakPending(breaks) => {
                write!(f, "lease break pending ({} lease(s))", breaks.len())
            }
        }
    }
}

/// Read-only counts snapshot for diagnostics and the future inspector (`I-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StateSnapshot {
    /// Active open entries.
    pub opens: usize,
    /// Active byte-range/whole-file lock entries.
    pub locks: usize,
    /// Active lease/delegation entries.
    pub leases: usize,
    /// Leases currently awaiting break acknowledgment.
    pub pending_breaks: usize,
}
