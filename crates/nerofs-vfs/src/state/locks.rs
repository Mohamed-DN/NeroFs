// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Byte-range and whole-file lock table (`PC-30`, `PC-31`, `PC-36`).

use std::collections::BTreeMap;

use nerofs_core::id::InodeId;
use nerofs_core::time::MonoInstant;
use nerofs_core::{Error, ErrorKind, Result};

use super::types::{
    ByteRange, IoMode, LockClass, LockMode, LockOwner, NfsLockEnforcement, OpenId, ProtocolKind,
    StateConflict,
};

/// A single lock entry stored in [`LockTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockEntry {
    pub class: LockClass,
    pub owner: LockOwner,
    pub open_id: Option<OpenId>,
    pub range: ByteRange,
    pub mode: LockMode,
    pub expires_at: Option<MonoInstant>,
}

impl LockEntry {
    fn conflicts_with_request(
        &self,
        req_class: LockClass,
        req_owner: &LockOwner,
        req_open: Option<OpenId>,
        req_range: ByteRange,
        req_mode: LockMode,
    ) -> bool {
        if !self.range.overlaps(req_range) {
            return false;
        }
        // Two shared locks never conflict.
        if self.mode == LockMode::Shared && req_mode == LockMode::Shared {
            return false;
        }
        // Same owner/open compatibility depends on lock class:
        // - POSIX locks are per owner: same owner replaces/upgrades its own range.
        // - SMB locks are per open: only the exact same `OpenId` is self; a different open (or
        //   no `OpenId`) conflicts even for the same owner.
        // - WebDAV whole-file locks conflict with any other lock token (different owner).
        match (self.class, req_class) {
            (LockClass::PosixRange, LockClass::PosixRange) => self.owner != *req_owner,
            (LockClass::SmbRange, LockClass::SmbRange) => match (self.open_id, req_open) {
                (Some(a), Some(b)) => a != b,
                _ => true,
            },
            _ => self.owner != *req_owner,
        }
    }

    fn blocks_io(
        &self,
        mode: IoMode,
        range: ByteRange,
        caller_owner: Option<&LockOwner>,
        caller_open: Option<OpenId>,
        caller_protocol: ProtocolKind,
        nfs_enforcement: NfsLockEnforcement,
    ) -> bool {
        if !matches!(mode, IoMode::Read | IoMode::Write | IoMode::Truncate) {
            return false;
        }
        if !self.range.overlaps(range) {
            return false;
        }
        let is_write = matches!(mode, IoMode::Write | IoMode::Truncate);
        // Shared locks allow reads and block writes; exclusive locks block both.
        if self.mode == LockMode::Shared && !is_write {
            return false;
        }
        // Caller holding the lock is not blocked by its own lock (`SmbRange` matches `OpenId` only).
        let is_self = match self.class {
            LockClass::SmbRange => {
                matches!((self.open_id, caller_open), (Some(a), Some(b)) if a == b)
            }
            LockClass::PosixRange | LockClass::WebDavWholeFile => caller_owner == Some(&self.owner),
        };
        if is_self {
            return false;
        }
        // PC-31: SMB and WebDAV locks are mandatory against ALL protocols.
        // POSIX/NFS locks are always mandatory against SMB I/O, and advisory against NFS/other
        // protocols unless `nfs_lock_enforcement == Mandatory`.
        match self.class {
            LockClass::SmbRange | LockClass::WebDavWholeFile => true,
            LockClass::PosixRange => {
                caller_protocol == ProtocolKind::Smb
                    || nfs_enforcement == NfsLockEnforcement::Mandatory
            }
        }
    }
}

/// All byte-range and whole-file locks across one dataset.
#[derive(Debug, Default)]
pub(crate) struct LockTable {
    by_inode: BTreeMap<InodeId, Vec<LockEntry>>,
    total: usize,
    /// No lock expires before this instant (a lower bound: the lock that set it may be gone);
    /// `None` when no lock has a timeout. It spares every operation a scan of the table.
    next_expiry: Option<MonoInstant>,
}

impl LockTable {
    pub(super) fn len(&self) -> usize {
        self.total
    }

    /// Removes expired WebDAV/timed locks (`PC-36`).
    pub(super) fn expire(&mut self, now: MonoInstant) {
        if self.next_expiry.is_none_or(|next| now < next) {
            return;
        }
        let mut removed = 0usize;
        let mut next: Option<MonoInstant> = None;
        self.by_inode.retain(|_, list| {
            let before = list.len();
            list.retain(|e| e.expires_at.is_none_or(|exp| now < exp));
            removed += before - list.len();
            next = list.iter().filter_map(|e| e.expires_at).chain(next).min();
            !list.is_empty()
        });
        self.next_expiry = next;
        self.total = self.total.saturating_sub(removed);
    }

    /// Tests whether acquiring the requested lock would conflict with an existing lock.
    pub(super) fn find_conflict(
        &self,
        inode: InodeId,
        class: LockClass,
        owner: &LockOwner,
        open_id: Option<OpenId>,
        range: ByteRange,
        mode: LockMode,
    ) -> Option<StateConflict> {
        let list = self.by_inode.get(&inode)?;
        for entry in list {
            if entry.conflicts_with_request(class, owner, open_id, range, mode) {
                return Some(StateConflict::LockConflict {
                    class: entry.class,
                    mode: entry.mode,
                });
            }
        }
        None
    }

    /// Checks whether an I/O request conflicts with any active lock (`PC-31`).
    #[allow(
        clippy::too_many_arguments,
        reason = "checks all PC-31 lock/protocol attributes without allocating a context struct"
    )]
    pub(super) fn check_io(
        &self,
        inode: InodeId,
        range: ByteRange,
        mode: IoMode,
        caller_owner: Option<&LockOwner>,
        caller_open: Option<OpenId>,
        caller_protocol: ProtocolKind,
        nfs_enforcement: NfsLockEnforcement,
    ) -> Option<StateConflict> {
        let list = self.by_inode.get(&inode)?;
        for entry in list {
            if entry.blocks_io(
                mode,
                range,
                caller_owner,
                caller_open,
                caller_protocol,
                nfs_enforcement,
            ) {
                return Some(StateConflict::LockConflict {
                    class: entry.class,
                    mode: entry.mode,
                });
            }
        }
        None
    }

    /// Acquires a byte-range or whole-file lock after conflict checking.
    #[allow(
        clippy::too_many_arguments,
        reason = "matches LockEntry fields directly"
    )]
    pub(super) fn lock(
        &mut self,
        inode: InodeId,
        class: LockClass,
        owner: LockOwner,
        open_id: Option<OpenId>,
        range: ByteRange,
        mode: LockMode,
        expires_at: Option<MonoInstant>,
        max_locks: usize,
    ) -> Result<()> {
        if range.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "cannot lock an empty byte range",
            ));
        }
        let eff_range = if class == LockClass::WebDavWholeFile {
            ByteRange::WHOLE_FILE
        } else {
            range
        };
        if let Some(conflict) = self.find_conflict(inode, class, &owner, open_id, eff_range, mode) {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                conflict.to_string(),
            ));
        }
        if class == LockClass::SmbRange
            && mode == LockMode::Exclusive
            && self.open_holds_overlap(inode, open_id, eff_range)
        {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "the same open already holds an overlapping lock",
            ));
        }
        self.next_expiry = self.next_expiry.into_iter().chain(expires_at).min();
        if class == LockClass::PosixRange {
            self.insert_posix_coalesced(inode, owner, eff_range, mode, expires_at, max_locks)
        } else {
            if self.total >= max_locks {
                return Err(Error::new(
                    ErrorKind::NoSpace,
                    "dataset byte-range lock table is full (T-O8)",
                ));
            }
            self.by_inode.entry(inode).or_default().push(LockEntry {
                class,
                owner,
                open_id,
                range: eff_range,
                mode,
                expires_at,
            });
            self.total += 1;
            Ok(())
        }
    }

    /// Whether `open_id` holds an SMB lock that overlaps `range`. Such a lock does not block the
    /// I/O of its own open, but it refuses a further exclusive lock (MS-FSA 2.1.4.10: overlapping
    /// exclusive locks are not allowed even by the same owner, and a shared lock blocks every
    /// exclusive request). Shared locks of one open stack, one unlock for each.
    fn open_holds_overlap(
        &self,
        inode: InodeId,
        open_id: Option<OpenId>,
        range: ByteRange,
    ) -> bool {
        self.by_inode.get(&inode).is_some_and(|list| {
            list.iter().any(|e| {
                e.class == LockClass::SmbRange && e.open_id == open_id && e.range.overlaps(range)
            })
        })
    }

    /// Releases a lock according to its class semantics (`PC-30`).
    ///
    /// - `SmbRange` and `WebDavWholeFile`: exact-range match required (else `NotFound`). One lock
    ///   goes per call, an exclusive one before a shared one (MS-FSA, unlock of a byte range).
    /// - `PosixRange`: removes/splits any overlapping portion owned by `owner`.
    #[allow(
        clippy::too_many_arguments,
        reason = "matches unlock parameters plus T-O8 max_locks check on POSIX split"
    )]
    pub(super) fn unlock(
        &mut self,
        inode: InodeId,
        class: LockClass,
        owner: &LockOwner,
        open_id: Option<OpenId>,
        range: ByteRange,
        max_locks: usize,
    ) -> Result<()> {
        let Some(list) = self.by_inode.get_mut(&inode) else {
            return Err(Error::new(ErrorKind::NotFound, "no matching lock"));
        };
        let result = match class {
            LockClass::SmbRange | LockClass::WebDavWholeFile => {
                let eff_range = if class == LockClass::WebDavWholeFile {
                    ByteRange::WHOLE_FILE
                } else {
                    range
                };
                let matches = |e: &LockEntry| {
                    e.class == class
                        && e.owner == *owner
                        && e.open_id == open_id
                        && e.range == eff_range
                };
                let pos = list
                    .iter()
                    .position(|e| matches(e) && e.mode == LockMode::Exclusive)
                    .or_else(|| list.iter().position(matches));
                match pos {
                    Some(i) => {
                        list.swap_remove(i);
                        self.total = self.total.saturating_sub(1);
                        Ok(())
                    }
                    None => Err(Error::new(
                        ErrorKind::NotFound,
                        "range not locked (exact-match unlock required)",
                    )),
                }
            }
            LockClass::PosixRange => {
                let before = list.len();
                let mut rebuilt = Vec::with_capacity(before);
                for entry in list.iter() {
                    if entry.class == LockClass::PosixRange
                        && entry.owner == *owner
                        && entry.range.overlaps(range)
                    {
                        for piece in subtract_range(entry.range, range) {
                            rebuilt.push(LockEntry {
                                range: piece,
                                ..entry.clone()
                            });
                        }
                    } else {
                        rebuilt.push(entry.clone());
                    }
                }
                let after = rebuilt.len();
                let projected_total = self.total.saturating_sub(before).saturating_add(after);
                if projected_total > max_locks {
                    return Err(Error::new(
                        ErrorKind::NoSpace,
                        "POSIX unlock split would exceed dataset max_locks (T-O8)",
                    ));
                }
                *list = rebuilt;
                self.total = projected_total;
                Ok(())
            }
        };
        if list.is_empty() {
            self.by_inode.remove(&inode);
        }
        result
    }

    /// Releases every lock associated with a closed `OpenId`.
    pub(super) fn release_open(&mut self, open_id: OpenId) {
        let mut removed = 0usize;
        self.by_inode.retain(|_, list| {
            let before = list.len();
            list.retain(|e| e.open_id != Some(open_id));
            removed += before - list.len();
            !list.is_empty()
        });
        self.total = self.total.saturating_sub(removed);
    }

    fn insert_posix_coalesced(
        &mut self,
        inode: InodeId,
        owner: LockOwner,
        range: ByteRange,
        mode: LockMode,
        expires_at: Option<MonoInstant>,
        max_locks: usize,
    ) -> Result<()> {
        let existing = self.by_inode.get(&inode).map_or(0, Vec::len);
        let mut others = Vec::with_capacity(existing);
        let mut same_owner = Vec::new();
        if let Some(list) = self.by_inode.get(&inode) {
            for e in list {
                if e.class == LockClass::PosixRange && e.owner == owner {
                    same_owner.push(e.clone());
                } else {
                    others.push(e.clone());
                }
            }
        }
        // Subtract new range from every existing range of this owner (split/replace semantics).
        let mut next_owner = Vec::new();
        for e in same_owner {
            if e.range.overlaps(range) {
                for piece in subtract_range(e.range, range) {
                    next_owner.push(LockEntry {
                        range: piece,
                        ..e.clone()
                    });
                }
            } else {
                next_owner.push(e);
            }
        }
        next_owner.push(LockEntry {
            class: LockClass::PosixRange,
            owner,
            open_id: None,
            range,
            mode,
            expires_at,
        });
        // Coalesce overlapping/adjacent ranges with the same mode.
        next_owner.sort_by_key(|e| (e.range.start, e.range.end_exclusive().unwrap_or(u64::MAX)));
        let mut merged: Vec<LockEntry> = Vec::with_capacity(next_owner.len());
        for entry in next_owner {
            if let Some(prev) = merged.last_mut()
                && prev.mode == entry.mode
                && prev.expires_at == entry.expires_at
                && (prev.range.overlaps(entry.range) || prev.range.adjacent(entry.range))
            {
                prev.range = union_range(prev.range, entry.range);
                continue;
            }
            merged.push(entry);
        }
        let new_len = others.len() + merged.len();
        let projected_total = self.total.saturating_sub(existing).saturating_add(new_len);
        if projected_total > max_locks {
            return Err(Error::new(
                ErrorKind::NoSpace,
                "dataset byte-range lock table is full (T-O8)",
            ));
        }
        others.extend(merged);
        self.total = projected_total;
        self.by_inode.insert(inode, others);
        Ok(())
    }
}

/// Returns the 0, 1, or 2 sub-ranges remaining after removing `cut` from `base`.
fn subtract_range(base: ByteRange, cut: ByteRange) -> Vec<ByteRange> {
    if !base.overlaps(cut) {
        return vec![base];
    }
    let mut out = Vec::with_capacity(2);
    if base.start < cut.start {
        out.push(ByteRange::bounded(base.start, cut.start - base.start));
    }
    if let Some(cut_end) = cut.end_exclusive() {
        match base.end_exclusive() {
            None => out.push(ByteRange::unbounded(cut_end)),
            Some(base_end) if cut_end < base_end => {
                out.push(ByteRange::bounded(cut_end, base_end - cut_end));
            }
            _ => {}
        }
    }
    out
}

/// Union of two overlapping or adjacent ranges.
fn union_range(a: ByteRange, b: ByteRange) -> ByteRange {
    let start = a.start.min(b.start);
    let len = match (a.end_exclusive(), b.end_exclusive()) {
        (None, _) | (_, None) => None,
        (Some(ae), Some(be)) => Some(ae.max(be) - start),
    };
    ByteRange { start, len }
}
