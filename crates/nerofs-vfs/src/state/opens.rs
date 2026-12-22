// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Open and share-mode (deny-mode) table (`PC-32`).

use std::collections::{BTreeMap, BTreeSet};

use nerofs_core::id::InodeId;
use nerofs_core::{Error, ErrorKind, Result};

use super::types::{LockOwner, OpenId, ShareAccess, ShareMode, StateConflict};

/// One active open handle tracked for share-mode conflict checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenEntry {
    pub id: OpenId,
    pub inode: InodeId,
    pub owner: LockOwner,
    pub access: ShareAccess,
    pub share_mode: ShareMode,
}

/// Open/share-mode table for one dataset (`PC-32`, `PC-7`).
#[derive(Debug, Default)]
pub(crate) struct OpenTable {
    by_id: BTreeMap<OpenId, OpenEntry>,
    by_inode: BTreeMap<InodeId, Vec<OpenId>>,
    delete_pending: BTreeSet<InodeId>,
    next_id: u64,
}

impl OpenTable {
    pub(super) fn len(&self) -> usize {
        self.by_id.len()
    }

    pub(super) fn open_count(&self, inode: InodeId) -> usize {
        self.by_inode.get(&inode).map_or(0, Vec::len)
    }

    pub(super) fn is_delete_pending(&self, inode: InodeId) -> bool {
        self.delete_pending.contains(&inode)
    }

    pub(super) fn set_delete_pending(&mut self, id: OpenId, pending: bool) -> Result<InodeId> {
        let entry = self
            .by_id
            .get(&id)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "open handle not found"))?;
        if !entry.access.contains(ShareAccess::DELETE) {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "the handle was not opened for DELETE",
            ));
        }
        let inode = entry.inode;
        if pending {
            self.delete_pending.insert(inode);
        } else {
            self.delete_pending.remove(&inode);
        }
        Ok(inode)
    }

    /// Checks whether a new open `(access, share_mode)` is compatible with all active opens of
    /// `inode` (excluding `ignore_open`, if provided).
    pub(super) fn check_open_compat(
        &self,
        inode: InodeId,
        access: ShareAccess,
        share_mode: ShareMode,
        ignore_open: Option<OpenId>,
    ) -> Option<StateConflict> {
        let ids = self.by_inode.get(&inode)?;
        for id in ids {
            if Some(*id) == ignore_open {
                continue;
            }
            if let Some(existing) = self.by_id.get(id) {
                // Both directions must hold (MS-FSA §2.1.5.1.2.2 / PC-32):
                // 1. Existing opens must permit the new open's requested access.
                // 2. The new open's share mode must permit existing opens' held access.
                if !existing.share_mode.allows(access) || !share_mode.allows(existing.access) {
                    return Some(StateConflict::ShareViolation);
                }
            }
        }
        None
    }

    /// Registers a new open after checking the `PC-32` deny matrix and `max_opens` (`T-O8`).
    pub(super) fn open(
        &mut self,
        inode: InodeId,
        owner: LockOwner,
        access: ShareAccess,
        share_mode: ShareMode,
        max_opens: usize,
    ) -> Result<OpenId> {
        if self.by_id.len() >= max_opens {
            return Err(Error::new(
                ErrorKind::NoSpace,
                "dataset open table is full (T-O8)",
            ));
        }
        if self.delete_pending.contains(&inode) {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "file is delete-pending (PC-7)",
            ));
        }
        if let Some(conflict) = self.check_open_compat(inode, access, share_mode, None) {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                conflict.to_string(),
            ));
        }
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::NoSpace, "open id space exhausted"))?;
        let id = OpenId(self.next_id);
        self.by_id.insert(
            id,
            OpenEntry {
                id,
                inode,
                owner,
                access,
                share_mode,
            },
        );
        self.by_inode.entry(inode).or_default().push(id);
        Ok(id)
    }

    /// Closes an open handle, returning `(entry, remaining_opens_for_inode, was_delete_pending)`.
    pub(super) fn close(&mut self, id: OpenId) -> Option<(OpenEntry, usize, bool)> {
        let entry = self.by_id.remove(&id)?;
        let mut remaining = 0usize;
        if let Some(list) = self.by_inode.get_mut(&entry.inode) {
            list.retain(|x| *x != id);
            remaining = list.len();
            if list.is_empty() {
                self.by_inode.remove(&entry.inode);
            }
        }
        let was_delete_pending = if remaining == 0 {
            self.delete_pending.remove(&entry.inode)
        } else {
            self.delete_pending.contains(&entry.inode)
        };
        Some((entry, remaining, was_delete_pending))
    }

    /// Looks up an active open by id.
    pub(super) fn get(&self, id: OpenId) -> Option<&OpenEntry> {
        self.by_id.get(&id)
    }
}
