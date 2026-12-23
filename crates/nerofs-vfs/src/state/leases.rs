// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Unified lease / oplock / delegation table with async breaks and deadlines (`PC-33`, `T-O2`).

use std::collections::BTreeMap;
use std::time::Duration;

use nerofs_core::id::InodeId;
use nerofs_core::time::MonoInstant;
use nerofs_core::{Error, ErrorKind, Result};

use super::types::{IoMode, LeaseId, LeaseState, LockOwner, PendingBreakInfo, StateConflict};

/// One active lease or delegation entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeaseEntry {
    pub id: LeaseId,
    pub inode: InodeId,
    pub owner: LockOwner,
    pub state: LeaseState,
    pub breaking_to: Option<LeaseState>,
    pub break_deadline: Option<MonoInstant>,
}

/// Computes the target downgraded state required when `holder_state` sees a conflicting `mode`.
/// Returns `None` if no break is required.
#[must_use]
pub(super) fn break_target_for_io(holder_state: LeaseState, mode: IoMode) -> Option<LeaseState> {
    let target = match mode {
        IoMode::Read => {
            if holder_state.has_write() {
                LeaseState::from_bits_internal(holder_state.bits() & !LeaseState::WRITE.bits())
            } else {
                return None;
            }
        }
        IoMode::Write | IoMode::Truncate => {
            if holder_state.has_read() || holder_state.has_write() {
                LeaseState::from_bits_internal(
                    holder_state.bits() & !(LeaseState::READ.bits() | LeaseState::WRITE.bits()),
                )
            } else {
                return None;
            }
        }
        IoMode::Delete | IoMode::Rename => {
            if holder_state.has_handle() {
                LeaseState::from_bits_internal(holder_state.bits() & !LeaseState::HANDLE.bits())
            } else {
                return None;
            }
        }
    };
    Some(target)
}

impl LeaseState {
    const fn from_bits_internal(bits: u8) -> Self {
        match bits & 0b111 {
            0b000 => Self::NONE,
            0b001 => Self::READ,
            0b010 => Self::WRITE,
            0b011 => Self::RW,
            0b100 => Self::HANDLE,
            0b101 => Self::RH,
            0b111 => Self::RWH,
            _ => Self::NONE,
        }
    }
}

/// Unified lease/delegation table across one dataset.
#[derive(Debug, Default)]
pub(crate) struct LeaseTable {
    by_id: BTreeMap<LeaseId, LeaseEntry>,
    by_inode: BTreeMap<InodeId, Vec<LeaseId>>,
    next_id: u64,
    /// No break falls due before this instant (a lower bound: the break that set it may have been
    /// acknowledged); `None` when no break is pending. It spares every operation a scan.
    next_deadline: Option<MonoInstant>,
}

impl LeaseTable {
    pub(super) fn len(&self) -> usize {
        self.by_id.len()
    }

    pub(super) fn pending_breaks(&self) -> usize {
        self.by_id
            .values()
            .filter(|e| e.breaking_to.is_some())
            .count()
    }

    /// Grants a lease if no other owner holds a conflicting lease; otherwise initiates breaks and
    /// returns `LeaseBreakPending`.
    pub(super) fn grant(
        &mut self,
        inode: InodeId,
        owner: LockOwner,
        requested: LeaseState,
        now: MonoInstant,
        break_deadline: Duration,
        max_leases: usize,
    ) -> std::result::Result<LeaseId, GrantError> {
        if requested.is_empty() {
            return Err(GrantError::Error(Error::new(
                ErrorKind::InvalidArgument,
                "cannot grant LeaseState::NONE",
            )));
        }
        // Check if caller already holds a lease on this inode (upgrade in place).
        if let Some(ids) = self.by_inode.get(&inode) {
            let mut conflicts = Vec::new();
            let mut self_id = None;
            for id in ids {
                if let Some(e) = self.by_id.get(id) {
                    if e.owner == owner {
                        self_id = Some(*id);
                        continue;
                    }
                    let need_break = if requested.has_write() {
                        e.state.has_read() || e.state.has_write()
                    } else if requested.has_read() {
                        e.state.has_write()
                    } else {
                        false
                    };
                    if need_break {
                        let target = if requested.has_write() {
                            LeaseState::from_bits_internal(
                                e.state.bits()
                                    & !(LeaseState::READ.bits() | LeaseState::WRITE.bits()),
                            )
                        } else {
                            LeaseState::from_bits_internal(
                                e.state.bits() & !LeaseState::WRITE.bits(),
                            )
                        };
                        conflicts.push((*id, target));
                    }
                }
            }
            if !conflicts.is_empty() {
                let pending = self.initiate_breaks(conflicts, now, break_deadline);
                return Err(GrantError::Conflict(StateConflict::LeaseBreakPending(
                    pending,
                )));
            }
            if let Some(id) = self_id
                && let Some(e) = self.by_id.get(&id)
            {
                // Do not let a holder evade an in-flight break by re-requesting a lease.
                if let (Some(target), Some(dl)) = (e.breaking_to, e.break_deadline) {
                    return Err(GrantError::Conflict(StateConflict::LeaseBreakPending(
                        vec![PendingBreakInfo {
                            lease_id: e.id,
                            inode: e.inode,
                            current: e.state,
                            break_to: target,
                            deadline: dl,
                        }],
                    )));
                }
                if let Some(e_mut) = self.by_id.get_mut(&id) {
                    e_mut.state = requested;
                    return Ok(id);
                }
            }
        }
        if self.by_id.len() >= max_leases {
            return Err(GrantError::Error(Error::new(
                ErrorKind::NoSpace,
                "dataset lease table is full (T-O8)",
            )));
        }
        self.next_id = self.next_id.checked_add(1).ok_or_else(|| {
            GrantError::Error(Error::new(ErrorKind::NoSpace, "lease id exhausted"))
        })?;
        let id = LeaseId(self.next_id);
        self.by_id.insert(
            id,
            LeaseEntry {
                id,
                inode,
                owner,
                state: requested,
                breaking_to: None,
                break_deadline: None,
            },
        );
        self.by_inode.entry(inode).or_default().push(id);
        Ok(id)
    }

    /// Initiates breaks on any leases held by *other* owners that conflict with `mode`.
    /// Returns `Some(StateConflict::LeaseBreakPending(...))` if any break is pending.
    pub(super) fn check_and_break(
        &mut self,
        inode: InodeId,
        mode: IoMode,
        caller_owner: Option<&LockOwner>,
        now: MonoInstant,
        break_deadline: Duration,
    ) -> Option<StateConflict> {
        let ids = self.by_inode.get(&inode)?;
        let mut to_break = Vec::new();
        for id in ids {
            if let Some(e) = self.by_id.get(id) {
                if caller_owner == Some(&e.owner) {
                    continue;
                }
                if let Some(target) = break_target_for_io(e.state, mode) {
                    to_break.push((*id, target));
                }
            }
        }
        if to_break.is_empty() {
            return None;
        }
        let pending = self.initiate_breaks(to_break, now, break_deadline);
        Some(StateConflict::LeaseBreakPending(pending))
    }

    /// Acknowledges a lease break with the holder's downgraded state.
    pub(super) fn ack_break(&mut self, id: LeaseId, new_state: LeaseState) -> Result<()> {
        let entry = self
            .by_id
            .get_mut(&id)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "lease not found"))?;
        let Some(target) = entry.breaking_to else {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "lease has no pending break",
            ));
        };
        if !new_state.is_subset_of(target) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "acknowledged lease state exceeds break target",
            ));
        }
        entry.breaking_to = None;
        entry.break_deadline = None;
        if new_state.is_empty() {
            self.release(id);
        } else {
            entry.state = new_state;
        }
        Ok(())
    }

    /// Releases a lease explicitly.
    pub(super) fn release(&mut self, id: LeaseId) -> Option<LeaseEntry> {
        let entry = self.by_id.remove(&id)?;
        if let Some(list) = self.by_inode.get_mut(&entry.inode) {
            list.retain(|x| *x != id);
            if list.is_empty() {
                self.by_inode.remove(&entry.inode);
            }
        }
        Some(entry)
    }

    /// Revokes every lease whose break deadline has elapsed (`T-O2`, `PC-33`).
    /// Returns the number of revoked/downgraded leases.
    pub(super) fn expire_deadlines(&mut self, now: MonoInstant) -> usize {
        if self.next_deadline.is_none_or(|next| now < next) {
            return 0;
        }
        let due: Vec<(LeaseId, LeaseState)> = self
            .by_id
            .values()
            .filter_map(|e| {
                let deadline = e.break_deadline?;
                let target = e.breaking_to?;
                if now >= deadline {
                    Some((e.id, target))
                } else {
                    None
                }
            })
            .collect();
        let count = due.len();
        for (id, target) in due {
            if target.is_empty() {
                self.release(id);
            } else if let Some(e) = self.by_id.get_mut(&id) {
                e.state = target;
                e.breaking_to = None;
                e.break_deadline = None;
            }
        }
        self.next_deadline = self.by_id.values().filter_map(|e| e.break_deadline).min();
        count
    }

    fn initiate_breaks(
        &mut self,
        targets: Vec<(LeaseId, LeaseState)>,
        now: MonoInstant,
        break_deadline: Duration,
    ) -> Vec<PendingBreakInfo> {
        let deadline = now
            .checked_add(break_deadline)
            .unwrap_or(MonoInstant::from_nanos(u64::MAX));
        let mut out = Vec::with_capacity(targets.len());
        for (id, target) in targets {
            if let Some(e) = self.by_id.get_mut(&id) {
                // Tighten target monotonically if a break is already in flight.
                let next_target = match e.breaking_to {
                    Some(prev) => LeaseState::from_bits_internal(prev.bits() & target.bits()),
                    None => target,
                };
                let dl = e.break_deadline.unwrap_or(deadline);
                e.breaking_to = Some(next_target);
                e.break_deadline = Some(dl);
                self.next_deadline = self.next_deadline.into_iter().chain([dl]).min();
                out.push(PendingBreakInfo {
                    lease_id: e.id,
                    inode: e.inode,
                    current: e.state,
                    break_to: next_target,
                    deadline: dl,
                });
            }
        }
        out
    }
}

pub(crate) enum GrantError {
    Conflict(StateConflict),
    Error(Error),
}
