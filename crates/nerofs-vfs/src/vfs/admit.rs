// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Space admission (OQ-5, `plan/phase-2/WP-2.5a.md` §3.5): a mutation the stores have no room for
//! is refused with `NoSpace` before it is logged. Acknowledging it would fail the dataset when it
//! is applied.
//!
//! The room of each store is asked for once and then counted down. What was admitted since the
//! stores were last known to hold everything logged is subtracted again at every look, although
//! part of it is in their figures by then. When that estimate falls short, the backlog is applied
//! and checkpointed and the exact figures decide. So the estimate never refuses anything by itself,
//! and only a nearly full store pays for the checkpoint.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use nerofs_core::id::{InodeId, Lsn};
use nerofs_core::space::HostRoom;
use nerofs_core::time::MonoInstant;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_metadata::schema::InodeRecord;

use super::{Vfs, poisoned, quota};
use crate::data::{DataEdit, DataStore};
use crate::record::Record;

/// How long an answer of the stores about their free space is used: others may write to the same
/// file systems.
const ROOM_AGE: Duration = Duration::from_secs(1);
/// Kept free on the file system of the journal for what is never refused (removing files, changing
/// attributes, checkpoints, opening again): this part of its size, at most [`MAX_RESERVE`].
const RESERVE_PART: u64 = 16;
/// See [`RESERVE_PART`]; one journal segment of the default size.
const MAX_RESERVE: u64 = 64 << 20;
/// An active journal segment smaller than this is not worth ending to free its space.
const MIN_ENDED_SEGMENT: u64 = 256 << 10;

/// What one record takes from the stores.
#[derive(Debug, Clone, Copy, Default)]
struct Need {
    /// From the data plane.
    data: u64,
    /// From the file system of the journal (metadata rows are counted here too).
    log: u64,
}

/// Room left for admission.
#[derive(Debug, Clone, Copy, Default)]
struct Room {
    /// In the data store, by its own figures.
    data: u64,
    /// On the host file system under the data store.
    host: u64,
    /// On the host file system under the journal, without the reserve.
    log: u64,
    /// `host` and `log` are the same file system.
    shared: bool,
}

impl Room {
    /// Takes `need`, or nothing if it does not fit.
    const fn take(&mut self, need: Need) -> bool {
        let after = self.minus(need);
        match after {
            Some(after) => {
                *self = after;
                true
            }
            None => false,
        }
    }

    const fn minus(self, need: Need) -> Option<Self> {
        let (host, log) = if self.shared {
            let both = need.data.saturating_add(need.log);
            (both, both)
        } else {
            (need.data, need.log)
        };
        match (
            self.data.checked_sub(need.data),
            self.host.checked_sub(host),
            self.log.checked_sub(log),
        ) {
            (Some(data), Some(host), Some(log)) => Some(Self {
                data,
                host,
                log,
                shared: self.shared,
            }),
            _ => None,
        }
    }
}

/// The state of space admission (leaf lock, used under the mutation lock).
#[derive(Debug, Default)]
pub(crate) struct SpaceBudget {
    room: Room,
    /// When the stores were asked; `None` before the first time.
    asked: Option<MonoInstant>,
    /// Admitted since the stores last held everything logged.
    unsettled: Need,
    /// Per file, how much was counted for what writes keep of the chunks they cut. The writes
    /// of one checkpoint are merged, so together they keep at most the whole file once; twice
    /// is counted, because records logged before a checkpoint may be applied after it.
    kept: HashMap<InodeId, u64>,
    /// The checkpoint count `kept` belongs to.
    checkpoints: u64,
}

impl SpaceBudget {
    /// The part of `cost` for kept bytes that was not counted since the last checkpoint.
    fn new_kept(&mut self, id: InodeId, cost: u64, file: u64, checkpoints: u64) -> u64 {
        if self.checkpoints != checkpoints {
            self.checkpoints = checkpoints;
            self.kept.clear();
        }
        let counted = self.kept.entry(id).or_default();
        let new = cost.min(file.saturating_sub(*counted));
        *counted = counted.saturating_add(new);
        new
    }
}

/// How the data store sees a record.
enum Edit<'a> {
    /// Bytes written; the whole record is refused when there is no room.
    Write(DataEdit),
    /// Bytes removed: refused only if removing them takes room.
    Shrink(DataEdit),
    /// No data, but the metadata grows.
    Grow,
    /// Never refused.
    Free,
    /// Depends on the size the file has now.
    Resize(InodeId, &'a InodeRecord),
}

fn edit_of(rec: &Record) -> Edit<'_> {
    let resize = |s: &'_ crate::record::Setattr| s.size_changed;
    match rec {
        Record::Write(w) => {
            let payload = w.data.len() as u64;
            Edit::Write(DataEdit {
                old_size: 0,
                start: w.offset,
                end: w.offset.saturating_add(payload),
                payload,
            })
        }
        Record::Setattr(s) if resize(s) => Edit::Resize(s.id, &s.inode),
        Record::SetattrAcl(s) if resize(&s.attrs) => Edit::Resize(s.attrs.id, &s.attrs.inode),
        Record::PunchHole(p) => Edit::Shrink(DataEdit {
            old_size: 0,
            start: p.offset,
            end: p.offset.saturating_add(p.len),
            payload: 0,
        }),
        Record::Create(_)
        | Record::Mkdir(_)
        | Record::Symlink(_)
        | Record::Link(_)
        | Record::Mknod(_)
        | Record::CreateWithAcl(_)
        | Record::SetXattr(_)
        | Record::SetAcl(_) => Edit::Grow,
        _ => Edit::Free,
    }
}

const fn edited_inode(rec: &Record) -> Option<InodeId> {
    match rec {
        Record::Write(w) => Some(w.id),
        Record::PunchHole(p) => Some(p.id),
        _ => None,
    }
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Refuses `record` with `NoSpace` if the stores have no room for it. `bytes` is its size with
    /// everything it stores (`overlay::charged`). The caller holds the mutation lock and has not
    /// logged the record yet.
    ///
    /// The figures can be overtaken by other writers on the same file systems, so the sticky
    /// failure of R-1.5-10 stays the last resort.
    pub(super) fn admit_space(&self, record: &Record, bytes: u64) -> Result<()> {
        if !self.inner.options.space_admission {
            return Ok(());
        }
        let mut budget = self
            .inner
            .space
            .lock()
            .map_err(|_| poisoned("space budget"))?;
        let (need, refusable) = self.need(record.inner(), bytes, &mut budget)?;
        let now = self.inner.clock.monotonic();
        let fresh = budget
            .asked
            .is_some_and(|at| now.saturating_duration_since(at) < ROOM_AGE);
        let mut admitted = fresh && budget.room.take(need);
        if !admitted && (refusable || !fresh) {
            budget.room = self.room(budget.unsettled)?;
            budget.asked = Some(now);
            admitted = budget.room.take(need);
        }
        if !admitted && refusable {
            self.settle()?;
            budget.unsettled = Need::default();
            budget.kept.clear();
            budget.room = self.room(Need::default())?;
            admitted = budget.room.take(need);
        }
        if !admitted && refusable {
            return Err(Error::new(
                ErrorKind::NoSpace,
                "the stores have no room for this change",
            ));
        }
        if !admitted {
            // Into the reserve; nothing else is admitted before the next look.
            budget.asked = None;
        }
        budget.unsettled.data = budget.unsettled.data.saturating_add(need.data);
        budget.unsettled.log = budget.unsettled.log.saturating_add(need.log);
        Ok(())
    }

    /// What `rec` takes, and whether it may be refused.
    fn need(&self, rec: &Record, bytes: u64, budget: &mut SpaceBudget) -> Result<(Need, bool)> {
        let store = &*self.inner.data;
        let old_size = |id: InodeId| -> Result<u64> {
            if !store.rewrites_chunks() {
                return Ok(0);
            }
            let crypto = self.inner.crypto.as_deref();
            let old = self.with_view(|v| quota::load_inode(v, id, crypto))?;
            Ok(old.map_or(0, |i| i.size))
        };
        let log = Need {
            data: 0,
            log: bytes,
        };
        let old = edited_inode(rec).map(old_size).transpose()?.unwrap_or(0);
        Ok(match edit_of(rec) {
            Edit::Write(edit) => {
                let edit = DataEdit {
                    old_size: old,
                    ..edit
                };
                let plain = store.edit_cost(&DataEdit {
                    old_size: 0,
                    ..edit
                });
                let kept = store.edit_cost(&edit).saturating_sub(plain);
                let checkpoints = self.inner.checkpoints.load(Ordering::SeqCst);
                let kept = match edited_inode(rec) {
                    Some(id) if kept > 0 => {
                        budget.new_kept(id, kept, old.saturating_mul(2), checkpoints)
                    }
                    _ => kept,
                };
                let data = plain
                    .saturating_add(kept)
                    .saturating_add(bytes.saturating_sub(edit.payload));
                (Need { data, log: bytes }, true)
            }
            Edit::Shrink(edit) => {
                // It ends the run of writes that are merged.
                if let Some(id) = edited_inode(rec) {
                    budget.kept.remove(&id);
                }
                let data = store.edit_cost(&DataEdit {
                    old_size: old,
                    ..edit
                });
                (Need { data, log: bytes }, data > 0)
            }
            Edit::Resize(id, image) => {
                budget.kept.remove(&id);
                let old_size = old_size(id)?;
                let data = if image.size < old_size {
                    store.edit_cost(&DataEdit {
                        old_size,
                        start: image.size,
                        end: u64::MAX,
                        payload: 0,
                    })
                } else {
                    0
                };
                (Need { data, log: bytes }, data > 0)
            }
            Edit::Grow => (log, true),
            Edit::Free => (log, false),
        })
    }

    /// Asks the stores; `unsettled` may or may not be in their figures yet.
    fn room(&self, unsettled: Need) -> Result<Room> {
        const ANY: HostRoom = HostRoom {
            total_bytes: u64::MAX,
            avail_bytes: u64::MAX,
            device: 0,
        };
        let data = self.inner.data.space()?.avail_bytes;
        let host = self.inner.data.host_room()?;
        let log = self.inner.journal.with_journal(|j| j.host_room())?;
        let shared = host
            .zip(log)
            .is_some_and(|(host, log)| host.device == log.device);
        let (host, log) = (host.unwrap_or(ANY), log.unwrap_or(ANY));
        let reserve = (log.total_bytes / RESERVE_PART).min(MAX_RESERVE);
        let keep = self.inner.options.min_free_bytes;
        let (off_host, off_log) = if shared {
            let both = unsettled.data.saturating_add(unsettled.log);
            (both, both)
        } else {
            (unsettled.data, unsettled.log)
        };
        Ok(Room {
            data: data.saturating_sub(keep).saturating_sub(unsettled.data),
            host: host.avail_bytes.saturating_sub(off_host),
            log: log
                .avail_bytes
                .saturating_sub(reserve)
                .saturating_sub(off_log),
            shared,
        })
    }

    /// Applies and checkpoints everything logged, and frees the journal behind it.
    fn settle(&self) -> Result<()> {
        self.make_durable()?;
        self.run_checkpoint(true)?;
        let floor = {
            let st = self.inner.lock_applier()?;
            let floor = st.checkpoint.min(st.carved);
            if self.inner.options.retain_journal_until_drained {
                floor.min(st.drained)
            } else {
                floor
            }
        };
        let next = Lsn::new(floor.get().saturating_add(1));
        self.inner.journal.with_journal(|j| {
            if j.host_room()?.is_some() && j.active_bytes() >= MIN_ENDED_SEGMENT {
                j.start_segment()?;
            }
            j.retire_before(next)
        })?;
        Ok(())
    }
}
