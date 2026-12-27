// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The logged, not yet applied data operations of one file, and which of them touch a range of it.
//!
//! A read has to lay them over the bytes of the data store. A file that many programs write to, such as
//! the disk of a virtual machine, can have tens of thousands of them, and a read of 4 KiB needs only
//! the few that touch its 4 KiB.
//!
//! [`Reads`] lets a read leave the overlay alone while it waits for the disk: it notices when an operation
//! came and went meanwhile.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use nerofs_core::id::{InodeId, Lsn};

use super::overlay::{DataOp, data_ops};
use crate::record::Record;

/// The index by place is made when a file has more operations than this. Most files never have one.
const INDEX_FROM: usize = 64;
/// Size of a place in the index.
const PLACE: u64 = 64 * 1024;
/// An operation on more places than this is not in the index, and every read looks at it. A write of 1 MiB
/// fits. Larger writes are few, as their data counts against the limit of what may be pending, and holes in
/// the file, which have no data, cannot fill the memory with entries.
const MAX_PLACES: u64 = 17;

/// A pending record and its LSN.
pub(crate) type Logged = (Lsn, Arc<Record>);

/// One pending operation.
#[derive(Debug)]
struct Op {
    lsn: Lsn,
    record: Arc<Record>,
    /// The bytes `[from, to)` that are different after it, or start or end to exist: all that is written,
    /// zeroed, cut or added, and the gap that a write behind the end leaves. `None`: maybe any byte.
    touched: Option<(u64, u64)>,
}

impl Op {
    fn touches(&self, from: u64, to: u64) -> bool {
        self.touched.is_none_or(|(a, b)| a < to && from < b)
    }

    /// The places of the index it belongs to; `None`: it belongs to all of them.
    fn places(&self) -> Option<std::ops::RangeInclusive<u64>> {
        let (from, to) = self.touched?;
        let (first, last) = (from / PLACE, to.saturating_sub(1) / PLACE);
        (last.saturating_sub(first) < MAX_PLACES).then_some(first..=last)
    }

    /// Whether it touches nothing at all, for example a cut to the size the file has.
    fn is_empty(&self) -> bool {
        self.touched.is_some_and(|(from, to)| from >= to)
    }
}

/// Where the operations are, in LSN order at each place.
#[derive(Debug, Default)]
struct Places {
    /// Number of the place to the operations that touch it.
    at: BTreeMap<u64, VecDeque<Lsn>>,
    /// Operations that belong to all places.
    everywhere: VecDeque<Lsn>,
}

impl Places {
    fn add(&mut self, op: &Op) {
        if op.is_empty() {
            return;
        }
        match op.places() {
            None => self.everywhere.push_back(op.lsn),
            Some(places) => {
                for place in places {
                    self.at.entry(place).or_default().push_back(op.lsn);
                }
            }
        }
    }

    /// Removes the oldest operation.
    fn drop_oldest(&mut self, op: &Op) {
        let drop = |list: &mut VecDeque<Lsn>| {
            if list.front() == Some(&op.lsn) {
                list.pop_front();
            }
        };
        match op.places() {
            _ if op.is_empty() => {}
            None => drop(&mut self.everywhere),
            Some(places) => {
                for place in places {
                    if let Some(list) = self.at.get_mut(&place) {
                        drop(list);
                        if list.is_empty() {
                            self.at.remove(&place);
                        }
                    }
                }
            }
        }
    }
}

/// The pending data operations of one file.
#[derive(Debug, Default)]
pub(crate) struct FileOps {
    /// All of them, in LSN order.
    ops: VecDeque<Op>,
    /// Size of the file after the last one, as its record tells.
    size: Option<u64>,
    /// Made once there are more than [`INDEX_FROM`]; from then on it holds all of them.
    places: Option<Places>,
}

impl FileOps {
    /// Adds the operation on the file `id` that `record` holds (LSNs arrive in increasing order).
    pub(crate) fn push(&mut self, lsn: Lsn, id: InodeId, record: &Arc<Record>) {
        let (touched, size) = effect(id, record, self.size);
        let op = Op {
            lsn,
            record: Arc::clone(record),
            touched,
        };
        self.size = size;
        if let Some(places) = &mut self.places {
            places.add(&op);
        }
        self.ops.push_back(op);
        if self.places.is_none() && self.ops.len() > INDEX_FROM {
            let mut places = Places::default();
            self.ops.iter().for_each(|op| places.add(op));
            self.places = Some(places);
        }
    }

    /// Removes every operation on this file, `id`, up to and including `applied`, and tells `reads`.
    pub(crate) fn prune(&mut self, id: InodeId, applied: Lsn, reads: &Reads) {
        while let Some(op) = self.ops.pop_front_if(|op| op.lsn <= applied) {
            if let Some(places) = &mut self.places {
                places.drop_oldest(&op);
            }
            reads.note_gone(id, &op);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// The records whose operation may touch a byte in `[from, to)`, in LSN order. With all the others
    /// left out, these bytes come out the same, and so does whether they lie inside the file.
    ///
    /// The length of the file on the way may come out different, but never on the wrong side of the
    /// range: whatever moves the end of the file into, out of or across the range touches it.
    pub(crate) fn touching(&self, from: u64, to: u64) -> Vec<Logged> {
        let logged = |op: &Op| (op.lsn, Arc::clone(&op.record));
        let Some(places) = &self.places else {
            let ops = self.ops.iter().filter(|op| op.touches(from, to));
            return ops.map(logged).collect();
        };
        let mut lsns: Vec<Lsn> = places.everywhere.iter().copied().collect();
        if from < to {
            for (_, list) in places.at.range(from / PLACE..=(to - 1) / PLACE) {
                lsns.extend(list);
            }
        }
        lsns.sort_unstable();
        lsns.dedup();
        lsns.into_iter()
            .filter_map(|lsn| {
                let i = self.ops.binary_search_by_key(&lsn, |op| op.lsn).ok()?;
                self.ops.get(i)
            })
            .filter(|op| op.touches(from, to))
            .map(logged)
            .collect()
    }

    /// The newest record.
    #[cfg(test)]
    pub(crate) fn newest(&self) -> Option<&Arc<Record>> {
        self.ops.back().map(|op| &op.record)
    }
}

/// What the operation on `id` in `record` touches when the file had `before` bytes, and how many it has
/// after it.
fn effect(id: InodeId, record: &Record, before: Option<u64>) -> (Option<(u64, u64)>, Option<u64>) {
    let ops = data_ops(record);
    let mut ops = ops.iter().filter(|op| op.id() == id);
    let (Some(op), None) = (ops.next(), ops.next()) else {
        return (None, None);
    };
    let after = match (op, record.inner()) {
        (DataOp::Create(..), _) => Some(0),
        (DataOp::Truncate(_, size), _) => Some(*size),
        (DataOp::Write(..), Record::Write(w)) => Some(w.inode.size),
        (DataOp::PunchHole(..), Record::PunchHole(p)) => Some(p.inode.size),
        _ => None,
    };
    // The first operation after a quiet time does not know the size before it. A write that ends inside the
    // file, or a hole, did not change it.
    let before = before.or(match op {
        DataOp::Write(_, at, bytes) => {
            after.filter(|size| at.saturating_add(bytes.len() as u64) < *size)
        }
        DataOp::PunchHole(..) => after,
        _ => None,
    });
    // Without that size, there is no telling where a gap begins or what is cut.
    let touched = before.zip(after).and_then(|(before, after)| match *op {
        DataOp::Write(_, at, bytes) => {
            let end = at.checked_add(bytes.len() as u64)?;
            // The sizes of the records must follow from each other, or the size is not relied on.
            (after == before.max(end)).then_some((at.min(before), end))
        }
        DataOp::Truncate(..) => Some((before.min(after), before.max(after))),
        DataOp::PunchHole(_, at, len) => (after == before).then_some((at, at.saturating_add(len))),
        DataOp::Create(..) | DataOp::Remove(_) => None,
    });
    (touched, after)
}

/// The reads that wait for the data store without holding the overlay.
#[derive(Debug, Default, Clone)]
pub(crate) struct Reads(Arc<Mutex<BTreeMap<u64, Read>>>);

#[derive(Debug)]
struct Read {
    id: InodeId,
    from: u64,
    to: u64,
    /// The newest record when it began.
    began: Lsn,
    /// An operation that was logged later and touches the range is applied and no longer pending. The
    /// data store may have been read before it was applied, so the read has to be done again.
    missed: bool,
}

impl Reads {
    fn with<T>(&self, f: impl FnOnce(&mut BTreeMap<u64, Read>) -> T) -> T {
        // Every change is one step, so a panic elsewhere leaves nothing half done.
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Notes a read of `[from, to)` of the file `id`. `began` is the newest record of the overlay, which
    /// must stay locked for reading from before that is asked until the pending records are taken.
    pub(crate) fn begin(&self, id: InodeId, from: u64, to: u64, began: Lsn) -> ReadGuard {
        let number = self.with(|reads| {
            let number = reads.last_key_value().map_or(0, |(n, _)| n.wrapping_add(1));
            let read = Read {
                id,
                from,
                to,
                began,
                missed: false,
            };
            reads.insert(number, read);
            number
        });
        ReadGuard {
            reads: self.clone(),
            number,
        }
    }

    fn note_gone(&self, id: InodeId, op: &Op) {
        self.with(|reads| {
            for read in reads.values_mut() {
                if read.id == id && op.lsn > read.began && op.touches(read.from, read.to) {
                    read.missed = true;
                }
            }
        });
    }
}

/// One read in [`Reads`], until it is dropped.
#[derive(Debug)]
pub(crate) struct ReadGuard {
    reads: Reads,
    number: u64,
}

impl ReadGuard {
    pub(crate) fn has_missed(&self) -> bool {
        self.reads
            .with(|reads| reads.get(&self.number).is_none_or(|read| read.missed))
    }
}

impl Drop for ReadGuard {
    fn drop(&mut self) {
        self.reads.with(|reads| reads.remove(&self.number));
    }
}
