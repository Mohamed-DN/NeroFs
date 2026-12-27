// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Reading a file with many pending operations: only those that touch the range are laid over it, and the
//! bytes are the same as with all of them (`vfs/file_ops.rs`).

use std::sync::Arc;

use nerofs_core::id::{DomainId, Generation, InodeId, KeyEpoch, Lsn};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::Timestamp;
use nerofs_metadata::schema::{FileType, InodeRecord, Mode};

use crate::data::{ApplyMode, DataStore, SimData};
use crate::record::{NewEntry, PunchHole, Record, Setattr, Write};
use crate::vfs::file_ops::{FileOps, Logged, Reads};
use crate::vfs::ops::{is_new_block, lay_over};

const PAGE: u64 = 4096;
const DOMAIN: DomainId = DomainId::from_bytes([0; 16]);

fn inode(file_type: FileType, size: u64) -> InodeRecord {
    let t = Timestamp::new(1, 0).unwrap();
    InodeRecord {
        file_type,
        mode: Mode::new(0o755).unwrap(),
        uid: 0,
        gid: 0,
        size,
        nlink: 1,
        generation: Generation::INITIAL,
        change: 2,
        parent: None,
        atime: t,
        mtime: t,
        ctime: t,
        btime: t,
        domain_id: DOMAIN,
        key_epoch: KeyEpoch::INITIAL,
        target: None,
        target_encrypted: false,
        label: None,
        object_locator: false,
        create_verifier: None,
        rdev: None,
    }
}

/// A file as its records say it is, and how the data store gets them.
struct File {
    id: InodeId,
    bytes: Vec<u8>,
}

impl File {
    fn record(&self, make: impl FnOnce(InodeRecord) -> Record) -> Arc<Record> {
        Arc::new(make(inode(FileType::Regular, self.bytes.len() as u64)))
    }

    fn create(&mut self) -> Arc<Record> {
        self.bytes.clear();
        self.record(|child_inode| {
            Record::Create(NewEntry {
                parent: InodeId::ROOT,
                name: b"f".to_vec(),
                child: self.id,
                child_inode,
                parent_inode: inode(FileType::Directory, 0),
                cookie: 3,
            })
        })
    }

    fn write(&mut self, offset: u64, data: Vec<u8>) -> Arc<Record> {
        let (from, to) = (offset as usize, offset as usize + data.len());
        self.bytes.resize(self.bytes.len().max(to), 0);
        self.bytes[from..to].copy_from_slice(&data);
        self.record(|inode| {
            Record::Write(Write {
                id: self.id,
                offset,
                inode,
                data,
            })
        })
    }

    fn size(&mut self, size: u64) -> Arc<Record> {
        self.bytes.resize(size as usize, 0);
        self.record(|inode| {
            Record::Setattr(Setattr {
                id: self.id,
                inode,
                size_changed: true,
            })
        })
    }

    fn punch(&mut self, offset: u64, len: u64) -> Arc<Record> {
        let end = self.bytes.len().min((offset + len) as usize);
        if let Some(range) = self.bytes.get_mut(offset as usize..end) {
            range.fill(0);
        }
        self.record(|inode| {
            Record::PunchHole(PunchHole {
                id: self.id,
                offset,
                len,
                inode,
            })
        })
    }
}

fn apply(host: &SimData, record: &Record) {
    let mode = ApplyMode::Steady;
    match record {
        Record::Create(e) => host.create_empty(e.child, DOMAIN),
        Record::Write(w) => host.write_at(w.id, w.offset, &w.data, mode),
        Record::Setattr(s) => host.truncate(s.id, s.inode.size, mode),
        Record::PunchHole(p) => host.punch_hole(p.id, p.offset, p.len, mode),
        other => panic!("{other:?}"),
    }
    .unwrap();
}

/// Random histories of a file of up to about 700 KiB, which is eleven places of the index: some records
/// are applied and pruned, some applied and still pending, the rest only pending.
#[test]
fn what_is_left_out_changes_no_byte() {
    let (mut kept, mut all) = (0, 0);
    for seed in 0..super::env_count("NEROFS_VFS_FILE_OPS_CASES", 150) {
        let mut rng = SeededRng::new(seed ^ 0x6f70_735f);
        let mut below = |n: u64| rng.next_u64().unwrap() % n;
        let mut f = File {
            id: InodeId::new(7).unwrap(),
            bytes: Vec::new(),
        };
        let host = SimData::new();
        host.expose_old_blocks().unwrap();
        // Offsets near the edges of pages and places matter most.
        let place = |below: &mut dyn FnMut(u64) -> u64| {
            let edge = below(11) * 65_536 + below(3) * PAGE;
            (edge + below(5)).saturating_sub(2) + below(2) * below(9000)
        };
        let mut history = vec![f.create()];
        for step in 0..=below(260) {
            let at = place(&mut below);
            history.push(match below(20) {
                0 => f.size(at),
                1 => f.size(f.bytes.len() as u64),
                2 => f.size(f.bytes.len() as u64 + below(9000)),
                3 | 4 => f.punch(at, 1 + place(&mut below)),
                5 => f.write(at, vec![step as u8 | 1; 70_000]),
                6 | 7 => f.write(f.bytes.len() as u64, vec![step as u8 | 1; 500]),
                _ => f.write(at, vec![step as u8 | 1; 1 + below(5000) as usize]),
            });
        }
        let len = history.len() as u64;
        let applied = below(len + 1) as usize;
        let pruned = match below(3) {
            0 => applied,
            _ => below(applied as u64 + 1) as usize,
        };
        history[..applied].iter().for_each(|r| apply(&host, r));
        let mut ops = FileOps::default();
        // The first records may never have been in this list, or have left it before the others came.
        let dropped = below(pruned as u64 + 1) as usize;
        for (i, r) in history.iter().enumerate().skip(dropped) {
            ops.push(Lsn::new(i as u64 + 1), f.id, r);
        }
        ops.prune(f.id, Lsn::new(pruned as u64), &Reads::default());
        let numbered = history.iter().enumerate();
        let every: Vec<Logged> = numbered
            .skip(pruned)
            .map(|(i, r)| (Lsn::new(i as u64 + 1), Arc::clone(r)))
            .collect();
        assert_eq!(ops.is_empty(), every.is_empty());

        for _ in 0..40 {
            let size = f.bytes.len() as u64;
            let start = below(size / PAGE + 3) * PAGE;
            let some = ops.touching(start, start + PAGE);
            let new = is_new_block(&host, &some, f.id, start, PAGE).unwrap();
            // With all records a change of the size that ends before the block says that it is new, also
            // when the block was never inside the file until a later record, already applied, put zeros
            // there. Without that change of the size, both ask the host.
            if applied == pruned || new {
                let expected = is_new_block(&host, &every, f.id, start, PAGE).unwrap();
                assert_eq!(new, expected, "seed {seed}: block at {start}");
            }
            if size == 0 {
                continue;
            }
            let from = place(&mut below) % size;
            let most = if below(4) == 0 { 200_000 } else { 9000 };
            let n = (1 + below(most)).min(size - from);
            let some = ops.touching(from, from + n);
            let read_host = || host.read_at(f.id, from, n as usize);
            let read = lay_over(read_host(), &some, f.id, from, n as usize).unwrap();
            assert!(
                read == f.bytes[from as usize..(from + n) as usize],
                "seed {seed}: {n} bytes at {from}"
            );
            assert!(read == lay_over(read_host(), &every, f.id, from, n as usize).unwrap());
            kept += some.len();
            all += every.len();
        }
    }
    // Otherwise this would show nothing.
    assert!(kept * 4 < all, "{kept} of {all}");
}

/// Forty thousand writes to a large file, as a virtual machine makes them: a read looks at a few.
#[test]
fn a_read_does_not_walk_every_pending_write() {
    let id = InodeId::new(7).unwrap();
    let mut ops = FileOps::default();
    let mut rng = SeededRng::new(1);
    for lsn in 1..=40_000 {
        let record = Record::Write(Write {
            id,
            offset: rng.next_u64().unwrap() % (1 << 18) * PAGE,
            inode: inode(FileType::Regular, 1 << 30),
            data: vec![1; PAGE as usize],
        });
        ops.push(Lsn::new(lsn), id, &Arc::new(record));
    }
    for page in [0, 1000, (1 << 18) - 1] {
        assert!(ops.touching(page * PAGE, (page + 1) * PAGE).len() <= 8);
    }
    ops.prune(id, Lsn::new(39_999), &Reads::default());
    assert_eq!(ops.touching(0, 1 << 30).len(), 1);
    ops.prune(id, Lsn::new(40_000), &Reads::default());
    assert!(ops.is_empty() && ops.touching(0, 1 << 30).is_empty());
}
