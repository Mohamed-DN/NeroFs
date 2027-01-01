// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Small edits in object mode: what the carve pass stores for them, that the bytes stay right
//! across edits, garbage collection, faults and crashes, and that manifests stay readable.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::space::HostRoom;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::sim::SimDir;
use nerofs_metadata::mem::MemEngine;
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::gc::GcPolicy;
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject};

use super::object::{ObjStack, ObjVfs, make_crypto};
use super::{DATASET, dyn_clock, manual_options};
use crate::crypto::DatasetCrypto;
use crate::data::{ApplyMode, DataStore};
use crate::data_object::ObjectData;
use crate::vfs::{SetAttr, Vfs, VfsOptions, applier, apply};

const ROOT: InodeId = InodeId::ROOT;
const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;

type Data = ObjectData<SimObject>;

fn root() -> Principal {
    Principal::root()
}

fn below(rng: &mut SeededRng, n: u64) -> u64 {
    let mut b = [0u8; 8];
    rng.fill_bytes(&mut b).unwrap();
    u64::from_le_bytes(b) % n
}

fn noise(rng: &mut SeededRng, len: u64) -> Vec<u8> {
    let mut b = vec![0u8; len as usize];
    rng.fill_bytes(&mut b).unwrap();
    b
}

fn store(encrypted: bool) -> (SimObject, Data, InodeId) {
    let backend = SimObject::new();
    let tier = LocalTier::open(backend.clone(), DATASET, 1 << 30, 64 << 20).unwrap();
    let crypto = encrypted.then(|| make_crypto(7));
    let policy = ChunkPolicy::DefaultFastCdc;
    let data = ObjectData::new(tier, DATASET, crypto, policy, 1 << 40);
    let id = InodeId::new(9).unwrap();
    let domain = if encrypted { [0x21; 16] } else { [0; 16] };
    data.create_empty(id, DomainId::from_bytes(domain)).unwrap();
    (backend, data, id)
}

fn write(data: &Data, id: InodeId, off: u64, bytes: &[u8]) {
    data.write_at(id, off, bytes, ApplyMode::Steady).unwrap();
}

fn read_file(data: &Data, id: InodeId) -> Vec<u8> {
    let size = data.size(id).unwrap().unwrap();
    let mut out = Vec::new();
    while (out.len() as u64) < size {
        let part = data.read_at(id, out.len() as u64, 700_001).unwrap();
        assert!(!part.is_empty());
        out.extend(part);
    }
    out
}

fn extents(data: &Data, id: InodeId) -> usize {
    data.committed_manifest(id).unwrap().unwrap().extents.len()
}

/// One checkpoint stores each touched 64 KiB block once, however many writes hit it.
#[test]
fn small_overwrites_store_their_blocks_once() {
    for encrypted in [false, true] {
        let mut rng = SeededRng::new(1);
        let (_backend, data, id) = store(encrypted);
        let mut want = noise(&mut rng, 8 * MIB);
        write(&data, id, 0, &want);
        data.sync_dirty().unwrap();

        let before = data.tier().used_bytes().unwrap();
        // 200 writes over ten blocks of one chunk each other megabyte.
        for i in 0..200u64 {
            let off = (i % 4) * 2 * MIB + (i % 10) * 64 * KIB + below(&mut rng, 15) * 4 * KIB;
            let bytes = noise(&mut rng, 4 * KIB);
            write(&data, id, off, &bytes);
            want[off as usize..][..4096].copy_from_slice(&bytes);
        }
        data.sync_dirty().unwrap();
        let stored = data.tier().used_bytes().unwrap() - before;
        let blocks: BTreeSet<u64> = (0..200u64)
            .map(|i| (i % 4) * 2 * MIB / (64 * KIB) + i % 10)
            .collect();
        let payload = blocks.len() as u64 * 64 * KIB;
        assert!(
            stored <= payload + payload / 20,
            "{stored} stored for {payload}"
        );
        assert!(read_file(&data, id) == want);
    }
}

/// Small sequential writes end up in chunks as large as those of large writes, also when each
/// checkpoint sees only a few of them.
#[test]
fn small_sequential_writes_do_not_fragment_the_file() {
    let mut rng = SeededRng::new(2);
    let (_backend, data, id) = store(true);
    let want = noise(&mut rng, 4 * MIB);
    for (i, b) in want.chunks(4096).enumerate() {
        write(&data, id, i as u64 * 4096, b);
    }
    data.sync_dirty().unwrap();
    assert_eq!(extents(&data, id), 4);
    assert!(read_file(&data, id) == want);

    let (_backend, data, id) = store(true);
    for (i, b) in want[..MIB as usize].chunks(1000).enumerate() {
        write(&data, id, i as u64 * 1000, b);
        data.sync_dirty().unwrap();
    }
    assert_eq!(extents(&data, id), 16);
    assert!(read_file(&data, id) == want[..MIB as usize]);
}

/// A chunk of which little is still used is given up, so the space a file holds stays bounded.
#[test]
fn chunks_that_are_mostly_replaced_are_released() {
    let mut rng = SeededRng::new(3);
    let (_backend, data, id) = store(true);
    let size = 4 * MIB;
    write(&data, id, 0, &noise(&mut rng, size));
    data.sync_dirty().unwrap();
    for _ in 0..60 {
        for _ in 0..6 {
            let off = below(&mut rng, size / 4096) * 4096;
            write(&data, id, off, &noise(&mut rng, 4096));
        }
        data.sync_dirty().unwrap();
        let held: u64 = data
            .inode_chunk_addresses(id)
            .unwrap()
            .into_iter()
            .map(|a| u64::from(data.tier().chunk_len(a).unwrap()))
            .sum();
        assert!(held <= 2 * size + size / 50, "{held}");
    }
}

/// Sixty percent of each chunk is replaced: the old chunks go at once, also when only a later edit
/// elsewhere finds them.
#[test]
fn a_chunk_goes_once_less_than_half_of_it_is_used() {
    let mut rng = SeededRng::new(5);
    let (_backend, data, id) = store(true);
    write(&data, id, 0, &noise(&mut rng, 4 * MIB));
    data.sync_dirty().unwrap();
    let old = data.inode_chunk_addresses(id).unwrap();
    let mut want = read_file(&data, id);
    for i in 0..4 {
        let bytes = noise(&mut rng, 10 * 64 * KIB);
        let off = i * MIB + 2 * 64 * KIB;
        write(&data, id, off, &bytes);
        want[off as usize..][..bytes.len()].copy_from_slice(&bytes);
    }
    data.sync_dirty().unwrap();
    assert!(data.inode_chunk_addresses(id).unwrap().is_disjoint(&old));
    assert!(read_file(&data, id) == want);
}

/// A sparse file of 4 TiB with little data in a small tier: what is stored depends on the data and
/// not on the size of the file, and what was acknowledged always fits.
#[test]
fn a_huge_sparse_file_in_a_small_tier_stays_writable() {
    let mut rng = SeededRng::new(6);
    let cap = 80 << 20;
    let s = ObjStack::new(cap, ChunkPolicy::DefaultFastCdc);
    let open = || {
        let tier = LocalTier::open(s.pack_backend.clone(), DATASET, cap, 4 << 20).unwrap();
        ObjectData::new(tier, DATASET, None, ChunkPolicy::DefaultFastCdc, 1 << 44)
    };
    let data = open();
    let id = InodeId::new(9).unwrap();
    data.create_empty(id, DomainId::from_bytes([0; 16]))
        .unwrap();
    data.truncate(id, 1 << 42, ApplyMode::Steady).unwrap();
    let mut want = Vec::new();
    for i in 0..64 {
        let bytes = noise(&mut rng, MIB);
        write(&data, id, i * MIB, &bytes);
        data.sync_dirty().unwrap();
        want.extend(bytes);
    }
    let before = data.tier().used_bytes().unwrap();
    assert!(before < 65 * MIB, "{before}");
    // Small overwrites until the tier admits no more: every checkpoint works.
    let mut done = 0;
    loop {
        let off = below(&mut rng, 64 * MIB / 4096) * 4096;
        let bytes = noise(&mut rng, 4096);
        if data.edit_cost(4096) > data.space().unwrap().free_bytes {
            break;
        }
        write(&data, id, off, &bytes);
        want[off as usize..][..4096].copy_from_slice(&bytes);
        done += 1;
        if done % 8 == 0 {
            data.sync_dirty().unwrap();
        }
    }
    data.sync_dirty().unwrap();
    // No collection runs here. At one stored chunk per write, 15 MiB would take 15.
    assert!(done > 400, "{done}");
    // Full, but for the edits of the last checkpoint, which the free space did not show yet.
    let used = data.tier().used_bytes().unwrap();
    assert!(used.abs_diff(cap) < 8 * data.edit_cost(4096), "{used}");
    for (i, part) in want.chunks(MIB as usize).enumerate() {
        let got = data.read_at(id, i as u64 * MIB, MIB as usize).unwrap();
        assert!(got == part, "{i}");
    }
}

/// A file of 65% of the tier, overwritten at random with collections in between: what the tier holds
/// levels off, and no checkpoint runs out of space.
#[test]
fn a_tier_filled_to_two_thirds_takes_overwrites_for_ever() {
    let mib = 26;
    let s = ObjStack::new(40 << 20, ChunkPolicy::DefaultFastCdc);
    let (v, data) = s.open_with_data(None, u64::MAX).unwrap();
    let gc = GcPolicy {
        grace_period: Duration::ZERO,
        compaction_dead_ratio_pct: 10,
        ..GcPolicy::default()
    };
    let mut rng = SeededRng::new(7);
    let f = v.create(&root(), ROOT, b"f", 0o600).unwrap().ino;
    let mut want = noise(&mut rng, mib * MIB);
    for (i, part) in want.chunks(MIB as usize).enumerate() {
        let off = i as u64 * MIB;
        v.write(&root(), f, off, part, Durability::LocalDurable)
            .unwrap();
        v.checkpoint().unwrap();
    }
    for round in 0..400 {
        for _ in 0..8 {
            let off = below(&mut rng, mib * MIB / 4096) * 4096;
            let bytes = noise(&mut rng, 4096);
            v.write(&root(), f, off, &bytes, Durability::LocalDurable)
                .unwrap();
            want[off as usize..][..4096].copy_from_slice(&bytes);
        }
        v.checkpoint()
            .unwrap_or_else(|e| panic!("round {round}: {e}"));
        v.run_gc(&gc).unwrap();
        v.run_gc(&gc).unwrap();
    }
    let used = data.tier().used_bytes().unwrap();
    assert!(used < 34 * MIB, "{used}");
    check(&v, f, &want, "after the overwrites");
}

/// The same when no checkpoint runs but the one at the end of each recovery.
#[test]
fn a_tier_takes_overwrites_also_when_it_is_only_ever_reopened() {
    let mib = 26;
    let s = ObjStack::new(40 << 20, ChunkPolicy::DefaultFastCdc);
    let open = || s.open_with_data(None, u64::MAX).unwrap().0;
    let gc = GcPolicy {
        grace_period: Duration::ZERO,
        compaction_dead_ratio_pct: 10,
        ..GcPolicy::default()
    };
    let mut rng = SeededRng::new(14);
    let mut v = open();
    let f = v.create(&root(), ROOT, b"f", 0o600).unwrap().ino;
    let mut want = noise(&mut rng, mib * MIB);
    for (i, part) in want.chunks(MIB as usize).enumerate() {
        let off = i as u64 * MIB;
        v.write(&root(), f, off, part, Durability::LocalDurable)
            .unwrap();
        v.checkpoint().unwrap();
    }
    for round in 0..30 {
        for _ in 0..256 {
            let off = below(&mut rng, mib * MIB / 4096) * 4096;
            let bytes = noise(&mut rng, 4096);
            v.write(&root(), f, off, &bytes, Durability::LocalDurable)
                .unwrap_or_else(|e| panic!("round {round}: {e}"));
            want[off as usize..][..4096].copy_from_slice(&bytes);
        }
        drop(v);
        v = open();
        v.run_gc(&gc).unwrap();
        v.run_gc(&gc).unwrap();
    }
    check(&v, f, &want, "after the overwrites");
}

/// One byte written to a file of many half-used chunks does not take the room of the writes after it.
#[test]
fn a_small_edit_leaves_room_in_a_nearly_full_tier() {
    let mut rng = SeededRng::new(8);
    let backend = SimObject::new();
    let mode = ApplyMode::Steady;
    let open = |cap: u64| {
        let tier = LocalTier::open(backend.clone(), DATASET, cap, 4 << 20).unwrap();
        ObjectData::new(tier, DATASET, None, ChunkPolicy::DefaultFastCdc, 1 << 40)
    };
    let data = open(1 << 30);
    let id = InodeId::new(9).unwrap();
    data.create_empty(id, DomainId::from_bytes([0; 16]))
        .unwrap();
    write(&data, id, 0, &noise(&mut rng, 40 * MIB));
    data.sync_dirty().unwrap();
    for i in 0..40 {
        data.punch_hole(id, i * MIB, 320 * KIB, mode).unwrap();
    }
    data.sync_dirty().unwrap();
    let raw = data.take_manifest_updates().unwrap();
    let raw = raw.into_iter().filter_map(|(i, m)| Some((i, m?)));
    let before = data.tier().used_bytes().unwrap();
    drop(data);

    let data = open(before + 5 * MIB);
    data.load_manifests(raw.collect()).unwrap();
    write(&data, id, 100, b"x");
    data.sync_dirty().unwrap();
    let stored = data.tier().used_bytes().unwrap() - before;
    assert!(stored < 2 * MIB, "{stored}");
    write(&data, id, 50 * MIB, &noise(&mut rng, 2 * MIB));
    data.sync_dirty().unwrap();
}

/// Packs on a file system of their own with a fixed size.
#[derive(Debug, Clone)]
struct Disk {
    packs: SimObject,
    total: u64,
    others: u64,
    /// Of the packs seen so far, which never change.
    sizes: Arc<Mutex<BTreeMap<u64, u64>>>,
}

impl Disk {
    /// With `room` left above the reserve.
    fn with_room(packs: SimObject, total: u64, room: u64) -> Self {
        let mut disk = Self {
            packs,
            total,
            others: 0,
            sizes: Arc::default(),
        };
        let host = disk.host_room().unwrap().unwrap();
        disk.others = host.avail_bytes - host.reserve_bytes() - room;
        disk
    }
}

impl PackBackend for Disk {
    fn list_packs(&self) -> Result<Vec<u64>> {
        self.packs.list_packs()
    }

    fn write_pack(&self, pack_id: u64, bytes: &[u8]) -> Result<()> {
        if bytes.len() as u64 > self.host_room()?.unwrap().avail_bytes {
            return Err(Error::new(ErrorKind::NoSpace, "disk full"));
        }
        self.packs.write_pack(pack_id, bytes)
    }

    fn read_pack(&self, pack_id: u64) -> Result<Vec<u8>> {
        self.packs.read_pack(pack_id)
    }

    fn read_pack_range(&self, pack_id: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.packs.read_pack_range(pack_id, offset, len)
    }

    fn remove_pack(&self, pack_id: u64) -> Result<()> {
        self.packs.remove_pack(pack_id)
    }

    fn sync_pack(&self, pack_id: u64) -> Result<()> {
        self.packs.sync_pack(pack_id)
    }

    fn sync_dir(&self) -> Result<()> {
        self.packs.sync_dir()
    }

    fn host_room(&self) -> Result<Option<HostRoom>> {
        let mut used = self.others;
        for id in self.packs.list_packs()? {
            let mut sizes = self.sizes.lock().unwrap();
            used += match sizes.entry(id) {
                Entry::Occupied(size) => *size.get(),
                Entry::Vacant(new) => *new.insert(self.packs.read_pack(id)?.len() as u64),
            };
        }
        Ok(Some(HostRoom {
            total_bytes: self.total,
            avail_bytes: self.total.saturating_sub(used),
            block_bytes: 4096,
            total_files: u64::MAX,
            avail_files: u64::MAX,
            device: 7,
        }))
    }
}

/// Several files give up chunks in one checkpoint. What waits in the open pack counts, so together
/// they leave the reserve of the disk alone.
#[test]
fn many_files_share_the_room_of_a_nearly_full_disk() {
    let mut rng = SeededRng::new(9);
    let packs = SimObject::new();
    let open = |backend| {
        let tier = LocalTier::open(backend, DATASET, 1 << 40, 16 << 20).unwrap();
        ObjectData::new(tier, DATASET, None, ChunkPolicy::DefaultFastCdc, 1 << 40)
    };
    let ids: Vec<_> = (9..49).map(|i| InodeId::new(i).unwrap()).collect();
    let data = open(Disk::with_room(packs.clone(), 1 << 40, 0));
    for id in &ids {
        data.create_empty(*id, DomainId::from_bytes([0; 16]))
            .unwrap();
        data.write_at(*id, 0, &noise(&mut rng, MIB), ApplyMode::Steady)
            .unwrap();
    }
    data.sync_dirty().unwrap();
    for id in &ids {
        data.punch_hole(*id, 0, 320 * KIB, ApplyMode::Steady)
            .unwrap();
    }
    data.sync_dirty().unwrap();
    let raw = data.take_manifest_updates().unwrap();
    let raw = raw.into_iter().filter_map(|(i, m)| Some((i, m?)));

    let disk = Disk::with_room(packs, 96 * MIB, 8 * MIB);
    let data = open(disk.clone());
    data.load_manifests(raw.collect()).unwrap();
    for id in &ids {
        data.write_at(*id, 900_000, b"x", ApplyMode::Steady)
            .unwrap();
    }
    data.sync_dirty().unwrap();
    let host = disk.host_room().unwrap().unwrap();
    assert!(host.avail_bytes >= host.reserve_bytes(), "{host:?}");
}

/// Sixty files whose chunks are used to two thirds on a disk with `room` above its reserve, and one small
/// write to each. `then` gets the open dataset, a file for its own use and the disk.
fn with_optional_work(
    room: u64,
    options: VfsOptions,
    then: impl FnOnce(&Vfs<MemEngine, SimDir, ObjectData<Disk>>, InodeId, &Disk),
) {
    let mut rng = SeededRng::new(12);
    let s = ObjStack::new(1 << 40, ChunkPolicy::DefaultFastCdc);
    let open = |disk: &Disk, options: VfsOptions| {
        let tier = LocalTier::open(disk.clone(), DATASET, 1 << 40, 4 << 20).unwrap();
        let policy = ChunkPolicy::DefaultFastCdc;
        let data = Arc::new(ObjectData::new(tier, DATASET, None, policy, 1 << 40));
        let (engine, dir) = (Arc::clone(&s.engine), s.dir.clone());
        Vfs::open(engine, dir, data, DATASET, dyn_clock(&s.clock), options).unwrap()
    };
    let packs = SimObject::new();
    let v = open(
        &Disk::with_room(packs.clone(), 1 << 40, 1 << 30),
        manual_options(),
    );
    let files: Vec<_> = (0..60)
        .map(|i| {
            let name = format!("f{i}");
            let f = v.create(&root(), ROOT, name.as_bytes(), 0o600).unwrap().ino;
            v.write(
                &root(),
                f,
                0,
                &noise(&mut rng, MIB),
                Durability::LocalDurable,
            )
            .unwrap();
            f
        })
        .collect();
    let other = v.create(&root(), ROOT, b"other", 0o600).unwrap().ino;
    v.checkpoint().unwrap();
    for f in &files {
        v.punch_hole(&root(), *f, 0, 320 * KIB).unwrap();
    }
    v.checkpoint().unwrap();
    drop(v);

    let disk = Disk::with_room(packs, 256 * MIB, room);
    let v = open(&disk, options.clone());
    for f in &files {
        v.write(&root(), *f, 900_000, b"x", Durability::LocalDurable)
            .unwrap();
    }
    then(&v, other, &disk);
    assert!(v.failures().is_empty(), "{:?}", v.failures());
    drop(v);
    let v = open(&disk, options);
    for f in &files {
        assert_eq!(v.read(&root(), *f, 900_000, 1).unwrap(), b"x");
    }
}

/// A checkpoint runs while acknowledged writes wait to be applied. What it stores beyond the new bytes
/// does not take their room.
#[test]
fn a_checkpoint_leaves_the_room_of_waiting_writes() {
    let options = VfsOptions {
        // The small writes are applied, and a checkpoint follows before anything else is.
        batch_records: 60,
        checkpoint_bytes: 1,
        ..manual_options()
    };
    with_optional_work(70 * MIB, options, |v, f, disk| {
        // Equal chunks would be stored once.
        let bytes = |i: u64| noise(&mut SeededRng::new(1000 + i), MIB);
        let mut written = 0;
        loop {
            if written == 24 {
                v.apply_pending().unwrap();
            }
            match v.write(
                &root(),
                f,
                written * MIB,
                &bytes(written),
                Durability::LocalDurable,
            ) {
                Ok(_) => written += 1,
                Err(e) => {
                    assert_eq!(e.kind(), ErrorKind::NoSpace);
                    break;
                }
            }
        }
        assert!(written > 28, "{written}");
        let host = disk.host_room().unwrap().unwrap();
        assert!(host.avail_bytes >= host.reserve_bytes(), "{host:?}");
        for i in 0..written {
            assert!(v.read(&root(), f, i * MIB, 1 << 20).unwrap() == bytes(i));
        }
    });
}

/// What the options keep free for others is not used for what can wait.
#[test]
fn a_checkpoint_leaves_what_is_kept_for_others() {
    let kept = 45 * MIB;
    let options = VfsOptions {
        min_free_bytes: kept,
        ..manual_options()
    };
    with_optional_work(50 * MIB, options, |v, _, disk| {
        v.checkpoint().unwrap();
        let host = disk.host_room().unwrap().unwrap();
        assert!(host.avail_bytes >= kept + host.reserve_bytes(), "{host:?}");
    });
}

/// Nor is the room of a copy of a pack that is being written.
#[test]
fn a_checkpoint_leaves_the_room_of_a_copy() {
    with_optional_work(50 * MIB, manual_options(), |v, _, disk| {
        let copy = v.hold_space(40 * MIB).unwrap();
        v.checkpoint().unwrap();
        let host = disk.host_room().unwrap().unwrap();
        assert!(host.avail_bytes >= 40 * MIB + host.reserve_bytes());
        drop(copy);
    });
    // Without either there is room for some of it.
    with_optional_work(50 * MIB, manual_options(), |v, _, disk| {
        let before = disk.host_room().unwrap().unwrap().avail_bytes;
        v.checkpoint().unwrap();
        let after = disk.host_room().unwrap().unwrap().avail_bytes;
        assert!(before - after > 5 * MIB, "{before} {after}");
    });
}

/// A small write counts for many times what it takes, until a checkpoint stored it. After that it must
/// not count any more: the disk would seem to fill, and a write would store everything while all others
/// wait, again and again.
#[test]
fn writes_that_are_stored_take_no_room_from_later_ones() {
    let s = ObjStack::new(1 << 40, ChunkPolicy::DefaultFastCdc);
    let disk = Disk::with_room(SimObject::new(), 1 << 30, 200 * MIB);
    let tier = LocalTier::open(disk.clone(), DATASET, 1 << 40, 4 << 20).unwrap();
    let data = ObjectData::new(tier, DATASET, None, ChunkPolicy::DefaultFastCdc, 1 << 40);
    let v = Vfs::open(
        Arc::clone(&s.engine),
        s.dir.clone(),
        Arc::new(data),
        DATASET,
        dyn_clock(&s.clock),
        manual_options(),
    )
    .unwrap();
    let f = v.create(&root(), ROOT, b"f", 0o600).unwrap().ino;
    let mut rng = SeededRng::new(5);
    let mut counted = 0;
    for round in 0..150 {
        for _ in 0..100 {
            let before = v.inner.checkpoints.load(Ordering::SeqCst);
            let (at, block) = (below(&mut rng, 64), noise(&mut rng, 4 * KIB));
            v.write(&root(), f, at * 4 * KIB, &block, Durability::Volatile)
                .unwrap();
            let after = v.inner.checkpoints.load(Ordering::SeqCst);
            assert_eq!(before, after, "round {round}: a write made a checkpoint");
            counted += v.inner.data.edit_cost(4 * KIB);
        }
        v.checkpoint().unwrap();
    }
    let host = disk.host_room().unwrap().unwrap();
    let left = host.avail_bytes - host.reserve_bytes();
    println!("{counted} bytes counted once, {left} of {} left", 200 * MIB);
    v.close().unwrap();
}

/// A dataset of one file of 64 MiB on a disk of 192 MiB, whose metadata can be set back to an earlier
/// state while the packs stay.
struct Crowded {
    s: ObjStack,
    disk: Disk,
    crypto: Option<Arc<DatasetCrypto>>,
    f: InodeId,
    want: Vec<u8>,
}

impl Crowded {
    fn new(room: u64, encrypted: bool) -> Self {
        let packs = SimObject::new();
        let mut c = Self {
            s: ObjStack::new(1 << 40, ChunkPolicy::DefaultFastCdc),
            disk: Disk::with_room(packs.clone(), 1 << 40, 1 << 30),
            crypto: encrypted.then(|| make_crypto(17)),
            f: ROOT,
            want: noise(&mut SeededRng::new(17), 64 * MIB),
        };
        let v = c.open(&c.s.engine).unwrap();
        c.f = v.create(&root(), ROOT, b"f", 0o600).unwrap().ino;
        for (i, part) in c.want.chunks(MIB as usize).enumerate() {
            v.write(&root(), c.f, i as u64 * MIB, part, Durability::LocalDurable)
                .unwrap();
        }
        v.checkpoint().unwrap();
        drop(v);
        c.disk = Disk::with_room(packs, 192 * MIB, room * MIB);
        c
    }

    fn open(&self, engine: &Arc<MemEngine>) -> Result<Vfs<MemEngine, SimDir, ObjectData<Disk>>> {
        let tier = LocalTier::open(self.disk.clone(), DATASET, 1 << 40, 4 << 20)?;
        let policy = ChunkPolicy::DefaultFastCdc;
        let data = ObjectData::new(tier, DATASET, self.crypto.clone(), policy, 1 << 40);
        let options = VfsOptions {
            // The journal of a checkpoint that is undone must still be there.
            retain_journal_until_drained: true,
            batch_records: 1 << 20,
            batch_bytes: u64::MAX,
            crypto: self.crypto.clone(),
            ..manual_options()
        };
        let (engine, dir) = (Arc::clone(engine), self.s.dir.clone());
        let clock = dyn_clock(&self.s.clock);
        Vfs::open(engine, dir, Arc::new(data), DATASET, clock, options)
    }

    /// Two writes for each half megabyte: most of its first half, and the block after that. Returns
    /// whether both were taken without a checkpoint in between.
    fn write(&mut self, v: &Vfs<MemEngine, SimDir, ObjectData<Disk>>, i: u64, small: bool) -> bool {
        let (off, len) = if small {
            (252 * KIB, 4 * KIB)
        } else {
            (4 * KIB, 248 * KIB)
        };
        let off = off + i * MIB / 2;
        let bytes = noise(&mut SeededRng::new(off), len);
        let before = v.inner.checkpoints.load(Ordering::SeqCst);
        let done = v.write(&root(), self.f, off, &bytes, Durability::LocalDurable);
        if done.is_ok() {
            self.want[off as usize..][..bytes.len()].copy_from_slice(&bytes);
        }
        done.is_ok() && before == v.inner.checkpoints.load(Ordering::SeqCst)
    }
}

/// As much is acknowledged as fits without a checkpoint. The checkpoint of the first part stops after its
/// packs were written, and what waits beside it changes how the next open plans the same edits. There
/// is room for that.
#[test]
fn a_checkpoint_cut_short_does_not_keep_the_dataset_closed() {
    for (room, waiting, encrypted) in [
        (43, false, false),
        (43, true, false),
        (60, true, false),
        (43, true, true),
        (60, false, true),
    ] {
        let ctx = format!("room {room}, waiting {waiting}, encrypted {encrypted}");
        let fits = {
            let mut c = Crowded::new(room, encrypted);
            let v = c.open(&c.s.engine).unwrap();
            let mut fits = 0;
            while fits < 128 && c.write(&v, fits, false) && (!waiting || c.write(&v, fits, true)) {
                fits += 1;
            }
            fits
        };
        assert!(fits > 20, "{ctx}: {fits}");

        let mut c = Crowded::new(room, encrypted);
        let v = c.open(&c.s.engine).unwrap();
        for i in 0..fits {
            assert!(c.write(&v, i, false), "{ctx}");
        }
        v.make_durable().unwrap();
        // The packs of the checkpoint stay, its metadata does not.
        let second = Arc::new(c.s.engine.crash(&mut SeededRng::new(0)).unwrap());
        let third = Arc::new(c.s.engine.crash(&mut SeededRng::new(0)).unwrap());
        {
            let mut st = v.inner.lock_applier().unwrap();
            applier::step(&v.inner, &mut st, true).unwrap();
            for i in 0..fits * u64::from(waiting) {
                assert!(c.write(&v, i, true), "{ctx}");
            }
            apply::checkpoint(&v.inner, &mut st).unwrap();
        }
        drop(v);
        let v = c
            .open(&second)
            .unwrap_or_else(|e| panic!("{ctx}, {fits}: {e}"));
        drop(v);
        if encrypted {
            // Nothing is found again, so a second time in a row needs the room once more.
            continue;
        }
        let v = c
            .open(&third)
            .unwrap_or_else(|e| panic!("{ctx}, again: {e}"));
        for (i, part) in c.want.chunks(MIB as usize).enumerate() {
            let got = v.read(&root(), c.f, i as u64 * MIB, 1 << 20).unwrap();
            assert!(got == part, "{ctx} {i}");
        }
    }
}

/// Random overwrites, with much of them waiting at each checkpoint, fill a disk of `disk` MiB or a tier of
/// `tier` MiB with chunks that are used in part, until writes are refused. Collections make room again,
/// however little is dead in each pack.
fn overwrite_until_refused(disk: u64, tier: u64, live: u64, snapshot: bool) {
    let ctx = format!("disk {disk}, tier {tier}, live {live}, snapshot {snapshot}");
    let s = ObjStack::new(1 << 40, ChunkPolicy::DefaultFastCdc);
    // Less the reserve, and a bit for others.
    let host = Disk::with_room(SimObject::new(), disk * MIB, disk / 16 * 15 * MIB - MIB);
    let tier = LocalTier::open(host, DATASET, tier * MIB, 16 << 20).unwrap();
    let data = ObjectData::new(tier, DATASET, None, ChunkPolicy::DefaultFastCdc, 1 << 40);
    let v = Vfs::open(
        Arc::clone(&s.engine),
        s.dir.clone(),
        Arc::new(data),
        DATASET,
        dyn_clock(&s.clock),
        manual_options(),
    )
    .unwrap();
    let gc = GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    };
    let mut rng = SeededRng::new(16);
    let size = live * MIB;
    let f = v.create(&root(), ROOT, b"f", 0o600).unwrap().ino;
    let mut want = noise(&mut rng, size);
    for (i, part) in want.chunks(MIB as usize).enumerate() {
        v.write(&root(), f, i as u64 * MIB, part, Durability::LocalDurable)
            .unwrap();
    }
    v.checkpoint().unwrap();
    let mut overwrite = |want: &mut Vec<u8>, range: u64| {
        let off = below(&mut rng, range / 4096) * 4096;
        let bytes = noise(&mut rng, 4096);
        match v.write(&root(), f, off, &bytes, Durability::LocalDurable) {
            Ok(_) => {
                want[off as usize..][..4096].copy_from_slice(&bytes);
                true
            }
            Err(e) => {
                assert_eq!(e.kind(), ErrorKind::NoSpace, "{ctx}: {e}");
                false
            }
        }
    };
    let snapshot = snapshot.then(|| {
        // It keeps chunks that the file uses in part.
        for _ in 0..64 {
            assert!(overwrite(&mut want, 8 * MIB));
        }
        v.create_snapshot("s").unwrap().snapshot_id
    });
    let mut refused = 0;
    for _ in 0..4 {
        for _ in 0..4096 {
            refused += u32::from(!overwrite(&mut want, size));
        }
        v.checkpoint().unwrap();
    }
    assert!(refused > 0, "{ctx}");
    for i in 0..4 {
        v.run_gc(&gc).unwrap();
        assert!(overwrite(&mut want, size), "{ctx}: {i}, after {refused}");
    }
    assert!(v.failures().is_empty());
    for (i, part) in want.chunks(MIB as usize).enumerate() {
        let got = v.read(&root(), f, i as u64 * MIB, 1 << 20).unwrap();
        assert!(got == part, "{ctx}: {i}");
    }
    if let Some(id) = snapshot {
        let report = v.verify_snapshot(id, true).unwrap();
        assert!(report.is_clean(), "{ctx}: {report:?}");
    }
}

#[test]
fn collections_free_what_overwrites_left_on_a_disk() {
    overwrite_until_refused(128, 1 << 20, 87, false);
}

#[test]
fn collections_free_what_overwrites_left_in_a_tier() {
    overwrite_until_refused(1 << 20, 64, 30, false);
    overwrite_until_refused(1 << 20, 128, 84, false);
}

/// Two files share their chunks, and one of them changes. The other keeps all of them, so there is nothing
/// to gain by writing anew what the first still uses.
#[test]
fn collections_do_not_fill_a_store_with_copies_of_shared_chunks() {
    const ROUNDS: u32 = 24;
    const WRITES: u32 = 512;
    let s = ObjStack::new(128 * MIB, ChunkPolicy::DefaultFastCdc);
    let (v, data) = s.open_with(manual_options()).unwrap();
    let gc = GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    };
    let mut rng = SeededRng::new(18);
    let bytes = noise(&mut rng, 70 * MIB);
    let files = [b"f", b"g"].map(|name| {
        let f = v.create(&root(), ROOT, name, 0o600).unwrap().ino;
        for (i, part) in bytes.chunks(MIB as usize).enumerate() {
            v.write(&root(), f, i as u64 * MIB, part, Durability::LocalDurable)
                .unwrap();
        }
        v.checkpoint().unwrap();
        f
    });
    let used = || data.tier().used_bytes().unwrap();
    assert!(used() < 75 * MIB, "{}", used());
    let mut accepted = 0;
    for _ in 0..ROUNDS {
        for _ in 0..WRITES {
            let off = below(&mut rng, 70 * MIB / 4096) * 4096;
            let bytes = noise(&mut rng, 4096);
            let done = v.write(&root(), files[0], off, &bytes, Durability::LocalDurable);
            accepted += u32::from(done.is_ok());
        }
        v.checkpoint().unwrap();
        let before = used();
        v.run_gc(&gc).unwrap();
        assert!(used() <= before, "{} {before}", used());
    }
    println!("{accepted} accepted, {} used", used());
    assert!(
        (500..ROUNDS * WRITES - 100).contains(&accepted),
        "{accepted}"
    );
    for (i, part) in bytes.chunks(MIB as usize).enumerate() {
        let got = v.read(&root(), files[1], i as u64 * MIB, 1 << 20).unwrap();
        assert!(got == part, "{i}");
    }
}

#[test]
fn collections_free_what_overwrites_left_beside_a_snapshot() {
    overwrite_until_refused(1 << 20, 128, 72, true);
}

/// Punches are never refused, and each can cut a write that was admitted as one piece. On a nearly
/// full disk they are carved before they add up.
#[test]
fn punches_into_new_bytes_do_not_fill_the_disk() {
    let s = ObjStack::new(1 << 40, ChunkPolicy::DefaultFastCdc);
    let disk = Disk::with_room(SimObject::new(), 64 * MIB, 13 * MIB);
    let open = || {
        let tier = LocalTier::open(disk.clone(), DATASET, 1 << 40, 4 << 20).unwrap();
        let policy = ChunkPolicy::DefaultFastCdc;
        let data = Arc::new(ObjectData::new(tier, DATASET, None, policy, 1 << 40));
        let (engine, dir) = (Arc::clone(&s.engine), s.dir.clone());
        let clock = dyn_clock(&s.clock);
        Vfs::open(engine, dir, data, DATASET, clock, manual_options()).unwrap()
    };
    let v = open();
    let f = v.create(&root(), ROOT, b"f", 0o600).unwrap().ino;
    let mut want = noise(&mut SeededRng::new(10), 2 * MIB);
    v.write(&root(), f, 0, &want, Durability::LocalDurable)
        .unwrap();
    for i in 0..40_000 {
        v.punch_hole(&root(), f, i * 50, 1).unwrap();
        want[i as usize * 50] = 0;
    }
    v.checkpoint().unwrap();
    drop(v);
    let got = open().read(&root(), f, 0, 2 << 20).unwrap();
    assert!(got == want);
}

/// A tier above its limit takes no writes, but bytes can be removed, also from a file whose list of
/// chunks is long enough to be counted.
#[test]
fn bytes_can_be_removed_from_a_large_file_in_an_overfull_tier() {
    let mut rng = SeededRng::new(11);
    let s = ObjStack::new(1 << 30, ChunkPolicy::DefaultFastCdc);
    let v = s.open_with_data(None, u64::MAX).unwrap().0;
    let f = v.create(&root(), ROOT, b"f", 0o600).unwrap().ino;
    for i in 0..70 {
        let bytes = noise(&mut rng, MIB);
        v.write(&root(), f, i * MIB, &bytes, Durability::LocalDurable)
            .unwrap();
    }
    v.checkpoint().unwrap();
    drop(v);
    let options = manual_options();
    let v = s.open_with_options(64 << 20, options).unwrap();
    let refused = v.write(&root(), f, 0, b"x", Durability::LocalDurable);
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::NoSpace);
    v.punch_hole(&root(), f, 4 * MIB, 16 * MIB).unwrap();
    let set = SetAttr {
        size: Some(60 * MIB),
        ..SetAttr::default()
    };
    v.setattr(&root(), f, set).unwrap();
    v.checkpoint().unwrap();
    assert!(v.failures().is_empty());
}

/// Zeros, not old bytes, where a file shrank and grew again within one checkpoint; a hole punched
/// over staged bytes; a write on top of the hole.
#[test]
fn edits_of_one_pass_apply_in_order() {
    let (_backend, data, id) = store(false);
    let mode = ApplyMode::Steady;
    write(&data, id, 0, &vec![1; 300_000]);
    data.sync_dirty().unwrap();
    let mut want = vec![1u8; 300_000];

    data.truncate(id, 100_000, mode).unwrap();
    data.truncate(id, 280_000, mode).unwrap();
    write(&data, id, 90_000, &[2; 20_000]);
    data.punch_hole(id, 95_000, 1_000, mode).unwrap();
    write(&data, id, 95_500, &[3; 10]);
    data.punch_hole(id, 279_000, 9_000, mode).unwrap();
    write(&data, id, 290_000, &[4; 5]);
    want.truncate(100_000);
    want.resize(280_000, 0);
    want[90_000..110_000].fill(2);
    want[95_000..96_000].fill(0);
    want[95_500..95_510].fill(3);
    want[279_000..].fill(0);
    want.resize(290_000, 0);
    want.extend([4; 5]);
    assert!(read_file(&data, id) == want, "staged");
    data.sync_dirty().unwrap();
    assert!(read_file(&data, id) == want, "carved");
    // The holes are still holes.
    let m = data.committed_manifest(id).unwrap().unwrap();
    let holes: Vec<_> = m
        .extents
        .iter()
        .filter(|e| e.chunk_ref().is_none())
        .map(|e| (e.file_offset, e.end().unwrap()))
        .collect();
    assert_eq!(
        holes,
        [(95_000, 95_500), (95_510, 96_000), (110_000, 290_000)]
    );
}

/// What a random edit does to the file, the expected bytes and nothing else.
fn random_edit(v: &ObjVfs, f: InodeId, want: &mut Vec<u8>, rng: &mut SeededRng, max: u64) {
    let len = match below(rng, 8) {
        0 => below(rng, 300_000) + 1,
        1 => 64 * KIB,
        _ => below(rng, 9_000) + 1,
    };
    let off = match below(rng, 5) {
        0 => want.len() as u64,
        1 => below(rng, max / (64 * KIB)) * 64 * KIB,
        _ => below(rng, max),
    }
    .min(max - len);
    match below(rng, 12) {
        0 => {
            let size = below(rng, max);
            let attr = SetAttr {
                size: Some(size),
                ..Default::default()
            };
            v.setattr(&root(), f, attr).unwrap();
            want.resize(size as usize, 0);
        }
        1 | 2 => {
            v.punch_hole(&root(), f, off, len).unwrap();
            let end = want.len().min((off + len) as usize);
            if let Some(hole) = want.get_mut(off as usize..end) {
                hole.fill(0);
            }
        }
        _ => {
            let bytes = noise(rng, len);
            v.write(&root(), f, off, &bytes, Durability::LocalDurable)
                .unwrap();
            let end = (off + len) as usize;
            if want.len() < end {
                want.resize(end, 0);
            }
            want[off as usize..end].copy_from_slice(&bytes);
        }
    }
}

fn check(v: &ObjVfs, f: InodeId, want: &[u8], ctx: &str) {
    let mut got = Vec::new();
    while got.len() < want.len() {
        let part = v
            .read(&root(), f, got.len() as u64, 1 << 20)
            .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        assert!(!part.is_empty(), "{ctx}: short file");
        got.extend(part);
    }
    if let Some(i) = (0..want.len()).find(|&i| got[i] != want[i]) {
        panic!("{ctx}: byte {i} of {} differs", want.len());
    }
    assert_eq!(got.len(), want.len(), "{ctx}");
}

/// Random edits against a byte array, with checkpoints, collections, crashes, and a backend that
/// fails in the middle of a checkpoint. Everything acknowledged survives.
#[test]
fn random_edits_survive_collections_faults_and_crashes() {
    let rounds = super::env_count("NEROFS_SMALL_WRITE_ROUNDS", 6);
    let max = 3 * MIB;
    let gc = GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    };
    for encrypted in [false, true] {
        for seed in 0..rounds {
            let crypto = encrypted.then(|| make_crypto(seed));
            let mut rng = SeededRng::new(seed + 0x5A11);
            let mut s = ObjStack::new(256 << 20, ChunkPolicy::DefaultFastCdc);
            let open = |s: &ObjStack| s.open_with_data(crypto.clone(), u64::MAX).unwrap().0;
            let mut v = open(&s);
            let f = v.create(&root(), ROOT, b"f", 0o600).unwrap().ino;
            let mut want = noise(&mut rng, 2 * MIB);
            for (i, part) in want.chunks(MIB as usize).enumerate() {
                v.write(&root(), f, i as u64 * MIB, part, Durability::LocalDurable)
                    .unwrap();
            }
            for step in 0..60 {
                let ctx = format!("enc={encrypted} seed={seed} step={step}");
                random_edit(&v, f, &mut want, &mut rng, max);
                match below(&mut rng, 10) {
                    0..=2 => v.checkpoint().unwrap(),
                    3 => {
                        v.checkpoint().unwrap();
                        v.run_gc(&gc).unwrap();
                        v.run_gc(&gc).unwrap();
                    }
                    4 => {
                        // The backend may fail at any point of the checkpoint; then the power goes.
                        v.apply_pending().unwrap();
                        let n = below(&mut rng, 3);
                        if below(&mut rng, 2) == 0 {
                            s.pack_backend.fail_write_in(n).unwrap();
                        } else {
                            s.pack_backend.fail_sync_in(n).unwrap();
                        }
                        let _ = v.checkpoint();
                        drop(v);
                        s.crash(true, &mut rng);
                        v = open(&s);
                    }
                    5 => {
                        drop(v);
                        let power = below(&mut rng, 2) == 0;
                        s.crash(power, &mut rng);
                        v = open(&s);
                    }
                    _ => {}
                }
                if step % 5 == 0 {
                    check(&v, f, &want, &ctx);
                }
            }
            v.checkpoint().unwrap();
            v.close().unwrap();
            check(&open(&s), f, &want, "reopened");
        }
    }
}

/// A chunk that cannot be read costs its own bytes only, and neither the edits beside it nor the
/// rest of the file.
#[test]
fn edits_around_an_unreadable_chunk_are_kept() {
    let mut rng = SeededRng::new(4);
    let (backend, data, id) = store(true);
    let mut want = noise(&mut rng, 3 * MIB);
    for (i, part) in want.chunks(MIB as usize).enumerate() {
        write(&data, id, i as u64 * MIB, part);
        // One pack for each chunk.
        data.sync_dirty().unwrap();
    }
    let packs = backend.list_packs().unwrap();
    assert_eq!(packs.len(), 3);
    let m = data.committed_manifest(id).unwrap().unwrap();
    let damaged = m.extents[1].chunk_ref().unwrap().address;
    backend.corrupt_pack_byte(packs[1], 5_000, 0xFF).unwrap();

    // Most of the damaged chunk is replaced, and a write crosses into it from the chunk before.
    let edits = [(MIB - 5_000, 10_000), (MIB + 200_000, 700_000)];
    for (off, len) in edits {
        let bytes = noise(&mut rng, len);
        write(&data, id, off, &bytes);
        want[off as usize..][..len as usize].copy_from_slice(&bytes);
    }
    data.sync_dirty().unwrap();
    // Not tried again at each checkpoint.
    assert!(data.usable_len(damaged).is_none());
    let lost = [(MIB + 5_000, MIB + 200_000), (MIB + 900_000, 2 * MIB)];
    let mut from = 0;
    for (start, end) in lost.into_iter().chain([(3 * MIB, 3 * MIB)]) {
        while from < start {
            let len = (start - from).min(MIB) as usize;
            let got = data.read_at(id, from, len).unwrap();
            assert!(got == want[from as usize..][..len], "{from}");
            from += len as u64;
        }
        if start < end {
            assert!(data.read_at(id, start, 1).is_err());
            assert!(data.read_at(id, end - 1, 1).is_err());
        }
        from = end;
    }
}

/// Bytes that edits cover do not need the old chunk, so its damage does not matter for them.
#[test]
fn new_bytes_over_a_damaged_chunk_can_be_read_before_the_checkpoint() {
    let (packs, data, id) = store(true);
    write(&data, id, 0, &[1; 8192]);
    data.sync_dirty().unwrap();
    let pack = packs.list_packs().unwrap()[0];
    let middle = packs.read_pack(pack).unwrap().len() / 2;
    packs.corrupt_pack_byte(pack, middle, 0xff).unwrap();
    write(&data, id, 1000, &[2; 100]);
    data.punch_hole(id, 1100, 100, ApplyMode::Steady).unwrap();
    let read = |off, len| data.read_at(id, off, len);
    assert_eq!(read(1000, 200).unwrap(), [[2; 100], [0; 100]].concat());
    assert_eq!(read(999, 2).unwrap_err().kind(), ErrorKind::Corrupt);
    assert_eq!(read(1199, 2).unwrap_err().kind(), ErrorKind::Corrupt);
}
