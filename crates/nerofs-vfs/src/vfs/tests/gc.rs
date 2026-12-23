// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.2b tests: mark-and-sweep GC, grace period (`T-O6`) under `ManualClock`, holds
//! (`open-unlinked`, `snapshot`, in-flight carve/drain), copy-before-delete compaction, remote
//! reconciliation and orphan reclaim, per-remote serialization, dataset purge with sibling
//! isolation (`TM-XT-02`), `T-P5` (`gc_never_deletes_referenced`, 10,000 sequences in release),
//! and `T-C1` (10,000 crash points with `>= 1,000` `Record::RemoteGc` in flight in release).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use nerofs_core::ErrorKind;
use nerofs_core::crypto::{DatasetKey, DomainKey};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_core::time::ManualClock;
use nerofs_journal::JournalOptions;
use nerofs_journal::dir::JournalDir;
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::schema::manifest_key;
use nerofs_metadata::snapshot::{decode_preserved, encode_preserved, preserved_key};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::gc::{DEFAULT_GC_GRACE, GcPolicy};
use nerofs_storage::object::manifest::ExtentKind;
use nerofs_storage::object::remote::{PutOpts, RemoteFault, RemoteStore, SimRemote};
use nerofs_storage::object::remote_object::{remote_dataset_prefix, remote_object_key};
use nerofs_storage::object::remote_tier::{RemoteBridge, RemoteTierConfig};
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject, SimObjectCrashMode};

use super::{DATASET, dyn_clock, kind, manual_options};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::data_object::ObjectData;
use crate::record::{self, Record};
use crate::vfs::{Vfs, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;
type GcVfs = Vfs<MemEngine, SimDir, ObjectData<SimObject>>;
type OpenedGc = (GcVfs, Arc<RemoteBridge>, Arc<ObjectData<SimObject>>);

fn root() -> Principal {
    Principal::root()
}

fn make_crypto(ds: DatasetId, seed: u64) -> Arc<DatasetCrypto> {
    let mut rng = SeededRng::new(seed);
    let dk = DatasetKey::random(&mut rng).unwrap();
    let domk = DomainKey::random(&mut rng).unwrap();
    Arc::new(
        DatasetCrypto::new_single_domain(
            ds,
            DomainId::from_bytes([0x33; 16]),
            &dk,
            &domk,
            Box::new(SeededRng::new(seed.wrapping_add(1))),
        )
        .unwrap(),
    )
}

/// Preserves the stored manifest of `ino` for snapshot `sid`, as the copy-before-write rule does.
fn preserve_manifest(engine: &MemEngine, sid: u64, ino: InodeId) {
    let key = manifest_key(ino, 0);
    let mut w = engine.write().unwrap();
    let raw = w.get(&key).unwrap().expect("committed manifest");
    w.put(&preserved_key(sid, &key), &encode_preserved(Some(&raw)))
        .unwrap();
    w.commit(Commit::Checkpoint).unwrap();
}

fn preserved_manifest(engine: &MemEngine, sid: u64, ino: InodeId) -> Vec<u8> {
    let raw = engine
        .read()
        .unwrap()
        .get(&preserved_key(sid, &manifest_key(ino, 0)))
        .unwrap()
        .unwrap();
    decode_preserved(&raw).unwrap().unwrap().to_vec()
}

fn drop_preserved(engine: &MemEngine, sid: u64, ino: InodeId) {
    let mut w = engine.write().unwrap();
    w.delete(&preserved_key(sid, &manifest_key(ino, 0)))
        .unwrap();
    w.commit(Commit::Checkpoint).unwrap();
}

struct GcStack {
    ds: DatasetId,
    engine: Arc<MemEngine>,
    dir: SimDir,
    pack_backend: SimObject,
    remote: SimRemote,
    clock: Arc<ManualClock>,
    cap_bytes: u64,
    target_pack_bytes: usize,
    policy: ChunkPolicy,
    cfg: RemoteTierConfig,
    remote_lock: Arc<Mutex<()>>,
}

impl GcStack {
    fn new(ds: DatasetId) -> Self {
        Self {
            ds,
            engine: Arc::new(MemEngine::new()),
            dir: SimDir::new(),
            pack_backend: SimObject::new(),
            remote: SimRemote::new(),
            clock: Arc::new(ManualClock::new(1_700_000_000_000_000_000)),
            cap_bytes: 64 << 20,
            target_pack_bytes: 64 << 10,
            policy: ChunkPolicy::TestSmallFastCdc,
            cfg: RemoteTierConfig::default(),
            remote_lock: Arc::new(Mutex::new(())),
        }
    }

    fn open(&self, crypto: Option<Arc<DatasetCrypto>>) -> Result<OpenedGc, nerofs_core::Error> {
        let tier = LocalTier::open(
            self.pack_backend.clone(),
            self.ds,
            self.cap_bytes,
            self.target_pack_bytes,
        )?;
        let bridge = Arc::new(
            RemoteBridge::new(
                Arc::new(self.remote.clone()),
                dyn_clock(&self.clock),
                self.cfg,
            )
            .with_remote_lock(Arc::clone(&self.remote_lock)),
        );
        let data = Arc::new(
            ObjectData::new(tier, self.ds, crypto.clone(), self.policy, 64 << 20)
                .with_remote(Arc::clone(&bridge)),
        );
        let opts = VfsOptions {
            journal: JournalOptions {
                segment_bytes: 16 << 10,
            },
            crypto,
            retain_journal_until_drained: true,
            checkpoint_bytes: u64::MAX,
            ..manual_options()
        };
        let vfs = Vfs::open(
            Arc::clone(&self.engine),
            self.dir.clone(),
            Arc::clone(&data),
            self.ds,
            dyn_clock(&self.clock),
            opts,
        )?;
        Ok((vfs, bridge, data))
    }

    fn crash_and_reopen(
        &mut self,
        seed: u64,
        crypto: Option<Arc<DatasetCrypto>>,
    ) -> Result<OpenedGc, nerofs_core::Error> {
        let mut rng = SeededRng::new(seed);
        self.engine = Arc::new(self.engine.crash(&mut rng)?);
        self.dir.crash(DirCrash::PowerLoss, &mut rng)?;
        self.pack_backend.crash(SimObjectCrashMode::PowerLoss)?;
        self.open(crypto)
    }
}

fn read_all(vfs: &GcVfs, ino: InodeId, total: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(total);
    let mut off = 0u64;
    while out.len() < total {
        let chunk = vfs.read(&root(), ino, off, 64 << 10).unwrap();
        if chunk.is_empty() {
            break;
        }
        off += chunk.len() as u64;
        out.extend_from_slice(&chunk);
    }
    out
}

#[test]
fn gc_grace_period_under_manual_clock() {
    assert_eq!(DEFAULT_GC_GRACE, Duration::from_secs(3600));
    let stack = GcStack::new(DATASET);
    let crypto = make_crypto(DATASET, 101);
    let (vfs, _bridge, _data) = stack.open(Some(Arc::clone(&crypto))).unwrap();

    let f = vfs.create(&root(), ROOT, b"ephemeral", 0o644).unwrap();
    vfs.write(
        &root(),
        f.ino,
        0,
        &vec![0xAB; 4096],
        Durability::RemoteDurable,
    )
    .unwrap();
    let packs_before = stack.pack_backend.list_packs().unwrap();
    assert_eq!(packs_before.len(), 1);
    let remote_before = stack
        .remote
        .list_objects(&remote_dataset_prefix(DATASET), None, 64)
        .unwrap();
    assert_eq!(remote_before.len(), 1);

    // Plant an orphan object under this dataset's prefix.
    let orphan_key = remote_object_key(DATASET, 999);
    stack
        .remote
        .put_object(&orphan_key, b"orphan-payload", PutOpts::default())
        .unwrap();

    // Unlink file so pack becomes unreferenced.
    vfs.unlink(&root(), ROOT, b"ephemeral").unwrap();
    let policy = GcPolicy::default();

    // First GC observes dead objects, retains all in grace (T-O6).
    let r1 = vfs.run_gc(&policy).unwrap();
    assert_eq!(r1.local_packs_swept, 0);
    assert_eq!(r1.remote_packs_swept, 0);
    assert_eq!(r1.remote_orphans_reclaimed, 0);
    assert!(r1.retained_in_grace >= 3);

    // Advance just short of 1 hour -> still retained!
    stack.clock.advance(Duration::from_secs(3599));
    let r2 = vfs.run_gc(&policy).unwrap();
    assert_eq!(r2.local_packs_swept, 0);
    assert_eq!(r2.remote_packs_swept, 0);
    assert_eq!(r2.remote_orphans_reclaimed, 0);

    // Reopen simulates restart: conservative grace reset!
    vfs.close().unwrap();
    let (vfs, _bridge, _data) = stack.open(Some(Arc::clone(&crypto))).unwrap();
    stack.clock.advance(Duration::from_secs(60));
    let r3 = vfs.run_gc(&policy).unwrap();
    assert_eq!(r3.local_packs_swept, 0);
    assert_eq!(r3.remote_packs_swept, 0);
    assert_eq!(r3.remote_orphans_reclaimed, 0);

    // Advance full grace period -> sweeps local pack, remote pack, and orphan.
    stack.clock.advance(DEFAULT_GC_GRACE);
    let r4 = vfs.run_gc(&policy).unwrap();
    assert_eq!(r4.local_packs_swept, 1);
    assert_eq!(r4.remote_packs_swept, 1);
    assert_eq!(r4.remote_orphans_reclaimed, 1);
    assert!(stack.pack_backend.list_packs().unwrap().is_empty());
    assert!(
        stack
            .remote
            .list_objects(&remote_dataset_prefix(DATASET), None, 64)
            .unwrap()
            .is_empty()
    );
    vfs.close().unwrap();
}

#[test]
fn gc_holds_protect_open_unlinked_snapshot_and_inflight() {
    let stack = GcStack::new(DATASET);
    let crypto = make_crypto(DATASET, 202);
    let (vfs, bridge, data) = stack.open(Some(Arc::clone(&crypto))).unwrap();
    let holds = vfs.gc_holds().expect("object plane exposes GcHolds");

    let f1 = vfs.create(&root(), ROOT, b"open-unlinked", 0o644).unwrap();
    vfs.write(
        &root(),
        f1.ino,
        0,
        &vec![0x11; 2048],
        Durability::RemoteDurable,
    )
    .unwrap();
    let m1 = data.committed_manifest(f1.ino).unwrap().unwrap();
    let c1: BTreeSet<_> = m1
        .extents
        .iter()
        .filter_map(|e| match e.kind {
            ExtentKind::Chunk { address, .. } => Some(address),
            ExtentKind::Hole | ExtentKind::Slice { .. } => None,
        })
        .collect();

    let f2 = vfs.create(&root(), ROOT, b"snap-file", 0o644).unwrap();
    vfs.write(
        &root(),
        f2.ino,
        0,
        &vec![0x22; 2048],
        Durability::RemoteDurable,
    )
    .unwrap();
    let m2 = data.committed_manifest(f2.ino).unwrap().unwrap();
    let c2: BTreeSet<_> = m2
        .extents
        .iter()
        .filter_map(|e| match e.kind {
            ExtentKind::Chunk { address, .. } => Some(address),
            ExtentKind::Hole | ExtentKind::Slice { .. } => None,
        })
        .collect();

    // Register holds before unlinking both files.
    holds.add_open_unlinked(f1.ino, c1.clone());
    preserve_manifest(&stack.engine, 1, f2.ino);
    vfs.unlink(&root(), ROOT, b"open-unlinked").unwrap();
    vfs.unlink(&root(), ROOT, b"snap-file").unwrap();

    // Pin an orphan pack id as if a drain is in flight.
    let orphan_key = remote_object_key(DATASET, 777);
    stack
        .remote
        .put_object(&orphan_key, b"in-flight-drain", PutOpts::default())
        .unwrap();
    let drain_guard = holds.pin_drain_packs(BTreeSet::from([777]));
    let carve_guard = holds.pin_carve_chunks(BTreeSet::new());

    let policy = GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    };
    let r1 = vfs.run_gc(&policy).unwrap();
    assert_eq!(r1.local_packs_swept, 0);
    assert_eq!(r1.remote_packs_swept, 0);
    assert_eq!(r1.remote_orphans_reclaimed, 0);
    // Held chunks remain readable directly from local/remote tier.
    for &addr in c1.iter().chain(c2.iter()) {
        assert!(data.tier().has_chunk(addr) || bridge.catalog().contains_chunk(addr).unwrap());
    }

    // Release open-unlinked hold only -> snapshot hold still keeps its chunks safe.
    holds.remove_open_unlinked(f1.ino);
    drop(drain_guard);
    drop(carve_guard);
    let r2 = vfs.run_gc(&policy).unwrap();
    assert_eq!(r2.remote_orphans_reclaimed, 1);
    for &addr in &c2 {
        assert!(data.tier().has_chunk(addr) || bridge.catalog().contains_chunk(addr).unwrap());
    }
    assert_eq!(kind(vfs.getattr(f2.ino)), ErrorKind::Stale);
    let old = preserved_manifest(&stack.engine, 1, f2.ino);
    assert_eq!(
        data.read_manifest(f2.ino, &old, 0, 4096).unwrap(),
        vec![0x22; 2048]
    );
    // The manifest of one inode is not accepted for another.
    assert_eq!(
        kind(data.read_manifest(f1.ino, &old, 0, 1)),
        ErrorKind::Corrupt
    );

    // Release snapshot hold -> everything sweeps cleanly.
    drop_preserved(&stack.engine, 1, f2.ino);
    let r3 = vfs.run_gc(&policy).unwrap();
    assert!(r3.local_packs_swept >= 1 || r3.remote_packs_swept >= 1);
    assert!(stack.pack_backend.list_packs().unwrap().is_empty());
    assert!(
        stack
            .remote
            .list_objects(&remote_dataset_prefix(DATASET), None, 64)
            .unwrap()
            .is_empty()
    );
    vfs.close().unwrap();
}

#[test]
fn gc_compaction_reclaims_fragmented_local_and_remote_packs() {
    let stack = GcStack::new(DATASET);
    let crypto = make_crypto(DATASET, 303);
    let (vfs, _bridge, data) = stack.open(Some(Arc::clone(&crypto))).unwrap();

    // Create one small live file + one large dead file inside the same pack so dead_ratio >= 50%.
    let keep = vfs.create(&root(), ROOT, b"keep", 0o644).unwrap();
    let keep_bytes = vec![0x5A; 1024];
    vfs.write(&root(), keep.ino, 0, &keep_bytes, Durability::LocalDurable)
        .unwrap();
    let drop_f = vfs.create(&root(), ROOT, b"drop", 0o644).unwrap();
    vfs.write(
        &root(),
        drop_f.ino,
        0,
        &vec![0xCC; 32 << 10],
        Durability::RemoteDurable,
    )
    .unwrap();
    let used_before = data.tier().used_bytes().unwrap();

    vfs.unlink(&root(), ROOT, b"drop").unwrap();
    let policy = GcPolicy {
        grace_period: Duration::ZERO,
        compaction_dead_ratio_pct: 50,
        max_orphan_reclaim_per_pass: 100,
    };
    let r = vfs.run_gc(&policy).unwrap();
    assert_eq!(r.compacted_packs_created, 1);
    assert_eq!(r.compacted_source_packs_removed, 1);
    let used_after = data.tier().used_bytes().unwrap();
    assert!(
        used_after < used_before / 2,
        "{used_after} vs {used_before}"
    );
    assert_eq!(read_all(&vfs, keep.ino, keep_bytes.len()), keep_bytes);

    // Wipe local tier completely -> compacted remote pack serves keep_bytes byte-for-byte!
    vfs.close().unwrap();
    for pid in stack.pack_backend.list_packs().unwrap() {
        stack.pack_backend.remove_pack(pid).unwrap();
    }
    stack.pack_backend.sync_dir().unwrap();
    let (vfs2, _b2, _d2) = stack.open(Some(Arc::clone(&crypto))).unwrap();
    assert_eq!(read_all(&vfs2, keep.ino, keep_bytes.len()), keep_bytes);
    vfs2.close().unwrap();
}

#[test]
fn gc_reconcile_detects_missing_and_reclaims_orphans() {
    let stack = GcStack::new(DATASET);
    let crypto = make_crypto(DATASET, 404);
    let (vfs, bridge, _data) = stack.open(Some(Arc::clone(&crypto))).unwrap();

    let f = vfs.create(&root(), ROOT, b"data", 0o644).unwrap();
    vfs.write(
        &root(),
        f.ino,
        0,
        &vec![0x77; 4096],
        Durability::RemoteDurable,
    )
    .unwrap();
    let committed_pid = bridge.catalog().pack_ids().unwrap()[0];

    // Add an orphan NFRO object and an unrecognized foreign key under this dataset's prefix.
    let orphan_key = remote_object_key(DATASET, 888);
    let foreign_key = format!("{}notes.txt", remote_dataset_prefix(DATASET));
    stack
        .remote
        .put_object(&orphan_key, b"stale-orphan", PutOpts::default())
        .unwrap();
    stack
        .remote
        .put_object(&foreign_key, b"leave-me-alone", PutOpts::default())
        .unwrap();

    // Delete committed remote pack out-of-band to simulate backend loss.
    stack
        .remote
        .delete_object(&remote_object_key(DATASET, committed_pid))
        .unwrap();

    let policy = GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    };
    let r = vfs.run_gc(&policy).unwrap();
    assert_eq!(r.remote_orphans_reclaimed, 1);
    assert_eq!(r.reconcile_missing_remote_packs, vec![committed_pid]);
    assert_eq!(r.unrecognized_remote_keys, vec![foreign_key.clone()]);
    // Missing committed pack stays in catalog (never silently deleted).
    assert!(bridge.catalog().contains_pack(committed_pid).unwrap());
    // Unrecognized key stays untouched in remote store.
    assert_eq!(
        stack.remote.get_object(&foreign_key).unwrap(),
        b"leave-me-alone"
    );
    vfs.close().unwrap();
}

#[test]
fn gc_per_remote_serialization_under_concurrent_threads() {
    let shared_remote = SimRemote::new();
    let shared_lock = Arc::new(Mutex::new(()));
    let ds_a = DatasetId::from_bytes([0xA1; 16]);
    let ds_b = DatasetId::from_bytes([0xB2; 16]);

    let mut sa = GcStack::new(ds_a);
    sa.remote = shared_remote.clone();
    sa.remote_lock = Arc::clone(&shared_lock);

    let mut sb = GcStack::new(ds_b);
    sb.remote = shared_remote;
    sb.remote_lock = shared_lock;

    let (va, _, _) = sa.open(None).unwrap();
    let (vb, _, _) = sb.open(None).unwrap();

    let fa = va.create(&root(), ROOT, b"a", 0o644).unwrap();
    va.write(&root(), fa.ino, 0, b"alpha", Durability::RemoteDurable)
        .unwrap();
    let fb = vb.create(&root(), ROOT, b"b", 0o644).unwrap();
    vb.write(&root(), fb.ino, 0, b"beta", Durability::RemoteDurable)
        .unwrap();

    let ta = thread::spawn(move || {
        for _ in 0..8 {
            va.run_gc(&GcPolicy {
                grace_period: Duration::ZERO,
                ..GcPolicy::default()
            })
            .unwrap();
        }
        assert_eq!(read_all(&va, fa.ino, 5), b"alpha");
        va.close().unwrap();
    });
    let tb = thread::spawn(move || {
        for _ in 0..8 {
            vb.run_gc(&GcPolicy {
                grace_period: Duration::ZERO,
                ..GcPolicy::default()
            })
            .unwrap();
        }
        assert_eq!(read_all(&vb, fb.ino, 4), b"beta");
        vb.close().unwrap();
    });
    ta.join().unwrap();
    tb.join().unwrap();
}

#[test]
fn dataset_purge_removes_all_tiers_and_isolates_other_datasets() {
    let shared_remote = SimRemote::new();
    let ds_a = DatasetId::from_bytes([0x0A; 16]);
    let ds_b = DatasetId::from_bytes([0x0B; 16]);

    let mut sa = GcStack::new(ds_a);
    sa.remote = shared_remote.clone();
    let mut sb = GcStack::new(ds_b);
    sb.remote = shared_remote.clone();

    let ca = make_crypto(ds_a, 501);
    let cb = make_crypto(ds_b, 502);
    let (va, _, _) = sa.open(Some(Arc::clone(&ca))).unwrap();
    let (vb, _, _) = sb.open(Some(Arc::clone(&cb))).unwrap();

    let fa = va.create(&root(), ROOT, b"a", 0o644).unwrap();
    va.write(
        &root(),
        fa.ino,
        0,
        &vec![0xAA; 4096],
        Durability::RemoteDurable,
    )
    .unwrap();
    let fb = vb.create(&root(), ROOT, b"b", 0o644).unwrap();
    let payload_b = vec![0xBB; 4096];
    vb.write(&root(), fb.ino, 0, &payload_b, Durability::RemoteDurable)
        .unwrap();

    // Offline purge refuses with Unavailable without wiping local data.
    shared_remote.set_offline(true).unwrap();
    assert_eq!(va.purge().unwrap_err().kind(), ErrorKind::Unavailable);
    assert!(!sa.pack_backend.list_packs().unwrap().is_empty());
    assert!(!sa.dir.list().unwrap().is_empty());

    // Bring remote back online, reopen, and purge -> removes all remote, local, journal, and metadata rows.
    shared_remote.set_offline(false).unwrap();
    let (va2, _, _) = sa.open(Some(ca)).unwrap();
    let pr = va2.purge().unwrap();
    assert!(pr.remote_objects_deleted >= 1);
    assert!(pr.local_packs_deleted >= 1);
    assert!(pr.journal_segments_deleted >= 1);
    assert!(pr.metadata_keys_deleted >= 1);
    assert!(
        shared_remote
            .list_objects(&remote_dataset_prefix(ds_a), None, 64)
            .unwrap()
            .is_empty()
    );
    assert!(sa.pack_backend.list_packs().unwrap().is_empty());
    assert!(sa.dir.list().unwrap().is_empty());
    assert!(
        sa.engine
            .read()
            .unwrap()
            .range(Bound::Unbounded, Bound::Unbounded, usize::MAX)
            .unwrap()
            .is_empty()
    );

    // Sibling dataset B is completely unaffected (TM-XT-02).
    assert_eq!(read_all(&vb, fb.ino, payload_b.len()), payload_b);
    assert!(
        !shared_remote
            .list_objects(&remote_dataset_prefix(ds_b), None, 64)
            .unwrap()
            .is_empty()
    );
    vb.close().unwrap();
}

#[test]
fn gc_never_deletes_referenced_t_p5() {
    #[cfg(not(debug_assertions))]
    const SEQUENCES: usize = 10_000;
    #[cfg(debug_assertions)]
    const SEQUENCES: usize = 200;

    let mut prng = 0x22B0_CAFE_BABE_1234u64;
    let mut next_u64 = || {
        prng ^= prng << 13;
        prng ^= prng >> 7;
        prng ^= prng << 17;
        prng
    };

    let stack = GcStack::new(DATASET);
    let (vfs, _bridge, data) = stack.open(None).unwrap();
    let mut model: BTreeMap<Vec<u8>, (InodeId, Vec<u8>)> = BTreeMap::new();
    let mut held_files: Vec<(u64, InodeId, Vec<u8>)> = Vec::new();
    let mut seq_id = 0u64;
    let mut ever_reclaimed = false;
    let mut held_checks = 0usize;

    for i in 0..SEQUENCES {
        let op = next_u64() % 10;
        match op {
            0..=2 => {
                // Create or overwrite a file.
                let name = format!("f{}", next_u64() % 16).into_bytes();
                let ino = if let Some(&(id, _)) = model.get(&name) {
                    id
                } else {
                    let attr = vfs.create(&root(), ROOT, &name, 0o644).unwrap();
                    model.insert(name.clone(), (attr.ino, Vec::new()));
                    attr.ino
                };
                let len = (next_u64() % 2048 + 1) as usize;
                let byte = (next_u64() & 0xFF) as u8;
                let buf = vec![byte; len];
                let class = if next_u64() % 3 == 0 {
                    Durability::RemoteDurable
                } else {
                    Durability::LocalDurable
                };
                vfs.write(&root(), ino, 0, &buf, class).unwrap();
                let entry = model.get_mut(&name).unwrap();
                if entry.1.len() < len {
                    entry.1.resize(len, 0);
                }
                entry.1[..len].copy_from_slice(&buf);
            }
            3 => {
                // Truncate a random file.
                if let Some((_k, (ino, expected))) = model.iter_mut().next() {
                    let new_len = next_u64() % 1024;
                    vfs.setattr(
                        &root(),
                        *ino,
                        crate::vfs::SetAttr {
                            size: Some(new_len),
                            ..Default::default()
                        },
                    )
                    .unwrap();
                    expected.resize(new_len as usize, 0);
                }
            }
            4..=5 => {
                // Unlink a file (sometimes placing a snapshot hold first).
                if let Some(name) = model.keys().next().cloned() {
                    let (ino, expected) = model.remove(&name).unwrap();
                    if next_u64() % 4 == 0 {
                        vfs.checkpoint().unwrap();
                        if data.committed_manifest(ino).unwrap().is_some() {
                            seq_id += 1;
                            preserve_manifest(&stack.engine, seq_id, ino);
                            held_files.push((seq_id, ino, expected));
                        }
                    }
                    vfs.unlink(&root(), ROOT, &name).unwrap();
                }
            }
            6 => {
                // Release an older hold.
                if !held_files.is_empty() {
                    let (sid, ino, _) = held_files.remove(0);
                    drop_preserved(&stack.engine, sid, ino);
                }
            }
            7 => {
                // Advance clock (sometimes past grace).
                if next_u64() % 2 == 0 {
                    stack.clock.advance(DEFAULT_GC_GRACE);
                } else {
                    stack.clock.advance(Duration::from_secs(600));
                }
            }
            8 => {
                // Run GC and verify every live file byte-for-byte!
                let report = vfs.run_gc(&GcPolicy::default()).unwrap();
                if report.local_packs_swept > 0
                    || report.remote_packs_swept > 0
                    || report.compacted_packs_created > 0
                {
                    ever_reclaimed = true;
                }
                for (ino, expected) in model.values() {
                    assert_eq!(
                        read_all(&vfs, *ino, expected.len()),
                        *expected,
                        "data mismatch at seq {i}"
                    );
                }
                // Deleted files that a snapshot still holds read back too.
                for (sid, ino, expected) in &held_files {
                    let old = preserved_manifest(&stack.engine, *sid, *ino);
                    assert_eq!(
                        data.read_manifest(*ino, &old, 0, expected.len() + 1)
                            .unwrap(),
                        *expected,
                        "snapshot {sid} at seq {i}"
                    );
                    held_checks += 1;
                }
            }
            _ => {
                vfs.checkpoint().unwrap();
            }
        }
    }
    // Verify all live files at the end.
    for (ino, expected) in model.values() {
        assert_eq!(read_all(&vfs, *ino, expected.len()), *expected);
    }
    assert!(
        ever_reclaimed,
        "GC should reclaim at least one pack during T-P5"
    );
    assert!(held_checks > 0, "no held file was ever checked");
    vfs.close().unwrap();
}

#[test]
fn gc_crash_during_mark_sweep_and_compaction_t_c1() {
    #[cfg(not(debug_assertions))]
    const CRASH_POINTS: usize = 10_000;
    #[cfg(debug_assertions)]
    const CRASH_POINTS: usize = 250;

    let mut remote_gc_in_flight = 0usize;
    let mut prng = 0xC1C1_22B0_9876_5432u64;
    let mut next_u64 = || {
        prng ^= prng << 13;
        prng ^= prng >> 7;
        prng ^= prng << 17;
        prng
    };

    for iter in 0..CRASH_POINTS {
        let mut stack = GcStack::new(DATASET);
        let crypto = if iter % 2 == 0 {
            Some(make_crypto(DATASET, iter as u64 + 1))
        } else {
            None
        };
        let (vfs, _bridge, _data) = stack.open(crypto.clone()).unwrap();

        let keep = vfs.create(&root(), ROOT, b"keep", 0o644).unwrap();
        let keep_data = vec![(iter & 0xFF) as u8; 1024];
        vfs.write(&root(), keep.ino, 0, &keep_data, Durability::RemoteDurable)
            .unwrap();
        let keep2 = vfs.create(&root(), ROOT, b"keep2", 0o644).unwrap();
        let keep2_data = vec![((iter + 7) & 0xFF) as u8; 512];
        vfs.write(&root(), keep2.ino, 0, &keep2_data, Durability::LocalDurable)
            .unwrap();
        let victim = vfs.create(&root(), ROOT, b"victim", 0o644).unwrap();
        vfs.write(
            &root(),
            victim.ino,
            0,
            &vec![0xDE; 16 << 10],
            Durability::RemoteDurable,
        )
        .unwrap();
        vfs.unlink(&root(), ROOT, b"victim").unwrap();
        let policy = GcPolicy {
            grace_period: Duration::ZERO,
            compaction_dead_ratio_pct: 50,
            max_orphan_reclaim_per_pass: 100,
        };

        // Inject transient remote faults or local pack write/sync faults mid-GC.
        match next_u64() % 7 {
            0 => {
                let _ = stack.remote.queue_put_fault(RemoteFault::Timeout);
            }
            1 => {
                let _ = stack.remote.queue_head_fault(RemoteFault::ServerError5xx);
            }
            2 => {
                let _ = stack.pack_backend.fail_write_in(0);
            }
            3 => {
                let _ = stack.pack_backend.fail_sync_in(0);
            }
            _ => {}
        }
        let _ = vfs.run_gc(&policy);
        drop(vfs);

        // Count whether a RemoteGc record exists in the journal for this crash point.
        let mut saw_remote_gc = false;
        let j = nerofs_journal::Journal::open(
            stack.dir.clone(),
            DATASET,
            JournalOptions {
                segment_bytes: 16 << 10,
            },
            nerofs_core::id::Lsn::ZERO,
        )
        .unwrap()
        .0;
        let start_lsn = j.first_lsn().max(nerofs_core::id::Lsn::new(1));
        for rec in j.replay(start_lsn).unwrap() {
            let rec = rec.unwrap();
            if let Ok(Record::RemoteGc(_)) =
                record::decode(rec.kind, &rec.payload, rec.lsn, crypto.as_deref())
            {
                saw_remote_gc = true;
                break;
            }
        }
        drop(j);
        if saw_remote_gc {
            remote_gc_in_flight += 1;
        }

        // Crash every tier (alternating ProcessKill and PowerLoss) and reopen: all live files
        // MUST read back byte-for-byte (INV-7).
        if iter % 3 == 0 {
            let mut rng = SeededRng::new(iter as u64 + 50_000);
            stack
                .pack_backend
                .crash(SimObjectCrashMode::ProcessKill)
                .unwrap();
            stack.dir.crash(DirCrash::ProcessKill, &mut rng).unwrap();
        }
        let (vfs2, _b2, _d2) = stack
            .crash_and_reopen(iter as u64 + 10_000, crypto)
            .unwrap();
        assert_eq!(
            read_all(&vfs2, keep.ino, keep_data.len()),
            keep_data,
            "INV-7 violation on keep at crash point {iter}"
        );
        assert_eq!(
            read_all(&vfs2, keep2.ino, keep2_data.len()),
            keep2_data,
            "INV-7 violation on keep2 at crash point {iter}"
        );
        vfs2.close().unwrap();
    }

    #[cfg(not(debug_assertions))]
    assert!(
        remote_gc_in_flight >= 1_000,
        "expected >= 1,000 RemoteGc crash points, got {remote_gc_in_flight}"
    );
    #[cfg(debug_assertions)]
    assert!(
        remote_gc_in_flight >= 50,
        "expected >= 50 RemoteGc crash points in debug, got {remote_gc_in_flight}"
    );
    eprintln!("T-C1 PASS: {CRASH_POINTS} crash points, {remote_gc_in_flight} with RemoteGc");
}

/// Snapshots under everything that runs at once in production: the applier thread, writers, drain
/// to the remote tier, GC with compaction, create, seal, deep verify, delete and restore.
fn snapshots_under_load<E: MetadataEngine + 'static>(engine: &Arc<E>, seed: u64, encrypted: bool) {
    use std::sync::atomic::{AtomicBool, Ordering};

    use nerofs_core::rand::Rng as _;

    use crate::vfs::{ApplierMode, RestoreOptions, SnapshotState};

    let stack = GcStack::new(DATASET);
    let crypto = encrypted.then(|| make_crypto(DATASET, seed));
    let open = || {
        let tier =
            LocalTier::open(stack.pack_backend.clone(), stack.ds, 256 << 20, 16 << 10).unwrap();
        let bridge = RemoteBridge::new(
            Arc::new(stack.remote.clone()),
            dyn_clock(&stack.clock),
            stack.cfg,
        )
        .with_remote_lock(Arc::clone(&stack.remote_lock));
        let data = ObjectData::new(tier, stack.ds, crypto.clone(), stack.policy, 64 << 20)
            .with_remote(Arc::new(bridge));
        let options = VfsOptions {
            crypto: crypto.clone(),
            retain_journal_until_drained: true,
            checkpoint_bytes: 32 << 10,
            applier: ApplierMode::Thread,
            ..manual_options()
        };
        Vfs::open(
            Arc::clone(engine),
            stack.dir.clone(),
            Arc::new(data),
            stack.ds,
            dyn_clock(&stack.clock),
            options,
        )
        .unwrap()
    };
    let policy = GcPolicy {
        grace_period: Duration::ZERO,
        compaction_dead_ratio_pct: 20,
        ..GcPolicy::default()
    };
    let mut vfs = open();
    let files: Vec<InodeId> = (0..6)
        .map(|i| {
            vfs.create(&root(), ROOT, format!("f{i}").as_bytes(), 0o644)
                .unwrap()
                .ino
        })
        .collect();
    let mut kept: Vec<(u64, Vec<Vec<u8>>)> = Vec::new();
    for cycle in 0..3u64 {
        let stop = AtomicBool::new(false);
        let running = || !stop.load(Ordering::SeqCst);
        // Ends the background threads if an assertion below fails, so that the test does not hang.
        struct Stop<'a>(&'a AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        std::thread::scope(|sc| {
            let _stop = Stop(&stop);
            let (vfs, files, policy, running) = (&vfs, &files, &policy, &running);
            let view = |id: u64| -> Vec<Vec<u8>> {
                let v = vfs.snapshot_view(id).unwrap();
                files
                    .iter()
                    .map(|&f| v.read(&root(), f, 0, 64 << 10).unwrap())
                    .collect()
            };
            for t in 0..2u64 {
                sc.spawn(move || {
                    let mut rng = SeededRng::new(seed + cycle * 10 + t);
                    let mut data = vec![0u8; 3000];
                    for n in 0u64.. {
                        if !running() {
                            break;
                        }
                        rng.fill_bytes(&mut data).unwrap();
                        let f = files[usize::try_from(t * 3 + n % 3).unwrap()];
                        vfs.write(&root(), f, n % 5 * 1700, &data, Durability::Volatile)
                            .unwrap();
                        if n % 7 == 6 {
                            let name = format!("t{cycle}-{t}");
                            vfs.create(&root(), ROOT, name.as_bytes(), 0o600).unwrap();
                            vfs.unlink(&root(), ROOT, name.as_bytes()).unwrap();
                        }
                    }
                });
            }
            sc.spawn(move || {
                while running() {
                    vfs.drain_remote().unwrap();
                    std::thread::sleep(Duration::from_millis(3));
                }
            });
            sc.spawn(move || {
                while running() {
                    vfs.run_gc(policy).unwrap();
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
            for i in 0..15usize {
                let name = format!("c{cycle}-{i}");
                let id = vfs.create_snapshot(&name).unwrap().snapshot_id;
                kept.push((id, view(id)));
                if i % 3 == 0 {
                    vfs.seal_snapshot(id).unwrap();
                }
                assert!(vfs.verify_snapshot(id, true).unwrap().is_clean());
                if kept.len() > 6 {
                    let (old, _) = kept.remove(i * 7 % kept.len());
                    vfs.delete_snapshot(old).unwrap();
                }
                for (id, want) in &kept {
                    assert!(view(*id) == *want, "snapshot {id} changed");
                }
            }
        });
        let (id, want) = kept[usize::try_from(cycle).unwrap() * 3 % kept.len()].clone();
        let done = vfs.restore_snapshot(id, RestoreOptions::default()).unwrap();
        vfs = open();
        for (&f, want) in files.iter().zip(&want) {
            assert!(vfs.read(&root(), f, 0, 64 << 10).unwrap() == *want);
        }
        vfs.delete_snapshot(done.safety_snapshot.unwrap()).unwrap();
        vfs.run_gc(&policy).unwrap();
        for s in vfs.list_snapshots().unwrap() {
            assert_eq!(s.state, SnapshotState::Live);
            assert!(vfs.verify_snapshot(s.snapshot_id, true).unwrap().is_clean());
        }
        for (id, want) in &kept {
            let v = vfs.snapshot_view(*id).unwrap();
            for (&f, want) in files.iter().zip(want) {
                assert!(v.read(&root(), f, 0, 64 << 10).unwrap() == *want);
            }
        }
    }
}

#[test]
fn snapshots_under_load_in_memory() {
    snapshots_under_load(&Arc::new(MemEngine::new()), 7, false);
    snapshots_under_load(&Arc::new(MemEngine::new()), 8, true);
}

#[test]
fn snapshots_under_load_on_redb() {
    for (seed, encrypted) in [(17, false), (18, true)] {
        let dir = tempfile::tempdir().unwrap();
        let engine = nerofs_metadata::redb_engine::open(dir.path()).unwrap();
        snapshots_under_load(&Arc::new(engine), seed, encrypted);
    }
}
