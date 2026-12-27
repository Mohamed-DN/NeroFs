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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use nerofs_core::ErrorKind;
use nerofs_core::crypto::{DatasetKey, DomainKey};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_core::space::HostRoom;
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
use nerofs_storage::object::remote::{self, PutOpts, RemoteFault, RemoteStore, SimRemote};
use nerofs_storage::object::remote_object::{remote_dataset_prefix, remote_object_key};
use nerofs_storage::object::remote_tier::{RemoteBridge, RemoteTierConfig, RemoteTurns};
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject, SimObjectCrashMode};

use super::{DATASET, dyn_clock, kind, manual_options};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::data_object::ObjectData;
use crate::record::{self, Record};
use crate::vfs::{SetAttr, Vfs, VfsOptions};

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
    turns: Arc<RemoteTurns>,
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
            cfg: RemoteTierConfig {
                allow_plaintext: true,
                ..RemoteTierConfig::default()
            },
            turns: Arc::default(),
        }
    }

    fn open(&self, crypto: Option<Arc<DatasetCrypto>>) -> Result<OpenedGc, nerofs_core::Error> {
        self.open_with(Arc::new(self.remote.clone()), crypto)
    }

    fn open_with(
        &self,
        remote: Arc<dyn RemoteStore>,
        crypto: Option<Arc<DatasetCrypto>>,
    ) -> Result<OpenedGc, nerofs_core::Error> {
        let tier = LocalTier::open(
            self.pack_backend.clone(),
            self.ds,
            self.cap_bytes,
            self.target_pack_bytes,
        )?;
        let bridge = Arc::new(
            RemoteBridge::new(remote, dyn_clock(&self.clock), self.cfg)
                .with_turns(Arc::clone(&self.turns)),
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
    // What was in the missing pack went up again.
    let packs = bridge.catalog().pack_ids().unwrap();
    assert_eq!(packs.len(), 1);
    assert_ne!(packs[0], committed_pid);
    bridge.verify_remote_pack(DATASET, packs[0]).unwrap();
    let r = vfs.run_gc(&policy).unwrap();
    assert_eq!(r.reconcile_missing_remote_packs, Vec::<u64>::new());
    assert_eq!(bridge.catalog().pack_ids().unwrap(), packs);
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
    let shared = Arc::<RemoteTurns>::default();
    let ds_a = DatasetId::from_bytes([0xA1; 16]);
    let ds_b = DatasetId::from_bytes([0xB2; 16]);

    let mut sa = GcStack::new(ds_a);
    sa.remote = shared_remote.clone();
    sa.turns = Arc::clone(&shared);

    let mut sb = GcStack::new(ds_b);
    sb.remote = shared_remote;
    sb.turns = shared;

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

#[test]
fn an_unencrypted_dataset_needs_an_opt_in_for_a_remote_store() {
    let mut stack = GcStack::new(DATASET);
    stack.cfg.allow_plaintext = false;
    let e = stack.open(None).map(drop).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{e}");
    let (v, _, _) = stack.open(Some(make_crypto(DATASET, 901))).unwrap();
    v.close().unwrap();
}

#[test]
fn a_data_plane_without_the_dataset_keys_is_refused() {
    let stack = GcStack::new(DATASET);
    let open = |data_crypto: Option<Arc<DatasetCrypto>>, crypto: Option<Arc<DatasetCrypto>>| {
        let tier = LocalTier::open(stack.pack_backend.clone(), DATASET, 1 << 20, 64 << 10).unwrap();
        let data = Arc::new(ObjectData::new(
            tier,
            DATASET,
            data_crypto,
            stack.policy,
            64 << 20,
        ));
        Vfs::open(
            Arc::new(MemEngine::new()),
            SimDir::new(),
            data,
            DATASET,
            dyn_clock(&stack.clock),
            VfsOptions {
                crypto,
                ..manual_options()
            },
        )
        .map(drop)
    };
    let (a, b) = (make_crypto(DATASET, 902), make_crypto(DATASET, 903));
    for (data, dataset) in [
        (None, Some(Arc::clone(&a))),
        (Some(Arc::clone(&a)), None),
        (Some(b), Some(Arc::clone(&a))),
    ] {
        let e = open(data, dataset).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{e}");
    }
    open(Some(Arc::clone(&a)), Some(a)).unwrap();
}

#[test]
fn a_long_backlog_drains_in_several_records() {
    use nerofs_storage::object::remote_tier::DRAIN_BATCH_PACKS;
    let stack = GcStack::new(DATASET);
    let (v, bridge, _) = stack.open(None).unwrap();
    let packs = DRAIN_BATCH_PACKS * 2 + 3;
    for i in 0..packs {
        let ino = v
            .create(&root(), ROOT, format!("f{i}").as_bytes(), 0o644)
            .unwrap()
            .ino;
        v.write(&root(), ino, 0, &i.to_le_bytes(), Durability::LocalDurable)
            .unwrap();
        // Seals one pack.
        v.checkpoint().unwrap();
    }
    let before = v.last_lsn();
    let r = v.drain_remote_counted().unwrap();
    assert_eq!((r.packs, r.commits), (packs, 3));
    assert!(r.drained >= before);
    assert_eq!(v.last_lsn().get(), before.get() + r.commits);
    assert_eq!(bridge.catalog().pack_ids().unwrap().len(), packs);

    // An outage in the middle keeps what was committed and does not move W.
    let drained = v.drained_lsn().unwrap();
    for i in 0..packs {
        let ino = v
            .lookup(&root(), ROOT, format!("f{i}").as_bytes())
            .unwrap()
            .ino;
        v.write(
            &root(),
            ino,
            0,
            &(i + packs).to_le_bytes(),
            Durability::LocalDurable,
        )
        .unwrap();
        v.checkpoint().unwrap();
    }
    stack.remote.set_offline(true).unwrap();
    assert_eq!(v.drain_remote().unwrap_err().kind(), ErrorKind::Unavailable);
    assert_eq!(v.drained_lsn().unwrap(), drained);
    v.close().unwrap();
}

#[test]
fn gc_during_an_outage_leaves_no_extra_copies() {
    let stack = GcStack::new(DATASET);
    let (v, _, _) = stack.open(None).unwrap();
    let ino = v.create(&root(), ROOT, b"keep", 0o644).unwrap().ino;
    let gone = v.create(&root(), ROOT, b"gone", 0o644).unwrap().ino;
    let noise = |seed: usize, len: usize| -> Vec<u8> {
        let mut x = seed as u32 | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect()
    };
    let keep = noise(7, 4096);
    v.write(&root(), ino, 0, &keep, Durability::LocalDurable)
        .unwrap();
    v.write(
        &root(),
        gone,
        0,
        &noise(9, 40_000),
        Durability::RemoteDurable,
    )
    .unwrap();
    v.unlink(&root(), ROOT, b"gone").unwrap();
    let policy = GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    };
    let objects = || {
        let bridge = v.inner.data.remote().unwrap();
        bridge.catalog().pack_ids().unwrap()
    };
    let before = objects();
    // Down for the listing, and down only from the upload on.
    stack.remote.set_offline(true).unwrap();
    for _ in 0..3 {
        assert_eq!(
            v.run_gc(&policy).unwrap_err().kind(),
            ErrorKind::Unavailable
        );
        stack.clock.advance(Duration::from_secs(60));
    }
    stack.remote.set_offline(false).unwrap();
    for _ in 0..3 {
        stack.remote.queue_put_fault(RemoteFault::Timeout).unwrap();
        assert_eq!(
            v.run_gc(&policy).unwrap_err().kind(),
            ErrorKind::Unavailable
        );
        stack.clock.advance(Duration::from_secs(60));
    }
    // The first pass rewrote the local pack; no later pass wrote another one.
    assert_eq!(stack.pack_backend.list_packs().unwrap(), [2]);
    assert_eq!(objects(), before);
    let r = v.run_gc(&policy).unwrap();
    assert_eq!(
        (r.compacted_packs_created, r.remote_packs_compacted),
        (0, 1)
    );
    assert_ne!(objects(), before);
    assert_eq!(read_all(&v, ino, keep.len()), keep);
    v.close().unwrap();
}

/// GC decides without stopping writers, so a chunk can come back into use between the decision
/// and the delete. The writers here keep switching between a few contents, which makes that
/// common.
#[test]
fn gc_beside_writers_never_deletes_a_chunk_that_came_back() {
    let stack = GcStack::new(DATASET);
    let tier = LocalTier::open(stack.pack_backend.clone(), DATASET, 256 << 20, 8 << 10).unwrap();
    let data = Arc::new(ObjectData::new(tier, DATASET, None, stack.policy, 64 << 20));
    let v = Vfs::open(
        Arc::clone(&stack.engine),
        stack.dir.clone(),
        data,
        DATASET,
        dyn_clock(&stack.clock),
        VfsOptions {
            applier: crate::vfs::ApplierMode::Thread,
            ..manual_options()
        },
    )
    .unwrap();
    let content =
        |k: usize| -> Vec<u8> { (0..6000).map(|i| ((i * (k * 2 + 3)) % 251) as u8).collect() };
    let policy = GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    };
    let stop = AtomicBool::new(false);
    let deleted = std::thread::scope(|s| {
        let writers: Vec<_> = (0..3usize)
            .map(|w| {
                let (v, content) = (&v, &content);
                s.spawn(move || {
                    let ino = v
                        .create(&root(), ROOT, format!("w{w}").as_bytes(), 0o644)
                        .unwrap()
                        .ino;
                    for round in 0..400usize {
                        let want = content((round * 7 + w) % 5);
                        v.write(&root(), ino, 0, &want, Durability::LocalDurable)
                            .unwrap();
                        assert_eq!(
                            read_all(v, ino, want.len()),
                            want,
                            "writer {w} round {round}"
                        );
                    }
                })
            })
            .collect();
        let gc = s.spawn(|| {
            let mut deleted = 0;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let r = v.run_gc(&policy).unwrap();
                deleted += r.local_packs_swept + r.compacted_source_packs_removed;
            }
            deleted
        });
        // First stop the collections, or a writer that failed would leave the test waiting for ever.
        let writers: Vec<_> = writers.into_iter().map(|w| w.join()).collect();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let deleted = gc.join().unwrap();
        for w in writers {
            w.unwrap();
        }
        deleted
    });
    assert!(deleted > 0, "GC never deleted anything beside the writers");
    v.checkpoint().unwrap();
    v.run_gc(&policy).unwrap();
    for w in 0..3usize {
        let ino = v
            .lookup(&root(), ROOT, format!("w{w}").as_bytes())
            .unwrap()
            .ino;
        let want = content((399 * 7 + w) % 5);
        assert_eq!(read_all(&v, ino, want.len()), want);
    }
    v.close().unwrap();
}

// Findings of the WP-2.2c review: one failure must not stop, or undo, unrelated work.

fn no_grace() -> GcPolicy {
    GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    }
}

fn file<S: DataStore>(
    vfs: &Vfs<MemEngine, SimDir, S>,
    name: &str,
    byte: u8,
    len: usize,
) -> InodeId {
    let f = vfs.create(&root(), ROOT, name.as_bytes(), 0o644).unwrap();
    let data = vec![byte; len];
    vfs.write(&root(), f.ino, 0, &data, Durability::LocalDurable)
        .unwrap();
    f.ino
}

/// One uploaded pack that is worth compacting, with the file `keep`, and eight uploaded dead ones.
fn mostly_dead(vfs: &GcVfs) -> InodeId {
    let keep = file(vfs, "keep", 1, 1024);
    file(vfs, "drop", 2, 32 << 10);
    vfs.drain_remote().unwrap();
    for i in 0..8 {
        file(vfs, &format!("other{i}"), 3, 60 << 10);
        vfs.drain_remote().unwrap();
    }
    vfs.unlink(&root(), ROOT, b"drop").unwrap();
    for i in 0..8 {
        vfs.unlink(&root(), ROOT, format!("other{i}").as_bytes())
            .unwrap();
    }
    keep
}

/// Flips a byte in the body of the only chunk of `ino`.
fn damage(stack: &GcStack, data: &ObjectData<SimObject>, pack: u64, ino: InodeId) {
    let addrs = data.inode_chunk_addresses(ino).unwrap();
    let env = data
        .tier()
        .get_chunk(*addrs.iter().next().unwrap())
        .unwrap();
    let bytes = stack.pack_backend.read_pack(pack).unwrap();
    let at = bytes.windows(env.len()).position(|w| w == env).unwrap();
    stack
        .pack_backend
        .corrupt_pack_byte(pack, at + env.len() / 2, 1)
        .unwrap();
}

#[test]
fn a_replacement_uploaded_twice_is_not_deleted_as_an_orphan() {
    let stack = GcStack::new(DATASET);
    let crypto = make_crypto(DATASET, 1);
    let (vfs, _, _) = stack.open(Some(Arc::clone(&crypto))).unwrap();
    let keep = file(&vfs, "keep", 1, 1024);
    file(&vfs, "drop", 2, 32 << 10);
    vfs.drain_remote().unwrap();
    vfs.unlink(&root(), ROOT, b"drop").unwrap();
    // The store keeps the replacement, but the answer is lost, and then the server restarts.
    stack.remote.queue_put_fault(RemoteFault::LostAck).unwrap();
    assert_eq!(
        vfs.run_gc(&no_grace()).unwrap_err().kind(),
        ErrorKind::Unavailable
    );
    vfs.close().unwrap();
    stack.clock.advance(Duration::from_secs(120));

    let (vfs, bridge, _) = stack.open(Some(Arc::clone(&crypto))).unwrap();
    for _ in 0..3 {
        let r = vfs.run_gc(&no_grace()).unwrap();
        assert_eq!(r.reconcile_missing_remote_packs, Vec::<u64>::new());
        vfs.drain_remote().unwrap();
    }
    assert_eq!(bridge.catalog().pack_ids().unwrap().len(), 1);
    let stored = stack
        .remote
        .list_objects(&remote_dataset_prefix(DATASET), None, 64)
        .unwrap();
    assert_eq!(stored.len(), 1);
    vfs.close().unwrap();
    // The copy alone serves the file.
    for pid in stack.pack_backend.list_packs().unwrap() {
        stack.pack_backend.delete_pack_raw(pid).unwrap();
    }
    let (vfs, _, _) = stack.open(Some(crypto)).unwrap();
    assert_eq!(vfs.read(&root(), keep, 0, 1024).unwrap(), vec![1; 1024]);
}

#[test]
fn a_damaged_chunk_keeps_only_its_own_pack_from_collection() {
    let stack = GcStack::new(DATASET);
    let (vfs, _, data) = stack.open(Some(make_crypto(DATASET, 2))).unwrap();
    let keep = mostly_dead(&vfs);
    // A second pack worth compacting falls in the same group as the damaged one.
    let healthy = file(&vfs, "healthy", 4, 1024);
    file(&vfs, "drop2", 5, 32 << 10);
    vfs.drain_remote().unwrap();
    vfs.unlink(&root(), ROOT, b"drop2").unwrap();
    let first = stack.pack_backend.list_packs().unwrap()[0];
    damage(&stack, &data, first, keep);

    let report = vfs.run_gc(&no_grace()).unwrap();
    assert_eq!(report.unreadable_local_packs, [first]);
    let left = stack.pack_backend.list_packs().unwrap();
    assert!(
        left.contains(&first),
        "the damaged pack is evidence: {left:?}"
    );
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(data.tier().used_bytes().unwrap() < 40 << 10);
    assert_eq!(vfs.read(&root(), healthy, 0, 1024).unwrap(), vec![4; 1024]);
    // The remote copy still serves the damaged one.
    assert_eq!(vfs.read(&root(), keep, 0, 1024).unwrap(), vec![1; 1024]);
    assert!(vfs.failures().is_empty());
}

#[test]
fn local_space_is_freed_while_uploads_fail() {
    let stack = GcStack::new(DATASET);
    let (vfs, _, data) = stack.open(Some(make_crypto(DATASET, 3))).unwrap();
    let keep = mostly_dead(&vfs);
    assert!(data.tier().used_bytes().unwrap() > 400 << 10);
    // The listing works, the upload of the compacted pack does not.
    stack.remote.queue_put_fault(RemoteFault::Timeout).unwrap();
    assert_eq!(
        vfs.run_gc(&no_grace()).unwrap_err().kind(),
        ErrorKind::Unavailable
    );
    assert_eq!(stack.pack_backend.list_packs().unwrap().len(), 1);
    assert_eq!(vfs.read(&root(), keep, 0, 1024).unwrap(), vec![1; 1024]);
}

#[test]
fn a_damaged_pack_does_not_keep_later_packs_from_the_store() {
    let stack = GcStack::new(DATASET);
    let (vfs, bridge, data) = stack.open(Some(make_crypto(DATASET, 4))).unwrap();
    let mut inos = Vec::new();
    for i in 0..6 {
        inos.push(file(&vfs, &format!("f{i}"), i, 4 << 10));
        vfs.checkpoint().unwrap();
    }
    let ids = stack.pack_backend.list_packs().unwrap();
    assert_eq!(ids.len(), 6);
    damage(&stack, &data, ids[2], inos[2]);
    let before = vfs.drained_lsn().unwrap();
    for _ in 0..2 {
        assert_eq!(vfs.drain_remote().unwrap_err().kind(), ErrorKind::Corrupt);
        let mut want = ids.clone();
        want.remove(2);
        assert_eq!(bridge.catalog().pack_ids().unwrap(), want);
        // Not everything is in the store, so nothing may count as `remote-durable`.
        assert_eq!(vfs.drained_lsn().unwrap(), before);
    }
}

/// Packs whose range reads by the thread `reader` wait between the lookup and the read, and whose
/// disk can be full, small or damaged.
#[derive(Debug, Clone)]
struct HeldPacks {
    inner: SimObject,
    /// The reader arrives here, and again to go on.
    gate: Arc<std::sync::Barrier>,
    held: Arc<AtomicBool>,
    full: Arc<AtomicBool>,
    /// The next write of a pack waits like the reader.
    hold_write: Arc<AtomicBool>,
    /// Range reads of this pack fail.
    unreadable: Arc<AtomicU64>,
    /// Size of the disk; 0 for no limit.
    disk: u64,
    /// Bytes on it that others use.
    others: Arc<AtomicU64>,
}

impl HeldPacks {
    fn new(stack: &GcStack) -> Self {
        Self {
            inner: stack.pack_backend.clone(),
            gate: Arc::new(std::sync::Barrier::new(2)),
            held: Arc::default(),
            full: Arc::default(),
            hold_write: Arc::default(),
            unreadable: Arc::default(),
            disk: 0,
            others: Arc::default(),
        }
    }

    fn used(&self) -> u64 {
        let packs = self.inner.list_packs().unwrap();
        let sizes = packs
            .iter()
            .map(|&p| self.inner.read_pack(p).unwrap().len() as u64);
        self.others.load(Ordering::SeqCst) + sizes.sum::<u64>()
    }

    fn open(&self, stack: &GcStack) -> Vfs<MemEngine, SimDir, ObjectData<Self>> {
        let tier = LocalTier::open(self.clone(), DATASET, 64 << 20, 64 << 10).unwrap();
        let data = ObjectData::new(tier, DATASET, None, stack.policy, 64 << 20);
        Vfs::open(
            Arc::clone(&stack.engine),
            stack.dir.clone(),
            Arc::new(data),
            DATASET,
            dyn_clock(&stack.clock),
            manual_options(),
        )
        .unwrap()
    }
}

impl PackBackend for HeldPacks {
    fn list_packs(&self) -> nerofs_core::Result<Vec<u64>> {
        self.inner.list_packs()
    }
    fn write_pack(&self, id: u64, bytes: &[u8]) -> nerofs_core::Result<()> {
        if self.hold_write.swap(false, Ordering::SeqCst) {
            self.gate.wait();
            self.gate.wait();
        }
        if self.full.load(Ordering::SeqCst)
            || (self.disk > 0 && self.used() + bytes.len() as u64 > self.disk)
        {
            return Err(nerofs_core::Error::new(ErrorKind::NoSpace, "disk full"));
        }
        self.inner.write_pack(id, bytes)
    }
    fn read_pack(&self, id: u64) -> nerofs_core::Result<Vec<u8>> {
        self.inner.read_pack(id)
    }
    fn read_pack_range(&self, id: u64, at: u64, len: usize) -> nerofs_core::Result<Vec<u8>> {
        if thread::current().name() == Some("reader") && !self.held.swap(true, Ordering::SeqCst) {
            self.gate.wait();
            self.gate.wait();
        }
        if self.unreadable.load(Ordering::SeqCst) == id {
            return Err(nerofs_core::Error::new(ErrorKind::Io, "bad sector"));
        }
        self.inner.read_pack_range(id, at, len)
    }
    fn remove_pack(&self, id: u64) -> nerofs_core::Result<()> {
        self.inner.remove_pack(id)
    }
    fn sync_pack(&self, id: u64) -> nerofs_core::Result<()> {
        self.inner.sync_pack(id)
    }
    fn host_room(&self) -> nerofs_core::Result<Option<HostRoom>> {
        Ok((self.disk > 0).then(|| HostRoom {
            total_bytes: self.disk,
            avail_bytes: self.disk.saturating_sub(self.used()),
            block_bytes: 1,
            total_files: u64::MAX,
            avail_files: u64::MAX,
            device: 1,
        }))
    }
    fn sync_dir(&self) -> nerofs_core::Result<()> {
        self.inner.sync_dir()
    }
}

#[test]
fn a_read_overtaken_by_compaction_finds_the_moved_chunk() {
    let stack = GcStack::new(DATASET);
    let packs = HeldPacks::new(&stack);
    let vfs = packs.open(&stack);
    let keep = file(&vfs, "keep", 7, 4096);
    file(&vfs, "drop", 9, 40 << 10);
    vfs.checkpoint().unwrap();
    vfs.unlink(&root(), ROOT, b"drop").unwrap();
    vfs.checkpoint().unwrap();
    thread::scope(|s| {
        let read = thread::Builder::new()
            .name("reader".to_owned())
            .spawn_scoped(s, || vfs.read(&root(), keep, 0, 4096))
            .unwrap();
        packs.gate.wait();
        let r = vfs.run_gc(&GcPolicy::default()).unwrap();
        packs.gate.wait();
        assert_eq!(r.compacted_source_packs_removed, 1);
        assert_eq!(read.join().unwrap().unwrap(), vec![7; 4096]);
    });
}

#[test]
fn a_full_disk_during_compaction_does_not_stop_the_dataset() {
    let stack = GcStack::new(DATASET);
    let packs = HeldPacks::new(&stack);
    let vfs = packs.open(&stack);
    let keep = file(&vfs, "keep", 1, 1024);
    file(&vfs, "drop", 2, 32 << 10);
    vfs.checkpoint().unwrap();
    vfs.unlink(&root(), ROOT, b"drop").unwrap();
    vfs.checkpoint().unwrap();
    packs.full.store(true, Ordering::SeqCst);
    assert_eq!(
        vfs.run_gc(&no_grace()).unwrap_err().kind(),
        ErrorKind::NoSpace
    );
    packs.full.store(false, Ordering::SeqCst);
    assert!(vfs.failures().is_empty());
    let next = file(&vfs, "next", 3, 100);
    vfs.checkpoint().unwrap();
    assert_eq!(vfs.run_gc(&no_grace()).unwrap().compacted_packs_created, 1);
    assert_eq!(vfs.read(&root(), keep, 0, 1024).unwrap(), vec![1; 1024]);
    assert_eq!(vfs.read(&root(), next, 0, 100).unwrap(), vec![3; 100]);
}

#[test]
fn a_paused_upload_goes_on_later() {
    use nerofs_storage::object::remote_tier::DRAIN_BATCH_PACKS;
    let stack = GcStack::new(DATASET);
    let (vfs, bridge, _) = stack.open(None).unwrap();
    for i in 0..DRAIN_BATCH_PACKS + 3 {
        file(&vfs, &format!("f{i}"), u8::try_from(i).unwrap(), 100);
        vfs.checkpoint().unwrap();
    }
    let before = vfs.drained_lsn().unwrap();
    let r = vfs.drain_remote_until(&|| true).unwrap();
    assert!(!r.complete);
    assert_eq!((r.packs, r.drained), (DRAIN_BATCH_PACKS, before));
    let r = vfs.drain_remote_until(&|| true).unwrap();
    assert!(r.complete && r.drained > before);
    assert_eq!(r.packs, 3);
    assert_eq!(
        bridge.catalog().pack_ids().unwrap().len(),
        DRAIN_BATCH_PACKS + 3
    );
}

/// A store whose range reads wait until they are let go, and may then be refused.
#[derive(Debug)]
struct SlowStore {
    inner: SimRemote,
    gate: std::sync::Barrier,
    refuse: bool,
    reads: AtomicU64,
}

impl RemoteStore for SlowStore {
    fn caps(&self) -> remote::RemoteCaps {
        self.inner.caps()
    }
    fn put_object(
        &self,
        key: &str,
        body: &[u8],
        opts: PutOpts,
    ) -> nerofs_core::Result<remote::PutReceipt> {
        self.inner.put_object(key, body, opts)
    }
    fn get_range(&self, key: &str, start: u64, len: usize) -> nerofs_core::Result<Vec<u8>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.gate.wait();
        self.gate.wait();
        if self.refuse {
            return Err(nerofs_core::Error::new(
                ErrorKind::PermissionDenied,
                "access denied",
            ));
        }
        self.inner.get_range(key, start, len)
    }
    fn get_object(&self, key: &str) -> nerofs_core::Result<Vec<u8>> {
        self.inner.get_object(key)
    }
    fn head_object(&self, key: &str) -> nerofs_core::Result<remote::ObjectMeta> {
        self.inner.head_object(key)
    }
    fn delete_object(&self, key: &str) -> nerofs_core::Result<()> {
        self.inner.delete_object(key)
    }
    fn list_objects(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> nerofs_core::Result<Vec<remote::ObjectMeta>> {
        self.inner.list_objects(prefix, after, limit)
    }
    fn health(&self) -> remote::RemoteHealth {
        self.inner.health()
    }
}

#[test]
fn writers_do_not_wait_for_a_read_from_the_store() {
    // Without and with a change of the same file while its old content is on the way, and with a
    // store that takes its time to refuse the request.
    for (cut, refuse) in [(false, false), (true, false), (false, true)] {
        let stack = GcStack::new(DATASET);
        let (vfs, _, _) = stack.open(None).unwrap();
        let lost = file(&vfs, "lost", 1, 1024);
        vfs.drain_remote().unwrap();
        vfs.close().unwrap();
        for pid in stack.pack_backend.list_packs().unwrap() {
            stack.pack_backend.delete_pack_raw(pid).unwrap();
        }
        let store = Arc::new(SlowStore {
            inner: stack.remote.clone(),
            gate: std::sync::Barrier::new(2),
            refuse,
            reads: AtomicU64::new(0),
        });
        let (vfs, _, _) = stack.open_with(store.clone(), None).unwrap();
        thread::scope(|s| {
            let read = s.spawn(|| vfs.read(&root(), lost, 0, 1024));
            store.gate.wait();
            // This would hang for ever if the read held a lock that writers need.
            let other = file(&vfs, "other", 2, 1024);
            if cut {
                let set = SetAttr {
                    size: Some(0),
                    ..SetAttr::default()
                };
                vfs.setattr(&root(), lost, set).unwrap();
            }
            vfs.checkpoint().unwrap();
            assert_eq!(vfs.read(&root(), other, 0, 1).unwrap(), [2]);
            store.gate.wait();
            let got = read.join().unwrap();
            if refuse {
                assert_eq!(got.unwrap_err().kind(), ErrorKind::Unavailable);
            } else {
                // With the cut, which was over before the read was.
                assert_eq!(got.unwrap(), vec![1; if cut { 0 } else { 1024 }]);
            }
        });
        // Not asked again while writers wait.
        assert_eq!(store.reads.load(Ordering::SeqCst), 1);
        if refuse {
            continue;
        }
        let now = vfs.read(&root(), lost, 0, 1024).unwrap();
        assert_eq!(now.len(), if cut { 0 } else { 1024 });
    }
}

#[test]
fn an_unreadable_or_missing_pack_keeps_only_itself_from_collection() {
    for missing in [true, false] {
        let stack = GcStack::new(DATASET);
        let packs = HeldPacks::new(&stack);
        let vfs = packs.open(&stack);
        for i in 0..6 {
            file(&vfs, &format!("keep{i}"), i, 1024);
            file(&vfs, &format!("drop{i}"), 100 + i, 32 << 10);
            vfs.checkpoint().unwrap();
        }
        for i in 0..6 {
            vfs.unlink(&root(), ROOT, format!("drop{i}").as_bytes())
                .unwrap();
        }
        let first = packs.inner.list_packs().unwrap()[0];
        if missing {
            packs.inner.delete_pack_raw(first).unwrap();
        } else {
            packs.unreadable.store(first, Ordering::SeqCst);
        }
        let report = vfs.run_gc(&no_grace()).unwrap();
        assert_eq!(report.unreadable_local_packs, [first]);
        assert!(packs.used() < 50 << 10, "missing={missing}");
        assert!(vfs.failures().is_empty());
    }
}

#[test]
fn a_read_of_a_replaced_chunk_that_compaction_overtakes_is_repeated() {
    let stack = GcStack::new(DATASET);
    let packs = HeldPacks::new(&stack);
    let vfs = packs.open(&stack);
    file(&vfs, "keep", 5, 1024);
    let f = file(&vfs, "f", 7, 4096);
    vfs.checkpoint().unwrap();
    vfs.write(&root(), f, 0, &[8; 2048], Durability::LocalDurable)
        .unwrap();
    // Not checkpointed: the read starts from the old chunks.
    vfs.apply_pending().unwrap();
    thread::scope(|s| {
        let read = thread::Builder::new()
            .name("reader".to_owned())
            .spawn_scoped(s, || vfs.read(&root(), f, 0, 4096))
            .unwrap();
        packs.gate.wait();
        vfs.run_gc(&GcPolicy::default()).unwrap();
        packs.gate.wait();
        let got = read.join().unwrap().unwrap();
        assert_eq!(got, [vec![8; 2048], vec![7; 2048]].concat());
    });
}

#[test]
fn compaction_leaves_the_room_of_acknowledged_writes() {
    const DISK: u64 = 1_000_000;
    let stack = GcStack::new(DATASET);
    let packs = HeldPacks {
        disk: DISK,
        ..HeldPacks::new(&stack)
    };
    let vfs = packs.open(&stack);
    for i in 0..12 {
        file(&vfs, &format!("keep{i}"), i, 10_000);
        file(&vfs, &format!("drop{i}"), 100 + i, 30_000);
        vfs.checkpoint().unwrap();
    }
    for i in 0..12 {
        vfs.unlink(&root(), ROOT, format!("drop{i}").as_bytes())
            .unwrap();
    }
    vfs.checkpoint().unwrap();
    // Little more is free than the copy and the reserve take.
    let free = 125_000 + 125_000 / 16 + (64 << 10) + DISK / 16 + 20_000;
    let others = DISK - packs.used() - free;
    packs.others.store(others, Ordering::SeqCst);
    packs.hold_write.store(true, Ordering::SeqCst);
    let mut accepted = Vec::new();
    thread::scope(|s| {
        let gc = s.spawn(|| vfs.run_gc(&GcPolicy::default()));
        // The copy is about to be written.
        packs.gate.wait();
        for i in 0..4 {
            let name = format!("new{i}");
            let Ok(f) = vfs.create(&root(), ROOT, name.as_bytes(), 0o644) else {
                break;
            };
            let bytes = vec![200 + i; 31_000];
            if vfs
                .write(&root(), f.ino, 0, &bytes, Durability::LocalDurable)
                .is_ok()
            {
                accepted.push((f.ino, bytes));
            }
        }
        packs.gate.wait();
        gc.join().unwrap().unwrap();
    });
    assert!(accepted.len() < 4, "the test needs a disk that gets full");
    assert!(vfs.failures().is_empty(), "{:?}", vfs.failures());
    drop(vfs);
    let vfs = packs.open(&stack);
    for (ino, bytes) in accepted {
        assert_eq!(vfs.read(&root(), ino, 0, 31_000).unwrap(), bytes);
    }
}

/// A chunk that nothing refers to when the collection looks comes back, and when the collection deletes
/// only a snapshot refers to it.
#[test]
fn a_chunk_that_came_back_for_a_snapshot_survives_the_collection() {
    let stack = GcStack::new(DATASET);
    let packs = HeldPacks::new(&stack);
    let vfs = packs.open(&stack);
    file(&vfs, "keep", 1, 1024);
    file(&vfs, "drop", 2, 32 << 10);
    vfs.checkpoint().unwrap();
    vfs.unlink(&root(), ROOT, b"drop").unwrap();
    vfs.checkpoint().unwrap();
    packs.hold_write.store(true, Ordering::SeqCst);
    let (back, snapshot) = thread::scope(|s| {
        let gc = s.spawn(|| vfs.run_gc(&no_grace()));
        // It has decided, and is about to write the copy without the dropped chunks.
        packs.gate.wait();
        let back = file(&vfs, "back", 2, 32 << 10);
        let snapshot = vfs.create_snapshot("s").unwrap().snapshot_id;
        vfs.write(&root(), back, 0, &[3; 32 << 10], Durability::LocalDurable)
            .unwrap();
        packs.gate.wait();
        gc.join().unwrap().unwrap();
        (back, snapshot)
    });
    let read = |vfs: &Vfs<MemEngine, SimDir, ObjectData<HeldPacks>>| {
        let view = vfs.snapshot_view(snapshot).unwrap();
        assert_eq!(
            view.read(&root(), back, 0, 32 << 10).unwrap(),
            [2; 32 << 10]
        );
    };
    read(&vfs);
    // The next ones find it in the rows of the snapshot, also after a restart.
    vfs.run_gc(&no_grace()).unwrap();
    read(&vfs);
    vfs.close().unwrap();
    let vfs = packs.open(&stack);
    vfs.run_gc(&no_grace()).unwrap();
    read(&vfs);
}

#[test]
fn a_copy_left_by_a_crash_during_compaction_is_removed() {
    let mut stack = GcStack::new(DATASET);
    let (vfs, _, data) = stack.open(None).unwrap();
    let mut inos = Vec::new();
    for i in 0..4 {
        inos.push(file(&vfs, &format!("keep{i}"), i, 10 << 10));
    }
    file(&vfs, "drop", 99, 60 << 10);
    vfs.drain_remote().unwrap();
    vfs.unlink(&root(), ROOT, b"drop").unwrap();
    vfs.checkpoint().unwrap();
    // The server is killed while the compacted pack goes up to the store.
    let packs = data.tier().pack_ids().unwrap();
    let live = data.live_chunk_addresses().unwrap();
    data.stage_compacted_local_pack(&packs, &live)
        .unwrap()
        .compacted
        .unwrap();
    drop(vfs);
    let (vfs, _, data) = stack.crash_and_reopen(1, None).unwrap();
    for _ in 0..2 {
        vfs.run_gc(&no_grace()).unwrap();
        vfs.drain_remote().unwrap();
    }
    assert!(data.tier().used_bytes().unwrap() < 50 << 10);
    for (i, ino) in (0..).zip(inos) {
        assert_eq!(vfs.read(&root(), ino, 0, 1).unwrap(), [i]);
    }
}

#[test]
fn an_object_name_planted_in_the_store_stops_nothing() {
    for id in [u64::MAX - 2, u64::MAX - 1, u64::MAX] {
        let stack = GcStack::new(DATASET);
        let crypto = make_crypto(DATASET, 5);
        let (vfs, _, data) = stack.open(Some(Arc::clone(&crypto))).unwrap();
        mostly_dead(&vfs);
        let key = remote_object_key(DATASET, id);
        stack
            .remote
            .put_object(&key, b"x", PutOpts::default())
            .unwrap();
        vfs.run_gc(&no_grace()).unwrap();
        assert!(data.tier().used_bytes().unwrap() < 40 << 10);
        for i in 0..3 {
            file(&vfs, &format!("later{i}"), i, 1024);
            vfs.checkpoint().unwrap();
        }
        file(&vfs, "last", 9, 1024);
        drop(vfs);
        let (vfs, _, data) = stack.open(Some(crypto)).unwrap();
        assert!(vfs.failures().is_empty());
        assert!(data.tier().pack_ids().unwrap().iter().all(|&p| p < 1 << 32));
    }
}

#[test]
fn a_pack_whose_name_is_taken_in_the_store_gets_another_one() {
    let stack = GcStack::new(DATASET);
    let (vfs, bridge, data) = stack.open(Some(make_crypto(DATASET, 6))).unwrap();
    let mut inos = Vec::new();
    for i in 0..3 {
        inos.push(file(&vfs, &format!("f{i}"), i, 1024));
        vfs.checkpoint().unwrap();
    }
    let ids = data.tier().pack_ids().unwrap();
    // Left by uploads that were never committed, before the ids were given out again.
    for id in [ids[1], ids[2] + 1] {
        let key = remote_object_key(DATASET, id);
        stack
            .remote
            .put_object(&key, b"other", PutOpts::default())
            .unwrap();
    }
    let before = vfs.drained_lsn().unwrap();
    vfs.drain_remote().unwrap();
    assert!(vfs.drained_lsn().unwrap() > before);
    let stored = bridge.catalog().pack_ids().unwrap();
    assert_eq!(stored, vec![ids[0], ids[2], ids[2] + 2]);
    for (i, ino) in (0..).zip(inos) {
        assert_eq!(vfs.read(&root(), ino, 0, 1).unwrap(), [i]);
    }
}

#[test]
fn reads_without_the_lock_are_never_torn_or_stale() {
    const LEN: usize = 8192;
    let writes = if cfg!(debug_assertions) { 1500 } else { 20_000 };
    for encrypted in [false, true] {
        let stack = GcStack::new(DATASET);
        let crypto = encrypted.then(|| make_crypto(DATASET, 9));
        let (vfs, _, _) = stack.open(crypto).unwrap();
        let f = file(&vfs, "f", 0, LEN);
        file(&vfs, "other", 77, 2000);
        let acknowledged = AtomicU64::new(0);
        let done = AtomicBool::new(false);
        thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    while !done.load(Ordering::SeqCst) {
                        let least = acknowledged.load(Ordering::SeqCst);
                        let got = vfs.read(&root(), f, 0, LEN as u32).unwrap();
                        let Some((first, _)) = got.split_first_chunk::<8>() else {
                            continue; // cut to nothing just now
                        };
                        assert_eq!(got.len(), LEN);
                        assert!(got.chunks(8).all(|c| c == first), "torn");
                        assert!(u64::from_le_bytes(*first) >= least, "stale");
                    }
                });
            }
            s.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    vfs.run_gc(&no_grace()).unwrap();
                    vfs.drain_remote().unwrap();
                }
            });
            for v in 1..=writes {
                if v % 5 == 0 {
                    let cut = SetAttr {
                        size: Some(0),
                        ..SetAttr::default()
                    };
                    vfs.setattr(&root(), f, cut).unwrap();
                }
                let bytes = u64::to_le_bytes(v).repeat(LEN / 8);
                vfs.write(&root(), f, 0, &bytes, Durability::LocalDurable)
                    .unwrap();
                acknowledged.store(v, Ordering::SeqCst);
                if v % 3 == 0 {
                    vfs.apply_pending().unwrap();
                }
            }
            done.store(true, Ordering::SeqCst);
        });
        assert!(vfs.failures().is_empty());
    }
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
        .with_turns(Arc::clone(&stack.turns));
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
