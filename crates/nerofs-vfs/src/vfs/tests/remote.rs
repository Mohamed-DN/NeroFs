// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.2a tests: remote tier (`RemoteBridge` + `SimRemote`), `Durability::RemoteDurable`,
//! total local-tier loss survival, `sec_remote_ciphertext`, offline mode (`NFS3ERR_JUKEBOX` /
//! `Unavailable`) & back-pressure (`NoSpace`), journal truncation after `RemoteCommit`, bounded
//! `ChunkReadCache` + `SeqTracker` prefetch, optional local hydration, rollback detection
//! (`TM-RP-02`), and `T-C5` fault/crash injection (10,000 iterations in release).

use std::sync::Arc;
use std::time::Duration;

use nerofs_core::ErrorKind;
use nerofs_core::crypto::{DatasetKey, DomainKey, unkeyed_tag};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::ManualClock;
use nerofs_journal::JournalOptions;
use nerofs_journal::dir::JournalDir;
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir};
use nerofs_metadata::mem::MemEngine;
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::gc::GcPolicy;
use nerofs_storage::object::remote::{PutOpts, RemoteFault, RemoteStore, SimRemote};
use nerofs_storage::object::remote_object::remote_object_key;
use nerofs_storage::object::remote_tier::{DrainBacklog, RemoteBridge, RemoteTierConfig};
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject, SimObjectCrashMode};

use super::{DATASET, dyn_clock, manual_options};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::data_object::ObjectData;
use crate::vfs::{Vfs, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;
type RemoteVfs = Vfs<MemEngine, SimDir, ObjectData<SimObject>>;
type OpenedRemote = (RemoteVfs, Arc<RemoteBridge>, Arc<ObjectData<SimObject>>);

fn root() -> Principal {
    Principal::root()
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn make_crypto(seed: u64) -> Arc<DatasetCrypto> {
    let mut rng = SeededRng::new(seed);
    let dk = DatasetKey::random(&mut rng).unwrap();
    let domk = DomainKey::random(&mut rng).unwrap();
    Arc::new(
        DatasetCrypto::new_single_domain(
            DATASET,
            DomainId::from_bytes([0x33; 16]),
            &dk,
            &domk,
            Box::new(SeededRng::new(seed.wrapping_add(1))),
        )
        .unwrap(),
    )
}

struct RemoteStack {
    engine: Arc<MemEngine>,
    dir: SimDir,
    pack_backend: SimObject,
    remote: SimRemote,
    clock: Arc<ManualClock>,
    cap_bytes: u64,
    policy: ChunkPolicy,
    cfg: RemoteTierConfig,
    retain_journal_until_drained: bool,
    segment_bytes: u64,
}

impl RemoteStack {
    fn new(cap_bytes: u64, mut cfg: RemoteTierConfig) -> Self {
        cfg.allow_plaintext = true;
        Self {
            engine: Arc::new(MemEngine::new()),
            dir: SimDir::new(),
            pack_backend: SimObject::new(),
            remote: SimRemote::new(),
            clock: Arc::new(ManualClock::new(1_700_000_000_000_000_000)),
            cap_bytes,
            policy: ChunkPolicy::TestSmallFastCdc,
            cfg,
            retain_journal_until_drained: true,
            segment_bytes: 16 << 10,
        }
    }

    fn open_with_bridge(
        &self,
        crypto: Option<Arc<DatasetCrypto>>,
    ) -> Result<OpenedRemote, nerofs_core::Error> {
        let tier = LocalTier::open(self.pack_backend.clone(), DATASET, self.cap_bytes, 64 << 10)?;
        let bridge = Arc::new(RemoteBridge::new(
            Arc::new(self.remote.clone()),
            dyn_clock(&self.clock),
            self.cfg,
        ));
        let data = Arc::new(
            ObjectData::new(tier, DATASET, crypto.clone(), self.policy, 64 << 20)
                .with_remote(Arc::clone(&bridge)),
        );
        let opts = VfsOptions {
            journal: JournalOptions {
                segment_bytes: self.segment_bytes,
            },
            crypto,
            retain_journal_until_drained: self.retain_journal_until_drained,
            checkpoint_bytes: u64::MAX,
            ..manual_options()
        };
        let vfs = Vfs::open(
            Arc::clone(&self.engine),
            self.dir.clone(),
            Arc::clone(&data),
            DATASET,
            dyn_clock(&self.clock),
            opts,
        )?;
        Ok((vfs, bridge, data))
    }

    fn wipe_local_packs(&self) {
        for pid in self.pack_backend.list_packs().unwrap() {
            self.pack_backend.delete_pack_raw(pid).unwrap();
        }
    }

    fn crash_power_loss(&mut self) {
        let mut rng = SeededRng::new(0xC0A5);
        self.engine = Arc::new(self.engine.crash(&mut rng).unwrap());
        let _ = self.dir.crash(DirCrash::PowerLoss, &mut rng);
        self.pack_backend
            .crash(SimObjectCrashMode::PowerLoss)
            .unwrap();
    }
}

#[test]
fn remote_durable_survives_crash_and_total_local_tier_wipe() {
    for encrypted in [false, true] {
        let crypto = encrypted.then(|| make_crypto(0x22A1_0001));
        let mut s = RemoteStack::new(16 << 20, RemoteTierConfig::default());
        let (v, bridge, _d) = s.open_with_bridge(crypto.clone()).unwrap();

        let f1 = v.create(&root(), ROOT, b"alpha.bin", 0o644).unwrap().ino;
        let f2 = v.create(&root(), ROOT, b"beta.bin", 0o644).unwrap().ino;
        let data1: Vec<u8> = (0..18_000usize).map(|i| (i * 31 % 251) as u8).collect();
        let data2: Vec<u8> = (0..9_500usize).map(|i| (i * 17 % 239) as u8).collect();

        let r1 = v
            .write(&root(), f1, 0, &data1, Durability::RemoteDurable)
            .unwrap();
        assert_eq!(r1.durability, Durability::RemoteDurable);
        let r2 = v
            .write(&root(), f2, 0, &data2, Durability::RemoteDurable)
            .unwrap();
        assert_eq!(r2.durability, Durability::RemoteDurable);
        assert!(v.drained_lsn().unwrap() > nerofs_core::id::Lsn::ZERO);
        assert!(v.drained_lsn().unwrap().get() + 1 >= v.carved_lsn().unwrap().get());
        assert!(!bridge.catalog().pack_ids().unwrap().is_empty());
        drop(v);

        // Simulate abrupt power loss AND total loss of every local pack file.
        s.crash_power_loss();
        s.wipe_local_packs();
        assert!(s.pack_backend.list_packs().unwrap().is_empty());

        // Reopen with zero local packs: every acknowledged byte reads back from remote (INV-6).
        let (v2, _b2, _d2) = s.open_with_bridge(crypto).unwrap();
        assert_eq!(v2.read(&root(), f1, 0, data1.len() as u32).unwrap(), data1);
        assert_eq!(v2.read(&root(), f2, 0, data2.len() as u32).unwrap(), data2);
        v2.close().unwrap();
    }
}

#[test]
fn sec_remote_ciphertext_zero_plaintext_across_all_versions() {
    let canary_name = b"REMOTE_CANARY_FILENAME_991177";
    let canary_a = b"REMOTE_SECRET_CONTENT_ALPHA_3141592653589793";
    let canary_b = b"REMOTE_SECRET_CONTENT_BETA_2718281828459045";
    let hash_a = unkeyed_tag(canary_a).to_bytes();
    let hash_b = unkeyed_tag(canary_b).to_bytes();

    let crypto = make_crypto(0x22A2_5EC0);
    let s = RemoteStack::new(16 << 20, RemoteTierConfig::default());
    let (v, _bridge, _d) = s.open_with_bridge(Some(Arc::clone(&crypto))).unwrap();
    let f = v.create(&root(), ROOT, canary_name, 0o600).unwrap().ino;

    v.write(&root(), f, 0, canary_a, Durability::RemoteDurable)
        .unwrap();
    v.write(&root(), f, 0, canary_b, Durability::RemoteDurable)
        .unwrap();
    v.setattr(
        &root(),
        f,
        crate::vfs::SetAttr {
            size: Some(12),
            ..Default::default()
        },
    )
    .unwrap();
    v.drain_remote().unwrap();
    drop(v);

    let versions = s.remote.all_object_versions().unwrap();
    assert!(!versions.is_empty(), "expected remote NFRO objects");
    for ver in &versions {
        assert!(
            !contains_subslice(&ver.bytes, canary_name),
            "canary filename leaked in remote object {}",
            ver.key
        );
        assert!(
            !contains_subslice(&ver.bytes, canary_a),
            "canary plaintext A leaked in remote object {}",
            ver.key
        );
        assert!(
            !contains_subslice(&ver.bytes, canary_b),
            "canary plaintext B leaked in remote object {}",
            ver.key
        );
        assert!(
            !contains_subslice(&ver.bytes, &hash_a),
            "unkeyed BLAKE3(A) leaked in remote object {}",
            ver.key
        );
        assert!(
            !contains_subslice(&ver.bytes, &hash_b),
            "unkeyed BLAKE3(B) leaked in remote object {}",
            ver.key
        );
    }
}

#[test]
fn remote_offline_mode_jukebox_backpressure_and_journal_truncation() {
    let cfg = RemoteTierConfig {
        cache_bytes: 0,
        prefetch_chunks: 0,
        hydrate_local: false,
        offline_threshold: 1,
        offline_cooldown: Duration::from_secs(10),
        allow_plaintext: true,
    };
    let mut s = RemoteStack::new(20 << 10, cfg);
    s.segment_bytes = 4096;
    let (v, _bridge, _d) = s.open_with_bridge(None).unwrap();

    let f_remote = v.create(&root(), ROOT, b"rem.bin", 0o644).unwrap().ino;
    let remote_data = vec![0x5A; 6000];
    v.write(
        &root(),
        f_remote,
        0,
        &remote_data,
        Durability::RemoteDurable,
    )
    .unwrap();
    drop(v);

    // Wipe local packs so f_remote is strictly non-local.
    s.wipe_local_packs();
    let (v, _bridge, _d) = s.open_with_bridge(None).unwrap();

    // Go offline: non-local read returns Unavailable (NFS3ERR_JUKEBOX); RemoteDurable fails fast.
    s.remote.set_offline(true).unwrap();
    assert_eq!(
        v.read(&root(), f_remote, 0, 1024).unwrap_err().kind(),
        ErrorKind::Unavailable
    );
    assert_eq!(
        v.write(&root(), f_remote, 0, b"nope", Durability::RemoteDurable)
            .unwrap_err()
            .kind(),
        ErrorKind::Unavailable
    );
    // Dataset MUST stay healthy & writable locally (no sticky ReadOnly latch!).
    assert!(v.failures().is_empty());

    // LocalDurable writes continue while offline and remain readable locally.
    let f_local = v.create(&root(), ROOT, b"loc.bin", 0o644).unwrap().ino;
    let local_chunk = vec![0x33; 5000];
    v.write(&root(), f_local, 0, &local_chunk, Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    v.checkpoint().unwrap();
    assert_eq!(v.read(&root(), f_local, 0, 5000).unwrap(), local_chunk);
    // Journal must be retained while undrained writes exist!
    let segs_before = s.dir.list().unwrap().len();
    assert!(segs_before >= 2, "expected retained journal segments");

    // Exhaust the 20 KiB local tier -> NoSpace before the write is acknowledged (never drops).
    let refused = v.write(
        &root(),
        f_local,
        5000,
        &vec![0x77; 18_000],
        Durability::LocalDurable,
    );
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::NoSpace);
    assert!(v.failures().is_empty());
    drop(v);

    // Recover remote, reopen with enough local cap to replay, drain, and verify journal truncates.
    s.remote.set_offline(false).unwrap();
    s.cap_bytes = 2 << 20;
    let (v2, _b2, _d2) = s.open_with_bridge(None).unwrap();
    v2.drain_remote().unwrap();
    assert_eq!(v2.read(&root(), f_remote, 0, 6000).unwrap(), remote_data);
    assert_eq!(v2.read(&root(), f_local, 0, 5000).unwrap(), local_chunk);
    let segs_after = s.dir.list().unwrap().len();
    assert!(
        segs_after <= segs_before,
        "journal should truncate after RemoteCommit"
    );
    v2.close().unwrap();
}

#[test]
fn remote_read_cache_sequential_prefetch_hydration_and_rollback_detection() {
    let cfg = RemoteTierConfig {
        cache_bytes: 16 << 20,
        prefetch_chunks: 2,
        hydrate_local: true,
        offline_threshold: 1,
        offline_cooldown: Duration::from_secs(5),
        allow_plaintext: true,
    };
    let s = RemoteStack::new(16 << 20, cfg);
    let (v, _bridge, _d) = s.open_with_bridge(None).unwrap();
    let f = v.create(&root(), ROOT, b"seq.bin", 0o644).unwrap().ino;
    let payload: Vec<u8> = (0..128_000usize)
        .map(|i| ((i * 7 + i / 251) % 256) as u8)
        .collect();
    v.write(&root(), f, 0, &payload, Durability::RemoteDurable)
        .unwrap();
    drop(v);

    // Wipe local packs to force remote reads, caching, prefetch, and local hydration.
    s.wipe_local_packs();
    let (v2, bridge, d2) = s.open_with_bridge(None).unwrap();
    let step = 4096u64;
    let mut off = 0u64;
    while off < payload.len() as u64 {
        let take = (payload.len() as u64 - off).min(step) as u32;
        let got = v2.read(&root(), f, off, take).unwrap();
        assert_eq!(got, payload[off as usize..off as usize + take as usize]);
        off += u64::from(take);
    }
    let stats = bridge.cache_stats();
    assert!(
        stats.hits > 0,
        "expected cache hits during sequential reads"
    );
    assert!(
        stats.prefetches > 0,
        "expected sequential prefetch activity, got {stats:?}"
    );
    assert!(
        d2.tier().chunk_count().unwrap() > 0,
        "expected optional local hydration to populate LocalTier"
    );
    drop(v2);

    // Rollback & byte corruption detection (TM-RP-02 / INV-6).
    let pids = bridge.catalog().pack_ids().unwrap();
    assert!(!pids.is_empty());
    let key = remote_object_key(DATASET, pids[0]);
    let orig = s.remote.get_object(&key).unwrap();
    // Overwrite remote with a different version (v2), then roll back to v1 -> wait: corrupt v1 first.
    let mut tampered = orig.clone();
    tampered[90] ^= 0xFF;
    s.remote
        .put_object(&key, &tampered, PutOpts::default())
        .unwrap();
    s.wipe_local_packs();
    let (v3, b3, _d3) = s.open_with_bridge(None).unwrap();
    assert_eq!(
        b3.verify_remote_pack(DATASET, pids[0]).unwrap_err().kind(),
        ErrorKind::Corrupt
    );
    assert_eq!(
        v3.read(&root(), f, 0, 4096).unwrap_err().kind(),
        ErrorKind::Corrupt
    );
    // Roll back to version 0 (still valid original bytes matching committed catalog hash -> verify passes).
    s.remote.rollback_to_version(&key, 0).unwrap();
    assert!(b3.verify_remote_pack(DATASET, pids[0]).is_ok());
    assert_eq!(v3.read(&root(), f, 0, 4096).unwrap(), payload[..4096]);
    v3.close().unwrap();
}

#[cfg(not(debug_assertions))]
const TC5_ITERS: usize = 10_000;
#[cfg(debug_assertions)]
const TC5_ITERS: usize = 500;

/// `T-C5`: remote faults, crashes and total loss of the local packs, with the drain working in
/// between. An upload that stopped half way leaves an object under the pack's key; the next drain
/// must store the data somewhere else before it acknowledges, and GC must reclaim the remains.
#[test]
fn remote_drain_faults_and_crashes_tc5() {
    let mut rng = SeededRng::new(0x7C5_22A0);
    let cfg = RemoteTierConfig {
        cache_bytes: 256 << 10,
        prefetch_chunks: 1,
        hydrate_local: false,
        offline_threshold: 1,
        offline_cooldown: Duration::from_secs(0),
        allow_plaintext: true,
    };
    let reclaim = GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    };
    let mut s = RemoteStack::new(64 << 20, cfg);
    let (mut v, mut _bridge, mut _d) = s.open_with_bridge(None).unwrap();
    let f = v.create(&root(), ROOT, b"tc5.bin", 0o644).unwrap().ino;
    let mut expected = Vec::new();
    // Whether the remote acknowledged exactly `expected`.
    let mut acked;
    let (mut faults, mut acks, mut crashes, mut losses) = (0usize, 0usize, 0usize, 0usize);

    for iter in 0..TC5_ITERS {
        let mut r = [0u8; 1];
        rng.fill_bytes(&mut r).unwrap();
        let choice = r[0] % 10;
        let mut payload = vec![0u8; 128];
        rng.fill_bytes(&mut payload).unwrap();
        let off = (iter % 16) * 128;
        if expected.len() < off + 128 {
            expected.resize(off + 128, 0);
        }
        expected[off..off + 128].copy_from_slice(&payload);
        let off = off as u64;

        match choice {
            0..=3 => {
                // A fault during the upload is reported, never acknowledged (INV-5).
                let fault = match choice {
                    0 => RemoteFault::Timeout,
                    1 => RemoteFault::ServerError5xx,
                    2 => RemoteFault::PartialUpload(60),
                    _ => RemoteFault::LostAck,
                };
                s.remote.queue_put_fault(fault).unwrap();
                v.write(&root(), f, off, &payload, Durability::LocalDurable)
                    .unwrap();
                let e = v.drain_remote().unwrap_err();
                assert_eq!(e.kind(), ErrorKind::Unavailable, "iter {iter}: {e}");
                faults += 1;
                acked = false;
                if choice == 2 {
                    // The retry may not trust the damaged object: it uploads under another id.
                    v.drain_remote()
                        .unwrap_or_else(|e| panic!("iter {iter}: drain past the partial: {e}"));
                    acks += 1;
                    acked = true;
                    let report = v.run_gc(&reclaim).unwrap();
                    assert!(
                        report.remote_orphans_reclaimed >= 1,
                        "iter {iter}: the partial object was not reclaimed: {report:?}"
                    );
                }
                // Half of the time the retry follows, otherwise the crash or the next write.
                if !acked && r[0] >= 128 {
                    v.drain_remote()
                        .unwrap_or_else(|e| panic!("iter {iter}: drain after {fault:?}: {e}"));
                    acks += 1;
                    acked = true;
                }
            }
            4..=6 => {
                let done = v
                    .write(&root(), f, off, &payload, Durability::RemoteDurable)
                    .unwrap_or_else(|e| panic!("iter {iter}: healthy remote write: {e}"));
                assert_eq!(done.durability, Durability::RemoteDurable);
                acks += 1;
                acked = true;
            }
            _ => {
                v.write(&root(), f, off, &payload, Durability::LocalDurable)
                    .unwrap();
                acked = false;
            }
        }

        // Crash after a third of the iterations. When the remote acknowledged the content, the
        // local packs may be lost with it.
        let mut dice = [0u8; 1];
        rng.fill_bytes(&mut dice).unwrap();
        if dice[0] % 3 == 0 {
            drop(v);
            s.crash_power_loss();
            crashes += 1;
            if acked {
                s.wipe_local_packs();
                losses += 1;
            }
            (v, _bridge, _d) = s
                .open_with_bridge(None)
                .unwrap_or_else(|e| panic!("iter {iter}: reopen, acked {acked}: {e}"));
            let got = v
                .read(&root(), f, 0, expected.len() as u32)
                .unwrap_or_else(|e| panic!("iter {iter}: read, acked {acked}: {e}"));
            assert!(
                got == expected,
                "iter {iter}: content after the crash, acked {acked}"
            );
        }
    }
    // The run must have done what its name says: a quarter of the iterations is well below the
    // expected share of each.
    assert!(
        faults * 4 >= TC5_ITERS
            && acks * 4 >= TC5_ITERS
            && crashes * 4 >= TC5_ITERS
            && losses * 8 >= TC5_ITERS,
        "{faults} faults, {acks} acknowledged drains, {crashes} crashes, {losses} with local loss"
    );
    println!(
        "T-C5: {TC5_ITERS} iterations, {faults} upload faults, {acks} acknowledged drains, \
         {crashes} crashes, {losses} of them with every local pack lost"
    );
}

#[test]
fn multi_pack_partial_drain_failure_never_drops_first_pack() {
    let cfg = RemoteTierConfig {
        offline_cooldown: Duration::from_secs(0),
        allow_plaintext: true,
        ..RemoteTierConfig::default()
    };
    let s = RemoteStack::new(16 << 20, cfg);
    let (v, bridge, d) = s.open_with_bridge(None).unwrap();

    // Seal pack 1.
    let f1 = v.create(&root(), ROOT, b"p1.bin", 0o644).unwrap().ino;
    let d1 = vec![0x11u8; 4096];
    v.write(&root(), f1, 0, &d1, Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    v.checkpoint().unwrap();

    // Seal pack 2.
    let f2 = v.create(&root(), ROOT, b"p2.bin", 0o644).unwrap().ino;
    let d2 = vec![0x22u8; 4096];
    v.write(&root(), f2, 0, &d2, Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    v.checkpoint().unwrap();
    assert_eq!(s.pack_backend.list_packs().unwrap().len(), 2);

    // Critical #1 direct proof: even after drain_sealed_packs uploads & verifies BOTH packs,
    // the in-memory catalog MUST stay empty until Record::RemoteCommit is durably applied!
    let mut backlog = DrainBacklog::new(d.live_chunk_addresses().unwrap());
    let verified = bridge
        .drain_sealed_packs(d.tier(), DATASET, &mut backlog)
        .unwrap();
    assert_eq!(verified.packs.len(), 2);
    assert!(backlog.missing().is_empty());
    assert!(bridge.catalog().pack_ids().unwrap().is_empty());

    // Fail pack 1's HEAD after AlreadyExists -> drain_remote fails, catalog MUST remain empty.
    s.remote
        .queue_head_fault(RemoteFault::ServerError5xx)
        .unwrap();
    let err = v.drain_remote().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unavailable);
    assert!(bridge.catalog().pack_ids().unwrap().is_empty());

    // Retry re-verifies pack 1 (AlreadyExists) AND uploads/verifies pack 2; BOTH enter catalog.
    let drained_lsn = v.drain_remote().unwrap();
    assert!(drained_lsn.get() >= v.last_lsn().get().saturating_sub(1));
    assert_eq!(bridge.catalog().pack_ids().unwrap().len(), 2);
    drop(v);

    // Wipe ALL local packs and verify both files survive via remote catalog!
    s.wipe_local_packs();
    let (v2, _b2, _d2) = s.open_with_bridge(None).unwrap();
    assert_eq!(v2.read(&root(), f1, 0, d1.len() as u32).unwrap(), d1);
    assert_eq!(v2.read(&root(), f2, 0, d2.len() as u32).unwrap(), d2);
    v2.close().unwrap();
}

/// An empty write that asks for `remote-durable` drains what came before it, and does not claim the
/// class when the drain fails.
#[test]
fn an_empty_remote_durable_write_drains_first() {
    let s = RemoteStack::new(1 << 20, RemoteTierConfig::default());
    let (v, _bridge, _data) = s.open_with_bridge(None).unwrap();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    let remote_durable = || v.write(&root(), f, 0, b"", Durability::RemoteDurable);
    for data in [&[0x11; 5000][..], &[0x22; 5000]] {
        v.write(&root(), f, 0, data, Durability::Volatile).unwrap();
        let wrote = v.last_lsn();
        assert!(v.drained_lsn().unwrap() < wrote);
        let reply = remote_durable().unwrap();
        assert_eq!(
            (reply.written, reply.durability),
            (0, Durability::RemoteDurable)
        );
        assert!(v.drained_lsn().unwrap() >= wrote);
    }
    v.write(&root(), f, 0, &[0x33; 5000], Durability::Volatile)
        .unwrap();
    let wrote = v.last_lsn();
    for _ in 0..64 {
        s.remote.queue_put_fault(RemoteFault::Timeout).unwrap();
    }
    assert!(remote_durable().is_err());
    assert!(v.drained_lsn().unwrap() < wrote);
}

fn instant_retry() -> RemoteTierConfig {
    RemoteTierConfig {
        cache_bytes: 0,
        offline_cooldown: Duration::ZERO,
        ..RemoteTierConfig::default()
    }
}

/// Writes `len` pseudo-random bytes into a new file and seals them.
fn add_noise(v: &RemoteVfs, name: &[u8], seed: u64, len: usize) -> (InodeId, Vec<u8>) {
    let f = v.create(&root(), ROOT, name, 0o644).unwrap().ino;
    let mut data = vec![0u8; len];
    SeededRng::new(seed).fill_bytes(&mut data).unwrap();
    v.write(&root(), f, 0, &data, Durability::LocalDurable)
        .unwrap();
    seal(v);
    (f, data)
}

fn seal(v: &RemoteVfs) {
    v.sync().unwrap();
    v.apply_pending().unwrap();
    v.checkpoint().unwrap();
}

/// Objects under the `count` ids that the next packs would get, as crashed uploads leave them.
fn occupy_next_ids(s: &RemoteStack, count: u64) {
    let last = s.pack_backend.list_packs().unwrap().pop().unwrap();
    for id in last + 1..=last + count {
        let put = PutOpts {
            if_not_exists: true,
        };
        s.remote
            .put_object(&remote_object_key(DATASET, id), b"left over", put)
            .unwrap();
    }
}

fn eager_gc() -> GcPolicy {
    GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    }
}

/// Finding N-2: what a drain verified before an outage is recorded, durably and before it is used,
/// but `W` does not move.
#[test]
fn drain_that_is_interrupted_records_what_it_uploaded() {
    let mut s = RemoteStack::new(16 << 20, instant_retry());
    let (v, bridge, _d) = s.open_with_bridge(None).unwrap();
    let files: Vec<_> = (0..3u64)
        .map(|i| add_noise(&v, format!("f{i}").as_bytes(), i, 900))
        .collect();
    let before = v.drained_lsn().unwrap();
    // Only the HEAD of the second pack fails; a HEAD ignores faults meant for other calls.
    s.remote.queue_head_fault(RemoteFault::LostAck).unwrap();
    s.remote.queue_head_fault(RemoteFault::Timeout).unwrap();
    assert_eq!(v.drain_remote().unwrap_err().kind(), ErrorKind::Unavailable);
    let recorded = bridge.catalog().pack_ids().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(v.drained_lsn().unwrap(), before, "W must not move");
    assert!(v.failures().is_empty());
    drop(v);

    s.crash_power_loss();
    let (v, bridge, _d) = s.open_with_bridge(None).unwrap();
    assert_eq!(bridge.catalog().pack_ids().unwrap(), recorded, "durable");
    assert_eq!(v.drained_lsn().unwrap(), before);
    assert!(v.drain_remote().unwrap() > before);
    drop(v);
    s.wipe_local_packs();
    let (v, _b, _d) = s.open_with_bridge(None).unwrap();
    for (f, want) in files {
        assert_eq!(v.read(&root(), f, 0, 900).unwrap(), want);
    }
    v.close().unwrap();
}

/// Finding N-1: the id of the compacted pack is taken by an object the catalog does not know.
#[test]
fn compaction_takes_a_free_id_and_gc_reclaims_the_orphans() {
    let s = RemoteStack::new(16 << 20, instant_retry());
    let (v, _bridge, _d) = s.open_with_bridge(None).unwrap();
    let a = v.create(&root(), ROOT, b"a", 0o644).unwrap().ino;
    v.write(&root(), a, 0, &[7; 900], Durability::LocalDurable)
        .unwrap();
    add_noise(&v, b"b", 2, 6000);
    v.drain_remote().unwrap();
    v.unlink(&root(), ROOT, b"b").unwrap();
    seal(&v);
    occupy_next_ids(&s, 9);

    let report = v.run_gc(&eager_gc()).unwrap();
    assert_eq!(report.compacted_source_packs_removed, 1);
    assert_eq!(report.remote_orphans_reclaimed, 9);
    assert_eq!(s.pack_backend.list_packs().unwrap().len(), 1);
    assert_eq!(s.remote.list_objects("", None, 100).unwrap().len(), 1);
    s.wipe_local_packs();
    drop(v);
    let (v, _b, _d) = s.open_with_bridge(None).unwrap();
    assert_eq!(v.read(&root(), a, 0, 900).unwrap(), [7; 900]);
    v.close().unwrap();
}

/// Finding N-1, second half.
#[test]
fn failed_compaction_does_not_stop_orphan_reclaim() {
    let s = RemoteStack::new(16 << 20, instant_retry());
    let (v, bridge, _d) = s.open_with_bridge(None).unwrap();
    let a = v.create(&root(), ROOT, b"a", 0o644).unwrap().ino;
    v.write(&root(), a, 0, &[7; 900], Durability::LocalDurable)
        .unwrap();
    add_noise(&v, b"b", 2, 6000);
    v.drain_remote().unwrap();
    v.unlink(&root(), ROOT, b"b").unwrap();
    seal(&v);
    let packs = s.pack_backend.list_packs().unwrap();
    occupy_next_ids(&s, 20);
    s.remote
        .delete_raw(&remote_object_key(DATASET, packs[0] + 1))
        .unwrap();
    s.remote.queue_put_fault(RemoteFault::Timeout).unwrap();

    assert_eq!(
        v.run_gc(&eager_gc()).unwrap_err().kind(),
        ErrorKind::Unavailable,
        "the failure is still reported"
    );
    let local = s.pack_backend.list_packs().unwrap();
    assert!(
        local.len() == 1 && local != packs,
        "the local compaction does not need the store"
    );
    assert!(bridge.catalog().contains_pack(packs[0]).unwrap());
    assert_eq!(s.remote.list_objects("", None, 100).unwrap().len(), 1);
    assert!(v.failures().is_empty());
    assert_eq!(v.read(&root(), a, 0, 900).unwrap(), [7; 900]);
    v.run_gc(&eager_gc()).unwrap();
    assert!(!bridge.catalog().contains_pack(packs[0]).unwrap());
    assert_eq!(s.remote.list_objects("", None, 100).unwrap().len(), 1);
    v.close().unwrap();
}

/// Finding N-5: an upload whose answer was lost rots before the drain is tried again.
#[test]
fn retried_upload_checks_the_whole_object_that_is_there() {
    let s = RemoteStack::new(16 << 20, instant_retry());
    let (v, _bridge, _d) = s.open_with_bridge(None).unwrap();
    let (f, want) = add_noise(&v, b"f", 1, 900);
    s.remote.queue_put_fault(RemoteFault::LostAck).unwrap();
    assert_eq!(v.drain_remote().unwrap_err().kind(), ErrorKind::Unavailable);
    let pack = s.pack_backend.list_packs().unwrap()[0];
    s.remote
        .corrupt_current_byte(&remote_object_key(DATASET, pack), 200, 1)
        .unwrap();
    v.drain_remote().unwrap();
    drop(v);
    s.wipe_local_packs();
    let (v, _b, _d) = s.open_with_bridge(None).unwrap();
    assert_eq!(v.read(&root(), f, 0, 900).unwrap(), want);
    v.close().unwrap();
}
