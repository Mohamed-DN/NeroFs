// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.1c tests: Virtual Object Mode data plane (`ObjectData<SimObject>`), `INV-3`/`INV-4`/`INV-6`,
//! `T-K1` corruption-injection smoke, bounded `LocalTier` back-pressure (`NoSpace`), 3 recovery
//! cursors (`applied`/`K`/`V`) & journal retirement floor `min(K, V)`, zero-plaintext canary scan,
//! `Q2-30` carve fresh-salt re-chunking, and `T-P1`/`T-C1` property/crash checks.

use std::sync::Arc;

use nerofs_core::ErrorKind;
use nerofs_core::crypto::{DatasetKey, DomainKey, HEADER_LEN, parse_header, unkeyed_tag};
use nerofs_core::durability::Durability;
use nerofs_core::id::{ChunkAddress, DomainId, InodeId, Lsn};
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_core::time::ManualClock;
use nerofs_journal::dir::{JournalDir, JournalFile};
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::schema::{
    PREFIX_MANIFEST, carved_key, checkpoint_key, decode_carved_lsn, decode_data_lsn,
    encode_carved_lsn, encode_data_lsn, manifest_key,
};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::manifest::{ExtentKind, Manifest};
use nerofs_storage::object::pack::{PACK_FOOTER_LEN, parse_pack_footer};
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject, SimObjectCrashMode};

use super::{DATASET, dyn_clock, manual_options, model_state, run_vfs, vfs_state};
use crate::crypto::DatasetCrypto;
use crate::data_object::ObjectData;
use crate::model::{self, Model, Outcome};
use crate::vfs::{KeyStoreHandle, SetAttr, Vfs, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;
pub(super) type ObjVfs = Vfs<MemEngine, SimDir, ObjectData<SimObject>>;

fn root() -> Principal {
    Principal::root()
}

pub(super) fn make_crypto(seed: u64) -> Arc<DatasetCrypto> {
    let mut rng = SeededRng::new(seed);
    let dk = DatasetKey::random(&mut rng).unwrap();
    let domk = DomainKey::random(&mut rng).unwrap();
    Arc::new(
        DatasetCrypto::new_single_domain(
            DATASET,
            DomainId::from_bytes([0x21; 16]),
            &dk,
            &domk,
            Box::new(SeededRng::new(seed.wrapping_add(1))),
        )
        .unwrap(),
    )
}

pub(super) struct ObjStack {
    pub(super) engine: Arc<MemEngine>,
    pub(super) dir: SimDir,
    pub(super) pack_backend: SimObject,
    pub(super) clock: Arc<ManualClock>,
    cap_bytes: u64,
    policy: ChunkPolicy,
}

impl ObjStack {
    pub(super) fn new(cap_bytes: u64, policy: ChunkPolicy) -> Self {
        Self {
            engine: Arc::new(MemEngine::new()),
            dir: SimDir::new(),
            pack_backend: SimObject::new(),
            clock: Arc::new(ManualClock::new(1_700_000_000_000_000_000)),
            cap_bytes,
            policy,
        }
    }

    fn open(
        &self,
        crypto: Option<Arc<DatasetCrypto>>,
        checkpoint_bytes: u64,
    ) -> Result<ObjVfs, nerofs_core::Error> {
        self.open_with_cap(crypto, checkpoint_bytes, self.cap_bytes)
    }

    fn open_with_cap(
        &self,
        crypto: Option<Arc<DatasetCrypto>>,
        checkpoint_bytes: u64,
        cap_bytes: u64,
    ) -> Result<ObjVfs, nerofs_core::Error> {
        let tier = LocalTier::open(self.pack_backend.clone(), DATASET, cap_bytes, 64 << 10)?;
        let data = Arc::new(ObjectData::new(
            tier,
            DATASET,
            crypto.clone(),
            self.policy,
            1 << 30,
        ));
        let opts = VfsOptions {
            crypto,
            checkpoint_bytes,
            ..manual_options()
        };
        Vfs::open(
            Arc::clone(&self.engine),
            self.dir.clone(),
            data,
            DATASET,
            dyn_clock(&self.clock),
            opts,
        )
    }

    pub(super) fn open_with_data(
        &self,
        crypto: Option<Arc<DatasetCrypto>>,
        checkpoint_bytes: u64,
    ) -> Result<(ObjVfs, Arc<ObjectData<SimObject>>), nerofs_core::Error> {
        self.open_with_keys(crypto, None, checkpoint_bytes)
    }

    pub(super) fn open_with_keys(
        &self,
        crypto: Option<Arc<DatasetCrypto>>,
        key_store: Option<KeyStoreHandle>,
        checkpoint_bytes: u64,
    ) -> Result<(ObjVfs, Arc<ObjectData<SimObject>>), nerofs_core::Error> {
        self.open_with(VfsOptions {
            crypto,
            key_store,
            checkpoint_bytes,
            ..manual_options()
        })
    }

    pub(super) fn open_with(
        &self,
        opts: VfsOptions,
    ) -> Result<(ObjVfs, Arc<ObjectData<SimObject>>), nerofs_core::Error> {
        let data = Arc::new(self.data(opts.crypto.clone())?);
        Ok((self.open_on(Arc::clone(&data), opts)?, data))
    }

    /// The object store of the dataset with these keys.
    pub(super) fn data(
        &self,
        crypto: Option<Arc<DatasetCrypto>>,
    ) -> Result<ObjectData<SimObject>, nerofs_core::Error> {
        let tier = LocalTier::open(self.pack_backend.clone(), DATASET, self.cap_bytes, 64 << 10)?;
        Ok(ObjectData::new(tier, DATASET, crypto, self.policy, 1 << 30))
    }

    pub(super) fn open_on(
        &self,
        data: Arc<ObjectData<SimObject>>,
        opts: VfsOptions,
    ) -> Result<ObjVfs, nerofs_core::Error> {
        Vfs::open(
            Arc::clone(&self.engine),
            self.dir.clone(),
            data,
            DATASET,
            dyn_clock(&self.clock),
            opts,
        )
    }

    pub(super) fn crash(&mut self, power: bool, rng: &mut SeededRng) {
        self.engine = Arc::new(self.engine.crash(rng).unwrap());
        self.dir
            .crash(
                if power {
                    DirCrash::PowerLoss
                } else {
                    DirCrash::ProcessKill
                },
                rng,
            )
            .unwrap();
        self.pack_backend
            .crash(if power {
                SimObjectCrashMode::PowerLoss
            } else {
                SimObjectCrashMode::ProcessKill
            })
            .unwrap();
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn object_v2_matches_reference_model_property() {
    let cases = super::env_count("NEROFS_OBJ_PROPTEST_CASES", 24);
    let ops = super::env_count("NEROFS_OBJ_PROPTEST_OPS", 55);
    let base = super::env_count("NEROFS_OBJ_PROPTEST_SEED", 0);
    for encrypted in [false, true] {
        for seed in base..base + cases {
            let crypto = encrypted.then(|| make_crypto(seed + 10));
            let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
            let v = s.open(crypto.clone(), 4096).unwrap();
            let mut m = Model::new(&*s.clock);
            let mut rng = SeededRng::new(seed.wrapping_add(0x21C_0001));
            for step in 0..ops {
                let call = model::generate_call(&mut rng, &m);
                let want = model::apply(&mut m, &call, &*s.clock);
                if want == Outcome::ModelLimit {
                    break;
                }
                let got = run_vfs(&v, &call);
                assert_eq!(
                    got, want,
                    "enc={encrypted} seed={seed} step={step}: {call:?}"
                );
                if step % 9 == 0 {
                    let _ = v.apply_pending();
                }
                if step % 19 == 0 {
                    let _ = v.checkpoint();
                }
            }
            v.sync().unwrap();
            v.apply_pending().unwrap();
            let st_before = vfs_state(&v).unwrap();
            assert_eq!(st_before, model_state(&m), "enc={encrypted} seed={seed}");
            v.close().unwrap();

            let v2 = s.open(crypto, 4096).unwrap();
            assert_eq!(
                vfs_state(&v2).unwrap(),
                st_before,
                "reopen enc={encrypted} seed={seed}"
            );
            v2.close().unwrap();
        }
    }
}

#[test]
fn object_v2_crash_recovery_sweep() {
    let rounds = super::env_count("NEROFS_OBJ_CRASH_ROUNDS", 24);
    for encrypted in [false, true] {
        for seed in 0..rounds {
            let crypto = encrypted.then(|| make_crypto(seed + 0x5500));
            let mut s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
            let v = s.open(crypto.clone(), 2048).unwrap();
            let mut m = Model::new(&*s.clock);
            let mut rng = SeededRng::new(seed.wrapping_add(0x21C_C000));
            for step in 0..35 {
                let call = model::generate_call(&mut rng, &m);
                let want = model::apply(&mut m, &call, &*s.clock);
                if want == Outcome::ModelLimit {
                    break;
                }
                let got = run_vfs(&v, &call);
                assert_eq!(got, want, "enc={encrypted} seed={seed} step={step}");
                if step % 5 == 0 {
                    v.apply_pending().unwrap();
                }
                if step % 11 == 0 {
                    v.checkpoint().unwrap();
                }
            }
            // Guarantee durable log reflects everything acknowledged before simulating crash.
            v.sync().unwrap();
            v.apply_pending().unwrap();
            let expected = vfs_state(&v).unwrap();
            drop(v);

            let power = seed % 2 == 0;
            s.crash(power, &mut rng);
            let v2 = s.open(crypto, 2048).unwrap();
            assert_eq!(
                vfs_state(&v2).unwrap(),
                expected,
                "crash recovery mismatch enc={encrypted} seed={seed} power={power}"
            );
            v2.close().unwrap();
        }
    }
}

#[test]
fn object_inv3_explicit_holes_and_unproven_range_refusal() {
    let crypto = make_crypto(0x333);
    let s = ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc);
    let (v, data) = s
        .open_with_data(Some(Arc::clone(&crypto)), u64::MAX)
        .unwrap();
    let f = v.create(&root(), ROOT, b"sparse.bin", 0o644).unwrap().ino;
    v.write(&root(), f, 10_000, b"after-hole", Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    v.checkpoint().unwrap();

    let m = data.committed_manifest(f).unwrap().unwrap();
    assert_eq!(m.extents.len(), 2);
    assert_eq!(m.extents[0].kind, ExtentKind::Hole);
    assert_eq!(m.extents[0].plain_len, 10_000);
    let mut want = vec![0u8; 10_000];
    want.extend_from_slice(b"after-hole");
    assert_eq!(v.read(&root(), f, 0, 10_020).unwrap(), want);

    // Extend via truncate -> explicit trailing hole.
    v.setattr(
        &root(),
        f,
        SetAttr {
            size: Some(20_000),
            ..SetAttr::default()
        },
    )
    .unwrap();
    v.apply_pending().unwrap();
    v.checkpoint().unwrap();
    let m2 = data.committed_manifest(f).unwrap().unwrap();
    assert_eq!(m2.file_size, 20_000);
    assert_eq!(m2.extents.len(), 3);
    assert_eq!(m2.extents[2].kind, ExtentKind::Hole);
    assert_eq!(v.read(&root(), f, 19_990, 20).unwrap(), vec![0u8; 10]);
    v.close().unwrap();

    // Tamper the persisted manifest so its extent is gone / corrupt -> open refuses (never zeros).
    let bad_key = manifest_key(f, 0);
    {
        let mut w = s.engine.write().unwrap();
        let mut raw = w.get(&bad_key).unwrap().unwrap();
        raw[0] ^= 0xFF;
        w.put(&bad_key, &raw).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
    }
    assert_eq!(
        s.open(Some(crypto), u64::MAX).unwrap_err().kind(),
        ErrorKind::Corrupt
    );
}

#[test]
fn object_tk1_corruption_injection_smoke() {
    let crypto = make_crypto(0x7011);
    let payload = b"TK1_VERIFIED_OBJECT_PAYLOAD_0123456789ABCDEF".to_vec();

    // Helper: create a sealed encrypted object dataset with one file and return (stack, ino, pack_id, addr).
    let setup = || {
        let s = ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc);
        let (v, data) = s
            .open_with_data(Some(Arc::clone(&crypto)), u64::MAX)
            .unwrap();
        let f = v.create(&root(), ROOT, b"victim.dat", 0o600).unwrap().ino;
        v.write(&root(), f, 0, &payload, Durability::LocalDurable)
            .unwrap();
        v.close().unwrap();
        let pids = s.pack_backend.list_packs().unwrap();
        assert_eq!(pids.len(), 1);
        let m = data.committed_manifest(f).unwrap().unwrap();
        let addr = match m.extents[0].kind {
            ExtentKind::Chunk { address, .. } => address,
            ExtentKind::Hole | ExtentKind::Slice { .. } => panic!("expected chunk extent"),
        };
        (s, f, pids[0], addr, m)
    };

    // 1. Pack header bit flip -> Corrupt on open.
    {
        let (s, _, pid, _, _) = setup();
        s.pack_backend.corrupt_pack_byte(pid, 10, 0x01).unwrap();
        assert_eq!(
            s.open(Some(Arc::clone(&crypto)), u64::MAX)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
    }
    // 2. Pack index bit flip -> Corrupt on open.
    {
        let (s, _, pid, _, _) = setup();
        let raw = s.pack_backend.read_pack(pid).unwrap();
        let ftr = parse_pack_footer(&raw).unwrap();
        s.pack_backend
            .corrupt_pack_byte(pid, ftr.index_offset as usize + 5, 0x01)
            .unwrap();
        assert_eq!(
            s.open(Some(Arc::clone(&crypto)), u64::MAX)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
    }
    // 3. Pack footer bit flip -> Corrupt on open.
    {
        let (s, _, pid, _, _) = setup();
        let raw = s.pack_backend.read_pack(pid).unwrap();
        s.pack_backend
            .corrupt_pack_byte(pid, raw.len() - 1, 0x80)
            .unwrap();
        assert_eq!(
            s.open(Some(Arc::clone(&crypto)), u64::MAX)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
    }
    // 4. Chunk envelope bit flip -> detected on read (fail closed, zero unverified bytes).
    {
        let (s, f, pid, _, _) = setup();
        let v = s.open(Some(Arc::clone(&crypto)), u64::MAX).unwrap();
        s.pack_backend.corrupt_pack_byte(pid, 90, 0x04).unwrap();
        assert_eq!(
            v.read(&root(), f, 0, 64).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
    }
    // 5. Truncated pack -> Corrupt on open.
    {
        let (s, _, pid, _, _) = setup();
        let raw = s.pack_backend.read_pack(pid).unwrap();
        s.pack_backend
            .truncate_pack(pid, raw.len() - PACK_FOOTER_LEN / 2)
            .unwrap();
        assert_eq!(
            s.open(Some(Arc::clone(&crypto)), u64::MAX)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
    }
    // 6. Deleted pack -> read fails closed with Corrupt (never zeros).
    {
        let (s, f, pid, _, _) = setup();
        let v = s.open(Some(Arc::clone(&crypto)), u64::MAX).unwrap();
        s.pack_backend.delete_pack_raw(pid).unwrap();
        assert_eq!(
            v.read(&root(), f, 0, 64).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
    }
    // 7. Manifest NFMV bit flip -> Corrupt on open.
    {
        let (s, f, _, _, _) = setup();
        let key = manifest_key(f, 0);
        let mut w = s.engine.write().unwrap();
        let mut bytes = w.get(&key).unwrap().unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        w.put(&key, &bytes).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
        assert_eq!(
            s.open(Some(Arc::clone(&crypto)), u64::MAX)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
    }
    // 8. Manifest Merkle root flip (unencrypted) -> Corrupt on open.
    {
        let s = ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc);
        let v = s.open(None, u64::MAX).unwrap();
        let f = v.create(&root(), ROOT, b"plain.dat", 0o644).unwrap().ino;
        v.write(&root(), f, 0, &payload, Durability::LocalDurable)
            .unwrap();
        v.close().unwrap();
        let key = manifest_key(f, 0);
        let mut w = s.engine.write().unwrap();
        let mut bytes = w.get(&key).unwrap().unwrap();
        bytes[60] ^= 0x01;
        w.put(&key, &bytes).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
        assert_eq!(
            s.open(None, u64::MAX).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
    }
    // 9. Swapped chunk address/tag in manifest -> Corrupt on read.
    {
        let (s, f, _, _addr, mut m) = setup();
        if let Some(ext) = m.extents.first_mut()
            && let ExtentKind::Chunk { tag, .. } = &mut ext.kind
        {
            *tag = nerofs_core::id::KeyedTag::from_bytes([0xEE; 32]);
        }
        let plain = m.encode();
        let kv_key = manifest_key(f, 0);
        let sealed = crypto
            .with_rng(|rng| {
                nerofs_metadata::schema::seal_meta_value(
                    crypto.dataset_subkeys(),
                    crypto.dataset_id(),
                    &kv_key,
                    &plain,
                    rng,
                )
            })
            .unwrap();
        {
            let mut w = s.engine.write().unwrap();
            w.put(&kv_key, &sealed).unwrap();
            w.commit(Commit::Checkpoint).unwrap();
        }
        let v = s.open(Some(crypto), u64::MAX).unwrap();
        assert_eq!(
            v.read(&root(), f, 0, 64).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
    }
    // Unused import check helper.
    let _ = ChunkAddress::from_bytes([0; 32]);
    let _ = Manifest::decode;
}

#[test]
fn object_local_tier_capacity_backpressure_nospace() {
    let s = ObjStack::new(2048, ChunkPolicy::TestSmallFastCdc);
    let v = s.open(None, u64::MAX).unwrap();
    let f = v.create(&root(), ROOT, b"cap.bin", 0o644).unwrap().ino;
    v.write(&root(), f, 0, &[0x41; 1024], Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    v.checkpoint().unwrap();

    // Writing another 4 KiB exceeds the 2 KiB local tier budget -> applier refuses with NoSpace (never dropped).
    v.write(&root(), f, 1024, &[0x42; 4096], Durability::LocalDurable)
        .unwrap();
    let err = v.apply_pending().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NoSpace);
    drop(v);

    // Reopening with the same 2 KiB cap refuses recovery with NoSpace (never drops the journaled write).
    assert_eq!(
        s.open(None, u64::MAX).unwrap_err().kind(),
        ErrorKind::NoSpace
    );

    // Reopening with sufficient capacity replays cleanly and preserves both committed and journaled bytes.
    let v2 = s.open_with_cap(None, u64::MAX, 16 << 10).unwrap();
    assert_eq!(v2.read(&root(), f, 0, 1024).unwrap(), vec![0x41; 1024]);
    assert_eq!(v2.read(&root(), f, 1024, 4096).unwrap(), vec![0x42; 4096]);
    v2.close().unwrap();
}

#[test]
fn object_three_cursors_and_journal_retirement_min_k_v() {
    let s = ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = s.open(None, u64::MAX).unwrap();
    let f = v.create(&root(), ROOT, b"cur.bin", 0o644).unwrap().ino;
    for i in 0..8u64 {
        v.write(
            &root(),
            f,
            i * 4000,
            &vec![i as u8 + 1; 4000],
            Durability::LocalDurable,
        )
        .unwrap();
    }
    v.apply_pending().unwrap();
    v.checkpoint().unwrap();
    let applied = v.applied_lsn().unwrap();
    let carved = v.carved_lsn().unwrap();
    assert_eq!(carved, applied);

    // Check K and V are both persisted identically in the metadata engine.
    let r = s.engine.read().unwrap();
    assert_eq!(
        decode_data_lsn(&r.get(&checkpoint_key()).unwrap().unwrap()).unwrap(),
        applied
    );
    assert_eq!(
        decode_carved_lsn(&r.get(&carved_key()).unwrap().unwrap()).unwrap(),
        applied
    );
    drop(r);
    drop(v);

    // Simulate a state where V lags behind K (e.g. V = 1, K = applied) while journal still has records from 1.
    // Reopen must replay from min(K, V) + 1 = 2 and bring V back up to applied cleanly!
    {
        let mut w = s.engine.write().unwrap();
        w.put(&checkpoint_key(), &encode_data_lsn(applied)).unwrap();
        w.put(&carved_key(), &encode_carved_lsn(Lsn::new(1)))
            .unwrap();
        w.commit(Commit::Checkpoint).unwrap();
    }
    let res = s.open(None, u64::MAX);
    match res {
        Ok(v2) => {
            assert_eq!(v2.carved_lsn().unwrap(), v2.applied_lsn().unwrap());
            assert_eq!(v2.read(&root(), f, 0, 4000).unwrap(), vec![1u8; 4000]);
            v2.close().unwrap();
        }
        Err(e) => {
            // If earlier segments were already retired past LSN 2, open MUST refuse with Corrupt!
            assert_eq!(e.kind(), ErrorKind::Corrupt, "unexpected error: {e}");
        }
    }
}

#[test]
fn object_encrypted_zero_plaintext_and_q230_fresh_salts() {
    let canary_name = b"OBJ_CANARY_FILENAME_884422";
    let canary_data = b"OBJ_ULTRA_SECRET_CANARY_CONTENT_2718281828459045";
    let canary_hash = unkeyed_tag(canary_data).to_bytes();

    let crypto = make_crypto(0x21C_5A17);
    let s = ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = s.open(Some(Arc::clone(&crypto)), u64::MAX).unwrap();
    let f = v.create(&root(), ROOT, canary_name, 0o600).unwrap().ino;
    v.write(&root(), f, 0, canary_data, Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    v.sync().unwrap();

    fn collect_envelope_salts(raw: &[u8]) -> Vec<[u8; 32]> {
        let mut salts = Vec::new();
        for (idx, win) in raw.windows(4).enumerate() {
            if win == b"NFCE"
                && let Some(len_bytes) = raw.get(idx + 80..idx + HEADER_LEN)
            {
                let stored_len =
                    u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]])
                        as usize;
                if let Some(end) = idx
                    .checked_add(HEADER_LEN)
                    .and_then(|n| n.checked_add(stored_len))
                    && let Some(env) = raw.get(idx..end)
                    && let Ok(hdr) = parse_header(env)
                {
                    salts.push(hdr.salt);
                }
            }
        }
        salts
    }

    // Capture the journal WRITE envelope salt BEFORE checkpoint retires the segment.
    let mut journal_salts = Vec::new();
    for seg in s.dir.list().unwrap() {
        let raw = s.dir.open(&seg).unwrap().read_all().unwrap();
        journal_salts.extend(collect_envelope_salts(&raw));
        assert!(!contains_subslice(&raw, canary_name));
        assert!(!contains_subslice(&raw, canary_data));
        assert!(!contains_subslice(&raw, &canary_hash));
    }
    assert!(
        !journal_salts.is_empty(),
        "expected encrypted NFCE envelope in journal"
    );

    // Now checkpoint (triggers Q2-30 carve re-chunk & re-encrypt into fresh pack envelopes).
    v.checkpoint().unwrap();

    // Scan all raw pack files: zero plaintext, zero unkeyed hash, and FRESH salts vs journal.
    let mut pack_salts = Vec::new();
    for pid in s.pack_backend.list_packs().unwrap() {
        let raw = s.pack_backend.read_pack(pid).unwrap();
        assert!(!contains_subslice(&raw, canary_name));
        assert!(!contains_subslice(&raw, canary_data));
        assert!(!contains_subslice(&raw, &canary_hash));
        pack_salts.extend(collect_envelope_salts(&raw));
    }
    assert!(!pack_salts.is_empty(), "expected carved NFCE chunk in pack");
    for ps in &pack_salts {
        assert!(
            !journal_salts.contains(ps),
            "Q2-30: carved pack chunk must use a fresh 32-byte salt distinct from journal NFCE"
        );
    }

    // Scan all raw metadata M entries: zero plaintext, zero unkeyed hash.
    let rows = s
        .engine
        .read()
        .unwrap()
        .range(
            std::ops::Bound::Included(&[PREFIX_MANIFEST][..]),
            std::ops::Bound::Excluded(&[PREFIX_MANIFEST + 1][..]),
            usize::MAX,
        )
        .unwrap();
    assert_eq!(rows.len(), 1);
    for (k, val) in &rows {
        assert!(!contains_subslice(k, canary_data));
        assert!(!contains_subslice(val, canary_data));
        assert!(!contains_subslice(val, &canary_hash));
    }
    assert_eq!(v.read(&root(), f, 0, 128).unwrap(), canary_data);
    v.close().unwrap();
}
