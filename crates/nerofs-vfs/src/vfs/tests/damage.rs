// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Regression tests for the two data-safety defects of the WP-2.5b brief (§2, F1 and F2):
//!
//! - an acknowledged edit that touches part of an unreadable chunk must not fail the dataset, now
//!   or on reopen, and must lose only the bytes that chunk held (`INV-1`, `PC-63`);
//! - a damaged chunk must never be uploaded or acknowledged as remote-durable (`INV-5`, `INV-6`).

use std::collections::BTreeSet;
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nerofs_core::crypto::{DatasetKey, DomainKey};
use nerofs_core::durability::Durability;
use nerofs_core::id::{ChunkAddress, DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::ManualClock;
use nerofs_core::{Error, ErrorKind};
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::schema::{PREFIX_COOKIE, PREFIX_MANIFEST, manifest_key, parse_manifest_key};
use nerofs_metadata::snapshot::PREFIX_PRESERVED;
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::gc::GcPolicy;
use nerofs_storage::object::pack::{PackBuilder, read_verified_chunk, verify_pack_bytes};
use nerofs_storage::object::remote::{
    ObjectMeta, PutOpts, PutReceipt, RemoteCaps, RemoteHealth, RemoteStore, SimRemote,
};
use nerofs_storage::object::remote_object::remote_object_key;
use nerofs_storage::object::remote_tier::{RemoteBridge, RemoteTierConfig};
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject, SimObjectCrashMode};

use super::{DATASET, dyn_clock, manual_options};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::data_object::ObjectData;
use crate::vfs::{RestoreOptions, SetAttr, Vfs, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;
/// Below the 4 KiB minimum of `TestSmallFastCdc`, so the victim file is exactly one chunk.
const VICTIM_LEN: usize = 1000;
/// A byte inside the first envelope of a pack (`PACK_HEADER_LEN` is 86).
const ENVELOPE_BYTE: usize = 90;
const DAMAGE: u8 = 0x04;

type DamageVfs = Vfs<MemEngine, SimDir, ObjectData<SimObject>>;

fn root() -> Principal {
    Principal::root()
}

fn make_crypto(seed: u64) -> Arc<DatasetCrypto> {
    let mut rng = SeededRng::new(seed);
    let dk = DatasetKey::random(&mut rng).unwrap();
    let domk = DomainKey::random(&mut rng).unwrap();
    Arc::new(
        DatasetCrypto::new_single_domain(
            DATASET,
            DomainId::from_bytes([0x5B; 16]),
            &dk,
            &domk,
            Box::new(SeededRng::new(seed.wrapping_add(1))),
        )
        .unwrap(),
    )
}

fn victim_payload() -> Vec<u8> {
    (0..VICTIM_LEN).map(|i| (i * 31 % 251) as u8).collect()
}

struct Stack {
    engine: Arc<MemEngine>,
    dir: SimDir,
    packs: SimObject,
    remote: Option<SimRemote>,
    clock: Arc<ManualClock>,
    crypto: Option<Arc<DatasetCrypto>>,
}

impl Stack {
    fn new(encrypted: bool, with_remote: bool) -> Self {
        Self {
            engine: Arc::new(MemEngine::new()),
            dir: SimDir::new(),
            packs: SimObject::new(),
            remote: with_remote.then(SimRemote::new),
            clock: Arc::new(ManualClock::new(1_700_000_000_000_000_000)),
            crypto: encrypted.then(|| make_crypto(0x25B0)),
        }
    }

    fn open(&self) -> Result<DamageVfs, Error> {
        self.open_capped(16 << 20)
    }

    fn open_capped(&self, max_bytes: u64) -> Result<DamageVfs, Error> {
        self.open_full(
            self.remote
                .clone()
                .map(|r| Arc::new(r) as Arc<dyn RemoteStore>),
            max_bytes,
        )
    }

    fn open_with(&self, remote: Option<Arc<dyn RemoteStore>>) -> Result<DamageVfs, Error> {
        self.open_full(remote, 16 << 20)
    }

    fn open_full(
        &self,
        remote: Option<Arc<dyn RemoteStore>>,
        max_bytes: u64,
    ) -> Result<DamageVfs, Error> {
        let tier = LocalTier::open(self.packs.clone(), DATASET, max_bytes, 64 << 10)?;
        let mut data = ObjectData::new(
            tier,
            DATASET,
            self.crypto.clone(),
            ChunkPolicy::TestSmallFastCdc,
            1 << 30,
        );
        if let Some(remote) = remote {
            data = data.with_remote(Arc::new(RemoteBridge::new(
                remote,
                dyn_clock(&self.clock),
                RemoteTierConfig {
                    cache_bytes: 0,
                    prefetch_chunks: 0,
                    hydrate_local: false,
                    offline_threshold: 1,
                    offline_cooldown: Duration::from_secs(1),
                    allow_plaintext: true,
                },
            )));
        }
        Vfs::open(
            Arc::clone(&self.engine),
            self.dir.clone(),
            Arc::new(data),
            DATASET,
            dyn_clock(&self.clock),
            VfsOptions {
                crypto: self.crypto.clone(),
                checkpoint_bytes: u64::MAX,
                ..manual_options()
            },
        )
    }

    /// Writes the one-chunk victim file and seals it into the only pack; returns both ids.
    fn victim(&self, v: &DamageVfs) -> (InodeId, u64) {
        let f = v.create(&root(), ROOT, b"victim", 0o644).unwrap().ino;
        v.write(&root(), f, 0, &victim_payload(), Durability::LocalDurable)
            .unwrap();
        flush(v).unwrap();
        let packs = self.packs.list_packs().unwrap();
        assert_eq!(packs.len(), 1, "the victim must be alone in one pack");
        (f, packs[0])
    }

    /// Flips one envelope byte; a second call undoes the first.
    fn flip(&self, pack: u64) {
        self.packs
            .corrupt_pack_byte(pack, ENVELOPE_BYTE, DAMAGE)
            .unwrap();
    }

    fn kill(&mut self) {
        let mut rng = SeededRng::new(0x25B1);
        self.engine = Arc::new(self.engine.crash(&mut rng).unwrap());
        self.dir.crash(DirCrash::ProcessKill, &mut rng).unwrap();
        self.packs.crash(SimObjectCrashMode::ProcessKill).unwrap();
    }
}

/// A remote that refuses every call while `denied` is set, as S3 does with expired credentials.
#[derive(Debug)]
struct Refusing {
    inner: SimRemote,
    denied: Arc<AtomicBool>,
}

impl Refusing {
    fn check(&self) -> Result<&SimRemote, Error> {
        if self.denied.load(Ordering::SeqCst) {
            Err(Error::new(ErrorKind::PermissionDenied, "access denied"))
        } else {
            Ok(&self.inner)
        }
    }
}

impl RemoteStore for Refusing {
    fn caps(&self) -> RemoteCaps {
        self.inner.caps()
    }
    fn put_object(&self, key: &str, body: &[u8], opts: PutOpts) -> Result<PutReceipt, Error> {
        self.check()?.put_object(key, body, opts)
    }
    fn get_range(&self, key: &str, start: u64, len: usize) -> Result<Vec<u8>, Error> {
        self.check()?.get_range(key, start, len)
    }
    fn get_object(&self, key: &str) -> Result<Vec<u8>, Error> {
        self.check()?.get_object(key)
    }
    fn head_object(&self, key: &str) -> Result<ObjectMeta, Error> {
        self.check()?.head_object(key)
    }
    fn delete_object(&self, key: &str) -> Result<(), Error> {
        self.check()?.delete_object(key)
    }
    fn list_objects(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ObjectMeta>, Error> {
        self.check()?.list_objects(prefix, after, limit)
    }
    fn health(&self) -> RemoteHealth {
        self.inner.health()
    }
}

/// Creates `name` with `len` bytes of `fill`, sealed into a pack of its own.
fn add_file(v: &DamageVfs, name: &[u8], fill: u8, len: usize) -> InodeId {
    let f = v.create(&root(), ROOT, name, 0o644).unwrap().ino;
    v.write(&root(), f, 0, &vec![fill; len], Durability::LocalDurable)
        .unwrap();
    flush(v).unwrap();
    f
}

fn eager_gc() -> GcPolicy {
    GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    }
}

fn flush(v: &DamageVfs) -> Result<(), Error> {
    v.sync()?;
    v.apply_pending()?;
    v.checkpoint()
}

#[derive(Debug, Clone, Copy)]
enum Edit {
    Overwrite,
    Truncate,
    Punch,
}

const EDITS: [Edit; 3] = [Edit::Overwrite, Edit::Truncate, Edit::Punch];

impl Edit {
    fn run(self, v: &DamageVfs, f: InodeId) {
        match self {
            Self::Overwrite => {
                v.write(&root(), f, 100, &[0xEE; 50], Durability::LocalDurable)
                    .unwrap();
            }
            Self::Truncate => {
                v.setattr(
                    &root(),
                    f,
                    SetAttr {
                        size: Some(400),
                        ..SetAttr::default()
                    },
                )
                .unwrap();
            }
            Self::Punch => {
                v.punch_hole(&root(), f, 100, 50).unwrap();
            }
        }
    }

    fn expected(self) -> Vec<u8> {
        let mut want = victim_payload();
        match self {
            Self::Overwrite => want[100..150].fill(0xEE),
            Self::Truncate => want.truncate(400),
            Self::Punch => want[100..150].fill(0),
        }
        want
    }
}

/// What must hold once an edit was carved over a chunk that cannot be read.
fn assert_only_the_chunk_is_lost(v: &DamageVfs, f: InodeId, edit: Edit, ctx: &str) {
    let want = edit.expected();
    if !matches!(edit, Edit::Truncate) {
        assert_eq!(
            v.read(&root(), f, 100, 50).unwrap(),
            want[100..150],
            "{ctx}: the acknowledged edit must read back"
        );
        assert_eq!(
            v.read(&root(), f, 150, 10).unwrap_err().kind(),
            ErrorKind::Corrupt,
            "{ctx}: bytes after the edit fail closed"
        );
    }
    assert_eq!(
        v.read(&root(), f, 0, 100).unwrap_err().kind(),
        ErrorKind::Corrupt,
        "{ctx}: bytes before the edit fail closed"
    );
    assert_eq!(
        v.getattr(f).unwrap().size,
        want.len() as u64,
        "{ctx}: logical size"
    );
}

#[test]
fn edit_over_damaged_chunk_keeps_dataset_writable_and_reopenable() {
    for encrypted in [false, true] {
        for edit in EDITS {
            let ctx = format!("encrypted={encrypted} edit={edit:?}");
            let s = Stack::new(encrypted, false);
            let v = s.open().unwrap();
            let (f, pack) = s.victim(&v);
            s.flip(pack);

            edit.run(&v, f);
            flush(&v).unwrap_or_else(|e| panic!("{ctx}: checkpoint failed: {e}"));
            assert!(v.failures().is_empty(), "{ctx}: dataset must stay healthy");
            assert_only_the_chunk_is_lost(&v, f, edit, &ctx);

            // The rest of the dataset keeps working.
            let other = v.create(&root(), ROOT, b"other", 0o644).unwrap().ino;
            v.write(&root(), other, 0, b"healthy", Durability::LocalDurable)
                .unwrap();
            v.close().unwrap();

            let v = s
                .open()
                .unwrap_or_else(|e| panic!("{ctx}: reopen failed: {e}"));
            assert_only_the_chunk_is_lost(&v, f, edit, &ctx);
            assert_eq!(v.read(&root(), other, 0, 7).unwrap(), b"healthy");

            // Nothing was given up for good: once the chunk reads again, so does the whole file.
            s.flip(pack);
            assert_eq!(
                v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
                edit.expected(),
                "{ctx}: file after the chunk became readable"
            );
            v.close().unwrap();
        }
    }
}

#[test]
fn recovery_replays_an_edit_over_a_damaged_chunk() {
    for encrypted in [false, true] {
        for edit in EDITS {
            let ctx = format!("encrypted={encrypted} edit={edit:?}");
            let mut s = Stack::new(encrypted, false);
            let v = s.open().unwrap();
            let (f, pack) = s.victim(&v);
            edit.run(&v, f);
            v.sync().unwrap();
            drop(v);

            // The edit is acknowledged and only in the journal; its base chunk rots at rest.
            s.kill();
            s.flip(pack);
            for round in 0..2 {
                let v = s
                    .open()
                    .unwrap_or_else(|e| panic!("{ctx} round={round}: open failed: {e}"));
                assert_only_the_chunk_is_lost(&v, f, edit, &ctx);
                v.close().unwrap();
            }
        }
    }
}

#[test]
fn repeated_edits_over_a_damaged_chunk() {
    let s = Stack::new(true, false);
    let v = s.open().unwrap();
    let (f, pack) = s.victim(&v);
    s.flip(pack);
    let mut want = victim_payload();
    // Separate, touching, overlapping and boundary-crossing edits, each carved on its own.
    for (i, (off, len)) in [
        (500, 100),
        (100, 50),
        (150, 25),
        (90, 20),
        (480, 40),
        (0, 10),
    ]
    .into_iter()
    .enumerate()
    {
        let fill = 0xA0 + i as u8;
        v.write(
            &root(),
            f,
            off as u64,
            &vec![fill; len],
            Durability::LocalDurable,
        )
        .unwrap();
        flush(&v).unwrap();
        want[off..off + len].fill(fill);
        assert_eq!(
            v.read(&root(), f, off as u64, len as u32).unwrap(),
            want[off..off + len]
        );
    }
    s.flip(pack);
    assert_eq!(v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(), want);
    v.close().unwrap();
}

#[test]
fn full_overwrite_replaces_a_damaged_chunk() {
    for encrypted in [false, true] {
        let s = Stack::new(encrypted, false);
        let v = s.open().unwrap();
        let (f, pack) = s.victim(&v);
        s.flip(pack);
        // Unencrypted chunks are sealed deterministically, so these bytes map to the damaged
        // chunk's own address: the tier must store them again, not deduplicate against rot.
        v.write(&root(), f, 0, &victim_payload(), Durability::LocalDurable)
            .unwrap();
        flush(&v).unwrap();
        assert_eq!(
            v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
            victim_payload(),
            "encrypted={encrypted}"
        );
        v.close().unwrap();
        let v = s.open().unwrap();
        assert_eq!(
            v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
            victim_payload(),
            "encrypted={encrypted} after reopen"
        );
        v.close().unwrap();
    }
}

#[test]
fn damaged_chunk_is_never_drained_as_remote_durable() {
    for encrypted in [false, true] {
        let s = Stack::new(encrypted, true);
        let v = s.open().unwrap();
        let (f, pack) = s.victim(&v);
        let drained_before = v.drained_lsn().unwrap();
        s.flip(pack);

        assert_eq!(
            v.drain_remote().unwrap_err().kind(),
            ErrorKind::Corrupt,
            "encrypted={encrypted}"
        );
        let remote = s.remote.as_ref().unwrap();
        assert!(
            remote.all_object_versions().unwrap().is_empty(),
            "encrypted={encrypted}: no damaged object may reach the remote"
        );
        assert_eq!(v.drained_lsn().unwrap(), drained_before);
        assert_eq!(
            v.write(&root(), f, 2000, b"tail", Durability::RemoteDurable)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt,
            "encrypted={encrypted}: remote durability must not be acknowledged"
        );

        // Refusing to drain is not a dataset failure.
        assert!(v.failures().is_empty());
        let other = v.create(&root(), ROOT, b"other", 0o644).unwrap().ino;
        v.write(&root(), other, 0, b"local", Durability::LocalDurable)
            .unwrap();
        flush(&v).unwrap();

        // Once the chunk verifies again the same drain goes through.
        s.flip(pack);
        assert!(v.drain_remote().unwrap() > drained_before);
        v.close().unwrap();
    }
}

#[test]
fn damaged_local_chunk_is_served_from_the_remote_copy() {
    for encrypted in [false, true] {
        let s = Stack::new(encrypted, true);
        let v = s.open().unwrap();
        let (f, pack) = s.victim(&v);
        v.drain_remote().unwrap();
        s.flip(pack);

        assert_eq!(
            v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
            victim_payload(),
            "encrypted={encrypted}"
        );
        // A partial edit merges with the good copy, so nothing is lost.
        Edit::Overwrite.run(&v, f);
        flush(&v).unwrap();
        assert_eq!(
            v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
            Edit::Overwrite.expected(),
            "encrypted={encrypted}"
        );
        v.close().unwrap();
    }
}

#[test]
fn edit_over_unreachable_remote_chunk_waits_for_the_remote() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    let (f, pack) = s.victim(&v);
    v.drain_remote().unwrap();
    v.close().unwrap();
    s.packs.delete_pack_raw(pack).unwrap();

    let v = s.open().unwrap();
    let remote = s.remote.as_ref().unwrap();
    remote.set_offline(true).unwrap();
    Edit::Overwrite.run(&v, f);
    flush(&v).unwrap();
    assert!(
        v.failures().is_empty(),
        "an outage is not a dataset failure"
    );
    assert_eq!(v.read(&root(), f, 100, 50).unwrap(), [0xEE; 50]);
    assert_eq!(
        v.read(&root(), f, 0, 50).unwrap_err().kind(),
        ErrorKind::Unavailable
    );

    remote.set_offline(false).unwrap();
    s.clock.advance(Duration::from_secs(2));
    assert_eq!(
        v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
        Edit::Overwrite.expected()
    );
    v.close().unwrap();
}

#[test]
fn pack_ids_restart_above_the_remote_catalog_after_local_loss() {
    for encrypted in [false, true] {
        let s = Stack::new(encrypted, true);
        let v = s.open().unwrap();
        let (f, pack) = s.victim(&v);
        v.drain_remote().unwrap();
        v.close().unwrap();
        s.packs.delete_pack_raw(pack).unwrap();

        // The first pack written after the loss must not reuse the id of a remote pack: the drain
        // would take it for already uploaded and acknowledge bytes that only exist locally.
        let v = s.open().unwrap();
        let g = v.create(&root(), ROOT, b"after", 0o644).unwrap().ino;
        v.write(&root(), g, 0, &[0x42; 700], Durability::RemoteDurable)
            .unwrap();
        v.close().unwrap();
        for id in s.packs.list_packs().unwrap() {
            s.packs.delete_pack_raw(id).unwrap();
        }

        let v = s.open().unwrap();
        assert_eq!(
            v.read(&root(), g, 0, 700).unwrap(),
            [0x42; 700],
            "encrypted={encrypted}: acknowledged as remote-durable"
        );
        assert_eq!(
            v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
            victim_payload(),
            "encrypted={encrypted}"
        );
        v.close().unwrap();
    }
}

#[test]
fn pack_ids_stay_reserved_when_opened_without_the_remote() {
    let mut s = Stack::new(true, true);
    let v = s.open().unwrap();
    let (f, pack) = s.victim(&v);
    v.drain_remote().unwrap();
    v.close().unwrap();
    s.packs.delete_pack_raw(pack).unwrap();

    let v = s.open_with(None).unwrap();
    let g = add_file(&v, b"offline", 0x42, 700);
    v.close().unwrap();
    assert!(!s.packs.list_packs().unwrap().contains(&pack));

    let v = s.open().unwrap();
    v.write(&root(), g, 700, b"x", Durability::RemoteDurable)
        .unwrap();
    v.close().unwrap();
    s.kill();
    for id in s.packs.list_packs().unwrap() {
        s.packs.delete_pack_raw(id).unwrap();
    }
    let v = s.open().unwrap();
    assert_eq!(v.read(&root(), g, 0, 700).unwrap(), [0x42; 700]);
    assert_eq!(v.read(&root(), g, 700, 1).unwrap(), b"x");
    assert_eq!(
        v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
        victim_payload()
    );
    v.close().unwrap();
}

/// A dataset whose pack ids collided before the ids were reserved (local pack N and remote pack N
/// differ) must be repaired by the next drain, and GC must not take one pack for the other.
#[test]
fn colliding_pack_ids_from_older_versions_are_harmless() {
    for gc_first in [false, true] {
        let ctx = format!("gc_first={gc_first}");
        let s = Stack::new(true, true);
        let v = s.open().unwrap();
        let (f, pack) = s.victim(&v);
        v.drain_remote().unwrap();
        v.close().unwrap();

        // Build local pack 2 = {g, h} without the catalog knowing it, then give it the id 1.
        s.packs.delete_pack_raw(pack).unwrap();
        let v = s.open().unwrap();
        let g = v.create(&root(), ROOT, b"g", 0o644).unwrap().ino;
        let h = v.create(&root(), ROOT, b"h", 0o644).unwrap().ino;
        v.write(&root(), g, 0, &[0x42; 700], Durability::LocalDurable)
            .unwrap();
        v.write(&root(), h, 0, &[0x43; 3000], Durability::LocalDurable)
            .unwrap();
        flush(&v).unwrap();
        v.close().unwrap();
        let from = s.packs.list_packs().unwrap()[0];
        let old = s.packs.read_pack(from).unwrap();
        let (_, _, idx) = verify_pack_bytes(&old, Some(DATASET)).unwrap();
        let mut b = PackBuilder::new(DATASET, pack);
        for &addr in idx.keys() {
            b.push(&read_verified_chunk(&old, &idx, addr).unwrap())
                .unwrap();
        }
        s.packs.delete_pack_raw(from).unwrap();
        s.packs.write_pack(pack, &b.finish().unwrap().0).unwrap();
        s.packs.sync_pack(pack).unwrap();
        s.packs.sync_dir().unwrap();

        let v = s.open().unwrap();
        v.unlink(&root(), ROOT, b"h").unwrap();
        flush(&v).unwrap();
        if gc_first {
            v.run_gc(&eager_gc()).unwrap();
        }
        assert_eq!(
            v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
            victim_payload(),
            "{ctx}: f lives only in remote pack 1"
        );
        v.write(&root(), g, 700, b"x", Durability::RemoteDurable)
            .unwrap();
        v.run_gc(&eager_gc()).unwrap();
        v.close().unwrap();
        for id in s.packs.list_packs().unwrap() {
            s.packs.delete_pack_raw(id).unwrap();
        }
        let v = s.open().unwrap();
        assert_eq!(v.read(&root(), g, 0, 700).unwrap(), [0x42; 700], "{ctx}");
        assert_eq!(
            v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
            victim_payload(),
            "{ctx}"
        );
        v.close().unwrap();
    }
}

#[test]
fn recovery_never_relies_on_a_pack_that_power_loss_can_still_drop() {
    for encrypted in [false, true] {
        let mut s = Stack::new(encrypted, false);
        let v = s.open().unwrap();
        let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
        v.write(&root(), f, 0, &victim_payload(), Durability::LocalDurable)
            .unwrap();
        // Killed after the pack was written and its data synced, before its name was.
        s.packs.fail_sync_in(1).unwrap();
        assert!(flush(&v).is_err());
        drop(v);
        s.kill();
        s.open().unwrap().close().unwrap();

        let mut rng = SeededRng::new(0x25B2);
        s.engine = Arc::new(s.engine.crash(&mut rng).unwrap());
        s.dir.crash(DirCrash::PowerLoss, &mut rng).unwrap();
        s.packs.crash(SimObjectCrashMode::PowerLoss).unwrap();
        let v = s.open().unwrap();
        assert_eq!(
            v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
            victim_payload(),
            "encrypted={encrypted}"
        );
        v.close().unwrap();
    }
}

#[test]
fn a_remote_refusing_access_does_not_fail_the_dataset() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    let (f, pack) = s.victim(&v);
    v.drain_remote().unwrap();
    v.close().unwrap();
    s.packs.delete_pack_raw(pack).unwrap();

    let denied = Arc::new(AtomicBool::new(false));
    let open = || {
        s.open_with(Some(Arc::new(Refusing {
            inner: s.remote.clone().unwrap(),
            denied: Arc::clone(&denied),
        })))
    };
    let v = open().unwrap();
    denied.store(true, Ordering::SeqCst);
    Edit::Overwrite.run(&v, f);
    flush(&v).unwrap();
    assert_eq!(
        v.read(&root(), f, 0, 50).unwrap_err().kind(),
        ErrorKind::Unavailable
    );
    v.close().unwrap();

    let v = open().unwrap();
    assert_eq!(v.read(&root(), f, 100, 50).unwrap(), [0xEE; 50]);
    denied.store(false, Ordering::SeqCst);
    assert_eq!(
        v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
        Edit::Overwrite.expected()
    );
    v.close().unwrap();
}

#[test]
fn healed_data_drains_past_its_damaged_pack() {
    let s = Stack::new(false, true);
    let v = s.open().unwrap();
    let (f, pack) = s.victim(&v);
    s.flip(pack);
    v.write(&root(), f, 0, &victim_payload(), Durability::RemoteDurable)
        .unwrap();
    v.close().unwrap();
    for id in s.packs.list_packs().unwrap() {
        s.packs.delete_pack_raw(id).unwrap();
    }
    let v = s.open().unwrap();
    assert_eq!(
        v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
        victim_payload()
    );
    v.close().unwrap();
}

#[test]
fn drain_uploads_everything_else_when_one_chunk_is_lost() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    let (f, pack) = s.victim(&v);
    // Damage one chunk of a pack that also holds a good one, between two good packs.
    let a = add_file(&v, b"a", 1, 900);
    let shared = s.packs.list_packs().unwrap().len() as u64 + 1;
    let (b, c) = {
        let b = v.create(&root(), ROOT, b"b", 0o644).unwrap().ino;
        let c = v.create(&root(), ROOT, b"c", 0o644).unwrap().ino;
        v.write(&root(), b, 0, &[2; 900], Durability::LocalDurable)
            .unwrap();
        v.write(&root(), c, 0, &[3; 900], Durability::LocalDurable)
            .unwrap();
        flush(&v).unwrap();
        (b, c)
    };
    let d = add_file(&v, b"d", 4, 900);
    s.flip(shared);
    let drained_before = v.drained_lsn().unwrap();
    for _ in 0..2 {
        assert_eq!(v.drain_remote().unwrap_err().kind(), ErrorKind::Corrupt);
    }
    assert_eq!(v.drained_lsn().unwrap(), drained_before);
    assert!(v.failures().is_empty());
    v.close().unwrap();

    // Everything that could be read is recorded remotely and survives the loss of the local tier.
    for id in s.packs.list_packs().unwrap() {
        s.packs.delete_pack_raw(id).unwrap();
    }
    let v = s.open().unwrap();
    assert_eq!(
        v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
        victim_payload()
    );
    assert_eq!(v.read(&root(), a, 0, 900).unwrap(), [1; 900]);
    assert_eq!(v.read(&root(), d, 0, 900).unwrap(), [4; 900]);
    let lost = [(b, b"b"), (c, b"c")]
        .into_iter()
        .filter(|(ino, _)| v.read(&root(), *ino, 0, 900).is_err())
        .collect::<Vec<_>>();
    assert_eq!(lost.len(), 1, "exactly the damaged chunk is lost");

    // `W` must not pass data that exists nowhere, even now that no damaged pack is left to see.
    assert_eq!(v.drain_remote().unwrap_err().kind(), ErrorKind::Corrupt);
    assert_eq!(
        v.write(&root(), a, 900, b"x", Durability::RemoteDurable)
            .unwrap_err()
            .kind(),
        ErrorKind::Corrupt
    );
    // Deleting the lost file is enough to resume.
    v.unlink(&root(), ROOT, lost[0].1).unwrap();
    v.write(&root(), a, 901, b"y", Durability::RemoteDurable)
        .unwrap();
    assert!(v.drained_lsn().unwrap() > drained_before);
    assert_ne!(pack, shared);
    v.close().unwrap();
}

#[test]
fn gc_reclaims_around_a_damaged_live_chunk() {
    let s = Stack::new(true, false);
    let v = s.open().unwrap();
    // One pack, mostly dead, whose only live chunk is damaged: a compaction candidate.
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    let junk = v.create(&root(), ROOT, b"junk", 0o644).unwrap().ino;
    v.write(&root(), f, 0, &victim_payload(), Durability::LocalDurable)
        .unwrap();
    v.write(&root(), junk, 0, &[9; 3500], Durability::LocalDurable)
        .unwrap();
    flush(&v).unwrap();
    let pack = s.packs.list_packs().unwrap()[0];
    let raw = s.packs.read_pack(pack).unwrap();
    let (_, _, idx) = verify_pack_bytes(&raw, Some(DATASET)).unwrap();
    let span = idx.values().min_by_key(|p| p.length).copied().unwrap();
    s.packs
        .corrupt_pack_byte(pack, span.offset as usize + 5, DAMAGE)
        .unwrap();
    v.unlink(&root(), ROOT, b"junk").unwrap();
    add_file(&v, b"dead", 7, 2000);
    v.unlink(&root(), ROOT, b"dead").unwrap();
    // A second candidate that can be compacted.
    let g = v.create(&root(), ROOT, b"g", 0o644).unwrap().ino;
    v.write(&root(), g, 0, &[5; 500], Durability::LocalDurable)
        .unwrap();
    let more = v.create(&root(), ROOT, b"more", 0o644).unwrap().ino;
    v.write(&root(), more, 0, &[6; 3500], Durability::LocalDurable)
        .unwrap();
    flush(&v).unwrap();
    v.unlink(&root(), ROOT, b"more").unwrap();

    let report = v.run_gc(&eager_gc()).unwrap();
    assert_eq!(report.compacted_source_packs_removed, 1);
    let left = s.packs.list_packs().unwrap();
    assert!(left.contains(&pack), "the damaged pack is kept for salvage");
    assert_eq!(left.len(), 2, "the damaged pack and the compacted one");
    assert_eq!(v.read(&root(), g, 0, 500).unwrap(), [5; 500]);
    assert_eq!(
        v.read(&root(), f, 0, 10).unwrap_err().kind(),
        ErrorKind::Corrupt
    );
    v.close().unwrap();
}

fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut data = vec![0u8; len];
    SeededRng::new(seed).fill_bytes(&mut data).unwrap();
    data
}

fn add_noise(v: &DamageVfs, name: &[u8], seed: u64, len: usize) -> InodeId {
    let f = v.create(&root(), ROOT, name, 0o644).unwrap().ino;
    v.write(&root(), f, 0, &noise(seed, len), Durability::LocalDurable)
        .unwrap();
    f
}

/// Uploading around damage must not take the local space that acknowledged writes count on, or they
/// can no longer be applied and the dataset does not open again (`INV-1`).
#[test]
fn draining_damaged_packs_takes_no_local_capacity() {
    const CAP: u64 = 200_000;
    let s = Stack::new(true, true);
    let v = s.open_capped(CAP).unwrap();
    add_noise(&v, b"a", 1, 60_000);
    add_noise(&v, b"b", 2, 60_000);
    flush(&v).unwrap();
    let packs = s.packs.list_packs().unwrap();
    for &p in &packs {
        s.flip(p);
    }
    for _ in 0..3 {
        assert_eq!(v.drain_remote().unwrap_err().kind(), ErrorKind::Corrupt);
    }
    assert_eq!(s.packs.list_packs().unwrap(), packs, "no local copies");
    let bridge = v.inner.data.remote().unwrap();
    assert!(
        !bridge.catalog().pack_ids().unwrap().is_empty(),
        "the readable chunks are uploaded all the same"
    );
    let c = add_noise(&v, b"c", 3, 20_000);
    flush(&v).unwrap();
    drop(v);
    let v = s.open_capped(CAP).unwrap();
    assert_eq!(v.read(&root(), c, 0, 20_000).unwrap(), noise(3, 20_000));
    v.close().unwrap();
}

/// A crash after the upload and before the commit leaves remote objects the catalog does not know,
/// and their ids are handed out again.
#[test]
fn drain_gets_past_uncommitted_uploads_that_occupy_its_pack_ids() {
    let mut s = Stack::new(true, true);
    let v = s.open().unwrap();
    let (f, pack) = s.victim(&v);
    let good = v.create(&root(), ROOT, b"g", 0o644).unwrap().ino;
    v.write(&root(), good, 0, &[1; 900], Durability::LocalDurable)
        .unwrap();
    flush(&v).unwrap();
    let store = s.remote.clone().unwrap();
    for id in pack..pack + 6 {
        store
            .put_object(
                &remote_object_key(DATASET, id),
                &noise(id, 700),
                PutOpts {
                    if_not_exists: true,
                },
            )
            .unwrap();
    }
    v.write(&root(), good, 900, b"x", Durability::RemoteDurable)
        .unwrap();
    s.kill();
    drop(v);
    for id in s.packs.list_packs().unwrap() {
        s.packs.delete_pack_raw(id).unwrap();
    }
    let v = s.open().unwrap();
    assert_eq!(
        v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
        victim_payload()
    );
    assert_eq!(v.read(&root(), good, 0, 900).unwrap(), [1; 900]);
    v.close().unwrap();
}

/// A long outage leaves more packs than one record may list.
#[test]
fn drain_commits_a_backlog_larger_than_one_record() {
    let s = Stack::new(false, true);
    let v = s.open().unwrap();
    let packs = crate::record::MAX_REMOTE_COMMIT_PACKS as u64 + 1;
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    for i in 0..packs {
        v.write(&root(), f, 0, &i.to_be_bytes(), Durability::LocalDurable)
            .unwrap();
        // Keep every chunk live, one file per pack.
        let name = format!("n{i}");
        let n = v.create(&root(), ROOT, name.as_bytes(), 0o644).unwrap().ino;
        v.write(&root(), n, 0, &i.to_le_bytes(), Durability::LocalDurable)
            .unwrap();
        flush(&v).unwrap();
    }
    v.drain_remote().unwrap();
    let bridge = v.inner.data.remote().unwrap();
    assert_eq!(bridge.catalog().pack_ids().unwrap().len() as u64, packs);
    assert!(v.failures().is_empty());
    v.close().unwrap();
    let v = s.open().unwrap();
    let bridge = v.inner.data.remote().unwrap();
    assert_eq!(bridge.catalog().pack_ids().unwrap().len() as u64, packs);
    v.close().unwrap();
}

#[test]
fn gc_leaves_no_copy_behind_while_the_remote_is_offline() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    let a = add_noise(&v, b"a", 1, 3000);
    add_noise(&v, b"b", 2, 4000);
    flush(&v).unwrap();
    v.drain_remote().unwrap();
    v.unlink(&root(), ROOT, b"b").unwrap();
    flush(&v).unwrap();
    let remote = s.remote.as_ref().unwrap();
    remote.set_offline(true).unwrap();
    for _ in 0..3 {
        assert_eq!(
            v.run_gc(&eager_gc()).unwrap_err().kind(),
            ErrorKind::Unavailable
        );
        // Space here does not wait for the store: the pack was rewritten once, and only once.
        assert_eq!(s.packs.list_packs().unwrap(), [2]);
        assert_eq!(v.read(&root(), a, 0, 3000).unwrap(), noise(1, 3000));
    }
    remote.set_offline(false).unwrap();
    s.clock.advance(Duration::from_secs(2));
    // The object still holds the dead chunk; now it is rewritten too.
    let bridge = v.inner.data.remote().unwrap();
    let object = bridge.catalog().pack_ids().unwrap();
    let r = v.run_gc(&eager_gc()).unwrap();
    assert_eq!(
        (r.compacted_packs_created, r.remote_packs_compacted),
        (0, 1)
    );
    let rewritten = bridge.catalog().pack_ids().unwrap();
    assert!(rewritten.len() == 1 && rewritten != object, "{rewritten:?}");
    assert_eq!(s.packs.list_packs().unwrap().len(), 1);
    assert_eq!(v.read(&root(), a, 0, 3000).unwrap(), noise(1, 3000));
    v.close().unwrap();
}

/// A file whose only content is held by a snapshot: written, snapshotted, then overwritten.
fn only_in_a_snapshot(s: &Stack, v: &DamageVfs) -> (InodeId, u64, u64) {
    let (f, pack) = s.victim(v);
    let snap = v.create_snapshot("s").unwrap().snapshot_id;
    v.write(&root(), f, 0, &[0xEE; VICTIM_LEN], Durability::LocalDurable)
        .unwrap();
    flush(v).unwrap();
    (f, pack, snap)
}

#[test]
fn drain_covers_chunks_that_only_a_snapshot_holds() {
    for encrypted in [false, true] {
        let s = Stack::new(encrypted, true);
        let v = s.open().unwrap();
        let (f, _, snap) = only_in_a_snapshot(&s, &v);
        v.drain_remote().unwrap();
        v.close().unwrap();
        for pack in s.packs.list_packs().unwrap() {
            s.packs.delete_pack_raw(pack).unwrap();
        }

        let v = s.open().unwrap();
        let view = v.snapshot_view(snap).unwrap();
        assert_eq!(
            view.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
            victim_payload(),
            "encrypted={encrypted}: the snapshot must survive the loss of the local packs"
        );
        v.close().unwrap();
    }
}

#[test]
fn a_damaged_chunk_of_a_snapshot_holds_the_remote_cursor() {
    for encrypted in [false, true] {
        for delete in [false, true] {
            let ctx = format!("encrypted={encrypted} delete={delete}");
            let s = Stack::new(encrypted, true);
            let v = s.open().unwrap();
            let (f, pack, snap) = only_in_a_snapshot(&s, &v);
            let before = v.drained_lsn().unwrap();
            s.flip(pack);

            for _ in 0..2 {
                assert_eq!(
                    v.drain_remote().unwrap_err().kind(),
                    ErrorKind::Corrupt,
                    "{ctx}"
                );
                assert_eq!(v.drained_lsn().unwrap(), before, "{ctx}");
            }
            // The rest is uploaded all the same, and the dataset stays healthy.
            let catalog = v.inner.data.remote().unwrap().catalog();
            for addr in v.inner.data.live_chunk_addresses().unwrap() {
                assert!(catalog.contains_chunk(addr).unwrap(), "{ctx}");
            }
            assert!(v.failures().is_empty(), "{ctx}");

            // It goes on once the chunk reads again, or once no snapshot needs it.
            if delete {
                v.delete_snapshot(snap).unwrap();
                flush(&v).unwrap();
                v.finish_snapshot_cleanup().unwrap();
            } else {
                s.flip(pack);
            }
            assert!(v.drain_remote().unwrap() > before, "{ctx}");
            assert_eq!(
                v.read(&root(), f, 0, VICTIM_LEN as u32).unwrap(),
                [0xEE; VICTIM_LEN],
                "{ctx}"
            );
            v.close().unwrap();
        }
    }
}

/// Preserved rows of manifests: `H`, the snapshot id, then the key of the row that was preserved.
fn preserved_manifests(engine: &MemEngine) -> Vec<(Vec<u8>, Vec<u8>)> {
    let end = [PREFIX_PRESERVED + 1];
    let rows = engine.read().unwrap().range(
        Bound::Included(&[PREFIX_PRESERVED]),
        Bound::Excluded(&end),
        usize::MAX,
    );
    let mut rows = rows.unwrap();
    rows.retain(|(k, _)| k.get(9) == Some(&PREFIX_MANIFEST));
    rows
}

fn put_row(engine: &MemEngine, key: &[u8], value: &[u8]) {
    let mut w = engine.write().unwrap();
    w.put(key, value).unwrap();
    w.commit(Commit::Checkpoint).unwrap();
}

#[test]
fn an_unreadable_snapshot_row_holds_the_remote_cursor() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    let (f, _, _) = only_in_a_snapshot(&s, &v);
    let before = v.drained_lsn().unwrap();
    let (key, good) = preserved_manifests(&s.engine).remove(0);
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    put_row(&s.engine, &key, &bad);
    assert_eq!(v.drain_remote().unwrap_err().kind(), ErrorKind::Corrupt);
    assert_eq!(v.drained_lsn().unwrap(), before);
    let catalog = v.inner.data.remote().unwrap().catalog();
    for addr in v.inner.data.live_chunk_addresses().unwrap() {
        assert!(catalog.contains_chunk(addr).unwrap());
    }
    put_row(&s.engine, &key, &good);
    assert!(v.drain_remote().unwrap() > before);
    assert_eq!(v.read(&root(), f, 0, 1).unwrap(), [0xEE]);
    v.close().unwrap();
}

/// The rows after a damaged one still tell which chunks to upload, wherever the damage is; the
/// collection deletes nothing meanwhile.
#[test]
fn an_unreadable_snapshot_row_does_not_stop_other_uploads() {
    for victim in 0..4 {
        let s = Stack::new(true, true);
        let v = s.open().unwrap();
        let files: Vec<_> = (0..4u8)
            .map(|i| add_file(&v, format!("f{i}").as_bytes(), i, 1000))
            .collect();
        v.create_snapshot("s").unwrap();
        for f in &files {
            v.write(&root(), *f, 0, &[0xEE; 1000], Durability::LocalDurable)
                .unwrap();
        }
        flush(&v).unwrap();
        let rows = preserved_manifests(&s.engine);
        assert_eq!(rows.len(), 4);
        let mut others = BTreeSet::<ChunkAddress>::new();
        for (n, (key, raw)) in rows.iter().enumerate() {
            if n != victim {
                let (ino, _) = parse_manifest_key(&key[9..]).unwrap();
                // One byte in front says that the row existed.
                let chunks = v.inner.data.manifest_chunk_addresses(ino, &raw[1..]);
                others.extend(chunks.unwrap());
            }
        }
        let (key, good) = &rows[victim];
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        put_row(&s.engine, key, &bad);
        assert_eq!(v.drain_remote().unwrap_err().kind(), ErrorKind::Corrupt);
        let catalog = v.inner.data.remote().unwrap().catalog();
        for addr in &others {
            assert!(catalog.contains_chunk(*addr).unwrap(), "row {victim}");
        }
        let packs = s.packs.list_packs().unwrap();
        let now = GcPolicy {
            grace_period: Duration::ZERO,
            ..GcPolicy::default()
        };
        assert_eq!(v.run_gc(&now).unwrap_err().kind(), ErrorKind::Corrupt);
        assert_eq!(s.packs.list_packs().unwrap(), packs, "row {victim}");
        assert!(v.failures().is_empty());
        v.close().unwrap();
    }
}

/// A file that has lost its manifest cannot be read, so a snapshot with it is not whole.
#[test]
fn a_snapshot_reports_a_file_without_a_manifest() {
    for len in [1000, 0] {
        let s = Stack::new(false, false);
        let v = s.open().unwrap();
        let f = add_file(&v, b"f", 7, len);
        add_file(&v, b"whole", 8, 1000);
        let id = v.create_snapshot("s").unwrap().snapshot_id;
        assert!(v.verify_snapshot(id, true).unwrap().is_clean());
        let mut w = s.engine.write().unwrap();
        w.delete(&manifest_key(f, 0)).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
        let report = v.verify_snapshot(id, false).unwrap();
        assert!(!report.is_clean(), "{len} bytes");
        assert_eq!(report.damaged_files, [f], "{len} bytes");
        let refused = v.restore_snapshot(id, RestoreOptions::default());
        assert_eq!(refused.unwrap_err().error.kind(), ErrorKind::Corrupt);
    }
}

/// Overwrites and checkpoints move chunks from the live files into the snapshot while a drain
/// collects what the remote must hold; none may fall between the two.
#[test]
fn no_chunk_is_missed_while_it_moves_into_a_snapshot() {
    let s = Stack::new(false, true);
    let v = s.open().unwrap();
    let files: Vec<_> = (0..100u8)
        .map(|i| add_file(&v, format!("f{i}").as_bytes(), i, 1000))
        .collect();
    for round in 0..20u8 {
        v.create_snapshot(&format!("s{round}")).unwrap();
        let kept = v.chunks_in_use().unwrap().0;
        std::thread::scope(|t| {
            let writer = t.spawn(|| {
                for (i, f) in files.iter().enumerate() {
                    let mut data = [100 + round; 1000];
                    data[0] = i as u8;
                    v.write(&root(), *f, 0, &data, Durability::LocalDurable)
                        .unwrap();
                }
                flush(&v).unwrap();
            });
            while !writer.is_finished() {
                let (now, unread) = v.chunks_in_use().unwrap();
                assert!(unread.is_none());
                assert!(now.is_superset(&kept), "round {round}: a chunk was missed");
            }
        });
    }
    v.close().unwrap();
}

/// Many small acknowledged edits of one large chunk used to seal it once each, fill the local tier
/// at the checkpoint and fail every later open (WP-2.5a).
#[test]
fn many_small_edits_of_one_chunk_do_not_fill_the_tier() {
    for encrypted in [false, true] {
        let s = Stack::new(encrypted, false);
        let v = s.open().unwrap();
        let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
        let mut want = noise(3, 1 << 20);
        v.write(&root(), f, 0, &want, Durability::LocalDurable)
            .unwrap();
        flush(&v).unwrap();
        for i in 0..1000usize {
            v.write(
                &root(),
                f,
                i as u64 * 256,
                &[1; 16],
                Durability::LocalDurable,
            )
            .unwrap();
            want[i * 256..i * 256 + 16].fill(1);
        }
        flush(&v).unwrap();
        assert!(v.failures().is_empty());
        drop(v);
        for _ in 0..2 {
            let v = s.open().unwrap();
            assert_eq!(v.read(&root(), f, 0, 1 << 20).unwrap(), want);
            v.close().unwrap();
        }
    }
}

/// The same beside an unreadable chunk, which cannot be merged: writes over the border, and inside a
/// large write over the damaged part, must not make every write seal its chunk again (WP-2.5a).
#[test]
fn many_small_edits_beside_a_damaged_chunk_do_not_fill_the_tier() {
    const LEN: usize = 256 << 10;
    // Covers the end of the damaged first chunk and several healthy ones.
    const BIG: std::ops::Range<usize> = 100..100 + (80 << 10);
    for encrypted in [false, true] {
        let s = Stack::new(encrypted, false);
        let v = s.open().unwrap();
        let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
        let mut want = noise(3, LEN);
        let put = |v: &DamageVfs, want: &mut [u8], at: usize, data: &[u8]| {
            v.write(&root(), f, at as u64, data, Durability::LocalDurable)
                .unwrap();
            want[at..at + data.len()].copy_from_slice(data);
        };
        // The first bytes are one chunk, alone in its pack, and damaged before a write next to it
        // could store them again.
        put(&v, &mut want, 0, &noise(3, LEN)[..VICTIM_LEN]);
        flush(&v).unwrap();
        let first = s.packs.list_packs().unwrap()[0];
        s.flip(first);
        put(&v, &mut want, VICTIM_LEN, &noise(3, LEN)[VICTIM_LEN..]);
        flush(&v).unwrap();
        let stored = || -> u64 {
            let packs = s.packs.list_packs().unwrap();
            packs
                .iter()
                .map(|p| s.packs.read_pack(*p).unwrap().len() as u64)
                .sum()
        };
        let before = stored();
        put(&v, &mut want, BIG.start, &noise(4, BIG.len()));
        for i in 0..4000 {
            let at = (i * 37) % (LEN - 1000) + 500;
            put(&v, &mut want, at, &[i as u8; 16]);
        }
        flush(&v).unwrap();
        assert!(v.failures().is_empty());
        let grown = stored() - before;
        assert!(grown < 2 * LEN as u64, "{grown} bytes for {LEN}");
        drop(v);
        for _ in 0..2 {
            let v = s.open().unwrap();
            assert_eq!(
                v.read(&root(), f, 0, 50).unwrap_err().kind(),
                ErrorKind::Corrupt
            );
            let good = v.read(&root(), f, BIG.start as u64, LEN as u32).unwrap();
            assert!(good == want[BIG.start..]);
            v.close().unwrap();
        }
        // Nothing but the bytes the chunk held is lost.
        s.flip(first);
        let v = s.open().unwrap();
        assert!(v.read(&root(), f, 0, LEN as u32).unwrap() == want);
        v.close().unwrap();
    }
}

/// Unreadable slices that the writes cover completely do not cut the merged write in pieces.
#[test]
fn a_large_write_over_many_damaged_slices_stays_whole() {
    const LEN: usize = 64 << 10;
    let s = Stack::new(true, false);
    let v = s.open().unwrap();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    let put = |at: usize, data: &[u8]| {
        v.write(&root(), f, at as u64, data, Durability::LocalDurable)
            .unwrap();
    };
    let packs = || s.packs.list_packs().unwrap();
    let stored = || -> usize {
        let len = |p: &u64| s.packs.read_pack(*p).unwrap().len();
        packs().iter().map(len).sum()
    };
    // Every chunk is alone in its pack and damaged, then cut into slices.
    for at in (0..LEN).step_by(4096) {
        put(at, &noise(at as u64, 4096));
        flush(&v).unwrap();
    }
    for pack in packs() {
        s.flip(pack);
    }
    for at in (0..LEN).step_by(64) {
        put(at, &[1; 8]);
    }
    flush(&v).unwrap();
    let before = stored();
    let mut want = noise(9, LEN);
    put(0, &want);
    put(5000, &[2; 8]);
    want[5000..5008].fill(2);
    flush(&v).unwrap();
    let grown = stored() - before;
    assert!(grown < LEN + LEN / 16, "{grown} bytes for {LEN}");
    assert!(v.read(&root(), f, 0, LEN as u32).unwrap() == want);
    v.close().unwrap();
}

/// A write is acknowledged only if the local tier has room for it, so a full tier neither fails the
/// dataset nor keeps it closed, and removing files works (WP-2.5a).
#[test]
fn a_full_tier_refuses_the_write_and_opens_again() {
    for encrypted in [false, true] {
        let s = Stack::new(encrypted, false);
        let v = s.open().unwrap();
        let name = |n: u64| format!("f{n}").into_bytes();
        let mut files = 0;
        let refused = loop {
            let f = v.create(&root(), ROOT, &name(files), 0o644).unwrap().ino;
            let data = noise(files, 300_000);
            // Nothing is carved before the refusal: the backlog must be counted.
            match v.write(&root(), f, 0, &data, Durability::LocalDurable) {
                Ok(_) => files += 1,
                Err(e) => break e,
            }
        };
        assert_eq!(refused.kind(), ErrorKind::NoSpace);
        assert!(files > 20 && v.failures().is_empty(), "{files} files");
        drop(v);
        let v = s.open().unwrap();
        for n in 0..files {
            let f = v.lookup(&root(), ROOT, &name(n)).unwrap().ino;
            assert_eq!(v.read(&root(), f, 0, 400_000).unwrap(), noise(n, 300_000));
            v.unlink(&root(), ROOT, &name(n)).unwrap();
        }
        flush(&v).unwrap();
        v.close().unwrap();
        s.open().unwrap().close().unwrap();
    }
}

/// An operation that relies on a damaged directory row is refused before it is logged. Once logged,
/// it could never be applied, and the dataset would not open again.
#[test]
fn a_damaged_cookie_row_refuses_the_operation_and_not_the_dataset() {
    type Op = fn(&DamageVfs) -> Result<(), Error>;
    let ops: [(&str, Op); 5] = [
        ("unlink", |v| v.unlink(&root(), ROOT, b"file").map(drop)),
        ("rmdir", |v| v.rmdir(&root(), ROOT, b"dir").map(drop)),
        ("rename", |v| {
            v.rename(&root(), ROOT, b"file", ROOT, b"new").map(drop)
        }),
        ("rename a directory", |v| {
            v.rename(&root(), ROOT, b"dir", ROOT, b"new").map(drop)
        }),
        ("rename over", |v| {
            v.rename(&root(), ROOT, b"good", ROOT, b"file").map(drop)
        }),
    ];
    for encrypted in [false, true] {
        for (what, op) in ops {
            for missing in [false, true] {
                let ctx = format!("{what}, encrypted={encrypted}, missing={missing}");
                let s = Stack::new(encrypted, false);
                let v = s.open().unwrap();
                add_file(&v, b"file", 1, 100);
                v.mkdir(&root(), ROOT, b"dir", 0o755).unwrap();
                flush(&v).unwrap();
                let cookies = s
                    .engine
                    .read()
                    .unwrap()
                    .range(
                        Bound::Included(&[PREFIX_COOKIE]),
                        Bound::Excluded(&[PREFIX_COOKIE + 1]),
                        usize::MAX,
                    )
                    .unwrap();
                assert_eq!(cookies.len(), 2, "{ctx}");
                let mut w = s.engine.write().unwrap();
                for (key, mut value) in cookies {
                    if missing {
                        w.delete(&key).unwrap();
                    } else {
                        *value.last_mut().unwrap() ^= DAMAGE;
                        w.put(&key, &value).unwrap();
                    }
                }
                w.commit(Commit::Checkpoint).unwrap();
                let good = add_file(&v, b"good", 2, 100);

                assert_eq!(op(&v).unwrap_err().kind(), ErrorKind::Corrupt, "{ctx}");
                assert!(v.failures().is_empty(), "{ctx}");
                v.write(&root(), good, 100, &[3; 10], Durability::LocalDurable)
                    .unwrap();
                drop(v);
                let v = s.open().unwrap();
                assert_eq!(v.read(&root(), good, 100, 10).unwrap(), [3; 10], "{ctx}");
                v.close().unwrap();
            }
        }
    }
}

/// Without its manifest a file can only be removed. An edit is refused before it is logged, or it
/// would stop the applier and then every reopen.
#[test]
fn a_file_without_its_manifest_refuses_edits_and_can_be_removed() {
    for encrypted in [false, true] {
        for edit in [Edit::Overwrite, Edit::Truncate, Edit::Punch] {
            let ctx = format!("{edit:?}, encrypted={encrypted}");
            let s = Stack::new(encrypted, false);
            let v = s.open().unwrap();
            let f = add_file(&v, b"file", 1, VICTIM_LEN);
            v.close().unwrap();
            let range = (
                Bound::Included(&[PREFIX_MANIFEST][..]),
                Bound::Excluded(&[PREFIX_MANIFEST + 1][..]),
            );
            let rows = s.engine.read().unwrap();
            let rows = rows.range(range.0, range.1, usize::MAX).unwrap();
            assert_eq!(rows.len(), 1, "{ctx}");
            let mut w = s.engine.write().unwrap();
            w.delete(&rows[0].0).unwrap();
            w.commit(Commit::Checkpoint).unwrap();

            let v = s.open().unwrap();
            let refused = match edit {
                Edit::Overwrite => v
                    .write(&root(), f, 100, &[2; 50], Durability::LocalDurable)
                    .map(drop),
                Edit::Truncate => v
                    .setattr(
                        &root(),
                        f,
                        SetAttr {
                            size: Some(400),
                            ..SetAttr::default()
                        },
                    )
                    .map(drop),
                Edit::Punch => v.punch_hole(&root(), f, 100, 50).map(drop),
            };
            assert_eq!(refused.unwrap_err().kind(), ErrorKind::Corrupt, "{ctx}");
            // A file whose creation is not applied yet has no data either, and must not be refused.
            let good = v.create(&root(), ROOT, b"good", 0o644).unwrap().ino;
            v.write(&root(), good, 0, &[3; 100], Durability::LocalDurable)
                .unwrap();
            flush(&v).unwrap();
            drop(v);

            let v = s.open().unwrap();
            v.unlink(&root(), ROOT, b"file").unwrap();
            flush(&v).unwrap();
            assert!(v.failures().is_empty(), "{ctx}");
            v.run_gc(&eager_gc()).unwrap();
            v.close().unwrap();
            let v = s.open().unwrap();
            assert_eq!(v.read(&root(), good, 0, 100).unwrap(), [3; 100], "{ctx}");
            v.close().unwrap();
        }
    }
}
