// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Regression tests for the two data-safety defects of the WP-2.5b brief (§2, F1 and F2):
//!
//! - an acknowledged edit that touches part of an unreadable chunk must not fail the dataset, now
//!   or on reopen, and must lose only the bytes that chunk held (`INV-1`, `PC-63`);
//! - a damaged chunk must never be uploaded or acknowledged as remote-durable (`INV-5`, `INV-6`).

use std::sync::Arc;
use std::time::Duration;

use nerofs_core::ErrorKind;
use nerofs_core::crypto::{DatasetKey, DomainKey};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_core::time::ManualClock;
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir};
use nerofs_metadata::mem::MemEngine;
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::remote::SimRemote;
use nerofs_storage::object::remote_tier::{RemoteBridge, RemoteTierConfig};
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject, SimObjectCrashMode};

use super::{DATASET, dyn_clock, manual_options};
use crate::crypto::DatasetCrypto;
use crate::data_object::ObjectData;
use crate::vfs::{SetAttr, Vfs, VfsOptions};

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

    fn open(&self) -> Result<DamageVfs, nerofs_core::Error> {
        let tier = LocalTier::open(self.packs.clone(), DATASET, 16 << 20, 64 << 10)?;
        let mut data = ObjectData::new(
            tier,
            DATASET,
            self.crypto.clone(),
            ChunkPolicy::TestSmallFastCdc,
            1 << 30,
        );
        if let Some(remote) = &self.remote {
            data = data.with_remote(Arc::new(RemoteBridge::new(
                Arc::new(remote.clone()),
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

fn flush(v: &DamageVfs) -> Result<(), nerofs_core::Error> {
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
