// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Scrub and repair end to end (WP-2.5b §10.4): every row of tables 4.1 and 4.2, crash points,
//! concurrent work, outages, the breaker, the schedule, and what survives a restart.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nerofs_core::crypto::{DatasetKey, DomainKey};
use nerofs_core::durability::Durability;
use nerofs_core::id::{ChunkAddress, DomainId, InodeId};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::{Clock, ManualClock, SystemClock};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::JournalOptions;
use nerofs_journal::dir::JournalDir;
use nerofs_journal::sim::{CrashMode as DirCrash, Damage, SimDir};
use nerofs_metadata::engine::{Commit, MAX_VALUE, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::redb_engine;
use nerofs_metadata::schema::{
    PREFIX_CASEFOLD, PREFIX_MANIFEST, PREFIX_REMOTE_PACK, SemanticProfile, inode_key, manifest_key,
    parse_manifest_key, seal_meta_value,
};
use nerofs_metadata::scrub_rows::{
    FindingRow, MAX_FINDINGS, PREFIX_SCRUB, ScrubKey, ScrubStateRow,
};
use nerofs_metadata::snapshot::{PREFIX_PRESERVED, preserved_key};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::damage::RawDamage;
use nerofs_storage::object::gc::GcPolicy;
use nerofs_storage::object::manifest::Extent;
use nerofs_storage::object::pack::PACK_FOOTER_LEN;
use nerofs_storage::object::remote::{
    ObjectMeta, PutOpts, PutReceipt, RemoteCaps, RemoteFault, RemoteHealth, RemoteStore, SimRemote,
};
use nerofs_storage::object::remote_object::{remote_dataset_prefix, remote_object_key};
use nerofs_storage::object::remote_tier::{RemoteBridge, RemoteTierConfig};
use nerofs_storage::object::tier::{
    LocalTier, PackBackend, SimObject, SimObjectCrashMode, SimReadFault,
};

use super::sim_keys::SimKeys;
use super::wp25d::envelope_keys;
use super::wp25d_domains::{admin, mkdir, put_file};
use super::{DATASET, dyn_clock, kind, manual_options, root};
use crate::crypto::DatasetCrypto;
use crate::data::{DataStore, SimData};
use crate::data_object::ObjectData;
use crate::vfs::scrub::{
    FindingClass, FindingItem, FindingState, RepairAction, RepairPolicy, RepairReport, RowRoom,
    ScrubBudget, ScrubOutcome, ScrubPolicy, ScrubRates, ScrubReport, ScrubSchedule, ScrubTarget,
};
use crate::vfs::{ApplierMode, EraseOptions, FailureCause, SetAttr, Vfs, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;
/// A byte of the first envelope of a pack.
const FIRST_CHUNK: usize = 90;
const DAY: Duration = Duration::from_secs(24 * 3600);

type ObjVfs = Vfs<MemEngine, SimDir, ObjectData<SimObject>>;

fn make_crypto(seed: u64) -> Arc<DatasetCrypto> {
    let mut rng = SeededRng::new(seed);
    let dk = DatasetKey::random(&mut rng).unwrap();
    let domk = DomainKey::random(&mut rng).unwrap();
    Arc::new(
        DatasetCrypto::new_single_domain(
            DATASET,
            DomainId::from_bytes([0x5C; 16]),
            &dk,
            &domk,
            Box::new(SeededRng::new(seed.wrapping_add(1))),
        )
        .unwrap(),
    )
}

/// One dataset across restarts, and what its files must hold.
struct Env {
    engine: Arc<MemEngine>,
    dir: SimDir,
    packs: SimObject,
    remote: Option<SimRemote>,
    clock: Arc<ManualClock>,
    crypto: Option<Arc<DatasetCrypto>>,
    /// Set for a dataset with erase domains, in place of `crypto`.
    keys: Option<SimKeys>,
    profile: SemanticProfile,
    retain: bool,
    capacity: u64,
    files: BTreeMap<InodeId, Vec<u8>>,
    /// What snapshots must show: snapshot, file, content.
    kept: Vec<(u64, InodeId, Vec<u8>)>,
}

impl Env {
    fn new(encrypted: bool, remote: bool) -> Self {
        Self {
            engine: Arc::new(MemEngine::new()),
            dir: SimDir::new(),
            packs: SimObject::new(),
            remote: remote.then(SimRemote::new),
            clock: Arc::new(ManualClock::new(1_700_000_000_000_000_000)),
            crypto: encrypted.then(|| make_crypto(0x5C0B)),
            keys: None,
            profile: SemanticProfile::Posix,
            retain: false,
            capacity: 64 << 20,
            files: BTreeMap::new(),
            kept: Vec::new(),
        }
    }

    fn open(&self) -> Result<ObjVfs> {
        self.open_as(ApplierMode::Manual)
    }

    fn open_as(&self, applier: ApplierMode) -> Result<ObjVfs> {
        let remote = self.remote.clone();
        self.open_with(applier, remote.map(|r| Arc::new(r) as Arc<dyn RemoteStore>))
    }

    fn open_with(
        &self,
        applier: ApplierMode,
        remote: Option<Arc<dyn RemoteStore>>,
    ) -> Result<ObjVfs> {
        let tier = LocalTier::open_degraded(self.packs.clone(), DATASET, self.capacity, 64 << 10)?;
        let crypto = match &self.keys {
            Some(keys) => Some(keys.crypto()),
            None => self.crypto.clone(),
        };
        let mut data = ObjectData::new(
            tier,
            DATASET,
            crypto.clone(),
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
                    allow_plaintext: true,
                    offline_threshold: 1,
                    offline_cooldown: Duration::from_secs(1),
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
                crypto,
                key_store: self.keys.as_ref().map(SimKeys::handle),
                profile: self.profile,
                retain_journal_until_drained: self.retain,
                applier,
                ..manual_options()
            },
        )
    }

    /// Writes a file of `len` random bytes into a pack of its own; returns both ids.
    fn add(&mut self, v: &ObjVfs, name: &str, len: usize) -> (InodeId, u64) {
        let before = self.packs.list_packs().unwrap();
        let mut bytes = vec![0; len];
        SeededRng::new(self.files.len() as u64 + 77)
            .fill_bytes(&mut bytes)
            .unwrap();
        let ino = put(v, name, &bytes);
        self.files.insert(ino, bytes);
        let mut new = self.packs.list_packs().unwrap();
        new.retain(|p| !before.contains(p));
        assert_eq!(new.len(), 1, "{name} must fill one pack");
        (ino, new[0])
    }

    fn damage(&self, pack: u64, offset: usize) {
        let flip = RawDamage::BitFlip { offset, mask: 4 };
        assert!(self.packs.inject(pack, &flip).unwrap());
    }

    fn check_files(&self, v: &ObjVfs, ctx: &str) {
        for (&ino, bytes) in &self.files {
            let got = read_all(v, ino, bytes.len());
            assert!(
                got.as_ref() == Ok(bytes),
                "{ctx}: file {ino}: {:?}",
                got.err()
            );
        }
        for (snapshot, ino, bytes) in &self.kept {
            let view = v.snapshot_view(*snapshot).unwrap();
            let got = view
                .read(&root(), *ino, 0, u32::try_from(bytes.len()).unwrap())
                .map_err(|e| e.kind());
            assert!(
                got.as_ref() == Ok(bytes),
                "{ctx}: file {ino} in snapshot {snapshot}: {:?}",
                got.err()
            );
        }
    }

    /// Takes a snapshot and removes file `name`, which only the snapshot shows from then on.
    fn keep_only_in_snapshot(&mut self, v: &ObjVfs, name: &str, ino: InodeId) -> u64 {
        let id = v.create_snapshot(name).unwrap().snapshot_id;
        v.unlink(&root(), ROOT, name.as_bytes()).unwrap();
        flush(v);
        self.kept.push((id, ino, self.files.remove(&ino).unwrap()));
        id
    }

    fn crash(&mut self, power: bool, seed: u64) {
        let mut rng = SeededRng::new(seed);
        self.engine = Arc::new(self.engine.crash(&mut rng).unwrap());
        let (dir, packs) = if power {
            (DirCrash::PowerLoss, SimObjectCrashMode::PowerLoss)
        } else {
            (DirCrash::ProcessKill, SimObjectCrashMode::ProcessKill)
        };
        self.dir.crash(dir, &mut rng).unwrap();
        self.packs.crash(packs).unwrap();
    }

    /// Rewrites engine rows behind the back of everything.
    fn edit_rows(&self, prefix: u8, mut edit: impl FnMut(&[u8], Vec<u8>) -> Option<Vec<u8>>) {
        let rows = rows(&self.engine, prefix);
        assert!(!rows.is_empty());
        let mut w = self.engine.write().unwrap();
        for (k, v) in rows {
            match edit(&k, v) {
                Some(v) => w.put(&k, &v).unwrap(),
                None => w.delete(&k).unwrap(),
            }
        }
        w.commit(Commit::Checkpoint).unwrap();
    }

    /// Flips a bit in the last byte of a row.
    fn damage_row(&self, key: &[u8]) {
        self.edit_rows(key[0], |k, mut v| {
            if k == key {
                *v.last_mut().unwrap() ^= 4;
            }
            Some(v)
        });
    }

    fn scrub(&self, v: &ObjVfs, target: ScrubTarget) -> ScrubReport {
        scrub(v, &self.clock, target)
    }
}

fn rows(engine: &MemEngine, prefix: u8) -> Vec<(Vec<u8>, Vec<u8>)> {
    engine
        .read()
        .unwrap()
        .range(
            Bound::Included(&[prefix]),
            Bound::Excluded(&[prefix + 1]),
            usize::MAX,
        )
        .unwrap()
}

fn put<E, D, S>(v: &Vfs<E, D, S>, name: &str, bytes: &[u8]) -> InodeId
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let ino = v.create(&root(), ROOT, name.as_bytes(), 0o644).unwrap().ino;
    v.write(&root(), ino, 0, bytes, Durability::LocalDurable)
        .unwrap();
    flush(v);
    ino
}

fn flush<E, D, S>(v: &Vfs<E, D, S>)
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    v.sync().unwrap();
    v.apply_pending().unwrap();
    v.checkpoint().unwrap();
}

fn read_all(v: &ObjVfs, ino: InodeId, len: usize) -> std::result::Result<Vec<u8>, ErrorKind> {
    let mut out = Vec::new();
    while out.len() < len {
        let part = v
            .read(&root(), ino, out.len() as u64, 4096)
            .map_err(|e| e.kind())?;
        assert!(!part.is_empty());
        out.extend_from_slice(&part);
    }
    Ok(out)
}

/// A pass whose waits only move the clock.
fn scrub<E, D, S>(v: &Vfs<E, D, S>, clock: &Arc<ManualClock>, target: ScrubTarget) -> ScrubReport
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let clock = Arc::clone(clock);
    clock.advance(Duration::from_secs(60));
    let policy = ScrubPolicy::new(Arc::new(move |d| {
        clock.advance(d);
        true
    }));
    v.scrub_pass(target, &policy).unwrap()
}

/// A journal pass that may fail.
fn journal_pass(v: &ObjVfs, clock: &Arc<ManualClock>) -> Result<ScrubReport> {
    let clock = Arc::clone(clock);
    clock.advance(Duration::from_secs(60));
    let policy = ScrubPolicy::new(Arc::new(move |d| {
        clock.advance(d);
        true
    }));
    v.scrub_pass(ScrubTarget::Journal, &policy)
}

fn repair(v: &ObjVfs) -> RepairReport {
    v.repair_findings(&RepairPolicy::default()).unwrap()
}

/// The findings as (item, class, state, action).
fn found(v: &ObjVfs) -> Vec<(FindingItem, FindingClass, FindingState, RepairAction)> {
    v.scrub_findings(None, usize::MAX)
        .unwrap()
        .into_iter()
        .map(|f| (f.id.item, f.class, f.state, f.action))
        .collect()
}

fn eager() -> GcPolicy {
    GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    }
}

/// Offset of a byte inside the last envelope of a drained pack.
fn last_chunk(v: &ObjVfs, pack: u64) -> usize {
    let bridge = v.inner.data.remote_bridge().unwrap();
    let meta = bridge.catalog().get_pack(pack).unwrap().unwrap();
    assert!(meta.chunks.len() > 1, "one chunk only");
    let last = meta.chunks.iter().map(|c| c.1).max().unwrap();
    usize::try_from(last).unwrap() + 4
}

// Table 4.1.

#[test]
fn a_damaged_local_chunk_is_found_and_restored_from_the_remote() {
    for encrypted in [false, true] {
        let mut env = Env::new(encrypted, true);
        let v = env.open().unwrap();
        let (victim, pack) = env.add(&v, "victim", 1000);
        env.add(&v, "other", 9000);
        v.drain_remote().unwrap();
        assert_eq!(
            env.scrub(&v, ScrubTarget::LocalPacks).outcome,
            ScrubOutcome::Clean
        );

        // Only the medium is damaged: ordinary reads still see the page cache.
        let flip = RawDamage::BitFlip {
            offset: FIRST_CHUNK,
            mask: 4,
        };
        assert!(env.packs.inject_medium(pack, &flip).unwrap());
        let report = env.scrub(&v, ScrubTarget::LocalPacks);
        assert_eq!(report.outcome, ScrubOutcome::Damaged);
        assert_eq!(report.open_findings, 1);
        let f = &v.scrub_findings(None, 10).unwrap()[0];
        assert!(matches!(f.id.item, FindingItem::Chunk(p, _) if p == pack));
        assert_eq!(f.class, FindingClass::Damaged);
        assert_eq!(f.affected.len(), 1);
        assert_eq!((f.affected[0].ino, f.affected[0].len), (victim, 1000));

        let done = repair(&v);
        assert_eq!((done.repaired, done.unrepairable), (1, 0), "{done:?}");
        assert_eq!(found(&v)[0].2, FindingState::Repaired);
        assert_eq!(found(&v)[0].3, RepairAction::RemoteCopy);
        assert!(!env.packs.list_packs().unwrap().contains(&pack));

        env.remote.as_ref().unwrap().set_offline(true).unwrap();
        env.check_files(&v, "from the local copy");
        env.remote.as_ref().unwrap().set_offline(false).unwrap();
        assert_eq!(
            env.scrub(&v, ScrubTarget::LocalPacks).outcome,
            ScrubOutcome::Clean
        );
        assert!(found(&v).is_empty(), "a clean pass drops the finding");
        drop(v);
        env.crash(true, 1);
        env.check_files(&env.open().unwrap(), "after a power cut");
    }
}

#[test]
fn a_pack_with_damaged_framing_is_salvaged() {
    for encrypted in [false, true] {
        for part in ["header", "index", "footer"] {
            let ctx = format!("encrypted={encrypted} {part}");
            let mut env = Env::new(encrypted, false);
            let v = env.open().unwrap();
            let (_, pack) = env.add(&v, "victim", 20_000);
            env.add(&v, "other", 5000);
            let len = env.packs.pack_len(pack).unwrap();
            let offset = match part {
                "header" => 9,
                "index" => usize::try_from(len).unwrap() - PACK_FOOTER_LEN - 10,
                _ => usize::try_from(len).unwrap() - 5,
            };
            env.damage(pack, offset);
            // While running, the index in memory still finds every chunk.
            assert_eq!(
                env.scrub(&v, ScrubTarget::LocalPacks).outcome,
                ScrubOutcome::Damaged,
                "{ctx}"
            );
            assert_eq!(found(&v)[0].0, FindingItem::Pack(pack), "{ctx}");
            drop(v);

            // At rest the pack is quarantined, and only its file is affected.
            env.crash(false, 2);
            let v = env.open().unwrap();
            assert!(v.read(&root(), InodeId::new(3).unwrap(), 0, 10).is_ok());
            assert_eq!(found(&v)[0].0, FindingItem::Pack(pack), "{ctx}");
            let done = repair(&v);
            assert_eq!((done.repaired, done.unrepairable), (1, 0), "{ctx} {done:?}");
            env.check_files(&v, &ctx);
            assert_eq!(
                env.scrub(&v, ScrubTarget::LocalPacks).outcome,
                ScrubOutcome::Clean,
                "{ctx}"
            );
            drop(v);
            env.crash(true, 3);
            env.check_files(&env.open().unwrap(), &ctx);
        }
    }
}

#[test]
fn a_remote_object_is_replaced_when_damaged_missing_or_rolled_back() {
    for encrypted in [false, true] {
        for case in ["damaged", "missing", "rolled back"] {
            let ctx = format!("encrypted={encrypted} {case}");
            let mut env = Env::new(encrypted, true);
            let v = env.open().unwrap();
            let (_, other) = env.add(&v, "other", 3000);
            let (_, pack) = env.add(&v, "victim", 20_000);
            v.drain_remote().unwrap();
            assert_eq!(
                env.scrub(&v, ScrubTarget::RemoteDeep).outcome,
                ScrubOutcome::Clean
            );
            let sim = env.remote.clone().unwrap();
            let key = remote_object_key(DATASET, pack);
            match case {
                "damaged" => {
                    let at = last_chunk(&v, pack);
                    sim.corrupt_current_byte(&key, at, 4).unwrap();
                }
                "missing" => sim.delete_raw(&key).unwrap(),
                _ => {
                    let older = sim
                        .all_object_versions()
                        .unwrap()
                        .into_iter()
                        .find(|o| o.key == remote_object_key(DATASET, other))
                        .unwrap();
                    let image = older.bytes;
                    assert!(
                        sim.inject(&key, &RawDamage::OlderVersion { image })
                            .unwrap()
                    );
                }
            }
            let target = if case == "missing" {
                ScrubTarget::RemoteShallow
            } else {
                ScrubTarget::RemoteDeep
            };
            assert_eq!(
                env.scrub(&v, target).outcome,
                ScrubOutcome::Damaged,
                "{ctx}"
            );
            let done = repair(&v);
            assert_eq!(done.unrepairable + done.deferred, 0, "{ctx} {done:?}");
            assert!(done.repaired > 0, "{ctx}");
            assert_eq!(
                env.scrub(&v, ScrubTarget::RemoteDeep).outcome,
                ScrubOutcome::Clean,
                "{ctx}"
            );
            let live = v.inner.data.remote_bridge().unwrap();
            let live = live.catalog().all_packs().unwrap().len();
            let prefix = remote_dataset_prefix(DATASET);
            let stored = sim.list_objects(&prefix, None, 100).unwrap().len();
            assert_eq!(stored, live, "{ctx}: the replaced object is deleted");
            // The remote alone holds everything.
            for id in env.packs.list_packs().unwrap() {
                env.packs.delete_pack_raw(id).unwrap();
            }
            drop(v);
            env.crash(true, 4);
            env.check_files(&env.open().unwrap(), &ctx);
        }
    }
}

#[test]
fn a_pack_damaged_on_both_tiers_is_merged_chunk_by_chunk() {
    for remote_first in [false, true] {
        let mut env = Env::new(true, true);
        let v = env.open().unwrap();
        let (_, pack) = env.add(&v, "victim", 30_000);
        v.drain_remote().unwrap();
        let sim = env.remote.clone().unwrap();
        env.damage(pack, FIRST_CHUNK);
        sim.corrupt_current_byte(&remote_object_key(DATASET, pack), last_chunk(&v, pack), 4)
            .unwrap();
        let mut order = [ScrubTarget::LocalPacks, ScrubTarget::RemoteDeep];
        if remote_first {
            order.reverse();
        }
        for target in order {
            assert_eq!(env.scrub(&v, target).outcome, ScrubOutcome::Damaged);
            if remote_first {
                assert_eq!(repair(&v).unrepairable, 0);
            }
        }
        assert_eq!(repair(&v).unrepairable, 0);
        for target in order {
            assert_eq!(env.scrub(&v, target).outcome, ScrubOutcome::Clean);
        }
        env.check_files(&v, "merged");
    }
}

#[test]
fn a_damaged_catalog_row_is_read_back_from_its_object() {
    for encrypted in [false, true] {
        for at_rest in [false, true] {
            let ctx = format!("encrypted={encrypted} at_rest={at_rest}");
            let mut env = Env::new(encrypted, true);
            let mut v = env.open().unwrap();
            let (_, pack) = env.add(&v, "victim", 9000);
            env.add(&v, "other", 9000);
            v.drain_remote().unwrap();
            let key = nerofs_metadata::schema::remote_pack_key(pack);
            // The version byte would mean a newer format, not damage.
            env.edit_rows(PREFIX_REMOTE_PACK, |k, mut row| {
                if k == key {
                    row.truncate(row.len() - 3);
                }
                Some(row)
            });
            if at_rest {
                drop(v);
                env.crash(false, 5);
                v = env.open().unwrap();
            } else {
                assert_eq!(
                    env.scrub(&v, ScrubTarget::Manifests).outcome,
                    ScrubOutcome::Damaged,
                    "{ctx}"
                );
            }
            assert_eq!(found(&v)[0].0, FindingItem::CatalogRow(pack), "{ctx}");
            env.check_files(&v, &ctx);
            assert_eq!(kind(v.run_gc(&eager())), ErrorKind::Corrupt, "{ctx}");
            assert_eq!(repair(&v).repaired, 1, "{ctx}");
            assert_eq!(found(&v)[0].3, RepairAction::CatalogRow, "{ctx}");
            v.run_gc(&eager()).unwrap();
            for target in [ScrubTarget::Manifests, ScrubTarget::RemoteDeep] {
                assert_eq!(env.scrub(&v, target).outcome, ScrubOutcome::Clean, "{ctx}");
            }
            drop(v);
            env.crash(true, 6);
            env.check_files(&env.open().unwrap(), &ctx);
        }
    }
}

/// Row and object both damaged: the local copy replaces them while the catalog in memory is good,
/// and otherwise the row goes only because every chunk is held elsewhere.
#[test]
fn a_catalog_row_without_its_object_is_replaced_from_the_local_copy() {
    for at_rest in [false, true] {
        let mut env = Env::new(false, true);
        let mut v = env.open().unwrap();
        let (_, pack) = env.add(&v, "victim", 9000);
        v.drain_remote().unwrap();
        env.damage_row(&nerofs_metadata::schema::remote_pack_key(pack));
        env.edit_rows(PREFIX_REMOTE_PACK, |_, mut row| {
            row.truncate(row.len() - 3);
            Some(row)
        });
        let sim = env.remote.clone().unwrap();
        sim.delete_raw(&remote_object_key(DATASET, pack)).unwrap();
        if at_rest {
            drop(v);
            env.crash(false, 5);
            v = env.open().unwrap();
        } else {
            env.scrub(&v, ScrubTarget::Manifests);
        }
        assert_eq!(repair(&v).repaired, 1, "at_rest={at_rest}");
        v.drain_remote().unwrap();
        assert_eq!(
            env.scrub(&v, ScrubTarget::RemoteDeep).outcome,
            ScrubOutcome::Clean
        );
        v.run_gc(&eager()).unwrap();
        env.check_files(&v, "row and object");
    }
}

#[test]
fn a_damaged_casefold_index_is_rebuilt() {
    for encrypted in [false, true] {
        for case in ["row lost", "row damaged", "row left over"] {
            let ctx = format!("encrypted={encrypted} {case}");
            let mut env = Env::new(encrypted, false);
            env.profile = SemanticProfile::Mixed;
            let v = env.open().unwrap();
            for name in ["Alpha", "Beta", "Gamma"] {
                env.add(&v, name, 100);
            }
            assert_eq!(
                env.scrub(&v, ScrubTarget::NameIndex).outcome,
                ScrubOutcome::Clean,
                "{ctx}"
            );
            let mut n = 0;
            env.edit_rows(PREFIX_CASEFOLD, |_, mut row| {
                n += 1;
                if n > 1 {
                    return Some(row);
                }
                if case == "row lost" {
                    return None;
                }
                let last = row.last_mut().unwrap();
                *last ^= 1;
                Some(row)
            });
            if case == "row left over" {
                let (mut key, value) = rows(&env.engine, PREFIX_CASEFOLD).pop().unwrap();
                *key.last_mut().unwrap() ^= 1;
                let mut w = env.engine.write().unwrap();
                w.put(&key, &value).unwrap();
                w.commit(Commit::Checkpoint).unwrap();
            }
            assert_eq!(
                env.scrub(&v, ScrubTarget::NameIndex).outcome,
                ScrubOutcome::Damaged,
                "{ctx}"
            );
            let done = repair(&v);
            assert_eq!(done.repaired, 1, "{ctx} {done:?}");
            assert_eq!(found(&v)[0].3, RepairAction::IndexRebuild, "{ctx}");
            assert_eq!(rows(&env.engine, PREFIX_CASEFOLD).len(), 3, "{ctx}");
            for name in ["ALPHA", "beta", "gAMMA"] {
                assert!(v.lookup(&root(), ROOT, name.as_bytes()).is_ok(), "{ctx}");
            }
            assert_eq!(
                env.scrub(&v, ScrubTarget::NameIndex).outcome,
                ScrubOutcome::Clean,
                "{ctx}"
            );
            drop(v);
            env.crash(true, 7);
            let v = env.open().unwrap();
            assert!(v.lookup(&root(), ROOT, b"alpha").is_ok(), "{ctx}");
        }
    }
}

#[test]
fn journal_damage_under_a_running_dataset_is_retired() {
    for encrypted in [false, true] {
        for active in [false, true] {
            let ctx = format!("encrypted={encrypted} active={active}");
            let mut env = Env::new(encrypted, false);
            env.retain = true;
            let v = env.open().unwrap();
            // Without a remote tier nothing is ever drained, so checkpoints keep the segments.
            for i in 0..6 {
                env.add(&v, &format!("f{i}"), 5000);
            }
            let names = super::segment_files(&env.dir);
            assert!(names.len() > 2, "{ctx}: {names:?}");
            drop(v);
            env.retain = false;
            let v = env.open().unwrap();
            // Acknowledged, and only in the journal.
            let ino = v.create(&root(), ROOT, b"late", 0o644).unwrap().ino;
            v.write(&root(), ino, 0, &[7; 3000], Durability::LocalDurable)
                .unwrap();
            env.files.insert(ino, vec![7; 3000]);
            let names = super::segment_files(&env.dir);
            let name = if active {
                names.last().unwrap()
            } else {
                names.first().unwrap()
            };
            let len = env.dir.durable_bytes(name).unwrap().unwrap().len();
            let flip = Damage::BitFlip {
                offset: len / 2,
                bit: 3,
            };
            assert!(env.dir.damage_media(name, &flip).unwrap());

            let report = env.scrub(&v, ScrubTarget::Journal);
            assert_eq!(report.outcome, ScrubOutcome::Damaged, "{ctx}");
            assert_eq!(report.open_findings, 0, "{ctx}: retired at once");
            let f = found(&v);
            assert_eq!(f.len(), 1, "{ctx}");
            assert_eq!(f[0].2, FindingState::Repaired, "{ctx}");
            assert_eq!(f[0].3, RepairAction::SegmentRetired, "{ctx}");
            assert!(!super::segment_files(&env.dir).contains(name), "{ctx}");
            assert_eq!(
                env.scrub(&v, ScrubTarget::Journal).outcome,
                ScrubOutcome::Clean,
                "{ctx}"
            );
            env.add(&v, "after", 2000);
            drop(v);
            env.dir.drop_caches().unwrap();
            env.crash(true, 8);
            env.check_files(&env.open().unwrap(), &ctx);
        }
    }
}

/// A checkpoint that fails must keep the damaged segment: it may be the only copy.
#[test]
fn journal_damage_is_kept_when_the_checkpoint_fails() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    env.add(&v, "a", 3000);
    v.write(
        &root(),
        *env.files.keys().next().unwrap(),
        0,
        &[1; 100],
        Durability::LocalDurable,
    )
    .unwrap();
    let names = super::segment_files(&env.dir);
    let flip = Damage::BitFlip { offset: 60, bit: 1 };
    assert!(env.dir.damage_media(&names[0], &flip).unwrap());
    env.packs.fail_sync_in(0).unwrap();
    env.clock.advance(Duration::from_secs(1));
    let e = journal_pass(&v, &env.clock).unwrap_err();
    assert!(!v.failures().is_empty(), "{e}");
    assert_eq!(super::segment_files(&env.dir), names);
}

#[test]
fn journal_damage_at_rest_below_the_checkpoint_is_skipped() {
    let mut env = Env::new(true, false);
    env.retain = true;
    let v = env.open().unwrap();
    for i in 0..6 {
        env.add(&v, &format!("f{i}"), 5000);
    }
    drop(v);
    let name = super::segment_files(&env.dir).remove(0);
    let zero = Damage::Zero {
        offset: 100,
        len: 512,
    };
    assert!(env.dir.damage_media(&name, &zero).unwrap());
    env.dir.drop_caches().unwrap();
    env.crash(false, 9);
    let v = env.open().unwrap();
    env.check_files(&v, "journal at rest");
    let f = found(&v);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].3, RepairAction::SegmentRetired);
    // The row is stored although nothing was written since.
    v.checkpoint().unwrap();
    drop(v);
    env.crash(true, 10);
    assert_eq!(found(&env.open().unwrap()).len(), 1);
}

#[test]
fn metadata_damage_under_a_running_dataset_stops_writes_and_keeps_the_file() {
    let d = tempfile::tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let engine = Arc::new(redb_engine::open(d.path()).unwrap());
    let dir = SimDir::new();
    let v = Vfs::open(
        engine,
        dir.clone(),
        Arc::new(SimData::new()),
        DATASET,
        dyn_clock(&clock),
        manual_options(),
    )
    .unwrap();
    for i in 0..50 {
        put(&v, &format!("file {i}"), b"x");
    }
    let clean = scrub(&v, &clock, ScrubTarget::Metadata);
    assert!(
        matches!(
            clean.outcome,
            ScrubOutcome::Clean | ScrubOutcome::Inconclusive
        ),
        "{clean:?}"
    );
    assert_eq!(clean.open_findings, 0);

    let path = std::fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .max_by_key(|p| std::fs::metadata(p).unwrap().len())
        .unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    for b in bytes.iter_mut().skip(4096) {
        *b ^= 0xA5;
    }
    std::fs::write(&path, &bytes).unwrap();
    let report = scrub(&v, &clock, ScrubTarget::Metadata);
    assert_eq!(report.outcome, ScrubOutcome::Damaged);
    assert_eq!(v.failures(), vec![FailureCause::Engine]);
    assert_eq!(
        kind(v.create(&root(), ROOT, b"new", 0o644)),
        ErrorKind::ReadOnly
    );
    drop(v);
    // The damage is still there to be seen: nothing was written over it.
    let after = std::fs::read(&path).unwrap();
    let kept = after[4096..]
        .iter()
        .zip(&bytes[4096..])
        .filter(|(a, b)| a == b);
    assert!(kept.count() > (bytes.len() - 4096) / 2);
    assert_eq!(
        kind(redb_engine::open(d.path()).map(drop)),
        ErrorKind::Corrupt
    );
}

// Table 4.2.

#[test]
fn a_chunk_without_another_copy_is_reported_and_costs_only_its_range() {
    let mut env = Env::new(true, false);
    let v = env.open().unwrap();
    let (victim, pack) = env.add(&v, "victim", 30_000);
    env.add(&v, "other", 3000);
    env.damage(pack, FIRST_CHUNK);
    env.scrub(&v, ScrubTarget::LocalPacks);
    let f = v.scrub_findings(None, 10).unwrap().remove(0);
    assert_eq!(f.affected.len(), 1);
    let lost = f.affected[0];
    assert!(lost.len < 30_000);
    let done = repair(&v);
    assert_eq!((done.repaired, done.unrepairable), (0, 1), "{done:?}");
    assert_eq!(v.scrub_metrics().unwrap().unrepairable, 1);
    assert_eq!(
        kind(v.read(&root(), victim, lost.offset, 10)),
        ErrorKind::Corrupt
    );
    let end = lost.offset + lost.len;
    let at = if end < 30_000 { end } else { 0 };
    let want = &env.files[&victim][usize::try_from(at).unwrap()..][..10];
    assert_eq!(v.read(&root(), victim, at, 10).unwrap(), want);
    // Not tried again until another pass has seen it.
    assert_eq!(repair(&v).attempted, 0);
    env.scrub(&v, ScrubTarget::LocalPacks);
    assert_eq!(repair(&v).attempted, 1);
    // Writing the range again replaces the chunk, and the damage is nobody's any more.
    v.write(&root(), victim, 0, &[9; 30_000], Durability::LocalDurable)
        .unwrap();
    env.files.insert(victim, vec![9; 30_000]);
    flush(&v);
    let report = env.scrub(&v, ScrubTarget::LocalPacks);
    assert_eq!(report.open_findings, 0);
    assert!(v.scrub_metrics().unwrap().dead_chunks > 0);
    env.check_files(&v, "rewritten");
}

#[test]
fn a_damaged_manifest_costs_one_file_and_stops_sweeping() {
    for encrypted in [false, true] {
        let mut env = Env::new(encrypted, true);
        let v = env.open().unwrap();
        let (victim, _) = env.add(&v, "victim", 9000);
        let (dead, _) = env.add(&v, "dead", 9000);
        env.add(&v, "other", 9000);
        v.drain_remote().unwrap();
        env.edit_rows(PREFIX_MANIFEST, |k, mut row| {
            if k == manifest_key(victim, 0) {
                // The root hash. Without encryption the key epoch and tag of an extent are not
                // covered by it.
                row[60] ^= 4;
            }
            Some(row)
        });
        assert_eq!(
            env.scrub(&v, ScrubTarget::Manifests).outcome,
            ScrubOutcome::Damaged
        );
        // The copy in memory still works, but nothing is swept on its word.
        env.check_files(&v, "from memory");
        assert_eq!(kind(v.run_gc(&eager())), ErrorKind::Corrupt);
        drop(v);
        env.crash(false, 11);

        let v = env.open().unwrap();
        env.files.remove(&victim);
        env.files.remove(&dead);
        env.check_files(&v, "other files");
        assert_eq!(kind(v.read(&root(), victim, 0, 10)), ErrorKind::Corrupt);
        assert_eq!(
            kind(v.write(&root(), victim, 0, b"x", Durability::LocalDurable)),
            ErrorKind::Corrupt
        );
        assert!(v.failures().is_empty());
        assert_eq!(repair(&v).unrepairable, 1);
        v.unlink(&root(), ROOT, b"dead").unwrap();
        flush(&v);
        let packs = env.packs.list_packs().unwrap();
        for _ in 0..3 {
            assert_eq!(kind(v.run_gc(&eager())), ErrorKind::Corrupt);
        }
        assert_eq!(env.packs.list_packs().unwrap(), packs, "nothing is swept");

        v.unlink(&root(), ROOT, b"victim").unwrap();
        flush(&v);
        v.run_gc(&eager()).unwrap();
        v.run_gc(&eager()).unwrap();
        assert!(env.packs.list_packs().unwrap().len() < packs.len());
        assert_eq!(
            env.scrub(&v, ScrubTarget::Manifests).outcome,
            ScrubOutcome::Clean
        );
        env.check_files(&v, "after the removal");
    }
}

#[test]
fn a_damaged_inode_row_costs_one_file() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    let (victim, _) = env.add(&v, "victim", 100);
    env.add(&v, "other", 100);
    env.edit_rows(inode_key(victim)[0], |k, mut row| {
        if k == inode_key(victim) {
            row.truncate(row.len() - 1);
        }
        Some(row)
    });
    assert_eq!(kind(v.getattr(victim)), ErrorKind::Corrupt);
    env.files.remove(&victim);
    env.check_files(&v, "other files");
}

#[test]
fn journal_damage_above_the_checkpoint_refuses_the_open() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    let (ino, _) = env.add(&v, "f", 5000);
    for i in 0..12 {
        v.write(
            &root(),
            ino,
            i * 4000,
            &[i as u8; 4000],
            Durability::LocalDurable,
        )
        .unwrap();
    }
    drop(v);
    let names = super::segment_files(&env.dir);
    assert!(names.len() > 2);
    let flip = Damage::BitFlip {
        offset: 3000,
        bit: 3,
    };
    assert!(env.dir.damage_media(&names[1], &flip).unwrap());
    env.dir.drop_caches().unwrap();
    env.crash(false, 12);
    assert_eq!(kind(env.open()), ErrorKind::Corrupt);
    assert_eq!(super::segment_files(&env.dir), names, "nothing was removed");
}

#[test]
fn native_file_data_is_unverifiable() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let v = Vfs::open(
        Arc::new(MemEngine::new()),
        SimDir::new(),
        Arc::new(SimData::new()),
        DATASET,
        dyn_clock(&clock),
        manual_options(),
    )
    .unwrap();
    put(&v, "f", b"data");
    for target in [ScrubTarget::LocalPacks, ScrubTarget::Metadata] {
        let report = scrub(&v, &clock, target);
        assert_eq!(report.outcome, ScrubOutcome::Unverifiable, "{target:?}");
        assert!(report.completed.is_some());
    }
    assert_eq!(v.scrub_metrics().unwrap().unverifiable, 2);
    for target in [
        ScrubTarget::Manifests,
        ScrubTarget::RemoteDeep,
        ScrubTarget::NameIndex,
    ] {
        let step = v.scrub_step(target, ScrubBudget::default());
        assert_eq!(kind(step), ErrorKind::Unsupported);
    }
}

#[test]
fn a_dead_damaged_chunk_is_only_counted() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    let (gone, pack) = env.add(&v, "gone", 1000);
    env.add(&v, "other", 1000);
    v.unlink(&root(), ROOT, b"gone").unwrap();
    env.files.remove(&gone);
    flush(&v);
    env.damage(pack, FIRST_CHUNK);
    let report = env.scrub(&v, ScrubTarget::LocalPacks);
    assert_eq!(report.outcome, ScrubOutcome::Clean);
    assert_eq!(report.open_findings, 0);
    assert_eq!(v.scrub_metrics().unwrap().dead_chunks, 1);
    v.run_gc(&eager()).unwrap();
    v.run_gc(&eager()).unwrap();
    assert!(!env.packs.list_packs().unwrap().contains(&pack));
}

// Rules, schedule and state.

#[test]
fn an_unstable_read_is_never_repaired() {
    let mut env = Env::new(false, true);
    let v = env.open().unwrap();
    env.add(&v, "victim", 1000);
    v.drain_remote().unwrap();
    // Every read of the pack goes wrong once in another way.
    for (offset, xor) in [(20, 1), (30, 2)] {
        env.packs
            .queue_read_fault(SimReadFault::FlipByte { offset, xor })
            .unwrap();
    }
    let before = env.packs.list_packs().unwrap();
    assert_eq!(
        env.scrub(&v, ScrubTarget::LocalPacks).outcome,
        ScrubOutcome::Inconclusive
    );
    assert_eq!(found(&v)[0].1, FindingClass::Unstable);
    assert_eq!(repair(&v), RepairReport::default());
    assert_eq!(env.packs.list_packs().unwrap(), before);
}

/// One pack with the chunks of two files.
fn shared_pack(env: &mut Env, v: &ObjVfs) -> (InodeId, InodeId, u64) {
    let mut inos = Vec::new();
    for (name, fill) in [("a", 1u8), ("b", 2)] {
        let ino = v.create(&root(), ROOT, name.as_bytes(), 0o644).unwrap().ino;
        v.write(&root(), ino, 0, &[fill; 1000], Durability::LocalDurable)
            .unwrap();
        env.files.insert(ino, vec![fill; 1000]);
        inos.push(ino);
    }
    flush(v);
    let packs = env.packs.list_packs().unwrap();
    assert_eq!(packs.len(), 1);
    (inos[0], inos[1], packs[0])
}

type Hook = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

/// A remote that runs a hook just before the next object is read in part or written.
struct Hooked(SimRemote, Hook);

impl std::fmt::Debug for Hooked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hooked")
    }
}

impl Hooked {
    fn run(&self) {
        let hook = self.1.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }
}

impl RemoteStore for Hooked {
    fn caps(&self) -> RemoteCaps {
        self.0.caps()
    }
    fn put_object(&self, key: &str, body: &[u8], opts: PutOpts) -> Result<PutReceipt> {
        self.run();
        self.0.put_object(key, body, opts)
    }
    fn get_range(&self, key: &str, start: u64, len: usize) -> Result<Vec<u8>> {
        self.run();
        self.0.get_range(key, start, len)
    }
    fn get_object(&self, key: &str) -> Result<Vec<u8>> {
        self.0.get_object(key)
    }
    fn head_object(&self, key: &str) -> Result<ObjectMeta> {
        self.0.head_object(key)
    }
    fn delete_object(&self, key: &str) -> Result<()> {
        self.0.delete_object(key)
    }
    fn list_objects(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ObjectMeta>> {
        self.0.list_objects(prefix, after, limit)
    }
    fn health(&self) -> RemoteHealth {
        self.0.health()
    }
}

/// What a [`Faulty`] store does wrong.
#[derive(Debug, Default)]
struct Faults {
    /// How many of the next objects it is asked about do not exist, it says.
    denials: u32,
    /// Which full read returns a wrong byte, and where.
    misread: Option<(u32, usize)>,
    reads: u32,
}

#[derive(Debug)]
struct Faulty(SimRemote, Arc<Mutex<Faults>>);

impl RemoteStore for Faulty {
    fn caps(&self) -> RemoteCaps {
        self.0.caps()
    }
    fn put_object(&self, key: &str, body: &[u8], opts: PutOpts) -> Result<PutReceipt> {
        self.0.put_object(key, body, opts)
    }
    fn get_range(&self, key: &str, start: u64, len: usize) -> Result<Vec<u8>> {
        self.0.get_range(key, start, len)
    }
    fn get_object(&self, key: &str) -> Result<Vec<u8>> {
        let mut bytes = self.0.get_object(key)?;
        let mut faults = self.1.lock().unwrap();
        faults.reads += 1;
        if let Some((n, at)) = faults.misread
            && n == faults.reads
        {
            bytes[at] ^= 4;
        }
        Ok(bytes)
    }
    fn head_object(&self, key: &str) -> Result<ObjectMeta> {
        let mut faults = self.1.lock().unwrap();
        if faults.denials > 0 {
            faults.denials -= 1;
            return Err(Error::new(ErrorKind::NotFound, "denied"));
        }
        drop(faults);
        self.0.head_object(key)
    }
    fn delete_object(&self, key: &str) -> Result<()> {
        self.0.delete_object(key)
    }
    fn list_objects(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ObjectMeta>> {
        self.0.list_objects(prefix, after, limit)
    }
    fn health(&self) -> RemoteHealth {
        self.0.health()
    }
}

/// While the repair copies a pack, a write is applied that refers to a chunk of it which was dead
/// when the repair chose what to copy (rule 5).
#[test]
fn a_chunk_that_comes_alive_during_the_repair_is_kept() {
    for target in [ScrubTarget::LocalPacks, ScrubTarget::RemoteDeep] {
        let mut env = Env::new(false, true);
        let sim = env.remote.clone().unwrap();
        let hook: Hook = Arc::default();
        let store = Arc::new(Hooked(sim.clone(), Arc::clone(&hook)));
        let v = Arc::new(env.open_with(ApplierMode::Manual, Some(store)).unwrap());
        let (a, b, pack) = shared_pack(&mut env, &v);
        v.drain_remote().unwrap();
        // The chunk of `a` is damaged and has to be fetched; that of `b` is intact and dead.
        let data = v.inner.data.scrub_data().unwrap();
        let members = data.pack_addresses(pack, true).unwrap();
        let uses = data.uses_of(&members).unwrap();
        let address = uses.iter().find(|u| u.ino == a).unwrap().address;
        let meta = v.inner.data.remote_bridge().unwrap();
        let meta = meta.catalog().get_pack(pack).unwrap().unwrap();
        let span = meta.chunks.iter().find(|c| c.0 == address).unwrap();
        let at = usize::try_from(span.1).unwrap() + 4;
        v.unlink(&root(), ROOT, b"b").unwrap();
        env.files.remove(&b);
        flush(&v);
        if target == ScrubTarget::LocalPacks {
            env.damage(pack, at);
        } else {
            sim.corrupt_current_byte(&remote_object_key(DATASET, pack), at, 4)
                .unwrap();
        }
        assert!(env.scrub(&v, target).open_findings > 0);
        let writer = Arc::clone(&v);
        *hook.lock().unwrap() = Some(Box::new(move || {
            put(&writer, "c", &[2; 1000]);
        }));
        assert!(repair(&v).repaired > 0, "{target:?}");
        assert!(hook.lock().unwrap().is_none(), "the hook has run");
        let c = v.lookup(&root(), ROOT, b"c").unwrap().ino;
        env.files.insert(c, vec![2; 1000]);
        // Each tier must have its own copy.
        let holds = |remote: bool| {
            let data = v.inner.data.scrub_data().unwrap();
            let local = v.inner.data.local_pack_summaries().unwrap();
            data.known_live().unwrap().into_iter().all(|a| {
                if remote {
                    data.is_remote(a).unwrap()
                } else {
                    local.iter().any(|s| s.chunks.iter().any(|c| c.0 == a))
                }
            })
        };
        assert!(holds(false) && holds(true), "{target:?}");
        env.check_files(&v, "alive again");
        assert!(v.failures().is_empty());
    }
}

/// Rule 8: the damaged pack may hold chunks of the file whose manifest is lost.
#[test]
fn a_damaged_pack_is_kept_while_a_manifest_is_unknown() {
    for target in [ScrubTarget::LocalPacks, ScrubTarget::RemoteDeep] {
        let mut env = Env::new(false, true);
        let v = env.open().unwrap();
        let (_, b, pack) = shared_pack(&mut env, &v);
        v.drain_remote().unwrap();
        env.edit_rows(PREFIX_MANIFEST, |k, mut row| {
            if k == manifest_key(b, 0) {
                row[60] ^= 4;
            }
            Some(row)
        });
        drop(v);
        env.crash(false, 17);
        env.files.remove(&b);
        let v = env.open().unwrap();
        let sim = env.remote.clone().unwrap();
        let key = remote_object_key(DATASET, pack);
        if target == ScrubTarget::LocalPacks {
            env.damage(pack, 9);
        } else {
            sim.corrupt_current_byte(&key, 9, 4).unwrap();
        }
        env.scrub(&v, target);
        let done = repair(&v);
        assert_eq!((done.repaired, done.unrepairable), (0, 2), "{done:?}");
        assert!(env.packs.list_packs().unwrap().contains(&pack));
        assert!(
            sim.all_object_versions()
                .unwrap()
                .iter()
                .any(|o| o.key == key)
        );
        env.check_files(&v, "the readable file");
        // Once the file is gone, the pack can go too.
        v.unlink(&root(), ROOT, b"b").unwrap();
        flush(&v);
        env.scrub(&v, target);
        assert_eq!(repair(&v).repaired, 1, "{target:?}");
        env.check_files(&v, "the readable file");
    }
}

#[test]
fn a_manifest_with_a_chunk_nobody_lists_is_reported_and_recovers() {
    let mut env = Env::new(true, true);
    let v = env.open().unwrap();
    let (victim, pack) = env.add(&v, "victim", 1000);
    env.add(&v, "other", 1000);
    drop(v);
    // Without its framing and without a remote copy nothing lists the chunk.
    env.damage(pack, 9);
    env.crash(false, 18);
    let v = env.open().unwrap();
    env.scrub(&v, ScrubTarget::Manifests);
    let f = found(&v);
    assert!(
        f.iter()
            .any(|f| (f.0, f.1) == (FindingItem::Manifest(victim), FindingClass::MissingChunk)),
        "{f:?}"
    );
    let done = repair(&v);
    assert_eq!((done.repaired, done.gone), (1, 1), "{done:?}");
    env.check_files(&v, "salvaged");
}

#[test]
fn an_outage_pauses_the_pass_without_findings() {
    let mut env = Env::new(false, true);
    let v = env.open().unwrap();
    for i in 0..4 {
        env.add(&v, &format!("f{i}"), 2000);
    }
    v.drain_remote().unwrap();
    let sim = env.remote.clone().unwrap();
    for target in [ScrubTarget::RemoteShallow, ScrubTarget::RemoteDeep] {
        env.clock.advance(Duration::from_secs(60));
        let one = ScrubBudget {
            max_objects: 1,
            ..ScrubBudget::default()
        };
        assert!(v.scrub_step(target, one).unwrap().complete.is_none());
        sim.set_offline(true).unwrap();
        let report = env.scrub(&v, target);
        assert_eq!(report.completed, None);
        assert_eq!(report.outcome, ScrubOutcome::Inconclusive);
        assert!(found(&v).is_empty());
        sim.set_offline(false).unwrap();
        let report = env.scrub(&v, target);
        assert_eq!(report.outcome, ScrubOutcome::Clean, "{target:?}");
        assert!(report.completed.is_some());
    }
    // Repair waits for the remote as well.
    env.damage(env.packs.list_packs().unwrap()[0], FIRST_CHUNK);
    env.scrub(&v, ScrubTarget::LocalPacks);
    sim.set_offline(true).unwrap();
    let done = repair(&v);
    assert_eq!((done.deferred, done.repaired), (1, 0), "{done:?}");
    assert_eq!(done.deferred_because, Some(ErrorKind::Unavailable));
    assert_eq!(found(&v)[0].2, FindingState::Open);
    sim.set_offline(false).unwrap();
    env.clock.advance(Duration::from_secs(60));
    assert_eq!(repair(&v).repaired, 1);
    env.check_files(&v, "after the outage");
}

#[test]
fn the_sixth_damage_stops_repair_until_an_operator_resumes_it() {
    let mut env = Env::new(true, true);
    let v = env.open().unwrap();
    let packs: Vec<u64> = (0..7)
        .map(|i| env.add(&v, &format!("f{i}"), 1000).1)
        .collect();
    v.drain_remote().unwrap();
    for &p in &packs {
        env.damage(p, FIRST_CHUNK);
    }
    env.scrub(&v, ScrubTarget::LocalPacks);
    let done = repair(&v);
    assert_eq!((done.repaired, done.paused), (5, true), "{done:?}");
    assert!(v.scrub_metrics().unwrap().auto_repair_paused);
    drop(v);
    env.crash(true, 13);

    let v = env.open().unwrap();
    let done = repair(&v);
    assert_eq!((done.attempted, done.paused), (0, true), "still stopped");
    // Scrub goes on reporting.
    assert_eq!(env.scrub(&v, ScrubTarget::LocalPacks).open_findings, 2);
    assert!(repair(&v).paused, "a new pass does not resume it");
    v.resume_auto_repair().unwrap();
    let done = repair(&v);
    assert_eq!((done.repaired, done.paused), (2, false), "{done:?}");
    env.check_files(&v, "resumed");
}

#[test]
fn a_pass_goes_on_after_a_restart() {
    let mut env = Env::new(true, false);
    let v = env.open().unwrap();
    let packs: Vec<u64> = (0..6)
        .map(|i| env.add(&v, &format!("f{i}"), 3000).1)
        .collect();
    let whole = env.scrub(&v, ScrubTarget::LocalPacks).bytes_read;
    env.damage(packs[0], FIRST_CHUNK);
    let small = ScrubBudget {
        max_bytes: 1,
        ..ScrubBudget::default()
    };
    let mut read = 0;
    while read < whole / 2 {
        env.clock.advance(Duration::from_secs(60));
        let step = v.scrub_step(ScrubTarget::LocalPacks, small).unwrap();
        assert!(step.complete.is_none());
        read += step.bytes_read;
    }
    // The state alone is reason enough for the periodic checkpoint.
    env.clock.advance(Duration::from_secs(2_000_000));
    v.apply_pending().unwrap();
    drop(v);
    env.crash(true, 14);

    let v = env.open().unwrap();
    let status = v.scrub_status(&ScrubSchedule::default()).unwrap();
    let local = status
        .iter()
        .find(|s| s.target == ScrubTarget::LocalPacks)
        .unwrap();
    assert!(local.in_progress && local.due);
    let rest = env.scrub(&v, ScrubTarget::LocalPacks);
    assert!(rest.bytes_read < whole, "{} of {whole}", rest.bytes_read);
    assert_eq!(
        rest.outcome,
        ScrubOutcome::Damaged,
        "found before the restart"
    );
    assert_eq!(rest.open_findings, 1);
}

#[test]
fn steps_keep_to_the_rate() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    for i in 0..5 {
        env.add(&v, &format!("f{i}"), 40_000);
    }
    v.set_scrub_rates(ScrubRates {
        local_bytes_per_sec: 10_000,
        remote_bytes_per_sec: 1,
    })
    .unwrap();
    let small = ScrubBudget {
        max_bytes: 1,
        ..ScrubBudget::default()
    };
    let start = env.clock.monotonic();
    let mut read = 0;
    let mut waited = Duration::ZERO;
    loop {
        let step = v.scrub_step(ScrubTarget::LocalPacks, small).unwrap();
        read += step.bytes_read;
        if step.complete.is_some() {
            break;
        }
        if let Some(d) = step.retry_after {
            assert_eq!(step.bytes_read, 0);
            waited += d;
            env.clock.advance(d);
        }
    }
    assert!(read >= 200_000);
    let secs = env
        .clock
        .monotonic()
        .saturating_duration_since(start)
        .as_secs();
    assert_eq!(waited.as_secs(), secs);
    // The last read is not waited for.
    assert!(
        (read / 10_000 - 5..=read / 10_000).contains(&secs),
        "{secs}"
    );
}

#[test]
fn nothing_runs_by_itself_and_the_schedule_reports_what_is_late() {
    let mut env = Env::new(false, true);
    let v = env.open().unwrap();
    env.add(&v, "f", 3000);
    v.drain_remote().unwrap();
    env.clock.advance(DAY);
    v.apply_pending().unwrap();
    flush(&v);
    assert_eq!(v.scrub_metrics().unwrap().bytes_scanned, 0);
    assert!(rows(&env.engine, PREFIX_SCRUB).is_empty());

    let schedule = ScrubSchedule::default();
    let mut steps = 0;
    while let Some(step) = v.scrub_due_step(&schedule, ScrubBudget::default()).unwrap() {
        if let Some(d) = step.retry_after {
            env.clock.advance(d);
        }
        steps += 1;
        assert!(steps < 1000);
    }
    let status = v.scrub_status(&schedule).unwrap();
    assert_eq!(status.len(), 6, "all but the name index: {status:?}");
    assert!(status.iter().all(|s| s.completed.is_some() && !s.due));

    env.clock.advance(DAY + Duration::from_secs(1));
    let due = |v: &ObjVfs| -> Vec<ScrubTarget> {
        let mut s = v.scrub_status(&schedule).unwrap();
        s.retain(|s| s.due);
        s.iter().map(|s| s.target).collect()
    };
    assert_eq!(due(&v), [ScrubTarget::RemoteShallow]);
    env.clock.advance(DAY);
    let late: Vec<_> = v
        .scrub_status(&schedule)
        .unwrap()
        .into_iter()
        .filter(|s| s.overdue)
        .map(|s| s.target)
        .collect();
    assert_eq!(late, [ScrubTarget::RemoteShallow]);
}

#[test]
fn stored_rows_are_sealed_on_encrypted_datasets() {
    for encrypted in [false, true] {
        let mut env = Env::new(encrypted, false);
        let v = env.open().unwrap();
        let (_, pack) = env.add(&v, "f", 3000);
        env.damage(pack, FIRST_CHUNK);
        env.scrub(&v, ScrubTarget::LocalPacks);
        v.checkpoint().unwrap();
        let stored = rows(&env.engine, PREFIX_SCRUB);
        assert_eq!(stored.len(), 2, "one state and one finding");
        for (_, row) in stored {
            let plain = ScrubStateRow::decode(&row).is_ok() || FindingRow::decode(&row).is_ok();
            assert_eq!(plain, !encrypted);
        }
        // A damaged row costs a repeated scan and nothing else.
        env.edit_rows(PREFIX_SCRUB, |_, _| Some(vec![1, 2, 3]));
        drop(v);
        env.crash(false, 15);
        let v = env.open().unwrap();
        assert!(found(&v).is_empty());
        assert_eq!(env.scrub(&v, ScrubTarget::LocalPacks).open_findings, 1);
    }
}

#[test]
fn a_repair_leaves_the_space_of_acknowledged_writes_alone() {
    let mut env = Env::new(false, true);
    let v = env.open().unwrap();
    let (_, pack) = env.add(&v, "victim", 40_000);
    v.drain_remote().unwrap();
    env.damage(pack, FIRST_CHUNK);
    drop(v);
    // Room for the copy of one pack, or for the write, but not for both.
    env.capacity = 125_000;
    let v = env.open().unwrap();
    env.scrub(&v, ScrubTarget::LocalPacks);
    let ino = v.create(&root(), ROOT, b"w", 0o644).unwrap().ino;
    v.write(&root(), ino, 0, &[5; 40_000], Durability::LocalDurable)
        .unwrap();
    env.files.insert(ino, vec![5; 40_000]);
    let done = repair(&v);
    assert_eq!(done.deferred_because, Some(ErrorKind::NoSpace), "{done:?}");
    flush(&v);
    assert!(v.failures().is_empty());
    assert_eq!(found(&v)[0].2, FindingState::Open);
}

// Crash points.

/// Runs `repair_findings` with a fault at every write and sync in turn, crashes, and checks that
/// the data survived and that the repair can be completed.
fn crash_points(ctx: &str, least: usize, prepare: impl Fn(&mut Env, &ObjVfs) -> ScrubTarget) {
    let mut hits = 0;
    for power in [false, true] {
        for site in ["pack write", "pack sync", "journal write", "journal sync"] {
            for n in 0..12 {
                let ctx = format!("{ctx}, power={power}, {site} {n}");
                let mut env = Env::new(true, true);
                let v = env.open().unwrap();
                let target = prepare(&mut env, &v);
                assert!(env.scrub(&v, target).open_findings > 0, "{ctx}");
                flush(&v);
                match site {
                    "pack write" => env.packs.fail_write_in(n).unwrap(),
                    "pack sync" => env.packs.fail_sync_in(n).unwrap(),
                    "journal write" => env.dir.fail_write_in(n).unwrap(),
                    _ => env.dir.fail_sync_in(n).unwrap(),
                }
                let done = v.repair_findings(&RepairPolicy::default());
                let hit = !matches!(&done, Ok(r) if r.deferred == 0) || !v.failures().is_empty();
                drop(v);
                // The countdown is part of the simulated machine, so it ends here.
                env.crash(power, n);
                let Ok(v) = env.open() else {
                    // The fault had not been used up yet.
                    continue;
                };
                hits += usize::from(hit);
                env.check_files(&v, &ctx);
                env.scrub(&v, target);
                let done = repair(&v);
                assert_eq!(done.unrepairable + done.deferred, 0, "{ctx} {done:?}");
                assert_eq!(env.scrub(&v, target).open_findings, 0, "{ctx}");
                v.run_gc(&eager()).unwrap();
                v.run_gc(&eager()).unwrap();
                env.check_files(&v, &ctx);
                for t in [ScrubTarget::LocalPacks, ScrubTarget::RemoteDeep] {
                    assert_eq!(env.scrub(&v, t).open_findings, 0, "{ctx} {t:?}");
                }
            }
        }
    }
    assert!(hits >= least, "{ctx}: only {hits} faults hit the repair");
}

#[test]
fn crash_during_a_local_repair() {
    crash_points("local", 8, |env, v| {
        let (_, pack) = env.add(v, "victim", 20_000);
        env.add(v, "other", 3000);
        v.drain_remote().unwrap();
        env.damage(pack, FIRST_CHUNK);
        ScrubTarget::LocalPacks
    });
}

#[test]
fn crash_during_a_remote_repair() {
    crash_points("remote", 4, |env, v| {
        let (_, pack) = env.add(v, "victim", 20_000);
        env.add(v, "other", 3000);
        v.drain_remote().unwrap();
        let sim = env.remote.as_ref().unwrap();
        sim.corrupt_current_byte(&remote_object_key(DATASET, pack), FIRST_CHUNK, 4)
            .unwrap();
        ScrubTarget::RemoteDeep
    });
}

#[test]
fn crash_during_a_catalog_repair() {
    crash_points("catalog", 4, |env, v| {
        env.add(v, "victim", 20_000);
        v.drain_remote().unwrap();
        env.edit_rows(PREFIX_REMOTE_PACK, |_, mut row| {
            row.truncate(row.len() - 3);
            Some(row)
        });
        ScrubTarget::Manifests
    });
}

/// The upload of the replacement fails in every way the remote can fail.
#[test]
fn remote_faults_during_a_remote_repair_lose_nothing() {
    for fault in [
        RemoteFault::Timeout,
        RemoteFault::ServerError5xx,
        RemoteFault::PartialUpload(100),
        RemoteFault::LostAck,
    ] {
        let ctx = format!("{fault:?}");
        let mut env = Env::new(true, true);
        let v = env.open().unwrap();
        let (_, pack) = env.add(&v, "victim", 20_000);
        v.drain_remote().unwrap();
        let sim = env.remote.clone().unwrap();
        sim.corrupt_current_byte(&remote_object_key(DATASET, pack), FIRST_CHUNK, 4)
            .unwrap();
        env.scrub(&v, ScrubTarget::RemoteDeep);
        sim.queue_put_fault(fault).unwrap();
        repair(&v);
        assert!(v.failures().is_empty(), "{ctx}");
        env.check_files(&v, &ctx);
        env.clock.advance(Duration::from_secs(60));
        repair(&v);
        assert_eq!(
            env.scrub(&v, ScrubTarget::RemoteDeep).outcome,
            ScrubOutcome::Clean,
            "{ctx}"
        );
        v.run_gc(&eager()).unwrap();
        v.run_gc(&eager()).unwrap();
        let keys = sim.all_object_versions().unwrap();
        assert!(!keys.is_empty());
        env.check_files(&v, &ctx);
    }
}

/// The record that lets an empty active segment be sealed may be the last one before a crash. The files that
/// are there were made before it, and must not be taken for some that the journal knows nothing about.
#[test]
fn a_crash_after_the_record_that_seals_an_empty_segment() {
    for power in [false, true] {
        let mut env = Env::new(false, false);
        let v = env.open().unwrap();
        env.add(&v, "f", 30_000);
        flush(&v);
        v.reserve_ids(&mut v.begin().unwrap()).unwrap();
        drop(v);
        env.crash(power, 7);
        let v = env.open().unwrap();
        env.check_files(&v, "opened again");
        env.add(&v, "g", 100);
    }
}

#[test]
fn crash_while_a_journal_segment_is_retired() {
    for power in [false, true] {
        for site in ["sync", "dir", "pack sync"] {
            for n in 0..8 {
                let ctx = format!("power={power} {site} {n}");
                let mut env = Env::new(true, false);
                let v = env.open().unwrap();
                env.add(&v, "f", 9000);
                let ino = v.create(&root(), ROOT, b"late", 0o644).unwrap().ino;
                v.write(&root(), ino, 0, &[3; 3000], Durability::LocalDurable)
                    .unwrap();
                env.files.insert(ino, vec![3; 3000]);
                let name = super::segment_files(&env.dir).pop().unwrap();
                let flip = Damage::BitFlip {
                    offset: 100,
                    bit: 3,
                };
                assert!(env.dir.damage_media(&name, &flip).unwrap());
                match site {
                    "sync" => env.dir.fail_sync_in(n).unwrap(),
                    "dir" => env.dir.fail_dir_op_in(n).unwrap(),
                    _ => env.packs.fail_sync_in(n).unwrap(),
                }
                let pass = journal_pass(&v, &env.clock);
                let failed = !v.failures().is_empty();
                drop(v);
                // The pages in memory are the good copy while the machine runs.
                env.crash(false, n);
                let retired = !super::segment_files(&env.dir).contains(&name);
                if power && !retired {
                    // The only copy above the checkpoint is damaged on the medium: the open must
                    // refuse, not drop acknowledged records silently.
                    env.dir.drop_caches().unwrap();
                    match env.open() {
                        Ok(v) => env.check_files(&v, &ctx),
                        Err(e) => {
                            assert!(failed || pass.is_err(), "{ctx}");
                            assert!(
                                matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::Io),
                                "{ctx}: {e}"
                            );
                        }
                    }
                } else if let Ok(v) = env.open() {
                    env.check_files(&v, &ctx);
                }
            }
        }
    }
}

// Concurrency.

/// Writers, unlinks, drains, collections, checkpoints, scrubs and repairs at the same time, while
/// chunks and objects go bad.
#[test]
fn scrub_and_repair_run_beside_writers_and_gc() {
    let mut env = Env::new(true, true);
    env.capacity = 1 << 30;
    let v = Arc::new(env.open_as(ApplierMode::Thread).unwrap());
    // Every damaged chunk keeps a good copy on the other tier, so nothing may be lost.
    let kept: Vec<(InodeId, Vec<u8>)> = (0..8u8)
        .map(|i| {
            let bytes = vec![i + 1; 12_000 + usize::from(i)];
            let ino = v
                .create(&root(), ROOT, format!("kept{i}").as_bytes(), 0o644)
                .unwrap()
                .ino;
            v.write(&root(), ino, 0, &bytes, Durability::LocalDurable)
                .unwrap();
            v.sync().unwrap();
            v.run_checkpoint(true).unwrap();
            (ino, bytes)
        })
        .collect();
    v.drain_remote().unwrap();
    let bad: Vec<u64> = env.packs.list_packs().unwrap();
    v.set_scrub_rates(ScrubRates {
        local_bytes_per_sec: u64::MAX,
        remote_bytes_per_sec: u64::MAX,
    })
    .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    std::thread::scope(|s| {
        let mut writers = Vec::new();
        for t in 0..3u8 {
            let v = Arc::clone(&v);
            writers.push(s.spawn(move || {
                for i in 0..60u32 {
                    let name = format!("w{t}-{}", i % 5);
                    let ino = match v.create(&root(), ROOT, name.as_bytes(), 0o644) {
                        Ok(a) => a.ino,
                        Err(_) => v.lookup(&root(), ROOT, name.as_bytes()).unwrap().ino,
                    };
                    // The content of the kept files too, so that dead chunks come alive again.
                    let fill = (i % 8) as u8 + 1;
                    let len = 12_000 + usize::from(fill - 1);
                    v.write(&root(), ino, 0, &vec![fill; len], Durability::LocalDurable)
                        .unwrap();
                    let got = v.read(&root(), ino, 5000, 100).unwrap();
                    assert_eq!(got, vec![fill; 100]);
                    if i % 3 == 0 {
                        v.unlink(&root(), ROOT, name.as_bytes()).unwrap();
                    }
                }
            }));
        }
        let gc = s.spawn({
            let (v, stop) = (Arc::clone(&v), Arc::clone(&stop));
            move || {
                while !stop.load(Ordering::SeqCst) {
                    v.run_gc(&eager()).unwrap();
                    v.drain_remote().unwrap();
                }
            }
        });
        let scrubber = s.spawn({
            let (v, stop, packs) = (Arc::clone(&v), Arc::clone(&stop), env.packs.clone());
            let sim = env.remote.clone().unwrap();
            let clock = Arc::clone(&env.clock);
            move || {
                let mut round = 0;
                while !stop.load(Ordering::SeqCst) || round < 4 {
                    if let Some(&p) = bad.get(round) {
                        // Compaction may have moved it already.
                        if round % 2 == 0 {
                            let _ = packs.corrupt_pack_byte(p, FIRST_CHUNK, 4);
                        } else {
                            let _ = sim.corrupt_current_byte(
                                &remote_object_key(DATASET, p),
                                FIRST_CHUNK,
                                4,
                            );
                        }
                    }
                    for target in [
                        ScrubTarget::LocalPacks,
                        ScrubTarget::RemoteDeep,
                        ScrubTarget::Manifests,
                        ScrubTarget::Journal,
                    ] {
                        scrub(&v, &clock, target);
                    }
                    let policy = RepairPolicy {
                        max_repairs: u32::MAX,
                        retry_unrepairable: true,
                    };
                    let done = v.repair_findings(&policy).unwrap();
                    assert_eq!(done.unrepairable, 0, "{done:?}");
                    round += 1;
                }
            }
        });
        for w in writers {
            w.join().unwrap();
        }
        stop.store(true, Ordering::SeqCst);
        gc.join().unwrap();
        scrubber.join().unwrap();
    });
    assert!(v.failures().is_empty());
    assert!(v.scrub_metrics().unwrap().repaired > 0);
    let check = |v: &ObjVfs| {
        for (ino, bytes) in &kept {
            assert_eq!(read_all(v, *ino, bytes.len()).as_ref(), Ok(bytes));
        }
    };
    check(&v);
    for target in [ScrubTarget::LocalPacks, ScrubTarget::RemoteDeep] {
        env.scrub(&v, target);
        repair(&v);
        assert_eq!(env.scrub(&v, target).open_findings, 0, "{target:?}");
    }
    drop(v);
    env.crash(true, 16);
    check(&env.open().unwrap());
}

/// The default options work with a real clock and the applier thread as well.
#[test]
fn a_scrub_beside_the_applier_thread_stores_its_state() {
    let engine = Arc::new(MemEngine::new());
    let data = ObjectData::new(
        LocalTier::open_degraded(SimObject::new(), DATASET, 1 << 24, 64 << 10).unwrap(),
        DATASET,
        None,
        ChunkPolicy::TestSmallFastCdc,
        1 << 30,
    );
    let v = Vfs::open(
        Arc::clone(&engine),
        SimDir::new(),
        Arc::new(data),
        DATASET,
        Arc::new(SystemClock::new()) as Arc<dyn Clock>,
        VfsOptions {
            journal: JournalOptions::default(),
            applier: ApplierMode::Thread,
            ..VfsOptions::default()
        },
    )
    .unwrap();
    let step = v
        .scrub_step(ScrubTarget::LocalPacks, ScrubBudget::default())
        .unwrap();
    assert_eq!(step.complete.unwrap().outcome, ScrubOutcome::Clean);
    v.close().unwrap();
    assert_eq!(rows(&engine, PREFIX_SCRUB).len(), 1);
}

/// `scrub_step` never runs twice for one target at a time.
#[test]
fn a_target_is_scrubbed_by_one_caller_at_a_time() {
    let env = Env::new(false, false);
    let v = env.open().unwrap();
    let running = v.inner.scrub.run(ScrubTarget::LocalPacks).unwrap();
    let busy: Error = v
        .scrub_step(ScrubTarget::LocalPacks, ScrubBudget::default())
        .unwrap_err();
    assert_eq!(busy.kind(), ErrorKind::Unavailable);
    drop(running);
    assert!(
        v.scrub_step(ScrubTarget::LocalPacks, ScrubBudget::default())
            .is_ok()
    );
}

/// A large manifest is stored in pieces. All of them together are checked, a lost one costs one file,
/// and nothing of the manifest is left once the file is removed.
#[test]
fn a_lost_piece_of_a_large_manifest_costs_one_file() {
    for encrypted in [false, true] {
        let mut env = Env::new(encrypted, false);
        let v = env.open().unwrap();
        let big = put(&v, "big", &[7; 1000]);
        env.add(&v, "other", 9000);
        let mut m = v.inner.data.committed_manifest(big).unwrap().unwrap();
        let chunk = m.extents[0];
        while m.encode().len() <= 2 * MAX_VALUE {
            for _ in 0..4096 {
                m.extents.push(Extent {
                    file_offset: m.extents.len() as u64 * 1000,
                    ..chunk
                });
            }
        }
        m.file_size = m.extents.len() as u64 * 1000;
        m.recompute_merkle();
        let attr = SetAttr {
            size: Some(m.file_size),
            ..SetAttr::default()
        };
        v.setattr(&root(), big, attr).unwrap();
        flush(&v);
        v.close().unwrap();
        let mut raw = m.encode();
        if let Some(c) = &env.crypto {
            let (sub, ds) = (c.dataset_subkeys(), c.dataset_id());
            let key = manifest_key(big, 0);
            raw = c
                .with_rng(|rng| seal_meta_value(sub, ds, &key, &raw, rng))
                .unwrap();
        }
        let mut w = env.engine.write().unwrap();
        for (i, piece) in raw.chunks(MAX_VALUE).enumerate() {
            w.put(&manifest_key(big, (i * MAX_VALUE) as u64), piece)
                .unwrap();
        }
        w.commit(Commit::Checkpoint).unwrap();
        let of_big = |env: &Env| {
            let keys = rows(&env.engine, PREFIX_MANIFEST).into_iter();
            keys.filter(|(k, _)| k[..9] == manifest_key(big, 0)[..9])
                .count()
        };
        assert_eq!(of_big(&env), 3);

        let v = env.open().unwrap();
        assert_eq!(v.read(&root(), big, m.file_size - 5, 5).unwrap(), [7; 5]);
        let report = env.scrub(&v, ScrubTarget::Manifests);
        assert_eq!(report.outcome, ScrubOutcome::Clean);
        v.close().unwrap();

        let middle = manifest_key(big, MAX_VALUE as u64);
        env.edit_rows(PREFIX_MANIFEST, |k, row| (k != middle).then_some(row));
        let v = env.open().unwrap();
        env.check_files(&v, "other files");
        assert_eq!(kind(v.read(&root(), big, 0, 10)), ErrorKind::Corrupt);
        let report = env.scrub(&v, ScrubTarget::Manifests);
        assert_eq!(report.outcome, ScrubOutcome::Damaged);
        v.unlink(&root(), ROOT, b"big").unwrap();
        flush(&v);
        assert_eq!(of_big(&env), 0, "also what lies behind the lost piece");
        v.close().unwrap();
        env.check_files(&env.open().unwrap(), "after the removal");
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    Nothing,
    Write,
    Truncate,
    WriteAndUnlink,
}

/// A manifest that is gone leaves no row that a check could stumble over. It must cost one file all the
/// same: other files stay readable and writable, whatever the journal still holds for the lost one,
/// scrub reports it, and nothing is collected until the file is removed.
#[test]
fn a_lost_or_damaged_manifest_costs_one_file_and_is_never_silent() {
    for (encrypted, lost) in [(false, false), (false, true), (true, false), (true, true)] {
        for after in [
            After::Nothing,
            After::Write,
            After::Truncate,
            After::WriteAndUnlink,
        ] {
            let ctx = format!("encrypted={encrypted} lost={lost} {after:?}");
            let mut env = Env::new(encrypted, false);
            let v = env.open().unwrap();
            let (victim, _) = env.add(&v, "victim", 9000);
            let (other, _) = env.add(&v, "other", 9000);
            env.files.remove(&victim);
            if matches!(after, After::Write | After::WriteAndUnlink) {
                v.write(&root(), victim, 100, b"new", Durability::LocalDurable)
                    .unwrap();
            }
            if after == After::Truncate {
                let size = SetAttr {
                    size: Some(10),
                    ..SetAttr::default()
                };
                v.setattr(&root(), victim, size).unwrap();
            }
            if after == After::WriteAndUnlink {
                v.unlink(&root(), ROOT, b"victim").unwrap();
            }
            // Created after the checkpoint: it has no manifest yet and is not damaged.
            let fresh = v.create(&root(), ROOT, b"fresh", 0o644).unwrap().ino;
            v.write(&root(), fresh, 0, &[8; 700], Durability::LocalDurable)
                .unwrap();
            env.files.insert(fresh, vec![8; 700]);
            v.sync().unwrap();
            drop(v);
            env.crash(false, 3);
            env.edit_rows(PREFIX_MANIFEST, |k, mut row| {
                if k == manifest_key(victim, 0) {
                    if lost {
                        return None;
                    }
                    row[60] ^= 4;
                }
                Some(row)
            });

            let v = env.open().unwrap_or_else(|e| panic!("{ctx}: {e}"));
            env.check_files(&v, &ctx);
            if after == After::WriteAndUnlink {
                assert_eq!(
                    env.scrub(&v, ScrubTarget::Manifests).outcome,
                    ScrubOutcome::Clean
                );
                v.run_gc(&eager()).unwrap();
                env.check_files(&v, &ctx);
                continue;
            }
            for _ in 0..2 {
                assert_eq!(read_all(&v, victim, 10), Err(ErrorKind::Corrupt), "{ctx}");
                let report = env.scrub(&v, ScrubTarget::Manifests);
                assert_eq!(report.outcome, ScrubOutcome::Damaged, "{ctx}");
                assert_eq!(repair(&v).unrepairable, 1, "{ctx}");
                let listed = found(&v);
                assert_eq!(listed.len(), 1, "{ctx}: {listed:?}");
                assert_eq!(listed[0].0, FindingItem::Manifest(victim), "{ctx}");
                assert_eq!(kind(v.run_gc(&eager())), ErrorKind::Corrupt, "{ctx}");
            }
            v.write(&root(), other, 0, b"still works", Durability::LocalDurable)
                .unwrap();
            env.files.get_mut(&other).unwrap()[..11].copy_from_slice(b"still works");
            flush(&v);
            drop(v);

            // A change was given up, so the content from before it must not come back.
            if !lost && after != After::Nothing {
                let left = rows(&env.engine, PREFIX_MANIFEST);
                let left = left.iter().any(|(k, _)| *k == manifest_key(victim, 0));
                assert!(!left, "{ctx}");
            }
            let v = env.open().unwrap();
            assert_eq!(read_all(&v, victim, 10), Err(ErrorKind::Corrupt), "{ctx}");
            env.check_files(&v, &ctx);
            v.unlink(&root(), ROOT, b"victim").unwrap();
            flush(&v);
            v.run_gc(&eager()).unwrap();
            assert_eq!(
                env.scrub(&v, ScrubTarget::Manifests).outcome,
                ScrubOutcome::Clean,
                "{ctx}"
            );
            assert_eq!(found(&v), [], "{ctx}");
            env.check_files(&v, &ctx);
        }
    }
}

/// A manifest that disappears while the dataset is open is found by the pass itself.
#[test]
fn a_manifest_lost_while_running_is_found_by_the_pass() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    let (victim, _) = env.add(&v, "victim", 9000);
    env.add(&v, "other", 9000);
    env.files.remove(&victim);
    // As if the data store had forgotten the file.
    v.inner.data.load_manifests(Vec::new()).unwrap();
    let keep: Vec<_> = rows(&env.engine, PREFIX_MANIFEST)
        .into_iter()
        .filter(|(k, _)| *k != manifest_key(victim, 0))
        .map(|(k, raw)| (parse_manifest_key(&k).unwrap().0, raw))
        .collect();
    v.inner.data.load_manifests(keep).unwrap();
    env.edit_rows(PREFIX_MANIFEST, |k, row| {
        (k != manifest_key(victim, 0)).then_some(row)
    });
    let report = env.scrub(&v, ScrubTarget::Manifests);
    assert_eq!(report.outcome, ScrubOutcome::Damaged);
    assert_eq!(found(&v)[0].0, FindingItem::Manifest(victim));
    assert_eq!(kind(v.run_gc(&eager())), ErrorKind::Corrupt);
    env.check_files(&v, "after the pass");
}

/// After a failed seal nothing says which domains may still be read. That is no damage: the pass
/// stops and records nothing.
#[test]
fn a_manifest_pass_after_a_failed_seal_records_no_finding() {
    let mut env = Env::new(true, false);
    let v = env.open().unwrap();
    env.add(&v, "file", 9000);
    v.inner.crypto.as_deref().unwrap().bar_all();
    let e = v.scrub_pass(
        ScrubTarget::Manifests,
        &ScrubPolicy::new(Arc::new(|_| false)),
    );
    assert_eq!(kind(e), ErrorKind::Unavailable);
    assert!(found(&v).is_empty());
}

/// The manifests that snapshots preserved may use up a whole step; the files after them are still
/// looked at.
#[test]
fn a_lost_manifest_is_found_behind_those_of_a_snapshot() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    let (victim, _) = env.add(&v, "victim", 9000);
    let (kept, _) = env.add(&v, "kept", 9000);
    env.keep_only_in_snapshot(&v, "kept", kept);
    env.files.remove(&victim);
    v.inner.data.load_manifests(Vec::new()).unwrap();
    env.edit_rows(PREFIX_MANIFEST, |k, row| {
        (k != manifest_key(victim, 0)).then_some(row)
    });
    env.clock.advance(Duration::from_secs(60));
    let clock = Arc::clone(&env.clock);
    let mut policy = ScrubPolicy::new(Arc::new(move |d| {
        clock.advance(d);
        true
    }));
    policy.step.max_bytes = 1;
    let report = v.scrub_pass(ScrubTarget::Manifests, &policy).unwrap();
    assert_eq!(report.outcome, ScrubOutcome::Damaged);
    assert_eq!(found(&v)[0].0, FindingItem::Manifest(victim));
}

/// What an erase has sealed is no damage of a snapshot, also after its chunks are gone.
#[test]
fn erased_files_are_no_damage_of_a_snapshot() {
    let mut env = Env::new(true, true);
    env.keys = Some(SimKeys::new(0x33));
    let v = env.open().unwrap();
    let dir = mkdir(&v, ROOT, b"secret");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    put_file(&v, dir, b"f", &[7; 9000]);
    flush(&v);
    let secret = env.packs.list_packs().unwrap();
    let snap = v.create_snapshot("s").unwrap().snapshot_id;
    let options = EraseOptions {
        delay: Duration::ZERO,
    };
    v.request_erase(&admin(), domain, options).unwrap();
    assert_eq!(v.advance_erases().unwrap().moved.len(), 1);
    flush(&v);
    for p in secret {
        let len = usize::try_from(env.packs.pack_len(p).unwrap()).unwrap();
        env.damage(p, FIRST_CHUNK);
        env.damage(p, len - PACK_FOOTER_LEN);
    }
    v.drain_remote().unwrap();
    env.scrub(&v, ScrubTarget::LocalPacks);
    assert_eq!(repair(&v).unrepairable, 0);
    for deep in [false, true] {
        let report = v.verify_snapshot(snap, deep).unwrap();
        assert!(report.damaged_files.is_empty(), "deep={deep}: {report:?}");
    }
}

/// The remote store answers wrongly while the row is rebuilt and rightly afterwards. The intact object
/// must stay: it may be the only copy.
#[test]
fn a_catalog_row_repair_never_deletes_an_object_in_use() {
    for only_copy in [false, true] {
        let ctx = format!("only copy: {only_copy}");
        let mut env = Env::new(false, true);
        let mut v = env.open().unwrap();
        let (_, pack) = env.add(&v, "victim", 9000);
        env.add(&v, "other", 9000);
        v.drain_remote().unwrap();
        if only_copy {
            drop(v);
            env.packs.delete_pack_raw(pack).unwrap();
            v = env.open().unwrap();
        }
        let key = nerofs_metadata::schema::remote_pack_key(pack);
        env.edit_rows(PREFIX_REMOTE_PACK, |k, mut row| {
            if k == key {
                row.truncate(row.len() - 3);
            }
            Some(row)
        });
        env.scrub(&v, ScrubTarget::Manifests);
        let sim = env.remote.clone().unwrap();
        for _ in 0..2 {
            sim.queue_get_fault(RemoteFault::CorruptGetByte {
                offset: FIRST_CHUNK,
                xor: 4,
            })
            .unwrap();
        }
        let first = repair(&v);
        assert_eq!((first.repaired, first.unrepairable), (0, 0), "{ctx}");
        assert!(sim.get_object(&remote_object_key(DATASET, pack)).is_ok());
        env.check_files(&v, &ctx);

        env.clock.advance(Duration::from_secs(24 * 3600));
        assert_eq!(repair(&v).repaired, 1, "{ctx}");
        for target in [ScrubTarget::Manifests, ScrubTarget::RemoteDeep] {
            assert_eq!(env.scrub(&v, target).outcome, ScrubOutcome::Clean, "{ctx}");
        }
        env.check_files(&v, &ctx);
    }
}

/// A catalog row that was damaged before the open, with more damage in the object and in the local
/// pack. While every chunk has a good copy somewhere, the repairs lose none.
#[test]
fn a_catalog_row_damaged_at_rest_costs_no_chunk() {
    // Damaged: last chunk of the object, first chunk of the local pack, footer of the local pack.
    // Then what the store does wrong once.
    let denied = |f: &mut Faults| f.denials = 1;
    let misread = |f: &mut Faults| f.misread = Some((3, FIRST_CHUNK));
    let right = |_: &mut Faults| {};
    type Fault<'a> = &'a dyn Fn(&mut Faults);
    let cases: [(bool, bool, bool, Fault); 5] = [
        (false, true, false, &denied),
        (true, true, false, &right),
        (true, true, false, &misread),
        (true, false, true, &right),
        (false, false, true, &denied),
    ];
    for (n, (object, chunk, footer, fault)) in cases.into_iter().enumerate() {
        for encrypted in [false, true] {
            let ctx = format!("case {n} encrypted={encrypted}");
            let (env, pack, last) = catalog_row_damaged_at_rest(encrypted);
            let sim = env.remote.clone().unwrap();
            if object {
                sim.corrupt_current_byte(&remote_object_key(DATASET, pack), last + 100, 4)
                    .unwrap();
            }
            if chunk {
                env.damage(pack, FIRST_CHUNK);
            }
            if footer {
                let len = usize::try_from(env.packs.pack_len(pack).unwrap()).unwrap();
                env.damage(pack, len - 5);
            }
            let store = Faulty(sim, Arc::default());
            fault(&mut store.1.lock().unwrap());
            let v = env
                .open_with(ApplierMode::Manual, Some(Arc::new(store)))
                .unwrap();
            for _ in 0..3 {
                repair_all(&v);
                for target in [
                    ScrubTarget::LocalPacks,
                    ScrubTarget::Manifests,
                    ScrubTarget::RemoteDeep,
                ] {
                    env.scrub(&v, target);
                }
            }
            repair_all(&v);
            env.check_files(&v, &ctx);
            v.drain_remote().unwrap();
            v.run_gc(&eager()).unwrap();
            for target in [
                ScrubTarget::Manifests,
                ScrubTarget::LocalPacks,
                ScrubTarget::RemoteDeep,
            ] {
                assert_eq!(env.scrub(&v, target).outcome, ScrubOutcome::Clean, "{ctx}");
            }
            env.check_files(&v, &ctx);
            drop(v);
            // The remote tier alone has everything too.
            for p in env.packs.list_packs().unwrap() {
                env.packs.delete_pack_raw(p).unwrap();
            }
            env.check_files(&env.open().unwrap(), &ctx);
        }
    }
}

/// A chunk that is damaged everywhere keeps the object, whatever is repaired around it, until its file
/// is gone.
#[test]
fn an_object_is_kept_for_a_chunk_without_a_good_copy() {
    let (mut env, pack, _) = catalog_row_damaged_at_rest(false);
    let sim = env.remote.clone().unwrap();
    let object = remote_object_key(DATASET, pack);
    env.damage(pack, FIRST_CHUNK);
    sim.corrupt_current_byte(&object, FIRST_CHUNK, 8).unwrap();
    let v = env.open().unwrap();
    for _ in 0..3 {
        repair_all(&v);
        assert!(sim.get_object(&object).is_ok());
        for target in [ScrubTarget::LocalPacks, ScrubTarget::RemoteDeep] {
            env.scrub(&v, target);
        }
    }
    v.unlink(&root(), ROOT, b"victim").unwrap();
    flush(&v);
    let victim = *env.files.keys().next().unwrap();
    env.files.remove(&victim);
    repair_all(&v);
    assert!(sim.get_object(&object).is_err());
    env.check_files(&v, "after the removal");
    v.run_gc(&eager()).unwrap();
}

/// The pack that a repair saved a chunk into is damaged later, so that the old object has the only good
/// copy again. One wrong read of it must not cost the chunk.
#[test]
fn an_object_that_was_misread_once_is_kept() {
    let (env, pack, last) = catalog_row_damaged_at_rest(false);
    let sim = env.remote.clone().unwrap();
    env.damage(pack, FIRST_CHUNK);
    sim.corrupt_current_byte(&remote_object_key(DATASET, pack), last + 100, 4)
        .unwrap();
    // The last chunk is damaged in both places at first, and keeps the object.
    env.damage(pack, last + 100);
    let store = Faulty(sim.clone(), Arc::default());
    let faults = Arc::clone(&store.1);
    let v = env
        .open_with(ApplierMode::Manual, Some(Arc::new(store)))
        .unwrap();
    repair_all(&v);
    let ids = || {
        let objects = sim.list_objects(&remote_dataset_prefix(DATASET), None, 100);
        let keys = objects.unwrap().into_iter().map(|o| o.key);
        keys.collect::<BTreeSet<_>>()
    };
    let old = remote_object_key(DATASET, pack);
    let new = ids().into_iter().max().unwrap();
    assert_ne!(new, old);
    // The first chunk of the old object is in it.
    sim.corrupt_current_byte(&new, FIRST_CHUNK, 4).unwrap();
    env.damage(pack, last + 100);
    *faults.lock().unwrap() = Faults {
        misread: Some((3, FIRST_CHUNK)),
        ..Faults::default()
    };
    repair_all(&v);
    for _ in 0..3 {
        for target in [ScrubTarget::LocalPacks, ScrubTarget::RemoteDeep] {
            env.scrub(&v, target);
        }
        repair_all(&v);
    }
    env.check_files(&v, "misread once");
}

/// A closed dataset with the files `victim`, of several chunks, and `other`, both drained. The catalog
/// row of the pack of `victim` is damaged. Returns that pack and where its last chunk starts.
fn catalog_row_damaged_at_rest(encrypted: bool) -> (Env, u64, usize) {
    let mut env = Env::new(encrypted, true);
    let v = env.open().unwrap();
    let (_, pack) = env.add(&v, "victim", 60_000);
    env.add(&v, "other", 9000);
    v.drain_remote().unwrap();
    let bridge = v.inner.data.remote_bridge().unwrap();
    let meta = bridge.catalog().get_pack(pack).unwrap().unwrap();
    assert!(meta.chunks.len() > 1);
    let last = meta.chunks.iter().map(|c| c.1).max().unwrap();
    drop(v);
    let key = nerofs_metadata::schema::remote_pack_key(pack);
    env.edit_rows(PREFIX_REMOTE_PACK, |k, mut row| {
        if k == key {
            row.truncate(row.len() - 3);
        }
        Some(row)
    });
    (env, pack, usize::try_from(last).unwrap())
}

fn repair_all(v: &ObjVfs) -> RepairReport {
    let policy = RepairPolicy {
        max_repairs: 100,
        retry_unrepairable: true,
    };
    v.repair_findings(&policy).unwrap()
}

/// A checkpoint under way names chunks that are in no pack yet. They are not missing.
#[test]
fn a_drain_beside_a_checkpoint_reports_no_damage() {
    let mut env = Env::new(false, true);
    let v = env.open().unwrap();
    env.add(&v, "f", 9000);
    let holds = v.gc_holds().unwrap();
    let not_sealed = ChunkAddress::from_bytes([7; 32]);
    let _carving = holds.pin_carve_chunks(BTreeSet::from([not_sealed]));
    v.drain_remote().unwrap();
}

/// Damaged and lost manifests of an erased domain go with its purge, and garbage collection goes on.
#[test]
fn a_purge_ends_the_damage_of_erased_files() {
    for (while_running, reopened) in [(false, false), (false, true), (true, false)] {
        let mut env = Env::new(true, false);
        env.keys = Some(SimKeys::new(0x33));
        let mut v = env.open().unwrap();
        env.add(&v, "kept", 9000);
        let dir = mkdir(&v, ROOT, b"secret");
        let domain = v.set_directory_domain(&admin(), dir).unwrap();
        let lost = put_file(&v, dir, b"lost", &[7; 9000]);
        let damaged = put_file(&v, dir, b"damaged", &[8; 9000]);
        flush(&v);
        env.edit_rows(PREFIX_MANIFEST, |k, row| {
            (k != manifest_key(lost, 0)).then_some(row)
        });
        env.damage_row(&manifest_key(damaged, 0));
        if while_running {
            let report = env.scrub(&v, ScrubTarget::Manifests);
            assert_eq!(report.outcome, ScrubOutcome::Damaged);
        } else {
            drop(v);
            v = env.open().unwrap();
        }
        assert_eq!(kind(v.run_gc(&eager())), ErrorKind::Corrupt);
        let options = EraseOptions {
            delay: Duration::ZERO,
        };
        let job = v.request_erase(&admin(), domain, options).unwrap();
        if reopened {
            v.seal_erase(job.id).unwrap().unwrap();
            drop(v);
            v = env.open().unwrap();
        }
        assert!(v.advance_erases().unwrap().failed.is_empty());
        v.run_gc(&eager()).unwrap();
        let report = env.scrub(&v, ScrubTarget::Manifests);
        assert_eq!(report.outcome, ScrubOutcome::Clean, "reopened={reopened}");
        env.check_files(&v, "after the purge");
    }
}

/// A damaged catalog row of a pack that nothing needs, whose object is lost too, goes away.
#[test]
fn a_damaged_catalog_row_of_a_dead_pack_is_dropped() {
    let mut env = Env::new(false, true);
    let v = env.open().unwrap();
    let (dead, pack) = env.add(&v, "dead", 9000);
    env.add(&v, "other", 9000);
    v.drain_remote().unwrap();
    v.unlink(&root(), ROOT, b"dead").unwrap();
    flush(&v);
    env.files.remove(&dead);
    let key = nerofs_metadata::schema::remote_pack_key(pack);
    env.edit_rows(PREFIX_REMOTE_PACK, |k, mut row| {
        if k == key {
            row.truncate(row.len() - 3);
        }
        Some(row)
    });
    let sim = env.remote.clone().unwrap();
    sim.delete_raw(&remote_object_key(DATASET, pack)).unwrap();
    env.scrub(&v, ScrubTarget::Manifests);
    assert_eq!(repair(&v).repaired, 1);
    let left = rows(&env.engine, PREFIX_REMOTE_PACK);
    assert!(left.iter().all(|(k, _)| *k != key));
    v.run_gc(&eager()).unwrap();
    assert_eq!(
        env.scrub(&v, ScrubTarget::Manifests).outcome,
        ScrubOutcome::Clean
    );
    env.check_files(&v, "dead pack");
}

/// Repair and drain make no new copy of what an erase has sealed, on either tier.
#[test]
fn erased_data_is_not_copied_again() {
    for lose_local in [true, false] {
        for destroyed in [false, true] {
            let ctx = format!("local={lose_local} keys deleted={destroyed}");
            let mut env = Env::new(true, true);
            env.keys = Some(SimKeys::new(0x33));
            let v = env.open().unwrap();
            let dir = mkdir(&v, ROOT, b"secret");
            let domain = v.set_directory_domain(&admin(), dir).unwrap();
            let mut body = vec![0; 9000];
            SeededRng::new(5).fill_bytes(&mut body).unwrap();
            put_file(&v, dir, b"f", &body);
            flush(&v);
            v.drain_remote().unwrap();
            let pack = env.packs.list_packs().unwrap()[0];
            // Never drained: it must not be uploaded once it is sealed.
            put_file(&v, dir, b"late", &body[..5000]);
            flush(&v);
            let options = EraseOptions {
                delay: Duration::ZERO,
            };
            let job = v.request_erase(&admin(), domain, options).unwrap();
            if destroyed {
                assert_eq!(v.advance_erases().unwrap().moved.len(), 1, "{ctx}");
            } else {
                v.seal_erase(job.id).unwrap().unwrap();
            }
            flush(&v);

            let remote = env.remote.clone().unwrap();
            let target = if lose_local {
                // Also the pack that no other tier has.
                for p in env.packs.list_packs().unwrap() {
                    let len = usize::try_from(env.packs.pack_len(p).unwrap()).unwrap();
                    env.damage(p, FIRST_CHUNK);
                    env.damage(p, len - PACK_FOOTER_LEN);
                }
                ScrubTarget::LocalPacks
            } else {
                remote
                    .delete_object(&remote_object_key(DATASET, pack))
                    .unwrap();
                ScrubTarget::RemoteShallow
            };
            let objects = || {
                remote
                    .list_objects(&remote_dataset_prefix(DATASET), None, 100)
                    .unwrap()
                    .len()
            };
            let (before, packs) = (objects(), env.packs.list_packs().unwrap());
            env.scrub(&v, target);
            assert_eq!(repair(&v).unrepairable, 0, "{ctx}");
            v.drain_remote().unwrap();
            assert_eq!(objects(), before, "{ctx}");
            for p in env.packs.list_packs().unwrap() {
                if !packs.contains(&p) {
                    let held = envelope_keys(&env.packs.read_pack(p).unwrap());
                    let copied = held.iter().any(|(d, _)| *d == domain);
                    assert!(!copied, "{ctx}: new copy in {p}");
                }
            }
            if lose_local {
                assert!(env.packs.list_packs().unwrap().is_empty(), "{ctx}");
            }
            // The missing copies are no damage.
            let report = env.scrub(&v, ScrubTarget::Manifests);
            assert_eq!(report.outcome, ScrubOutcome::Clean, "{ctx}");
        }
    }
}

/// A wall clock that steps back during a pass must not cost the pass its findings.
#[test]
fn findings_survive_a_clock_that_steps_back() {
    let mut env = Env::new(false, true);
    let v = env.open().unwrap();
    let (_, pack) = env.add(&v, "a", 9000);
    v.drain_remote().unwrap();
    env.damage(pack, FIRST_CHUNK);
    let budget = |max_bytes| ScrubBudget {
        max_bytes,
        ..ScrubBudget::default()
    };
    let first = v.scrub_step(ScrubTarget::LocalPacks, budget(1)).unwrap();
    assert!(first.complete.is_none());
    env.clock.set_wall(1_600_000_000_000_000_000);
    let report = loop {
        env.clock.advance(Duration::from_secs(60));
        let step = v.scrub_step(ScrubTarget::LocalPacks, budget(4096));
        if let Some(report) = step.unwrap().complete {
            break report;
        }
    };
    assert_eq!(report.outcome, ScrubOutcome::Damaged);
    assert_eq!(report.open_findings, 1);
    assert_eq!(repair(&v).repaired, 1);
}

/// WP-2.5c: what only a snapshot shows is as alive as a current file.
#[test]
fn damage_that_only_a_snapshot_shows_is_found_and_repaired() {
    for (encrypted, target) in [
        (false, ScrubTarget::LocalPacks),
        (true, ScrubTarget::LocalPacks),
        (true, ScrubTarget::RemoteDeep),
    ] {
        let mut env = Env::new(encrypted, true);
        let v = env.open().unwrap();
        let (victim, pack) = env.add(&v, "victim", 1000);
        env.add(&v, "other", 9000);
        v.drain_remote().unwrap();
        let snapshot = env.keep_only_in_snapshot(&v, "victim", victim);
        if target == ScrubTarget::LocalPacks {
            env.damage(pack, FIRST_CHUNK);
        } else {
            let key = remote_object_key(DATASET, pack);
            let remote = env.remote.as_ref().unwrap();
            remote.corrupt_current_byte(&key, FIRST_CHUNK, 4).unwrap();
        }
        assert_eq!(env.scrub(&v, target).outcome, ScrubOutcome::Damaged);
        let listed = v.scrub_findings(None, 10).unwrap();
        let ranges = &listed[0].affected;
        assert_eq!(ranges.len(), 1, "{ranges:?}");
        assert_eq!(
            (ranges[0].snapshot, ranges[0].ino),
            (Some(snapshot), victim)
        );
        let done = repair(&v);
        assert_eq!(done.repaired, listed.len(), "{done:?}");
        env.check_files(&v, "repaired");
        assert_eq!(env.scrub(&v, target).outcome, ScrubOutcome::Clean);

        // And as dead as any other once the snapshot is gone.
        v.delete_snapshot(snapshot).unwrap();
        env.kept.clear();
        v.run_gc(&eager()).unwrap();
        v.run_gc(&eager()).unwrap();
        for target in [ScrubTarget::Manifests, target] {
            assert_eq!(env.scrub(&v, target).outcome, ScrubOutcome::Clean);
        }
        env.check_files(&v, "collected");
    }
}

/// The intact chunk beside the damaged one belongs to a snapshot only: it moves with the others, and
/// without another copy of the damaged one the pack stays.
#[test]
fn repair_does_not_drop_the_chunks_of_a_snapshot() {
    for remote in [false, true] {
        let mut env = Env::new(true, remote);
        let v = env.open().unwrap();
        let (a, _, pack) = shared_pack(&mut env, &v);
        if remote {
            v.drain_remote().unwrap();
        }
        let snapshot = env.keep_only_in_snapshot(&v, "a", a);
        env.damage(pack, FIRST_CHUNK);
        env.scrub(&v, ScrubTarget::LocalPacks);
        let done = repair(&v);
        assert_eq!(done.repaired, usize::from(remote), "{done:?}");
        assert_eq!(done.unrepairable, usize::from(!remote), "{done:?}");
        assert_eq!(env.packs.list_packs().unwrap().contains(&pack), !remote);
        if remote {
            env.check_files(&v, "moved");
        } else {
            // One of the two is lost; the other must read.
            let view = v.snapshot_view(snapshot).unwrap();
            let old = view.read(&root(), a, 0, 1000).is_ok();
            let (&b, bytes) = env.files.iter().next().unwrap();
            assert!(old != (read_all(&v, b, 1000).as_ref() == Ok(bytes)));
        }
    }
}

#[test]
fn a_damaged_manifest_of_a_snapshot_is_reported_and_keeps_everything() {
    let mut env = Env::new(false, true);
    let v = env.open().unwrap();
    let (a, _, pack) = shared_pack(&mut env, &v);
    v.drain_remote().unwrap();
    let snapshot = env.keep_only_in_snapshot(&v, "a", a);
    env.kept.clear();
    let key = preserved_key(snapshot, &manifest_key(a, 0));
    env.edit_rows(PREFIX_PRESERVED, |k, mut row| {
        if k == key {
            let middle = row.len() / 2;
            row[middle] ^= 4;
        }
        Some(row)
    });
    env.damage(pack, FIRST_CHUNK);

    let item = FindingItem::SnapshotManifest(snapshot, a);
    assert_eq!(
        env.scrub(&v, ScrubTarget::Manifests).outcome,
        ScrubOutcome::Damaged
    );
    assert!(env.scrub(&v, ScrubTarget::LocalPacks).open_findings > 0);
    assert!(
        found(&v)
            .iter()
            .any(|f| (f.0, f.1) == (item, FindingClass::Damaged))
    );
    // Nobody knows what it refers to, so nothing is removed.
    repair(&v);
    assert!(env.packs.list_packs().unwrap().contains(&pack));
    assert_eq!(kind(v.run_gc(&eager())), ErrorKind::Corrupt);

    // Without the snapshot there is no damage left.
    v.delete_snapshot(snapshot).unwrap();
    v.finish_snapshot_cleanup().unwrap();
    v.run_gc(&eager()).unwrap();
    assert_eq!(
        env.scrub(&v, ScrubTarget::Manifests).outcome,
        ScrubOutcome::Clean
    );
    assert!(found(&v).iter().all(|f| f.0 != item));
    env.check_files(&v, "snapshot deleted");
}

#[test]
fn crash_during_a_repair_for_a_snapshot() {
    for target in [ScrubTarget::LocalPacks, ScrubTarget::RemoteDeep] {
        crash_points("for a snapshot", 1, |env, v| {
            let (victim, pack) = env.add(v, "victim", 1000);
            env.add(v, "other", 3000);
            v.drain_remote().unwrap();
            env.keep_only_in_snapshot(v, "victim", victim);
            if target == ScrubTarget::LocalPacks {
                env.damage(pack, FIRST_CHUNK);
            } else {
                let key = remote_object_key(DATASET, pack);
                let remote = env.remote.as_ref().unwrap();
                remote.corrupt_current_byte(&key, FIRST_CHUNK, 4).unwrap();
            }
            target
        });
    }
}

/// Runs what is due until nothing is left, and returns the errors on the way.
fn run_due(v: &ObjVfs, clock: &ManualClock, schedule: &ScrubSchedule) -> Vec<ErrorKind> {
    let mut errors = Vec::new();
    for _ in 0..1000 {
        match v.scrub_due_step(schedule, ScrubBudget::default()) {
            Ok(None) => return errors,
            Ok(Some(step)) => clock.advance(step.retry_after.unwrap_or_default()),
            Err(e) => errors.push(e.kind()),
        }
    }
    panic!("the pass does not end: {errors:?}");
}

#[test]
fn without_a_schedule_only_what_is_asked_for_runs() {
    let mut env = Env::new(false, true);
    let v = env.open().unwrap();
    env.add(&v, "f", 3000);
    v.drain_remote().unwrap();
    let never = ScrubSchedule::NEVER;
    let done = |v: &ObjVfs| -> Vec<ScrubTarget> {
        let status = v.scrub_status(&never).unwrap();
        assert!(status.iter().all(|s| !s.overdue && !s.due));
        let ended = status.iter().filter(|s| s.completed.is_some());
        ended.map(|s| s.target).collect()
    };
    assert!(run_due(&v, &env.clock, &never).is_empty());
    assert_eq!(done(&v), []);

    v.request_scrub(false).unwrap();
    assert!(run_due(&v, &env.clock, &never).is_empty());
    let first = done(&v);
    assert_eq!(first.len(), 5, "{first:?}");
    assert!(!first.contains(&ScrubTarget::RemoteDeep));
    env.clock.advance(DAY * 1000);
    assert!(run_due(&v, &env.clock, &never).is_empty());

    v.request_scrub(true).unwrap();
    assert!(run_due(&v, &env.clock, &never).is_empty());
    assert_eq!(done(&v).len(), 6);
    assert_eq!(v.scrub_health(&never).unwrap().late_at, None);

    let local = Env::new(false, false).open().unwrap();
    assert_eq!(
        local.request_scrub(true).unwrap_err().kind(),
        ErrorKind::Unsupported
    );
}

#[test]
fn a_check_is_late_two_intervals_after_the_last_pass_or_the_start() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    env.add(&v, "f", 3000);
    let schedule = ScrubSchedule {
        local: Some(DAY * 30),
        ..ScrubSchedule::NEVER
    };
    let health = |v: &ObjVfs| v.scrub_health(&schedule).unwrap();
    assert_eq!(health(&v).late_at, None, "not switched on");
    let start = env.clock.now();
    v.watch_scrub(true, false).unwrap();
    let on = health(&v);
    assert_eq!(on.enabled_since, Some(start));
    assert_eq!(on.late_at, start.checked_add(DAY * 60));
    assert_eq!(on.last_complete, None);

    // The start is stored.
    v.checkpoint().unwrap();
    drop(v);
    env.clock.advance(DAY * 10);
    let v = env.open().unwrap();
    v.watch_scrub(true, false).unwrap();
    assert_eq!(health(&v).late_at, start.checked_add(DAY * 60));

    run_due(&v, &env.clock, &schedule);
    let done = health(&v);
    let last = done.last_complete.unwrap();
    assert!(last > start);
    assert_eq!(done.late_at, last.checked_add(DAY * 60));

    // Off and on again: a new start.
    v.watch_scrub(false, false).unwrap();
    assert_eq!(health(&v).enabled_since, None);
}

/// A clock that was a year ahead for a while puts nothing off, hides nothing and starts nothing twice.
#[test]
fn a_clock_that_jumps_neither_stops_nor_repeats_the_check() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    env.add(&v, "f", 3000);
    let schedule = ScrubSchedule {
        local: Some(DAY * 30),
        ..ScrubSchedule::NEVER
    };
    v.watch_scrub(true, false).unwrap();
    let year = 365 * 24 * 3600 * 1_000_000_000;
    let set = |by: i128| {
        let at = env.clock.now().as_unix_nanos() + by;
        env.clock.set_wall(at.try_into().unwrap());
    };
    set(year);
    run_due(&v, &env.clock, &schedule);
    set(-year);
    let now = env.clock.now();
    let status = v.scrub_status(&schedule).unwrap();
    assert!(status.iter().all(|s| s.due), "{status:?}");
    let late_at = v.scrub_health(&schedule).unwrap().late_at.unwrap();
    assert!(late_at > now && late_at <= now.checked_add(DAY * 60).unwrap());
    run_due(&v, &env.clock, &schedule);
    let status = v.scrub_status(&schedule).unwrap();
    assert!(status.iter().all(|s| !s.due), "{status:?}");
}

#[test]
fn damage_counts_at_once_if_nobody_repairs_and_after_a_day_otherwise() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    let (_, pack) = env.add(&v, "f", 3000);
    env.damage(pack, FIRST_CHUNK);
    env.scrub(&v, ScrubTarget::LocalPacks);
    let schedule = ScrubSchedule::default();
    let open = |v: &ObjVfs| v.scrub_health(&schedule).unwrap().open_damage;
    v.watch_scrub(true, false).unwrap();
    assert_eq!(open(&v), 1);
    v.watch_scrub(true, true).unwrap();
    assert_eq!(open(&v), 0);
    env.clock.advance(DAY);
    assert_eq!(open(&v), 1);
    assert_eq!(repair(&v).unrepairable, 1);
    assert_eq!(open(&v), 1);
    let health = v.scrub_health(&schedule).unwrap();
    assert_eq!(health.last_repaired, None);
    assert!(!health.findings_lost && !health.repair_stopped);
}

/// Findings that did not fit are an alert until a pass has seen everything again.
#[test]
fn lost_findings_are_forgotten_after_a_pass_that_keeps_all() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    env.add(&v, "f", 3000);
    let lost = |v: &ObjVfs| {
        let health = v.scrub_health(&ScrubSchedule::default()).unwrap();
        health.findings_lost
    };
    v.pretend_damage(MAX_FINDINGS).unwrap();
    assert!(!lost(&v));
    v.pretend_damage(MAX_FINDINGS + 1).unwrap();
    assert!(lost(&v));
    env.scrub(&v, ScrubTarget::Metadata);
    assert!(lost(&v), "another pass says nothing about it");
    v.checkpoint().unwrap();
    drop(v);
    let v = env.open().unwrap();
    assert!(lost(&v));
    env.clock.advance(DAY);
    assert_eq!(env.scrub(&v, ScrubTarget::LocalPacks).open_findings, 0);
    assert!(!lost(&v));
    v.checkpoint().unwrap();
    drop(v);
    assert!(!lost(&env.open().unwrap()));
}

/// A disk that answers nothing is not damage to each pack. The other targets are checked meanwhile, and
/// the pass goes on once the disk is back.
#[test]
fn a_silent_disk_stops_the_pass_without_findings() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    for i in 0..5 {
        env.add(&v, &format!("f{i}"), 3000);
    }
    let schedule = ScrubSchedule::default();
    let silent = |v: &ObjVfs| v.scrub_health(&schedule).unwrap().disk_silent;
    for _ in 0..200 {
        env.packs.queue_read_fault(SimReadFault::Io).unwrap();
    }
    v.request_scrub(false).unwrap();
    let mut errors = 0;
    for _ in 0..12 {
        match v.scrub_due_step(&schedule, ScrubBudget::default()) {
            Err(e) => {
                assert_eq!(e.kind(), ErrorKind::Io);
                errors += 1;
            }
            // The first pause after an error is a minute; only the packs are left.
            Ok(step) => {
                if let Some(wait) = step.unwrap().retry_after {
                    env.clock.advance(wait.min(Duration::from_secs(5)));
                }
            }
        }
    }
    assert_eq!(errors, 1);
    assert!(silent(&v));
    assert!(v.scrub_findings(None, 10).unwrap().is_empty());
    let status = v.scrub_status(&schedule).unwrap();
    for s in status {
        let packs = s.target == ScrubTarget::LocalPacks;
        assert_eq!(s.completed.is_none(), packs, "{s:?}");
        assert_eq!(s.in_progress, packs);
    }
    env.packs.crash(SimObjectCrashMode::ProcessKill).unwrap();
    assert!(run_due(&v, &env.clock, &schedule).is_empty());
    assert!(!silent(&v));
    assert!(v.scrub_findings(None, 10).unwrap().is_empty());

    // One bad pack on a disk that works is damage.
    for _ in 0..2 {
        env.packs.queue_read_fault(SimReadFault::Io).unwrap();
    }
    v.request_scrub(false).unwrap();
    let small = ScrubBudget {
        max_bytes: 1,
        ..ScrubBudget::default()
    };
    env.clock.advance(DAY);
    let step = v.scrub_step(ScrubTarget::LocalPacks, small).unwrap();
    assert_eq!(step.new_findings, 1);
    assert!(!silent(&v));
}

/// The place of a pass must not be stored without what it found: a restart would skip it.
#[test]
fn a_pass_is_stored_only_together_with_its_findings() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    let (_, pack) = env.add(&v, "f", 3000);
    env.damage(pack, FIRST_CHUNK);
    env.scrub(&v, ScrubTarget::LocalPacks);
    env.scrub(&v, ScrubTarget::Metadata);
    let take = |findings, state| {
        let room = RowRoom { findings, state };
        let rows = v.inner.scrub.take_rows(None, room);
        let keys = rows.iter().map(|(key, _)| ScrubKey::decode(key).unwrap());
        keys.collect::<Vec<_>>()
    };
    assert_eq!(take(0, false), []);
    assert_eq!(take(0, true), [ScrubKey::State(ScrubTarget::Metadata)]);
    let rest = take(1 << 20, true);
    assert_eq!(rest.len(), 2, "{rest:?}");
    assert!(matches!(rest[0], ScrubKey::Finding(_)));
    assert_eq!(rest[1], ScrubKey::State(ScrubTarget::LocalPacks));
    assert_eq!(take(u64::MAX, true), []);
}

/// A disk that dies after it answered some reads: only what was damaged before is a finding, and the pass
/// goes on at the first item without an answer.
#[test]
fn a_disk_that_dies_during_a_step_is_not_damage_either() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    let (_, bad) = env.add(&v, "f0", 3000);
    for i in 1..20 {
        env.add(&v, &format!("f{i}"), 3000);
    }
    env.damage(bad, FIRST_CHUNK);
    let schedule = ScrubSchedule::default();
    let health = |v: &ObjVfs| v.scrub_health(&schedule).unwrap();
    let one = ScrubBudget {
        max_bytes: 1,
        ..ScrubBudget::default()
    };
    let step = |budget| {
        env.clock.advance(DAY);
        v.scrub_step(ScrubTarget::LocalPacks, budget)
    };
    while step(one).unwrap().new_findings == 0 {}
    for good_first in [false, true] {
        // One read is answered, or none.
        if good_first {
            for _ in 0..3 {
                let nothing = SimReadFault::FlipByte { offset: 0, xor: 0 };
                env.packs.queue_read_fault(nothing).unwrap();
            }
        }
        for _ in 0..500 {
            env.packs.queue_read_fault(SimReadFault::Io).unwrap();
        }
        let e = step(ScrubBudget::default()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Io);
        assert!(health(&v).disk_silent);
        assert_eq!(health(&v).open_damage, 1, "good_first={good_first}");
        env.packs.crash(SimObjectCrashMode::ProcessKill).unwrap();
    }
    while step(ScrubBudget::default()).unwrap().complete.is_none() {}
    assert!(!health(&v).disk_silent);
    assert_eq!(health(&v).open_damage, 1);
}

/// An unfinished full read of the S3 store ends with the wish for it, because it can cost money.
#[test]
fn an_unfinished_remote_pass_needs_the_schedule_or_the_owner() {
    let mut env = Env::new(false, true);
    let v = env.open().unwrap();
    for i in 0..3 {
        env.add(&v, &format!("f{i}"), 3000);
    }
    v.drain_remote().unwrap();
    let one = ScrubBudget {
        max_bytes: 1,
        max_objects: 1,
    };
    let deep = |v: &ObjVfs, schedule: &ScrubSchedule| {
        let status = v.scrub_status(schedule).unwrap();
        let s = status
            .into_iter()
            .find(|s| s.target == ScrubTarget::RemoteDeep);
        let s = s.unwrap();
        (s.in_progress, s.due)
    };
    let never = ScrubSchedule::NEVER;
    v.request_scrub(true).unwrap();
    v.scrub_step(ScrubTarget::RemoteDeep, one).unwrap();
    assert_eq!(deep(&v, &never), (true, true));
    v.cancel_remote_deep().unwrap();
    assert_eq!(deep(&v, &never), (true, false));
    v.request_scrub(false).unwrap();
    assert_eq!(deep(&v, &never), (true, false));
    assert_eq!(deep(&v, &ScrubSchedule::default()), (true, true));
    v.request_scrub(true).unwrap();
    v.checkpoint().unwrap();
    drop(v);
    let v = env.open().unwrap();
    assert_eq!(
        deep(&v, &never),
        (true, false),
        "nobody asks after a restart"
    );
    v.request_scrub(true).unwrap();
    assert!(run_due(&v, &env.clock, &never).is_empty());
    assert_eq!(deep(&v, &never), (false, false));
}

/// What it finds could not be stored, so a restart would read and pay again.
#[test]
fn a_full_remote_read_waits_while_findings_have_no_room() {
    let mut env = Env::new(false, true);
    let v = env.open().unwrap();
    env.add(&v, "f", 3000);
    v.drain_remote().unwrap();
    v.pretend_damage(1).unwrap();
    let take = |findings| {
        let room = RowRoom {
            findings,
            state: true,
        };
        v.inner.scrub.take_rows(None, room);
    };
    let deep = || v.scrub_step(ScrubTarget::RemoteDeep, ScrubBudget::default());
    take(0);
    let step = deep().unwrap();
    assert!(step.retry_after.is_some() && step.bytes_read == 0);
    take(1 << 20);
    assert!(deep().unwrap().complete.is_some());
}

/// Damage seen by a clock that was ahead must not stay when it is gone.
#[test]
fn a_finding_of_a_clock_that_was_ahead_ends_with_the_damage() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    let (_, pack) = env.add(&v, "f", 3000);
    let year = 365 * 24 * 3600 * 1_000_000_000;
    let set = |by: i128| {
        let at = env.clock.now().as_unix_nanos() + by;
        env.clock.set_wall(at.try_into().unwrap());
    };
    set(year);
    env.damage(pack, FIRST_CHUNK);
    env.scrub(&v, ScrubTarget::LocalPacks);
    set(-year);
    assert_eq!(env.scrub(&v, ScrubTarget::LocalPacks).open_findings, 1);
    // The same change again puts the byte right.
    env.damage(pack, FIRST_CHUNK);
    assert_eq!(env.scrub(&v, ScrubTarget::LocalPacks).open_findings, 0);
}

#[test]
fn a_clock_that_is_not_set_makes_no_check_late() {
    let env = Env::new(false, false);
    let v = env.open().unwrap();
    let real = env.clock.now();
    let schedule = ScrubSchedule::default();
    env.clock.set_wall(0);
    v.watch_scrub(true, false).unwrap();
    env.clock.set_wall(real.as_unix_nanos().try_into().unwrap());
    let health = v.scrub_health(&schedule).unwrap();
    assert!(health.late_at.unwrap() > env.clock.now());
    v.watch_scrub(true, false).unwrap();
    let health = v.scrub_health(&schedule).unwrap();
    assert!(health.enabled_since >= Some(real));
}

/// The way of docs/OPERATIONS.md, section 5.10, until the server repairs the index by itself.
#[test]
fn a_switch_of_the_profile_and_back_puts_the_name_index_right() {
    let mut env = Env::new(false, false);
    env.profile = SemanticProfile::Mixed;
    let v = env.open().unwrap();
    for name in ["Alpha", "Beta"] {
        env.add(&v, name, 100);
    }
    let mut n = 0;
    env.edit_rows(PREFIX_CASEFOLD, |_, row| {
        n += 1;
        (n > 1).then_some(row)
    });
    assert_eq!(env.scrub(&v, ScrubTarget::NameIndex).open_findings, 1);
    // The file is in the listing, but nobody can open it by any name.
    for name in ["Alpha", "alpha"] {
        let e = v.lookup(&root(), ROOT, name.as_bytes()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotFound, "{name}");
    }
    v.switch_profile(SemanticProfile::Posix).unwrap();
    v.switch_profile(SemanticProfile::Mixed).unwrap();
    assert_eq!(env.scrub(&v, ScrubTarget::NameIndex).open_findings, 0);
    assert!(v.lookup(&root(), ROOT, b"alpha").is_ok());
}

/// The only pack has a bad sector at its beginning: the disk answers for the rest of it.
#[test]
fn a_bad_header_of_the_only_pack_is_damage() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    env.add(&v, "f", 3000);
    for _ in 0..2 {
        env.packs.queue_read_fault(SimReadFault::Io).unwrap();
    }
    let nothing = SimReadFault::FlipByte { offset: 0, xor: 0 };
    env.packs.queue_read_fault(nothing).unwrap();
    for _ in 0..20 {
        env.packs.queue_read_fault(SimReadFault::Io).unwrap();
    }
    let report = env.scrub(&v, ScrubTarget::LocalPacks);
    assert_eq!(report.outcome, ScrubOutcome::Damaged);
    assert_eq!(report.open_findings, 1);
}

/// Damage that did not fit into the list is not taken for repaired.
#[test]
fn damage_outside_the_list_counts_for_its_part() {
    let env = Env::new(false, false);
    let v = env.open().unwrap();
    v.pretend_damage(MAX_FINDINGS).unwrap();
    v.pretend_damage_of(ScrubTarget::Manifests, 1).unwrap();
    let open = |v: &ObjVfs| -> Vec<(ScrubTarget, u64)> {
        let status = v.scrub_status(&ScrubSchedule::NEVER).unwrap();
        let some = status.iter().filter(|s| s.open_findings > 0);
        some.map(|s| (s.target, s.open_findings)).collect()
    };
    let expected = [
        (ScrubTarget::LocalPacks, MAX_FINDINGS as u64),
        (ScrubTarget::Manifests, 1),
    ];
    assert_eq!(open(&v), expected);
    v.checkpoint().unwrap();
    drop(v);
    let v = env.open().unwrap();
    assert_eq!(open(&v), expected);
    // A pass that keeps all of its own ends it.
    env.clock.advance(DAY);
    env.scrub(&v, ScrubTarget::LocalPacks);
    assert_eq!(open(&v), [(ScrubTarget::Manifests, 1)]);
    env.scrub(&v, ScrubTarget::Manifests);
    assert_eq!(open(&v), []);
}

#[test]
fn a_start_noted_by_a_clock_that_was_ahead_is_put_right() {
    let env = Env::new(false, false);
    let v = env.open().unwrap();
    let real = env.clock.now();
    let wall = |t: nerofs_core::time::Timestamp| i64::try_from(t.as_unix_nanos()).unwrap();
    env.clock
        .set_wall(wall(real.checked_add(DAY * 365).unwrap()));
    v.watch_scrub(true, false).unwrap();
    // Also while it runs.
    env.clock.set_wall(wall(real));
    let since = || {
        let health = v.scrub_health(&ScrubSchedule::default()).unwrap();
        health.enabled_since.unwrap()
    };
    // Not at once: it may be the clock that is wrong now, until it is set.
    assert!(since() > env.clock.now());
    env.clock.advance(Duration::from_secs(3600));
    assert!(since() <= env.clock.now());
    env.clock.advance(DAY * 100);
    let health = v.scrub_health(&ScrubSchedule::default()).unwrap();
    assert!(health.late_at.unwrap() < env.clock.now());
}

/// The beginning and the last chunk of the only pack are bad: nothing intact comes after the failure, but
/// the disk still answers for the rest.
#[test]
fn a_bad_end_of_the_only_pack_is_damage() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    env.add(&v, "f", 3000);
    // The header twice, the chunk twice, and the header once more when the disk is asked.
    for _ in 0..5 {
        env.packs.queue_read_fault(SimReadFault::Io).unwrap();
    }
    let report = env.scrub(&v, ScrubTarget::LocalPacks);
    assert_eq!(report.outcome, ScrubOutcome::Damaged);
    assert_eq!(report.open_findings, 2);
}

/// Snapshots come and go, by hand and by schedule, while everything is checked beside writers, garbage
/// collection and uploads: nothing intact is taken for damage, and nobody waits for ever.
#[test]
fn a_scrub_beside_snapshots_finds_nothing_that_is_not_there() {
    let mut env = Env::new(true, true);
    env.capacity = 1 << 30;
    let v = env.open_as(ApplierMode::Thread).unwrap();
    v.set_scrub_rates(ScrubRates {
        local_bytes_per_sec: u64::MAX,
        remote_bytes_per_sec: u64::MAX,
    })
    .unwrap();
    let stop = AtomicBool::new(false);
    let running = || !stop.load(Ordering::SeqCst);
    let fine = |v: &ObjVfs, when: &str| {
        assert!(v.failures().is_empty(), "{when}: {:?}", v.failures());
        let found = v.scrub_findings(None, 10).unwrap();
        assert!(found.is_empty(), "{when}: {found:?}");
    };
    let mut passes = 0;
    std::thread::scope(|s| {
        s.spawn(|| {
            while running() {
                v.run_gc(&eager()).unwrap();
                v.drain_remote().unwrap();
            }
        });
        s.spawn(|| {
            while running() {
                for target in [
                    ScrubTarget::LocalPacks,
                    ScrubTarget::RemoteShallow,
                    ScrubTarget::RemoteDeep,
                    ScrubTarget::Manifests,
                    ScrubTarget::Journal,
                ] {
                    scrub(&v, &env.clock, target);
                    fine(&v, &format!("{target:?}"));
                }
                passes += 1;
            }
        });
        s.spawn(|| {
            let schedule = crate::vfs::SnapshotSchedule {
                hourly: 2,
                daily: 1,
                weekly: 0,
                monthly: 0,
            };
            let mut kept = Vec::new();
            for i in 0..40 {
                kept.push(v.create_snapshot(&format!("s{i}")).unwrap().snapshot_id);
                env.clock.advance(Duration::from_secs(1800));
                v.run_snapshot_schedule(&schedule, crate::vfs::Expiry::Allowed)
                    .unwrap();
                if kept.len() > 3 {
                    v.delete_snapshot(kept.remove(0)).unwrap();
                }
            }
            for id in kept {
                assert!(v.verify_snapshot(id, true).unwrap().is_clean());
            }
            stop.store(true, Ordering::SeqCst);
        });
        let mut i = 0u32;
        while running() {
            let name = format!("w{}", i % 7);
            match v.create(&root(), ROOT, name.as_bytes(), 0o644) {
                Ok(a) => {
                    let bytes = vec![(i % 9) as u8 + 1; 12_000];
                    v.write(&root(), a.ino, 0, &bytes, Durability::LocalDurable)
                        .unwrap();
                }
                Err(_) => v.unlink(&root(), ROOT, name.as_bytes()).map(drop).unwrap(),
            }
            i += 1;
        }
    });
    assert!(passes > 0);
    fine(&v, "at the end");
    v.close().unwrap();
    let v = env.open().unwrap();
    env.scrub(&v, ScrubTarget::Manifests);
    env.scrub(&v, ScrubTarget::LocalPacks);
    fine(&v, "after a restart");
}

/// A disk that died, with a pack that was cut or lost before: the length and the absence of a file are
/// known without the disk and say nothing about whether it works.
#[test]
fn a_dead_disk_with_one_damaged_pack_is_still_silent() {
    for lost in [false, true] {
        let mut env = Env::new(false, false);
        let v = env.open().unwrap();
        let packs: Vec<u64> = (0..8)
            .map(|i| env.add(&v, &format!("f{i}"), 3000).1)
            .collect();
        if lost {
            env.packs.delete_pack_raw(packs[1]).unwrap();
        } else {
            let cut = RawDamage::Truncate { len: 200 };
            assert!(env.packs.inject(packs[1], &cut).unwrap());
        }
        for _ in 0..500 {
            env.packs.queue_read_fault(SimReadFault::Io).unwrap();
        }
        let step = v.scrub_step(ScrubTarget::LocalPacks, ScrubBudget::default());
        assert_eq!(step.unwrap_err().kind(), ErrorKind::Io, "lost={lost}");
        let health = v.scrub_health(&ScrubSchedule::default()).unwrap();
        assert!(health.disk_silent && health.open_damage == 0, "lost={lost}");
        env.packs.crash(SimObjectCrashMode::ProcessKill).unwrap();
        env.clock.advance(DAY);
        let report = env.scrub(&v, ScrubTarget::LocalPacks);
        assert_eq!(report.outcome, ScrubOutcome::Damaged, "lost={lost}");
        let found = v.scrub_findings(None, 100).unwrap();
        assert!(!found.is_empty());
        for f in found {
            let bad = match f.id.item {
                FindingItem::Pack(p) | FindingItem::Chunk(p, _) => p,
                other => panic!("{other:?}"),
            };
            assert_eq!(bad, packs[1], "lost={lost}");
        }
    }
}

/// With a restart in every pass, as with a backup each night, the mark still ends.
#[test]
fn lost_findings_end_although_every_pass_is_interrupted() {
    let mut env = Env::new(false, false);
    let mut v = env.open().unwrap();
    for i in 0..3 {
        env.add(&v, &format!("f{i}"), 3000);
    }
    v.pretend_damage(MAX_FINDINGS + 1).unwrap();
    let small = ScrubBudget {
        max_bytes: 1,
        ..ScrubBudget::default()
    };
    for pass in 0..2 {
        env.clock.advance(DAY);
        v.scrub_step(ScrubTarget::LocalPacks, small).unwrap();
        v.checkpoint().unwrap();
        drop(v);
        v = env.open().unwrap();
        let report = env.scrub(&v, ScrubTarget::LocalPacks);
        assert_eq!(report.open_findings, 0, "pass {pass}");
        let health = v.scrub_health(&ScrubSchedule::default()).unwrap();
        assert!(!health.findings_lost, "pass {pass}");
    }
}

/// The number of lost findings was stored, but neither a finding nor whose they were: a round of
/// checks ends it.
#[test]
fn lost_findings_without_an_owner_end_after_a_round() {
    let mut env = Env::new(false, false);
    let v = env.open().unwrap();
    env.add(&v, "f", 3000);
    v.pretend_damage(MAX_FINDINGS + 1).unwrap();
    let room = RowRoom {
        findings: 0,
        state: true,
    };
    let rows = v.inner.scrub.take_rows(None, room);
    drop(v);
    let mut w = env.engine.write().unwrap();
    for (key, value) in rows {
        w.put(&key, &value.unwrap()).unwrap();
    }
    w.commit(Commit::Checkpoint).unwrap();
    let v = env.open().unwrap();
    let lost = |v: &Vfs<_, _, _>| {
        let health = v.scrub_health(&ScrubSchedule::default()).unwrap();
        health.findings_lost
    };
    // Also with a restart after each target.
    let mut v = v;
    for target in [
        ScrubTarget::LocalPacks,
        ScrubTarget::Manifests,
        ScrubTarget::Journal,
        ScrubTarget::Metadata,
    ] {
        assert!(lost(&v), "{target:?}");
        env.clock.advance(DAY);
        env.scrub(&v, target);
        v.checkpoint().unwrap();
        drop(v);
        v = env.open().unwrap();
    }
    assert!(!lost(&v));
}
