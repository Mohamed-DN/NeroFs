// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Crash sweeps of the object data plane that stop **inside** an operation.
//!
//! The first object-plane crash tests (`gc_crash_during_mark_sweep_and_compaction_t_c1`,
//! `remote_drain_faults_and_crashes_tc5`, `object_v2_crash_recovery_sweep`) crash the simulators
//! after the operation under test has returned, so they show that finished work survives and say
//! little about interrupted work. Here every mutating call of the four stores (journal, metadata
//! engine, local packs, remote store) ticks one shared [`Countdown`]. Armed with `n`, the `n`-th
//! call and every later one fail before reaching their store, as if the process had died there;
//! the stores then apply their power-loss or process-kill model and the dataset is reopened.
//!
//! - `gc_crash_at_every_io_call`: every call of one GC pass that compacts, sweeps and reclaims on
//!   both tiers (`T-C1`, INV-5, INV-7).
//! - `drain_crash_at_every_io_call`: every call of one drain (`T-C5`, INV-5).
//! - `object_model_crash_sweep`: random operations, checkpoints, GC passes and drains against the
//!   reference model, crashed at a random call.
//! - `object_crashes_keep_the_quota_counters`: the same with accounting on: after every recovery the
//!   counters equal a recount (E5).
//! - `extended_ops_crash_at_every_io_call`: every call of a script of the `WP-2.4a`/`WP-2.4b`
//!   operations the model does not know (xattrs, holes, special files, open-unlinked files,
//!   casefold renames, profile switches).
//!
//! Each sweep checks that its crashes really landed where it claims, and prints the histogram.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use nerofs_core::crypto::{DatasetKey, DomainKey};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::ManualClock;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir};
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::profile::SemanticProfile;
use nerofs_metadata::schema::{FileType, QuotaLimits, QuotaSubject, XattrNamespace};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::gc::GcPolicy;
use nerofs_storage::object::remote::{
    ObjectMeta, PutOpts, PutReceipt, RemoteCaps, RemoteHealth, RemoteStore, SimRemote,
};
use nerofs_storage::object::remote_object::{remote_dataset_prefix, remote_object_key};
use nerofs_storage::object::remote_tier::{RemoteBridge, RemoteTierConfig};
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject, SimObjectCrashMode};

use super::crash::{Countdown, CrashDir, CrashEngine, Io};
use super::{
    DATASET, State, clock, dyn_clock, engine_counts, env_count, manual_options, model_state, root,
    run_vfs, variant_of, vfs_state,
};
use crate::crypto::DatasetCrypto;
use crate::data_object::ObjectData;
use crate::model::{self, Model, Op, Outcome};
use crate::state::{LockOwner, ProtocolKind, ShareAccess, ShareMode};
use crate::vfs::{SetXattrFlags, SpecialFileKind, Vfs, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;

/// `SimObject` behind the countdown.
#[derive(Debug, Clone)]
pub(super) struct CrashPacks {
    inner: SimObject,
    cd: Arc<Countdown>,
}

impl PackBackend for CrashPacks {
    fn list_packs(&self) -> Result<Vec<u64>> {
        self.inner.list_packs()
    }

    fn write_pack(&self, pack_id: u64, bytes: &[u8]) -> Result<()> {
        self.cd.tick_as(Io::Pack, "pack_write")?;
        self.inner.write_pack(pack_id, bytes)
    }

    fn read_pack(&self, pack_id: u64) -> Result<Vec<u8>> {
        self.inner.read_pack(pack_id)
    }

    fn read_pack_range(&self, pack_id: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.inner.read_pack_range(pack_id, offset, len)
    }

    fn remove_pack(&self, pack_id: u64) -> Result<()> {
        self.cd.tick_as(Io::Pack, "pack_remove")?;
        self.inner.remove_pack(pack_id)
    }

    fn sync_pack(&self, pack_id: u64) -> Result<()> {
        self.cd.tick_as(Io::Pack, "pack_sync")?;
        self.inner.sync_pack(pack_id)
    }

    fn sync_dir(&self) -> Result<()> {
        self.cd.tick_as(Io::Pack, "pack_dir_sync")?;
        self.inner.sync_dir()
    }
}

/// `SimRemote` behind the countdown. What it stored stays stored: a crash is ours, not the
/// server's.
#[derive(Debug, Clone)]
struct CrashRemote {
    inner: SimRemote,
    cd: Arc<Countdown>,
}

impl RemoteStore for CrashRemote {
    fn caps(&self) -> RemoteCaps {
        self.inner.caps()
    }

    fn put_object(&self, key: &str, body: &[u8], opts: PutOpts) -> Result<PutReceipt> {
        self.cd.tick_as(Io::Remote, "remote_put")?;
        self.inner.put_object(key, body, opts)
    }

    fn get_range(&self, key: &str, start: u64, len: usize) -> Result<Vec<u8>> {
        self.inner.get_range(key, start, len)
    }

    fn get_object(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get_object(key)
    }

    fn head_object(&self, key: &str) -> Result<ObjectMeta> {
        self.inner.head_object(key)
    }

    fn delete_object(&self, key: &str) -> Result<()> {
        self.cd.tick_as(Io::Remote, "remote_delete")?;
        self.inner.delete_object(key)
    }

    fn list_objects(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ObjectMeta>> {
        self.inner.list_objects(prefix, after, limit)
    }

    fn health(&self) -> RemoteHealth {
        self.inner.health()
    }
}

pub(super) type ObjVfs = Vfs<CrashEngine, CrashDir, ObjectData<CrashPacks>>;

/// How the process ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Death {
    /// `SIGKILL`: the page cache survives.
    Kill,
    /// Power loss: everything unsynced is gone.
    Power,
    /// Power loss after some unsynced pack creations and removals reached the disk by themselves.
    PowerReordered,
}

const DEATHS: [Death; 3] = [Death::Kill, Death::Power, Death::PowerReordered];

/// The four simulated stores, their countdown and a clock: one dataset across crashes.
pub(super) struct ObjStack {
    dir: SimDir,
    pub(super) engine: Arc<CrashEngine>,
    packs: SimObject,
    remote: SimRemote,
    pub(super) cd: Arc<Countdown>,
    pub(super) clock: Arc<ManualClock>,
    pub(super) crypto: Option<Arc<DatasetCrypto>>,
    /// Keep the journal until its records are drained (`VfsOptions`).
    pub(super) retain_journal: bool,
}

fn crash_engine(inner: MemEngine, cd: &Arc<Countdown>) -> Arc<CrashEngine> {
    Arc::new(CrashEngine {
        inner,
        cd: Arc::clone(cd),
        fail_next_commit: AtomicBool::new(false),
        panic_next_commit: AtomicBool::new(false),
    })
}

pub(super) fn make_crypto(seed: u64) -> Arc<DatasetCrypto> {
    let mut rng = SeededRng::new(seed);
    let dk = DatasetKey::random(&mut rng).unwrap();
    let domk = DomainKey::random(&mut rng).unwrap();
    Arc::new(
        DatasetCrypto::new_single_domain(
            DATASET,
            DomainId::from_bytes([0x71; 16]),
            &dk,
            &domk,
            Box::new(SeededRng::new(seed.wrapping_add(1))),
        )
        .unwrap(),
    )
}

impl ObjStack {
    pub(super) fn new(seed: u64, encrypted: bool) -> Self {
        let cd = Arc::new(Countdown::default());
        Self {
            dir: SimDir::new(),
            engine: crash_engine(MemEngine::new(), &cd),
            packs: SimObject::new(),
            remote: SimRemote::new(),
            cd,
            clock: clock(),
            crypto: encrypted.then(|| make_crypto(seed ^ 0x0b1e_c7ed)),
            retain_journal: true,
        }
    }

    pub(super) fn open(&self) -> Result<(ObjVfs, Arc<RemoteBridge>)> {
        self.open_as(SemanticProfile::Posix)
    }

    pub(super) fn open_as(&self, profile: SemanticProfile) -> Result<(ObjVfs, Arc<RemoteBridge>)> {
        let packs = CrashPacks {
            inner: self.packs.clone(),
            cd: Arc::clone(&self.cd),
        };
        let tier = LocalTier::open(packs, DATASET, 64 << 20, 64 << 10)?;
        let bridge = Arc::new(RemoteBridge::new(
            Arc::new(CrashRemote {
                inner: self.remote.clone(),
                cd: Arc::clone(&self.cd),
            }),
            dyn_clock(&self.clock),
            // No read cache: every check reads the stores.
            RemoteTierConfig {
                cache_bytes: 0,
                prefetch_chunks: 0,
                hydrate_local: false,
                offline_threshold: 1,
                offline_cooldown: Duration::ZERO,
                allow_plaintext: true,
            },
        ));
        let data = ObjectData::new(
            tier,
            DATASET,
            self.crypto.clone(),
            ChunkPolicy::TestSmallFastCdc,
            1 << 30,
        )
        .with_remote(Arc::clone(&bridge));
        let vfs = Vfs::open(
            Arc::clone(&self.engine),
            CrashDir {
                inner: self.dir.clone(),
                cd: Arc::clone(&self.cd),
                disk: None,
            },
            Arc::new(data),
            DATASET,
            dyn_clock(&self.clock),
            VfsOptions {
                crypto: self.crypto.clone(),
                retain_journal_until_drained: self.retain_journal,
                allow_device_nodes: true,
                profile,
                ..manual_options()
            },
        )?;
        Ok((vfs, bridge))
    }

    /// Kills the three local stores. The remote store lives on.
    pub(super) fn crash(&mut self, death: Death, rng: &mut SeededRng) {
        self.cd.disarm();
        self.engine = crash_engine(self.engine.inner.crash(rng).unwrap(), &self.cd);
        let dir = match death {
            Death::Kill => DirCrash::ProcessKill,
            Death::Power | Death::PowerReordered => DirCrash::PowerLoss,
        };
        self.dir.crash(dir, rng).unwrap();
        match death {
            Death::Kill => self.packs.crash(SimObjectCrashMode::ProcessKill),
            Death::Power => self.packs.crash(SimObjectCrashMode::PowerLoss),
            Death::PowerReordered => self.packs.crash_reordered(rng),
        }
        .unwrap();
    }

    /// Crashes once more at a random call of the recovery itself.
    fn crash_during_recovery(&mut self, death: Death, rng: &mut SeededRng) {
        self.cd.arm(1 + below(rng, 12), None);
        drop(self.open());
        // A recovery with fewer calls than that ran to its end: count only the real interruptions.
        if self.cd.fired_at().is_some() {
            RECOVERY_CRASHES.set(RECOVERY_CRASHES.get() + 1);
        }
        self.crash(death, rng);
    }

    /// Loses every local pack file, as a dead data disk would.
    fn wipe_packs(&self) {
        for id in self.packs.list_packs().unwrap() {
            self.packs.delete_pack_raw(id).unwrap();
        }
    }
}

thread_local! {
    /// Crashes that landed inside a recovery, for the test on this thread.
    static RECOVERY_CRASHES: Cell<u64> = const { Cell::new(0) };
}

fn recovery_crashes() -> u64 {
    let n = RECOVERY_CRASHES.get();
    assert!(n > 0, "no crash landed inside a recovery");
    n
}

fn below(rng: &mut SeededRng, n: u64) -> u64 {
    rng.next_u64().unwrap() % n.max(1)
}

/// Incompressible, never repeating content, so that no two chunks deduplicate by accident.
fn blob(rng: &mut SeededRng, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    rng.fill_bytes(&mut out).unwrap();
    out
}

pub(super) fn eager_gc() -> GcPolicy {
    GcPolicy {
        grace_period: Duration::ZERO,
        compaction_dead_ratio_pct: 50,
        max_orphan_reclaim_per_pass: 64,
    }
}

/// Where the crashes of a sweep landed.
#[derive(Debug, Default)]
struct Landed(BTreeMap<&'static str, u64>);

impl Landed {
    fn add(&mut self, at: &'static str) {
        *self.0.entry(at).or_default() += 1;
    }

    fn total(&self) -> u64 {
        self.0.values().sum()
    }

    /// A sweep that never interrupts a kind of call must not pass as covering it.
    fn require(&self, kinds: &[&'static str]) {
        for k in kinds {
            assert!(
                self.0.contains_key(k),
                "no crash landed on `{k}`: {:?}",
                self.0
            );
        }
    }
}

/// Name to content of every file in the root directory.
type Files = BTreeMap<Vec<u8>, Vec<u8>>;

fn put_file(v: &ObjVfs, files: &mut Files, name: &str, bytes: Vec<u8>, class: Durability) {
    let ino = v.create(&root(), ROOT, name.as_bytes(), 0o644).unwrap().ino;
    let done = v.write(&root(), ino, 0, &bytes, class).unwrap();
    assert_eq!(done.durability, class);
    files.insert(name.as_bytes().to_vec(), bytes);
}

fn drop_file(v: &ObjVfs, files: &mut Files, name: &str) {
    v.unlink(&root(), ROOT, name.as_bytes()).unwrap();
    files.remove(name.as_bytes()).unwrap();
}

fn read_file(v: &ObjVfs, name: &[u8]) -> Result<Vec<u8>> {
    let ino = v.lookup(&root(), ROOT, name)?.ino;
    let mut out = Vec::new();
    loop {
        let part = v.read(&root(), ino, out.len() as u64, 64 << 10)?;
        if part.is_empty() {
            return Ok(out);
        }
        out.extend_from_slice(&part);
    }
}

/// Exactly `files` exist, byte for byte.
fn assert_files(v: &ObjVfs, files: &Files, ctx: &str) {
    let page = v.readdir(&root(), ROOT, 0, 0, 1000).unwrap();
    let names: BTreeSet<Vec<u8>> = page.entries.into_iter().map(|e| e.name).collect();
    let want: BTreeSet<Vec<u8>> = files.keys().cloned().collect();
    assert_eq!(names, want, "{ctx}: directory listing");
    for (name, bytes) in files {
        let shown = String::from_utf8_lossy(name);
        let got = read_file(v, name).unwrap_or_else(|e| panic!("{ctx}: read {shown}: {e}"));
        assert!(got == *bytes, "{ctx}: content of {shown} differs");
    }
}

/// Loses the local packs right after the crash: every file the remote had acknowledged must still
/// be readable from it. Other files may be gone, but opening and reading must not fail for these.
fn assert_remote_serves(s: &ObjStack, files: &Files, acked: &[&str], ctx: &str) {
    s.wipe_packs();
    let (v, _bridge) = s
        .open()
        .unwrap_or_else(|e| panic!("{ctx}: reopen without local packs: {e}"));
    for name in acked {
        let got = read_file(&v, name.as_bytes())
            .unwrap_or_else(|e| panic!("{ctx}: remote-durable file {name}: {e}"));
        assert!(
            got == files[name.as_bytes()],
            "{ctx}: remote-durable content of {name} differs"
        );
    }
}

/// The remote holds exactly the packs the catalog names: nothing lost, nothing leaked.
fn assert_remote_matches_catalog(s: &ObjStack, bridge: &RemoteBridge, ctx: &str) {
    let stored: BTreeSet<String> = s
        .remote
        .list_objects(&remote_dataset_prefix(DATASET), None, 10_000)
        .unwrap()
        .into_iter()
        .map(|m| m.key)
        .collect();
    let named: BTreeSet<String> = bridge
        .catalog()
        .pack_ids()
        .unwrap()
        .into_iter()
        .map(|id| remote_object_key(DATASET, id))
        .collect();
    assert_eq!(stored, named, "{ctx}: remote objects against the catalog");
}

/// What must hold after any interrupted GC or drain: all files are intact, maintenance finishes
/// on the recovered dataset, and once a drain is acknowledged the local packs can be lost.
fn assert_recovers(s: &mut ObjStack, files: &Files, rng: &mut SeededRng, ctx: &str) {
    let (v, bridge) = s
        .open()
        .unwrap_or_else(|e| panic!("{ctx}: reopen after the crash: {e}"));
    assert_files(&v, files, ctx);
    for pass in 0..2 {
        let report = v
            .run_gc(&eager_gc())
            .unwrap_or_else(|e| panic!("{ctx}: GC pass {pass} after recovery: {e}"));
        assert!(
            report.reconcile_missing_remote_packs.is_empty(),
            "{ctx}: the catalog names deleted objects: {report:?}"
        );
        assert_files(&v, files, ctx);
    }
    assert_remote_matches_catalog(s, &bridge, ctx);
    v.drain_remote()
        .unwrap_or_else(|e| panic!("{ctx}: drain after recovery: {e}"));
    drop((v, bridge));

    s.crash(Death::Power, rng);
    s.wipe_packs();
    let ctx = format!("{ctx}, drained, local packs lost");
    let (v, _bridge) = s
        .open()
        .unwrap_or_else(|e| panic!("{ctx}: reopen without local packs: {e}"));
    assert_files(&v, files, &ctx);
}

/// A dataset on which one eager GC pass does everything GC can do: compact a fragmented pack that
/// is also remote, compact a local-only one, sweep a dead pack on both tiers and reclaim an
/// orphan object.
///
/// Odd seeds drain nothing and retire the journal at each checkpoint: only the local packs hold the
/// data, so neither a remote copy nor a replay can hide a copy that compaction lost.
fn gc_scenario(seed: u64, encrypted: bool) -> (ObjStack, ObjVfs, Files) {
    let mut s = ObjStack::new(seed, encrypted);
    s.retain_journal = gc_drains(seed);
    let mut rng = SeededRng::new(seed);
    let mut files = Files::new();
    let (v, _bridge) = s.open().unwrap();
    let small = |rng: &mut SeededRng| {
        let len = 200 + below(rng, 1800) as usize;
        blob(rng, len)
    };

    let to_remote = if gc_drains(seed) {
        Durability::RemoteDurable
    } else {
        Durability::LocalDurable
    };
    let seal = || v.checkpoint().unwrap();

    // Whole pack live, on both tiers.
    let b = small(&mut rng);
    put_file(&v, &mut files, "both-live", b, to_remote);
    seal();
    // One pack, mostly dead, on both tiers.
    let b = small(&mut rng);
    put_file(&v, &mut files, "both-frag", b, Durability::LocalDurable);
    let b = blob(&mut rng, 24 << 10);
    put_file(&v, &mut files, "both-victim", b, to_remote);
    seal();
    // One pack, all dead, on both tiers.
    let b = small(&mut rng);
    put_file(&v, &mut files, "both-dead", b, to_remote);
    seal();
    // One pack, mostly dead, local only.
    let b = small(&mut rng);
    put_file(&v, &mut files, "local-frag", b, Durability::LocalDurable);
    let b = blob(&mut rng, 24 << 10);
    put_file(&v, &mut files, "local-victim", b, Durability::LocalDurable);
    seal();
    for name in ["both-victim", "both-dead", "local-victim"] {
        drop_file(&v, &mut files, name);
    }
    // Acknowledged, but still only in the journal when GC starts.
    let b = small(&mut rng);
    put_file(&v, &mut files, "journal-only", b, Durability::LocalDurable);
    // Left behind by an upload whose commit never happened.
    s.remote
        .put_object(
            &remote_object_key(DATASET, 900_000),
            b"orphan",
            PutOpts::default(),
        )
        .unwrap();
    (s, v, files)
}

/// Whether the scenario of `seed` has remote copies.
fn gc_drains(seed: u64) -> bool {
    seed.is_multiple_of(2)
}

/// Files of `gc_scenario` that a `remote-durable` acknowledgement covers and that stay alive.
const GC_REMOTE_ACKED: [&str; 2] = ["both-live", "both-frag"];

/// Runs the GC pass with the `n`-th call failing. `lose_packs` also loses the local packs before
/// the first reopen, which shows a remote object deleted before its replacement was committed
/// (INV-7); with the local copies in place, recovery would hide it. Returns where it crashed, or `None` if the pass
/// has fewer calls.
fn gc_point(
    seed: u64,
    encrypted: bool,
    n: u64,
    death: Death,
    lose_packs: bool,
) -> Option<&'static str> {
    let ctx =
        format!("gc seed {seed} encrypted {encrypted} call {n} {death:?} lose_packs {lose_packs}");
    let (mut s, v, files) = gc_scenario(seed, encrypted);
    s.cd.arm(n, None);
    let result = v.run_gc(&eager_gc());
    let Some(at) = s.cd.fired_at() else {
        let r = result.unwrap_or_else(|e| panic!("{ctx}: undisturbed GC: {e}"));
        // The pass must do all the work whose interruption this sweep claims to cover.
        assert!(
            r.compacted_packs_created == 1
                && r.compacted_source_packs_removed >= 2
                && r.local_packs_swept >= 1
                && (r.remote_packs_swept >= 1) == gc_drains(seed)
                && r.remote_orphans_reclaimed == 1,
            "{ctx}: the scenario no longer exercises every GC phase: {r:?}"
        );
        s.cd.disarm();
        assert_files(&v, &files, &ctx);
        return None;
    };
    let ctx = format!("{ctx} ({at})");
    assert!(result.is_err(), "{ctx}: GC hid a failed call");
    drop(v);
    let mut rng = SeededRng::new(seed ^ (n << 20));
    s.crash(death, &mut rng);
    if lose_packs {
        assert_remote_serves(&s, &files, &GC_REMOTE_ACKED, &ctx);
        return Some(at);
    }
    if n.is_multiple_of(3) {
        s.crash_during_recovery(death, &mut rng);
    }
    assert_recovers(&mut s, &files, &mut rng, &ctx);
    Some(at)
}

#[test]
fn gc_crash_at_every_io_call() {
    let seeds = env_count("NEROFS_GC_CRASH_SEEDS", 2);
    let base = env_count("NEROFS_GC_CRASH_SEED", 0x6c_0000);
    let mut landed = Landed::default();
    for seed in base..base + seeds {
        for encrypted in [false, true] {
            let lost = gc_drains(seed).then_some((Death::Power, true));
            for (death, lose_packs) in DEATHS.map(|d| (d, false)).into_iter().chain(lost) {
                let mut n = 1;
                while let Some(at) = gc_point(seed, encrypted, n, death, lose_packs) {
                    landed.add(at);
                    n += 1;
                }
            }
        }
    }
    landed.require(&[
        "journal_write",
        "journal_sync",
        "engine_commit",
        "pack_write",
        "pack_sync",
        "pack_dir_sync",
        "pack_remove",
        "remote_put",
        "remote_delete",
    ]);
    println!(
        "gc crash sweep: {} crashes inside run_gc, {} inside the recovery after one, {:?}",
        landed.total(),
        recovery_crashes(),
        landed.0
    );
}

/// Two sealed packs and a journal tail to drain, next to a file the remote already holds.
/// Returns that file's name last.
fn drain_scenario(seed: u64, encrypted: bool) -> (ObjStack, ObjVfs, Files, &'static str) {
    let s = ObjStack::new(seed, encrypted);
    let mut rng = SeededRng::new(seed);
    let mut files = Files::new();
    let (v, _bridge) = s.open().unwrap();
    let len = 500 + below(&mut rng, 9000) as usize;
    let b = blob(&mut rng, len);
    put_file(&v, &mut files, "acked", b, Durability::RemoteDurable);
    for name in ["first", "second", "tail"] {
        let len = 500 + below(&mut rng, 9000) as usize;
        let b = blob(&mut rng, len);
        put_file(&v, &mut files, name, b, Durability::LocalDurable);
        if name != "tail" {
            v.checkpoint().unwrap();
        }
    }
    (s, v, files, "acked")
}

/// Runs a drain with the `n`-th call failing. `lose_packs` also loses the local packs before the
/// first reopen: what the remote had acknowledged must still be readable.
fn drain_point(
    seed: u64,
    encrypted: bool,
    n: u64,
    death: Death,
    lose_packs: bool,
) -> Option<&'static str> {
    let ctx = format!(
        "drain seed {seed} encrypted {encrypted} call {n} {death:?} lose_packs {lose_packs}"
    );
    let (mut s, v, files, acked) = drain_scenario(seed, encrypted);
    s.cd.arm(n, None);
    let result = v.drain_remote();
    let fired = s.cd.fired_at();
    drop(v);
    let mut rng = SeededRng::new(seed ^ (n << 20));
    let Some(at) = fired else {
        result.unwrap_or_else(|e| panic!("{ctx}: undisturbed drain: {e}"));
        s.crash(death, &mut rng);
        s.wipe_packs();
        let (v, _bridge) = s.open().unwrap();
        assert_files(&v, &files, &format!("{ctx}, acknowledged"));
        return None;
    };
    let ctx = format!("{ctx} ({at})");
    assert!(result.is_err(), "{ctx}: the drain hid a failed call");
    s.crash(death, &mut rng);
    if lose_packs {
        assert_remote_serves(&s, &files, &[acked], &ctx);
    } else {
        if n.is_multiple_of(3) {
            s.crash_during_recovery(death, &mut rng);
        }
        assert_recovers(&mut s, &files, &mut rng, &ctx);
    }
    Some(at)
}

#[test]
fn drain_crash_at_every_io_call() {
    let seeds = env_count("NEROFS_DRAIN_CRASH_SEEDS", 2);
    let base = env_count("NEROFS_DRAIN_CRASH_SEED", 0xd2_0000);
    let mut landed = Landed::default();
    for seed in base..base + seeds {
        for encrypted in [false, true] {
            for (death, lose_packs) in DEATHS
                .map(|d| (d, false))
                .into_iter()
                .chain([(Death::Power, true)])
            {
                let mut n = 1;
                while let Some(at) = drain_point(seed, encrypted, n, death, lose_packs) {
                    landed.add(at);
                    n += 1;
                }
            }
        }
    }
    landed.require(&[
        "journal_write",
        "journal_sync",
        "engine_commit",
        "pack_write",
        "remote_put",
    ]);
    println!(
        "drain crash sweep: {} crashes inside drain_remote, {} inside the recovery after one, {:?}",
        landed.total(),
        recovery_crashes(),
        landed.0
    );
}

/// How a model run ended: the states the recovered dataset may show.
struct ModelRun {
    allowed: Vec<State>,
    crashed_at: Option<&'static str>,
    /// The record variant of the operation that the crash interrupted.
    inside: Option<&'static str>,
}

/// Random operations with applier steps, checkpoints, GC passes and drains between them. Every
/// write asks for `local-durable`, so every acknowledged operation must survive and only the
/// interrupted one may be missing.
fn drive_model(s: &ObjStack, v: &ObjVfs, seed: u64, ops: u64) -> ModelRun {
    let mut m = Model::new(&*s.clock);
    let mut rng = SeededRng::new(seed);
    for step in 0..ops {
        let mut call = model::generate_call(&mut rng, &m);
        if let Op::Write { class, .. } = &mut call.op {
            *class = Durability::LocalDurable;
        }
        let before = m.clone();
        let variant = variant_of(&m, &call);
        let want = model::apply(&mut m, &call, &*s.clock);
        if want == Outcome::ModelLimit {
            m = before;
            break;
        }
        let got = run_vfs(v, &call);
        if let Some(at) = s.cd.fired_at() {
            let mut allowed = vec![model_state(&m)];
            if got != want {
                assert!(
                    matches!(got, Outcome::Err(_)),
                    "seed {seed} step {step}: crash fired but {call:?} returned {got:?}"
                );
                allowed.push(model_state(&before));
            }
            return ModelRun {
                allowed,
                crashed_at: Some(at),
                inside: variant.filter(|_| !matches!(want, Outcome::Err(_))),
            };
        }
        assert_eq!(got, want, "seed {seed} step {step}: {call:?}");
        s.clock.advance(Duration::from_millis(below(&mut rng, 700)));
        let done = match below(&mut rng, 100) {
            0..=29 => v.apply_pending().map(drop),
            30..=39 => v.checkpoint(),
            40..=47 => v.run_gc(&eager_gc()).map(drop),
            48..=55 => v.drain_remote().map(drop),
            _ => Ok(()),
        };
        if let Some(at) = s.cd.fired_at() {
            return ModelRun {
                allowed: vec![model_state(&m)],
                crashed_at: Some(at),
                inside: None,
            };
        }
        done.unwrap_or_else(|e| panic!("seed {seed} step {step}: maintenance: {e}"));
    }
    ModelRun {
        allowed: vec![model_state(&m)],
        crashed_at: None,
        inside: None,
    }
}

/// Far above what a model run stores: it must survive, not refuse.
const FAR_LIMIT: QuotaLimits = QuotaLimits {
    bytes: Some(1 << 60),
    inodes: Some(1 << 40),
};

fn count_space(v: &ObjVfs) {
    v.set_quota_accounting(true).unwrap();
    v.set_quota(QuotaSubject::Dataset, FAR_LIMIT).unwrap();
}

fn assert_counted(v: &ObjVfs, ctx: &str) {
    assert!(v.quota_accounting(), "{ctx}");
    assert_eq!(v.verify_quotas().unwrap(), [], "{ctx}");
    let limits = v.quota(QuotaSubject::Dataset).unwrap().limits;
    assert_eq!(limits, FAR_LIMIT, "{ctx}");
}

/// With `quotas`, accounting is on and every recovered state is recounted.
fn model_point(seed: u64, ops: u64, quotas: bool) -> ModelRun {
    let setup = |v: &ObjVfs| {
        if quotas {
            count_space(v);
        }
    };
    let check = |v: &ObjVfs, ctx: &str| {
        if quotas {
            assert_counted(v, ctx);
        }
    };
    let encrypted = seed.is_multiple_of(2);
    // Without retention a replay cannot hide what the packs lost.
    let retain_journal = seed % 4 < 2;
    // Undisturbed: every outcome equals the model's, and so does the state after a clean reopen.
    let total = {
        let mut s = ObjStack::new(seed, encrypted);
        s.retain_journal = retain_journal;
        let (v, _bridge) = s.open().unwrap();
        setup(&v);
        let start = s.cd.calls();
        let run = drive_model(&s, &v, seed, ops);
        let total = s.cd.calls() - start;
        v.close().unwrap();
        let (v, _bridge) = s.open().unwrap();
        assert!(
            vfs_state(&v).unwrap() == run.allowed[0],
            "seed {seed}: state after a clean reopen differs from the model"
        );
        check(&v, &format!("seed {seed}, clean reopen"));
        total
    };

    let mut rng = SeededRng::new(seed ^ 0x9e37_79b9_7f4a_7c15);
    let point = 1 + below(&mut rng, total);
    let death = DEATHS[below(&mut rng, 3) as usize];
    let mut s = ObjStack::new(seed, encrypted);
    s.retain_journal = retain_journal;
    let (v, bridge) = s.open().unwrap();
    setup(&v);
    s.cd.arm(point, None);
    let run = drive_model(&s, &v, seed, ops);
    drop((v, bridge));
    let ctx = format!(
        "model seed {seed} encrypted {encrypted} call {point}/{total} ({:?}) {death:?}",
        run.crashed_at
    );
    s.crash(death, &mut rng);
    if below(&mut rng, 4) == 0 {
        s.crash_during_recovery(death, &mut rng);
    }
    let (v, bridge) = s
        .open()
        .unwrap_or_else(|e| panic!("{ctx}: reopen after the crash: {e}"));
    check(&v, &ctx);
    let got = vfs_state(&v).unwrap_or_else(|e| panic!("{ctx}: state unreadable: {e}"));
    assert!(
        run.allowed.contains(&got),
        "{ctx}: recovered state is neither before nor after the interrupted operation\n\
         recovered: {:?}\nallowed: {:?}",
        got.attrs,
        run.allowed.iter().map(|a| &a.attrs).collect::<Vec<_>>()
    );

    // Maintenance finishes on the recovered dataset and changes nothing a client can see.
    v.run_gc(&eager_gc())
        .unwrap_or_else(|e| panic!("{ctx}: GC after recovery: {e}"));
    v.drain_remote()
        .unwrap_or_else(|e| panic!("{ctx}: drain after recovery: {e}"));
    check(&v, &format!("{ctx}, after maintenance"));
    let (inodes, dirents, cookies) = engine_counts(&s.engine.inner);
    let entries: usize = got.dirs.values().map(Vec::len).sum();
    assert_eq!(
        (inodes, dirents, cookies),
        (got.attrs.len(), entries, entries),
        "{ctx}: leaked or missing inode, dirent or cookie keys"
    );
    drop((v, bridge));
    s.crash(Death::Power, &mut rng);
    s.wipe_packs();
    let (v, _bridge) = s
        .open()
        .unwrap_or_else(|e| panic!("{ctx}: reopen without local packs: {e}"));
    assert!(
        vfs_state(&v).unwrap_or_else(|e| panic!("{ctx}: unreadable from the remote: {e}")) == got,
        "{ctx}: state served by the remote tier differs"
    );
    check(&v, &format!("{ctx}, local packs lost"));
    run
}

#[test]
fn object_model_crash_sweep() {
    let points = env_count("NEROFS_OBJ_MODEL_CRASH_POINTS", 60);
    let base = env_count("NEROFS_OBJ_MODEL_CRASH_SEED", 0x0b_0000);
    let ops = env_count("NEROFS_OBJ_MODEL_CRASH_OPS", 40);
    let mut landed = Landed::default();
    for seed in base..base + points {
        if let Some(at) = model_point(seed, ops, false).crashed_at {
            landed.add(at);
        }
    }
    assert!(
        landed.total() * 10 >= points * 9,
        "only {} of {points} crashes fired",
        landed.total()
    );
    if points >= 1000 {
        landed.require(&[
            "journal_write",
            "journal_sync",
            "engine_commit",
            "pack_write",
            "pack_sync",
            "pack_dir_sync",
            "pack_remove",
            "remote_put",
            "remote_delete",
        ]);
    }
    println!(
        "object model crash sweep: {} crashes in {points} sequences of {ops} operations, {} inside the recovery after one, {:?}",
        landed.total(),
        recovery_crashes(),
        landed.0
    );
}

#[test]
fn object_crashes_keep_the_quota_counters() {
    let points = env_count("NEROFS_OBJ_QUOTA_CRASH_POINTS", 60);
    let base = env_count("NEROFS_OBJ_QUOTA_CRASH_SEED", 0x9a_0000);
    let ops = env_count("NEROFS_OBJ_QUOTA_CRASH_OPS", 40);
    let (mut landed, mut inside) = (Landed::default(), Landed::default());
    for seed in base..base + points {
        let run = model_point(seed, ops, true);
        run.crashed_at.into_iter().for_each(|at| landed.add(at));
        run.inside.into_iter().for_each(|at| inside.add(at));
    }
    println!(
        "object quota crash sweep: {} crashes in {points} sequences of {ops} operations, {:?}; inside an operation {:?}",
        landed.total(),
        landed.0,
        inside.0
    );
    assert!(
        landed.total() * 10 >= points * 9,
        "only {} of {points} crashes fired",
        landed.total()
    );
    // A crash inside an `rmdir` comes about once in 1,000 points.
    if points >= 20_000 {
        landed.require(&[
            "journal_write",
            "journal_sync",
            "engine_commit",
            "pack_write",
        ]);
        inside.require(&["create", "mkdir", "unlink_last", "rmdir", "chown", "write"]);
    }
}

/// Everything a client can see, as text: names, attributes, xattrs, contents, link targets.
fn digest(v: &ObjVfs) -> Result<String> {
    let mut out = format!("profile {:?}\n", v.profile());
    let mut dirs = vec![(String::new(), ROOT)];
    while let Some((path, dir)) = dirs.pop() {
        writeln!(out, "{path}/ {:?}", v.getattr(dir)?).unwrap();
        let page = v.readdir(&root(), dir, 0, 0, 1000)?;
        assert!(page.eof, "the script keeps directories small");
        for e in page.entries {
            let path = format!("{path}/{}", String::from_utf8_lossy(&e.name));
            let a = v.getattr(e.ino)?;
            if a.file_type == FileType::Directory {
                dirs.push((path, e.ino));
                continue;
            }
            writeln!(out, "{path} {a:?}").unwrap();
            for ns in [XattrNamespace::User, XattrNamespace::Ea] {
                for name in v.listxattr(&root(), e.ino, ns)? {
                    let value = v.getxattr(&root(), e.ino, ns, &name)?;
                    writeln!(out, "  {ns:?} {name:?} = {value:?}").unwrap();
                }
            }
            match a.file_type {
                FileType::Regular => {
                    let mut data = Vec::new();
                    loop {
                        let part = v.read(&root(), e.ino, data.len() as u64, 64 << 10)?;
                        if part.is_empty() {
                            break;
                        }
                        data.extend_from_slice(&part);
                    }
                    writeln!(out, "  data {data:?}").unwrap();
                }
                FileType::Symlink => {
                    writeln!(out, "  target {:?}", v.readlink(e.ino)?).unwrap();
                }
                _ => {}
            }
        }
    }
    Ok(out)
}

type Step = (&'static str, fn(&ObjVfs) -> Result<()>);

fn ino_of(v: &ObjVfs, name: &str) -> Result<InodeId> {
    Ok(v.lookup(&root(), ROOT, name.as_bytes())?.ino)
}

fn pattern(len: usize, salt: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + salt) % 251) as u8).collect()
}

/// The `WP-2.4a` and `WP-2.4b` operations, each atomic for a client, with maintenance between.
const SCRIPT: &[Step] = &[
    ("create file", |v| {
        v.create(&root(), ROOT, b"file", 0o640).map(drop)
    }),
    ("write file", |v| {
        let ino = ino_of(v, "file")?;
        v.write(&root(), ino, 0, &pattern(9000, 1), Durability::LocalDurable)
            .map(drop)
    }),
    ("set user xattr", |v| {
        let ino = ino_of(v, "file")?;
        let flags = SetXattrFlags::Create;
        v.setxattr(&root(), ino, XattrNamespace::User, b"note", b"one", flags)
    }),
    ("set ea xattr", |v| {
        let ino = ino_of(v, "file")?;
        let value = pattern(5000, 2);
        let flags = SetXattrFlags::Default;
        v.setxattr(&root(), ino, XattrNamespace::Ea, b"BIG", &value, flags)
    }),
    ("checkpoint", ObjVfs::checkpoint),
    ("replace user xattr", |v| {
        let ino = ino_of(v, "file")?;
        let flags = SetXattrFlags::Replace;
        v.setxattr(&root(), ino, XattrNamespace::User, b"note", b"two", flags)
    }),
    ("punch hole", |v| {
        let ino = ino_of(v, "file")?;
        v.punch_hole(&root(), ino, 1000, 5000).map(drop)
    }),
    ("apply", |v| v.apply_pending().map(drop)),
    ("allocate past the end", |v| {
        let ino = ino_of(v, "file")?;
        v.allocate(&root(), ino, 8000, 4000).map(drop)
    }),
    ("mknod fifo", |v| {
        v.mknod(&root(), ROOT, b"fifo", SpecialFileKind::Fifo, 0o600, None)
            .map(drop)
    }),
    ("mknod device", |v| {
        let kind = SpecialFileKind::CharDevice;
        v.mknod(&root(), ROOT, b"dev", kind, 0o600, Some(0x0501))
            .map(drop)
    }),
    ("symlink", |v| {
        v.symlink(&root(), ROOT, b"sym", b"file").map(drop)
    }),
    ("hard link", |v| {
        let ino = ino_of(v, "file")?;
        v.link(&root(), ino, ROOT, b"twin").map(drop)
    }),
    ("rename link over fifo", |v| {
        v.rename(&root(), ROOT, b"twin", ROOT, b"fifo").map(drop)
    }),
    ("remove ea xattr", |v| {
        let ino = ino_of(v, "file")?;
        v.removexattr(&root(), ino, XattrNamespace::Ea, b"BIG")
    }),
    ("unlink device", |v| {
        v.unlink(&root(), ROOT, b"dev").map(drop)
    }),
    ("drain", |v| v.drain_remote().map(drop)),
    ("create doomed", |v| {
        v.create(&root(), ROOT, b"doomed", 0o600).map(drop)
    }),
    ("write doomed", |v| {
        let ino = ino_of(v, "doomed")?;
        v.write(&root(), ino, 0, &pattern(6000, 3), Durability::LocalDurable)
            .map(drop)
    }),
    ("xattr on doomed", |v| {
        let ino = ino_of(v, "doomed")?;
        let flags = SetXattrFlags::Default;
        v.setxattr(&root(), ino, XattrNamespace::User, b"gone", b"x", flags)
    }),
    // The name goes at the unlink, the inode at the close: a client sees one change.
    ("unlink while open, then close", |v| {
        let ino = ino_of(v, "doomed")?;
        let open = v.open_handle(
            &root(),
            ino,
            LockOwner::new(ProtocolKind::Smb, b"client".to_vec()),
            ShareAccess::READ,
            ShareMode::ALL,
        )?;
        v.unlink(&root(), ROOT, b"doomed")?;
        v.close_handle(open).map(drop)
    }),
    ("gc", |v| v.run_gc(&eager_gc()).map(drop)),
    ("switch to mixed", |v| {
        v.switch_profile(SemanticProfile::Mixed)
    }),
    ("create Alpha", |v| {
        v.create(&root(), ROOT, b"Alpha", 0o644).map(drop)
    }),
    ("case-only rename", |v| {
        v.rename(&root(), ROOT, b"Alpha", ROOT, b"alpha").map(drop)
    }),
    ("create Beta", |v| {
        v.create(&root(), ROOT, b"Beta", 0o644).map(drop)
    }),
    ("cross-case replacing rename", |v| {
        v.rename(&root(), ROOT, b"Beta", ROOT, b"ALPHA").map(drop)
    }),
    ("switch to posix", |v| {
        v.switch_profile(SemanticProfile::Posix)
    }),
    ("create alpha next to ALPHA", |v| {
        v.create(&root(), ROOT, b"alpha", 0o644).map(drop)
    }),
];

/// Opens with whichever of the two profiles the crash left on disk.
fn open_either(s: &ObjStack, ctx: &str) -> (ObjVfs, Arc<RemoteBridge>) {
    match s.open_as(SemanticProfile::Posix) {
        Ok(opened) => opened,
        Err(e) if e.kind() == ErrorKind::InvalidConfig => s
            .open_as(SemanticProfile::Mixed)
            .unwrap_or_else(|e| panic!("{ctx}: reopen as mixed: {e}")),
        Err(e) => panic!("{ctx}: reopen: {e}"),
    }
}

/// Runs the script with the `n`-th call failing; `seen[i]` is the digest before step `i`.
fn script_point(encrypted: bool, n: u64, death: Death, seen: &[String]) -> Option<&'static str> {
    let mut s = ObjStack::new(0x24, encrypted);
    s.retain_journal = encrypted;
    let (v, bridge) = s.open().unwrap();
    s.cd.arm(n, None);
    for (i, (name, run)) in SCRIPT.iter().enumerate() {
        s.clock.advance(Duration::from_millis(10));
        let result = run(&v);
        let Some(at) = s.cd.fired_at() else {
            result.unwrap_or_else(|e| panic!("step `{name}`: {e}"));
            continue;
        };
        let ctx = format!("encrypted {encrypted} call {n} ({at}) in `{name}` {death:?}");
        drop((v, bridge));
        let mut rng = SeededRng::new(n);
        s.crash(death, &mut rng);
        let (v, _bridge) = open_either(&s, &ctx);
        let got = digest(&v).unwrap_or_else(|e| panic!("{ctx}: unreadable: {e}"));
        let after = &seen[i + 1];
        let survived = got == *after;
        assert!(
            survived || (result.is_err() && got == seen[i]),
            "{ctx}: result {result:?}; recovered neither before nor after the step\n\
             recovered:\n{got}\nbefore:\n{}\nafter:\n{after}",
            seen[i]
        );
        // No inode without a name is left behind, not even the open-unlinked one.
        v.checkpoint()
            .unwrap_or_else(|e| panic!("{ctx}: checkpoint: {e}"));
        let mut reachable = BTreeSet::from([ROOT]);
        let page = v.readdir(&root(), ROOT, 0, 0, 1000).unwrap();
        reachable.extend(page.entries.iter().map(|e| e.ino));
        assert_eq!(
            engine_counts(&s.engine.inner).0,
            reachable.len(),
            "{ctx}: inode keys against reachable inodes"
        );
        return Some(at);
    }
    None
}

#[test]
fn extended_ops_crash_at_every_io_call() {
    let mut landed = Landed::default();
    for encrypted in [false, true] {
        // The undisturbed run records what a client sees before and after every step.
        let mut s = ObjStack::new(0x24, encrypted);
        s.retain_journal = encrypted;
        let (v, _bridge) = s.open().unwrap();
        let mut seen = vec![digest(&v).unwrap()];
        for (name, run) in SCRIPT {
            s.clock.advance(Duration::from_millis(10));
            run(&v).unwrap_or_else(|e: Error| panic!("step `{name}`: {e}"));
            seen.push(digest(&v).unwrap());
        }
        for death in DEATHS {
            let mut n = 1;
            while let Some(at) = script_point(encrypted, n, death, &seen) {
                landed.add(at);
                n += 1;
            }
        }
    }
    landed.require(&[
        "journal_write",
        "journal_sync",
        "engine_commit",
        "pack_write",
        "remote_put",
    ]);
    println!(
        "extended operations crash sweep: {} crashes in {} steps, {:?}",
        landed.total(),
        SCRIPT.len(),
        landed.0
    );
}
