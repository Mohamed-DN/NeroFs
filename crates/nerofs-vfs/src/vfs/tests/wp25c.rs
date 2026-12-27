// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.5c tests: metadata snapshots over the object data plane. What the dataset showed when a
//! snapshot was taken is read once through the live calls and kept; every later answer of the view,
//! and the live state after a restore, is compared with that copy. The property test mixes all
//! operations with cleanup, GC, crashes and reopens; the crash tests stop at every I/O call.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::crypto::{DatasetKey, DomainKey};
use nerofs_core::durability::Durability;
use nerofs_core::id::{ChunkAddress, DomainId, InodeId, Lsn};
use nerofs_core::principal::{AccessMask, Principal};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::{Clock, ManualClock, Timestamp};
use nerofs_core::{ErrorKind, Result};
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir};
use nerofs_metadata::cow::{CowTxn, RestoreCursor, SnapRead, for_each_preserved, restore_step};
use nerofs_metadata::engine::{Commit, Entry, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::manifest::MANIFEST_PIECE;
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::schema::{
    DomainRecord, DomainState, FormatRecord, PREFIX_MANIFEST, PREFIX_SNAPSHOT, domain_key,
    format_key, parse_manifest_key, snapshot_key,
};
use nerofs_metadata::snapshot::{
    PREFIX_PRESERVED, RO_COMPAT_SNAPSHOTS, SnapshotGlobal, preserved_key, snapshot_global_key,
};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::gc::GcPolicy;
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject, SimObjectCrashMode};

use super::crash::{Countdown, CrashDir, CrashEngine, Io};
use super::object::{ObjStack, ObjVfs, manifest_at_the_limit};
use super::{DATASET, clock, dyn_clock, env_count, kind, manual_options, root, who};
use crate::crypto::DatasetCrypto;
use crate::data::{DataStore, MAX_IO};
use crate::data_object::ObjectData;
use crate::record::{self, MAX_RESTORE_EPOCH, Record};
use crate::state::{LockOwner, ShareAccess, ShareMode};
use crate::vfs::snapshot::load_snapshot_set;
use crate::vfs::{
    Acl, AclFidelity, Attr, DirPage, FileType, HoldMode, MAX_LIVE_SNAPSHOTS, MAX_READDIR,
    RestoreOptions, SemanticProfile, SetAttr, SetXattrFlags, SnapshotOrigin, SnapshotRecord,
    SnapshotState, SnapshotView, SpecialFileKind, Vfs, VfsOptions, XattrNamespace,
};
use nerofs_metadata::snapshot::KEPT_FOR_GOOD;

const ROOT: InodeId = InodeId::ROOT;
const CHANGE_MASK: u64 = (1 << 48) - 1;

/// Pack files behind the shared I/O countdown.
#[derive(Debug, Clone)]
struct CrashPacks {
    inner: SimObject,
    cd: Arc<Countdown>,
}

impl PackBackend for CrashPacks {
    fn list_packs(&self) -> Result<Vec<u64>> {
        self.inner.list_packs()
    }

    fn write_pack(&self, pack_id: u64, bytes: &[u8]) -> Result<()> {
        self.cd.tick(Io::Data)?;
        self.inner.write_pack(pack_id, bytes)
    }

    fn read_pack(&self, pack_id: u64) -> Result<Vec<u8>> {
        self.inner.read_pack(pack_id)
    }

    fn read_pack_range(&self, pack_id: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.inner.read_pack_range(pack_id, offset, len)
    }

    fn remove_pack(&self, pack_id: u64) -> Result<()> {
        self.cd.tick(Io::Data)?;
        self.inner.remove_pack(pack_id)
    }

    fn sync_pack(&self, pack_id: u64) -> Result<()> {
        self.cd.tick(Io::Data)?;
        self.inner.sync_pack(pack_id)
    }

    fn sync_dir(&self) -> Result<()> {
        self.cd.tick(Io::Data)?;
        self.inner.sync_dir()
    }
}

type SnapVfs = Vfs<CrashEngine, CrashDir, ObjectData<CrashPacks>>;
type View<'a> = SnapshotView<'a, CrashEngine, CrashDir, ObjectData<CrashPacks>>;

fn make_crypto(seed: u64) -> Arc<DatasetCrypto> {
    let mut rng = SeededRng::new(seed);
    let dk = DatasetKey::random(&mut rng).unwrap();
    let domk = DomainKey::random(&mut rng).unwrap();
    let rng = Box::new(SeededRng::new(seed.wrapping_add(1)));
    let domain = DomainId::from_bytes([0x25; 16]);
    Arc::new(DatasetCrypto::new_single_domain(DATASET, domain, &dk, &domk, rng).unwrap())
}

/// One dataset across crashes and reopens.
struct Stack {
    engine: Arc<CrashEngine>,
    dir: SimDir,
    packs: SimObject,
    cd: Arc<Countdown>,
    clock: Arc<ManualClock>,
    crypto: Option<Arc<DatasetCrypto>>,
    /// Size of the local tier.
    capacity: u64,
}

impl Stack {
    fn new(crypto: Option<Arc<DatasetCrypto>>) -> Self {
        let cd = Arc::new(Countdown::default());
        Self {
            engine: Arc::new(CrashEngine::new(MemEngine::new(), Arc::clone(&cd))),
            dir: SimDir::new(),
            packs: SimObject::new(),
            cd,
            clock: clock(),
            crypto,
            capacity: 64 << 20,
        }
    }

    fn try_open_with(&self, options: VfsOptions) -> Result<SnapVfs> {
        let packs = CrashPacks {
            inner: self.packs.clone(),
            cd: Arc::clone(&self.cd),
        };
        let tier = LocalTier::open(packs, DATASET, self.capacity, 8 << 10)?;
        let data = ObjectData::new(
            tier,
            DATASET,
            self.crypto.clone(),
            ChunkPolicy::TestSmallFastCdc,
            1 << 30,
        );
        Vfs::open(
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
                ..options
            },
        )
    }

    fn try_open(&self) -> Result<SnapVfs> {
        self.try_open_with(manual_options())
    }

    fn open(&self) -> SnapVfs {
        self.try_open().unwrap()
    }

    fn crash(&mut self, power: bool, rng: &mut SeededRng) {
        self.cd.disarm();
        let engine = self.engine.inner.crash(rng).unwrap();
        self.engine = Arc::new(CrashEngine::new(engine, Arc::clone(&self.cd)));
        let (dir, packs) = if power {
            (DirCrash::PowerLoss, SimObjectCrashMode::PowerLoss)
        } else {
            (DirCrash::ProcessKill, SimObjectCrashMode::ProcessKill)
        };
        self.dir.crash(dir, rng).unwrap();
        self.packs.crash(packs).unwrap();
    }

    fn rows(&self, prefix: u8) -> Vec<Entry> {
        self.engine
            .inner
            .read()
            .unwrap()
            .range(
                Bound::Included(&[prefix][..]),
                Bound::Excluded(&[prefix + 1][..]),
                usize::MAX,
            )
            .unwrap()
    }

    /// Writes engine rows behind the back of the dataset.
    fn put_row(&self, key: &[u8], value: &[u8]) {
        let mut w = self.engine.inner.write().unwrap();
        w.put(key, value).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
    }

    /// The dataset after a restore that must be refused, and the reason.
    fn refused(v: SnapVfs, id: u64) -> (SnapVfs, ErrorKind) {
        let refused = v
            .restore_snapshot(id, RestoreOptions::default())
            .unwrap_err();
        (*refused.dataset.unwrap(), refused.error.kind())
    }

    fn restore(&self, v: SnapVfs, id: u64, options: RestoreOptions) -> SnapVfs {
        v.restore_snapshot(id, options).unwrap();
        self.open()
    }
}

/// What a file system shows for one inode, except its content.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Node {
    /// `change` without the restore epoch.
    attr: Attr,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    acl: (Acl, AclFidelity),
}

/// Everything reachable from the root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct State {
    nodes: BTreeMap<InodeId, Node>,
    files: BTreeMap<InodeId, Vec<u8>>,
    links: BTreeMap<InodeId, Vec<u8>>,
    dirs: BTreeMap<InodeId, Vec<(Vec<u8>, InodeId, u64)>>,
}

/// The read calls that the live dataset and a view have in common.
trait Source {
    fn getattr(&self, ino: InodeId) -> Result<Attr>;
    fn lookup(&self, dir: InodeId, name: &[u8]) -> Result<Attr>;
    fn readdir(&self, dir: InodeId, cookie: u64, verifier: u64, limit: u32) -> Result<DirPage>;
    fn read(&self, ino: InodeId, offset: u64, len: u32) -> Result<Vec<u8>>;
    fn readlink(&self, ino: InodeId) -> Result<Vec<u8>>;
    fn xattrs(&self, ino: InodeId) -> Result<Vec<(Vec<u8>, Vec<u8>)>>;
    fn getacl(&self, ino: InodeId) -> Result<(Acl, AclFidelity)>;
}

macro_rules! source {
    ($t:ty) => {
        impl Source for $t {
            fn getattr(&self, ino: InodeId) -> Result<Attr> {
                <$t>::getattr(self, ino)
            }
            fn lookup(&self, dir: InodeId, name: &[u8]) -> Result<Attr> {
                <$t>::lookup(self, &root(), dir, name)
            }
            fn readdir(&self, d: InodeId, cookie: u64, ver: u64, limit: u32) -> Result<DirPage> {
                <$t>::readdir(self, &root(), d, cookie, ver, limit)
            }
            fn read(&self, ino: InodeId, offset: u64, len: u32) -> Result<Vec<u8>> {
                <$t>::read(self, &root(), ino, offset, len)
            }
            fn readlink(&self, ino: InodeId) -> Result<Vec<u8>> {
                <$t>::readlink(self, ino)
            }
            fn xattrs(&self, ino: InodeId) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
                let ns = XattrNamespace::User;
                <$t>::listxattr(self, &root(), ino, ns)?
                    .into_iter()
                    .map(|n| {
                        let value = <$t>::getxattr(self, &root(), ino, ns, &n)?;
                        Ok((n, value))
                    })
                    .collect()
            }
            fn getacl(&self, ino: InodeId) -> Result<(Acl, AclFidelity)> {
                <$t>::getacl(self, &root(), ino)
            }
        }
    };
}
source!(SnapVfs);
source!(View<'_>);

fn state_of(v: &impl Source) -> Result<State> {
    let mut s = State::default();
    let mut stack = vec![ROOT];
    while let Some(ino) = stack.pop() {
        if s.nodes.contains_key(&ino) {
            continue;
        }
        let mut attr = v.getattr(ino)?;
        attr.change &= CHANGE_MASK;
        match attr.file_type {
            FileType::Directory => {
                let (mut cookie, mut verifier) = (0, 0);
                let mut entries = Vec::new();
                loop {
                    let page = v.readdir(ino, cookie, verifier, 3)?;
                    verifier = page.verifier;
                    for e in page.entries {
                        assert_eq!(v.lookup(ino, &e.name)?.ino, e.ino);
                        cookie = e.cookie;
                        stack.push(e.ino);
                        entries.push((e.name, e.ino, e.cookie));
                    }
                    if page.eof {
                        break;
                    }
                }
                s.dirs.insert(ino, entries);
            }
            FileType::Regular => {
                // An odd page size, so that pages begin in the middle of chunks and holes.
                let mut bytes = Vec::new();
                loop {
                    let page = v.read(ino, bytes.len() as u64, 3001)?;
                    if page.is_empty() {
                        break;
                    }
                    bytes.extend(page);
                }
                assert_eq!(bytes.len() as u64, attr.size);
                s.files.insert(ino, bytes);
            }
            FileType::Symlink => {
                s.links.insert(ino, v.readlink(ino)?);
            }
            _ => {}
        }
        let node = Node {
            attr,
            xattrs: v.xattrs(ino)?,
            acl: v.getacl(ino)?,
        };
        s.nodes.insert(ino, node);
    }
    Ok(s)
}

fn live_state(v: &SnapVfs) -> State {
    state_of(v).unwrap()
}

fn view_state(v: &SnapVfs, id: u64) -> State {
    state_of(&v.snapshot_view(id).unwrap()).unwrap()
}

fn below(rng: &mut SeededRng, n: u64) -> u64 {
    let mut b = [0u8; 8];
    rng.fill_bytes(&mut b).unwrap();
    u64::from_le_bytes(b) % n
}

fn pick<T: Copy>(rng: &mut SeededRng, from: &[T]) -> Option<T> {
    let at = usize::try_from(below(rng, from.len().max(1) as u64)).unwrap();
    from.get(at).copied()
}

fn noise(rng: &mut SeededRng, len: u64) -> Vec<u8> {
    let mut b = vec![0; usize::try_from(len).unwrap()];
    rng.fill_bytes(&mut b).unwrap();
    b
}

/// One random change. It may be refused, which is as good as any other outcome here: the state is
/// read back and never predicted.
fn random_change(v: &SnapVfs, rng: &mut SeededRng) {
    let p = root();
    let s = live_state(v);
    let dirs: Vec<InodeId> = s.dirs.keys().copied().collect();
    let files: Vec<InodeId> = s.files.keys().copied().collect();
    let all: Vec<InodeId> = s.nodes.keys().copied().collect();
    let name = |rng: &mut SeededRng| format!("n{}", below(rng, 7)).into_bytes();
    let dir = pick(rng, &dirs).unwrap();
    let any = pick(rng, &all).unwrap();
    let file = pick(rng, &files);
    let class = pick(rng, &[Durability::Volatile, Durability::LocalDurable]).unwrap();
    match below(rng, 20) {
        0 | 1 => drop(v.create(&p, dir, &name(rng), 0o640)),
        2 => drop(v.mkdir(&p, dir, &name(rng), 0o755)),
        3 => drop(v.symlink(&p, dir, &name(rng), b"some/where")),
        4 => {
            if let Some(f) = file {
                drop(v.link(&p, f, dir, &name(rng)));
            }
        }
        5 => drop(v.unlink(&p, dir, &name(rng))),
        6 => drop(v.rmdir(&p, dir, &name(rng))),
        7 | 8 => {
            let to = pick(rng, &dirs).unwrap();
            drop(v.rename(&p, dir, &name(rng), to, &name(rng)));
        }
        9..=12 => {
            if let Some(f) = file {
                let (at, len) = (below(rng, 9000), 1 + below(rng, 5000));
                v.write(&p, f, at, &noise(rng, len), class).unwrap();
            }
        }
        13 => {
            if let Some(f) = file {
                let size = Some(below(rng, 12_000));
                v.setattr(
                    &p,
                    f,
                    SetAttr {
                        size,
                        ..SetAttr::default()
                    },
                )
                .unwrap();
            }
        }
        14 => {
            if let Some(f) = file {
                drop(v.punch_hole(&p, f, below(rng, 6000), 1 + below(rng, 4000)));
            }
        }
        15 => {
            let mode = Some(u32::try_from(below(rng, 0o1000)).unwrap());
            drop(v.setattr(
                &p,
                any,
                SetAttr {
                    mode,
                    ..SetAttr::default()
                },
            ));
        }
        16 => {
            let len = 1 + below(rng, 300);
            let value = noise(rng, len);
            let (ns, flags) = (XattrNamespace::User, SetXattrFlags::Default);
            drop(v.setxattr(&p, any, ns, &name(rng), &value, flags));
        }
        17 => drop(v.removexattr(&p, any, XattrNamespace::User, &name(rng))),
        18 => {
            let is_dir = s.dirs.contains_key(&any);
            let mode = u32::try_from(below(rng, 0o1000)).unwrap();
            drop(v.setacl(&p, any, &Acl::from_mode(mode, is_dir)));
        }
        _ => drop(v.mknod(&p, dir, &name(rng), SpecialFileKind::Fifo, 0o600, None)),
    }
}

pub(super) fn gc_now() -> GcPolicy {
    GcPolicy {
        grace_period: Duration::ZERO,
        compaction_dead_ratio_pct: 40,
        ..GcPolicy::default()
    }
}

/// Bytes of the chunks that only the snapshot views in `ids` reach, counted from the views.
fn held_recount(s: &Stack, v: &SnapVfs, ids: &[u64]) -> u64 {
    let r = s.engine.inner.read().unwrap();
    let set = load_snapshot_set(&r, s.crypto.as_deref()).unwrap();
    let data = &v.inner.data;
    let end = [PREFIX_MANIFEST + 1];
    let mut held: BTreeSet<ChunkAddress> = BTreeSet::new();
    for &id in ids {
        let view = SnapRead::new(&r, &set, id).unwrap();
        let range = (Bound::Included(&b"M"[..]), Bound::Excluded(&end[..]));
        for (k, m) in view.range(range.0, range.1, usize::MAX).unwrap() {
            let (ino, _) = parse_manifest_key(&k).unwrap();
            held.extend(data.manifest_chunk_addresses(ino, &m).unwrap());
        }
    }
    let live = data.live_chunk_addresses().unwrap();
    let sizes: BTreeMap<ChunkAddress, u32> = data
        .local_pack_summaries()
        .unwrap()
        .into_iter()
        .flat_map(|p| p.chunks)
        .collect();
    held.difference(&live).map(|a| u64::from(sizes[a])).sum()
}

/// GC removes no chunk that a preserved row still names, whatever the state of its snapshot.
fn preserved_chunks_exist(s: &Stack, v: &SnapVfs, ctx: &str) {
    let mut stored = BTreeSet::new();
    for pack in v.inner.data.local_pack_summaries().unwrap() {
        stored.extend(pack.chunks.iter().map(|&(address, _)| address));
    }
    let r = s.engine.inner.read().unwrap();
    for_each_preserved(&r, b'M', |epoch, key, manifest| {
        if let Some(manifest) = manifest {
            let (ino, _) = parse_manifest_key(key).unwrap();
            let chunks = v.inner.data.manifest_chunk_addresses(ino, manifest)?;
            assert!(
                chunks.is_subset(&stored),
                "{ctx}: snapshot {epoch} lost chunks of inode {ino}"
            );
        }
        Ok(())
    })
    .unwrap();
}

fn cleaned_up(v: &SnapVfs) {
    while v
        .list_snapshots()
        .unwrap()
        .iter()
        .any(|s| s.state == SnapshotState::Deleting)
    {
        v.apply_pending().unwrap();
    }
}

/// What an inode looked like at one reported `change` value.
type Seen = (Node, Option<Vec<u8>>);

/// The reported `change` of an inode must never come back with other attributes or content
/// (§7.1): a client would keep its old cache.
#[derive(Default)]
struct CacheOracle(BTreeMap<(InodeId, u64), Seen>);

impl CacheOracle {
    fn check(&mut self, v: &SnapVfs, s: &State) {
        for (ino, node) in &s.nodes {
            let seen = (node.clone(), s.files.get(ino).cloned());
            let change = v.getattr(*ino).unwrap().change;
            let old = self.0.entry((*ino, change)).or_insert_with(|| seen.clone());
            assert_eq!(*old, seen, "inode {ino} reuses change {change:#x}");
        }
    }
}

/// Acceptance criteria 12.1 1 to 5, 7: views, restores, GC, cleanup, space, caches.
#[test]
fn snapshots_keep_every_view_through_any_history() {
    let cases = env_count("NEROFS_SNAP_PROPTEST_CASES", 12);
    let steps = env_count("NEROFS_SNAP_PROPTEST_OPS", 140);
    let mut seen = BTreeMap::<&str, u64>::new();
    for encrypted in [false, true] {
        for seed in 0..cases {
            let ctx = format!("enc={encrypted} seed={seed}");
            let mut s = Stack::new(encrypted.then(|| make_crypto(seed + 77)));
            let mut rng = SeededRng::new(seed.wrapping_add(0x25C_0001));
            let mut v = s.open();
            let mut snaps: BTreeMap<u64, State> = BTreeMap::new();
            let mut cache = CacheOracle::default();
            let mut ids: BTreeSet<InodeId> = BTreeSet::from([ROOT]);
            let mut epoch = 0;
            for step in 0..steps {
                s.clock.advance(Duration::from_millis(400));
                let op = below(&mut rng, 40);
                let mut check_all = true;
                match op {
                    0..=3 if snaps.len() < 6 => {
                        // Who took it makes no difference to what it shows.
                        let by = SnapshotOrigin::Schedule;
                        let rec = v
                            .create_snapshot_for(&format!("s{step}"), by, None)
                            .unwrap();
                        snaps.insert(rec.snapshot_id, live_state(&v));
                        *seen.entry("create").or_default() += 1;
                    }
                    4 | 5 if !snaps.is_empty() => {
                        let keys: Vec<u64> = snaps.keys().copied().collect();
                        let id = pick(&mut rng, &keys).unwrap();
                        // Deleting applies and carves everything, so do that before measuring.
                        v.sync().unwrap();
                        v.checkpoint().unwrap();
                        cleaned_up(&v);
                        let before = v.snapshot_space().unwrap();
                        assert_eq!(before.held_bytes, held_recount(&s, &v, &keys), "{ctx}");
                        v.delete_snapshot(id).unwrap();
                        snaps.remove(&id);
                        assert_eq!(kind(v.snapshot_view(id)), ErrorKind::Stale);
                        if below(&mut rng, 2) == 0 {
                            cleaned_up(&v);
                            let after = v.snapshot_space().unwrap();
                            assert_eq!(
                                after.held_bytes,
                                before.held_bytes - before.unique_bytes[&id],
                                "{ctx} step {step}: unique bytes of {id}"
                            );
                        }
                        *seen.entry("delete").or_default() += 1;
                    }
                    6 => {
                        // One cleanup step only, if there is anything to clean up.
                        v.apply_pending().unwrap();
                    }
                    7 => {
                        v.run_gc(&gc_now()).unwrap();
                        *seen.entry("gc").or_default() += 1;
                    }
                    8 => {
                        let keys: Vec<u64> = snaps.keys().copied().collect();
                        if let Some(id) = pick(&mut rng, &keys) {
                            let rec = v.seal_snapshot(id).unwrap();
                            assert!(rec.sealed.is_some());
                            let (kept, changed) = v.keep_snapshot(id, !rec.is_kept()).unwrap();
                            // Not the one that a restore took before it.
                            let ours = rec.origin == SnapshotOrigin::Schedule;
                            assert_eq!((changed, kept.is_kept() != rec.is_kept()), (ours, ours));
                            *seen.entry("keep").or_default() += 1;
                        }
                    }
                    9 if !snaps.is_empty() => {
                        let keys: Vec<u64> = snaps.keys().copied().collect();
                        let id = pick(&mut rng, &keys).unwrap();
                        v.seal_snapshot(id).unwrap();
                        let before = live_state(&v);
                        let options = RestoreOptions {
                            safety_snapshot: snaps.len() < 6,
                            deep_verify: true,
                            ..RestoreOptions::default()
                        };
                        let report = v.restore_snapshot(id, options).unwrap();
                        epoch += 1;
                        assert_eq!(report.restore_epoch, epoch);
                        if let Some(safety) = report.safety_snapshot {
                            snaps.insert(safety, before);
                        }
                        v = s.open();
                        assert_eq!(
                            live_state(&v),
                            snaps[&id],
                            "{ctx} step {step}: restore {id}"
                        );
                        assert!(v.getattr(ROOT).unwrap().change >> 48 == u64::from(epoch));
                        *seen.entry("restore").or_default() += 1;
                    }
                    10 => {
                        v.close().unwrap();
                        v = s.open();
                    }
                    11 | 12 => {
                        v.sync().unwrap();
                        let before = live_state(&v);
                        drop(v);
                        s.crash(op == 11, &mut rng);
                        v = s.open();
                        assert_eq!(live_state(&v), before, "{ctx} step {step}: crash");
                        *seen.entry("crash").or_default() += 1;
                    }
                    13 => v.checkpoint().unwrap(),
                    // Whether usage is counted differs between a snapshot and its restore.
                    14 if step % 2 == 0 => {
                        v.set_quota_accounting(!v.quota_accounting()).unwrap();
                        *seen.entry("quota").or_default() += 1;
                    }
                    _ => {
                        random_change(&v, &mut rng);
                        check_all = step % 8 == 0;
                    }
                }
                let live = live_state(&v);
                cache.check(&v, &live);
                ids.extend(live.nodes.keys());
                if check_all {
                    if v.quota_accounting() {
                        assert_eq!(v.verify_quotas().unwrap(), Vec::new(), "{ctx} step {step}");
                    }
                    for (&id, want) in &snaps {
                        assert_eq!(view_state(&v, id), *want, "{ctx} step {step} op {op}: {id}");
                    }
                    let listed: Vec<u64> = v
                        .list_snapshots()
                        .unwrap()
                        .into_iter()
                        .filter(|r| r.state == SnapshotState::Live)
                        .map(|r| r.snapshot_id)
                        .collect();
                    assert_eq!(listed, snaps.keys().copied().collect::<Vec<_>>());
                }
            }
            // Every snapshot is still whole after the last GC, then nothing is left behind.
            v.run_gc(&gc_now()).unwrap();
            for id in snaps.keys() {
                assert!(v.verify_snapshot(*id, true).unwrap().is_clean(), "{ctx}");
                v.delete_snapshot(*id).unwrap();
            }
            let live = live_state(&v);
            v.run_gc(&gc_now()).unwrap();
            assert_eq!(s.rows(PREFIX_PRESERVED), Vec::new(), "{ctx}");
            assert!(s.rows(PREFIX_SNAPSHOT).iter().all(|(k, _)| k.len() == 1));
            assert_eq!(live_state(&v), live, "{ctx}");
            let space = v.snapshot_space().unwrap();
            assert_eq!((space.held_bytes, space.metadata_rows), (0, 0));
            v.close().unwrap();
        }
    }
    if cases >= 12 {
        for what in ["create", "delete", "gc", "restore", "crash"] {
            assert!(seen.get(what).is_some_and(|&n| n >= 20), "{what}: {seen:?}");
        }
    }
}

fn write(v: &SnapVfs, ino: InodeId, at: u64, data: &[u8]) {
    v.write(&root(), ino, at, data, Durability::LocalDurable)
        .unwrap();
}

fn file(v: &SnapVfs, name: &[u8], data: &[u8]) -> InodeId {
    let ino = v.create(&root(), ROOT, name, 0o644).unwrap().ino;
    write(v, ino, 0, data);
    ino
}

/// A dataset with a bit of everything, one snapshot and changes after it.
fn seeded(s: &Stack) -> (SnapVfs, u64, State) {
    let v = s.open();
    let mut rng = SeededRng::new(9);
    let a = file(&v, b"a", &noise(&mut rng, 9000));
    let b = file(&v, b"b", &noise(&mut rng, 5000));
    let d = v.mkdir(&root(), ROOT, b"d", 0o755).unwrap().ino;
    v.symlink(&root(), d, b"l", b"../a").unwrap();
    v.setxattr(
        &root(),
        a,
        XattrNamespace::User,
        b"k",
        b"v",
        SetXattrFlags::Default,
    )
    .unwrap();
    v.setacl(&root(), b, &Acl::from_mode(0o640, false)).unwrap();
    let id = v.create_snapshot("first").unwrap().snapshot_id;
    let want = live_state(&v);
    write(&v, a, 100, &noise(&mut rng, 3000));
    v.unlink(&root(), ROOT, b"b").unwrap();
    v.rename(&root(), ROOT, b"a", d, b"moved").unwrap();
    file(&v, b"new", &noise(&mut rng, 4000));
    (v, id, want)
}

/// Runs `action` once for each of its I/O calls, crashing there, and hands the reopened dataset to
/// `check`. The reopen itself crashes at a later point too, once per call it makes.
fn at_every_crash_point(
    crypto: bool,
    prepare: impl Fn(&Stack) -> (SnapVfs, u64, State),
    action: impl Fn(SnapVfs, u64) -> bool,
    check: impl Fn(&Stack, &SnapVfs, u64, &State, &State, bool, &str),
) {
    let stack = || Stack::new(crypto.then(|| make_crypto(5)));
    let total = {
        let s = stack();
        let (v, id, _) = prepare(&s);
        let start = s.cd.calls();
        assert!(action(v, id), "dry run failed");
        s.cd.calls() - start
    };
    assert!(total > 0);
    // The last round crashes after everything is done, when only lazy commits can still be lost.
    for point in 1..=total + 1 {
        for power in [false, true] {
            let mut resume = 1;
            loop {
                let mut s = stack();
                let (v, id, want) = prepare(&s);
                v.sync().unwrap();
                let before = live_state(&v);
                s.cd.arm(point, None);
                let done = action(v, id);
                let seed = point * 1000 + resume * 2 + u64::from(power);
                let mut rng = SeededRng::new(seed);
                s.crash(power, &mut rng);
                // Crash the recovery as well, one call later in each round.
                s.cd.arm(resume, None);
                let interrupted = match s.try_open() {
                    Ok(v) => {
                        drop(v);
                        s.cd.fired()
                    }
                    Err(_) => true,
                };
                s.crash(power, &mut rng);
                let v = s.open();
                let ctx = format!("point {point}/{total} power {power} resume {resume}");
                check(&s, &v, id, &want, &before, done, &ctx);
                if !interrupted {
                    break;
                }
                resume += 1;
            }
        }
    }
}

#[test]
fn crash_during_create_is_all_or_nothing() {
    for crypto in [false, true] {
        at_every_crash_point(
            crypto,
            seeded,
            |v, _| v.create_snapshot("second").is_ok(),
            |_, v, id, want, before, done, ctx| {
                assert_eq!(live_state(v), *before, "{ctx}");
                assert_eq!(view_state(v, id), *want, "{ctx}");
                let second = v
                    .list_snapshots()
                    .unwrap()
                    .into_iter()
                    .find(|r| r.name == "second");
                assert!(
                    second.is_some() || !done,
                    "{ctx}: lost an acknowledged snapshot"
                );
                if let Some(rec) = second {
                    let f = v.lookup(&root(), ROOT, b"new").unwrap().ino;
                    write(v, f, 0, b"changed after the crash");
                    v.checkpoint().unwrap();
                    assert_eq!(view_state(v, rec.snapshot_id), *before, "{ctx}");
                }
                assert!(v.create_snapshot("third").is_ok(), "{ctx}");
            },
        );
    }
}

#[test]
fn crash_during_delete_and_cleanup_and_gc() {
    at_every_crash_point(
        false,
        |s| {
            // Snapshot 1 is the predecessor that must inherit the rows of the deleted one.
            let (v, first, want) = seeded(s);
            let second = v.create_snapshot("second").unwrap().snapshot_id;
            let f = v.lookup(&root(), ROOT, b"new").unwrap().ino;
            v.unlink(&root(), ROOT, b"new").unwrap();
            assert!(f > ROOT && second > first);
            (v, first, want)
        },
        |v, _| {
            let second = v
                .list_snapshots()
                .unwrap()
                .into_iter()
                .find(|r| r.name == "second")
                .unwrap();
            v.delete_snapshot(second.snapshot_id).is_ok()
                && v.apply_pending().is_ok()
                && v.run_gc(&gc_now()).is_ok()
        },
        |s, v, first, want, before, done, ctx| {
            assert_eq!(live_state(v), *before, "{ctx}");
            assert_eq!(view_state(v, first), *want, "{ctx}");
            preserved_chunks_exist(s, v, ctx);
            let second = v
                .list_snapshots()
                .unwrap()
                .into_iter()
                .find(|r| r.name == "second" && r.state == SnapshotState::Live);
            assert!(second.is_none() || !done, "{ctx}");
            if let Some(rec) = second {
                assert!(v.verify_snapshot(rec.snapshot_id, true).unwrap().is_clean());
                v.delete_snapshot(rec.snapshot_id).unwrap();
            }
            v.run_gc(&gc_now()).unwrap();
            assert_eq!(view_state(v, first), *want, "{ctx}");
            v.delete_snapshot(first).unwrap();
            v.run_gc(&gc_now()).unwrap();
            assert_eq!(s.rows(PREFIX_PRESERVED), Vec::new(), "{ctx}");
            assert_eq!(live_state(v), *before, "{ctx}");
        },
    );
}

#[test]
fn crash_while_a_snapshot_is_kept() {
    at_every_crash_point(
        false,
        |s| {
            let (v, _, want) = seeded(s);
            let by = SnapshotOrigin::Schedule;
            let id = v.create_snapshot_for("auto", by, None).unwrap().snapshot_id;
            (v, id, want)
        },
        |v, id| v.keep_snapshot(id, true).is_ok(),
        |_, v, id, _, before, done, ctx| {
            assert_eq!(live_state(v), *before, "{ctx}");
            assert_eq!(view_state(v, id), *before, "{ctx}");
            let find = || {
                let mut all = v.list_snapshots().unwrap().into_iter();
                all.find(|r| r.snapshot_id == id).unwrap()
            };
            assert!(find().is_kept() || !done, "{ctx}");
            v.keep_snapshot(id, true).unwrap();
            assert!(find().is_kept(), "{ctx}");
        },
    );
}

#[test]
fn crash_during_seal() {
    at_every_crash_point(
        false,
        seeded,
        |v, id| v.seal_snapshot(id).is_ok(),
        |_, v, id, want, before, done, ctx| {
            let report = v.verify_snapshot(id, true).unwrap();
            assert!(report.root_matches == Some(true) || !done, "{ctx}");
            assert!(report.is_clean(), "{ctx}");
            assert_eq!(live_state(v), *before, "{ctx}");
            assert_eq!(view_state(v, id), *want, "{ctx}");
        },
    );
}

#[test]
fn crash_during_restore_and_during_its_completion() {
    for crypto in [false, true] {
        at_every_crash_point(
            crypto,
            |s| {
                // Counted now, but not when the snapshot was taken.
                let (v, id, want) = seeded(s);
                v.set_quota_accounting(true).unwrap();
                (v, id, want)
            },
            |v, id| v.restore_snapshot(id, RestoreOptions::default()).is_ok(),
            |_, v, id, want, before, done, ctx| {
                let live = live_state(v);
                assert_eq!(v.verify_quotas().unwrap(), Vec::new(), "{ctx}");
                let epoch = v.getattr(ROOT).unwrap().change >> 48;
                if live == *before {
                    assert!(!done && epoch == 0, "{ctx}");
                } else {
                    assert_eq!(live, *want, "{ctx}");
                    assert_eq!(epoch, 1, "{ctx}");
                }
                assert_eq!(view_state(v, id), *want, "{ctx}");
                for rec in v
                    .list_snapshots()
                    .unwrap()
                    .iter()
                    .filter(|r| r.origin == SnapshotOrigin::BeforeRestore)
                {
                    assert_eq!(view_state(v, rec.snapshot_id), *before, "{ctx}");
                }
                // The dataset works on, and data that only the views need survives GC.
                let f = file(v, b"later", &[7; 5000]);
                v.run_gc(&gc_now()).unwrap();
                assert_eq!(view_state(v, id), *want, "{ctx}");
                assert!(!before.nodes.contains_key(&f), "{ctx}: inode id reused");
            },
        );
    }
}

/// The safety snapshot undoes a restore, and both directions leave every snapshot intact.
#[test]
fn restore_can_be_undone() {
    let s = Stack::new(None);
    let (v, id, want) = seeded(&s);
    let before = live_state(&v);
    let sealed = v.seal_snapshot(id).unwrap().sealed;
    let report = v.restore_snapshot(id, RestoreOptions::default()).unwrap();
    let safety = report.safety_snapshot.unwrap();
    assert!(report.damaged_files.is_empty());
    let v = s.open();
    assert_eq!(live_state(&v), want);
    let list = v.list_snapshots().unwrap();
    assert_eq!(list.len(), 2);
    assert!(
        list[1].origin == SnapshotOrigin::BeforeRestore
            && list[1].name == format!("pre-restore-{safety}")
    );

    // Right after the restore the live rows have the same leaves as the sealed snapshot: the same
    // subtree root, taken as a new snapshot.
    let again = v.create_snapshot("again").unwrap().snapshot_id;
    let (old, new) = (
        v.verify_snapshot(id, false).unwrap(),
        v.verify_snapshot(again, false).unwrap(),
    );
    assert_eq!(Some(old.computed), sealed);
    assert_eq!(
        (old.computed.inode_count, old.computed.row_count),
        (new.computed.inode_count, new.computed.row_count)
    );

    file(&v, b"after", b"x");
    let v = s.restore(v, safety, RestoreOptions::default());
    assert_eq!(live_state(&v), before);
    assert_eq!(view_state(&v, id), want);
    assert_eq!(view_state(&v, again), want);
}

/// A restore also makes snapshots newer than its target keep what they show.
#[test]
fn restore_of_an_old_snapshot_keeps_the_newer_ones() {
    let s = Stack::new(Some(make_crypto(3)));
    let (v, first, want_first) = seeded(&s);
    let second = v.create_snapshot("second").unwrap().snapshot_id;
    let want_second = live_state(&v);
    let options = RestoreOptions {
        safety_snapshot: false,
        ..RestoreOptions::default()
    };
    let v = s.restore(v, first, options);
    assert_eq!(live_state(&v), want_first);
    assert_eq!(view_state(&v, second), want_second);
    let v = s.restore(v, second, options);
    assert_eq!(live_state(&v), want_second);
    assert_eq!(view_state(&v, first), want_first);
}

/// §7.1: the reported change value and directory cookies cannot be mistaken for old ones.
#[test]
fn restore_epoch_separates_change_values_and_cookies() {
    let s = Stack::new(None);
    let v = s.open();
    let a = file(&v, b"a", b"one");
    let id = v.create_snapshot("s").unwrap().snapshot_id;
    let stored = v.getattr(a).unwrap().change;
    assert_eq!(stored >> 48, 0);
    file(&v, b"b", b"x");
    let page = v.readdir(&root(), ROOT, 0, 0, 1).unwrap();
    write(&v, a, 0, b"two");
    let two = v.getattr(a).unwrap().change;

    let v = s.restore(v, id, RestoreOptions::default());
    assert_eq!(v.getattr(a).unwrap().change, (1 << 48) | stored);
    write(&v, a, 0, b"six");
    assert_ne!(v.getattr(a).unwrap().change, two);
    let cookie = page.entries[0].cookie;
    assert_eq!(
        kind(v.readdir(&root(), ROOT, cookie, page.verifier, 1)),
        ErrorKind::BadCookie
    );
    let fresh = v.readdir(&root(), ROOT, 0, 0, 1).unwrap();
    assert!(v.readdir(&root(), ROOT, cookie, fresh.verifier, 1).is_ok());
}

/// A view answers from the engine alone, enforces the permissions of that time and changes nothing.
#[test]
fn view_uses_the_permissions_of_the_snapshot() {
    let s = Stack::new(None);
    let v = s.open();
    let (alice, bob) = (who(1000, 1000), who(1001, 1001));
    let f = file(&v, b"f", b"public then");
    let owner = SetAttr {
        uid: Some(1000),
        gid: Some(1000),
        ..SetAttr::default()
    };
    v.setattr(&root(), f, owner).unwrap();
    let id = v.create_snapshot("s").unwrap().snapshot_id;
    let private = SetAttr {
        mode: Some(0o600),
        ..SetAttr::default()
    };
    v.setattr(&alice, f, private).unwrap();
    // Logged, not applied: only the overlay has it.
    v.write(&alice, f, 0, b"PRIVATE", Durability::Volatile)
        .unwrap();
    let view = v.snapshot_view(id).unwrap();
    assert_eq!(kind(v.read(&bob, f, 0, 99)), ErrorKind::PermissionDenied);
    assert_eq!(view.read(&bob, f, 0, 99).unwrap(), b"public then");
    assert_eq!(view.read(&bob, f, 7, 2).unwrap(), b"th");
    assert_eq!(view.read(&bob, f, 11, 9).unwrap(), b"");
    assert_eq!(
        view.access(&root(), f, AccessMask::ALL)
            .unwrap()
            .intersection(AccessMask::MODIFY.union(AccessMask::EXTEND)),
        AccessMask::NONE
    );
    let too_long = u32::try_from(MAX_IO + 1).unwrap();
    assert_eq!(
        kind(view.read(&bob, f, 0, too_long)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(view.readdir(&bob, ROOT, 0, 0, MAX_READDIR + 1)),
        ErrorKind::InvalidArgument
    );

    v.delete_snapshot(id).unwrap();
    assert_eq!(kind(view.getattr(f)), ErrorKind::Stale);
    cleaned_up(&v);
    assert_eq!(kind(view.read(&bob, f, 0, 9)), ErrorKind::Stale);
    assert_eq!(kind(v.snapshot_view(id)), ErrorKind::NotFound);
    assert_eq!(kind(v.delete_snapshot(id)), ErrorKind::NotFound);
}

/// A file that was open but had no name is not part of the snapshot; a restore does not leak it.
#[test]
fn open_unlinked_files_are_not_shown_and_are_reclaimed_after_a_restore() {
    let s = Stack::new(None);
    let v = s.open();
    let f = file(&v, b"tmp", &[3; 4000]);
    let owner = LockOwner {
        protocol: crate::state::ProtocolKind::Smb,
        id: vec![1],
    };
    v.open_handle(&root(), f, owner.clone(), ShareAccess::READ, ShareMode::ALL)
        .unwrap();
    v.unlink(&root(), ROOT, b"tmp").unwrap();
    let id = v.create_snapshot("s").unwrap().snapshot_id;
    assert_eq!(v.getattr(f).unwrap().nlink, 0);
    assert_eq!(
        kind(v.snapshot_view(id).unwrap().getattr(f)),
        ErrorKind::Stale
    );
    // An open handle stops the restore, unless it is forced, and stays open.
    let (v, why) = Stack::refused(v, id);
    assert_eq!(why, ErrorKind::Unavailable);
    assert_eq!(v.state().snapshot().opens, 1);
    assert_eq!(v.read(&root(), f, 0, 4000).unwrap(), [3; 4000]);
    drop(v);
    let v = s.open();
    assert_eq!(
        kind(v.getattr(f)),
        ErrorKind::Stale,
        "reclaimed by the reopen"
    );
    let v = s.restore(v, id, RestoreOptions::default());
    assert_eq!(kind(v.getattr(f)), ErrorKind::Stale);

    let g = file(&v, b"held", b"x");
    v.open_handle(&root(), g, owner.clone(), ShareAccess::READ, ShareMode::ALL)
        .unwrap();
    let force = RestoreOptions {
        force_open_handles: true,
        ..RestoreOptions::default()
    };
    let v = s.restore(v, id, force);
    assert_eq!(kind(v.getattr(g)), ErrorKind::Stale);
}

#[test]
fn names_times_and_limits() {
    let s = Stack::new(None);
    let v = s.open();
    for bad in ["", "a\nb", &"x".repeat(256)] {
        assert_eq!(kind(v.create_snapshot(bad)), ErrorKind::InvalidArgument);
    }
    let first = v.create_snapshot("same").unwrap();
    assert_eq!(kind(v.create_snapshot("same")), ErrorKind::AlreadyExists);
    // The clock stands still: each snapshot moves on to a free second.
    let second = v.create_snapshot("b").unwrap();
    assert_eq!(second.created.secs(), first.created.secs() + 1);
    assert_eq!(second.created.subsec_nanos(), 0);
    for i in 2..MAX_LIVE_SNAPSHOTS {
        v.create_snapshot(&format!("n{i}")).unwrap();
    }
    let secs: BTreeSet<i64> = v
        .list_snapshots()
        .unwrap()
        .iter()
        .map(|r| r.created.secs())
        .collect();
    assert_eq!(secs.len(), MAX_LIVE_SNAPSHOTS);
    assert_eq!(
        kind(v.create_snapshot("one more")),
        ErrorKind::InvalidArgument
    );
    // No room for the safety snapshot: refused, and nothing is deleted to make room.
    let (v, why) = Stack::refused(v, first.snapshot_id);
    assert_eq!(why, ErrorKind::InvalidArgument);
    assert_eq!(v.list_snapshots().unwrap().len(), MAX_LIVE_SNAPSHOTS);

    // Deleting makes room at once, for the count, the name and the second; and a create at the
    // limit replays although the cleanup before it was lost.
    v.delete_snapshot(first.snapshot_id).unwrap();
    let again = v.create_snapshot("same").unwrap();
    assert_eq!(again.created.secs(), first.created.secs());
    drop(v);
    let mut s = s;
    s.crash(true, &mut SeededRng::new(1));
    let v = s.open();
    cleaned_up(&v);
    assert_eq!(v.list_snapshots().unwrap().len(), MAX_LIVE_SNAPSHOTS);
}

/// Native File Mode, holds, the profile switch, erase in progress and the last epoch.
#[test]
fn refusals() {
    let native = super::crash::Stack::new();
    let n = native.open(manual_options()).unwrap();
    let no = ErrorKind::Unsupported;
    assert_eq!(kind(n.create_snapshot("s")), no);
    assert_eq!(kind(n.list_snapshots()), no);
    assert_eq!(kind(n.delete_snapshot(1)), no);
    assert_eq!(kind(n.seal_snapshot(1)), no);
    assert_eq!(kind(n.verify_snapshot(1, false)), no);
    assert_eq!(kind(n.snapshot_view(1).map(drop)), no);
    assert_eq!(kind(n.snapshot_space()), no);
    let refused = n.restore_snapshot(1, RestoreOptions::default());
    assert_eq!(refused.unwrap_err().error.kind(), no);

    let s = Stack::new(None);
    let v = s.open();
    let rec = v.create_snapshot("s").unwrap();
    let id = rec.snapshot_id;
    assert_eq!(
        kind(v.switch_profile(SemanticProfile::Windows)),
        ErrorKind::InvalidArgument
    );
    let held = SnapshotRecord {
        hold_mode: HoldMode::Governance,
        hold_until: Some(Timestamp::from_unix_nanos(1)),
        ..rec.clone()
    };
    s.put_row(&snapshot_key(id), &held.encode().unwrap());
    // Even an expired hold: this version never compares it with a clock.
    assert_eq!(kind(v.delete_snapshot(id)), ErrorKind::NotPermitted);
    assert_eq!(kind(v.purge()), ErrorKind::NotPermitted);
    s.put_row(&snapshot_key(id), &rec.encode().unwrap());

    let v = s.open();
    let erasing = DomainRecord {
        state: DomainState::Sealed,
        ..DomainRecord::new_dataset_root(Lsn::new(1))
    };
    let domain = domain_key(DomainId::from_bytes([9; 16]));
    s.put_row(&domain, &erasing.encode());
    assert_eq!(kind(v.create_snapshot("t")), ErrorKind::Unsupported);
    let (_, why) = Stack::refused(v, id);
    assert_eq!(why, ErrorKind::Unsupported);
    let mut w = s.engine.inner.write().unwrap();
    w.delete(&domain).unwrap();
    w.commit(Commit::Checkpoint).unwrap();

    let global = SnapshotGlobal {
        restore_epoch: MAX_RESTORE_EPOCH,
        restoring_id: None,
    };
    s.put_row(&snapshot_global_key(), &global.encode());
    let v = s.open();
    assert_eq!(v.getattr(ROOT).unwrap().change >> 48, 0xFFFF);
    let (_, why) = Stack::refused(v, id);
    assert_eq!(why, ErrorKind::InvalidArgument);
    let v = s.open();
    assert_eq!(kind(v.snapshot_view(id + 999)), ErrorKind::NotFound);
    v.delete_snapshot(id).unwrap();
    cleaned_up(&v);
    v.switch_profile(SemanticProfile::Windows).unwrap();
}

/// An older binary finds the format flag and may only read; so does this one with a flag it does
/// not know, and then a pending restore cannot be completed, so the dataset does not open.
#[test]
fn format_flag_and_read_only_open() {
    let s = Stack::new(None);
    let v = s.open();
    let f = file(&v, b"f", b"data");
    let stamp = |s: &Stack| {
        let raw = s.engine.inner.read().unwrap().get(&format_key()).unwrap();
        FormatRecord::decode(&raw.unwrap()).unwrap()
    };
    assert_eq!(stamp(&s).stamp.ro_compat, 0);
    let id = v.create_snapshot("s").unwrap().snapshot_id;
    write(&v, f, 0, b"late");
    v.close().unwrap();
    let mut format = stamp(&s);
    assert_eq!(format.stamp.ro_compat, RO_COMPAT_SNAPSHOTS);

    format.stamp.ro_compat |= 1 << 40;
    s.put_row(&format_key(), &format.encode());
    let v = s.open();
    assert_eq!(kind(v.create_snapshot("t")), ErrorKind::ReadOnly);
    assert_eq!(kind(v.delete_snapshot(id)), ErrorKind::ReadOnly);
    assert_eq!(
        v.snapshot_view(id).unwrap().read(&root(), f, 0, 9).unwrap(),
        b"data"
    );
    drop(v);
    let pending = SnapshotGlobal {
        restore_epoch: 1,
        restoring_id: Some(id),
    };
    s.put_row(&snapshot_global_key(), &pending.encode());
    assert_eq!(kind(s.try_open().map(drop)), ErrorKind::Unavailable);

    // With only known flags the open completes the restore.
    format.stamp.ro_compat = RO_COMPAT_SNAPSHOTS;
    s.put_row(&format_key(), &format.encode());
    let v = s.open();
    assert_eq!(v.read(&root(), f, 0, 9).unwrap(), b"data");
}

/// Damage found before a restore stops it with nothing changed; a missing chunk can be accepted.
#[test]
fn damaged_snapshots() {
    let s = Stack::new(None);
    let (v, id, want) = seeded(&s);
    v.seal_snapshot(id).unwrap();
    v.checkpoint().unwrap();
    let before = live_state(&v);
    // Flip a byte of a row that only the snapshot needs.
    let (key, old) = s
        .rows(PREFIX_PRESERVED)
        .into_iter()
        .find(|(k, val)| k[9] == b'I' && val.len() > 1)
        .unwrap();
    let mut bad = old.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    bad.truncate(last);
    s.put_row(&key, &bad);
    assert!(
        v.verify_snapshot(id, false)
            .map_or(true, |r| r.root_matches == Some(false))
    );
    let (v, why) = Stack::refused(v, id);
    assert_eq!(why, ErrorKind::Corrupt);
    s.put_row(&key, &old);
    assert_eq!(live_state(&v), before);
    assert_eq!(
        v.list_snapshots().unwrap().len(),
        1,
        "no safety snapshot yet"
    );
    assert!(v.verify_snapshot(id, true).unwrap().is_clean());

    // Remove the packs with the chunks of the first version of `a`.
    let a = want.dirs[&ROOT].iter().find(|e| e.0 == b"a").unwrap().1;
    let mut lost = BTreeSet::new();
    for_each_preserved(&s.engine.inner.read().unwrap(), b'M', |_, k, m| {
        let (ino, _) = parse_manifest_key(k).unwrap();
        if let Some(m) = m
            && ino == a
        {
            lost.extend(v.inner.data.manifest_chunk_addresses(ino, m).unwrap());
        }
        Ok(())
    })
    .unwrap();
    assert!(!lost.is_empty());
    let packs: Vec<u64> = v
        .inner
        .data
        .local_pack_summaries()
        .unwrap()
        .iter()
        .filter(|p| p.chunks.iter().any(|(c, _)| lost.contains(c)))
        .map(|p| p.pack_id)
        .collect();
    drop(v);
    for p in packs {
        s.packs.remove_pack(p).unwrap();
    }
    let v = s.open();
    let report = v.verify_snapshot(id, false).unwrap();
    assert_eq!(report.root_matches, Some(true));
    assert!(report.damaged_files.contains(&a));
    assert_eq!(
        kind(v.snapshot_view(id).unwrap().read(&root(), a, 0, 9000)),
        ErrorKind::Corrupt
    );
    let (v, why) = Stack::refused(v, id);
    assert_eq!(why, ErrorKind::Corrupt);
    let accept = RestoreOptions {
        allow_damaged: true,
        ..RestoreOptions::default()
    };
    let done = v.restore_snapshot(id, accept).unwrap();
    assert_eq!(done.damaged_files, report.damaged_files);
    let v = s.open();
    assert_eq!(v.getattr(a).unwrap().size, 9000);
    assert_eq!(kind(v.read(&root(), a, 0, 9000)), ErrorKind::Corrupt);
}

/// A preserved row that no view shows, but that the restore would stumble over, refuses the restore
/// while the dataset is still whole.
#[test]
fn restore_finds_unusable_rows_before_it_starts() {
    for original in [&b"Q12345678"[..], b"I123", b"I\0\0\0\0\0\0\0\0"] {
        let s = Stack::new(None);
        let (v, id, want) = seeded(&s);
        v.checkpoint().unwrap();
        let before = live_state(&v);
        let newer = v.create_snapshot("newer").unwrap().snapshot_id;
        s.put_row(&preserved_key(newer, original), &[0]);
        let (v, why) = Stack::refused(v, id);
        assert_eq!(why, ErrorKind::Corrupt, "{original:?}");
        assert_eq!(v.list_snapshots().unwrap().len(), 2, "{original:?}");
        drop(v);
        let v = s.open();
        assert_eq!(live_state(&v), before);
        assert_eq!(view_state(&v, id), want);
    }
}

/// If the journal takes no more records, a delete reports it and nothing is half deleted.
#[test]
fn delete_without_a_journal_changes_nothing() {
    let s = Stack::new(None);
    let (v, id, want) = seeded(&s);
    s.dir.fail_write_in(0).unwrap();
    assert_eq!(kind(v.delete_snapshot(id)), ErrorKind::ReadOnly);
    assert_eq!(view_state(&v, id), want);
    drop(v);
    let v = s.open();
    assert_eq!(view_state(&v, id), want);
    v.delete_snapshot(id).unwrap();
    cleaned_up(&v);
}

/// Criterion 12.1.9: nothing a user wrote is in the clear under `S` or `H`, and the rows open again.
#[test]
fn encrypted_snapshot_rows_hold_no_plaintext() {
    let s = Stack::new(Some(make_crypto(11)));
    let v = s.open();
    let needle = b"TOPSECRET";
    let f = file(&v, b"TOPSECRET-name", b"TOPSECRET-content");
    let (ns, flags) = (XattrNamespace::User, SetXattrFlags::Default);
    v.setxattr(&root(), f, ns, b"TOPSECRET-key", b"TOPSECRET-value", flags)
        .unwrap();
    v.symlink(&root(), ROOT, b"TOPSECRET-link", b"TOPSECRET-target")
        .unwrap();
    let id = v.create_snapshot("TOPSECRET-snapshot").unwrap().snapshot_id;
    v.seal_snapshot(id).unwrap();
    let want = live_state(&v);
    v.unlink(&root(), ROOT, b"TOPSECRET-name").unwrap();
    v.unlink(&root(), ROOT, b"TOPSECRET-link").unwrap();
    v.checkpoint().unwrap();
    let rows = [s.rows(PREFIX_SNAPSHOT), s.rows(PREFIX_PRESERVED)].concat();
    assert!(rows.len() > 8);
    for (k, val) in rows {
        for bytes in [&k, &val] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle));
        }
    }
    let v = s.restore(v, id, RestoreOptions::default());
    assert_eq!(live_state(&v), want);
}

/// The preconditions read the journaled state only, and each of them is needed (§3, §4, §7).
#[test]
fn preconditions_refuse_records_that_do_not_fit() {
    use crate::vfs::apply::check_preconditions;

    let s = Stack::new(None);
    let v = s.open();
    file(&v, b"f", b"x");
    let live = v.create_snapshot("live").unwrap();
    v.checkpoint().unwrap();
    let last = v.last_lsn().get();
    let r = s.engine.inner.read().unwrap();
    let check = |rec: &Record, lsn: u64| {
        // What is logged must also survive the codec.
        let (k, p) = record::encode(rec, Lsn::new(lsn), None).unwrap();
        assert_eq!(record::decode(k, &p, Lsn::new(lsn), None).unwrap(), *rec);
        check_preconditions(&r, rec, Lsn::new(lsn), None)
    };
    let next = SnapshotRecord {
        snapshot_id: last + 1,
        name: "next".to_owned(),
        created: Timestamp::from_unix_nanos(0),
        ..live.clone()
    };
    let create = |f: &dyn Fn(&mut SnapshotRecord)| {
        let mut rec = next.clone();
        f(&mut rec);
        let lsn = rec.snapshot_id;
        check(&Record::SnapshotCreate(rec), lsn)
    };
    create(&|_| {}).unwrap();
    let refused = |r: Result<()>| assert_eq!(kind(r), ErrorKind::Corrupt);
    refused(check(&Record::SnapshotCreate(next.clone()), last + 2));
    // One record after the checkpoint: the manifests may be older than the metadata.
    refused(create(&|n| n.snapshot_id += 1));
    refused(create(&|n| n.alloc_next = 1 << 40));
    refused(create(&|n| n.alloc_next = 1));
    refused(create(&|n| n.name = "live".to_owned()));
    refused(create(&|n| n.created = live.created));

    let delete = |f: &dyn Fn(&mut SnapshotRecord)| {
        let mut rec = SnapshotRecord {
            state: SnapshotState::Deleting,
            ..live.clone()
        };
        f(&mut rec);
        check(&Record::SnapshotDelete(rec), last + 1)
    };
    delete(&|_| {}).unwrap();
    refused(delete(&|d| d.name.push('x')));
    refused(delete(&|d| d.snapshot_id += 1));

    // The one here was taken by hand, and the codec refuses to keep that.
    let kept = |f: &dyn Fn(&mut SnapshotRecord)| {
        let mut rec = SnapshotRecord {
            origin: SnapshotOrigin::Schedule,
            keep_until: Some(KEPT_FOR_GOOD),
            ..live.clone()
        };
        f(&mut rec);
        check(&Record::SnapshotKeep(rec), last + 1)
    };
    refused(kept(&|_| {}));
    refused(kept(&|k| k.snapshot_id += 1));

    let restore = |snapshot_id, new_restore_epoch, lsn| {
        let rec = Record::SnapshotRestore {
            snapshot_id,
            new_restore_epoch,
        };
        check(&rec, lsn)
    };
    restore(live.snapshot_id, 1, last + 1).unwrap();
    refused(restore(live.snapshot_id, 2, last + 1));
    refused(restore(live.snapshot_id + 1, 1, last + 1));
    refused(restore(live.snapshot_id, 1, last + 2));
}

/// With the applier thread: snapshots, views and cleanup while other threads write.
#[test]
fn snapshots_under_concurrent_writers() {
    let s = Stack::new(None);
    let v = s
        .try_open_with(VfsOptions {
            applier: crate::vfs::ApplierMode::Thread,
            checkpoint_bytes: 64 << 10,
            ..manual_options()
        })
        .unwrap();
    // Each writer keeps its two files equal in turn: `x` is written first, then `y`.
    let pairs: Vec<(InodeId, InodeId)> = (0..3)
        .map(|i| {
            let f = |n: &str| file(&v, format!("{n}{i}").as_bytes(), &[0; 2000]);
            (f("x"), f("y"))
        })
        .collect();
    let writer = Principal::root();
    std::thread::scope(|scope| {
        for &(x, y) in &pairs {
            let (v, writer) = (&v, &writer);
            scope.spawn(move || {
                for round in 1..=40u8 {
                    for f in [x, y] {
                        v.write(writer, f, 0, &[round; 2000], Durability::Volatile)
                            .unwrap();
                    }
                }
            });
        }
        for i in 0..12 {
            let id = v.create_snapshot(&format!("s{i}")).unwrap().snapshot_id;
            let view = v.snapshot_view(id).unwrap();
            for &(x, y) in &pairs {
                let (a, b) = (
                    view.read(&root(), x, 0, 2000).unwrap(),
                    view.read(&root(), y, 0, 2000).unwrap(),
                );
                // One instant for the whole dataset: `y` is at most one round behind.
                assert!(a.iter().all(|c| *c == a[0]) && b.iter().all(|c| *c == b[0]));
                assert!(a[0] == b[0] || a[0] == b[0] + 1, "{} {}", a[0], b[0]);
            }
            let first = view_state(&v, id);
            if i % 3 == 0 {
                v.run_gc(&gc_now()).unwrap();
            }
            assert_eq!(view_state(&v, id), first);
            v.delete_snapshot(id).unwrap();
        }
    });
    v.run_gc(&gc_now()).unwrap();
    assert_eq!(s.rows(PREFIX_PRESERVED), Vec::new());
    v.close().unwrap();
}

/// A write transaction that skips [`nerofs_metadata::cow::CowTxn`] would destroy the past without an
/// error. Every place that opens one is listed here with the reason why it is safe.
#[test]
fn every_engine_writer_is_known() {
    let known = [
        // The applier batch and the checkpoint: wrapped.
        ("apply.rs", 2),
        // Purge: deletes everything, snapshots included.
        ("gc.rs", 2),
        // Purge of erased domains: goes past the rule on purpose, or each row would be kept again.
        ("purge.rs", 1),
        // Replay, orphans and INIT share one wrapped helper; the boot counter only writes `E`.
        ("recovery.rs", 2),
        // The restore steps and its last commit: wrapped.
        ("restore.rs", 2),
        // Cleanup is wrapped; the commit that makes it durable writes no row.
        ("snapshot.rs", 2),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = BTreeMap::new();
    for part in ["", "vfs", "state"] {
        for entry in std::fs::read_dir(dir.join(part)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "rs") {
                let mut text = std::fs::read_to_string(&path).unwrap();
                text.retain(|c| !c.is_whitespace());
                let n = text.matches("engine.write()").count();
                if n > 0 {
                    let name = path.file_name().unwrap().to_str().unwrap().to_owned();
                    found.insert(name, n);
                }
            }
        }
    }
    let known: BTreeMap<String, usize> = known.map(|(f, n)| (f.to_owned(), n)).into();
    assert_eq!(
        found, known,
        "a new writer: wrap it in CowTxn, then list it here"
    );
}

/// GC deletes chunks right after the cleanup, so a power cut must not bring the rows back.
#[test]
fn finished_cleanup_survives_a_power_cut() {
    // A power cut keeps a random part of the lazy commits, so one seed proves nothing.
    for seed in 0..20 {
        let mut s = Stack::new(None);
        let (v, id, _) = seeded(&s);
        v.delete_snapshot(id).unwrap();
        assert_ne!(s.rows(PREFIX_PRESERVED), Vec::new());
        v.finish_snapshot_cleanup().unwrap();
        drop(v);
        s.crash(true, &mut SeededRng::new(seed));
        assert_eq!(s.rows(PREFIX_PRESERVED), Vec::new(), "seed {seed}");
    }
}

/// On a full tier writes are refused before they are acknowledged, the dataset opens again, and
/// deleting a snapshot gives the space back.
#[test]
fn deleting_a_snapshot_frees_a_full_tier() {
    for encrypted in [false, true] {
        let mut s = Stack::new(encrypted.then(|| make_crypto(9)));
        s.capacity = 256 << 10;
        let mut rng = SeededRng::new(21);
        let mut v = s.open();
        let f = file(&v, b"f", &noise(&mut rng, 20_000));
        let mut want = Vec::new();
        let refused = (0..200).find_map(|i| {
            match v.create_snapshot(&format!("s{i}")) {
                Ok(rec) => want.push((rec.snapshot_id, live_state(&v))),
                Err(e) => return Some(e.kind()),
            }
            let data = noise(&mut rng, 20_000);
            let done = v.write(&root(), f, 0, &data, Durability::LocalDurable);
            done.err().map(|e| e.kind())
        });
        assert_eq!(refused, Some(ErrorKind::NoSpace));
        assert!(want.len() > 3, "{}", want.len());
        assert!(v.failures().is_empty());
        let live = live_state(&v);

        for power in [false, true] {
            drop(v);
            s.crash(power, &mut rng);
            v = s.open();
            assert_eq!(live_state(&v), live);
            let (id, _) = want.remove(0);
            v.delete_snapshot(id).unwrap();
        }
        drop(v);
        s.crash(true, &mut rng);
        v = s.open();
        for (id, _) in want.drain(..want.len() - 1) {
            v.delete_snapshot(id).unwrap();
        }
        v.run_gc(&gc_now()).unwrap();
        write(&v, f, 0, &noise(&mut rng, 20_000));
        v.sync().unwrap();
        assert_eq!(view_state(&v, want[0].0), want[0].1);
    }
}

/// Three bytes of a file, and its size.
type Look = ([Vec<u8>; 3], u64);

/// A file in so many pieces that its manifest needs two metadata rows (each punch splits a chunk, a
/// write alone joins its neighbours): snapshots keep, show, move,
/// check and restore both together.
#[test]
fn a_manifest_in_two_rows_is_kept_whole() {
    for crypto in [None, Some(make_crypto(0x25C_2001))] {
        let ctx = format!("encrypted={}", crypto.is_some());
        let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
        let (f, step, size) = manifest_at_the_limit(&s, crypto.as_ref(), MANIFEST_PIECE);
        let open = || s.open_with_data(crypto.clone(), u64::MAX).unwrap().0;
        let write = |v: &ObjVfs, at: u64, data: &[u8]| {
            v.write(&root(), f, at, data, Durability::LocalDurable)
                .unwrap();
            v.sync().unwrap();
            v.checkpoint().unwrap();
        };
        let fill = |v: &ObjVfs, holes: std::ops::Range<u64>| {
            for i in holes {
                for at in [1000, 2000] {
                    v.punch_hole(&root(), f, (at + i) * step + 2000, 1).unwrap();
                }
                write(v, i * step - 1, b"x");
            }
        };
        let rows = |prefix: u8| {
            let r = s.engine.read().unwrap();
            let end = [prefix + 1];
            let rows = r.range(Bound::Included(&[prefix]), Bound::Excluded(&end), 99);
            rows.unwrap()
                .into_iter()
                .filter(|(k, _)| k[0] == b'M' || k[9] == b'M')
                .count()
        };
        // The byte before the 2nd, 13th and 14th piece, and the size.
        let look = |read: &dyn Fn(u64) -> Vec<u8>| [1, 12, 13].map(|i| read(i * step - 1));
        let live = |v: &ObjVfs| {
            let read = |at| v.read(&root(), f, at, 1).unwrap();
            (look(&read), v.getattr(f).unwrap().size)
        };
        let shown = |v: &ObjVfs, id: u64| {
            let view = v.snapshot_view(id).unwrap();
            let read = |at| view.read(&root(), f, at, 1).unwrap();
            (look(&read), view.getattr(f).unwrap().size)
        };
        let check_all = |v: &ObjVfs, want: &[(u64, &Look)]| {
            v.run_gc(&gc_now()).unwrap();
            for (id, state) in want {
                assert_eq!(&shown(v, *id), *state, "{ctx}: snapshot {id}");
                let report = v.verify_snapshot(*id, false).unwrap();
                assert!(report.is_clean(), "{ctx}: snapshot {id}");
            }
            v.snapshot_space().unwrap();
        };

        let v = open();
        fill(&v, 1..13);
        assert_eq!(rows(b'M'), 2, "{ctx}");
        let long = live(&v);
        assert_eq!(long.0, [b"x".to_vec(), b"x".to_vec(), vec![0]], "{ctx}");
        let older = v.create_snapshot("older").unwrap().snapshot_id;
        let newer = v.create_snapshot("newer").unwrap().snapshot_id;
        v.seal_snapshot(newer).unwrap();
        fill(&v, 13..14);
        assert_eq!((rows(b'M'), rows(b'H')), (2, 2), "{ctx}");
        check_all(&v, &[(older, &long), (newer, &long)]);

        // The newer one goes, and the older one takes both rows over.
        v.delete_snapshot(newer).unwrap();
        v.finish_snapshot_cleanup().unwrap();
        assert_eq!(rows(b'H'), 2, "{ctx}");
        check_all(&v, &[(older, &long)]);

        // Now the live manifest fits one row, and a restore brings two back.
        let attr = SetAttr {
            size: Some(step),
            ..SetAttr::default()
        };
        v.setattr(&root(), f, attr).unwrap();
        v.checkpoint().unwrap();
        assert_eq!(rows(b'M'), 1, "{ctx}");
        let read = |v: &ObjVfs| v.read(&root(), f, 0, step as u32).unwrap();
        let short = read(&v);
        let done = v.restore_snapshot(older, RestoreOptions::default());
        let safety = done.unwrap().safety_snapshot.unwrap();
        let v = open();
        assert_eq!(rows(b'M'), 2, "{ctx}");
        assert_eq!(live(&v), long, "{ctx}");
        check_all(&v, &[(older, &long)]);
        assert_eq!(size, long.1);

        // And back again.
        v.restore_snapshot(safety, RestoreOptions::default())
            .unwrap();
        let v = open();
        assert_eq!(rows(b'M'), 1, "{ctx}");
        assert_eq!((read(&v), v.getattr(f).unwrap().size), (short, step));
        check_all(&v, &[(older, &long)]);
        v.close().unwrap();
    }
}

/// A restore stopped between any two rows is completed by the next open, also when a manifest is half
/// written or half removed then. A dataset that only opens read-only says that it waits for that.
#[test]
fn a_restore_stopped_within_a_manifest_is_completed() {
    let mut s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let open = |s: &ObjStack| s.open_with_data(None, u64::MAX).map(|(v, _)| v);
    let v = open(&s).unwrap();
    let empty = v.create_snapshot("empty").unwrap().snapshot_id;
    v.close().unwrap();
    let (f, step, _) = manifest_at_the_limit(&s, None, MANIFEST_PIECE);
    let v = open(&s).unwrap();
    let fill = |holes: std::ops::Range<u64>| {
        for i in holes {
            for at in [1000, 2000] {
                v.punch_hole(&root(), f, (at + i) * step + 2000, 1).unwrap();
            }
            v.write(&root(), f, i * step - 1, b"x", Durability::LocalDurable)
                .unwrap();
        }
        v.checkpoint().unwrap();
    };
    fill(1..13);
    let long = v.create_snapshot("long").unwrap().snapshot_id;
    fill(13..14);
    v.create_snapshot("safety").unwrap();
    v.close().unwrap();

    let start = s.engine.crash(&mut SeededRng::new(0)).unwrap();
    let copy = |e: &MemEngine| Arc::new(e.crash(&mut SeededRng::new(0)).unwrap());
    for id in [empty, long] {
        let mut cursor = RestoreCursor::default();
        let partial = copy(&start);
        let global = SnapshotGlobal {
            restore_epoch: 1,
            restoring_id: Some(id),
        };
        let mut w = partial.write().unwrap();
        w.put(&snapshot_global_key(), &global.encode()).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
        for steps in 0.. {
            let ctx = format!("snapshot {id} after {steps} steps");
            // The file is not in the first snapshot at all.
            let check = |v: &ObjVfs| {
                if id == empty {
                    assert_eq!(kind(v.getattr(f)), ErrorKind::Stale, "{ctx}");
                } else {
                    let read = |i| v.read(&root(), f, i * step - 1, 1).unwrap();
                    assert_eq!([read(12), read(13)], [vec![b'x'], vec![0]], "{ctx}");
                }
                v.run_gc(&gc_now()).unwrap();
                for rec in v.list_snapshots().unwrap() {
                    let report = v.verify_snapshot(rec.snapshot_id, false).unwrap();
                    assert!(report.is_clean(), "{ctx}: {}", rec.name);
                }
            };
            s.engine = copy(&partial);
            let raw = s.engine.read().unwrap().get(&format_key()).unwrap();
            let mut format = FormatRecord::decode(&raw.unwrap()).unwrap();
            let known = format.encode();
            format.stamp.ro_compat |= 1 << 40;
            let set_format = |raw: &[u8]| {
                let mut w = s.engine.write().unwrap();
                w.put(&format_key(), raw).unwrap();
                w.commit(Commit::Checkpoint).unwrap();
            };
            set_format(&format.encode());
            assert_eq!(kind(open(&s)), ErrorKind::Unavailable, "{ctx}");
            set_format(&known);
            let v = open(&s).unwrap();
            check(&v);
            drop(v);

            if cursor == RestoreCursor::Done {
                assert!(steps >= 3, "{ctx}");
                break;
            }
            let w = partial.write().unwrap();
            let set = load_snapshot_set(&w, None).unwrap();
            let mut w = CowTxn::new(w, set);
            cursor = restore_step(&mut w, id, &cursor, 1).unwrap();
            w.commit(Commit::Checkpoint).unwrap();
        }
    }
}

/// What a person keeps of a schedule stays kept through a restart from the journal alone, a restart after a clean
/// stop, a seal and a restore, and nothing else of the record changes.
#[test]
fn a_kept_snapshot_is_only_marked() {
    for encrypted in [false, true] {
        let s = Stack::new(encrypted.then(|| make_crypto(0x25C_2003)));
        let v = s.open();
        let f = file(&v, b"f", b"then");
        let taken = v
            .create_snapshot_for("auto", SnapshotOrigin::Schedule, None)
            .unwrap();
        let id = taken.snapshot_id;
        let by_hand = v.create_snapshot("by hand").unwrap();
        assert!(!taken.is_kept() && !by_hand.is_kept());
        let want = SnapshotRecord {
            keep_until: Some(KEPT_FOR_GOOD),
            ..taken.clone()
        };
        assert_eq!(v.keep_snapshot(id, true).unwrap(), (want.clone(), true));
        assert_eq!(v.keep_snapshot(id, true).unwrap(), (want.clone(), false));
        assert_eq!(
            v.keep_snapshot(by_hand.snapshot_id, true).unwrap(),
            (by_hand.clone(), false)
        );
        assert_eq!(kind(v.keep_snapshot(1 << 40, true)), ErrorKind::NotFound);
        v.write(&root(), f, 0, b"now!", Durability::LocalDurable)
            .unwrap();
        let r = s.engine.inner.read().unwrap();
        let again = |name: &str| {
            let rec = Record::SnapshotKeep(SnapshotRecord {
                name: name.to_owned(),
                keep_until: None,
                ..want.clone()
            });
            let crypto = v.inner.crypto.as_deref();
            crate::vfs::apply::check_preconditions(&r, &rec, Lsn::new(1 << 40), crypto)
        };
        again("auto").unwrap();
        assert_eq!(kind(again("other")), ErrorKind::Corrupt);
        drop(r);
        // The power goes: the journal has it.
        drop(v);
        let v = s.open();
        assert_eq!(v.list_snapshots().unwrap()[0], want);
        let sealed = v.seal_snapshot(id).unwrap();
        v.close().unwrap();
        let v = s.open();
        assert_eq!(v.list_snapshots().unwrap()[0], sealed);
        let (back, changed) = v.keep_snapshot(id, false).unwrap();
        assert!(changed && !back.is_kept());
        assert_eq!(v.keep_snapshot(id, true).unwrap(), (sealed.clone(), true));
        assert_eq!(
            v.verify_snapshot(id, true).unwrap().root_matches,
            Some(true)
        );
        assert_eq!(
            v.snapshot_view(id).unwrap().read(&root(), f, 0, 9).unwrap(),
            b"then"
        );
        v.restore_snapshot(by_hand.snapshot_id, RestoreOptions::default())
            .unwrap();
        let v = s.open();
        assert_eq!(v.list_snapshots().unwrap()[0], sealed);
        // It is no hold.
        v.delete_snapshot(id).unwrap();
        assert_eq!(kind(v.keep_snapshot(id, false)), ErrorKind::Stale);
    }
}

/// Who took a snapshot and until when it is needed are kept, also through a restart, a seal and a
/// deletion that has not ended. Nothing else depends on them.
#[test]
fn origin_and_end_of_a_snapshot_are_kept() {
    for encrypted in [false, true] {
        let s = Stack::new(encrypted.then(|| make_crypto(0x25C_2002)));
        let v = s.open();
        let end = Timestamp::new(s.clock.now().secs() + 60, 5);
        let mut want = vec![(SnapshotOrigin::Manual, None)];
        let by_hand = v.create_snapshot("by hand").unwrap();
        assert_eq!((by_hand.origin, by_hand.keep_until), want[0]);
        for (i, origin) in [
            SnapshotOrigin::Schedule,
            SnapshotOrigin::Alarm,
            SnapshotOrigin::Backup,
        ]
        .into_iter()
        .enumerate()
        {
            let end = end.filter(|_| i > 0);
            let rec = v.create_snapshot_for(&format!("{i}"), origin, end).unwrap();
            v.seal_snapshot(rec.snapshot_id).unwrap();
            want.push((origin, end));
        }
        let now = Some(s.clock.now());
        let late = v.create_snapshot_for("late", SnapshotOrigin::Schedule, now);
        assert_eq!(kind(late), ErrorKind::InvalidArgument);
        let restore = v.create_snapshot_for("r", SnapshotOrigin::BeforeRestore, None);
        assert_eq!(kind(restore), ErrorKind::InvalidArgument);
        drop(v);
        s.clock.advance(Duration::from_secs(3600));
        let v = s.open();
        let listed = v.list_snapshots().unwrap();
        let got: Vec<_> = listed.iter().map(|r| (r.origin, r.keep_until)).collect();
        assert_eq!(got, want);
        v.delete_snapshot(listed[3].snapshot_id).unwrap();
        v.restore_snapshot(listed[2].snapshot_id, RestoreOptions::default())
            .unwrap();
        let listed = s.open().list_snapshots().unwrap();
        assert_eq!((listed[2].origin, listed[2].keep_until), want[2]);
        let last = listed.last().unwrap();
        assert_eq!(last.origin, SnapshotOrigin::BeforeRestore);
        assert_eq!(last.keep_until, None);
    }
}
