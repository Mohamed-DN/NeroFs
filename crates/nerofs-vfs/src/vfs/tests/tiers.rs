// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Collection, compaction and upload over the two tiers of an object dataset, with writers that
//! run between any two steps of them (`WP-2.2c`), and a randomised model of all of it together
//! with crashes, damaged packs and a store that fails.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use nerofs_core::crypto::{DatasetKey, DomainKey, chunk_address};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::space::HostRoom;
use nerofs_core::time::{Clock, ManualClock, MonoInstant, Timestamp};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir};
use nerofs_metadata::mem::MemEngine;
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::gc::GcPolicy;
use nerofs_storage::object::manifest::ExtentKind;
use nerofs_storage::object::pack::verify_pack_bytes;
use nerofs_storage::object::remote::{
    ObjectMeta, PutOpts, PutReceipt, RemoteCaps, RemoteFault, RemoteHealth, RemoteStore, SimRemote,
};
use nerofs_storage::object::remote_object::remote_object_key;
use nerofs_storage::object::remote_tier::{RemoteBridge, RemoteTierConfig, RemoteTurns};
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject, SimObjectCrashMode};

use super::{DATASET, dyn_clock, manual_options};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::data_object::ObjectData;
use crate::vfs::{SetAttr, Vfs, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;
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

type Cb = Box<dyn FnMut() + Send>;
#[derive(Clone, Default)]
struct Hook(Arc<Mutex<Option<Cb>>>);
impl Hook {
    fn call(&self) {
        // Taken out while it runs: no recursion.
        let cb = self.0.lock().unwrap().take();
        if let Some(mut cb) = cb {
            cb();
            let mut g = self.0.lock().unwrap();
            if g.is_none() {
                *g = Some(cb);
            }
        }
    }
    fn set(&self, cb: Option<Cb>) {
        *self.0.lock().unwrap() = cb;
    }
}

#[derive(Clone)]
struct Packs {
    inner: SimObject,
    hook: Hook,
    /// Only for reads.
    reads: Hook,
    /// Disk size, 0 = none.
    disk: u64,
    /// Refuses larger packs, 0 = none.
    largest: Arc<AtomicU64>,
}
impl Packs {
    fn used(&self) -> u64 {
        self.inner
            .list_packs()
            .unwrap()
            .iter()
            .map(|&p| self.inner.read_pack(p).unwrap().len() as u64)
            .sum()
    }
}
impl PackBackend for Packs {
    fn list_packs(&self) -> Result<Vec<u64>> {
        self.inner.list_packs()
    }
    fn write_pack(&self, id: u64, b: &[u8]) -> Result<()> {
        self.hook.call();
        if self.disk > 0 && self.used() + b.len() as u64 > self.disk {
            return Err(Error::new(ErrorKind::NoSpace, "disk full"));
        }
        let largest = self.largest.load(Ordering::SeqCst);
        if largest > 0 && b.len() as u64 > largest {
            return Err(Error::new(
                ErrorKind::NoSpace,
                "no room for a pack of this size",
            ));
        }
        // As `FsPackBackend`: the contents are synced before the pack gets its name.
        let r = self
            .inner
            .write_pack(id, b)
            .and_then(|()| self.inner.sync_pack(id));
        if r.is_err() {
            let _ = self.inner.delete_pack_raw(id);
        }
        r
    }
    fn read_pack(&self, id: u64) -> Result<Vec<u8>> {
        self.hook.call();
        self.reads.call();
        self.inner.read_pack(id)
    }
    fn read_pack_range(&self, id: u64, at: u64, len: usize) -> Result<Vec<u8>> {
        self.hook.call();
        self.reads.call();
        self.inner.read_pack_range(id, at, len)
    }
    fn remove_pack(&self, id: u64) -> Result<()> {
        self.inner.remove_pack(id)
    }
    fn sync_pack(&self, id: u64) -> Result<()> {
        self.inner.sync_pack(id)
    }
    fn sync_dir(&self) -> Result<()> {
        self.inner.sync_dir()
    }
    fn host_room(&self) -> Result<Option<HostRoom>> {
        Ok((self.disk > 0).then(|| HostRoom {
            total_bytes: self.disk,
            avail_bytes: self.disk.saturating_sub(self.used()),
            block_bytes: 1,
            total_files: u64::MAX,
            avail_files: u64::MAX,
            device: 1,
        }))
    }
}

/// The manual clock, with a hook: `run_gc` reads the time between its steps, while it holds no
/// lock that writers need.
#[derive(Clone)]
struct HookClock {
    inner: Arc<ManualClock>,
    hook: Hook,
}
impl std::fmt::Debug for HookClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HookClock")
    }
}
impl Clock for HookClock {
    fn now(&self) -> Timestamp {
        self.inner.now()
    }
    fn monotonic(&self) -> MonoInstant {
        self.hook.call();
        self.inner.monotonic()
    }
}

#[derive(Clone)]
struct Remote {
    inner: SimRemote,
    hook: Hook,
    clock: Arc<ManualClock>,
    puts: Arc<AtomicUsize>,
    /// Refuses uploads, each answer after this many seconds.
    refuse_after: Arc<AtomicU64>,
    /// With a rejection of the object, not of the credentials.
    refuse_object: Arc<AtomicBool>,
    list_down: Arc<AtomicBool>,
    /// Answers each listing with one more key, for ever, and counts them.
    endless_list: Arc<AtomicBool>,
    lists: Arc<AtomicUsize>,
    /// Damages the body of each new object; its footer stays right.
    damage_puts: Arc<AtomicBool>,
    /// Answers with ETags of 257 bytes.
    long_etags: Arc<AtomicBool>,
    /// This object cannot be deleted.
    held: Arc<Mutex<Option<String>>>,
}
impl std::fmt::Debug for Remote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Remote")
    }
}
impl RemoteStore for Remote {
    fn caps(&self) -> RemoteCaps {
        self.inner.caps()
    }
    fn put_object(&self, key: &str, body: &[u8], o: PutOpts) -> Result<PutReceipt> {
        self.hook.call();
        self.puts.fetch_add(1, Ordering::SeqCst);
        let wait = self.refuse_after.load(Ordering::SeqCst);
        if wait > 0 {
            self.clock.advance(Duration::from_secs(wait));
            let kind = if self.refuse_object.load(Ordering::SeqCst) {
                ErrorKind::Io
            } else {
                ErrorKind::PermissionDenied
            };
            return Err(Error::new(kind, "denied"));
        }
        if self.damage_puts.load(Ordering::SeqCst) {
            let mut body = body.to_vec();
            body[300] ^= 1;
            return self.inner.put_object(key, &body, o);
        }
        self.inner.put_object(key, body, o)
    }
    fn get_range(&self, key: &str, s: u64, l: usize) -> Result<Vec<u8>> {
        self.hook.call();
        self.inner.get_range(key, s, l)
    }
    fn get_object(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get_object(key)
    }
    fn head_object(&self, key: &str) -> Result<ObjectMeta> {
        self.hook.call();
        let mut head = self.inner.head_object(key)?;
        if self.long_etags.load(Ordering::SeqCst) {
            head.etag = "e".repeat(257);
        }
        Ok(head)
    }
    fn delete_object(&self, key: &str) -> Result<()> {
        self.hook.call();
        if self.held.lock().unwrap().as_deref() == Some(key) {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "the object is locked",
            ));
        }
        self.inner.delete_object(key)
    }
    fn list_objects(&self, p: &str, a: Option<&str>, l: usize) -> Result<Vec<ObjectMeta>> {
        self.hook.call();
        if self.list_down.load(Ordering::SeqCst) {
            return Err(Error::new(ErrorKind::PermissionDenied, "no list right"));
        }
        if self.endless_list.load(Ordering::SeqCst) {
            let n = self.lists.fetch_add(1, Ordering::SeqCst);
            return Ok(vec![ObjectMeta {
                key: format!("{p}x{n:08}"),
                size: 1,
                etag: "e".to_owned(),
                version_id: None,
            }]);
        }
        self.inner.list_objects(p, a, l)
    }
    fn health(&self) -> RemoteHealth {
        self.inner.health()
    }
}

type V = Vfs<MemEngine, SimDir, ObjectData<Packs>>;
struct Stack {
    engine: Arc<MemEngine>,
    dir: SimDir,
    packs: Packs,
    remote: Option<Remote>,
    clock: Arc<ManualClock>,
    clock_hook: Hook,
    crypto: Option<Arc<DatasetCrypto>>,
    cap: u64,
}
impl Stack {
    fn new(encrypted: bool, remote: bool) -> Self {
        let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
        Self {
            engine: Arc::new(MemEngine::new()),
            dir: SimDir::new(),
            packs: Packs {
                inner: SimObject::new(),
                hook: Hook::default(),
                reads: Hook::default(),
                disk: 0,
                largest: Arc::default(),
            },
            remote: remote.then(|| Remote {
                inner: SimRemote::new(),
                hook: Hook::default(),
                clock: Arc::clone(&clock),
                puts: Arc::default(),
                refuse_after: Arc::default(),
                refuse_object: Arc::default(),
                list_down: Arc::default(),
                endless_list: Arc::default(),
                lists: Arc::default(),
                damage_puts: Arc::default(),
                long_etags: Arc::default(),
                held: Arc::default(),
            }),
            clock,
            clock_hook: Hook::default(),
            crypto: encrypted.then(|| make_crypto(7)),
            cap: 1 << 30,
        }
    }
    fn open(&self) -> Result<Arc<V>> {
        let tier = LocalTier::open(self.packs.clone(), DATASET, self.cap, 16 << 10)?;
        let mut data = ObjectData::new(
            tier,
            DATASET,
            self.crypto.clone(),
            ChunkPolicy::TestSmallFastCdc,
            8 << 30,
        );
        if let Some(r) = &self.remote {
            data = data.with_remote(Arc::new(RemoteBridge::new(
                Arc::new(r.clone()),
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
            Arc::new(HookClock {
                inner: Arc::clone(&self.clock),
                hook: self.clock_hook.clone(),
            }),
            VfsOptions {
                crypto: self.crypto.clone(),
                ..manual_options()
            },
        )
        .map(Arc::new)
    }
    fn crash(&mut self, power: bool, rng: &mut SeededRng) {
        self.engine = Arc::new(self.engine.crash(rng).unwrap());
        let (d, p) = if power {
            (DirCrash::PowerLoss, SimObjectCrashMode::PowerLoss)
        } else {
            (DirCrash::ProcessKill, SimObjectCrashMode::ProcessKill)
        };
        self.dir.crash(d, rng).unwrap();
        self.packs.inner.crash(p).unwrap();
    }
}
fn eager() -> GcPolicy {
    GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    }
}
fn put(v: &V, name: &str, data: &[u8]) -> InodeId {
    let f = v.create(&root(), ROOT, name.as_bytes(), 0o644).unwrap().ino;
    v.write(&root(), f, 0, data, Durability::LocalDurable)
        .unwrap();
    f
}
/// Pack bytes of the chunk `addr` are at this place.
fn place(
    packs: &SimObject,
    pack: u64,
    addr: nerofs_core::id::ChunkAddress,
) -> Option<(usize, usize)> {
    let b = packs.read_pack(pack).ok()?;
    let (_, _, idx) = verify_pack_bytes(&b, None).ok()?;
    idx.get(&addr)
        .map(|s| (s.offset as usize, s.length as usize))
}

/// Dead chunk D: a good copy in the spare pack N, a rotten one in the source S. A writer brings D
/// back between the choice of spare packs and their removal.
#[test]
fn a_spare_pack_stays_with_the_only_good_copy_of_a_revived_chunk() {
    let mut s = Stack::new(false, false);
    let v = s.open().unwrap();
    let (d, x) = (vec![7u8; 3000], vec![8u8; 3000]);
    let fd = put(&v, "d", &d);
    put(&v, "x", &x);
    put(&v, "drop", &[9; 12_000]);
    v.checkpoint().unwrap();
    v.unlink(&root(), ROOT, b"drop").unwrap();
    v.checkpoint().unwrap();
    let packs = s.packs.inner.list_packs().unwrap();
    let live = v.inner.data.live_chunk_addresses().unwrap();
    let addr_d = *v
        .inner
        .data
        .inode_chunk_addresses(fd)
        .unwrap()
        .iter()
        .next()
        .unwrap();
    // Killed during a compaction.
    let copy = v
        .inner
        .data
        .stage_compacted_local_pack(&packs, &live)
        .unwrap()
        .compacted
        .unwrap();
    drop(v);
    s.crash(true, &mut SeededRng::new(1));
    let src = packs
        .iter()
        .copied()
        .find(|&p| place(&s.packs.inner, p, addr_d).is_some())
        .unwrap();
    assert_ne!(src, copy.new_pack_id);
    // One bit rots in the source. The copy is good.
    let (at, _) = place(&s.packs.inner, src, addr_d).unwrap();
    s.packs.inner.corrupt_pack_byte(src, at + 100, 1).unwrap();
    let v = s.open().unwrap();
    assert_eq!(v.read(&root(), fd, 0, 3000).unwrap(), d, "one good copy");
    v.unlink(&root(), ROOT, b"d").unwrap();
    v.checkpoint().unwrap();
    // The first read of a pack in the collection is the verification of spare packs.
    let w: Weak<V> = Arc::downgrade(&v);
    let (d2, done) = (d.clone(), Arc::new(AtomicBool::new(false)));
    let done2 = Arc::clone(&done);
    s.packs.hook.set(Some(Box::new(move || {
        let v = w.upgrade().unwrap();
        if !done2.swap(true, Ordering::SeqCst) {
            put(&v, "d-again", &d2);
            v.checkpoint().unwrap();
        }
    })));
    // Not dead enough for compaction to rescue anything: the default policy.
    v.run_gc(&GcPolicy {
        compaction_dead_ratio_pct: 100,
        ..GcPolicy::default()
    })
    .unwrap();
    s.packs.hook.set(None);
    assert!(done.load(Ordering::SeqCst));
    let again = v.lookup(&root(), ROOT, b"d-again").unwrap().ino;
    assert_eq!(
        v.read(&root(), again, 0, 3000).unwrap(),
        d,
        "acknowledged and durable"
    );
}

/// Small writes in one good chunk, and one that connects them to the damaged chunk beside it. They
/// are stored together, so they take no more room than was accepted for them.
#[test]
fn small_writes_beside_a_damaged_chunk_stay_within_what_was_admitted() {
    const DISK: u64 = 4_000_000;
    let mut s = Stack::new(true, false);
    s.packs.disk = DISK;
    s.cap = DISK;
    let v = s.open().unwrap();
    let mut noise = vec![0u8; 200_000];
    SeededRng::new(3).fill_bytes(&mut noise).unwrap();
    let f = put(&v, "f", &noise);
    v.checkpoint().unwrap();
    let before = s.packs.used();
    let m = v.inner.data.committed_manifest(f).unwrap().unwrap();
    let pair = m.extents.windows(2).max_by_key(|w| w[0].plain_len).unwrap();
    let (good, bad) = (pair[0], pair[1]);
    let addr = bad.chunk_ref().unwrap().address;
    for p in s.packs.inner.list_packs().unwrap() {
        if let Some((at, _)) = place(&s.packs.inner, p, addr) {
            s.packs.inner.corrupt_pack_byte(p, at + 200, 1).unwrap();
        }
    }
    let mut want = noise.clone();
    for k in 0..1000u64 {
        let at = good.file_offset + k * 16 % u64::from(good.plain_len - 16);
        v.write(&root(), f, at, &[k as u8; 8], Durability::LocalDurable)
            .unwrap();
        want[at as usize..][..8].fill(k as u8);
    }
    v.write(
        &root(),
        f,
        bad.file_offset - 4,
        &[1; 8],
        Durability::LocalDurable,
    )
    .unwrap();
    want[bad.file_offset as usize - 4..][..4].fill(1);
    let _ = v.checkpoint();
    let grown = s.packs.used() - before;
    assert!(grown < 200_000, "{grown} bytes for 1001 small writes");
    drop(v);
    let v = s.open().unwrap();
    let (from, len) = (good.file_offset as usize, good.plain_len as usize);
    assert_eq!(
        v.read(&root(), f, good.file_offset, good.plain_len)
            .unwrap(),
        want[from..from + len]
    );
}

/// A store that refuses uploads slowly must not hold the drain (and the store lock) for longer than
/// one batch.
#[test]
fn a_slowly_refusing_store_ends_the_batch() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    for i in 0..200u32 {
        put(&v, &format!("f{i}"), &vec![i as u8; 20_000]);
        v.checkpoint().unwrap();
    }
    let r = s.remote.as_ref().unwrap();
    r.refuse_after.store(20, Ordering::SeqCst);
    let asked = AtomicUsize::new(0);
    let t0 = s.clock.monotonic();
    v.drain_remote_until(&|| {
        asked.fetch_add(1, Ordering::SeqCst);
        true
    })
    .unwrap_err();
    let took = s.clock.monotonic().saturating_duration_since(t0);
    assert!(
        took <= Duration::from_secs(120),
        "held the locks for {took:?}"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 0, "nothing more to try");
    assert_eq!(r.puts.load(Ordering::SeqCst), 1);
}

/// Other datasets wait for the turn that this listing holds.
#[test]
fn a_listing_with_one_key_on_each_page_is_given_up() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    put(&v, "a", &[1; 1000]);
    v.drain_remote().unwrap();
    let r = s.remote.as_ref().unwrap();
    r.endless_list.store(true, Ordering::SeqCst);
    let e = v.run_gc(&eager()).unwrap_err();
    assert!(e.message().contains("too few objects"), "{e}");
    assert_eq!(r.lists.load(Ordering::SeqCst), 4162);
    r.endless_list.store(false, Ordering::SeqCst);
    v.run_gc(&eager()).unwrap();
}

/// Local fragments of uploaded packs while the store cannot be listed or refuses uploads.
#[test]
fn local_fragments_are_reclaimed_without_the_store() {
    let mut accepted = Vec::new();
    for case in [
        "store works",
        "listing refused",
        "upload refused",
        "offline",
    ] {
        let mut s = Stack::new(true, true);
        s.cap = 2_000_000;
        let v = s.open().unwrap();
        // Each pack: one small file that stays, a large one that goes.
        for i in 0..100 {
            put(&v, &format!("k{i}"), &[1; 1000]);
            put(&v, &format!("d{i}"), &vec![i as u8; 13_000]);
            v.checkpoint().unwrap();
        }
        v.drain_remote().unwrap();
        for i in 0..100 {
            v.unlink(&root(), ROOT, format!("d{i}").as_bytes()).unwrap();
        }
        let r = s.remote.as_ref().unwrap();
        match case {
            "listing refused" => r.list_down.store(true, Ordering::SeqCst),
            "upload refused" => r.refuse_after.store(1, Ordering::SeqCst),
            "offline" => r.inner.set_offline(true).unwrap(),
            _ => {}
        }
        for _ in 0..5 {
            assert_eq!(v.run_gc(&eager()).is_ok(), case == "store works", "{case}");
        }
        // How far does a client get?
        let mut n = 0;
        while n < 400 && {
            let f = v.create(&root(), ROOT, format!("n{n}").as_bytes(), 0o644);
            f.and_then(|f| v.write(&root(), f.ino, 0, &[5; 13_000], Durability::LocalDurable))
                .is_ok()
        } {
            n += 1;
        }
        accepted.push(n);
    }
    assert!(
        accepted.iter().all(|&n| n == accepted[0]),
        "local space depends on the store: {accepted:?}"
    );
}

/// Whether another thread could write now. The hooks run inside the collection's own thread.
fn unlocked(v: &V) -> bool {
    v.inner.mutation.try_lock().is_ok()
}

fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut b = vec![0; len];
    SeededRng::new(seed).fill_bytes(&mut b).unwrap();
    b
}

fn objects(v: &V) -> BTreeSet<u64> {
    let rb = v.inner.data.remote_bridge().unwrap();
    rb.catalog().pack_ids().unwrap().into_iter().collect()
}

/// Before each of its deletes the collection commits what was written, and does it once more after
/// it has stopped the writers: content that was dead may come back between the two.
#[test]
fn content_written_again_while_a_sweep_stops_the_writers_is_kept() {
    let s = Stack::new(false, false);
    let v = s.open().unwrap();
    let dead: Vec<Vec<u8>> = (0..12).map(|i| noise(100 + i, 3000)).collect();
    for (i, d) in dead.iter().enumerate() {
        put(&v, &format!("d{i}"), d);
        v.checkpoint().unwrap();
        v.unlink(&root(), ROOT, format!("d{i}").as_bytes()).unwrap();
    }
    v.checkpoint().unwrap();
    // Between the steps: something new, so that the next commit has a pack to write.
    let (weak, n) = (Arc::downgrade(&v), AtomicUsize::new(0));
    s.clock_hook.set(Some(Box::new(move || {
        let v = weak.upgrade().unwrap();
        if !unlocked(&v) || v.inner.applier.try_lock().is_err() {
            return;
        }
        let i = n.fetch_add(1, Ordering::SeqCst);
        put(&v, &format!("new{i}"), &noise(1000 + i as u64, 500));
    })));
    // While that pack is written, with the writers still running: dead content comes back.
    let back = Arc::new(AtomicUsize::new(0));
    let (weak, back2, dead2) = (Arc::downgrade(&v), Arc::clone(&back), dead.clone());
    s.packs.hook.set(Some(Box::new(move || {
        let v = weak.upgrade().unwrap();
        let i = back2.load(Ordering::SeqCst);
        if i < dead2.len() && unlocked(&v) && v.inner.applier.try_lock().is_err() {
            put(&v, &format!("back{i}"), &dead2[i]);
            back2.fetch_add(1, Ordering::SeqCst);
        }
    })));
    let r = v.run_gc(&eager()).unwrap();
    s.packs.hook.set(None);
    s.clock_hook.set(None);
    let back = back.load(Ordering::SeqCst);
    assert!(
        back >= 1 && r.local_packs_swept > 0,
        "{back} came back, {r:?}"
    );
    for (i, want) in dead.iter().enumerate().take(back) {
        let f = v
            .lookup(&root(), ROOT, format!("back{i}").as_bytes())
            .unwrap();
        assert_eq!(v.read(&root(), f.ino, 0, 3000).unwrap(), *want, "back{i}");
    }
}

/// The step itself: when the writers are stopped, everything they wrote is in the manifests, also
/// what they wrote while the first of its two commits ran.
#[test]
fn quiesce_leaves_nothing_uncommitted() {
    let s = Stack::new(false, false);
    let v = s.open().unwrap();
    put(&v, "a", &noise(1, 3000));
    let (weak, done) = (Arc::downgrade(&v), AtomicBool::new(false));
    s.packs.hook.set(Some(Box::new(move || {
        if !done.swap(true, Ordering::SeqCst) {
            put(&weak.upgrade().unwrap(), "b", &noise(2, 3000));
        }
    })));
    let guard = v.quiesce().unwrap();
    assert!(v.lookup(&root(), ROOT, b"b").is_ok());
    assert_eq!(v.carved_lsn().unwrap(), v.last_lsn());
    drop(guard);
}

/// Part of a chunk is in use as long as a file refers to that part.
#[test]
fn a_chunk_with_only_a_slice_in_use_is_live() {
    let s = Stack::new(false, false);
    let v = s.open().unwrap();
    let f = put(&v, "f", &noise(1, 3000));
    v.checkpoint().unwrap();
    let addrs = v.inner.data.inode_chunk_addresses(f).unwrap();
    // An edit of a chunk that cannot be read keeps the rest of it as slices.
    let pack = s.packs.inner.list_packs().unwrap()[0];
    let (at, _) = place(&s.packs.inner, pack, *addrs.iter().next().unwrap()).unwrap();
    s.packs.inner.corrupt_pack_byte(pack, at + 100, 1).unwrap();
    v.write(&root(), f, 1000, &[1; 1000], Durability::LocalDurable)
        .unwrap();
    v.checkpoint().unwrap();
    let m = v.inner.data.committed_manifest(f).unwrap().unwrap();
    let slices = m
        .extents
        .iter()
        .filter(|e| matches!(e.kind, ExtentKind::Slice { .. }));
    assert_eq!(slices.count(), 2);
    assert_eq!(v.inner.data.live_among(&addrs).unwrap(), addrs);
    // The bytes can still be repaired: no pass may drop them.
    for _ in 0..2 {
        let _ = v.run_gc(&eager());
    }
    s.packs.inner.corrupt_pack_byte(pack, at + 100, 1).unwrap();
    let mut want = noise(1, 3000);
    want[1000..2000].fill(1);
    assert_eq!(v.read(&root(), f, 0, 3000).unwrap(), want);
}

/// Whatever the collection waits for, the store or the disk with the packs, a write that arrives
/// meanwhile is acknowledged without waiting for it.
#[test]
fn a_write_does_not_wait_for_a_collection() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    for i in 0..20u64 {
        put(&v, &format!("keep{i}"), &noise(i, 3000));
        put(&v, &format!("drop{i}"), &noise(100 + i, 12_000));
        put(&v, &format!("whole{i}"), &noise(200 + i, 60_000));
        v.checkpoint().unwrap();
    }
    v.drain_remote().unwrap();
    for i in 0..20 {
        for name in ["drop", "whole"] {
            v.unlink(&root(), ROOT, format!("{name}{i}").as_bytes())
                .unwrap();
        }
    }
    v.checkpoint().unwrap();
    // Every call to the store and every read of a pack stands still until a write from another
    // thread has been acknowledged.
    let remote = s.remote.as_ref().unwrap();
    let written = Arc::new(AtomicUsize::new(0));
    for hook in [&remote.hook, &s.packs.reads] {
        let (weak, written) = (Arc::downgrade(&v), Arc::clone(&written));
        hook.set(Some(Box::new(move || {
            let v = weak.upgrade().unwrap();
            let i = written.fetch_add(1, Ordering::SeqCst);
            let (done, wait) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                put(&v, &format!("beside{i}"), &[7; 100]);
                drop(v);
                let _ = done.send(());
            });
            wait.recv_timeout(Duration::from_secs(30))
                .expect("a write waits for the collection");
        })));
    }
    let r = v.run_gc(&eager()).unwrap();
    remote.hook.set(None);
    s.packs.reads.set(None);
    assert!(
        r.compacted_packs_created > 0
            && r.local_packs_swept > 0
            && r.remote_packs_compacted > 0
            && r.remote_packs_swept > 0,
        "{r:?}"
    );
    assert!(written.load(Ordering::SeqCst) > 20);
}

/// Two files per object, one of which goes away.
fn half_dead_objects(v: &V, n: u64) {
    for i in 0..n {
        put(v, &format!("keep{i}"), &noise(i, 3000));
        put(v, &format!("drop{i}"), &noise(100 + i, 12_000));
        v.checkpoint().unwrap();
    }
    v.drain_remote().unwrap();
    for i in 0..n {
        v.unlink(&root(), ROOT, format!("drop{i}").as_bytes())
            .unwrap();
    }
    v.checkpoint().unwrap();
}

fn check_kept(v: &V, n: u64) {
    for i in 0..n {
        let f = v
            .lookup(&root(), ROOT, format!("keep{i}").as_bytes())
            .unwrap();
        assert_eq!(v.read(&root(), f.ino, 0, 3000).unwrap(), noise(i, 3000));
    }
}

fn lose_local_packs(s: &Stack) {
    for p in s.packs.inner.list_packs().unwrap() {
        s.packs.inner.delete_pack_raw(p).unwrap();
    }
}

/// The first upload comes after the file has changed, so only a snapshot still has the old content.
#[test]
fn what_only_a_snapshot_has_goes_to_the_store_too() {
    for encrypted in [false, true] {
        let s = Stack::new(encrypted, true);
        let v = s.open().unwrap();
        let f = put(&v, "f", &noise(1, 40_000));
        v.checkpoint().unwrap();
        let id = v.create_snapshot("s").unwrap().snapshot_id;
        v.write(&root(), f, 0, &noise(2, 40_000), Durability::LocalDurable)
            .unwrap();
        v.checkpoint().unwrap();
        v.drain_remote().unwrap();
        drop(v);
        lose_local_packs(&s);
        let v = s.open().unwrap();
        assert_eq!(v.read(&root(), f, 0, 40_000).unwrap(), noise(2, 40_000));
        let view = v.snapshot_view(id).unwrap();
        assert_eq!(view.read(&root(), f, 0, 40_000).unwrap(), noise(1, 40_000));
    }
}

fn stored_once(v: &V, ctx: &str) {
    let rb = v.inner.data.remote_bridge().unwrap();
    let mut seen = BTreeSet::new();
    for pack in rb.catalog().all_packs().unwrap() {
        for (addr, _, _) in pack.chunks {
            assert!(seen.insert(addr), "{ctx}: the store has {addr} twice");
        }
    }
}

/// Local packs are compacted at other times than objects, so a new local pack holds chunks that the
/// store has already. They must not go up again each time.
#[test]
fn the_store_holds_each_chunk_once() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    for i in 0..5 {
        put(&v, &format!("keep{i}"), &noise(i, 3000));
    }
    put(&v, "mid0", &noise(77, 7_000));
    v.checkpoint().unwrap();
    let stored = || {
        let there = s.remote.as_ref().unwrap().inner.list_objects("", None, 999);
        there.unwrap().iter().map(|m| m.size).sum::<u64>()
    };
    for round in 1..=20u64 {
        v.drain_remote().unwrap();
        put(&v, &format!("mid{round}"), &noise(1000 + round, 7_000));
        put(&v, "gone", &noise(2000 + round, 8_000));
        v.checkpoint().unwrap();
        v.unlink(&root(), ROOT, b"gone").unwrap();
        let old = format!("mid{}", round - 1);
        v.unlink(&root(), ROOT, old.as_bytes()).unwrap();
        v.run_gc(&eager()).unwrap();
        stored_once(&v, &format!("round {round}"));
        assert!(stored() < 3 * (15_000 + 7_000), "{} bytes", stored());
    }
    v.drain_remote().unwrap();
    drop(v);
    lose_local_packs(&s);
    check_kept(&s.open().unwrap(), 5);
}

/// Someone deleted objects of the bucket. What the server still has goes up again; a chunk that is
/// nowhere else stays known as lost and does not keep the others.
#[test]
fn objects_missing_in_the_store_go_up_again() {
    for lost_too in [false, true] {
        let s = Stack::new(true, true);
        let v = s.open().unwrap();
        for i in 0..6 {
            put(&v, &format!("keep{i}"), &noise(i, 3000));
        }
        v.checkpoint().unwrap();
        v.drain_remote().unwrap();
        put(&v, "other", &noise(50, 9_000));
        v.checkpoint().unwrap();
        v.drain_remote().unwrap();
        let store = &s.remote.as_ref().unwrap().inner;
        let gone = *objects(&v).iter().next().unwrap();
        store
            .delete_object(&remote_object_key(DATASET, gone))
            .unwrap();
        let f = v.lookup(&root(), ROOT, b"keep0").unwrap().ino;
        if lost_too {
            let addrs = v.inner.data.inode_chunk_addresses(f).unwrap();
            let addr = *addrs.iter().next().unwrap();
            for p in s.packs.inner.list_packs().unwrap() {
                if let Some((at, _)) = place(&s.packs.inner, p, addr) {
                    s.packs.inner.corrupt_pack_byte(p, at + 200, 1).unwrap();
                }
            }
        }
        let r = v.run_gc(&eager()).unwrap();
        assert_eq!(r.reconcile_missing_remote_packs, [gone]);
        assert_eq!(objects(&v).contains(&gone), lost_too);
        let (after, puts) = (objects(&v), s.remote.as_ref().unwrap().puts.clone());
        let before = puts.load(Ordering::SeqCst);
        for _ in 0..3 {
            v.run_gc(&eager()).unwrap();
        }
        assert_eq!(objects(&v), after);
        assert_eq!(puts.load(Ordering::SeqCst), before, "nothing goes up twice");
        if !lost_too {
            store_is_complete(&s, &v, "restored");
        }
        drop(v);
        lose_local_packs(&s);
        let v = s.open().unwrap();
        for i in u64::from(lost_too)..6 {
            let f = v.lookup(&root(), ROOT, format!("keep{i}").as_bytes());
            let read = v.read(&root(), f.unwrap().ino, 0, 3000).unwrap();
            assert_eq!(read, noise(i, 3000));
        }
        if lost_too {
            let e = v.read(&root(), f, 0, 3000).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Corrupt);
        }
    }
}

/// An object under a legal hold, or that the credentials may not delete, stays; the rest goes.
#[test]
fn an_object_that_cannot_be_deleted_does_not_keep_others() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    let remote = s.remote.as_ref().unwrap();
    for i in 0..4 {
        put(&v, &format!("drop{i}"), &noise(i, 9_000));
        v.checkpoint().unwrap();
    }
    v.drain_remote().unwrap();
    let first = *objects(&v).iter().next().unwrap();
    *remote.held.lock().unwrap() = Some(remote_object_key(DATASET, first));
    for i in 0..4 {
        v.unlink(&root(), ROOT, format!("drop{i}").as_bytes())
            .unwrap();
    }
    for round in 0..5 {
        // From the second round on the held object is an orphan, and first in each list.
        let e = v.run_gc(&eager()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied);
        let there = remote.inner.list_objects("", None, 99).unwrap();
        assert_eq!(there.len(), 1, "round {round}");
        assert!(objects(&v).is_empty());
        put(&v, "next", &noise(100 + round, 9_000));
        v.checkpoint().unwrap();
        v.drain_remote().unwrap();
        v.unlink(&root(), ROOT, b"next").unwrap();
    }
    *remote.held.lock().unwrap() = None;
    v.run_gc(&eager()).unwrap();
    assert!(remote.inner.list_objects("", None, 99).unwrap().is_empty());
}

/// The store has the only copy, and damages the object that is to take its place.
#[test]
fn the_last_copy_goes_only_after_the_new_one_was_read_back() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    half_dead_objects(&v, 2);
    drop(v);
    lose_local_packs(&s);
    let v = s.open().unwrap();
    let before = objects(&v);
    let remote = s.remote.as_ref().unwrap();
    remote.damage_puts.store(true, Ordering::SeqCst);
    assert_eq!(v.run_gc(&eager()).unwrap_err().kind(), ErrorKind::Corrupt);
    assert_eq!(objects(&v), before);
    let there = remote.inner.list_objects("", None, 99).unwrap();
    assert_eq!(there.len(), before.len(), "the damaged object is gone");
    check_kept(&v, 2);
    remote.damage_puts.store(false, Ordering::SeqCst);
    assert_eq!(v.run_gc(&eager()).unwrap().remote_packs_compacted, 2);
    check_kept(&v, 2);
}

/// The journal write that records a replacement fails. The record may be in the journal all the same,
/// so the object it names must stay.
#[test]
fn an_object_that_may_be_recorded_is_kept() {
    let mut recorded = 0;
    for nth in 0..4 {
        for power in [false, true] {
            let mut s = Stack::new(true, true);
            let v = s.open().unwrap();
            half_dead_objects(&v, 3);
            let remote = s.remote.as_ref().unwrap();
            let puts = remote.puts.load(Ordering::SeqCst);
            let (seen, dir) = (Arc::clone(&remote.puts), s.dir.clone());
            // The first look at the time after the upload.
            let done = AtomicBool::new(false);
            s.clock_hook.set(Some(Box::new(move || {
                if seen.load(Ordering::SeqCst) > puts && !done.swap(true, Ordering::SeqCst) {
                    if nth < 2 {
                        dir.fail_write_in(nth).unwrap();
                    } else {
                        dir.fail_sync_in(nth - 2).unwrap();
                    }
                }
            })));
            let failed = v.run_gc(&eager()).is_err();
            s.clock_hook.set(None);
            let there = remote.inner.list_objects("", None, 99).unwrap().len();
            if failed && !v.failures().is_empty() {
                recorded += 1;
                assert_eq!(there, 4, "write {nth}: the new object and the old ones");
            }
            drop(v);
            s.crash(power, &mut SeededRng::new(nth));
            lose_local_packs(&s);
            check_kept(&s.open().unwrap(), 3);
        }
    }
    assert!(recorded > 0, "no write failed at the right place");
}

/// Such an ETag does not fit in the record of the upload, which would fail for the whole batch.
#[test]
fn an_etag_that_cannot_be_recorded_is_refused_at_the_upload() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    let f = put(&v, "f", &noise(1, 5000));
    let remote = s.remote.as_ref().unwrap();
    remote.long_etags.store(true, Ordering::SeqCst);
    let e = v.drain_remote().unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
    assert!(v.failures().is_empty());
    remote.long_etags.store(false, Ordering::SeqCst);
    v.drain_remote().unwrap();
    drop(v);
    lose_local_packs(&s);
    let v = s.open().unwrap();
    assert_eq!(v.read(&root(), f, 0, 5000).unwrap(), noise(1, 5000));
}

/// A store that is slow to refuse each upload must not keep its turn for hours.
#[test]
fn refused_uploads_end_a_batch_after_a_while() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    for i in 0..12 {
        put(&v, &format!("f{i}"), &noise(i, 5_000));
        v.checkpoint().unwrap();
    }
    let remote = s.remote.as_ref().unwrap();
    remote.refuse_object.store(true, Ordering::SeqCst);
    remote.refuse_after.store(25, Ordering::SeqCst);
    let batches = AtomicUsize::new(0);
    let stop = || batches.fetch_add(1, Ordering::SeqCst) == 0;
    let _ = v.drain_remote_until(&stop);
    let tried = remote.puts.load(Ordering::SeqCst);
    assert!((1..=4).contains(&tried), "{tried} uploads in one turn");
}

/// Everyone gets a turn, in the order of asking, also after a holder that panicked.
#[test]
fn turns_at_the_store_come_in_order() {
    let turns = Arc::new(RemoteTurns::default());
    let order = Arc::new(Mutex::new(Vec::new()));
    let first = turns.take();
    let waiting: Vec<_> = (0..8)
        .map(|i| {
            let (turns, order) = (Arc::clone(&turns), Arc::clone(&order));
            let waiter = std::thread::spawn(move || {
                let _turn = turns.take();
                order.lock().unwrap().push(i);
                assert!(i % 3 != 0, "expected panic of holder {i}");
            });
            std::thread::sleep(Duration::from_millis(30));
            waiter
        })
        .collect();
    drop(first);
    for (i, waiter) in waiting.into_iter().enumerate() {
        assert_eq!(waiter.join().is_err(), i % 3 == 0);
    }
    assert_eq!(*order.lock().unwrap(), (0..8).collect::<Vec<_>>());
    let _free_again = turns.take();
}

/// A group of packs cannot be written as one. Each is tried alone before the collection gives up.
#[test]
fn packs_that_cannot_be_compacted_together_are_compacted_alone() {
    let s = Stack::new(true, false);
    let v = s.open().unwrap();
    for i in 0..4 {
        put(&v, &format!("keep{i}"), &noise(i, 3000));
        put(&v, "drop", &noise(100 + i, 12_000));
        v.checkpoint().unwrap();
        v.unlink(&root(), ROOT, b"drop").unwrap();
    }
    v.checkpoint().unwrap();
    s.packs.largest.store(6_000, Ordering::SeqCst);
    let r = v.run_gc(&eager()).unwrap();
    assert_eq!(r.compacted_source_packs_removed, 4, "{r:?}");
    assert_eq!(r.compacted_packs_created, 4, "{r:?}");
    check_kept(&v, 4);
}

/// Another dataset uploads to the same store for a long time. Local space is freed meanwhile.
#[test]
fn local_space_is_freed_while_another_dataset_has_its_turn() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    put(&v, "x", &noise(1, 12_000));
    v.checkpoint().unwrap();
    v.drain_remote().unwrap();
    v.unlink(&root(), ROOT, b"x").unwrap();
    let rb = v.inner.data.remote_bridge().unwrap();
    let turn = rb.lock_remote_ops();
    std::thread::scope(|scope| {
        let collection = scope.spawn(|| v.run_gc(&eager()).unwrap());
        let start = std::time::Instant::now();
        while s.packs.used() > 0 && start.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let left = s.packs.used();
        assert!(!collection.is_finished() && objects(&v).len() == 1);
        drop(turn);
        assert_eq!(left, 0, "the collection waited for the other dataset");
        assert_eq!(collection.join().unwrap().remote_packs_swept, 1);
    });
}

#[test]
fn fragmented_objects_are_rewritten_once() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    // Small objects without dead data: framing is most of them, and that cannot be saved.
    for i in 0..5u8 {
        put(&v, &format!("tiny{i}"), &[i; 10]);
        v.drain_remote().unwrap();
    }
    let tiny = objects(&v);
    half_dead_objects(&v, 6);
    let r = v.run_gc(&eager()).unwrap();
    assert_eq!(r.remote_packs_compacted, 6, "{r:?}");
    let after = objects(&v);
    assert_eq!(after.len(), tiny.len() + 1);
    assert!(tiny.is_subset(&after));
    let remote = s.remote.as_ref().unwrap();
    let puts = remote.puts.load(Ordering::SeqCst);
    for _ in 0..3 {
        let r = v.run_gc(&eager()).unwrap();
        assert_eq!(r.remote_packs_compacted, 0, "{r:?}");
    }
    assert_eq!(
        remote.puts.load(Ordering::SeqCst),
        puts,
        "nothing to rewrite"
    );
    assert_eq!(objects(&v), after);
    let there = remote.inner.list_objects("", None, 1000).unwrap();
    assert_eq!(there.len(), after.len());
    // The new object is complete.
    drop(v);
    for p in s.packs.inner.list_packs().unwrap() {
        s.packs.inner.delete_pack_raw(p).unwrap();
    }
    check_kept(&s.open().unwrap(), 6);
}

/// A chunk that no copy can replace keeps the object it is in, and only that one.
#[test]
fn an_object_with_an_unreadable_chunk_is_kept() {
    let s = Stack::new(false, true);
    let v = s.open().unwrap();
    half_dead_objects(&v, 4);
    let before = objects(&v);
    let f = v.lookup(&root(), ROOT, b"keep2").unwrap().ino;
    let addrs = v.inner.data.inode_chunk_addresses(f).unwrap();
    let addr = *addrs.iter().next().unwrap();
    let rb = v.inner.data.remote_bridge().unwrap();
    let loc = rb.catalog().locate_chunk(addr).unwrap().unwrap();
    let key = remote_object_key(DATASET, loc.pack_id);
    let at = usize::try_from(loc.offset).unwrap() + 100;
    let remote = s.remote.as_ref().unwrap();
    remote.inner.corrupt_current_byte(&key, at, 1).unwrap();
    // Without its local copy too.
    drop((v, rb));
    for p in s.packs.inner.list_packs().unwrap() {
        s.packs.inner.delete_pack_raw(p).unwrap();
    }
    let v = s.open().unwrap();
    let r = v.run_gc(&eager()).unwrap();
    assert_eq!(r.remote_packs_compacted, 3, "{r:?}");
    let after = objects(&v);
    assert!(after.contains(&loc.pack_id));
    assert_eq!(after.intersection(&before).count(), 1);
    // It is reported again, never dropped, and the store does not grow.
    for _ in 0..3 {
        assert_eq!(v.run_gc(&eager()).unwrap().remote_packs_compacted, 0);
        assert_eq!(objects(&v), after);
    }
    let there = remote.inner.list_objects("", None, 1000).unwrap();
    assert_eq!(there.len(), after.len());
    assert_eq!(
        v.read(&root(), f, 0, 3000).unwrap_err().kind(),
        ErrorKind::Corrupt
    );
    // The right bytes again: nothing was lost for good.
    remote.inner.corrupt_current_byte(&key, at, 1).unwrap();
    check_kept(&v, 4);
}

/// Dead content comes back while its object is being replaced. The new object does not hold it.
#[test]
fn content_that_comes_back_during_a_rewrite_keeps_the_old_object() {
    let s = Stack::new(false, true);
    let v = s.open().unwrap();
    half_dead_objects(&v, 3);
    // Only the store has copies.
    drop(v);
    for p in s.packs.inner.list_packs().unwrap() {
        s.packs.inner.delete_pack_raw(p).unwrap();
    }
    let v = s.open().unwrap();
    let before = objects(&v);
    let remote = s.remote.as_ref().unwrap();
    let puts = remote.puts.load(Ordering::SeqCst);
    let (weak, done) = (Arc::downgrade(&v), AtomicBool::new(false));
    let seen = Arc::clone(&remote.puts);
    remote.hook.set(Some(Box::new(move || {
        // The upload has happened.
        if seen.load(Ordering::SeqCst) > puts && !done.swap(true, Ordering::SeqCst) {
            put(&weak.upgrade().unwrap(), "back", &noise(101, 12_000));
        }
    })));
    let r = v.run_gc(&eager()).unwrap();
    remote.hook.set(None);
    assert_eq!(r.remote_packs_compacted, 0, "{r:?}");
    assert_eq!(objects(&v), before);
    let there = remote.inner.list_objects("", None, 1000).unwrap();
    assert_eq!(there.len(), before.len(), "the new object is gone again");
    let back = v.lookup(&root(), ROOT, b"back").unwrap().ino;
    assert_eq!(
        v.read(&root(), back, 0, 12_000).unwrap(),
        noise(101, 12_000)
    );
    // The next pass copies it with the others.
    let r = v.run_gc(&eager()).unwrap();
    assert!(r.remote_packs_compacted > 0, "{r:?}");
    assert_eq!(
        v.read(&root(), back, 0, 12_000).unwrap(),
        noise(101, 12_000)
    );
    check_kept(&v, 3);
}

/// A read has looked up the object of a chunk; before it asks the store, a collection moves the
/// chunk to another object and deletes that one.
#[test]
fn a_read_from_the_store_follows_a_rewritten_object() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    half_dead_objects(&v, 3);
    drop(v);
    for p in s.packs.inner.list_packs().unwrap() {
        s.packs.inner.delete_pack_raw(p).unwrap();
    }
    let v = s.open().unwrap();
    let moved = Arc::new(AtomicUsize::new(0));
    let (weak, moved2) = (Arc::downgrade(&v), Arc::clone(&moved));
    let done = AtomicBool::new(false);
    let remote = s.remote.as_ref().unwrap();
    remote.hook.set(Some(Box::new(move || {
        if !done.swap(true, Ordering::SeqCst) {
            let r = weak.upgrade().unwrap().run_gc(&eager()).unwrap();
            moved2.store(r.remote_packs_compacted, Ordering::SeqCst);
        }
    })));
    check_kept(&v, 3);
    remote.hook.set(None);
    assert_eq!(moved.load(Ordering::SeqCst), 3);
}

/// A new object that no record can name any more is deleted, or each failed pass would leave one.
#[test]
fn an_object_that_was_not_recorded_is_deleted() {
    let mut s = Stack::new(true, true);
    let v = s.open().unwrap();
    half_dead_objects(&v, 3);
    let before = objects(&v);
    let remote = s.remote.as_ref().unwrap();
    // After the upload, the commit before the record fails.
    let puts = remote.puts.load(Ordering::SeqCst);
    let (weak, done) = (Arc::downgrade(&v), AtomicBool::new(false));
    let (seen, packs) = (Arc::clone(&remote.puts), s.packs.inner.clone());
    remote.hook.set(Some(Box::new(move || {
        if seen.load(Ordering::SeqCst) > puts && !done.swap(true, Ordering::SeqCst) {
            put(&weak.upgrade().unwrap(), "late", &noise(9, 3000));
            packs.fail_write_in(0).unwrap();
        }
    })));
    v.run_gc(&eager()).unwrap_err();
    remote.hook.set(None);
    assert_eq!(remote.puts.load(Ordering::SeqCst), puts + 1);
    let there = remote.inner.list_objects("", None, 1000).unwrap();
    assert_eq!(there.len(), before.len());
    drop(v);
    s.crash(false, &mut SeededRng::new(1));
    let v = s.open().unwrap();
    assert_eq!(objects(&v), before);
    assert_eq!(v.run_gc(&eager()).unwrap().remote_packs_compacted, 3);
    check_kept(&v, 3);
}

/// The upload itself refuses a pack with a damaged chunk, whoever asks for it: the hash of the
/// object would vouch for the damage.
#[test]
fn a_damaged_pack_is_not_uploaded() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    put(&v, "f", &noise(1, 3000));
    v.checkpoint().unwrap();
    let id = s.packs.inner.list_packs().unwrap()[0];
    let mut bytes = s.packs.inner.read_pack(id).unwrap();
    let rb = v.inner.data.remote_bridge().unwrap();
    bytes[200] ^= 1;
    let e = rb.upload_and_verify_pack(DATASET, id, &bytes).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt);
    let puts = || s.remote.as_ref().unwrap().puts.load(Ordering::SeqCst);
    assert_eq!(puts(), 0);
    bytes[200] ^= 1;
    rb.upload_and_verify_pack(DATASET, id, &bytes).unwrap();
    assert_eq!(puts(), 1);
}

/// Data written during an upload is not in it, so the drain must not count it as stored remotely.
#[test]
fn a_drain_covers_only_what_was_written_before_it() {
    let s = Stack::new(true, true);
    let v = s.open().unwrap();
    put(&v, "before", &noise(1, 3000));
    let start = v.last_lsn();
    // Also what comes while the drain's own checkpoint writes the data above to a pack.
    let (weak, done) = (Arc::downgrade(&v), AtomicBool::new(false));
    s.packs.hook.set(Some(Box::new(move || {
        if !done.swap(true, Ordering::SeqCst) {
            put(&weak.upgrade().unwrap(), "early", &noise(9, 3000));
        }
    })));
    let (weak, n) = (Arc::downgrade(&v), AtomicUsize::new(0));
    let remote = s.remote.as_ref().unwrap();
    remote.hook.set(Some(Box::new(move || {
        let v = weak.upgrade().unwrap();
        let i = n.fetch_add(1, Ordering::SeqCst);
        put(&v, &format!("during{i}"), &noise(10 + i as u64, 3000));
        v.checkpoint().unwrap();
    })));
    let drained = v.drain_remote().unwrap();
    remote.hook.set(None);
    s.packs.hook.set(None);
    assert_eq!(drained, start);
    assert!(v.last_lsn() > start);
    assert_eq!(v.drain_remote().unwrap(), v.drained_lsn().unwrap());
    store_is_complete(&s, &v, "second drain");
}

// ---------------------------------------------------------------------------------------------
// Randomised model.

#[derive(Default)]
struct World {
    files: BTreeMap<String, (InodeId, Vec<u8>)>,
    /// (pack, address, offset of the flipped byte)
    damage: Vec<(u64, nerofs_core::id::ChunkAddress, usize)>,
    log: Vec<String>,
    next: u64,
    concurrent: u64,
}
fn content(rng: &mut SeededRng, encrypted: bool) -> Vec<u8> {
    let r = rng.next_u64().unwrap();
    // Few contents, so that chunks come back.
    let kinds = if encrypted { 50 } else { 6 };
    let k = r % kinds;
    let len = [900, 5_000, 14_000, 40_000][(r >> 8) as usize % 4];
    let mut b = vec![0; len];
    SeededRng::new(k + 1000).fill_bytes(&mut b).unwrap();
    b
}
fn mutate(v: &V, w: &mut World, rng: &mut SeededRng, encrypted: bool) -> Result<()> {
    let p = root();
    let r = rng.next_u64().unwrap();
    let pick = |w: &World, r: u64| {
        w.files
            .keys()
            .nth((r >> 20) as usize % w.files.len().max(1))
            .cloned()
    };
    match r % 10 {
        0..=2 => {
            w.next += 1;
            let name = format!("f{}", w.next);
            let data = content(rng, encrypted);
            let f = v.create(&p, ROOT, name.as_bytes(), 0o644)?.ino;
            w.files.insert(name.clone(), (f, Vec::new()));
            v.write(&p, f, 0, &data, Durability::LocalDurable)?;
            w.log.push(format!("new {name} {}", data.len()));
            w.files.insert(name, (f, data));
        }
        3..=5 => {
            let Some(name) = pick(w, r) else {
                return Ok(());
            };
            let data = content(rng, encrypted);
            let at = [0, 0, 100, 5_000, 30_000][(r >> 40) as usize % 5];
            let (f, old) = w.files.get_mut(&name).unwrap();
            v.write(&p, *f, at as u64, &data, Durability::LocalDurable)?;
            w.log
                .push(format!("write {name} at {at} len {}", data.len()));
            old.resize(old.len().max(at + data.len()), 0);
            old[at..at + data.len()].copy_from_slice(&data);
        }
        6 => {
            let Some(name) = pick(w, r) else {
                return Ok(());
            };
            let (f, old) = w.files.get_mut(&name).unwrap();
            let size = (r >> 40) as usize % 50_000;
            v.setattr(
                &p,
                *f,
                SetAttr {
                    size: Some(size as u64),
                    ..SetAttr::default()
                },
            )?;
            w.log.push(format!("truncate {name} {size}"));
            old.resize(size, 0);
        }
        7 => {
            let Some(name) = pick(w, r) else {
                return Ok(());
            };
            let (f, old) = w.files.get_mut(&name).unwrap();
            let (at, len) = ((r >> 40) as usize % 40_000, 1 + (r >> 30) as usize % 9_000);
            v.punch_hole(&p, *f, at as u64, len as u64)?;
            w.log.push(format!("punch {name} {at} {len}"));
            let end = (at + len).min(old.len());
            if at < end {
                old[at..end].fill(0);
            }
        }
        _ => {
            if w.files.len() < 4 {
                return Ok(());
            }
            let Some(name) = pick(w, r) else {
                return Ok(());
            };
            v.unlink(&p, ROOT, name.as_bytes())?;
            w.log.push(format!("unlink {name}"));
            w.files.remove(&name);
        }
    }
    Ok(())
}
/// Every file reads as written; while something is damaged a read may fail, never lie.
fn check(v: &V, w: &World, may_fail: bool, ctx: &str) {
    for (name, (f, want)) in &w.files {
        let mut got = Vec::new();
        loop {
            match v.read(&root(), *f, got.len() as u64, 1 << 16) {
                Ok(b) if b.is_empty() => {
                    assert_eq!(got.len(), want.len(), "{ctx}: {name} length");
                    assert!(got == *want, "{ctx}: {name} wrong bytes");
                    break;
                }
                Ok(b) => got.extend(b),
                Err(e)
                    if may_fail
                        && matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::Unavailable) =>
                {
                    break;
                }
                Err(e) => panic!("{ctx}: {name}: {e}\n{}", w.log.join("\n")),
            }
        }
    }
}
fn heal(s: &Stack, w: &mut World) {
    for (pack, addr, at) in w.damage.drain(..) {
        if let Some((off, len)) = place(&s.packs.inner, pack, addr) {
            let b = s.packs.inner.read_pack(pack).unwrap();
            if chunk_address(&b[off..off + len]) != addr {
                s.packs.inner.corrupt_pack_byte(pack, at, 0x10).unwrap();
            }
        }
    }
}
/// Each live chunk has a copy in the store that verifies, and no chunk has two.
fn store_is_complete(s: &Stack, v: &V, ctx: &str) {
    let rb = v.inner.data.remote_bridge().unwrap();
    stored_once(v, ctx);
    for a in v.inner.data.live_chunk_addresses().unwrap() {
        let l = rb
            .catalog()
            .locate_chunk(a)
            .unwrap()
            .unwrap_or_else(|| panic!("{ctx}: not in catalog"));
        let env = s
            .remote
            .as_ref()
            .unwrap()
            .inner
            .get_range(
                &remote_object_key(DATASET, l.pack_id),
                l.offset,
                l.length as usize,
            )
            .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        assert_eq!(chunk_address(&env), a, "{ctx}: bad copy");
    }
}

#[derive(Default, Debug)]
struct Totals {
    concurrent: u64,
    crashes: u64,
    drains: u64,
    drain_err: u64,
    gcs: u64,
    gc_err: u64,
    swept: usize,
    compacted: usize,
    rswept: usize,
    orphans: usize,
    flips: u64,
    io_faults: u64,
}

fn run_model(seed: u64, encrypted: bool, steps: usize, t: &mut Totals) {
    let mut rng = SeededRng::new(0xA5A5_0000 + seed);
    let mut s = Stack::new(encrypted, true);
    let sim = s.remote.as_ref().unwrap().inner.clone();
    let world = Arc::new(Mutex::new(World::default()));
    let mut v = s.open().unwrap();
    let mut offline = false;
    for step in 0..steps {
        let r = rng.next_u64().unwrap();
        let ctx = format!("seed {seed} enc {encrypted} step {step}");
        let mut res: Result<()> = Ok(());
        if offline && r >> 60 < 5 {
            offline = false;
            sim.set_offline(false).unwrap();
        }
        s.clock.advance(Duration::from_millis(1100));
        match r % 100 {
            0..=44 => res = mutate(&v, &mut world.lock().unwrap(), &mut rng, encrypted),
            45..=59 => {
                world.lock().unwrap().log.push("checkpoint".into());
                res = v.checkpoint();
            }
            60..=84 => {
                // Drain or collect, with writers at the points where they can run.
                let weak = Arc::downgrade(&v);
                let w2 = Arc::clone(&world);
                let hr = Mutex::new(SeededRng::new(r));
                let cb = move || {
                    let mut hr = hr.lock().unwrap();
                    if !hr.next_u64().unwrap().is_multiple_of(6) {
                        return;
                    }
                    let Some(v) = weak.upgrade() else { return };
                    // Only where another thread could run.
                    if v.inner.mutation.try_lock().is_err()
                        || v.inner.applier.try_lock().is_err()
                        || v.inner.space.try_lock().is_err()
                    {
                        return;
                    }
                    let Ok(mut w) = w2.try_lock() else { return };
                    w.concurrent += 1;
                    w.log.push("  concurrent:".into());
                    let _ = mutate(&v, &mut w, &mut hr, encrypted);
                    if hr.next_u64().unwrap().is_multiple_of(2) {
                        let _ = v.checkpoint();
                    }
                };
                let cb = Arc::new(Mutex::new(cb));
                // Or a journal that fails in the middle: a crash between the steps.
                let cut = (r >> 50).is_multiple_of(4);
                if cut {
                    let n = (r >> 52) % 6;
                    if r >> 55 & 1 == 0 {
                        s.dir.fail_write_in(n).unwrap()
                    } else {
                        s.dir.fail_sync_in(n).unwrap()
                    }
                }
                for h in [&s.packs.hook, &s.remote.as_ref().unwrap().hook] {
                    let cb = Arc::clone(&cb);
                    if cut {
                        continue;
                    }
                    h.set(Some(Box::new(move || {
                        if let Ok(c) = cb.try_lock() {
                            c()
                        }
                    })));
                }
                if r % 100 < 70 {
                    t.drains += 1;
                    world.lock().unwrap().log.push("drain".into());
                    match v.drain_remote() {
                        Ok(_) => {}
                        Err(_) => t.drain_err += 1,
                    }
                } else {
                    t.gcs += 1;
                    world.lock().unwrap().log.push("gc".into());
                    s.clock.advance(Duration::from_secs(1));
                    match v.run_gc(&GcPolicy {
                        grace_period: Duration::from_secs((r >> 30) % 3),
                        compaction_dead_ratio_pct: 10 + ((r >> 34) % 60) as u8,
                        ..GcPolicy::default()
                    }) {
                        Ok(g) => {
                            t.swept += g.local_packs_swept;
                            t.compacted += g.compacted_packs_created;
                            t.rswept += g.remote_packs_swept;
                            t.orphans += g.remote_orphans_reclaimed;
                        }
                        Err(_) => t.gc_err += 1,
                    }
                }
                s.packs.hook.set(None);
                s.remote.as_ref().unwrap().hook.set(None);
                if cut {
                    t.crashes += 1;
                    let mut w = world.lock().unwrap();
                    w.log.push("crash inside".into());
                    drop(v);
                    s.crash(r >> 56 & 1 == 0, &mut rng);
                    v = s
                        .open()
                        .unwrap_or_else(|e| panic!("{ctx}: open: {e}\n{}", w.log.join("\n")));
                }
            }
            85..=88 => {
                // Rot in one chunk.
                let ids = s.packs.inner.list_packs().unwrap();
                if let Some(&pack) = ids.get((r >> 20) as usize % ids.len().max(1)) {
                    let b = s.packs.inner.read_pack(pack).unwrap();
                    let (_, _, idx) = verify_pack_bytes(&b, None).unwrap();
                    let (addr, sp) = idx.iter().nth((r >> 40) as usize % idx.len()).unwrap();
                    let mut w = world.lock().unwrap();
                    if !w.damage.iter().any(|d| d.0 == pack && d.1 == *addr) {
                        let at = sp.offset as usize + sp.length as usize / 2;
                        s.packs.inner.corrupt_pack_byte(pack, at, 0x10).unwrap();
                        w.log.push(format!("rot in pack {pack}"));
                        w.damage.push((pack, *addr, at));
                        t.flips += 1;
                    }
                }
            }
            89..=91 => {
                offline = !offline;
                sim.set_offline(offline).unwrap();
                s.clock.advance(Duration::from_secs(2));
            }
            92..=94 => {
                let f = [
                    RemoteFault::Timeout,
                    RemoteFault::LostAck,
                    RemoteFault::PartialUpload(300),
                ][(r >> 20) as usize % 3];
                sim.queue_put_fault(f).unwrap();
                s.clock.advance(Duration::from_secs(2));
            }
            95 => {
                t.io_faults += 1;
                s.packs.inner.fail_write_in((r >> 20) % 3).unwrap();
            }
            96 => {
                t.io_faults += 1;
                s.packs.inner.fail_sync_in((r >> 20) % 5).unwrap();
            }
            _ => {
                t.crashes += 1;
                world.lock().unwrap().log.push("crash".into());
                drop(v);
                s.crash(r >> 40 & 1 == 0, &mut rng);
                v = s.open().unwrap_or_else(|e| {
                    panic!("{ctx}: open: {e}\n{}", world.lock().unwrap().log.join("\n"))
                });
            }
        }
        if !v.failures().is_empty() {
            // Only an injected fault of the pack store may do that.
            t.crashes += 1;
            let mut w = world.lock().unwrap();
            w.log.push(format!("failed: {res:?}; crash"));
            drop(v);
            s.crash(r >> 41 & 1 == 0, &mut rng);
            v = s
                .open()
                .unwrap_or_else(|e| panic!("{ctx}: open: {e}\n{}", w.log.join("\n")));
            // The last change was not acknowledged: take what is there for its file.
            let names: Vec<String> = w.files.keys().cloned().collect();
            for n in names {
                if v.lookup(&root(), ROOT, n.as_bytes()).is_err() {
                    w.files.remove(&n);
                }
            }
        } else {
            res.unwrap_or_else(|e| panic!("{ctx}: {e}\n{}", world.lock().unwrap().log.join("\n")));
        }
        let w = world.lock().unwrap();
        if step % 5 == 0 {
            check(&v, &w, !w.damage.is_empty() || offline, &ctx);
        }
    }
    // Everything is repaired: all of it must be there.
    let mut w = world.lock().unwrap();
    t.concurrent += w.concurrent;
    sim.set_offline(false).unwrap();
    drop(v);
    s.crash(seed.is_multiple_of(2), &mut rng);
    let v = s.open().unwrap();
    s.clock.advance(Duration::from_secs(10));
    heal(&s, &mut w);
    let ctx = format!("seed {seed} enc {encrypted} end");
    check(&v, &w, false, &ctx);
    // Left-over queued put faults end some drains.
    let mut last = Ok(nerofs_core::id::Lsn::ZERO);
    for _ in 0..200 {
        s.clock.advance(Duration::from_secs(2));
        last = v.drain_remote();
        if last.is_ok() {
            break;
        }
    }
    last.unwrap_or_else(|e| panic!("{ctx}: drain: {e}"));
    store_is_complete(&s, &v, &ctx);
    for _ in 0..3 {
        s.clock.advance(Duration::from_secs(10));
        let mut last = Ok(());
        for _ in 0..200 {
            s.clock.advance(Duration::from_secs(10));
            last = v.run_gc(&eager()).map(|_| ());
            if last.is_ok() {
                break;
            }
        }
        last.unwrap_or_else(|e| panic!("{ctx}: gc: {e}"));
    }
    check(&v, &w, false, &format!("{ctx} after gc"));
    store_is_complete(&s, &v, &format!("{ctx} after gc"));
    // Nothing dead is left behind for good.
    let live = v.inner.data.live_chunk_addresses().unwrap();
    for p in v.inner.data.local_pack_summaries().unwrap() {
        assert!(
            p.chunks.iter().any(|(a, _)| live.contains(a)),
            "{ctx}: dead pack {} stays",
            p.pack_id
        );
    }
    let known: BTreeSet<u64> = v
        .inner
        .data
        .remote_bridge()
        .unwrap()
        .catalog()
        .pack_ids()
        .unwrap()
        .into_iter()
        .collect();
    let there = sim.list_objects("", None, 100_000).unwrap();
    assert_eq!(
        there.len(),
        known.len(),
        "{ctx}: objects in the store and in the catalog"
    );
    drop(v);
    // Total loss of the local packs.
    for p in s.packs.inner.list_packs().unwrap() {
        s.packs.inner.delete_pack_raw(p).unwrap();
    }
    let v = s.open().unwrap();
    check(&v, &w, false, &format!("{ctx} from the store"));
}

#[test]
fn random_work_loses_nothing_and_leaves_nothing_behind() {
    let n: u64 = std::env::var("NEROFS_TIER_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(40);
    let from: u64 = std::env::var("NEROFS_TIER_FROM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut t = Totals::default();
    let mut bad = Vec::new();
    for seed in from..from + n {
        for enc in [false, true] {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_model(seed, enc, 120, &mut t)
            }));
            if r.is_err() {
                bad.push((seed, enc));
            }
        }
    }
    assert!(bad.is_empty());
}
