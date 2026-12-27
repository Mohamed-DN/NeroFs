// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `T-C4`, `erase_crash_matrix`: the process dies inside each step of an erase, at any access to the
//! journal, the metadata engine, the packs, the key store or its holder. Once each step is a call of its
//! own, and once a single call takes them all, as in production. The purge comes with the deletion of the
//! keys. Half of the runs count usage, and most have snapshots.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nerofs_core::crypto::DomainKeyStore;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId, KeyEpoch, Lsn};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::ManualClock;
use nerofs_core::{ErrorKind, Result};
use nerofs_journal::sim::{CrashMode, SimDir};
use nerofs_metadata::erase::EraseState;
use nerofs_metadata::mem::MemEngine;
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject, SimObjectCrashMode};

use super::crash::{AmidRead, Countdown, CrashDir, CrashEngine, Io};
use super::sim_keys::SimKeys;
use super::wp25d::envelope_keys;
use super::wp25d_domains::{admin, root};
use super::wp25d_purge::{assert_no_rows, gc_everything};
use super::{DATASET, clock, dyn_clock, env_count, manual_options};
use crate::data_object::ObjectData;
use crate::vfs::{EraseGap, EraseOptions, RestoreOptions, Vfs, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;
const DELAY: Duration = Duration::from_secs(3600);

/// `SimObject` behind the countdown.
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
        let bytes = self.inner.read_pack_range(pack_id, offset, len);
        let amid = self.cd.amid_reads.lock().unwrap().take();
        if let Some(AmidRead(call)) = amid {
            call();
        }
        bytes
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

type CrashVfs = Vfs<CrashEngine, CrashDir, ObjectData<CrashPacks>>;

/// The steps of an erase, each with the state that it leads to.
const STEPS: [EraseState; 4] = [
    EraseState::Requested,
    EraseState::Sealed,
    EraseState::KeysDeleted,
    EraseState::Destroyed,
];

struct Matrix {
    engine: Arc<CrashEngine>,
    dir: SimDir,
    packs: SimObject,
    clock: Arc<ManualClock>,
    keys: SimKeys,
    cd: Arc<Countdown>,
    /// From the deletion of the keys to the roll.
    window: Duration,
}

/// A dataset with a protected tree, something nested in it, and files that must survive.
struct Tree {
    domain: DomainId,
    nested: DomainId,
    secret: Vec<Planted>,
    public: Vec<Planted>,
    /// Each snapshot with the number of files of either kind that it has.
    snapshots: Vec<(u64, usize, usize)>,
}

struct Planted {
    dir: InodeId,
    name: String,
    ino: InodeId,
    body: Vec<u8>,
}

impl Matrix {
    fn new(seed: u64, window: Duration) -> Self {
        let cd = Arc::new(Countdown::default());
        let keys = SimKeys::new(seed);
        keys.set_power(Arc::clone(&cd));
        Self {
            engine: Arc::new(CrashEngine::new(MemEngine::new(), Arc::clone(&cd))),
            dir: SimDir::new(),
            packs: SimObject::new(),
            clock: clock(),
            keys,
            cd,
            window,
        }
    }

    fn open(&self) -> Result<CrashVfs> {
        let crypto = self.keys.crypto();
        let packs = CrashPacks {
            inner: self.packs.clone(),
            cd: Arc::clone(&self.cd),
        };
        let tier = LocalTier::open(packs, DATASET, 16 << 20, 64 << 10)?;
        let policy = ChunkPolicy::TestSmallFastCdc;
        let data = ObjectData::new(tier, DATASET, Some(Arc::clone(&crypto)), policy, 1 << 30);
        let options = VfsOptions {
            crypto: Some(crypto),
            key_store: Some(self.keys.handle()),
            key_roll_window: self.window,
            ..manual_options()
        };
        Vfs::open(
            Arc::clone(&self.engine),
            CrashDir::new(self.dir.clone(), Arc::clone(&self.cd)),
            Arc::new(data),
            DATASET,
            dyn_clock(&self.clock),
            options,
        )
    }

    fn crash(&mut self, rng: &mut SeededRng) {
        self.cd.disarm();
        let engine = self.engine.inner.crash(rng).unwrap();
        self.engine = Arc::new(CrashEngine::new(engine, Arc::clone(&self.cd)));
        let (journal, packs) = if rng.next_u64().unwrap().is_multiple_of(2) {
            (CrashMode::PowerLoss, SimObjectCrashMode::PowerLoss)
        } else {
            (CrashMode::ProcessKill, SimObjectCrashMode::ProcessKill)
        };
        self.dir.crash(journal, rng).unwrap();
        self.packs.crash(packs).unwrap();
        self.keys.restart();
    }
}

fn body(rng: &mut SeededRng, tag: &str) -> Vec<u8> {
    let len = usize::try_from(rng.next_u64().unwrap() % 20_000).unwrap() + 1;
    tag.bytes().cycle().take(len).collect()
}

/// Files with their content acknowledged as durable, some of it carved and some only in the journal.
fn plant(v: &CrashVfs, rng: &mut SeededRng) -> Tree {
    let p = root();
    let maybe_checkpoint = |rng: &mut SeededRng| {
        if rng.next_u64().unwrap().is_multiple_of(3) {
            v.checkpoint().unwrap();
        }
    };
    let mkdir = |parent, name: &[u8]| v.mkdir(&p, parent, name, 0o700).unwrap().ino;
    let file = |dir, name: &str, body: Vec<u8>| {
        let ino = v.create(&p, dir, name.as_bytes(), 0o600).unwrap().ino;
        v.write(&p, ino, 0, &body, Durability::LocalDurable)
            .unwrap();
        Planted {
            dir,
            name: name.to_owned(),
            ino,
            body,
        }
    };
    if rng.next_u64().unwrap().is_multiple_of(2) {
        v.set_quota_accounting(true).unwrap();
    }
    let dir = mkdir(ROOT, b"secret");
    let mut snapshots = Vec::new();
    let mut maybe_snapshot = |rng: &mut SeededRng, secret: usize, public: usize| {
        if rng.next_u64().unwrap().is_multiple_of(2) {
            let id = v
                .create_snapshot(&format!("s{}", v.last_lsn().get()))
                .unwrap()
                .snapshot_id;
            snapshots.push((id, secret, public));
        }
    };
    // The root of the domain is an ordinary directory in this one.
    maybe_snapshot(rng, 0, 0);
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    let sub = mkdir(dir, b"sub");
    let nested = v.set_directory_domain(&admin(), sub).unwrap();
    let other = mkdir(ROOT, b"other");
    v.set_directory_domain(&admin(), other).unwrap();
    let (mut secret, mut public) = (Vec::new(), Vec::new());
    for i in 0..1 + rng.next_u64().unwrap() % 3 {
        let name = format!("f{i}");
        secret.push(file(dir, &name, body(rng, "secret ")));
        maybe_checkpoint(rng);
        secret.push(file(sub, &name, body(rng, "deeper secret ")));
        public.push(file(ROOT, &name, body(rng, "public ")));
        maybe_checkpoint(rng);
        public.push(file(other, &name, body(rng, "someone else's ")));
        maybe_snapshot(rng, secret.len(), public.len());
        // Only snapshots have these from now on.
        for (dir, prefix) in [(dir, "gone"), (other, "past")] {
            let past = file(dir, &format!("{prefix}{i}"), body(rng, "past "));
            maybe_checkpoint(rng);
            maybe_snapshot(rng, secret.len(), public.len());
            v.unlink(&p, dir, past.name.as_bytes()).unwrap();
        }
    }
    // Not carved yet, so the checkpoint before the deletion of the keys has something to store.
    public.push(file(ROOT, "last", body(rng, "last ")));
    v.sync().unwrap();
    Tree {
        domain,
        nested,
        secret,
        public,
        snapshots,
    }
}

/// Takes the erase to `target` from the state before it.
fn step(m: &Matrix, v: &CrashVfs, t: &Tree, target: EraseState) -> Result<()> {
    let state = |v: &CrashVfs| v.list_erases().unwrap()[0].state;
    match target {
        EraseState::Requested => {
            let delay = EraseOptions { delay: DELAY };
            v.request_erase(&admin(), t.domain, delay).map(drop)
        }
        EraseState::Sealed => {
            m.clock.advance(DELAY);
            let id = v.list_erases()?[0].id;
            v.seal_erase(id).map(drop)
        }
        _ => {
            if target == EraseState::Destroyed {
                m.clock.advance(DELAY);
            }
            let progress = v.advance_erases()?;
            match progress.failed.into_iter().next() {
                Some(f) => Err(nerofs_core::Error::new(f.kind, f.message)),
                None => {
                    assert_eq!(state(v), target);
                    Ok(())
                }
            }
        }
    }
}

/// What must hold in every state, at any time.
fn check(m: &Matrix, v: &CrashVfs, t: &Tree) -> Option<EraseState> {
    let p = root();
    for f in &t.public {
        assert_eq!(v.read(&p, f.ino, 0, 1 << 20).unwrap(), f.body);
        let found = v.lookup(&p, f.dir, f.name.as_bytes()).unwrap();
        assert_eq!(found.ino, f.ino);
    }
    let job = v.list_erases().unwrap().pop();
    let state = job.as_ref().map(|job| job.state);
    let sealed = state.is_some_and(|s| s >= EraseState::Sealed);
    for f in &t.secret {
        match v.read(&p, f.ino, 0, 1 << 20) {
            Ok(read) => assert!(!sealed && read == f.body),
            Err(e) => assert!(sealed && e.kind() == ErrorKind::Stale, "{e}"),
        }
    }
    for (id, secret, public) in &t.snapshots {
        let view = v.snapshot_view(*id).unwrap();
        for f in &t.public[..*public] {
            assert_eq!(view.read(&p, f.ino, 0, 1 << 20).unwrap(), f.body);
        }
        for f in &t.secret[..*secret] {
            match view.read(&p, f.ino, 0, 1 << 20) {
                Ok(read) => assert!(!sealed && read == f.body),
                Err(e) => assert!(sealed && e.kind() == ErrorKind::Stale, "{e}"),
            }
        }
        let report = v.verify_snapshot(*id, false).unwrap();
        assert!(report.is_clean(), "{:?}: {report:?}", v.list_erases());
    }
    let crypto = v.inner.crypto.as_ref().unwrap();
    let deleted = state.is_some_and(|s| s >= EraseState::KeysDeleted);
    for d in [t.domain, t.nested] {
        let live = m.keys.live_domains().iter().any(|(id, _)| *id == d);
        assert!(sealed || live, "a key went before the seal");
        if deleted {
            assert!(!live && crypto.domain_subkeys(d, KeyEpoch::INITIAL).is_err());
        }
    }
    if let Some(job) = &job
        && state == Some(EraseState::Destroyed)
    {
        let last = m.keys.tombstones().iter().map(|t| t.wek_epoch).max();
        assert!(last.unwrap() < m.keys.current_epoch());
        assert_eq!(m.keys.outstanding(), 0, "claimed too early");
        assert_eq!(job.domains.len(), 2);
    }
    state
}

/// Goes on after the crash as a server and its administrator would, until nothing is left to do.
fn finish(m: &Matrix, v: &CrashVfs, t: &Tree) {
    if v.list_erases().unwrap().is_empty() {
        let delay = EraseOptions { delay: DELAY };
        v.request_erase(&admin(), t.domain, delay).unwrap();
    }
    let mut id = Lsn::ZERO;
    for _ in 0..8 {
        m.clock.advance(DELAY);
        v.advance_erases().unwrap();
        check(m, v, t);
        id = v.list_erases().unwrap()[0].id;
        let gaps = v.erase_receipt(id).unwrap().gaps;
        if gaps.is_empty() {
            break;
        }
        if gaps
            .iter()
            .any(|g| matches!(g, EraseGap::InterruptedRolls(_)))
        {
            v.confirm_live_key_store(&admin()).unwrap();
        }
    }
    assert_eq!(v.erase_receipt(id).unwrap().gaps, []);
    assert_eq!(check(m, v, t), Some(EraseState::Destroyed));
    let progress = v.advance_erases().unwrap();
    assert!(progress.moved.is_empty() && progress.failed.is_empty());
    if v.quota_accounting() {
        assert_eq!(v.verify_quotas().unwrap(), []);
    }
    v.checkpoint().unwrap();
    let erased = [t.domain, t.nested];
    assert_no_rows(&m.engine.inner, &m.keys, &erased);
    // The first pass compacts, and the second one drops what that left.
    v.run_gc(&gc_everything()).unwrap();
    v.run_gc(&gc_everything()).unwrap();
    for pack in m.packs.list_packs().unwrap() {
        let keys = envelope_keys(&m.packs.read_pack(pack).unwrap());
        assert!(keys.iter().all(|(d, _)| !erased.contains(d)), "pack {pack}");
    }
    check(m, v, t);
}

/// Where a crash landed. `None` is one after the last access.
type Hits = BTreeMap<Option<Io>, u64>;

/// One run: everything before `target` succeeds, then the process dies at the `n`-th access of that
/// step, or right after it if there are fewer. Without `n` it only counts the accesses.
fn run(seed: u64, target: EraseState, n: Option<u64>, hits: &mut Hits) -> u64 {
    // The roll is a step of its own.
    let mut m = Matrix::new(seed, DELAY);
    let mut rng = SeededRng::new(seed);
    let v = m.open().unwrap();
    let t = plant(&v, &mut rng);
    let mut before = None;
    for state in STEPS.into_iter().take_while(|s| *s != target) {
        step(&m, &v, &t, state).unwrap();
        before = Some(state);
        assert_eq!(check(&m, &v, &t), before);
    }
    let calls = m.cd.calls();
    let Some(n) = n else {
        step(&m, &v, &t, target).unwrap();
        return m.cd.calls() - calls;
    };
    m.cd.arm(n, None);
    let done = step(&m, &v, &t, target);
    assert!(done.is_ok() || m.cd.fired(), "{done:?}");
    *hits.entry(m.cd.fired_io()).or_default() += 1;
    drop(v);
    let mut rng = SeededRng::new(seed ^ n);
    m.crash(&mut rng);

    // Every other time the process dies again while it opens.
    if rng.next_u64().unwrap().is_multiple_of(2) {
        m.cd.arm(1 + rng.next_u64().unwrap() % 12, None);
        drop(m.open());
        m.crash(&mut rng);
    }
    let v = m.open().unwrap();
    let after = check(&m, &v, &t);
    let allowed = [before, Some(target)];
    assert!(allowed.contains(&after), "{before:?} -> {after:?}");
    assert!(done.is_err() || after == Some(target), "forgot {target:?}");
    finish(&m, &v, &t);
    end(&m, v, &t);
    n
}

/// The finished erase is still there after a restart.
fn end(m: &Matrix, v: CrashVfs, t: &Tree) {
    v.close().unwrap();
    let v = m.open().unwrap();
    assert_eq!(check(m, &v, t), Some(EraseState::Destroyed));
    v.close().unwrap();
}

/// Goes back to a snapshot and dies at the `n`-th access. The next open completes the restore or finds
/// that it never began, and what was erased is not back either way.
fn restore_and_crash(m: &mut Matrix, t: &Tree, rng: &mut SeededRng, hits: &mut Hits) {
    let Some(&(id, secret, public)) = t.snapshots.last() else {
        return;
    };
    let v = m.open().unwrap();
    m.cd.arm(1 + rng.next_u64().unwrap() % 20, None);
    let done = v.restore_snapshot(id, RestoreOptions::default());
    *hits.entry(m.cd.fired_io()).or_default() += 1;
    if let Ok(report) = &done {
        assert_eq!(report.erased.len(), usize::from(secret > 0));
    }
    let done = done.is_ok();
    m.crash(rng);
    if rng.next_u64().unwrap().is_multiple_of(2) {
        m.cd.arm(1 + rng.next_u64().unwrap() % 12, None);
        drop(m.open());
        m.crash(rng);
    }
    let v = m.open().unwrap();
    let p = root();
    let back = v.lookup(&p, ROOT, b"last").is_err();
    assert!(back || !done, "the restore was forgotten");
    let count = if back { public } else { t.public.len() };
    for (i, f) in t.public.iter().enumerate() {
        let read = v.read(&p, f.ino, 0, 1 << 20);
        assert_eq!(read.ok().as_ref(), (i < count).then_some(&f.body));
    }
    // Only the ordinary directory from before the domain can be back.
    let plain = v.lookup(&p, ROOT, b"secret").map(|a| a.ino).ok();
    assert_eq!(plain.is_some(), back && secret == 0);
    let page = v.readdir(&p, ROOT, 0, 0, 100).unwrap();
    let attr = v.getattr(ROOT).unwrap();
    assert_eq!(attr.size, page.entries.len() as u64);
    v.checkpoint().unwrap();
    assert_no_rows(&m.engine.inner, &m.keys, &[t.domain, t.nested]);
    if v.quota_accounting() {
        assert_eq!(v.verify_quotas().unwrap(), []);
    }
    v.close().unwrap();
}

/// One run in which a single call takes the requested erase to its end, as with the default options.
/// The process dies at the `n`-th access, and then up to three times more while it opens and goes on.
/// Without `n` it only counts the accesses.
fn run_whole(seed: u64, n: Option<u64>, [hits, later, restores]: &mut [Hits; 3]) -> u64 {
    let mut m = Matrix::new(seed, Duration::ZERO);
    let mut rng = SeededRng::new(seed);
    let v = m.open().unwrap();
    let t = plant(&v, &mut rng);
    step(&m, &v, &t, EraseState::Requested).unwrap();
    m.clock.advance(DELAY);
    let calls = m.cd.calls();
    let Some(n) = n else {
        v.advance_erases().unwrap();
        assert_eq!(check(&m, &v, &t), Some(EraseState::Destroyed));
        return m.cd.calls() - calls;
    };
    m.cd.arm(n, None);
    let done = v.advance_erases();
    *hits.entry(m.cd.fired_io()).or_default() += 1;
    let mut reached = Some(EraseState::Requested);
    let reported = done.iter().flat_map(|p| &p.moved).map(|job| job.state);
    reached = reached.max(reported.max());
    assert!(m.cd.fired() || reached == Some(EraseState::Destroyed));
    drop(v);
    let mut rng = SeededRng::new(seed ^ n);
    m.crash(&mut rng);

    for _ in 0..rng.next_u64().unwrap() % 4 {
        m.cd.arm(1 + rng.next_u64().unwrap() % 40, None);
        if let Ok(v) = m.open() {
            m.clock.advance(DELAY);
            let done = v.advance_erases();
            let reported = done.iter().flat_map(|p| &p.moved).map(|job| job.state);
            reached = reached.max(reported.max());
            if !m.keys.interrupted_epochs().is_empty() {
                let _ = v.confirm_live_key_store(&admin());
            }
        }
        *later.entry(m.cd.fired_io()).or_default() += 1;
        m.crash(&mut rng);
    }
    let v = m.open().unwrap();
    let after = check(&m, &v, &t);
    assert!(after >= reached, "forgot {reached:?}, is at {after:?}");
    finish(&m, &v, &t);
    end(&m, v, &t);
    restore_and_crash(&mut m, &t, &mut rng, restores);
    n
}

/// Every kind of access in `kinds` was the last one often enough, so the runs crashed where they claim.
fn covered(what: &str, seeds: u64, hits: &Hits, kinds: &[Io]) {
    println!("{what}: {seeds} seeds, last access {hits:?}");
    for io in kinds {
        let count = hits.get(&Some(*io)).copied().unwrap_or(0);
        assert!(seeds < 200 || count >= seeds / 50, "{what}: {io:?} {count}");
    }
}

fn crash_point(seed: u64, calls: u64) -> u64 {
    1 + SeededRng::new(!seed).next_u64().unwrap() % (calls + 1)
}

#[test]
fn erase_crash_matrix() {
    let seeds = env_count("NEROFS_ERASE_CRASH_SEEDS", 200);
    let all = [Io::Journal, Io::Engine, Io::Data, Io::Keys];
    for (i, target) in STEPS.into_iter().enumerate() {
        let mut hits = Hits::new();
        for case in 0..seeds {
            let seed = 0x25D_C400_0000 + ((i as u64) << 20) + case;
            let calls = run(seed, target, None, &mut hits);
            run(seed, target, Some(crash_point(seed, calls)), &mut hits);
        }
        // With the manual applier only the checkpoint before a deletion touches the engine and the packs.
        let kinds = match target {
            EraseState::KeysDeleted => &all[..],
            EraseState::Destroyed => &[Io::Journal, Io::Keys],
            _ => &[Io::Journal],
        };
        covered(&format!("{target:?}"), seeds, &hits, kinds);
    }
}

#[test]
fn erase_crash_matrix_in_one_call() {
    let seeds = env_count("NEROFS_ERASE_CRASH_SEEDS", 200);
    let all = [Io::Journal, Io::Engine, Io::Data, Io::Keys];
    let mut hits = [Hits::new(), Hits::new(), Hits::new()];
    for case in 0..seeds {
        let seed = 0x25D_C480_0000 + case;
        let calls = run_whole(seed, None, &mut hits);
        run_whole(seed, Some(crash_point(seed, calls)), &mut hits);
    }
    let [first, later, restores] = &hits;
    covered("one call", seeds, first, &all);
    covered("after the first crash", seeds, later, &all);
    let kinds = [Io::Journal, Io::Engine];
    covered("in a restore afterwards", seeds, restores, &kinds);
}

/// The process dies at every access while a directory becomes a domain, and then at every access while
/// the key that this may leave behind is deleted. A key is never missing, one left over is found and can
/// go, and the directory can be protected in the end.
#[test]
fn a_new_domain_survives_a_crash() {
    let p = root();
    let mut unused_seen = 0;
    let mut deleting = Hits::new();
    let mut creating = Hits::new();
    for seed in 0..env_count("NEROFS_ERASE_CRASH_SEEDS", 200) {
        let mut m = Matrix::new(0x25D_C500_0000 + seed, DELAY);
        let mut rng = SeededRng::new(seed);
        let v = m.open().unwrap();
        let dir = v.mkdir(&p, ROOT, b"d", 0o700).unwrap().ino;
        let kept = v.create(&p, ROOT, b"kept", 0o600).unwrap().ino;
        v.write(&p, kept, 0, b"kept", Durability::LocalDurable)
            .unwrap();
        m.cd.arm(1 + seed % 6, None);
        let done = v.set_directory_domain(&admin(), dir);
        assert!(done.is_ok() || m.cd.fired(), "{done:?}");
        *creating.entry(m.cd.fired_io()).or_default() += 1;
        drop(v);
        m.crash(&mut rng);

        let domain_of_dir = |v: &CrashVfs| {
            let known: Vec<_> = v.list_domains().unwrap().iter().map(|d| d.id).collect();
            let live: Vec<_> = m.keys.live_domains().iter().map(|(d, _)| *d).collect();
            assert!(known.iter().all(|d| live.contains(d)), "a key is missing");
            assert_eq!(v.read(&p, kept, 0, 9).unwrap(), b"kept");
            known.into_iter().find(|d| *d != super::sim_keys::DEFAULT)
        };
        let v = m.open().unwrap();
        let found = domain_of_dir(&v);
        if let Ok(domain) = done {
            assert_eq!(found, Some(domain), "an acknowledged domain was forgotten");
        }
        let unused = v.unused_keys().unwrap();
        assert!(unused.len() <= usize::from(found.is_none()), "{unused:?}");
        let v = if let Some(&unused) = unused.first() {
            unused_seen += 1;
            m.cd.arm(1 + (seed / 6) % 3, None);
            let gone = v.delete_unused_key(&admin(), unused);
            *deleting.entry(m.cd.fired_io()).or_default() += 1;
            drop(v);
            m.cd.disarm();
            m.keys.restart();
            let v = m.open().unwrap();
            assert_eq!(domain_of_dir(&v), None);
            let left = v.unused_keys().unwrap();
            assert!(gone.is_err() || left.is_empty(), "the key is back");
            for key in left {
                v.delete_unused_key(&admin(), key).unwrap();
            }
            v
        } else {
            v
        };
        assert_eq!(v.unused_keys().unwrap(), []);
        let domain = match found {
            Some(domain) => domain,
            None => v.set_directory_domain(&admin(), dir).unwrap(),
        };
        let f = v.create(&p, dir, b"f", 0o600).unwrap().ino;
        v.write(&p, f, 0, b"secret", Durability::LocalDurable)
            .unwrap();
        v.close().unwrap();
        let v = m.open().unwrap();
        assert_eq!(domain_of_dir(&v), Some(domain));
        assert_eq!(v.read(&p, f, 0, 9).unwrap(), b"secret");
        v.close().unwrap();
    }
    println!("creating {creating:?}, deleting {deleting:?}, unused keys {unused_seen}");
    assert!(unused_seen > 20);
    for hits in [&creating, &deleting] {
        assert!(hits.contains_key(&Some(Io::Keys)) && hits.contains_key(&None));
    }
    assert!(creating.contains_key(&Some(Io::Journal)));
}

/// Reads do not hold the overlay while they wait for the disk, so a seal does not wait for them. Once it is
/// over none may give out what it was reading, with or without pending changes to the file.
#[test]
fn a_read_that_a_seal_overtakes_gives_nothing() {
    for (pending, deleted) in [(false, false), (true, false), (false, true), (true, true)] {
        let m = Matrix::new(0x25D_0930, Duration::ZERO);
        let v = Arc::new(m.open().unwrap());
        let p = root();
        let dir = v.mkdir(&p, ROOT, b"secret", 0o700).unwrap().ino;
        let domain = v.set_directory_domain(&admin(), dir).unwrap();
        let file = v.create(&p, dir, b"f", 0o600).unwrap().ino;
        let write = |offset, data: &[u8]| {
            v.write(&p, file, offset, data, Durability::LocalDurable)
                .unwrap();
        };
        write(0, b"the secret");
        v.checkpoint().unwrap();
        if pending {
            write(4, b"SECRET");
        }
        let now = EraseOptions {
            delay: Duration::ZERO,
        };
        let job = v.request_erase(&admin(), domain, now).unwrap();

        let (other, ran) = (Arc::clone(&v), Arc::new(AtomicBool::new(false)));
        let seen = Arc::clone(&ran);
        let call = move || {
            other.seal_erase(job.id).unwrap();
            if deleted {
                let moved = other.advance_erases().unwrap().moved;
                assert_ne!(moved[0].state, EraseState::Sealed);
            }
            seen.store(true, Ordering::SeqCst);
        };
        *m.cd.amid_reads.lock().unwrap() = Some(AmidRead(Arc::new(call)));
        let got = v.read(&p, file, 0, 99);
        let case = format!("pending {pending}, keys deleted {deleted}");
        assert!(ran.load(Ordering::SeqCst), "{case}: read from a cache");
        assert_eq!(got.unwrap_err().kind(), ErrorKind::Stale, "{case}");
        assert!(v.failures().is_empty(), "{case}");
    }
}
