// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Tests of images of a running dataset (`plan/phase-3/WP-3-LIVE-BACKUP.md` §7). An image is always a
//! dataset on real files, opened as the server opens one; what it is made from is simulated where the
//! test cuts the power.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::ThreadId;
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::format::FormatStamp;
use nerofs_core::id::{InodeId, Lsn};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::SystemClock;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::{FsDir, JournalDir};
use nerofs_journal::sim::SimDir;
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::engine::{Commit, MetadataEngine, WriteTxn};
use nerofs_metadata::erase::EraseState;
use nerofs_metadata::mem::{MemEngine, MemRead, MemWrite};
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_metadata::scrub_rows::ScrubTarget;
use nerofs_metadata::snapshot::{SnapshotRecord, SnapshotState};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::damage::RawDamage;
use nerofs_storage::object::remote::SimRemote;
use nerofs_storage::object::remote_tier::{RemoteBridge, RemoteTierConfig};
use nerofs_storage::object::tier::{FsPackBackend, LocalTier, PackBackend};

use super::object::{ObjStack, ObjVfs, make_crypto};
use super::wp25c::gc_now;
use super::wp25d_domains::{Setup, admin, mkdir, put_file};
use super::wp25d_erase::{open_handle, tree};
use super::wp25d_purge::{ino_of, inode_rows};
use super::{
    DATASET, State, clock, dyn_clock, engine_counts, env_count, kind, manual_options, model_state,
    root, run_vfs, vfs_state,
};
use crate::data::{DataStore, SimData};
use crate::data_object::ObjectData;
use crate::model::{self, Model, Outcome};
use crate::vfs::image::{ImageDirs, ImageMade};
use crate::vfs::scrub::ScrubPolicy;
use crate::vfs::{ApplierMode, EraseOptions, FileType, Vfs, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;

/// A dataset on real files.
pub(super) type FileVfs = Vfs<BatchEngine<RedbBackend>, FsDir, ObjectData<FsPackBackend>>;

/// Room for one dataset on real files.
pub(super) struct Place {
    root: tempfile::TempDir,
}

impl Place {
    pub(super) fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        for name in ["metadata", "journal", "packs"] {
            std::fs::create_dir(root.path().join(name)).unwrap();
        }
        Self { root }
    }

    fn at(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn try_open(&self, options: VfsOptions, remote: Option<SimRemote>) -> Result<FileVfs> {
        let engine = Arc::new(redb_engine::open(&self.at("metadata"))?);
        self.open_on(engine, options, remote)
    }

    fn open_on<E: MetadataEngine + 'static>(
        &self,
        engine: Arc<E>,
        options: VfsOptions,
        remote: Option<SimRemote>,
    ) -> Result<Vfs<E, FsDir, ObjectData<FsPackBackend>>> {
        let packs = FsPackBackend::open(self.at("packs"))?;
        let tier = LocalTier::open(packs, DATASET, 64 << 20, 64 << 10)?;
        let policy = ChunkPolicy::TestSmallFastCdc;
        let crypto = options.crypto.clone();
        let mut data = ObjectData::new(tier, DATASET, crypto, policy, 1 << 30);
        if let Some(remote) = remote {
            let clock = dyn_clock(&clock());
            let bridge = RemoteBridge::new(Arc::new(remote), clock, RemoteTierConfig::default());
            data = data.with_remote(Arc::new(bridge));
        }
        Vfs::open(
            engine,
            FsDir::new(self.at("journal"))?,
            Arc::new(data),
            DATASET,
            Arc::new(SystemClock::new()),
            options,
        )
    }

    /// Opens an image: whatever is missing in it is an error and never a new dataset.
    pub(super) fn open(&self, options: VfsOptions) -> FileVfs {
        let options = VfsOptions {
            allow_create: false,
            ..options
        };
        self.try_open(options, None).unwrap()
    }

    /// The names and the size of the files in one of the directories.
    fn files(&self, name: &str) -> (Vec<String>, u64) {
        let (mut names, mut bytes) = (Vec::new(), 0);
        for entry in std::fs::read_dir(self.at(name)).unwrap() {
            let entry = entry.unwrap();
            names.push(entry.file_name().into_string().unwrap());
            bytes += entry.metadata().unwrap().len();
        }
        names.sort();
        (names, bytes)
    }
}

pub(super) fn make<E, D, S>(
    v: &Vfs<E, D, S>,
    to: &Place,
    go_on: &dyn Fn() -> Result<()>,
) -> Result<ImageMade>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let (metadata, journal, packs) = (to.at("metadata"), to.at("journal"), to.at("packs"));
    let to = ImageDirs {
        metadata: &metadata,
        journal: &journal,
        packs: &packs,
    };
    v.make_image(&to, go_on)
}

/// A finished image of `v`, which nothing else uses meanwhile.
fn image_of(v: &ObjVfs) -> (Place, ImageMade) {
    let to = Place::new();
    let made = make(v, &to, &|| Ok(())).unwrap();
    (to, made)
}

/// The files of an image are what its maker says, and there is nothing else.
pub(super) fn assert_files(to: &Place, made: &ImageMade) {
    let (packs, pack_bytes) = to.files("packs");
    assert_eq!(
        (packs.len() as u64, pack_bytes),
        (made.packs, made.pack_bytes)
    );
    assert!(packs.iter().all(|n| n.ends_with(".nfpk")), "{packs:?}");
    let metadata = (vec!["metadata.redb".to_owned()], made.metadata_bytes);
    assert_eq!(to.files("metadata"), metadata);
    let (journal, _) = to.files("journal");
    assert_eq!(journal, [format!("{:020}.nerojrnl", made.lsn + 1)]);
}

/// What the dataset shows, and each of its snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Moment {
    now: State,
    snapshots: BTreeMap<u64, State>,
}

fn moment<E, D, S>(v: &Vfs<E, D, S>) -> Moment
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let live = v.list_snapshots().unwrap().into_iter();
    let live = live.filter(|s| s.state == SnapshotState::Live);
    Moment {
        now: vfs_state(v).unwrap(),
        snapshots: live
            .map(|s| {
                let view = v.snapshot_view(s.snapshot_id).unwrap();
                (s.snapshot_id, vfs_state(&view).unwrap())
            })
            .collect(),
    }
}

/// Opens an image, compares it, and uses it like any dataset.
fn check(to: &Place, options: &VfsOptions, want: &Moment, ctx: &str) {
    let v = to.open(options.clone());
    assert!(moment(&v) == *want, "{ctx}: not the state it was made from");
    for id in want.snapshots.keys() {
        let report = v.verify_snapshot(*id, true).unwrap();
        assert!(report.is_clean(), "{ctx}: {report:?}");
    }
    v.run_gc(&gc_now()).unwrap();
    put_new(&v, b"after");
    v.close().unwrap();
    let v = to.open(options.clone());
    v.unlink(&root(), ROOT, b"after").unwrap();
    let found = moment(&v);
    assert!(found.snapshots == want.snapshots, "{ctx}: after a start");
    assert!(found.now.files == want.now.files, "{ctx}: after a start");
    v.close().unwrap();
}

fn put_new<E, D, S>(v: &Vfs<E, D, S>, name: &[u8]) -> InodeId
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let f = v.create(&root(), ROOT, name, 0o600).unwrap().ino;
    v.write(&root(), f, 0, name, Durability::LocalDurable)
        .unwrap();
    f
}

/// Deletes every file, folder and snapshot, and collects what they used.
fn destroy<E, D, S>(v: &Vfs<E, D, S>)
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    fn clear<E, D, S>(v: &Vfs<E, D, S>, dir: InodeId)
    where
        E: MetadataEngine + 'static,
        D: JournalDir + 'static,
        S: DataStore + 'static,
    {
        for e in v.readdir(&root(), dir, 0, 0, 1000).unwrap().entries {
            if e.file_type == FileType::Directory {
                clear(v, e.ino);
                v.rmdir(&root(), dir, &e.name).unwrap();
            } else {
                v.unlink(&root(), dir, &e.name).unwrap();
            }
        }
    }
    clear(v, ROOT);
    for s in v.list_snapshots().unwrap() {
        if s.state == SnapshotState::Live {
            v.delete_snapshot(s.snapshot_id).unwrap();
        }
    }
    v.run_gc(&gc_now()).unwrap();
    assert!(v.inner.data.local_pack_summaries().unwrap().is_empty());
}

/// A dataset that changes at random, and its model after every change.
struct World {
    s: ObjStack,
    model: Model,
    rng: SeededRng,
    snapshots: BTreeMap<u64, State>,
    moments: BTreeMap<u64, Moment>,
}

impl World {
    fn new(seed: u64) -> Self {
        let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
        Self {
            model: Model::new(&*s.clock),
            s,
            rng: SeededRng::new(seed),
            snapshots: BTreeMap::new(),
            moments: BTreeMap::new(),
        }
    }

    fn below(&mut self, n: u64) -> u64 {
        self.rng.next_u64().unwrap() % n
    }

    fn note(&mut self, v: &ObjVfs) {
        let moment = Moment {
            now: model_state(&self.model),
            snapshots: self.snapshots.clone(),
        };
        self.moments.insert(v.last_lsn().get(), moment);
    }

    /// One change, or work in the background. `collect`: garbage collection may run too.
    fn step(&mut self, v: &ObjVfs, collect: bool) {
        match self.below(24) {
            0 | 1 => {
                let name = format!("s{}", v.last_lsn());
                let id = v.create_snapshot(&name).unwrap().snapshot_id;
                self.snapshots.insert(id, model_state(&self.model));
            }
            2 => {
                if let Some((id, _)) = self.snapshots.pop_first() {
                    v.delete_snapshot(id).unwrap();
                }
            }
            3 => v.checkpoint().unwrap(),
            4 => drop(v.apply_pending().unwrap()),
            5 if collect => drop(v.run_gc(&gc_now()).unwrap()),
            _ => {
                let call = model::generate_call(&mut self.rng, &self.model);
                let want = model::apply(&mut self.model, &call, &*self.s.clock);
                assert_ne!(want, Outcome::ModelLimit);
                assert_eq!(run_vfs(v, &call), want, "{call:?}");
            }
        }
        self.note(v);
    }
}

/// Changes go on at every step of making an image. It is what the dataset was at its last change, and
/// stays that when everything in the dataset is gone.
#[test]
fn an_image_is_the_dataset_at_one_moment() {
    let cases = env_count("NEROFS_IMAGE_CASES", 6);
    let (mut with_snapshots, mut changed) = (0, 0);
    for (encrypted, seed) in [false, true]
        .into_iter()
        .flat_map(|e| (0..cases).map(move |s| (e, s)))
    {
        let options = VfsOptions {
            crypto: encrypted.then(|| make_crypto(seed)),
            ..manual_options()
        };
        let w = RefCell::new(World::new(0x1_4A6E + seed));
        let (v, _) = w.borrow().s.open_with(options.clone()).unwrap();
        w.borrow_mut().note(&v);
        let mut images = Vec::new();
        for _ in 0..3 {
            for _ in 0..30 {
                w.borrow_mut().step(&v, true);
            }
            let (asked_at, asked) = (v.last_lsn().get(), Cell::new(0));
            let to = Place::new();
            let made = make(&v, &to, &|| {
                // From the second question on the lock that a collection needs is taken.
                let first = asked.replace(asked.get() + 1) == 0;
                for _ in 0..3 {
                    w.borrow_mut().step(&v, first);
                }
                Ok(())
            })
            .unwrap();
            assert!(asked.get() > 4, "{}", asked.get());
            assert!(made.lsn >= asked_at && made.lsn <= v.last_lsn().get());
            changed += usize::from(made.lsn < v.last_lsn().get());
            assert_files(&to, &made);
            images.push((to, made));
        }
        destroy(&v);
        v.close().unwrap();
        for (n, (to, made)) in images.iter().enumerate() {
            let ctx = format!("encrypted {encrypted}, seed {seed}, image {n}");
            let w = w.borrow();
            let want = &w.moments[&made.lsn];
            with_snapshots += usize::from(!want.snapshots.is_empty());
            check(to, &options, want, &ctx);
        }
    }
    assert!(with_snapshots > 0 && changed > 0);
}

/// Cut off at every step, by an error, a kill or a power cut: the dataset has everything, and the next
/// image is a good one.
#[test]
fn an_image_cut_off_anywhere_costs_nothing_else() {
    let cut = |power, seed| Some((power, seed));
    for how in [
        None,
        cut(false, 0),
        cut(true, 1),
        cut(true, 2),
        cut(true, 3),
    ] {
        let mut whole = false;
        for step in 0.. {
            let ctx = format!("{how:?}, step {step}");
            let mut t = Setup::new(0x14A_6E00);
            let v = t.open();
            let dir = mkdir(&v, ROOT, b"dir");
            for n in 0..4u8 {
                put_file(&v, dir, &[b'a' + n], &[n; 9_000]);
                v.checkpoint().unwrap();
            }
            v.create_snapshot("one").unwrap();
            v.unlink(&root(), dir, b"a").unwrap();
            put_file(&v, dir, b"last", b"only in the journal");
            let want = moment(&v);

            let asked = Cell::new(0);
            let to = Place::new();
            let made = make(&v, &to, &|| {
                if asked.replace(asked.get() + 1) == step {
                    return Err(Error::new(ErrorKind::NoSpace, "cut off"));
                }
                Ok(())
            });
            let v = if let Some((power, seed)) = how {
                drop(v);
                t.s.crash(power, &mut SeededRng::new(seed * 1000 + step));
                t.open()
            } else {
                assert!(v.failures().is_empty());
                v
            };
            assert!(moment(&v) == want, "{ctx}");
            put_new(&v, b"goes on");
            v.unlink(&root(), ROOT, b"goes on").unwrap();
            let want = moment(&v);
            let (next, _) = image_of(&v);
            let (keys, handle) = (t.keys.crypto(), t.keys.handle());
            v.close().unwrap();
            let options = VfsOptions {
                crypto: Some(keys),
                key_store: Some(handle),
                ..manual_options()
            };
            check(&next, &options, &want, &ctx);
            if made.is_ok() {
                assert!(step > 6, "{step}");
                whole = true;
                break;
            }
            assert_eq!(kind(made), ErrorKind::NoSpace, "{ctx}");
        }
        assert!(whole);
    }
}

/// A collection that finds everything dead while the packs are linked has to wait until they are.
#[test]
fn a_collection_waits_for_the_links() {
    let t = Setup::new(0x14A_6E01);
    let v = t.open();
    for n in 0..6u8 {
        put_file(&v, ROOT, &[b'a' + n], &[n; 9_000]);
        v.checkpoint().unwrap();
    }
    let want = moment(&v);
    let packs = t.s.pack_backend.list_packs().unwrap().len();
    assert!(packs >= 6, "{packs}");
    let to = Place::new();
    let (sender, collected) = mpsc::channel();
    std::thread::scope(|scope| {
        let (asked, v) = (Cell::new(0), &v);
        let made = make(v, &to, &|| {
            asked.set(asked.get() + 1);
            // The third question comes before the first link, when the reader is there.
            if asked.get() == 3 {
                for n in 0..6u8 {
                    v.unlink(&root(), ROOT, &[b'a' + n]).unwrap();
                }
                let sender = sender.clone();
                scope.spawn(move || sender.send(v.run_gc(&gc_now()).map(drop)));
                let early = collected.recv_timeout(Duration::from_millis(300));
                assert!(early.is_err(), "collected before the links: {early:?}");
            } else if asked.get() == 3 + packs {
                // All links are made; the metadata comes when their packs have gone.
                let done = collected.recv_timeout(Duration::from_secs(60));
                done.unwrap().unwrap();
                assert!(t.s.pack_backend.list_packs().unwrap().is_empty());
            }
            Ok(())
        });
        assert_eq!(made.unwrap().packs, packs as u64);
    });
    v.close().unwrap();
    let options = VfsOptions {
        crypto: Some(t.keys.crypto()),
        key_store: Some(t.keys.handle()),
        ..manual_options()
    };
    check(&to, &options, &want, "collected");
}

/// Whoever makes image after image keeps the collection waiting for one of them at most.
#[test]
fn a_collection_gets_its_turn_between_images() {
    let t = Setup::new(0x14A_6E02);
    let v = t.open();
    put_file(&v, ROOT, b"a", &[1; 9_000]);
    v.checkpoint().unwrap();
    v.unlink(&root(), ROOT, b"a").unwrap();
    v.checkpoint().unwrap();
    let packs = || t.s.pack_backend.list_packs().unwrap().len();
    assert!(packs() > 0);
    let in_line = |n| {
        while v.inner.drain_lock.waiting() < n {
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    let (first, second) = (Place::new(), Place::new());
    std::thread::scope(|scope| {
        let (asked, v) = (Cell::new(0), &v);
        let made = make(v, &first, &|| {
            asked.set(asked.get() + 1);
            if asked.get() == 3 {
                // While the first image holds the packs the collection comes, and then the next image.
                scope.spawn(|| v.run_gc(&gc_now()).unwrap());
                in_line(1);
                scope.spawn(|| {
                    // The packs were collected before this one got to them.
                    assert_eq!(make(v, &second, &|| Ok(())).unwrap().packs, 0);
                });
                in_line(2);
            }
            Ok(())
        });
        assert!(made.unwrap().packs > 0);
    });
    v.close().unwrap();
}

/// An upload of hours holds the packs too. The server can stop all the same.
#[test]
fn an_image_that_waits_can_be_stopped() {
    let t = Setup::new(0x14A_6E03);
    let v = t.open();
    let to = Place::new();
    let asked = Cell::new(0);
    let upload = v.inner.drain_lock.lock();
    let e = make(&v, &to, &|| {
        asked.set(asked.get() + 1);
        if asked.get() < 4 {
            return Ok(());
        }
        Err(Error::new(ErrorKind::Unavailable, "the server is stopping"))
    });
    assert_eq!(kind(e), ErrorKind::Unavailable);
    drop(upload);
    make(&v, &to, &|| Ok(())).unwrap();
    v.close().unwrap();
}

/// On real files, with the applier thread: one thread writes, one takes and deletes snapshots, one
/// collects, and images are made all the time.
#[test]
fn images_under_load() {
    /// The model after one change, whose LSN is after `after` and not after `by`.
    struct Noted {
        after: u64,
        by: u64,
        state: State,
    }

    let options = |crypto| VfsOptions {
        crypto,
        applier: ApplierMode::Thread,
        checkpoint_bytes: 64 << 10,
        checkpoint_interval: Duration::from_millis(20),
        ..manual_options()
    };
    for crypto in [None, Some(make_crypto(5))] {
        let home = Place::new();
        let clock = clock();
        let v = {
            let packs = FsPackBackend::open(home.at("packs")).unwrap();
            let tier = LocalTier::open(packs, DATASET, 64 << 20, 64 << 10).unwrap();
            let policy = ChunkPolicy::TestSmallFastCdc;
            let data = ObjectData::new(tier, DATASET, crypto.clone(), policy, 1 << 30);
            let engine = redb_engine::open(&home.at("metadata")).unwrap();
            let journal = FsDir::new(home.at("journal")).unwrap();
            let (data, clock) = (Arc::new(data), dyn_clock(&clock));
            let options = options(crypto.clone());
            Vfs::open(Arc::new(engine), journal, data, DATASET, clock, options).unwrap()
        };
        let (stop, start) = (AtomicBool::new(false), Model::new(&*clock));
        let first = Noted {
            after: 0,
            by: v.last_lsn().get(),
            state: model_state(&start),
        };
        let (images, noted) = std::thread::scope(|scope| {
            let (v, stop, clock) = (&v, &stop, &clock);
            let writer = scope.spawn(move || {
                let (mut m, mut rng) = (start, SeededRng::new(0x14A_6E02));
                let mut noted = vec![first];
                while !stop.load(Ordering::SeqCst) {
                    let call = model::generate_call(&mut rng, &m);
                    let want = model::apply(&mut m, &call, &**clock);
                    if want == Outcome::ModelLimit {
                        break;
                    }
                    let after = v.last_lsn().get();
                    assert_eq!(run_vfs(v, &call), want, "{call:?}");
                    noted.push(Noted {
                        after,
                        by: v.last_lsn().get(),
                        state: model_state(&m),
                    });
                }
                noted
            });
            let snapshots = scope.spawn(move || {
                let (mut n, mut kept) = (0, VecDeque::new());
                while !stop.load(Ordering::SeqCst) {
                    n += 1;
                    let id = v.create_snapshot(&format!("s{n}")).unwrap().snapshot_id;
                    kept.push_back(id);
                    if kept.len() > 5 {
                        v.delete_snapshot(kept.pop_front().unwrap()).unwrap();
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
            let collector = scope.spawn(move || {
                let mut removed = 0;
                while !stop.load(Ordering::SeqCst) {
                    let done = v.run_gc(&gc_now()).unwrap();
                    // Or it could have the lock all the time.
                    std::thread::sleep(Duration::from_millis(1));
                    removed += done.local_packs_swept + done.compacted_source_packs_removed;
                }
                removed
            });
            let mut images = Vec::new();
            for _ in 0..env_count("NEROFS_IMAGES_UNDER_LOAD", 12) {
                std::thread::sleep(Duration::from_millis(30));
                let (to, asked_at) = (Place::new(), v.last_lsn().get());
                let made = make(v, &to, &|| Ok(()));
                images.push((to, asked_at, made));
            }
            stop.store(true, Ordering::SeqCst);
            snapshots.join().unwrap();
            assert!(collector.join().unwrap() > 0, "nothing was collected");
            (images, writer.join().unwrap())
        });
        destroy(&v);
        v.close().unwrap();
        println!("{} changes", noted.len());

        for (n, (to, asked_at, made)) in images.into_iter().enumerate() {
            let made = made.unwrap();
            assert!(made.lsn >= asked_at);
            assert_files(&to, &made);
            let v = to.open(VfsOptions {
                crypto: crypto.clone(),
                ..manual_options()
            });
            let state = vfs_state(&v).unwrap();
            let next = |i: usize| noted.get(i + 1).map_or(u64::MAX, |n| n.by);
            let can_be = |(i, n): (usize, &Noted)| n.after <= made.lsn && made.lsn < next(i);
            let mut possible = noted.iter().enumerate().filter(|n| can_be(*n));
            assert!(possible.any(|(_, n)| n.state == state), "image {n}");
            for (record, report) in v.verify_snapshots().unwrap() {
                assert!(report.is_clean(), "image {n}: {record:?} {report:?}");
            }
            v.close().unwrap();
        }
    }
}

/// An engine that gives other threads time around every read of one thread.
#[derive(Debug)]
struct SlowReads {
    inner: MemEngine,
    of: Mutex<Option<ThreadId>>,
}

impl SlowReads {
    fn wait(&self) {
        if *self.of.lock().unwrap() == Some(std::thread::current().id()) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl MetadataEngine for SlowReads {
    type Read<'a> = MemRead;
    type Write<'a> = MemWrite<'a>;

    fn read(&self) -> Result<MemRead> {
        self.wait();
        let read = self.inner.read();
        self.wait();
        read
    }

    fn write(&self) -> Result<MemWrite<'_>> {
        self.inner.write()
    }

    fn format(&self) -> FormatStamp {
        self.inner.format()
    }

    fn write_copy(&self, from: MemRead, dir: &Path, go_on: &dyn Fn() -> Result<()>) -> Result<u64> {
        self.inner.write_copy(from, dir, go_on)
    }
}

/// No change comes in while an image gets its reader, so that has everything up to the LSN of the image.
#[test]
fn writers_wait_for_the_reader_of_an_image() {
    let (home, to) = (Place::new(), Place::new());
    let engine = Arc::new(SlowReads {
        inner: MemEngine::new(),
        of: Mutex::new(None),
    });
    let v = home
        .open_on(Arc::clone(&engine), manual_options(), None)
        .unwrap();
    let f = put_new(&v, b"f");
    let (stop, written) = (AtomicBool::new(false), AtomicU64::new(0));
    let made = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !stop.load(Ordering::SeqCst) {
                let n = written.load(Ordering::SeqCst) + 1;
                v.write(&root(), f, 0, &n.to_le_bytes(), Durability::Volatile)
                    .unwrap();
                written.store(n, Ordering::SeqCst);
            }
        });
        while written.load(Ordering::SeqCst) < 10 {
            std::thread::yield_now();
        }
        *engine.of.lock().unwrap() = Some(std::thread::current().id());
        let made = make(&v, &to, &|| Ok(()));
        stop.store(true, Ordering::SeqCst);
        made
    });
    let made = made.unwrap();
    let (end, all) = (v.last_lsn().get(), written.load(Ordering::SeqCst));
    v.close().unwrap();
    let v = to.open(manual_options());
    let bytes = v.read(&root(), f, 0, 8).unwrap();
    let n = u64::from_le_bytes(bytes.try_into().unwrap());
    assert!(n >= 10 && n < all, "{n} of {all}");
    // Every write is one change.
    assert_eq!(end - made.lsn, all - n);
    v.close().unwrap();
}

/// What waits for work in the background when the image is made: the image goes on with it.
#[test]
fn an_image_goes_on_with_what_was_under_way() {
    let t = Setup::new(0x14A_6E03);
    let options = || VfsOptions {
        crypto: Some(t.keys.crypto()),
        key_store: Some(t.keys.handle()),
        ..manual_options()
    };
    let v = t.open();
    let new = moment(&v);
    let (fresh, made) = image_of(&v);
    assert_eq!((made.packs, made.pack_bytes), (0, 0));

    let f = put_file(&v, ROOT, b"f", &[1; 9_000]);
    let gone = put_file(&v, ROOT, b"gone", &[2; 9_000]);
    let old = v.create_snapshot("old").unwrap().snapshot_id;
    let durable = Durability::LocalDurable;
    v.write(&root(), f, 0, &[3; 9_000], durable).unwrap();
    v.create_snapshot("kept").unwrap();
    v.write(&root(), f, 0, &[4; 9_000], durable).unwrap();
    open_handle(&v, gone).unwrap();
    v.unlink(&root(), ROOT, b"gone").unwrap();
    v.delete_snapshot(old).unwrap();
    let deleting =
        |all: Vec<SnapshotRecord>| all.iter().any(|s| s.state == SnapshotState::Deleting);
    assert!(deleting(v.list_snapshots().unwrap()), "it is cleaned up");
    let want = moment(&v);
    let (to, made) = image_of(&v);
    assert_files(&to, &made);
    assert_eq!(v.read(&root(), gone, 0, 9_000).unwrap(), [2; 9_000]);
    destroy_open(&v);
    drop(v);

    check(&fresh, &options(), &new, "new dataset");
    let v = to.open(options());
    assert!(deleting(v.list_snapshots().unwrap()));
    assert_eq!(kind(v.getattr(gone)), ErrorKind::Stale);
    assert!(moment(&v) == want);
    v.run_gc(&gc_now()).unwrap();
    assert!(!deleting(v.list_snapshots().unwrap()));
    assert!(moment(&v) == want);
    // The root and `f`.
    assert_eq!(engine_counts(&*v.inner.engine).0, 2);
    v.close().unwrap();
    check(&to, &options(), &want, "under way");
}

/// Deletes what has a name; a file is still open.
fn destroy_open(v: &ObjVfs) {
    v.unlink(&root(), ROOT, b"f").unwrap();
    for s in v.list_snapshots().unwrap() {
        if s.state == SnapshotState::Live {
            v.delete_snapshot(s.snapshot_id).unwrap();
        }
    }
    v.run_gc(&gc_now()).unwrap();
}

/// An erase goes on while images are made. With the keys of afterwards nothing erased opens in any of
/// them, and everything else does.
#[test]
fn an_image_does_not_bring_erased_data_back() {
    let t = Setup::new(0x14A_6E04);
    let v = t.open();
    let open = put_file(&v, ROOT, b"open", b"public");
    let erased = tree(&v);
    for n in 0..8u8 {
        let dir = v.lookup(&root(), ROOT, b"secret").unwrap().ino;
        put_file(&v, dir, &[b'0' + n], b"secret");
    }
    let id = v.create_snapshot("with the secret").unwrap().snapshot_id;
    let mut images = vec![image_of(&v)];
    let delay = Duration::ZERO;
    let job = v.request_erase(&admin(), erased.domain, EraseOptions { delay });
    images.push(image_of(&v));
    let sealed = v.seal_erase(job.unwrap().id).unwrap().unwrap();
    images.push(image_of(&v));
    // The keys go while an image is made.
    let (to, asked) = (Place::new(), Cell::new(0));
    let made = make(&v, &to, &|| {
        asked.set(asked.get() + 1);
        if asked.get() == 3 {
            v.delete_keys(&sealed)?;
        }
        Ok(())
    });
    images.push((to, made.unwrap()));
    v.checkpoint().unwrap();
    images.push(image_of(&v));
    // The purge is a step further.
    let all = engine_counts(&*v.inner.engine).0;
    let rows = inode_rows(&t.s.engine).into_keys();
    let live = rows.filter(|(epoch, _)| *epoch == 0).map(|(_, key)| key);
    let live = live.filter(|key| ![ROOT, open].contains(&ino_of(key)));
    let mut w = t.s.engine.write().unwrap();
    for key in live.step_by(2) {
        w.delete(&key).unwrap();
    }
    w.commit(Commit::Checkpoint).unwrap();
    assert!(engine_counts(&*v.inner.engine).0 < all);
    images.push(image_of(&v));
    while !v.advance_erases().unwrap().moved.is_empty() {}
    images.push(image_of(&v));
    drop(v);

    let last = images.len() - 1;
    for (n, (to, _)) in images.iter().enumerate() {
        let options = VfsOptions {
            crypto: Some(t.keys.crypto()),
            key_store: Some(t.keys.handle()),
            // As for any backup from before an erase; the last one agrees with the key store.
            accept_restored_backup: n != last,
            ..manual_options()
        };
        let v = to.open(options);
        for _ in 0..3 {
            let secret = v.lookup(&root(), ROOT, b"secret");
            assert_eq!(kind(secret), ErrorKind::NotFound, "image {n}");
            assert_eq!(v.read(&root(), open, 0, 9).unwrap(), b"public");
            let view = v.snapshot_view(id).unwrap();
            assert_eq!(view.read(&root(), open, 0, 9).unwrap(), b"public");
            v.advance_erases().unwrap();
            v.run_gc(&gc_now()).unwrap();
        }
        let jobs = v.list_erases().unwrap();
        // A request that was not sealed is replaced by an erase that is.
        let mut done = jobs.iter().filter(|j| j.state != EraseState::Cancelled);
        let job = done.next().unwrap();
        assert!(job.state >= EraseState::KeysDeleted, "image {n}");
        assert_ne!(job.purged_at_ns, 0, "image {n}");
        assert_eq!(done.count(), 0, "image {n}");
        // The root and `open`.
        assert_eq!(engine_counts(&*v.inner.engine).0, 2, "image {n}");
        v.close().unwrap();
    }
}

/// Uploaded packs stay in the local tier, so the image has them; its journal has nothing of what the
/// dataset keeps for the next upload.
#[test]
fn an_image_of_a_dataset_with_a_remote_store() {
    let mut s = ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc);
    let remote = SimRemote::new();
    s.remote = Some(remote.clone());
    let options = VfsOptions {
        crypto: Some(make_crypto(9)),
        retain_journal_until_drained: true,
        ..manual_options()
    };
    let (v, _) = s.open_with(options.clone()).unwrap();
    put_file(&v, ROOT, b"up", &[1; 20_000]);
    v.drain_remote().unwrap();
    put_file(&v, ROOT, b"not yet", &[2; 20_000]);
    let want = moment(&v);
    let (to, made) = image_of(&v);
    assert!(v.drained_lsn().unwrap() < Lsn::new(made.lsn));
    v.close().unwrap();
    let options = VfsOptions {
        allow_create: false,
        ..options
    };
    for uploaded in [false, true] {
        let v = to.try_open(options.clone(), Some(remote.clone())).unwrap();
        assert!(moment(&v) == want);
        if !uploaded {
            v.drain_remote().unwrap();
        }
        v.close().unwrap();
    }
}

#[test]
fn an_image_that_cannot_be_made_leaves_the_dataset_as_it_is() {
    // Native mode.
    let native = Vfs::open(
        Arc::new(MemEngine::new()),
        SimDir::new(),
        Arc::new(SimData::new()),
        DATASET,
        dyn_clock(&clock()),
        manual_options(),
    )
    .unwrap();
    let refused = make(&native, &Place::new(), &|| Ok(()));
    assert_eq!(kind(refused), ErrorKind::Unsupported);

    let t = Setup::new(0x14A_6E05);
    let v = t.open();
    let f = put_file(&v, ROOT, b"f", &[1; 9_000]);
    let (taken, _) = image_of(&v);
    // Nothing is written over an image.
    assert!(make(&v, &taken, &|| Ok(())).is_err());
    // An image without all packs is none.
    let pack = t.s.pack_backend.list_packs().unwrap()[0];
    t.s.pack_backend.delete_pack_raw(pack).unwrap();
    let lost = make(&v, &Place::new(), &|| Ok(()));
    assert_eq!(kind(lost), ErrorKind::NotFound);
    assert!(v.failures().is_empty());
    v.write(&root(), f, 0, b"new", Durability::LocalDurable)
        .unwrap();
    v.checkpoint().unwrap();
}

/// Opens the image `to` as the server opens a dataset with a damaged pack.
fn open_damaged(to: &Place) -> FileVfs {
    let packs = FsPackBackend::open(to.at("packs")).unwrap();
    let tier = LocalTier::open_degraded(packs, DATASET, 64 << 20, 64 << 10).unwrap();
    let data = ObjectData::new(tier, DATASET, None, ChunkPolicy::TestSmallFastCdc, 1 << 30);
    let options = VfsOptions {
        allow_create: false,
        ..manual_options()
    };
    Vfs::open(
        Arc::new(redb_engine::open(&to.at("metadata")).unwrap()),
        FsDir::new(to.at("journal")).unwrap(),
        Arc::new(data),
        DATASET,
        Arc::new(SystemClock::new()),
        options,
    )
    .unwrap()
}

/// Three files, each in a pack of its own, the first of them only in a snapshot.
fn three_packs(v: &ObjVfs, s: &ObjStack) -> Vec<u64> {
    for name in [b"old", b"one", b"two"] {
        put_file(v, ROOT, name, &[name[1]; 9_000]);
        v.checkpoint().unwrap();
    }
    v.create_snapshot("s").unwrap();
    v.unlink(&root(), ROOT, b"old").unwrap();
    v.checkpoint().unwrap();
    let packs = s.pack_backend.list_packs().unwrap();
    assert_eq!(packs.len(), 3);
    packs
}

/// A chunk that a file of today or of a snapshot needs, and that is gone here: no image, with the reason.
/// The same when the remote store still has it.
#[test]
fn there_is_no_image_without_all_file_data() {
    for (lost, with_remote) in [(0, false), (1, false), (0, true), (1, true)] {
        let ctx = format!("pack {lost}, remote {with_remote}");
        let mut s = ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc);
        s.remote = with_remote.then(SimRemote::new);
        let options = VfsOptions {
            crypto: Some(make_crypto(11)),
            ..manual_options()
        };
        let (v, _) = s.open_with(options.clone()).unwrap();
        let packs = three_packs(&v, &s);
        if with_remote {
            v.drain_remote().unwrap();
        }
        image_of(&v);
        v.close().unwrap();
        s.pack_backend.delete_pack_raw(packs[lost]).unwrap();
        let (v, _) = s.open_with(options).unwrap();
        let to = Place::new();
        let e = make(&v, &to, &|| Ok(())).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotFound, "{ctx}: {e}");
        let place = if with_remote {
            "only in the S3 store"
        } else {
            "is missing"
        };
        assert!(e.message().contains(place), "{ctx}: {e}");
        assert!(to.files("packs").0.is_empty(), "{ctx}");
        assert!(v.failures().is_empty());
        put_new(&v, b"goes on");
    }
}

/// A backup with one damaged file is better than none: the image has the damaged pack, says how much
/// nobody can read, and the rest of it reads.
#[test]
fn a_damaged_pack_keeps_nobody_from_an_image() {
    let s = ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc);
    let open = || {
        let tier = LocalTier::open_degraded(s.pack_backend.clone(), DATASET, 16 << 20, 64 << 10);
        let policy = ChunkPolicy::TestSmallFastCdc;
        let data = Arc::new(ObjectData::new(
            tier.unwrap(),
            DATASET,
            None,
            policy,
            1 << 30,
        ));
        s.open_on(data, manual_options()).unwrap()
    };
    let v = open();
    let packs = three_packs(&v, &s);
    assert_eq!(image_of(&v).1.damaged_chunks, 0);
    // Damage in the data of a pack, that the check of the stored data finds.
    let flip = |offset| RawDamage::BitFlip { offset, mask: 4 };
    s.pack_backend.inject(packs[1], &flip(400)).unwrap();
    let time = Arc::clone(&s.clock);
    let policy = ScrubPolicy::new(Arc::new(move |d| {
        time.advance(d);
        true
    }));
    v.scrub_pass(ScrubTarget::LocalPacks, &policy).unwrap();
    assert_eq!(image_of(&v).1.damaged_chunks, 1);
    // Damage in its index: nobody knows any more what is in it.
    v.close().unwrap();
    let len = usize::try_from(s.pack_backend.pack_len(packs[1]).unwrap()).unwrap();
    s.pack_backend.inject(packs[1], &flip(len - 5)).unwrap();
    let v = open();
    let (to, made) = image_of(&v);
    assert_eq!((made.packs, made.damaged_files), (3, 0));
    assert!(made.damaged_chunks > 0);

    let image = open_damaged(&to);
    let file = |name: &[u8]| image.lookup(&root(), ROOT, name).unwrap().ino;
    assert_eq!(
        image.read(&root(), file(b"two"), 0, 9_000).unwrap(),
        [b'w'; 9_000]
    );
    image.read(&root(), file(b"one"), 0, 9_000).unwrap_err();
    let id = image.list_snapshots().unwrap()[0].snapshot_id;
    let old = image.snapshot_view(id).unwrap();
    let ino = old.lookup(&root(), ROOT, b"old").unwrap().ino;
    assert_eq!(old.read(&root(), ino, 0, 9_000).unwrap(), [b'l'; 9_000]);
}

/// The allowance of a damaged pack is not for what people still read from the remote store.
#[test]
fn a_damaged_pack_does_not_excuse_what_is_only_remote() {
    let mut s = ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc);
    s.remote = Some(SimRemote::new());
    let crypto = make_crypto(11);
    let options = VfsOptions {
        crypto: Some(Arc::clone(&crypto)),
        ..manual_options()
    };
    let (v, _) = s.open_with(options.clone()).unwrap();
    let packs = three_packs(&v, &s);
    v.drain_remote().unwrap();
    v.close().unwrap();
    s.pack_backend.delete_pack_raw(packs[2]).unwrap();
    let len = usize::try_from(s.pack_backend.pack_len(packs[0]).unwrap()).unwrap();
    let flip = RawDamage::BitFlip {
        offset: len - 5,
        mask: 4,
    };
    s.pack_backend.inject(packs[0], &flip).unwrap();
    let tier = LocalTier::open_degraded(s.pack_backend.clone(), DATASET, 16 << 20, 64 << 10);
    let policy = ChunkPolicy::TestSmallFastCdc;
    let bridge = RemoteBridge::new(
        Arc::new(s.remote.clone().unwrap()),
        dyn_clock(&s.clock),
        RemoteTierConfig::default(),
    );
    let data = ObjectData::new(tier.unwrap(), DATASET, Some(crypto), policy, 1 << 30);
    let data = Arc::new(data.with_remote(Arc::new(bridge)));
    let v = s.open_on(data, options).unwrap();
    let file = v.lookup(&root(), ROOT, b"two").unwrap().ino;
    assert_eq!(v.read(&root(), file, 0, 9_000).unwrap(), [b'w'; 9_000]);
    let to = Place::new();
    let e = make(&v, &to, &|| Ok(())).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
    assert!(e.message().contains("only in the S3 store"), "{e}");
}

/// Nobody saves another copy of the keys between the one that an image needs and the look at it.
#[test]
fn nothing_comes_between_a_key_copy_and_its_print() {
    let t = Setup::new(0x14A_6E07);
    let v = t.open();
    let (sender, other) = mpsc::channel();
    std::thread::scope(|scope| {
        let early = v.renew_key_copy_and(|| {
            scope.spawn(|| sender.send(v.renew_key_copy()));
            other.recv_timeout(Duration::from_millis(200)).is_ok()
        });
        assert!(!early.unwrap());
        other
            .recv_timeout(Duration::from_secs(60))
            .unwrap()
            .unwrap();
    });
}

/// How long a collection waits for the check of a large dataset. Run it with `--release --ignored --nocapture`.
#[test]
#[ignore = "takes minutes, and measures"]
fn the_check_of_many_files_takes() {
    let home = Place::new();
    let options = VfsOptions {
        crypto: Some(make_crypto(12)),
        checkpoint_bytes: 16 << 20,
        ..manual_options()
    };
    let packs = FsPackBackend::open(home.at("packs")).unwrap();
    let tier = LocalTier::open(packs, DATASET, 8 << 30, 16 << 20).unwrap();
    let policy = ChunkPolicy::TestSmallFastCdc;
    let data = ObjectData::new(tier, DATASET, options.crypto.clone(), policy, 1 << 30);
    let v = Vfs::open(
        Arc::new(redb_engine::open(&home.at("metadata")).unwrap()),
        FsDir::new(home.at("journal")).unwrap(),
        Arc::new(data),
        DATASET,
        Arc::new(SystemClock::new()),
        options,
    )
    .unwrap();
    let mut body = [0; 8 << 10];
    for n in 0..200_000_u64 {
        SeededRng::new(n).fill_bytes(&mut body).unwrap();
        let name = n.to_string();
        let f = v.create(&root(), ROOT, name.as_bytes(), 0o600).unwrap().ino;
        v.write(&root(), f, 0, &body, Durability::Volatile).unwrap();
        if n % 5_000 == 4_999 {
            v.checkpoint().unwrap();
        }
    }
    let (rows, _) = v.read_quiesced().unwrap();
    for _ in 0..3 {
        let started = std::time::Instant::now();
        v.check_chunks(&rows, &|| Ok(())).unwrap();
        println!("200,000 files: {:?}", started.elapsed());
    }
}

/// A small file system, or `None` without the right to mount one.
struct SmallDisk(Place);

impl SmallDisk {
    fn new(size: &str) -> Option<Self> {
        let disk = Self(Place {
            root: tempfile::tempdir().unwrap(),
        });
        let mounted = std::process::Command::new("mount")
            .args(["-t", "tmpfs", "-o", &format!("size={size}"), "nerofs-test"])
            .arg(disk.0.root.path())
            .output();
        if !mounted.is_ok_and(|o| o.status.success()) {
            eprintln!("SKIPPED: this needs root, to mount a small file system");
            return None;
        }
        Some(disk)
    }
}

impl Drop for SmallDisk {
    fn drop(&mut self) {
        let _ = std::process::Command::new("umount")
            .arg(self.0.root.path())
            .status();
    }
}

/// What an image holds is given up before a write is refused, and what is acknowledged counts for the room that an
/// image must leave.
#[test]
fn an_image_goes_before_a_write_is_refused() {
    let Some(disk) = SmallDisk::new("64m") else {
        return;
    };
    let home = &disk.0;
    for name in ["metadata", "journal", "packs", "image"] {
        std::fs::create_dir(home.at(name)).unwrap();
    }
    let v = home.try_open(manual_options(), None).unwrap();
    let idle = v.room_beside_image().unwrap();
    // A sixteenth of the disk would be 4 MiB, but a collection needs room for a pack.
    assert_eq!(idle, 8 << 20);
    let write = |file: InodeId, n: u64| {
        let mut body = vec![0; 1 << 20];
        SeededRng::new(file.get() * 100 + n).fill_bytes(&mut body)?;
        v.write(&root(), file, n << 20, &body, Durability::LocalDurable)
    };
    let old = v.create(&root(), ROOT, b"old", 0o600).unwrap().ino;
    write(old, 0).unwrap();
    let waiting = v.room_beside_image().unwrap() - idle;
    assert!(waiting >= 2 << 20, "{waiting} for 1 MiB");
    for n in 1..16 {
        write(old, n).unwrap();
    }
    v.checkpoint().unwrap();
    v.inner
        .data
        .link_local_packs(&home.at("image"), &|| Ok(()))
        .unwrap();
    v.unlink(&root(), ROOT, b"old").unwrap();
    v.checkpoint().unwrap();
    v.run_gc(&gc_now()).unwrap();

    let (image, asked) = (home.at("image"), Arc::new(AtomicU64::new(0)));
    let theirs = Arc::clone(&asked);
    v.set_relief(Box::new(move || {
        theirs.fetch_add(1, Ordering::SeqCst);
        let packs: Vec<_> = std::fs::read_dir(&image).unwrap().flatten().collect();
        packs
            .iter()
            .for_each(|p| std::fs::remove_file(p.path()).unwrap());
        !packs.is_empty()
    }));
    let new = v.create(&root(), ROOT, b"new", 0o600).unwrap().ino;
    let mut written = 0;
    while asked.load(Ordering::SeqCst) == 0 {
        write(new, written).unwrap();
        written += 1;
        assert!(written < 64, "the image was never in the way");
    }
    // Its room takes some more, and then a refusal harms nothing.
    write(new, written).unwrap();
    let refused = (written + 1..64).find_map(|n| write(new, n).err()).unwrap();
    assert_eq!(refused.kind(), ErrorKind::NoSpace);
    assert!(v.failures().is_empty());
}

/// What nobody can read any more need not be there: an erase that is under way does not stop images.
#[test]
fn erased_data_that_is_gone_keeps_nobody_from_an_image() {
    let t = Setup::new(0x14A_6E06);
    let v = t.open();
    put_file(&v, ROOT, b"open", b"public");
    v.checkpoint().unwrap();
    let before = t.s.pack_backend.list_packs().unwrap();
    let erased = tree(&v);
    v.checkpoint().unwrap();
    let mut secret = t.s.pack_backend.list_packs().unwrap();
    secret.retain(|p| !before.contains(p));
    assert!(!secret.is_empty());
    let delay = Duration::ZERO;
    let job = v.request_erase(&admin(), erased.domain, EraseOptions { delay });
    v.seal_erase(job.unwrap().id).unwrap().unwrap();
    v.close().unwrap();
    for pack in secret {
        t.s.pack_backend.delete_pack_raw(pack).unwrap();
    }
    let v = t.open();
    assert_eq!(image_of(&v).1.damaged_chunks, 0);
}

/// Whichever file of an image a full disk meets first: the error says so, and the dataset goes on.
#[test]
fn a_full_disk_ends_only_the_image() {
    let s = ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = s.open_with(manual_options()).unwrap().0;
    let f = put_file(&v, ROOT, b"f", &[1; 9_000]);
    let packs = Place::new();
    let mut whole = false;
    let mut refused = 0;
    // In pages: from no room at all, also for the first file, to enough. Then none for the journal alone.
    let rooms = (0..64).step_by(3).chain((64..1024).step_by(64));
    for (room, journal_alone) in rooms.chain([4096]).map(|r| (r, false)).chain([(0, true)]) {
        let Some(disk) = SmallDisk::new("32m") else {
            return;
        };
        let at = |name: &str| disk.0.at(name);
        for name in ["metadata", "journal"] {
            std::fs::create_dir(at(name)).unwrap();
        }
        let filler = std::fs::File::create(at("filler")).unwrap();
        filler.set_len(0).unwrap();
        std::fs::write(at("filler"), vec![1; (8192 - room) * 4096]).unwrap();
        for old in packs.files("packs").0 {
            std::fs::remove_file(packs.at("packs").join(old)).unwrap();
        }
        let elsewhere = Place::new();
        let metadata = if journal_alone {
            elsewhere.at("metadata")
        } else {
            at("metadata")
        };
        let (journal, packs) = (at("journal"), packs.at("packs"));
        let to = ImageDirs {
            metadata: &metadata,
            journal: &journal,
            packs: &packs,
        };
        match v.make_image(&to, &|| Ok(())) {
            Ok(_) => {
                assert!(!journal_alone);
                whole = true;
            }
            Err(e) => {
                assert_eq!(e.kind(), ErrorKind::NoSpace, "{room} pages: {e}");
                refused += 1;
            }
        }
        assert!(v.failures().is_empty(), "{room} pages");
        v.write(&root(), f, 0, b"goes on", Durability::LocalDurable)
            .unwrap();
        v.checkpoint().unwrap();
    }
    assert!(whole && refused > 3, "{refused}");
}
