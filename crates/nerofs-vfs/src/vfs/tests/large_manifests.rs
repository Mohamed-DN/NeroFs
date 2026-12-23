// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Files of the object plane with long chunk lists, on the real metadata engine and a small file
//! system.

use std::io::Write;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_core::{ErrorKind, Result};
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir};
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::engine::{Commit, MetadataEngine, WriteTxn};
use nerofs_metadata::manifest::MANIFEST_PIECE;
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_metadata::schema::manifest_key;
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::manifest::{Extent, ExtentKind};
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject};

use super::{DATASET, clock, dyn_clock, manual_options};
use crate::data_object::ObjectData;
use crate::vfs::{SetAttr, Vfs};

const ROOT: InodeId = InodeId::ROOT;
const MIB: u64 = 1 << 20;
/// A chunk, and one byte of hole before the next one.
const STEP: u64 = 4097;

type RedbVfs<B = SimObject> = Vfs<BatchEngine<RedbBackend>, SimDir, ObjectData<B>>;

fn try_open<B: PackBackend + Clone + 'static>(
    meta: &Path,
    dir: &SimDir,
    packs: &B,
) -> Result<RedbVfs<B>> {
    let tier = LocalTier::open(packs.clone(), DATASET, 1 << 30, 16 << 10)?;
    let policy = ChunkPolicy::TestSmallFastCdc;
    let data = ObjectData::new(tier, DATASET, None, policy, u64::MAX);
    Vfs::open(
        Arc::new(redb_engine::open(meta)?),
        dir.clone(),
        Arc::new(data),
        DATASET,
        dyn_clock(&clock()),
        manual_options(),
    )
}

fn open(meta: &Path, dir: &SimDir, packs: &SimObject) -> RedbVfs {
    try_open(meta, dir, packs).unwrap()
}

/// Fills the file system until `leave` MiB are left above the reserve, or below it.
fn fill(own: &Path, name: &str, free: u64, reserve: u64, leave: i64) {
    let left = reserve.checked_add_signed(leave * (1 << 20)).unwrap();
    let mut other = std::fs::File::create(own.join(name)).unwrap();
    for _ in 0..free.saturating_sub(left) / MIB {
        other.write_all(&vec![1; 1 << 20]).unwrap();
    }
}

fn room<B: PackBackend + 'static>(v: &RedbVfs<B>) -> (u64, u64) {
    let room = v.inner.engine.host_room().unwrap().unwrap();
    (room.avail_bytes, room.reserve_bytes())
}

fn size(n: u64) -> SetAttr {
    SetAttr {
        size: Some(n),
        ..SetAttr::default()
    }
}

/// A file system of its own of about 512 MiB. Without it the tests of this file do nothing, and say so past
/// the capture of the test output. One test at a time has it: they fill it.
fn medium_fs() -> Option<(MutexGuard<'static, ()>, std::ffi::OsString)> {
    static TURN: Mutex<()> = Mutex::new(());
    let dir = std::env::var_os("NEROFS_VFS_MEDIUM_FS_DIR");
    if dir.is_none() {
        let note = "SKIPPED: set NEROFS_VFS_MEDIUM_FS_DIR to a file system of 512 MiB";
        writeln!(std::io::stderr(), "{note}").unwrap();
    }
    let dir = dir?;
    // On a larger one, such as the disk below a mount that is gone, they would fill that.
    let mut df = std::process::Command::new("df");
    let df = df.args(["-k", "--output=size"]).arg(&dir).output().unwrap();
    let text = String::from_utf8(df.stdout).unwrap();
    let kib: u64 = text.lines().last().unwrap().trim().parse().unwrap();
    assert!(
        kib <= 1 << 20,
        "{} has {kib} KiB, not 512 MiB",
        dir.display()
    );
    Some((TURN.lock().unwrap_or_else(PoisonError::into_inner), dir))
}

/// Files whose chunk lists look as many separate small writes would leave them.
fn long_lists(
    meta: &Path,
    dir: &SimDir,
    packs: &SimObject,
    files: u64,
    holes: u64,
) -> Vec<InodeId> {
    lists_of(meta, dir, packs, files, holes, STEP)
}

/// The same with a chunk every `step` bytes, and holes between them if there is room.
fn lists_of(
    meta: &Path,
    dir: &SimDir,
    packs: &SimObject,
    files: u64,
    chunks: u64,
    step: u64,
) -> Vec<InodeId> {
    let su = Principal::root();
    let end = chunks * step + 4096;
    let v = open(meta, dir, packs);
    let mut ids = Vec::new();
    for n in 0..files {
        let f = v.create(&su, ROOT, format!("f{n}").as_bytes(), 0o600);
        let f = f.unwrap().ino;
        v.write(&su, f, 0, &[7; 4096], Durability::LocalDurable)
            .unwrap();
        ids.push(f);
    }
    v.checkpoint().unwrap();
    let mut lists = Vec::new();
    for &f in &ids {
        v.setattr(&su, f, size(end)).unwrap();
        let mut m = v.inner.data.committed_manifest(f).unwrap().unwrap();
        let chunk = m.extents[0];
        m.extents.truncate(1);
        for i in 1..=chunks {
            if step > 4096 {
                m.extents.push(Extent {
                    file_offset: i * step - (step - 4096),
                    plain_len: u32::try_from(step - 4096).unwrap(),
                    kind: ExtentKind::Hole,
                });
            }
            m.extents.push(Extent {
                file_offset: i * step,
                ..chunk
            });
        }
        m.file_size = end;
        m.recompute_merkle();
        lists.push((f, m.encode()));
    }
    v.close().unwrap();
    let engine = redb_engine::open(meta).unwrap();
    for (f, raw) in &lists {
        let mut w = engine.write().unwrap();
        for (n, piece) in raw.chunks(MANIFEST_PIECE).enumerate() {
            let key = manifest_key(*f, (n * MANIFEST_PIECE) as u64);
            w.put(&key, piece).unwrap();
        }
        w.commit(Commit::Checkpoint).unwrap();
    }
    ids
}

/// Each checkpoint writes the whole list of a changed file again, however small the change. What was
/// accepted must fit: a dataset that cannot write its checkpoint cannot be opened again either.
/// Needs a file system of its own of about 512 MiB in `NEROFS_VFS_MEDIUM_FS_DIR`; without it the
/// test does nothing.
#[test]
fn small_writes_to_long_lists_never_fail_the_dataset() {
    let Some((_turn, small)) = medium_fs() else {
        return;
    };
    let su = Principal::root();
    let last = |i: u64| i * STEP - 1;
    let mut outcomes = [0u32; 2];
    for left in [2, 12, 20, 30, 45, 70, 110] {
        let own = tempfile::tempdir_in(&small).unwrap();
        let meta = own.path().join("meta");
        std::fs::create_dir(&meta).unwrap();
        let (dir, packs) = (SimDir::new(), SimObject::new());
        let holes = 100_000;
        let ids = long_lists(&meta, &dir, &packs, 8, holes);
        // The rest of the file system fills up.
        let mut v = open(&meta, &dir, &packs);
        let (free, reserve) = room(&v);
        fill(own.path(), "other", free, reserve, left);
        for round in 1..=4u64 {
            let mut accepted = Vec::new();
            for (n, &f) in ids.iter().enumerate() {
                let i = round * 2;
                let done = match (round, n % 4) {
                    (3, 1) => v.setattr(&su, f, size(holes * STEP + 4096 - 1)).map(|_| ()),
                    (3, 2) => v.punch_hole(&su, f, last(i), 1).map(|_| ()),
                    _ => v
                        .write(&su, f, last(i), b"x", Durability::LocalDurable)
                        .map(|_| accepted.push((f, i))),
                };
                match done {
                    Ok(()) => outcomes[0] += 1,
                    Err(e) => {
                        assert_eq!(e.kind(), ErrorKind::NoSpace, "{left} MiB: {e}");
                        outcomes[1] += 1;
                    }
                }
                assert!(v.failures().is_empty(), "{left} MiB: {:?}", v.failures());
            }
            if round % 2 == 0 {
                v.checkpoint()
                    .unwrap_or_else(|e| panic!("{left} MiB, round {round}: {e}"));
            }
            drop(v);
            dir.crash(DirCrash::ProcessKill, &mut SeededRng::new(round))
                .unwrap();
            v = open(&meta, &dir, &packs);
            for (f, i) in accepted {
                assert_eq!(v.read(&su, f, last(i), 1).unwrap(), b"x", "{left} MiB");
            }
        }
        // Room comes back.
        for n in 0..ids.len() {
            v.unlink(&su, ROOT, format!("f{n}").as_bytes()).unwrap();
        }
        v.checkpoint().unwrap();
        v.close().unwrap();
    }
    writeln!(
        std::io::stderr(),
        "accepted {}, refused {}",
        outcomes[0],
        outcomes[1]
    )
    .unwrap();
    assert!(outcomes.iter().all(|&n| n > 20), "{outcomes:?}");
}

/// A hole has an entry for each 4 GiB. A file that only grows gets a long list too, and many files
/// with short lists take as much as a few with long ones.
#[test]
fn files_that_grow_by_holes_never_fail_the_dataset() {
    let Some((_turn, small)) = medium_fs() else {
        return;
    };
    for (files, end, left) in [(1200, 16 << 40, 5), (20_000, 1200 << 30, 2)] {
        let own = tempfile::tempdir_in(&small).unwrap();
        let meta = own.path().join("meta");
        std::fs::create_dir(&meta).unwrap();
        let (dir, packs) = (SimDir::new(), SimObject::new());
        let su = Principal::root();
        let v = open(&meta, &dir, &packs);
        let file = |n: u32| v.create(&su, ROOT, format!("f{n}").as_bytes(), 0o600);
        let ids: Vec<InodeId> = (0..files).map(|n| file(n).unwrap().ino).collect();
        v.checkpoint().unwrap();
        let (free, reserve) = room(&v);
        fill(own.path(), "other", free, reserve, left);
        let mut accepted = Vec::new();
        for (n, &f) in ids.iter().enumerate() {
            let done = if n % 2 == 0 {
                v.setattr(&su, f, size(end)).map(|_| ())
            } else {
                v.write(&su, f, end - 1, b"x", Durability::LocalDurable)
                    .map(|_| ())
            };
            match done {
                Ok(()) => accepted.push(f),
                Err(e) => assert_eq!(e.kind(), ErrorKind::NoSpace, "{e}"),
            }
        }
        assert!(
            (20..ids.len() - 200).contains(&accepted.len()),
            "{}",
            accepted.len()
        );
        assert!(v.failures().is_empty(), "{:?}", v.failures());
        v.checkpoint().unwrap();
        drop(v);
        dir.crash(DirCrash::ProcessKill, &mut SeededRng::new(1))
            .unwrap();
        let v = open(&meta, &dir, &packs);
        assert!(accepted.iter().all(|&f| v.getattr(f).unwrap().size == end));
    }
}

/// A change that is refused is not logged, so its list does not count as paid for the next one.
#[test]
fn a_refused_change_does_not_pay_for_the_next_one() {
    let Some((_turn, small)) = medium_fs() else {
        return;
    };
    let holes = 300_000;
    let last = |i: u64| i * STEP - 1;
    for refused in 0..3 {
        let own = tempfile::tempdir_in(&small).unwrap();
        let meta = own.path().join("meta");
        std::fs::create_dir(&meta).unwrap();
        let (dir, packs) = (SimDir::new(), SimObject::new());
        let su = Principal::root();
        let f = long_lists(&meta, &dir, &packs, 1, holes)[0];
        let v = open(&meta, &dir, &packs);
        let (free, reserve) = room(&v);
        fill(own.path(), "part", free, reserve, 6);
        // Other programs take what is left, so that no checkpoint can make room.
        let (free, reserve) = room(&v);
        fill(
            own.path(),
            "last",
            free,
            reserve,
            2 - (reserve / MIB) as i64,
        );
        let change = || match refused {
            0 => v.setattr(&su, f, size(holes * STEP)).map(|_| ()),
            1 => v.punch_hole(&su, f, last(5), 1).map(|_| ()),
            _ => v
                .write(&su, f, last(5), b"x", Durability::LocalDurable)
                .map(|_| ()),
        };
        // More often than a list is counted.
        for _ in 0..3 {
            let e = change().unwrap_err();
            assert_eq!(e.kind(), ErrorKind::NoSpace, "{refused}");
        }
        std::fs::remove_file(own.path().join("last")).unwrap();
        // There is room for a change, but not for the list, which each kind of change writes again.
        let e = change().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NoSpace, "{refused}");
        let e = v
            .write(&su, f, last(7), b"x", Durability::LocalDurable)
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NoSpace, "{refused}");
        v.checkpoint().unwrap();
        // With room for it the same write is accepted.
        std::fs::remove_file(own.path().join("part")).unwrap();
        v.write(&su, f, last(7), b"x", Durability::LocalDurable)
            .unwrap();
        v.checkpoint().unwrap();
    }
}

type Callback = Box<dyn FnOnce() + Send>;

/// Calls back once, when the next pack is written: in the middle of a checkpoint.
#[derive(Clone)]
struct Hooked(SimObject, Arc<Mutex<Option<Callback>>>);

impl PackBackend for Hooked {
    fn list_packs(&self) -> Result<Vec<u64>> {
        self.0.list_packs()
    }
    fn write_pack(&self, id: u64, bytes: &[u8]) -> Result<()> {
        let callback = self.1.lock().unwrap().take();
        if let Some(callback) = callback {
            callback();
        }
        self.0.write_pack(id, bytes)
    }
    fn read_pack(&self, id: u64) -> Result<Vec<u8>> {
        self.0.read_pack(id)
    }
    fn read_pack_range(&self, id: u64, at: u64, len: usize) -> Result<Vec<u8>> {
        self.0.read_pack_range(id, at, len)
    }
    fn remove_pack(&self, id: u64) -> Result<()> {
        self.0.remove_pack(id)
    }
    fn sync_pack(&self, id: u64) -> Result<()> {
        self.0.sync_pack(id)
    }
    fn sync_dir(&self) -> Result<()> {
        self.0.sync_dir()
    }
}

/// What is logged while a checkpoint runs is written by the next one, which writes the lists again.
#[test]
fn writes_during_a_checkpoint_pay_for_the_next_one() {
    let Some((_turn, small)) = medium_fs() else {
        return;
    };
    let last = |i: u64| i * STEP - 1;
    let mut during = 0;
    for left in [73, 110, 145] {
        let own = tempfile::tempdir_in(&small).unwrap();
        let meta = own.path().join("meta");
        std::fs::create_dir(&meta).unwrap();
        let (dir, sim) = (SimDir::new(), SimObject::new());
        let su = Principal::root();
        let ids = lists_of(&meta, &dir, &sim, 4, 200_000, 4096);
        let packs = Hooked(sim, Arc::default());
        let v = Arc::new(try_open(&meta, &dir, &packs).unwrap());
        let (free, reserve) = room(&v);
        fill(own.path(), "other", free, reserve, left);
        for &f in &ids {
            match v.write(&su, f, last(1), b"x", Durability::LocalDurable) {
                Ok(_) => {}
                Err(e) => assert_eq!(e.kind(), ErrorKind::NoSpace, "{e}"),
            }
        }
        // The tier is locked at the callback, so another thread writes, beside the rest of the
        // checkpoint.
        let writer = Arc::new(Mutex::new(None));
        let (weak, slot) = (Arc::downgrade(&v), Arc::clone(&writer));
        let before = v.inner.checkpoints.load(Ordering::SeqCst);
        *packs.1.lock().unwrap() = Some(Box::new(move || {
            let v = weak.upgrade().unwrap();
            *slot.lock().unwrap() = Some(std::thread::spawn(move || {
                let write = |&f: &InodeId| {
                    let su = Principal::root();
                    let done = v.write(&su, f, last(3), b"y", Durability::LocalDurable);
                    done.is_ok() && v.inner.checkpoints.load(Ordering::SeqCst) == before
                };
                ids.iter().filter(|f| write(f)).count()
            }));
        }));
        v.checkpoint().unwrap();
        let writer = writer.lock().unwrap().take();
        during += writer.unwrap().join().unwrap();
        let second = v.checkpoint();
        assert!(second.is_ok(), "{left} MiB: {second:?}");
        assert!(v.failures().is_empty(), "{left} MiB: {:?}", v.failures());
        drop(v);
        dir.crash(DirCrash::ProcessKill, &mut SeededRng::new(1))
            .unwrap();
        try_open(&meta, &dir, &packs).unwrap();
    }
    assert!(during > 0, "no write came during a checkpoint");
}
