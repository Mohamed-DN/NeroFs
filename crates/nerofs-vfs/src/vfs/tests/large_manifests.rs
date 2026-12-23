// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Files of the object plane with long chunk lists, on the real metadata engine and a small file
//! system.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir};
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::engine::{Commit, MetadataEngine, WriteTxn};
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_metadata::schema::manifest_key;
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::manifest::{Extent, ExtentKind};
use nerofs_storage::object::tier::{LocalTier, SimObject};

use super::{DATASET, clock, dyn_clock, manual_options};
use crate::data_object::ObjectData;
use crate::vfs::apply::MANIFEST_PIECE;
use crate::vfs::{SetAttr, Vfs};

const ROOT: InodeId = InodeId::ROOT;
const MIB: u64 = 1 << 20;
/// A chunk, and one byte of hole before the next one.
const STEP: u64 = 4097;

type RedbVfs = Vfs<BatchEngine<RedbBackend>, SimDir, ObjectData<SimObject>>;

fn open(meta: &Path, dir: &SimDir, packs: &SimObject) -> RedbVfs {
    let tier = LocalTier::open(packs.clone(), DATASET, 1 << 30, 16 << 10).unwrap();
    let policy = ChunkPolicy::TestSmallFastCdc;
    let data = ObjectData::new(tier, DATASET, None, policy, u64::MAX);
    let engine = Arc::new(redb_engine::open(meta).unwrap());
    Vfs::open(
        engine,
        dir.clone(),
        Arc::new(data),
        DATASET,
        dyn_clock(&clock()),
        manual_options(),
    )
    .unwrap()
}

fn size(n: u64) -> SetAttr {
    SetAttr {
        size: Some(n),
        ..SetAttr::default()
    }
}

/// Files whose chunk lists look as many separate small writes would leave them.
fn long_lists(
    meta: &Path,
    dir: &SimDir,
    packs: &SimObject,
    files: u64,
    holes: u64,
) -> Vec<InodeId> {
    let su = Principal::root();
    let end = holes * STEP + 4096;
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
        for i in 1..=holes {
            m.extents.push(Extent {
                file_offset: i * STEP - 1,
                plain_len: 1,
                kind: ExtentKind::Hole,
            });
            m.extents.push(Extent {
                file_offset: i * STEP,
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

fn avail(meta: &Path) -> (u64, u64) {
    let engine = redb_engine::open(meta).unwrap();
    let room = engine.host_room().unwrap().unwrap();
    (room.avail_bytes, room.reserve_bytes())
}

/// Each checkpoint writes the whole list of a changed file again, however small the change. What was
/// accepted must fit: a dataset that cannot write its checkpoint cannot be opened again either.
/// Needs a file system of its own of about 512 MiB in `NEROFS_VFS_MEDIUM_FS_DIR`; without it the
/// test does nothing.
#[test]
fn small_writes_to_long_lists_never_fail_the_dataset() {
    let Some(small) = std::env::var_os("NEROFS_VFS_MEDIUM_FS_DIR") else {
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
        let (free, reserve) = avail(&meta);
        let mut other = std::fs::File::create(own.path().join("other")).unwrap();
        for _ in 0..free.saturating_sub(reserve + left * MIB) / MIB {
            other.write_all(&vec![1; 1 << 20]).unwrap();
        }
        let mut v = open(&meta, &dir, &packs);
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
    println!("accepted {}, refused {}", outcomes[0], outcomes[1]);
    assert!(outcomes.iter().all(|&n| n > 20), "{outcomes:?}");
}
