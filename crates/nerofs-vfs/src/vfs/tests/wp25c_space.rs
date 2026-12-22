// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.5c tests: snapshots while the metadata engine is on a small file system. Every change of an
//! old row copies it for the snapshot, so even removing files takes room; the dataset must refuse in
//! time, open again and get the room back when snapshots are deleted.
//!
//! The directory is given in `NEROFS_VFS_SMALL_FS_DIR`, for example
//! `mount -t tmpfs -o size=16m`; without it the tests do nothing. They measure its free space, so run
//! them with `--test-threads 1`.

use std::path::Path;
use std::sync::Arc;

use nerofs_core::id::InodeId;
use nerofs_core::time::SystemClock;
use nerofs_core::{ErrorKind, Result};
use nerofs_journal::sim::SimDir;
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::tier::{LocalTier, SimObject};

use super::{DATASET, root};
use crate::data_object::ObjectData;
use crate::state::{LockOwner, ProtocolKind, ShareAccess, ShareMode};
use crate::vfs::{RestoreOptions, SetAttr, Vfs, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;

type SmallVfs = Vfs<BatchEngine<RedbBackend>, SimDir, ObjectData<SimObject>>;

/// Only the metadata is on the small file system.
struct Disk {
    tmp: tempfile::TempDir,
    journal: SimDir,
    packs: SimObject,
}

impl Disk {
    fn new(base: &Path) -> Self {
        Self {
            tmp: tempfile::tempdir_in(base).unwrap(),
            journal: SimDir::new(),
            packs: SimObject::new(),
        }
    }

    fn open(&self) -> SmallVfs {
        let tier = LocalTier::open(self.packs.clone(), DATASET, 1 << 30, 1 << 20).unwrap();
        let data = ObjectData::new(tier, DATASET, None, ChunkPolicy::TestSmallFastCdc, 1 << 30);
        Vfs::open(
            Arc::new(redb_engine::open(self.tmp.path()).unwrap()),
            self.journal.clone(),
            Arc::new(data),
            DATASET,
            Arc::new(SystemClock::new()),
            VfsOptions::default(),
        )
        .unwrap()
    }

    /// A dataset of empty files that leaves `free` percent of the file system.
    fn filled(&self, free: u64) -> (SmallVfs, usize) {
        let v = self.open();
        let mut files = 0;
        loop {
            let room = v.inner.engine.host_room().unwrap().unwrap();
            if room.avail_bytes * 100 < room.total_bytes * free {
                return (v, files);
            }
            for _ in 0..200 {
                v.create(&root(), ROOT, &name(files), 0o600).unwrap();
                files += 1;
            }
            v.checkpoint().unwrap();
        }
    }
}

fn name(n: usize) -> Vec<u8> {
    format!("file-{n:08}").into_bytes()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Chmod(u32),
    Unlink,
}

impl Change {
    fn make(self, v: &SmallVfs, n: usize) -> Result<()> {
        match self {
            Self::Chmod(mode) => {
                let id = v.lookup(&root(), ROOT, &name(n))?.ino;
                let attr = SetAttr {
                    mode: Some(mode),
                    ..SetAttr::default()
                };
                v.setattr(&root(), id, attr).map(drop)
            }
            Self::Unlink => v.unlink(&root(), ROOT, &name(n)).map(drop),
        }
    }

    /// Changes the files in `range` until one is refused, and says which.
    fn until_refused(self, v: &SmallVfs, range: std::ops::Range<usize>) -> Option<usize> {
        for n in range {
            if let Err(e) = self.make(v, n) {
                assert_eq!(e.kind(), ErrorKind::NoSpace, "{self:?} {n}: {e}");
                return Some(n);
            }
        }
        None
    }
}

fn healthy(v: &SmallVfs, ctx: &str) {
    v.sync().unwrap();
    v.checkpoint().unwrap();
    assert!(v.failures().is_empty(), "{ctx}: {:?}", v.failures());
}

fn small_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("NEROFS_VFS_SMALL_FS_DIR").map(Into::into)
}

/// Whatever is changed while a snapshot is live, the copies end in `NoSpace` and not in a dataset
/// that has failed or cannot be opened. The snapshot is whole, and deleting it lets the rest of the
/// changes through.
#[test]
fn copies_for_a_snapshot_never_fill_the_metadata() {
    let Some(base) = small_dir() else { return };
    for change in [Change::Chmod(0o640), Change::Unlink] {
        for free in [20, 10] {
            let ctx = format!("{change:?}, {free} % free");
            let disk = Disk::new(&base);
            let (v, files) = disk.filled(free);
            let id = v.create_snapshot("s").unwrap().snapshot_id;
            let stopped = change.until_refused(&v, 0..files);
            println!("{ctx}: {files} files, refused at {stopped:?}");
            let stopped = stopped.unwrap_or_else(|| panic!("{ctx}: never refused"));
            healthy(&v, &ctx);
            drop(v);

            let v = disk.open();
            assert!(v.verify_snapshot(id, true).unwrap().is_clean(), "{ctx}");
            let view = v.snapshot_view(id).unwrap();
            for n in 0..files {
                let old = view.lookup(&root(), ROOT, &name(n)).unwrap();
                assert_eq!(old.mode & 0o777, 0o600, "{ctx}: file {n}");
            }
            v.delete_snapshot(id).unwrap();
            v.finish_snapshot_cleanup().unwrap();
            assert_eq!(change.until_refused(&v, stopped..files), None, "{ctx}");
            healthy(&v, &ctx);
            drop(v);
            drop(disk.open());
        }
    }
}

/// Deleting the newer of two snapshots hands its copies to the older one. That is done on a full
/// file system too, and the older one keeps what it showed.
#[test]
fn a_deleted_snapshot_hands_its_copies_on_without_room() {
    let Some(base) = small_dir() else { return };
    let disk = Disk::new(&base);
    let (v, files) = disk.filled(20);
    let old = v.create_snapshot("old").unwrap().snapshot_id;
    let new = v.create_snapshot("new").unwrap().snapshot_id;
    assert!(Change::Chmod(0o640).until_refused(&v, 0..files).is_some());
    v.delete_snapshot(new).unwrap();
    v.finish_snapshot_cleanup().unwrap();
    healthy(&v, "handed on");
    drop(v);
    let v = disk.open();
    assert!(v.verify_snapshot(old, true).unwrap().is_clean());
    let view = v.snapshot_view(old).unwrap();
    for n in 0..files {
        let attr = view.lookup(&root(), ROOT, &name(n)).unwrap();
        assert_eq!(attr.mode & 0o777, 0o600, "file {n}");
    }
    v.delete_snapshot(old).unwrap();
    v.finish_snapshot_cleanup().unwrap();
    assert_eq!(Change::Chmod(0o600).until_refused(&v, 0..files), None);
    healthy(&v, "both deleted");
}

/// A restore that does not fit is refused before it starts and hands the dataset back unharmed; one
/// that fits is completed.
#[test]
fn a_restore_without_room_changes_nothing() {
    let Some(base) = small_dir() else { return };
    let mut refused = 0;
    let mut done = 0;
    for free in [70, 40, 12] {
        let disk = Disk::new(&base);
        let (v, files) = disk.filled(free);
        let id = v.create_snapshot("s").unwrap().snapshot_id;
        // With much room every file is changed, with little room as many as fit.
        let changed = Change::Chmod(0o640).until_refused(&v, 0..files);
        let changed = changed.unwrap_or(files);
        let mode = |v: &SmallVfs, n: usize| v.lookup(&root(), ROOT, &name(n)).unwrap().mode & 0o777;
        let outcome = v.restore_snapshot(id, RestoreOptions::default());
        println!(
            "{free} % free: {files} files, {changed} changed, {}",
            outcome.is_ok()
        );
        let restored = match outcome {
            Ok(_) => {
                done += 1;
                true
            }
            Err(e) => {
                assert_eq!(e.error.kind(), ErrorKind::NoSpace, "{}", e.error);
                let v = *e.dataset.expect("handed back");
                healthy(&v, "refused restore");
                assert_eq!(mode(&v, 0), 0o640);
                refused += 1;
                false
            }
        };
        let v = disk.open();
        assert!(v.verify_snapshot(id, true).unwrap().is_clean());
        for n in 0..files {
            let want = if restored || n >= changed {
                0o600
            } else {
                0o640
            };
            assert_eq!(mode(&v, n), want, "file {n}");
        }
        healthy(&v, "after the restore");
    }
    assert!(refused > 0 && done > 0, "{refused} refused, {done} done");
}

/// The last close of a removed file is accepted when there is no room to copy its rows for a
/// snapshot; the file goes when the dataset opens with room again.
#[test]
fn a_removed_open_file_waits_for_room() {
    let Some(base) = small_dir() else { return };
    let disk = Disk::new(&base);
    let (v, files) = disk.filled(20);
    let big = v.create(&root(), ROOT, b"big", 0o600).unwrap().ino;
    for n in 0..4 {
        let flags = crate::vfs::SetXattrFlags::Default;
        let ns = nerofs_metadata::schema::XattrNamespace::User;
        let key = format!("x{n}").into_bytes();
        v.setxattr(&root(), big, ns, &key, &[7; 60_000], flags)
            .unwrap();
    }
    let id = v.create_snapshot("s").unwrap().snapshot_id;
    let owner = LockOwner {
        protocol: ProtocolKind::Smb,
        id: vec![1],
    };
    let handle = v
        .open_handle(&root(), big, owner, ShareAccess::READ, ShareMode::ALL)
        .unwrap();
    v.unlink(&root(), ROOT, b"big").unwrap();
    assert!(Change::Chmod(0o640).until_refused(&v, 0..files).is_some());
    v.close_handle(handle).unwrap();
    healthy(&v, "closed");
    assert!(v.getattr(big).is_ok(), "left in place");
    drop(v);
    let v = disk.open();
    assert!(v.getattr(big).is_ok(), "still no room");
    assert!(v.verify_snapshot(id, true).unwrap().is_clean());
    v.delete_snapshot(id).unwrap();
    v.finish_snapshot_cleanup().unwrap();
    healthy(&v, "deleted");
    drop(v);
    let v = disk.open();
    assert_eq!(v.getattr(big).unwrap_err().kind(), ErrorKind::Stale);
}
