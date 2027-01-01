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

use std::collections::BTreeMap;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::SystemClock;
use nerofs_core::{ErrorKind, Result};
use nerofs_journal::sim::SimDir;
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_metadata::profile::SemanticProfile;
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_metadata::scrub_rows::MAX_FINDINGS;
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::gc::GcPolicy;
use nerofs_storage::object::tier::{LocalTier, SimObject};

use super::sim_keys::SimKeys;
use super::wp25d_domains::admin;
use super::{DATASET, env_count, root};
use crate::data_object::ObjectData;
use crate::state::{LockOwner, ProtocolKind, ShareAccess, ShareMode};
use crate::vfs::{
    EraseOptions, RecoverRequest, RestoreOptions, SetAttr, SnapshotState, Vfs, VfsOptions,
};

const ROOT: InodeId = InodeId::ROOT;

type SmallVfs = Vfs<BatchEngine<RedbBackend>, SimDir, ObjectData<SimObject>>;

/// Only the metadata is on the small file system.
struct Disk {
    tmp: tempfile::TempDir,
    journal: SimDir,
    packs: SimObject,
    keys: Option<SimKeys>,
    /// Between two checkpoints.
    interval: Duration,
}

impl Disk {
    fn new(base: &Path) -> Self {
        Self {
            tmp: tempfile::tempdir_in(base).unwrap(),
            journal: SimDir::new(),
            packs: SimObject::new(),
            keys: None,
            interval: VfsOptions::default().checkpoint_interval,
        }
    }

    fn open(&self) -> SmallVfs {
        let tier = LocalTier::open(self.packs.clone(), DATASET, 1 << 30, 1 << 20).unwrap();
        let crypto = self.keys.as_ref().map(SimKeys::crypto);
        let policy = ChunkPolicy::TestSmallFastCdc;
        let data = ObjectData::new(tier, DATASET, crypto.clone(), policy, 1 << 40);
        Vfs::open(
            Arc::new(redb_engine::open(self.tmp.path()).unwrap()),
            self.journal.clone(),
            Arc::new(data),
            DATASET,
            Arc::new(SystemClock::new()),
            VfsOptions {
                crypto,
                key_store: self.keys.as_ref().map(SimKeys::handle),
                checkpoint_interval: self.interval,
                ..VfsOptions::default()
            },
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

    /// Something else on the file system leaves a little less than half of the reserve.
    fn short_of_room(&self, v: &SmallVfs) {
        let room = v.inner.engine.host_room().unwrap().unwrap();
        let left = room.reserve_bytes() / 16 * 7;
        let other = vec![1; usize::try_from(room.avail_bytes - left).unwrap()];
        std::fs::write(self.tmp.path().join("other"), other).unwrap();
    }

    /// Something else takes all that is left, also of the reserve. Returns its file.
    fn fill_to_the_last_byte(&self, v: &SmallVfs) -> PathBuf {
        let other = self.tmp.path().join("other");
        let mut file = std::fs::File::create(&other).unwrap();
        while std::io::Write::write_all(&mut file, &[1; 4096]).is_ok() {}
        let left = v.inner.engine.host_room().unwrap().unwrap().avail_bytes;
        assert_eq!(left, 0, "the disk is not full");
        other
    }
}

/// redb writes more when it closes a file than when it opens one. What the check repaired and closed in
/// memory is done to the file only with room for it: on a disk that something else filled the metadata
/// must still open, after a clean end and after a kill.
#[test]
fn metadata_opens_without_a_free_byte() {
    let Some(base) = small_dir() else { return };
    for closed in [true, false] {
        let disk = Disk::new(&base);
        let (v, files) = disk.filled(30);
        if closed {
            v.close().unwrap();
        } else {
            // What a killed process leaves.
            let at = disk.tmp.path().join(redb_engine::FILE_NAME);
            let bytes = std::fs::read(&at).unwrap();
            drop(v);
            // Without the holes the file takes more room.
            let file = std::fs::File::create(&at).unwrap();
            file.set_len(bytes.len() as u64).unwrap();
            for (block, n) in bytes.chunks(4096).zip(0u64..) {
                if block.iter().any(|&b| b != 0) {
                    FileExt::write_all_at(&file, block, n * 4096).unwrap();
                }
            }
        }
        let other = disk.tmp.path().join("other");
        let mut file = std::fs::File::create(&other).unwrap();
        while std::io::Write::write_all(&mut file, &[1; 4096]).is_ok() {}
        drop(file);
        let engine = redb_engine::open(disk.tmp.path()).unwrap();
        assert!(engine.open_report().verified);
        drop(engine);
        std::fs::remove_file(other).unwrap();
        let v = disk.open();
        for n in [0, files - 1] {
            v.lookup(&root(), ROOT, &name(n)).unwrap();
        }
        v.close().unwrap();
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
    let dir = std::env::var_os("NEROFS_VFS_SMALL_FS_DIR").map(Into::into);
    if dir.is_none() {
        println!("SKIPPED: NEROFS_VFS_SMALL_FS_DIR is not set");
    }
    dir
}

/// As [`small_dir`], for a test whose few files fill 16 MiB but not much more.
fn tiny_dir() -> Option<std::path::PathBuf> {
    let dir = small_dir()?;
    let place = tempfile::tempdir_in(&dir).unwrap();
    let engine = redb_engine::open(place.path()).unwrap();
    let total = engine.host_room().unwrap().unwrap().total_bytes;
    if total > 32 << 20 {
        println!("SKIPPED: {total} bytes are too many for this test");
        return None;
    }
    Some(dir)
}

/// Whatever is changed while a snapshot is live, the copies end in `NoSpace` and not in a dataset
/// that has failed or cannot be opened. The snapshot is whole, and deleting it lets the rest of the
/// changes through.
#[test]
fn copies_for_a_snapshot_never_fill_the_metadata() {
    let Some(base) = small_dir() else { return };
    // Removing a file also gives room back, so with 20 % free all of them may fit.
    for (change, room) in [(Change::Chmod(0o640), [20, 10]), (Change::Unlink, [15, 10])] {
        for free in room {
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

/// An erase copies rows for a snapshot too, but nothing may stop it: it uses the reserve.
#[test]
fn an_erase_needs_no_room() {
    let Some(base) = small_dir() else { return };
    let mut disk = Disk::new(&base);
    disk.keys = Some(SimKeys::new(0x25C_5001));
    let v = disk.open();
    let secret = v.mkdir(&root(), ROOT, b"secret", 0o700).unwrap().ino;
    let domain = v.set_directory_domain(&admin(), secret).unwrap();
    v.create(&root(), secret, b"f", 0o600).unwrap();
    v.close().unwrap();
    let (v, files) = disk.filled(10);
    let snap = v.create_snapshot("s").unwrap().snapshot_id;
    let stopped = Change::Chmod(0o640).until_refused(&v, 0..files);
    assert!(stopped.is_some());

    let delay = Duration::ZERO;
    let job = v.request_erase(&admin(), domain, EraseOptions { delay });
    v.seal_erase(job.unwrap().id).unwrap().unwrap();
    while !v.advance_erases().unwrap().moved.is_empty() {}
    healthy(&v, "erased");
    let e = v.lookup(&root(), ROOT, b"secret").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NotFound);
    // Ordinary changes are still refused, and do not take the reserve that the erase used. How much
    // can be used again inside the metadata file is counted only now and then, so after a while one
    // or two find room there.
    let mut stopped = stopped.unwrap();
    for _ in 0..3 {
        std::thread::sleep(Duration::from_millis(100));
        let again = Change::Chmod(0o640).until_refused(&v, stopped..files);
        let again = again.unwrap();
        assert!(again < stopped + 4, "{again} after {stopped}");
        stopped = again;
        let left = v.inner.engine.host_room().unwrap().unwrap();
        assert!(left.avail_bytes > left.reserve_bytes() / 8 * 7, "{left:?}");
    }
    drop(v);
    let v = disk.open();
    assert!(v.verify_snapshot(snap, true).unwrap().is_clean());
    healthy(&v, "opened again");
}

/// The rows of an erase go only while the pages they free can be used again.
#[test]
fn a_purge_waits_for_readers_when_room_is_short() {
    let Some(base) = small_dir() else { return };
    let mut disk = Disk::new(&base);
    disk.keys = Some(SimKeys::new(0x25C_5002));
    let v = disk.open();
    let secret = v.mkdir(&root(), ROOT, b"secret", 0o700).unwrap().ino;
    let domain = v.set_directory_domain(&admin(), secret).unwrap();
    for n in 0..500 {
        v.create(&root(), secret, &name(n), 0o600).unwrap();
    }
    v.checkpoint().unwrap();
    let delay = Duration::ZERO;
    let job = v.request_erase(&admin(), domain, EraseOptions { delay });
    v.seal_erase(job.unwrap().id).unwrap().unwrap();
    v.checkpoint().unwrap();
    disk.short_of_room(&v);

    let reader = v.inner.engine.read().unwrap();
    let purged = |v: &SmallVfs| v.list_erases().unwrap()[0].purged_at_ns != 0;
    for _ in 0..3 {
        v.advance_erases().unwrap();
    }
    assert!(!purged(&v), "it did not wait");
    let left = v.inner.engine.host_room().unwrap().unwrap();
    assert!(left.avail_bytes > left.reserve_bytes() / 4, "{left:?}");
    drop(reader);
    for _ in 0..3 {
        v.advance_erases().unwrap();
    }
    assert!(purged(&v));
    healthy(&v, "erased");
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

/// Bringing back a folder needs more room than is left. Nothing of it stays, and the dataset goes on.
#[test]
fn a_recovery_without_room_leaves_nothing() {
    let Some(base) = small_dir() else { return };
    let disk = Disk::new(&base);
    let v = disk.open();
    let dir = v.mkdir(&root(), ROOT, b"dir", 0o700).unwrap().ino;
    let mut files = 0;
    let room = || v.inner.engine.host_room().unwrap().unwrap();
    while room().avail_bytes * 100 > room().total_bytes * 40 {
        for _ in 0..200 {
            v.create(&root(), dir, &name(files), 0o600).unwrap();
            files += 1;
        }
        v.checkpoint().unwrap();
    }
    let id = v.create_snapshot("before").unwrap().snapshot_id;
    let recover = |v: &SmallVfs, path: &[Vec<u8>]| {
        let request = RecoverRequest {
            snapshot: id,
            path,
            to: None,
            label: "old",
        };
        v.recover_path(request, &|| false)
    };
    let shown = |v: &SmallVfs| {
        let top = v.readdir(&root(), ROOT, 0, 0, 10).unwrap().entries.len();
        (top, v.getattr(dir).unwrap().size)
    };
    let refused = recover(&v, &[b"dir".to_vec()]).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::NoSpace, "{refused}");
    healthy(&v, "refused");
    let files = u64::try_from(files).unwrap();
    assert_eq!(shown(&v), (1, files));
    recover(&v, &[b"dir".to_vec(), name(0)]).unwrap();
    v.close().unwrap();
    let v = disk.open();
    healthy(&v, "opened again");
    assert_eq!(shown(&v), (1, files + 1));
}

/// Others have filled the file system to the last byte. Nothing about snapshots may then stop the dataset:
/// taking and deleting are refused before anything is noted, and a cleanup that had begun waits.
#[test]
fn without_a_free_byte_snapshots_wait_and_the_dataset_goes_on() {
    let Some(base) = small_dir() else { return };
    let disk = Disk::new(&base);
    let (v, files) = disk.filled(50);
    let ids: Vec<_> = (0..4)
        .map(|n| {
            let id = v.create_snapshot(&format!("s{n}")).unwrap().snapshot_id;
            for i in 0..files / 20 {
                Change::Chmod(0o640 + n).make(&v, i).unwrap();
            }
            id
        })
        .collect();
    // One is deleted, and its cleanup has not ended.
    let reader = v.inner.engine.read().unwrap();
    v.delete_snapshot(ids[0]).unwrap();
    let other = disk.fill_to_the_last_byte(&v);
    drop(reader);
    for _ in 0..3 {
        for id in &ids[1..] {
            let refused = v.delete_snapshot(*id).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::NoSpace, "{refused}");
        }
        let refused = v.create_snapshot("more").unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::NoSpace, "{refused}");
        std::thread::sleep(Duration::from_millis(200));
        assert!(v.failures().is_empty(), "{:?}", v.failures());
    }
    let live = |v: &SmallVfs| v.live_snapshot_count();
    assert_eq!(live(&v), 3);

    std::fs::remove_file(other).unwrap();
    for id in &ids[1..] {
        v.delete_snapshot(*id).unwrap();
    }
    v.finish_snapshot_cleanup().unwrap();
    assert!(v.list_snapshots().unwrap().is_empty());
    healthy(&v, "after room was made");
}

/// The same with changes that no checkpoint has stored yet: the collection of unused data asks for one, and so
/// does the time. Both wait, and the journal keeps the changes.
#[test]
fn without_a_free_byte_checkpoints_wait_and_the_dataset_goes_on() {
    let Some(base) = small_dir() else { return };
    let mut disk = Disk::new(&base);
    disk.interval = Duration::from_secs(5);
    let (v, files) = disk.filled(50);
    for n in 0..3 {
        v.create_snapshot(&format!("s{n}")).unwrap();
        for i in 0..files / 20 {
            Change::Chmod(0o600 + n).make(&v, i).unwrap();
        }
    }
    // This one makes the last checkpoint, so that the next is due only after the disk is full.
    v.create_snapshot("last").unwrap();
    for i in 0..200 {
        Change::Chmod(0o610).make(&v, i).unwrap();
    }
    let other = disk.fill_to_the_last_byte(&v);
    for _ in 0..3 {
        let refused = v.run_gc(&GcPolicy::default()).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::NoSpace, "{refused}");
        assert_eq!(v.checkpoint().unwrap_err().kind(), ErrorKind::NoSpace);
        assert!(v.failures().is_empty(), "{:?}", v.failures());
    }
    let before = v.stats().checkpoints;
    std::thread::sleep(disk.interval + Duration::from_millis(500));
    assert!(v.failures().is_empty(), "{:?}", v.failures());
    assert_eq!(v.stats().checkpoints, before);
    let id = v.lookup(&root(), ROOT, &name(0)).unwrap().ino;
    assert_eq!(v.getattr(id).unwrap().mode & 0o7777, 0o610);

    std::fs::remove_file(other).unwrap();
    v.checkpoint().unwrap();
    v.run_gc(&GcPolicy::default()).unwrap();
    healthy(&v, "after room was made");
}

/// It is closed, or the power fails, while checkpoints wait.
#[test]
fn changes_that_wait_for_room_survive_a_restart() {
    let Some(base) = small_dir() else { return };
    for close in [false, true] {
        let disk = Disk::new(&base);
        let (v, files) = disk.filled(50);
        v.create_snapshot("s").unwrap();
        for i in 0..files / 20 {
            Change::Chmod(0o604).make(&v, i).unwrap();
        }
        v.sync().unwrap();
        let other = disk.fill_to_the_last_byte(&v);
        assert_eq!(v.checkpoint().unwrap_err().kind(), ErrorKind::NoSpace);
        if close {
            // It may or may not find room inside the file.
            let _ = v.close();
        } else {
            drop(v);
        }
        std::fs::remove_file(other).unwrap();
        let v = disk.open();
        for i in 0..files / 20 {
            let id = v.lookup(&root(), ROOT, &name(i)).unwrap().ino;
            assert_eq!(v.getattr(id).unwrap().mode & 0o7777, 0o604);
        }
        healthy(&v, "opened again");
    }
}

/// Switches that a dataset keeps in memory as well. The disk fills up before the switch, or right after its
/// record was logged; in both cases memory and store must agree afterwards.
#[test]
fn a_switch_without_a_free_byte_is_refused_or_done() {
    let Some(base) = small_dir() else { return };
    let disk = Disk::new(&base);
    let (v, _) = disk.filled(50);
    v.checkpoint().unwrap();
    for on in [true, false] {
        // Nothing waits, so the first checkpoint of the switch has nothing to do.
        let other = disk.fill_to_the_last_byte(&v);
        let refused = v.set_quota_accounting(on).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::NoSpace, "{refused}");
        let refused = v.switch_profile(SemanticProfile::Windows).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::NoSpace, "{refused}");
        assert_eq!(v.quota_accounting(), !on);
        assert_eq!(v.profile(), SemanticProfile::Posix);
        Change::Unlink.make(&v, usize::from(on)).unwrap();
        std::fs::remove_file(other).unwrap();
        v.set_quota_accounting(on).unwrap();
        assert_eq!(v.quota_accounting(), on);
        if on {
            Change::Unlink.make(&v, 2).unwrap();
            assert!(v.verify_quotas().unwrap().is_empty());
        }
        healthy(&v, "after the switch");
    }
    // What was logged counts, although the checkpoint after it is put off.
    v.reserve_ids(&mut v.begin().unwrap()).unwrap();
    let other = disk.fill_to_the_last_byte(&v);
    v.settle_logged().unwrap();
    assert_eq!(v.checkpoint().unwrap_err().kind(), ErrorKind::NoSpace);
    std::fs::remove_file(other).unwrap();
    drop(v);
    healthy(&disk.open(), "opened again");
}

/// While something reads, the pages that a cleanup frees cannot be used again. On a nearly full file
/// system it then waits for the reader and does not use up the last room.
#[test]
fn a_cleanup_waits_for_readers_when_room_is_short() {
    let Some(base) = small_dir() else { return };
    let disk = Disk::new(&base);
    let (v, files) = disk.filled(20);
    let old = v.create_snapshot("old").unwrap().snapshot_id;
    v.create_snapshot("new").unwrap();
    let refused = Change::Chmod(0o640).until_refused(&v, 0..files);
    assert!(refused.is_some());
    let new = v.list_snapshots().unwrap().last().unwrap().snapshot_id;
    let room = || v.inner.engine.host_room().unwrap().unwrap();

    let reader = v.inner.engine.read().unwrap();
    v.delete_snapshot(new).unwrap();
    v.finish_snapshot_cleanup().unwrap();
    assert_eq!(v.list_snapshots().unwrap().len(), 2, "it did not wait");
    // One step may go below the half where it stops.
    let left = room();
    assert!(left.avail_bytes > left.reserve_bytes() / 4, "{left:?}");
    healthy(&v, "while it waits");
    drop(reader);

    v.finish_snapshot_cleanup().unwrap();
    assert_eq!(v.list_snapshots().unwrap().len(), 1);
    healthy(&v, "cleaned up");
    drop(v);
    let v = disk.open();
    assert!(v.verify_snapshot(old, true).unwrap().is_clean());
    healthy(&v, "opened again");
}

/// Reads that come and go keep nothing for long, so the cleanup goes on beside them however little
/// room there is.
#[test]
fn a_cleanup_goes_on_beside_short_reads() {
    let Some(base) = small_dir() else { return };
    let disk = Disk::new(&base);
    let (v, files) = disk.filled(20);
    let old = v.create_snapshot("old").unwrap().snapshot_id;
    let new = v.create_snapshot("new").unwrap().snapshot_id;
    assert!(Change::Chmod(0o640).until_refused(&v, 0..files).is_some());
    disk.short_of_room(&v);

    let done = AtomicBool::new(false);
    let finished = std::thread::scope(|s| {
        for t in 0..4 {
            let (v, done) = (&v, &done);
            s.spawn(move || {
                for n in (0..files).cycle().skip(t * 100) {
                    if done.load(Ordering::SeqCst) {
                        break;
                    }
                    v.lookup(&root(), ROOT, &name(n)).unwrap();
                }
            });
        }
        v.delete_snapshot(new).unwrap();
        let finished = (0..1000).any(|_| {
            std::thread::sleep(Duration::from_millis(10));
            v.finish_snapshot_cleanup().unwrap();
            v.list_snapshots().unwrap().len() == 1
        });
        done.store(true, Ordering::SeqCst);
        finished
    });
    assert!(
        finished,
        "it waited for reads that had not ended all at once"
    );
    healthy(&v, "cleaned up");
    assert!(v.verify_snapshot(old, true).unwrap().is_clean());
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

/// Sets `n` far apart bytes, so that the file has `n` data extents and its manifest is large.
fn scatter(v: &SmallVfs, id: InodeId, n: u64) {
    for i in 0..n {
        let bytes = i.to_be_bytes();
        v.write(&root(), id, i << 17, &bytes, Durability::Volatile)
            .unwrap();
    }
    v.sync().unwrap();
    v.checkpoint().unwrap();
}

/// Creates empty files until there is no room for more.
fn fill_up(v: &SmallVfs) -> usize {
    let mut files = 0;
    let refused = loop {
        match v.create(&root(), ROOT, &name(files), 0o600) {
            Ok(_) => files += 1,
            Err(e) => break e,
        }
    };
    assert_eq!(refused.kind(), ErrorKind::NoSpace, "{refused}");
    healthy(v, "filled");
    files
}

/// Files that were removed while open are removed for good by the next open. Together their copies
/// for the snapshot can need more room than there is, although each one alone would fit.
#[test]
fn many_removed_open_files_never_keep_the_dataset_closed() {
    let Some(base) = small_dir() else { return };
    let disk = Disk::new(&base);
    let v = disk.open();
    let files: Vec<_> = (0..52)
        .map(|n| {
            let id = v.create(&root(), ROOT, &name(n), 0o600).unwrap().ino;
            scatter(&v, id, 2000);
            id
        })
        .collect();
    let snapshot = v.create_snapshot("s").unwrap().snapshot_id;
    for (n, id) in files.iter().enumerate() {
        let owner = LockOwner::new(ProtocolKind::Smb, vec![1]);
        v.open_handle(&root(), *id, owner, ShareAccess::READ, ShareMode::ALL)
            .unwrap();
        v.unlink(&root(), ROOT, &name(n)).unwrap();
    }
    healthy(&v, "removed");
    // The process ends with the files open.
    drop(v);
    let left = |v: &SmallVfs| files.iter().filter(|f| v.getattr(**f).is_ok()).count();
    for _ in 0..3 {
        let v = disk.open();
        println!("{} of {} removed files left", left(&v), files.len());
        assert!(left(&v) < files.len(), "one at a time they fit");
        assert!(v.verify_snapshot(snapshot, true).unwrap().is_clean());
        healthy(&v, "opened again");
    }
    let v = disk.open();
    v.delete_snapshot(snapshot).unwrap();
    v.finish_snapshot_cleanup().unwrap();
    drop(v);
    assert_eq!(left(&disk.open()), 0);
}

/// Without room a large row cannot move to the older snapshot. It waits, the dataset goes on, and
/// both snapshots can still be deleted.
#[test]
fn a_large_row_that_cannot_move_waits() {
    let Some(base) = tiny_dir() else { return };
    let disk = Disk::new(&base);
    let v = disk.open();
    let big = v.create(&root(), ROOT, b"big", 0o600).unwrap().ino;
    scatter(&v, big, 20_000);
    let old = v.create_snapshot("old").unwrap().snapshot_id;
    let new = v.create_snapshot("new").unwrap().snapshot_id;
    v.write(&root(), big, 0, b"changed", Durability::Volatile)
        .unwrap();
    healthy(&v, "copied");
    fill_up(&v);
    v.delete_snapshot(new).unwrap();
    v.finish_snapshot_cleanup().unwrap();
    healthy(&v, "deleted the newer one");
    let states = |v: &SmallVfs| -> Vec<_> {
        let all = v.list_snapshots().unwrap();
        all.iter().map(|s| (s.snapshot_id, s.state)).collect()
    };
    let waiting = [(old, SnapshotState::Live), (new, SnapshotState::Deleting)];
    assert_eq!(states(&v), waiting);
    drop(v);

    let v = disk.open();
    assert_eq!(states(&v), waiting);
    assert!(v.verify_snapshot(old, true).unwrap().is_clean());
    let view = v.snapshot_view(old).unwrap();
    assert_eq!(view.read(&root(), big, 0, 8).unwrap(), [0; 8]);
    v.unlink(&root(), ROOT, &name(0))
        .map(drop)
        .unwrap_or_else(|e| {
            assert_eq!(e.kind(), ErrorKind::NoSpace, "{e}");
        });
    v.delete_snapshot(old).unwrap();
    v.finish_snapshot_cleanup().unwrap();
    healthy(&v, "deleted both");
    assert_eq!(states(&v), []);
    v.unlink(&root(), ROOT, &name(1)).unwrap();
    drop(v);
    healthy(&disk.open(), "opened again");
}

/// Going back to a snapshot with fewer files gives room, so a full file system does not refuse it.
#[test]
fn a_restore_that_only_removes_files_needs_no_room() {
    let Some(base) = small_dir() else { return };
    let disk = Disk::new(&base);
    let v = disk.open();
    v.create(&root(), ROOT, b"old", 0o600).unwrap();
    let id = v.create_snapshot("s").unwrap().snapshot_id;
    let files = fill_up(&v);
    println!("{files} files");
    // With a safety snapshot all of them would be copied.
    let refused = v.restore_snapshot(id, RestoreOptions::default());
    let refused = refused.unwrap_err();
    assert_eq!(refused.error.kind(), ErrorKind::NoSpace);
    let v = *refused.dataset.unwrap();
    let without = RestoreOptions {
        safety_snapshot: false,
        ..RestoreOptions::default()
    };
    v.restore_snapshot(id, without).unwrap();
    let v = disk.open();
    assert!(v.lookup(&root(), ROOT, b"old").is_ok());
    let gone = v.lookup(&root(), ROOT, &name(0)).unwrap_err();
    assert_eq!(gone.kind(), ErrorKind::NotFound);
    assert!(v.verify_snapshot(id, true).unwrap().is_clean());
    v.create(&root(), ROOT, b"new", 0o600).unwrap();
    healthy(&v, "restored");
}

/// What the files show: name and mode.
type Shown = BTreeMap<Vec<u8>, u32>;

/// Random changes, snapshots, restores and restarts while the file system is nearly full. Whatever is
/// refused is refused with `NoSpace`; the dataset always opens, and every snapshot shows what it did
/// when it was taken.
#[test]
fn random_histories_with_little_room() {
    let Some(base) = tiny_dir() else { return };
    let seeds = env_count("NEROFS_SNAP_SPACE_SEEDS", 6);
    let mut counts = BTreeMap::<&str, [u32; 2]>::new();
    for seed in 0..seeds {
        let mut rng = SeededRng::new(0x5AACE + seed);
        let mut below = |n: u64| rng.next_u64().unwrap() % n;
        let disk = Disk::new(&base);
        let (mut v, files) = disk.filled(20 + 5 * (seed % 3));
        let mut live: Shown = (0..files).map(|n| (name(n), 0o600)).collect();
        let mut taken = BTreeMap::<u64, Shown>::new();
        let mut next = files;
        for op in 0..400 {
            let any = |shown: &Shown, at: u64| shown.keys().nth(at as usize).cloned();
            let ctx = format!("seed {seed}, operation {op}");
            let kind = below(20);
            let (what, done) = match kind {
                0..=5 => {
                    // Many at once, to get to the end of the room.
                    let mode = 0o600 | u32::try_from(below(0o100)).unwrap();
                    let from = below(live.len() as u64);
                    let some: Vec<_> = live.keys().skip(from as usize).take(150).cloned().collect();
                    let done = some.iter().try_for_each(|name| {
                        let id = v.lookup(&root(), ROOT, name)?.ino;
                        let attr = SetAttr {
                            mode: Some(mode),
                            ..SetAttr::default()
                        };
                        v.setattr(&root(), id, attr)?;
                        live.insert(name.clone(), mode);
                        Ok(())
                    });
                    ("chmod", done)
                }
                6..=8 => {
                    let some: Vec<_> = live.keys().take(100).cloned().collect();
                    let done = some.iter().try_for_each(|name| {
                        v.unlink(&root(), ROOT, name)?;
                        live.remove(name);
                        Ok(())
                    });
                    ("unlink", done)
                }
                9..=11 => {
                    let done = (0..100).try_for_each(|_| {
                        v.create(&root(), ROOT, &name(next), 0o600)?;
                        live.insert(name(next), 0o600);
                        next += 1;
                        Ok(())
                    });
                    ("create", done)
                }
                12 | 13 => {
                    // A manifest of about 90 kB.
                    let at = below(live.len() as u64);
                    let id = v.lookup(&root(), ROOT, &any(&live, at).unwrap());
                    let id = id.unwrap().ino;
                    let done = (0..1000u64).try_for_each(|i| {
                        let bytes = (i + op).to_be_bytes();
                        v.write(&root(), id, i << 17, &bytes, Durability::Volatile)
                            .map(drop)
                    });
                    ("write", done)
                }
                14 | 15 if taken.len() < 5 => {
                    let done = v.create_snapshot(&format!("s{op}")).map(|s| {
                        taken.insert(s.snapshot_id, live.clone());
                    });
                    ("snapshot", done)
                }
                14..=16 => {
                    let ids: Vec<_> = taken.keys().copied().collect();
                    if ids.is_empty() {
                        continue;
                    }
                    let id = ids[below(ids.len() as u64) as usize];
                    // Never refused.
                    v.delete_snapshot(id).unwrap();
                    taken.remove(&id);
                    if below(2) == 0 {
                        v.finish_snapshot_cleanup().unwrap();
                    }
                    ("delete snapshot", Ok(()))
                }
                17 => {
                    let ids: Vec<_> = taken.keys().copied().collect();
                    if ids.is_empty() {
                        continue;
                    }
                    let id = ids[below(ids.len() as u64) as usize];
                    let options = RestoreOptions {
                        safety_snapshot: false,
                        ..RestoreOptions::default()
                    };
                    let done = match v.restore_snapshot(id, options) {
                        Ok(_) => {
                            live = taken[&id].clone();
                            v = disk.open();
                            Ok(())
                        }
                        Err(e) => {
                            v = *e.dataset.expect(&ctx);
                            Err(e.error)
                        }
                    };
                    ("restore", done)
                }
                _ => {
                    // Without closing it: what was not checkpointed is replayed.
                    v.sync().unwrap();
                    let room = |v: &SmallVfs| v.inner.engine.host_room().unwrap().unwrap();
                    let before = room(&v);
                    drop(v);
                    v = disk.open();
                    // Opening may compact the metadata, which must not take the last room.
                    let floor = before.avail_bytes.min(before.reserve_bytes() / 4) / 2;
                    let left = room(&v).avail_bytes;
                    assert!(left >= floor, "{ctx}: {left} bytes left of {before:?}");
                    ("restart", Ok(()))
                }
            };
            counts.entry(what).or_default()[usize::from(done.is_err())] += 1;
            if let Err(e) = done {
                assert_eq!(e.kind(), ErrorKind::NoSpace, "{ctx}: {what}: {e}");
            }
            assert!(v.failures().is_empty(), "{ctx}: {:?}", v.failures());
            if op % 40 == 39 {
                healthy(&v, &ctx);
                for (name, mode) in &live {
                    let attr = v.lookup(&root(), ROOT, name).unwrap();
                    assert_eq!(attr.mode & 0o777, *mode, "{ctx}");
                }
                for (id, shown) in &taken {
                    assert!(v.verify_snapshot(*id, true).unwrap().is_clean(), "{ctx}");
                    let view = v.snapshot_view(*id).unwrap();
                    for (name, mode) in shown {
                        let attr = view.lookup(&root(), ROOT, name).unwrap();
                        assert_eq!(attr.mode & 0o777, *mode, "{ctx}: snapshot {id}");
                    }
                }
            }
        }
        for id in taken.keys() {
            v.delete_snapshot(*id).unwrap();
        }
        v.finish_snapshot_cleanup().unwrap();
        for name in live.keys() {
            v.unlink(&root(), ROOT, name).unwrap();
        }
        healthy(&v, "emptied");
        drop(v);
        healthy(&disk.open(), "opened after the last");
    }
    println!("done and refused: {counts:?}");
    assert!(counts["chmod"][1] > 0, "the room never ran out");
}

/// As many findings as are ever kept take more room than is left. What does not fit stays in memory,
/// and files can still be made, changed and removed.
#[test]
fn findings_never_fill_the_metadata() {
    let Some(base) = small_dir() else { return };
    for free in [60, 20, 8] {
        let disk = Disk::new(&base);
        let (v, files) = disk.filled(free);
        v.pretend_damage(MAX_FINDINGS).unwrap();
        for n in 0..300 {
            v.checkpoint().unwrap();
            if n % 3 == 0 {
                Change::Chmod(0o640).make(&v, n % files).unwrap();
            }
        }
        healthy(&v, "with findings");
        assert_eq!(
            v.scrub_findings(None, usize::MAX).unwrap().len(),
            MAX_FINDINGS
        );
        let room = v.inner.engine.host_room().unwrap().unwrap();
        println!("{free}%: {} of {} left", room.avail_bytes, room.total_bytes);
        assert!(room.avail_bytes >= room.reserve_bytes());
        for n in 0..files.min(500) {
            Change::Unlink.make(&v, n).unwrap();
        }
        v.close().unwrap();
        let v = disk.open();
        healthy(&v, "opened again");
        let kept = v.scrub_findings(None, usize::MAX).unwrap().len();
        println!("{free}%: {kept} findings stored");
        assert!(free == 60 || kept < MAX_FINDINGS);
        v.create(&root(), ROOT, b"new", 0o600).unwrap();
        v.close().unwrap();
    }
}
