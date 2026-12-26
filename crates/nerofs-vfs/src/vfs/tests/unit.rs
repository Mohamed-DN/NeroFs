// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Unit tests (`WP-1.5.md` §8.1, §8.4): operations and error precedence, attribute effects,
//! overlay, applier, checkpoint, durability, recovery refusals.

use std::sync::Arc;
use std::time::Duration;

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, InodeId, Lsn};
use nerofs_core::rand::SeededRng;
use nerofs_core::time::{Clock, Timestamp};
use nerofs_journal::Journal;
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::schema::{
    FORMAT_RECORD_LEN, FileType, FormatRecord, checkpoint_key, decode_data_lsn, encode_data_lsn,
    format_key,
};

use super::crash::{Stack, TVfs};
use super::{DATASET, id, kind, manual_options, root};
use crate::data::{ApplyMode, DataStore};
use crate::record::{self, MAX_FILE_SIZE, Record, Write};
use crate::vfs::recovery::log_at_open;
use crate::vfs::{ApplierMode, FailureCause, SetAttr, SetTime, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;

fn fresh() -> (Stack, TVfs) {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    (s, v)
}

fn now(s: &Stack) -> Timestamp {
    s.clock.now()
}

// ---------------------------------------------------------------------------------------------
// Names (§7.1) and error precedence (§7.2)
// ---------------------------------------------------------------------------------------------

#[test]
fn name_rules_in_order() {
    let (_s, v) = fresh();
    let long = vec![b'x'; 256];
    let cases: [(&[u8], ErrorKind); 6] = [
        (b"", ErrorKind::InvalidArgument),
        (&long, ErrorKind::NameTooLong),
        (b"a/b", ErrorKind::InvalidArgument),
        (b"a\0", ErrorKind::InvalidArgument),
        (b".", ErrorKind::InvalidArgument),
        (b"..", ErrorKind::InvalidArgument),
    ];
    for (name, want) in cases {
        assert_eq!(kind(v.create(&root(), ROOT, name, 0o644)), want, "{name:?}");
        assert_eq!(kind(v.mkdir(&root(), ROOT, name, 0o755)), want, "{name:?}");
        assert_eq!(kind(v.unlink(&root(), ROOT, name)), want, "{name:?}");
        assert_eq!(kind(v.rmdir(&root(), ROOT, name)), want, "{name:?}");
    }
    // Not UTF-8: refused for new names only; other operations just do not find it.
    assert_eq!(
        kind(v.create(&root(), ROOT, b"\xff", 0o644)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(kind(v.unlink(&root(), ROOT, b"\xff")), ErrorKind::NotFound);
    assert_eq!(kind(v.lookup(&root(), ROOT, b"\xff")), ErrorKind::NotFound);
    // lookup resolves `.` and `..` (the root's parent is the root).
    let d = v.mkdir(&root(), ROOT, b"d", 0o755).unwrap();
    assert_eq!(v.lookup(&root(), d.ino, b".").unwrap().ino, d.ino);
    assert_eq!(v.lookup(&root(), d.ino, b"..").unwrap().ino, ROOT);
    assert_eq!(v.lookup(&root(), ROOT, b"..").unwrap().ino, ROOT);
    assert_eq!(kind(v.lookup(&root(), ROOT, &long)), ErrorKind::NameTooLong);
}

#[test]
fn error_precedence_per_operation() {
    let (_s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    let stale = id(999);
    // create / mkdir: dir Stale, NotADirectory, name, mode, AlreadyExists.
    assert_eq!(
        kind(v.create(&root(), stale, b"", 0o10000)),
        ErrorKind::Stale
    );
    assert_eq!(
        kind(v.create(&root(), f, b"", 0o10000)),
        ErrorKind::NotADirectory
    );
    assert_eq!(
        kind(v.create(&root(), ROOT, b"", 0o10000)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(v.create(&root(), ROOT, b"f", 0o10000)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(v.mkdir(&root(), ROOT, b"f", 0o755)),
        ErrorKind::AlreadyExists
    );
    // lookup: Stale, NotADirectory, name, NotFound.
    assert_eq!(kind(v.lookup(&root(), stale, b"")), ErrorKind::Stale);
    assert_eq!(kind(v.lookup(&root(), f, b"")), ErrorKind::NotADirectory);
    assert_eq!(
        kind(v.lookup(&root(), ROOT, b"")),
        ErrorKind::InvalidArgument
    );
    assert_eq!(kind(v.lookup(&root(), ROOT, b"nope")), ErrorKind::NotFound);
    assert_eq!(kind(v.getattr(stale)), ErrorKind::Stale);
    // read: Stale, IsADirectory, len, then offset beyond the end is empty.
    let big = u32::try_from(crate::data::MAX_IO).unwrap() + 1;
    assert_eq!(kind(v.read(&root(), stale, 0, big)), ErrorKind::Stale);
    assert_eq!(kind(v.read(&root(), ROOT, 0, big)), ErrorKind::IsADirectory);
    assert_eq!(kind(v.read(&root(), f, 0, big)), ErrorKind::InvalidArgument);
    assert!(v.read(&root(), f, 100, 5).unwrap().is_empty());
    // write: Unsupported (class), Stale, IsADirectory, len, offset + len.
    let huge = vec![0u8; crate::data::MAX_IO + 1];
    assert_eq!(
        kind(v.write(&root(), stale, 0, &huge, Durability::ReplicatedDurable)),
        ErrorKind::Unsupported
    );
    assert_eq!(
        kind(v.write(&root(), stale, 0, &huge, Durability::RemoteDurable)),
        ErrorKind::Unsupported
    );
    assert_eq!(
        kind(v.write(&root(), stale, 0, &huge, Durability::Volatile)),
        ErrorKind::Stale
    );
    assert_eq!(
        kind(v.write(&root(), ROOT, 0, &huge, Durability::Volatile)),
        ErrorKind::IsADirectory
    );
    assert_eq!(
        kind(v.write(&root(), f, 0, &huge, Durability::Volatile)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(v.write(&root(), f, MAX_FILE_SIZE, b"x", Durability::Volatile)),
        ErrorKind::FileTooLarge
    );
    // setattr: Stale, mode, size on a directory, size limit.
    let bad = SetAttr {
        size: Some(MAX_FILE_SIZE + 1),
        mode: Some(0o10000),
        ..SetAttr::default()
    };
    assert_eq!(kind(v.setattr(&root(), stale, bad)), ErrorKind::Stale);
    assert_eq!(
        kind(v.setattr(&root(), ROOT, bad)),
        ErrorKind::InvalidArgument
    );
    let size_only = SetAttr {
        size: Some(MAX_FILE_SIZE + 1),
        ..SetAttr::default()
    };
    assert_eq!(
        kind(v.setattr(&root(), ROOT, size_only)),
        ErrorKind::IsADirectory
    );
    assert_eq!(
        kind(v.setattr(&root(), f, size_only)),
        ErrorKind::FileTooLarge
    );
    // unlink / rmdir: types and emptiness.
    let d = v.mkdir(&root(), ROOT, b"d", 0o755).unwrap().ino;
    v.create(&root(), d, b"x", 0o644).unwrap();
    assert_eq!(kind(v.unlink(&root(), ROOT, b"d")), ErrorKind::IsADirectory);
    assert_eq!(kind(v.rmdir(&root(), ROOT, b"f")), ErrorKind::NotADirectory);
    assert_eq!(
        kind(v.rmdir(&root(), ROOT, b"d")),
        ErrorKind::DirectoryNotEmpty
    );
    assert_eq!(kind(v.unlink(&root(), f, b"x")), ErrorKind::NotADirectory);
    // readdir: Stale, NotADirectory, limit.
    let p = root();
    assert_eq!(kind(v.readdir(&p, stale, 0, 0, 1)), ErrorKind::Stale);
    assert_eq!(kind(v.readdir(&p, f, 0, 0, 1)), ErrorKind::NotADirectory);
    assert_eq!(
        kind(v.readdir(&p, ROOT, 0, 0, 0)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(v.readdir(&p, ROOT, 0, 0, 1025)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(v.readdir(&p, ROOT, 0, 0, 1024).unwrap().entries.len(), 2);
}

// ---------------------------------------------------------------------------------------------
// Attribute effects (§7.3)
// ---------------------------------------------------------------------------------------------

#[test]
fn attribute_effects_of_create_write_setattr_and_remove() {
    let (s, v) = fresh();
    let t0 = now(&s);
    let root0 = v.getattr(ROOT).unwrap();
    assert_eq!(
        (root0.mode, root0.nlink, root0.size, root0.change),
        (0o755, 2, 0, 1)
    );
    assert_eq!(root0.parent, Some(ROOT));
    s.clock.advance(Duration::from_secs(1));
    let t1 = now(&s);
    let f = v.create(&root(), ROOT, b"f", 0o640).unwrap();
    assert_eq!(
        (f.size, f.nlink, f.change, f.mode, f.uid, f.gid),
        (0, 1, 1, 0o640, 0, 0)
    );
    assert_eq!((f.atime, f.mtime, f.ctime, f.btime), (t1, t1, t1, t1));
    assert_eq!(f.parent, None);
    assert_eq!(f.file_type, FileType::Regular);
    let r = v.getattr(ROOT).unwrap();
    assert_eq!(
        (r.size, r.nlink, r.change, r.mtime, r.ctime, r.atime),
        (1, 2, 2, t1, t1, t0)
    );
    s.clock.advance(Duration::from_secs(1));
    let t2 = now(&s);
    let d = v.mkdir(&root(), ROOT, b"d", 0o700).unwrap();
    assert_eq!((d.size, d.nlink, d.parent), (0, 2, Some(ROOT)));
    let r = v.getattr(ROOT).unwrap();
    assert_eq!((r.size, r.nlink, r.change, r.mtime), (2, 3, 3, t2));
    // write: size = max(size, end), mtime = ctime = now, change + 1.
    s.clock.advance(Duration::from_secs(1));
    let t3 = now(&s);
    let w = v
        .write(&root(), f.ino, 10, b"abc", Durability::LocalDurable)
        .unwrap();
    assert_eq!((w.written, w.durability), (3, Durability::LocalDurable));
    let a = v.getattr(f.ino).unwrap();
    assert_eq!(
        (a.size, a.change, a.mtime, a.ctime, a.atime),
        (13, 2, t3, t3, t1)
    );
    v.write(&root(), f.ino, 0, b"z", Durability::Volatile)
        .unwrap();
    assert_eq!(v.getattr(f.ino).unwrap().size, 13);
    // setattr: size change without mtime sets mtime = now; given mtime wins.
    s.clock.advance(Duration::from_secs(1));
    let t4 = now(&s);
    let a = v
        .setattr(
            &root(),
            f.ino,
            SetAttr {
                size: Some(4),
                ..SetAttr::default()
            },
        )
        .unwrap();
    assert_eq!((a.size, a.mtime, a.ctime, a.change), (4, t4, t4, 4));
    let given = Timestamp::new(5, 6).unwrap();
    let a = v
        .setattr(
            &root(),
            f.ino,
            SetAttr {
                size: Some(4),
                mode: Some(0o600),
                atime: Some(SetTime::At(given)),
                mtime: Some(SetTime::At(given)),
                ..SetAttr::default()
            },
        )
        .unwrap();
    assert_eq!(
        (a.size, a.mode, a.atime, a.mtime, a.ctime),
        (4, 0o600, given, given, t4)
    );
    assert_eq!(v.read(&root(), f.ino, 0, 100).unwrap(), b"z\0\0\0");
    // unlink and rmdir: parent size - 1, change + 1, rmdir nlink - 1.
    s.clock.advance(Duration::from_secs(1));
    let t5 = now(&s);
    v.rmdir(&root(), ROOT, b"d").unwrap();
    let r = v.getattr(ROOT).unwrap();
    assert_eq!(
        (r.size, r.nlink, r.change, r.mtime, r.ctime),
        (1, 2, 4, t5, t5)
    );
    v.unlink(&root(), ROOT, b"f").unwrap();
    let r = v.getattr(ROOT).unwrap();
    assert_eq!((r.size, r.nlink, r.change), (0, 2, 5));
    assert_eq!(kind(v.getattr(f.ino)), ErrorKind::Stale);
    assert_eq!(kind(v.getattr(d.ino)), ErrorKind::Stale);
}

// ---------------------------------------------------------------------------------------------
// Rename edge cases (§8.4)
// ---------------------------------------------------------------------------------------------

#[test]
fn rename_edge_cases() {
    let (s, v) = fresh();
    let a = v.mkdir(&root(), ROOT, b"a", 0o755).unwrap().ino;
    let b = v.mkdir(&root(), a, b"b", 0o755).unwrap().ino;
    let c = v.mkdir(&root(), ROOT, b"c", 0o755).unwrap().ino;
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    let g = v.create(&root(), c, b"g", 0o644).unwrap().ino;
    let e = v.mkdir(&root(), c, b"e", 0o755).unwrap().ino;
    v.write(&root(), g, 0, b"gone", Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    // Into itself or a descendant.
    assert_eq!(
        kind(v.rename(&root(), ROOT, b"a", a, b"x")),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(v.rename(&root(), ROOT, b"a", b, b"x")),
        ErrorKind::InvalidArgument
    );
    // Destination is an ancestor of the source: it is not empty.
    assert_eq!(
        kind(v.rename(&root(), a, b"b", ROOT, b"a")),
        ErrorKind::DirectoryNotEmpty
    );
    // Type mismatches and a non-empty target.
    assert_eq!(
        kind(v.rename(&root(), ROOT, b"f", c, b"e")),
        ErrorKind::IsADirectory
    );
    assert_eq!(
        kind(v.rename(&root(), ROOT, b"a", c, b"g")),
        ErrorKind::NotADirectory
    );
    assert_eq!(
        kind(v.rename(&root(), ROOT, b"c", ROOT, b"a")),
        ErrorKind::DirectoryNotEmpty
    );
    assert_eq!(
        kind(v.rename(&root(), ROOT, b"nope", c, b"x")),
        ErrorKind::NotFound
    );
    // Same directory and name: Ok without a record (but synced, §6).
    let before = v.last_lsn();
    v.rename(&root(), ROOT, b"f", ROOT, b"f").unwrap();
    assert_eq!(v.last_lsn(), before);
    assert_eq!(v.durable_lsn(), before);
    // Over an existing file: replaced, its host file removed at apply.
    s.clock.advance(Duration::from_secs(1));
    v.rename(&root(), ROOT, b"f", c, b"g").unwrap();
    assert_eq!(v.lookup(&root(), c, b"g").unwrap().ino, f);
    assert_eq!(kind(v.getattr(g)), ErrorKind::Stale);
    let rootattr = v.getattr(ROOT).unwrap();
    let cdir = v.getattr(c).unwrap();
    assert_eq!((rootattr.size, cdir.size), (2, 2));
    v.apply_pending().unwrap();
    assert!(!s.data.files().unwrap().contains(&g));
    // A directory over an empty directory, across directories: nlinks per §7.3.
    let (root_n, c_n) = (v.getattr(ROOT).unwrap().nlink, v.getattr(c).unwrap().nlink);
    v.rename(&root(), a, b"b", c, b"e").unwrap();
    assert_eq!(kind(v.getattr(e)), ErrorKind::Stale);
    assert_eq!(v.getattr(b).unwrap().parent, Some(c));
    assert_eq!(v.getattr(a).unwrap().nlink, 2);
    assert_eq!(v.getattr(c).unwrap().nlink, c_n);
    assert_eq!(v.getattr(ROOT).unwrap().nlink, root_n);
    // A directory move across directories without replacement.
    v.rename(&root(), c, b"e", ROOT, b"moved").unwrap();
    assert_eq!(v.getattr(c).unwrap().nlink, c_n - 1);
    assert_eq!(v.getattr(ROOT).unwrap().nlink, root_n + 1);
    assert_eq!(v.lookup(&root(), b, b"..").unwrap().ino, ROOT);
    let m = v.getattr(b).unwrap();
    assert_eq!(m.ctime, now(&s));
}

// ---------------------------------------------------------------------------------------------
// Durability (§6)
// ---------------------------------------------------------------------------------------------

#[test]
fn no_record_cases_sync_when_durable_is_requested() {
    let (_s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 0, b"x", Durability::Volatile).unwrap();
    let last = v.last_lsn();
    assert!(v.durable_lsn() < last);
    // A zero-byte volatile write: no record, no sync.
    assert_eq!(
        v.write(&root(), f, 5, b"", Durability::Volatile)
            .unwrap()
            .written,
        0
    );
    assert_eq!((v.last_lsn(), v.durable_lsn() < last), (last, true));
    // A zero-byte durable write: no record, but every earlier record becomes durable.
    v.write(&root(), f, 5, b"", Durability::LocalDurable)
        .unwrap();
    assert_eq!((v.last_lsn(), v.durable_lsn()), (last, last));
    v.write(&root(), f, 0, b"y", Durability::Volatile).unwrap();
    let last = v.last_lsn();
    // A SETATTR that sets nothing: no record, and nothing of its own to sync (R-MB3-32).
    v.setattr(&root(), f, SetAttr::default()).unwrap();
    assert_eq!((v.last_lsn(), v.durable_lsn() < last), (last, true));
    assert_eq!(v.sync().unwrap(), last);
}

#[test]
fn ids_come_in_durable_blocks_and_exhaustion_is_no_space() {
    let (_s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap();
    assert_eq!(f.ino, id(2));
    // INIT (1), ALLOC (2), CREATE (3).
    assert_eq!(v.last_lsn(), Lsn::new(3));
    v.create(&root(), ROOT, b"g", 0o644).unwrap();
    assert_eq!(v.last_lsn(), Lsn::new(4), "no ALLOC inside a block");
    {
        let mut a = v.lock_mutation().unwrap();
        a.next = u64::MAX - 1;
        a.limit = u64::MAX - 1;
    }
    assert_eq!(
        kind(v.create(&root(), ROOT, b"h", 0o644)),
        ErrorKind::NoSpace
    );
    assert!(v.failures().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Overlay (§4.2)
// ---------------------------------------------------------------------------------------------

#[test]
fn volatile_write_is_readable_before_durable_and_applied() {
    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 3, b"hello", Durability::Volatile)
        .unwrap();
    assert!(v.durable_lsn() < v.last_lsn());
    assert!(v.applied_lsn().unwrap() < v.last_lsn());
    assert_eq!(v.read(&root(), f, 0, 100).unwrap(), b"\0\0\0hello");
    assert_eq!(v.getattr(f).unwrap().size, 8);
    // Not applied: the host file does not exist yet (its CREATE is durable but not applied).
    assert!(s.data.files().unwrap().is_empty());
    v.apply_pending().unwrap();
    assert_eq!(s.data.durable_bytes(f).unwrap(), None);
    // `sync()` makes it durable; then the applier copies it to the host.
    v.sync().unwrap();
    v.apply_pending().unwrap();
    assert_eq!(v.applied_lsn().unwrap(), v.last_lsn());
    assert_eq!(s.data.read_at(f, 0, 100).unwrap(), b"\0\0\0hello");
    assert_eq!(v.read(&root(), f, 0, 100).unwrap(), b"\0\0\0hello");
}

#[test]
fn readdir_merges_pending_creates_and_removals() {
    let (_s, v) = fresh();
    for n in [&b"c"[..], b"a", b"e", b"b", b"d"] {
        v.create(&root(), ROOT, n, 0o644).unwrap();
    }
    v.apply_pending().unwrap();
    v.create(&root(), ROOT, b"aa", 0o644).unwrap();
    v.unlink(&root(), ROOT, b"b").unwrap();
    v.mkdir(&root(), ROOT, b"z", 0o755).unwrap();
    let names = |p: crate::vfs::DirPage| -> Vec<Vec<u8>> {
        p.entries.into_iter().map(|e| e.name).collect()
    };
    let p = root();
    // Cookie order is creation order, and a deleted entry leaves a hole, not a shift.
    let page = v.readdir(&p, ROOT, 0, 0, 3).unwrap();
    assert!(!page.eof);
    let last = page.entries[2].cookie;
    let ver = page.verifier;
    assert_eq!(
        names(page),
        vec![b"c".to_vec(), b"a".to_vec(), b"e".to_vec()]
    );
    let page = v.readdir(&p, ROOT, last, ver, 3).unwrap();
    assert!(page.eof);
    assert_eq!(
        names(page),
        vec![b"d".to_vec(), b"aa".to_vec(), b"z".to_vec()]
    );
    // A cookie whose entry is gone keeps working (exclusive bound, PC-4).
    let first = v.readdir(&p, ROOT, 0, 0, 10).unwrap();
    let gone = first.entries[0].cookie;
    v.unlink(&p, ROOT, b"c").unwrap();
    let page = v.readdir(&p, ROOT, gone, ver, 10).unwrap();
    assert_eq!(names(page)[0], b"a".to_vec());
    v.apply_pending().unwrap();
    assert_eq!(v.readdir(&p, ROOT, 0, 0, 1024).unwrap().entries.len(), 5);
}

#[test]
fn read_across_pending_truncate_then_extend_has_zeros_only_in_the_hole() {
    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 0, b"abcdefgh", Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    let size = |n| SetAttr {
        size: Some(n),
        ..SetAttr::default()
    };
    v.setattr(&root(), f, size(2)).unwrap();
    v.setattr(&root(), f, size(6)).unwrap();
    v.write(&root(), f, 4, b"Z", Durability::Volatile).unwrap();
    assert_eq!(v.read(&root(), f, 0, 100).unwrap(), b"ab\0\0Z\0");
    assert_eq!(v.read(&root(), f, 1, 3).unwrap(), b"b\0\0");
    // The host still holds the old bytes until the applier runs.
    assert_eq!(s.data.read_at(f, 0, 100).unwrap(), b"abcdefgh");
    v.sync().unwrap();
    v.apply_pending().unwrap();
    assert_eq!(s.data.read_at(f, 0, 100).unwrap(), b"ab\0\0Z\0");
}

#[test]
fn a_missing_host_range_is_corrupt_never_zeros() {
    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 0, b"abcdefgh", Durability::LocalDurable)
        .unwrap();
    v.checkpoint().unwrap();
    // Damage behind the VFS's back: the host file loses its tail.
    s.data.truncate(f, 3, ApplyMode::Steady).unwrap();
    assert_eq!(v.read(&root(), f, 0, 3).unwrap(), b"abc");
    assert_eq!(kind(v.read(&root(), f, 0, 8)), ErrorKind::Corrupt);
    assert_eq!(kind(v.read(&root(), f, 5, 1)), ErrorKind::Corrupt);
    // A pending write that covers the hole makes those bytes known again.
    v.write(&root(), f, 3, b"DEFGH", Durability::Volatile)
        .unwrap();
    assert_eq!(v.read(&root(), f, 0, 8).unwrap(), b"abcDEFGH");
    // A host file that is gone entirely is Corrupt as well.
    s.data.remove(f, ApplyMode::Steady).unwrap();
    assert_eq!(kind(v.read(&root(), f, 0, 1)), ErrorKind::Corrupt);
}

#[test]
fn a_reader_never_misses_a_change_between_commit_and_prune() {
    let (_s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 0, b"one", Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    v.write(&root(), f, 0, b"two!", Durability::LocalDurable)
        .unwrap();
    let inner = &v.inner;
    let mut st = inner.lock_applier().unwrap();
    let batch =
        inner
            .overlay
            .read()
            .unwrap()
            .take(st.applied, inner.journal.durable_lsn(), 100, u64::MAX);
    assert_eq!(batch.len(), 1);
    // Before the commit: the overlay shows the change over the old engine and host state.
    assert_eq!(v.read(&root(), f, 0, 10).unwrap(), b"two!");
    super::super::apply::apply_batch(inner, &mut st, &batch).unwrap();
    // Committed, not pruned: seen in the engine and in the overlay, with equal values.
    assert_eq!(inner.overlay.read().unwrap().len(), 1);
    assert_eq!(v.read(&root(), f, 0, 10).unwrap(), b"two!");
    assert_eq!(v.getattr(f).unwrap().size, 4);
    let left = inner.overlay.write().unwrap().prune(batch[0].lsn);
    assert_eq!(left, 0);
    // Pruned: the engine and the host alone.
    assert_eq!(v.read(&root(), f, 0, 10).unwrap(), b"two!");
    assert_eq!(v.getattr(f).unwrap().size, 4);
}

#[test]
fn back_pressure_bounds_the_overlay() {
    let s = Stack::new();
    let options = VfsOptions {
        max_pending_bytes: 600,
        ..manual_options()
    };
    let v = s.open(options).unwrap();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    for i in 0..50u64 {
        v.write(&root(), f, i * 100, &[i as u8; 100], Durability::Volatile)
            .unwrap();
        // The bound plus the records of one mutation; each record is charged its payload plus the
        // fixed per-record overhead (VF-2).
        assert!(
            v.inner.overlay.read().unwrap().bytes()
                <= 600 + 2 * (400 + 128 + crate::vfs::overlay::PER_RECORD_OVERHEAD)
        );
    }
    let bytes = v.read(&root(), f, 0, 5000).unwrap();
    for i in 0..50usize {
        assert!(bytes[i * 100..(i + 1) * 100].iter().all(|&b| b == i as u8));
    }
}

#[test]
fn back_pressure_bounds_the_number_of_records() {
    let s = Stack::new();
    let options = VfsOptions {
        max_pending_records: 10,
        ..manual_options()
    };
    let v = s.open(options).unwrap();
    for i in 0..100u8 {
        v.create(&root(), ROOT, format!("a{i}").as_bytes(), 0o644)
            .unwrap();
        // The bound plus the records of one mutation, an ALLOC and its CREATE.
        assert!(v.inner.overlay.read().unwrap().len() <= 12);
    }
    assert_eq!(
        v.readdir(&root(), ROOT, 0, 0, 1000).unwrap().entries.len(),
        100
    );
}

// ---------------------------------------------------------------------------------------------
// Applier and checkpoint (§4.3, §4.4)
// ---------------------------------------------------------------------------------------------

#[test]
fn applier_never_applies_above_the_durable_lsn() {
    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.apply_pending().unwrap();
    for i in 0..5u64 {
        v.write(&root(), f, i, b"v", Durability::Volatile).unwrap();
        v.apply_pending().unwrap();
        let engine_lsn = s.engine.inner.read().unwrap().applied_lsn().unwrap();
        assert!(engine_lsn <= v.durable_lsn());
        assert!(v.applied_lsn().unwrap() <= v.durable_lsn());
        // The data plane has none of the volatile bytes.
        assert_eq!(s.data.size(f).unwrap(), Some(0));
    }
}

#[test]
fn applier_commits_in_bounded_batches() {
    let (s, v) = fresh();
    for i in 0..20u8 {
        v.create(&root(), ROOT, &[b'a' + i], 0o644).unwrap();
    }
    let before = v.applied_lsn().unwrap();
    {
        let mut st = v.inner.lock_applier().unwrap();
        let n = super::super::applier::step(&v.inner, &mut st, false).unwrap();
        assert_eq!(n, manual_options().batch_records);
    }
    let after = v.applied_lsn().unwrap();
    assert_eq!(after.get() - before.get(), 7);
    assert_eq!(s.engine.inner.read().unwrap().applied_lsn().unwrap(), after);
    v.apply_pending().unwrap();
    assert_eq!(v.applied_lsn().unwrap(), v.last_lsn());
}

fn engine_k(s: &Stack) -> Lsn {
    let r = s.engine.inner.read().unwrap();
    decode_data_lsn(&r.get(&checkpoint_key()).unwrap().unwrap()).unwrap()
}

#[test]
fn checkpoint_syncs_data_first_then_commits_then_retires() {
    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    for i in 0..10u64 {
        v.write(&root(), f, i * 4000, &[1u8; 4000], Durability::LocalDurable)
            .unwrap();
    }
    v.apply_pending().unwrap();
    let segments = super::segment_files(&s.dir).len();
    assert!(segments > 1, "the workload should span segments");
    // A failed data sync stops the checkpoint before the engine commit: K is unchanged.
    let k0 = engine_k(&s);
    s.data.fail_sync_in(0).unwrap();
    assert!(v.checkpoint().is_err());
    assert_eq!(engine_k(&s), k0);
    assert_eq!(
        super::segment_files(&s.dir).len(),
        segments,
        "nothing retired"
    );
    drop(v);
    // A healthy checkpoint: one data sync, K = C, segments below C + 1 retired.
    let mut s = s;
    s.crash(false, &mut SeededRng::new(1));
    let v = s.open(manual_options()).unwrap();
    let c = v.last_lsn();
    assert_eq!(engine_k(&s), c, "recovery ends with a checkpoint");
    v.write(&root(), f, 0, b"x", Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    let syncs = s.data.syncs().unwrap();
    v.checkpoint().unwrap();
    assert_eq!(s.data.syncs().unwrap(), syncs + 1);
    assert_eq!(engine_k(&s), v.last_lsn());
    assert_eq!(
        super::segment_files(&s.dir).len(),
        1,
        "only the active segment is left"
    );
    // Nothing applied since: a second checkpoint is skipped.
    v.checkpoint().unwrap();
    assert_eq!(s.data.syncs().unwrap(), syncs + 1);
}

#[test]
fn checkpoint_cadence_by_bytes() {
    let s = Stack::new();
    let options = VfsOptions {
        checkpoint_bytes: 5000,
        ..manual_options()
    };
    let v = s.open(options).unwrap();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 0, &[3u8; 6000], Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    assert_eq!(engine_k(&s), v.last_lsn());
}

/// What a crash can leave to replay is bounded, however small the records are and however fast they come.
#[test]
fn checkpoint_cadence_by_records_bounds_the_replay() {
    let mut s = Stack::new();
    let options = VfsOptions {
        checkpoint_records: 20,
        max_pending_records: 30,
        ..manual_options()
    };
    let v = s.open(options.clone()).unwrap();
    let batch = options.batch_records as u64;
    for i in 0..400u32 {
        v.create(&root(), ROOT, format!("f{i}").as_bytes(), 0o644)
            .unwrap();
        if i % 9 == 0 {
            v.sync().unwrap();
            v.apply_pending().unwrap();
        }
        let left = v.last_lsn().get() - engine_k(&s).get();
        assert!(left < 20 + batch + 30 + 2, "{left} records to replay");
    }
    assert!(v.stats().checkpoints >= 400 / (20 + batch));
    v.sync().unwrap();
    drop(v);
    let mut rng = SeededRng::new(5);
    s.crash(false, &mut rng);
    let v = s.open(options).unwrap();
    for i in 0..400u32 {
        v.lookup(&root(), ROOT, format!("f{i}").as_bytes()).unwrap();
    }
}

#[test]
fn checkpoints_run_between_batches_not_only_when_the_queue_is_empty() {
    let s = Stack::new();
    let options = VfsOptions {
        checkpoint_bytes: 5000,
        ..manual_options()
    };
    let v = s.open(options).unwrap();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.apply_pending().unwrap();
    let before = s.data.syncs().unwrap();
    // One call applies many batches (7 records each); each crosses the checkpoint threshold.
    for i in 0..35u64 {
        v.write(&root(), f, i * 1000, &[3u8; 1000], Durability::Volatile)
            .unwrap();
    }
    v.sync().unwrap();
    v.apply_pending().unwrap();
    let checkpoints = s.data.syncs().unwrap() - before;
    assert!(checkpoints >= 5, "{checkpoints} checkpoints for 5 batches");
}

/// Polls `cond` for up to five seconds of real time.
fn eventually(mut cond: impl FnMut() -> bool) -> bool {
    for _ in 0..500 {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

#[test]
fn flush_interval_makes_volatile_records_durable_without_client_syncs() {
    let s = Stack::new();
    let options = VfsOptions {
        applier: ApplierMode::Thread,
        checkpoint_interval: Duration::from_secs(30),
        ..manual_options()
    };
    let v = s.open(options).unwrap();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    assert!(eventually(|| v.applied_lsn().unwrap() == v.last_lsn()));
    v.write(&root(), f, 0, b"later", Durability::Volatile)
        .unwrap();
    let lsn = v.last_lsn();
    std::thread::sleep(Duration::from_millis(50));
    assert!(v.durable_lsn() < lsn, "no sync before the flush interval");
    s.clock.advance(Duration::from_secs(2));
    assert!(
        eventually(|| v.durable_lsn() >= lsn),
        "flush interval did not sync"
    );
    assert!(eventually(|| v.applied_lsn().unwrap() >= lsn));
    assert_eq!(s.data.read_at(f, 0, 10).unwrap(), b"later");
    // The time cadence checkpoints too.
    s.clock.advance(Duration::from_secs(31));
    assert!(eventually(|| engine_k(&s) == lsn));
    v.close().unwrap();
}

#[test]
fn close_checkpoints_and_reopen_replays_nothing() {
    let s = Stack::new();
    let options = VfsOptions {
        applier: ApplierMode::Thread,
        ..manual_options()
    };
    let v = s.open(options.clone()).unwrap();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 0, b"kept", Durability::Volatile)
        .unwrap();
    let last = v.last_lsn();
    v.close().unwrap();
    assert_eq!(engine_k(&s), last);
    let v = s.open(options).unwrap();
    assert_eq!(v.last_lsn(), last);
    assert_eq!(v.read(&root(), f, 0, 10).unwrap(), b"kept");
    v.close().unwrap();
}

#[test]
fn a_precondition_violation_fails_the_dataset_and_reopen_refuses() {
    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap();
    v.write(&root(), f.ino, 0, b"data", Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    // A well-formed WRITE for an inode that does not exist (a logic bug reaching the journal).
    let image = nerofs_metadata::schema::InodeRecord {
        file_type: FileType::Regular,
        mode: nerofs_metadata::schema::Mode::new(0o644).unwrap(),
        uid: 0,
        gid: 0,
        size: 1,
        nlink: 1,
        generation: nerofs_core::id::Generation::INITIAL,
        change: 2,
        parent: None,
        atime: f.atime,
        mtime: f.atime,
        ctime: f.atime,
        btime: f.atime,
        domain_id: nerofs_core::id::DomainId::from_bytes([0u8; 16]),
        key_epoch: nerofs_core::id::KeyEpoch::INITIAL,
        target: None,
        target_encrypted: false,
        label: None,
        object_locator: false,
        create_verifier: None,
        rdev: None,
    };
    {
        let lock = v.begin().unwrap();
        v.log(
            &lock,
            Record::Write(Write {
                id: id(999),
                offset: 0,
                inode: image,
                data: b"x".to_vec(),
            }),
        )
        .unwrap();
    }
    v.sync().unwrap();
    assert_eq!(kind(v.apply_pending()), ErrorKind::Corrupt);
    assert_eq!(v.failures(), vec![FailureCause::Precondition]);
    assert_eq!(
        kind(v.create(&root(), ROOT, b"g", 0o644)),
        ErrorKind::ReadOnly
    );
    assert_eq!(v.getattr(f.ino).unwrap().size, 4);
    assert_eq!(kind(v.read(&root(), f.ino, 0, 4)), ErrorKind::Io);
    drop(v);
    assert_eq!(kind(s.open(manual_options())), ErrorKind::Corrupt);
}

/// What an open logs itself is checked before it is logged: a refused record in the journal would keep
/// the dataset closed for good.
#[test]
fn a_record_refused_at_open_is_never_logged() {
    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    let last = v.last_lsn();
    v.close().unwrap();
    let mut journal = Journal::open(
        s.dir.clone(),
        DATASET,
        nerofs_journal::JournalOptions::default(),
        last,
    )
    .unwrap()
    .0;
    // The file is not an orphan.
    let refused = log_at_open(
        &*s.engine,
        &mut journal,
        &s.data,
        &Record::ReclaimOrphan { id: f },
        None,
    );
    assert_eq!(kind(refused), ErrorKind::Corrupt);
    assert_eq!(journal.last_lsn(), last);
    drop(journal);
    let v = s.open(manual_options()).unwrap();
    assert_eq!(v.lookup(&root(), ROOT, b"f").unwrap().ino, f);
}

// ---------------------------------------------------------------------------------------------
// Recovery refusals and formats (§5, §2, INV-9)
// ---------------------------------------------------------------------------------------------

/// Rewrites engine keys directly (keeping the applied LSN), as damage or a newer binary would.
fn poke<E: MetadataEngine>(e: &E, key: &[u8], value: &[u8]) {
    let mut w = e.write().unwrap();
    w.put(key, value).unwrap();
    w.commit(Commit::Checkpoint).unwrap();
}

#[test]
fn recovery_refuses_inconsistent_starts() {
    // K above L.
    let (s, v) = fresh();
    v.close().unwrap();
    poke(
        &s.engine.inner,
        &checkpoint_key(),
        &encode_data_lsn(Lsn::new(9)),
    );
    assert_eq!(kind(s.open(manual_options())), ErrorKind::Corrupt);
    // A dataset id that is not the configured one.
    let (s, v) = fresh();
    v.close().unwrap();
    assert_eq!(
        open_kind_with(&s, DatasetId::from_bytes([1; 16])),
        ErrorKind::Corrupt
    );
    // A newer schema stamp.
    let (s, v) = fresh();
    v.close().unwrap();
    let mut stamp = FormatRecord::current_unencrypted(
        DATASET,
        nerofs_core::id::DomainId::from_bytes([0u8; 16]),
    )
    .stamp;
    stamp.version += 1;
    let rec = FormatRecord {
        stamp,
        dataset: DATASET,
        default_domain: nerofs_core::id::DomainId::from_bytes([0u8; 16]),
    };
    poke(&s.engine.inner, &format_key(), &rec.encode());
    assert_eq!(kind(s.open(manual_options())), ErrorKind::UnsupportedFormat);
    // The journal starts after K + 1 (an empty engine over a retired journal).
    let (mut s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    for i in 0..10u64 {
        v.write(&root(), f, i * 4000, &[1u8; 4000], Durability::LocalDurable)
            .unwrap();
    }
    v.checkpoint().unwrap();
    drop(v);
    s.engine = Stack::new().engine;
    assert_eq!(kind(s.open(manual_options())), ErrorKind::Corrupt);
}

fn open_kind_with(s: &Stack, dataset: DatasetId) -> ErrorKind {
    let r = crate::vfs::Vfs::open(
        Arc::clone(&s.engine),
        s.dir.clone(),
        Arc::new(s.data.clone()),
        dataset,
        super::dyn_clock(&s.clock),
        manual_options(),
    );
    r.unwrap_err().kind()
}

/// Appends raw records to the dataset's journal (as a buggy or newer writer would).
fn append_raw(s: &Stack, kind_: u16, payload: &[u8]) {
    let applied = s.engine.inner.read().unwrap().applied_lsn().unwrap();
    let (mut j, _) =
        Journal::open(s.dir.clone(), DATASET, manual_options().journal, applied).unwrap();
    j.append(kind_, payload, Durability::LocalDurable).unwrap();
}

/// Acknowledged changes, then something that only a newer server knows: this one refuses the dataset
/// each time and leaves the journal as it is, so the newer one still finds all of it.
#[test]
fn a_dataset_of_a_newer_server_is_refused_and_keeps_its_journal() {
    let newer: [(u16, &[u8]); 4] = [
        // A new kind of change.
        (record::KIND_CONTENTS_START, &[3, 0]),
        // Records that also say who made the change.
        (record::KIND_CREATE, &[5, 0]),
        (record::KIND_CREATE, &[6, 1]),
        // A new flag in a known version.
        (record::KIND_CREATE, &[3, 2]),
    ];
    for (kind_, payload) in newer {
        let (s, v) = fresh();
        for n in 0..5u8 {
            v.create(&root(), ROOT, &[b'a' + n], 0o644).unwrap();
        }
        v.sync().unwrap();
        drop(v);
        append_raw(&s, kind_, payload);
        let segments = || {
            let names = super::segment_files(&s.dir);
            names
                .into_iter()
                .map(|n| (s.dir.durable_bytes(&n).unwrap(), n))
                .collect::<Vec<_>>()
        };
        let before = segments();
        assert!(!before.is_empty());
        for _ in 0..2 {
            assert_eq!(
                kind(s.open(manual_options())),
                ErrorKind::UnsupportedFormat,
                "{kind_:#x} {payload:?}"
            );
            assert_eq!(segments(), before, "{kind_:#x} {payload:?}");
        }
    }
}

#[test]
fn recovery_refuses_unknown_payloads_and_bad_records() {
    // An unknown payload version of a VFS kind.
    let (s, v) = fresh();
    v.close().unwrap();
    append_raw(&s, record::KIND_ALLOC, &[4, 0, 0, 0, 0, 0, 0, 9, 0]);
    assert_eq!(kind(s.open(manual_options())), ErrorKind::UnsupportedFormat);
    // Payload version 1 and 2 (pre-WP-2.1b) are refused too: no upgrade path (Q2-15).
    let (s, v) = fresh();
    v.close().unwrap();
    append_raw(&s, record::KIND_ALLOC, &[1, 0, 0, 0, 0, 0, 0, 9, 0]);
    assert_eq!(kind(s.open(manual_options())), ErrorKind::UnsupportedFormat);
    let (s, v) = fresh();
    v.close().unwrap();
    append_raw(&s, record::KIND_ALLOC, &[2, 0, 0, 0, 0, 0, 0, 9, 0]);
    assert_eq!(kind(s.open(manual_options())), ErrorKind::UnsupportedFormat);
    // Kinds 0x010C and up are unknown.
    let (s, v) = fresh();
    v.close().unwrap();
    append_raw(&s, 0x010C, &[3]);
    assert_eq!(kind(s.open(manual_options())), ErrorKind::UnsupportedFormat);
    // An unknown kind in the VFS range.
    let (s, v) = fresh();
    v.close().unwrap();
    append_raw(&s, 0x01F0, &[3]);
    assert_eq!(kind(s.open(manual_options())), ErrorKind::UnsupportedFormat);
    // A well-formed record that violates a precondition: refused with Corrupt.
    let (s, v) = fresh();
    v.close().unwrap();
    let (k, payload) = record::encode(&create_under(id(77)), Lsn::new(1), None).unwrap();
    append_raw(&s, k, &payload);
    assert_eq!(kind(s.open(manual_options())), ErrorKind::Corrupt);
    // Minor-5: the violating record's data effect (create the child file) never ran.
    assert!(!s.data.files().unwrap().contains(&id(5000)));
    // An empty engine whose first journal record is not INIT.
    let s = Stack::new();
    let mut alloc = vec![record::PAYLOAD_VERSION, 0];
    alloc.extend_from_slice(&[0u8; 16]); // domain_id
    alloc.extend_from_slice(&0u32.to_be_bytes()); // key_epoch
    alloc.extend_from_slice(&2048u64.to_be_bytes());
    append_raw(&s, record::KIND_ALLOC, &alloc);
    assert_eq!(kind(s.open(manual_options())), ErrorKind::Corrupt);
}

fn create_under(parent: InodeId) -> Record {
    let t = Timestamp::new(1, 0).unwrap();
    let img = |file_type, nlink, parent| nerofs_metadata::schema::InodeRecord {
        file_type,
        mode: nerofs_metadata::schema::Mode::new(0o644).unwrap(),
        uid: 0,
        gid: 0,
        size: 0,
        nlink,
        generation: nerofs_core::id::Generation::INITIAL,
        change: 1,
        parent,
        atime: t,
        mtime: t,
        ctime: t,
        btime: t,
        domain_id: nerofs_core::id::DomainId::from_bytes([0u8; 16]),
        key_epoch: nerofs_core::id::KeyEpoch::INITIAL,
        target: None,
        target_encrypted: false,
        label: None,
        object_locator: false,
        create_verifier: None,
        rdev: None,
    };
    Record::Create(record::NewEntry {
        parent,
        name: b"x".to_vec(),
        child: id(5000),
        child_inode: img(FileType::Regular, 1, None),
        parent_inode: {
            let mut p = img(FileType::Directory, 2, Some(ROOT));
            p.change = 2;
            p
        },
        cookie: 3,
    })
}

#[test]
fn unknown_ro_compat_bit_opens_read_only_with_the_logged_state() {
    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 0, b"applied", Durability::LocalDurable)
        .unwrap();
    v.checkpoint().unwrap();
    v.write(&root(), f, 0, b"APP", Durability::LocalDurable)
        .unwrap();
    v.create(&root(), ROOT, b"g", 0o644).unwrap();
    drop(v);
    let mut stamp = FormatRecord::current_unencrypted(
        DATASET,
        nerofs_core::id::DomainId::from_bytes([0u8; 16]),
    )
    .stamp;
    stamp.ro_compat = 1 << 7;
    let rec = FormatRecord {
        stamp,
        dataset: DATASET,
        default_domain: nerofs_core::id::DomainId::from_bytes([0u8; 16]),
    };
    assert_eq!(rec.encode().len(), FORMAT_RECORD_LEN);
    poke(&s.engine.inner, &format_key(), &rec.encode());
    let applied = s.engine.inner.read().unwrap().applied_lsn().unwrap();
    let v = s.open(manual_options()).unwrap();
    assert_eq!(v.failures(), vec![FailureCause::ReadOnlyFormat]);
    // Nothing was replayed into the engine.
    assert_eq!(
        s.engine.inner.read().unwrap().applied_lsn().unwrap(),
        applied
    );
    // Reads show the whole logged state; data reads are served.
    assert_eq!(v.read(&root(), f, 0, 10).unwrap(), b"APPlied");
    assert!(v.lookup(&root(), ROOT, b"g").is_ok());
    assert_eq!(
        kind(v.create(&root(), ROOT, b"h", 0o644)),
        ErrorKind::ReadOnly
    );
    assert_eq!(
        kind(v.write(&root(), f, 0, b"x", Durability::Volatile)),
        ErrorKind::ReadOnly
    );
    assert_eq!(kind(v.sync()), ErrorKind::ReadOnly);
}

#[test]
fn a_synced_file_that_vanished_is_corrupt_at_recovery() {
    // R-1.5-19: Recovery mode only for ids a later record removes; a lost synced file is real
    // data loss and must not be recreated and zero-filled (INV-3).
    let (mut s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 0, b"synced", Durability::LocalDurable)
        .unwrap();
    v.checkpoint().unwrap();
    v.write(&root(), f, 6, b"+more", Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    drop(v);
    s.crash(false, &mut SeededRng::new(2));
    s.data.remove(f, ApplyMode::Steady).unwrap();
    s.data.sync_dirty().unwrap();
    assert_eq!(kind(s.open(manual_options())), ErrorKind::Corrupt);
    // The same file removed by a later record replays in Recovery mode. M-4: deterministic,
    // with K < unlink <= L (the engine keeps its lazy commit) and the host losing unsynced
    // state; over the seeds the unsynced removal both survives and is lost.
    let mut outcomes = std::collections::BTreeSet::new();
    for seed in 0..16u64 {
        let (mut s, v) = fresh();
        let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
        v.write(&root(), f, 0, b"synced", Durability::LocalDurable)
            .unwrap();
        v.checkpoint().unwrap();
        v.write(&root(), f, 6, b"+more", Durability::LocalDurable)
            .unwrap();
        v.unlink(&root(), ROOT, b"f").unwrap();
        let unlink = v.last_lsn();
        v.apply_pending().unwrap();
        drop(v);
        s.crash_keep_engine(false, true, &mut SeededRng::new(seed));
        let (l, k) = {
            let r = s.engine.inner.read().unwrap();
            let k = decode_data_lsn(&r.get(&checkpoint_key()).unwrap().unwrap()).unwrap();
            (r.applied_lsn().unwrap(), k)
        };
        assert!(k < unlink && unlink <= l, "K {k}, unlink {unlink}, L {l}");
        outcomes.insert(s.data.files().unwrap().contains(&f));
        let v = s.open(manual_options()).unwrap();
        assert_eq!(kind(v.lookup(&root(), ROOT, b"f")), ErrorKind::NotFound);
        assert!(s.data.files().unwrap().is_empty());
    }
    assert_eq!(
        outcomes.len(),
        2,
        "both host outcomes of the lost removal are covered"
    );
}

#[test]
fn journal_failure_with_a_waiting_sync_reports_read_only() {
    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    s.dir.fail_write_in(0).unwrap();
    assert_eq!(
        kind(v.write(&root(), f, 0, b"x", Durability::Volatile)),
        ErrorKind::ReadOnly
    );
    assert_eq!(v.failures(), vec![FailureCause::Journal]);
    assert_eq!(
        kind(v.mkdir(&root(), ROOT, b"d", 0o755)),
        ErrorKind::ReadOnly
    );
}

#[test]
fn engine_and_data_reads_after_open_match_for_a_new_dataset() {
    let (s, v) = fresh();
    assert_eq!(v.last_lsn(), Lsn::new(1));
    assert_eq!(engine_k(&s), Lsn::new(1));
    assert_eq!(v.readdir(&root(), ROOT, 0, 0, 10).unwrap().entries, vec![]);
    // The data store of an INIT-only dataset has no files.
    assert!(s.data.files().unwrap().is_empty());
    let d: &dyn DataStore = &s.data;
    assert_eq!(d.size(id(2)).unwrap(), None);
}

fn root_image() -> nerofs_metadata::schema::InodeRecord {
    let t = Timestamp::new(1, 0).unwrap();
    nerofs_metadata::schema::InodeRecord {
        file_type: FileType::Directory,
        mode: nerofs_metadata::schema::Mode::new(0o755).unwrap(),
        uid: 0,
        gid: 0,
        size: 0,
        nlink: 2,
        generation: nerofs_core::id::Generation::INITIAL,
        change: 1,
        parent: Some(ROOT),
        atime: t,
        mtime: t,
        ctime: t,
        btime: t,
        domain_id: nerofs_core::id::DomainId::from_bytes([0u8; 16]),
        key_epoch: nerofs_core::id::KeyEpoch::INITIAL,
        target: None,
        target_encrypted: false,
        label: None,
        object_locator: false,
        create_verifier: None,
        rdev: None,
    }
}

/// Minor-2: on an empty engine, the INIT that replay would apply is checked (stamp and dataset)
/// before anything is written.
#[test]
fn a_replayed_init_is_checked_before_anything_is_written() {
    // Unknown ro_compat bit: opens read-only, the engine stays empty.
    let s = Stack::new();
    let dom = nerofs_core::id::DomainId::from_bytes([0u8; 16]);
    let mut stamp = FormatRecord::current_unencrypted(DATASET, dom).stamp;
    stamp.ro_compat = 1 << 9;
    let init = Record::Init {
        format: FormatRecord {
            stamp,
            dataset: DATASET,
            default_domain: dom,
        },
        root_inode: root_image(),
        limit: 2,
    };
    let (k, payload) = record::encode(&init, Lsn::new(1), None).unwrap();
    append_raw(&s, k, &payload);
    let v = s.open(manual_options()).unwrap();
    assert_eq!(v.failures(), vec![FailureCause::ReadOnlyFormat]);
    assert_eq!(v.getattr(ROOT).unwrap().mode, 0o755);
    assert_eq!(
        kind(v.mkdir(&root(), ROOT, b"d", 0o755)),
        ErrorKind::ReadOnly
    );
    let r = s.engine.inner.read().unwrap();
    assert_eq!(r.applied_lsn().unwrap(), Lsn::ZERO);
    assert!(r.get(&format_key()).unwrap().is_none());
    drop(r);
    // A foreign dataset id in INIT: refused, nothing written.
    let s = Stack::new();
    let init = Record::Init {
        format: FormatRecord::current_unencrypted(DatasetId::from_bytes([9; 16]), dom),
        root_inode: root_image(),
        limit: 2,
    };
    let (k, payload) = record::encode(&init, Lsn::new(1), None).unwrap();
    append_raw(&s, k, &payload);
    assert_eq!(kind(s.open(manual_options())), ErrorKind::Corrupt);
    assert_eq!(
        s.engine.inner.read().unwrap().applied_lsn().unwrap(),
        Lsn::ZERO
    );
}

/// Read-only ruling (C1-19): an `ro_compat` open does not repair the host, so host bytes that a
/// record after K changes are served only through the overlay replay of `(K, end]`. After a
/// power loss on the data plane the reads still show the logged state.
#[test]
fn read_only_open_after_data_power_loss_serves_the_logged_bytes() {
    let mut seen_stale_host = false;
    for seed in 0..24u64 {
        let (mut s, v) = fresh();
        let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
        let g = v.create(&root(), ROOT, b"g", 0o644).unwrap().ino;
        v.write(&root(), f, 0, &[b'a'; 9000], Durability::LocalDurable)
            .unwrap();
        v.write(&root(), g, 0, b"untouched", Durability::LocalDurable)
            .unwrap();
        v.checkpoint().unwrap();
        let size = |n| SetAttr {
            size: Some(n),
            ..SetAttr::default()
        };
        v.setattr(&root(), f, size(4)).unwrap();
        v.write(&root(), f, 6000, b"XY", Durability::LocalDurable)
            .unwrap();
        v.setattr(&root(), f, size(7000)).unwrap();
        v.apply_pending().unwrap();
        let want = v.read(&root(), f, 0, 10_000).unwrap();
        drop(v);
        s.crash_keep_engine(false, true, &mut SeededRng::new(seed));
        seen_stale_host |= s.data.read_at(f, 0, 10_000).unwrap() != want;
        let dom = nerofs_core::id::DomainId::from_bytes([0u8; 16]);
        let mut stamp = FormatRecord::current_unencrypted(DATASET, dom).stamp;
        stamp.ro_compat = 1 << 3;
        let rec = FormatRecord {
            stamp,
            dataset: DATASET,
            default_domain: dom,
        };
        poke(&s.engine.inner, &format_key(), &rec.encode());
        let v = s.open(manual_options()).unwrap();
        assert_eq!(v.failures(), vec![FailureCause::ReadOnlyFormat]);
        assert_eq!(v.read(&root(), f, 0, 10_000).unwrap(), want, "seed {seed}");
        assert_eq!(
            v.read(&root(), g, 0, 100).unwrap(),
            b"untouched",
            "seed {seed}"
        );
    }
    assert!(
        seen_stale_host,
        "the power loss never left stale host bytes"
    );
}

/// C1-20: a panic while the overlay write lock is held poisons it; the dataset fails, metadata
/// reads are still served (§4.6), data reads return `Io`, mutations `ReadOnly`, and nothing more
/// is logged.
#[test]
fn a_poisoned_overlay_fails_the_dataset_but_metadata_reads_are_served() {
    let (_s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 0, b"pending", Durability::Volatile)
        .unwrap();
    std::thread::scope(|scope| {
        let poisoner = scope.spawn(|| {
            let _guard = v.inner.overlay.write().unwrap();
            panic!("injected panic while holding the overlay write lock");
        });
        assert!(poisoner.join().is_err());
    });
    assert!(v.inner.overlay.is_poisoned());
    assert_eq!(v.getattr(f).unwrap().size, 7);
    assert_eq!(v.lookup(&root(), ROOT, b"f").unwrap().ino, f);
    assert_eq!(v.readdir(&root(), ROOT, 0, 0, 10).unwrap().entries.len(), 1);
    assert!(v.failures().contains(&FailureCause::Engine));
    assert_eq!(kind(v.read(&root(), f, 0, 7)), ErrorKind::Io);
    let last = v.last_lsn();
    assert_eq!(
        kind(v.create(&root(), ROOT, b"g", 0o644)),
        ErrorKind::ReadOnly
    );
    assert_eq!(v.last_lsn(), last);
}

#[test]
fn a_poisoned_mutation_lock_fails_the_dataset() {
    let (_s, v) = fresh();
    std::thread::scope(|scope| {
        let poisoner = scope.spawn(|| {
            let _guard = v.inner.mutation.lock().unwrap();
            panic!("injected panic while holding the mutation lock");
        });
        assert!(poisoner.join().is_err());
    });
    let last = v.last_lsn();
    assert!(v.create(&root(), ROOT, b"f", 0o644).is_err());
    assert!(v.failures().contains(&FailureCause::Engine));
    assert_eq!(
        kind(v.create(&root(), ROOT, b"f", 0o644)),
        ErrorKind::ReadOnly
    );
    assert_eq!(v.last_lsn(), last);
    assert_eq!(v.getattr(ROOT).unwrap().ino, ROOT);
}

// ---------------------------------------------------------------------------------------------
// G6 fix wave: the data store's file size limit (R-1.8-6), the recovery report (R-1.8-4), the
// overlay's per-record charge (VF-2)
// ---------------------------------------------------------------------------------------------

#[test]
fn size_above_the_data_store_limit_is_refused_before_logging() {
    let (_s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.apply_pending().unwrap();
    let limit = v.inner.data.max_file_size();
    assert_eq!(limit, 1 << 30, "SimData reports its 1 GiB");
    assert!(limit < MAX_FILE_SIZE);
    let (last, durable) = (v.last_lsn(), v.durable_lsn());
    let grow = SetAttr {
        size: Some(limit + 1),
        ..SetAttr::default()
    };
    assert_eq!(kind(v.setattr(&root(), f, grow)), ErrorKind::FileTooLarge);
    for class in [Durability::Volatile, Durability::LocalDurable] {
        assert_eq!(
            kind(v.write(&root(), f, limit, b"x", class)),
            ErrorKind::FileTooLarge,
            "write ends at limit + 1"
        );
        assert_eq!(
            kind(v.write(&root(), f, limit - 1, b"xy", class)),
            ErrorKind::FileTooLarge
        );
    }
    assert_eq!(v.last_lsn(), last, "nothing was logged");
    assert_eq!(v.durable_lsn(), durable);
    assert!(v.failures().is_empty());
    // An empty write logs nothing, so the limit does not apply to it (as in the model).
    v.write(&root(), f, limit + 10, b"", Durability::Volatile)
        .unwrap();
    assert_eq!(v.last_lsn(), last);
    // The dataset is healthy: ordinary operations still work and apply.
    v.write(&root(), f, 0, b"ok", Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    assert_eq!(v.read(&root(), f, 0, 10).unwrap(), b"ok");
    assert!(v.failures().is_empty());
}

#[test]
fn recovery_keeps_the_journal_report_and_shows_a_cut_tail() {
    let (s, v) = fresh();
    assert_eq!(
        v.recovery_report().truncated_bytes,
        0,
        "a new dataset cut nothing"
    );
    v.create(&root(), ROOT, b"f", 0o644).unwrap();
    v.apply_pending().unwrap();
    let last = v.last_lsn();
    drop(v);
    // A torn record after the last synced one: the journal cuts it and says so.
    let name = super::segment_files(&s.dir).into_iter().max().unwrap();
    let mut bytes = s.dir.durable_bytes(&name).unwrap().unwrap();
    let mut rec = Vec::new();
    nerofs_journal::format::encode_record(
        nerofs_journal::format::SegmentTag::NONE,
        Lsn::new(last.get() + 1),
        Lsn::ZERO,
        1,
        &[7u8; 100],
        &mut rec,
    )
    .unwrap();
    bytes.extend_from_slice(&rec[..60]);
    s.dir.put_durable(&name, bytes).unwrap();
    let v = s.open(manual_options()).unwrap();
    let report = v.recovery_report();
    assert_eq!(report.truncated_bytes, 60);
    assert_eq!(report.truncation_reason, Some("incomplete record"));
    assert_eq!(v.last_lsn(), last, "the cut did not remove a synced record");
    drop(v);
    let v = s.open(manual_options()).unwrap();
    assert_eq!(
        v.recovery_report().truncated_bytes,
        0,
        "clean the second time"
    );
}

#[test]
fn every_pending_record_is_charged_its_payload_plus_the_overhead() {
    use crate::vfs::overlay::PER_RECORD_OVERHEAD;
    let (_s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.apply_pending().unwrap();
    assert_eq!(v.inner.overlay.read().unwrap().bytes(), 0);
    v.write(&root(), f, 0, b"x", Durability::Volatile).unwrap();
    let one = v.inner.overlay.read().unwrap().bytes();
    assert!(
        one >= PER_RECORD_OVERHEAD,
        "a 1-byte write is charged {one}"
    );
    v.write(&root(), f, 1, b"y", Durability::Volatile).unwrap();
    assert_eq!(v.inner.overlay.read().unwrap().bytes(), 2 * one);
    // G2 M-2: the encoded inode image that the key map copies is charged too, so a symlink with
    // a long target counts its target twice (payload and image).
    v.apply_pending().unwrap();
    let target = vec![b'a'; 4096];
    v.symlink(&root(), ROOT, b"l", &target).unwrap();
    let sym = v.inner.overlay.read().unwrap().bytes();
    assert!(
        sym >= 2 * 4096 + PER_RECORD_OVERHEAD,
        "a 4096-byte symlink is charged {sym}"
    );
    // The constant covers what one record holds in memory: the record, its queue entry and a
    // few engine-key entries (an estimate with headroom, see `PER_RECORD_OVERHEAD`).
    let structs =
        std::mem::size_of::<Record>() + std::mem::size_of::<super::super::overlay::Pending>();
    assert!(
        u64::try_from(structs).unwrap() + 3 * 128 <= PER_RECORD_OVERHEAD,
        "{structs} bytes of structs"
    );
}

#[test]
fn replay_refuses_a_record_above_the_data_stores_limit_before_the_host() {
    // R-1.8-6, M-1: a durable record the data plane can no longer take keeps the dataset closed
    // with a clear error; the host is never called (a lowered RLIMIT_FSIZE would raise SIGXFSZ).
    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 1000, b"x", Durability::LocalDurable)
        .unwrap();
    let grow = SetAttr {
        size: Some(4000),
        ..SetAttr::default()
    };
    v.setattr(&root(), f, grow).unwrap();
    drop(v);
    for limit in [500, 1000, 3999] {
        let Err(e) = s.open_limited(manual_options(), Some(limit)) else {
            panic!("open must fail with limit {limit}");
        };
        assert_eq!(e.kind(), ErrorKind::InvalidArgument, "limit {limit}: {e}");
        assert!(e.message().contains("journal record"), "{e}");
        assert!(e.message().contains("move the dataset"), "{e}");
    }
    // The records are intact: with a limit that takes them the dataset opens.
    let v = s.open_limited(manual_options(), Some(4000)).unwrap();
    assert_eq!(v.getattr(f).unwrap().size, 4000);
}

#[test]
fn root_owner_and_mode_apply_only_on_initial_creation() {
    let s = Stack::new();
    let opts = VfsOptions {
        root_uid: 1000,
        root_gid: 1001,
        root_mode: 0o750,
        ..manual_options()
    };
    let v = s.open(opts).unwrap();
    let r = v.getattr(ROOT).unwrap();
    assert_eq!((r.uid, r.gid, r.mode), (1000, 1001, 0o750));
    drop(v);

    // Reopening with different configured values keeps the initialized root inode unchanged.
    let later = VfsOptions {
        root_uid: 2000,
        root_gid: 2002,
        root_mode: 0o700,
        ..manual_options()
    };
    let v2 = s.open(later).unwrap();
    let r2 = v2.getattr(ROOT).unwrap();
    assert_eq!((r2.uid, r2.gid, r2.mode), (1000, 1001, 0o750));
    drop(v2);

    // Non-permission bits are refused.
    let bad = VfsOptions {
        root_mode: 0o4755,
        ..manual_options()
    };
    assert_eq!(s.open(bad).unwrap_err().kind(), ErrorKind::InvalidConfig);
}

#[test]
fn work_on_a_disk_that_does_not_answer_can_be_seen() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap();
    v.write(&root(), f.ino, 0, b"x", Durability::LocalDurable)
        .unwrap();
    assert_eq!(v.disk_work(), [None; 3]);
    // `also` runs around the work that hangs.
    let hangs = |which: usize, also: Option<usize>| {
        while v.disk_work()[which].is_none() {
            std::thread::yield_now();
        }
        // An earlier part may have to end first; then the count stands still.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let stuck = v.disk_work();
        for (n, work) in stuck.iter().enumerate() {
            let runs = n == which || Some(n) == also;
            assert_eq!(work.is_some(), runs, "{stuck:?}");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(v.disk_work(), stuck);
    };
    std::thread::scope(|threads| {
        let disk = s.data.hang().unwrap();
        let work = threads.spawn(|| v.checkpoint());
        hangs(0, None);
        drop(disk);
        work.join().unwrap().unwrap();

        let disk = s.dir.hang().unwrap();
        let work = threads.spawn(|| v.create(&root(), ROOT, b"g", 0o644));
        hangs(2, Some(1));
        drop(disk);
        work.join().unwrap().unwrap();

        // The disk hangs before anything of the change is in the journal.
        let last = v.last_lsn();
        {
            // The next new file needs a new block of ids, which looks at the data files.
            let mut ids = v.inner.mutation.lock().unwrap();
            ids.next = ids.limit;
        }
        let disk = s.data.hang().unwrap();
        let work = threads.spawn(|| v.create(&root(), ROOT, b"h", 0o644));
        hangs(1, None);
        assert_eq!(v.last_lsn(), last);
        drop(disk);
        work.join().unwrap().unwrap();
    });
    assert_eq!(v.disk_work(), [None; 3]);
}

/// One step may remove a thousand files. Each of them shows that the disk answers.
#[test]
fn a_long_step_shows_progress() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    for n in 0..50 {
        v.create(&root(), ROOT, format!("f{n}").as_bytes(), 0o644)
            .unwrap();
    }
    v.checkpoint().unwrap();
    for n in 0..50 {
        v.unlink(&root(), ROOT, format!("f{n}").as_bytes()).unwrap();
    }
    let done = || {
        v.inner
            .applying
            .done
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    let before = done();
    v.checkpoint().unwrap();
    assert!(done() >= before + 50);
}

#[test]
fn a_disk_that_cannot_be_read_is_noticed_without_a_write() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap();
    v.write(&root(), f.ino, 0, b"x", Durability::LocalDurable)
        .unwrap();
    v.checkpoint().unwrap();
    let read = || v.read(&root(), f.ino, 0, 1);
    assert_eq!(v.read_errors(), (0, true));
    read().unwrap();
    assert_eq!(v.read_errors(), (0, false));
    s.data.fail_reads(true).unwrap();
    for _ in 0..2 {
        assert_eq!(kind(read()), ErrorKind::Io);
    }
    assert_eq!(v.read_errors(), (2, true));
    // Other files may be readable, so the dataset goes on.
    assert_eq!(v.failures(), []);
    s.data.fail_reads(false).unwrap();
    read().unwrap();
    assert_eq!(v.read_errors(), (2, false));

    // What the metadata engine answers after an I/O error, until it is opened again.
    let stopped = || nerofs_core::Error::new(ErrorKind::ReadOnly, "metadata engine failed earlier");
    v.with_view(|_| Err::<(), _>(stopped())).unwrap_err();
    assert_eq!(v.failures(), [FailureCause::Engine]);
}

#[test]
fn long_work_can_be_left_out() {
    let work = crate::vfs::DiskWork::default();
    let running = work.begin();
    let before = work.piece().unwrap();
    assert_eq!(work.unwatched(|| work.piece()), None);
    assert_ne!(work.piece().unwrap(), before);
    drop(running);
    assert_eq!(work.unwatched(|| work.piece()), None);
    assert_eq!(work.piece(), None);
}
