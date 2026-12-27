// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! MB-3 unit tests (`plan/mini-beta/WP-MB3.md` §6): symlinks, hard links, permissions, cookies,
//! exclusive create, the write epoch, statfs and the format refusals.

use std::time::Duration;

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::{InodeId, Lsn};
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::time::Clock;
use nerofs_metadata::engine::{Commit, MetadataEngine, WriteTxn};
use nerofs_metadata::schema::{FormatRecord, format_key};

use super::crash::{Stack, TVfs};
use super::{DATASET, id, kind, manual_options, model_state, root, run_vfs, vfs_state, who};
use crate::data::DataStore;
use crate::model::{self, Call, Model, Op};
use crate::record;
use crate::vfs::{Attr, FailureCause, SetAttr, SetTime, SpecialFileKind};

const ROOT: InodeId = InodeId::ROOT;

fn fresh() -> (Stack, TVfs) {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    (s, v)
}

fn tick(s: &Stack) {
    s.clock.advance(Duration::from_secs(1));
}

fn mode(m: u32) -> SetAttr {
    SetAttr {
        mode: Some(m),
        ..SetAttr::default()
    }
}

fn reopen(s: &Stack, v: TVfs) -> TVfs {
    v.close().unwrap();
    s.open(manual_options()).unwrap()
}

// ---------------------------------------------------------------------------------------------
// Symlinks
// ---------------------------------------------------------------------------------------------

#[test]
fn symlink_roundtrip_and_limits() {
    let (s, v) = fresh();
    let p = who(7, 8);
    v.setattr(&root(), ROOT, mode(0o777)).unwrap();
    tick(&s);
    let a = v.symlink(&p, ROOT, b"l", b"some/target").unwrap();
    assert_eq!(a.file_type, crate::vfs::FileType::Symlink);
    assert_eq!((a.size, a.mode, a.nlink), (11, 0o777, 1));
    assert_eq!((a.uid, a.gid), (7, 8));
    assert_eq!(v.readlink(a.ino).unwrap(), b"some/target");
    // Verbatim bytes: no UTF-8 rule, no interpretation of dots or absolute paths.
    let odd = v.symlink(&p, ROOT, b"odd", b"\xff/../\x01").unwrap();
    assert_eq!(v.readlink(odd.ino).unwrap(), b"\xff/../\x01");
    // Limits.
    let max = vec![b'x'; 4096];
    let m = v.symlink(&p, ROOT, b"max", &max).unwrap();
    assert_eq!(m.size, 4096);
    assert_eq!(
        kind(v.symlink(&p, ROOT, b"big", &vec![b'x'; 4097])),
        ErrorKind::NameTooLong
    );
    assert_eq!(
        kind(v.symlink(&p, ROOT, b"e", b"")),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(v.symlink(&p, ROOT, b"n", b"a\0b")),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(v.symlink(&p, ROOT, b"l", b"x")),
        ErrorKind::AlreadyExists
    );
    // readlink of a non-symlink; read and write of a symlink.
    let f = v.create(&p, ROOT, b"f", 0o644).unwrap();
    assert_eq!(kind(v.readlink(f.ino)), ErrorKind::InvalidArgument);
    assert_eq!(kind(v.readlink(ROOT)), ErrorKind::InvalidArgument);
    assert_eq!(kind(v.read(&p, a.ino, 0, 1)), ErrorKind::InvalidArgument);
    assert_eq!(
        kind(v.write(&p, a.ino, 0, b"x", Durability::Volatile)),
        ErrorKind::InvalidArgument
    );
    let size = SetAttr {
        size: Some(0),
        ..SetAttr::default()
    };
    assert_eq!(kind(v.setattr(&p, a.ino, size)), ErrorKind::InvalidArgument);
    // The target survives a clean reopen and an unclean one.
    let v = reopen(&s, v);
    assert_eq!(v.readlink(a.ino).unwrap(), b"some/target");
    assert_eq!(v.readlink(m.ino).unwrap(), max);
    v.symlink(&p, ROOT, b"after", b"t").unwrap();
    v.sync().unwrap();
    drop(v);
    let v = s.open(manual_options()).unwrap();
    assert_eq!(v.readlink(a.ino).unwrap(), b"some/target");
    let after = v.lookup(&p, ROOT, b"after").unwrap();
    assert_eq!(v.readlink(after.ino).unwrap(), b"t");
    // A symlink has no host file.
    assert!(!s.data.files().unwrap().contains(&a.ino));
}

#[test]
fn lookup_does_not_follow() {
    let (_s, v) = fresh();
    let d = v.mkdir(&root(), ROOT, b"d", 0o755).unwrap();
    v.create(&root(), d.ino, b"x", 0o644).unwrap();
    let to_dir = v.symlink(&root(), ROOT, b"to_dir", b"d").unwrap();
    let dangling = v.symlink(&root(), ROOT, b"dangling", b"/nowhere").unwrap();
    assert_eq!(v.lookup(&root(), ROOT, b"to_dir").unwrap().ino, to_dir.ino);
    assert_eq!(
        v.lookup(&root(), ROOT, b"dangling").unwrap().ino,
        dangling.ino
    );
    assert_eq!(
        v.lookup(&root(), ROOT, b"to_dir").unwrap().file_type,
        crate::vfs::FileType::Symlink
    );
    // A symlink is not a directory, even one that points at one.
    assert_eq!(
        kind(v.lookup(&root(), to_dir.ino, b"x")),
        ErrorKind::NotADirectory
    );
    assert_eq!(
        kind(v.create(&root(), to_dir.ino, b"y", 0o644)),
        ErrorKind::NotADirectory
    );
    // readdir shows the type.
    let page = v.readdir(&root(), ROOT, 0, 0, 100).unwrap();
    let e = page.entries.iter().find(|e| e.name == b"to_dir").unwrap();
    assert_eq!(e.file_type, crate::vfs::FileType::Symlink);
    // unlink removes a symlink name; rmdir refuses it.
    assert_eq!(
        kind(v.rmdir(&root(), ROOT, b"to_dir")),
        ErrorKind::NotADirectory
    );
    v.unlink(&root(), ROOT, b"to_dir").unwrap();
    assert_eq!(kind(v.getattr(to_dir.ino)), ErrorKind::Stale);
    assert_eq!(
        v.lookup(&root(), d.ino, b"x").unwrap().file_type,
        crate::vfs::FileType::Regular
    );
}

// ---------------------------------------------------------------------------------------------
// Hard links
// ---------------------------------------------------------------------------------------------

#[test]
fn link_counts_and_last_unlink() {
    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap();
    v.write(&root(), f.ino, 0, b"data", Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    tick(&s);
    let t = s.clock.now();
    let before = v.getattr(f.ino).unwrap();
    let h = v.link(&root(), f.ino, ROOT, b"h").unwrap();
    assert_eq!(h.ino, f.ino);
    assert_eq!(h.nlink, 2);
    assert_eq!((h.ctime, h.change), (t, before.change + 1));
    assert_eq!(
        h.mtime, before.mtime,
        "a link does not touch the data times"
    );
    assert_eq!(v.lookup(&root(), ROOT, b"h").unwrap().ino, f.ino);
    assert_eq!(
        kind(v.link(&root(), f.ino, ROOT, b"h")),
        ErrorKind::AlreadyExists
    );
    // Two names in two directories.
    let d = v.mkdir(&root(), ROOT, b"d", 0o755).unwrap();
    assert_eq!(v.link(&root(), f.ino, d.ino, b"k").unwrap().nlink, 3);
    // Removing a name keeps the inode and its bytes.
    assert_eq!(v.unlink(&root(), ROOT, b"f").unwrap().names, 3);
    assert_eq!(v.getattr(f.ino).unwrap().nlink, 2);
    assert_eq!(v.read(&root(), f.ino, 0, 10).unwrap(), b"data");
    v.apply_pending().unwrap();
    assert!(s.data.files().unwrap().contains(&f.ino));
    v.unlink(&root(), ROOT, b"h").unwrap();
    assert_eq!(v.getattr(f.ino).unwrap().nlink, 1);
    // The last name takes the inode and the host file with it.
    assert_eq!(v.unlink(&root(), d.ino, b"k").unwrap().names, 1);
    assert_eq!(kind(v.getattr(f.ino)), ErrorKind::Stale);
    v.apply_pending().unwrap();
    assert!(!s.data.files().unwrap().contains(&f.ino));
    // The same through a reopen without checkpoint.
    let g = v.create(&root(), ROOT, b"g", 0o644).unwrap();
    v.link(&root(), g.ino, ROOT, b"g2").unwrap();
    v.unlink(&root(), ROOT, b"g").unwrap();
    v.sync().unwrap();
    drop(v);
    let v = s.open(manual_options()).unwrap();
    assert_eq!(v.getattr(g.ino).unwrap().nlink, 1);
    assert_eq!(v.lookup(&root(), ROOT, b"g2").unwrap().ino, g.ino);
    assert_eq!(kind(v.lookup(&root(), ROOT, b"g")), ErrorKind::NotFound);
    // A symlink can be linked too.
    let l = v.symlink(&root(), ROOT, b"l", b"t").unwrap();
    assert_eq!(v.link(&root(), l.ino, ROOT, b"l2").unwrap().nlink, 2);
    v.unlink(&root(), ROOT, b"l").unwrap();
    assert_eq!(v.readlink(l.ino).unwrap(), b"t");
}

#[test]
fn link_to_directory_is_refused() {
    let (_s, v) = fresh();
    let d = v.mkdir(&root(), ROOT, b"d", 0o755).unwrap();
    assert_eq!(
        kind(v.link(&root(), d.ino, ROOT, b"d2")),
        ErrorKind::IsADirectory
    );
    assert_eq!(
        kind(v.link(&root(), ROOT, d.ino, b"r")),
        ErrorKind::IsADirectory
    );
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap();
    assert_eq!(
        kind(v.link(&root(), f.ino, f.ino, b"x")),
        ErrorKind::NotADirectory
    );
    assert_eq!(
        kind(v.link(&root(), InodeId::new(99).unwrap(), ROOT, b"x")),
        ErrorKind::Stale
    );
    assert_eq!(
        kind(v.link(&root(), f.ino, ROOT, b"a/b")),
        ErrorKind::InvalidArgument
    );
}

#[test]
fn rename_over_hard_link_keeps_the_other_name() {
    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap();
    v.write(&root(), f.ino, 0, b"F", Durability::LocalDurable)
        .unwrap();
    v.link(&root(), f.ino, ROOT, b"h").unwrap();
    let g = v.create(&root(), ROOT, b"g", 0o644).unwrap();
    v.apply_pending().unwrap();
    // g replaces h: h now names g's inode, f keeps its inode with one link and its bytes.
    v.rename(&root(), ROOT, b"g", ROOT, b"h").unwrap();
    assert_eq!(v.lookup(&root(), ROOT, b"h").unwrap().ino, g.ino);
    assert_eq!(v.getattr(f.ino).unwrap().nlink, 1);
    assert_eq!(v.read(&root(), f.ino, 0, 5).unwrap(), b"F");
    v.apply_pending().unwrap();
    assert!(s.data.files().unwrap().contains(&f.ino));
    // The same after a crash and replay.
    v.sync().unwrap();
    drop(v);
    let v = s.open(manual_options()).unwrap();
    assert_eq!(v.getattr(f.ino).unwrap().nlink, 1);
    assert_eq!(v.lookup(&root(), ROOT, b"h").unwrap().ino, g.ino);
    // Replacing the last name of a file removes it.
    let x = v.create(&root(), ROOT, b"x", 0o644).unwrap();
    v.rename(&root(), ROOT, b"x", ROOT, b"f").unwrap();
    assert_eq!(kind(v.getattr(f.ino)), ErrorKind::Stale);
    assert_eq!(v.lookup(&root(), ROOT, b"f").unwrap().ino, x.ino);
    v.apply_pending().unwrap();
    assert!(!s.data.files().unwrap().contains(&f.ino));
    // A file may replace a symlink.
    v.symlink(&root(), ROOT, b"sl", b"t").unwrap();
    let y = v.create(&root(), ROOT, b"y", 0o644).unwrap();
    v.rename(&root(), ROOT, b"y", ROOT, b"sl").unwrap();
    assert_eq!(v.lookup(&root(), ROOT, b"sl").unwrap().ino, y.ino);
}

#[test]
fn rename_same_inode_is_a_noop() {
    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap();
    v.link(&root(), f.ino, ROOT, b"h").unwrap();
    tick(&s);
    let (last, before, dir) = (
        v.last_lsn(),
        v.getattr(f.ino).unwrap(),
        v.getattr(ROOT).unwrap(),
    );
    v.rename(&root(), ROOT, b"f", ROOT, b"h").unwrap();
    v.rename(&root(), ROOT, b"h", ROOT, b"f").unwrap();
    v.rename(&root(), ROOT, b"f", ROOT, b"f").unwrap();
    assert_eq!(v.last_lsn(), last, "no record");
    assert_eq!(v.getattr(f.ino).unwrap(), before);
    assert_eq!(v.getattr(ROOT).unwrap(), dir);
    assert_eq!(v.lookup(&root(), ROOT, b"f").unwrap().ino, f.ino);
    assert_eq!(v.lookup(&root(), ROOT, b"h").unwrap().ino, f.ino);
    // Permissions are still checked before the no-op (R-MB3-9: x on both directories).
    let d = v.mkdir(&root(), ROOT, b"d", 0o700).unwrap();
    v.create(&root(), d.ino, b"a", 0o644).unwrap();
    assert_eq!(
        kind(v.rename(&who(5, 5), d.ino, b"a", d.ino, b"a")),
        ErrorKind::PermissionDenied
    );
}

// ---------------------------------------------------------------------------------------------
// Permissions
// ---------------------------------------------------------------------------------------------

#[test]
fn access_table() {
    let (_s, v) = fresh();
    let owner = who(10, 20);
    let member = who(11, 20);
    let other = who(12, 30);
    let supp = Principal::new(13, 40, &[20]).unwrap();
    v.setattr(&root(), ROOT, mode(0o777)).unwrap();
    let f = v.create(&owner, ROOT, b"f", 0o640).unwrap().ino; // rw-r-----
    let d = v.mkdir(&owner, ROOT, b"d", 0o750).unwrap().ino; // rwxr-x---
    let l = v.symlink(&owner, ROOT, b"l", b"t").unwrap().ino;
    let all = AccessMask::ALL;
    let m = AccessMask::from_bits;
    let cases: [(&Principal, InodeId, u32); 12] = [
        (&owner, f, 0x01 | 0x04 | 0x08),
        (&member, f, 0x01),
        (&supp, f, 0x01),
        (&other, f, 0),
        (&root(), f, 0x01 | 0x04 | 0x08),
        (&owner, d, 0x01 | 0x02 | 0x04 | 0x08 | 0x10),
        (&member, d, 0x01 | 0x02),
        (&other, d, 0),
        (&root(), d, 0x01 | 0x02 | 0x04 | 0x08 | 0x10),
        (&owner, l, 0x01),
        (&other, l, 0x01),
        (&root(), l, 0x01),
    ];
    for (p, ino, want) in cases {
        assert_eq!(v.access(p, ino, all).unwrap(), m(want), "{p:?} on {ino:?}");
    }
    // A subset of the request is answered as a subset.
    assert_eq!(v.access(&owner, f, m(0x01)).unwrap(), m(0x01));
    assert_eq!(v.access(&member, f, m(0x04 | 0x01)).unwrap(), m(0x01));
    assert_eq!(
        v.access(&owner, f, AccessMask::NONE).unwrap(),
        AccessMask::NONE
    );
    // Executable file: x for the owner only; root needs some x bit.
    v.setattr(&owner, f, mode(0o700)).unwrap();
    assert!(
        v.access(&owner, f, all)
            .unwrap()
            .contains(AccessMask::EXECUTE)
    );
    assert!(
        !v.access(&member, f, all)
            .unwrap()
            .contains(AccessMask::EXECUTE)
    );
    v.setattr(&owner, f, mode(0o600)).unwrap();
    assert!(
        !v.access(&root(), f, all)
            .unwrap()
            .contains(AccessMask::EXECUTE)
    );
    assert_eq!(kind(v.access(&owner, id(99), all)), ErrorKind::Stale);
}

#[test]
fn access_agrees_with_operations() {
    // The VFS-level twin of the model property: what `access` grants, the operation allows.
    let (_s, v) = fresh();
    let owner = who(10, 20);
    let others = [
        who(11, 20),
        who(12, 30),
        root(),
        Principal::new(13, 40, &[20]).unwrap(),
    ];
    v.setattr(&root(), ROOT, mode(0o777)).unwrap();
    for (i, m) in [
        0o000u32, 0o400, 0o200, 0o040, 0o020, 0o004, 0o002, 0o640, 0o777,
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("f{i}").into_bytes();
        let f = v.create(&owner, ROOT, &name, 0o644).unwrap().ino;
        v.setattr(&root(), f, mode(m)).unwrap();
        for p in std::iter::once(&owner).chain(others.iter()) {
            let g = v.access(p, f, AccessMask::ALL).unwrap();
            let r = v.read(p, f, 0, 1);
            assert_eq!(r.is_ok(), g.contains(AccessMask::READ), "read {m:o} {p:?}");
            let w = v.write(p, f, 0, b"x", Durability::Volatile);
            assert_eq!(
                w.is_ok(),
                g.contains(AccessMask::MODIFY),
                "write {m:o} {p:?}"
            );
            assert_eq!(
                g.contains(AccessMask::MODIFY),
                g.contains(AccessMask::EXTEND)
            );
        }
        let d = v
            .mkdir(&owner, ROOT, format!("d{i}").as_bytes(), 0o755)
            .unwrap()
            .ino;
        v.setattr(&root(), d, mode(m)).unwrap();
        for p in std::iter::once(&owner).chain(others.iter()) {
            let g = v.access(p, d, AccessMask::ALL).unwrap();
            assert_eq!(
                v.readdir(p, d, 0, 0, 10).is_ok(),
                g.contains(AccessMask::READ),
                "readdir {m:o} {p:?}"
            );
            let look = v.lookup(p, d, b"nope");
            assert_eq!(
                look.is_ok() || kind(look) == ErrorKind::NotFound,
                g.contains(AccessMask::LOOKUP),
                "lookup {m:o} {p:?}"
            );
            let c = v.create(p, d, b"new", 0o644);
            assert_eq!(
                c.is_ok(),
                g.contains(AccessMask::EXTEND),
                "create {m:o} {p:?}"
            );
            if c.is_ok() {
                v.unlink(&root(), d, b"new").unwrap();
            }
        }
    }
}

#[test]
fn chown_rules() {
    let (s, v) = fresh();
    let owner = who(10, 20);
    let other = who(11, 30);
    let member = Principal::new(10, 20, &[21]).unwrap();
    v.setattr(&root(), ROOT, mode(0o777)).unwrap();
    let f = v.create(&owner, ROOT, b"f", 0o644).unwrap().ino;
    let uid = |u| SetAttr {
        uid: Some(u),
        ..SetAttr::default()
    };
    let gid = |g| SetAttr {
        gid: Some(g),
        ..SetAttr::default()
    };
    // Non-owner: EPERM for everything.
    assert_eq!(kind(v.setattr(&other, f, uid(11))), ErrorKind::NotPermitted);
    assert_eq!(kind(v.setattr(&other, f, gid(30))), ErrorKind::NotPermitted);
    // The owner may name its own uid, not another.
    assert!(v.setattr(&owner, f, uid(10)).is_ok());
    assert_eq!(kind(v.setattr(&owner, f, uid(11))), ErrorKind::NotPermitted);
    // The owner may give the file to its own group or a supplementary one, not to a stranger.
    assert_eq!(v.setattr(&owner, f, gid(20)).unwrap().gid, 20);
    assert_eq!(kind(v.setattr(&owner, f, gid(21))), ErrorKind::NotPermitted);
    assert_eq!(v.setattr(&member, f, gid(21)).unwrap().gid, 21);
    assert_eq!(
        kind(v.setattr(&member, f, gid(99))),
        ErrorKind::NotPermitted
    );
    // Root may do anything, and ctime moves.
    tick(&s);
    let a = v
        .setattr(
            &root(),
            f,
            SetAttr {
                uid: Some(77),
                gid: Some(88),
                ..SetAttr::default()
            },
        )
        .unwrap();
    assert_eq!((a.uid, a.gid, a.ctime), (77, 88, s.clock.now()));
    // The new owner is now the one who may chown.
    assert!(v.setattr(&who(77, 1), f, gid(1)).is_ok());
    assert_eq!(kind(v.setattr(&owner, f, gid(20))), ErrorKind::NotPermitted);
}

#[test]
fn chmod_rules() {
    let (_s, v) = fresh();
    let owner = who(10, 20);
    let other = who(11, 20);
    v.setattr(&root(), ROOT, mode(0o777)).unwrap();
    let f = v.create(&owner, ROOT, b"f", 0o644).unwrap().ino;
    assert_eq!(
        kind(v.setattr(&other, f, mode(0o777))),
        ErrorKind::NotPermitted
    );
    assert_eq!(v.setattr(&owner, f, mode(0o600)).unwrap().mode, 0o600);
    assert_eq!(v.setattr(&root(), f, mode(0o4755)).unwrap().mode, 0o4755);
    assert_eq!(
        kind(v.setattr(&owner, f, mode(0o10000))),
        ErrorKind::InvalidArgument
    );
    // Directories and symlinks take a mode too.
    let d = v.mkdir(&owner, ROOT, b"d", 0o755).unwrap().ino;
    assert_eq!(v.setattr(&owner, d, mode(0o1777)).unwrap().mode, 0o1777);
    let l = v.symlink(&owner, ROOT, b"l", b"t").unwrap().ino;
    assert_eq!(v.setattr(&owner, l, mode(0o700)).unwrap().mode, 0o700);
    // Setgid is cleared when the owner is not in the file's group (Linux).
    let g = v.create(&owner, ROOT, b"g", 0o644).unwrap().ino;
    v.setattr(
        &root(),
        g,
        SetAttr {
            gid: Some(99),
            ..SetAttr::default()
        },
    )
    .unwrap();
    assert_eq!(v.setattr(&owner, g, mode(0o2755)).unwrap().mode, 0o755);
    assert_eq!(v.setattr(&root(), g, mode(0o2755)).unwrap().mode, 0o2755);
    // With the file in the owner's group it stays.
    let h = v.create(&owner, ROOT, b"h", 0o644).unwrap().ino;
    assert_eq!(v.setattr(&owner, h, mode(0o2755)).unwrap().mode, 0o2755);
}

#[test]
fn times_rules() {
    let (s, v) = fresh();
    let owner = who(10, 20);
    let writer = who(11, 20);
    let other = who(12, 30);
    v.setattr(&root(), ROOT, mode(0o777)).unwrap();
    let f = v.create(&owner, ROOT, b"f", 0o664).unwrap().ino;
    let at = SetTime::At(nerofs_core::time::Timestamp::new(5, 6).unwrap());
    let t = |a, m| SetAttr {
        atime: a,
        mtime: m,
        ..SetAttr::default()
    };
    // An explicit time: owner or root only.
    assert_eq!(
        kind(v.setattr(&writer, f, t(Some(at), None))),
        ErrorKind::NotPermitted
    );
    assert_eq!(
        kind(v.setattr(&other, f, t(None, Some(at)))),
        ErrorKind::NotPermitted
    );
    let a = v.setattr(&owner, f, t(Some(at), Some(at))).unwrap();
    assert_eq!(
        (a.atime, a.mtime),
        (
            nerofs_core::time::Timestamp::new(5, 6).unwrap(),
            nerofs_core::time::Timestamp::new(5, 6).unwrap()
        )
    );
    // The server's time: owner, root or anyone who may write.
    tick(&s);
    let now = s.clock.now();
    let a = v
        .setattr(&writer, f, t(Some(SetTime::Now), Some(SetTime::Now)))
        .unwrap();
    assert_eq!((a.atime, a.mtime, a.ctime), (now, now, now));
    assert_eq!(
        kind(v.setattr(&other, f, t(Some(SetTime::Now), None))),
        ErrorKind::PermissionDenied
    );
    assert!(v.setattr(&root(), f, t(Some(at), None)).is_ok());
}

#[test]
fn sticky_directory() {
    let (_s, v) = fresh();
    let alice = who(10, 20);
    let bob = who(11, 20);
    let carol = who(12, 30);
    v.setattr(&root(), ROOT, mode(0o1777)).unwrap();
    let fa = v.create(&alice, ROOT, b"a", 0o666).unwrap().ino;
    v.create(&bob, ROOT, b"b", 0o666).unwrap();
    // Others may not remove or replace; owner of the entry and root may.
    assert_eq!(kind(v.unlink(&bob, ROOT, b"a")), ErrorKind::NotPermitted);
    assert_eq!(kind(v.unlink(&carol, ROOT, b"b")), ErrorKind::NotPermitted);
    assert_eq!(
        kind(v.rename(&bob, ROOT, b"b", ROOT, b"a")),
        ErrorKind::NotPermitted
    );
    assert_eq!(
        kind(v.rename(&bob, ROOT, b"a", ROOT, b"z")),
        ErrorKind::NotPermitted
    );
    let d = v.mkdir(&alice, ROOT, b"d", 0o755).unwrap().ino;
    assert_eq!(kind(v.rmdir(&bob, ROOT, b"d")), ErrorKind::NotPermitted);
    // Nothing changed so far.
    assert_eq!(v.lookup(&root(), ROOT, b"a").unwrap().ino, fa);
    v.unlink(&alice, ROOT, b"a").unwrap();
    v.rename(&bob, ROOT, b"b", ROOT, b"c").unwrap();
    v.rmdir(&alice, ROOT, b"d").unwrap();
    assert_eq!(kind(v.getattr(d)), ErrorKind::Stale);
    // The directory's owner may remove entries of others.
    v.setattr(
        &root(),
        ROOT,
        SetAttr {
            uid: Some(12),
            ..SetAttr::default()
        },
    )
    .unwrap();
    v.unlink(&carol, ROOT, b"c").unwrap();
    // Without the bit, w+x on the directory is all it takes.
    v.setattr(&root(), ROOT, mode(0o777)).unwrap();
    v.create(&alice, ROOT, b"e", 0o600).unwrap();
    v.unlink(&bob, ROOT, b"e").unwrap();
}

#[test]
fn permission_order_per_operation() {
    let (_s, v) = fresh();
    let owner = who(10, 20);
    let p = who(11, 30);
    // A directory with no x for p: x is checked first, before names, existence and w.
    let d = v.mkdir(&root(), ROOT, b"d", 0o700).unwrap().ino;
    v.create(&root(), d, b"f", 0o644).unwrap();
    let denied = ErrorKind::PermissionDenied;
    assert_eq!(kind(v.lookup(&p, d, b"f")), denied);
    assert_eq!(kind(v.lookup(&p, d, b"")), denied);
    assert_eq!(kind(v.create(&p, d, b"", 0o644)), denied);
    assert_eq!(kind(v.create(&p, d, b"f", 0o644)), denied);
    assert_eq!(kind(v.unlink(&p, d, b"nope")), denied);
    assert_eq!(kind(v.rename(&p, d, b"nope", d, b"x")), denied);
    // With x but no w: name errors and AlreadyExists come before the w+x check; NotFound too.
    v.setattr(&root(), d, mode(0o755)).unwrap();
    assert_eq!(
        kind(v.create(&p, d, b"", 0o644)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(kind(v.create(&p, d, b"f", 0o644)), ErrorKind::AlreadyExists);
    assert_eq!(kind(v.create(&p, d, b"g", 0o644)), denied);
    assert_eq!(kind(v.symlink(&p, d, b"g", b"t")), denied);
    assert_eq!(kind(v.symlink(&p, d, b"f", b"t")), ErrorKind::AlreadyExists);
    assert_eq!(kind(v.unlink(&p, d, b"nope")), ErrorKind::NotFound);
    assert_eq!(kind(v.unlink(&p, d, b"f")), denied);
    assert_eq!(
        kind(v.rmdir(&p, d, b"f")),
        denied,
        "permission before the type error"
    );
    assert_eq!(kind(v.mkdir(&p, d, b"f", 0o755)), ErrorKind::AlreadyExists);
    let f = v.lookup(&root(), d, b"f").unwrap().ino;
    assert_eq!(kind(v.link(&p, f, d, b"f")), ErrorKind::AlreadyExists);
    assert_eq!(kind(v.link(&p, f, d, b"h")), denied);
    let dir2 = v.mkdir(&root(), ROOT, b"d2", 0o777).unwrap().ino;
    // link of a directory: the target type comes after the w+x check on the directory.
    assert_eq!(kind(v.link(&p, d, dir2, b"x")), ErrorKind::IsADirectory);
    assert_eq!(kind(v.link(&p, d, d, b"x")), denied);
    // rename: source NotFound before w+x.
    assert_eq!(kind(v.rename(&p, d, b"nope", d, b"x")), ErrorKind::NotFound);
    assert_eq!(kind(v.rename(&p, d, b"f", d, b"x")), denied);
    // read / write / readdir need their bit; the file's owner has no special bypass.
    v.setattr(&root(), ROOT, mode(0o777)).unwrap();
    let g = v.create(&owner, ROOT, b"g", 0o044).unwrap().ino;
    assert_eq!(kind(v.read(&owner, g, 0, 1)), denied);
    assert_eq!(
        kind(v.write(&owner, g, 0, b"x", Durability::Volatile)),
        denied
    );
    assert!(v.read(&p, g, 0, 1).is_ok());
    // Structural errors keep their place: Stale and type errors come before permissions.
    assert_eq!(kind(v.read(&p, id(99), 0, 1)), ErrorKind::Stale);
    assert_eq!(kind(v.read(&p, dir2, 0, 1)), ErrorKind::IsADirectory);
}

#[test]
fn setid_bits_cleared_for_non_root() {
    let (_s, v) = fresh();
    let owner = who(10, 20);
    v.setattr(&root(), ROOT, mode(0o777)).unwrap();
    let f = v.create(&owner, ROOT, b"f", 0o644).unwrap().ino;
    v.setattr(&owner, f, mode(0o6755)).unwrap();
    // A write by a non-root clears both bits; by root it does not.
    v.setattr(&root(), f, mode(0o6755)).unwrap();
    v.write(&root(), f, 0, b"r", Durability::Volatile).unwrap();
    assert_eq!(v.getattr(f).unwrap().mode, 0o6755);
    v.write(&owner, f, 0, b"o", Durability::Volatile).unwrap();
    assert_eq!(v.getattr(f).unwrap().mode, 0o755);
    // A size change clears them for the owner.
    v.setattr(&root(), f, mode(0o6755)).unwrap();
    v.setattr(
        &owner,
        f,
        SetAttr {
            size: Some(0),
            ..SetAttr::default()
        },
    )
    .unwrap();
    assert_eq!(v.getattr(f).unwrap().mode, 0o755);
    // A chown by anyone clears them (R-MB3-25).
    v.setattr(&root(), f, mode(0o6755)).unwrap();
    v.setattr(
        &owner,
        f,
        SetAttr {
            gid: Some(20),
            ..SetAttr::default()
        },
    )
    .unwrap();
    assert_eq!(v.getattr(f).unwrap().mode, 0o755);
    v.setattr(&root(), f, mode(0o6755)).unwrap();
    v.setattr(
        &root(),
        f,
        SetAttr {
            uid: Some(10),
            ..SetAttr::default()
        },
    )
    .unwrap();
    assert_eq!(v.getattr(f).unwrap().mode, 0o755);
}

#[test]
fn chown_to_root_drops_setid_for_every_caller() {
    // R-MB3-25: Linux notify_change semantics, root included.
    let (_s, v) = fresh();
    let owner = who(10, 20);
    v.setattr(&root(), ROOT, mode(0o777)).unwrap();
    let chown_root = SetAttr {
        uid: Some(0),
        gid: Some(0),
        ..SetAttr::default()
    };
    // `chown -R root` of a 04755 file the user wrote: the set-uid bit goes.
    let f = v.create(&owner, ROOT, b"x", 0o644).unwrap().ino;
    v.setattr(&owner, f, mode(0o4755)).unwrap();
    v.setattr(&root(), f, chown_root).unwrap();
    let a = v.getattr(f).unwrap();
    assert_eq!((a.uid, a.gid, a.mode), (0, 0, 0o755));
    // Set-gid goes only with group execute; without it the bit marks mandatory locking.
    let g = v.create(&owner, ROOT, b"g", 0o644).unwrap().ino;
    v.setattr(&root(), g, mode(0o2755)).unwrap();
    v.setattr(&root(), g, chown_root).unwrap();
    assert_eq!(v.getattr(g).unwrap().mode, 0o755);
    let h = v.create(&owner, ROOT, b"h", 0o644).unwrap().ino;
    v.setattr(&root(), h, mode(0o2705)).unwrap();
    v.setattr(&root(), h, chown_root).unwrap();
    assert_eq!(v.getattr(h).unwrap().mode, 0o2705);
    // The clear applies after an explicit mode of the same SETATTR.
    let k = v.create(&owner, ROOT, b"k", 0o644).unwrap().ino;
    v.setattr(
        &root(),
        k,
        SetAttr {
            mode: Some(0o6755),
            ..chown_root
        },
    )
    .unwrap();
    assert_eq!(v.getattr(k).unwrap().mode, 0o755);
    // A directory keeps its set-gid.
    let d = v.mkdir(&owner, ROOT, b"d", 0o755).unwrap().ino;
    v.setattr(&owner, d, mode(0o2755)).unwrap();
    v.setattr(&root(), d, chown_root).unwrap();
    assert_eq!(v.getattr(d).unwrap().mode, 0o2755);
    // As chown(2) does, an owner or group equal to the stored one clears them too.
    v.setattr(&root(), f, mode(0o4755)).unwrap();
    v.setattr(&root(), f, chown_root).unwrap();
    assert_eq!(v.getattr(f).unwrap().mode, 0o755);
}

#[test]
fn chmod_without_owner_read_keeps_the_data_plane_readable() {
    // B-P2-08: modes live in metadata; the host file stays 0600 whatever the VFS mode says.
    let (s, v) = fresh();
    let owner = who(10, 20);
    v.setattr(&root(), ROOT, mode(0o777)).unwrap();
    let f = v.create(&owner, ROOT, b"f", 0o644).unwrap().ino;
    v.write(&owner, f, 0, b"payload", Durability::LocalDurable)
        .unwrap();
    v.setattr(&owner, f, mode(0o000)).unwrap();
    assert_eq!(kind(v.read(&owner, f, 0, 7)), ErrorKind::PermissionDenied);
    // The server (root principal, as the adapter squashes) and the applier still reach the data.
    v.apply_pending().unwrap();
    assert_eq!(s.data.read_at(f, 0, 7).unwrap(), b"payload");
    assert_eq!(v.read(&root(), f, 0, 7).unwrap(), b"payload");
    v.setattr(&owner, f, mode(0o400)).unwrap();
    assert_eq!(v.read(&owner, f, 0, 7).unwrap(), b"payload");
    // And a recovery that replays writes onto it works.
    v.write(&root(), f, 7, b"!", Durability::LocalDurable)
        .unwrap();
    drop(v);
    let v = s.open(manual_options()).unwrap();
    assert_eq!(v.read(&root(), f, 0, 8).unwrap(), b"payload!");
}

// ---------------------------------------------------------------------------------------------
// Cookies
// ---------------------------------------------------------------------------------------------

#[test]
fn cookies_are_stable_under_delete_and_insert() {
    let (_s, v) = fresh();
    for n in ["a", "b", "c", "d", "e"] {
        v.create(&root(), ROOT, n.as_bytes(), 0o644).unwrap();
    }
    let page = v.readdir(&root(), ROOT, 0, 0, 100).unwrap();
    let cookies: Vec<u64> = page.entries.iter().map(|e| e.cookie).collect();
    assert!(cookies.iter().all(|&c| c >= 3));
    assert!(cookies.windows(2).all(|w| w[0] < w[1]));
    // Page by page with limit 2, deleting the entry at each cursor before continuing.
    let mut seen = Vec::new();
    let mut cookie = 0;
    let mut verifier = 0;
    loop {
        let p = v.readdir(&root(), ROOT, cookie, verifier, 2).unwrap();
        seen.extend(p.entries.iter().map(|e| e.name.clone()));
        verifier = p.verifier;
        if let Some(last) = p.entries.last() {
            cookie = last.cookie;
            v.unlink(&root(), ROOT, &last.name).unwrap();
            // An insertion while paging appears later, never earlier.
            v.create(&root(), ROOT, format!("n-{}", seen.len()).as_bytes(), 0o644)
                .unwrap();
        }
        if p.eof {
            break;
        }
    }
    for n in ["a", "b", "c", "d", "e"] {
        assert_eq!(
            seen.iter().filter(|s| s.as_slice() == n.as_bytes()).count(),
            1,
            "{n}"
        );
    }
    // Entries come back in the cookie order of their creation; a renamed entry is new.
    let page = v.readdir(&root(), ROOT, 0, 0, 100).unwrap();
    let first = page.entries[0].clone();
    v.rename(&root(), ROOT, &first.name, ROOT, b"renamed")
        .unwrap();
    let page = v.readdir(&root(), ROOT, 0, 0, 100).unwrap();
    let last = page.entries.last().unwrap();
    assert_eq!(
        (last.name.as_slice(), last.ino),
        (&b"renamed"[..], first.ino)
    );
    assert!(last.cookie > first.cookie);
    v.sync().unwrap();
}

#[test]
fn cookies_survive_reopen_and_checkpoint() {
    let (s, v) = fresh();
    for n in ["a", "b", "c"] {
        v.create(&root(), ROOT, n.as_bytes(), 0o644).unwrap();
    }
    v.unlink(&root(), ROOT, b"b").unwrap();
    v.create(&root(), ROOT, b"d", 0o644).unwrap();
    let before = v.readdir(&root(), ROOT, 0, 0, 100).unwrap();
    v.checkpoint().unwrap();
    let v = reopen(&s, v);
    let after = v.readdir(&root(), ROOT, 0, 0, 100).unwrap();
    assert_eq!(before, after);
    // New entries continue after the old ones.
    v.create(&root(), ROOT, b"e", 0o644).unwrap();
    let more = v.readdir(&root(), ROOT, 0, 0, 100).unwrap();
    assert_eq!(more.entries.len(), 4);
    assert!(more.entries[3].cookie > after.entries[2].cookie);
}

#[test]
fn cookie_verifier_and_bad_cookie() {
    let (_s, v) = fresh();
    let d = v.mkdir(&root(), ROOT, b"d", 0o755).unwrap();
    v.create(&root(), d.ino, b"x", 0o644).unwrap();
    v.create(&root(), d.ino, b"y", 0o644).unwrap();
    let p = v.readdir(&root(), d.ino, 0, 0, 1).unwrap();
    let c = p.entries[0].cookie;
    assert_ne!(p.verifier, 0);
    // Verifier 0 means "none held" and is accepted with any cookie (M-4); a non-zero one must match.
    assert!(v.readdir(&root(), d.ino, c, 0, 5).is_ok());
    assert_eq!(
        kind(v.readdir(&root(), d.ino, c, p.verifier + 1, 5)),
        ErrorKind::BadCookie
    );
    assert!(
        v.readdir(&root(), d.ino, 0, 999, 5).is_ok(),
        "cookie 0 ignores the verifier"
    );
    let rest = v.readdir(&root(), d.ino, c, p.verifier, 5).unwrap();
    assert_eq!(rest.entries.len(), 1);
    assert_eq!(rest.verifier, p.verifier);
    // Another directory has another verifier; the verifier survives changes in the directory.
    let q = v.readdir(&root(), ROOT, 0, 0, 5).unwrap();
    assert_ne!(q.verifier, p.verifier);
    v.create(&root(), d.ino, b"z", 0o644).unwrap();
    v.unlink(&root(), d.ino, b"x").unwrap();
    assert!(v.readdir(&root(), d.ino, c, p.verifier, 5).is_ok());
    // A cookie past the end: empty page, eof.
    let end = v.readdir(&root(), d.ino, u64::MAX, p.verifier, 5).unwrap();
    assert!(end.entries.is_empty() && end.eof);
    // Permission and limits.
    assert_eq!(
        kind(v.readdir(&who(5, 5), ROOT, 0, 0, 0)),
        ErrorKind::InvalidArgument
    );
    v.setattr(&root(), d.ino, mode(0o700)).unwrap();
    assert_eq!(
        kind(v.readdir(&who(5, 5), d.ino, 0, 0, 5)),
        ErrorKind::PermissionDenied
    );
}

// ---------------------------------------------------------------------------------------------
// Exclusive create, epoch, errors, statfs
// ---------------------------------------------------------------------------------------------

#[test]
fn create_exclusive_is_idempotent_and_durable_across_reopen() {
    let (s, v) = fresh();
    let ver = [1, 2, 3, 4, 5, 6, 7, 8];
    let other = [8, 7, 6, 5, 4, 3, 2, 1];
    let (a, created) = v.create_exclusive(&root(), ROOT, b"f", 0o644, ver).unwrap();
    assert!(created);
    let last = v.last_lsn();
    let (b, created) = v.create_exclusive(&root(), ROOT, b"f", 0o644, ver).unwrap();
    assert!(!created);
    assert_eq!(a, b);
    assert_eq!(v.last_lsn(), last, "a retransmission logs nothing");
    // A different verifier, a plain file, a directory: AlreadyExists.
    assert_eq!(
        kind(v.create_exclusive(&root(), ROOT, b"f", 0o644, other)),
        ErrorKind::AlreadyExists
    );
    v.create(&root(), ROOT, b"plain", 0o644).unwrap();
    assert_eq!(
        kind(v.create_exclusive(&root(), ROOT, b"plain", 0o644, ver)),
        ErrorKind::AlreadyExists
    );
    v.mkdir(&root(), ROOT, b"d", 0o755).unwrap();
    assert_eq!(
        kind(v.create_exclusive(&root(), ROOT, b"d", 0o644, ver)),
        ErrorKind::AlreadyExists
    );
    // The retransmission needs no permission on the directory; a first create does.
    v.setattr(&root(), ROOT, mode(0o755)).unwrap();
    let p = who(5, 5);
    assert_eq!(
        kind(v.create_exclusive(&p, ROOT, b"g", 0o644, ver)),
        ErrorKind::PermissionDenied
    );
    assert!(!v.create_exclusive(&p, ROOT, b"f", 0o644, ver).unwrap().1);
    // The verifier survives setattr, rename, and a crash with replay.
    v.setattr(&root(), a.ino, mode(0o600)).unwrap();
    v.rename(&root(), ROOT, b"f", ROOT, b"f2").unwrap();
    drop(v);
    let v = s.open(manual_options()).unwrap();
    let (c, created) = v
        .create_exclusive(&root(), ROOT, b"f2", 0o644, ver)
        .unwrap();
    assert!(!created);
    assert_eq!(c.ino, a.ino);
    // And a checkpointed reopen.
    v.checkpoint().unwrap();
    let v = reopen(&s, v);
    assert!(
        !v.create_exclusive(&root(), ROOT, b"f2", 0o644, ver)
            .unwrap()
            .1
    );
    // A retransmission is durable before it answers: the make_durable call still happens.
    let g = v
        .create_exclusive(&root(), ROOT, b"h", 0o644, other)
        .unwrap()
        .0;
    assert_eq!(v.durable_lsn(), v.last_lsn());
    assert_eq!(v.lookup(&root(), ROOT, b"h").unwrap().ino, g.ino);
}

#[test]
fn epoch_changes_on_reopen_and_after_failure() {
    let (s, v) = fresh();
    let e1 = v.epoch();
    assert_eq!(e1 & 0xff, 0);
    // Reads and writes do not move it.
    v.create(&root(), ROOT, b"f", 0o644).unwrap();
    assert_eq!(v.epoch(), e1);
    // Every restart does, clean or unclean, even when the journal ends at the same LSN.
    let v = reopen(&s, v);
    let e2 = v.epoch();
    assert!(e2 > e1 && e2 & 0xff == 0, "{e1:#x} {e2:#x}");
    drop(v);
    let v = s.open(manual_options()).unwrap();
    let e3 = v.epoch();
    assert!(e3 > e2);
    drop(v);
    let v = s.open(manual_options()).unwrap();
    assert!(v.epoch() > e3);
    // A sticky failure moves the low byte.
    let before = v.epoch();
    v.write(
        &root(),
        InodeId::new(2).unwrap(),
        0,
        b"x",
        Durability::LocalDurable,
    )
    .unwrap();
    s.data.fail_write_in(0).unwrap();
    assert!(v.apply_pending().is_err());
    assert!(v.failures().contains(&FailureCause::DataPlane));
    assert!(v.epoch() > before);
    assert_eq!(v.epoch() & 0xff, 1);
    // The epoch lives in engine key E and is written by a checkpoint commit, not the journal.
    let last = v.last_lsn();
    drop(v);
    let mut s = s;
    s.crash(false, &mut nerofs_core::rand::SeededRng::new(1));
    let v2 = s.open(manual_options()).unwrap();
    assert_eq!(v2.last_lsn(), last, "opening adds no journal record");
}

#[test]
fn file_too_large_kind() {
    let (_s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    let limit = v.limits().max_file_size;
    assert_eq!(
        kind(v.write(&root(), f, limit, b"x", Durability::Volatile)),
        ErrorKind::FileTooLarge
    );
    assert_eq!(
        kind(v.write(&root(), f, u64::MAX, b"x", Durability::Volatile)),
        ErrorKind::FileTooLarge
    );
    let grow = SetAttr {
        size: Some(limit + 1),
        ..SetAttr::default()
    };
    assert_eq!(kind(v.setattr(&root(), f, grow)), ErrorKind::FileTooLarge);
    // A read length above MAX_IO stays InvalidArgument.
    assert_eq!(
        kind(v.read(&root(), f, 0, u32::MAX)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(v.last_lsn(), v.last_lsn());
}

#[test]
fn statfs_and_pathconf() {
    let (_s, v) = fresh();
    let a = v.statfs().unwrap();
    assert!(a.total_bytes >= a.free_bytes && a.free_bytes >= a.avail_bytes);
    assert!(a.total_files >= a.free_files && a.free_files >= a.avail_files);
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 0, &vec![1u8; 100_000], Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    let b = v.statfs().unwrap();
    assert!(b.free_files < a.free_files, "a file uses a slot");
    assert!(b.free_bytes <= a.free_bytes);
    let pc = v.pathconf();
    assert_eq!(
        (pc.link_max, pc.name_max, pc.symlink_max),
        (65_000, 255, 4096)
    );
    assert!(pc.no_trunc && pc.chown_restricted && pc.case_preserving && !pc.case_insensitive);
    let l = v.limits();
    assert_eq!(l.max_io, 8 * 1024 * 1024);
    assert_eq!(l.max_readdir, 1024);
    assert_eq!(
        l.max_file_size,
        v.inner.data.max_file_size().min(record::MAX_FILE_SIZE)
    );
}

// ---------------------------------------------------------------------------------------------
// Format and recovery
// ---------------------------------------------------------------------------------------------

/// Engine rows and journal files, as bytes.
type Stored = (Vec<(Vec<u8>, Vec<u8>)>, Vec<(String, Vec<u8>)>);

/// Every engine row and every journal file of a stack, as bytes.
fn stored_bytes(s: &Stack) -> Stored {
    use nerofs_journal::dir::{JournalDir, JournalFile};
    use nerofs_metadata::engine::ReadTxn;
    use std::ops::Bound;
    let rows = s
        .engine
        .inner
        .read()
        .unwrap()
        .range(Bound::Unbounded, Bound::Unbounded, usize::MAX)
        .unwrap();
    let mut files = Vec::new();
    for n in s.dir.list().unwrap() {
        let bytes = s.dir.open(&n).unwrap().read_all().unwrap();
        files.push((n, bytes));
    }
    (rows, files)
}

#[test]
fn phase1_stamp_and_payload_v1_are_refused() {
    // An engine stamped without the MB-3 bit (a Phase 1 dataset) is UnsupportedFormat.
    let (s, v) = fresh();
    v.close().unwrap();
    let mut rec = FormatRecord::current_unencrypted(
        DATASET,
        nerofs_core::id::DomainId::from_bytes([0u8; 16]),
    );
    rec.stamp.version = 1;
    rec.stamp.incompat = 0;
    {
        let mut w = s.engine.inner.write().unwrap();
        w.put(&format_key(), &rec.encode()).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
    }
    let before = stored_bytes(&s);
    assert_eq!(kind(s.open(manual_options())), ErrorKind::UnsupportedFormat);
    // G2 M-7: the refusal touched nothing, neither the engine nor a journal segment.
    assert!(
        before == stored_bytes(&s),
        "a refused open changed stored bytes"
    );
    // The record codec refuses payload version 1 of every kind and the stamp in INIT.
    for kind_id in record::KIND_INIT..=record::KIND_LINK {
        let e = record::decode(kind_id, &[1, 0, 0, 0], Lsn::new(1), None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{kind_id:#x}");
    }
}

fn drive(s: &Stack, v: &TVfs, m: &mut Model, calls: &[Call]) {
    for call in calls {
        s.clock.advance(Duration::from_millis(7));
        let want = model::apply(m, call, &*s.clock);
        assert_eq!(run_vfs(v, call), want, "{call:?}");
    }
}

fn rc(op: Op) -> Call {
    Call { who: root(), op }
}

fn scenarios() -> Vec<(&'static str, Vec<Call>)> {
    let name = |s: &str| s.as_bytes().to_vec();
    let create = |dir, n: &str| {
        rc(Op::Create {
            dir: id(dir),
            name: name(n),
            mode: 0o644,
        })
    };
    let link = |ino, dir, n: &str| {
        rc(Op::Link {
            ino: id(ino),
            dir: id(dir),
            name: name(n),
        })
    };
    let unlink = |dir, n: &str| {
        rc(Op::Unlink {
            dir: id(dir),
            name: name(n),
        })
    };
    let rename = |sd, sn: &str, dd, dn: &str| {
        rc(Op::Rename {
            sdir: id(sd),
            sname: name(sn),
            ddir: id(dd),
            dname: name(dn),
        })
    };
    let symlink = |dir, n: &str, t: &str| {
        rc(Op::Symlink {
            dir: id(dir),
            name: name(n),
            target: name(t),
        })
    };
    let write = |ino| {
        rc(Op::Write {
            ino: id(ino),
            offset: 1,
            data: b"hello".to_vec(),
            class: Durability::LocalDurable,
        })
    };
    let mkdir = |dir, n: &str| {
        rc(Op::Mkdir {
            dir: id(dir),
            name: name(n),
            mode: 0o755,
        })
    };
    let rmdir = |dir, n: &str| {
        rc(Op::Rmdir {
            dir: id(dir),
            name: name(n),
        })
    };
    let chown = |ino| {
        rc(Op::Setattr {
            ino: id(ino),
            set: model::SetAttr {
                uid: Some(5),
                gid: Some(6),
                mode: Some(0o4750),
                ..model::SetAttr::default()
            },
        })
    };
    vec![
        (
            "symlink",
            vec![
                symlink(1, "l", "target"),
                mkdir(1, "d"),
                symlink(3, "m", "../l"),
                unlink(1, "l"),
                symlink(1, "l", "again"),
            ],
        ),
        (
            "link",
            vec![
                create(1, "f"),
                write(2),
                link(2, 1, "h"),
                mkdir(1, "d"),
                link(2, 4, "k"),
                unlink(1, "f"),
                unlink(1, "h"),
                chown(2),
            ],
        ),
        (
            "unlink survivor then last",
            vec![
                create(1, "f"),
                write(2),
                link(2, 1, "h"),
                unlink(1, "f"),
                unlink(1, "h"),
                create(1, "f"),
            ],
        ),
        (
            "rename over link and twin",
            vec![
                create(1, "f"),
                write(2),
                link(2, 1, "h"),
                create(1, "g"),
                rename(1, "g", 1, "h"),
                link(2, 1, "twin"),
                rename(1, "f", 1, "twin"),
                rename(1, "twin", 1, "f"),
                symlink(1, "s", "x"),
                rename(1, "f", 1, "s"),
            ],
        ),
        (
            "rmdir and cookies",
            vec![
                mkdir(1, "d"),
                create(2, "a"),
                create(2, "b"),
                unlink(2, "a"),
                unlink(2, "b"),
                rmdir(1, "d"),
                mkdir(1, "d"),
                rename(1, "d", 1, "e"),
            ],
        ),
        (
            "exclusive create",
            vec![
                rc(Op::CreateExcl {
                    dir: id(1),
                    name: name("x"),
                    mode: 0o600,
                    verifier: [9; 8],
                }),
                rc(Op::CreateExcl {
                    dir: id(1),
                    name: name("x"),
                    mode: 0o600,
                    verifier: [9; 8],
                }),
                rename(1, "x", 1, "y"),
                rc(Op::CreateExcl {
                    dir: id(1),
                    name: name("y"),
                    mode: 0o600,
                    verifier: [9; 8],
                }),
            ],
        ),
    ]
}

/// Recovery over every scenario, repeatedly, gives the model's state: the checkpoint makes later
/// rounds replay nothing, so this checks recovery and reopen stability, not double application
/// (see `applying_every_record_twice_changes_nothing` for that).
#[test]
fn recovery_is_stable_across_repeated_reopens() {
    for (name, calls) in scenarios() {
        for applied in [false, true] {
            let (s, v) = fresh();
            let mut m = Model::new(&*s.clock);
            drive(&s, &v, &mut m, &calls);
            v.sync().unwrap();
            if applied {
                v.apply_pending().unwrap();
            }
            drop(v);
            // Recovery replays from K = 0 over whatever the engine already has, repeatedly.
            for round in 0..3 {
                let v = s.open(manual_options()).unwrap();
                assert_eq!(
                    vfs_state(&v).unwrap(),
                    model_state(&m),
                    "{name} applied={applied} round {round}"
                );
                if round == 1 {
                    v.apply_pending().unwrap();
                }
                drop(v);
            }
            // And once more after a checkpoint and a clean close.
            let v = s.open(manual_options()).unwrap();
            v.checkpoint().unwrap();
            let v = reopen(&s, v);
            assert_eq!(
                vfs_state(&v).unwrap(),
                model_state(&m),
                "{name} checkpointed"
            );
            assert!(v.failures().is_empty());
        }
    }
}

#[test]
fn owner_override_lets_the_owner_write_a_read_only_file() {
    // R-MB3-29: the NFS server asks for it on WRITE and SETATTR(size); the VFS still decides.
    let (_s, v) = fresh();
    let owner = who(10, 20);
    let other = who(11, 20);
    v.setattr(&root(), ROOT, mode(0o777)).unwrap();
    let f = v.create(&owner, ROOT, b"ro", 0o444).unwrap().ino;
    let wr = |p: &Principal, flags| v.write_with(p, f, 0, b"x", Durability::Volatile, flags);
    let trunc = SetAttr {
        size: Some(0),
        ..SetAttr::default()
    };
    let denied = ErrorKind::PermissionDenied;
    // Without the flag the owner is refused, as before.
    assert_eq!(kind(wr(&owner, AccessFlags::NONE)), denied);
    assert_eq!(
        kind(v.setattr_with(&owner, f, trunc, AccessFlags::NONE)),
        denied
    );
    assert_eq!(
        v.access(&owner, f, AccessMask::ALL).unwrap().bits() & AccessMask::MODIFY.bits(),
        0
    );
    // With it the owner writes, truncates and is granted MODIFY and EXTEND by `access`.
    assert_eq!(wr(&owner, AccessFlags::OWNER_OVERRIDE).unwrap().written, 1);
    assert!(
        v.setattr_with(&owner, f, trunc, AccessFlags::OWNER_OVERRIDE)
            .is_ok()
    );
    let granted = v
        .access_with(&owner, f, AccessMask::ALL, AccessFlags::OWNER_OVERRIDE)
        .unwrap();
    assert!(granted.contains(AccessMask::MODIFY.union(AccessMask::EXTEND)));
    // A non-owner gains nothing from the flag, and read, execute are not affected.
    assert_eq!(kind(wr(&other, AccessFlags::OWNER_OVERRIDE)), denied);
    assert_eq!(
        kind(v.setattr_with(&other, f, trunc, AccessFlags::OWNER_OVERRIDE)),
        denied
    );
    let g = v.create(&owner, ROOT, b"wo", 0o200).unwrap().ino;
    let rd = v.read(&owner, g, 0, 1);
    assert_eq!(kind(rd), denied);
    assert!(
        !v.access_with(&owner, g, AccessMask::ALL, AccessFlags::OWNER_OVERRIDE)
            .unwrap()
            .contains(AccessMask::READ)
    );
    // The override does not bypass the file-type errors.
    let d = v.mkdir(&owner, ROOT, b"d", 0o555).unwrap().ino;
    assert_eq!(
        kind(v.write_with(
            &owner,
            d,
            0,
            b"x",
            Durability::Volatile,
            AccessFlags::OWNER_OVERRIDE
        )),
        ErrorKind::IsADirectory
    );
}

/// G2 M-5: the engine and data effects of every journal record, applied twice over the same
/// stores (the second pass over the state the first one left), change nothing. The scenarios
/// cover every new record kind and the changed layouts of the old ones.
#[test]
fn applying_every_record_twice_changes_nothing() {
    use std::ops::Bound;

    use nerofs_metadata::cow::{CowTxn, SnapshotSet};
    use nerofs_metadata::engine::ReadTxn;
    use nerofs_metadata::mem::MemEngine;

    use crate::data::{ApplyMode, SimData};
    use crate::vfs::apply::{apply_data, apply_engine};

    for (name, calls) in scenarios() {
        let (s, v) = fresh();
        let mut m = Model::new(&*s.clock);
        drive(&s, &v, &mut m, &calls);
        v.sync().unwrap();
        drop(v);
        let (j, _) = nerofs_journal::Journal::open(
            s.dir.clone(),
            DATASET,
            manual_options().journal,
            Lsn::new(0),
        )
        .unwrap();
        let records: Vec<_> = j
            .replay_all(Lsn::new(1))
            .unwrap()
            .into_iter()
            .map(|r| record::decode(r.kind, &r.payload, r.lsn, None).unwrap())
            .collect();
        let engine = MemEngine::new();
        let data = SimData::new();
        let snapshot = |engine: &MemEngine, data: &SimData| {
            data.sync_dirty().unwrap();
            let rows = engine
                .read()
                .unwrap()
                .range(Bound::Unbounded, Bound::Unbounded, usize::MAX)
                .unwrap();
            let files: Vec<_> = data
                .files()
                .unwrap()
                .into_iter()
                .map(|f| (f, data.durable_bytes(f).unwrap()))
                .collect();
            (rows, files)
        };
        let mut states = Vec::new();
        for _pass in 0..2 {
            let mut w = CowTxn::new(engine.write().unwrap(), SnapshotSet::default());
            for r in &records {
                apply_engine(&mut w, r, None).unwrap();
                apply_data(&data, r, |_| ApplyMode::Recovery).unwrap();
            }
            w.commit(Commit::Checkpoint).unwrap();
            states.push(snapshot(&engine, &data));
        }
        assert_eq!(states[0], states[1], "{name}: a second pass changed state");
        assert!(!records.is_empty(), "{name}: no records");
    }
}

/// `LINK_MAX` bounds the names of a file and the subdirectories of a directory (N-2). The
/// inodes are rewritten in the engine with a count at the limit, because 65 000 real links
/// would only slow the test down.
#[test]
fn link_max_bounds_links_and_subdirectories() {
    use nerofs_metadata::engine::ReadTxn;
    use nerofs_metadata::schema::{InodeRecord, inode_key};

    let (s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    let d = v.mkdir(&root(), ROOT, b"d", 0o755).unwrap().ino;
    v.close().unwrap();
    {
        let mut w = s.engine.inner.write().unwrap();
        for ino in [f, d] {
            let mut rec = InodeRecord::decode(&w.get(&inode_key(ino)).unwrap().unwrap()).unwrap();
            rec.nlink = 65_000;
            w.put(&inode_key(ino), &rec.encode()).unwrap();
        }
        w.commit(Commit::Checkpoint).unwrap();
    }
    let v = s.open(manual_options()).unwrap();
    assert_eq!(v.pathconf().link_max, 65_000);
    assert_eq!(
        kind(v.link(&root(), f, ROOT, b"f2")),
        ErrorKind::TooManyLinks
    );
    assert_eq!(
        kind(v.mkdir(&root(), d, b"sub", 0o755)),
        ErrorKind::TooManyLinks
    );
    // Files in the full directory are still fine: only a new `..` is refused.
    assert!(v.create(&root(), d, b"x", 0o644).is_ok());
    assert!(v.symlink(&root(), d, b"l", b"t").is_ok());
}

/// R-MB3-31: what is created in a set-group-ID directory takes its group, a subdirectory takes the bit
/// too, and only root or a member of that group can make a set-group-ID program there. The root of a
/// dataset is such a directory like any other.
#[test]
fn a_setgid_directory_gives_its_group_to_new_entries() {
    let (s, v) = fresh();
    let set = SetAttr {
        gid: Some(3000),
        ..mode(0o2777)
    };
    let plain = v.mkdir(&root(), ROOT, b"plain", 0o777).unwrap().ino;
    let team = v.mkdir(&root(), ROOT, b"team", 0o777).unwrap().ino;
    v.setattr(&root(), team, set).unwrap();
    v.setattr(&root(), ROOT, set).unwrap();
    let member = Principal::new(1001, 100, &[3000]).unwrap();
    let stranger = Principal::new(1002, 100, &[]).unwrap();
    let mut made = Vec::new();
    for dir in [team, ROOT] {
        for (p, runs) in [(&root(), 0o2755), (&member, 0o2755), (&stranger, 0o755)] {
            let name = |what: &str| format!("{what}-{}", p.uid()).into_bytes();
            let mut check = |a: Attr, mode: u32| {
                assert_eq!((a.uid, a.gid, a.mode), (p.uid(), 3000, mode), "{a:?}");
                made.push(a);
            };
            check(v.create(p, dir, &name("file"), 0o660).unwrap(), 0o660);
            check(v.create(p, dir, &name("prog"), 0o2755).unwrap(), runs);
            // Without group execute the bit runs nothing, and Linux keeps it.
            check(v.create(p, dir, &name("noexec"), 0o2644).unwrap(), 0o2644);
            let excl = || v.create_exclusive(p, dir, &name("excl"), 0o2755, [7; 8]);
            let (first, again) = (excl().unwrap(), excl().unwrap());
            assert_eq!((first.1, again), (true, (first.0, false)));
            check(first.0, runs);
            check(v.symlink(p, dir, &name("link"), b"t").unwrap(), 0o777);
            let fifo = v.mknod(p, dir, &name("fifo"), SpecialFileKind::Fifo, 0o2755, None);
            check(fifo.unwrap(), runs);
            let sub = v.mkdir(p, dir, &name("sub"), 0o755).unwrap();
            check(sub, 0o2755);
            if p.uid() != 1002 {
                check(v.mkdir(p, sub.ino, b"deep", 0o700).unwrap(), 0o2700);
            }
        }
    }
    // A directory without the bit gives nothing.
    let f = v.create(&member, plain, b"f", 0o2755).unwrap();
    assert_eq!((f.gid, f.mode), (100, 0o2755));
    let v = reopen(&s, v);
    for a in made {
        assert_eq!(v.getattr(a.ino).unwrap().gid, 3000);
        assert_eq!(v.getattr(a.ino).unwrap().mode, a.mode);
    }
}

/// R-MB3-32: a SETATTR that sets nothing changes nothing, so it makes nothing durable for its caller;
/// one that sets something still does.
#[test]
fn an_empty_setattr_syncs_nothing() {
    let (_s, v) = fresh();
    let f = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 0, b"pending", Durability::Volatile)
        .unwrap();
    let before = v.durable_lsn();
    assert!(before < v.last_lsn());
    let a = v.setattr(&root(), f, SetAttr::default()).unwrap();
    assert_eq!(a, v.getattr(f).unwrap());
    assert_eq!(v.durable_lsn(), before);
    v.setattr(&root(), f, mode(0o600)).unwrap();
    assert_eq!(v.durable_lsn(), v.last_lsn());
}
