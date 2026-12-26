// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Tests of a file or folder brought back from a snapshot (`plan/phase-3/WP-3-RECOVER.md`), in an
//! encrypted dataset with erase domains.

use std::cell::Cell;
use std::collections::BTreeMap;

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_core::time::Timestamp;
use nerofs_metadata::acl::{AceMask, AceWho, Acl};
use nerofs_metadata::schema::{QuotaLimits, QuotaSubject};

use super::object::ObjVfs;
use super::wp24c::{allow, inheritable};
use super::wp25d_domains::{Setup, admin, kind, mkdir, put_file, root};
use super::wp25d_erase::seal;
use crate::vfs::{
    FileType, RecoverRequest, Recovered, RestoreOptions, SetAttr, SetTime, SetXattrFlags,
    SnapshotOrigin, SnapshotSchedule, SpecialFileKind, XattrNamespace,
};

pub(super) const ROOT: InodeId = InodeId::ROOT;
pub(super) const LABEL: &str = "2026-12-24 1005";

pub(super) fn path(text: &str) -> Vec<Vec<u8>> {
    let names = text.split('/').filter(|n| !n.is_empty());
    names.map(|n| n.as_bytes().to_vec()).collect()
}

fn recover_until(
    v: &ObjVfs,
    snapshot: u64,
    from: &str,
    to: Option<&str>,
    stop: &dyn Fn() -> bool,
) -> nerofs_core::Result<Recovered> {
    let (from, to) = (path(from), to.map(path));
    let request = RecoverRequest {
        snapshot,
        path: &from,
        to: to.as_deref(),
        label: LABEL,
    };
    v.recover_path(request, stop)
}

fn recover(
    v: &ObjVfs,
    snapshot: u64,
    from: &str,
    to: Option<&str>,
) -> nerofs_core::Result<Recovered> {
    recover_until(v, snapshot, from, to, &|| false)
}

pub(super) fn snap(v: &ObjVfs, name: &str) -> u64 {
    v.create_snapshot(name).unwrap().snapshot_id
}

pub(super) fn find(v: &ObjVfs, at: &str) -> InodeId {
    let names = path(at);
    names
        .iter()
        .fold(ROOT, |dir, name| v.lookup(&root(), dir, name).unwrap().ino)
}

pub(super) fn names(v: &ObjVfs, dir: InodeId) -> Vec<String> {
    let page = v.readdir(&root(), dir, 0, 0, 1000).unwrap();
    let text = |n: Vec<u8>| String::from_utf8(n).unwrap();
    let mut all: Vec<_> = page.entries.into_iter().map(|e| text(e.name)).collect();
    all.sort();
    all
}

pub(super) fn body(v: &ObjVfs, at: &str) -> Vec<u8> {
    v.read(&root(), find(v, at), 0, 1 << 20).unwrap()
}

pub(super) fn owned(uid: u32, gid: u32, mode: u32) -> SetAttr {
    SetAttr {
        uid: Some(uid),
        gid: Some(gid),
        mode: Some(mode),
        ..SetAttr::default()
    }
}

/// Everything below `dir` that a copy keeps: type, rights, size, times of change, content or target, and
/// which names are the same file.
type Shape = BTreeMap<String, (FileType, u32, u32, u32, u64, Timestamp, Vec<u8>, String)>;

fn shape(v: &ObjVfs, dir: InodeId) -> Shape {
    let mut out = Shape::new();
    let mut first = BTreeMap::new();
    let mut left = vec![(String::new(), dir)];
    while let Some((prefix, dir)) = left.pop() {
        for name in names(v, dir) {
            let attr = v.lookup(&root(), dir, name.as_bytes()).unwrap();
            let full = format!("{prefix}/{name}");
            let content = match attr.file_type {
                FileType::Directory => {
                    left.push((full.clone(), attr.ino));
                    Vec::new()
                }
                FileType::Symlink => v.readlink(attr.ino).unwrap(),
                _ => v.read(&root(), attr.ino, 0, 4 << 20).unwrap(),
            };
            let same = first.entry(attr.ino).or_insert_with(|| full.clone());
            let row = (
                attr.file_type,
                attr.uid,
                attr.gid,
                attr.mode,
                attr.size,
                attr.mtime,
                content,
                same.clone(),
            );
            out.insert(full, row);
        }
    }
    out
}

#[test]
fn a_file_comes_back_beside_the_one_of_today() {
    let t = Setup::new(0x3EC_0001);
    let v = t.open();
    let docs = mkdir(&v, ROOT, b"docs");
    let f = put_file(&v, docs, b"plan.txt", b"the first");
    let user = XattrNamespace::User;
    v.setxattr(&root(), f, user, b"tag", b"old", SetXattrFlags::Default)
        .unwrap();
    let then = v.getattr(f).unwrap();
    let id = snap(&v, "before");
    t.s.clock.advance(std::time::Duration::from_secs(100));
    v.write(&root(), f, 0, b"the SECOND", Durability::LocalDurable)
        .unwrap();
    let today = v.getattr(f).unwrap();

    let done = recover(&v, id, "docs/plan.txt", None).unwrap();
    let new = format!("plan ({LABEL}).txt");
    assert_eq!(
        done,
        Recovered {
            name: new.clone().into_bytes(),
            files: 1,
            folders: 0,
            bytes: 9,
            left_out: 0,
            owner_only: 0
        }
    );
    assert_eq!(names(&v, docs), [new.as_str(), "plan.txt"]);
    let copy = v.getattr(find(&v, &format!("docs/{new}"))).unwrap();
    assert_eq!(body(&v, &format!("docs/{new}")), b"the first");
    assert_eq!(
        (copy.mtime, copy.atime, copy.nlink),
        (then.mtime, then.atime, 1)
    );
    assert_eq!(v.getxattr(&root(), copy.ino, user, b"tag").unwrap(), b"old");
    // The one of today is as it was, to the last count.
    assert_eq!(v.getattr(f).unwrap(), today);
    assert_eq!(body(&v, "docs/plan.txt"), b"the SECOND");

    // Again, into another folder, and after the original is gone.
    let again = recover(&v, id, "docs/plan.txt", None).unwrap();
    assert_eq!(again.name, format!("plan ({LABEL}, 2).txt").into_bytes());
    mkdir(&v, ROOT, b"other");
    let other = recover(&v, id, "docs/plan.txt", Some("other")).unwrap();
    assert_eq!(other.name, b"plan.txt");
    v.unlink(&root(), docs, b"plan.txt").unwrap();
    assert_eq!(
        recover(&v, id, "docs/plan.txt", None).unwrap().name,
        b"plan.txt"
    );
    assert_eq!(body(&v, "docs/plan.txt"), b"the first");
    v.close().unwrap();
    let v = t.open();
    assert_eq!(names(&v, docs).len(), 3);
    assert_eq!(body(&v, "other/plan.txt"), b"the first");
}

#[test]
fn a_folder_comes_back_whole() {
    let t = Setup::new(0x3EC_0002);
    let v = t.open();
    let album = mkdir(&v, ROOT, b"album");
    // More than one page, with folders in between.
    for n in 0..600 {
        let name = format!("f{n:03}");
        if n % 97 == 0 {
            let dir = mkdir(&v, album, name.as_bytes());
            put_file(&v, dir, b"in", name.as_bytes());
        } else {
            put_file(&v, album, name.as_bytes(), name.as_bytes());
        }
    }
    let deep = (0..40).fold(album, |dir, _| mkdir(&v, dir, b"down"));
    let f = put_file(&v, deep, b"twice", b"one file");
    v.link(&root(), f, album, b"twice-too").unwrap();
    v.symlink(&root(), album, b"link", b"/etc/passwd").unwrap();
    v.create(&root(), album, b"empty", 0o600).unwrap();
    // Mostly a hole, and longer than one step.
    let sparse = put_file(&v, album, b"sparse", b"start");
    v.write(&root(), sparse, 2_500_000, b"end", Durability::LocalDurable)
        .unwrap();
    let whole = SetAttr {
        size: Some(3_000_000),
        ..SetAttr::default()
    };
    v.setattr(&root(), sparse, whole).unwrap();
    v.setattr(&root(), f, owned(1000, 100, 0o640)).unwrap();
    v.setattr(&root(), deep, owned(1000, 100, 0o3750)).unwrap();
    let old = SetAttr {
        mtime: Some(SetTime::At(Timestamp::new(1_000_000, 5).unwrap())),
        ..SetAttr::default()
    };
    v.setattr(&root(), album, old).unwrap();
    let wanted = shape(&v, album);
    let then = v.getattr(album).unwrap();
    let pipe = SpecialFileKind::Fifo;
    let id = snap(&v, "before");
    v.mknod(&root(), album, b"pipe", pipe, 0o600, None).unwrap();
    let with_pipe = snap(&v, "with a pipe");

    let done = recover(&v, id, "album", None).unwrap();
    assert_eq!(done.name, format!("album ({LABEL})").into_bytes());
    assert_eq!((done.files, done.folders, done.left_out), (604, 48, 0));
    let copy = find(&v, &format!("album ({LABEL})"));
    assert_eq!(shape(&v, copy), wanted);
    let holes = |dir| {
        let sparse = v.lookup(&root(), dir, b"sparse").unwrap().ino;
        v.allocated_ranges(&root(), sparse).unwrap()
    };
    assert_eq!(holes(copy), holes(album));
    assert!(holes(copy).len() > 1);
    let now = v.getattr(copy).unwrap();
    assert_eq!(
        (now.mtime, now.mode, now.size, now.nlink),
        (then.mtime, then.mode, then.size, then.nlink)
    );
    assert_eq!(names(&v, ROOT).len(), 2);

    assert_eq!(recover(&v, with_pipe, "album", None).unwrap().left_out, 1);
    let alone = recover(&v, with_pipe, "album/pipe", None);
    assert_eq!(kind(alone), ErrorKind::InvalidArgument);
    assert_eq!(names(&v, ROOT).len(), 3);
}

/// An old version must not show anybody what is closed to them today, not even while it is made.
#[test]
fn rights_are_given_before_anybody_can_look() {
    let t = Setup::new(0x3EC_0003);
    let v = t.open();
    let user = Principal::new(1000, 1000, &[]).unwrap();
    let everybody = |mask| inheritable(allow(AceWho::Everyone, mask));
    let open = mkdir(&v, ROOT, b"open");
    v.setattr(&root(), open, owned(0, 0, 0o777)).unwrap();
    for name in [b"closed", b"delete"] {
        let f = put_file(&v, open, name, b"was for all");
        v.setattr(&root(), f, owned(1000, 1000, 0o6755)).unwrap();
    }
    let dir = mkdir(&v, open, b"dir");
    v.setattr(&root(), dir, owned(1000, 1000, 0o2775)).unwrap();
    put_file(&v, dir, b"in", b"inside");
    let only_owner = Acl::new(vec![allow(AceWho::Owner, AceMask::READ_DATA)]).unwrap();
    v.setacl(&root(), dir, &only_owner).unwrap();
    // What is new in the folder is open to all.
    let all = Acl::new(vec![everybody(AceMask::ALL)]).unwrap();
    v.setacl(&root(), open, &all).unwrap();
    let id = snap(&v, "before");
    // Closed since.
    let closed = find(&v, "open/closed");
    v.setattr(&root(), closed, owned(0, 0, 0o600)).unwrap();
    v.unlink(&root(), open, b"delete").unwrap();

    let looks = Cell::new(0);
    let nobody_sees = || {
        for name in names(&v, open) {
            if name.starts_with(".nerofs-recovering-") {
                let work = v.lookup(&root(), open, name.as_bytes()).unwrap();
                assert_eq!((work.uid, work.mode), (0, 0o700));
                let inside = v.lookup(&user, work.ino, b"copy");
                assert_eq!(kind(inside), ErrorKind::PermissionDenied);
                let listed = v.readdir(&user, work.ino, 0, 0, 10);
                assert_eq!(kind(listed), ErrorKind::PermissionDenied);
                looks.set(looks.get() + 1);
            }
        }
        false
    };
    let attr = |at: &str| {
        let a = v.getattr(find(&v, at)).unwrap();
        (a.uid, a.gid, a.mode)
    };
    recover_until(&v, id, "open/closed", None, &nobody_sees).unwrap();
    let copy = format!("open/closed ({LABEL})");
    assert_eq!(attr(&copy), (0, 0, 0o600));
    assert_eq!(
        kind(v.read(&user, find(&v, &copy), 0, 5)),
        ErrorKind::PermissionDenied
    );
    recover_until(&v, id, "open/delete", None, &nobody_sees).unwrap();
    // Nobody can say who may read it now, so only its owner; without the bits that let a program act as them.
    assert_eq!(attr("open/delete"), (1000, 1000, 0o700));
    recover_until(&v, id, "open/dir", None, &nobody_sees).unwrap();
    let copy = find(&v, &format!("open/dir ({LABEL})"));
    assert_eq!(v.getacl(&root(), copy).unwrap().0, only_owner);
    assert_eq!(
        v.getattr(copy).unwrap().mode & 0o7000,
        v.getattr(dir).unwrap().mode & 0o7000
    );
    let inside = v.lookup(&root(), copy, b"in").unwrap();
    assert_eq!((inside.uid, inside.mode), (0, 0o600));
    assert!(looks.get() > 10, "{}", looks.get());
}

#[test]
fn what_cannot_be_recovered_changes_nothing() {
    let t = Setup::new(0x3EC_0004);
    let v = t.open();
    let docs = mkdir(&v, ROOT, b"docs");
    put_file(&v, docs, b"f", b"file");
    v.symlink(&root(), ROOT, b"way", b"docs").unwrap();
    let secret = mkdir(&v, ROOT, b"secret");
    let domain = v.set_directory_domain(&admin(), secret).unwrap();
    let sub = mkdir(&v, secret, b"sub");
    put_file(&v, sub, b"s", b"a secret");
    let id = snap(&v, "before");
    let gone = snap(&v, "gone");
    v.delete_snapshot(gone).unwrap();
    let before = shape(&v, ROOT);
    let refused = |id, from, to| kind(recover(&v, id, from, to));
    let mistake = ErrorKind::InvalidArgument;
    for (from, to) in [
        ("", None),
        ("docs/none", None),
        ("docs/f/f", None),
        // Links lead anywhere, so none is followed.
        ("way/f", None),
        ("docs/f", Some("none")),
        ("docs/f", Some("way")),
        ("docs/f", Some("docs/f")),
        // An erase of `secret` would not reach the copy.
        ("secret", None),
        ("secret/sub", Some("docs")),
        ("secret/sub/s", Some("")),
        ("docs/f", Some("secret")),
    ] {
        assert_eq!(refused(id, from, to), mistake, "{from:?} {to:?}");
    }
    for id in [gone, 12_345] {
        let kind = refused(id, "docs/f", None);
        assert!(matches!(kind, ErrorKind::NotFound | ErrorKind::Stale));
    }
    assert_eq!(shape(&v, ROOT), before);
    // Within its own domain it is allowed.
    recover(&v, id, "secret/sub", Some("secret/sub")).unwrap();
    assert_eq!(body(&v, "secret/sub/sub/s"), b"a secret");
    v.rename(&root(), docs, b"f", ROOT, b"f").unwrap();
    v.rmdir(&root(), ROOT, b"docs").unwrap();
    assert_eq!(refused(id, "docs/f", None), mistake);
    // What was erased for good stays so.
    assert!(seal(&v, domain).domains.contains(&domain));
    assert_eq!(refused(id, "secret/sub/s", Some("")), mistake);
}

#[test]
fn a_limit_or_a_full_disk_leaves_nothing_behind() {
    let t = Setup::new(0x3EC_0005);
    let v = t.open();
    let big = mkdir(&v, ROOT, b"big");
    for n in 0..5 {
        let f = put_file(&v, big, format!("f{n}").as_bytes(), &[7; 100_000]);
        v.setattr(&root(), f, owned(1000, 1000, 0o600)).unwrap();
    }
    let id = snap(&v, "before");
    v.set_quota_accounting(true).unwrap();
    let limit = QuotaLimits {
        bytes: Some(700_000),
        inodes: None,
    };
    let user = QuotaSubject::User(1000);
    v.set_quota(user, limit).unwrap();
    let used = v.quota(user).unwrap();
    let before = shape(&v, ROOT);
    assert_eq!(kind(recover(&v, id, "big", None)), ErrorKind::QuotaExceeded);
    assert_eq!(shape(&v, ROOT), before);
    assert_eq!(v.quota(user).unwrap(), used);
    recover(&v, id, "big/f1", None).unwrap();
    assert_eq!(
        v.quota(user).unwrap().usage.bytes,
        used.usage.bytes + 100_000
    );
    assert!(v.verify_quotas().unwrap().is_empty());

    // A hole needs no room, however large it is.
    let free = v.statfs().unwrap().avail_bytes;
    let huge = v.create(&root(), ROOT, b"huge", 0o600).unwrap().ino;
    let set = SetAttr {
        size: Some(free + (1 << 20)),
        ..SetAttr::default()
    };
    v.setattr(&root(), huge, set).unwrap();
    let id = snap(&v, "huge");
    let done = recover(&v, id, "huge", None).unwrap();
    assert_eq!(done.bytes, free + (1 << 20));
    let copy = find(&v, std::str::from_utf8(&done.name).unwrap());
    assert!(v.allocated_ranges(&root(), copy).unwrap().is_empty());

    // More than the store has left: found before anything is written.
    let real = put_file(&v, ROOT, b"real", b"");
    let part = usize::try_from(free / 16).unwrap();
    for n in 0..10_u8 {
        let bytes: Vec<u8> = (0..part).map(|at| (at / 7) as u8 ^ n).collect();
        let at = u64::from(n) * part as u64;
        v.write(&root(), real, at, &bytes, Durability::LocalDurable)
            .unwrap();
    }
    let id = snap(&v, "real");
    let change = v.getattr(ROOT).unwrap().change;
    assert_eq!(kind(recover(&v, id, "real", None)), ErrorKind::NoSpace);
    assert_eq!(v.getattr(ROOT).unwrap().change, change);
}

/// What only the way to a file protects, and a file that a program replaced with a new one when it saved.
#[test]
fn a_copy_is_never_more_open_than_the_original() {
    let t = Setup::new(0x3EC_0009);
    let v = t.open();
    let user = Principal::new(1000, 1000, &[]).unwrap();
    let mode = |at: &str| v.getattr(find(&v, at)).unwrap().mode;
    let set = |at: &str, mode| {
        v.setattr(&root(), find(&v, at), owned(1000, 1000, mode))
            .unwrap();
    };
    let docs = mkdir(&v, ROOT, b"docs");
    for name in ["saved", "moved", "same", "late"] {
        put_file(&v, docs, name.as_bytes(), b"was for all");
        set(&format!("docs/{name}"), 0o644);
    }
    let inner = mkdir(&v, docs, b"inner");
    put_file(&v, inner, b"f", b"below");
    let twice = put_file(&v, docs, b"twice", b"two names");
    v.link(&root(), twice, inner, b"twice").unwrap();
    for at in ["docs/inner/f", "docs/twice"] {
        set(at, 0o644);
    }
    set("docs/inner", 0o755);
    set("docs", 0o755);
    let id = snap(&v, "before");

    let closed = mkdir(&v, ROOT, b"closed");
    v.setattr(&root(), closed, owned(0, 0, 0o700)).unwrap();
    v.rename(&root(), docs, b"moved", closed, b"moved").unwrap();
    let new = put_file(&v, docs, b".saving", b"mine alone");
    v.setattr(&root(), new, owned(1000, 1000, 0o600)).unwrap();
    v.rename(&root(), docs, b".saving", docs, b"saved").unwrap();
    // One of its names has another file now.
    v.unlink(&root(), docs, b"twice").unwrap();
    put_file(&v, docs, b"twice", b"another");
    set("docs/twice", 0o666);

    let copy = |at: &str| format!("{at} ({LABEL})");
    recover(&v, id, "docs/saved", None).unwrap();
    assert_eq!(mode(&copy("docs/saved")), 0o600);
    recover(&v, id, "docs/moved", None).unwrap();
    assert_eq!(mode("docs/moved"), 0o600);
    v.unlink(&root(), docs, b"moved").unwrap();
    recover(&v, id, "docs/same", None).unwrap();
    assert_eq!(mode(&copy("docs/same")), 0o644);
    // In another folder it has lost what was around it.
    mkdir(&v, ROOT, b"other");
    recover(&v, id, "docs/same", Some("other")).unwrap();
    assert_eq!(mode("other/same"), 0o600);

    recover(&v, id, "docs", None).unwrap();
    let whole = copy("docs");
    let modes = |list: &[(&str, u32)]| {
        for (at, wanted) in list {
            assert_eq!(mode(&format!("{whole}{at}")), *wanted, "{at}");
        }
    };
    modes(&[
        ("", 0o755),
        ("/saved", 0o600),
        ("/moved", 0o600),
        ("/same", 0o644),
        ("/inner", 0o755),
        ("/inner/f", 0o644),
        ("/twice", 0o600),
    ]);

    // Closed after its rights were given, before the copy appears.
    for at in 0.. {
        let to = format!("to{at}");
        mkdir(&v, ROOT, to.as_bytes());
        set("docs/inner/f", 0o644);
        let asked = Cell::new(0);
        let meanwhile = || {
            asked.set(asked.get() + 1);
            if asked.get() == at {
                set("docs/inner/f", 0o600);
            }
            false
        };
        let done = recover_until(&v, id, "docs/inner", Some(&to), &meanwhile).unwrap();
        assert_eq!(done.name, b"inner");
        let copy = format!("{to}/inner/f");
        // The last three questions are after the last look, and while the work folder is removed.
        if at > 0 && at + 3 <= asked.get() {
            assert_eq!(mode(&copy), 0o600, "{at} of {}", asked.get());
        }
        if at > asked.get() {
            break;
        }
    }
    set("docs/inner/f", 0o644);

    // Closed while it is copied, and the folder around it moved away: what counts is the moment when the copy
    // appears.
    let asked = Cell::new(0);
    let meanwhile = || {
        asked.set(asked.get() + 1);
        if asked.get() == 12 {
            set("docs/late", 0o600);
            v.rename(&root(), docs, b"inner", closed, b"inner").unwrap();
        }
        false
    };
    recover_until(&v, id, "docs", None, &meanwhile).unwrap();
    assert!(asked.get() > 30, "{}", asked.get());
    let whole = format!("docs ({LABEL}, 2)");
    for (at, wanted) in [("late", 0o600), ("inner", 0o700), ("inner/f", 0o600)] {
        assert_eq!(mode(&format!("{whole}/{at}")), wanted, "{at}");
    }

    // The whole folder is gone: its owner has it back as it was, and nobody else until they open it.
    v.rename(&root(), ROOT, b"docs", closed, b"docs").unwrap();
    recover(&v, id, "docs", None).unwrap();
    assert_eq!(mode("docs"), 0o700);
    v.lookup(&user, find(&v, "docs"), b"same").unwrap();
    let nobody = Principal::new(2000, 2000, &[]).unwrap();
    let seen = v.lookup(&nobody, find(&v, "docs"), b"same");
    assert_eq!(kind(seen), ErrorKind::PermissionDenied);
}

/// The folder has another owner than when it protected what was in it.
#[test]
fn what_was_deleted_is_for_its_owner_only() {
    let t = Setup::new(0x3EC_000D);
    let v = t.open();
    let bob = Principal::new(2000, 2000, &[]).unwrap();
    let dir = mkdir(&v, ROOT, b"proj");
    v.setattr(&root(), dir, owned(1000, 1000, 0o700)).unwrap();
    let pay = put_file(&v, dir, b"pay", b"alice only");
    v.setattr(&root(), pay, owned(1000, 1000, 0o644)).unwrap();
    let id = snap(&v, "before");
    v.unlink(&root(), dir, b"pay").unwrap();
    v.setattr(&root(), dir, owned(2000, 2000, 0o700)).unwrap();
    mkdir(&v, ROOT, b"other");
    for to in [None, Some("other")] {
        let done = recover(&v, id, "proj", to).unwrap();
        assert_eq!(done.owner_only, 2);
        let folder = format!(
            "{}/{}",
            to.unwrap_or(""),
            String::from_utf8(done.name).unwrap()
        );
        let copy = format!("{folder}/pay");
        // It was Alice's and is Bob's: neither gets what the other had.
        let folder = v.getattr(find(&v, &folder)).unwrap();
        assert_eq!((folder.uid, folder.gid, folder.mode), (0, 0, 0o700));
        let copy = v.getattr(find(&v, &copy)).unwrap();
        assert_eq!((copy.uid, copy.mode), (1000, 0o600));
        assert_eq!(
            kind(v.read(&bob, copy.ino, 0, 9)),
            ErrorKind::PermissionDenied
        );
    }
}

/// Rights that somebody gave since are meant for what the file holds today.
#[test]
fn what_was_opened_since_stays_closed_in_the_old_version() {
    let t = Setup::new(0x3EC_000E);
    let v = t.open();
    let user = Principal::new(1001, 1001, &[]).unwrap();
    // The rights of the folder and the file then, and today.
    type Of = (u32, u32);
    let cases: [(Of, Of, Of, Of); 5] = [
        ((0o755, 1000), (0o600, 1000), (0o755, 1000), (0o644, 1000)),
        ((0o700, 1000), (0o644, 1000), (0o755, 1000), (0o644, 1000)),
        ((0o755, 1000), (0o600, 1000), (0o755, 1000), (0o600, 1001)),
        ((0o700, 1000), (0o644, 1000), (0o755, 1001), (0o644, 1000)),
        ((0o755, 1000), (0o600, 1000), (0o755, 1000), (0o600, 1000)),
    ];
    for (n, (dir_then, file_then, dir_now, file_now)) in cases.into_iter().enumerate() {
        let top = format!("top{n}");
        let above = mkdir(&v, ROOT, top.as_bytes());
        v.setattr(&root(), above, owned(0, 0, 0o755)).unwrap();
        let dir = mkdir(&v, above, b"dir");
        let file = put_file(&v, dir, b"letter", b"SECRET");
        let set = |ino, (mode, uid)| v.setattr(&root(), ino, owned(uid, uid, mode)).unwrap();
        set(dir, dir_then);
        set(file, file_then);
        let id = snap(&v, &top);
        v.write(&root(), file, 0, b"public", Durability::LocalDurable)
            .unwrap();
        // An ACL opens a file too, without a change of who owns it.
        if n == 4 {
            let all = Acl::new(vec![allow(AceWho::Everyone, AceMask::READ_DATA)]).unwrap();
            v.setacl(&root(), file, &all).unwrap();
        } else {
            set(dir, dir_now);
            set(file, file_now);
        }
        for asked in ["dir/letter", "dir"] {
            let done = recover(&v, id, &format!("{top}/{asked}"), None).unwrap();
            let name = String::from_utf8(done.name).unwrap();
            let copy = match asked {
                "dir" => format!("{top}/{name}/letter"),
                _ => format!("{top}/dir/{name}"),
            };
            let read = v.read(&user, find(&v, &copy), 0, 6);
            assert_eq!(kind(read), ErrorKind::PermissionDenied, "{n} {asked}");
        }
    }
}

/// A recovery knows the original by its inode, so no later file may get the number of an earlier one, also
/// not after the whole dataset went back to before that one.
#[test]
fn a_restored_dataset_uses_no_inode_twice() {
    let t = Setup::new(0x3EC_0010);
    let v = t.open();
    put_file(&v, ROOT, b"old", b"old");
    let first = snap(&v, "first");
    let later = put_file(&v, ROOT, b"later", b"later");
    v.restore_snapshot(first, RestoreOptions::default())
        .unwrap();
    let v = t.open();
    assert_eq!(names(&v, ROOT), ["old"]);
    assert!(put_file(&v, ROOT, b"new", b"new") > later);
}

/// Another folder has the path today, and the file moved into it.
#[test]
fn a_file_in_another_folder_with_the_same_path_is_not_in_place() {
    let t = Setup::new(0x3EC_000F);
    let v = t.open();
    let dir = mkdir(&v, ROOT, b"dir");
    v.setattr(&root(), dir, owned(1000, 1000, 0o777)).unwrap();
    let f = put_file(&v, dir, b"f", b"then");
    v.setattr(&root(), f, owned(1002, 1002, 0o644)).unwrap();
    let id = snap(&v, "before");
    v.rename(&root(), ROOT, b"dir", ROOT, b"old").unwrap();
    let new = mkdir(&v, ROOT, b"dir");
    v.setattr(&root(), new, owned(1002, 1002, 0o777)).unwrap();
    v.rename(&root(), dir, b"f", new, b"f").unwrap();
    for (asked, copy) in [
        ("dir", format!("dir ({LABEL})/f")),
        ("dir/f", format!("dir/f ({LABEL})")),
    ] {
        recover(&v, id, asked, None).unwrap();
        let copy = v.getattr(find(&v, &copy)).unwrap();
        assert_eq!((copy.uid, copy.mode), (1002, 0o600), "{asked}");
    }
}

/// Whoever may write to a folder can put a file of theirs where the original was.
#[test]
fn another_file_with_the_name_changes_nothing() {
    let t = Setup::new(0x3EC_000B);
    let v = t.open();
    let other = Principal::new(2000, 2000, &[]).unwrap();
    // The new one is of somebody else, or of the owner; the original lies beside it, or is gone.
    for (n, (uid, gone)) in [(2000, false), (2000, true), (1000, false), (1000, true)]
        .into_iter()
        .enumerate()
    {
        let shared = mkdir(&v, ROOT, format!("shared{n}").as_bytes());
        v.setattr(&root(), shared, owned(0, 0, 0o777)).unwrap();
        let make = |uid, text: &[u8], modes: [u32; 3]| {
            let private = put_file(&v, shared, b"pay", text);
            let dir = mkdir(&v, shared, b"dir");
            let inside = put_file(&v, dir, b"in", text);
            for (ino, mode) in [private, dir, inside].into_iter().zip(modes) {
                v.setattr(&root(), ino, owned(uid, uid, mode)).unwrap();
            }
            dir
        };
        let dir = make(1000, b"secret", [0o600, 0o700, 0o644]);
        let id = snap(&v, &format!("s{n}"));
        if gone {
            v.unlink(&root(), dir, b"in").unwrap();
            v.rmdir(&root(), shared, b"dir").unwrap();
            v.unlink(&root(), shared, b"pay").unwrap();
        } else {
            v.rename(&root(), shared, b"dir", shared, b"dir2").unwrap();
            v.rename(&root(), shared, b"pay", shared, b"pay2").unwrap();
        }
        make(uid, b"public", [0o666, 0o777, 0o666]);

        let pay = recover(&v, id, &format!("shared{n}/pay"), None).unwrap();
        let copy = v.lookup(&root(), shared, &pay.name).unwrap();
        assert_eq!((copy.uid, copy.gid, copy.mode), (1000, 1000, 0o600));
        let read = v.read(&other, copy.ino, 0, 9);
        assert_eq!(kind(read), ErrorKind::PermissionDenied);
        assert_eq!(pay.owner_only, 0);

        let dir = recover(&v, id, &format!("shared{n}/dir"), None).unwrap();
        let copy = v.lookup(&root(), shared, &dir.name).unwrap();
        assert_eq!((copy.uid, copy.gid, copy.mode), (1000, 1000, 0o700));
        let inside = v.lookup(&root(), copy.ino, b"in").unwrap();
        assert_eq!((inside.uid, inside.mode), (1000, 0o600));
        assert_eq!(dir.owner_only, 1);
    }
}

/// A folder of somebody that has the mark of a work folder, or tries to get it.
#[test]
fn only_its_own_leftovers_are_removed() {
    let t = Setup::new(0x3EC_000C);
    let v = t.open();
    let f = put_file(&v, ROOT, b"f", b"file");
    let id = snap(&v, "before");
    let user = Principal::new(1000, 1000, &[]).unwrap();
    let share = mkdir(&v, ROOT, b"share");
    v.setattr(&root(), share, owned(0, 0, 0o777)).unwrap();
    put_file(&v, share, b"keep", b"keep");
    let set = |p: &Principal, ns, name: &[u8], value: u64| {
        let value = value.to_string();
        v.setxattr(p, share, ns, name, value.as_bytes(), SetXattrFlags::Default)
    };
    let own = share.get();
    for ns in [XattrNamespace::User, XattrNamespace::Ea] {
        for name in [b"nerofs.recovering", b"NEROFS.recovering"] {
            assert_eq!(kind(set(&user, ns, name, own)), ErrorKind::NotPermitted);
        }
    }
    // A copy of a work folder by root, with its attributes.
    set(&root(), XattrNamespace::User, b"nerofs.recovering", own + 1).unwrap();
    v.setattr(&root(), share, owned(0, 0, 0o700)).unwrap();
    recover(&v, id, "f", None).unwrap();
    assert_eq!(body(&v, "share/keep"), b"keep");
    assert_eq!(v.getattr(f).unwrap().nlink, 1);
}

/// Clients change the folder while the copy is made.
#[test]
fn others_in_the_same_folder() {
    let t = Setup::new(0x3EC_000A);
    let v = t.open();
    let dir = mkdir(&v, ROOT, b"dir");
    for n in 0..4 {
        put_file(&v, dir, format!("f{n}").as_bytes(), &[n; 3000]);
    }
    let id = snap(&v, "before");
    let is_work = |n: &String| n.starts_with(".nerofs-recovering-");
    let work = |v: &ObjVfs| names(v, ROOT).into_iter().find(is_work);

    // An internal rename never takes the place of anything, not even of an empty folder.
    let empty = mkdir(&v, ROOT, b"empty");
    let taken = v.rename_new(&root(), (ROOT, b"dir"), (ROOT, b"empty"));
    assert_eq!(kind(taken), ErrorKind::AlreadyExists);
    assert_eq!(find(&v, "empty"), empty);

    // Its work folder gets another name, and that name another folder.
    let renamed = Cell::new(false);
    let rename = |then_stop: bool| {
        renamed.set(false);
        let v = &v;
        let renamed = &renamed;
        move || {
            if !renamed.get()
                && let Some(name) = work(v)
            {
                v.rename(&root(), ROOT, name.as_bytes(), ROOT, b"holiday")
                    .unwrap();
                let theirs = mkdir(v, ROOT, name.as_bytes());
                v.setattr(&root(), theirs, owned(1000, 1000, 0o700))
                    .unwrap();
                renamed.set(true);
                return false;
            }
            then_stop && renamed.get()
        }
    };
    recover_until(&v, id, "dir", None, &rename(false)).unwrap();
    assert!(renamed.get());
    assert!(!names(&v, ROOT).contains(&"holiday".to_owned()));
    let theirs = work(&v).unwrap();
    v.rmdir(&root(), ROOT, theirs.as_bytes()).unwrap();
    // Also what a stop left under another name, and what a crash left before it got its mark.
    let stopped = recover_until(&v, id, "dir", None, &rename(true));
    assert_eq!(kind(stopped), ErrorKind::Unavailable);
    assert!(names(&v, ROOT).contains(&"holiday".to_owned()));
    mkdir(&v, ROOT, b".nerofs-recovering-1");
    let theirs = names(&v, ROOT).into_iter().filter(is_work).count();
    recover(&v, id, "dir/f1", Some("")).unwrap();
    let now = names(&v, ROOT);
    assert!(!now.contains(&"holiday".to_owned()), "{now:?}");
    assert_eq!(now.iter().filter(|n| is_work(n)).count(), theirs - 1);

    // What it writes into is removed: the snapshot is not to blame.
    let remove = || {
        for name in names(&v, ROOT).iter().filter(|n| is_work(n)) {
            let work = v.lookup(&root(), ROOT, name.as_bytes()).unwrap().ino;
            if let Ok(copy) = v.lookup(&root(), work, b"copy")
                && copy.file_type == FileType::Directory
                && names(&v, copy.ino).is_empty()
            {
                v.rmdir(&root(), work, b"copy").unwrap();
            }
        }
        false
    };
    let e = recover_until(&v, id, "dir", None, &remove).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unavailable, "{e}");
}

/// Stopped or without power at any moment, nobody sees a part of the copy, and the next one removes the rest.
#[test]
fn it_is_there_whole_or_not_at_all() {
    let mut rng = SeededRng::new(0x3EC_0006);
    let mut t = Setup::new(0x3EC_0006);
    let mut v = t.open();
    let dir = mkdir(&v, ROOT, b"dir");
    for n in 0..4 {
        let sub = mkdir(&v, dir, format!("d{n}").as_bytes());
        put_file(&v, sub, b"f", &[n; 3000]);
    }
    let wanted = shape(&v, dir);
    let id = snap(&v, "before");
    // Of somebody who gave a folder of theirs such a name.
    let theirs = mkdir(&v, ROOT, b".nerofs-recovering-mine");
    v.setattr(&root(), theirs, owned(1000, 1000, 0o700))
        .unwrap();
    put_file(&v, theirs, b"keep", b"keep");
    let mut left = 0;
    for after in 0.. {
        let asked = Cell::new(0);
        let stop = || {
            asked.set(asked.get() + 1);
            asked.get() > after
        };
        let result = recover_until(&v, id, "dir", None, &stop);
        if after % 2 == 0 {
            drop(v);
            t.s.crash(after % 4 == 0, &mut rng);
            v = t.open();
        }
        let now = names(&v, ROOT);
        match result {
            Ok(done) => {
                let copy = find(&v, std::str::from_utf8(&done.name).unwrap());
                assert_eq!(shape(&v, copy), wanted);
                break;
            }
            Err(e) => assert_eq!(e.kind(), ErrorKind::Unavailable, "{e}"),
        }
        assert_eq!(shape(&v, dir), wanted);
        // `dir`, theirs, and at most one work folder.
        assert!(now.len() <= 3, "{now:?}");
        assert!(!now.iter().any(|n| n.contains(LABEL)), "{now:?}");
        left += usize::from(now.len() == 3);
    }
    assert!(left > 5, "{left}");
    recover(&v, id, "dir/d1/f", Some("")).unwrap();
    let copy = format!("dir ({LABEL})");
    assert_eq!(
        names(&v, ROOT),
        [".nerofs-recovering-mine", "dir", copy.as_str(), "f"]
    );
    assert_eq!(body(&v, ".nerofs-recovering-mine/keep"), b"keep");
}

#[test]
fn one_at_a_time_and_its_snapshot_stays() {
    let t = Setup::new(0x3EC_0007);
    let v = t.open();
    let f = put_file(&v, ROOT, b"f", b"1");
    let take = |name| {
        t.s.clock.advance(std::time::Duration::from_secs(3600));
        v.write(&root(), f, 0, b"2", Durability::LocalDurable)
            .unwrap();
        let taken = v.create_snapshot_for(name, SnapshotOrigin::Schedule, None);
        taken.unwrap().snapshot_id
    };
    let (first, second, _) = (take("a"), take("b"), take("c"));
    let schedule = SnapshotSchedule {
        hourly: 1,
        daily: 0,
        weekly: 0,
        monthly: 0,
    };
    assert_eq!(v.expired_snapshots(&schedule).unwrap(), [first, second]);
    let asked = Cell::new(0);
    let meanwhile = || {
        asked.set(asked.get() + 1);
        let other = recover(&v, second, "f", None);
        assert_eq!(kind(other), ErrorKind::Unavailable);
        assert_eq!(v.expired_snapshots(&schedule).unwrap(), [second]);
        false
    };
    recover_until(&v, first, "f", None, &meanwhile).unwrap();
    assert!(asked.get() > 1);
    assert_eq!(v.expired_snapshots(&schedule).unwrap(), [first, second]);
    // Also after an error.
    recover(&v, first, "none", None).unwrap_err();
    assert_eq!(v.expired_snapshots(&schedule).unwrap(), [first, second]);
}

#[test]
fn versions_of_a_path() {
    let t = Setup::new(0x3EC_0008);
    let v = t.open();
    let dir = mkdir(&v, ROOT, b"dir");
    snap(&v, "0 not there");
    let f = put_file(&v, dir, b"f", b"one");
    snap(&v, "1 one");
    put_file(&v, dir, b"other", b"other");
    snap(&v, "2 one");
    v.write(&root(), f, 0, b"three", Durability::LocalDurable)
        .unwrap();
    snap(&v, "3 three");
    v.unlink(&root(), dir, b"f").unwrap();
    snap(&v, "4 away");
    let new = put_file(&v, dir, b"f", b"a new one");
    snap(&v, "5 new");
    let found = |at: &str| -> Vec<(u64, String, String, bool)> {
        let all = v.path_versions(&path(at)).unwrap();
        let row =
            |f: crate::vfs::PathVersion| (f.attr.size, f.oldest.name, f.newest.name, f.current);
        all.into_iter().map(row).collect()
    };
    let row = |size, oldest: &str, newest: &str, current| {
        (size, oldest.to_owned(), newest.to_owned(), current)
    };
    let mut wanted = vec![
        row(9, "5 new", "5 new", true),
        row(5, "3 three", "3 three", false),
        row(3, "1 one", "2 one", false),
    ];
    assert_eq!(found("dir/f"), wanted);
    v.write(&root(), new, 0, b"A", Durability::LocalDurable)
        .unwrap();
    wanted[0].3 = false;
    assert_eq!(found("dir/f"), wanted);
    assert!(found("dir/none").is_empty() && found("dir/f/f").is_empty());
}
