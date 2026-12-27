// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Tests of old versions with the rights of one person (`plan/phase-3/WP-3-MY-VERSIONS.md`). Anna is 1000 and her
//! share begins at `open/anna`.

use std::cell::Cell;

use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::{ErrorKind, Result};
use nerofs_metadata::acl::{AceMask, AceWho, Acl};
use nerofs_metadata::schema::{QuotaLimits, QuotaSubject};

use super::object::ObjVfs;
use super::recover::{LABEL, ROOT, body, find, names, owned, path, snap};
use super::wp24c::allow;
use super::wp25d_domains::{Setup, kind, mkdir, put_file, root};
use crate::vfs::{Person, RecoverRequest, Recovered, SpecialFileKind};

pub(super) const ANNA: u32 = 1000;
pub(super) const BRUNO: u32 = 2000;

fn person(uid: u32, share: &str) -> Person {
    Person::new(Principal::new(uid, uid, &[]).unwrap(), path(share)).unwrap()
}

pub(super) fn anna() -> Person {
    person(ANNA, "open/anna")
}

pub(super) fn folder(v: &ObjVfs, dir: InodeId, name: &str, uid: u32, mode: u32) -> InodeId {
    let ino = mkdir(v, dir, name.as_bytes());
    v.setattr(&root(), ino, owned(uid, uid, mode)).unwrap();
    ino
}

pub(super) fn file(v: &ObjVfs, dir: InodeId, name: &str, uid: u32, mode: u32) -> InodeId {
    let ino = put_file(v, dir, name.as_bytes(), format!("old {name}").as_bytes());
    v.setattr(&root(), ino, owned(uid, uid, mode)).unwrap();
    ino
}

/// `open/anna`, hers alone.
pub(super) fn home(v: &ObjVfs) -> InodeId {
    let open = folder(v, ROOT, "open", 0, 0o755);
    folder(v, open, "anna", ANNA, 0o700)
}

fn back_until(
    v: &ObjVfs,
    who: &Person,
    snapshot: u64,
    from: &str,
    stop: &dyn Fn() -> bool,
) -> Result<Recovered> {
    let request = RecoverRequest {
        snapshot,
        path: &path(from),
        to: None,
        label: LABEL,
    };
    v.recover_for(who, request, stop)
}

pub(super) fn back(v: &ObjVfs, who: &Person, snapshot: u64, from: &str) -> Result<Recovered> {
    back_until(v, who, snapshot, from, &|| false)
}

/// The names that the person sees in a folder of the snapshot, over pages of `limit`.
fn seen_in_pages(v: &ObjVfs, who: &Person, id: u64, at: &str, limit: u32) -> Result<Vec<String>> {
    let view = v.snapshot_view(id)?;
    let (mut all, mut after) = (Vec::new(), 0);
    loop {
        let (page, next) = view.folder_for(who, &path(at), after, limit)?;
        all.extend(page.into_iter().map(|(n, _)| String::from_utf8(n).unwrap()));
        match next {
            Some(n) => after = n,
            None => break,
        }
    }
    all.sort();
    Ok(all)
}

pub(super) fn seen(v: &ObjVfs, who: &Person, id: u64, at: &str) -> Result<Vec<String>> {
    seen_in_pages(v, who, id, at, 100)
}

/// Nothing says that `at` was ever there, and every answer is the one for a name that never was.
pub(super) fn hidden(v: &ObjVfs, who: &Person, id: u64, at: &str) {
    let never = back(v, who, id, "never").unwrap_err();
    assert_eq!(never.kind(), ErrorKind::NotFound);
    let answer = back(v, who, id, at).unwrap_err();
    assert_eq!(answer.to_string(), never.to_string(), "{at}");
    let answer = v
        .snapshot_view(id)
        .unwrap()
        .folder_for(who, &path(at), 0, 10)
        .unwrap_err();
    assert_eq!(answer.to_string(), never.to_string(), "{at}");
    assert_eq!(v.versions_for(who, &path(at)).unwrap(), [], "{at}");
}

#[test]
fn what_is_theirs_is_shown_and_comes_back() {
    let t = Setup::new(0x3EC_1001);
    let v = t.open();
    let home = home(&v);
    let docs = folder(&v, home, "docs", ANNA, 0o755);
    let f = file(&v, docs, "plan.txt", ANNA, 0o644);
    v.link(&root(), f, docs, b"same.txt").unwrap();
    let link = v.symlink(&root(), docs, b"link", b"/etc/shadow").unwrap();
    v.setattr(&root(), link.ino, owned(ANNA, ANNA, 0o777))
        .unwrap();
    let id = snap(&v, "one");
    v.write(&root(), f, 0, b"NEW", Durability::LocalDurable)
        .unwrap();

    assert_eq!(seen(&v, &anna(), id, "").unwrap(), ["docs"]);
    let all = ["link", "plan.txt", "same.txt"];
    assert_eq!(seen(&v, &anna(), id, "docs").unwrap(), all);
    let versions = v.versions_for(&anna(), &path("docs/plan.txt")).unwrap();
    assert_eq!((versions.len(), versions[0].current), (1, false));
    let days = v.days_for(&anna()).unwrap();
    assert_eq!(days.len(), 1);

    let done = back(&v, &anna(), id, "docs/plan.txt").unwrap();
    assert_eq!(done.name, format!("plan ({LABEL}).txt").into_bytes());
    let copy = format!("open/anna/docs/plan ({LABEL}).txt");
    assert_eq!(body(&v, &copy), b"old plan.txt");
    let attr = v.getattr(find(&v, &copy)).unwrap();
    assert_eq!((attr.uid, attr.gid, attr.mode), (ANNA, ANNA, 0o644));
    assert_eq!(body(&v, "open/anna/docs/plan.txt"), b"NEW plan.txt");

    // A whole folder, after it is gone.
    for name in names(&v, docs) {
        v.unlink(&root(), docs, name.as_bytes()).unwrap();
    }
    v.rmdir(&root(), home, b"docs").unwrap();
    assert_eq!(seen(&v, &anna(), id, "docs").unwrap(), all);
    // The file alone has no place to go to.
    let alone = back(&v, &anna(), id, "docs/plan.txt");
    assert_eq!(kind(alone), ErrorKind::InvalidArgument);
    let done = back(&v, &anna(), id, "docs").unwrap();
    assert_eq!((done.files, done.folders, done.left_out), (2, 1, 0));
    assert_eq!(names(&v, find(&v, "open/anna/docs")), all);
    // The way through a symbolic link is no way, and neither the top nor what is above it can be named.
    hidden(&v, &anna(), id, "docs/link/shadow");
    hidden(&v, &anna(), id, "../anna/docs");
    assert_eq!(kind(back(&v, &anna(), id, "")), ErrorKind::NotFound);
}

#[test]
fn root_is_no_person() {
    let none = Person::new(Principal::root(), path("open/anna"));
    assert_eq!(kind(none), ErrorKind::InvalidArgument);
}

/// Rights then and rights today: both are needed, wherever the thing is now.
#[test]
fn what_was_closed_or_given_away_is_not_there() {
    let t = Setup::new(0x3EC_1002);
    let v = t.open();
    let home = home(&v);
    let mut files = Vec::new();
    for name in ["kept", "closed", "given", "moved", "acl"] {
        files.push(file(&v, home, name, ANNA, 0o600));
    }
    // Closed to its owner even then; opened since.
    let then = file(&v, home, "was-closed", ANNA, 0o000);
    // Bruno's then and hers today.
    let got = file(&v, home, "got", BRUNO, 0o666);
    // Readable, but never hers.
    file(&v, home, "of-bruno", BRUNO, 0o666);
    let dir = folder(&v, home, "dir", ANNA, 0o700);
    file(&v, dir, "in-dir", ANNA, 0o600);
    v.mknod(&root(), home, b"pipe", SpecialFileKind::Fifo, 0o666, None)
        .unwrap();
    let id = snap(&v, "one");

    let set = |ino, uid, mode| v.setattr(&root(), ino, owned(uid, uid, mode)).unwrap();
    set(files[1], ANNA, 0o000);
    set(files[2], BRUNO, 0o666);
    set(files[3], BRUNO, 0o666);
    let elsewhere = folder(&v, ROOT, "elsewhere", 0, 0o700);
    v.rename(&root(), home, b"moved", elsewhere, b"other")
        .unwrap();
    let nobody = Acl::new(vec![allow(AceWho::Owner, AceMask::WRITE_DATA)]).unwrap();
    v.setacl(&root(), files[4], &nobody).unwrap();
    set(then, ANNA, 0o600);
    set(got, ANNA, 0o600);
    // Somebody puts files of hers where the closed ones were.
    v.unlink(&root(), home, b"given").unwrap();
    file(&v, home, "given", ANNA, 0o600);
    file(&v, home, "moved", ANNA, 0o600);

    assert_eq!(seen(&v, &anna(), id, "").unwrap(), ["dir", "given", "kept"]);
    // The last name of `given` went away, so nobody has rights to it today: it was hers.
    assert!(back(&v, &anna(), id, "given").is_ok());
    for name in [
        "closed",
        "moved",
        "acl",
        "was-closed",
        "got",
        "of-bruno",
        "pipe",
    ] {
        hidden(&v, &anna(), id, name);
    }

    // The way is closed: nothing behind it is there any more.
    assert_eq!(seen(&v, &anna(), id, "dir").unwrap(), ["in-dir"]);
    set(dir, 0, 0o700);
    v.rename(&root(), home, b"dir", elsewhere, b"dir").unwrap();
    folder(&v, home, "dir", ANNA, 0o700);
    hidden(&v, &anna(), id, "dir");
    hidden(&v, &anna(), id, "dir/in-dir");
    // Gone, and it was not hers when it went, but in the snapshot it was. So it counts as hers again.
    let gone = find(&v, "elsewhere/dir/in-dir");
    v.unlink(&root(), find(&v, "elsewhere/dir"), b"in-dir")
        .unwrap();
    assert_eq!(kind(v.getattr(gone)), ErrorKind::Stale);
    hidden(&v, &anna(), id, "dir/in-dir");
}

#[test]
fn a_folder_that_is_gone_counts_only_if_it_was_theirs() {
    let t = Setup::new(0x3EC_1003);
    let v = t.open();
    let home = home(&v);
    // Open to all, but Bruno's.
    let his = folder(&v, home, "his", BRUNO, 0o777);
    file(&v, his, "of-anna", ANNA, 0o600);
    let id = snap(&v, "one");
    // While it is there she may go through it.
    assert_eq!(seen(&v, &anna(), id, "his").unwrap(), ["of-anna"]);
    // Not hers, so it does not come back as a folder. The file in it does.
    assert_eq!(kind(back(&v, &anna(), id, "his")), ErrorKind::NotFound);
    assert!(back(&v, &anna(), id, "his/of-anna").is_ok());

    for name in names(&v, his) {
        v.unlink(&root(), his, name.as_bytes()).unwrap();
    }
    v.rmdir(&root(), home, b"his").unwrap();
    folder(&v, home, "his", ANNA, 0o700);
    hidden(&v, &anna(), id, "his");
    hidden(&v, &anna(), id, "his/of-anna");
}

#[test]
fn a_folder_comes_back_without_what_belongs_to_others() {
    let t = Setup::new(0x3EC_1004);
    let v = t.open();
    let home = home(&v);
    let dir = folder(&v, home, "dir", ANNA, 0o777);
    let shut = folder(&v, dir, "shut", ANNA, 0o700);
    file(&v, shut, "secret", ANNA, 0o600);
    file(&v, dir, "hers", ANNA, 0o600);
    file(&v, dir, "his", BRUNO, 0o666);
    let of_bruno = folder(&v, dir, "his-folder", BRUNO, 0o777);
    file(&v, of_bruno, "in-his", ANNA, 0o600);
    let id = snap(&v, "one");
    v.setattr(&root(), shut, owned(ANNA, ANNA, 0o000)).unwrap();

    let done = back(&v, &anna(), id, "dir").unwrap();
    assert_eq!((done.files, done.folders, done.left_out), (1, 1, 3));
    let copy = find(&v, &format!("open/anna/dir ({LABEL})"));
    assert_eq!(names(&v, copy), ["hers"]);
    // Pages of the list can be short and still have a next one.
    let view = v.snapshot_view(id).unwrap();
    let mut empty = 0;
    let (mut after, mut all) = (0, 0);
    loop {
        let (page, next) = view.folder_for(&anna(), &path("dir"), after, 1).unwrap();
        all += page.len();
        empty += usize::from(page.is_empty());
        match next {
            Some(n) => after = n,
            None => break,
        }
    }
    // `hers` and `his-folder`, which she may look into.
    assert_eq!((all, empty), (2, 2));
    assert_eq!(
        seen_in_pages(&v, &anna(), id, "dir", 1).unwrap(),
        seen(&v, &anna(), id, "dir").unwrap()
    );
}

/// The folder must take the copy from the person themselves.
#[test]
fn nothing_goes_where_they_may_not_write() {
    let t = Setup::new(0x3EC_1005);
    let v = t.open();
    let home = home(&v);
    let dir = folder(&v, home, "dir", ANNA, 0o700);
    file(&v, dir, "f", ANNA, 0o600);
    let id = snap(&v, "one");
    v.setattr(&root(), dir, owned(0, ANNA, 0o755)).unwrap();
    // She sees it, and has no place for it.
    assert_eq!(seen(&v, &anna(), id, "dir").unwrap(), ["f"]);
    let done = back(&v, &anna(), id, "dir/f");
    assert_eq!(kind(done), ErrorKind::InvalidArgument);
    assert_eq!(names(&v, dir), ["f"]);
}

/// The path of a closed space may be that of somebody else today.
#[test]
fn the_top_must_be_the_same_folder() {
    let t = Setup::new(0x3EC_1006);
    let v = t.open();
    let first = home(&v);
    // Readable by everybody, to see that it is the top that decides.
    v.setattr(&root(), first, owned(ANNA, ANNA, 0o777)).unwrap();
    file(&v, first, "letter", ANNA, 0o644);
    let old = snap(&v, "first Anna");
    let open = find(&v, "open");
    let closed = folder(&v, ROOT, "closed", 0, 0o700);
    v.rename(&root(), open, b"anna", closed, b"anna-1000")
        .unwrap();
    // Nobody has that share now.
    assert_eq!(v.days_for(&anna()).unwrap(), []);
    let second = folder(&v, open, "anna", BRUNO, 0o700);
    file(&v, second, "letter", BRUNO, 0o600);
    let new = snap(&v, "second Anna");

    let who = person(BRUNO, "open/anna");
    let days: Vec<_> = v.days_for(&who).unwrap();
    let days: Vec<_> = days.iter().map(|d| d.snapshot_id).collect();
    assert_eq!(days, [new]);
    assert_eq!(kind(seen(&v, &who, old, "")), ErrorKind::NotFound);
    assert_eq!(kind(back(&v, &who, old, "letter")), ErrorKind::NotFound);
    assert_eq!(v.versions_for(&who, &path("letter")).unwrap().len(), 1);
    assert_eq!(seen(&v, &who, new, "").unwrap(), ["letter"]);
    // The old number finds nothing of the new person either.
    assert_eq!(kind(seen(&v, &anna(), new, "")), ErrorKind::NotFound);
}

/// Whatever changes while the copy is made counts, up to the last moment.
#[test]
fn rights_taken_during_the_copy_count() {
    type Taken = fn(&ObjVfs);
    let by: [(u64, Taken); 4] = [
        (1, |v| {
            let f = find(v, "elsewhere/f");
            v.setattr(&root(), f, owned(ANNA, ANNA, 0)).unwrap();
        }),
        (2, |v| {
            let f = find(v, "elsewhere/f");
            v.setattr(&root(), f, owned(BRUNO, BRUNO, 0o644)).unwrap();
        }),
        // The way there.
        (3, |v| {
            let dir = find(v, "elsewhere");
            v.setattr(&root(), dir, owned(ANNA, ANNA, 0)).unwrap();
        }),
        // The place for the copy.
        (4, |v| {
            let dir = find(v, "open/anna");
            v.setattr(&root(), dir, owned(0, 0, 0o755)).unwrap();
        }),
    ];
    for (seed, take) in by {
        let t = Setup::new(0x3EC_1100 + seed);
        let v = t.open();
        let home = home(&v);
        let dir = folder(&v, home, "dir", ANNA, 0o700);
        file(&v, dir, "f", ANNA, 0o600);
        let id = snap(&v, "one");
        // What was in the snapshot is somewhere else today, and still counts.
        v.rename(&root(), home, b"dir", ROOT, b"elsewhere").unwrap();

        // How often is it asked in all?
        let asked = Cell::new(0);
        let count = || {
            asked.set(asked.get() + 1);
            false
        };
        back_until(&v, &anna(), id, "dir", &count).unwrap();
        let all = asked.get();
        let made = names(&v, home);
        assert!(all > 5);
        let mut too_late = Vec::new();
        for at in 1..=all {
            let t = Setup::new(0x3EC_1200 + seed * 100 + at);
            let v = t.open();
            let home = self::home(&v);
            let dir = folder(&v, home, "dir", ANNA, 0o700);
            file(&v, dir, "f", ANNA, 0o600);
            let id = snap(&v, "one");
            v.rename(&root(), home, b"dir", ROOT, b"elsewhere").unwrap();
            let asked = Cell::new(0);
            let done = back_until(&v, &anna(), id, "dir", &|| {
                asked.set(asked.get() + 1);
                if asked.get() == at {
                    take(&v);
                }
                false
            });
            // A file that was taken away before it was copied is left out.
            let has_it = done.is_ok_and(|d| d.files == 1);
            if has_it {
                assert_eq!(names(&v, home), made, "{seed} {at}");
                too_late.push(at);
            } else {
                let left = names(&v, home);
                assert!(
                    left.is_empty() || names(&v, find(&v, "open/anna/dir")).is_empty(),
                    "{seed} {at}: {left:?}"
                );
            }
        }
        // Only the two questions for the removal of the work folder, after the copy has its name.
        assert_eq!(too_late, [all - 1, all], "{seed}");
    }
}

#[test]
fn the_copy_counts_for_them() {
    let t = Setup::new(0x3EC_1007);
    let v = t.open();
    let home = home(&v);
    let f = put_file(&v, home, b"big", &vec![7; 300_000]);
    v.setattr(&root(), f, owned(ANNA, ANNA, 0o600)).unwrap();
    v.set_quota_accounting(true).unwrap();
    let id = snap(&v, "one");
    let limits = QuotaLimits {
        bytes: Some(500_000),
        inodes: None,
    };
    v.set_quota(QuotaSubject::User(ANNA), limits).unwrap();
    assert_eq!(kind(back(&v, &anna(), id, "big")), ErrorKind::QuotaExceeded);
    assert_eq!(names(&v, home), ["big"]);
}

/// The bin of anna, and the one of somebody else under her number.
pub(super) fn bins(v: &ObjVfs, home: InodeId) -> (InodeId, InodeId) {
    let bin = folder(v, home, ".nerosmb-deleted", ANNA, 0o700);
    (
        folder(v, bin, "anna", ANNA, 0o700),
        folder(v, bin, "bruno", ANNA, 0o700),
    )
}

#[test]
fn what_the_bridge_keeps_for_others_is_nowhere() {
    let t = Setup::new(0x3EC_2003);
    let v = t.open();
    let home = home(&v);
    let files = folder(&v, home, "files", ANNA, 0o700);
    file(&v, files, "photo", ANNA, 0o600);
    let deep = folder(&v, files, "deep", ANNA, 0o700);
    for place in [home, files, deep] {
        let (_, his) = bins(&v, place);
        file(&v, his, "secret", ANNA, 0o600);
        let bin = v.lookup(&root(), place, b".nerosmb-deleted").unwrap().ino;
        let retired = folder(&v, bin, ".bruno-123", ANNA, 0o700);
        file(&v, retired, "older", ANNA, 0o600);
        folder(&v, place, ".nerosmb-streams", ANNA, 0o700);
    }
    let day = snap(&v, "one");
    assert_eq!(seen(&v, &anna(), day, "").unwrap(), ["files"]);
    assert_eq!(seen(&v, &anna(), day, "files").unwrap(), ["deep", "photo"]);
    for at in [
        ".nerosmb-deleted",
        "files/.nerosmb-deleted",
        "files/.nerosmb-deleted/bruno/secret",
        "files/.nerosmb-deleted/.bruno-123",
        "files/deep/.nerosmb-deleted",
        ".nerosmb-streams",
    ] {
        hidden(&v, &anna(), day, at);
    }
    // Neither with the folder around it, and nothing says that something is missing.
    v.rename(&root(), home, b"files", home, b"old").unwrap();
    let done = back(&v, &anna(), day, "files").unwrap();
    assert_eq!((done.files, done.folders, done.left_out), (1, 2, 0));
    assert_eq!(names(&v, find(&v, "open/anna/files")), ["deep", "photo"]);
    assert_eq!(names(&v, find(&v, "open/anna/files/deep")), [""; 0]);
}

/// The hour after a power cut is when people look for what they lost. Wherever a recovery was cut off: nothing of it is
/// half there, the same request works at once, and then nothing is left of the first one.
#[test]
fn a_recovery_cut_off_anywhere_works_at_once_after_the_start() {
    // A power cut keeps a random part of what nobody synced, so one seed proves little.
    for (power, seed) in [(false, 0), (true, 1), (true, 2), (true, 3), (true, 4)] {
        let mut is_whole = false;
        for step in 0.. {
            let mut t = Setup::new(0x3EC_1010);
            let mut rng = SeededRng::new(seed * 1000 + step);
            let v = t.open();
            let home = home(&v);
            let docs = folder(&v, home, "docs", ANNA, 0o755);
            let deep = folder(&v, docs, "deep", ANNA, 0o755);
            for (dir, name) in [(docs, "a"), (docs, "b"), (deep, "c")] {
                file(&v, dir, name, ANNA, 0o600);
            }
            let id = snap(&v, "one");
            v.checkpoint().unwrap();
            for name in [b"a", b"b"] {
                v.unlink(&root(), docs, name).unwrap();
            }
            v.sync().unwrap();
            // Asked before each step: from the last one on nothing more is written, as after a cut.
            let asked = Cell::new(0);
            let stop = || {
                asked.set(asked.get() + 1);
                asked.get() > step
            };
            let first = back_until(&v, &anna(), id, "docs", &stop);
            drop(v);
            t.s.crash(power, &mut rng);

            let v = t.open();
            let what = format!("power {power}, seed {seed}, step {step}");
            let whole = |name: &str| {
                for (at, text) in [("a", "old a"), ("b", "old b"), ("deep/c", "old c")] {
                    let at = format!("open/anna/{name}/{at}");
                    assert_eq!(body(&v, &at), text.as_bytes(), "{what}: {at}");
                }
            };
            let shown = || {
                let all = names(&v, find(&v, "open/anna"));
                all.into_iter()
                    .filter(|n| !n.starts_with(".nerofs-recovering-"))
                    .collect::<Vec<_>>()
            };
            let before = shown();
            for copy in before.iter().filter(|n| *n != "docs") {
                whole(copy);
            }
            // What was told is not lost.
            assert!(first.is_err() || before.len() == 2, "{what}: {before:?}");
            let done = back(&v, &anna(), id, "docs").unwrap();
            whole(std::str::from_utf8(&done.name).unwrap());
            let all = names(&v, find(&v, "open/anna"));
            assert_eq!(all.len(), before.len() + 1, "{what}: {all:?}");
            assert_eq!(names(&v, find(&v, "open/anna/docs")), ["deep"], "{what}");
            v.close().unwrap();
            if first.is_ok() {
                is_whole = true;
                assert!(step > 15, "{step}");
                break;
            }
        }
        assert!(is_whole);
    }
}

/// A person cannot take the last room from everybody else. An administrator decides for themselves.
#[test]
fn a_copy_for_a_person_leaves_some_room() {
    let t = Setup::new(0x3EC_1011);
    let v = t.open();
    let home = home(&v);
    let mut rng = SeededRng::new(7);
    let mut piece = vec![0; 50_000];
    let big = put_file(&v, home, b"big", b"");
    v.setattr(&root(), big, owned(ANNA, ANNA, 0o600)).unwrap();
    // As large as what is free, except for less than what must stay.
    let kept = v.statfs().unwrap().total_bytes / 100;
    let mut size = 0;
    let free = loop {
        let free = v.statfs().unwrap().avail_bytes;
        if size + kept > free {
            break free;
        }
        rng.fill_bytes(&mut piece).unwrap();
        v.write(&root(), big, size, &piece, Durability::LocalDurable)
            .unwrap();
        size += piece.len() as u64;
        v.sync().unwrap();
        v.checkpoint().unwrap();
    };
    assert!(size < free, "{size} of {free}");
    let id = snap(&v, "one");
    let e = back(&v, &anna(), id, "big").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NoSpace);
    let said = format!("of which {kept} stay free");
    assert!(e.message().contains(&said), "{e}");
    // The room for collections and deletions is another matter, and stays for everybody.
    let from = path("open/anna/big");
    let request = RecoverRequest {
        snapshot: id,
        path: &from,
        to: None,
        label: LABEL,
    };
    if let Err(e) = v.recover_path(request, &|| false) {
        assert!(e.message().contains("no room for this change"), "{e}");
    }
    assert_eq!(names(&v, home), ["big"]);
}
