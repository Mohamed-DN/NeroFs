// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Single rules of the story of a folder (`plan/phase-3/WP-3-STORY.md`). Random histories are in
//! [`super::story_model`]. Anna is 1000 and her share begins at `open/anna`.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::{ErrorKind, Result};

use super::my_versions::{ANNA, BRUNO, anna, file, folder, home};
use super::object::ObjVfs;
use super::recover::{ROOT, find, owned, path, snap};
use super::wp25d_domains::{Setup, admin, kind, mkdir, put_file, root};
use super::wp25d_erase::seal;
use crate::vfs::{FileType, FolderChange, FolderChanges, FolderCompared, Person, SetAttr, SetTime};

fn text(path: &[Vec<u8>]) -> String {
    let names: Vec<_> = path.iter().map(|n| String::from_utf8_lossy(n)).collect();
    names.join("/")
}

fn compared(v: &ObjVfs, who: Option<&Person>, id: u64, at: &str) -> Result<FolderCompared> {
    v.folder_changes(who, &path(at), id, &|| false)
}

/// `what then > now files`, for each line.
fn lines(all: &FolderCompared) -> Vec<String> {
    let line = |d: &crate::vfs::FolderDifference| {
        let side = |s: &Option<crate::vfs::FolderSide>| s.as_ref().map(|s| text(&s.path));
        let [then, now] = [side(&d.then), side(&d.now)].map(|s| s.unwrap_or("-".to_owned()));
        let files = d.files.map_or(String::new(), |n| format!(" {n}"));
        format!("{:?} {then} > {now}{files}", d.change)
    };
    all.differences.iter().map(line).collect()
}

fn hers(v: &ObjVfs, id: u64, at: &str) -> Vec<String> {
    lines(&compared(v, Some(&anna()), id, at).unwrap())
}

fn all(v: &ObjVfs, id: u64, at: &str) -> Vec<String> {
    lines(&compared(v, None, id, at).unwrap())
}

fn write(v: &ObjVfs, ino: InodeId, body: &[u8]) {
    let class = Durability::LocalDurable;
    v.write(&root(), ino, 0, body, class).unwrap();
}

fn rename(v: &ObjVfs, from: (InodeId, &str), to: (InodeId, &str)) {
    let (a, b) = (from.1.as_bytes(), to.1.as_bytes());
    v.rename(&root(), from.0, a, to.0, b).unwrap();
}

const NOTHING: FolderChanges = FolderChanges {
    new: 0,
    changed: 0,
    moved: 0,
    gone: 0,
};

#[test]
fn a_whole_folder_is_one_line_and_every_thing_counts() {
    let t = Setup::new(0x570_0001);
    let v = t.open();
    let home = home(&v);
    let old = folder(&v, home, "old", ANNA, 0o755);
    let deep = folder(&v, old, "deep", ANNA, 0o755);
    file(&v, old, "a", ANNA, 0o644);
    file(&v, deep, "b", ANNA, 0o644);
    let kept = folder(&v, home, "kept", ANNA, 0o755);
    let inside = file(&v, kept, "inside", ANNA, 0o644);
    file(&v, kept, "still", ANNA, 0o644);
    let out = file(&v, old, "out", ANNA, 0o644);
    let one = snap(&v, "one");
    let two = snap(&v, "two");

    rename(&v, (old, "out"), (home, "out"));
    v.unlink(&root(), deep, b"b").unwrap();
    v.unlink(&root(), old, b"a").unwrap();
    v.rmdir(&root(), old, b"deep").unwrap();
    v.rmdir(&root(), home, b"old").unwrap();
    rename(&v, (home, "kept"), (home, "named"));
    write(&v, inside, b"NEW");
    let new = folder(&v, home, "new", ANNA, 0o755);
    file(&v, new, "c", ANNA, 0o644);

    let answer = compared(&v, Some(&anna()), one, "").unwrap();
    assert_eq!(
        lines(&answer),
        [
            "Gone old > - 2",
            "Changed kept/inside > named/inside",
            "Moved kept > named",
            "Moved old/out > out",
            "New - > new 1",
        ]
    );
    let total = FolderChanges {
        new: 2,
        changed: 1,
        moved: 2,
        gone: 4,
    };
    assert_eq!((answer.total, answer.complete), (total, true));
    assert_eq!(answer.differences[1].ino, inside);
    assert_eq!(answer.differences[1].then.as_ref().unwrap().size, 10);
    assert_eq!(answer.differences[3].ino, out);
    let story = v.folder_story(Some(&anna()), &[], &|| false).unwrap();
    let told: Vec<_> = story
        .moments
        .iter()
        .map(|(r, c)| (r.snapshot_id, *c))
        .collect();
    assert_eq!(told, [(one, None), (two, Some(NOTHING))]);
    assert_eq!((story.today, story.there_today), (Some(total), true));
    // For the administrator, from the top of the dataset. A folder that is gone still has its story.
    assert_eq!(all(&v, one, "open/anna").len(), 5);
    let gone = ["Gone old > - 2", "Moved old/out > out"];
    assert_eq!(hers(&v, one, "old"), gone);
    let story = v
        .folder_story(Some(&anna()), &path("old"), &|| false)
        .unwrap();
    assert!(!story.there_today && story.today.is_some());
}

/// Open then and open today, and what is gone must have been theirs. Nothing else is counted or hinted at.
#[test]
fn a_person_hears_only_of_what_they_see() {
    let t = Setup::new(0x570_0002);
    let v = t.open();
    let home = home(&v);
    for name in ["closed", "given", "gone", "away"] {
        file(&v, home, name, ANNA, 0o600);
    }
    // Closed then; Bruno's then.
    let was_closed = file(&v, home, "was-closed", ANNA, 0o000);
    let was_his = file(&v, home, "was-his", BRUNO, 0o666);
    let his = file(&v, home, "his", BRUNO, 0o666);
    file(&v, home, "his-gone", BRUNO, 0o666);
    let his_folder = folder(&v, home, "his-folder", BRUNO, 0o755);
    file(&v, his_folder, "x", BRUNO, 0o644);
    let secret = folder(&v, home, "secret", BRUNO, 0o700);
    file(&v, secret, "hers-in-secret", ANNA, 0o600);
    let elsewhere = folder(&v, ROOT, "elsewhere", 0, 0o755);
    file(&v, elsewhere, "comes", ANNA, 0o600);
    let id = snap(&v, "one");

    let set = |ino, uid, mode| v.setattr(&root(), ino, owned(uid, uid, mode)).unwrap();
    set(find(&v, "open/anna/closed"), ANNA, 0o000);
    set(find(&v, "open/anna/given"), BRUNO, 0o666);
    set(was_closed, ANNA, 0o600);
    set(was_his, ANNA, 0o600);
    write(&v, his, b"NEW");
    for name in ["gone", "his-gone"] {
        v.unlink(&root(), home, name.as_bytes()).unwrap();
    }
    v.unlink(&root(), his_folder, b"x").unwrap();
    v.rmdir(&root(), home, b"his-folder").unwrap();
    v.unlink(&root(), secret, b"hers-in-secret").unwrap();
    rename(&v, (home, "away"), (elsewhere, "away"));
    rename(&v, (elsewhere, "comes"), (home, "comes"));
    file(&v, home, "his-new", BRUNO, 0o666);
    file(&v, secret, "new-in-secret", ANNA, 0o600);

    let answer = compared(&v, Some(&anna()), id, "").unwrap();
    // `closed` and `given` were hers and are not there for her any more: neither then, nor today.
    assert_eq!(
        lines(&answer),
        [
            "Gone gone > -",
            "New - > comes",
            "New - > was-closed",
            "New - > was-his",
        ]
    );
    let total = FolderChanges {
        new: 3,
        gone: 1,
        ..NOTHING
    };
    assert_eq!((answer.total, answer.complete), (total, true));
    for at in ["secret", "his", "never", "gone", "../anna", "elsewhere"] {
        assert_eq!(
            kind(compared(&v, Some(&anna()), id, at)),
            ErrorKind::NotFound
        );
        let story = v.folder_story(Some(&anna()), &path(at), &|| false);
        assert_eq!(kind(story), ErrorKind::NotFound, "{at}");
    }
    let owner = compared(&v, None, id, "open/anna").unwrap();
    assert_eq!(owner.total.changed, 1);
    assert!(lines(&owner).contains(&"Moved open/anna/away > elsewhere/away".to_owned()));
}

/// What is hers and lives on where she may not look is in no list and no number, also not in those of the folders
/// that are gone, and also not between two snapshots.
#[test]
fn what_went_out_of_sight_is_not_told() {
    let t = Setup::new(0x570_000B);
    let v = t.open();
    let home = home(&v);
    let out = folder(&v, ROOT, "out", 0, 0o700);
    let dark = folder(&v, home, "dark", BRUNO, 0o700);
    let dir = folder(&v, home, "dir", ANNA, 0o755);
    let sub = folder(&v, dir, "sub", ANNA, 0o755);
    file(&v, sub, "carried", ANNA, 0o600);
    for name in ["gone", "away", "changed"] {
        file(&v, dir, name, ANNA, 0o600);
    }
    let changed = find(&v, "open/anna/dir/changed");
    let one = snap(&v, "one");
    rename(&v, (dir, "sub"), (out, "sub"));
    rename(&v, (dir, "away"), (dark, "away"));
    rename(&v, (dir, "changed"), (out, "changed"));
    write(&v, changed, b"another");
    v.unlink(&root(), dir, b"gone").unwrap();
    v.rmdir(&root(), home, b"dir").unwrap();
    let two = snap(&v, "two");

    let answer = compared(&v, Some(&anna()), one, "").unwrap();
    assert_eq!(lines(&answer), ["Gone dir > - 1"]);
    let total = FolderChanges { gone: 2, ..NOTHING };
    assert_eq!((answer.total, answer.complete), (total, true));
    assert_eq!(hers(&v, two, ""), [""; 0]);
    let story = v.folder_story(Some(&anna()), &[], &|| false).unwrap();
    assert_eq!(story.moments[1].1, Some(total));
    assert_eq!(story.today, Some(NOTHING));
    // The administrator sees where it all is.
    let owner = compared(&v, None, one, "open/anna").unwrap();
    assert_eq!((owner.total.moved, owner.total.changed), (2, 1));
    // No answer has a side that is missing without a reason.
    for d in answer.differences.iter().chain(&owner.differences) {
        assert_eq!(d.then.is_none(), d.change == FolderChange::New);
        assert_eq!(d.now.is_none(), d.change == FolderChange::Gone);
    }
}

/// What is remembered between two snapshots is right for as long as it is told: not after an erase, not for a
/// person, and it costs no second look.
#[test]
fn numbers_between_snapshots_are_remembered_for_the_owner_only() {
    let t = Setup::new(0x570_000C);
    let v = t.open();
    let home = home(&v);
    let dir = folder(&v, home, "secret", ANNA, 0o755);
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    snap(&v, "one");
    let f = file(&v, home, "f", ANNA, 0o600);
    file(&v, dir, "name", ANNA, 0o600);
    let two = snap(&v, "two");
    snap(&v, "three");
    let at = path("open/anna");
    let who = anna();
    let numbers = |who: Option<&Person>, at: &[Vec<u8>], stop: &dyn Fn() -> bool| {
        let story = v.folder_story(who, at, stop).unwrap();
        let since = story.moments.iter().map(|m| m.1).collect::<Vec<_>>();
        (since, story.today)
    };
    let new = |new| Some(FolderChanges { new, ..NOTHING });
    let quiet = Some(NOTHING);
    // Without any time: nothing, then what is remembered.
    assert_eq!(numbers(None, &at, &|| true), (vec![None; 3], None));
    let all = (vec![None, new(2), quiet], quiet);
    assert_eq!(numbers(None, &at, &|| false), all);
    let known = (vec![None, new(2), quiet], None);
    assert_eq!(numbers(None, &at, &|| true), known);
    assert_eq!(numbers(Some(&who), &[], &|| true), (vec![None; 3], None));

    // The rights of today decide for a person, also about the past.
    assert_eq!(numbers(Some(&who), &[], &|| false), all);
    v.setattr(&root(), f, owned(BRUNO, BRUNO, 0o600)).unwrap();
    assert_eq!(numbers(Some(&who), &[], &|| false).0, [None, new(1), quiet]);
    assert_eq!(numbers(None, &at, &|| false).0, all.0);

    // A deleted snapshot takes its numbers with it, and an erase all of them.
    v.delete_snapshot(two).unwrap();
    assert_eq!(numbers(None, &at, &|| true), (vec![None; 2], None));
    assert_eq!(numbers(None, &at, &|| false).0, [None, new(2)]);
    seal(&v, domain);
    assert_eq!(numbers(None, &at, &|| true), (vec![None; 2], None));
    assert_eq!(numbers(None, &at, &|| false).0, [None, new(1)]);
}

/// Says that it is over also when a check fails: otherwise the test would wait forever.
struct Over<'a>(&'a AtomicBool);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Whoever writes is not held up, and each answer is one state: every round keeps the number of files, so
/// nothing is ever gone or new, only changed.
#[test]
fn answers_beside_writers_are_of_one_state() {
    const FILES: usize = 40;
    let t = Setup::new(0x570_000D);
    let v = t.open();
    let home = home(&v);
    let dir = folder(&v, home, "dir", ANNA, 0o755);
    let name = |n: usize| format!("f{n}");
    for n in 0..FILES {
        file(&v, dir, &name(n), ANNA, 0o600);
    }
    let one = snap(&v, "one");
    let is_over = AtomicBool::new(false);
    std::thread::scope(|s| {
        let _over = Over(&is_over);
        let writers = [0, 1].map(|odd| {
            let (v, t) = (&v, &t);
            s.spawn(move || {
                for round in 0..150 {
                    let n = (round * 2 + odd) % FILES;
                    let new = format!("new{round}-{odd}");
                    let ino = put_file(v, home, new.as_bytes(), new.as_bytes());
                    v.setattr(&root(), ino, owned(ANNA, ANNA, 0o600)).unwrap();
                    // One step: a file takes the place of another one.
                    rename(v, (home, &new), (dir, &name(n)));
                    t.s.clock.advance(Duration::from_millis(1));
                }
            })
        });
        s.spawn(|| {
            while !is_over.load(Ordering::SeqCst) {
                v.sync().unwrap();
                v.checkpoint().unwrap();
                std::thread::yield_now();
            }
        });
        let mut asked = 0;
        while asked < 3 || writers.iter().any(|w| !w.is_finished()) {
            for who in [Some(&anna()), None] {
                let at = path(if who.is_some() {
                    "dir"
                } else {
                    "open/anna/dir"
                });
                let answer = v.folder_changes(who, &at, one, &|| false).unwrap();
                let total = answer.total;
                assert!(answer.complete);
                assert_eq!((total.gone, total.new, total.moved), (0, 0, 0));
                let story = v.folder_story(who, &at, &|| false).unwrap();
                let today = story.today.unwrap();
                assert!(today.gone == 0 && today.new == 0 && today.changed >= total.changed);
            }
            asked += 1;
        }
    });
    let total = compared(&v, Some(&anna()), one, "dir").unwrap().total;
    assert_eq!((total.changed, total.new), (FILES as u64, 0));
}

/// Two worlds that differ only in what Anna does not see give her the same answers.
#[test]
fn what_is_hidden_changes_no_answer() {
    let tell = |is_busy: bool| {
        let t = Setup::new(0x570_0003);
        let v = t.open();
        let home = home(&v);
        let docs = folder(&v, home, "docs", ANNA, 0o755);
        let mine = file(&v, docs, "mine", ANNA, 0o600);
        let secret = folder(&v, docs, "secret", BRUNO, 0o700);
        let open = folder(&v, docs, "his", BRUNO, 0o755);
        file(&v, secret, "1", BRUNO, 0o600);
        file(&v, open, "2", BRUNO, 0o666);
        let bin = folder(&v, home, ".nerosmb-deleted", ANNA, 0o700);
        file(&v, bin, "3", ANNA, 0o600);
        let one = snap(&v, "one");
        if is_busy {
            write(&v, find(&v, "open/anna/docs/secret/1"), b"NEW");
            write(&v, find(&v, "open/anna/docs/his/2"), b"NEW");
            rename(&v, (secret, "1"), (open, "1"));
            v.unlink(&root(), open, b"2").unwrap();
            v.unlink(&root(), bin, b"3").unwrap();
            let more = folder(&v, secret, "more", ANNA, 0o700);
            file(&v, more, "4", ANNA, 0o600);
            // A second name of her file where she may not look, and one in the bin.
            v.link(&root(), mine, secret, b"link").unwrap();
            v.link(&root(), mine, bin, b"link").unwrap();
        }
        let two = snap(&v, "two");
        if is_busy {
            rename(&v, (docs, "secret"), (docs, "secret2"));
            file(&v, open, "5", BRUNO, 0o666);
        }
        write(&v, mine, b"NEW");
        rename(&v, (docs, "mine"), (docs, "mine2"));
        let story = v
            .folder_story(Some(&anna()), &path("docs"), &|| false)
            .unwrap();
        let since: Vec<_> = story.moments.iter().map(|(_, c)| *c).collect();
        let answers = [one, two].map(|id| {
            let answer = compared(&v, Some(&anna()), id, "docs").unwrap();
            (lines(&answer), answer.total, answer.complete)
        });
        (since, story.today, answers)
    };
    let quiet = tell(false);
    assert_eq!(quiet, tell(true));
    assert_eq!(quiet.2[0].0, ["Changed docs/mine > docs/mine2"]);
}

#[test]
fn the_bin_is_nowhere() {
    let t = Setup::new(0x570_0004);
    let v = t.open();
    let home = home(&v);
    let bin = folder(&v, home, ".nerosmb-deleted", ANNA, 0o700);
    let dir = folder(&v, home, "dir", ANNA, 0o700);
    file(&v, dir, "in", ANNA, 0o600);
    file(&v, home, "f", ANNA, 0o600);
    file(&v, bin, "back", ANNA, 0o600);
    let id = snap(&v, "one");
    rename(&v, (home, "dir"), (bin, "dir"));
    rename(&v, (home, "f"), (bin, "f"));
    rename(&v, (bin, "back"), (home, "back"));
    let want = ["Gone dir > - 1", "Gone f > -", "New - > back"];
    assert_eq!(hers(&v, id, ""), want);
    assert_eq!(all(&v, id, "open/anna").len(), 3);
    for who in [Some(&anna()), None] {
        for at in [".nerosmb-deleted", "open/anna/.NeroSMB-deleted/dir"] {
            assert_eq!(kind(compared(&v, who, id, at)), ErrorKind::NotFound);
        }
    }
}

#[test]
fn a_file_with_several_names_counts_once() {
    let t = Setup::new(0x570_0005);
    let v = t.open();
    let home = home(&v);
    let [a, b] = ["a", "b"].map(|n| folder(&v, home, n, ANNA, 0o755));
    let both = file(&v, a, "both", ANNA, 0o644);
    v.link(&root(), both, b, b"both").unwrap();
    let twice = file(&v, a, "twice", ANNA, 0o644);
    v.link(&root(), twice, a, b"again").unwrap();
    let one = file(&v, a, "one", ANNA, 0o644);
    let id = snap(&v, "one");
    // One name less, one more, and a write through one of two.
    v.unlink(&root(), a, b"both").unwrap();
    v.link(&root(), one, b, b"one").unwrap();
    write(&v, twice, b"NEW");
    assert_eq!(hers(&v, id, ""), ["Changed a/again > a/again"]);
    // In `a` it is gone, because it was in `b` before; in `b` the other one is new.
    let in_a = ["Gone a/both > -", "Changed a/again > a/again"];
    assert_eq!(hers(&v, id, "a"), in_a);
    assert_eq!(hers(&v, id, "b"), ["New - > b/one"]);
    // The last name in `a` went and a new one came.
    v.unlink(&root(), a, b"one").unwrap();
    assert_eq!(hers(&v, id, "a")[2], "Moved a/one > b/one");
}

/// What decides is the content, not the times, and not how often it was written.
#[test]
fn the_same_content_is_no_change() {
    let t = Setup::new(0x570_0006);
    let v = t.open();
    let home = home(&v);
    let mut files = ["touched", "hidden", "same", "empty"].map(|n| file(&v, home, n, ANNA, 0o600));
    files.sort();
    let time = v.getattr(files[1]).unwrap().mtime;
    v.sync().unwrap();
    v.checkpoint().unwrap();
    let id = snap(&v, "one");
    t.s.clock.advance(Duration::from_secs(9));
    let set = |ino, mtime| {
        let set = SetAttr {
            mtime: Some(mtime),
            ..SetAttr::default()
        };
        v.setattr(&root(), ino, set).unwrap();
    };
    set(files[0], SetTime::Now);
    // Somebody writes and sets the time back.
    write(&v, files[1], b"NEW");
    set(files[1], SetTime::At(time));
    write(&v, files[2], b"old");
    for is_stored in [false, true] {
        if is_stored {
            v.sync().unwrap();
            v.checkpoint().unwrap();
        }
        let told = hers(&v, id, "");
        assert!(told.contains(&"Changed hidden > hidden".to_owned()));
        assert!(!told.contains(&"Changed touched > touched".to_owned()));
        if is_stored {
            assert_eq!(told.len(), 1, "{told:?}");
        }
    }
}

#[test]
fn a_file_saved_by_replacing_has_changed_and_links_are_things() {
    let t = Setup::new(0x570_0007);
    let v = t.open();
    let home = home(&v);
    file(&v, home, "doc", ANNA, 0o600);
    let link = v.symlink(&root(), home, b"link", b"/etc/shadow").unwrap();
    let set = owned(ANNA, ANNA, 0o777);
    v.setattr(&root(), link.ino, set).unwrap();
    let id = snap(&v, "one");
    // How many programs save.
    file(&v, home, "tmp", ANNA, 0o600);
    rename(&v, (home, "tmp"), (home, "doc"));
    rename(&v, (home, "link"), (home, "link2"));
    let want = ["Changed doc > doc", "Moved link > link2"];
    assert_eq!(hers(&v, id, ""), want);
    let answer = compared(&v, Some(&anna()), id, "").unwrap();
    assert_eq!(answer.differences[1].file_type, FileType::Symlink);
    let new = find(&v, "open/anna/doc");
    let one = FolderChanges {
        changed: 1,
        moved: 1,
        ..NOTHING
    };
    assert_eq!((answer.differences[0].ino, answer.total), (new, one));
    let story = v.folder_story(Some(&anna()), &[], &|| false).unwrap();
    assert_eq!(story.today, Some(one));
    // A link is no way.
    assert_eq!(
        kind(compared(&v, None, id, "open/anna/link2")),
        ErrorKind::NotFound
    );
}

/// Only a plain file in the place of a plain file is a change; and an answer that ends early never says that a file
/// is gone that has a follower in its place.
#[test]
fn only_a_file_in_the_place_of_a_file_is_paired() {
    let t = Setup::new(0x570_000E);
    let v = t.open();
    let home = home(&v);
    let dir = folder(&v, home, "dir", ANNA, 0o755);
    let old = folder(&v, home, "old", ANNA, 0o755);
    for (dir, name) in [(dir, "a"), (dir, "b"), (dir, "c"), (dir, "d"), (old, "in")] {
        file(&v, dir, name, ANNA, 0o600);
    }
    let id = snap(&v, "one");
    // `a`: saved, in a folder that moved. `b`: a folder now. `c`: in another folder now, and it is another file.
    // `d`: another person's file now. `old`: another folder with the same name and the same file name in it.
    for name in ["a", "b", "c", "d"] {
        v.unlink(&root(), dir, name.as_bytes()).unwrap();
    }
    file(&v, dir, "a", ANNA, 0o600);
    folder(&v, dir, "b", ANNA, 0o755);
    file(&v, home, "c", ANNA, 0o600);
    file(&v, dir, "d", BRUNO, 0o666);
    rename(&v, (home, "dir"), (home, "dir2"));
    v.unlink(&root(), old, b"in").unwrap();
    v.rmdir(&root(), home, b"old").unwrap();
    let old = folder(&v, home, "old", ANNA, 0o755);
    file(&v, old, "in", ANNA, 0o600);
    let want = [
        "Gone dir/b > -",
        "Gone dir/c > -",
        "Gone dir/d > -",
        "Gone old > - 1",
        "Changed dir/a > dir2/a",
        "Moved dir > dir2",
        "New - > c",
        "New - > dir2/b 0",
        "New - > old 1",
    ];
    assert_eq!(hers(&v, id, ""), want);

    let mut is_whole = false;
    for most in 0.. {
        let asked = Cell::new(0);
        let stop = || {
            asked.set(asked.get() + 1);
            asked.get() > most
        };
        let answer = v.folder_changes(Some(&anna()), &[], id, &stop).unwrap();
        for line in lines(&answer) {
            assert!(!line.starts_with("Gone dir/a"), "{most}: {line}");
            assert!(line != "New - > dir2/a", "{most}: {line}");
        }
        if answer.complete {
            is_whole = true;
            break;
        }
    }
    assert!(is_whole);
}

#[test]
fn an_answer_has_an_end() {
    let t = Setup::new(0x570_0008);
    let v = t.open();
    let home = home(&v);
    let mut dir = folder(&v, home, "deep", ANNA, 0o755);
    for _ in 0..90 {
        dir = folder(&v, dir, "d", ANNA, 0o755);
    }
    let one = snap(&v, "one");
    file(&v, dir, "f", ANNA, 0o644);
    let two = snap(&v, "two");
    let who = anna();
    let story = |stop: &dyn Fn() -> bool| v.folder_story(Some(&who), &path("deep"), stop).unwrap();
    let new = FolderChanges { new: 1, ..NOTHING };
    let since = |s: &crate::vfs::FolderStory| s.moments.iter().map(|m| m.1).collect::<Vec<_>>();
    let answer = story(&|| false);
    assert_eq!(
        (answer.today, since(&answer)),
        (Some(NOTHING), vec![None, Some(new)])
    );

    // Wherever it is stopped: what is told is right, and the rest is not told.
    let mut all = 0;
    for most in 0.. {
        let asked = Cell::new(0);
        let answer = story(&|| {
            asked.set(asked.get() + 1);
            asked.get() > most
        });
        assert_eq!(answer.moments.len(), 2);
        assert!([None, Some(NOTHING)].contains(&answer.today), "{answer:?}");
        assert!([None, Some(new)].contains(&answer.moments[1].1));
        assert!(answer.today.is_some() || answer.moments[1].1.is_none());
        if answer.moments[1].1.is_some() {
            all = most;
            break;
        }
    }
    assert!(all > 90);
    let cut = v
        .folder_changes(Some(&who), &path("deep"), one, &|| true)
        .unwrap();
    assert!(!cut.complete);

    // Too deep to look at: no number is told as if it were one.
    for _ in 0..20 {
        dir = folder(&v, dir, "d", ANNA, 0o755);
    }
    assert!(!compared(&v, Some(&who), two, "deep").unwrap().complete);
    assert_eq!(story(&|| false).today, None);
    assert_eq!(kind(compared(&v, Some(&who), 99, "deep")), ErrorKind::Stale);
}

/// An erase that begins while the server looks waits for nothing, and nothing of it is told.
#[test]
fn an_erase_meanwhile_leaves_no_answer() {
    let t = Setup::new(0x570_0009);
    let v = t.open();
    let home = home(&v);
    let dir = mkdir(&v, home, b"secret");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    put_file(&v, dir, b"name", b"secret");
    let id = snap(&v, "one");
    let is_begun = Cell::new(false);
    let answer = v.folder_changes(None, &path("open/anna"), id, &|| {
        if !is_begun.replace(true) {
            seal(&v, domain);
        }
        false
    });
    assert_eq!(kind(answer), ErrorKind::Unavailable);
    assert_eq!(all(&v, id, "open/anna"), [""; 0]);
    let inside = compared(&v, None, id, "open/anna/secret");
    assert_eq!(kind(inside), ErrorKind::NotFound);
}

/// Both sides have the row of a folder that somebody took over: its path belongs to somebody else today.
#[test]
fn a_share_that_is_another_folder_today_has_no_story() {
    let t = Setup::new(0x570_000A);
    let v = t.open();
    let old = home(&v);
    file(&v, old, "f", ANNA, 0o600);
    let id = snap(&v, "one");
    let open = find(&v, "open");
    rename(&v, (open, "anna"), (open, "before"));
    folder(&v, open, "anna", ANNA, 0o700);
    assert_eq!(
        kind(compared(&v, Some(&anna()), id, "")),
        ErrorKind::NotFound
    );
    let story = v.folder_story(Some(&anna()), &[], &|| false).unwrap();
    assert_eq!((story.moments.len(), story.today), (0, None));
    // The administrator asks for the path.
    let told = all(&v, id, "open/anna");
    let want = [
        "Moved open/anna > open/before".to_owned(),
        "New - > open/anna 0".to_owned(),
    ];
    assert_eq!(told, want);
    let mut kinds = compared(&v, None, id, "open/anna").unwrap().differences;
    assert_eq!(kinds.remove(0).change, FolderChange::Moved);
}
